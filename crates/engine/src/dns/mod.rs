//! Anti-Pollution Dual-Upstream DNS Engine (Phase 2.2).
//!
//! Resolution pipeline:
//! 1. Optional `AAAA` filtering (`filter_aaaa`) -> empty `NOERROR`
//! 2. QNAME classification via `Router`:
//!    - `Reject` -> immediate `NXDOMAIN`
//!    - `DirectCn` -> Alibaba / Tencent DoH directly
//!    - `ProxyForeign` -> `1.1.1.1:53` / `8.8.8.8:53` over Windhop QUIC RFC 9221 Datagram
//!    - `Unknown` -> **GeoIP Verification Fallback**: query China DoH first; if all returned IPs
//!      belong to China GeoIP, accept for optimal domestic CDN; otherwise discard (prevents DNS
//!      poisoning) and re-query via Proxy DNS!
//! 3. Optimistic TTL Cache (serve stale immediately while refreshing asynchronously)
//! 4. `IP -> Domain` LRU reverse-learning table populated from every resolved A/AAAA answer.

pub mod cache;
pub mod doh;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, RecordType};
use windhop_proto::TargetAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, info, trace, warn};

use crate::config::DnsConfig;
use crate::dns::cache::{CacheLookup, IpDomainMap, OptimisticDnsCache};
use crate::dns::doh::DohClient;
use crate::router::domain_trie::normalize_domain;
use crate::router::{DnsRouteClass, RouteAction, Router};
use crate::stats::StatsRegistry;
use crate::transport::WindhopTransport;

/// Core anti-pollution dual-upstream DNS resolver shared by the local DNS server and outbound dialer.
pub struct DnsEngine {
    cfg: DnsConfig,
    router: Arc<Router>,
    transport: Arc<RwLock<Arc<WindhopTransport>>>,
    doh: Arc<DohClient>,
    cache: Arc<OptimisticDnsCache>,
    ip_domain_map: Arc<IpDomainMap>,
    stats: Option<Arc<StatsRegistry>>,
}

impl DnsEngine {
    pub fn new(
        cfg: DnsConfig,
        router: Arc<Router>,
        transport: Arc<RwLock<Arc<WindhopTransport>>>,
    ) -> Result<Arc<Self>> {
        Self::new_with_stats(cfg, router, transport, None)
    }

    pub fn new_with_stats(
        cfg: DnsConfig,
        router: Arc<Router>,
        transport: Arc<RwLock<Arc<WindhopTransport>>>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Result<Arc<Self>> {
        let cache = Arc::new(OptimisticDnsCache::new(cfg.cache_size));
        let ip_domain_map = Arc::new(IpDomainMap::new(cfg.reverse_map_size));
        let doh = Arc::new(DohClient::new()?);

        Ok(Arc::new(Self {
            cfg,
            router,
            transport,
            doh,
            cache,
            ip_domain_map,
            stats,
        }))
    }

    pub fn ip_domain_map(&self) -> &Arc<IpDomainMap> {
        &self.ip_domain_map
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// Resolves a raw RFC 1035 DNS wire query and returns the raw RFC 1035 wire response.
    pub async fn resolve_wire(self: &Arc<Self>, query_wire: &[u8]) -> Result<Vec<u8>> {
        let req = Message::from_vec(query_wire).context("invalid DNS query packet")?;
        let req_id = req.id();

        let Some(query) = req.queries().first() else {
            return build_simple_response(&req, ResponseCode::FormErr);
        };

        let qname = normalize_domain(&query.name().to_utf8());
        let qtype = query.query_type();

        // 1. Optional IPv6 AAAA filtering
        if self.cfg.filter_aaaa && qtype == RecordType::AAAA {
            trace!(domain = %qname, "filtering AAAA query");
            return build_simple_response(&req, ResponseCode::NoError);
        }

        // 2. Blocked/Ad domain -> immediate NXDOMAIN + telemetry log
        let route_class = self.router.classify_dns_domain(&qname);
        if route_class == DnsRouteClass::Reject {
            debug!(domain = %qname, "DNS blocked -> NXDOMAIN");
            if let Some(ref s) = self.stats {
                s.record_route("dns", &qname, None, RouteAction::Reject, "adblock-dns");
            }
            return build_simple_response(&req, ResponseCode::NXDomain);
        }

        // 3. Optimistic TTL Cache check
        match self.cache.get(&qname, qtype) {
            CacheLookup::Fresh(mut cached) => {
                patch_dns_txid(&mut cached, req_id);
                trace!(domain = %qname, ?qtype, "DNS optimistic cache HIT (fresh)");
                return Ok(cached);
            }
            CacheLookup::Stale(mut cached) => {
                patch_dns_txid(&mut cached, req_id);
                trace!(domain = %qname, ?qtype, "DNS optimistic cache HIT (stale -> background refresh)");
                let this = Arc::clone(self);
                let wire_owned = query_wire.to_vec();
                let qname_bg = qname.clone();
                tokio::spawn(async move {
                    let _ = this
                        .fetch_and_cache(&wire_owned, &qname_bg, qtype, route_class)
                        .await;
                });
                return Ok(cached);
            }
            CacheLookup::Miss => {}
        }

        // 4. Cache miss -> resolve via dual-upstream anti-pollution pipeline
        let mut resp_wire = self
            .fetch_and_cache(query_wire, &qname, qtype, route_class)
            .await?;
        patch_dns_txid(&mut resp_wire, req_id);
        Ok(resp_wire)
    }

    async fn fetch_and_cache(
        &self,
        query_wire: &[u8],
        qname: &str,
        qtype: RecordType,
        route_class: DnsRouteClass,
    ) -> Result<Vec<u8>> {
        let resp_wire = match route_class {
            DnsRouteClass::Reject => {
                let req = Message::from_vec(query_wire)?;
                return build_simple_response(&req, ResponseCode::NXDomain);
            }
            DnsRouteClass::DirectCn => self.query_cn_doh(query_wire).await?,
            DnsRouteClass::ProxyForeign => self.query_proxy_dns(query_wire).await?,
            DnsRouteClass::Unknown => {
                // GeoIP Verification Fallback (PLAN.md §3 Phase 2.2):
                // 1) Try domestic DoH first for lowest latency & optimal CN CDN.
                // 2) Verify returned IPs against China GeoIP table; if any IP is non-CN
                //    (or polluted/empty for A/AAAA), discard and re-query via Proxy DNS!
                match self.query_cn_doh(query_wire).await {
                    Ok(cn_wire) => {
                        if matches!(qtype, RecordType::A | RecordType::AAAA) {
                            let ips = extract_answer_ips(&cn_wire);
                            if !ips.is_empty() && ips.iter().all(|ip| self.router.is_china_ip(*ip))
                            {
                                trace!(domain = %qname, ?ips, "unknown domain verified as China IP via CN DoH");
                                cn_wire
                            } else {
                                debug!(
                                    domain = %qname,
                                    cn_ips = ?ips,
                                    "unknown domain returned non-CN/empty IP from CN DoH -> fallback to Proxy DNS"
                                );
                                self.query_proxy_dns(query_wire).await.unwrap_or(cn_wire)
                            }
                        } else {
                            cn_wire
                        }
                    }
                    Err(err) => {
                        debug!(domain = %qname, error = %err, "CN DoH failed for unknown domain -> fallback to Proxy DNS");
                        self.query_proxy_dns(query_wire).await?
                    }
                }
            }
        };

        // Populate IP -> Domain reverse-learning table and cache response.
        if let Ok(parsed) = Message::from_vec(&resp_wire) {
            let mut min_ttl = u32::MAX;
            for ans in parsed.answers() {
                min_ttl = min_ttl.min(ans.ttl());
                match ans.data() {
                    RData::A(ip) => self.ip_domain_map.learn(IpAddr::V4(ip.0), qname),
                    RData::AAAA(ip) => self.ip_domain_map.learn(IpAddr::V6(ip.0), qname),
                    _ => {}
                }
            }
            if parsed.response_code() == ResponseCode::NoError {
                let ttl_secs = if min_ttl == u32::MAX { 60 } else { min_ttl as u64 };
                self.cache.put(
                    qname.to_owned(),
                    qtype,
                    resp_wire.clone(),
                    Duration::from_secs(ttl_secs),
                );
            }
        }

        Ok(resp_wire)
    }

    async fn query_cn_doh(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let timeout = Duration::from_millis(self.cfg.timeout_ms.max(500));
        let mut last_err = None;
        for url in &self.cfg.cn_doh_urls {
            match self.doh.query(url, query_wire, timeout).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    debug!(url, error = %err, "CN DoH upstream failed");
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no CN DoH upstreams configured")))
    }

    async fn query_proxy_dns(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let timeout = Duration::from_millis(self.cfg.timeout_ms.max(500));
        let transport = self
            .transport
            .read()
            .map(|g| Arc::clone(&g))
            .map_err(|_| anyhow::anyhow!("transport lock poisoned"))?;
        let payload = Bytes::copy_from_slice(query_wire);
        let mut last_err = None;

        for server_str in &self.cfg.proxy_dns_servers {
            let sa: SocketAddr = match server_str.parse() {
                Ok(a) => a,
                Err(_) => continue,
            };
            let Ok(target) = TargetAddr::from_socket_addr(sa) else {
                continue;
            };
            match transport
                .query_udp_once(target, payload.clone(), timeout)
                .await
            {
                Ok(resp) => return Ok(resp.to_vec()),
                Err(err) => {
                    debug!(server = %server_str, error = %err, "Proxy DNS upstream failed");
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no proxy DNS servers configured")))
    }
}

/// Local UDP + TCP DNS server backed by `DnsEngine`.
pub struct DnsServer {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    local_addr: SocketAddr,
    engine: Arc<DnsEngine>,
}

impl DnsServer {
    pub async fn bind(listen_addr: &str, engine: Arc<DnsEngine>) -> Result<Self> {
        let udp = Arc::new(
            UdpSocket::bind(listen_addr)
                .await
                .with_context(|| format!("failed to bind DNS UDP listener on {listen_addr}"))?,
        );
        let local_addr = udp.local_addr()?;
        let tcp = TcpListener::bind(local_addr)
            .await
            .with_context(|| format!("failed to bind DNS TCP listener on {local_addr}"))?;
        Ok(Self {
            udp,
            tcp,
            local_addr,
            engine,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) {
        info!(addr = %self.local_addr, "anti-pollution dual-upstream DNS (UDP + TCP) listener started");

        let udp = self.udp;
        let udp_engine = self.engine.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match udp.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let query = buf[..n].to_vec();
                        let sock = udp.clone();
                        let eng = udp_engine.clone();
                        tokio::spawn(async move {
                            match eng.resolve_wire(&query).await {
                                Ok(resp) => {
                                    let _ = sock.send_to(&resp, src).await;
                                }
                                Err(err) => {
                                    debug!(%src, error = %err, "UDP DNS resolution failed");
                                }
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "DNS UDP recv_from error");
                    }
                }
            }
        });

        let tcp = self.tcp;
        let tcp_engine = self.engine;
        let tcp_task = tokio::spawn(async move {
            loop {
                match tcp.accept().await {
                    Ok((mut stream, src)) => {
                        let eng = tcp_engine.clone();
                        tokio::spawn(async move {
                            loop {
                                let mut len_buf = [0u8; 2];
                                if stream.read_exact(&mut len_buf).await.is_err() {
                                    break;
                                }
                                let len = u16::from_be_bytes(len_buf) as usize;
                                if len == 0 || len > 65535 {
                                    break;
                                }
                                let mut query = vec![0u8; len];
                                if stream.read_exact(&mut query).await.is_err() {
                                    break;
                                }
                                match eng.resolve_wire(&query).await {
                                    Ok(resp) => {
                                        if resp.len() > u16::MAX as usize {
                                            break;
                                        }
                                        let resp_len = (resp.len() as u16).to_be_bytes();
                                        if stream.write_all(&resp_len).await.is_err()
                                            || stream.write_all(&resp).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        debug!(%src, error = %err, "TCP DNS resolution failed");
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "DNS TCP accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });

        let _ = tokio::join!(udp_task, tcp_task);
    }
}

fn patch_dns_txid(wire: &mut [u8], txid: u16) {
    if wire.len() >= 2 {
        let b = txid.to_be_bytes();
        wire[0] = b[0];
        wire[1] = b[1];
    }
}

fn build_simple_response(req: &Message, rcode: ResponseCode) -> Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(rcode);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    resp.to_vec().map_err(|e| anyhow::anyhow!("DNS encode error: {e}"))
}

fn extract_answer_ips(wire: &[u8]) -> Vec<IpAddr> {
    let Ok(msg) = Message::from_vec(wire) else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for ans in msg.answers() {
        match ans.data() {
            RData::A(a) => ips.push(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => ips.push(IpAddr::V6(aaaa.0)),
            _ => {}
        }
    }
    ips
}

/// Helper to build a minimal DNS query wire packet (useful for tests).
pub fn build_query_wire(id: u16, domain: &str, qtype: RecordType) -> Result<Vec<u8>> {
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    let mut msg = Message::new();
    msg.set_id(id);
    msg.set_message_type(MessageType::Query);
    msg.set_recursion_desired(true);
    let name = Name::from_str(domain).map_err(|e| anyhow::anyhow!("invalid DNS name: {e}"))?;
    msg.add_query(Query::query(name, qtype));
    let wire = msg
        .to_vec()
        .map_err(|e| anyhow::anyhow!("failed to encode DNS query: {e}"))?;
    if wire.is_empty() {
        bail!("empty DNS query");
    }
    Ok(wire)
}
