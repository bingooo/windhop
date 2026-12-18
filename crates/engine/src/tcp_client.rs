//! TLS 1.3 over TCP 1:1 fallback client with activity-aware Idle Pre-warm Pool (SPEC §5).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use rustls::pki_types::ServerName;
use windhop_proto::{
    ALPN_H2, ALPN_HTTP11, Command, EXPORTER_CONTEXT, EXPORTER_LABEL, PskKey, SESSION_SEED_LEN,
    TargetAddr, TcpClientHeader, UdpFrame,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{debug, trace};

use crate::config::EngineConfig;
use crate::direct_bind;
use crate::tls::build_rustls_client_config;

const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause background pre-warming if no TCP proxy activity occurred within this window,
/// avoiding periodic silent TLS connections when the client is idle overnight.
const POOL_ACTIVITY_WINDOW_SECS: u64 = 120;

struct PrewarmedConn {
    tls: TlsStream<TcpStream>,
    session_seed: [u8; SESSION_SEED_LEN],
    created_at: Instant,
}

/// 1:1 TLS 1.3 TCP transport backed by an activity-aware idle pre-warm pool.
pub struct TcpFallbackTransport {
    cfg: Arc<EngineConfig>,
    psk_key: PskKey,
    connector: TlsConnector,
    server_name: ServerName<'static>,
    pool: Arc<Mutex<VecDeque<PrewarmedConn>>>,
    refill_notify: Arc<Notify>,
    pool_ttl: Duration,
    target_pool_size: usize,
    epoch: Instant,
    last_active_secs: AtomicU64,
}

impl TcpFallbackTransport {
    pub fn new(cfg: Arc<EngineConfig>) -> Result<Arc<Self>> {
        let psk_key = PskKey::from_str_psk(&cfg.psk);
        let tls_cfg = build_rustls_client_config(
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
            cfg.ca_cert.as_deref(),
            cfg.insecure_skip_verify,
        )?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = cfg.effective_sni();
        let server_name = ServerName::try_from(sni.clone())
            .map_err(|_| anyhow!("invalid TLS SNI server name: {sni}"))?;

        let target_pool_size = cfg.tcp_pool_size.min(8);
        let pool_ttl = Duration::from_secs(cfg.tcp_pool_ttl_secs.max(5));

        Ok(Arc::new(Self {
            cfg,
            psk_key,
            connector,
            server_name,
            pool: Arc::new(Mutex::new(VecDeque::with_capacity(target_pool_size))),
            refill_notify: Arc::new(Notify::new()),
            pool_ttl,
            target_pool_size,
            epoch: Instant::now(),
            last_active_secs: AtomicU64::new(0),
        }))
    }

    fn touch_activity(&self) {
        self.last_active_secs
            .store(self.epoch.elapsed().as_secs(), Ordering::Relaxed);
    }

    /// Discards any pre-warmed idle TCP TLS connections (e.g., after an OS network switch).
    pub async fn clear_pool(&self) {
        let mut pool = self.pool.lock().await;
        pool.clear();
    }

    pub fn start_pool_maintainer(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        this.touch_activity();
        tokio::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(10));
            loop {
                let need = {
                    let mut pool = this.pool.lock().await;
                    let now = Instant::now();
                    while let Some(front) = pool.front() {
                        if now.duration_since(front.created_at) >= this.pool_ttl {
                            pool.pop_front();
                            trace!("evicted expired pre-warmed TCP TLS connection");
                        } else {
                            break;
                        }
                    }
                    let elapsed = this.epoch.elapsed().as_secs();
                    let last = this.last_active_secs.load(Ordering::Relaxed);
                    if elapsed.saturating_sub(last) <= POOL_ACTIVITY_WINDOW_SECS {
                        this.target_pool_size.saturating_sub(pool.len())
                    } else {
                        0
                    }
                };

                for _ in 0..need {
                    match this.dial_fresh().await {
                        Ok(conn) => {
                            let mut pool = this.pool.lock().await;
                            if pool.len() < this.target_pool_size {
                                pool.push_back(conn);
                                trace!(pool_len = pool.len(), "pre-warmed TCP TLS 1.3 connection");
                            }
                        }
                        Err(err) => {
                            debug!(error = %err, "TCP pre-warm dial failed");
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            break;
                        }
                    }
                }

                tokio::select! {
                    _ = this.refill_notify.notified() => {}
                    _ = sweep.tick() => {}
                }
            }
        })
    }

    async fn dial_fresh(&self) -> Result<PrewarmedConn> {
        let addr = self.cfg.effective_tcp_server();
        let mut resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host(addr)
            .await
            .with_context(|| format!("failed to resolve TCP server {addr}"))?
            .collect();
        if resolved.is_empty() {
            anyhow::bail!("no addresses resolved for TCP server {addr}");
        }
        // Prefer IPv4 first so broken-IPv6 mobile networks never stall TCP fallback.
        resolved.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

        let mut last_err = None;
        let mut connected_tcp = None;
        for target_sa in resolved {
            match direct_bind::connect_tcp(target_sa, TCP_DIAL_TIMEOUT).await {
                Ok(stream) => {
                    connected_tcp = Some(stream);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        let tcp = connected_tcp
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow!("TCP connect to {addr} failed")))?;
        let _ = tcp.set_nodelay(true);

        let tls = tokio::time::timeout(
            TCP_DIAL_TIMEOUT,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| anyhow!("TCP TLS 1.3 handshake to {addr} timed out"))?
        .context("TCP TLS 1.3 handshake failed")?;

        let mut session_seed = [0u8; SESSION_SEED_LEN];
        tls.get_ref()
            .1
            .export_keying_material(&mut session_seed, EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
            .map_err(|e| anyhow!("TCP TLS export_keying_material failed: {e}"))?;

        Ok(PrewarmedConn {
            tls,
            session_seed,
            created_at: Instant::now(),
        })
    }

    async fn acquire(&self) -> Result<PrewarmedConn> {
        self.touch_activity();
        let cached = {
            let mut pool = self.pool.lock().await;
            let now = Instant::now();
            loop {
                match pool.pop_front() {
                    Some(c) if now.duration_since(c.created_at) < self.pool_ttl => break Some(c),
                    Some(_) => continue,
                    None => break None,
                }
            }
        };

        self.refill_notify.notify_one();
        if let Some(conn) = cached {
            return Ok(conn);
        }

        self.dial_fresh().await
    }

    pub async fn open_tcp_stream(&self, target: TargetAddr) -> Result<TlsStream<TcpStream>> {
        let mut conn = self.acquire().await?;
        let token = self.psk_key.derive_token(&conn.session_seed);
        let hdr = TcpClientHeader::new(token, Command::TcpConnect, target);
        hdr.write_to(&mut conn.tls)
            .await
            .context("failed to write TCP Windhop client header")?;
        Ok(conn.tls)
    }

    pub async fn open_udp_stream(&self, target_hint: TargetAddr) -> Result<TlsStream<TcpStream>> {
        let mut conn = self.acquire().await?;
        let token = self.psk_key.derive_token(&conn.session_seed);
        let hdr = TcpClientHeader::new(token, Command::UdpStream, target_hint);
        hdr.write_to(&mut conn.tls)
            .await
            .context("failed to write TCP Windhop UDP header")?;
        Ok(conn.tls)
    }

    /// Performs a single UDP request/response over TCP TLS 1.3 `Cmd = 0x02` (for Proxy DNS in TCP mode).
    pub async fn query_udp_once(
        &self,
        target: TargetAddr,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes> {
        let mut tls = self.open_udp_stream(target.clone()).await?;
        let frame = UdpFrame::new(target, payload);
        tokio::time::timeout(timeout, async {
            frame.write_to(&mut tls).await?;
            let resp = UdpFrame::read_from(&mut tls).await?;
            Ok::<Bytes, anyhow::Error>(resp.payload)
        })
        .await
        .map_err(|_| anyhow!("TCP UDP query timed out"))?
    }
}
