//! Unified routed TCP outbound dispatcher (Direct / Proxy / Reject) with traffic sniffing
//! and lock-free byte accounting.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Result, anyhow};
use windhop_proto::TargetAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, trace, warn};

use crate::direct_bind;
use crate::dns::cache::IpDomainMap;
use crate::quic_client::consume_quic_server_header;
use crate::router::{RouteAction, Router};
use crate::sniffer::sniff_stream;
use crate::stats::StatsRegistry;
use crate::transport::{ProxyTcpStream, WindhopTransport};

const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const COPY_BUF_SIZE: usize = 16 * 1024;

/// Shared outbound dispatcher used by SOCKS5, HTTP proxy, and future TUN/FFI inbounds.
pub struct OutboundManager {
    pub router: Arc<Router>,
    pub transport: Arc<RwLock<Arc<WindhopTransport>>>,
    pub ip_domain_map: Arc<IpDomainMap>,
    pub stats: Arc<StatsRegistry>,
}

impl OutboundManager {
    pub fn current_transport(&self) -> Result<Arc<WindhopTransport>> {
        self.transport
            .read()
            .map(|g| Arc::clone(&g))
            .map_err(|_| anyhow!("transport lock poisoned"))
    }

    /// Routes and relays a client TCP stream to `target`.
    ///
    /// Automatically performs lightweight TLS SNI / HTTP Host sniffing when `target` is a pure IP
    /// and sniffing is enabled, consults the DNS reverse-learning table, applies the `Router`
    /// priority pipeline, and relays over either Direct TCP or Windhop Proxy (QUIC/TCP).
    pub async fn relay_tcp<S>(
        &self,
        client: S,
        target: TargetAddr,
        inbound: &'static str,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _guard = self.stats.track_conn();

        let target_ip = target.as_socket_addr().map(|sa| sa.ip());
        // Fast-path Tailscale IPs without waiting on the 120ms TLS/HTTP sniffer (prevents stalls
        // on server-speaks-first protocols such as SSH, SMB, or databases over Tailscale).
        if let Some(ip) = target_ip {
            if self.router.is_tailscale_ip(ip) {
                self.stats.record_route(
                    inbound,
                    &target.to_string(),
                    None,
                    RouteAction::Tailscale,
                    "tailscale-cidr",
                );
                return self
                    .dispatch_tcp(client, target, None, RouteAction::Tailscale)
                    .await;
            }
        }
        let dns_learned = target_ip.and_then(|ip| self.ip_domain_map.lookup(ip));

        // Sniff pure-IP streams if sniffing is enabled and we don't already have an explicit domain.
        if target_ip.is_some() && self.router.sniffing_enabled() {
            let (prefixed, sniff) = sniff_stream(client).await;
            let (action, rule) =
                self.router
                    .decide(&target, sniff.domain.as_deref(), dns_learned.as_deref());
            self.stats.record_route(
                inbound,
                &target.to_string(),
                sniff.domain.as_deref(),
                action,
                rule,
            );
            trace!(
                inbound,
                %target,
                sniffed = ?sniff.domain,
                ?action,
                rule,
                "routed sniffed TCP connection"
            );
            let effective_domain = sniff.domain.as_deref().or(dns_learned.as_deref());
            // Destination override: when proxying a pure-IP connection (e.g. Android TUN/VPN)
            // whose TLS SNI / HTTP Host was sniffed, forward the domain name to the remote server
            // instead of the client-resolved IP. This neuters GFW-poisoned cached DNS IPs
            // (such as `face:b00c` / `69.171.x.x`) transparently!
            let effective_target = if action == RouteAction::Proxy
                && !target_ip.map(|ip| ip.is_loopback()).unwrap_or(false)
            {
                sniff
                    .domain
                    .as_deref()
                    .and_then(|dom| TargetAddr::domain(dom.to_owned(), target.port()).ok())
                    .unwrap_or(target)
            } else {
                target
            };

            self.dispatch_tcp(prefixed, effective_target, effective_domain, action)
                .await
        } else {
            let (action, rule) = self.router.decide(&target, None, dns_learned.as_deref());
            self.stats
                .record_route(inbound, &target.to_string(), None, action, rule);
            trace!(inbound, %target, ?action, rule, "routed TCP connection");
            self.dispatch_tcp(client, target, dns_learned.as_deref(), action)
                .await
        }
    }

    async fn dispatch_tcp<S>(
        &self,
        mut client: S,
        target: TargetAddr,
        fallback_domain: Option<&str>,
        action: RouteAction,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match action {
            RouteAction::Reject => {
                let _ = client.shutdown().await;
                Ok(())
            }
            RouteAction::Direct => {
                let mut remote = match dial_direct_tcp(&target).await {
                    Ok(s) => s,
                    Err(first_err) => {
                        // On Wi-Fi networks with broken/missing IPv6 default routes, an app may
                        // connect to an IPv6 literal for a domestic domain. Fall back to dialing
                        // the sniffed/learned domain over IPv4 transparently!
                        if matches!(target, TargetAddr::Ipv6(_, _)) {
                            if let Some(dom) = fallback_domain {
                                debug!(%target, domain = dom, error = %first_err, "direct IPv6 failed; retrying domain over IPv4");
                                dial_direct_ipv4_domain(dom, target.port()).await?
                            } else {
                                return Err(first_err);
                            }
                        } else {
                            return Err(first_err);
                        }
                    }
                };
                let (mut c_r, mut c_w) = tokio::io::split(client);
                let (mut r_r, mut r_w) = remote.split();
                let stats_up = self.stats.clone();
                let stats_dn = self.stats.clone();

                let c2r = async {
                    let res = copy_counted(&mut c_r, &mut r_w, &stats_up, true).await;
                    let _ = r_w.shutdown().await;
                    res
                };
                let r2c = async {
                    let res = copy_counted(&mut r_r, &mut c_w, &stats_dn, false).await;
                    let _ = c_w.shutdown().await;
                    res
                };
                let _ = join_with_half_close_timeout(c2r, r2c).await;
                Ok(())
            }
            RouteAction::Tailscale => {
                let socks_addr = self
                    .router
                    .tailscale_socks5()
                    .ok_or_else(|| anyhow!("Tailscale SOCKS5 endpoint is not configured"))?;
                let socks_token = self.router.tailscale_token();
                let mut remote =
                    dial_socks5_tcp(&socks_addr, socks_token.as_deref(), &target).await?;
                let (mut c_r, mut c_w) = tokio::io::split(client);
                let (mut r_r, mut r_w) = remote.split();
                let stats_up = self.stats.clone();
                let stats_dn = self.stats.clone();

                let c2r = async {
                    let res = copy_counted(&mut c_r, &mut r_w, &stats_up, true).await;
                    let _ = r_w.shutdown().await;
                    res
                };
                let r2c = async {
                    let res = copy_counted(&mut r_r, &mut c_w, &stats_dn, false).await;
                    let _ = c_w.shutdown().await;
                    res
                };
                let _ = join_with_half_close_timeout(c2r, r2c).await;
                Ok(())
            }
            RouteAction::Proxy => {
                let transport = self.current_transport()?;
                let proxy_stream = transport.open_tcp_stream(target.clone()).await?;
                match proxy_stream {
                    ProxyTcpStream::Quic(quic_stream) => {
                        let (mut q_send, mut q_recv) = quic_stream.split();
                        let (mut c_r, mut c_w) = tokio::io::split(client);
                        let stats_up = self.stats.clone();
                        let stats_dn = self.stats.clone();

                        let c2s = async {
                            let res = copy_counted(&mut c_r, &mut q_send, &stats_up, true).await;
                            let _ = q_send.finish();
                            res
                        };

                        let s2c = async {
                            if let Err(err) = consume_quic_server_header(&mut q_recv).await {
                                debug!(%target, error = %err, "QUIC stream rejected/failed by server");
                                let _ = c_w.shutdown().await;
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    err.to_string(),
                                ));
                            }
                            let res = copy_counted(&mut q_recv, &mut c_w, &stats_dn, false).await;
                            let _ = c_w.shutdown().await;
                            res
                        };

                        let (c2s_res, s2c_res) = join_with_half_close_timeout(c2s, s2c).await;
                        if let Some(Err(err)) = s2c_res {
                            match err.kind() {
                                io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::NotConnected => {
                                    debug!(%target, error = %err, "local client closed stream early");
                                }
                                _ => {
                                    warn!(%target, error = %err, "QUIC stream download copy ended with error");
                                }
                            }
                        }
                        if let Some(Err(err)) = c2s_res {
                            debug!(%target, error = %err, "QUIC stream upload copy ended with error");
                        }
                    }
                    ProxyTcpStream::Tcp(tls_stream) => {
                        let (mut c_r, mut c_w) = tokio::io::split(client);
                        let (mut t_r, mut t_w) = tokio::io::split(tls_stream);
                        let stats_up = self.stats.clone();
                        let stats_dn = self.stats.clone();

                        let c2s = async {
                            let res = copy_counted(&mut c_r, &mut t_w, &stats_up, true).await;
                            let _ = t_w.shutdown().await;
                            res
                        };
                        let s2c = async {
                            let res = copy_counted(&mut t_r, &mut c_w, &stats_dn, false).await;
                            let _ = c_w.shutdown().await;
                            res
                        };
                        let _ = join_with_half_close_timeout(c2s, s2c).await;
                    }
                }
                Ok(())
            }
        }
    }
}

async fn dial_socks5_tcp(
    socks_addr: &str,
    auth_token: Option<&str>,
    target: &TargetAddr,
) -> Result<TcpStream> {
    let sa: SocketAddr = socks_addr
        .parse()
        .map_err(|e| anyhow!("invalid Tailscale SOCKS5 address '{socks_addr}': {e}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(sa))
        .await
        .map_err(|_| anyhow!("connect to local Tailscale SOCKS5 {sa} timed out"))??;
    let _ = stream.set_nodelay(true);

    if let Some(token) = auth_token.filter(|t| !t.is_empty()) {
        // RFC 1928 greeting offering Username/Password auth (METHOD=0x02)
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut greet_resp = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut greet_resp))
            .await
            .map_err(|_| anyhow!("Tailscale SOCKS5 greeting timed out"))??;
        if greet_resp != [0x05, 0x02] {
            anyhow::bail!("Tailscale SOCKS5 auth method rejected: {greet_resp:?}");
        }

        // RFC 1929 subnegotiation: VER=1, ULEN, UNAME("windhop"), PLEN, PASSWD(token)
        const USER: &[u8] = b"windhop";
        let pass = token.as_bytes();
        if pass.len() > 255 {
            anyhow::bail!("Tailscale SOCKS5 token too long");
        }
        let mut auth_req = Vec::with_capacity(3 + USER.len() + pass.len());
        auth_req.push(0x01);
        auth_req.push(USER.len() as u8);
        auth_req.extend_from_slice(USER);
        auth_req.push(pass.len() as u8);
        auth_req.extend_from_slice(pass);
        stream.write_all(&auth_req).await?;

        let mut auth_resp = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut auth_resp))
            .await
            .map_err(|_| anyhow!("Tailscale SOCKS5 auth timed out"))??;
        if auth_resp != [0x01, 0x00] {
            anyhow::bail!("Tailscale SOCKS5 authentication failed: {auth_resp:?}");
        }
    } else {
        // RFC 1928 no-auth greeting: VER=5, NMETHODS=1, METHOD=0x00
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet_resp = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut greet_resp))
            .await
            .map_err(|_| anyhow!("Tailscale SOCKS5 greeting timed out"))??;
        if greet_resp != [0x05, 0x00] {
            anyhow::bail!("Tailscale SOCKS5 greeting rejected: {greet_resp:?}");
        }
    }

    // RFC 1928 CONNECT request
    let mut req = Vec::with_capacity(24);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ipv4(ip, port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ipv6(ip, port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.len() > 255 {
                anyhow::bail!("domain too long for SOCKS5");
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    // Reply: VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR BND.PORT(2)
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow!("Tailscale SOCKS5 dial to {target} timed out"))??;
    if head[0] != 0x05 || head[1] != 0x00 {
        anyhow::bail!("Tailscale SOCKS5 CONNECT to {target} failed (REP=0x{:02x})", head[1]);
    }
    let skip_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        other => anyhow::bail!("unexpected Tailscale SOCKS5 ATYP: 0x{other:02x}"),
    };
    let mut discard = [0u8; 260];
    stream.read_exact(&mut discard[..skip_len]).await?;
    Ok(stream)
}

async fn dial_direct_ipv4_domain(host: &str, port: u16) -> Result<TcpStream> {
    direct_bind::connect_tcp_ipv4_domain(host, port, DIRECT_CONNECT_TIMEOUT).await
}

async fn dial_direct_tcp(target: &TargetAddr) -> Result<TcpStream> {
    match target {
        TargetAddr::Ipv4(ip, port) => {
            direct_bind::connect_tcp(SocketAddr::new(IpAddr::V4(*ip), *port), DIRECT_CONNECT_TIMEOUT)
                .await
        }
        TargetAddr::Ipv6(ip, port) => {
            direct_bind::connect_tcp(SocketAddr::new(IpAddr::V6(*ip), *port), DIRECT_CONNECT_TIMEOUT)
                .await
        }
        TargetAddr::Domain(host, port) => {
            direct_bind::connect_tcp_host(host.as_str(), *port, DIRECT_CONNECT_TIMEOUT).await
        }
    }
}

async fn copy_counted<R, W>(
    reader: &mut R,
    writer: &mut W,
    stats: &StatsRegistry,
    is_upload: bool,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
        if is_upload {
            stats.add_tx(n as u64);
        } else {
            stats.add_rx(n as u64);
        }
    }
    Ok(total)
}

/// Runs two directional relay futures concurrently; once either side finishes (EOF or error),
/// gives the opposite direction at most `HALF_CLOSE_TIMEOUT` to drain before cancelling it.
/// This prevents permanent FD leaks (`CLOSED` + `FIN_WAIT_2`) when a peer silently stops
/// sending a closing FIN.
async fn join_with_half_close_timeout<F1, F2, T1, T2>(
    f1: F1,
    f2: F2,
) -> (Option<T1>, Option<T2>)
where
    F1: std::future::Future<Output = T1>,
    F2: std::future::Future<Output = T2>,
{
    join_with_half_close_timeout_dur(f1, f2, HALF_CLOSE_TIMEOUT).await
}

async fn join_with_half_close_timeout_dur<F1, F2, T1, T2>(
    f1: F1,
    f2: F2,
    timeout: Duration,
) -> (Option<T1>, Option<T2>)
where
    F1: std::future::Future<Output = T1>,
    F2: std::future::Future<Output = T2>,
{
    tokio::pin!(f1);
    tokio::pin!(f2);
    tokio::select! {
        r1 = &mut f1 => {
            let r2 = tokio::time::timeout(timeout, &mut f2).await.ok();
            (Some(r1), r2)
        }
        r2 = &mut f2 => {
            let r1 = tokio::time::timeout(timeout, &mut f1).await.ok();
            (r1, Some(r2))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn half_close_timeout_cancels_stalled_peer() {
        let (r1, r2) = join_with_half_close_timeout_dur(
            async { 42u32 },
            std::future::pending::<u32>(),
            Duration::from_millis(50),
        )
        .await;
        assert_eq!(r1, Some(42));
        assert_eq!(r2, None);
    }

    #[tokio::test]
    async fn half_close_completes_both_when_peer_closes_in_time() {
        let (r1, r2) = join_with_half_close_timeout_dur(
            async { 1u32 },
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                2u32
            },
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(r1, Some(1));
        assert_eq!(r2, Some(2));
    }
}
