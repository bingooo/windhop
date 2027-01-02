//! TLS 1.3 over TCP 1:1 fallback server listener (SPEC §5).
//!
//! No application-layer multiplexing on TCP: each connection is 1:1.
//! After TLS 1.3 handshake, reads up to 32 bytes within 5 seconds:
//! - Valid TLS Exporter `AuthToken` -> zero-copy direct forwarding (no extra response header)
//! - Mismatch / short read / timeout -> seamless prefix replay & transparent proxy to Fallback Web backend.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rustls::server::ResolvesServerCert;
use windhop_proto::{
    ALPN_H2, ALPN_HTTP11, AUTH_TOKEN_LEN, AuthToken, AuthVerifier, Command, EXPORTER_CONTEXT,
    EXPORTER_LABEL, SESSION_SEED_LEN, TcpClientHeader,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::cert::build_rustls_server_config;
use crate::config::ServerConfig;
use crate::configure_outbound_tcp;
use crate::fallback::serve_tcp_fallback;
use crate::ssrf::SsrfPolicy;
use crate::udp_relay::handle_udp_stream;

const PREFIX_READ_TIMEOUT: Duration = Duration::from_secs(5);
const TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound TCP TLS 1.3 fallback server listener.
pub struct TcpFallbackServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    acceptor: TlsAcceptor,
    cfg: Arc<ServerConfig>,
    verifier: Arc<AuthVerifier>,
    ssrf: SsrfPolicy,
}

impl TcpFallbackServer {
    pub async fn bind(
        listen_addr: SocketAddr,
        cert_resolver: Arc<dyn ResolvesServerCert>,
        cfg: Arc<ServerConfig>,
        verifier: Arc<AuthVerifier>,
        ssrf: SsrfPolicy,
    ) -> Result<Self> {
        let alpn_protocols = if cfg.fallback_h2c && cfg.fallback_addr.is_some() {
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
        } else {
            vec![ALPN_HTTP11.to_vec()]
        };
        let tls_cfg = build_rustls_server_config(cert_resolver, alpn_protocols)?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind TCP TLS fallback socket on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;

        Ok(Self {
            listener,
            local_addr,
            acceptor,
            cfg,
            verifier,
            ssrf,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) {
        info!(
            addr = %self.local_addr,
            "TCP TLS 1.3 fallback listener started"
        );

        loop {
            match self.listener.accept().await {
                Ok((tcp, peer)) => {
                    let _ = tcp.set_nodelay(true);
                    let acceptor = self.acceptor.clone();
                    let cfg = self.cfg.clone();
                    let verifier = self.verifier.clone();
                    let ssrf = self.ssrf;
                    tokio::spawn(async move {
                        handle_tcp_connection(tcp, peer, acceptor, cfg, verifier, ssrf).await;
                    });
                }
                Err(err) => {
                    warn!(error = %err, "TCP accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

async fn handle_tcp_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    cfg: Arc<ServerConfig>,
    verifier: Arc<AuthVerifier>,
    ssrf: SsrfPolicy,
) {
    let mut tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            debug!(%peer, error = %err, "TCP TLS 1.3 handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "TCP TLS 1.3 handshake timed out");
            return;
        }
    };

    let mut session_seed = [0u8; SESSION_SEED_LEN];
    if let Err(err) = tls.get_ref().1.export_keying_material(
        &mut session_seed,
        EXPORTER_LABEL,
        Some(EXPORTER_CONTEXT),
    ) {
        debug!(%peer, error = %err, "failed to export TCP TLS keying material");
        return;
    }

    // Read up to 32 bytes into prefix buffer with a 5s deadline (SPEC §5.3).
    // Note: if the peer is a browser sending a short HTTP request (e.g. `GET / HTTP/1.1\r\n\r\n`,
    // 18 bytes), it will wait for a response after sending < 32 bytes; however, we must also
    // check early or on timeout! Even better: an HTTP request starts with ASCII HTTP methods
    // or HTTP/2 preface, never matching our random 32-byte HMAC; if the client stalls with < 32
    // bytes until timeout, we replay everything read so far to Fallback!
    // Wait: to keep standard HTTP/1.1 probes snappy (<5s), if a single read returns <32 bytes
    // and looks like an HTTP/1.1 request ending in `\r\n\r\n`, we immediately know it cannot be
    // a Windhop client (whose first write is >= 32 + 1 + 1 + 7 + 2 + 32 = 75 bytes in one shot)
    // and can immediately fall back without waiting 5 seconds!
    let mut prefix = Vec::with_capacity(AUTH_TOKEN_LEN);
    let mut tmp = [0u8; AUTH_TOKEN_LEN];
    let deadline = tokio::time::Instant::now() + PREFIX_READ_TIMEOUT;

    while prefix.len() < AUTH_TOKEN_LEN {
        let remaining = AUTH_TOKEN_LEN - prefix.len();
        match tokio::time::timeout_at(deadline, tls.read(&mut tmp[..remaining])).await {
            Ok(Ok(0)) => break, // EOF before 32 bytes
            Ok(Ok(n)) => {
                prefix.extend_from_slice(&tmp[..n]);
                // Fast-path for short HTTP/1.1 probes (<32B ending with header terminator)
                if prefix.len() < AUTH_TOKEN_LEN && prefix.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(_)) => return,
            Err(_) => break, // Timeout before 32 bytes -> fallback with whatever was read
        }
    }

    let auth_ok = if prefix.len() == AUTH_TOKEN_LEN {
        let mut candidate = [0u8; AUTH_TOKEN_LEN];
        candidate.copy_from_slice(&prefix);
        verifier.verify_bytes(&session_seed, &candidate)
    } else {
        false
    };

    if !auth_ok {
        debug!(%peer, prefix_len = prefix.len(), "TCP connection not authenticated -> seamless fallback");
        let quic_port = cfg
            .quic_listen
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .map(|sa| sa.port());
        serve_tcp_fallback(
            tls,
            &prefix,
            cfg.fallback_addr.as_deref(),
            quic_port,
            Duration::from_secs(cfg.fallback_timeout_secs),
        )
        .await;
        return;
    }

    let mut token_arr = [0u8; AUTH_TOKEN_LEN];
    token_arr.copy_from_slice(&prefix);
    let hdr = match TcpClientHeader::read_after_auth(&mut tls, AuthToken(token_arr)).await {
        Ok(h) => h,
        Err(err) => {
            debug!(%peer, error = %err, "invalid authenticated TCP header");
            return;
        }
    };

    match hdr.cmd {
        Command::TcpConnect => {
            let dest = match ssrf.resolve_and_pin(&hdr.target).await {
                Ok(sa) => sa,
                Err(err) => {
                    warn!(%peer, target = %hdr.target, error = %err, "TCP target rejected/failed");
                    let _ = tls.shutdown().await;
                    return;
                }
            };

            let mut target_tcp =
                match tokio::time::timeout(TARGET_CONNECT_TIMEOUT, TcpStream::connect(dest)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        debug!(%peer, %dest, error = %err, "TCP outbound dial failed");
                        let _ = tls.shutdown().await;
                        return;
                    }
                    Err(_) => {
                        debug!(%peer, %dest, "TCP outbound dial timed out");
                        let _ = tls.shutdown().await;
                        return;
                    }
                };
            configure_outbound_tcp(&target_tcp);

            // Per SPEC §5.3: TCP fallback sends NO extra response header; enter zero-copy relay immediately.
            let (mut tls_r, mut tls_w) = tokio::io::split(tls);
            let (mut tgt_r, mut tgt_w) = target_tcp.split();
            let c2t = async {
                let res = tokio::io::copy(&mut tls_r, &mut tgt_w).await;
                let _ = tgt_w.shutdown().await;
                res
            };
            let t2c = async {
                let res = tokio::io::copy(&mut tgt_r, &mut tls_w).await;
                let _ = tls_w.shutdown().await;
                res
            };
            let _ = crate::join_with_half_close_timeout(c2t, t2c).await;
        }
        Command::UdpStream => {
            let (read_half, write_half) = tokio::io::split(tls);
            handle_udp_stream(
                read_half,
                write_half,
                ssrf,
                Duration::from_secs(cfg.idle_timeout_secs.min(180)),
            )
            .await;
        }
    }
}
