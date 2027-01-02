//! QUIC v1 + HTTP/3 server listener with per-connection Brutal/BBR congestion control,
//! TLS Exporter authentication, seamless HTTP/3 fallback, raw TCP streams, and UDP Datagrams.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use http::{Method, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use quinn_proto::congestion::BbrConfig;
use rustls::server::ResolvesServerCert;
use windhop_proto::{
    ALPN_H3, AdaptiveConfig, AuthVerifier, BrutalConfig, BrutalHandle, Command, EXPORTER_CONTEXT,
    EXPORTER_LABEL, HEADER_AUTH, HEADER_PAD, HEADER_RX, HEADER_TX, QUIC_STREAM_MAGIC,
    QuicClientStreamHeader, QuicServerStreamHeader, SESSION_SEED_LEN, StreamStatus,
    configure_transport_for_high_loss, random_ascii_pad,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use crate::cert::build_rustls_server_config;
use crate::config::{CongestionMode, ServerConfig};
use crate::configure_outbound_tcp;
use crate::fallback::serve_http3_fallback;
use crate::quic_demux::{DemuxConnection, H3BidiItem};
use crate::ssrf::{SsrfError, SsrfPolicy};
use crate::udp_relay::{handle_udp_stream, run_quic_datagram_relay};

const TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound QUIC server endpoint ready to serve connections.
pub struct QuicServer {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    quic_crypto: Arc<QuicServerConfig>,
    cfg: Arc<ServerConfig>,
    verifier: Arc<AuthVerifier>,
    ssrf: SsrfPolicy,
}

impl QuicServer {
    pub fn bind(
        listen_addr: SocketAddr,
        cert_resolver: Arc<dyn ResolvesServerCert>,
        cfg: Arc<ServerConfig>,
        verifier: Arc<AuthVerifier>,
        ssrf: SsrfPolicy,
    ) -> Result<Self> {
        let tls_cfg = build_rustls_server_config(cert_resolver, vec![ALPN_H3.to_vec()])?;
        let quic_crypto = Arc::new(
            QuicServerConfig::try_from(tls_cfg)
                .context("failed to convert rustls ServerConfig into QuicServerConfig")?,
        );

        let base_server_cfg = build_quinn_server_config(quic_crypto.clone(), &cfg).0;
        let endpoint = quinn::Endpoint::server(base_server_cfg, listen_addr)
            .with_context(|| format!("failed to bind QUIC UDP socket on {listen_addr}"))?;
        let local_addr = endpoint.local_addr()?;

        Ok(Self {
            endpoint,
            local_addr,
            quic_crypto,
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
            congestion = ?self.cfg.congestion,
            max_tx_bps = self.cfg.max_tx_bytes_per_sec(),
            "QUIC v1 + HTTP/3 listener started"
        );

        while let Some(incoming) = self.endpoint.accept().await {
            let (conn_server_cfg, brutal_handle) =
                build_quinn_server_config(self.quic_crypto.clone(), &self.cfg);
            let cfg = self.cfg.clone();
            let verifier = self.verifier.clone();
            let ssrf = self.ssrf;

            tokio::spawn(async move {
                let connecting = match incoming.accept_with(Arc::new(conn_server_cfg)) {
                    Ok(c) => c,
                    Err(err) => {
                        debug!(error = %err, "failed to accept incoming QUIC connection");
                        return;
                    }
                };
                let conn = match connecting.await {
                    Ok(c) => c,
                    Err(err) => {
                        debug!(error = %err, "QUIC handshake failed");
                        return;
                    }
                };
                handle_quic_connection(conn, brutal_handle, cfg, verifier, ssrf).await;
            });
        }
    }
}

fn build_quinn_server_config(
    quic_crypto: Arc<QuicServerConfig>,
    cfg: &ServerConfig,
) -> (quinn::ServerConfig, Option<BrutalHandle>) {
    let mut transport = quinn::TransportConfig::default();
    configure_transport_for_high_loss(
        &mut transport,
        Duration::from_secs(cfg.idle_timeout_secs),
        None,
        cfg.max_concurrent_streams,
    );

    let brutal_handle = match cfg.congestion {
        CongestionMode::Auto => {
            let (adaptive_cfg, handle) = AdaptiveConfig::new(cfg.max_tx_bytes_per_sec());
            handle.set_on_switch(|ev| {
                info!(
                    from = ev.from.as_str(),
                    to = ev.to.as_str(),
                    reason = ev.reason.as_str(),
                    loss_pct = format_args!("{:.2}%", ev.loss_rate * 100.0),
                    rtt_ms = ev.rtt_ms,
                    min_rtt_ms = ev.min_rtt_ms,
                    samples = ev.samples,
                    "server QUIC Auto CC switched"
                );
            });
            transport.congestion_controller_factory(Arc::new(adaptive_cfg));
            Some(handle)
        }
        CongestionMode::Brutal => {
            let (brutal_cfg, handle) = BrutalConfig::new(cfg.max_tx_bytes_per_sec());
            transport.congestion_controller_factory(Arc::new(brutal_cfg));
            Some(handle)
        }
        CongestionMode::Bbr => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
            None
        }
    };

    let mut server_cfg = quinn::ServerConfig::with_crypto(quic_crypto);
    server_cfg.transport_config(Arc::new(transport));
    server_cfg.migration(true);
    (server_cfg, brutal_handle)
}

async fn handle_quic_connection(
    conn: quinn::Connection,
    brutal_handle: Option<BrutalHandle>,
    cfg: Arc<ServerConfig>,
    verifier: Arc<AuthVerifier>,
    ssrf: SsrfPolicy,
) {
    let peer = conn.remote_address();
    let mut session_seed = [0u8; SESSION_SEED_LEN];
    if let Err(err) =
        conn.export_keying_material(&mut session_seed, EXPORTER_LABEL, EXPORTER_CONTEXT)
    {
        debug!(%peer, error = ?err, "failed to export QUIC TLS keying material");
        return;
    }

    let authenticated = Arc::new(AtomicBool::new(false));
    let datagram_started = Arc::new(AtomicBool::new(false));
    let (h3_bidi_tx, h3_bidi_rx) = mpsc::channel::<H3BidiItem>(64);

    // Bidirectional stream demultiplexer:
    // - Before auth: every stream goes straight to HTTP/3 (unauthenticated clients cannot open proxy streams).
    // - After auth: peek 1 byte in a spawned task; 0x57 ('W') enters zero-copy Windhop proxy handler,
    //   everything else is seamlessly passed to HTTP/3 with the peeked byte prepended.
    let demux_conn = conn.clone();
    let demux_auth = authenticated.clone();
    let udp_idle = Duration::from_secs(cfg.idle_timeout_secs.min(180));
    let demux_task = tokio::spawn(async move {
        loop {
            match demux_conn.accept_bi().await {
                Ok((send, mut recv)) => {
                    if !demux_auth.load(Ordering::Acquire) {
                        if h3_bidi_tx.send(Ok((send, recv, None))).await.is_err() {
                            break;
                        }
                        continue;
                    }

                    let tx = h3_bidi_tx.clone();
                    tokio::spawn(async move {
                        let mut magic = [0u8; 1];
                        match recv.read_exact(&mut magic).await {
                            Ok(()) => {
                                if magic[0] == QUIC_STREAM_MAGIC {
                                    handle_quic_proxy_stream(send, recv, ssrf, udp_idle).await;
                                } else {
                                    let _ = tx.send(Ok((send, recv, Some(magic[0])))).await;
                                }
                            }
                            Err(err) => {
                                trace!(error = %err, "authenticated QUIC stream closed before magic byte");
                            }
                        }
                    });
                }
                Err(err) => {
                    let _ = h3_bidi_tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });

    let h3_conn_wrapper = DemuxConnection::new(conn.clone(), h3_bidi_rx);
    let mut h3_server = match h3::server::Connection::new(h3_conn_wrapper).await {
        Ok(s) => s,
        Err(err) => {
            debug!(%peer, error = %err, "HTTP/3 connection setup ended");
            demux_task.abort();
            return;
        }
    };

    let mut dgram_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        match h3_server.accept().await {
            Ok(Some(resolver)) => {
                let (req, mut stream) = match resolver.resolve_request().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(%peer, error = %err, "failed to resolve HTTP/3 request");
                        continue;
                    }
                };

                let is_auth_request =
                    req.method() == Method::POST && req.uri().path() == cfg.auth_path;
                let auth_ok = if is_auth_request {
                    req.headers()
                        .get(HEADER_AUTH)
                        .and_then(|v| v.to_str().ok())
                        .map(|val| verifier.verify_base64url(&session_seed, val))
                        .unwrap_or(false)
                } else {
                    false
                };

                if auth_ok {
                    // Negotiate Server → Client send bandwidth: min(client X-Windhop-Rx, server max_tx_bps)
                    let server_max_tx = cfg.max_tx_bytes_per_sec();
                    let client_rx = req
                        .headers()
                        .get(HEADER_RX)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(server_max_tx);
                    let negotiated_tx = client_rx.min(server_max_tx).max(12_500);

                    if let Some(ref handle) = brutal_handle {
                        handle.set_target_bytes_per_sec(negotiated_tx);
                    }

                    authenticated.store(true, Ordering::Release);

                    // Spawn RFC 9221 Datagram relay once upon authentication.
                    if !datagram_started.swap(true, Ordering::AcqRel) {
                        let d_conn = conn.clone();
                        let max_udp = cfg.max_udp_sessions;
                        let idle = Duration::from_secs(cfg.idle_timeout_secs.min(180));
                        dgram_task = Some(tokio::spawn(async move {
                            run_quic_datagram_relay(d_conn, ssrf, max_udp, idle).await;
                        }));
                    }

                    info!(
                        %peer,
                        negotiated_tx_bps = negotiated_tx,
                        allowed_up_bps = cfg.max_rx_bytes_per_sec(),
                        "QUIC client authenticated"
                    );

                    let pad = random_ascii_pad(32, 256);
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/octet-stream")
                        .header(HEADER_TX, cfg.max_rx_bytes_per_sec().to_string())
                        .header(HEADER_PAD, pad)
                        .body(())
                        .expect("valid auth response");

                    if let Err(err) = stream.send_response(resp).await {
                        debug!(%peer, error = %err, "failed to send auth 200 response");
                    } else {
                        let _ = stream.finish().await;
                    }
                } else {
                    // Unauthenticated probe or regular HTTP/3 traffic -> seamless Fallback!
                    let fallback_addr = cfg.fallback_addr.clone();
                    let fallback_timeout = Duration::from_secs(cfg.fallback_timeout_secs);
                    tokio::spawn(async move {
                        serve_http3_fallback(
                            req,
                            stream,
                            fallback_addr.as_deref(),
                            fallback_timeout,
                        )
                        .await;
                    });
                }
            }
            Ok(None) => break,
            Err(err) => {
                debug!(%peer, error = %err, "HTTP/3 connection closed");
                break;
            }
        }
    }

    demux_task.abort();
    if let Some(t) = dgram_task {
        t.abort();
    }
}

async fn handle_quic_proxy_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ssrf: SsrfPolicy,
    idle_timeout: Duration,
) {
    let hdr = match QuicClientStreamHeader::read_after_magic(&mut recv).await {
        Ok(h) => h,
        Err(err) => {
            debug!(error = %err, "invalid QUIC proxy stream header");
            let _ = QuicServerStreamHeader::with_status(StreamStatus::Failed)
                .write_to(&mut send)
                .await;
            let _ = send.finish();
            let _ = recv.stop(0u32.into());
            return;
        }
    };

    match hdr.cmd {
        Command::TcpConnect => {
            let dest = match ssrf.resolve_and_pin(&hdr.target).await {
                Ok(sa) => sa,
                Err(SsrfError::Blocked(ip)) => {
                    warn!(target = %hdr.target, %ip, "blocked QUIC TCP target via SSRF policy");
                    let _ = QuicServerStreamHeader::with_status(StreamStatus::Rejected)
                        .write_to(&mut send)
                        .await;
                    let _ = send.finish();
                    let _ = recv.stop(0u32.into());
                    return;
                }
                Err(err) => {
                    debug!(target = %hdr.target, error = %err, "DNS resolution failed for QUIC TCP target");
                    let _ = QuicServerStreamHeader::with_status(StreamStatus::Failed)
                        .write_to(&mut send)
                        .await;
                    let _ = send.finish();
                    let _ = recv.stop(0u32.into());
                    return;
                }
            };

            let target_tcp =
                match tokio::time::timeout(TARGET_CONNECT_TIMEOUT, TcpStream::connect(dest)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        debug!(%dest, error = %err, "outbound TCP connect failed");
                        let _ = QuicServerStreamHeader::with_status(StreamStatus::Failed)
                            .write_to(&mut send)
                            .await;
                        let _ = send.finish();
                        let _ = recv.stop(0u32.into());
                        return;
                    }
                    Err(_) => {
                        debug!(%dest, "outbound TCP connect timed out");
                        let _ = QuicServerStreamHeader::with_status(StreamStatus::Failed)
                            .write_to(&mut send)
                            .await;
                        let _ = send.finish();
                        let _ = recv.stop(0u32.into());
                        return;
                    }
                };
            configure_outbound_tcp(&target_tcp);

            if QuicServerStreamHeader::ok().write_to(&mut send).await.is_err() {
                return;
            }

            let (mut target_read, mut target_write) = target_tcp.into_split();

            let c2t = async {
                let res = tokio::io::copy(&mut recv, &mut target_write).await;
                let _ = target_write.shutdown().await;
                res
            };
            let t2c = async {
                let res = tokio::io::copy(&mut target_read, &mut send).await;
                let _ = send.finish();
                res
            };

            let _ = crate::join_with_half_close_timeout(c2t, t2c).await;
        }
        Command::UdpStream => {
            if QuicServerStreamHeader::ok().write_to(&mut send).await.is_err() {
                return;
            }
            handle_udp_stream(recv, send, ssrf, idle_timeout).await;
        }
    }
}
