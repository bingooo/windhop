//! Primary QUIC v1 + HTTP/3 client transport with Brutal/BBR congestion control,
//! TLS Exporter authentication, 0-RTT TCP proxy streams, RFC 9221 UDP Datagrams,
//! and real-time RTT / loss-rate telemetry.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use quinn::crypto::rustls::QuicClientConfig;
use quinn_proto::congestion::BbrConfig;
use windhop_proto::{
    ALPN_H3, AdaptiveConfig, BrutalConfig, BrutalHandle, Command, EXPORTER_CONTEXT, EXPORTER_LABEL,
    HEADER_AUTH, HEADER_PAD, HEADER_RX, HEADER_TX, PskKey, QuicClientStreamHeader, QuicDatagram,
    QuicServerStreamHeader, SESSION_SEED_LEN, StreamStatus, TargetAddr, UdpFrame,
    configure_transport_for_high_loss, random_ascii_pad,
};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use crate::config::{CongestionMode, EngineConfig};
use crate::direct_bind;
use crate::stats::StatsRegistry;
use crate::tls::build_rustls_client_config;

/// Active authenticated QUIC session.
pub struct QuicSession {
    pub conn: quinn::Connection,
    pub brutal_handle: Option<BrutalHandle>,
    udp_routes: Arc<Mutex<HashMap<u32, mpsc::Sender<(TargetAddr, Bytes)>>>>,
    next_udp_session_id: AtomicU32,
    h3_driver: JoinHandle<()>,
    dgram_reader: JoinHandle<()>,
}

impl QuicSession {
    pub fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    /// Current smoothed RTT in milliseconds.
    pub fn rtt_ms(&self) -> u64 {
        self.conn.rtt().as_millis() as u64
    }

    /// Current observed sliding-window loss rate (`0.0..=1.0`) for UI/telemetry display.
    pub fn loss_rate(&self) -> f64 {
        self.brutal_handle
            .as_ref()
            .map(|h| h.display_loss_rate())
            .unwrap_or(0.0)
    }

    /// Currently active QUIC congestion control algorithm (`"bbr"` or `"brutal"`).
    pub fn active_cc(&self) -> &'static str {
        self.brutal_handle
            .as_ref()
            .map(|h| h.active_mode().as_str())
            .unwrap_or("bbr")
    }

    /// Registers a local UDP association and returns `(session_id, incoming_rx)`.
    pub async fn register_udp_session(&self) -> (u32, mpsc::Receiver<(TargetAddr, Bytes)>) {
        let id = self.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(256);
        self.udp_routes.lock().await.insert(id, tx);
        (id, rx)
    }

    pub async fn unregister_udp_session(&self, session_id: u32) {
        self.udp_routes.lock().await.remove(&session_id);
    }

    /// Attempts to send a UDP packet via QUIC RFC 9221 Datagram.
    pub fn try_send_udp_datagram(
        &self,
        session_id: u32,
        target: TargetAddr,
        payload: Bytes,
    ) -> Result<bool> {
        let dgram = QuicDatagram::new(session_id, target, payload);
        let encoded = dgram.encode_bytes()?;
        let Some(max_sz) = self.conn.max_datagram_size() else {
            return Ok(false);
        };
        if encoded.len() > max_sz {
            return Ok(false);
        }
        self.conn
            .send_datagram(encoded)
            .map_err(|e| anyhow!("QUIC send_datagram failed: {e}"))?;
        Ok(true)
    }

    /// Performs a single reliable 1-RTT UDP request/response over a pipelined QUIC
    /// UDP-over-Stream (`Cmd=0x02`) channel (used by Proxy DNS).
    ///
    /// Pipelining `QuicClientStreamHeader` + `UdpFrame` into one flight keeps latency at 1 RTT
    /// while giving DNS 0% packet loss even over 15%+ random-loss links (unlike unreliable datagrams).
    pub async fn query_udp_once(
        &self,
        target: TargetAddr,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes> {
        let fut = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .context("failed to open QUIC bi-stream for reliable UDP query")?;
            QuicClientStreamHeader::new(Command::UdpStream, target.clone())
                .write_to(&mut send)
                .await
                .context("failed to write QUIC UDP stream header")?;
            UdpFrame::new(target, payload)
                .write_to(&mut send)
                .await
                .context("failed to write UDP query frame")?;

            consume_quic_server_header(&mut recv).await?;
            let resp = UdpFrame::read_from(&mut recv)
                .await
                .context("failed to read UDP query response frame")?;
            let _ = send.finish();
            Ok::<Bytes, anyhow::Error>(resp.payload)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| anyhow!("QUIC reliable UDP query timed out"))?
    }

    /// Opens a 0-RTT QUIC TCP proxy stream (`Magic=0x57 | Cmd=0x01 | TargetAddr | Pad`).
    pub async fn open_tcp_stream(&self, target: TargetAddr) -> Result<QuicProxyTcpStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .context("failed to open QUIC bidirectional stream")?;
        let hdr = QuicClientStreamHeader::new(Command::TcpConnect, target);
        hdr.write_to(&mut send)
            .await
            .context("failed to write QUIC stream header")?;
        Ok(QuicProxyTcpStream { send, recv })
    }

    /// Opens a 0-RTT QUIC UDP-over-Stream channel (`Magic=0x57 | Cmd=0x02`) without waiting
    /// for the server response header so the caller can immediately pipeline the first `UdpFrame`.
    /// The caller's reader task MUST call `consume_quic_server_header(&mut recv)` before reading frames.
    pub async fn open_udp_stream_0rtt(&self, target_hint: TargetAddr) -> Result<QuicProxyUdpStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .context("failed to open QUIC UDP stream")?;
        let hdr = QuicClientStreamHeader::new(Command::UdpStream, target_hint);
        hdr.write_to(&mut send)
            .await
            .context("failed to write QUIC UDP stream header")?;
        Ok(QuicProxyUdpStream { send, recv })
    }

    /// Opens a QUIC UDP-over-Stream channel (`Magic=0x57 | Cmd=0x02`).
    pub async fn open_udp_stream(&self, target_hint: TargetAddr) -> Result<QuicProxyUdpStream> {
        let mut stream = self.open_udp_stream_0rtt(target_hint).await?;
        consume_quic_server_header(&mut stream.recv).await?;
        Ok(stream)
    }
}

impl Drop for QuicSession {
    fn drop(&mut self) {
        self.h3_driver.abort();
        self.dgram_reader.abort();
    }
}

pub struct QuicProxyTcpStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

impl QuicProxyTcpStream {
    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

pub struct QuicProxyUdpStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

pub async fn consume_quic_server_header<R: tokio::io::AsyncRead + Unpin>(recv: &mut R) -> Result<()> {
    let resp = QuicServerStreamHeader::read_from(recv)
        .await
        .context("failed to read server stream response header")?;
    match resp.status {
        StreamStatus::Ok => Ok(()),
        StreamStatus::Rejected => bail!("target rejected by server policy (SSRF)"),
        StreamStatus::Failed => bail!("server failed to connect to target"),
    }
}

/// Manages a persistent, auto-reconnecting authenticated QUIC v1 session.
pub struct QuicTransport {
    cfg: Arc<EngineConfig>,
    psk_key: PskKey,
    quic_crypto: Arc<QuicClientConfig>,
    session: Mutex<Option<Arc<QuicSession>>>,
    endpoint_v4: quinn::Endpoint,
    endpoint_v6: Option<quinn::Endpoint>,
    stats: Option<Arc<StatsRegistry>>,
}

impl QuicTransport {
    pub fn new(cfg: Arc<EngineConfig>) -> Result<Self> {
        Self::new_with_stats(cfg, None)
    }

    pub fn new_with_stats(
        cfg: Arc<EngineConfig>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Result<Self> {
        let psk_key = PskKey::from_str_psk(&cfg.psk);
        let tls_cfg = build_rustls_client_config(
            vec![ALPN_H3.to_vec()],
            cfg.ca_cert.as_deref(),
            cfg.insecure_skip_verify,
        )?;
        let quic_crypto = Arc::new(
            QuicClientConfig::try_from(tls_cfg)
                .context("failed to build QuicClientConfig from rustls ClientConfig")?,
        );

        let udp_v4 = direct_bind::bind_std_udp_v4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .context("failed to bind IPv4 QUIC client UDP socket")?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow!("no async runtime available for QUIC client"))?;
        let endpoint_v4 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            udp_v4,
            runtime,
        )
        .context("failed to initialize IPv4 QUIC client endpoint")?;
        let endpoint_v6 =
            quinn::Endpoint::client(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).ok();

        Ok(Self {
            cfg,
            psk_key,
            quic_crypto,
            session: Mutex::new(None),
            endpoint_v4,
            endpoint_v6,
            stats,
        })
    }

    /// Non-blocking snapshot of `(rtt_ms, loss_rate, active_cc)` if a live session currently exists.
    pub fn telemetry_snapshot(&self) -> (Option<u64>, f64, Option<&'static str>) {
        if let Ok(guard) = self.session.try_lock() {
            if let Some(ref s) = *guard {
                if s.is_alive() {
                    return (Some(s.rtt_ms()), s.loss_rate(), Some(s.active_cc()));
                }
            }
        }
        (None, 0.0, None)
    }

    pub async fn get_or_connect(&self) -> Result<Arc<QuicSession>> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard {
            if existing.is_alive() {
                return Ok(existing.clone());
            }
            warn!(reason = ?existing.conn.close_reason(), "previous QUIC session closed; reconnecting");
            *guard = None;
        }

        let new_session = Arc::new(self.connect_fresh().await?);
        *guard = Some(new_session.clone());
        Ok(new_session)
    }

    pub async fn probe_connect(&self) -> Result<Arc<QuicSession>> {
        self.get_or_connect().await
    }

    /// Drops any cached QUIC session so the next connection dials cleanly over the new network.
    pub async fn invalidate_session(&self) {
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.take() {
            existing.conn.close(0u32.into(), b"network changed");
            info!("invalidated cached QUIC session after network change");
        }
    }

    async fn connect_fresh(&self) -> Result<QuicSession> {
        let timeout = Duration::from_millis(self.cfg.quic_connect_timeout_ms.max(500));
        tokio::time::timeout(timeout, self.connect_fresh_inner())
            .await
            .map_err(|_| anyhow!("QUIC connect + auth timed out after {timeout:?}"))?
    }

    async fn connect_fresh_inner(&self) -> Result<QuicSession> {
        let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(&self.cfg.server)
            .await
            .with_context(|| format!("failed to resolve QUIC server: {}", self.cfg.server))?
            .collect();
        if addrs.is_empty() {
            bail!("no addresses resolved for {}", self.cfg.server);
        }
        // Prefer IPv4 first on dual-stack hosts so networks without a working IPv6 default
        // route (common on mobile Wi-Fi/5G, returning ENETUNREACH) never stall QUIC handshakes.
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

        let mut last_err = None;
        let total = addrs.len();
        let per_addr_timeout = Duration::from_millis(
            (self.cfg.quic_connect_timeout_ms.max(1000) / (total.min(2) as u64)).max(1500),
        );
        for remote_addr in addrs {
            match tokio::time::timeout(per_addr_timeout, self.connect_to_addr(remote_addr)).await {
                Ok(Ok(session)) => return Ok(session),
                Ok(Err(err)) => {
                    warn!(%remote_addr, error = %err, "QUIC connect attempt failed; trying next address if available");
                    last_err = Some(err);
                }
                Err(_) => {
                    let err = anyhow!("QUIC connect to {remote_addr} timed out after {per_addr_timeout:?}");
                    warn!(%remote_addr, "QUIC connect attempt timed out; trying next address if available");
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("failed to connect to QUIC server {}", self.cfg.server)))
    }

    async fn connect_to_addr(&self, remote_addr: SocketAddr) -> Result<QuicSession> {
        let endpoint = if remote_addr.is_ipv6() {
            self.endpoint_v6
                .as_ref()
                .ok_or_else(|| anyhow!("IPv6 QUIC client endpoint unavailable"))?
        } else {
            &self.endpoint_v4
        };

        let keepalive = if self.cfg.quic_keepalive_secs > 0 {
            Some(Duration::from_secs(self.cfg.quic_keepalive_secs))
        } else {
            None
        };

        let mut transport = quinn::TransportConfig::default();
        configure_transport_for_high_loss(
            &mut transport,
            Duration::from_secs(self.cfg.idle_timeout_secs),
            keepalive,
            256,
        );

        let brutal_handle = match self.cfg.congestion {
            CongestionMode::Auto => {
                let (adaptive_cfg, handle) = AdaptiveConfig::new(self.cfg.max_tx_bytes_per_sec());
                let stats_cb = self.stats.clone();
                handle.set_on_switch(move |ev| {
                    let summary = format!("{} -> {}", ev.from.as_str(), ev.to.as_str());
                    let detail = format!(
                        "{} (loss={:.1}%, rtt={}ms, min={}ms, n={})",
                        ev.reason.as_str(),
                        ev.loss_rate * 100.0,
                        ev.rtt_ms,
                        ev.min_rtt_ms,
                        ev.samples
                    );
                    info!(
                        from = ev.from.as_str(),
                        to = ev.to.as_str(),
                        reason = ev.reason.as_str(),
                        loss_pct = format_args!("{:.2}%", ev.loss_rate * 100.0),
                        rtt_ms = ev.rtt_ms,
                        min_rtt_ms = ev.min_rtt_ms,
                        samples = ev.samples,
                        "QUIC Auto CC switched"
                    );
                    if let Some(ref s) = stats_cb {
                        s.record_system_event("auto-cc", &summary, &detail);
                    }
                });
                transport.congestion_controller_factory(Arc::new(adaptive_cfg));
                Some(handle)
            }
            CongestionMode::Brutal => {
                let (brutal_cfg, handle) = BrutalConfig::new(self.cfg.max_tx_bytes_per_sec());
                transport.congestion_controller_factory(Arc::new(brutal_cfg));
                Some(handle)
            }
            CongestionMode::Bbr => {
                transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
                None
            }
        };

        let mut quinn_client_cfg = quinn::ClientConfig::new(self.quic_crypto.clone());
        quinn_client_cfg.transport_config(Arc::new(transport));

        let sni = self.cfg.effective_sni();
        let conn = endpoint
            .connect_with(quinn_client_cfg, remote_addr, &sni)
            .context("failed to initiate QUIC connection")?
            .await
            .context("QUIC handshake failed")?;

        let mut session_seed = [0u8; SESSION_SEED_LEN];
        conn.export_keying_material(&mut session_seed, EXPORTER_LABEL, EXPORTER_CONTEXT)
            .map_err(|e| anyhow!("QUIC export_keying_material failed: {e:?}"))?;
        let token = self.psk_key.derive_token(&session_seed);

        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .context("HTTP/3 client initialization failed")?;

        let h3_driver = tokio::spawn(async move {
            let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            warn!(error = %err, "HTTP/3 client driver terminated");
        });

        let pad = random_ascii_pad(32, 256);
        let uri = format!("https://{sni}{}", self.cfg.auth_path);
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(HEADER_AUTH, token.to_base64url())
            .header(HEADER_RX, self.cfg.max_rx_bytes_per_sec().to_string())
            .header(HEADER_PAD, pad)
            .body(())
            .context("failed to build HTTP/3 auth request")?;

        let mut req_stream = send_req
            .send_request(req)
            .await
            .context("failed to send HTTP/3 auth request")?;
        req_stream
            .finish()
            .await
            .context("failed to finish HTTP/3 auth request")?;

        let resp = req_stream
            .recv_response()
            .await
            .context("failed to receive HTTP/3 auth response")?;

        if resp.status() != StatusCode::OK {
            h3_driver.abort();
            conn.close(0u32.into(), b"auth failed");
            bail!("QUIC authentication failed: HTTP status {}", resp.status());
        }

        let Some(server_tx_bps) = resp
            .headers()
            .get(HEADER_TX)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        else {
            h3_driver.abort();
            conn.close(0u32.into(), b"missing X-Windhop-Tx");
            bail!(
                "QUIC authentication rejected (received HTTP 200 without {HEADER_TX} — likely hit Fallback; check PSK and auth_path)"
            );
        };

        while let Ok(Some(_)) = req_stream.recv_data().await {}

        let negotiated_up = self
            .cfg
            .max_tx_bytes_per_sec()
            .min(server_tx_bps)
            .max(12_500);
        if let Some(ref handle) = brutal_handle {
            handle.set_target_bytes_per_sec(negotiated_up);
        }

        info!(
            server = %remote_addr,
            congestion = ?self.cfg.congestion,
            negotiated_up_bps = negotiated_up,
            requested_rx_bps = self.cfg.max_rx_bytes_per_sec(),
            rtt_ms = conn.rtt().as_millis(),
            "QUIC v1 session authenticated"
        );

        let udp_routes: Arc<Mutex<HashMap<u32, mpsc::Sender<(TargetAddr, Bytes)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let dgram_routes = udp_routes.clone();
        let dgram_conn = conn.clone();
        let dgram_reader = tokio::spawn(async move {
            loop {
                match dgram_conn.read_datagram().await {
                    Ok(raw) => match QuicDatagram::decode_bytes(raw) {
                        Ok(dgram) => {
                            let tx = { dgram_routes.lock().await.get(&dgram.session_id).cloned() };
                            if let Some(tx) = tx {
                                let _ = tx.try_send((dgram.target, dgram.payload));
                            }
                        }
                        Err(err) => {
                            trace!(error = %err, "ignoring malformed return QUIC datagram");
                        }
                    },
                    Err(err) => {
                        debug!(error = %err, "QUIC client datagram reader ended");
                        break;
                    }
                }
            }
        });

        let h3_guard = tokio::spawn(async move {
            let _keep_send_req = send_req;
            let _ = h3_driver.await;
        });

        Ok(QuicSession {
            conn,
            brutal_handle,
            udp_routes,
            next_udp_session_id: AtomicU32::new(1),
            h3_driver: h3_guard,
            dgram_reader,
        })
    }
}
