//! Unified Windhop client transport orchestrating QUIC primary + TCP 1:1 fallback + Auto failover.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use serde::Serialize;
use windhop_proto::TargetAddr;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tracing::{info, warn};

use crate::config::{EngineConfig, TransportMode};
use crate::quic_client::{QuicProxyTcpStream, QuicSession, QuicTransport};
use crate::stats::StatsRegistry;
use crate::tcp_client::TcpFallbackTransport;

pub enum ProxyTcpStream {
    Quic(QuicProxyTcpStream),
    Tcp(TlsStream<TcpStream>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ActiveChannel {
    Quic,
    Tcp,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct TransportTelemetry {
    pub channel: ActiveChannel,
    pub active_cc: Option<&'static str>,
    pub rtt_ms: Option<u64>,
    pub loss_rate: f64,
}

/// Unified client transport supporting `Auto`, `Quic`, and `Tcp` modes.
pub struct WindhopTransport {
    configured: bool,
    mode: TransportMode,
    quic: Option<Arc<QuicTransport>>,
    tcp: Option<Arc<TcpFallbackTransport>>,
    stats: Option<Arc<StatsRegistry>>,
    degraded_to_tcp: Arc<AtomicBool>,
    tcp_pool_task: Mutex<Option<JoinHandle<()>>>,
    recovery_task: Mutex<Option<JoinHandle<()>>>,
}

impl WindhopTransport {
    pub fn new(cfg: Arc<EngineConfig>) -> Result<Arc<Self>> {
        Self::new_with_stats(cfg, None)
    }

    pub fn new_with_stats(
        cfg: Arc<EngineConfig>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Result<Arc<Self>> {
        let configured = cfg.is_configured();
        let mode = cfg.transport;
        let (quic, tcp) = if configured {
            (
                Some(Arc::new(QuicTransport::new_with_stats(
                    cfg.clone(),
                    stats.clone(),
                )?)),
                Some(TcpFallbackTransport::new(cfg)?),
            )
        } else {
            (None, None)
        };

        Ok(Arc::new(Self {
            configured,
            mode,
            quic,
            tcp,
            stats,
            degraded_to_tcp: Arc::new(AtomicBool::new(mode == TransportMode::Tcp)),
            tcp_pool_task: Mutex::new(None),
            recovery_task: Mutex::new(None),
        }))
    }

    pub async fn start_background(self: &Arc<Self>) {
        let Some(ref tcp) = self.tcp else {
            return;
        };
        if self.mode == TransportMode::Tcp {
            let mut guard = self.tcp_pool_task.lock().await;
            if guard.is_none() {
                *guard = Some(tcp.start_pool_maintainer());
            }
        }
    }

    /// Called on OS network changes (e.g. Wi-Fi <-> 5G) to drop stale sockets/sessions
    /// and immediately attempt QUIC recovery if currently in Auto TCP fallback.
    pub async fn notify_network_changed(self: &Arc<Self>) {
        if let Some(ref quic) = self.quic {
            quic.invalidate_session().await;
        }
        if let Some(ref tcp) = self.tcp {
            tcp.clear_pool().await;
        }
        if self.mode == TransportMode::Auto && self.degraded_to_tcp.load(Ordering::Acquire) {
            if let Some(ref quic) = self.quic {
                if quic.probe_connect().await.is_ok() {
                    self.degraded_to_tcp.store(false, Ordering::Release);
                    if let Some(pool_task) = self.tcp_pool_task.lock().await.take() {
                        pool_task.abort();
                    }
                    if let Some(rec_task) = self.recovery_task.lock().await.take() {
                        rec_task.abort();
                    }
                    info!("QUIC v1 recovered after network change; switched Auto mode back to QUIC primary");
                    if let Some(ref s) = self.stats {
                        s.record_system_event("auto-transport", "tcp -> quic", "network_change_recovered");
                    }
                }
            }
        }
    }

    pub fn active_channel(&self) -> ActiveChannel {
        match self.mode {
            TransportMode::Quic => ActiveChannel::Quic,
            TransportMode::Tcp => ActiveChannel::Tcp,
            TransportMode::Auto => {
                if self.degraded_to_tcp.load(Ordering::Relaxed) {
                    ActiveChannel::Tcp
                } else {
                    ActiveChannel::Quic
                }
            }
        }
    }

    pub fn telemetry(&self) -> TransportTelemetry {
        let channel = self.active_channel();
        let (rtt_ms, loss_rate, active_cc) = if channel == ActiveChannel::Quic {
            self.quic
                .as_ref()
                .map(|q| q.telemetry_snapshot())
                .unwrap_or((None, 0.0, None))
        } else {
            (None, 0.0, None)
        };
        TransportTelemetry {
            channel,
            active_cc,
            rtt_ms,
            loss_rate,
        }
    }

    pub async fn open_tcp_stream(self: &Arc<Self>, target: TargetAddr) -> Result<ProxyTcpStream> {
        let (Some(quic), Some(tcp)) = (&self.quic, &self.tcp) else {
            anyhow::bail!("Windhop is not configured yet; open Web Console Settings to add server & password");
        };
        match self.mode {
            TransportMode::Quic => {
                let session = quic.get_or_connect().await?;
                let stream = session.open_tcp_stream(target).await?;
                Ok(ProxyTcpStream::Quic(stream))
            }
            TransportMode::Tcp => {
                let tls = tcp.open_tcp_stream(target).await?;
                Ok(ProxyTcpStream::Tcp(tls))
            }
            TransportMode::Auto => {
                if !self.degraded_to_tcp.load(Ordering::Acquire) {
                    match quic.get_or_connect().await {
                        Ok(session) => match session.open_tcp_stream(target.clone()).await {
                            Ok(stream) => return Ok(ProxyTcpStream::Quic(stream)),
                            Err(err) => {
                                warn!(error = %err, "QUIC open_bi failed; degrading to TCP fallback");
                                self.enter_tcp_fallback().await;
                            }
                        },
                        Err(err) => {
                            warn!(error = %err, "QUIC connect failed; degrading to TCP fallback");
                            self.enter_tcp_fallback().await;
                        }
                    }
                }
                let tls = tcp.open_tcp_stream(target).await?;
                Ok(ProxyTcpStream::Tcp(tls))
            }
        }
    }

    pub async fn get_quic_session_for_udp(self: &Arc<Self>) -> Result<Option<Arc<QuicSession>>> {
        let Some(ref quic) = self.quic else {
            anyhow::bail!("Windhop is not configured yet");
        };
        match self.mode {
            TransportMode::Quic => Ok(Some(quic.get_or_connect().await?)),
            TransportMode::Tcp => Ok(None),
            TransportMode::Auto => {
                if self.degraded_to_tcp.load(Ordering::Acquire) {
                    return Ok(None);
                }
                match quic.get_or_connect().await {
                    Ok(s) => Ok(Some(s)),
                    Err(err) => {
                        warn!(error = %err, "QUIC unavailable for UDP; degrading to TCP fallback");
                        self.enter_tcp_fallback().await;
                        Ok(None)
                    }
                }
            }
        }
    }

    pub async fn open_tcp_udp_stream(&self, target_hint: TargetAddr) -> Result<TlsStream<TcpStream>> {
        let Some(ref tcp) = self.tcp else {
            anyhow::bail!("Windhop is not configured yet");
        };
        tcp.open_udp_stream(target_hint).await
    }

    /// Sends a single UDP query through the active proxy channel (QUIC Datagram or TCP fallback).
    pub async fn query_udp_once(
        self: &Arc<Self>,
        target: TargetAddr,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes> {
        if !self.configured {
            anyhow::bail!("Windhop is not configured yet");
        }
        if let Some(session) = self.get_quic_session_for_udp().await? {
            if let Ok(resp) = session
                .query_udp_once(target.clone(), payload.clone(), timeout)
                .await
            {
                return Ok(resp);
            }
        }
        let Some(ref tcp) = self.tcp else {
            anyhow::bail!("Windhop is not configured yet");
        };
        tcp.query_udp_once(target, payload, timeout).await
    }

    async fn enter_tcp_fallback(self: &Arc<Self>) {
        let (Some(tcp), Some(_)) = (&self.tcp, &self.quic) else {
            return;
        };
        if self.degraded_to_tcp.swap(true, Ordering::AcqRel) {
            return;
        }
        info!("Auto mode switched to TCP TLS 1.3 fallback; starting QUIC recovery probe");
        if let Some(ref s) = self.stats {
            s.record_system_event("auto-transport", "quic -> tcp", "fallback_triggered");
        }

        {
            let mut pool_guard = self.tcp_pool_task.lock().await;
            if pool_guard.is_none() {
                *pool_guard = Some(tcp.start_pool_maintainer());
            }
        }

        let this = Arc::clone(self);
        let mut rec_guard = self.recovery_task.lock().await;
        if let Some(old) = rec_guard.take() {
            old.abort();
        }
        *rec_guard = Some(tokio::spawn(async move {
            // Exponential backoff: 30s -> 60s -> 120s -> 240s -> 300s cap (saves mobile battery
            // on UDP-blocked networks while still recovering quickly from brief hiccups).
            let mut backoff_secs: u64 = 30;
            loop {
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                if !this.degraded_to_tcp.load(Ordering::Acquire) {
                    break;
                }
                if let Some(ref quic) = this.quic {
                    if quic.probe_connect().await.is_ok() {
                        this.degraded_to_tcp.store(false, Ordering::Release);
                        if let Some(pool_task) = this.tcp_pool_task.lock().await.take() {
                            pool_task.abort();
                        }
                        info!("QUIC v1 recovered; switched Auto mode back to QUIC primary");
                        if let Some(ref s) = this.stats {
                            s.record_system_event("auto-transport", "tcp -> quic", "quic_recovered");
                        }
                        break;
                    }
                }
                backoff_secs = (backoff_secs * 2).min(300);
            }
        }));
    }
}

impl Drop for WindhopTransport {
    fn drop(&mut self) {
        if let Ok(mut g) = self.tcp_pool_task.try_lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
        if let Ok(mut g) = self.recovery_task.try_lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
    }
}
