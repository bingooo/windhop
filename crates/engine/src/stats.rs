//! Lock-free traffic/connection telemetry and ring-buffer routing event log for `/stats` & `/logs`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::broadcast;

use crate::config::RouteMode;
use crate::router::{RouteAction, RuleCounts};
use crate::transport::{ActiveChannel, TransportTelemetry};

const MAX_LOG_RING_ENTRIES: usize = 500;

/// Single connection/routing log entry exposed via `/logs`.
#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub inbound: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniffed: Option<String>,
    pub action: RouteAction,
    pub rule: String,
}

/// Real-time JSON snapshot returned by `GET /stats`.
#[derive(Clone, Debug, Serialize)]
pub struct StatsSnapshot {
    pub uptime_secs: u64,
    pub server: String,
    pub route_mode: RouteMode,
    pub channel: ActiveChannel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_cc: Option<&'static str>,
    pub rtt_ms: Option<u64>,
    pub loss_rate: f64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub tx_total_bytes: u64,
    pub rx_total_bytes: u64,
    pub active_conns: u64,
    pub direct_conns: u64,
    pub proxy_conns: u64,
    pub rejected_conns: u64,
    pub dns_cache_entries: usize,
    pub dns_reverse_entries: usize,
    pub rules: RuleCounts,
}

struct SpeedSampler {
    prev_at: Instant,
    prev_tx: u64,
    prev_rx: u64,
    last_up_bps: u64,
    last_down_bps: u64,
}

/// Shared telemetry & event log registry (100% on-demand speed sampling — zero background timers!).
pub struct StatsRegistry {
    started_at: Instant,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    sampler: Mutex<SpeedSampler>,
    active_conns: AtomicU64,
    direct_conns: AtomicU64,
    proxy_conns: AtomicU64,
    rejected_conns: AtomicU64,
    logs: Mutex<VecDeque<LogEntry>>,
    log_tx: broadcast::Sender<LogEntry>,
}

impl StatsRegistry {
    pub fn new() -> Arc<Self> {
        let (log_tx, _) = broadcast::channel(256);
        let now = Instant::now();
        Arc::new(Self {
            started_at: now,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            sampler: Mutex::new(SpeedSampler {
                prev_at: now,
                prev_tx: 0,
                prev_rx: 0,
                last_up_bps: 0,
                last_down_bps: 0,
            }),
            active_conns: AtomicU64::new(0),
            direct_conns: AtomicU64::new(0),
            proxy_conns: AtomicU64::new(0),
            rejected_conns: AtomicU64::new(0),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING_ENTRIES)),
            log_tx,
        })
    }

    fn sample_speeds(&self, cur_tx: u64, cur_rx: u64) -> (u64, u64) {
        let Ok(mut s) = self.sampler.lock() else {
            return (0, 0);
        };
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(s.prev_at);
        if elapsed >= Duration::from_millis(250) {
            let secs = elapsed.as_secs_f64();
            s.last_up_bps = ((cur_tx.saturating_sub(s.prev_tx)) as f64 / secs).round() as u64;
            s.last_down_bps = ((cur_rx.saturating_sub(s.prev_rx)) as f64 / secs).round() as u64;
            s.prev_at = now;
            s.prev_tx = cur_tx;
            s.prev_rx = cur_rx;
        }
        (s.last_up_bps, s.last_down_bps)
    }

    pub fn add_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn track_conn(self: &Arc<Self>) -> ActiveConnGuard {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard {
            stats: Arc::clone(self),
        }
    }

    pub fn record_route(
        &self,
        inbound: &str,
        target: &str,
        sniffed: Option<&str>,
        action: RouteAction,
        rule: &str,
    ) {
        match action {
            RouteAction::Direct => {
                self.direct_conns.fetch_add(1, Ordering::Relaxed);
            }
            RouteAction::Proxy | RouteAction::Tailscale => {
                self.proxy_conns.fetch_add(1, Ordering::Relaxed);
            }
            RouteAction::Reject => {
                self.rejected_conns.fetch_add(1, Ordering::Relaxed);
            }
        }

        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let entry = LogEntry {
            ts_ms,
            inbound: inbound.to_owned(),
            target: target.to_owned(),
            sniffed: sniffed.map(|s| s.to_owned()),
            action,
            rule: rule.to_owned(),
        };

        if let Ok(mut guard) = self.logs.lock() {
            if guard.len() >= MAX_LOG_RING_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.log_tx.send(entry);
    }

    /// Records a system / Auto-switch event in the `/logs` ring buffer & SSE stream
    /// without affecting connection counters.
    pub fn record_system_event(&self, category: &str, summary: &str, detail: &str) {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let entry = LogEntry {
            ts_ms,
            inbound: category.to_owned(),
            target: summary.to_owned(),
            sniffed: None,
            action: RouteAction::Proxy,
            rule: detail.to_owned(),
        };
        if let Ok(mut guard) = self.logs.lock() {
            if guard.len() >= MAX_LOG_RING_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.log_tx.send(entry);
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut guard) = self.logs.lock() {
            guard.clear();
        }
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.log_tx.subscribe()
    }

    pub fn snapshot(
        &self,
        server: String,
        route_mode: RouteMode,
        telemetry: TransportTelemetry,
        dns_cache_entries: usize,
        dns_reverse_entries: usize,
        rules: RuleCounts,
    ) -> StatsSnapshot {
        let cur_tx = self.tx_bytes.load(Ordering::Relaxed);
        let cur_rx = self.rx_bytes.load(Ordering::Relaxed);
        let (up_bps, down_bps) = self.sample_speeds(cur_tx, cur_rx);
        StatsSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            server,
            route_mode,
            channel: telemetry.channel,
            active_cc: telemetry.active_cc,
            rtt_ms: telemetry.rtt_ms,
            loss_rate: telemetry.loss_rate,
            up_bps,
            down_bps,
            tx_total_bytes: cur_tx,
            rx_total_bytes: cur_rx,
            active_conns: self.active_conns.load(Ordering::Relaxed),
            direct_conns: self.direct_conns.load(Ordering::Relaxed),
            proxy_conns: self.proxy_conns.load(Ordering::Relaxed),
            rejected_conns: self.rejected_conns.load(Ordering::Relaxed),
            dns_cache_entries,
            dns_reverse_entries,
            rules,
        }
    }
}

pub struct ActiveConnGuard {
    stats: Arc<StatsRegistry>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}
