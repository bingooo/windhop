//! Windhop-Brutal congestion controller for high-loss / reordered links (SPEC §6).
//!
//! Targets links with fixed random packet loss (e.g., 5%–20%) and multipath reordering (2%–5%).
//! Maintains a 5-second sliding per-second bucket window to compute observed loss rate,
//! compensates send rate by `target_bytes_per_sec / (1 - effective_loss)` (clamped at 80% loss),
//! and computes CWND as `clamp(send_rate * max(rtt, 10ms) * 2.0, 16 * mtu, 64 MiB)`.

use std::any::Any;
use std::fmt;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};

/// Sliding window duration in seconds (SPEC §6.1).
pub const WINDOW_SECS: usize = 5;

/// Minimum total packet samples in the sliding window before loss compensation activates.
pub const MIN_SAMPLE_PACKETS: u64 = 50;

/// Maximum compensated loss rate (80%, i.e. at most 5x rate amplification) for explicit Brutal.
pub const MAX_LOSS_RATE: f64 = 0.80;

/// Conservative compensation cap (40% ≈ 1.67x) used by `AdaptiveController` (Auto mode) to
/// recover random cross-border loss (~10–20%) without triggering ISP UDP QoS blackholing.
pub const ADAPTIVE_MAX_LOSS_RATE: f64 = 0.40;

/// Minimum packet samples in the 5-second window before Auto mode considers switching BBR → Brutal.
pub const ADAPTIVE_MIN_SAMPLES: u64 = 40;

/// Loss threshold to trigger Auto BBR → Brutal when RTT is stable (2.5%).
pub const ADAPTIVE_UPGRADE_LOSS_RATE: f64 = 0.025;

/// Loss threshold below which Auto Brutal → BBR recovers once the link clears (1.5%).
pub const ADAPTIVE_RECOVER_LOSS_RATE: f64 = 0.015;

/// Extreme loss threshold above which Auto Brutal backs off to BBR to avoid fighting UDP QoS (45%).
pub const ADAPTIVE_QOS_BACKOFF_LOSS_RATE: f64 = 0.45;

/// Hold duration before upgrading BBR → Brutal (800 ms, responsive to short web/video bursts).
pub const ADAPTIVE_UPGRADE_HOLD: Duration = Duration::from_millis(800);

/// Grace period before mild RTT jitter resets an in-progress BBR → Brutal upgrade timer (500 ms).
pub const ADAPTIVE_UPGRADE_RESET_GRACE: Duration = Duration::from_millis(500);

/// Hold duration before backing off Brutal → BBR on congestion/QoS (3 seconds).
pub const ADAPTIVE_CONGESTION_HOLD: Duration = Duration::from_secs(3);

/// Hold duration before returning Brutal → BBR when loss stays low (10 seconds).
pub const ADAPTIVE_RECOVER_HOLD: Duration = Duration::from_secs(10);

/// Hold duration before returning Brutal → BBR during low-load / idle periods (15 seconds).
pub const ADAPTIVE_IDLE_RECOVER_HOLD: Duration = Duration::from_secs(15);

/// Grace period before a transient RTT spike resets the low-loss recovery timer (1 second).
pub const ADAPTIVE_CONGESTION_RESET_GRACE: Duration = Duration::from_secs(1);

/// Window after which `min_rtt` is refreshed so multi-hour connections adapt to routing shifts (5 minutes).
pub const ADAPTIVE_MIN_RTT_WINDOW: Duration = Duration::from_secs(300);

/// Minimum packet samples in the 5-second window for UI/telemetry loss display (compensation still uses `MIN_SAMPLE_PACKETS = 50`).
pub const DISPLAY_MIN_SAMPLE_PACKETS: u64 = 5;

/// Minimum cooldown between mode switches to avoid flapping (8 seconds).
pub const ADAPTIVE_COOLDOWN: Duration = Duration::from_secs(8);

/// Reason why `AdaptiveController` switched between BBR and Brutal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcSwitchReason {
    RandomLoss,
    Congestion,
    LinkClear,
    Idle,
}

impl CcSwitchReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RandomLoss => "random_loss",
            Self::Congestion => "congestion",
            Self::LinkClear => "link_clear",
            Self::Idle => "idle",
        }
    }
}

/// Telemetry snapshot emitted whenever `AdaptiveController` transitions between BBR and Brutal.
#[derive(Clone, Copy, Debug)]
pub struct CcSwitchEvent {
    pub from: ActiveCcMode,
    pub to: ActiveCcMode,
    pub reason: CcSwitchReason,
    pub loss_rate: f64,
    pub rtt_ms: u64,
    pub min_rtt_ms: u64,
    pub samples: u64,
}

/// Currently active congestion control algorithm inside a QUIC connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ActiveCcMode {
    Bbr = 0,
    Brutal = 1,
}

impl ActiveCcMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Brutal,
            _ => Self::Bbr,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Brutal => "brutal",
        }
    }
}

/// Loss rate threshold below which no compensation is applied (1%).
pub const MIN_EFFECTIVE_LOSS_RATE: f64 = 0.01;

/// CWND gain multiplier relative to BDP (SPEC §6.2).
pub const CWND_GAIN: f64 = 2.0;

/// Minimum RTT floor used in CWND calculation (10 ms).
pub const MIN_RTT: Duration = Duration::from_millis(10);

/// Initial RTT estimate before the first ACK arrives.
pub const DEFAULT_INITIAL_RTT: Duration = Duration::from_millis(100);

/// Minimum CWND in multiples of current MTU.
pub const MIN_CWND_PACKETS: u64 = 16;

/// Hard upper bound on CWND (64 MiB).
pub const MAX_CWND: u64 = 64 * 1024 * 1024;

/// Floor on target bandwidth (12.5 KB/s = 100 kbps) so a connection can never stall completely.
pub const MIN_TARGET_BYTES_PER_SEC: u64 = 12_500;

/// Recommended QUIC loss-detection reordering threshold in packets (SPEC §6.2, default is 3).
/// Set to 5 to absorb typical ~4% multipath reordering without delaying fast retransmit on
/// short interactive TLS/HTTP bursts.
pub const REORDER_PACKET_THRESHOLD: u32 = 5;

/// Recommended QUIC time-based loss-detection threshold multiplier (default is 9/8 = 1.125).
pub const REORDER_TIME_THRESHOLD: f32 = 1.25;

/// Recommended ACK frequency reordering threshold.
/// Kept at 1 so receivers promptly ACK out-of-order packets (minimizing interactive tail latency),
/// while the sender's `REORDER_PACKET_THRESHOLD` filters mild reordering.
pub const REORDER_ACK_THRESHOLD: u32 = 1;

/// Safe per-stream receive window (3 MiB): sustains >100 Mbps at 220 ms RTT while keeping
/// out-of-order stream buffer gaps well below `quinn-proto`'s hardcoded `MAX_CHUNKS = 1024`
/// even under 25%–30% packet loss bursts.
pub const SAFE_STREAM_RECEIVE_WINDOW: u32 = 3 * 1024 * 1024;

type SwitchCallback = Arc<dyn Fn(CcSwitchEvent) + Send + Sync>;

/// Shared runtime handle to inspect and dynamically adjust a connection's `BrutalController`.
///
/// Created per QUIC connection so that after HTTP/3 `X-Windhop-Rx` / `X-Windhop-Tx` negotiation,
/// the negotiated send bandwidth immediately updates that connection's controller.
#[derive(Clone)]
pub struct BrutalHandle {
    created_at: Instant,
    target_bytes_per_sec: Arc<AtomicU64>,
    observed_loss_bps: Arc<AtomicU32>, // 0..=10_000 (basis points, 100 = 1.00%), gated by MIN_SAMPLE_PACKETS
    display_loss_bps: Arc<AtomicU32>,  // 0..=10_000 (basis points), gated by DISPLAY_MIN_SAMPLE_PACKETS
    last_sample_ms: Arc<AtomicU64>,    // elapsed ms since `created_at`
    current_cwnd: Arc<AtomicU64>,
    current_send_rate: Arc<AtomicU64>,
    active_mode: Arc<AtomicU8>,
    on_switch: Arc<Mutex<Option<SwitchCallback>>>,
}

impl fmt::Debug for BrutalHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrutalHandle")
            .field("target_bytes_per_sec", &self.target_bytes_per_sec())
            .field("loss_rate", &self.loss_rate())
            .field("display_loss_rate", &self.display_loss_rate())
            .field("cwnd", &self.cwnd())
            .field("active_mode", &self.active_mode())
            .finish()
    }
}

impl BrutalHandle {
    /// Creates a new handle initialized with `initial_target_bytes_per_sec` (default mode: Brutal).
    pub fn new(initial_target_bytes_per_sec: u64) -> Self {
        Self::new_with_mode(initial_target_bytes_per_sec, ActiveCcMode::Brutal)
    }

    /// Creates a new handle initialized with an explicit starting [`ActiveCcMode`].
    pub fn new_with_mode(initial_target_bytes_per_sec: u64, initial_mode: ActiveCcMode) -> Self {
        let clamped = initial_target_bytes_per_sec.max(MIN_TARGET_BYTES_PER_SEC);
        Self {
            created_at: Instant::now(),
            target_bytes_per_sec: Arc::new(AtomicU64::new(clamped)),
            observed_loss_bps: Arc::new(AtomicU32::new(0)),
            display_loss_bps: Arc::new(AtomicU32::new(0)),
            last_sample_ms: Arc::new(AtomicU64::new(0)),
            current_cwnd: Arc::new(AtomicU64::new(MIN_CWND_PACKETS * 1200)),
            current_send_rate: Arc::new(AtomicU64::new(clamped)),
            active_mode: Arc::new(AtomicU8::new(initial_mode as u8)),
            on_switch: Arc::new(Mutex::new(None)),
        }
    }

    /// Registers a callback invoked whenever `AdaptiveController` switches between BBR and Brutal.
    pub fn set_on_switch(&self, cb: impl Fn(CcSwitchEvent) + Send + Sync + 'static) {
        if let Ok(mut guard) = self.on_switch.lock() {
            *guard = Some(Arc::new(cb));
        }
    }

    pub(crate) fn notify_switch(&self, ev: CcSwitchEvent) {
        let cb = self.on_switch.lock().ok().and_then(|g| g.clone());
        if let Some(cb) = cb {
            cb(ev);
        }
    }

    pub(crate) fn record_display_loss(&self, loss_rate: f64) {
        let bps = (loss_rate * 10_000.0).round().clamp(0.0, 10_000.0) as u32;
        self.display_loss_bps.store(bps, Ordering::Relaxed);
        let elapsed_ms = self.created_at.elapsed().as_millis() as u64;
        self.last_sample_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    /// Returns the currently active congestion control mode (`Bbr` or `Brutal`).
    pub fn active_mode(&self) -> ActiveCcMode {
        ActiveCcMode::from_u8(self.active_mode.load(Ordering::Relaxed))
    }

    pub(crate) fn set_active_mode(&self, mode: ActiveCcMode) {
        self.active_mode.store(mode as u8, Ordering::Relaxed);
    }

    /// Updates the target throughput in **bytes per second** (takes effect immediately).
    pub fn set_target_bytes_per_sec(&self, bytes_per_sec: u64) {
        let clamped = bytes_per_sec.max(MIN_TARGET_BYTES_PER_SEC);
        self.target_bytes_per_sec.store(clamped, Ordering::Relaxed);
    }

    /// Returns the configured target throughput in bytes per second.
    pub fn target_bytes_per_sec(&self) -> u64 {
        self.target_bytes_per_sec.load(Ordering::Relaxed)
    }

    /// Returns the compensated sliding-window loss rate in `0.0..=0.80` (`MIN_SAMPLE_PACKETS = 50`).
    pub fn loss_rate(&self) -> f64 {
        self.observed_loss_bps.load(Ordering::Relaxed) as f64 / 10_000.0
    }

    /// Returns the live UI/telemetry loss rate (`DISPLAY_MIN_SAMPLE_PACKETS = 5`), automatically
    /// decaying to `0.0` if no samples arrived in the last `WINDOW_SECS + 1` seconds.
    pub fn display_loss_rate(&self) -> f64 {
        let last = self.last_sample_ms.load(Ordering::Relaxed);
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(last) > ((WINDOW_SECS as u64) + 1) * 1000 {
            return 0.0;
        }
        self.display_loss_bps.load(Ordering::Relaxed) as f64 / 10_000.0
    }

    /// Returns the most recently computed CWND in bytes.
    pub fn cwnd(&self) -> u64 {
        self.current_cwnd.load(Ordering::Relaxed)
    }

    /// Returns the compensated target send rate in bytes per second.
    pub fn send_rate_bytes_per_sec(&self) -> u64 {
        self.current_send_rate.load(Ordering::Relaxed)
    }
}

/// `quinn_proto::congestion::ControllerFactory` for `BrutalController`.
#[derive(Clone, Debug)]
pub struct BrutalConfig {
    handle: BrutalHandle,
}

impl BrutalConfig {
    /// Creates a `BrutalConfig` and its paired runtime `BrutalHandle`.
    pub fn new(initial_target_bytes_per_sec: u64) -> (Self, BrutalHandle) {
        let handle = BrutalHandle::new(initial_target_bytes_per_sec);
        (
            Self {
                handle: handle.clone(),
            },
            handle,
        )
    }

    /// Creates a `BrutalConfig` bound to an existing `BrutalHandle`.
    pub fn from_handle(handle: BrutalHandle) -> Self {
        Self { handle }
    }

    /// Returns a clone of the runtime handle.
    pub fn handle(&self) -> BrutalHandle {
        self.handle.clone()
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(self.handle.clone(), now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PacketSlot {
    sec: u64,
    valid: bool,
    acked_bytes: u64,
    lost_bytes: u64,
    acked_packets: u64,
    lost_packets: u64,
}

/// Windhop-Brutal QUIC congestion controller implementing `quinn_proto::congestion::Controller`.
#[derive(Clone, Debug)]
pub struct BrutalController {
    handle: BrutalHandle,
    max_loss_rate: f64,
    start_time: Instant,
    buckets: [PacketSlot; WINDOW_SECS],
    current_mtu: u64,
    smoothed_rtt: Duration,
    last_loss_rate: f64,
    last_target_bps: u64,
    cached_send_rate: u64,
    cached_cwnd: u64,
}

impl BrutalController {
    pub fn new(handle: BrutalHandle, now: Instant, current_mtu: u16) -> Self {
        Self::new_with_max_loss(handle, now, current_mtu, MAX_LOSS_RATE)
    }

    pub fn new_with_max_loss(
        handle: BrutalHandle,
        now: Instant,
        current_mtu: u16,
        max_loss_rate: f64,
    ) -> Self {
        let mtu = (current_mtu as u64).max(1200);
        let target = handle.target_bytes_per_sec();
        let mut ctrl = Self {
            handle,
            max_loss_rate: max_loss_rate.clamp(0.05, MAX_LOSS_RATE),
            start_time: now,
            buckets: [PacketSlot::default(); WINDOW_SECS],
            current_mtu: mtu,
            smoothed_rtt: DEFAULT_INITIAL_RTT,
            last_loss_rate: 0.0,
            last_target_bps: target,
            cached_send_rate: target,
            cached_cwnd: MIN_CWND_PACKETS * mtu,
        };
        ctrl.recompute(now);
        ctrl
    }

    fn slot_mut(&mut self, now: Instant) -> &mut PacketSlot {
        let sec = now.saturating_duration_since(self.start_time).as_secs();
        let idx = (sec as usize) % WINDOW_SECS;
        let slot = &mut self.buckets[idx];
        if !slot.valid || slot.sec != sec {
            *slot = PacketSlot {
                sec,
                valid: true,
                acked_bytes: 0,
                lost_bytes: 0,
                acked_packets: 0,
                lost_packets: 0,
            };
        }
        slot
    }

    fn window_stats(&self, now: Instant) -> (u64, u64, u64) {
        let now_sec = now.saturating_duration_since(self.start_time).as_secs();
        let min_sec = now_sec.saturating_sub((WINDOW_SECS as u64) - 1);

        let mut acked_bytes: u64 = 0;
        let mut lost_bytes: u64 = 0;
        let mut acked_packets: u64 = 0;
        let mut lost_packets: u64 = 0;

        for slot in &self.buckets {
            if slot.valid && slot.sec >= min_sec && slot.sec <= now_sec {
                acked_bytes = acked_bytes.saturating_add(slot.acked_bytes);
                lost_bytes = lost_bytes.saturating_add(slot.lost_bytes);
                acked_packets = acked_packets.saturating_add(slot.acked_packets);
                lost_packets = lost_packets.saturating_add(slot.lost_packets);
            }
        }

        (
            acked_packets.saturating_add(lost_packets),
            lost_bytes,
            acked_bytes.saturating_add(lost_bytes),
        )
    }

    fn raw_loss_and_samples(&self, now: Instant) -> (f64, u64) {
        let (total_packets, lost_bytes, total_bytes) = self.window_stats(now);
        if total_bytes > 0 {
            ((lost_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0), total_packets)
        } else {
            (0.0, total_packets)
        }
    }

    fn compute_cwnd_for(&self, target_bps: u64, loss_rate: f64) -> (u64, u64) {
        let effective_loss = if loss_rate > MIN_EFFECTIVE_LOSS_RATE {
            loss_rate
        } else {
            0.0
        };
        let send_rate = (target_bps as f64) / (1.0 - effective_loss);
        let rtt_secs = self.smoothed_rtt.max(MIN_RTT).as_secs_f64();
        let min_cwnd = MIN_CWND_PACKETS.saturating_mul(self.current_mtu);
        let cwnd = (send_rate * rtt_secs * CWND_GAIN)
            .round()
            .clamp(min_cwnd as f64, MAX_CWND as f64) as u64;
        (send_rate.round() as u64, cwnd)
    }

    fn recompute(&mut self, now: Instant) {
        let (total_packets, lost_bytes, total_bytes) = self.window_stats(now);
        let loss_rate = if total_packets >= MIN_SAMPLE_PACKETS && total_bytes > 0 {
            (lost_bytes as f64 / total_bytes as f64).clamp(0.0, self.max_loss_rate)
        } else {
            0.0
        };
        let display_loss = if total_packets >= DISPLAY_MIN_SAMPLE_PACKETS && total_bytes > 0 {
            (lost_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let target = self.handle.target_bytes_per_sec();
        let (send_rate, cwnd) = self.compute_cwnd_for(target, loss_rate);

        self.last_loss_rate = loss_rate;
        self.last_target_bps = target;
        self.cached_send_rate = send_rate;
        self.cached_cwnd = cwnd;

        self.handle.observed_loss_bps.store(
            (loss_rate * 10_000.0).round().clamp(0.0, 10_000.0) as u32,
            Ordering::Relaxed,
        );
        self.handle.record_display_loss(display_loss);
        self.handle
            .current_send_rate
            .store(send_rate, Ordering::Relaxed);
        self.handle.current_cwnd.store(cwnd, Ordering::Relaxed);
    }

    /// Records an acknowledged packet with its byte count and current smoothed RTT.
    pub fn record_ack(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        self.smoothed_rtt = rtt;
        let slot = self.slot_mut(now);
        slot.acked_bytes = slot.acked_bytes.saturating_add(bytes);
        slot.acked_packets = slot.acked_packets.saturating_add(1);
    }

    /// Current observed sliding-window loss rate (for tests and diagnostics).
    pub fn observed_loss_rate(&self) -> f64 {
        self.last_loss_rate
    }

    /// Current compensated send rate in bytes per second.
    pub fn send_rate_bytes_per_sec(&self) -> u64 {
        let current_target = self.handle.target_bytes_per_sec();
        if current_target != self.last_target_bps {
            self.compute_cwnd_for(current_target, self.last_loss_rate).0
        } else {
            self.cached_send_rate
        }
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack(now, bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.recompute(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // Ignore pure ECN events (lost_bytes == 0).
        if lost_bytes > 0 {
            let mtu = self.current_mtu.max(1);
            let est_lost_pkts = lost_bytes.div_ceil(mtu);
            let slot = self.slot_mut(now);
            slot.lost_bytes = slot.lost_bytes.saturating_add(lost_bytes);
            slot.lost_packets = slot.lost_packets.saturating_add(est_lost_pkts);
            self.recompute(now);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = (new_mtu as u64).max(1200);
        let target = self.handle.target_bytes_per_sec();
        let (send_rate, cwnd) = self.compute_cwnd_for(target, self.last_loss_rate);
        self.last_target_bps = target;
        self.cached_send_rate = send_rate;
        self.cached_cwnd = cwnd;
        self.handle.current_cwnd.store(cwnd, Ordering::Relaxed);
    }

    fn window(&self) -> u64 {
        // Reflect dynamic runtime bandwidth negotiation immediately without waiting for the next ACK.
        let current_target = self.handle.target_bytes_per_sec();
        if current_target != self.last_target_bps {
            self.compute_cwnd_for(current_target, self.last_loss_rate).1
        } else {
            self.cached_cwnd
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        // ControllerMetrics::pacing_rate is in bits/s
        m.pacing_rate = Some(self.send_rate_bytes_per_sec().saturating_mul(8));
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// `quinn_proto::congestion::ControllerFactory` for [`AdaptiveController`] (Auto BBR ↔ Brutal).
#[derive(Clone, Debug)]
pub struct AdaptiveConfig {
    handle: BrutalHandle,
}

impl AdaptiveConfig {
    /// Creates an `AdaptiveConfig` and its paired runtime `BrutalHandle` (starts in BBR mode).
    pub fn new(initial_target_bytes_per_sec: u64) -> (Self, BrutalHandle) {
        let handle = BrutalHandle::new_with_mode(initial_target_bytes_per_sec, ActiveCcMode::Bbr);
        (
            Self {
                handle: handle.clone(),
            },
            handle,
        )
    }

    /// Returns a clone of the runtime handle.
    pub fn handle(&self) -> BrutalHandle {
        self.handle.clone()
    }
}

impl ControllerFactory for AdaptiveConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(AdaptiveController::new(self.handle.clone(), now, current_mtu))
    }
}

/// Adaptive QUIC congestion controller seamlessly switching between standard **BBR** and
/// restrained **Windhop-Brutal** within a single live connection:
///
/// - Starts in **BBR** (low-latency, standard HTTP/3 traffic profile, unconstrained bandwidth).
/// - Upgrades **BBR → Brutal** (capped at 40% ≈ 1.67× compensation) when sustained non-congestive
///   random loss is observed (`loss > 2.5%`, `samples >= 40`, and `srtt <= min_rtt * 1.50 + 35ms`
///   for ≥ 800ms).
/// - Reverts **Brutal → BBR** when either:
///   - Real queue congestion / ISP UDP QoS is detected (`srtt > min_rtt * 1.8 + 60ms` or
///     `loss > 45%` for ≥ 3s), OR
///   - Link loss clears (`loss < 1.5%` for ≥ 10s).
pub struct AdaptiveController {
    bbr: Box<dyn Controller>,
    brutal: BrutalController,
    handle: BrutalHandle,
    mode: ActiveCcMode,
    min_rtt: Option<Duration>,
    min_rtt_at: Option<Instant>,
    smoothed_rtt: Duration,
    upgrade_since: Option<Instant>,
    upgrade_jitter_since: Option<Instant>,
    congestion_since: Option<Instant>,
    recover_since: Option<Instant>,
    last_high_loss_at: Option<Instant>,
    last_switch: Option<Instant>,
}

impl AdaptiveController {
    pub fn new(handle: BrutalHandle, now: Instant, current_mtu: u16) -> Self {
        handle.set_active_mode(ActiveCcMode::Bbr);
        let bbr = Arc::new(BbrConfig::default()).build(now, current_mtu);
        let brutal =
            BrutalController::new_with_max_loss(handle.clone(), now, current_mtu, ADAPTIVE_MAX_LOSS_RATE);
        Self {
            bbr,
            brutal,
            handle,
            mode: ActiveCcMode::Bbr,
            min_rtt: None,
            min_rtt_at: None,
            smoothed_rtt: DEFAULT_INITIAL_RTT,
            upgrade_since: None,
            upgrade_jitter_since: None,
            congestion_since: None,
            recover_since: None,
            last_high_loss_at: None,
            last_switch: None,
        }
    }

    pub fn active_mode(&self) -> ActiveCcMode {
        self.mode
    }

    fn update_rtt(&mut self, now: Instant, rtt: Duration) {
        self.smoothed_rtt = rtt;
        let expired = self
            .min_rtt_at
            .map(|at| now.saturating_duration_since(at) >= ADAPTIVE_MIN_RTT_WINDOW)
            .unwrap_or(true);
        let should_update = match self.min_rtt {
            None => true,
            Some(cur) => rtt <= cur || expired,
        };
        if should_update {
            self.min_rtt = Some(rtt);
            self.min_rtt_at = Some(now);
        }
    }

    fn rtt_bloated(&self, factor: f64, margin_ms: u64) -> bool {
        let Some(min_rtt) = self.min_rtt else {
            return false;
        };
        let threshold_secs =
            min_rtt.max(MIN_RTT).as_secs_f64() * factor + (margin_ms as f64 / 1000.0);
        self.smoothed_rtt.as_secs_f64() > threshold_secs
    }

    fn switch_mode(
        &mut self,
        now: Instant,
        to: ActiveCcMode,
        reason: CcSwitchReason,
        raw_loss: f64,
        samples: u64,
    ) {
        let from = self.mode;
        if from == to {
            return;
        }
        self.mode = to;
        self.handle.set_active_mode(to);
        self.last_switch = Some(now);
        self.upgrade_since = None;
        self.upgrade_jitter_since = None;
        self.congestion_since = None;
        self.recover_since = None;
        if to == ActiveCcMode::Brutal {
            self.last_high_loss_at = Some(now);
        } else {
            self.last_high_loss_at = None;
        }
        self.handle.notify_switch(CcSwitchEvent {
            from,
            to,
            reason,
            loss_rate: raw_loss,
            rtt_ms: self.smoothed_rtt.as_millis() as u64,
            min_rtt_ms: self.min_rtt.unwrap_or(self.smoothed_rtt).as_millis() as u64,
            samples,
        });
    }

    fn evaluate_mode(&mut self, now: Instant) {
        let (raw_loss, samples) = self.brutal.raw_loss_and_samples(now);

        if self.mode == ActiveCcMode::Brutal
            && samples >= MIN_SAMPLE_PACKETS
            && raw_loss >= ADAPTIVE_RECOVER_LOSS_RATE
        {
            self.last_high_loss_at = Some(now);
        }

        if let Some(last) = self.last_switch {
            if now.saturating_duration_since(last) < ADAPTIVE_COOLDOWN {
                return;
            }
        }

        match self.mode {
            ActiveCcMode::Bbr => {
                let loss_qualifies = samples >= ADAPTIVE_MIN_SAMPLES
                    && raw_loss > ADAPTIVE_UPGRADE_LOSS_RATE
                    && raw_loss <= ADAPTIVE_QOS_BACKOFF_LOSS_RATE;
                let heavy_congestion = self.rtt_bloated(1.80, 60);
                let mild_jitter = self.rtt_bloated(1.50, 35);

                if loss_qualifies && !mild_jitter {
                    self.upgrade_jitter_since = None;
                    let since = *self.upgrade_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= ADAPTIVE_UPGRADE_HOLD {
                        self.switch_mode(
                            now,
                            ActiveCcMode::Brutal,
                            CcSwitchReason::RandomLoss,
                            raw_loss,
                            samples,
                        );
                    }
                } else if loss_qualifies && !heavy_congestion {
                    // Tolerate brief wireless/BBR ProbeBW RTT jitter without wiping upgrade progress.
                    let jitter_since = *self.upgrade_jitter_since.get_or_insert(now);
                    if now.saturating_duration_since(jitter_since) >= ADAPTIVE_UPGRADE_RESET_GRACE {
                        self.upgrade_since = None;
                    }
                } else {
                    self.upgrade_since = None;
                    self.upgrade_jitter_since = None;
                }
            }
            ActiveCcMode::Brutal => {
                let is_real_congestion = (samples >= MIN_SAMPLE_PACKETS
                    && raw_loss > ADAPTIVE_QOS_BACKOFF_LOSS_RATE)
                    || self.rtt_bloated(1.80, 60);

                if is_real_congestion {
                    let since = *self.congestion_since.get_or_insert(now);
                    let cong_dur = now.saturating_duration_since(since);
                    // Only reset the low-loss recovery timer once congestion persists past a
                    // 1-second grace window (or actual loss rises), preventing single-packet RTT
                    // jitter spikes from infinitely aborting Brutal -> BBR recovery.
                    if cong_dur >= ADAPTIVE_CONGESTION_RESET_GRACE
                        || (samples >= MIN_SAMPLE_PACKETS && raw_loss >= ADAPTIVE_RECOVER_LOSS_RATE)
                    {
                        self.recover_since = None;
                    }
                    if cong_dur >= ADAPTIVE_CONGESTION_HOLD {
                        self.switch_mode(
                            now,
                            ActiveCcMode::Bbr,
                            CcSwitchReason::Congestion,
                            raw_loss,
                            samples,
                        );
                    }
                    return;
                } else {
                    self.congestion_since = None;
                }

                let link_clear = samples >= MIN_SAMPLE_PACKETS && raw_loss < ADAPTIVE_RECOVER_LOSS_RATE;
                if link_clear {
                    let since = *self.recover_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= ADAPTIVE_RECOVER_HOLD {
                        self.switch_mode(
                            now,
                            ActiveCcMode::Bbr,
                            CcSwitchReason::LinkClear,
                            raw_loss,
                            samples,
                        );
                    }
                } else if samples < MIN_SAMPLE_PACKETS && raw_loss <= ADAPTIVE_UPGRADE_LOSS_RATE {
                    // Low-load / idle period: return cleanly to BBR instead of staying permanently
                    // latched in Brutal after an upload burst ends.
                    self.recover_since = None;
                    let idle_base = self
                        .last_high_loss_at
                        .or(self.last_switch)
                        .unwrap_or(now);
                    if now.saturating_duration_since(idle_base) >= ADAPTIVE_IDLE_RECOVER_HOLD {
                        self.switch_mode(
                            now,
                            ActiveCcMode::Bbr,
                            CcSwitchReason::Idle,
                            raw_loss,
                            samples,
                        );
                    }
                } else {
                    self.recover_since = None;
                }
            }
        }
    }

    #[cfg(test)]
    fn record_ack_for_test(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        self.update_rtt(now, rtt);
        self.brutal.record_ack(now, bytes, rtt);
        self.brutal.recompute(now);
        self.evaluate_mode(now);
    }
}

impl Controller for AdaptiveController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
        self.brutal.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.update_rtt(now, rtt.get());
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        self.brutal.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        self.brutal
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        self.evaluate_mode(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.brutal
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.evaluate_mode(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bbr.on_mtu_update(new_mtu);
        self.brutal.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        match self.mode {
            ActiveCcMode::Bbr => self.bbr.window(),
            ActiveCcMode::Brutal => self.brutal.window(),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        match self.mode {
            ActiveCcMode::Bbr => self.bbr.metrics(),
            ActiveCcMode::Brutal => self.brutal.metrics(),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
            handle: self.handle.clone(),
            mode: self.mode,
            min_rtt: self.min_rtt,
            min_rtt_at: self.min_rtt_at,
            smoothed_rtt: self.smoothed_rtt,
            upgrade_since: self.upgrade_since,
            upgrade_jitter_since: self.upgrade_jitter_since,
            congestion_since: self.congestion_since,
            recover_since: self.recover_since,
            last_high_loss_at: self.last_high_loss_at,
            last_switch: self.last_switch,
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Applies Windhop's recommended QUIC transport tuning (reordering tolerance, datagrams,
/// keep-alive, and generous stream/connection receive windows for high-BDP lossy links).
pub fn configure_transport_for_high_loss(
    transport: &mut quinn_proto::TransportConfig,
    idle_timeout: Duration,
    keep_alive: Option<Duration>,
    max_concurrent_bidi_streams: u32,
) {
    if let Ok(timeout) = idle_timeout.try_into() {
        transport.max_idle_timeout(Some(timeout));
    }
    transport.keep_alive_interval(keep_alive);
    transport.max_concurrent_bidi_streams(max_concurrent_bidi_streams.into());
    transport.max_concurrent_uni_streams(32u32.into());

    // Reordering tolerance + low-latency ACK tuning (SPEC §6.2).
    transport.packet_threshold(REORDER_PACKET_THRESHOLD);
    transport.time_threshold(REORDER_TIME_THRESHOLD);
    let mut ack_freq = quinn_proto::AckFrequencyConfig::default();
    ack_freq.reordering_threshold(REORDER_ACK_THRESHOLD.into());
    ack_freq.max_ack_delay(Some(Duration::from_millis(10)));
    transport.ack_frequency_config(Some(ack_freq));

    // Flow control windows sized for high-BDP lossy links while staying safely below
    // `quinn-proto`'s hardcoded 1024-gap stream reassembly limit.
    transport.stream_receive_window(SAFE_STREAM_RECEIVE_WINDOW.into());
    transport.receive_window((16 * 1024 * 1024u32).into());
    transport.send_window(16 * 1024 * 1024);

    // Enable RFC 9221 Unreliable Datagrams for UDP relay.
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_13_percent_loss_compensation_and_cwnd() {
        // Target 50 Mbps = 6,250,000 bytes/sec, RTT = 150ms, MTU = 1350
        let target_bps = 6_250_000u64;
        let (cfg, handle) = BrutalConfig::new(target_bps);
        let t0 = Instant::now();
        let mut ctrl = BrutalController::new(cfg.handle(), t0, 1350);
        let rtt = Duration::from_millis(150);

        // Simulate 1000 packets over 4 seconds: 870 acked, 130 lost (13.0% loss)
        let pkt_size = 1350u64;
        for i in 0..1000u64 {
            let now = t0 + Duration::from_millis(i * 4);
            if i % 100 < 13 {
                ctrl.on_congestion_event(now, now, false, pkt_size);
            } else {
                ctrl.record_ack(now, pkt_size, rtt);
                ctrl.on_end_acks(now, 0, false, Some(i));
            }
        }

        let loss = ctrl.observed_loss_rate();
        assert!(
            (loss - 0.13).abs() < 0.01,
            "expected ~13% loss, got {loss:.4}"
        );
        assert!((handle.loss_rate() - loss).abs() < 0.001);

        // Expected send_rate = 6_250_000 / (1 - 0.13) ≈ 7_183_908 B/s
        let expected_send_rate = (target_bps as f64) / (1.0 - loss);
        let actual_send_rate = ctrl.send_rate_bytes_per_sec() as f64;
        assert!(
            (actual_send_rate - expected_send_rate).abs() < 10.0,
            "expected send_rate ~{expected_send_rate}, got {actual_send_rate}"
        );

        // Expected CWND = send_rate * 0.15s * 2.0 ≈ 2,155,172 bytes
        let expected_cwnd = expected_send_rate * 0.15 * 2.0;
        let actual_cwnd = ctrl.window() as f64;
        assert!(
            (actual_cwnd - expected_cwnd).abs() < 100.0,
            "expected cwnd ~{expected_cwnd}, got {actual_cwnd}"
        );
    }

    #[test]
    fn clamps_loss_at_80_percent_and_respects_min_samples() {
        let target_bps = 1_000_000u64;
        let (_cfg, handle) = BrutalConfig::new(target_bps);
        let t0 = Instant::now();
        let mut ctrl = BrutalController::new(handle, t0, 1200);
        let rtt = Duration::from_millis(100);

        // Fewer than MIN_SAMPLE_PACKETS (50): loss must stay 0.0
        for i in 0..20u64 {
            let now = t0 + Duration::from_millis(i * 10);
            ctrl.on_congestion_event(now, now, false, 1200);
        }
        assert_eq!(ctrl.observed_loss_rate(), 0.0);
        assert_eq!(ctrl.send_rate_bytes_per_sec(), target_bps);

        // Now push 95% loss (> 50 packets total) -> must clamp at 80% (5x max send rate)
        for i in 0..100u64 {
            let now = t0 + Duration::from_millis(500 + i * 5);
            if i < 5 {
                ctrl.record_ack(now, 1200, rtt);
                ctrl.on_end_acks(now, 0, false, Some(i));
            } else {
                ctrl.on_congestion_event(now, now, false, 1200);
            }
        }
        assert!((ctrl.observed_loss_rate() - MAX_LOSS_RATE).abs() < 1e-9);
        assert_eq!(ctrl.send_rate_bytes_per_sec(), target_bps * 5);
    }

    #[test]
    fn sliding_window_expires_old_loss_and_dynamic_rate_update() {
        let target_bps = 2_000_000u64;
        let (_cfg, handle) = BrutalConfig::new(target_bps);
        let t0 = Instant::now();
        let mut ctrl = BrutalController::new(handle.clone(), t0, 1200);
        let rtt = Duration::from_millis(100);

        // At t=0s: 50% loss (40 acked, 40 lost)
        for _ in 0..40u64 {
            ctrl.record_ack(t0, 1200, rtt);
            ctrl.on_congestion_event(t0, t0, false, 1200);
        }
        ctrl.on_end_acks(t0, 0, false, None);
        assert!((ctrl.observed_loss_rate() - 0.50).abs() < 0.01);

        // Advance to t=6s (past the 5s window): 60 clean ACKs -> loss returns to 0%
        let t6 = t0 + Duration::from_secs(6);
        for _ in 0..60 {
            ctrl.record_ack(t6, 1200, rtt);
        }
        ctrl.on_end_acks(t6, 0, false, None);
        assert_eq!(ctrl.observed_loss_rate(), 0.0);

        // Dynamic rate update via handle immediately updates window()
        let old_cwnd = ctrl.window();
        handle.set_target_bytes_per_sec(target_bps * 4);
        let new_cwnd = ctrl.window();
        assert_eq!(new_cwnd, old_cwnd * 4);
    }

    #[test]
    fn cwnd_clamped_between_min_and_max() {
        // Very low target -> hits MIN_CWND (16 * mtu)
        let (_cfg1, h1) = BrutalConfig::new(MIN_TARGET_BYTES_PER_SEC);
        let ctrl_low = BrutalController::new(h1, Instant::now(), 1200);
        assert_eq!(ctrl_low.window(), MIN_CWND_PACKETS * 1200);

        // Huge target -> hits MAX_CWND (64 MiB)
        let (_cfg2, h2) = BrutalConfig::new(10_000_000_000); // 10 GB/s
        let ctrl_high = BrutalController::new(h2, Instant::now(), 1200);
        assert_eq!(ctrl_high.window(), MAX_CWND);
    }

    #[test]
    fn adaptive_switches_bbr_to_brutal_on_random_loss_and_reverts_on_congestion() {
        let (_cfg, handle) = AdaptiveConfig::new(6_250_000);
        let t0 = Instant::now();
        let mut ctrl = AdaptiveController::new(handle.clone(), t0, 1350);
        assert_eq!(ctrl.active_mode(), ActiveCcMode::Bbr);
        assert_eq!(handle.active_mode(), ActiveCcMode::Bbr);

        let base_rtt = Duration::from_millis(150);

        // Phase 1 (0..3s): 13% random loss with stable 150ms RTT -> upgrades BBR -> Brutal
        for i in 0..300u64 {
            let now = t0 + Duration::from_millis(i * 12);
            if i % 100 < 13 {
                ctrl.on_congestion_event(now, now, false, 1350);
            } else {
                ctrl.record_ack_for_test(now, 1350, base_rtt);
            }
        }
        assert_eq!(
            ctrl.active_mode(),
            ActiveCcMode::Brutal,
            "13% random loss with stable RTT should auto-upgrade to Brutal"
        );
        assert_eq!(handle.active_mode(), ActiveCcMode::Brutal);

        // Phase 2 (after 12s cooldown, 17..22s): real queue congestion (RTT jumps 150ms -> 420ms) -> reverts to BBR
        let bloated_rtt = Duration::from_millis(420);
        for i in 0..200u64 {
            let now = t0 + Duration::from_secs(17) + Duration::from_millis(i * 25);
            ctrl.record_ack_for_test(now, 1350, bloated_rtt);
        }
        assert_eq!(
            ctrl.active_mode(),
            ActiveCcMode::Bbr,
            "RTT bloat (real queue congestion) must auto-revert to BBR"
        );
        assert_eq!(handle.active_mode(), ActiveCcMode::Bbr);
    }

    #[test]
    fn adaptive_recovers_past_single_rtt_spike_and_on_idle_and_emits_events() {
        let (_cfg, handle) = AdaptiveConfig::new(6_250_000);
        let events: Arc<Mutex<Vec<CcSwitchEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_sink = Arc::clone(&events);
        handle.set_on_switch(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        });

        let t0 = Instant::now();
        let mut ctrl = AdaptiveController::new(handle.clone(), t0, 1350);
        let base_rtt = Duration::from_millis(200);

        // Phase 1 (0..3.6s): 13% random loss -> upgrades BBR -> Brutal
        for i in 0..300u64 {
            let now = t0 + Duration::from_millis(i * 12);
            if i % 100 < 13 {
                ctrl.on_congestion_event(now, now, false, 1350);
            } else {
                ctrl.record_ack_for_test(now, 1350, base_rtt);
            }
        }
        assert_eq!(ctrl.active_mode(), ActiveCcMode::Brutal);

        // Phase 2 (14..27s): sustained clean 0% loss (>= 50 pkt/5s) with a single transient
        // 450ms RTT spike at +20s -> must NOT wipe out the 10s recovery timer and must revert
        // to BBR via LinkClear!
        for i in 0..260u64 {
            let now = t0 + Duration::from_secs(14) + Duration::from_millis(i * 50);
            let rtt = if i == 120 {
                Duration::from_millis(450)
            } else {
                base_rtt
            };
            ctrl.record_ack_for_test(now, 1350, rtt);
        }
        assert_eq!(
            ctrl.active_mode(),
            ActiveCcMode::Bbr,
            "single transient RTT spike must not abort Brutal -> BBR recovery"
        );

        // Phase 3 (42..46s): upgrade to Brutal again, then go idle for 18s -> reverts on Idle
        for i in 0..300u64 {
            let now = t0 + Duration::from_secs(42) + Duration::from_millis(i * 12);
            if i % 100 < 13 {
                ctrl.on_congestion_event(now, now, false, 1350);
            } else {
                ctrl.record_ack_for_test(now, 1350, base_rtt);
            }
        }
        assert_eq!(ctrl.active_mode(), ActiveCcMode::Brutal);

        // Single low-load ACK 18s later -> reverts to BBR via Idle
        let t_idle = t0 + Duration::from_secs(65);
        ctrl.record_ack_for_test(t_idle, 1350, base_rtt);
        assert_eq!(
            ctrl.active_mode(),
            ActiveCcMode::Bbr,
            "low-load / idle Brutal connection must return to BBR"
        );

        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 4);
        assert_eq!(recorded[0].reason, CcSwitchReason::RandomLoss);
        assert_eq!(recorded[1].reason, CcSwitchReason::LinkClear);
        assert_eq!(recorded[2].reason, CcSwitchReason::RandomLoss);
        assert_eq!(recorded[3].reason, CcSwitchReason::Idle);
    }

    #[test]
    fn adaptive_upgrades_promptly_on_moderate_loss_burst_with_brief_jitter() {
        let (_cfg, handle) = AdaptiveConfig::new(6_250_000);
        let t0 = Instant::now();
        let mut ctrl = AdaptiveController::new(handle, t0, 1350);
        let base_rtt = Duration::from_millis(100);

        // ~90 packets over 1.6s with ~3.3% loss and one brief 200ms jitter spike -> upgrades to Brutal.
        for i in 0..90u64 {
            let now = t0 + Duration::from_millis(i * 18);
            if i == 10 || i == 25 || i == 60 {
                ctrl.on_congestion_event(now, now, false, 1350);
            } else {
                let rtt = if i == 45 {
                    Duration::from_millis(200)
                } else {
                    base_rtt
                };
                ctrl.record_ack_for_test(now, 1350, rtt);
            }
        }
        assert_eq!(
            ctrl.active_mode(),
            ActiveCcMode::Brutal,
            "moderate 3.3% loss over 1.6s with brief jitter should auto-upgrade to Brutal"
        );
    }
}
