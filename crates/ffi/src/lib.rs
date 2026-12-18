//! Mobile JNI & C-ABI bridge for `windhop-engine` + `windhop-tun`.
//!
//! Single-library pure-Rust Android/mobile core (`libwindhop_ffi.so`):
//! - Zero `hev-socks5-tunnel`, zero C code, zero local listening ports (SOCKS5/HTTP/API all omitted).
//! - Directly attaches pure-Rust `smoltcp` (`windhop-tun`) to Android's `VpnService` TUN fd.
//! - Exposes lock-free stats, ring-buffer logs, live hot node/mode switching, rule updates,
//!   latency probing, and proxy-tunneled HTTPS download directly via JNI.
//! - Uses a compact 2-worker Tokio runtime to minimize mobile battery & RAM footprint.

#[cfg(target_os = "android")]
mod jni_bridge;

use std::ffi::{CStr, CString, c_char, c_int};
use std::path::Path;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use windhop_engine::EngineCore;
use windhop_engine::api::resolve_server_ips;
use windhop_engine::config::{EngineConfig, RouteMode};
use windhop_engine::dns::DnsEngine;
use windhop_engine::outbound::OutboundManager;
use windhop_engine::router::updater::{
    clear_probe_cache, ensure_reject_list_downloaded, https_get_bytes, probe_https_latency_ms,
    update_rules,
};
use windhop_engine::transport::WindhopTransport;
use windhop_tun::{TunConfig, TunHandle};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

struct RunningEngine {
    runtime: Runtime,
    updater_task: JoinHandle<()>,
    tun: Option<TunHandle>,
    config: Arc<std::sync::RwLock<EngineConfig>>,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
}

static STATE: Mutex<Option<RunningEngine>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
static LOG_INIT: Once = Once::new();

fn init_logging(level: &str) {
    let lvl = level.to_owned();
    LOG_INIT.call_once(move || {
        let filter = EnvFilter::try_new(&lvl).unwrap_or_else(|_| EnvFilter::new("info"));
        #[cfg(target_os = "android")]
        {
            std::panic::set_hook(Box::new(|info| {
                android_log::write_error(&format!("RUST PANIC: {info}"));
            }));
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_writer(android_log::AndroidLogMakeWriter)
                .try_init();
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .try_init();
        }
    });
}

fn set_last_error(msg: impl Into<String>) {
    if let Ok(mut g) = LAST_ERROR.lock() {
        *g = msg.into();
    }
}

/// Starts (or restarts) the global Windhop core without binding any local listener ports.
///
/// When `tun_fd >= 0` on Unix/Android, takes ownership of the raw TUN file descriptor and
/// attaches the pure-Rust `smoltcp` L3/L4 stack directly to it (closing it cleanly on stop or error).
pub fn start_with_tun_fd(config_json: &str, tun_fd: i32, mtu: u16) -> Result<()> {
    #[cfg(unix)]
    let owned_tun_fd = if tun_fd >= 0 {
        use std::os::fd::{FromRawFd, OwnedFd};
        // Take ownership immediately so even early config errors cleanly close the fd!
        Some(unsafe { OwnedFd::from_raw_fd(tun_fd) })
    } else {
        None
    };
    #[cfg(not(unix))]
    let _ = (tun_fd, mtu);

    let cfg: EngineConfig =
        serde_json::from_str(config_json).context("invalid Windhop JSON config")?;
    init_logging(&cfg.log_level);

    // Stop any previous instance cleanly first
    stop_engine();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("windhop-core")
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let core = runtime
        .block_on(EngineCore::init(cfg))
        .context("failed to initialize Windhop core")?;

    let updater_task = {
        let _enter = runtime.enter();
        core.spawn_rules_updater()
    };

    #[cfg(unix)]
    let tun = if let Some(fd) = owned_tun_fd {
        let tun_cfg = TunConfig {
            mtu: mtu.clamp(1280, 9000),
            auto_route: false,
            ..TunConfig::default()
        };
        let handle = runtime
            .block_on(windhop_tun::start_tun_from_fd(
                fd,
                tun_cfg,
                core.outbound.clone(),
                core.dns_engine.clone(),
            ))
            .context("failed to attach smoltcp stack to TUN fd")?;
        Some(handle)
    } else {
        None
    };
    #[cfg(not(unix))]
    let tun: Option<TunHandle> = None;

    info!(
        version = VERSION_STR,
        has_tun = tun.is_some(),
        "Windhop FFI core started (zero local ports)"
    );

    let mut guard = STATE
        .lock()
        .map_err(|_| anyhow!("engine state lock poisoned"))?;
    *guard = Some(RunningEngine {
        runtime,
        updater_task,
        tun,
        config: core.config,
        outbound: core.outbound,
        dns: core.dns_engine,
    });
    set_last_error("");
    Ok(())
}

/// Starts the listener-free Windhop core without a TUN fd (C-ABI / tests).
pub fn start_from_json(config_json: &str) -> Result<()> {
    start_with_tun_fd(config_json, -1, 1500)
}

/// Stops the running Windhop core, cleanly detaches/closes the TUN fd, and releases all threads.
pub fn stop_engine() {
    let prev = STATE.lock().ok().and_then(|mut g| g.take());
    if let Some(running) = prev {
        let RunningEngine {
            runtime,
            updater_task,
            tun,
            config,
            outbound,
            dns,
        } = running;

        updater_task.abort();
        clear_probe_cache();
        if let Some(tun) = tun {
            // IMPORTANT: construct `tokio::time::timeout` INSIDE `async { ... }` so it runs
            // inside the Tokio reactor context (constructing it outside panics!).
            runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(800), tun.stop()).await;
            });
        }
        // Drop engine handles cleanly before shutting down the Tokio runtime.
        drop(dns);
        drop(outbound);
        drop(config);

        runtime.shutdown_timeout(Duration::from_millis(500));
        info!("Windhop FFI core stopped cleanly");
    }
}

/// Returns `true` if the Windhop core is currently running.
pub fn is_running() -> bool {
    STATE.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Returns the crate version string (e.g. `"0.1.0"`).
pub fn version() -> &'static str {
    VERSION_STR
}

/// Hot-switches the active proxy server (and optional SNI) WITHOUT tearing down the VPN TUN.
pub fn switch_node(server: &str, psk: &str, sni: &str) -> Result<()> {
    let server = server.trim();
    let psk = psk.trim();
    let sni = sni.trim();
    if server.is_empty() || psk.is_empty() {
        bail!("server and psk are required");
    }

    let (rt_handle, cfg_lock, outbound) = {
        let guard = STATE
            .lock()
            .map_err(|_| anyhow!("engine state lock poisoned"))?;
        let Some(ref running) = *guard else {
            bail!("Windhop core is not running");
        };
        (
            running.runtime.handle().clone(),
            running.config.clone(),
            running.outbound.clone(),
        )
    };

    let mut updated = cfg_lock
        .read()
        .map_err(|_| anyhow!("config lock poisoned"))?
        .clone();
    updated.server = server.to_owned();
    updated.psk = psk.to_owned();
    updated.sni = if sni.is_empty() || sni == updated.server_host() {
        None
    } else {
        Some(sni.to_owned())
    };
    updated.validate()?;

    let server_host = updated.server_host();
    let routing_cfg = updated.routing.clone();
    let cfg_arc = Arc::new(updated.clone());

    rt_handle.block_on(async {
        let new_transport =
            WindhopTransport::new_with_stats(cfg_arc, Some(outbound.stats.clone()))?;
        new_transport.start_background().await;
        if let Ok(mut t_guard) = outbound.transport.write() {
            *t_guard = new_transport;
        }
        let server_ips = resolve_server_ips(&server_host).await;
        let _ = outbound
            .router
            .reload(&routing_cfg, vec![server_host], server_ips);
        Ok::<_, anyhow::Error>(())
    })?;

    if let Ok(mut c_guard) = cfg_lock.write() {
        *c_guard = updated;
    }
    clear_probe_cache();
    info!(server, "hot-switched active node via FFI without restarting TUN");
    Ok(())
}

/// Hot-switches routing mode (`"rule"`, `"global"`, `"direct"`) in <1ms.
pub fn set_route_mode(mode_str: &str) -> Result<()> {
    let mode = match mode_str.trim().to_ascii_lowercase().as_str() {
        "rule" => RouteMode::Rule,
        "global" => RouteMode::Global,
        "direct" => RouteMode::Direct,
        other => bail!("invalid route mode: {other}"),
    };
    let guard = STATE
        .lock()
        .map_err(|_| anyhow!("engine state lock poisoned"))?;
    let Some(ref running) = *guard else {
        return Ok(());
    };
    running.outbound.router.set_mode(mode);
    if let Ok(mut cfg) = running.config.write() {
        cfg.routing.mode = mode;
    }
    info!(?mode, "hot-switched routing mode via FFI");
    Ok(())
}

/// Hot-toggles ad-blocking rules and reloads the router in memory.
///
/// Immediately activates built-in high-hit ad rules + any local `reject-list.txt`, flushes the
/// DNS cache, and—if `enable == true` and `reject-list.txt` is not yet on disk—spawns an
/// immediate background download + hot reload of the full ~209k adblock list.
pub fn set_adblock(enable: bool) -> Result<()> {
    let (rt_handle, cfg_lock, outbound, dns) = {
        let guard = STATE
            .lock()
            .map_err(|_| anyhow!("engine state lock poisoned"))?;
        let Some(ref running) = *guard else {
            return Ok(());
        };
        (
            running.runtime.handle().clone(),
            running.config.clone(),
            running.outbound.clone(),
            running.dns.clone(),
        )
    };
    let (routing_cfg, server_host) = {
        let mut cfg = cfg_lock
            .write()
            .map_err(|_| anyhow!("config lock poisoned"))?;
        cfg.routing.enable_adblock = enable;
        (cfg.routing.clone(), cfg.server_host())
    };
    rt_handle.block_on(async {
        let server_ips = resolve_server_ips(&server_host).await;
        outbound
            .router
            .reload(&routing_cfg, vec![server_host.clone()], server_ips)
    })?;
    dns.clear_cache();

    if enable {
        let transport_bg = outbound.current_transport().ok();
        let outbound_bg = outbound.clone();
        let dns_bg = dns.clone();
        let routing_bg = routing_cfg.clone();
        rt_handle.spawn(async move {
            match ensure_reject_list_downloaded(&routing_bg, transport_bg).await {
                Ok(true) => {
                    let server_ips = resolve_server_ips(&server_host).await;
                    if let Err(err) =
                        outbound_bg
                            .router
                            .reload(&routing_bg, vec![server_host], server_ips)
                    {
                        warn!(error = %err, "failed to reload router after adblock list download");
                    } else {
                        dns_bg.clear_cache();
                        info!("full adblock reject-list.txt downloaded and hot-reloaded");
                    }
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(error = %err, "failed to download adblock reject-list.txt (built-in adblock remains active)");
                }
            }
        });
    }

    info!(enable, "hot-toggled adblock via FFI");
    Ok(())
}

/// Returns a JSON snapshot of live telemetry (channel, RTT, loss, speeds, totals, rules)
/// or `{"running":false}` when stopped.
pub fn stats_json() -> String {
    let guard = match STATE.lock() {
        Ok(g) => g,
        Err(_) => return r#"{"running":false}"#.to_owned(),
    };
    let Some(ref running) = *guard else {
        return r#"{"running":false}"#.to_owned();
    };

    let server = running
        .config
        .read()
        .map(|c| c.server.clone())
        .unwrap_or_default();
    let telemetry = running
        .outbound
        .current_transport()
        .map(|t| t.telemetry())
        .unwrap_or(windhop_engine::transport::TransportTelemetry {
            channel: windhop_engine::transport::ActiveChannel::Quic,
            active_cc: None,
            rtt_ms: None,
            loss_rate: 0.0,
        });
    let snap = running.outbound.stats.snapshot(
        server,
        running.outbound.router.mode(),
        telemetry,
        running.dns.cache_len(),
        running.dns.ip_domain_map().len(),
        running.outbound.router.rule_counts(),
    );

    match serde_json::to_value(&snap) {
        Ok(mut val) => {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("running".to_owned(), serde_json::Value::Bool(true));
            }
            val.to_string()
        }
        Err(_) => r#"{"running":true}"#.to_owned(),
    }
}

/// Returns the most recent routing/connection logs as a JSON array (newest first).
pub fn logs_json(limit: usize) -> String {
    let guard = match STATE.lock() {
        Ok(g) => g,
        Err(_) => return "[]".to_owned(),
    };
    let Some(ref running) = *guard else {
        return "[]".to_owned();
    };
    let mut entries = running.outbound.stats.recent_logs();
    entries.reverse();
    if limit > 0 && entries.len() > limit {
        entries.truncate(limit);
    }
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_owned())
}

/// Clears the in-memory connection log buffer.
pub fn clear_logs() {
    if let Ok(guard) = STATE.lock() {
        if let Some(ref running) = *guard {
            running.outbound.stats.clear_logs();
        }
    }
}

/// Invalidates stale QUIC/TCP proxy sessions after an OS network switch (e.g. Wi-Fi <-> 5G)
/// so new connections recover immediately instead of stalling on dead NAT/path state.
pub fn on_network_changed() {
    clear_probe_cache();
    let handles = STATE.lock().ok().and_then(|guard| {
        guard.as_ref().map(|r| {
            (
                r.runtime.handle().clone(),
                r.outbound.current_transport().ok(),
            )
        })
    });
    if let Some((rt_handle, Some(transport))) = handles {
        rt_handle.spawn(async move {
            transport.notify_network_changed().await;
        });
    }
}

/// Downloads latest managed routing rules through the active Windhop tunnel and hot-reloads them.
pub fn update_rules_now() -> Result<String> {
    let (rt_handle, cfg_lock, outbound) = {
        let guard = STATE
            .lock()
            .map_err(|_| anyhow!("engine state lock poisoned"))?;
        let Some(ref running) = *guard else {
            bail!("Windhop core is not running");
        };
        (
            running.runtime.handle().clone(),
            running.config.clone(),
            running.outbound.clone(),
        )
    };
    let (routing_cfg, server_host) = {
        let c = cfg_lock
            .read()
            .map_err(|_| anyhow!("config lock poisoned"))?;
        (c.routing.clone(), c.server_host())
    };
    let transport = outbound.current_transport().ok();
    let report = rt_handle.block_on(async {
        let rep = update_rules(&routing_cfg, transport).await?;
        let server_ips = resolve_server_ips(&server_host).await;
        outbound
            .router
            .reload(&routing_cfg, vec![server_host], server_ips)?;
        Ok::<_, anyhow::Error>(rep)
    })?;
    Ok(serde_json::to_string(&report)?)
}

/// Measures end-to-end 1-RTT HTTPS latency in milliseconds through the active Windhop tunnel
/// using HTTP/1.1 Keep-Alive reuse and a cached TLS connector.
pub fn probe_latency_ms(url: &str) -> Result<i64> {
    let (rt_handle, transport) = {
        let guard = STATE
            .lock()
            .map_err(|_| anyhow!("engine state lock poisoned"))?;
        let Some(ref running) = *guard else {
            bail!("Windhop core is not running");
        };
        (
            running.runtime.handle().clone(),
            running.outbound.current_transport()?,
        )
    };
    rt_handle.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(6),
            probe_https_latency_ms(url, &transport),
        )
        .await
        .map_err(|_| anyhow!("latency probe timed out"))?
    })
}

/// Performs an HTTPS GET returning UTF-8 text, tunneled through Windhop when running (or direct when stopped).
pub fn proxy_http_get(url: &str) -> Result<String> {
    let bytes = fetch_bytes_via_core(url)?;
    String::from_utf8(bytes).context("HTTP response is not valid UTF-8")
}

/// Downloads an HTTPS URL atomically to `dest_path`, tunneled through Windhop when running.
pub fn proxy_download_file(url: &str, dest_path: &str) -> Result<usize> {
    let bytes = fetch_bytes_via_core(url)?;
    let dest = Path::new(dest_path);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("download.tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, dest)?;
    Ok(bytes.len())
}

fn fetch_bytes_via_core(url: &str) -> Result<Vec<u8>> {
    let running_handles = STATE.lock().ok().and_then(|guard| {
        guard.as_ref().map(|r| {
            (
                r.runtime.handle().clone(),
                r.outbound.current_transport().ok(),
            )
        })
    });

    if let Some((rt_handle, transport)) = running_handles {
        rt_handle.block_on(https_get_bytes(url, transport.as_ref()))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(https_get_bytes(url, None))
    }
}

// ---------------------------------------------------------------------------
// Generic C-ABI exports (usable from C / Swift / Flutter / Dart / tests)
// ---------------------------------------------------------------------------

/// Starts the Windhop engine from a UTF-8 JSON config string.
/// Returns `0` on success, `-1` on error (call `windhop_last_error()` for details).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn windhop_start(config_json: *const c_char) -> c_int {
    if config_json.is_null() {
        set_last_error("config_json pointer is null");
        return -1;
    }
    let json = match unsafe { CStr::from_ptr(config_json) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!("invalid UTF-8 config_json: {e}"));
            return -1;
        }
    };
    match start_from_json(json) {
        Ok(()) => 0,
        Err(e) => {
            warn!(error = %e, "windhop_start failed");
            set_last_error(format!("{e:#}"));
            -1
        }
    }
}

/// Clears the in-memory connection log buffer (`windhop_clear_logs`).
#[unsafe(no_mangle)]
pub extern "C" fn windhop_on_network_changed() {
    on_network_changed();
}

/// Stops the running Windhop engine.
#[unsafe(no_mangle)]
pub extern "C" fn windhop_stop() {
    stop_engine();
}

/// Returns `1` if the Windhop engine is running, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn windhop_is_running() -> c_int {
    if is_running() { 1 } else { 0 }
}

/// Returns a newly allocated JSON string with live stats.
/// Caller MUST free it via [`windhop_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn windhop_stats_json() -> *mut c_char {
    let s = stats_json();
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

/// Returns a static null-terminated version string (do NOT free).
#[unsafe(no_mangle)]
pub extern "C" fn windhop_version() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

/// Returns a newly allocated string containing the last error message.
/// Caller MUST free it via [`windhop_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn windhop_last_error() -> *mut c_char {
    let msg = LAST_ERROR
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    CString::new(msg)
        .unwrap_or_else(|_| CString::new("").unwrap())
        .into_raw()
}

/// Frees a string previously returned by [`windhop_stats_json`] or [`windhop_last_error`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn windhop_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = unsafe { CString::from_raw(ptr) };
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency Android Logcat writer for `tracing-subscriber`
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
mod android_log {
    use std::ffi::{CString, c_char, c_int};
    use std::io;
    use tracing_subscriber::fmt::MakeWriter;

    const ANDROID_LOG_INFO: c_int = 4;
    const ANDROID_LOG_ERROR: c_int = 6;
    static TAG: &[u8] = b"windhop\0";

    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub fn write_error(msg: &str) {
        if let Ok(cmsg) = CString::new(msg) {
            unsafe {
                __android_log_write(
                    ANDROID_LOG_ERROR,
                    TAG.as_ptr() as *const c_char,
                    cmsg.as_ptr(),
                );
            }
        }
    }

    #[derive(Clone, Copy)]
    pub struct AndroidLogMakeWriter;

    impl<'a> MakeWriter<'a> for AndroidLogMakeWriter {
        type Writer = AndroidLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            AndroidLogWriter(Vec::with_capacity(256))
        }
    }

    pub struct AndroidLogWriter(Vec<u8>);

    impl io::Write for AndroidLogWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for AndroidLogWriter {
        fn drop(&mut self) {
            if self.0.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(&self.0);
            for line in text.lines() {
                if let Ok(cmsg) = CString::new(line) {
                    unsafe {
                        __android_log_write(
                            ANDROID_LOG_INFO,
                            TAG.as_ptr() as *const c_char,
                            cmsg.as_ptr(),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_lifecycle_start_stats_hot_switch_stop() {
        assert_eq!(windhop_is_running(), 0);
        let ver = unsafe { CStr::from_ptr(windhop_version()) }
            .to_str()
            .unwrap();
        assert_eq!(ver, VERSION_STR);

        let cfg = serde_json::json!({
            "server": "127.0.0.1:4433",
            "psk": "unit-test-secret-psk",
            "routing": {
                "auto_update_rules": false
            }
        })
        .to_string();

        let c_cfg = CString::new(cfg.as_str()).unwrap();
        let rc = unsafe { windhop_start(c_cfg.as_ptr()) };
        assert_eq!(rc, 0, "expected windhop_start to succeed");
        assert_eq!(windhop_is_running(), 1);

        set_route_mode("global").expect("hot-switch route mode");
        switch_node("127.0.0.1:5443", "new-secret-psk", "").expect("hot-switch node");

        let stats_ptr = windhop_stats_json();
        let stats_str = unsafe { CStr::from_ptr(stats_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { windhop_free_string(stats_ptr) };

        let parsed: serde_json::Value = serde_json::from_str(&stats_str).unwrap();
        assert_eq!(parsed["running"], true);
        assert_eq!(parsed["server"], "127.0.0.1:5443");
        assert_eq!(parsed["route_mode"], "global");
        assert_eq!(logs_json(50), "[]");

        windhop_on_network_changed();
        windhop_stop();
        assert_eq!(windhop_is_running(), 0);

        // Regression test: start with a real Unix fd attached to `smoltcp` and stop cleanly
        // (verifies `tokio::time::timeout(..., tun.stop())` runs inside Tokio reactor without panic).
        #[cfg(unix)]
        {
            use std::os::fd::IntoRawFd;
            let (sock_a, _sock_b) = std::os::unix::net::UnixStream::pair().unwrap();
            let raw_fd = sock_a.into_raw_fd();
            start_with_tun_fd(&cfg, raw_fd, 1500).expect("start_with_tun_fd should succeed");
            assert!(is_running());
            stop_engine();
            assert!(!is_running());
        }
    }
}
