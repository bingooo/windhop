#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::Parser;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use windhop_desktop::macos_tun::run_tun_worker;
use windhop_desktop::platform::DesktopPlatformHooks;
use windhop_desktop::sysproxy::SystemProxyManager;
#[cfg(feature = "tray")]
use windhop_desktop::tray::{open_url_in_browser, run_tray_app};
use windhop_engine::Engine;
use windhop_engine::api::{PlatformHooks, resolve_server_ips};
use windhop_engine::config::{
    CongestionMode, EngineConfig, RouteMode, TransportMode, default_platform_config_dir,
};
use windhop_engine::router::updater::update_rules;
use windhop_engine::transport::WindhopTransport;
use windhop_tun::TunManager;

#[derive(Debug, Parser)]
#[command(
    name = "windhop",
    version,
    about = "Windhop Protocol v1 client (QUIC/Brutal + TCP TLS 1.3 + Smart Split Routing + Anti-Pollution DNS + Desktop Tray & TUN)"
)]
struct Cli {
    /// Path to TOML client configuration file.
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,

    /// Run in pure CLI headless mode without a desktop system tray icon.
    #[arg(long = "headless")]
    headless: bool,

    /// Automatically enable OS System Proxy on startup (cleaned up on exit).
    #[arg(long = "sysproxy")]
    sysproxy: bool,

    /// Automatically enable TUN transparent proxy mode on startup (requires root/CAP_NET_ADMIN).
    #[arg(long = "tun")]
    tun: bool,

    /// Download/update configured routing rules via Windhop proxy and exit.
    #[arg(long = "update-rules")]
    update_rules: bool,

    /// Override transport mode (`auto`, `quic`, `tcp`).
    #[arg(long = "transport")]
    transport: Option<String>,

    /// Override QUIC congestion controller (`brutal`, `bbr`).
    #[arg(long = "congestion")]
    congestion: Option<String>,

    /// Override routing mode (`rule`, `global`, `direct`).
    #[arg(long = "mode")]
    mode: Option<String>,

    /// Override local SOCKS5 listen address (e.g. `127.0.0.1:1080`).
    #[arg(long = "socks5")]
    socks5: Option<String>,

    /// Override local HTTP/HTTPS CONNECT proxy listen address (e.g. `127.0.0.1:8080`).
    #[arg(long = "http")]
    http: Option<String>,

    /// Override local anti-pollution DNS listen address (e.g. `127.0.0.1:1053`).
    #[arg(long = "dns")]
    dns: Option<String>,

    /// Override local loopback API & Web Console listen address (e.g. `127.0.0.1:9090`).
    #[arg(long = "api")]
    api: Option<String>,

    /// Internal elevated TUN worker mode (invoked automatically via macOS authorization dialog).
    #[arg(long = "tun-worker", hide = true)]
    tun_worker: bool,

    #[arg(long = "tun-ctrl", hide = true)]
    tun_ctrl: Option<String>,

    #[arg(long = "tun-token", hide = true)]
    tun_token: Option<String>,

    #[arg(long = "tun-parent-pid", hide = true)]
    tun_parent_pid: Option<u32>,
}

fn resolve_config_path(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| default_platform_config_dir().join("config.toml"))
}

fn should_run_headless(cli_headless: bool) -> bool {
    #[cfg(not(feature = "tray"))]
    {
        let _ = cli_headless;
        return true;
    }
    #[cfg(feature = "tray")]
    {
        if cli_headless {
            return true;
        }
        #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
        {
            if std::env::var_os("DISPLAY").is_none()
                && std::env::var_os("WAYLAND_DISPLAY").is_none()
            {
                return true;
            }
        }
        false
    }
}

fn main() -> Result<()> {
    match run_main() {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(target_os = "windows")]
            {
                let log_dir = default_platform_config_dir();
                let _ = std::fs::create_dir_all(&log_dir);
                let log_file = log_dir.join("windhop.log");
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_file)
                    .and_then(|mut f| {
                        use std::io::Write;
                        writeln!(f, "Startup error: {err:#}")
                    });
                show_windows_error_box(
                    "Windhop 启动失败",
                    &format!("{err:#}\n\n日志位置: {}", log_file.display()),
                );
            }
            Err(err)
        }
    }
}

#[cfg(target_os = "windows")]
fn show_windows_error_box(title: &str, msg: &str) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }
    let text_w: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    const MB_ICONERROR: u32 = 0x0000_0010;
    unsafe {
        MessageBoxW(
            core::ptr::null_mut(),
            text_w.as_ptr(),
            title_w.as_ptr(),
            MB_ICONERROR,
        );
    }
}

#[cfg(feature = "tray")]
fn check_existing_instance(api_listen: Option<&str>) -> bool {
    let Some(addr) = api_listen.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(sa) = addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_millis(200)).is_ok() {
        open_url_in_browser(&format!("http://{addr}/"));
        return true;
    }
    false
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl-C, shutting down windhop and cleaning up OS proxy/TUN");
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("received SIGTERM, shutting down windhop and cleaning up OS proxy/TUN");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C, shutting down windhop and cleaning up OS proxy/TUN");
    }
}

/// Maximum size per log file before rotation (2 MiB -> hard cap 4 MiB across `windhop.log` + `.1`).
const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

struct RollingFileInner {
    path: PathBuf,
    backup_path: PathBuf,
    file: Option<File>,
    written: u64,
}

impl RollingFileInner {
    fn open(path: PathBuf) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let backup_path = PathBuf::from(format!("{}.1", path.display()));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            backup_path,
            file: Some(file),
            written,
        })
    }

    fn rotate_if_needed(&mut self, incoming: u64) {
        if self.written.saturating_add(incoming) <= MAX_LOG_FILE_BYTES {
            return;
        }
        // Close handle before renaming (required on Windows).
        self.file = None;
        let _ = std::fs::remove_file(&self.backup_path);
        let _ = std::fs::rename(&self.path, &self.backup_path);
        if let Ok(f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
        {
            self.file = Some(f);
            self.written = 0;
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        self.rotate_if_needed(buf.len() as u64);
        if let Some(ref mut f) = self.file {
            if f.write_all(buf).is_ok() {
                self.written = self.written.saturating_add(buf.len() as u64);
            }
        }
    }
}

#[derive(Clone)]
struct TeeRollingWriter {
    file: Option<Arc<Mutex<RollingFileInner>>>,
}

impl TeeRollingWriter {
    fn new(log_path: Option<&Path>) -> Self {
        let file = log_path
            .and_then(|p| RollingFileInner::open(p.to_path_buf()).ok())
            .map(|inner| Arc::new(Mutex::new(inner)));
        Self { file }
    }
}

struct TeeGuard {
    file: Option<Arc<Mutex<RollingFileInner>>>,
}

impl Write for TeeGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        if let Some(ref inner) = self.file {
            if let Ok(mut guard) = inner.lock() {
                guard.write_bytes(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        if let Some(ref inner) = self.file {
            if let Ok(mut guard) = inner.lock() {
                if let Some(ref mut f) = guard.file {
                    let _ = f.flush();
                }
            }
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for TeeRollingWriter {
    type Writer = TeeGuard;

    fn make_writer(&'a self) -> Self::Writer {
        TeeGuard {
            file: self.file.clone(),
        }
    }
}

fn init_desktop_tracing(level: &str, log_path: Option<&Path>) {
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let writer = TeeRollingWriter::new(log_path);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(false)
        .with_target(false)
        .with_writer(writer)
        .try_init();
}

/// Raises the soft open-file-descriptor limit (`RLIMIT_NOFILE`) on Unix platforms.
/// macOS GUI apps launched via LaunchServices inherit a soft limit of 256 FDs, which
/// is far too low for a local proxy multiplexing browser and desktop traffic.
#[cfg(unix)]
fn raise_fd_limit() {
    const TARGET_NOFILE: libc::rlim_t = 10240;
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return;
    }
    let desired = rlim.rlim_max.min(TARGET_NOFILE);
    if rlim.rlim_cur >= desired {
        return;
    }
    let prev = rlim.rlim_cur;
    rlim.rlim_cur = desired;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) } == 0 {
        info!(prev, current = desired, "raised RLIMIT_NOFILE soft limit");
    } else {
        warn!(prev, desired, "failed to raise RLIMIT_NOFILE soft limit");
    }
}

#[cfg(not(unix))]
fn raise_fd_limit() {}

fn run_main() -> Result<()> {
    let cli = Cli::parse();
    let cfg_path = resolve_config_path(cli.config);
    if let Some(parent) = cfg_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    if cli.tun_worker {
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new("info"))
            .with_target(false)
            .init();
        let ctrl_addr = cli
            .tun_ctrl
            .context("--tun-ctrl is required in --tun-worker mode")?;
        let token = cli
            .tun_token
            .context("--tun-token is required in --tun-worker mode")?;
        return run_tun_worker(cfg_path, ctrl_addr, token, cli.tun_parent_pid);
    }

    let mut cfg = EngineConfig::from_file_or_default(&cfg_path)
        .with_context(|| format!("failed to load config from {}", cfg_path.display()))?;

    if let Some(ref t) = cli.transport {
        cfg.transport = match t.to_ascii_lowercase().as_str() {
            "auto" => TransportMode::Auto,
            "quic" => TransportMode::Quic,
            "tcp" => TransportMode::Tcp,
            other => anyhow::bail!("invalid --transport value: {other} (expected auto|quic|tcp)"),
        };
    }

    if let Some(ref cc) = cli.congestion {
        cfg.congestion = match cc.to_ascii_lowercase().as_str() {
            "auto" => CongestionMode::Auto,
            "brutal" => CongestionMode::Brutal,
            "bbr" => CongestionMode::Bbr,
            other => anyhow::bail!("invalid --congestion value: {other} (expected brutal|bbr)"),
        };
    }

    if let Some(ref m) = cli.mode {
        cfg.routing.mode = match m.to_ascii_lowercase().as_str() {
            "rule" => RouteMode::Rule,
            "global" => RouteMode::Global,
            "direct" => RouteMode::Direct,
            other => anyhow::bail!("invalid --mode value: {other} (expected rule|global|direct)"),
        };
    }

    if let Some(s5) = cli.socks5 {
        cfg.socks5_listen = s5;
    }
    if let Some(http) = cli.http {
        cfg.http_listen = Some(http);
    }
    if let Some(dns) = cli.dns {
        cfg.dns_listen = Some(dns);
    }
    if let Some(api) = cli.api {
        cfg.api_listen = Some(api);
    }

    let log_file_path = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("windhop.log"))
        .unwrap_or_else(|| default_platform_config_dir().join("windhop.log"));
    init_desktop_tracing(&cfg.log_level, Some(&log_file_path));
    raise_fd_limit();
    info!(log_file = %log_file_path.display(), "windhop runtime logging initialized (max 4 MiB rolling)");

    if cli.update_rules {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return rt.block_on(async move {
            let transport = WindhopTransport::new(Arc::new(cfg.clone()))?;
            let report = update_rules(&cfg.routing, Some(transport)).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        });
    }

    if should_run_headless(cli.headless) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let rt_handle = rt.handle().clone();
        rt.block_on(async move {
            let hooks = Arc::new(DesktopPlatformHooks::new());
            let server_ips = if cfg.is_configured() {
                resolve_server_ips(&cfg.server_host()).await
            } else {
                Vec::new()
            };
            let engine = Engine::bind_with_platform_and_path(
                cfg,
                Some(hooks.clone()),
                Some(cfg_path.clone()),
            )
            .await?;

            let sysproxy = Arc::new(SystemProxyManager::new(
                engine.http_local_addr(),
                engine.socks5_local_addr(),
            ));
            let tun = Arc::new(TunManager::new(
                rt_handle,
                engine.outbound().clone(),
                engine.dns_engine().clone(),
                server_ips,
            ));
            hooks.attach(sysproxy, tun, Some(cfg_path));

            if cli.sysproxy {
                if let Err(err) = hooks.set_sysproxy(true) {
                    warn!(error = %err, "failed to enable OS system proxy");
                }
            }

            if cli.tun {
                if let Err(err) = hooks.set_tun(true) {
                    warn!(error = %err, "failed to enable TUN transparent proxy");
                }
            }

            if let Some(api_addr) = engine.api_local_addr() {
                info!(url = %format!("http://{api_addr}/"), "Web Console ready");
            }

            tokio::select! {
                _ = engine.run() => {}
                _ = shutdown_signal() => {}
            }
            hooks.cleanup();
            Ok::<_, anyhow::Error>(())
        })
    } else {
        #[cfg(feature = "tray")]
        {
            // If Windhop is already running in the system tray, double-clicking the app again
            // opens its Web Console immediately instead of failing with a port-in-use error.
            if check_existing_instance(cfg.api_listen.as_deref()) {
                return Ok(());
            }
            run_tray_app(cfg, Some(cfg_path), cli.sysproxy)
        }
        #[cfg(not(feature = "tray"))]
        {
            unreachable!("headless mode is always active when built without the `tray` feature")
        }
    }
}
