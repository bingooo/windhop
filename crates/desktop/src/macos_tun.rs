//! Native macOS elevated TUN worker (`--tun-worker`) launched via macOS's standard
//! Touch ID / Administrator Password prompt (`osascript ... with administrator privileges`).
//!
//! Design:
//! 1. The non-root GUI app (`Windhop.app`) binds a one-shot loopback TCP control listener
//!    with a random 128-bit token and invokes `windhop --tun-worker` via `osascript`.
//! 2. Once approved by Touch ID / system password, the elevated `--tun-worker` opens `utun`
//!    and installs split routes via RAII `RouteGuard`, then connects back to the GUI app's
//!    control socket and reports `READY <iface>`.
//! 3. Keeping the control TCP connection open means:
//!    - Turning TUN OFF requires **no second password prompt** (parent simply sends `STOP\n`).
//!    - Quitting or crashing `Windhop.app` closes the TCP socket immediately, so `--tun-worker`
//!      tears down `utun` and rolls back all macOS routes within milliseconds (zero orphaned routes).

#[cfg(target_os = "macos")]
use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "macos")]
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use anyhow::{anyhow, bail};
use anyhow::{Context, Result};
use tracing::{info, warn};

/// Controller held by the non-root macOS desktop app to manage an elevated `--tun-worker`.
#[cfg(target_os = "macos")]
pub struct MacosElevatedTun {
    config_path: Option<PathBuf>,
    active: Mutex<Option<ActiveWorker>>,
    running: AtomicBool,
}

#[cfg(target_os = "macos")]
struct ActiveWorker {
    ctrl_stream: TcpStream,
    iface_name: String,
}

#[cfg(target_os = "macos")]
impl MacosElevatedTun {
    pub fn new(config_path: Option<PathBuf>) -> Self {
        Self {
            config_path,
            active: Mutex::new(None),
            running: AtomicBool::new(false),
        }
    }

    pub fn is_running(&self) -> bool {
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        // Check if the elevated worker unexpectedly closed the control socket.
        if let Ok(mut guard) = self.active.lock() {
            if let Some(ref mut w) = *guard {
                let _ = w.ctrl_stream.set_nonblocking(true);
                let mut peek = [0u8; 1];
                let alive = match w.ctrl_stream.peek(&mut peek) {
                    Ok(0) => false,
                    Ok(_) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
                    Err(_) => false,
                };
                let _ = w.ctrl_stream.set_nonblocking(false);
                if !alive {
                    *guard = None;
                    self.running.store(false, Ordering::Release);
                    return false;
                }
                return true;
            }
        }
        self.running.store(false, Ordering::Release);
        false
    }

    /// Prompts macOS native Touch ID / Administrator Password dialog and starts `--tun-worker`.
    pub fn start(&self) -> Result<()> {
        let mut guard = self
            .active
            .lock()
            .map_err(|_| anyhow!("macOS TUN controller lock poisoned"))?;
        if guard.is_some() && self.running.load(Ordering::Acquire) {
            return Ok(());
        }

        let cfg_path = self
            .config_path
            .as_ref()
            .ok_or_else(|| anyhow!("cannot launch elevated TUN worker without a client.toml path"))?;
        let exe_path = std::env::current_exe().context("failed to locate current windhop binary")?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .context("failed to bind macOS TUN control listener")?;
        let ctrl_addr = listener.local_addr()?;
        let token = generate_token();
        let parent_pid = std::process::id();

        let shell_cmd = format!(
            "{} --tun-worker --config {} --tun-ctrl {} --tun-token {} --tun-parent-pid {} >/tmp/windhop-tun.log 2>&1 &",
            shell_quote(&exe_path.to_string_lossy()),
            shell_quote(&cfg_path.to_string_lossy()),
            ctrl_addr,
            token,
            parent_pid,
        );
        let osa_script = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&shell_cmd)
        );

        info!("requesting macOS administrator authorization for TUN mode");
        let output = std::process::Command::new("osascript")
            .args(["-e", &osa_script])
            .output()
            .context("failed to invoke macOS osascript authorization dialog")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("cancel") {
                bail!("已取消管理员授权");
            }
            bail!("管理员授权失败: {}", stderr.trim());
        }

        // Wait up to 12 seconds for the elevated `--tun-worker` to bring up `utun` and connect back.
        listener.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        bail!("TUN 服务启动超时，请检查 /tmp/windhop-tun.log");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.into()),
            }
        };

        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;

        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .context("elevated TUN worker closed before signaling readiness")?;
        let trimmed = line.trim();

        let expected_prefix = format!("AUTH {token} ");
        let rest = trimmed
            .strip_prefix(&expected_prefix)
            .ok_or_else(|| anyhow!("invalid TUN worker handshake response"))?;

        if let Some(err_msg) = rest.strip_prefix("ERR ") {
            bail!("TUN 启动失败: {err_msg}");
        }
        let iface_name = rest
            .strip_prefix("READY ")
            .ok_or_else(|| anyhow!("unexpected TUN worker status: {rest}"))?
            .to_string();

        stream.set_read_timeout(None)?;
        info!(iface = %iface_name, "macOS elevated TUN worker connected and active");
        *guard = Some(ActiveWorker {
            ctrl_stream: stream,
            iface_name,
        });
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    /// Sends a routing mode sync command (`rule` / `global` / `direct`) to the elevated worker.
    pub fn sync_route_mode(&self, mode: &str) {
        if let Ok(mut guard) = self.active.lock() {
            if let Some(ref mut w) = *guard {
                let _ = writeln!(w.ctrl_stream, "MODE {mode}");
                let _ = w.ctrl_stream.flush();
            }
        }
    }

    /// Cleanly stops the elevated `--tun-worker` with ZERO password prompt.
    pub fn stop(&self) {
        let worker = self.active.lock().ok().and_then(|mut g| g.take());
        self.running.store(false, Ordering::Release);
        if let Some(mut w) = worker {
            let _ = writeln!(w.ctrl_stream, "STOP");
            let _ = w.ctrl_stream.flush();
            let _ = w.ctrl_stream.shutdown(std::net::Shutdown::Both);
            info!(iface = %w.iface_name, "stopped macOS elevated TUN worker");
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosElevatedTun {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(target_os = "macos")]
fn getrandom_bytes(dst: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(dst)
}

/// Entrypoint for the elevated `windhop --tun-worker` process.
pub fn run_tun_worker(
    config_path: PathBuf,
    ctrl_addr: String,
    token: String,
    parent_pid: Option<u32>,
) -> Result<()> {
    use windhop_engine::Engine;
    use windhop_engine::api::resolve_server_ips;
    use windhop_engine::config::{EngineConfig, RouteMode};
    use windhop_tun::{TunConfig, start_tun};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::TcpStream as TokioTcpStream;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime for TUN worker")?;

    rt.block_on(async move {
        let mut ctrl = TokioTcpStream::connect(&ctrl_addr)
            .await
            .with_context(|| format!("failed to connect to parent TUN controller at {ctrl_addr}"))?;

        let mut cfg = match EngineConfig::from_file(&config_path) {
            Ok(c) => c,
            Err(e) => {
                let _ = ctrl
                    .write_all(format!("AUTH {token} ERR config load failed: {e}\n").as_bytes())
                    .await;
                return Err(e);
            }
        };

        // Avoid binding any local proxy/API ports in the elevated TUN worker.
        cfg.socks5_listen = "127.0.0.1:0".to_string();
        cfg.http_listen = None;
        cfg.dns_listen = None;
        cfg.api_listen = None;
        cfg.auto_sysproxy = false;

        let server_ips = resolve_server_ips(&cfg.server_host()).await;
        let engine = match Engine::bind(cfg).await {
            Ok(e) => e,
            Err(e) => {
                let _ = ctrl
                    .write_all(format!("AUTH {token} ERR engine init failed: {e}\n").as_bytes())
                    .await;
                return Err(e);
            }
        };

        let outbound = engine.outbound().clone();
        let dns = engine.dns_engine().clone();

        let tun_cfg = TunConfig {
            exclude_ips: server_ips,
            ..TunConfig::default()
        };
        let handle = match start_tun(tun_cfg, outbound.clone(), dns).await {
            Ok(h) => h,
            Err(e) => {
                let _ = ctrl
                    .write_all(format!("AUTH {token} ERR {e}\n").as_bytes())
                    .await;
                return Err(e);
            }
        };

        let iface = handle.iface_name().to_owned();
        ctrl.write_all(format!("AUTH {token} READY {iface}\n").as_bytes())
            .await?;
        ctrl.flush().await?;
        info!(iface = %iface, "elevated TUN worker running");

        let (ctrl_r, _ctrl_w) = ctrl.into_split();
        let mut lines = TokioBufReader::new(ctrl_r).lines();

        // Wait until parent sends STOP, closes control socket, or exits.
        loop {
            tokio::select! {
                line_res = lines.next_line() => {
                    match line_res {
                        Ok(Some(cmd)) => {
                            let cmd = cmd.trim();
                            if cmd == "STOP" {
                                info!("received STOP from parent; shutting down TUN worker");
                                break;
                            }
                            if let Some(m) = cmd.strip_prefix("MODE ") {
                                let mode = match m {
                                    "rule" => Some(RouteMode::Rule),
                                    "global" => Some(RouteMode::Global),
                                    "direct" => Some(RouteMode::Direct),
                                    _ => None,
                                };
                                if let Some(rm) = mode {
                                    outbound.router.set_mode(rm);
                                    info!(?rm, "synced routing mode in elevated TUN worker");
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            info!("parent control socket closed; shutting down TUN worker");
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(750)) => {
                    if let Some(pid) = parent_pid {
                        if !is_pid_alive(pid) {
                            warn!(pid, "parent GUI process exited; tearing down TUN routes cleanly");
                            break;
                        }
                    }
                }
            }
        }

        handle.stop().await;
        info!("elevated TUN worker stopped and routes restored");
        Ok(())
    })
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}
