//! Cross-platform OS System Proxy management (macOS `networksetup`, Windows Registry/WinINet, Linux `gsettings`).
//!
//! Includes automatic private/local bypass domains and a `Drop` guard so exiting or Ctrl-C
//! never leaves the user's OS stuck with a dead system proxy!

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "macos")]
use anyhow::{Context, bail};
use anyhow::Result;
#[cfg(target_os = "macos")]
use tracing::debug;
use tracing::{info, warn};

#[cfg(any(target_os = "macos", target_os = "windows"))]
const BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "*.ts.net",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1",
    "fd7a:115c:a1e0::/48",
];

/// Manages OS-level HTTP/HTTPS/SOCKS system proxy state with automatic cleanup.
pub struct SystemProxyManager {
    http_addr: Option<SocketAddr>,
    socks_addr: SocketAddr,
    enabled: AtomicBool,
}

impl SystemProxyManager {
    pub fn new(http_addr: Option<SocketAddr>, socks_addr: SocketAddr) -> Self {
        Self {
            http_addr,
            socks_addr,
            enabled: AtomicBool::new(false),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enable: bool) -> Result<()> {
        if enable {
            self.enable()
        } else {
            self.disable()
        }
    }

    pub fn enable(&self) -> Result<()> {
        let http = self.http_addr;
        let socks = self.socks_addr;
        apply_system_proxy(true, http, socks)?;
        self.enabled.store(true, Ordering::SeqCst);
        info!(?http, %socks, "OS system proxy enabled");
        Ok(())
    }

    pub fn disable(&self) -> Result<()> {
        if !self.enabled.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        apply_system_proxy(false, self.http_addr, self.socks_addr)?;
        info!("OS system proxy disabled and cleaned up");
        Ok(())
    }
}

impl Drop for SystemProxyManager {
    fn drop(&mut self) {
        if self.enabled.load(Ordering::SeqCst) {
            if let Err(err) = self.disable() {
                warn!(error = %err, "failed to clean up OS system proxy on exit");
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn apply_system_proxy(
    enable: bool,
    http_addr: Option<SocketAddr>,
    socks_addr: SocketAddr,
) -> Result<()> {
    use std::process::Command;

    let services = list_macos_active_services()?;
    if services.is_empty() {
        bail!("no active macOS network services found via networksetup");
    }

    for svc in &services {
        if enable {
            // Set bypass domains
            let mut bypass_args = vec!["-setproxybypassdomains", svc.as_str()];
            bypass_args.extend(BYPASS_DOMAINS.iter().copied());
            let _ = Command::new("networksetup").args(&bypass_args).output();

            // Enable HTTP + HTTPS proxy if http_listen is active
            if let Some(http) = http_addr {
                let host = http.ip().to_string();
                let port = http.port().to_string();
                run_networksetup(&["-setwebproxy", svc, &host, &port])?;
                run_networksetup(&["-setsecurewebproxy", svc, &host, &port])?;
                run_networksetup(&["-setwebproxystate", svc, "on"])?;
                run_networksetup(&["-setsecurewebproxystate", svc, "on"])?;
            }

            // Enable SOCKS5 proxy
            let shost = socks_addr.ip().to_string();
            let sport = socks_addr.port().to_string();
            run_networksetup(&["-setsocksfirewallproxy", svc, &shost, &sport])?;
            run_networksetup(&["-setsocksfirewallproxystate", svc, "on"])?;
            debug!(service = %svc, "enabled macOS system proxy");
        } else {
            let _ = run_networksetup(&["-setwebproxystate", svc, "off"]);
            let _ = run_networksetup(&["-setsecurewebproxystate", svc, "off"]);
            let _ = run_networksetup(&["-setsocksfirewallproxystate", svc, "off"]);
            debug!(service = %svc, "disabled macOS system proxy");
        }
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("networksetup")
        .args(args)
        .output()
        .with_context(|| format!("failed to execute networksetup {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("networksetup {:?} failed: {}", args, stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn list_macos_active_services() -> Result<Vec<String>> {
    let out = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .context("failed to run networksetup -listallnetworkservices")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    for line in stdout.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue; // skip disabled services marked with `*`
        }
        // Only touch common primary interfaces (Wi-Fi / Ethernet / USB / Thunderbolt)
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("wi-fi")
            || lower.contains("wifi")
            || lower.contains("ethernet")
            || lower.contains("lan")
            || lower.contains("thunderbolt")
            || lower.contains("usb")
        {
            services.push(trimmed.to_string());
        }
    }
    Ok(services)
}

#[cfg(target_os = "windows")]
fn apply_system_proxy(
    enable: bool,
    http_addr: Option<SocketAddr>,
    socks_addr: SocketAddr,
) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let run_reg = |args: &[&str]| -> Result<()> {
        let _ = Command::new("reg")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        Ok(())
    };

    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if enable {
        let server_str = if let Some(http) = http_addr {
            format!("http={http};https={http};socks={socks_addr}")
        } else {
            format!("socks={socks_addr}")
        };
        let bypass = BYPASS_DOMAINS
            .iter()
            .copied()
            .chain(std::iter::once("<local>"))
            .collect::<Vec<_>>()
            .join(";");

        run_reg(&["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server_str, "/f"])?;
        run_reg(&["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", &bypass, "/f"])?;
        run_reg(&["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])?;
    } else {
        run_reg(&["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])?;
    }

    // Notify WinINet directly via wininet.dll (zero PowerShell / zero console flash!)
    notify_wininet_proxy_changed();
    Ok(())
}

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed() {
    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut core::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut core::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    unsafe {
        InternetSetOptionW(core::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, core::ptr::null_mut(), 0);
        InternetSetOptionW(core::ptr::null_mut(), INTERNET_OPTION_REFRESH, core::ptr::null_mut(), 0);
    }
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn apply_system_proxy(
    enable: bool,
    http_addr: Option<SocketAddr>,
    socks_addr: SocketAddr,
) -> Result<()> {
    use std::process::Command;
    if enable {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .output();
        if let Some(http) = http_addr {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", &http.ip().to_string()])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", &http.port().to_string()])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "host", &http.ip().to_string()])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "port", &http.port().to_string()])
                .output();
        }
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.socks", "host", &socks_addr.ip().to_string()])
            .output();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.socks", "port", &socks_addr.port().to_string()])
            .output();
    } else {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .output();
    }
    Ok(())
}
