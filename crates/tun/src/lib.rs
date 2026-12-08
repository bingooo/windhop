//! Cross-platform TUN transparent proxy (`windhop-tun`) backed by `smoltcp`.
//!
//! - Desktop (`feature = "desktop-device"`, enabled by default): creates OS TUN via `tun-rs`
//!   and manages split default routes via [`RouteGuard`] / [`TunManager`].
//! - Mobile/Android (`default-features = false`): directly drives an OS-provided raw TUN file
//!   descriptor via [`start_tun_from_fd`] with zero external C bridge (`hev-socks5-tunnel`) and
//!   zero loopback SOCKS5 hop.

#[cfg(feature = "desktop-device")]
pub mod route;
pub mod stack;

#[cfg(feature = "desktop-device")]
use std::net::IpAddr;
#[cfg(feature = "desktop-device")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "desktop-device")]
use anyhow::{Result, anyhow};
#[cfg(feature = "desktop-device")]
use windhop_engine::dns::DnsEngine;
#[cfg(feature = "desktop-device")]
use windhop_engine::outbound::OutboundManager;
#[cfg(feature = "desktop-device")]
use tokio::runtime::Handle;
#[cfg(feature = "desktop-device")]
use tracing::info;

#[cfg(feature = "desktop-device")]
pub use route::{RouteGuard, has_tun_privileges, privilege_hint};
#[cfg(feature = "desktop-device")]
pub use stack::start_tun;
#[cfg(unix)]
pub use stack::start_tun_from_fd;
pub use stack::{TunConfig, TunHandle};

/// Thread-safe lifecycle controller for desktop TUN mode, usable from both the
/// native system tray (UI thread) and the Web Console `/config` HTTP API (Tokio worker).
#[cfg(feature = "desktop-device")]
pub struct TunManager {
    rt: Handle,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
    exclude_ips: Mutex<Vec<IpAddr>>,
    active: Mutex<Option<TunHandle>>,
}

#[cfg(feature = "desktop-device")]
impl TunManager {
    pub fn new(
        rt: Handle,
        outbound: Arc<OutboundManager>,
        dns: Arc<DnsEngine>,
        exclude_ips: Vec<IpAddr>,
    ) -> Self {
        Self {
            rt,
            outbound,
            dns,
            exclude_ips: Mutex::new(exclude_ips),
            active: Mutex::new(None),
        }
    }

    /// Updates the proxy server IP list excluded from TUN capture (e.g. after switching nodes).
    pub fn set_exclude_ips(&self, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.exclude_ips.lock() {
            *g = ips;
        }
    }

    pub fn is_running(&self) -> bool {
        self.active.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Starts or stops TUN mode synchronously (safe to call from either UI thread or Tokio worker).
    pub fn set_enabled(&self, enable: bool) -> Result<()> {
        if enable {
            self.start()
        } else {
            self.stop();
            Ok(())
        }
    }

    pub fn start(&self) -> Result<()> {
        let mut guard = self
            .active
            .lock()
            .map_err(|_| anyhow!("TUN manager lock poisoned"))?;
        if guard.is_some() {
            return Ok(());
        }

        let mut exclude_ips = self
            .exclude_ips
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        for ip in self.outbound.router.server_ips() {
            if !exclude_ips.contains(&ip) {
                exclude_ips.push(ip);
            }
        }
        let cfg = TunConfig {
            exclude_ips,
            ..TunConfig::default()
        };

        let outbound = Arc::clone(&self.outbound);
        let dns = Arc::clone(&self.dns);
        let rt = self.rt.clone();

        let handle = if Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| rt.block_on(start_tun(cfg, outbound, dns)))?
        } else {
            rt.block_on(start_tun(cfg, outbound, dns))?
        };

        info!(iface = %handle.iface_name(), "TUN transparent proxy enabled");
        *guard = Some(handle);
        Ok(())
    }

    pub fn stop(&self) {
        let handle = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle {
            let iface = handle.iface_name().to_owned();
            let rt = self.rt.clone();
            if Handle::try_current().is_ok() {
                tokio::task::block_in_place(|| rt.block_on(handle.stop()));
            } else {
                rt.block_on(handle.stop());
            }
            info!(iface = %iface, "TUN transparent proxy disabled");
        }
    }
}

#[cfg(feature = "desktop-device")]
impl Drop for TunManager {
    fn drop(&mut self) {
        self.stop();
    }
}
