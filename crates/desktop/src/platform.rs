//! Desktop platform hooks wiring `windhop-engine`'s Web Console / `/config` API
//! to OS-level System Proxy and `windhop-tun` transparent proxy controllers.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use anyhow::{Result, anyhow};
use windhop_engine::api::PlatformHooks;
use windhop_tun::{TunManager, has_tun_privileges};

#[cfg(target_os = "macos")]
use crate::macos_tun::MacosElevatedTun;
use crate::sysproxy::SystemProxyManager;

struct AttachedControllers {
    sysproxy: Arc<SystemProxyManager>,
    tun: Arc<TunManager>,
    #[cfg(target_os = "macos")]
    macos_tun: MacosElevatedTun,
}

/// Shared desktop controller implementing [`PlatformHooks`] for both the Web Console API
/// and the native system tray.
pub struct DesktopPlatformHooks {
    inner: OnceLock<AttachedControllers>,
}

impl DesktopPlatformHooks {
    pub fn new() -> Self {
        Self {
            inner: OnceLock::new(),
        }
    }

    /// Attaches the bound `SystemProxyManager` and `TunManager` right after `Engine::bind_with_platform`.
    pub fn attach(
        &self,
        sysproxy: Arc<SystemProxyManager>,
        tun: Arc<TunManager>,
        config_path: Option<PathBuf>,
    ) {
        let _ = config_path;
        let _ = self.inner.set(AttachedControllers {
            sysproxy,
            tun,
            #[cfg(target_os = "macos")]
            macos_tun: MacosElevatedTun::new(config_path),
        });
    }

    pub fn sysproxy_manager(&self) -> Option<&Arc<SystemProxyManager>> {
        self.inner.get().map(|c| &c.sysproxy)
    }

    pub fn tun_manager(&self) -> Option<&Arc<TunManager>> {
        self.inner.get().map(|c| &c.tun)
    }

    pub fn sync_tun_route_mode(&self, mode: &str) {
        #[cfg(target_os = "macos")]
        if let Some(ctrl) = self.inner.get() {
            ctrl.macos_tun.sync_route_mode(mode);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = mode;
    }

    /// Disables System Proxy and stops TUN mode cleanly (called on Quit or Ctrl-C).
    pub fn cleanup(&self) {
        if let Some(ctrl) = self.inner.get() {
            let _ = ctrl.sysproxy.disable();
            ctrl.tun.stop();
            #[cfg(target_os = "macos")]
            ctrl.macos_tun.stop();
        }
    }
}

impl Default for DesktopPlatformHooks {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformHooks for DesktopPlatformHooks {
    fn sysproxy_supported(&self) -> bool {
        self.inner.get().is_some()
    }

    fn sysproxy_enabled(&self) -> bool {
        self.inner
            .get()
            .map(|c| c.sysproxy.is_enabled())
            .unwrap_or(false)
    }

    fn set_sysproxy(&self, enable: bool) -> Result<()> {
        let ctrl = self
            .inner
            .get()
            .ok_or_else(|| anyhow!("desktop controllers not yet initialized"))?;
        ctrl.sysproxy.set_enabled(enable)
    }

    fn tun_supported(&self) -> bool {
        self.inner.get().is_some()
    }

    fn tun_enabled(&self) -> bool {
        let Some(ctrl) = self.inner.get() else {
            return false;
        };
        if ctrl.tun.is_running() {
            return true;
        }
        #[cfg(target_os = "macos")]
        if ctrl.macos_tun.is_running() {
            return true;
        }
        false
    }

    fn set_tun(&self, enable: bool) -> Result<()> {
        let ctrl = self
            .inner
            .get()
            .ok_or_else(|| anyhow!("desktop controllers not yet initialized"))?;
        if !enable {
            ctrl.tun.stop();
            #[cfg(target_os = "macos")]
            ctrl.macos_tun.stop();
            return Ok(());
        }
        if has_tun_privileges() {
            return ctrl.tun.start();
        }
        #[cfg(target_os = "macos")]
        {
            return ctrl.macos_tun.start();
        }
        #[cfg(not(target_os = "macos"))]
        {
            ctrl.tun.start()
        }
    }

    fn on_route_mode_changed(&self, mode: windhop_engine::config::RouteMode) {
        let label = match mode {
            windhop_engine::config::RouteMode::Rule => "rule",
            windhop_engine::config::RouteMode::Global => "global",
            windhop_engine::config::RouteMode::Direct => "direct",
        };
        self.sync_tun_route_mode(label);
    }
}
