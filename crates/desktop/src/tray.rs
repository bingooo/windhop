//! Native cross-platform system tray / macOS menu bar application (`tray-icon` + `muda` + `winit`).
//!
//! Runs the OS GUI event loop on the main thread (with `ActivationPolicy::Accessory` on macOS
//! so Windhop lives cleanly in the menu bar without cluttering the Dock), while the Tokio
//! runtime executes `windhop-engine` on background worker threads.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use muda::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use windhop_engine::Engine;
use windhop_engine::api::{PlatformHooks, resolve_server_ips};
use windhop_engine::config::{EngineConfig, RouteMode};
use windhop_engine::transport::{ActiveChannel, WindhopTransport};
use windhop_tun::TunManager;
use tracing::{info, warn};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};
#[cfg(not(target_os = "macos"))]
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
use winit::application::ApplicationHandler;
use winit::event::{StartCause, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::WindowId;

use crate::platform::DesktopPlatformHooks;
use crate::sysproxy::SystemProxyManager;

#[derive(Debug, Clone)]
enum TrayEvent {
    Menu(MenuId),
    #[allow(dead_code)]
    OpenWebUi,
    Tick,
    StatusMessage(String),
    Shutdown,
}

struct SharedAppState {
    rt: tokio::runtime::Handle,
    config: Arc<std::sync::RwLock<EngineConfig>>,
    config_path: Option<PathBuf>,
    outbound: Arc<windhop_engine::outbound::OutboundManager>,
    hooks: Arc<DesktopPlatformHooks>,
    api_url: Option<String>,
}

impl SharedAppState {
    fn persist_config(&self, cfg: &EngineConfig) {
        if let Some(ref path) = self.config_path {
            if let Err(err) = cfg.save_to_file(path) {
                warn!(path = %path.display(), error = %err, "failed to persist tray config change");
            }
        }
    }
}

struct TrayMenuHandles {
    status_item: MenuItem,
    open_webui: MenuId,
    sysproxy_item: CheckMenuItem,
    tun_item: CheckMenuItem,
    mode_rule: CheckMenuItem,
    mode_global: CheckMenuItem,
    mode_direct: CheckMenuItem,
    node_items: Vec<(String, CheckMenuItem)>,
    node_fingerprint: Vec<(String, String)>,
    quit_id: MenuId,
}

struct WindhopTrayApp {
    state: Arc<SharedAppState>,
    proxy: winit::event_loop::EventLoopProxy<TrayEvent>,
    tray_icon: Option<TrayIcon>,
    menu_handles: Option<TrayMenuHandles>,
    _menu: Option<Menu>,
    transient_status: Option<(String, std::time::Instant)>,
}

impl WindhopTrayApp {
    fn build_menu(&self, cfg: &EngineConfig) -> (Menu, TrayMenuHandles) {
        let menu = Menu::new();
        let status_item = MenuItem::new("Windhop · Starting…", false, None);
        let open_webui_item = MenuItem::new(
            "Open Web Console",
            self.state.api_url.is_some(),
            None,
        );
        let open_webui = open_webui_item.id().clone();

        let sysproxy_item = CheckMenuItem::new(
            "System Proxy",
            true,
            self.state.hooks.sysproxy_enabled(),
            None,
        );
        let tun_item = CheckMenuItem::new(
            "TUN Mode",
            true,
            self.state.hooks.tun_enabled(),
            None,
        );

        let mode_submenu = Submenu::new("Mode", true);
        let mode_rule = CheckMenuItem::new(
            "Rule (Smart Split)",
            true,
            cfg.routing.mode == RouteMode::Rule,
            None,
        );
        let mode_global = CheckMenuItem::new(
            "Global (All Proxy)",
            true,
            cfg.routing.mode == RouteMode::Global,
            None,
        );
        let mode_direct = CheckMenuItem::new(
            "Direct (All Direct)",
            true,
            cfg.routing.mode == RouteMode::Direct,
            None,
        );
        let _ = mode_submenu.append_items(&[&mode_rule, &mode_global, &mode_direct]);

        let mut node_items = Vec::new();
        let mut node_fingerprint = Vec::new();
        let nodes_submenu = Submenu::new("Nodes", true);
        if cfg.nodes.is_empty() {
            let empty_item = MenuItem::new("No saved nodes (add in Console)", false, None);
            let _ = nodes_submenu.append(&empty_item);
        } else {
            for node in &cfg.nodes {
                let checked = node.server == cfg.server && node.psk == cfg.psk;
                let item = CheckMenuItem::new(
                    format!("{} ({})", node.name, node.server),
                    true,
                    checked,
                    None,
                );
                let _ = nodes_submenu.append(&item);
                node_items.push((node.name.clone(), item));
                node_fingerprint.push((node.name.clone(), node.server.clone()));
            }
        }

        let quit_item = MenuItem::new("Quit Windhop", true, None);
        let quit_id = quit_item.id().clone();

        let _ = menu.append(&status_item);
        let _ = menu.append(&open_webui_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&sysproxy_item);
        let _ = menu.append(&tun_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&mode_submenu);
        let _ = menu.append(&nodes_submenu);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let handles = TrayMenuHandles {
            status_item,
            open_webui,
            sysproxy_item,
            tun_item,
            mode_rule,
            mode_global,
            mode_direct,
            node_items,
            node_fingerprint,
            quit_id,
        };
        (menu, handles)
    }

    fn init_tray(&mut self) {
        if self.tray_icon.is_some() {
            return;
        }

        let cfg = self
            .state
            .config
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| panic!("config lock poisoned"));

        let (menu, handles) = self.build_menu(&cfg);
        let icon = make_windhop_icon().expect("valid procedural RGBA icon");

        #[allow(unused_mut)]
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            .with_tooltip("Windhop")
            .with_icon(icon);

        #[cfg(target_os = "macos")]
        {
            builder = builder.with_icon_as_template(true);
        }

        match builder.build() {
            Ok(tray) => {
                self.tray_icon = Some(tray);
                self._menu = Some(menu);
                self.menu_handles = Some(handles);
                self.refresh_status();
                info!("native desktop system tray initialized");
            }
            Err(err) => {
                warn!(error = %err, "failed to create native system tray icon");
            }
        }
    }

    fn refresh_status(&mut self) {
        // Live-sync tray `Nodes` submenu whenever nodes are added/edited/deleted in Web Console!
        let cfg_snapshot = self.state.config.read().ok().map(|g| g.clone());
        let rebuild_needed = match (&cfg_snapshot, &self.menu_handles) {
            (Some(cfg), Some(h)) => {
                let current_fp: Vec<(String, String)> = cfg
                    .nodes
                    .iter()
                    .map(|n| (n.name.clone(), n.server.clone()))
                    .collect();
                current_fp != h.node_fingerprint
            }
            _ => false,
        };
        if rebuild_needed {
            if let Some(cfg) = &cfg_snapshot {
                let (new_menu, new_handles) = self.build_menu(cfg);
                if let Some(ref tray) = self.tray_icon {
                    tray.set_menu(Some(Box::new(new_menu.clone())));
                }
                self._menu = Some(new_menu);
                self.menu_handles = Some(new_handles);
            }
        }

        let Some(ref h) = self.menu_handles else {
            return;
        };

        // Update live status line (unless a transient error/notice is currently displayed)
        let show_transient = self
            .transient_status
            .as_ref()
            .map(|(_, until)| until.elapsed() < Duration::from_secs(6))
            .unwrap_or(false);

        if show_transient {
            if let Some((ref msg, _)) = self.transient_status {
                h.status_item.set_text(msg);
            }
        } else {
            self.transient_status = None;
            let is_configured = cfg_snapshot
                .as_ref()
                .map(|c| c.is_configured())
                .unwrap_or(false);
            if !is_configured {
                h.status_item.set_text("Windhop · Not Configured");
            } else if let Ok(transport) = self.state.outbound.current_transport() {
                let telem = transport.telemetry();
                let ch = match telem.channel {
                    ActiveChannel::Quic => "QUIC",
                    ActiveChannel::Tcp => "TCP",
                };
                let rtt = telem
                    .rtt_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "idle".to_owned());
                let snap = self.state.outbound.stats.snapshot(
                    String::new(),
                    self.state.outbound.router.mode(),
                    telem,
                    0,
                    0,
                    self.state.outbound.router.rule_counts(),
                );
                let line = format!(
                    "{ch} · {rtt} · ↓ {}/s ↑ {}/s",
                    fmt_bytes(snap.down_bps),
                    fmt_bytes(snap.up_bps)
                );
                h.status_item.set_text(&line);
                if let Some(ref tray) = self.tray_icon {
                    let _ = tray.set_tooltip(Some(format!("Windhop — {line}")));
                }
            }
        }

        // Sync checkmarks with engine & platform state (so Web Console edits stay in sync!)
        h.sysproxy_item
            .set_checked(self.state.hooks.sysproxy_enabled());
        h.tun_item.set_checked(self.state.hooks.tun_enabled());

        let mode = self.state.outbound.router.mode();
        h.mode_rule.set_checked(mode == RouteMode::Rule);
        h.mode_global.set_checked(mode == RouteMode::Global);
        h.mode_direct.set_checked(mode == RouteMode::Direct);

        if let Some(ref cfg) = cfg_snapshot {
            for (name, item) in &h.node_items {
                if let Some(node) = cfg.nodes.iter().find(|n| &n.name == name) {
                    item.set_checked(node.server == cfg.server && node.psk == cfg.psk);
                }
            }
        }
    }

    fn set_notice(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if let Some(ref h) = self.menu_handles {
            h.status_item.set_text(&msg);
        }
        self.transient_status = Some((msg, std::time::Instant::now()));
    }

    fn handle_menu_id(&mut self, id: MenuId, event_loop: &ActiveEventLoop) {
        let Some(ref h) = self.menu_handles else {
            return;
        };

        if id == h.quit_id {
            info!("Quit selected from tray menu; cleaning up OS proxy & TUN");
            self.state.hooks.cleanup();
            self.tray_icon = None;
            event_loop.exit();
            return;
        }

        if id == h.open_webui {
            if let Some(ref url) = self.state.api_url {
                open_url_in_browser(url);
            }
            return;
        }

        if id == *h.sysproxy_item.id() {
            let target = !self.state.hooks.sysproxy_enabled();
            if let Err(err) = self.state.hooks.set_sysproxy(target) {
                warn!(error = %err, "tray system proxy toggle failed");
                self.set_notice(format!("System Proxy error: {err}"));
            } else {
                self.set_notice(if target {
                    "System Proxy Enabled"
                } else {
                    "System Proxy Disabled"
                });
            }
            self.refresh_status();
            return;
        }

        if id == *h.tun_item.id() {
            let target = !self.state.hooks.tun_enabled();
            if target {
                self.set_notice("Requesting TUN authorization…");
            }
            let hooks = self.state.hooks.clone();
            let proxy = self.proxy.clone();
            // Run on a background thread so macOS Touch ID / password dialog never blocks the menu bar UI loop!
            std::thread::spawn(move || {
                let msg = match hooks.set_tun(target) {
                    Ok(()) => {
                        if target {
                            "TUN Mode Enabled".to_owned()
                        } else {
                            "TUN Mode Disabled".to_owned()
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "tray TUN toggle failed");
                        format!("TUN: {err}")
                    }
                };
                let _ = proxy.send_event(TrayEvent::StatusMessage(msg));
            });
            return;
        }

        if id == *h.mode_rule.id() {
            self.switch_route_mode(RouteMode::Rule);
            return;
        }
        if id == *h.mode_global.id() {
            self.switch_route_mode(RouteMode::Global);
            return;
        }
        if id == *h.mode_direct.id() {
            self.switch_route_mode(RouteMode::Direct);
            return;
        }

        // Check dynamic node items
        let matched_node = h
            .node_items
            .iter()
            .find(|(_, item)| *item.id() == id)
            .map(|(name, _)| name.clone());
        if let Some(node_name) = matched_node {
            self.switch_node(node_name);
        }
    }

    fn switch_route_mode(&mut self, mode: RouteMode) {
        self.state.outbound.router.set_mode(mode);
        self.state.hooks.sync_tun_route_mode(match mode {
            RouteMode::Rule => "rule",
            RouteMode::Global => "global",
            RouteMode::Direct => "direct",
        });
        let snapshot = if let Ok(mut cfg) = self.state.config.write() {
            cfg.routing.mode = mode;
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg) = snapshot {
            self.state.persist_config(&cfg);
        }
        self.set_notice(format!("Mode -> {mode:?}"));
        self.refresh_status();
    }

    fn switch_node(&mut self, node_name: String) {
        let state = Arc::clone(&self.state);
        let rt = state.rt.clone();
        let proxy = self.proxy.clone();
        rt.spawn(async move {
            let updated = {
                let Ok(mut cfg) = state.config.write() else {
                    return;
                };
                let Some(node) = cfg.nodes.iter().find(|n| n.name == node_name).cloned() else {
                    return;
                };
                cfg.server = node.server;
                cfg.tcp_server = node.tcp_server;
                cfg.sni = node.sni;
                cfg.psk = node.psk;
                cfg.max_rx_mbps = node.max_rx_mbps;
                cfg.max_tx_mbps = node.max_tx_mbps;
                cfg.clone()
            };

            state.persist_config(&updated);
            let host = updated.server_host();
            let ips = resolve_server_ips(&host).await;
            let _ = state
                .outbound
                .router
                .reload(&updated.routing, vec![host], ips.clone());
            if let Some(tun) = state.hooks.tun_manager() {
                tun.set_exclude_ips(ips);
            }

            match WindhopTransport::new_with_stats(
                Arc::new(updated),
                Some(state.outbound.stats.clone()),
            ) {
                Ok(t) => {
                    t.start_background().await;
                    if let Ok(mut guard) = state.outbound.transport.write() {
                        *guard = t;
                    }
                    let _ = proxy
                        .send_event(TrayEvent::StatusMessage(format!("Switched -> {node_name}")));
                }
                Err(e) => {
                    let _ = proxy.send_event(TrayEvent::StatusMessage(format!(
                        "Node switch failed: {e}"
                    )));
                }
            }
        });
    }
}

impl ApplicationHandler<TrayEvent> for WindhopTrayApp {
    fn new_events(&mut self, _event_loop: &ActiveEventLoop, cause: StartCause) {
        if cause == StartCause::Init {
            self.init_tray();
        }
    }

    fn resumed(&mut self, _event_loop: &ActiveEventLoop) {
        self.init_tray();
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: TrayEvent) {
        match event {
            TrayEvent::Menu(id) => self.handle_menu_id(id, event_loop),
            TrayEvent::OpenWebUi => {
                if let Some(ref url) = self.state.api_url {
                    open_url_in_browser(url);
                }
            }
            TrayEvent::Tick => self.refresh_status(),
            TrayEvent::StatusMessage(msg) => {
                self.set_notice(msg);
                self.refresh_status();
            }
            TrayEvent::Shutdown => {
                info!("Shutdown signal received; cleaning up OS proxy & TUN");
                self.state.hooks.cleanup();
                self.tray_icon = None;
                event_loop.exit();
            }
        }
    }

    fn window_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        _event: WindowEvent,
    ) {
    }
}

/// Runs the native desktop tray application on the current (main) thread while running
/// `windhop-engine` inside a multi-threaded Tokio runtime.
pub fn run_tray_app(
    cfg: EngineConfig,
    config_path: Option<PathBuf>,
    enable_sysproxy_on_start: bool,
) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let hooks = Arc::new(DesktopPlatformHooks::new());
    let server_host = cfg.server_host();

    let is_configured = cfg.is_configured();
    let auto_sysproxy = is_configured && (cfg.auto_sysproxy || enable_sysproxy_on_start);
    let cfg_path_for_engine = config_path.clone();
    let (engine, server_ips) = rt.block_on(async {
        let ips = if is_configured {
            resolve_server_ips(&server_host).await
        } else {
            Vec::new()
        };
        let engine = Engine::bind_with_platform_and_path(
            cfg,
            Some(hooks.clone()),
            cfg_path_for_engine,
        )
        .await?;
        Ok::<_, anyhow::Error>((engine, ips))
    })?;

    let sysproxy = Arc::new(SystemProxyManager::new(
        engine.http_local_addr(),
        engine.socks5_local_addr(),
    ));
    let tun = Arc::new(TunManager::new(
        rt.handle().clone(),
        engine.outbound().clone(),
        engine.dns_engine().clone(),
        server_ips,
    ));
    hooks.attach(sysproxy, tun, config_path.clone());

    if auto_sysproxy {
        if let Err(err) = hooks.set_sysproxy(true) {
            warn!(error = %err, "failed to auto-enable OS system proxy on startup");
        }
    }

    let api_url = engine
        .api_local_addr()
        .map(|addr| format!("http://{addr}/"));

    // First-run zero-config experience: automatically open Settings in browser so user
    // never needs to touch or locate a config file manually.
    if !is_configured {
        if let Some(ref url) = api_url {
            open_url_in_browser(&format!("{url}#settings"));
        }
    }
    let shared_state = Arc::new(SharedAppState {
        rt: rt.handle().clone(),
        config: engine.config().clone(),
        config_path,
        outbound: engine.outbound().clone(),
        hooks: hooks.clone(),
        api_url,
    });

    // Spawn the Windhop engine listeners on the Tokio runtime
    rt.spawn(async move {
        engine.run().await;
    });

    // Build winit event loop on the main thread (macOS Accessory policy -> menu bar only, no Dock icon)
    #[allow(unused_mut)]
    let mut builder = EventLoop::<TrayEvent>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder
        .build()
        .context("failed to create desktop GUI event loop")?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let proxy_menu = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        let _ = proxy_menu.send_event(TrayEvent::Menu(ev.id));
    }));

    // On Windows/Linux, left-clicking or double-clicking the tray icon opens the Web Console directly.
    #[cfg(not(target_os = "macos"))]
    {
        let proxy_tray = event_loop.create_proxy();
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| match ev {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                let _ = proxy_tray.send_event(TrayEvent::OpenWebUi);
            }
            _ => {}
        }));
    }

    // Graceful OS signal handler so `kill` / logout / Ctrl-C always cleans up OS proxy & TUN
    let proxy_sig = event_loop.create_proxy();
    let hooks_sig = hooks.clone();
    rt.spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();
            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = sigterm { s.recv().await; }
                    else { std::future::pending::<()>().await; }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sigint { s.recv().await; }
                    else { std::future::pending::<()>().await; }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sighup { s.recv().await; }
                    else { std::future::pending::<()>().await; }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        hooks_sig.cleanup();
        let _ = proxy_sig.send_event(TrayEvent::Shutdown);
    });

    // 2-second status ticker for live throughput/RTT & Web Console checkmark sync
    let proxy_tick = event_loop.create_proxy();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if proxy_tick.send_event(TrayEvent::Tick).is_err() {
                break;
            }
        }
    });

    let mut app = WindhopTrayApp {
        state: shared_state,
        proxy: event_loop.create_proxy(),
        tray_icon: None,
        menu_handles: None,
        _menu: None,
        transient_status: None,
    };

    let run_res = event_loop.run_app(&mut app);
    hooks.cleanup();
    drop(rt);
    run_res.context("desktop tray event loop exited with error")
}

/// Opens a URL in the user's default system browser without external crate dependencies
/// (and without flashing a command prompt window on Windows!).
pub fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        const SW_SHOWNORMAL: i32 = 1;
        unsafe {
            ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Returns `true` when Windows taskbar is in Light Mode (so the tray icon draws dark strokes).
/// On macOS, `with_icon_as_template(true)` lets AppKit adapt light/dark menu bars natively.
#[cfg(target_os = "windows")]
fn is_windows_light_taskbar() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "/v",
            "SystemUsesLightTheme",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("0x1"))
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
fn is_windows_light_taskbar() -> bool {
    false
}

/// Generates a crisp 32×32 monochrome laminar Windhop airflow icon
/// (macOS template-adaptive; Windows light/dark taskbar-adaptive).
fn make_windhop_icon() -> Result<Icon> {
    const W: usize = 32;
    const H: usize = 32;
    let mut rgba = vec![0u8; W * H * 4];
    let (fg_r, fg_g, fg_b): (u8, u8, u8) = if is_windows_light_taskbar() {
        (17, 19, 24) // crisp obsidian #111318 on Windows Light taskbar
    } else {
        (255, 255, 255) // pure white on Dark taskbar & macOS template
    };

    let draw_seg = |buf: &mut [u8], x0: f32, y0: f32, x1: f32, y1: f32, radius: f32, opacity: f32| {
        let dx = x1 - x0;
        let dy = y1 - y0;
        let len_sq = dx * dx + dy * dy;
        for y in 0..H {
            for x in 0..W {
                let px = x as f32 + 0.5;
                let py = y as f32 + 0.5;
                let t = if len_sq > 0.0 {
                    (((px - x0) * dx + (py - y0) * dy) / len_sq).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let cx = x0 + t * dx;
                let cy = y0 + t * dy;
                let dist = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
                let cov = ((radius + 0.65 - dist) / 1.3).clamp(0.0, 1.0) * opacity;
                let a = (cov * 255.0).round() as u8;
                if a > 0 {
                    let idx = (y * W + x) * 4;
                    buf[idx] = fg_r;
                    buf[idx + 1] = fg_g;
                    buf[idx + 2] = fg_b;
                    buf[idx + 3] = buf[idx + 3].max(a);
                }
            }
        }
    };

    let draw_cubic = |buf: &mut [u8],
                      p0: (f32, f32),
                      p1: (f32, f32),
                      p2: (f32, f32),
                      p3: (f32, f32),
                      stroke_r: f32,
                      opacity: f32| {
        let steps = 20;
        let mut prev = p0;
        for i in 1..=steps {
            let t = i as f32 / steps as f32;
            let u = 1.0 - t;
            let x = u * u * u * p0.0
                + 3.0 * u * u * t * p1.0
                + 3.0 * u * t * t * p2.0
                + t * t * t * p3.0;
            let y = u * u * u * p0.1
                + 3.0 * u * u * t * p1.1
                + 3.0 * u * t * t * p2.1
                + t * t * t * p3.1;
            draw_seg(buf, prev.0, prev.1, x, y, stroke_r, opacity);
            prev = (x, y);
        }
    };

    // Scale Option 12 coordinates (x: 174..850, y: 298..706) cleanly into 32x32 with crisp air gap
    let pt = |x: f32, y: f32| -> (f32, f32) {
        let scale = 26.5 / 676.0;
        (16.0 + (x - 512.0) * scale, 16.0 + (y - 502.0) * scale)
    };

    // Asymmetric forward-leaning soaring wind-hop crest
    draw_cubic(&mut rgba, pt(174.0, 614.0), pt(336.0, 614.0), pt(416.0, 298.0), pt(564.0, 298.0), 1.45, 1.0);
    draw_cubic(&mut rgba, pt(564.0, 298.0), pt(674.0, 298.0), pt(724.0, 468.0), pt(850.0, 468.0), 1.45, 1.0);

    // Calm flat trailing slipstream
    let (bx0, by0) = pt(276.0, 706.0);
    let (bx1, by1) = pt(788.0, 706.0);
    draw_seg(&mut rgba, bx0, by0, bx1, by1, 1.15, 0.65);

    Icon::from_rgba(rgba, W as u32, H as u32).context("failed to build RGBA tray icon")
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.1} MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.0} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}
