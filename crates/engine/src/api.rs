//! Local loopback control & observability HTTP API (Phase 2.3):
//! - `GET  /stats`         -> real-time JSON telemetry (speeds, total bytes, channel, RTT, loss, conns, DNS cache)
//! - `GET  /logs`          -> JSON array of recent routing/connection events
//! - `GET  /logs?stream=1` -> Server-Sent Events (SSE) real-time log stream
//! - `GET  /config`        -> JSON summary of current config & available nodes (PSK redacted)
//! - `POST /config`        -> hot-switch `route_mode`, `transport`, or named `node` profile
//! - `POST /rules/reload`  -> hot-reload external domain/IP rule files from disk

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::config::{CongestionMode, EngineConfig, NodeProfile, RouteMode, TransportMode};
use crate::dns::DnsEngine;
use crate::router::Router;
use crate::router::updater::{ensure_reject_list_downloaded, rules_need_update, update_rules};
use crate::stats::StatsRegistry;
use crate::transport::WindhopTransport;

const WEBUI_HTML: &str = include_str!("webui.html");

/// Optional desktop/platform control hooks exposed to the Web Console & `/config` API
/// (e.g. macOS/Windows System Proxy & TUN mode toggles).
pub trait PlatformHooks: Send + Sync {
    fn sysproxy_supported(&self) -> bool {
        false
    }
    fn sysproxy_enabled(&self) -> bool {
        false
    }
    fn set_sysproxy(&self, _enable: bool) -> Result<()> {
        Err(anyhow!("system proxy control not available in headless mode"))
    }

    fn tun_supported(&self) -> bool {
        false
    }
    fn tun_enabled(&self) -> bool {
        false
    }
    fn set_tun(&self, _enable: bool) -> Result<()> {
        Err(anyhow!("TUN mode not available in headless mode"))
    }
    fn on_route_mode_changed(&self, _mode: RouteMode) {}
}

/// Shared handle allowing the API server to inspect and hot-update engine state.
pub struct ApiContext {
    pub config: Arc<RwLock<EngineConfig>>,
    pub config_path: Option<PathBuf>,
    pub router: Arc<Router>,
    pub transport: Arc<RwLock<Arc<WindhopTransport>>>,
    pub dns: Arc<DnsEngine>,
    pub stats: Arc<StatsRegistry>,
    pub platform: Option<Arc<dyn PlatformHooks>>,
}

#[derive(Debug, Serialize)]
struct NodeSummary {
    name: String,
    server: String,
    sni: String,
    active: bool,
}

#[derive(Debug, Deserialize)]
struct AddNodeInput {
    #[serde(default)]
    original_name: Option<String>,
    name: String,
    server: String,
    #[serde(default)]
    psk: String,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    activate: bool,
}

#[derive(Debug, Serialize)]
struct ConfigView {
    configured: bool,
    server: String,
    tcp_server: Option<String>,
    sni: String,
    psk_set: bool,
    congestion: CongestionMode,
    max_rx_mbps: u64,
    max_tx_mbps: u64,
    socks5_listen: String,
    http_listen: Option<String>,
    dns_listen: Option<String>,
    api_listen: Option<String>,
    auto_sysproxy: bool,
    transport: TransportMode,
    route_mode: RouteMode,
    sniffing: bool,
    enable_adblock: bool,
    auto_update_rules: bool,
    direct_domains: Vec<String>,
    proxy_domains: Vec<String>,
    sysproxy_supported: bool,
    sysproxy_enabled: bool,
    tun_supported: bool,
    tun_enabled: bool,
    config_path: Option<String>,
    persisted: bool,
    restart_required: bool,
    nodes: Vec<String>,
    node_list: Vec<NodeSummary>,
}

#[derive(Debug, Deserialize)]
struct ConfigPatch {
    route_mode: Option<RouteMode>,
    transport: Option<TransportMode>,
    enable_adblock: Option<bool>,
    auto_sysproxy: Option<bool>,
    sysproxy_enabled: Option<bool>,
    tun_enabled: Option<bool>,
    socks5_listen: Option<String>,
    http_listen: Option<String>,
    api_listen: Option<String>,
    node: Option<String>,
    add_node: Option<AddNodeInput>,
    save_node_name: Option<String>,
    delete_node_name: Option<String>,
    server: Option<String>,
    psk: Option<String>,
    sni: Option<String>,
    congestion: Option<CongestionMode>,
    max_rx_mbps: Option<u64>,
    max_tx_mbps: Option<u64>,
    direct_domains: Option<Vec<String>>,
    proxy_domains: Option<Vec<String>>,
}

/// Loopback HTTP/1.1 control & telemetry API server.
pub struct ApiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    ctx: Arc<ApiContext>,
}

impl ApiServer {
    pub async fn bind(listen_addr: &str, ctx: Arc<ApiContext>) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind API server on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            ctx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) {
        info!(addr = %self.local_addr, "control & observability HTTP API started (/stats, /logs, /config)");
        loop {
            match self.listener.accept().await {
                Ok((stream, peer)) => {
                    let ctx = self.ctx.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_api_request(stream, ctx).await {
                            debug!(%peer, error = %err, "API request ended");
                        }
                    });
                }
                Err(err) => {
                    warn!(error = %err, "API accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

async fn handle_api_request(mut stream: TcpStream, ctx: Arc<ApiContext>) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
            .await
            .context("API request header timed out")??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32 * 1024 {
            write_json(&mut stream, 413, &serde_json::json!({"error": "request too large"})).await?;
            return Ok(());
        }
    };

    let head = std::str::from_utf8(&buf[..header_end]).context("invalid UTF-8 API request")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len && body.len() < 64 * 1024 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    // Handle CORS preflight cleanly for Phase 3 embedded WebUI
    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                    Access-Control-Allow-Headers: Content-Type\r\n\
                    Connection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_html(&mut stream, WEBUI_HTML).await?;
        }
        ("GET", "/stats") => {
            let server = ctx
                .config
                .read()
                .map(|c| c.server.clone())
                .unwrap_or_default();
            let telemetry = ctx
                .transport
                .read()
                .map(|t| t.telemetry())
                .map_err(|_| anyhow!("transport lock poisoned"))?;
            let snap = ctx.stats.snapshot(
                server,
                ctx.router.mode(),
                telemetry,
                ctx.dns.cache_len(),
                ctx.dns.ip_domain_map().len(),
                ctx.router.rule_counts(),
            );
            write_json(&mut stream, 200, &snap).await?;
        }
        ("GET", "/logs") => {
            if query.contains("stream=1") {
                let header = "HTTP/1.1 200 OK\r\n\
                              Content-Type: text/event-stream\r\n\
                              Cache-Control: no-cache\r\n\
                              Access-Control-Allow-Origin: *\r\n\
                              Connection: keep-alive\r\n\r\n";
                stream.write_all(header.as_bytes()).await?;

                // Send recent backlog first, then stream live events.
                for entry in ctx.stats.recent_logs() {
                    let line = format!("data: {}\n\n", serde_json::to_string(&entry)?);
                    if stream.write_all(line.as_bytes()).await.is_err() {
                        return Ok(());
                    }
                }
                let mut rx = ctx.stats.subscribe_logs();
                loop {
                    match rx.recv().await {
                        Ok(entry) => {
                            let line = format!("data: {}\n\n", serde_json::to_string(&entry)?);
                            if stream.write_all(line.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            } else {
                let entries = ctx.stats.recent_logs();
                write_json(&mut stream, 200, &entries).await?;
            }
        }
        ("GET", "/config") => {
            let view = build_config_view(&ctx, false, false)?;
            write_json(&mut stream, 200, &view).await?;
        }
        ("POST", "/config") => {
            let patch: ConfigPatch = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(err) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error": format!("invalid JSON: {err}")}),
                    )
                    .await?;
                    return Ok(());
                }
            };

            match apply_config_patch(&ctx, patch).await {
                Ok(view) => write_json(&mut stream, 200, &view).await?,
                Err(err) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error": err.to_string()}),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/open-config-dir") => {
            let dir = ctx
                .config_path
                .as_ref()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_else(crate::config::default_platform_config_dir);
            let _ = std::fs::create_dir_all(&dir);
            match open_directory_in_os(&dir) {
                Ok(()) => {
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({"status": "opened", "path": dir.to_string_lossy()}),
                    )
                    .await?;
                }
                Err(err) => {
                    write_json(
                        &mut stream,
                        500,
                        &serde_json::json!({"error": err.to_string()}),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/rules/reload") => {
            let (routing_cfg, server_host) = {
                let c = ctx
                    .config
                    .read()
                    .map_err(|_| anyhow!("config lock poisoned"))?;
                (c.routing.clone(), c.server_host())
            };
            let server_ips = resolve_server_ips(&server_host).await;
            ctx.router
                .reload(&routing_cfg, vec![server_host], server_ips)?;
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "status": "reloaded",
                    "rules": ctx.router.rule_counts()
                }),
            )
            .await?;
        }
        ("POST", "/rules/update") => {
            let (routing_cfg, server_host) = {
                let c = ctx
                    .config
                    .read()
                    .map_err(|_| anyhow!("config lock poisoned"))?;
                (c.routing.clone(), c.server_host())
            };
            let transport = ctx
                .transport
                .read()
                .map(|g| Arc::clone(&g))
                .ok();
            match update_rules(&routing_cfg, transport).await {
                Ok(report) => {
                    let server_ips = resolve_server_ips(&server_host).await;
                    ctx.router
                        .reload(&routing_cfg, vec![server_host], server_ips)?;
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({
                            "status": "updated",
                            "download": report,
                            "rules": ctx.router.rule_counts()
                        }),
                    )
                    .await?;
                }
                Err(err) => {
                    write_json(
                        &mut stream,
                        500,
                        &serde_json::json!({"error": err.to_string()}),
                    )
                    .await?;
                }
            }
        }
        _ => {
            write_json(&mut stream, 404, &serde_json::json!({"error": "not found"})).await?;
        }
    }

    Ok(())
}

fn build_config_view(
    ctx: &ApiContext,
    persisted: bool,
    restart_required: bool,
) -> Result<ConfigView> {
    let c = ctx
        .config
        .read()
        .map_err(|_| anyhow!("config lock poisoned"))?;
    let (sysproxy_supported, sysproxy_enabled, tun_supported, tun_enabled) =
        if let Some(ref p) = ctx.platform {
            (
                p.sysproxy_supported(),
                p.sysproxy_enabled(),
                p.tun_supported(),
                p.tun_enabled(),
            )
        } else {
            (false, false, false, false)
        };
    Ok(ConfigView {
        configured: c.is_configured(),
        server: c.server.clone(),
        tcp_server: c.tcp_server.clone(),
        // Keep SNI blank unless the user explicitly configured a custom override;
        // never auto-populate `effective_sni()` here so changing `server` never leaves stale SNI!
        sni: c.sni.clone().unwrap_or_default(),
        psk_set: !c.psk.is_empty(),
        congestion: c.congestion,
        max_rx_mbps: c.max_rx_mbps,
        max_tx_mbps: c.max_tx_mbps,
        socks5_listen: c.socks5_listen.clone(),
        http_listen: c.http_listen.clone(),
        dns_listen: c.dns_listen.clone(),
        api_listen: c.api_listen.clone(),
        auto_sysproxy: c.auto_sysproxy,
        transport: c.transport,
        route_mode: ctx.router.mode(),
        sniffing: c.routing.sniffing,
        enable_adblock: c.routing.enable_adblock,
        auto_update_rules: c.routing.auto_update_rules,
        direct_domains: c.routing.direct_domains.clone(),
        proxy_domains: c.routing.proxy_domains.clone(),
        sysproxy_supported,
        sysproxy_enabled,
        tun_supported,
        tun_enabled,
        config_path: ctx
            .config_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        persisted,
        restart_required,
        nodes: c.nodes.iter().map(|n| n.name.clone()).collect(),
        node_list: c
            .nodes
            .iter()
            .map(|n| NodeSummary {
                name: n.name.clone(),
                server: n.server.clone(),
                sni: n.sni.clone().unwrap_or_default(),
                active: n.server == c.server && n.psk == c.psk,
            })
            .collect(),
    })
}

fn normalize_local_listen(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let normalized = if let Ok(port) = trimmed.parse::<u16>() {
        if port == 0 {
            anyhow::bail!("listen port must be between 1 and 65535");
        }
        format!("127.0.0.1:{port}")
    } else {
        trimmed.to_string()
    };
    let _: SocketAddr = normalized
        .parse()
        .with_context(|| format!("invalid listen address: {trimmed} (use port or ip:port)"))?;
    Ok(normalized)
}

async fn apply_config_patch(ctx: &ApiContext, patch: ConfigPatch) -> Result<ConfigView> {
    if let Some(enable) = patch.sysproxy_enabled {
        let p = ctx
            .platform
            .as_ref()
            .ok_or_else(|| anyhow!("system proxy control not available"))?;
        p.set_sysproxy(enable)?;
    }
    if let Some(enable) = patch.tun_enabled {
        let p = ctx
            .platform
            .as_ref()
            .cloned()
            .ok_or_else(|| anyhow!("TUN mode control not available"))?;
        tokio::task::spawn_blocking(move || p.set_tun(enable))
            .await
            .map_err(|e| anyhow!("TUN task panicked: {e}"))??;
    }

    let mut need_transport_rebuild = false;
    let mut need_persist = false;
    let mut restart_required = false;
    let mut updated_cfg = {
        let c = ctx
            .config
            .read()
            .map_err(|_| anyhow!("config lock poisoned"))?;
        c.clone()
    };
    let was_configured = updated_cfg.is_configured();

    if let Some(auto_sp) = patch.auto_sysproxy {
        if updated_cfg.auto_sysproxy != auto_sp {
            updated_cfg.auto_sysproxy = auto_sp;
            need_persist = true;
        }
    }

    if let Some(ref raw) = patch.socks5_listen {
        let norm = normalize_local_listen(raw)?;
        if norm.is_empty() {
            anyhow::bail!("SOCKS5 listen port cannot be empty");
        }
        if norm != updated_cfg.socks5_listen {
            updated_cfg.socks5_listen = norm;
            need_persist = true;
            restart_required = true;
        }
    }

    if let Some(ref raw) = patch.http_listen {
        let norm = normalize_local_listen(raw)?;
        let next = if norm.is_empty() { None } else { Some(norm) };
        if next != updated_cfg.http_listen {
            updated_cfg.http_listen = next;
            need_persist = true;
            restart_required = true;
        }
    }

    if let Some(ref raw) = patch.api_listen {
        let norm = normalize_local_listen(raw)?;
        let next = if norm.is_empty() { None } else { Some(norm) };
        if next != updated_cfg.api_listen {
            updated_cfg.api_listen = next;
            need_persist = true;
            restart_required = true;
        }
    }

    let mut need_router_reload = false;
    if let Some(mode) = patch.route_mode {
        if updated_cfg.routing.mode != mode {
            updated_cfg.routing.mode = mode;
            need_persist = true;
        }
        ctx.router.set_mode(mode);
        if let Some(ref p) = ctx.platform {
            p.on_route_mode_changed(mode);
        }
        info!(?mode, "hot-switched routing mode via /config");
    }

    if let Some(adblock) = patch.enable_adblock {
        if updated_cfg.routing.enable_adblock != adblock {
            updated_cfg.routing.enable_adblock = adblock;
            need_router_reload = true;
            need_persist = true;
            info!(adblock, "hot-toggled adblock via /config");
        }
    }

    if let Some(direct_domains) = patch.direct_domains {
        let cleaned: Vec<String> = direct_domains
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();
        if cleaned != updated_cfg.routing.direct_domains {
            updated_cfg.routing.direct_domains = cleaned;
            need_router_reload = true;
            need_persist = true;
        }
    }

    if let Some(proxy_domains) = patch.proxy_domains {
        let cleaned: Vec<String> = proxy_domains
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect();
        if cleaned != updated_cfg.routing.proxy_domains {
            updated_cfg.routing.proxy_domains = cleaned;
            need_router_reload = true;
            need_persist = true;
        }
    }

    if let Some(ref node_name) = patch.node {
        let profile = updated_cfg
            .nodes
            .iter()
            .find(|n| n.name == *node_name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown node profile: {node_name}"))?;
        updated_cfg.apply_node_profile(&profile);
        need_transport_rebuild = true;
        need_persist = true;
        info!(node = %node_name, server = %updated_cfg.server, "hot-switching active node via /config");
    }

    if let Some(srv) = patch.server {
        let trimmed = srv.trim();
        if !trimmed.is_empty() && trimmed != updated_cfg.server {
            updated_cfg.server = trimmed.to_string();
            need_transport_rebuild = true;
            need_persist = true;
        }
    }
    if let Some(psk) = patch.psk {
        let trimmed = psk.trim();
        if !trimmed.is_empty() && trimmed != updated_cfg.psk {
            updated_cfg.psk = trimmed.to_string();
            need_transport_rebuild = true;
            need_persist = true;
        }
    }
    if let Some(sni) = patch.sni {
        let trimmed = sni.trim();
        let new_sni = if trimmed.is_empty() || trimmed == updated_cfg.server_host() {
            None
        } else {
            Some(trimmed.to_string())
        };
        if new_sni != updated_cfg.sni {
            updated_cfg.sni = new_sni;
            need_transport_rebuild = true;
            need_persist = true;
        }
    }
    if let Some(cc) = patch.congestion {
        if cc != updated_cfg.congestion {
            updated_cfg.congestion = cc;
            need_transport_rebuild = true;
            need_persist = true;
        }
    }
    if let Some(rx) = patch.max_rx_mbps {
        if rx > 0 && rx != updated_cfg.max_rx_mbps {
            updated_cfg.max_rx_mbps = rx;
            updated_cfg.max_rx_bps = None;
            need_transport_rebuild = true;
            need_persist = true;
        }
    }
    if let Some(tx) = patch.max_tx_mbps {
        if tx > 0 && tx != updated_cfg.max_tx_mbps {
            updated_cfg.max_tx_mbps = tx;
            updated_cfg.max_tx_bps = None;
            need_transport_rebuild = true;
            need_persist = true;
        }
    }

    if let Some(tmode) = patch.transport {
        if tmode != updated_cfg.transport {
            updated_cfg.transport = tmode;
            need_transport_rebuild = true;
            need_persist = true;
            info!(?tmode, "hot-switching transport mode via /config");
        }
    }

    if let Some(add) = patch.add_node {
        let name = add.name.trim();
        let server = add.server.trim();
        let lookup_name = add
            .original_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        if name.is_empty() || server.is_empty() {
            anyhow::bail!("node name and server address are required");
        }

        let existing_idx = updated_cfg.nodes.iter().position(|n| n.name == lookup_name);
        let was_active = existing_idx
            .map(|i| {
                let n = &updated_cfg.nodes[i];
                n.server == updated_cfg.server && n.psk == updated_cfg.psk
            })
            .unwrap_or(false);

        let psk_input = add.psk.trim();
        let effective_psk = if !psk_input.is_empty() {
            psk_input.to_string()
        } else if let Some(idx) = existing_idx {
            updated_cfg.nodes[idx].psk.clone()
        } else {
            anyhow::bail!("password (PSK) is required for a new node");
        };

        let effective_sni = add
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let profile = NodeProfile {
            name: name.to_string(),
            server: server.to_string(),
            tcp_server: existing_idx.and_then(|i| updated_cfg.nodes[i].tcp_server.clone()),
            sni: effective_sni,
            psk: effective_psk,
            auth_path: updated_cfg.auth_path.clone(),
            transport: updated_cfg.transport,
            congestion: updated_cfg.congestion,
            max_rx_mbps: updated_cfg.max_rx_mbps,
            max_tx_mbps: updated_cfg.max_tx_mbps,
        };

        if let Some(idx) = existing_idx {
            updated_cfg.nodes[idx] = profile.clone();
            // Deduplicate if renamed onto another existing name
            if lookup_name != name {
                let mut kept_target = false;
                updated_cfg.nodes.retain(|n| {
                    if n.name == name {
                        if !kept_target {
                            kept_target = true;
                            true
                        } else {
                            false
                        }
                    } else {
                        true
                    }
                });
            }
        } else if let Some(existing) = updated_cfg.nodes.iter_mut().find(|n| n.name == name) {
            *existing = profile.clone();
        } else {
            updated_cfg.nodes.push(profile.clone());
        }

        if add.activate || was_active || !updated_cfg.is_configured() {
            updated_cfg.apply_node_profile(&profile);
            need_transport_rebuild = true;
        }
        need_persist = true;
    }

    if let Some(name) = patch.save_node_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            let profile = NodeProfile {
                name: trimmed.to_string(),
                server: updated_cfg.server.clone(),
                tcp_server: updated_cfg.tcp_server.clone(),
                sni: updated_cfg.sni.clone(),
                psk: updated_cfg.psk.clone(),
                auth_path: updated_cfg.auth_path.clone(),
                transport: updated_cfg.transport,
                congestion: updated_cfg.congestion,
                max_rx_mbps: updated_cfg.max_rx_mbps,
                max_tx_mbps: updated_cfg.max_tx_mbps,
            };
            if let Some(existing) = updated_cfg.nodes.iter_mut().find(|n| n.name == trimmed) {
                *existing = profile;
            } else {
                updated_cfg.nodes.push(profile);
            }
            need_persist = true;
        }
    }

    if let Some(name) = patch.delete_node_name {
        let before = updated_cfg.nodes.len();
        updated_cfg.nodes.retain(|n| n.name != name.trim());
        if updated_cfg.nodes.len() != before {
            need_persist = true;
        }
    }

    if updated_cfg.is_configured() {
        updated_cfg.validate()?;
    } else {
        updated_cfg.validate_allow_unconfigured()?;
    }

    if need_transport_rebuild {
        let new_transport = WindhopTransport::new_with_stats(
            Arc::new(updated_cfg.clone()),
            Some(ctx.stats.clone()),
        )?;
        new_transport.start_background().await;
        if let Ok(mut t_guard) = ctx.transport.write() {
            *t_guard = new_transport;
        }
    }

    if need_transport_rebuild || need_router_reload {
        if updated_cfg.is_configured() {
            let server_host = updated_cfg.server_host();
            let server_ips = resolve_server_ips(&server_host).await;
            ctx.router
                .reload(&updated_cfg.routing, vec![server_host], server_ips)?;
        } else {
            ctx.router.reload(&updated_cfg.routing, Vec::new(), Vec::new())?;
        }
        ctx.dns.clear_cache();

        if updated_cfg.routing.enable_adblock && updated_cfg.is_configured() {
            let routing_bg = updated_cfg.routing.clone();
            let server_host_bg = updated_cfg.server_host();
            let transport_bg = ctx.transport.read().ok().map(|g| Arc::clone(&g));
            let router_bg = ctx.router.clone();
            let dns_bg = ctx.dns.clone();
            tokio::spawn(async move {
                match ensure_reject_list_downloaded(&routing_bg, transport_bg).await {
                    Ok(true) => {
                        let server_ips = resolve_server_ips(&server_host_bg).await;
                        let _ = router_bg.reload(&routing_bg, vec![server_host_bg], server_ips);
                        dns_bg.clear_cache();
                    }
                    Ok(false) => {}
                    Err(err) => warn!(error = %err, "background adblock reject-list download failed"),
                }
            });
        }
    }

    // First-time configuration completed via Web Console:
    // 1) Auto-enable OS system proxy if `auto_sysproxy` is on.
    // 2) Silently download split routing rules in the background if missing/stale.
    let became_configured = !was_configured && updated_cfg.is_configured();
    if became_configured {
        if updated_cfg.auto_sysproxy {
            if let Some(ref p) = ctx.platform {
                if p.sysproxy_supported() && !p.sysproxy_enabled() {
                    if let Err(err) = p.set_sysproxy(true) {
                        warn!(error = %err, "failed to auto-enable OS system proxy after initial setup");
                    }
                }
            }
        }
        if updated_cfg.routing.auto_update_rules && rules_need_update(&updated_cfg.routing) {
            let routing_bg = updated_cfg.routing.clone();
            let server_host_bg = updated_cfg.server_host();
            let transport_bg = ctx.transport.read().ok().map(|g| Arc::clone(&g));
            let router_bg = ctx.router.clone();
            tokio::spawn(async move {
                info!("initial configuration saved; silently updating routing rules in background");
                if let Ok(report) = update_rules(&routing_bg, transport_bg).await {
                    let ips = resolve_server_ips(&server_host_bg).await;
                    let _ = router_bg.reload(&routing_bg, vec![server_host_bg], ips);
                    info!(total_bytes = report.total_bytes, "silent background rules update complete");
                }
            });
        }
    }

    let mut persisted = false;
    if need_persist {
        if let Some(ref path) = ctx.config_path {
            if updated_cfg.is_configured() {
                updated_cfg.save_to_file(path)?;
                persisted = true;
                info!(path = %path.display(), "persisted updated config to disk");
            }
        }
    }

    if let Ok(mut c_guard) = ctx.config.write() {
        *c_guard = updated_cfg;
    }

    build_config_view(ctx, persisted, restart_required)
}

/// Opens a directory in the OS native file manager (Finder / Windows Explorer / xdg-open).
pub fn open_directory_in_os(dir: &std::path::Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(dir)
            .spawn()
            .with_context(|| format!("failed to open directory {}", dir.display()))?;
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(dir)
            .spawn()
            .with_context(|| format!("failed to open directory {}", dir.display()))?;
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .with_context(|| format!("failed to open directory {}", dir.display()))?;
    }
    Ok(())
}

pub async fn resolve_server_ips(host: &str) -> Vec<std::net::IpAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return vec![ip];
    }
    match tokio::net::lookup_host((host, 443)).await {
        Ok(iter) => iter.map(|sa| sa.ip()).collect(),
        Err(_) => Vec::new(),
    }
}

async fn write_html(stream: &mut TcpStream, html: &str) -> Result<()> {
    let body = html.as_bytes();
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-cache\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_json<T: Serialize>(stream: &mut TcpStream, status: u16, value: &T) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}
