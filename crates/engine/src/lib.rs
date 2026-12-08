//! # Windhop Client Core Engine (`windhop-engine`)
//!
//! Unifies:
//! - QUIC v1 (Brutal/BBR) + TCP TLS 1.3 1:1 fallback transport ([`transport`])
//! - Domestic/foreign split routing with reverse-domain Trie, IP Radix Tree & sniffing ([`router`], [`sniffer`])
//! - Anti-pollution dual-upstream DNS with GeoIP verification fallback & optimistic cache ([`dns`])
//! - Local SOCKS5 (TCP + UDP Associate) and HTTP/HTTPS `CONNECT` inbounds ([`socks5`], [`http_proxy`])
//! - Loopback observability & hot-control HTTP API (`/stats`, `/logs`, `/config`) ([`api`], [`stats`])

pub mod api;
pub mod config;
pub mod direct_bind;
pub mod dns;
pub mod http_proxy;
pub mod outbound;
pub mod quic_client;
pub mod router;
pub mod sniffer;
pub mod socks5;
pub mod stats;
pub mod tcp_client;
pub mod tls;
pub mod transport;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use tracing::{info, warn};

use crate::api::{ApiContext, ApiServer, PlatformHooks, resolve_server_ips};
use crate::config::EngineConfig;
use crate::dns::{DnsEngine, DnsServer};
use crate::http_proxy::HttpProxyServer;
use crate::outbound::OutboundManager;
use crate::router::Router;
use crate::router::updater::{rules_need_update, update_rules};
use crate::socks5::Socks5Server;
use crate::stats::StatsRegistry;
use crate::transport::WindhopTransport;

/// Listener-free Windhop core (zero local TCP/UDP ports bound).
///
/// Designed for mobile FFI / Android `VpnService` where a pure-Rust `smoltcp` TUN stack
/// feeds packets directly into `outbound` and `dns_engine` in memory without a loopback SOCKS5 hop.
pub struct EngineCore {
    pub config: Arc<RwLock<EngineConfig>>,
    pub outbound: Arc<OutboundManager>,
    pub dns_engine: Arc<DnsEngine>,
}

impl EngineCore {
    /// Initializes routing tables, QUIC/TLS transport, DNS engine, and stats registry
    /// without binding any local listener sockets.
    pub async fn init(cfg: EngineConfig) -> Result<Self> {
        cfg.validate_allow_unconfigured()?;

        let (server_hosts, server_ips) = if cfg.is_configured() {
            let host = cfg.server_host();
            let ips = resolve_server_ips(&host).await;
            (vec![host], ips)
        } else {
            (Vec::new(), Vec::new())
        };
        let router = Arc::new(Router::build(&cfg.routing, server_hosts, server_ips));

        let stats = StatsRegistry::new();
        let transport_inner =
            WindhopTransport::new_with_stats(Arc::new(cfg.clone()), Some(stats.clone()))?;
        transport_inner.start_background().await;
        let transport = Arc::new(RwLock::new(transport_inner));

        let dns_engine = DnsEngine::new_with_stats(
            cfg.dns.clone(),
            router.clone(),
            transport.clone(),
            Some(stats.clone()),
        )?;

        let outbound = Arc::new(OutboundManager {
            router,
            transport,
            ip_domain_map: dns_engine.ip_domain_map().clone(),
            stats,
        });

        Ok(Self {
            config: Arc::new(RwLock::new(cfg)),
            outbound,
            dns_engine,
        })
    }

    /// Spawns the quiet background managed-rules auto-updater loop (same policy as desktop).
    pub fn spawn_rules_updater(&self) -> tokio::task::JoinHandle<()> {
        let cfg = self.config.clone();
        let outbound = self.outbound.clone();
        tokio::spawn(run_rules_updater_loop(cfg, outbound))
    }
}

async fn run_rules_updater_loop(
    auto_updater_cfg: Arc<RwLock<EngineConfig>>,
    auto_updater_outbound: Arc<OutboundManager>,
) {
    // Brief startup delay so TUN/proxy starts accepting immediately before background update.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut check_interval = tokio::time::interval(Duration::from_secs(6 * 3600));
    loop {
        check_interval.tick().await;
        let (configured, routing_cfg, server_host) = match auto_updater_cfg.read() {
            Ok(c) => (c.is_configured(), c.routing.clone(), c.server_host()),
            Err(_) => continue,
        };
        if !configured || !routing_cfg.auto_update_rules {
            continue;
        }
        if !rules_need_update(&routing_cfg) {
            continue;
        }
        info!("managed routing rules missing or stale; starting background update via proxy");
        let transport = auto_updater_outbound.current_transport().ok();
        match update_rules(&routing_cfg, transport).await {
            Ok(report) => {
                let server_ips = resolve_server_ips(&server_host).await;
                if let Err(err) = auto_updater_outbound.router.reload(
                    &routing_cfg,
                    vec![server_host],
                    server_ips,
                ) {
                    warn!(error = %err, "failed to hot-reload updated rules");
                } else {
                    info!(
                        mode = report.mode,
                        total_bytes = report.total_bytes,
                        "background routing rules updated and hot-reloaded"
                    );
                }
            }
            Err(err) => {
                warn!(error = %err, "background routing rule update failed; keeping current rules");
            }
        }
    }
}

/// Complete running Windhop client engine instance.
pub struct Engine {
    socks5: Socks5Server,
    http_proxy: Option<HttpProxyServer>,
    dns_server: Option<DnsServer>,
    api_server: Option<ApiServer>,
    outbound: Arc<OutboundManager>,
    dns_engine: Arc<DnsEngine>,
    config: Arc<RwLock<EngineConfig>>,
}

impl Engine {
    /// Binds all configured listeners without platform hooks (headless / tests).
    pub async fn bind(cfg: EngineConfig) -> Result<Self> {
        Self::bind_with_platform_and_path(cfg, None, None).await
    }

    /// Binds all configured listeners with optional desktop platform hooks (System Proxy & TUN).
    pub async fn bind_with_platform(
        cfg: EngineConfig,
        platform: Option<Arc<dyn PlatformHooks>>,
    ) -> Result<Self> {
        Self::bind_with_platform_and_path(cfg, platform, None).await
    }

    /// Binds all configured listeners with optional platform hooks and `client.toml` persistence path
    /// so changes made in the Web Console (`POST /config`) are atomically saved back to disk.
    pub async fn bind_with_platform_and_path(
        cfg: EngineConfig,
        platform: Option<Arc<dyn PlatformHooks>>,
        config_path: Option<PathBuf>,
    ) -> Result<Self> {
        cfg.validate_allow_unconfigured()?;

        let (server_hosts, server_ips) = if cfg.is_configured() {
            let host = cfg.server_host();
            let ips = resolve_server_ips(&host).await;
            (vec![host], ips)
        } else {
            (Vec::new(), Vec::new())
        };
        let router = Arc::new(Router::build(&cfg.routing, server_hosts, server_ips));

        let stats = StatsRegistry::new();
        let transport_inner =
            WindhopTransport::new_with_stats(Arc::new(cfg.clone()), Some(stats.clone()))?;
        transport_inner.start_background().await;
        let transport = Arc::new(RwLock::new(transport_inner));

        let dns_engine = DnsEngine::new_with_stats(
            cfg.dns.clone(),
            router.clone(),
            transport.clone(),
            Some(stats.clone()),
        )?;

        let outbound = Arc::new(OutboundManager {
            router: router.clone(),
            transport: transport.clone(),
            ip_domain_map: dns_engine.ip_domain_map().clone(),
            stats: stats.clone(),
        });

        let socks5 =
            Socks5Server::bind(&cfg.socks5_listen, outbound.clone(), dns_engine.clone()).await?;

        let http_proxy = match cfg.http_listen.as_deref().map(str::trim) {
            Some(addr) if !addr.is_empty() => {
                Some(HttpProxyServer::bind(addr, outbound.clone()).await?)
            }
            _ => None,
        };

        let dns_server = match cfg.dns_listen.as_deref().map(str::trim) {
            Some(addr) if !addr.is_empty() => {
                Some(DnsServer::bind(addr, dns_engine.clone()).await?)
            }
            _ => None,
        };

        let api_listen = cfg
            .api_listen
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        let shared_cfg = Arc::new(RwLock::new(cfg));
        let api_server = if let Some(ref addr) = api_listen {
            let api_ctx = Arc::new(ApiContext {
                config: shared_cfg.clone(),
                config_path,
                router,
                transport,
                dns: dns_engine.clone(),
                stats,
                platform,
            });
            Some(ApiServer::bind(addr, api_ctx).await?)
        } else {
            None
        };

        Ok(Self {
            socks5,
            http_proxy,
            dns_server,
            api_server,
            outbound,
            dns_engine,
            config: shared_cfg,
        })
    }

    pub fn config(&self) -> &Arc<RwLock<EngineConfig>> {
        &self.config
    }

    pub fn socks5_local_addr(&self) -> SocketAddr {
        self.socks5.local_addr()
    }

    pub fn http_local_addr(&self) -> Option<SocketAddr> {
        self.http_proxy.as_ref().map(|h| h.local_addr())
    }

    pub fn dns_local_addr(&self) -> Option<SocketAddr> {
        self.dns_server.as_ref().map(|d| d.local_addr())
    }

    pub fn api_local_addr(&self) -> Option<SocketAddr> {
        self.api_server.as_ref().map(|a| a.local_addr())
    }

    pub fn outbound(&self) -> &Arc<OutboundManager> {
        &self.outbound
    }

    pub fn dns_engine(&self) -> &Arc<DnsEngine> {
        &self.dns_engine
    }

    pub fn transport(&self) -> Arc<WindhopTransport> {
        self.outbound
            .current_transport()
            .expect("transport lock poisoned")
    }

    /// Runs all bound listeners (and background rule auto-updater if enabled) until cancelled.
    pub async fn run(self) {
        let auto_updater_cfg = self.config.clone();
        let auto_updater_outbound = self.outbound.clone();
        let updater_fut = async move {
            // Brief startup delay so proxy listeners are accepting immediately before background update.
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut check_interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            loop {
                check_interval.tick().await;
                let (configured, routing_cfg, server_host) = match auto_updater_cfg.read() {
                    Ok(c) => (c.is_configured(), c.routing.clone(), c.server_host()),
                    Err(_) => continue,
                };
                if !configured || !routing_cfg.auto_update_rules {
                    continue;
                }
                if !rules_need_update(&routing_cfg) {
                    continue;
                }
                info!("managed routing rules missing or stale; starting background update via proxy");
                let transport = auto_updater_outbound.current_transport().ok();
                match update_rules(&routing_cfg, transport).await {
                    Ok(report) => {
                        let server_ips = resolve_server_ips(&server_host).await;
                        if let Err(err) = auto_updater_outbound.router.reload(
                            &routing_cfg,
                            vec![server_host],
                            server_ips,
                        ) {
                            warn!(error = %err, "failed to hot-reload updated rules");
                        } else {
                            info!(
                                mode = report.mode,
                                total_bytes = report.total_bytes,
                                "background routing rules updated and hot-reloaded"
                            );
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "background routing rule update failed; keeping current rules");
                    }
                }
            }
        };

        let socks5_fut = self.socks5.run();
        let http_fut = async {
            if let Some(h) = self.http_proxy {
                h.run().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let dns_fut = async {
            if let Some(d) = self.dns_server {
                d.run().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let api_fut = async {
            if let Some(a) = self.api_server {
                a.run().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::join!(socks5_fut, http_fut, dns_fut, api_fut, updater_fut);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn zero_config_engine_binds_cleanly_without_server_or_sni() {
        let mut cfg = EngineConfig::default_unconfigured();
        cfg.socks5_listen = "127.0.0.1:0".to_string();
        cfg.http_listen = Some("127.0.0.1:0".to_string());
        cfg.api_listen = Some("127.0.0.1:0".to_string());
        cfg.routing.auto_update_rules = false;
        cfg.routing.rules_dir = Some(PathBuf::from("/nonexistent-windhop-test-rules"));

        let engine = Engine::bind(cfg)
            .await
            .expect("unconfigured Engine::bind must succeed cleanly");
        assert!(engine.api_local_addr().is_some());
        assert!(engine.http_local_addr().is_some());
    }
}
