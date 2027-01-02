//! Windhop Server library (`windhop-server`).

pub mod acme;
pub mod cert;
pub mod config;
pub mod fallback;
pub mod quic_demux;
pub mod quic_server;
pub mod ssrf;
pub mod sys_check;
pub mod tcp_server;
pub mod udp_relay;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustls::server::ResolvesServerCert;

use crate::acme::{AcmeOptions, init_acme_resolver};
use crate::cert::HotReloadCertResolver;
use crate::config::ServerConfig;
use crate::quic_server::QuicServer;
use crate::ssrf::SsrfPolicy;
use crate::tcp_server::TcpFallbackServer;

/// Dual-stack (QUIC/H3 UDP + TLS 1.3 TCP) Windhop server.
pub struct Server {
    quic: Option<QuicServer>,
    tcp: Option<TcpFallbackServer>,
}

impl Server {
    /// Binds configured QUIC and/or TCP listeners using either explicit PEM files
    /// (`cert_path` + `key_path`) or built-in automatic Let's Encrypt ACME (`acme_domain`).
    pub async fn bind(cfg: ServerConfig) -> Result<Self> {
        cfg.validate()?;
        let cert_resolver: Arc<dyn ResolvesServerCert> = match (&cfg.cert_path, &cfg.key_path) {
            (Some(cert_path), Some(key_path)) => HotReloadCertResolver::from_files(
                cert_path.clone(),
                key_path.clone(),
                Duration::from_secs(cfg.cert_reload_secs),
            )?,
            (None, None) => {
                let domain = cfg
                    .acme_domain
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context(
                        "either `acme_domain` (auto Let's Encrypt) or (`cert_path` + `key_path`) must be configured",
                    )?
                    .to_string();
                let cache_dir = cfg
                    .acme_cache_dir
                    .clone()
                    .unwrap_or_else(|| std::path::PathBuf::from("acme"));
                init_acme_resolver(AcmeOptions {
                    domain,
                    email: cfg.acme_email.clone(),
                    cache_dir,
                    http_listen: cfg.acme_http_listen.clone(),
                    staging: cfg.acme_staging,
                })
                .await?
            }
            _ => bail!("both `cert_path` and `key_path` must be set together"),
        };
        Self::bind_with_cert_resolver(cfg, cert_resolver).await
    }

    /// Binds configured listeners using a caller-provided `ResolvesServerCert` (e.g. in tests).
    pub async fn bind_with_cert_resolver(
        cfg: ServerConfig,
        cert_resolver: Arc<dyn ResolvesServerCert>,
    ) -> Result<Self> {
        cfg.validate()?;
        let verifier = Arc::new(cfg.build_verifier());
        let ssrf = SsrfPolicy {
            allow_cgnat: cfg.allow_cgnat,
            allow_private: cfg.allow_private_targets,
        };
        let cfg = Arc::new(cfg);

        let quic = if let Some(ref addr_str) = cfg.quic_listen {
            let addr: SocketAddr = addr_str
                .parse()
                .with_context(|| format!("invalid `quic_listen` address: {addr_str}"))?;
            Some(QuicServer::bind(
                addr,
                cert_resolver.clone(),
                cfg.clone(),
                verifier.clone(),
                ssrf,
            )?)
        } else {
            None
        };

        let tcp = if let Some(ref addr_str) = cfg.tcp_listen {
            let addr: SocketAddr = addr_str
                .parse()
                .with_context(|| format!("invalid `tcp_listen` address: {addr_str}"))?;
            Some(
                TcpFallbackServer::bind(addr, cert_resolver, cfg.clone(), verifier, ssrf).await?,
            )
        } else {
            None
        };

        if quic.is_none() && tcp.is_none() {
            bail!("no listeners enabled");
        }

        Ok(Self { quic, tcp })
    }

    pub fn quic_local_addr(&self) -> Option<SocketAddr> {
        self.quic.as_ref().map(|q| q.local_addr())
    }

    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().map(|t| t.local_addr())
    }

    /// Runs all bound listeners concurrently until cancelled or dropped.
    pub async fn run(self) {
        match (self.quic, self.tcp) {
            (Some(q), Some(t)) => {
                tokio::join!(q.run(), t.run());
            }
            (Some(q), None) => q.run().await,
            (None, Some(t)) => t.run().await,
            (None, None) => {}
        }
    }
}

/// Applies `TCP_NODELAY` and OS-level `SO_KEEPALIVE` (`120s` idle + `30s` probe interval)
/// on server outbound TCP sockets so long-lived client streams (e.g. push/SSH/WebSocket)
/// are not silently dropped by upstream NAT/firewalls.
pub(crate) fn configure_outbound_tcp(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(120))
        .with_interval(Duration::from_secs(30));
    let sock = socket2::SockRef::from(stream);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs two directional relay futures concurrently; once either side finishes (EOF or error),
/// gives the opposite direction at most `HALF_CLOSE_TIMEOUT` to drain before cancelling it.
pub(crate) async fn join_with_half_close_timeout<F1, F2, T1, T2>(
    f1: F1,
    f2: F2,
) -> (Option<T1>, Option<T2>)
where
    F1: std::future::Future<Output = T1>,
    F2: std::future::Future<Output = T2>,
{
    tokio::pin!(f1);
    tokio::pin!(f2);
    tokio::select! {
        r1 = &mut f1 => {
            let r2 = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut f2).await.ok();
            (Some(r1), r2)
        }
        r2 = &mut f2 => {
            let r1 = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut f1).await.ok();
            (r1, Some(r2))
        }
    }
}
