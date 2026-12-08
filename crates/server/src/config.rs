use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windhop_proto::{AuthVerifier, DEFAULT_AUTH_PATH};

/// QUIC congestion controller choice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionMode {
    /// Adaptive BBR ↔ restrained Brutal (default: starts in BBR, upgrades to Brutal on
    /// non-congestive random loss, reverts to BBR on congestion/QoS or link recovery).
    #[default]
    Auto,
    Brutal,
    Bbr,
}

/// Server configuration (loaded from TOML or built programmatically in tests).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerConfig {
    /// UDP listen address for QUIC v1 + HTTP/3 (arbitrary port supported; `None` disables QUIC).
    #[serde(default = "default_quic_listen")]
    pub quic_listen: Option<String>,

    /// TCP listen address for TLS 1.3 1:1 fallback (arbitrary port supported; `None` disables TCP).
    #[serde(default = "default_tcp_listen")]
    pub tcp_listen: Option<String>,

    /// Primary pre-shared key.
    #[serde(default)]
    pub psk: Option<String>,

    /// Optional list of additional pre-shared keys (multi-user support).
    #[serde(default)]
    pub psks: Vec<String>,

    /// HTTP/3 authentication endpoint path (default `"/_whp"`).
    #[serde(default = "default_auth_path")]
    pub auth_path: String,

    /// Path to PEM certificate chain file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,

    /// Path to PEM private key file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,

    /// Certificate hot-reload polling interval in seconds (default `60`).
    #[serde(default = "default_cert_reload_secs")]
    pub cert_reload_secs: u64,

    /// Optional domain for built-in automatic Let's Encrypt ACME HTTP-01 certificates.
    /// When set (and `cert_path`/`key_path` are omitted), `windhop-server` automatically
    /// obtains and renews a trusted TLS certificate with zero external tools.
    #[serde(default)]
    pub acme_domain: Option<String>,

    /// Optional contact email for Let's Encrypt ACME account registration.
    #[serde(default)]
    pub acme_email: Option<String>,

    /// Cache directory for ACME account credentials and issued PEM certificates.
    /// Defaults to `<config_dir>/acme` when loaded from a file.
    #[serde(default)]
    pub acme_cache_dir: Option<PathBuf>,

    /// Ephemeral HTTP-01 challenge listen address (default `"[::]:80"`).
    /// Only bound for the few seconds needed during certificate issuance/renewal.
    #[serde(default = "default_acme_http_listen")]
    pub acme_http_listen: String,

    /// Use Let's Encrypt Staging CA (for dry-run testing without rate limits).
    #[serde(default)]
    pub acme_staging: bool,

    /// QUIC congestion control mode (`"auto"`, `"brutal"`, or `"bbr"`, default `"auto"`).
    #[serde(default)]
    pub congestion: CongestionMode,

    /// Server → Client maximum transmit bandwidth in Mbps (default `100` Mbps).
    /// Overridden if `max_tx_bps` (bytes/sec) is explicitly provided.
    #[serde(default = "default_max_mbps")]
    pub max_tx_mbps: u64,

    /// Optional explicit Server → Client maximum transmit rate in **bytes/sec**.
    #[serde(default)]
    pub max_tx_bps: Option<u64>,

    /// Client → Server maximum allowed upload bandwidth in Mbps (advertised in `X-Windhop-Tx`, default `100` Mbps).
    /// Overridden if `max_rx_bps` (bytes/sec) is explicitly provided.
    #[serde(default = "default_max_mbps")]
    pub max_rx_mbps: u64,

    /// Optional explicit Client → Server maximum upload rate in **bytes/sec**.
    #[serde(default)]
    pub max_rx_bps: Option<u64>,

    /// Fallback HTTP/1.1 backend address (e.g. `"127.0.0.1:8080"`).
    /// When `None`, a clean built-in static HTML site is served for unauthenticated probes.
    #[serde(default)]
    pub fallback_addr: Option<String>,

    /// Advertise `h2` ALPN on the TCP fallback listener (ONLY enable if `fallback_addr`
    /// speaks cleartext HTTP/2 `h2c`; otherwise keep `false` so HTTP/2 probers cleanly
    /// negotiate `http/1.1` without triggering HTTP/2 `PROTOCOL_ERROR`).
    #[serde(default)]
    pub fallback_h2c: bool,

    /// Timeout in seconds for connecting to the fallback backend (default `10`).
    #[serde(default = "default_fallback_timeout_secs")]
    pub fallback_timeout_secs: u64,

    /// Maximum concurrent QUIC bidirectional streams per connection (default `256`).
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,

    /// Maximum active UDP sessions per QUIC connection (default `1024`).
    #[serde(default = "default_max_udp_sessions")]
    pub max_udp_sessions: usize,

    /// Idle timeout in seconds for QUIC connections and UDP sessions (default `60`).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,

    /// Allow outbound connections to CGNAT `100.64.0.0/10` (default `false`).
    #[serde(default)]
    pub allow_cgnat: bool,

    /// Allow outbound connections to private/loopback IPs (default `false` — ONLY enable for local tests).
    #[serde(default)]
    pub allow_private_targets: bool,

    /// Tracing log level filter (default `"info"`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_quic_listen() -> Option<String> {
    Some("[::]:443".to_string())
}

fn default_tcp_listen() -> Option<String> {
    Some("[::]:443".to_string())
}

fn default_auth_path() -> String {
    DEFAULT_AUTH_PATH.to_string()
}

fn default_cert_reload_secs() -> u64 {
    60
}

fn default_acme_http_listen() -> String {
    "[::]:80".to_string()
}

fn default_max_mbps() -> u64 {
    100
}

fn default_fallback_timeout_secs() -> u64 {
    10
}

fn default_max_concurrent_streams() -> u32 {
    256
}

fn default_max_udp_sessions() -> usize {
    1024
}

fn default_idle_timeout_secs() -> u64 {
    60
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            quic_listen: default_quic_listen(),
            tcp_listen: default_tcp_listen(),
            psk: None,
            psks: Vec::new(),
            auth_path: default_auth_path(),
            cert_path: None,
            key_path: None,
            cert_reload_secs: default_cert_reload_secs(),
            acme_domain: None,
            acme_email: None,
            acme_cache_dir: None,
            acme_http_listen: default_acme_http_listen(),
            acme_staging: false,
            congestion: CongestionMode::Auto,
            max_tx_mbps: default_max_mbps(),
            max_tx_bps: None,
            max_rx_mbps: default_max_mbps(),
            max_rx_bps: None,
            fallback_addr: None,
            fallback_h2c: false,
            fallback_timeout_secs: default_fallback_timeout_secs(),
            max_concurrent_streams: default_max_concurrent_streams(),
            max_udp_sessions: default_max_udp_sessions(),
            idle_timeout_secs: default_idle_timeout_secs(),
            allow_cgnat: false,
            allow_private_targets: false,
            log_level: default_log_level(),
        }
    }
}

impl ServerConfig {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read server config: {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML server config: {}", path.display()))?;
        if cfg.acme_cache_dir.is_none() && cfg.acme_domain.is_some() {
            let base = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            cfg.acme_cache_dir = Some(base.join("acme"));
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.quic_listen.is_none() && self.tcp_listen.is_none() {
            bail!("at least one of `quic_listen` or `tcp_listen` must be configured");
        }
        if self.build_verifier().is_empty() {
            bail!("at least one PSK must be configured via `psk` or `psks`");
        }
        if !self.auth_path.starts_with('/') {
            bail!("`auth_path` must start with '/'");
        }
        Ok(())
    }

    /// Builds a constant-time multi-key `AuthVerifier` from `psk` and `psks`.
    pub fn build_verifier(&self) -> AuthVerifier {
        let mut all: Vec<&str> = Vec::new();
        if let Some(ref p) = self.psk {
            if !p.is_empty() {
                all.push(p.as_str());
            }
        }
        for p in &self.psks {
            if !p.is_empty() {
                all.push(p.as_str());
            }
        }
        AuthVerifier::from_psks(all)
    }

    /// Maximum Server → Client send rate in **bytes per second**.
    pub fn max_tx_bytes_per_sec(&self) -> u64 {
        self.max_tx_bps
            .unwrap_or_else(|| self.max_tx_mbps.saturating_mul(125_000))
            .max(12_500)
    }

    /// Maximum Client → Server upload rate in **bytes per second** (advertised via `X-Windhop-Tx`).
    pub fn max_rx_bytes_per_sec(&self) -> u64 {
        self.max_rx_bps
            .unwrap_or_else(|| self.max_rx_mbps.saturating_mul(125_000))
            .max(12_500)
    }
}
