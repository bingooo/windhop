use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windhop_proto::DEFAULT_AUTH_PATH;

/// Client transport selection mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Prefer QUIC v1; automatically fail over to TCP TLS 1.3 if QUIC is blocked/unreachable,
    /// and periodically probe QUIC recovery in the background.
    #[default]
    Auto,
    /// Force QUIC v1 (UDP) only.
    Quic,
    /// Force TLS 1.3 over TCP 1:1 only.
    Tcp,
}

/// QUIC congestion controller selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionMode {
    /// Adaptive BBR ↔ restrained Brutal (default).
    #[default]
    Auto,
    Brutal,
    Bbr,
}

/// High-level routing mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    /// Automatic domestic/foreign split routing (China direct, foreign proxy, ads rejected).
    #[default]
    Rule,
    /// Proxy all non-private traffic (except the proxy server itself).
    Global,
    /// Direct all traffic (bypass proxy).
    Direct,
}

/// Named node profile for hot node switching via `/config`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeProfile {
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub tcp_server: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    pub psk: String,
    #[serde(default = "default_auth_path")]
    pub auth_path: String,
    #[serde(default)]
    pub transport: TransportMode,
    #[serde(default)]
    pub congestion: CongestionMode,
    #[serde(default = "default_max_rx_mbps")]
    pub max_rx_mbps: u64,
    #[serde(default = "default_max_tx_mbps")]
    pub max_tx_mbps: u64,
}

/// Routing and rule configuration (Phase 2.1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutingConfig {
    /// Routing mode: `"rule"` (default), `"global"`, or `"direct"`.
    #[serde(default)]
    pub mode: RouteMode,

    /// Enable built-in compact China domain + embedded 5,402 China IP CIDR fallback (default `true`).
    #[serde(default = "default_true")]
    pub builtin_cn: bool,

    /// Enable lightweight TLS SNI & HTTP Host sniffing on pure-IP connections (default `true`).
    #[serde(default = "default_true")]
    pub sniffing: bool,

    /// Enable ad/tracker domain blocking (`reject-list.txt` / `category-ads-all`, default `false`).
    /// Keeping this off by default saves ~4.2 MiB download and ~25 MiB RAM.
    #[serde(default)]
    pub enable_adblock: bool,

    /// Directory for managed auto-updated split rule files (`direct-list.txt`, `proxy-list.txt`,
    /// `cn-ip.txt`, optional `reject-list.txt`). Defaults to OS user data directory when `None`.
    #[serde(default)]
    pub rules_dir: Option<PathBuf>,

    /// Automatically download/refresh rule files in the background via Windhop proxy when missing
    /// or stale (default `true`).
    #[serde(default = "default_true")]
    pub auto_update_rules: bool,

    /// Automatic rule refresh interval in hours (default `168` = 7 days).
    #[serde(default = "default_auto_update_interval_hours")]
    pub auto_update_interval_hours: u64,

    /// Lightweight split rule download URLs (~1.8 MiB total without adblock).
    #[serde(default = "default_direct_list_url")]
    pub direct_list_url: String,
    #[serde(default = "default_proxy_list_url")]
    pub proxy_list_url: String,
    #[serde(default = "default_reject_list_url")]
    pub reject_list_url: String,
    #[serde(default = "default_cn_ip_url")]
    pub cn_ip_url: String,

    /// Allow proxying private/loopback IPs (default `false` — ONLY enable for loopback tests).
    #[serde(default)]
    pub allow_proxy_private: bool,

    /// Custom domains routed directly (supports exact `full:a.com`, suffix `a.com`, `keyword:foo`).
    #[serde(default)]
    pub direct_domains: Vec<String>,

    /// Custom domains routed through proxy.
    #[serde(default)]
    pub proxy_domains: Vec<String>,

    /// Custom domains blocked/rejected (ad-block / tracker block).
    #[serde(default)]
    pub reject_domains: Vec<String>,

    /// Custom IP CIDRs routed directly (e.g. `"1.2.3.0/24"`).
    #[serde(default)]
    pub direct_cidrs: Vec<String>,

    /// Custom IP CIDRs routed through proxy.
    #[serde(default)]
    pub proxy_cidrs: Vec<String>,

    /// Custom IP CIDRs rejected.
    #[serde(default)]
    pub reject_cidrs: Vec<String>,

    /// Optional local SOCKS5 address (`127.0.0.1:<port>`) exposed by embedded Tailscale (`tsnet`).
    #[serde(default)]
    pub tailscale_socks5: Option<String>,

    /// Optional per-session RFC 1929 password token for authenticating with the local Tailscale SOCKS5.
    #[serde(default)]
    pub tailscale_token: Option<String>,

    /// IP CIDRs routed into Tailscale (e.g. `100.64.0.0/10` and remote subnet router CIDRs).
    #[serde(default)]
    pub tailscale_cidrs: Vec<String>,

    /// External rule files (supports Loyalsoldier `.txt`, Clash YAML `payload:`, or bare domains).
    #[serde(default)]
    pub direct_domain_files: Vec<PathBuf>,
    #[serde(default)]
    pub proxy_domain_files: Vec<PathBuf>,
    #[serde(default)]
    pub reject_domain_files: Vec<PathBuf>,
    #[serde(default)]
    pub direct_ip_files: Vec<PathBuf>,
}

fn default_auto_update_interval_hours() -> u64 {
    168 // 7 days
}

fn default_direct_list_url() -> String {
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/direct-list.txt"
        .to_string()
}

fn default_proxy_list_url() -> String {
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/proxy-list.txt"
        .to_string()
}

fn default_reject_list_url() -> String {
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/reject-list.txt"
        .to_string()
}

fn default_cn_ip_url() -> String {
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt".to_string()
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            mode: RouteMode::Rule,
            builtin_cn: true,
            sniffing: true,
            enable_adblock: false,
            rules_dir: None,
            auto_update_rules: true,
            auto_update_interval_hours: default_auto_update_interval_hours(),
            direct_list_url: default_direct_list_url(),
            proxy_list_url: default_proxy_list_url(),
            reject_list_url: default_reject_list_url(),
            cn_ip_url: default_cn_ip_url(),
            allow_proxy_private: false,
            direct_domains: Vec::new(),
            proxy_domains: Vec::new(),
            reject_domains: Vec::new(),
            direct_cidrs: Vec::new(),
            proxy_cidrs: Vec::new(),
            reject_cidrs: Vec::new(),
            tailscale_socks5: None,
            tailscale_token: None,
            tailscale_cidrs: Vec::new(),
            direct_domain_files: Vec::new(),
            proxy_domain_files: Vec::new(),
            reject_domain_files: Vec::new(),
            direct_ip_files: Vec::new(),
        }
    }
}

impl RoutingConfig {
    /// Resolves the managed rules directory (explicit `rules_dir` or OS standard data dir).
    pub fn effective_rules_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.rules_dir {
            return dir.clone();
        }
        default_platform_rules_dir()
    }
}

/// Platform-appropriate user configuration directory:
/// - macOS: `~/Library/Application Support/Windhop`
/// - Windows: `%APPDATA%\Windhop`
/// - Linux/other: `$XDG_CONFIG_HOME/windhop` or `~/.config/windhop`
pub fn default_platform_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Windhop");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.is_empty() {
                return PathBuf::from(appdata).join("Windhop");
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("windhop");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("windhop");
        }
    }
    PathBuf::from(".")
}

/// Platform-appropriate user data directory for auto-updated rules:
/// - macOS: `~/Library/Application Support/Windhop/rules`
/// - Windows: `%APPDATA%\Windhop\rules`
/// - Linux/other: `$XDG_DATA_HOME/windhop/rules` or `~/.local/share/windhop/rules`
pub fn default_platform_rules_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Windhop")
                .join("rules");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("Windhop").join("rules");
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("windhop").join("rules");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("windhop")
                .join("rules");
        }
    }
    PathBuf::from("rules")
}

/// Anti-pollution dual-upstream DNS configuration (Phase 2.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Domestic direct DoH endpoints (default: Alibaba `223.5.5.5` + Tencent `1.12.12.12`).
    #[serde(default = "default_cn_doh_urls")]
    pub cn_doh_urls: Vec<String>,

    /// Foreign proxy DNS UDP targets queried via QUIC Datagram (default: `1.1.1.1:53`, `8.8.8.8:53`).
    #[serde(default = "default_proxy_dns_servers")]
    pub proxy_dns_servers: Vec<String>,

    /// Filter out IPv6 `AAAA` responses (returns empty `NOERROR`, default `false`).
    #[serde(default)]
    pub filter_aaaa: bool,

    /// Maximum cached DNS responses for the optimistic TTL cache (default `4096`).
    #[serde(default = "default_dns_cache_size")]
    pub cache_size: usize,

    /// Maximum `IP -> Domain` reverse-learning entries (default `8192`).
    #[serde(default = "default_reverse_map_size")]
    pub reverse_map_size: usize,

    /// Per-upstream DNS query timeout in milliseconds (default `3000`).
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            cn_doh_urls: default_cn_doh_urls(),
            proxy_dns_servers: default_proxy_dns_servers(),
            filter_aaaa: false,
            cache_size: default_dns_cache_size(),
            reverse_map_size: default_reverse_map_size(),
            timeout_ms: default_dns_timeout_ms(),
        }
    }
}

/// Complete client engine configuration (100% backwards-compatible with Phase 1 `client.toml`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Primary server address (`host:port`, supports arbitrary custom port).
    #[serde(default)]
    pub server: String,

    /// Optional separate TCP fallback server address (`host:port`).
    #[serde(default)]
    pub tcp_server: Option<String>,

    /// Optional TLS SNI override (defaults to the host portion of `server`).
    #[serde(default)]
    pub sni: Option<String>,

    /// Pre-shared key matching the server's `psk` / `psks`.
    #[serde(default)]
    pub psk: String,

    /// HTTP/3 authentication endpoint path (default `"/_whp"`).
    #[serde(default = "default_auth_path")]
    pub auth_path: String,

    /// Local SOCKS5 listen address (default `"127.0.0.1:1080"`).
    #[serde(default = "default_socks5_listen")]
    pub socks5_listen: String,

    /// Optional local HTTP/HTTPS `CONNECT` proxy listen address (default `Some("127.0.0.1:8080")`).
    /// Set to `""` to disable.
    #[serde(default = "default_http_listen")]
    pub http_listen: Option<String>,

    /// Optional local anti-pollution DNS (UDP + TCP) listen address (e.g. `"127.0.0.1:1053"`).
    #[serde(default)]
    pub dns_listen: Option<String>,

    /// Automatically enable OS System Proxy when desktop app starts and restore on exit (default `true`).
    #[serde(default = "default_true")]
    pub auto_sysproxy: bool,

    /// Optional local loopback control & Web Console listen address (default `Some("127.0.0.1:9090")`).
    /// Set to `""` to disable.
    #[serde(default = "default_api_listen")]
    pub api_listen: Option<String>,

    /// Transport mode (`"auto"`, `"quic"`, or `"tcp"`, default `"auto"`).
    #[serde(default)]
    pub transport: TransportMode,

    /// QUIC congestion control (`"brutal"` or `"bbr"`, default `"brutal"`).
    #[serde(default)]
    pub congestion: CongestionMode,

    /// Client maximum download bandwidth in Mbps (sent in `X-Windhop-Rx`, default `60` Mbps).
    #[serde(default = "default_max_rx_mbps")]
    pub max_rx_mbps: u64,

    /// Optional explicit client download bandwidth in **bytes/sec**.
    #[serde(default)]
    pub max_rx_bps: Option<u64>,

    /// Client maximum upload bandwidth in Mbps (capped by server `X-Windhop-Tx`, default `30` Mbps).
    #[serde(default = "default_max_tx_mbps")]
    pub max_tx_mbps: u64,

    /// Optional explicit client upload bandwidth in **bytes/sec**.
    #[serde(default)]
    pub max_tx_bps: Option<u64>,

    /// QUIC handshake + auth timeout in milliseconds before Auto mode falls back to TCP (default `5000`).
    #[serde(default = "default_quic_connect_timeout_ms")]
    pub quic_connect_timeout_ms: u64,

    /// QUIC keep-alive interval in seconds (`0` disables periodic PING keep-alive to save mobile battery; default `0`).
    #[serde(default = "default_quic_keepalive_secs")]
    pub quic_keepalive_secs: u64,

    /// Idle timeout in seconds (default `900` = 15 minutes, keeps long-lived TCP/FCM streams alive).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,

    /// Number of pre-warmed idle TLS 1.3 TCP connections to maintain when TCP fallback is active (default `3`).
    #[serde(default = "default_tcp_pool_size")]
    pub tcp_pool_size: usize,

    /// Maximum age of an idle pre-warmed TCP TLS connection in seconds (default `45`).
    #[serde(default = "default_tcp_pool_ttl_secs")]
    pub tcp_pool_ttl_secs: u64,

    /// Optional custom CA certificate PEM file.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,

    /// Skip TLS certificate verification (ONLY for local self-signed dev testing; default `false`).
    #[serde(default)]
    pub insecure_skip_verify: bool,

    /// Log level filter (default `"info"`).
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Routing & sniffing configuration.
    #[serde(default)]
    pub routing: RoutingConfig,

    /// Anti-pollution dual-upstream DNS configuration.
    #[serde(default)]
    pub dns: DnsConfig,

    /// Optional named node profiles for hot-switching via `/config`.
    #[serde(default)]
    pub nodes: Vec<NodeProfile>,
}

fn default_true() -> bool {
    true
}

fn default_auth_path() -> String {
    DEFAULT_AUTH_PATH.to_string()
}

fn default_socks5_listen() -> String {
    "127.0.0.1:1080".to_string()
}

fn default_http_listen() -> Option<String> {
    Some("127.0.0.1:8080".to_string())
}

fn default_api_listen() -> Option<String> {
    Some("127.0.0.1:9090".to_string())
}

fn default_max_rx_mbps() -> u64 {
    60
}

fn default_max_tx_mbps() -> u64 {
    30
}

fn default_quic_connect_timeout_ms() -> u64 {
    5000
}

fn default_quic_keepalive_secs() -> u64 {
    0
}

fn default_idle_timeout_secs() -> u64 {
    900
}

fn default_tcp_pool_size() -> usize {
    3
}

fn default_tcp_pool_ttl_secs() -> u64 {
    45
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_cn_doh_urls() -> Vec<String> {
    vec![
        "https://223.5.5.5/dns-query".to_string(),
        "https://1.12.12.12/dns-query".to_string(),
    ]
}

fn default_proxy_dns_servers() -> Vec<String> {
    vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()]
}

fn default_dns_cache_size() -> usize {
    4096
}

fn default_reverse_map_size() -> usize {
    8192
}

fn default_dns_timeout_ms() -> u64 {
    3000
}

impl EngineConfig {
    /// Creates a clean, unconfigured default config so the desktop app can start with
    /// zero config file and guide the user directly to the Web Console Settings page.
    pub fn default_unconfigured() -> Self {
        Self {
            server: String::new(),
            tcp_server: None,
            sni: None,
            psk: String::new(),
            auth_path: default_auth_path(),
            socks5_listen: default_socks5_listen(),
            http_listen: default_http_listen(),
            dns_listen: None,
            api_listen: default_api_listen(),
            auto_sysproxy: true,
            transport: TransportMode::Auto,
            congestion: CongestionMode::Auto,
            max_rx_mbps: default_max_rx_mbps(),
            max_rx_bps: None,
            max_tx_mbps: default_max_tx_mbps(),
            max_tx_bps: None,
            quic_connect_timeout_ms: default_quic_connect_timeout_ms(),
            quic_keepalive_secs: default_quic_keepalive_secs(),
            idle_timeout_secs: default_idle_timeout_secs(),
            tcp_pool_size: default_tcp_pool_size(),
            tcp_pool_ttl_secs: default_tcp_pool_ttl_secs(),
            ca_cert: None,
            insecure_skip_verify: false,
            log_level: default_log_level(),
            routing: RoutingConfig::default(),
            dns: DnsConfig::default(),
            nodes: Vec::new(),
        }
    }

    /// Returns `true` when both `server` and `psk` are filled in.
    pub fn is_configured(&self) -> bool {
        !self.server.trim().is_empty() && !self.psk.is_empty()
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read client config: {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML client config: {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads `path` if it exists (allowing an incomplete/unconfigured file), or returns
    /// `EngineConfig::default_unconfigured()` if the file does not exist yet.
    pub fn from_file_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default_unconfigured());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read client config: {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML client config: {}", path.display()))?;
        cfg.validate_allow_unconfigured()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.trim().is_empty() {
            bail!("`server` must not be empty");
        }
        if self.psk.is_empty() {
            bail!("`psk` must not be empty");
        }
        self.validate_allow_unconfigured()
    }

    pub fn validate_allow_unconfigured(&self) -> Result<()> {
        if !self.auth_path.starts_with('/') {
            bail!("`auth_path` must start with '/'");
        }
        Ok(())
    }

    pub fn effective_tcp_server(&self) -> &str {
        self.tcp_server.as_deref().unwrap_or(&self.server)
    }

    pub fn effective_sni(&self) -> String {
        if let Some(ref sni) = self.sni {
            if !sni.trim().is_empty() {
                return sni.trim().to_string();
            }
        }
        extract_host(&self.server)
    }

    pub fn server_host(&self) -> String {
        extract_host(&self.server)
    }

    pub fn max_rx_bytes_per_sec(&self) -> u64 {
        self.max_rx_bps
            .unwrap_or_else(|| self.max_rx_mbps.saturating_mul(125_000))
            .max(12_500)
    }

    pub fn max_tx_bytes_per_sec(&self) -> u64 {
        self.max_tx_bps
            .unwrap_or_else(|| self.max_tx_mbps.saturating_mul(125_000))
            .max(12_500)
    }

    /// Applies a `NodeProfile` onto a cloned config for hot node switching.
    pub fn apply_node_profile(&mut self, node: &NodeProfile) {
        self.server = node.server.clone();
        self.tcp_server = node.tcp_server.clone();
        self.sni = node.sni.clone();
        self.psk = node.psk.clone();
        self.auth_path = node.auth_path.clone();
        self.transport = node.transport;
        self.congestion = node.congestion;
        self.max_rx_mbps = node.max_rx_mbps;
        self.max_rx_bps = None;
        self.max_tx_mbps = node.max_tx_mbps;
        self.max_tx_bps = None;
    }

    /// Serializes the configuration into a clean, minimal TOML document by omitting fields
    /// that match their built-in defaults (so a standard setup stays ~2–8 lines).
    pub fn to_minimal_toml(&self) -> Result<String> {
        let mut root = toml::map::Map::new();
        root.insert("server".into(), toml::Value::String(self.server.clone()));
        root.insert("psk".into(), toml::Value::String(self.psk.clone()));

        if let Some(ref tcp_srv) = self.tcp_server {
            if !tcp_srv.trim().is_empty() && tcp_srv != &self.server {
                root.insert("tcp_server".into(), toml::Value::String(tcp_srv.clone()));
            }
        }
        if let Some(ref sni) = self.sni {
            let trimmed = sni.trim();
            if !trimmed.is_empty() && trimmed != extract_host(&self.server) {
                root.insert("sni".into(), toml::Value::String(trimmed.to_string()));
            }
        }
        if self.auth_path != default_auth_path() {
            root.insert(
                "auth_path".into(),
                toml::Value::String(self.auth_path.clone()),
            );
        }
        if self.socks5_listen != default_socks5_listen() {
            root.insert(
                "socks5_listen".into(),
                toml::Value::String(self.socks5_listen.clone()),
            );
        }
        if self.http_listen != default_http_listen() {
            let v = self.http_listen.clone().unwrap_or_default();
            root.insert("http_listen".into(), toml::Value::String(v));
        }
        if let Some(ref dns_listen) = self.dns_listen {
            if !dns_listen.trim().is_empty() {
                root.insert("dns_listen".into(), toml::Value::String(dns_listen.clone()));
            }
        }
        if self.api_listen != default_api_listen() {
            let v = self.api_listen.clone().unwrap_or_default();
            root.insert("api_listen".into(), toml::Value::String(v));
        }
        if !self.auto_sysproxy {
            root.insert("auto_sysproxy".into(), toml::Value::Boolean(false));
        }
        if self.transport != TransportMode::default() {
            root.insert("transport".into(), toml::Value::try_from(self.transport)?);
        }
        if self.congestion != CongestionMode::default() {
            root.insert("congestion".into(), toml::Value::try_from(self.congestion)?);
        }
        if self.max_rx_mbps != default_max_rx_mbps() {
            root.insert(
                "max_rx_mbps".into(),
                toml::Value::Integer(self.max_rx_mbps as i64),
            );
        }
        if let Some(bps) = self.max_rx_bps {
            root.insert("max_rx_bps".into(), toml::Value::Integer(bps as i64));
        }
        if self.max_tx_mbps != default_max_tx_mbps() {
            root.insert(
                "max_tx_mbps".into(),
                toml::Value::Integer(self.max_tx_mbps as i64),
            );
        }
        if let Some(bps) = self.max_tx_bps {
            root.insert("max_tx_bps".into(), toml::Value::Integer(bps as i64));
        }
        if self.quic_connect_timeout_ms != default_quic_connect_timeout_ms() {
            root.insert(
                "quic_connect_timeout_ms".into(),
                toml::Value::Integer(self.quic_connect_timeout_ms as i64),
            );
        }
        if self.quic_keepalive_secs != default_quic_keepalive_secs() {
            root.insert(
                "quic_keepalive_secs".into(),
                toml::Value::Integer(self.quic_keepalive_secs as i64),
            );
        }
        if self.idle_timeout_secs != default_idle_timeout_secs() {
            root.insert(
                "idle_timeout_secs".into(),
                toml::Value::Integer(self.idle_timeout_secs as i64),
            );
        }
        if self.tcp_pool_size != default_tcp_pool_size() {
            root.insert(
                "tcp_pool_size".into(),
                toml::Value::Integer(self.tcp_pool_size as i64),
            );
        }
        if self.tcp_pool_ttl_secs != default_tcp_pool_ttl_secs() {
            root.insert(
                "tcp_pool_ttl_secs".into(),
                toml::Value::Integer(self.tcp_pool_ttl_secs as i64),
            );
        }
        if let Some(ref ca) = self.ca_cert {
            root.insert(
                "ca_cert".into(),
                toml::Value::String(ca.to_string_lossy().into_owned()),
            );
        }
        if self.insecure_skip_verify {
            root.insert("insecure_skip_verify".into(), toml::Value::Boolean(true));
        }
        if self.log_level != default_log_level() {
            root.insert(
                "log_level".into(),
                toml::Value::String(self.log_level.clone()),
            );
        }

        // Only emit `[routing]` keys that differ from defaults.
        let r_def = RoutingConfig::default();
        let mut routing = toml::map::Map::new();
        if self.routing.mode != r_def.mode {
            routing.insert("mode".into(), toml::Value::try_from(self.routing.mode)?);
        }
        if self.routing.builtin_cn != r_def.builtin_cn {
            routing.insert(
                "builtin_cn".into(),
                toml::Value::Boolean(self.routing.builtin_cn),
            );
        }
        if self.routing.sniffing != r_def.sniffing {
            routing.insert("sniffing".into(), toml::Value::Boolean(self.routing.sniffing));
        }
        if self.routing.enable_adblock != r_def.enable_adblock {
            routing.insert(
                "enable_adblock".into(),
                toml::Value::Boolean(self.routing.enable_adblock),
            );
        }
        if let Some(ref dir) = self.routing.rules_dir {
            routing.insert(
                "rules_dir".into(),
                toml::Value::String(dir.to_string_lossy().into_owned()),
            );
        }
        if self.routing.auto_update_rules != r_def.auto_update_rules {
            routing.insert(
                "auto_update_rules".into(),
                toml::Value::Boolean(self.routing.auto_update_rules),
            );
        }
        if self.routing.auto_update_interval_hours != r_def.auto_update_interval_hours {
            routing.insert(
                "auto_update_interval_hours".into(),
                toml::Value::Integer(self.routing.auto_update_interval_hours as i64),
            );
        }
        if self.routing.allow_proxy_private {
            routing.insert("allow_proxy_private".into(), toml::Value::Boolean(true));
        }
        if !self.routing.direct_domains.is_empty() {
            routing.insert(
                "direct_domains".into(),
                toml::Value::try_from(&self.routing.direct_domains)?,
            );
        }
        if !self.routing.proxy_domains.is_empty() {
            routing.insert(
                "proxy_domains".into(),
                toml::Value::try_from(&self.routing.proxy_domains)?,
            );
        }
        if !self.routing.reject_domains.is_empty() {
            routing.insert(
                "reject_domains".into(),
                toml::Value::try_from(&self.routing.reject_domains)?,
            );
        }
        if !self.routing.direct_cidrs.is_empty() {
            routing.insert(
                "direct_cidrs".into(),
                toml::Value::try_from(&self.routing.direct_cidrs)?,
            );
        }
        if !self.routing.proxy_cidrs.is_empty() {
            routing.insert(
                "proxy_cidrs".into(),
                toml::Value::try_from(&self.routing.proxy_cidrs)?,
            );
        }
        if !self.routing.reject_cidrs.is_empty() {
            routing.insert(
                "reject_cidrs".into(),
                toml::Value::try_from(&self.routing.reject_cidrs)?,
            );
        }
        if !routing.is_empty() {
            root.insert("routing".into(), toml::Value::Table(routing));
        }

        // Only emit `[dns]` keys that differ from defaults.
        let d_def = DnsConfig::default();
        let mut dns = toml::map::Map::new();
        if self.dns.cn_doh_urls != d_def.cn_doh_urls {
            dns.insert(
                "cn_doh_urls".into(),
                toml::Value::try_from(&self.dns.cn_doh_urls)?,
            );
        }
        if self.dns.proxy_dns_servers != d_def.proxy_dns_servers {
            dns.insert(
                "proxy_dns_servers".into(),
                toml::Value::try_from(&self.dns.proxy_dns_servers)?,
            );
        }
        if self.dns.filter_aaaa != d_def.filter_aaaa {
            dns.insert("filter_aaaa".into(), toml::Value::Boolean(self.dns.filter_aaaa));
        }
        if self.dns.cache_size != d_def.cache_size {
            dns.insert(
                "cache_size".into(),
                toml::Value::Integer(self.dns.cache_size as i64),
            );
        }
        if self.dns.reverse_map_size != d_def.reverse_map_size {
            dns.insert(
                "reverse_map_size".into(),
                toml::Value::Integer(self.dns.reverse_map_size as i64),
            );
        }
        if self.dns.timeout_ms != d_def.timeout_ms {
            dns.insert(
                "timeout_ms".into(),
                toml::Value::Integer(self.dns.timeout_ms as i64),
            );
        }
        if !dns.is_empty() {
            root.insert("dns".into(), toml::Value::Table(dns));
        }

        if !self.nodes.is_empty() {
            let mut node_tables = Vec::with_capacity(self.nodes.len());
            for n in &self.nodes {
                let mut nt = toml::map::Map::new();
                nt.insert("name".into(), toml::Value::String(n.name.clone()));
                nt.insert("server".into(), toml::Value::String(n.server.clone()));
                nt.insert("psk".into(), toml::Value::String(n.psk.clone()));
                if let Some(ref s) = n.sni {
                    if !s.trim().is_empty() && s.trim() != extract_host(&n.server) {
                        nt.insert("sni".into(), toml::Value::String(s.clone()));
                    }
                }
                if n.transport != TransportMode::default() {
                    nt.insert("transport".into(), toml::Value::try_from(n.transport)?);
                }
                if n.congestion != CongestionMode::default() {
                    nt.insert("congestion".into(), toml::Value::try_from(n.congestion)?);
                }
                if n.max_rx_mbps != default_max_rx_mbps() {
                    nt.insert(
                        "max_rx_mbps".into(),
                        toml::Value::Integer(n.max_rx_mbps as i64),
                    );
                }
                if n.max_tx_mbps != default_max_tx_mbps() {
                    nt.insert(
                        "max_tx_mbps".into(),
                        toml::Value::Integer(n.max_tx_mbps as i64),
                    );
                }
                node_tables.push(toml::Value::Table(nt));
            }
            root.insert("nodes".into(), toml::Value::Array(node_tables));
        }

        let body = toml::to_string_pretty(&toml::Value::Table(root))
            .context("failed to serialize EngineConfig to TOML")?;
        Ok(format!("# Windhop client configuration\n{body}"))
    }

    /// Atomically persists the minimal TOML config to `path` (with `0600` permissions on Unix).
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let content = self.to_minimal_toml()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create config parent dir {}", parent.display())
                })?;
            }
        }
        let tmp_path = path.with_extension("toml.tmp");
        std::fs::write(&tmp_path, content.as_bytes())
            .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to replace config file {}", path.display()))?;
        Ok(())
    }
}

pub fn extract_host(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        host.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_two_line_toml_parses_and_roundtrips() {
        let raw = r#"
server = "example.com:8881"
psk = "secret-pass"
"#;
        let cfg: EngineConfig = toml::from_str(raw).expect("minimal 2-line config parses");
        assert_eq!(cfg.server, "example.com:8881");
        assert_eq!(cfg.effective_sni(), "example.com");
        assert_eq!(cfg.socks5_listen, "127.0.0.1:1080");
        assert_eq!(cfg.http_listen.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(cfg.api_listen.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(cfg.transport, TransportMode::Auto);
        assert_eq!(cfg.congestion, CongestionMode::Auto);
        assert_eq!(cfg.routing.mode, RouteMode::Rule);

        let serialized = cfg.to_minimal_toml().expect("serialize minimal toml");
        let non_comment_lines: Vec<&str> = serialized
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            .collect();
        assert_eq!(
            non_comment_lines.len(),
            2,
            "expected only server & psk in minimal TOML, got:\n{serialized}"
        );

        let dir = std::env::temp_dir().join(format!(
            "windhop_cfg_test_{}",
            std::process::id()
        ));
        let path = dir.join("client.toml");
        cfg.save_to_file(&path).expect("atomic save_to_file");
        let reloaded = EngineConfig::from_file(&path).expect("reload saved minimal config");
        assert_eq!(reloaded.server, cfg.server);
        assert_eq!(reloaded.psk, cfg.psk);
        assert_eq!(reloaded.http_listen, cfg.http_listen);
        assert_eq!(reloaded.api_listen, cfg.api_listen);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
