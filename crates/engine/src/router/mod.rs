//! Routing & rule engine implementing the priority pipeline in `PLAN.md` §3 Phase 2.1:
//!
//! 1. Proxy server's own IP/domain & private/loopback/LAN IPs -> `Direct` (prevents loops)
//! 2. Global/Direct mode overrides
//! 3. Custom user rules (`Reject` -> `Direct` -> `Proxy`)
//! 4. Domain match (explicit, sniffed SNI/Host, or DNS reverse-learned `IP -> Domain`)
//! 5. GeoIP (China CIDR) match -> `Direct`
//! 6. Default -> `Proxy`

pub mod builtin_cn;
pub mod domain_trie;
pub mod ip_radix;
pub mod updater;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::UNIX_EPOCH;

use anyhow::Result;
use serde::Serialize;
use windhop_proto::TargetAddr;
use tracing::{info, warn};

use crate::config::{RouteMode, RoutingConfig};
use crate::router::builtin_cn::{
    BUILTIN_CN_DOMAINS, BUILTIN_PROXY_DOMAINS, BUILTIN_REJECT_DOMAINS, load_builtin_cn_ips,
};
use crate::router::domain_trie::{DomainMatcher, normalize_domain};
use crate::router::ip_radix::{IpRadixSet, is_private_or_local_ip};
use crate::router::updater::load_rules_meta;

/// Snapshot of active loaded routing rule counts (for `/stats` & `/rules/update`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuleCounts {
    pub cn_domains: usize,
    pub proxy_domains: usize,
    pub reject_domains: usize,
    pub cn_cidrs: usize,
    pub proxy_cidrs: usize,
    pub adblock_enabled: bool,
    pub external_domains_loaded: bool,
    pub external_ips_loaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Routing decision for a connection or UDP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteAction {
    Direct,
    Proxy,
    Reject,
    Tailscale,
}

/// DNS QNAME classification for the dual-upstream anti-pollution resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRouteClass {
    /// Ad / blocked domain -> return `NXDOMAIN`.
    Reject,
    /// Known domestic / direct domain -> query China DoH directly.
    DirectCn,
    /// Known foreign / proxy domain -> query Proxy DNS over QUIC Datagram.
    ProxyForeign,
    /// Unknown domain -> query China DoH first, then validate with GeoIP fallback!
    Unknown,
}

struct RuleTables {
    mode: RouteMode,
    sniffing: bool,
    allow_proxy_private: bool,
    server_hosts: Vec<String>,
    server_ips: Vec<IpAddr>,

    // Custom high-priority rules
    custom_reject_domains: DomainMatcher,
    custom_direct_domains: DomainMatcher,
    custom_proxy_domains: DomainMatcher,
    custom_reject_ips: IpRadixSet,
    custom_direct_ips: IpRadixSet,
    custom_proxy_ips: IpRadixSet,

    // Built-in / external Geo rules
    cn_domains: DomainMatcher,
    proxy_domains: DomainMatcher,
    reject_domains: DomainMatcher,
    cn_ips: IpRadixSet,
    proxy_ips: IpRadixSet,
    tailscale_socks5: Option<String>,
    tailscale_token: Option<String>,
    tailscale_ips: IpRadixSet,
    adblock_enabled: bool,
    external_domains_loaded: bool,
    external_ips_loaded: bool,
    rules_updated_at_ms: Option<u64>,
    rules_version: Option<String>,
}

/// Thread-safe, hot-reloadable routing engine.
pub struct Router {
    tables: RwLock<RuleTables>,
}

impl Router {
    pub fn build(cfg: &RoutingConfig, server_hosts: Vec<String>, server_ips: Vec<IpAddr>) -> Self {
        let tables = compile_tables(cfg, server_hosts, server_ips);
        Self {
            tables: RwLock::new(tables),
        }
    }

    /// Hot-reloads all rules from updated config & external files without restarting.
    pub fn reload(
        &self,
        cfg: &RoutingConfig,
        server_hosts: Vec<String>,
        server_ips: Vec<IpAddr>,
    ) -> Result<()> {
        let new_tables = compile_tables(cfg, server_hosts, server_ips);
        if let Ok(mut guard) = self.tables.write() {
            *guard = new_tables;
        }
        Ok(())
    }

    /// Updates only the routing mode (`rule` / `global` / `direct`) at runtime.
    pub fn set_mode(&self, mode: RouteMode) {
        if let Ok(mut guard) = self.tables.write() {
            guard.mode = mode;
        }
    }

    pub fn mode(&self) -> RouteMode {
        self.tables
            .read()
            .map(|g| g.mode)
            .unwrap_or(RouteMode::Rule)
    }

    pub fn sniffing_enabled(&self) -> bool {
        self.tables.read().map(|g| g.sniffing).unwrap_or(true)
    }

    pub fn server_ips(&self) -> Vec<IpAddr> {
        self.tables
            .read()
            .map(|g| g.server_ips.clone())
            .unwrap_or_default()
    }

    pub fn rule_counts(&self) -> RuleCounts {
        self.tables
            .read()
            .map(|t| RuleCounts {
                cn_domains: t.cn_domains.len() + t.custom_direct_domains.len(),
                proxy_domains: t.proxy_domains.len() + t.custom_proxy_domains.len(),
                reject_domains: t.reject_domains.len() + t.custom_reject_domains.len(),
                cn_cidrs: t.cn_ips.len() + t.custom_direct_ips.len(),
                proxy_cidrs: t.proxy_ips.len() + t.custom_proxy_ips.len(),
                adblock_enabled: t.adblock_enabled,
                external_domains_loaded: t.external_domains_loaded,
                external_ips_loaded: t.external_ips_loaded,
                updated_at_ms: t.rules_updated_at_ms,
                version: t.rules_version.clone(),
            })
            .unwrap_or_default()
    }

    /// Returns true if `ip` belongs to the China GeoIP table (used by DNS anti-pollution fallback).
    pub fn is_china_ip(&self, ip: IpAddr) -> bool {
        let Ok(t) = self.tables.read() else {
            return false;
        };
        t.cn_ips.contains(ip) || t.custom_direct_ips.contains(ip)
    }

    /// Returns the local SOCKS5 address for embedded Tailscale, if configured and active.
    pub fn tailscale_socks5(&self) -> Option<String> {
        self.tables
            .read()
            .ok()
            .and_then(|t| t.tailscale_socks5.clone())
    }

    /// Returns the optional per-session SOCKS5 auth token for embedded Tailscale.
    pub fn tailscale_token(&self) -> Option<String> {
        self.tables
            .read()
            .ok()
            .and_then(|t| t.tailscale_token.clone())
    }

    /// Returns true if `ip` should be routed directly into the embedded Tailscale mesh.
    pub fn is_tailscale_ip(&self, ip: IpAddr) -> bool {
        let Ok(t) = self.tables.read() else {
            return false;
        };
        if t.tailscale_socks5.is_none() || t.tailscale_ips.is_empty() {
            return false;
        }
        if t.server_ips.contains(&ip) {
            return false;
        }
        t.tailscale_ips.contains(ip)
    }

    /// Classifies a DNS query domain (`QNAME`) for dual-upstream routing.
    pub fn classify_dns_domain(&self, domain: &str) -> DnsRouteClass {
        let norm = normalize_domain(domain);
        let Ok(t) = self.tables.read() else {
            return DnsRouteClass::Unknown;
        };

        // Proxy server's own domain must ALWAYS resolve directly to avoid bootstrap deadlock.
        if t.server_hosts.iter().any(|h| h == &norm) {
            return DnsRouteClass::DirectCn;
        }

        // Adblock / custom reject rules apply across ALL routing modes (Rule, Global, Direct).
        if t.custom_reject_domains.matches(&norm) || t.reject_domains.matches(&norm) {
            return DnsRouteClass::Reject;
        }

        match t.mode {
            RouteMode::Direct => return DnsRouteClass::DirectCn,
            RouteMode::Global => return DnsRouteClass::ProxyForeign,
            RouteMode::Rule => {}
        }

        if t.custom_direct_domains.matches(&norm) {
            return DnsRouteClass::DirectCn;
        }
        if t.custom_proxy_domains.matches(&norm) {
            return DnsRouteClass::ProxyForeign;
        }
        if t.proxy_domains.matches(&norm) {
            return DnsRouteClass::ProxyForeign;
        }
        if t.cn_domains.matches(&norm) {
            return DnsRouteClass::DirectCn;
        }

        DnsRouteClass::Unknown
    }

    /// Evaluates the full routing priority pipeline for a target address plus optional
    /// sniffed or DNS-learned domain.
    pub fn decide(
        &self,
        target: &TargetAddr,
        sniffed_domain: Option<&str>,
        dns_learned_domain: Option<&str>,
    ) -> (RouteAction, &'static str) {
        let Ok(t) = self.tables.read() else {
            return (RouteAction::Proxy, "default");
        };

        let target_ip = target.as_socket_addr().map(|sa| sa.ip());
        let explicit_domain = match target {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            _ => None,
        };
        let effective_domain = explicit_domain
            .or(sniffed_domain)
            .or(dns_learned_domain)
            .map(normalize_domain);

        // Step 1: Server's own IP/domain -> ALWAYS DIRECT (anti-loop),
        // then Tailscale CIDRs (so 100.64.0.0/10 & remote subnets coexist with local LAN),
        // then Private / Loopback / Local -> DIRECT.
        if let Some(ip) = target_ip {
            if !t.allow_proxy_private && t.server_ips.contains(&ip) {
                return (RouteAction::Direct, "server-ip");
            }
            if t.tailscale_socks5.is_some() && t.tailscale_ips.contains(ip) {
                return (RouteAction::Tailscale, "tailscale-cidr");
            }
            if !t.allow_proxy_private && is_private_or_local_ip(ip) {
                return (RouteAction::Direct, "private-ip");
            }
        }
        if let Some(ref d) = effective_domain {
            if d == "localhost" || d.ends_with(".local") || d.ends_with(".lan") {
                return (RouteAction::Direct, "local-domain");
            }
            if t.server_hosts.iter().any(|h| h == d) {
                return (RouteAction::Direct, "server-domain");
            }
        }

        // Adblock / custom reject rules apply across ALL routing modes (Rule, Global, Direct).
        if let Some(ref d) = effective_domain {
            if t.custom_reject_domains.matches(d) {
                return (RouteAction::Reject, "custom-reject-domain");
            }
            if t.reject_domains.matches(d) {
                return (RouteAction::Reject, "rule-reject-domain");
            }
        }
        if let Some(ip) = target_ip {
            if t.custom_reject_ips.contains(ip) {
                return (RouteAction::Reject, "custom-reject-ip");
            }
        }

        // Mode overrides
        match t.mode {
            RouteMode::Direct => return (RouteAction::Direct, "mode-direct"),
            RouteMode::Global => return (RouteAction::Proxy, "mode-global"),
            RouteMode::Rule => {}
        }

        // Step 2: Custom user rules (Direct -> Proxy)
        if let Some(ref d) = effective_domain {
            if t.custom_direct_domains.matches(d) {
                return (RouteAction::Direct, "custom-direct-domain");
            }
            if t.custom_proxy_domains.matches(d) {
                return (RouteAction::Proxy, "custom-proxy-domain");
            }
        }
        if let Some(ip) = target_ip {
            if t.custom_direct_ips.contains(ip) {
                return (RouteAction::Direct, "custom-direct-ip");
            }
            if t.custom_proxy_ips.contains(ip) {
                return (RouteAction::Proxy, "custom-proxy-ip");
            }
        }

        // Step 3: Domain matching (built-in / geosite / external Proxy & CN rules)
        if let Some(ref d) = effective_domain {
            if t.proxy_domains.matches(d) {
                return (RouteAction::Proxy, "rule-proxy-domain");
            }
            if t.cn_domains.matches(d) {
                return (RouteAction::Direct, "rule-cn-domain");
            }
        }

        // Step 4: GeoIP CIDR match (Proxy GeoIP -> CN GeoIP)
        if let Some(ip) = target_ip {
            if t.proxy_ips.contains(ip) {
                return (RouteAction::Proxy, "geoip-proxy");
            }
            if t.cn_ips.contains(ip) {
                return (RouteAction::Direct, "geoip-cn");
            }
        }

        // Step 5: Default -> Proxy
        (RouteAction::Proxy, "default-proxy")
    }
}

fn compile_tables(
    cfg: &RoutingConfig,
    server_hosts: Vec<String>,
    server_ips: Vec<IpAddr>,
) -> RuleTables {
    let mut custom_reject_domains = DomainMatcher::new();
    let mut custom_direct_domains = DomainMatcher::new();
    let mut custom_proxy_domains = DomainMatcher::new();
    let mut custom_reject_ips = IpRadixSet::new();
    let mut custom_direct_ips = IpRadixSet::new();
    let mut custom_proxy_ips = IpRadixSet::new();

    for r in &cfg.reject_domains {
        custom_reject_domains.insert_rule(r);
    }
    for r in &cfg.direct_domains {
        custom_direct_domains.insert_rule(r);
    }
    for r in &cfg.proxy_domains {
        custom_proxy_domains.insert_rule(r);
    }
    for c in &cfg.reject_cidrs {
        custom_reject_ips.insert_cidr(c);
    }
    for c in &cfg.direct_cidrs {
        custom_direct_ips.insert_cidr(c);
    }
    for c in &cfg.proxy_cidrs {
        custom_proxy_ips.insert_cidr(c);
    }

    let mut cn_domains = DomainMatcher::new();
    let mut proxy_domains = DomainMatcher::new();
    let mut reject_domains = DomainMatcher::new();
    let mut cn_ips = IpRadixSet::new();
    let proxy_ips = IpRadixSet::new();
    let mut tailscale_ips = IpRadixSet::new();
    let tailscale_socks5 = cfg
        .tailscale_socks5
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let tailscale_token = cfg
        .tailscale_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if tailscale_socks5.is_some() {
        for c in &cfg.tailscale_cidrs {
            tailscale_ips.insert_cidr(c);
        }
    }
    let mut external_domains_loaded = false;
    let mut external_ips_loaded = false;
    let mut newest_mtime_ms: Option<u64> = None;

    // Lightweight split rule files (~1.8 MiB total in `effective_rules_dir()`).
    let dir = cfg.effective_rules_dir();
    let direct_path = dir.join("direct-list.txt");
    let proxy_path = dir.join("proxy-list.txt");
    let reject_path = dir.join("reject-list.txt");
    let cn_ip_path = dir.join("cn-ip.txt");

    if direct_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&direct_path) {
            cn_domains.insert_rules_text(&text);
            external_domains_loaded = true;
            newest_mtime_ms = max_opt(newest_mtime_ms, file_mtime_ms(&direct_path));
        }
    }
    if proxy_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&proxy_path) {
            proxy_domains.insert_rules_text(&text);
            external_domains_loaded = true;
            newest_mtime_ms = max_opt(newest_mtime_ms, file_mtime_ms(&proxy_path));
        }
    }
    if cfg.enable_adblock && reject_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&reject_path) {
            reject_domains.insert_rules_text(&text);
            newest_mtime_ms = max_opt(newest_mtime_ms, file_mtime_ms(&reject_path));
        }
    }
    if cn_ip_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&cn_ip_path) {
            cn_ips.insert_cidrs_text(&text);
            if !cn_ips.is_empty() {
                external_ips_loaded = true;
                newest_mtime_ms = max_opt(newest_mtime_ms, file_mtime_ms(&cn_ip_path));
            }
        }
    }

    let meta = load_rules_meta(&dir);
    let rules_updated_at_ms = meta
        .as_ref()
        .map(|m| m.updated_at_ms)
        .filter(|&ts| ts > 0)
        .or(newest_mtime_ms);
    let rules_version = meta.and_then(|m| m.version);

    // Embedded fallback layer:
    // - Domains: compact ~250-entry domestic/foreign list until background split download finishes.
    // - IP CIDRs: full 5,402 China IPv4/IPv6 CIDRs from `cn_ip_builtin.bin` (41 KiB, 100% accurate!).
    if cfg.builtin_cn {
        if !external_domains_loaded {
            cn_domains.insert_rules_text(BUILTIN_CN_DOMAINS);
            proxy_domains.insert_rules_text(BUILTIN_PROXY_DOMAINS);
        }
        if !external_ips_loaded {
            load_builtin_cn_ips(&mut cn_ips);
        }
    }

    // Always layer compact built-in high-hit ad domains when adblock is enabled so ad-blocking
    // works immediately from second 0 even before `reject-list.txt` finishes downloading.
    if cfg.enable_adblock {
        reject_domains.insert_rules_text(BUILTIN_REJECT_DOMAINS);
    }

    // Layer any user-configured extra text / Clash YAML rule files on top.
    if cfg.enable_adblock || !cfg.reject_domain_files.is_empty() {
        load_domain_files(&cfg.reject_domain_files, &mut reject_domains);
    }
    load_domain_files(&cfg.direct_domain_files, &mut cn_domains);
    load_domain_files(&cfg.proxy_domain_files, &mut proxy_domains);
    load_ip_files(&cfg.direct_ip_files, &mut cn_ips);

    // Seal all DomainMatchers into compact sorted contiguous arenas.
    custom_reject_domains.seal();
    custom_direct_domains.seal();
    custom_proxy_domains.seal();
    cn_domains.seal();
    proxy_domains.seal();
    reject_domains.seal();

    let norm_server_hosts: Vec<String> = server_hosts
        .into_iter()
        .map(|h| normalize_domain(&h))
        .filter(|h| !h.is_empty())
        .collect();

    info!(
        mode = ?cfg.mode,
        external_domains = external_domains_loaded,
        external_ips = external_ips_loaded,
        adblock = cfg.enable_adblock,
        cn_domains = cn_domains.len(),
        proxy_domains = proxy_domains.len(),
        reject_domains = reject_domains.len() + custom_reject_domains.len(),
        cn_cidrs = cn_ips.len(),
        "routing tables compiled"
    );

    RuleTables {
        mode: cfg.mode,
        sniffing: cfg.sniffing,
        allow_proxy_private: cfg.allow_proxy_private,
        server_hosts: norm_server_hosts,
        server_ips,
        custom_reject_domains,
        custom_direct_domains,
        custom_proxy_domains,
        custom_reject_ips,
        custom_direct_ips,
        custom_proxy_ips,
        cn_domains,
        proxy_domains,
        reject_domains,
        cn_ips,
        proxy_ips,
        tailscale_socks5,
        tailscale_token,
        tailscale_ips,
        adblock_enabled: cfg.enable_adblock,
        external_domains_loaded,
        external_ips_loaded,
        rules_updated_at_ms,
        rules_version,
    }
}

fn file_mtime_ms(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn load_domain_files(paths: &[PathBuf], matcher: &mut DomainMatcher) {
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(text) => matcher.insert_rules_text(&text),
            Err(err) => warn!(path = %path.display(), error = %err, "failed to load domain rule file"),
        }
    }
}

fn load_ip_files(paths: &[PathBuf], set: &mut IpRadixSet) {
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(text) => set.insert_cidrs_text(&text),
            Err(err) => warn!(path = %path.display(), error = %err, "failed to load IP rule file"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn routing_priority_pipeline() {
        let cfg = RoutingConfig {
            reject_domains: vec!["ads.example.com".to_string()],
            direct_domains: vec!["my-corp.com".to_string()],
            proxy_domains: vec!["special.cn".to_string()],
            ..RoutingConfig::default()
        };
        let router = Router::build(
            &cfg,
            vec!["o1.weibin.me".to_string()],
            vec!["129.146.104.26".parse().unwrap()],
        );

        // Private & server own IP/domain -> Direct
        assert_eq!(
            router
                .decide(&TargetAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1), 80), None, None)
                .0,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&TargetAddr::domain("o1.weibin.me", 8881).unwrap(), None, None)
                .0,
            RouteAction::Direct
        );

        // Custom rules override built-in rules (e.g. `special.cn` -> Proxy despite `.cn`)
        assert_eq!(
            router
                .decide(&TargetAddr::domain("ads.example.com", 443).unwrap(), None, None)
                .0,
            RouteAction::Reject
        );
        assert_eq!(
            router
                .decide(&TargetAddr::domain("special.cn", 443).unwrap(), None, None)
                .0,
            RouteAction::Proxy
        );
        assert_eq!(
            router
                .decide(&TargetAddr::domain("api.my-corp.com", 443).unwrap(), None, None)
                .0,
            RouteAction::Direct
        );

        // Built-in CN & Foreign domains
        assert_eq!(
            router
                .decide(&TargetAddr::domain("www.baidu.com", 443).unwrap(), None, None)
                .0,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&TargetAddr::domain("mail.google.com", 443).unwrap(), None, None)
                .0,
            RouteAction::Proxy
        );

        // Pure IP with GeoIP CN vs Foreign
        assert_eq!(
            router
                .decide(&TargetAddr::Ipv4(Ipv4Addr::new(223, 5, 5, 5), 443), None, None)
                .0,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443), None, None)
                .0,
            RouteAction::Proxy
        );

        // Sniffed domain overrides pure IP
        assert_eq!(
            router
                .decide(
                    &TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
                    Some("www.taobao.com"),
                    None
                )
                .0,
            RouteAction::Direct
        );
    }

    #[test]
    fn adblock_works_immediately_across_all_modes() {
        let cfg = RoutingConfig {
            enable_adblock: true,
            rules_dir: Some(PathBuf::from("/nonexistent-windhop-test-rules-dir")),
            ..RoutingConfig::default()
        };
        let router = Router::build(&cfg, vec![], vec![]);
        assert!(router.rule_counts().reject_domains > 30);

        for mode in [RouteMode::Rule, RouteMode::Global, RouteMode::Direct] {
            router.set_mode(mode);
            assert_eq!(
                router.classify_dns_domain("pagead2.googlesyndication.com"),
                DnsRouteClass::Reject,
                "DNS adblock failed in {mode:?}"
            );
            assert_eq!(
                router
                    .decide(
                        &TargetAddr::domain("mi.gdt.qq.com", 443).unwrap(),
                        None,
                        None
                    )
                    .0,
                RouteAction::Reject,
                "TCP adblock failed in {mode:?}"
            );
        }
    }

    #[test]
    fn tailscale_routes_coexist_with_local_lan_across_all_modes() {
        let cfg = RoutingConfig {
            tailscale_socks5: Some("127.0.0.1:41234".to_string()),
            tailscale_cidrs: vec!["100.64.0.0/10".to_string(), "192.168.101.0/24".to_string()],
            rules_dir: Some(PathBuf::from("/nonexistent-windhop-test-rules-dir")),
            ..RoutingConfig::default()
        };
        let router = Router::build(&cfg, vec![], vec![]);

        for mode in [RouteMode::Rule, RouteMode::Global, RouteMode::Direct] {
            router.set_mode(mode);
            // Tailscale CGNAT IP -> Tailscale
            assert_eq!(
                router
                    .decide(&TargetAddr::Ipv4(Ipv4Addr::new(100, 100, 1, 2), 22), None, None)
                    .0,
                RouteAction::Tailscale
            );
            // Remote Tailscale subnet -> Tailscale
            assert_eq!(
                router
                    .decide(&TargetAddr::Ipv4(Ipv4Addr::new(192, 168, 101, 50), 80), None, None)
                    .0,
                RouteAction::Tailscale
            );
            // Local LAN subnet -> Direct (never swallowed by Tailscale or Global proxy)
            assert_eq!(
                router
                    .decide(&TargetAddr::Ipv4(Ipv4Addr::new(192, 168, 17, 1), 80), None, None)
                    .0,
                RouteAction::Direct
            );
        }
    }
}
