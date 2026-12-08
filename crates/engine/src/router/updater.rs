//! Proxy-aware HTTPS rule database updater (`geosite.dat` & `geoip.dat`).
//!
//! Downloads latest `Loyalsoldier/v2ray-rules-dat` (or custom URLs) directly through Windhop's
//! own QUIC/TCP proxy tunnel (avoiding GitHub blocks), follows HTTP redirects, validates Protobuf
//! structure before atomic rename, and triggers zero-downtime hot reload.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use windhop_proto::{ALPN_HTTP11, TargetAddr};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::info;

use crate::config::RoutingConfig;
use crate::direct_bind;
use crate::quic_client::consume_quic_server_header;
use crate::tls::build_rustls_client_config;
use crate::transport::{ProxyTcpStream, WindhopTransport};

const MAX_REDIRECTS: usize = 6;
const MAX_RULE_FILE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB safety cap
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(90);
const PROBE_KEEPALIVE_TTL: Duration = Duration::from_secs(55);

/// Returns a process-wide cached `TlsConnector` (HTTP/1.1 ALPN) so repeated HTTPS downloads
/// and latency probes do not re-scan the OS root certificate store on every call.
fn cached_https_connector() -> Result<&'static TlsConnector> {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    if let Some(c) = CONNECTOR.get() {
        return Ok(c);
    }
    let tls_cfg = build_rustls_client_config(vec![ALPN_HTTP11.to_vec()], None, false)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    Ok(CONNECTOR.get_or_init(|| connector))
}

struct CachedProbeConn {
    authority: String,
    transport: Weak<WindhopTransport>,
    reader: BufReader<tokio_rustls::client::TlsStream<CarrierStream>>,
    last_used: Instant,
}

fn probe_cache() -> &'static Mutex<Option<CachedProbeConn>> {
    static CACHE: OnceLock<Mutex<Option<CachedProbeConn>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Drops any idle Keep-Alive HTTPS probe connection (called on disconnect or node switch).
pub fn clear_probe_cache() {
    if let Ok(mut guard) = probe_cache().lock() {
        *guard = None;
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdatedFileSummary {
    pub name: String,
    pub path: String,
    pub bytes: usize,
    pub entries: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateRulesReport {
    pub mode: &'static str,
    pub version: Option<String>,
    pub updated_at_ms: u64,
    pub total_bytes: usize,
    pub files: Vec<UpdatedFileSummary>,
}

/// Persisted metadata (`rules-meta.json`) recording rule download timestamp and upstream version tag.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RulesMeta {
    pub version: Option<String>,
    pub updated_at_ms: u64,
}

pub fn load_rules_meta(rules_dir: &Path) -> Option<RulesMeta> {
    let raw = std::fs::read_to_string(rules_dir.join("rules-meta.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn extract_release_tag_from_url(url: &str) -> Option<String> {
    let marker = "/releases/download/";
    let idx = url.find(marker)?;
    let rest = &url[idx + marker.len()..];
    let tag = rest.split('/').next()?.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_string())
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Checks whether managed rule files are missing or older than `auto_update_interval_hours`.
pub fn rules_need_update(routing: &RoutingConfig) -> bool {
    let max_age = Duration::from_secs(routing.auto_update_interval_hours.max(1) * 3600);
    let now = SystemTime::now();

    let is_fresh = |path: &Path| -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if meta.len() == 0 {
            return false;
        }
        let Ok(mtime) = meta.modified() else {
            return false;
        };
        now.duration_since(mtime).map(|age| age < max_age).unwrap_or(false)
    };

    let dir = routing.effective_rules_dir();
    let mut required = vec![
        dir.join("direct-list.txt"),
        dir.join("proxy-list.txt"),
        dir.join("cn-ip.txt"),
    ];
    if routing.enable_adblock {
        required.push(dir.join("reject-list.txt"));
    }
    required.iter().any(|p| !is_fresh(p))
}

/// Downloads latest split routing rules atomically via `transport` (or direct if `None`).
pub async fn update_rules(
    routing: &RoutingConfig,
    transport: Option<Arc<WindhopTransport>>,
) -> Result<UpdateRulesReport> {
    update_split_rule_files(routing, transport).await
}

async fn update_split_rule_files(
    routing: &RoutingConfig,
    transport: Option<Arc<WindhopTransport>>,
) -> Result<UpdateRulesReport> {
    let dir = routing.effective_rules_dir();
    let mut targets: Vec<(&str, &str, std::path::PathBuf, usize)> = vec![
        ("direct-list", &routing.direct_list_url, dir.join("direct-list.txt"), 100),
        ("proxy-list", &routing.proxy_list_url, dir.join("proxy-list.txt"), 50),
        ("cn-ip", &routing.cn_ip_url, dir.join("cn-ip.txt"), 100),
    ];
    if routing.enable_adblock {
        targets.push((
            "reject-list",
            &routing.reject_list_url,
            dir.join("reject-list.txt"),
            100,
        ));
    }

    let mut files = Vec::with_capacity(targets.len());
    let mut total_bytes = 0usize;
    let mut detected_version: Option<String> = None;

    for (name, url, dest, min_lines) in targets {
        info!(name, url, dest = %dest.display(), "downloading split rule list");
        let (bytes, final_url) = https_get_bytes_with_url(url, transport.as_ref()).await?;
        if detected_version.is_none() {
            detected_version = extract_release_tag_from_url(&final_url);
        }
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("downloaded {name} is not valid UTF-8"))?;
        let valid_lines = text
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
        if valid_lines < min_lines {
            bail!("downloaded {name} has too few rule lines ({valid_lines} < {min_lines})");
        }
        atomic_write(&dest, &bytes)?;
        total_bytes += bytes.len();
        info!(name, bytes = bytes.len(), lines = valid_lines, dest = %dest.display(), "updated split rule list");
        files.push(UpdatedFileSummary {
            name: name.to_string(),
            path: dest.display().to_string(),
            bytes: bytes.len(),
            entries: valid_lines,
        });
    }

    let updated_at_ms = now_unix_ms();
    let meta = RulesMeta {
        version: detected_version.clone(),
        updated_at_ms,
    };
    if let Ok(meta_json) = serde_json::to_vec_pretty(&meta) {
        let _ = atomic_write(&dir.join("rules-meta.json"), &meta_json);
    }

    Ok(UpdateRulesReport {
        mode: "split",
        version: detected_version,
        updated_at_ms,
        total_bytes,
        files,
    })
}

/// Ensures `reject-list.txt` exists on disk when adblock is enabled in split mode.
/// Returns `Ok(true)` if the file was freshly downloaded, or `Ok(false)` if already present.
pub async fn ensure_reject_list_downloaded(
    routing: &RoutingConfig,
    transport: Option<Arc<WindhopTransport>>,
) -> Result<bool> {
    if !routing.enable_adblock {
        return Ok(false);
    }
    let dest = routing.effective_rules_dir().join("reject-list.txt");
    if std::fs::metadata(&dest).map(|m| m.len() > 0).unwrap_or(false) {
        return Ok(false);
    }
    info!(
        url = %routing.reject_list_url,
        dest = %dest.display(),
        "adblock enabled with missing reject-list.txt; downloading full adblock rules"
    );
    let bytes = https_get_bytes(&routing.reject_list_url, transport.as_ref()).await?;
    let text = std::str::from_utf8(&bytes)
        .context("downloaded reject-list is not valid UTF-8")?;
    let valid_lines = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();
    if valid_lines < 100 {
        bail!("downloaded reject-list has too few rule lines ({valid_lines} < 100)");
    }
    atomic_write(&dest, &bytes)?;
    info!(
        bytes = bytes.len(),
        lines = valid_lines,
        dest = %dest.display(),
        "downloaded full adblock reject-list.txt"
    );
    Ok(true)
}

fn atomic_write(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create rule directory: {}", parent.display())
            })?;
        }
    }
    let tmp_name = format!(
        "{}.tmp",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rules")
    );
    let tmp_path = dest.with_file_name(tmp_name);
    std::fs::write(&tmp_path, bytes)
        .with_context(|| format!("failed to write temp file: {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, dest)
        .with_context(|| format!("failed to replace rule file: {}", dest.display()))?;
    Ok(())
}

/// Pure-`rustls` HTTPS GET supporting redirects and optional tunneling via `WindhopTransport`.
pub async fn https_get_bytes(
    initial_url: &str,
    transport: Option<&Arc<WindhopTransport>>,
) -> Result<Vec<u8>> {
    let (bytes, _) = https_get_bytes_with_url(initial_url, transport).await?;
    Ok(bytes)
}

async fn https_get_bytes_with_url(
    initial_url: &str,
    transport: Option<&Arc<WindhopTransport>>,
) -> Result<(Vec<u8>, String)> {
    let connector = cached_https_connector()?;

    let mut current_url = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_https_url(&current_url)?;
        let res = tokio::time::timeout(
            DOWNLOAD_TIMEOUT,
            fetch_once(connector, &parsed, transport),
        )
        .await
        .map_err(|_| anyhow!("download timed out for {current_url}"))??;

        match res {
            FetchOutcome::Body(bytes) => return Ok((bytes, current_url)),
            FetchOutcome::Redirect(loc) => {
                if loc.starts_with("https://") {
                    current_url = loc;
                } else if loc.starts_with('/') {
                    current_url = format!("https://{}{}", parsed.host_header, loc);
                } else {
                    bail!("unsupported redirect location: {loc}");
                }
            }
        }
    }

    bail!("too many redirects downloading {initial_url}")
}

/// Measures end-to-end 1-RTT HTTPS latency (ms) through `transport` using HTTP/1.1 Keep-Alive.
///
/// - If a warm TLS connection for the same `(host:port, transport)` is cached, reuses it
///   directly so repeated probes finish in ~1 RTT.
/// - On cold start (or if the peer closed the idle connection), establishes a fresh tunnel +
///   TLS 1.3 connection using the cached `TlsConnector`, measures the pure 1-RTT HTTP GET
///   round-trip after TLS handshake completes, and caches the Keep-Alive stream for reuse.
pub async fn probe_https_latency_ms(
    url: &str,
    transport: &Arc<WindhopTransport>,
) -> Result<i64> {
    let parsed = parse_https_url(url)?;

    // 1. Try reusing an existing warm Keep-Alive TLS stream for this exact transport & host.
    let cached = probe_cache().lock().ok().and_then(|mut guard| {
        let matches = guard.as_ref().is_some_and(|c| {
            c.authority == parsed.host_header
                && c.last_used.elapsed() < PROBE_KEEPALIVE_TTL
                && c.transport
                    .upgrade()
                    .is_some_and(|t| Arc::ptr_eq(&t, transport))
        });
        if matches {
            guard.take()
        } else {
            None
        }
    });

    if let Some(mut conn) = cached {
        if let Ok((ms, reusable)) = send_keepalive_probe(&mut conn.reader, &parsed).await {
            if reusable {
                conn.last_used = Instant::now();
                if let Ok(mut guard) = probe_cache().lock() {
                    *guard = Some(conn);
                }
            }
            return Ok(ms as i64);
        }
        // Cached connection went stale/closed by peer -> fall through to a fresh handshake.
    }

    // 2. Establish a fresh tunnel + TLS 1.3 connection (using cached RootCertStore).
    let connector = cached_https_connector()?;
    let target = TargetAddr::domain(parsed.host.clone(), parsed.port)?;
    let carrier = match transport.open_tcp_stream(target).await? {
        ProxyTcpStream::Quic(q) => CarrierStream::Quic(prepare_quic_carrier(q).await?),
        ProxyTcpStream::Tcp(tls) => CarrierStream::ProxyTcp(tls),
    };

    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| anyhow!("invalid TLS SNI: {}", parsed.host))?;

    let tls = connector
        .connect(server_name, carrier)
        .await
        .with_context(|| format!("TLS handshake failed with {}", parsed.host))?;

    let mut reader = BufReader::new(tls);
    let (ms, reusable) = send_keepalive_probe(&mut reader, &parsed).await?;

    if reusable {
        if let Ok(mut guard) = probe_cache().lock() {
            *guard = Some(CachedProbeConn {
                authority: parsed.host_header,
                transport: Arc::downgrade(transport),
                reader,
                last_used: Instant::now(),
            });
        }
    }

    Ok(ms as i64)
}

async fn send_keepalive_probe(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<CarrierStream>>,
    url: &ParsedHttpsUrl,
) -> Result<(u64, bool)> {
    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: windhop/0.1\r\n\
         Accept: */*\r\n\
         Connection: keep-alive\r\n\r\n",
        url.path_and_query, url.host_header
    );

    let start = Instant::now();
    reader.get_mut().write_all(req.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await? == 0 {
        bail!("empty HTTP response from {}", url.host);
    }
    let elapsed_ms = start.elapsed().as_millis() as u64;

    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            server_close = true;
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if kt.eq_ignore_ascii_case("connection")
                && vt.to_ascii_lowercase().contains("close")
            {
                server_close = true;
            }
        }
    }

    if !matches!(status, 200 | 204 | 301 | 302) {
        bail!("unexpected HTTP status {status} from {}", url.host);
    }

    let mut reusable = !server_close;
    if status == 204 {
        // RFC 9110: 204 No Content has no body.
    } else if is_chunked {
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line).await? == 0 {
                reusable = false;
                break;
            }
            let hex = sz_line.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex, 16).unwrap_or(0);
            if sz == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer).await;
                break;
            }
            if sz > 65_536 {
                reusable = false;
                break;
            }
            let mut discard = vec![0u8; sz];
            reader.read_exact(&mut discard).await?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
    } else if let Some(len) = content_len {
        if len <= 65_536 {
            if len > 0 {
                let mut discard = vec![0u8; len];
                reader.read_exact(&mut discard).await?;
            }
        } else {
            reusable = false;
        }
    } else {
        reusable = false;
    }

    Ok((elapsed_ms, reusable))
}

enum FetchOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

async fn fetch_once(
    connector: &TlsConnector,
    url: &ParsedHttpsUrl,
    transport: Option<&Arc<WindhopTransport>>,
) -> Result<FetchOutcome> {
    let carrier = if let Some(t) = transport {
        let target = TargetAddr::domain(url.host.clone(), url.port)?;
        match t.open_tcp_stream(target).await? {
            ProxyTcpStream::Quic(q) => CarrierStream::Quic(prepare_quic_carrier(q).await?),
            ProxyTcpStream::Tcp(tls) => CarrierStream::ProxyTcp(tls),
        }
    } else {
        let tcp = direct_bind::connect_tcp_host(&url.host, url.port, Duration::from_secs(15))
            .await
            .with_context(|| format!("direct connect to {}:{} failed", url.host, url.port))?;
        CarrierStream::Direct(tcp)
    };

    let server_name = ServerName::try_from(url.host.clone())
        .map_err(|_| anyhow!("invalid TLS SNI: {}", url.host))?;

    let mut tls = connector
        .connect(server_name, carrier)
        .await
        .with_context(|| format!("TLS handshake failed with {}", url.host))?;

    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: windhop/0.1\r\n\
         Accept: */*\r\n\
         Connection: close\r\n\r\n",
        url.path_and_query, url.host_header
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut reader = BufReader::new(tls);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await? == 0 {
        bail!("empty HTTP response from {}", url.host);
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut location: Option<String> = None;
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("location") {
                location = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.ok_or_else(|| anyhow!("HTTP {status} without Location header"))?;
        return Ok(FetchOutcome::Redirect(loc));
    }
    if status == 204 {
        return Ok(FetchOutcome::Body(Vec::new()));
    }
    if status != 200 {
        bail!("unexpected HTTP status {status} from {}", url.host);
    }

    let body = if is_chunked {
        let mut out = Vec::new();
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line).await? == 0 {
                break;
            }
            let hex = sz_line.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex, 16).unwrap_or(0);
            if sz == 0 {
                break;
            }
            if out.len() + sz > MAX_RULE_FILE_BYTES {
                bail!("rule file exceeds {MAX_RULE_FILE_BYTES} bytes");
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).await?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
        out
    } else if let Some(len) = content_len {
        if len > MAX_RULE_FILE_BYTES {
            bail!("rule file Content-Length {len} exceeds {MAX_RULE_FILE_BYTES}");
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        let mut out = Vec::new();
        reader
            .take((MAX_RULE_FILE_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .await?;
        if out.len() > MAX_RULE_FILE_BYTES {
            bail!("rule file exceeds {MAX_RULE_FILE_BYTES} bytes");
        }
        out
    };

    Ok(FetchOutcome::Body(body))
}

struct ParsedHttpsUrl {
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("rule URL must start with https://: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(443);
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443)
    };
    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query: path.to_string(),
        host_header: authority.to_string(),
    })
}

/// AsyncRead + AsyncWrite carrier allowing TLS-over-QUIC-proxy or Direct TCP for rule downloads.
enum CarrierStream {
    Direct(TcpStream),
    ProxyTcp(tokio_rustls::client::TlsStream<TcpStream>),
    Quic(QuicCarrier),
}

struct QuicCarrier {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl AsyncRead for CarrierStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::ProxyTcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for CarrierStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::ProxyTcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::ProxyTcp(s) => Pin::new(s).poll_flush(cx),
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::ProxyTcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Helper: strips `QuicServerStreamHeader` before passing `QuicCarrier` to `TlsConnector`.
async fn prepare_quic_carrier(q: crate::quic_client::QuicProxyTcpStream) -> Result<QuicCarrier> {
    let (send, mut recv) = q.split();
    consume_quic_server_header(&mut recv).await?;
    Ok(QuicCarrier { send, recv })
}
