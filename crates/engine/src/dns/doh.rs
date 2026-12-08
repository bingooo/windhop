//! Lightweight pure-`rustls` RFC 8484 DNS-over-HTTPS (DoH) client.
//!
//! Uses `POST <path>` with `Content-Type: application/dns-message` over TLS 1.3 + HTTP/1.1,
//! supporting both IP SAN DoH endpoints (`https://223.5.5.5/dns-query`, `https://1.12.12.12/dns-query`)
//! and hostname endpoints without pulling in `reqwest`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;
use windhop_proto::ALPN_HTTP11;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_rustls::TlsConnector;

use crate::direct_bind;
use crate::tls::build_rustls_client_config;

/// Lightweight DoH client reusing a single shared `TlsConnector`.
pub struct DohClient {
    connector: TlsConnector,
}

impl DohClient {
    pub fn new() -> Result<Self> {
        let tls_cfg = build_rustls_client_config(vec![ALPN_HTTP11.to_vec()], None, false)?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(tls_cfg)),
        })
    }

    /// Sends a raw DNS wire query via HTTPS POST (`application/dns-message`) to `url`.
    pub async fn query(&self, url: &str, dns_wire: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let parsed = parse_doh_url(url)?;
        tokio::time::timeout(timeout, self.query_inner(&parsed, dns_wire, timeout))
            .await
            .map_err(|_| anyhow!("DoH query to {url} timed out after {timeout:?}"))?
    }

    async fn query_inner(
        &self,
        endpoint: &DohEndpoint,
        dns_wire: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let tcp = direct_bind::connect_tcp_host(&endpoint.host, endpoint.port, timeout)
            .await
            .with_context(|| {
                format!(
                    "DoH TCP connect to {}:{} failed",
                    endpoint.host, endpoint.port
                )
            })?;

        let server_name = ServerName::try_from(endpoint.host.clone())
            .map_err(|_| anyhow!("invalid DoH TLS server name: {}", endpoint.host))?;

        let mut tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("DoH TLS handshake with {} failed", endpoint.host))?;

        let req_head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            endpoint.path,
            endpoint.host_header,
            dns_wire.len()
        );
        tls.write_all(req_head.as_bytes()).await?;
        tls.write_all(dns_wire).await?;
        tls.flush().await?;

        let mut reader = BufReader::new(tls);
        let mut status_line = String::new();
        if reader.read_line(&mut status_line).await? == 0 {
            bail!("DoH server closed connection without HTTP response");
        }
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code != 200 {
            bail!("DoH server returned non-200 HTTP status: {status_code}");
        }

        let mut content_len: Option<usize> = None;
        let mut is_chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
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
                if out.len() + sz > 65535 {
                    bail!("DoH response too large");
                }
                let mut chunk = vec![0u8; sz];
                reader.read_exact(&mut chunk).await?;
                out.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf).await;
            }
            out
        } else if let Some(len) = content_len {
            if len > 65535 {
                bail!("DoH response exceeds 64KiB ({len} bytes)");
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            buf
        } else {
            let mut out = Vec::new();
            reader.take(65535).read_to_end(&mut out).await?;
            out
        };

        Ok(body)
    }
}

struct DohEndpoint {
    host: String,
    port: u16,
    path: String,
    host_header: String,
}

fn parse_doh_url(url: &str) -> Result<DohEndpoint> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("DoH URL must start with https://: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| anyhow!("malformed IPv6 host in DoH URL: {url}"))?;
        let h = &after_bracket[..end];
        let rem = &after_bracket[end + 1..];
        let p = rem
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(443);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(443);
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443)
    };

    Ok(DohEndpoint {
        host,
        port,
        path: path.to_string(),
        host_header: authority.to_string(),
    })
}
