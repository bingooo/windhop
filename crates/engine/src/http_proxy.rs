//! Local HTTP / HTTPS `CONNECT` proxy inbound (Phase 2.3) wired into `OutboundManager`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use windhop_proto::TargetAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, trace, warn};

use crate::outbound::OutboundManager;
use crate::sniffer::PrefixedStream;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

/// Local HTTP/1.1 & HTTPS `CONNECT` proxy listener.
pub struct HttpProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    outbound: Arc<OutboundManager>,
}

impl HttpProxyServer {
    pub async fn bind(listen_addr: &str, outbound: Arc<OutboundManager>) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind HTTP proxy listener on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            outbound,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) {
        info!(addr = %self.local_addr, "HTTP/HTTPS CONNECT proxy listener started");
        loop {
            match self.listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let outbound = self.outbound.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_http_proxy_client(stream, peer, outbound).await {
                            debug!(%peer, error = %err, "HTTP proxy connection ended");
                        }
                    });
                }
                Err(err) => {
                    warn!(error = %err, "HTTP proxy accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

async fn handle_http_proxy_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    outbound: Arc<OutboundManager>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await;
            bail!("HTTP proxy header exceeded limit");
        }
    };

    let head_bytes = &buf[..header_end];
    let trailing = buf[header_end + 4..].to_vec();
    let head_str = std::str::from_utf8(head_bytes).context("non-UTF8 HTTP proxy request")?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().context("empty HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?;
    let uri = parts.next().context("missing HTTP URI")?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority_to_target(uri, 443)?;
        trace!(%peer, %target, "HTTP CONNECT");
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        if trailing.is_empty() {
            outbound.relay_tcp(stream, target, "http-connect").await
        } else {
            let prefixed = PrefixedStream::new(stream, trailing);
            outbound.relay_tcp(prefixed, target, "http-connect").await
        }
    } else {
        // Plain HTTP proxy request: `GET http://host:port/path HTTP/1.1`
        let (target, rel_path, default_host_hdr) = parse_plain_http_uri(uri, &lines)?;
        trace!(%peer, %target, method, "HTTP plain proxy");

        // Reconstruct clean origin-form HTTP/1.1 request (strip Proxy-* hop-by-hop headers).
        // Because the raw TCP socket is piped directly to `relay_tcp` after the first request,
        // force `Connection: close` on non-Upgrade plain HTTP requests so browsers never send
        // subsequent proxy-form `GET http://host/path` requests over a reused Keep-Alive pipe.
        let is_upgrade = head_str.split("\r\n").skip(1).any(|line| {
            line.split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("upgrade"))
        });

        let mut rebuilt = format!("{method} {rel_path} {version}\r\n");
        let mut saw_host = false;
        for line in head_str.split("\r\n").skip(1) {
            if line.is_empty() {
                continue;
            }
            if let Some((k, _v)) = line.split_once(':') {
                let k_trim = k.trim();
                if k_trim.eq_ignore_ascii_case("proxy-connection")
                    || k_trim.eq_ignore_ascii_case("proxy-authorization")
                {
                    continue;
                }
                if !is_upgrade && k_trim.eq_ignore_ascii_case("connection") {
                    continue;
                }
                if k_trim.eq_ignore_ascii_case("host") {
                    saw_host = true;
                }
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        if !saw_host {
            rebuilt.push_str(&format!("Host: {default_host_hdr}\r\n"));
        }
        if !is_upgrade {
            rebuilt.push_str("Connection: close\r\n");
        }
        rebuilt.push_str("\r\n");

        let mut prefix = rebuilt.into_bytes();
        prefix.extend_from_slice(&trailing);
        let prefixed = PrefixedStream::new(stream, prefix);
        outbound.relay_tcp(prefixed, target, "http").await
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_authority_to_target(authority: &str, default_port: u16) -> Result<TargetAddr> {
    let trimmed = authority.trim();
    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("malformed IPv6 authority: {authority}"))?;
        let h = &rest[..end];
        let p = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h, p)
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(default_port);
        (h, p)
    } else {
        (trimmed, default_port)
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(TargetAddr::from_socket_addr(SocketAddr::new(ip, port))?)
    } else {
        Ok(TargetAddr::domain(host, port)?)
    }
}

fn parse_plain_http_uri<'a>(
    uri: &'a str,
    headers: &std::str::Split<'a, &'static str>,
) -> Result<(TargetAddr, String, String)> {
    if let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let target = parse_authority_to_target(authority, 80)?;
        return Ok((target, path.to_string(), authority.to_string()));
    }

    // Relative URI -> inspect Host header
    for line in headers.clone() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host_val = v.trim();
                let target = parse_authority_to_target(host_val, 80)?;
                return Ok((target, uri.to_string(), host_val.to_string()));
            }
        }
    }

    bail!("HTTP request missing both absolute URI and Host header")
}
