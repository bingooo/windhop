//! Lightweight TLS SNI & HTTP/1.x `Host` traffic sniffer (Phase 2.1).
//!
//! Peeks the initial payload bytes of pure-IP TCP connections with a short timeout,
//! extracts TLS ClientHello SNI or plaintext HTTP `Host:` header, and wraps the stream
//! in a transparent `PrefixedStream` that replays those exact bytes with zero corruption.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const SNIFF_READ_TIMEOUT: Duration = Duration::from_millis(120);
const SNIFF_BUF_SIZE: usize = 2048;

/// Result of sniffing initial bytes of a TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub domain: Option<String>,
    pub protocol: Option<&'static str>,
}

/// Peeks up to `SNIFF_BUF_SIZE` bytes from `stream` (bounded by `SNIFF_READ_TIMEOUT`)
/// and attempts to extract TLS SNI or HTTP `Host`. Always returns a `PrefixedStream`
/// preserving every byte read so downstream forwarding is 100% lossless.
pub async fn sniff_stream<S>(mut stream: S) -> (PrefixedStream<S>, SniffResult)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; SNIFF_BUF_SIZE];
    let n = match tokio::time::timeout(SNIFF_READ_TIMEOUT, stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    buf.truncate(n);

    let result = if n == 0 {
        SniffResult {
            domain: None,
            protocol: None,
        }
    } else if let Some(sni) = extract_tls_sni(&buf) {
        SniffResult {
            domain: Some(sni),
            protocol: Some("tls"),
        }
    } else if let Some(host) = extract_http_host(&buf) {
        SniffResult {
            domain: Some(host),
            protocol: Some("http"),
        }
    } else {
        SniffResult {
            domain: None,
            protocol: None,
        }
    };

    (PrefixedStream::new(stream, buf), result)
}

/// Extracts SNI (`server_name` extension `0x0000`) from a TLS ClientHello record.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: ContentType=0x16 (Handshake), Version(2B), Length(2B)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload = data.get(5..data.len().min(5 + record_len))?;

    // Handshake header: HandshakeType=0x01 (ClientHello), Length(3B)
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let mut pos = 4usize;

    // ClientVersion (2B) + Random (32B)
    pos = pos.checked_add(34)?;
    if pos >= payload.len() {
        return None;
    }

    // SessionID (1B len + bytes)
    let sid_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;

    // CipherSuites (2B len + bytes)
    let cs_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cs_len)?;

    // CompressionMethods (1B len + bytes)
    let cm_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1 + cm_len)?;

    // Extensions (2B total len)
    let ext_total = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = payload.len().min(pos.saturating_add(ext_total));

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension: ServerNameList length (2B)
            let ext_data = &payload[pos..pos + ext_len];
            if ext_data.len() < 5 {
                return None;
            }
            let mut epos = 2usize;
            while epos + 3 <= ext_data.len() {
                let name_type = ext_data[epos];
                let name_len = u16::from_be_bytes([ext_data[epos + 1], ext_data[epos + 2]]) as usize;
                epos += 3;
                if epos + name_len > ext_data.len() {
                    break;
                }
                if name_type == 0x00 {
                    let name = std::str::from_utf8(&ext_data[epos..epos + name_len]).ok()?;
                    if is_valid_sniffed_host(name) {
                        return Some(name.to_ascii_lowercase());
                    }
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

/// Extracts the `Host:` header value (without port) from a plaintext HTTP/1.x request.
pub fn extract_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }

    let text = std::str::from_utf8(data).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = if let Some(rest) = raw.strip_prefix('[') {
                    // IPv6 literal — not a domain name
                    let _ = rest;
                    return None;
                } else {
                    raw.split(':').next().unwrap_or("").trim()
                };
                if is_valid_sniffed_host(host) {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn is_valid_sniffed_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    // Reject raw IP literals as "sniffed domains"
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Transparent `AsyncRead + AsyncWrite` wrapper that replays `prefix` bytes before reading `inner`.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }

    pub fn into_parts(self) -> (S, Vec<u8>) {
        (self.inner, self.prefix[self.pos..].to_vec())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos == self.prefix.len() {
                // Release prefix buffer memory once drained
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // ServerName extension payload
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI type
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // SessionID len 0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // 1 compression method
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len() as u32;
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn sniffs_tls_sni_and_http_host() {
        let ch = build_minimal_client_hello("Mail.Google.COM");
        assert_eq!(extract_tls_sni(&ch).as_deref(), Some("mail.google.com"));

        let http_req = b"GET /index.html HTTP/1.1\r\nHost: www.Example.org:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(
            extract_http_host(http_req).as_deref(),
            Some("www.example.org")
        );

        // Raw IP Host header should not be returned as a domain
        let http_ip = b"GET / HTTP/1.1\r\nHost: 1.2.3.4:80\r\n\r\n";
        assert_eq!(extract_http_host(http_ip), None);
    }
}
