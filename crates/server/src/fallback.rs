//! Seamless Web Fallback for unauthenticated HTTP/3 and TCP TLS 1.3 traffic (SPEC §4.2 & §5.3).

use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::debug;

const DEFAULT_FALLBACK_HTML: &[u8] = b"<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head><meta charset=\"utf-8\"><title>Welcome</title></head>\n\
<body><h1>Welcome</h1><p>Service is running normally.</p></body>\n\
</html>\n";

/// Serves a seamless TCP TLS 1.3 fallback (SPEC §5.3):
/// - If `fallback_addr` is configured: connects to the backend, replays `prefix` verbatim,
///   and transparently proxies both directions until EOF/idle.
/// - Otherwise: writes a clean HTTP/1.1 200 OK HTML response (with optional `Alt-Svc` for QUIC)
///   and closes cleanly.
pub async fn serve_tcp_fallback<S>(
    mut client_stream: S,
    prefix: &[u8],
    fallback_addr: Option<&str>,
    quic_alt_svc_port: Option<u16>,
    connect_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(addr) = fallback_addr {
        match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(mut backend)) => {
                let _ = backend.set_nodelay(true);
                if !prefix.is_empty() {
                    if let Err(err) = backend.write_all(prefix).await {
                        debug!(error = %err, "failed to replay prefix to TCP fallback backend");
                        return;
                    }
                }
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut backend).await;
                let _ = client_stream.shutdown().await;
                return;
            }
            Ok(Err(err)) => {
                debug!(addr, error = %err, "TCP fallback backend connect failed");
            }
            Err(_) => {
                debug!(addr, "TCP fallback backend connect timed out");
            }
        }
    }

    // Built-in static HTTP/1.1 response fallback.
    let alt_svc = quic_alt_svc_port
        .map(|p| format!("Alt-Svc: h3=\":{p}\"; ma=2592000\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         {alt_svc}\
         Connection: close\r\n\r\n",
        DEFAULT_FALLBACK_HTML.len()
    );
    let _ = client_stream.write_all(resp.as_bytes()).await;
    let _ = client_stream.write_all(DEFAULT_FALLBACK_HTML).await;
    let _ = client_stream.shutdown().await;
}

/// Serves a seamless HTTP/3 fallback (SPEC §4.2):
/// - If `fallback_addr` is configured: proxies the HTTP/3 request over HTTP/1.1 to `fallback_addr`
///   and streams the real HTTP response back over HTTP/3.
/// - Otherwise: returns a standard HTTP/3 200 OK static HTML response.
pub async fn serve_http3_fallback<S>(
    req: Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    fallback_addr: Option<&str>,
    connect_timeout: Duration,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    if let Some(addr) = fallback_addr {
        if let Ok(()) = proxy_h3_to_http1_backend(&req, &mut stream, addr, connect_timeout).await {
            return;
        }
    }

    // Built-in static HTML HTTP/3 response.
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", DEFAULT_FALLBACK_HTML.len().to_string())
        .body(())
        .expect("valid fallback response");

    if stream.send_response(resp).await.is_ok() {
        let _ = stream
            .send_data(Bytes::from_static(DEFAULT_FALLBACK_HTML))
            .await;
        let _ = stream.finish().await;
    }
}

async fn proxy_h3_to_http1_backend<S>(
    req: &Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
    backend_addr: &str,
    connect_timeout: Duration,
) -> std::result::Result<(), ()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(backend_addr))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let _ = tcp.set_nodelay(true);
    let (read_half, mut write_half) = tcp.into_split();

    // Collect bounded request body (up to 4 MiB for fallback requests).
    let mut req_body = Vec::new();
    while let Ok(Some(mut chunk)) = stream.recv_data().await {
        if req_body.len() + chunk.remaining() > 4 * 1024 * 1024 {
            break;
        }
        while chunk.has_remaining() {
            let s = chunk.chunk();
            req_body.extend_from_slice(s);
            let n = s.len();
            chunk.advance(n);
        }
    }

    // Build HTTP/1.1 request head.
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("localhost");

    let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method(), path, host);
    for (name, val) in req.headers() {
        let lower = name.as_str();
        // Skip HTTP/2/3 pseudo/hop-by-hop headers and Windhop probe headers.
        if lower == "host"
            || lower == "connection"
            || lower == "transfer-encoding"
            || lower == "content-length"
            || lower.starts_with(':')
        {
            continue;
        }
        if let Ok(v) = val.to_str() {
            head.push_str(&format!("{name}: {v}\r\n"));
        }
    }
    if !req_body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", req_body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    write_half.write_all(head.as_bytes()).await.map_err(|_| ())?;
    if !req_body.is_empty() {
        write_half.write_all(&req_body).await.map_err(|_| ())?;
    }
    write_half.flush().await.map_err(|_| ())?;

    // Parse HTTP/1.1 response from backend.
    let mut reader = BufReader::new(read_half);
    let mut status_line = String::new();
    let n = tokio::time::timeout(connect_timeout, reader.read_line(&mut status_line))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if n == 0 {
        return Err(());
    }

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::OK);

    let mut resp_builder = Response::builder().status(status_code);
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line).await.map_err(|_| ())?;
        if bytes_read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("transfer-encoding") {
                if v_trim.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
                continue;
            }
            if k_trim.eq_ignore_ascii_case("connection")
                || k_trim.eq_ignore_ascii_case("keep-alive")
            {
                continue;
            }
            resp_builder = resp_builder.header(k_trim, v_trim);
        }
    }

    let resp = resp_builder.body(()).map_err(|_| ())?;
    stream.send_response(resp).await.map_err(|_| ())?;

    if is_chunked {
        // Minimal HTTP/1.1 chunked body decoder.
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line).await.unwrap_or(0) == 0 {
                break;
            }
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            if chunk_size == 0 {
                break;
            }
            let mut chunk = vec![0u8; chunk_size];
            if reader.read_exact(&mut chunk).await.is_err() {
                break;
            }
            if stream.send_data(Bytes::from(chunk)).await.is_err() {
                break;
            }
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
    } else {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream
                        .send_data(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    }

    let _ = stream.finish().await;
    Ok(())
}
