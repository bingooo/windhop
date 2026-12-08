//! End-to-end integration tests covering:
//! 1. QUIC v1 + Brutal TCP (concurrent streams & large transfers)
//! 2. QUIC v1 + BBR TCP
//! 3. QUIC RFC 9221 UDP Datagram + automatic oversized UDP-over-Stream (`Cmd = 0x02`) fallback
//! 4. TCP TLS 1.3 1:1 fallback (with idle pre-warm pool) for both TCP and UDP
//! 5. Auto mode automatic failover from unreachable QUIC to TCP fallback
//! 6. Seamless HTTP/3 & TCP TLS 1.3 Web Fallback for unauthenticated probes & wrong PSKs
//! 7. SSRF protection blocking loopback/private targets by default

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Buf;
use http::{Method, Request, StatusCode};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use windhop_desktop::ClientApp;
use windhop_desktop::config::{
    CongestionMode as ClientCongestion, DnsConfig, EngineConfig as ClientConfig, RouteMode,
    RoutingConfig, TransportMode,
};
use windhop_desktop::socks5::{decode_socks5_udp_packet, encode_socks5_udp_packet};
use windhop_desktop::tls::build_rustls_client_config;
use windhop_desktop::transport::ActiveChannel;
use windhop_proto::{ALPN_H3, ALPN_HTTP11, HEADER_AUTH, TargetAddr};
use windhop_server::Server;
use windhop_server::cert::HotReloadCertResolver;
use windhop_server::config::{CongestionMode as ServerCongestion, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

fn generate_test_cert() -> Arc<HotReloadCertResolver> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    HotReloadCertResolver::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap()
}

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], src).await;
        }
    });
    addr
}

async fn spawn_mock_fallback_http_server(body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);

    // CONNECT request
    let mut req = vec![0x05, 0x01, 0x00];
    match target {
        SocketAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    s.write_all(&req).await.unwrap();

    // Reply header
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "SOCKS5 CONNECT reply failed: {:02x}", head[1]);
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        _ => panic!("unexpected ATYP in SOCKS5 reply"),
    };
    let mut dummy = vec![0u8; skip];
    s.read_exact(&mut dummy).await.unwrap();
    s
}

async fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);

    // UDP ASSOCIATE with 0.0.0.0:0
    s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00);
    let relay_addr = match head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await.unwrap();
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        _ => panic!("expected IPv4 relay addr"),
    };
    (s, relay_addr)
}

fn base_client_cfg(server: SocketAddr, psk: &str, mode: TransportMode) -> ClientConfig {
    let mut routing = RoutingConfig::default();
    routing.mode = RouteMode::Global;
    routing.allow_proxy_private = true;
    routing.sniffing = false;
    routing.auto_update_rules = false;
    routing.rules_dir = Some(std::path::PathBuf::from("/nonexistent-windhop-test-rules"));

    ClientConfig {
        server: server.to_string(),
        tcp_server: None,
        sni: Some("localhost".to_string()),
        psk: psk.to_string(),
        auth_path: "/_whp".to_string(),
        socks5_listen: "127.0.0.1:0".to_string(),
        http_listen: None,
        dns_listen: None,
        api_listen: None,
        auto_sysproxy: false,
        transport: mode,
        congestion: ClientCongestion::Brutal,
        max_rx_mbps: 100,
        max_rx_bps: None,
        max_tx_mbps: 50,
        max_tx_bps: None,
        quic_connect_timeout_ms: 2000,
        quic_keepalive_secs: 15,
        idle_timeout_secs: 30,
        tcp_pool_size: 2,
        tcp_pool_ttl_secs: 45,
        ca_cert: None,
        insecure_skip_verify: true,
        log_level: "warn".to_string(),
        routing,
        dns: DnsConfig::default(),
        nodes: Vec::new(),
    }
}

#[tokio::test]
async fn quic_brutal_tcp_and_concurrent_streams() {
    let echo_addr = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("phase1-secret-key".to_string()),
        congestion: ServerCongestion::Brutal,
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let client = ClientApp::bind(base_client_cfg(
        quic_addr,
        "phase1-secret-key",
        TransportMode::Quic,
    ))
    .await
    .unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    // 8 concurrent streams transferring 128 KiB each
    let mut handles = Vec::new();
    for idx in 0..8u8 {
        handles.push(tokio::spawn(async move {
            let s = socks5_connect(socks_addr, echo_addr).await;
            let payload: Vec<u8> = (0..131_072usize)
                .map(|i| ((i as u8).wrapping_add(idx)).wrapping_mul(31))
                .collect();
            let send_copy = payload.clone();
            let (mut r, mut w) = s.into_split();
            let writer = tokio::spawn(async move {
                w.write_all(&send_copy).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut echoed = Vec::new();
            r.read_to_end(&mut echoed).await.unwrap();
            writer.await.unwrap();
            assert_eq!(echoed, payload, "stream {idx} payload mismatch");
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn quic_bbr_tcp_transfer() {
    let echo_addr = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("bbr-secret".to_string()),
        congestion: ServerCongestion::Bbr,
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut ccfg = base_client_cfg(quic_addr, "bbr-secret", TransportMode::Quic);
    ccfg.congestion = ClientCongestion::Bbr;
    let client = ClientApp::bind(ccfg).await.unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    let s = socks5_connect(socks_addr, echo_addr).await;
    let payload: Vec<u8> = (0..524_288usize).map(|i| (i % 251) as u8).collect();
    let send_copy = payload.clone();
    let (mut r, mut w) = s.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&send_copy).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn quic_udp_datagram_and_oversized_udp_stream_fallback() {
    let udp_echo = spawn_udp_echo_server().await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("udp-secret".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let client = ClientApp::bind(base_client_cfg(
        quic_addr,
        "udp-secret",
        TransportMode::Quic,
    ))
    .await
    .unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    let (_ctrl, relay_addr) = socks5_udp_associate(socks_addr).await;
    let local_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TargetAddr::from_socket_addr(udp_echo).unwrap();

    // 1. Small UDP packet -> QUIC RFC 9221 Datagram
    let small_payload = b"hello-quic-datagram-dns-style-packet";
    let pkt1 = encode_socks5_udp_packet(&target, small_payload).unwrap();
    local_udp.send_to(&pkt1, relay_addr).await.unwrap();

    let mut recv_buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut recv_buf))
        .await
        .expect("timed out waiting for small UDP datagram echo")
        .unwrap();
    let (src_target, data) = decode_socks5_udp_packet(&recv_buf[..n]).unwrap();
    assert_eq!(src_target, target);
    assert_eq!(data.as_ref(), small_payload);

    // 2. Oversized UDP packet (4000B > QUIC PMTU) -> auto fallback to Cmd=0x02 UDP-over-Stream!
    let large_payload: Vec<u8> = (0..4000usize).map(|i| (i % 199) as u8).collect();
    let pkt2 = encode_socks5_udp_packet(&target, &large_payload).unwrap();
    local_udp.send_to(&pkt2, relay_addr).await.unwrap();

    let (n2, _) = tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut recv_buf))
        .await
        .expect("timed out waiting for oversized UDP-over-Stream echo")
        .unwrap();
    let (src_target2, data2) = decode_socks5_udp_packet(&recv_buf[..n2]).unwrap();
    assert_eq!(src_target2, target);
    assert_eq!(data2.as_ref(), large_payload.as_slice());
}

#[tokio::test]
async fn tcp_tls_fallback_tcp_and_udp_with_prewarm_pool() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server().await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: None,
        tcp_listen: Some("127.0.0.1:0".to_string()),
        psk: Some("tcp-fallback-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();
    tokio::spawn(server.run());

    let client = ClientApp::bind(base_client_cfg(
        tcp_addr,
        "tcp-fallback-psk",
        TransportMode::Tcp,
    ))
    .await
    .unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    // Give pre-warm pool a brief moment to fill idle TLS 1.3 connections
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. TCP over 1:1 TLS 1.3
    let s = socks5_connect(socks_addr, tcp_echo).await;
    let payload = b"hello-over-1to1-tls13-tcp-fallback".repeat(1024);
    let send_copy = payload.clone();
    let (mut r, mut w) = s.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&send_copy).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(echoed, payload);

    // 2. UDP over TCP TLS 1.3 (`Cmd = 0x02`)
    let (_ctrl, relay_addr) = socks5_udp_associate(socks_addr).await;
    let local_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TargetAddr::from_socket_addr(udp_echo).unwrap();
    let udp_msg = b"udp-over-tcp-tls13-stream";
    let pkt = encode_socks5_udp_packet(&target, udp_msg).unwrap();
    local_udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut recv_buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut recv_buf))
        .await
        .expect("timed out waiting for UDP-over-TCP echo")
        .unwrap();
    let (src, data) = decode_socks5_udp_packet(&recv_buf[..n]).unwrap();
    assert_eq!(src, target);
    assert_eq!(data.as_ref(), udp_msg);
}

#[tokio::test]
async fn auto_mode_degrades_to_tcp_when_quic_unreachable() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    // Server only listens on TCP (UDP port closed -> simulates UDP-blocking firewall).
    let server_cfg = ServerConfig {
        quic_listen: None,
        tcp_listen: Some("127.0.0.1:0".to_string()),
        psk: Some("auto-mode-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut ccfg = base_client_cfg(tcp_addr, "auto-mode-psk", TransportMode::Auto);
    ccfg.quic_connect_timeout_ms = 600;
    let client = ClientApp::bind(ccfg).await.unwrap();
    let socks_addr = client.socks5_local_addr();
    let transport = client.transport().clone();
    tokio::spawn(client.run());

    assert_eq!(transport.active_channel(), ActiveChannel::Quic);

    let s = socks5_connect(socks_addr, tcp_echo).await;
    let msg = b"auto-degraded-to-tcp-successfully";
    let (mut r, mut w) = s.into_split();
    w.write_all(msg).await.unwrap();
    w.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, msg);

    assert_eq!(transport.active_channel(), ActiveChannel::Tcp);
}

#[tokio::test]
async fn seamless_http3_and_tcp_fallback_for_unauthenticated_probes() {
    let fallback_body = "HELLO-FROM-REAL-FALLBACK-SITE";
    let fallback_addr = spawn_mock_fallback_http_server(fallback_body).await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: Some("127.0.0.1:0".to_string()),
        psk: Some("real-secret-psk".to_string()),
        fallback_addr: Some(fallback_addr.to_string()),
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();
    tokio::spawn(server.run());

    // --- A. Unauthenticated HTTP/3 GET / AND wrong-PSK POST /_whp -> both return real Fallback ---
    let tls_h3 = build_rustls_client_config(vec![ALPN_H3.to_vec()], None, true).unwrap();
    let quic_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_h3).unwrap()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_cfg);
    let conn = endpoint
        .connect(quic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    let (mut driver, mut send_req) =
        h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // Probe 1: standard HTTP/3 GET /
    let req1 = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/")
        .body(())
        .unwrap();
    let mut s1 = send_req.send_request(req1).await.unwrap();
    s1.finish().await.unwrap();
    let resp1 = s1.recv_response().await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let mut body1 = Vec::new();
    while let Some(mut chunk) = s1.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body1.extend_from_slice(bytes);
            let len = bytes.len();
            chunk.advance(len);
        }
    }
    assert_eq!(String::from_utf8(body1).unwrap(), fallback_body);

    // Probe 2: POST /_whp with WRONG X-Windhop-Auth -> also seamlessly hits Fallback!
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/_whp")
        .header(HEADER_AUTH, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .body(())
        .unwrap();
    let mut s2 = send_req.send_request(req2).await.unwrap();
    s2.finish().await.unwrap();
    let resp2 = s2.recv_response().await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let mut body2 = Vec::new();
    while let Some(mut chunk) = s2.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body2.extend_from_slice(bytes);
            let len = bytes.len();
            chunk.advance(len);
        }
    }
    assert_eq!(String::from_utf8(body2).unwrap(), fallback_body);
    driver_task.abort();

    // --- B. Unauthenticated TCP TLS 1.3 HTTPS GET / -> seamlessly replays prefix to Fallback ---
    let tls_tcp = build_rustls_client_config(vec![ALPN_HTTP11.to_vec()], None, true).unwrap();
    let connector = TlsConnector::from(Arc::new(tls_tcp));
    let tcp = TcpStream::connect(tcp_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = String::new();
    tls.read_to_string(&mut raw_resp).await.unwrap();
    assert!(
        raw_resp.contains(fallback_body),
        "expected TCP fallback body, got: {raw_resp}"
    );
}

#[tokio::test]
async fn ssrf_blocks_loopback_by_default() {
    let echo_addr = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    // Default ServerConfig has `allow_private_targets = false`!
    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("ssrf-test-psk".to_string()),
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let client = ClientApp::bind(base_client_cfg(
        quic_addr,
        "ssrf-test-psk",
        TransportMode::Quic,
    ))
    .await
    .unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    let mut s = socks5_connect(socks_addr, echo_addr).await;
    let _ = s.write_all(b"should-be-blocked-by-ssrf").await;
    let _ = s.shutdown().await;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    assert!(
        buf.is_empty(),
        "SSRF should have blocked loopback target, but received {} bytes",
        buf.len()
    );
}

#[tokio::test]
async fn wrong_psk_rejected_and_separate_custom_ports_supported() {
    let echo_addr = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    // Server listens on two distinct arbitrary ports for QUIC and TCP, with multi-PSK enabled.
    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: Some("127.0.0.1:0".to_string()),
        psk: Some("primary-psk".to_string()),
        psks: vec!["secondary-user-psk".to_string()],
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();
    assert_ne!(quic_addr.port(), tcp_addr.port());
    tokio::spawn(server.run());

    // 1. Wrong PSK must fail QUIC auth (must NOT mistake 200 OK Fallback for auth success).
    let wrong_client = ClientApp::bind(base_client_cfg(
        quic_addr,
        "wrong-psk",
        TransportMode::Quic,
    ))
    .await
    .unwrap();
    let target = TargetAddr::from_socket_addr(echo_addr).unwrap();
    assert!(
        wrong_client.transport().open_tcp_stream(target).await.is_err(),
        "wrong PSK must fail QUIC authentication"
    );

    // 2. Secondary PSK + separate custom TCP port must succeed on TCP mode.
    let mut cfg = base_client_cfg(quic_addr, "secondary-user-psk", TransportMode::Tcp);
    cfg.tcp_server = Some(tcp_addr.to_string());
    let client = ClientApp::bind(cfg).await.unwrap();
    let socks_addr = client.socks5_local_addr();
    tokio::spawn(client.run());

    let s = socks5_connect(socks_addr, echo_addr).await;
    let (mut r, mut w) = s.into_split();
    w.write_all(b"multi-psk-custom-port-ok").await.unwrap();
    w.shutdown().await.unwrap();
    let mut out = Vec::new();
    r.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"multi-psk-custom-port-ok");
}

#[tokio::test]
async fn phase2_http_connect_and_plain_http_proxy() {
    let echo_addr = spawn_tcp_echo_server().await;
    let http_backend = spawn_mock_fallback_http_server("HELLO-PLAIN-HTTP-PROXY").await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("phase2-http-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut cfg = base_client_cfg(quic_addr, "phase2-http-psk", TransportMode::Quic);
    cfg.http_listen = Some("127.0.0.1:0".to_string());
    let engine = ClientApp::bind(cfg).await.unwrap();
    let http_addr = engine.http_local_addr().unwrap();
    tokio::spawn(engine.run());

    // 1. HTTPS CONNECT tunnel through HTTP proxy -> QUIC -> echo server
    let mut s = TcpStream::connect(http_addr).await.unwrap();
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    s.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 64];
    let n = s.read(&mut resp_buf).await.unwrap();
    let resp_str = std::str::from_utf8(&resp_buf[..n]).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200"), "unexpected CONNECT reply: {resp_str}");

    let (mut r, mut w) = s.into_split();
    w.write_all(b"http-connect-over-quic-ok").await.unwrap();
    w.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"http-connect-over-quic-ok");

    // 2. Plain HTTP proxy request `GET http://<backend>/hello HTTP/1.1`
    let mut s2 = TcpStream::connect(http_addr).await.unwrap();
    let plain_req = format!(
        "GET http://{http_backend}/hello HTTP/1.1\r\nHost: {http_backend}\r\nProxy-Connection: close\r\n\r\n"
    );
    s2.write_all(plain_req.as_bytes()).await.unwrap();
    let mut http_resp = String::new();
    s2.read_to_string(&mut http_resp).await.unwrap();
    assert!(
        http_resp.contains("HELLO-PLAIN-HTTP-PROXY"),
        "expected proxied HTTP body, got: {http_resp}"
    );
}

#[tokio::test]
async fn phase2_dns_anti_pollution_cache_and_reverse_learning() {
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use windhop_desktop::dns::build_query_wire;

    // Mock upstream UDP DNS server that answers any A query with 93.184.216.34
    let mock_dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_dns_addr = mock_dns_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, src)) = mock_dns_sock.recv_from(&mut buf).await {
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id());
            resp.set_message_type(MessageType::Response);
            resp.set_recursion_desired(true);
            resp.set_recursion_available(true);
            resp.set_response_code(ResponseCode::NoError);
            if let Some(q) = req.queries().first() {
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    120,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
            }
            let wire = resp.to_vec().unwrap();
            let _ = mock_dns_sock.send_to(&wire, src).await;
        }
    });

    let cert = generate_test_cert();
    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("phase2-dns-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut cfg = base_client_cfg(quic_addr, "phase2-dns-psk", TransportMode::Quic);
    cfg.routing.mode = RouteMode::Rule;
    cfg.routing.reject_domains = vec!["ads.blocked.test".to_string()];
    cfg.dns_listen = Some("127.0.0.1:0".to_string());
    cfg.dns.filter_aaaa = true;
    cfg.dns.proxy_dns_servers = vec![mock_dns_addr.to_string()];

    let engine = ClientApp::bind(cfg).await.unwrap();
    let dns_addr = engine.dns_local_addr().unwrap();
    let ip_map = engine.dns_engine().ip_domain_map().clone();
    let dns_engine = engine.dns_engine().clone();
    tokio::spawn(engine.run());

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rbuf = vec![0u8; 2048];

    // 1. Blocked domain -> NXDOMAIN
    let q_block = build_query_wire(0x1111, "ads.blocked.test.", RecordType::A).unwrap();
    client_udp.send_to(&q_block, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let resp_block = Message::from_vec(&rbuf[..n]).unwrap();
    assert_eq!(resp_block.id(), 0x1111);
    assert_eq!(resp_block.response_code(), ResponseCode::NXDomain);

    // 2. AAAA query with filter_aaaa=true -> empty NOERROR
    let q_aaaa = build_query_wire(0x2222, "google.com.", RecordType::AAAA).unwrap();
    client_udp.send_to(&q_aaaa, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let resp_aaaa = Message::from_vec(&rbuf[..n]).unwrap();
    assert_eq!(resp_aaaa.id(), 0x2222);
    assert_eq!(resp_aaaa.response_code(), ResponseCode::NoError);
    assert!(resp_aaaa.answers().is_empty());

    // 3. Foreign domain `google.com` -> queried over QUIC Datagram to mock Proxy DNS -> reverse-learned + cached!
    let q_proxy = build_query_wire(0x3333, "google.com.", RecordType::A).unwrap();
    client_udp.send_to(&q_proxy, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let resp_proxy = Message::from_vec(&rbuf[..n]).unwrap();
    assert_eq!(resp_proxy.id(), 0x3333);
    assert_eq!(resp_proxy.answers().len(), 1);
    assert_eq!(
        ip_map.lookup(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).as_deref(),
        Some("google.com")
    );
    assert!(dns_engine.cache_len() >= 1);

    // 4. Second query with different TXID hits optimistic cache and patches TXID cleanly!
    let q_cached = build_query_wire(0x4444, "google.com.", RecordType::A).unwrap();
    client_udp.send_to(&q_cached, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let resp_cached = Message::from_vec(&rbuf[..n]).unwrap();
    assert_eq!(resp_cached.id(), 0x4444);
    assert_eq!(resp_cached.answers().len(), 1);
}

#[tokio::test]
async fn phase2_api_stats_logs_and_hot_config_switch() {
    let echo_addr = spawn_tcp_echo_server().await;
    let cert = generate_test_cert();

    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("phase2-api-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut cfg = base_client_cfg(quic_addr, "phase2-api-psk", TransportMode::Quic);
    cfg.api_listen = Some("127.0.0.1:0".to_string());
    let engine = ClientApp::bind(cfg).await.unwrap();
    let socks_addr = engine.socks5_local_addr();
    let api_addr = engine.api_local_addr().unwrap();
    tokio::spawn(engine.run());

    // Generate some proxied traffic first
    let s = socks5_connect(socks_addr, echo_addr).await;
    let (mut r, mut w) = s.into_split();
    w.write_all(b"stats-accounting-payload").await.unwrap();
    w.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"stats-accounting-payload");

    async fn api_request(addr: SocketAddr, raw_req: &str) -> serde_json::Value {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        let body = raw.split("\r\n\r\n").nth(1).unwrap();
        serde_json::from_str(body).unwrap()
    }

    // 1. GET /stats
    let stats = api_request(api_addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(stats["channel"], "quic");
    assert_eq!(stats["route_mode"], "global");
    assert!(stats["proxy_conns"].as_u64().unwrap() >= 1);
    assert!(stats["tx_total_bytes"].as_u64().unwrap() >= 24);
    assert!(stats["rx_total_bytes"].as_u64().unwrap() >= 24);

    // 2. GET /logs
    let logs = api_request(api_addr, "GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(!logs.as_array().unwrap().is_empty());

    // 3. POST /config hot-switch route_mode -> "rule"
    let patch = r#"{"route_mode":"rule"}"#;
    let post_req = format!(
        "POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        patch.len(),
        patch
    );
    let updated = api_request(api_addr, &post_req).await;
    assert_eq!(updated["route_mode"], "rule");

    let stats2 = api_request(api_addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(stats2["route_mode"], "rule");
}

#[tokio::test]
async fn phase3_webui_and_platform_hooks_api() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windhop_desktop::api::PlatformHooks;

    struct MockPlatform {
        sysproxy: AtomicBool,
        tun: AtomicBool,
    }
    impl PlatformHooks for MockPlatform {
        fn sysproxy_supported(&self) -> bool {
            true
        }
        fn sysproxy_enabled(&self) -> bool {
            self.sysproxy.load(Ordering::SeqCst)
        }
        fn set_sysproxy(&self, enable: bool) -> anyhow::Result<()> {
            self.sysproxy.store(enable, Ordering::SeqCst);
            Ok(())
        }
        fn tun_supported(&self) -> bool {
            true
        }
        fn tun_enabled(&self) -> bool {
            self.tun.load(Ordering::SeqCst)
        }
        fn set_tun(&self, enable: bool) -> anyhow::Result<()> {
            self.tun.store(enable, Ordering::SeqCst);
            Ok(())
        }
    }

    let cert = generate_test_cert();
    let server_cfg = ServerConfig {
        quic_listen: Some("127.0.0.1:0".to_string()),
        tcp_listen: None,
        psk: Some("phase3-webui-psk".to_string()),
        allow_private_targets: true,
        ..ServerConfig::default()
    };
    let server = Server::bind_with_cert_resolver(server_cfg, cert)
        .await
        .unwrap();
    let quic_addr = server.quic_local_addr().unwrap();
    tokio::spawn(server.run());

    let mut cfg = base_client_cfg(quic_addr, "phase3-webui-psk", TransportMode::Quic);
    cfg.api_listen = Some("127.0.0.1:0".to_string());
    let mock_platform = Arc::new(MockPlatform {
        sysproxy: AtomicBool::new(false),
        tun: AtomicBool::new(false),
    });
    let engine = ClientApp::bind_with_platform(cfg, Some(mock_platform.clone()))
        .await
        .unwrap();
    let api_addr = engine.api_local_addr().unwrap();
    tokio::spawn(engine.run());

    // 1. GET / serves embedded HTML Web Console
    let mut s = TcpStream::connect(api_addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut html_resp = String::new();
    s.read_to_string(&mut html_resp).await.unwrap();
    assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(html_resp.contains("text/html"));
    assert!(html_resp.contains("Windhop"));

    // 2. POST /config toggles platform hooks & hot-updates bandwidth/congestion
    let patch = r#"{"sysproxy_enabled":true,"tun_enabled":true,"congestion":"bbr","max_rx_mbps":80,"max_tx_mbps":30}"#;
    let post_req = format!(
        "POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        patch.len(),
        patch
    );
    let mut s2 = TcpStream::connect(api_addr).await.unwrap();
    s2.write_all(post_req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    s2.read_to_string(&mut raw).await.unwrap();
    let body = raw.split("\r\n\r\n").nth(1).unwrap();
    let updated: serde_json::Value = serde_json::from_str(body).unwrap();

    assert_eq!(updated["sysproxy_supported"], true);
    assert_eq!(updated["sysproxy_enabled"], true);
    assert_eq!(updated["tun_supported"], true);
    assert_eq!(updated["tun_enabled"], true);
    assert_eq!(updated["congestion"], "bbr");
    assert_eq!(updated["max_rx_mbps"], 80);
    assert_eq!(updated["max_tx_mbps"], 30);
    assert!(mock_platform.sysproxy.load(Ordering::SeqCst));
    assert!(mock_platform.tun.load(Ordering::SeqCst));
}
