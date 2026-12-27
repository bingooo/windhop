//! RFC 1928 SOCKS5 server (TCP `CONNECT` + `UDP ASSOCIATE`) integrated with `OutboundManager`
//! for full Direct/Proxy/Reject routing, traffic sniffing, and dual-path UDP relay.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use windhop_proto::{TargetAddr, UdpFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, info, trace, warn};

use crate::direct_bind;
use crate::dns::DnsEngine;
use crate::outbound::OutboundManager;
use crate::quic_client::{QuicProxyUdpStream, consume_quic_server_header};
use crate::router::RouteAction;

const SOCKS5_VER: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;

const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

const SOCKS5_REP_SUCCEEDED: u8 = 0x00;
const SOCKS5_REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const SOCKS5_REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Local SOCKS5 inbound listener.
pub struct Socks5Server {
    listener: TcpListener,
    local_addr: SocketAddr,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
}

impl Socks5Server {
    pub async fn bind(
        listen_addr: &str,
        outbound: Arc<OutboundManager>,
        dns: Arc<DnsEngine>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind SOCKS5 listener on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            outbound,
            dns,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self) {
        info!(addr = %self.local_addr, "SOCKS5 (TCP + UDP Associate) listener started");
        loop {
            match self.listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let outbound = self.outbound.clone();
                    let dns = self.dns.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_socks5_client(stream, peer, outbound, dns).await {
                            debug!(%peer, error = %err, "SOCKS5 connection ended");
                        }
                    });
                }
                Err(err) => {
                    warn!(error = %err, "SOCKS5 accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
) -> Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != SOCKS5_VER {
        bail!("unsupported SOCKS version: 0x{:02x}", greeting[0]);
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        stream.write_all(&[SOCKS5_VER, 0xFF]).await?;
        bail!("client did not offer NO AUTH method");
    }
    stream.write_all(&[SOCKS5_VER, SOCKS5_AUTH_NONE]).await?;

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS5_VER {
        bail!("invalid SOCKS5 request version");
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let target = match read_socks5_addr(&mut stream, atyp, cmd == SOCKS5_CMD_UDP_ASSOCIATE).await {
        Ok(addr) => addr,
        Err(err) => {
            let _ = write_socks5_reply(
                &mut stream,
                SOCKS5_REP_ATYP_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(err);
        }
    };

    match cmd {
        SOCKS5_CMD_CONNECT => {
            let target = target.context("CONNECT requires a non-zero destination port")?;
            trace!(%peer, %target, "SOCKS5 CONNECT");

            // Reply Succeeded immediately so both 0-RTT QUIC and pure-IP TLS/HTTP sniffing work seamlessly.
            let bind_addr = stream
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            write_socks5_reply(&mut stream, SOCKS5_REP_SUCCEEDED, bind_addr).await?;

            outbound.relay_tcp(stream, target, "socks5").await
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            trace!(%peer, "SOCKS5 UDP ASSOCIATE");
            handle_udp_associate(stream, outbound, dns).await
        }
        other => {
            let _ = write_socks5_reply(
                &mut stream,
                SOCKS5_REP_CMD_NOT_SUPPORTED,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            bail!("unsupported SOCKS5 command: 0x{other:02x}");
        }
    }
}

async fn handle_udp_associate(
    mut ctrl_stream: TcpStream,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
) -> Result<()> {
    let local_ip = ctrl_stream
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    let udp_local_addr = udp_sock.local_addr()?;

    write_socks5_reply(&mut ctrl_stream, SOCKS5_REP_SUCCEEDED, udp_local_addr).await?;

    let client_udp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    // Lazily bound direct UDP sockets for domestic/private UDP packets.
    let mut direct_v4: Option<Arc<UdpSocket>> = None;
    let mut direct_v6: Option<Arc<UdpSocket>> = None;
    let mut direct_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut logged_first_udp = false;

    // Lazily initialized proxy UDP state (QUIC Datagram + oversized/443 stream, or TCP stream).
    let mut quic_udp_state: Option<(
        Arc<crate::quic_client::QuicSession>,
        u32,
        tokio::task::JoinHandle<()>,
    )> = None;
    let mut quic_fallback_send: Option<quinn::SendStream> = None;
    let mut quic_fallback_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut tcp_udp_write: Option<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>> =
        None;
    let mut tcp_udp_task: Option<tokio::task::JoinHandle<()>> = None;

    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 16];

    loop {
        tokio::select! {
            ctrl_res = ctrl_stream.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_res = udp_sock.recv_from(&mut buf) => {
                let (n, src_addr) = match udp_res {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                {
                    let mut guard = client_udp_addr.lock().await;
                    *guard = Some(src_addr);
                }
                let Ok((target, payload)) = decode_socks5_udp_packet(&buf[..n]) else {
                    continue;
                };

                // Transparently intercept UDP port 53 DNS packets (e.g. Android `hev-socks5-tunnel`
                // forwarding `1.0.0.1:53`) into our anti-pollution dual-upstream `DnsEngine`.
                // This gives Android & SOCKS5-UDP clients:
                // 1) 0% DNS packet loss (reliable 1-RTT QUIC Cmd=0x02 stream instead of lossy datagrams)
                // 2) Instant optimistic TTL caching (0ms repeat lookups)
                // 3) Automatic `IP -> Domain` reverse-learning for subsequent pure-IP connections.
                let is_loopback_target = target
                    .as_socket_addr()
                    .map(|sa| sa.ip().is_loopback())
                    .unwrap_or(false);
                if target.port() == 53 && !is_loopback_target && payload.len() >= 12 {
                    outbound.stats.add_tx(payload.len() as u64);
                    let dns_eng = dns.clone();
                    let ret_sock = udp_sock.clone();
                    let stats = outbound.stats.clone();
                    let target_clone = target.clone();
                    tokio::spawn(async move {
                        match dns_eng.resolve_wire(&payload).await {
                            Ok(resp) => {
                                stats.add_rx(resp.len() as u64);
                                if let Ok(pkt) = encode_socks5_udp_packet(&target_clone, &resp) {
                                    let _ = ret_sock.send_to(&pkt, src_addr).await;
                                }
                            }
                            Err(err) => {
                                debug!(target = %target_clone, error = %err, "intercepted SOCKS5 UDP DNS resolution failed");
                            }
                        }
                    });
                    continue;
                }

                let dns_learned = target
                    .as_socket_addr()
                    .and_then(|sa| outbound.ip_domain_map.lookup(sa.ip()));
                let (action, rule) = outbound
                    .router
                    .decide(&target, None, dns_learned.as_deref());
                if !logged_first_udp {
                    logged_first_udp = true;
                    outbound.stats.record_route(
                        "socks5-udp",
                        &target.to_string(),
                        dns_learned.as_deref(),
                        action,
                        rule,
                    );
                }

                match action {
                    RouteAction::Reject | RouteAction::Tailscale => continue,
                    RouteAction::Direct => {
                        let dest = match resolve_direct_udp(&target).await {
                            Ok(sa) => sa,
                            Err(_) => continue,
                        };
                        let slot = if dest.is_ipv4() {
                            &mut direct_v4
                        } else {
                            &mut direct_v6
                        };
                        let bind_addr: SocketAddr = if dest.is_ipv4() {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                        } else {
                            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                        };
                        let sock = if let Some(ref s) = *slot {
                            s.clone()
                        } else {
                            match direct_bind::bind_tokio_udp(bind_addr, Some(dest.ip())).await {
                                Ok(s) => {
                                    let s = Arc::new(s);
                                    *slot = Some(s.clone());
                                    let ret_sock = udp_sock.clone();
                                    let c_addr = client_udp_addr.clone();
                                    let rx_sock = s.clone();
                                    let stats = outbound.stats.clone();
                                    direct_tasks.push(tokio::spawn(async move {
                                        let mut rbuf = vec![0u8; 65535];
                                        while let Ok((rn, rsrc)) = rx_sock.recv_from(&mut rbuf).await {
                                            stats.add_rx(rn as u64);
                                            let Ok(t) = TargetAddr::from_socket_addr(rsrc) else { continue };
                                            let dst = { *c_addr.lock().await };
                                            if let Some(d) = dst {
                                                if let Ok(pkt) = encode_socks5_udp_packet(&t, &rbuf[..rn]) {
                                                    let _ = ret_sock.send_to(&pkt, d).await;
                                                }
                                            }
                                        }
                                    }));
                                    s
                                }
                                Err(_) => continue,
                            }
                        };
                        outbound.stats.add_tx(payload.len() as u64);
                        let _ = sock.send_to(&payload, dest).await;
                    }
                    RouteAction::Proxy => {
                        outbound.stats.add_tx(payload.len() as u64);
                        let Ok(transport) = outbound.current_transport() else { continue };

                        // Prefer sticky 0-RTT UDP-over-Stream (`Cmd=0x02`) when:
                        // 1) This session already switched to stream fallback (prevents split NAT ports!), OR
                        // 2) The flow targets UDP port 443 (QUIC/HTTP3 like YouTube Cronet, whose 1250B+
                        //    return packets would otherwise exceed outer QUIC `max_datagram_size`!).
                        let prefer_stream =
                            quic_fallback_send.is_some() || target.port() == 443;

                        let quic_sess = if prefer_stream {
                            transport.get_quic_session_for_udp().await.ok().flatten()
                        } else if let Some((ref sess, _, _)) = quic_udp_state {
                            if sess.is_alive() {
                                Some(sess.clone())
                            } else {
                                None
                            }
                        } else {
                            match transport.get_quic_session_for_udp().await {
                                Ok(Some(sess)) => {
                                    let (sid, mut dgram_rx) = sess.register_udp_session().await;
                                    let ret_sock = udp_sock.clone();
                                    let c_addr = client_udp_addr.clone();
                                    let stats = outbound.stats.clone();
                                    let task = tokio::spawn(async move {
                                        while let Some((src_t, data)) = dgram_rx.recv().await {
                                            stats.add_rx(data.len() as u64);
                                            let dst = { *c_addr.lock().await };
                                            if let Some(d) = dst {
                                                if let Ok(pkt) = encode_socks5_udp_packet(&src_t, &data) {
                                                    let _ = ret_sock.send_to(&pkt, d).await;
                                                }
                                            }
                                        }
                                    });
                                    quic_udp_state = Some((sess.clone(), sid, task));
                                    Some(sess)
                                }
                                _ => None,
                            }
                        };

                        if let Some(sess) = quic_sess {
                            let send_via_stream = if prefer_stream {
                                true
                            } else {
                                let sid = quic_udp_state.as_ref().unwrap().1;
                                match sess.try_send_udp_datagram(sid, target.clone(), payload.clone()) {
                                    Ok(true) => false,
                                    Ok(false) => true,
                                    Err(_) => {
                                        quic_udp_state = None;
                                        false
                                    }
                                }
                            };

                            if send_via_stream {
                                if quic_fallback_send.is_none() {
                                    if let Ok(QuicProxyUdpStream { send, mut recv }) =
                                        sess.open_udp_stream_0rtt(target.clone()).await
                                    {
                                        quic_fallback_send = Some(send);
                                        let ret_sock = udp_sock.clone();
                                        let c_addr = client_udp_addr.clone();
                                        let stats = outbound.stats.clone();
                                        quic_fallback_task = Some(tokio::spawn(async move {
                                            if consume_quic_server_header(&mut recv).await.is_err() {
                                                return;
                                            }
                                            while let Ok(frame) = UdpFrame::read_from(&mut recv).await {
                                                stats.add_rx(frame.payload.len() as u64);
                                                let dst = { *c_addr.lock().await };
                                                if let Some(d) = dst {
                                                    if let Ok(pkt) = encode_socks5_udp_packet(&frame.target, &frame.payload) {
                                                        let _ = ret_sock.send_to(&pkt, d).await;
                                                    }
                                                }
                                            }
                                        }));
                                    }
                                }
                                if let Some(ref mut send) = quic_fallback_send {
                                    let frame = UdpFrame::new(target, payload);
                                    if frame.write_to(send).await.is_err() {
                                        quic_fallback_send = None;
                                    }
                                }
                            }
                        } else {
                            // TCP TLS 1.3 fallback UDP-over-Stream (`Cmd = 0x02`)
                            if tcp_udp_write.is_none() {
                                if let Ok(tls) = transport.open_tcp_udp_stream(target.clone()).await {
                                    let (mut r, w) = tokio::io::split(tls);
                                    tcp_udp_write = Some(w);
                                    let ret_sock = udp_sock.clone();
                                    let c_addr = client_udp_addr.clone();
                                    let stats = outbound.stats.clone();
                                    tcp_udp_task = Some(tokio::spawn(async move {
                                        while let Ok(frame) = UdpFrame::read_from(&mut r).await {
                                            stats.add_rx(frame.payload.len() as u64);
                                            let dst = { *c_addr.lock().await };
                                            if let Some(d) = dst {
                                                if let Ok(pkt) = encode_socks5_udp_packet(&frame.target, &frame.payload) {
                                                    let _ = ret_sock.send_to(&pkt, d).await;
                                                }
                                            }
                                        }
                                    }));
                                }
                            }
                            if let Some(ref mut w) = tcp_udp_write {
                                let frame = UdpFrame::new(target, payload);
                                if frame.write_to(w).await.is_err() {
                                    tcp_udp_write = None;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some((sess, sid, task)) = quic_udp_state {
        sess.unregister_udp_session(sid).await;
        task.abort();
    }
    if let Some(t) = quic_fallback_task {
        t.abort();
    }
    if let Some(t) = tcp_udp_task {
        t.abort();
    }
    for t in direct_tasks {
        t.abort();
    }
    Ok(())
}

async fn resolve_direct_udp(target: &TargetAddr) -> Result<SocketAddr> {
    match target {
        TargetAddr::Ipv4(ip, port) => Ok(SocketAddr::new(IpAddr::V4(*ip), *port)),
        TargetAddr::Ipv6(ip, port) => Ok(SocketAddr::new(IpAddr::V6(*ip), *port)),
        TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
            .await?
            .next()
            .context("DNS lookup returned no addresses for direct UDP"),
    }
}

async fn read_socks5_addr(
    stream: &mut TcpStream,
    atyp: u8,
    allow_zero_port: bool,
) -> Result<Option<TargetAddr>> {
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            if port == 0 && allow_zero_port {
                return Ok(None);
            }
            let addr = TargetAddr::Ipv4(ip, port);
            addr.validate()?;
            Ok(Some(addr))
        }
        SOCKS5_ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut raw = vec![0u8; len + 2];
            stream.read_exact(&mut raw).await?;
            let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
            if port == 0 && allow_zero_port {
                return Ok(None);
            }
            raw.truncate(len);
            let host = String::from_utf8(raw).context("invalid UTF-8 domain in SOCKS5")?;
            Ok(Some(TargetAddr::domain(host, port)?))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            if port == 0 && allow_zero_port {
                return Ok(None);
            }
            let addr = TargetAddr::Ipv6(Ipv6Addr::from(octets), port);
            addr.validate()?;
            Ok(Some(addr))
        }
        other => bail!("unsupported SOCKS5 ATYP: 0x{other:02x}"),
    }
}

async fn write_socks5_reply(stream: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> Result<()> {
    let mut buf = BytesMut::with_capacity(22);
    buf.put_u8(SOCKS5_VER);
    buf.put_u8(rep);
    buf.put_u8(0x00);
    match bind_addr {
        SocketAddr::V4(v4) => {
            buf.put_u8(SOCKS5_ATYP_IPV4);
            buf.put_slice(&v4.ip().octets());
            buf.put_u16(v4.port());
        }
        SocketAddr::V6(v6) => {
            buf.put_u8(SOCKS5_ATYP_IPV6);
            buf.put_slice(&v6.ip().octets());
            buf.put_u16(v6.port());
        }
    }
    stream.write_all(&buf).await?;
    Ok(())
}

pub fn decode_socks5_udp_packet(pkt: &[u8]) -> Result<(TargetAddr, Bytes)> {
    if pkt.len() < 4 {
        bail!("SOCKS5 UDP packet too short");
    }
    if pkt[2] != 0x00 {
        bail!("SOCKS5 UDP fragmentation not supported");
    }
    let mut cursor = &pkt[3..];
    let target = TargetAddr::decode(&mut cursor)?;
    let payload = Bytes::copy_from_slice(cursor);
    Ok((target, payload))
}

pub fn encode_socks5_udp_packet(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let mut buf = BytesMut::with_capacity(3 + target.encoded_len() + payload.len());
    buf.put_u8(0x00);
    buf.put_u8(0x00);
    buf.put_u8(0x00);
    target.encode(&mut buf)?;
    buf.put_slice(payload);
    Ok(buf.to_vec())
}
