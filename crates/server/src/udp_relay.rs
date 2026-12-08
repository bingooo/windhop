//! Outbound UDP relay for both QUIC RFC 9221 Datagrams and UDP-over-Stream (`Cmd = 0x02`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use windhop_proto::{QuicDatagram, TargetAddr, UdpFrame};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::ssrf::SsrfPolicy;

struct UdpSession {
    socket_v4: Mutex<Option<Arc<UdpSocket>>>,
    socket_v6: Mutex<Option<Arc<UdpSocket>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    last_active_ms: AtomicU64,
}

impl UdpSession {
    fn new(now_ms: u64) -> Self {
        Self {
            socket_v4: Mutex::new(None),
            socket_v6: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            last_active_ms: AtomicU64::new(now_ms),
        }
    }

    fn touch(&self, now_ms: u64) {
        self.last_active_ms.store(now_ms, Ordering::Relaxed);
    }

    fn last_active(&self) -> u64 {
        self.last_active_ms.load(Ordering::Relaxed)
    }

    async fn abort_tasks(&self) {
        let mut tasks = self.tasks.lock().await;
        for h in tasks.drain(..) {
            h.abort();
        }
    }
}

/// Runs the per-QUIC-connection RFC 9221 Datagram UDP relay loop.
///
/// Maintains up to `max_sessions` outbound NAT sessions with LRU eviction and idle GC.
pub async fn run_quic_datagram_relay(
    conn: quinn::Connection,
    ssrf: SsrfPolicy,
    max_sessions: usize,
    idle_timeout: Duration,
) {
    let epoch = Instant::now();
    let sessions: Arc<Mutex<HashMap<u32, Arc<UdpSession>>>> = Arc::new(Mutex::new(HashMap::new()));

    // Periodic idle session reaper.
    let reaper_sessions = sessions.clone();
    let reaper_conn = conn.clone();
    let reaper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        interval.tick().await;
        loop {
            interval.tick().await;
            if reaper_conn.close_reason().is_some() {
                break;
            }
            let now_ms = epoch.elapsed().as_millis() as u64;
            let timeout_ms = idle_timeout.as_millis() as u64;
            let mut expired = Vec::new();
            {
                let mut map = reaper_sessions.lock().await;
                map.retain(|_, sess| {
                    if now_ms.saturating_sub(sess.last_active()) > timeout_ms {
                        expired.push(sess.clone());
                        false
                    } else {
                        true
                    }
                });
            }
            for sess in expired {
                sess.abort_tasks().await;
            }
        }
    });

    loop {
        let raw = match conn.read_datagram().await {
            Ok(d) => d,
            Err(err) => {
                debug!(error = %err, "QUIC datagram loop closed");
                break;
            }
        };

        let dgram = match QuicDatagram::decode_bytes(raw) {
            Ok(d) => d,
            Err(err) => {
                trace!(error = %err, "dropping malformed QUIC datagram");
                continue;
            }
        };

        let dest = match ssrf.resolve_and_pin(&dgram.target).await {
            Ok(sa) => sa,
            Err(err) => {
                debug!(target = %dgram.target, error = %err, "UDP datagram target rejected");
                continue;
            }
        };

        let now_ms = epoch.elapsed().as_millis() as u64;
        let session = {
            let mut map = sessions.lock().await;
            if let Some(existing) = map.get(&dgram.session_id) {
                existing.touch(now_ms);
                existing.clone()
            } else {
                // Evict least-recently-used session if at capacity.
                if map.len() >= max_sessions.max(1) {
                    if let Some((&lru_id, _)) = map.iter().min_by_key(|(_, s)| s.last_active()) {
                        if let Some(evicted) = map.remove(&lru_id) {
                            tokio::spawn(async move { evicted.abort_tasks().await });
                        }
                    }
                }
                let created = Arc::new(UdpSession::new(now_ms));
                map.insert(dgram.session_id, created.clone());
                created
            }
        };

        let sock = match get_or_spawn_udp_socket(
            &session,
            dest.is_ipv4(),
            dgram.session_id,
            conn.clone(),
            epoch,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, "failed to bind outbound UDP socket");
                continue;
            }
        };

        if let Err(err) = sock.send_to(&dgram.payload, dest).await {
            debug!(dest = %dest, error = %err, "outbound UDP send_to failed");
        }
    }

    reaper.abort();
    let remaining: Vec<Arc<UdpSession>> = {
        let mut map = sessions.lock().await;
        map.drain().map(|(_, s)| s).collect()
    };
    for sess in remaining {
        sess.abort_tasks().await;
    }
}

async fn get_or_spawn_udp_socket(
    session: &Arc<UdpSession>,
    is_v4: bool,
    session_id: u32,
    conn: quinn::Connection,
    epoch: Instant,
) -> std::io::Result<Arc<UdpSocket>> {
    let slot = if is_v4 {
        &session.socket_v4
    } else {
        &session.socket_v6
    };
    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref() {
        return Ok(existing.clone());
    }

    let bind_addr = if is_v4 { "0.0.0.0:0" } else { "[::]:0" };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    *guard = Some(sock.clone());
    drop(guard);

    let recv_sock = sock.clone();
    let sess_ref = session.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match recv_sock.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    sess_ref.touch(epoch.elapsed().as_millis() as u64);
                    let Ok(target) = TargetAddr::from_socket_addr(src) else {
                        continue;
                    };
                    let dgram =
                        QuicDatagram::new(session_id, target, Bytes::copy_from_slice(&buf[..n]));
                    let Ok(encoded) = dgram.encode_bytes() else {
                        continue;
                    };
                    if let Some(max_sz) = conn.max_datagram_size() {
                        if encoded.len() > max_sz {
                            trace!(
                                size = encoded.len(),
                                max_sz,
                                "return UDP packet exceeds QUIC max_datagram_size; dropping"
                            );
                            continue;
                        }
                    }
                    if let Err(err) = conn.send_datagram(encoded) {
                        debug!(error = %err, "failed to send return QUIC datagram");
                        break;
                    }
                }
                Err(err) => {
                    debug!(error = %err, "outbound UDP recv_from error");
                    break;
                }
            }
        }
    });

    session.tasks.lock().await.push(task);
    Ok(sock)
}

/// Handles a bidirectional UDP-over-Stream (`Cmd = 0x02`) session for both QUIC oversized UDP
/// fallback and TCP TLS 1.3 fallback (SPEC §4.4 & §5.2).
pub async fn handle_udp_stream<R, W>(
    mut reader: R,
    writer: W,
    ssrf: SsrfPolicy,
    idle_timeout: Duration,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let writer = Arc::new(Mutex::new(writer));
    let mut sock_v4: Option<Arc<UdpSocket>> = None;
    let mut sock_v6: Option<Arc<UdpSocket>> = None;
    let mut recv_tasks: Vec<JoinHandle<()>> = Vec::new();

    loop {
        let frame = match tokio::time::timeout(idle_timeout, UdpFrame::read_from(&mut reader)).await
        {
            Ok(Ok(f)) => f,
            Ok(Err(_)) | Err(_) => break,
        };

        let dest: SocketAddr = match ssrf.resolve_and_pin(&frame.target).await {
            Ok(sa) => sa,
            Err(err) => {
                debug!(target = %frame.target, error = %err, "UDP stream target rejected");
                continue;
            }
        };

        let sock = if dest.is_ipv4() {
            if let Some(ref s) = sock_v4 {
                s.clone()
            } else {
                match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) => {
                        let s = Arc::new(s);
                        sock_v4 = Some(s.clone());
                        recv_tasks.push(spawn_udp_stream_receiver(s.clone(), writer.clone()));
                        s
                    }
                    Err(_) => break,
                }
            }
        } else if let Some(ref s) = sock_v6 {
            s.clone()
        } else {
            match UdpSocket::bind("[::]:0").await {
                Ok(s) => {
                    let s = Arc::new(s);
                    sock_v6 = Some(s.clone());
                    recv_tasks.push(spawn_udp_stream_receiver(s.clone(), writer.clone()));
                    s
                }
                Err(_) => break,
            }
        };

        let _ = sock.send_to(&frame.payload, dest).await;
    }

    for task in recv_tasks {
        task.abort();
    }
}

fn spawn_udp_stream_receiver<W>(sock: Arc<UdpSocket>, writer: Arc<Mutex<W>>) -> JoinHandle<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    let Ok(target) = TargetAddr::from_socket_addr(src) else {
                        continue;
                    };
                    let frame = UdpFrame::new(target, Bytes::copy_from_slice(&buf[..n]));
                    let mut guard = writer.lock().await;
                    if frame.write_to(&mut *guard).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}
