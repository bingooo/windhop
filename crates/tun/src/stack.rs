//! User-space L3/L4 TCP/IP stack over `tun-rs` + `smoltcp` forwarding into `windhop-engine`.
//!
//! - **TCP**: Intercepts incoming IPv4 TCP SYN packets, dynamically binds a `smoltcp` TCP socket
//!   (with `iface.set_any_ip(true)`), and bridges it through a `tokio::io::duplex` stream straight
//!   into `OutboundManager::relay_tcp(..., "tun-tcp")` so TLS SNI sniffing, DNS reverse-learning,
//!   and China split routing work seamlessly.
//! - **UDP**: Intercepts DNS (`dst_port == 53`) directly into `DnsEngine::resolve_wire`, and
//!   routes all other UDP flows through `Router` (Direct `UdpSocket` or Windhop QUIC Datagram).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use anyhow::{Context, Result};
#[cfg(feature = "desktop-device")]
use anyhow::bail;
use bytes::Bytes;
use windhop_engine::direct_bind;
use windhop_engine::dns::DnsEngine;
use windhop_engine::outbound::OutboundManager;
use windhop_engine::quic_client::{QuicProxyUdpStream, consume_quic_server_header};
use windhop_engine::router::RouteAction;
use windhop_engine::stats::StatsRegistry;
use windhop_proto::{TargetAddr, UdpFrame};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};
#[cfg(feature = "desktop-device")]
use tun_rs::DeviceBuilder;

#[cfg(feature = "desktop-device")]
use crate::route::{RouteGuard, has_tun_privileges, privilege_hint};

const TCP_RX_BUF: usize = 256 * 1024;
const TCP_TX_BUF: usize = 256 * 1024;
const DUPLEX_BUF: usize = 256 * 1024;
const BRIDGE_CHUNK_SIZE: usize = 64 * 1024;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RX_BATCH: usize = 64;
const MAX_TCP_FLOWS: usize = 1024;
const MAX_UDP_FLOWS: usize = 4096;

/// Configuration for the desktop TUN transparent proxy.
#[derive(Clone, Debug)]
pub struct TunConfig {
    /// Local TUN IPv4 address (default `198.18.0.1`, RFC 2544 benchmark range).
    pub ipv4_addr: Ipv4Addr,
    /// Local TUN IPv4 netmask prefix length (default `24`).
    pub ipv4_prefix: u8,
    /// Point-to-point peer address for macOS utun (default `198.18.0.2`).
    pub ipv4_peer: Ipv4Addr,
    /// MTU for the virtual TUN interface (default `1500`).
    pub mtu: u16,
    /// Install split default routes (`0.0.0.0/1`, `128.0.0.0/1`) automatically with RAII rollback.
    pub auto_route: bool,
    /// Proxy server IP(s) to exclude from TUN capture via host bypass routes.
    pub exclude_ips: Vec<IpAddr>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            ipv4_addr: Ipv4Addr::new(198, 18, 0, 1),
            ipv4_prefix: 24,
            ipv4_peer: Ipv4Addr::new(198, 18, 0, 2),
            #[cfg(target_os = "windows")]
            mtu: 4096,
            #[cfg(not(target_os = "windows"))]
            mtu: 1500,
            auto_route: true,
            exclude_ips: Vec::new(),
        }
    }
}

/// Handle to a running TUN stack. Stopping or dropping cleanly terminates the worker
/// and rolls back all OS routes.
pub struct TunHandle {
    iface_name: String,
    shutdown_tx: watch::Sender<bool>,
    worker: Option<JoinHandle<()>>,
}

impl TunHandle {
    pub fn iface_name(&self) -> &str {
        &self.iface_name
    }

    /// Signals the TUN loop to stop and waits for the device & routes to tear down.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(worker) = self.worker.take() {
            let _ = worker.await;
        }
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

#[cfg(all(feature = "desktop-device", target_os = "windows", target_arch = "x86_64"))]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../../assets/windows/wintun.dll");

#[cfg(all(feature = "desktop-device", target_os = "windows", target_arch = "x86_64"))]
fn ensure_wintun_dll() -> Result<std::path::PathBuf> {
    let candidates: Vec<std::path::PathBuf> = [
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll"))),
        std::env::var_os("LOCALAPPDATA")
            .map(|d| std::path::PathBuf::from(d).join("Windhop").join("wintun.dll")),
        Some(std::env::temp_dir().join("windhop-wintun.dll")),
    ]
    .into_iter()
    .flatten()
    .collect();

    for path in candidates {
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() as usize == EMBEDDED_WINTUN_DLL.len() {
                return Ok(path);
            }
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("dll.tmp");
        if std::fs::write(&tmp, EMBEDDED_WINTUN_DLL).is_ok() {
            if std::fs::rename(&tmp, &path).is_ok() || std::fs::write(&path, EMBEDDED_WINTUN_DLL).is_ok() {
                let _ = std::fs::remove_file(&tmp);
                info!(path = %path.display(), "extracted embedded wintun.dll");
                return Ok(path);
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }
    bail!("failed to extract embedded wintun.dll to a writable directory")
}

/// Starts the `tun-rs` + `smoltcp` transparent proxy worker (desktop platforms).
#[cfg(feature = "desktop-device")]
pub async fn start_tun(
    cfg: TunConfig,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
) -> Result<TunHandle> {
    if !has_tun_privileges() {
        bail!("{}", privilege_hint());
    }

    // NOTE: On Windows, `tun-rs`'s 3rd `ipv4()` parameter installs a `0.0.0.0/0` default route
    // via `destination` immediately on device creation — which would pollute the OS routing table
    // before `RouteGuard::install` detects the real physical default gateway & interface index.
    // Pass `None` on Windows and let `RouteGuard` manage split default routes cleanly.
    #[cfg(target_os = "windows")]
    let peer_opt: Option<Ipv4Addr> = None;
    #[cfg(not(target_os = "windows"))]
    let peer_opt: Option<Ipv4Addr> = Some(cfg.ipv4_peer);

    #[allow(unused_mut)]
    let mut builder = DeviceBuilder::new()
        .mtu(cfg.mtu)
        .ipv4(cfg.ipv4_addr, cfg.ipv4_prefix, peer_opt);

    #[cfg(target_os = "windows")]
    {
        builder = builder.name("Windhop");
        #[cfg(target_arch = "x86_64")]
        {
            let dll_path = ensure_wintun_dll()?;
            builder = builder.wintun_file(dll_path.to_string_lossy().into_owned());
        }
    }

    let dev = builder
        .build_async()
        .context("failed to create OS TUN device via tun-rs")?;

    let iface_name = dev.name().unwrap_or_else(|_| "windhop-tun".to_owned());
    #[cfg(target_os = "windows")]
    let tun_if_index = {
        let _ = dev.set_metric(5);
        if let Err(err) = dev.set_dns_servers(&[IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))]) {
            warn!(error = %err, "failed to set Wintun DNS server");
        }
        dev.if_index().ok()
    };
    #[cfg(not(target_os = "windows"))]
    let tun_if_index: Option<u32> = None;

    info!(
        iface = %iface_name,
        if_index = ?tun_if_index,
        ipv4 = %cfg.ipv4_addr,
        mtu = cfg.mtu,
        "OS TUN interface created"
    );

    let route_guard = if cfg.auto_route {
        Some(Arc::new(std::sync::Mutex::new(RouteGuard::install(
            &iface_name,
            cfg.ipv4_addr,
            cfg.ipv4_peer,
            tun_if_index,
            &cfg.exclude_ips,
        )?)))
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let iface_for_task = iface_name.clone();
    let refresh_route_guard = route_guard.clone();
    let worker = tokio::spawn(async move {
        let _route_guard = route_guard;
        let refresh_task = tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            {
                let mut refresh = tokio::time::interval(Duration::from_secs(30));
                refresh.tick().await;
                loop {
                    refresh.tick().await;
                    if let Some(route_guard) = &refresh_route_guard {
                        if let Ok(mut guard) = route_guard.lock() {
                            guard.refresh();
                        }
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                std::future::pending::<()>().await;
            }
        });
        if let Err(err) = run_tun_loop(
            TunPacketDevice::Desktop(dev),
            cfg,
            outbound,
            dns,
            shutdown_rx,
        )
        .await
        {
            warn!(iface = %iface_for_task, error = %err, "TUN event loop exited with error");
        } else {
            info!(iface = %iface_for_task, "TUN event loop stopped cleanly");
        }
        refresh_task.abort();
        // `_route_guard` drops here, guaranteeing OS route rollback!
    });

    Ok(TunHandle {
        iface_name,
        shutdown_tx,
        worker: Some(worker),
    })
}

/// Starts the `smoltcp` transparent proxy directly over an OS-supplied raw TUN file descriptor
/// (e.g. Android `VpnService.Builder.establish().detachFd()`).
///
/// Takes ownership of `raw_fd` and closes it cleanly when [`TunHandle::stop`] completes or drops.
#[cfg(unix)]
pub async fn start_tun_from_fd(
    raw_fd: OwnedFd,
    cfg: TunConfig,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
) -> Result<TunHandle> {
    set_nonblocking(raw_fd.as_raw_fd()).context("failed to set O_NONBLOCK on TUN fd")?;
    // SAFETY: `raw_fd` is an `OwnedFd` exclusively owned by this `AsyncFd` until dropped.
    let async_fd = unsafe { AsyncFd::register(raw_fd) }
        .context("failed to register TUN fd with Tokio reactor")?;

    let iface_name = "android-tun".to_owned();
    info!(
        iface = %iface_name,
        ipv4 = %cfg.ipv4_addr,
        mtu = cfg.mtu,
        "attached pure-Rust smoltcp stack directly to OS TUN fd"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let iface_for_task = iface_name.clone();
    let worker = tokio::spawn(async move {
        if let Err(err) = run_tun_loop(
            TunPacketDevice::RawFd(async_fd),
            cfg,
            outbound,
            dns,
            shutdown_rx,
        )
        .await
        {
            warn!(iface = %iface_for_task, error = %err, "TUN fd event loop exited with error");
        } else {
            info!(iface = %iface_for_task, "TUN fd event loop stopped cleanly");
        }
    });

    Ok(TunHandle {
        iface_name,
        shutdown_tx,
        worker: Some(worker),
    })
}

enum TunPacketDevice {
    #[cfg(feature = "desktop-device")]
    Desktop(tun_rs::AsyncDevice),
    #[cfg(unix)]
    RawFd(AsyncFd<OwnedFd>),
}

impl TunPacketDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(feature = "desktop-device")]
            Self::Desktop(dev) => dev.recv(buf).await,
            #[cfg(unix)]
            Self::RawFd(fd) => loop {
                let mut guard = fd.readable().await?;
                match guard.try_io(|inner| read_raw_fd(inner.as_raw_fd(), buf)) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            },
        }
    }

    #[allow(unused_variables)]
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(feature = "desktop-device")]
            Self::Desktop(_) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            #[cfg(unix)]
            Self::RawFd(fd) => read_raw_fd(fd.as_raw_fd(), buf),
        }
    }

    async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(feature = "desktop-device")]
            Self::Desktop(dev) => dev.send(buf).await,
            #[cfg(unix)]
            Self::RawFd(fd) => {
                // Fast-path: try non-blocking write directly before hitting AsyncFd reactor.
                match write_raw_fd(fd.as_raw_fd(), buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                loop {
                    let mut guard = fd.writable().await?;
                    match guard.try_io(|inner| write_raw_fd(inner.as_raw_fd(), buf)) {
                        Ok(res) => return res,
                        Err(_would_block) => continue,
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: std::os::fd::RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_raw_fd(fd: std::os::fd::RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(unix)]
fn write_raw_fd(fd: std::os::fd::RawFd, buf: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddrV4,
    dst: SocketAddrV4,
}

struct ActiveTcpFlow {
    handle: SocketHandle,
    to_stack_rx: mpsc::Receiver<Vec<u8>>,
    to_stack_pending: Vec<u8>,
    to_stack_offset: usize,
    to_stack_eof: bool,
    from_stack_tx: mpsc::Sender<Vec<u8>>,
}

struct ActiveUdpFlow {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: StdInstant,
}

const PACKET_POOL_CAP: usize = 128;

/// Virtual IP-layer `smoltcp` device with lock-free RX/TX buffer pools (zero steady-state
/// heap allocations and zero extra packet copies on the TCP hot path).
struct VirtualTunDevice {
    mtu: usize,
    buf_cap: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        let buf_cap = mtu.max(4096) + 128;
        Self {
            mtu,
            buf_cap,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            rx_pool: Vec::with_capacity(PACKET_POOL_CAP),
            tx_pool: Vec::with_capacity(PACKET_POOL_CAP),
        }
    }

    #[inline]
    fn take_rx_buf(&mut self) -> Vec<u8> {
        let mut buf = self
            .rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.buf_cap));
        buf.resize(self.buf_cap, 0);
        buf
    }

    #[inline]
    fn recycle_rx_buf(&mut self, mut buf: Vec<u8>) {
        if self.rx_pool.len() < PACKET_POOL_CAP {
            buf.clear();
            self.rx_pool.push(buf);
        }
    }

    #[inline]
    fn recycle_tx_buf(&mut self, mut buf: Vec<u8>) {
        if self.tx_pool.len() < PACKET_POOL_CAP {
            buf.clear();
            self.tx_pool.push(buf);
        }
    }
}

struct PooledRxToken<'a> {
    buf: Vec<u8>,
    rx_pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> RxToken for PooledRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.buf);
        if self.rx_pool.len() < PACKET_POOL_CAP {
            self.buf.clear();
            self.rx_pool.push(self.buf);
        }
        res
    }
}

struct PooledTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_pool: &'a mut Vec<Vec<u8>>,
    buf_cap: usize,
}

impl<'a> TxToken for PooledTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .tx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.buf_cap.max(len)));
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = PooledRxToken<'a>;
    type TxToken<'a> = PooledTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        Some((
            PooledRxToken {
                buf,
                rx_pool: &mut self.rx_pool,
            },
            PooledTxToken {
                tx_queue: &mut self.tx_queue,
                tx_pool: &mut self.tx_pool,
                buf_cap: self.buf_cap,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PooledTxToken {
            tx_queue: &mut self.tx_queue,
            tx_pool: &mut self.tx_pool,
            buf_cap: self.buf_cap,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Packets arriving from the local OS TUN device are in-memory and never corrupted on the wire;
        // skip redundant RX checksum verification while still computing valid TX checksums for the OS kernel.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps
    }
}

async fn run_tun_loop(
    dev: TunPacketDevice,
    cfg: TunConfig,
    outbound: Arc<OutboundManager>,
    dns: Arc<DnsEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let start_time = StdInstant::now();
    let mut vdev = VirtualTunDevice::new(cfg.mtu as usize);

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x5769_6e64_686f_7001;
    let mut iface = Interface::new(iface_cfg, &mut vdev, SmolInstant::from_millis(0));
    iface.set_any_ip(true);
    // Use `0.0.0.1/0` on the virtual smoltcp interface instead of the OS TUN client IP
    // (`198.18.0.1`). Assigning the same IP as the OS TUN client causes smoltcp to treat
    // return SYN-ACK packets addressed to `198.18.0.1` as local/self traffic and drop them!
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<FlowKey, ActiveTcpFlow> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, ActiveUdpFlow> = HashMap::new();
    let stack_notify = Arc::new(Notify::new());
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<Vec<u8>>(512);

    let tun_addr = cfg.ipv4_addr;
    let tun_broadcast = ipv4_subnet_broadcast(cfg.ipv4_addr, cfg.ipv4_prefix);
    let mut rx_buf = vdev.take_rx_buf();
    let mut last_udp_gc = StdInstant::now();

    loop {
        let now = smol_now(start_time);
        let poll_wait = match iface.poll_delay(now, &sockets) {
            Some(d) => Duration::from_micros(d.total_micros()).min(Duration::from_secs(5)),
            None if !udp_flows.is_empty() => Duration::from_secs(15),
            None if !tcp_flows.is_empty() => Duration::from_secs(60),
            // No active smoltcp timers or flows: sleep without periodic 50ms wakeups to save mobile battery.
            None => Duration::from_secs(3600),
        };

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = dev.recv(&mut rx_buf) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        let mut pkt = std::mem::replace(&mut rx_buf, vdev.take_rx_buf());
                        pkt.truncate(n);
                        handle_incoming_packet(
                            pkt,
                            tun_addr,
                            tun_broadcast,
                            &mut vdev,
                            &mut sockets,
                            &mut tcp_flows,
                            &mut udp_flows,
                            &outbound,
                            &dns,
                            &stack_notify,
                            &udp_out_tx,
                        );
                        // Drain a non-blocking batch straight into pooled buffers (zero copy!)
                        for _ in 1..MAX_RX_BATCH {
                            match dev.try_recv(&mut rx_buf) {
                                Ok(m) if m > 0 => {
                                    let mut next_pkt = std::mem::replace(&mut rx_buf, vdev.take_rx_buf());
                                    next_pkt.truncate(m);
                                    handle_incoming_packet(
                                        next_pkt,
                                        tun_addr,
                                        tun_broadcast,
                                        &mut vdev,
                                        &mut sockets,
                                        &mut tcp_flows,
                                        &mut udp_flows,
                                        &outbound,
                                        &dns,
                                        &stack_notify,
                                        &udp_out_tx,
                                    );
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(error = %err, "TUN device recv failed");
                        break;
                    }
                }
            }
            Some(udp_pkt) = udp_out_rx.recv() => {
                if let Err(err) = dev.send(&udp_pkt).await {
                    debug!(error = %err, "TUN send UDP return packet failed");
                }
            }
            _ = stack_notify.notified() => {}
            _ = tokio::time::sleep(poll_wait) => {}
        }

        // Pump smoltcp state machine & relay socket data until tx_queue settles
        for _ in 0..4 {
            let now = smol_now(start_time);
            iface.poll(now, &mut vdev, &mut sockets);
            pump_tcp_flows(&mut sockets, &mut tcp_flows);
            iface.poll(smol_now(start_time), &mut vdev, &mut sockets);
            if vdev.tx_queue.is_empty() {
                break;
            }
            while let Some(pkt) = vdev.tx_queue.pop_front() {
                if let Err(err) = dev.send(&pkt).await {
                    debug!(error = %err, "TUN send TCP packet failed");
                }
                vdev.recycle_tx_buf(pkt);
            }
        }

        // Periodically expire idle UDP sessions
        if last_udp_gc.elapsed() > Duration::from_secs(15) {
            last_udp_gc = StdInstant::now();
            udp_flows.retain(|_, flow| flow.last_active.elapsed() < UDP_SESSION_IDLE_TIMEOUT);
        }
    }

    Ok(())
}

fn smol_now(start: StdInstant) -> SmolInstant {
    SmolInstant::from_micros(start.elapsed().as_micros() as i64)
}

fn ipv4_subnet_broadcast(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0u32
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4Addr::from(u32::from(addr) | !mask)
}

/// Silently drops link-local / multicast / broadcast / reserved packets at TUN ingress
/// (e.g. Windows mDNS `224.0.0.251:5353`, LLMNR `224.0.0.252:5355`, SSDP `239.255.255.250:1900`,
/// NetBIOS / subnet broadcast `198.18.0.255`, limited broadcast `255.255.255.255`).
/// Forwarding these over an L3 TUN proxy is always invalid and can cause multicast loops on Windows.
fn should_drop_tun_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    tun_addr: Ipv4Addr,
    tun_broadcast: Ipv4Addr,
) -> bool {
    src_ip.is_unspecified()
        || src_ip.octets()[0] >= 224
        || dst_ip.is_unspecified()
        || dst_ip.is_loopback()
        || dst_ip.is_link_local()
        || dst_ip.octets()[0] >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved & 255.255.255.255
        || dst_ip == tun_addr
        || dst_ip == tun_broadcast
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_packet(
    pkt: Vec<u8>,
    tun_addr: Ipv4Addr,
    tun_broadcast: Ipv4Addr,
    vdev: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
    udp_flows: &mut HashMap<FlowKey, ActiveUdpFlow>,
    outbound: &Arc<OutboundManager>,
    dns: &Arc<DnsEngine>,
    stack_notify: &Arc<Notify>,
    udp_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let parsed = match parse_ipv4_packet(&pkt) {
        Some(ipv4) => (ipv4.src, ipv4.dst, ipv4.proto),
        None => {
            vdev.recycle_rx_buf(pkt);
            return;
        }
    };
    let (src_ip, dst_ip, proto) = parsed;

    if should_drop_tun_packet(src_ip, dst_ip, tun_addr, tun_broadcast) {
        vdev.recycle_rx_buf(pkt);
        return;
    }

    match proto {
        6 => {
            // TCP — move `pkt` straight into `rx_queue` with ZERO copy!
            let is_valid_tcp = if let Some(ipv4) = parse_ipv4_packet(&pkt) {
                if let Some(tcp_hdr) = parse_tcp_header(ipv4.payload) {
                    let key = FlowKey {
                        src: SocketAddrV4::new(src_ip, tcp_hdr.src_port),
                        dst: SocketAddrV4::new(dst_ip, tcp_hdr.dst_port),
                    };
                    if tcp_hdr.is_syn_only() && !tcp_flows.contains_key(&key) {
                        if tcp_flows.len() < MAX_TCP_FLOWS {
                            spawn_tcp_flow(key, sockets, tcp_flows, outbound, stack_notify);
                        } else {
                            trace!(?key, "TUN TCP flow limit reached; dropping SYN");
                        }
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if is_valid_tcp {
                vdev.rx_queue.push_back(pkt);
            } else {
                vdev.recycle_rx_buf(pkt);
            }
        }
        17 => {
            // UDP
            if let Some(ipv4) = parse_ipv4_packet(&pkt) {
                if let Some(udp_pkt) = parse_udp_packet(ipv4.payload) {
                    let src = SocketAddrV4::new(src_ip, udp_pkt.src_port);
                    let dst = SocketAddrV4::new(dst_ip, udp_pkt.dst_port);

                    // Intercept DNS (UDP port 53) directly into anti-pollution DnsEngine!
                    if udp_pkt.dst_port == 53 {
                        let dns_clone = Arc::clone(dns);
                        let query = udp_pkt.payload.to_vec();
                        let out_tx = udp_out_tx.clone();
                        tokio::spawn(async move {
                            match dns_clone.resolve_wire(&query).await {
                                Ok(resp) => {
                                    if let Some(reply_pkt) = build_ipv4_udp_packet(dst, src, &resp) {
                                        let _ = out_tx.send(reply_pkt).await;
                                    }
                                }
                                Err(err) => {
                                    trace!(%src, %dst, error = %err, "TUN DNS resolution failed");
                                }
                            }
                        });
                        vdev.recycle_rx_buf(pkt);
                        return;
                    }

                    // General UDP forwarding via Router (Direct or Windhop QUIC Datagram / Stream)
                    let key = FlowKey { src, dst };
                    if let Some(flow) = udp_flows.get_mut(&key) {
                        if !flow.tx.is_closed() {
                            flow.last_active = StdInstant::now();
                            let _ = flow.tx.try_send(udp_pkt.payload.to_vec());
                            vdev.recycle_rx_buf(pkt);
                            return;
                        }
                        udp_flows.remove(&key);
                    }
                    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                    let _ = tx.try_send(udp_pkt.payload.to_vec());
                    if udp_flows.len() >= MAX_UDP_FLOWS {
                        vdev.recycle_rx_buf(pkt);
                        return;
                    }
                    udp_flows.insert(
                        key,
                        ActiveUdpFlow {
                            tx,
                            last_active: StdInstant::now(),
                        },
                    );
                    let outbound_clone = Arc::clone(outbound);
                    let out_tx = udp_out_tx.clone();
                    tokio::spawn(async move {
                        run_udp_flow(src, dst, rx, outbound_clone, out_tx).await;
                    });
                }
            }
            vdev.recycle_rx_buf(pkt);
        }
        _ => {
            vdev.recycle_rx_buf(pkt);
        }
    }
}

fn spawn_tcp_flow(
    key: FlowKey,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
    outbound: &Arc<OutboundManager>,
    stack_notify: &Arc<Notify>,
) {
    let mut sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]),
        tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]),
    );
    // Disable Nagle and delayed ACK on the local virtual TUN pipe to eliminate 10-40ms
    // handshake & interactive stalls between the OS kernel TCP stack and smoltcp.
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    let listen_ep = IpListenEndpoint {
        addr: Some(IpAddress::Ipv4(Ipv4Address::from(*key.dst.ip()))),
        port: key.dst.port(),
    };
    if let Err(err) = sock.listen(listen_ep) {
        trace!(?key, error = ?err, "smoltcp socket listen failed");
        return;
    }
    let handle = sockets.add(sock);

    let (engine_half, stack_half) = tokio::io::duplex(DUPLEX_BUF);
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);

    let target = TargetAddr::Ipv4(*key.dst.ip(), key.dst.port());
    let outbound_clone = Arc::clone(outbound);
    tokio::spawn(async move {
        if let Err(err) = outbound_clone
            .relay_tcp(engine_half, target.clone(), "tun-tcp")
            .await
        {
            trace!(%target, error = %err, "TUN TCP relay ended");
        }
    });

    // Bridge between tokio::io::duplex (`stack_half`) and non-blocking smoltcp channels
    let notify_read = Arc::clone(stack_notify);
    let notify_write = Arc::clone(stack_notify);
    tokio::spawn(async move {
        let (mut s_read, mut s_write) = tokio::io::split(stack_half);
        let read_task = async move {
            let mut buf = vec![0u8; BRIDGE_CHUNK_SIZE];
            loop {
                match s_read.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        notify_read.notify_one();
                        break;
                    }
                    Ok(n) => {
                        if to_stack_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                        notify_read.notify_one();
                    }
                }
            }
        };
        let write_task = async move {
            while let Some(chunk) = from_stack_rx.recv().await {
                notify_write.notify_one();
                if s_write.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = s_write.shutdown().await;
        };
        tokio::join!(read_task, write_task);
    });

    tcp_flows.insert(
        key,
        ActiveTcpFlow {
            handle,
            to_stack_rx,
            to_stack_pending: Vec::new(),
            to_stack_offset: 0,
            to_stack_eof: false,
            from_stack_tx,
        },
    );
}

fn pump_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, ActiveTcpFlow>,
) {
    let mut dead_keys = Vec::new();

    for (&key, flow) in tcp_flows.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(flow.handle);

        // 1. Move uplink bytes from smoltcp -> engine
        while sock.can_recv() {
            let Ok(permit) = flow.from_stack_tx.try_reserve() else {
                break;
            };
            let mut chunk = Vec::new();
            let _ = sock.recv(|data| {
                let take = data.len().min(BRIDGE_CHUNK_SIZE);
                chunk.extend_from_slice(&data[..take]);
                (take, ())
            });
            if chunk.is_empty() {
                break;
            }
            permit.send(chunk);
        }

        // 2. Move downlink bytes from engine -> smoltcp
        loop {
            if !sock.can_send() {
                break;
            }
            if flow.to_stack_offset < flow.to_stack_pending.len() {
                let remaining = &flow.to_stack_pending[flow.to_stack_offset..];
                match sock.send_slice(remaining) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        flow.to_stack_offset += n;
                        if flow.to_stack_offset >= flow.to_stack_pending.len() {
                            flow.to_stack_pending.clear();
                            flow.to_stack_offset = 0;
                        }
                    }
                }
            } else {
                match flow.to_stack_rx.try_recv() {
                    Ok(next) => {
                        flow.to_stack_pending = next;
                        flow.to_stack_offset = 0;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.to_stack_eof = true;
                        break;
                    }
                }
            }
        }

        if flow.to_stack_eof && flow.to_stack_pending.is_empty() && sock.is_open() {
            sock.close();
        }

        let state = sock.state();
        if state == TcpState::Closed || (!sock.is_active() && flow.to_stack_eof) {
            dead_keys.push(key);
        }
    }

    for key in dead_keys {
        if let Some(flow) = tcp_flows.remove(&key) {
            sockets.remove(flow.handle);
        }
    }
}

fn spawn_udp_stream_reply_task<R>(
    mut recv: R,
    expect_quic_header: bool,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    out_tx: mpsc::Sender<Vec<u8>>,
    stats: Arc<StatsRegistry>,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        if expect_quic_header && consume_quic_server_header(&mut recv).await.is_err() {
            return;
        }
        while let Ok(frame) = UdpFrame::read_from(&mut recv).await {
            stats.add_rx(frame.payload.len() as u64);
            let reply_src = match frame.target {
                TargetAddr::Ipv4(ip, port) => SocketAddrV4::new(ip, port),
                _ => dst,
            };
            if let Some(pkt) = build_ipv4_udp_packet(reply_src, src, &frame.payload) {
                if out_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        }
    })
}

async fn relay_udp_stream_flow<R, W>(
    recv: R,
    mut write: W,
    expect_quic_header: bool,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    udp_out_tx: mpsc::Sender<Vec<u8>>,
    stats: Arc<StatsRegistry>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin,
{
    let target = TargetAddr::Ipv4(*dst.ip(), dst.port());
    let mut recv_task = spawn_udp_stream_reply_task(
        recv,
        expect_quic_header,
        src,
        dst,
        udp_out_tx,
        stats.clone(),
    );
    loop {
        tokio::select! {
            _ = &mut recv_task => break,
            msg = tokio::time::timeout(UDP_SESSION_IDLE_TIMEOUT, rx.recv()) => {
                match msg {
                    Ok(Some(payload)) => {
                        stats.add_tx(payload.len() as u64);
                        let frame = UdpFrame::new(target.clone(), Bytes::from(payload));
                        if frame.write_to(&mut write).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    let _ = write.shutdown().await;
    recv_task.abort();
}

async fn run_udp_flow(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    mut rx: mpsc::Receiver<Vec<u8>>,
    outbound: Arc<OutboundManager>,
    udp_out_tx: mpsc::Sender<Vec<u8>>,
) {
    let target = TargetAddr::Ipv4(*dst.ip(), dst.port());
    let learned = outbound.ip_domain_map.lookup(IpAddr::V4(*dst.ip()));
    let (action, rule) = outbound.router.decide(&target, None, learned.as_deref());
    outbound
        .stats
        .record_route("tun-udp", &target.to_string(), None, action, rule);

    match action {
        RouteAction::Reject | RouteAction::Tailscale => {}
        RouteAction::Direct => {
            let Ok(sock) = direct_bind::bind_tokio_udp_v4_for_target(*dst.ip()).await else {
                return;
            };
            let sock = Arc::new(sock);
            let recv_sock = Arc::clone(&sock);
            let out_tx = udp_out_tx.clone();
            let stats = outbound.stats.clone();
            let mut recv_task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                while let Ok(Ok((rn, rsrc))) =
                    tokio::time::timeout(UDP_SESSION_IDLE_TIMEOUT, recv_sock.recv_from(&mut rbuf))
                        .await
                {
                    stats.add_rx(rn as u64);
                    if let SocketAddr::V4(rsrc_v4) = rsrc {
                        if let Some(pkt) = build_ipv4_udp_packet(rsrc_v4, src, &rbuf[..rn]) {
                            if out_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            loop {
                tokio::select! {
                    _ = &mut recv_task => break,
                    msg = tokio::time::timeout(UDP_SESSION_IDLE_TIMEOUT, rx.recv()) => {
                        match msg {
                            Ok(Some(payload)) => {
                                outbound.stats.add_tx(payload.len() as u64);
                                if sock.send_to(&payload, SocketAddr::V4(dst)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
            recv_task.abort();
        }
        RouteAction::Proxy => {
            let Ok(transport) = outbound.current_transport() else {
                return;
            };
            let Ok(quic_opt) = transport.get_quic_session_for_udp().await else {
                return;
            };

            let Some(sess) = quic_opt else {
                // TCP TLS 1.3 fallback: forward UDP over reliable `Cmd=0x02` stream.
                let Ok(tls) = transport.open_tcp_udp_stream(target.clone()).await else {
                    return;
                };
                let (r, w) = tokio::io::split(tls);
                relay_udp_stream_flow(
                    r,
                    w,
                    false,
                    src,
                    dst,
                    &mut rx,
                    udp_out_tx,
                    outbound.stats.clone(),
                )
                .await;
                return;
            };

            // Use 0-RTT UDP-over-Stream (`Cmd=0x02`) immediately for port 443 (HTTP/3 / QUIC whose
            // 1200B+ Initial/return packets exceed outer QUIC `max_datagram_size`).
            if target.port() == 443 {
                let Ok(QuicProxyUdpStream { send, recv }) =
                    sess.open_udp_stream_0rtt(target.clone()).await
                else {
                    return;
                };
                relay_udp_stream_flow(
                    recv,
                    send,
                    true,
                    src,
                    dst,
                    &mut rx,
                    udp_out_tx,
                    outbound.stats.clone(),
                )
                .await;
                return;
            }

            // General non-443 UDP: start on RFC 9221 Datagram and upgrade seamlessly to sticky
            // 0-RTT `Cmd=0x02` stream if any packet exceeds outer QUIC `max_datagram_size`.
            let (sid, mut dgram_rx) = sess.register_udp_session().await;
            let out_tx_dgram = udp_out_tx.clone();
            let stats_dgram = outbound.stats.clone();
            let mut dgram_task = tokio::spawn(async move {
                while let Some((src_t, data)) = dgram_rx.recv().await {
                    stats_dgram.add_rx(data.len() as u64);
                    let reply_src = match src_t {
                        TargetAddr::Ipv4(ip, port) => SocketAddrV4::new(ip, port),
                        _ => dst,
                    };
                    if let Some(pkt) = build_ipv4_udp_packet(reply_src, src, &data) {
                        if out_tx_dgram.send(pkt).await.is_err() {
                            break;
                        }
                    }
                }
            });

            loop {
                tokio::select! {
                    _ = &mut dgram_task => {
                        sess.unregister_udp_session(sid).await;
                        return;
                    }
                    msg = tokio::time::timeout(UDP_SESSION_IDLE_TIMEOUT, rx.recv()) => {
                        let payload = match msg {
                            Ok(Some(p)) => p,
                            Ok(None) | Err(_) => break,
                        };
                        outbound.stats.add_tx(payload.len() as u64);
                        match sess.try_send_udp_datagram(sid, target.clone(), Bytes::from(payload.clone())) {
                            Ok(true) => {}
                            Ok(false) => {
                                // Packet exceeds outer QUIC `max_datagram_size`; upgrade to sticky stream.
                                dgram_task.abort();
                                sess.unregister_udp_session(sid).await;
                                let Ok(QuicProxyUdpStream { mut send, recv }) =
                                    sess.open_udp_stream_0rtt(target.clone()).await
                                else {
                                    return;
                                };
                                let frame = UdpFrame::new(target.clone(), Bytes::from(payload));
                                if frame.write_to(&mut send).await.is_err() {
                                    return;
                                }
                                relay_udp_stream_flow(
                                    recv,
                                    send,
                                    true,
                                    src,
                                    dst,
                                    &mut rx,
                                    udp_out_tx,
                                    outbound.stats.clone(),
                                )
                                .await;
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }

            dgram_task.abort();
            sess.unregister_udp_session(sid).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency IPv4 / TCP / UDP wire helpers
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedIpv4<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub payload: &'a [u8],
}

pub fn parse_ipv4_packet(pkt: &[u8]) -> Option<ParsedIpv4<'_>> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let end = total_len.min(pkt.len());
    if end < ihl {
        return None;
    }
    Some(ParsedIpv4 {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        proto: pkt[9],
        payload: &pkt[ihl..end],
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedTcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
}

impl ParsedTcpHeader {
    pub fn is_syn_only(&self) -> bool {
        (self.flags & 0x02) != 0 && (self.flags & 0x10) == 0
    }
}

pub fn parse_tcp_header(seg: &[u8]) -> Option<ParsedTcpHeader> {
    if seg.len() < 20 {
        return None;
    }
    Some(ParsedTcpHeader {
        src_port: u16::from_be_bytes([seg[0], seg[1]]),
        dst_port: u16::from_be_bytes([seg[2], seg[3]]),
        flags: seg[13],
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedUdp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_udp_packet(seg: &[u8]) -> Option<ParsedUdp<'_>> {
    if seg.len() < 8 {
        return None;
    }
    let udp_len = u16::from_be_bytes([seg[4], seg[5]]) as usize;
    if udp_len < 8 || seg.len() < udp_len {
        return None;
    }
    Some(ParsedUdp {
        src_port: u16::from_be_bytes([seg[0], seg[1]]),
        dst_port: u16::from_be_bytes([seg[2], seg[3]]),
        payload: &seg[8..udp_len],
    })
}

/// Constructs a valid IPv4 + UDP packet with RFC 1071 IPv4 and UDP checksums.
pub fn build_ipv4_udp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut pkt = vec![0u8; total_len];
    // IPv4 header
    pkt[0] = 0x45; // version 4, IHL 5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40; // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let ip_cksum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP header
    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let udp_cksum = udp_ipv4_checksum(*src.ip(), *dst.ip(), &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    Some(pkt)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&(udp_segment.len() as u16).to_be_bytes());

    let mut sum = 0u32;
    for slice in [&pseudo[..], udp_segment] {
        let mut chunks = slice.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&b) = chunks.remainder().first() {
            sum += (b as u32) << 8;
        }
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

#[allow(dead_code)]
fn _endpoint_helper(addr: SocketAddrV4) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(*addr.ip())), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_ipv4_udp_packet_with_valid_checksums() {
        let src = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
        let dst = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 51234);
        let payload = b"hello-windhop-dns";

        let pkt = build_ipv4_udp_packet(src, dst, payload).expect("packet built");
        assert_eq!(internet_checksum(&pkt[..20]), 0);

        let ip = parse_ipv4_packet(&pkt).expect("valid ipv4");
        assert_eq!(ip.src, *src.ip());
        assert_eq!(ip.dst, *dst.ip());
        assert_eq!(ip.proto, 17);

        let udp = parse_udp_packet(ip.payload).expect("valid udp");
        assert_eq!(udp.src_port, 53);
        assert_eq!(udp.dst_port, 51234);
        assert_eq!(udp.payload, payload);
    }

    #[test]
    fn smoltcp_any_ip_accepts_arbitrary_destination_syn() {
        let mut vdev = VirtualTunDevice::new(1500);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut vdev,
            SmolInstant::from_millis(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::v4(93, 184, 216, 34)),
            port: 443,
        })
        .expect("listen arbitrary dst IP");
        let handle = sockets.add(sock);
        assert_eq!(sockets.get::<tcp::Socket>(handle).state(), TcpState::Listen);

        // Craft a real IPv4 TCP SYN packet from Android TUN client IP 198.18.0.1:50000 -> 93.184.216.34:443
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = 6; // TCP
        syn[12..16].copy_from_slice(&[198, 18, 0, 1]);
        syn[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let ip_ck = internet_checksum(&syn[..20]);
        syn[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        // TCP header
        syn[20..22].copy_from_slice(&50000u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        syn[32] = 0x50; // data offset = 5
        syn[33] = 0x02; // SYN
        syn[34..36].copy_from_slice(&65535u16.to_be_bytes());
        // Compute TCP checksum over pseudo header + TCP segment
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&[198, 18, 0, 1, 93, 184, 216, 34, 0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&syn[20..]);
        let tcp_ck = internet_checksum(&pseudo);
        syn[36..38].copy_from_slice(&tcp_ck.to_be_bytes());

        vdev.rx_queue.push_back(syn);
        iface.poll(SmolInstant::from_millis(1), &mut vdev, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            TcpState::SynReceived,
            "smoltcp must accept SYN from 198.18.0.1"
        );
        let reply = vdev
            .tx_queue
            .pop_front()
            .expect("smoltcp must emit SYN+ACK back to 198.18.0.1");
        let parsed_ip = parse_ipv4_packet(&reply).expect("valid reply IPv4");
        assert_eq!(parsed_ip.src, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(parsed_ip.dst, Ipv4Addr::new(198, 18, 0, 1));
        let parsed_tcp = parse_tcp_header(parsed_ip.payload).expect("valid reply TCP");
        assert_eq!(parsed_tcp.flags & 0x12, 0x12, "reply must be SYN+ACK");
    }

    #[test]
    fn drops_multicast_broadcast_and_link_local_tun_packets() {
        let tun_addr = Ipv4Addr::new(198, 18, 0, 1);
        let tun_bcast = ipv4_subnet_broadcast(tun_addr, 24);
        assert_eq!(tun_bcast, Ipv4Addr::new(198, 18, 0, 255));

        // mDNS, LLMNR, SSDP, broadcast, link-local, and TUN self/subnet broadcast must be dropped
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::new(224, 0, 0, 251), tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::new(224, 0, 0, 252), tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::new(239, 255, 255, 250), tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::new(244, 0, 0, 251), tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::BROADCAST, tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, tun_bcast, tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, tun_addr, tun_addr, tun_bcast));
        assert!(should_drop_tun_packet(tun_addr, Ipv4Addr::new(169, 254, 1, 1), tun_addr, tun_bcast));

        // Normal DNS peer (198.18.0.2 / 1.0.0.1) and internet unicast must pass
        assert!(!should_drop_tun_packet(tun_addr, Ipv4Addr::new(198, 18, 0, 2), tun_addr, tun_bcast));
        assert!(!should_drop_tun_packet(tun_addr, Ipv4Addr::new(1, 0, 0, 1), tun_addr, tun_bcast));
        assert!(!should_drop_tun_packet(tun_addr, Ipv4Addr::new(93, 184, 216, 34), tun_addr, tun_bcast));
    }
}
