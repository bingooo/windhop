//! Physical-interface socket binding to prevent TUN routing loops on desktop OSes.
//!
//! When desktop TUN mode (`0.0.0.0/1` + `128.0.0.0/1`) is active, any direct outbound
//! connection initiated by Windhop itself (e.g. domestic DoH queries to `223.5.5.5:443`
//! / `1.12.12.12:443`, direct domestic TCP/UDP flows, or proxy uplink sockets) would
//! otherwise match the TUN split default routes and loop back into TUN infinitely.
//!
//! Platform mechanisms used when a bypass interface is registered:
//! - **Windows**: `setsockopt(IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())`
//! - **macOS**: `setsockopt(IPPROTO_IP, IP_BOUND_IF, if_index)`
//! - **Linux**: `setsockopt(SOL_SOCKET, SO_BINDTODEVICE, if_name)`
//! - **Android**: no-op (Android `VpnService.Builder.addDisallowedApplication` excludes
//!   Windhop's own sockets at the OS level).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tracing::{debug, warn};

/// Physical default network interface registered by `windhop-tun` while TUN mode is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassInterface {
    /// OS interface index (used by Windows `IP_UNICAST_IF` and macOS `IP_BOUND_IF`).
    pub if_index: Option<u32>,
    /// OS interface name (used by Linux `SO_BINDTODEVICE`, e.g. `"eth0"`, `"en0"`).
    pub if_name: Option<String>,
}

static BYPASS_ACTIVE: AtomicBool = AtomicBool::new(false);
static BYPASS_IFACE: RwLock<Option<BypassInterface>> = RwLock::new(None);

/// Registers the physical default network interface to bind outbound IPv4 sockets to
/// while desktop TUN split routes are installed.
pub fn set_bypass_interface(iface: BypassInterface) {
    if iface.if_index.is_none() && iface.if_name.is_none() {
        clear_bypass_interface();
        return;
    }
    if let Ok(mut guard) = BYPASS_IFACE.write() {
        *guard = Some(iface);
        BYPASS_ACTIVE.store(true, Ordering::Release);
    }
}

/// Clears the active bypass interface (called when TUN mode stops or rolls back).
pub fn clear_bypass_interface() {
    BYPASS_ACTIVE.store(false, Ordering::Release);
    if let Ok(mut guard) = BYPASS_IFACE.write() {
        *guard = None;
    }
}

/// Returns the currently registered physical bypass interface, if any.
pub fn current_bypass_interface() -> Option<BypassInterface> {
    if !BYPASS_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    BYPASS_IFACE.read().ok().and_then(|g| g.clone())
}

/// Returns `true` if outbound traffic to `ip` should be bound to the physical interface
/// while IPv4 TUN split routes (`0.0.0.0/1` & `128.0.0.0/1`) are active.
pub fn should_bypass_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                return false;
            }
            let oct = v4.octets();
            // Link-local 169.254.0.0/16
            if oct[0] == 169 && oct[1] == 254 {
                return false;
            }
            // CGNAT / Tailscale 100.64.0.0/10 (lives on its own virtual interface)
            if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
                return false;
            }
            true
        }
        // Desktop TUN only installs IPv4 split routes; leave IPv6 routing untouched.
        IpAddr::V6(_) => false,
    }
}

/// Connects a direct TCP stream to a resolved [`SocketAddr`], binding the socket to the
/// physical interface when TUN bypass is active for that destination.
pub async fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4().context("failed to create IPv4 TCP socket")?
    } else {
        TcpSocket::new_v6().context("failed to create IPv6 TCP socket")?
    };

    if should_bypass_ip(addr.ip()) {
        if let Some(iface) = current_bypass_interface() {
            if let Err(err) = apply_bypass_to_tcp_socket(&sock, &iface) {
                warn!(
                    %addr,
                    ?iface,
                    error = %err,
                    "failed to bind direct TCP socket to physical bypass interface"
                );
            }
        }
    }

    let stream = tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .map_err(|_| anyhow!("direct TCP connect to {addr} timed out"))?
        .with_context(|| format!("direct TCP connect to {addr} failed"))?;
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let sock_ref = socket2::SockRef::from(&stream);
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
    Ok(stream)
}

/// Resolves `host:port` (or parses an IP literal directly) and connects a direct TCP stream
/// bound to the physical interface when TUN bypass is active.
pub async fn connect_tcp_host(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect_tcp(SocketAddr::new(ip, port), timeout).await;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow!("DNS lookup for {host}:{port} timed out"))?
        .with_context(|| format!("DNS lookup for {host}:{port} failed"))?
        .collect();

    if addrs.is_empty() {
        anyhow::bail!("no addresses resolved for {host}:{port}");
    }

    let mut last_err = None;
    for sa in addrs {
        let rem = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(200));
        match connect_tcp(sa, rem).await {
            Ok(s) => return Ok(s),
            Err(err) => {
                debug!(%sa, error = %err, "direct TCP connect candidate failed");
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("direct TCP connect to {host}:{port} failed")))
}

/// Resolves `host:port` preferring an IPv4 address and connects via [`connect_tcp`].
pub async fn connect_tcp_ipv4_domain(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow!("DNS lookup for {host}:{port} timed out"))?
        .with_context(|| format!("DNS lookup for {host}:{port} failed"))?;
    let v4_addr = addrs
        .into_iter()
        .find(|sa| sa.is_ipv4())
        .ok_or_else(|| anyhow!("no IPv4 address found for {host}"))?;
    let rem = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_millis(200));
    connect_tcp(v4_addr, rem).await
}

/// Binds a standard IPv4 `UdpSocket` (e.g. for `quinn::Endpoint`) and applies TUN bypass
/// interface binding if currently active.
pub fn bind_std_udp_v4(addr: SocketAddrV4) -> io::Result<std::net::UdpSocket> {
    let sock = std::net::UdpSocket::bind(addr)?;
    if let Some(iface) = current_bypass_interface() {
        if let Err(err) = apply_bypass_to_std_udp_v4(&sock, &iface) {
            warn!(
                ?iface,
                error = %err,
                "failed to bind IPv4 UDP socket to physical bypass interface"
            );
        }
    }
    Ok(sock)
}

/// Binds a Tokio `UdpSocket` for direct outbound UDP traffic, applying physical interface
/// bypass for IPv4 sockets when TUN mode is active (unless targeting loopback/CGNAT/link-local).
pub async fn bind_tokio_udp(bind_addr: SocketAddr, target_hint: Option<IpAddr>) -> io::Result<UdpSocket> {
    let apply_bypass = bind_addr.is_ipv4()
        && target_hint.map(should_bypass_ip).unwrap_or(true);

    if apply_bypass {
        if let Some(iface) = current_bypass_interface() {
            let std_sock = std::net::UdpSocket::bind(bind_addr)?;
            if let Err(err) = apply_bypass_to_std_udp_v4(&std_sock, &iface) {
                warn!(
                    ?iface,
                    error = %err,
                    "failed to bind direct Tokio UDP socket to physical bypass interface"
                );
            }
            std_sock.set_nonblocking(true)?;
            return UdpSocket::from_std(std_sock);
        }
    }

    UdpSocket::bind(bind_addr).await
}

/// Helper to bind a Tokio IPv4 UDP socket for a specific IPv4 target.
pub async fn bind_tokio_udp_v4_for_target(target_ip: Ipv4Addr) -> io::Result<UdpSocket> {
    bind_tokio_udp(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        Some(IpAddr::V4(target_ip)),
    )
    .await
}

// ---------------------------------------------------------------------------
// OS-specific socket option implementations
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod os_impl {
    use std::io;
    use std::os::windows::io::{AsRawSocket, RawSocket};

    use tokio::net::TcpSocket;

    use super::BypassInterface;

    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }

    fn set_ip_unicast_if(raw: RawSocket, if_index: u32) -> io::Result<()> {
        // Microsoft Winsock2 docs: IP_UNICAST_IF requires the interface index in
        // NETWORK BYTE ORDER (big-endian / htonl).
        let idx_be: u32 = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                raw as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&idx_be as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn apply_bypass_to_tcp_socket(sock: &TcpSocket, iface: &BypassInterface) -> io::Result<()> {
        if let Some(idx) = iface.if_index {
            set_ip_unicast_if(sock.as_raw_socket(), idx)?;
        }
        Ok(())
    }

    pub fn apply_bypass_to_std_udp_v4(
        sock: &std::net::UdpSocket,
        iface: &BypassInterface,
    ) -> io::Result<()> {
        if let Some(idx) = iface.if_index {
            set_ip_unicast_if(sock.as_raw_socket(), idx)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod os_impl {
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::net::TcpSocket;

    use super::BypassInterface;

    fn set_ip_bound_if(fd: RawFd, if_index: u32) -> io::Result<()> {
        let idx: libc::c_uint = if_index;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&idx as *const libc::c_uint).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn apply_bypass_to_tcp_socket(sock: &TcpSocket, iface: &BypassInterface) -> io::Result<()> {
        if let Some(idx) = iface.if_index {
            set_ip_bound_if(sock.as_raw_fd(), idx)?;
        }
        Ok(())
    }

    pub fn apply_bypass_to_std_udp_v4(
        sock: &std::net::UdpSocket,
        iface: &BypassInterface,
    ) -> io::Result<()> {
        if let Some(idx) = iface.if_index {
            set_ip_bound_if(sock.as_raw_fd(), idx)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod os_impl {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::net::TcpSocket;

    use super::BypassInterface;

    fn set_so_bindtodevice(fd: RawFd, if_name: &str) -> io::Result<()> {
        let c_name = CString::new(if_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let bytes = c_name.as_bytes_with_nul();
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn apply_bypass_to_tcp_socket(sock: &TcpSocket, iface: &BypassInterface) -> io::Result<()> {
        if let Some(ref name) = iface.if_name {
            set_so_bindtodevice(sock.as_raw_fd(), name)?;
        }
        Ok(())
    }

    pub fn apply_bypass_to_std_udp_v4(
        sock: &std::net::UdpSocket,
        iface: &BypassInterface,
    ) -> io::Result<()> {
        if let Some(ref name) = iface.if_name {
            set_so_bindtodevice(sock.as_raw_fd(), name)?;
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod os_impl {
    use std::io;
    use tokio::net::TcpSocket;
    use super::BypassInterface;

    pub fn apply_bypass_to_tcp_socket(_sock: &TcpSocket, _iface: &BypassInterface) -> io::Result<()> {
        Ok(())
    }

    pub fn apply_bypass_to_std_udp_v4(
        _sock: &std::net::UdpSocket,
        _iface: &BypassInterface,
    ) -> io::Result<()> {
        Ok(())
    }
}

use os_impl::{apply_bypass_to_std_udp_v4, apply_bypass_to_tcp_socket};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn bypass_ip_classification() {
        // Domestic DoH & public IPs MUST bypass TUN
        assert!(should_bypass_ip(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))));
        assert!(should_bypass_ip(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))));
        assert!(should_bypass_ip(IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66))));
        assert!(should_bypass_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

        // Loopback, link-local, Tailscale CGNAT, and IPv6 must NOT be forced to physical NIC
        assert!(!should_bypass_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!should_bypass_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!should_bypass_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(!should_bypass_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!should_bypass_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))));
        assert!(!should_bypass_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!should_bypass_ip(IpAddr::V6("2400:3200::1".parse().unwrap())));
    }

    #[test]
    fn set_and_clear_bypass_interface() {
        clear_bypass_interface();
        assert_eq!(current_bypass_interface(), None);

        let iface = BypassInterface {
            if_index: Some(12),
            if_name: Some("en0".to_owned()),
        };
        set_bypass_interface(iface.clone());
        assert_eq!(current_bypass_interface(), Some(iface));

        clear_bypass_interface();
        assert_eq!(current_bypass_interface(), None);
    }
}
