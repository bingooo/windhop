//! Cross-platform OS routing table management for TUN mode with strict RAII rollback.
//!
//! Uses split default routes (`0.0.0.0/1` and `128.0.0.0/1`) rather than replacing the OS
//! `default` route directly, pins explicit host bypass routes for the proxy server IP(s)
//! via the original default gateway, AND registers the original physical network interface
//! with `windhop_engine::direct_bind` (`IP_UNICAST_IF` on Windows, `IP_BOUND_IF` on macOS,
//! `SO_BINDTODEVICE` on Linux) so all direct outbound sockets (domestic DoH `223.5.5.5:443` /
//! `1.12.12.12:443`, direct domestic TCP/UDP flows, etc.) exit directly via the physical NIC
//! and never loop back into TUN.

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use anyhow::{Context, Result, bail};
use tracing::{debug, info, warn};
use windhop_engine::direct_bind::{
    BypassInterface, clear_bypass_interface, set_bypass_interface,
};

fn hidden_cmd(prog: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Returns `true` if the current process appears to have privileges to create a TUN interface
/// and modify OS routes.
pub fn has_tun_privileges() -> bool {
    #[cfg(unix)]
    {
        // Fast, zero-dependency effective UID check via `id -u`
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        // `net session` succeeds only in an elevated Administrator shell.
        hidden_cmd("net")
            .arg("session")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Returns a platform-specific human-readable instruction when TUN privileges are missing.
pub fn privilege_hint() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "TUN mode requires root privileges on macOS (run with `sudo windhop ...`)"
    }
    #[cfg(target_os = "linux")]
    {
        "TUN mode requires CAP_NET_ADMIN or root on Linux (run with `sudo` or `setcap cap_net_admin+ep`)"
    }
    #[cfg(target_os = "windows")]
    {
        "TUN mode requires Administrator privileges on Windows (Run as Administrator)"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "TUN mode requires elevated network privileges"
    }
}

/// Detected original IPv4 default route (gateway + physical interface) prior to TUN capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefaultRouteV4 {
    pub gateway: Option<Ipv4Addr>,
    pub if_index: Option<u32>,
    pub if_name: Option<String>,
}

/// Active OS routing table changes installed for a TUN device.
///
/// Automatically rolls back all installed split routes, host bypass routes, and physical
/// interface outbound bindings on [`Drop`].
#[derive(Debug)]
pub struct RouteGuard {
    tun_name: String,
    tun_addr: Ipv4Addr,
    tun_peer: Ipv4Addr,
    tun_if_index: Option<u32>,
    orig_gateway: Option<Ipv4Addr>,
    phys_if_index: Option<u32>,
    phys_if_name: Option<String>,
    pinned_hosts: Vec<Ipv4Addr>,
    split_installed: bool,
    bypass_installed: bool,
}

impl RouteGuard {
    /// Installs proxy server bypass routes, physical-interface outbound socket binding,
    /// and split default routes (`0.0.0.0/1`, `128.0.0.0/1`) pointing into `tun_name`.
    pub fn install(
        tun_name: &str,
        tun_addr: Ipv4Addr,
        tun_peer: Ipv4Addr,
        tun_if_index: Option<u32>,
        exclude_ips: &[IpAddr],
    ) -> Result<Self> {
        // On Windows, clear any leftover split routes from an unclean prior exit BEFORE
        // querying the OS routing table / `GetBestInterface` so we always find the true
        // physical default adapter.
        #[cfg(target_os = "windows")]
        {
            let _ = hidden_cmd("route")
                .args(["delete", "0.0.0.0", "mask", "128.0.0.0"])
                .output();
            let _ = hidden_cmd("route")
                .args(["delete", "128.0.0.0", "mask", "128.0.0.0"])
                .output();
        }

        let phys = detect_default_route_v4(tun_name, tun_addr, tun_peer, tun_if_index)?;
        info!(
            tun = %tun_name,
            tun_if_index = ?tun_if_index,
            phys_if_index = ?phys.if_index,
            phys_if_name = ?phys.if_name,
            gateway = ?phys.gateway,
            exclude = ?exclude_ips,
            "installing TUN split default routes"
        );

        let mut guard = Self {
            tun_name: tun_name.to_owned(),
            tun_addr: tun_addr,
            tun_peer,
            tun_if_index,
            orig_gateway: phys.gateway,
            phys_if_index: phys.if_index,
            phys_if_name: phys.if_name.clone(),
            pinned_hosts: Vec::new(),
            split_installed: false,
            bypass_installed: false,
        };

        // 1. Register the physical default interface so all Windhop-initiated direct IPv4
        //    sockets (domestic DoH 223.5.5.5:443 / 1.12.12.12:443, direct websites, direct UDP)
        //    bypass the TUN split routes at the OS socket level (prevents routing loops).
        if phys.if_index.is_some() || phys.if_name.is_some() {
            set_bypass_interface(BypassInterface {
                if_index: phys.if_index,
                if_name: phys.if_name.clone(),
            });
            guard.bypass_installed = true;
        } else {
            warn!(
                tun = %tun_name,
                gateway = ?phys.gateway,
                "could not determine physical outbound interface for TUN direct socket bypass"
            );
        }

        // 2. Pin explicit host routes for every proxy server IPv4 via the original gateway
        //    so already-open proxy uplink sockets (e.g. QUIC) never loop back into TUN.
        if let Some(gw) = phys.gateway {
            for ip in exclude_ips {
                if let IpAddr::V4(v4) = *ip {
                    if v4.is_loopback() || v4.is_unspecified() {
                        continue;
                    }
                    if let Err(err) = add_host_route_v4(v4, gw, phys.if_index) {
                        warn!(ip = %v4, gw = %gw, error = %err, "failed to pin bypass route for proxy IP");
                    } else {
                        guard.pinned_hosts.push(v4);
                    }
                }
            }
        }

        // 3. Install split default routes 0.0.0.0/1 and 128.0.0.0/1 via TUN.
        if let Err(err) = add_split_routes_v4(tun_name, tun_peer, tun_if_index) {
            // Roll back any already-pinned host routes & bypass interface on failure
            guard.rollback();
            return Err(err);
        }
        guard.split_installed = true;
        Ok(guard)
    }

    /// Explicitly rolls back all installed routes. Safe to call multiple times (idempotent).
    pub fn rollback(&mut self) {
        if self.split_installed {
            self.split_installed = false;
            if let Err(err) = delete_split_routes_v4(&self.tun_name, self.tun_peer, self.tun_if_index)
            {
                warn!(tun = %self.tun_name, error = %err, "failed to remove TUN split routes");
            }
        }

        for ip in self.pinned_hosts.drain(..) {
            if let Some(gw) = self.orig_gateway {
                if let Err(err) = delete_host_route_v4(ip, gw) {
                    debug!(ip = %ip, gw = %gw, error = %err, "failed to remove bypass host route");
                }
            }
        }

        if self.bypass_installed {
            self.bypass_installed = false;
            clear_bypass_interface();
        }

        info!(tun = %self.tun_name, "TUN routing table rolled back cleanly");
    }

    /// Refreshes the physical-interface bypass and proxy host routes after a network change,
    /// such as macOS waking from sleep or switching Wi-Fi interfaces.
    pub fn refresh(&mut self) {
        let phys = match detect_default_route_v4(
            &self.tun_name,
            self.tun_addr,
            self.tun_peer,
            self.tun_if_index,
        ) {
            Ok(phys) => phys,
            Err(err) => {
                warn!(tun = %self.tun_name, error = %err, "failed to refresh TUN physical route");
                return;
            }
        };

        let route_changed = phys.gateway != self.orig_gateway
            || phys.if_index != self.phys_if_index
            || phys.if_name != self.phys_if_name;

        if phys.if_index.is_some() || phys.if_name.is_some() {
            set_bypass_interface(BypassInterface {
                if_index: phys.if_index,
                if_name: phys.if_name.clone(),
            });
            self.bypass_installed = true;
        }

        if route_changed && !self.pinned_hosts.is_empty() {
            if let Some(old_gw) = self.orig_gateway {
                for ip in &self.pinned_hosts {
                    let _ = delete_host_route_v4(*ip, old_gw);
                }
            }
            if let Some(new_gw) = phys.gateway {
                for ip in &self.pinned_hosts {
                    if let Err(err) = add_host_route_v4(*ip, new_gw, phys.if_index) {
                        warn!(ip = %ip, gw = %new_gw, error = %err, "failed to refresh pinned bypass route");
                    }
                }
            }
        }

        self.orig_gateway = phys.gateway;
        self.phys_if_index = phys.if_index;
        self.phys_if_name = phys.if_name;
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        if self.split_installed || !self.pinned_hosts.is_empty() || self.bypass_installed {
            self.rollback();
        }
    }
}

/// Parses macOS `route -n get default` stdout and extracts `(gateway, interface)`.
pub fn parse_macos_default_route(output: &str) -> (Option<Ipv4Addr>, Option<String>) {
    let mut gateway = None;
    let mut iface = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                gateway = Some(ip);
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() {
                iface = Some(name.to_owned());
            }
        }
    }
    (gateway, iface)
}

/// Parses macOS `route -n get default` stdout and extracts the IPv4 `gateway:` line.
pub fn parse_macos_default_gateway(output: &str) -> Option<Ipv4Addr> {
    parse_macos_default_route(output).0
}

/// Parses Linux `ip -4 route show default` stdout and extracts `(gateway, dev)`.
pub fn parse_linux_default_route(output: &str) -> (Option<Ipv4Addr>, Option<String>) {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("default") {
            let mut gateway = None;
            let mut dev = None;
            while let Some(tok) = parts.next() {
                if tok == "via" {
                    if let Some(gw) = parts.next() {
                        if let Ok(ip) = gw.parse::<Ipv4Addr>() {
                            gateway = Some(ip);
                        }
                    }
                } else if tok == "dev" {
                    if let Some(d) = parts.next() {
                        if !d.is_empty() {
                            dev = Some(d.to_owned());
                        }
                    }
                }
            }
            if gateway.is_some() || dev.is_some() {
                return (gateway, dev);
            }
        }
    }
    (None, None)
}

/// Parses Linux `ip -4 route show default` stdout (`default via <gw> dev <iface> ...`).
pub fn parse_linux_default_gateway(output: &str) -> Option<Ipv4Addr> {
    parse_linux_default_route(output).0
}

/// Parses Windows `route print 0.0.0.0` stdout and extracts the lowest-metric IPv4 gateway
/// for `0.0.0.0 0.0.0.0`, skipping any excluded IPs (such as the TUN peer/local IP).
pub fn parse_windows_default_gateway_excluding(
    output: &str,
    skip_gateways: &[Ipv4Addr],
) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
            if let Ok(ip) = parts[2].parse::<Ipv4Addr>() {
                if ip.is_unspecified() || ip.is_loopback() || skip_gateways.contains(&ip) {
                    continue;
                }
                let metric = parts
                    .get(4)
                    .and_then(|m| m.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                if best.map(|(best_m, _)| metric < best_m).unwrap_or(true) {
                    best = Some((metric, ip));
                }
            }
        }
    }
    best.map(|(_, ip)| ip)
}

/// Parses Windows `route print 0.0.0.0` stdout and extracts the lowest-metric gateway for `0.0.0.0 0.0.0.0`.
pub fn parse_windows_default_gateway(output: &str) -> Option<Ipv4Addr> {
    parse_windows_default_gateway_excluding(output, &[])
}

#[cfg(target_os = "windows")]
fn win_best_if_index(dest: Ipv4Addr) -> Option<u32> {
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterface(dwdestaddr: u32, pdwbestifindex: *mut u32) -> u32;
    }

    let mut idx: u32 = 0;
    let addr = u32::from_ne_bytes(dest.octets());
    let rc = unsafe { GetBestInterface(addr, &mut idx) };
    if rc == 0 && idx != 0 {
        Some(idx)
    } else {
        None
    }
}

fn detect_default_route_v4(
    tun_name: &str,
    tun_addr: Ipv4Addr,
    tun_peer: Ipv4Addr,
    tun_if_index: Option<u32>,
) -> Result<DefaultRouteV4> {
    let _ = (tun_name, tun_addr, tun_peer, tun_if_index);

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .context("failed to run `route -n get default`")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (gateway, raw_iface) = parse_macos_default_route(&text);
        let if_name = raw_iface.filter(|n| n != tun_name);
        let if_index = if_name.as_deref().and_then(|name| {
            let c_name = std::ffi::CString::new(name).ok()?;
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if idx > 0 { Some(idx) } else { None }
        });
        Ok(DefaultRouteV4 {
            gateway,
            if_index,
            if_name,
        })
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ip")
            .args(["-4", "route", "show", "default"])
            .output()
            .context("failed to run `ip -4 route show default`")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (gateway, raw_dev) = parse_linux_default_route(&text);
        let if_name = raw_dev.filter(|d| d != tun_name);
        let if_index = if_name.as_deref().and_then(|name| {
            let c_name = std::ffi::CString::new(name).ok()?;
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if idx > 0 { Some(idx) } else { None }
        });
        Ok(DefaultRouteV4 {
            gateway,
            if_index,
            if_name,
        })
    }
    #[cfg(target_os = "windows")]
    {
        let out = hidden_cmd("route")
            .args(["print", "0.0.0.0"])
            .output()
            .context("failed to run `route print 0.0.0.0`")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let gateway = parse_windows_default_gateway_excluding(&text, &[tun_addr, tun_peer]);
        // Resolve the physical adapter index via Win32 GetBestInterface:
        // 1) Prefer querying the detected default gateway IP (always on-link on the physical NIC).
        // 2) Fallback to 1.1.1.1 (handles On-link PPPoE / WWAN adapters where gateway is On-link).
        let if_index = gateway
            .and_then(win_best_if_index)
            .filter(|&i| Some(i) != tun_if_index)
            .or_else(|| {
                win_best_if_index(Ipv4Addr::new(1, 1, 1, 1)).filter(|&i| Some(i) != tun_if_index)
            });
        Ok(DefaultRouteV4 {
            gateway,
            if_index,
            if_name: None,
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Ok(DefaultRouteV4::default())
    }
}

fn run_checked(cmd: &str, args: &[&str]) -> Result<()> {
    let out = hidden_cmd(cmd)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{cmd} {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "`{cmd} {}` failed ({}): {}{}",
            args.join(" "),
            out.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    Ok(())
}

fn add_host_route_v4(ip: Ipv4Addr, gw: Ipv4Addr, phys_if_index: Option<u32>) -> Result<()> {
    let ip_s = ip.to_string();
    let gw_s = gw.to_string();
    #[cfg(target_os = "macos")]
    {
        let _ = phys_if_index;
        let _ = Command::new("route")
            .args(["-n", "delete", "-host", &ip_s])
            .output();
        run_checked("route", &["-n", "add", "-host", &ip_s, &gw_s])
    }
    #[cfg(target_os = "linux")]
    {
        let _ = phys_if_index;
        let cidr = format!("{ip_s}/32");
        run_checked("ip", &["route", "replace", &cidr, "via", &gw_s])
    }
    #[cfg(target_os = "windows")]
    {
        let _ = hidden_cmd("route").args(["delete", &ip_s]).output();
        let if_s = phys_if_index.map(|i| i.to_string());
        let mut args = vec!["add", &ip_s, "mask", "255.255.255.255", &gw_s, "metric", "5"];
        if let Some(ref idx) = if_s {
            args.extend(["if", idx.as_str()]);
        }
        run_checked("route", &args)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (ip_s, gw_s, phys_if_index);
        bail!("unsupported OS for route installation")
    }
}

fn delete_host_route_v4(ip: Ipv4Addr, gw: Ipv4Addr) -> Result<()> {
    let ip_s = ip.to_string();
    let gw_s = gw.to_string();
    #[cfg(target_os = "macos")]
    {
        run_checked("route", &["-n", "delete", "-host", &ip_s, &gw_s])
    }
    #[cfg(target_os = "linux")]
    {
        let cidr = format!("{ip_s}/32");
        run_checked("ip", &["route", "del", &cidr, "via", &gw_s])
    }
    #[cfg(target_os = "windows")]
    {
        let _ = gw_s;
        run_checked("route", &["delete", &ip_s])
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (ip_s, gw_s);
        Ok(())
    }
}

fn add_split_routes_v4(
    tun_name: &str,
    tun_peer: Ipv4Addr,
    tun_if_index: Option<u32>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = (tun_peer, tun_if_index);
        run_checked("route", &["-n", "add", "-net", "0.0.0.0/1", "-interface", tun_name])?;
        if let Err(err) = run_checked(
            "route",
            &["-n", "add", "-net", "128.0.0.0/1", "-interface", tun_name],
        ) {
            let _ = Command::new("route")
                .args(["-n", "delete", "-net", "0.0.0.0/1", "-interface", tun_name])
                .output();
            return Err(err);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (tun_peer, tun_if_index);
        run_checked("ip", &["route", "replace", "0.0.0.0/1", "dev", tun_name])?;
        if let Err(err) = run_checked("ip", &["route", "replace", "128.0.0.0/1", "dev", tun_name]) {
            let _ = Command::new("ip")
                .args(["route", "del", "0.0.0.0/1", "dev", tun_name])
                .output();
            return Err(err);
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = tun_name;
        let gw = tun_peer.to_string();
        let if_s = tun_if_index.map(|i| i.to_string());
        let mut args1 = vec!["add", "0.0.0.0", "mask", "128.0.0.0", &gw, "metric", "5"];
        let mut args2 = vec!["add", "128.0.0.0", "mask", "128.0.0.0", &gw, "metric", "5"];
        if let Some(ref idx) = if_s {
            args1.extend(["if", idx.as_str()]);
            args2.extend(["if", idx.as_str()]);
        }
        // Clean any stale leftover split routes first so `route add` never fails on restart.
        let _ = hidden_cmd("route").args(["delete", "0.0.0.0", "mask", "128.0.0.0"]).output();
        let _ = hidden_cmd("route").args(["delete", "128.0.0.0", "mask", "128.0.0.0"]).output();
        run_checked("route", &args1)?;
        if let Err(err) = run_checked("route", &args2) {
            let _ = hidden_cmd("route")
                .args(["delete", "0.0.0.0", "mask", "128.0.0.0"])
                .output();
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (tun_name, tun_peer, tun_if_index);
        bail!("unsupported OS for TUN split routes")
    }
}

fn delete_split_routes_v4(
    tun_name: &str,
    tun_peer: Ipv4Addr,
    tun_if_index: Option<u32>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = (tun_peer, tun_if_index);
        let r1 = run_checked(
            "route",
            &["-n", "delete", "-net", "0.0.0.0/1", "-interface", tun_name],
        );
        let r2 = run_checked(
            "route",
            &["-n", "delete", "-net", "128.0.0.0/1", "-interface", tun_name],
        );
        r1.or(r2)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (tun_peer, tun_if_index);
        let r1 = run_checked("ip", &["route", "del", "0.0.0.0/1", "dev", tun_name]);
        let r2 = run_checked("ip", &["route", "del", "128.0.0.0/1", "dev", tun_name]);
        r1.or(r2)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (tun_name, tun_peer, tun_if_index);
        let r1 = run_checked("route", &["delete", "0.0.0.0", "mask", "128.0.0.0"]);
        let r2 = run_checked("route", &["delete", "128.0.0.0", "mask", "128.0.0.0"]);
        r1.or(r2)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (tun_name, tun_peer, tun_if_index);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_gateway_and_iface() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_default_route(sample),
            (Some(Ipv4Addr::new(192, 168, 1, 1)), Some("en0".to_owned()))
        );
        assert_eq!(
            parse_macos_default_gateway(sample),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn parses_linux_gateway_and_iface() {
        let sample = "default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.42 metric 100\n";
        assert_eq!(
            parse_linux_default_route(sample),
            (Some(Ipv4Addr::new(10, 0, 0, 1)), Some("eth0".to_owned()))
        );
        assert_eq!(
            parse_linux_default_gateway(sample),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn parses_windows_lowest_metric_gateway_skipping_tun() {
        let sample = "\
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      198.18.0.2       198.18.0.1      5
          0.0.0.0          0.0.0.0    192.168.137.1   192.168.137.10     55
          0.0.0.0          0.0.0.0      192.168.50.1   192.168.50.88     25
";
        assert_eq!(
            parse_windows_default_gateway_excluding(
                sample,
                &[Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)]
            ),
            Some(Ipv4Addr::new(192, 168, 50, 1))
        );
    }
}
