//! SSRF protection and DNS Pinning (SPEC §7.1).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windhop_proto::TargetAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("target IP {0} is blocked by SSRF policy")]
    Blocked(IpAddr),

    #[error("DNS resolution failed for {host}: {source}")]
    ResolveFailed {
        host: String,
        #[source]
        source: std::io::Error,
    },

    #[error("DNS resolution returned no addresses for {0}")]
    NoAddresses(String),
}

/// Policy governing allowed outbound target IPs.
#[derive(Clone, Copy, Debug, Default)]
pub struct SsrfPolicy {
    pub allow_cgnat: bool,
    pub allow_private: bool,
}

impl SsrfPolicy {
    /// Checks whether a single IP address is permitted as an outbound dial destination.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_private {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => self.is_ipv4_allowed(v4),
            IpAddr::V6(v6) => {
                // Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) to prevent bypass!
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.is_ipv4_allowed(v4);
                }
                self.is_ipv6_allowed(v6)
            }
        }
    }

    fn is_ipv4_allowed(&self, ip: Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();

        // Unspecified (0.0.0.0/8), Loopback (127.0.0.0/8), Private (10/8, 172.16/12, 192.168/16),
        // Link-local (169.254/16), Multicast (224/4), Broadcast (255.255.255.255), Documentation
        if a == 0
            || ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation()
            || a >= 240
        {
            return false;
        }

        // CGNAT 100.64.0.0/10
        if !self.allow_cgnat && a == 100 && (64..=127).contains(&b) {
            return false;
        }

        // Benchmarking 198.18.0.0/15
        if a == 198 && (b == 18 || b == 19) {
            return false;
        }

        true
    }

    fn is_ipv6_allowed(&self, ip: Ipv6Addr) -> bool {
        let segs = ip.segments();
        // Loopback (::1), Unspecified (::), Multicast (ff00::/8)
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        // Unique Local Addresses fc00::/7
        if (segs[0] & 0xfe00) == 0xfc00 {
            return false;
        }
        // Link-local fe80::/10
        if (segs[0] & 0xffc0) == 0xfe80 {
            return false;
        }
        // Site-local (deprecated) fec0::/10
        if (segs[0] & 0xffc0) == 0xfec0 {
            return false;
        }
        // Documentation 2001:db8::/32
        if segs[0] == 0x2001 && segs[1] == 0x0db8 {
            return false;
        }
        true
    }

    /// Resolves `target` and returns a DNS-pinned literal `SocketAddr` after verifying
    /// that ALL resolved IPs satisfy the SSRF policy (prevents DNS rebinding).
    pub async fn resolve_and_pin(&self, target: &TargetAddr) -> Result<SocketAddr, SsrfError> {
        match target {
            TargetAddr::Ipv4(ip, port) => {
                let addr = IpAddr::V4(*ip);
                if !self.is_ip_allowed(addr) {
                    return Err(SsrfError::Blocked(addr));
                }
                Ok(SocketAddr::new(addr, *port))
            }
            TargetAddr::Ipv6(ip, port) => {
                let addr = IpAddr::V6(*ip);
                if !self.is_ip_allowed(addr) {
                    return Err(SsrfError::Blocked(addr));
                }
                Ok(SocketAddr::new(addr, *port))
            }
            TargetAddr::Domain(host, port) => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .map_err(|source| SsrfError::ResolveFailed {
                        host: host.clone(),
                        source,
                    })?
                    .collect();

                if addrs.is_empty() {
                    return Err(SsrfError::NoAddresses(host.clone()));
                }

                // Reject if ANY resolved IP is blocked (strict DNS rebinding protection).
                for sa in &addrs {
                    if !self.is_ip_allowed(sa.ip()) {
                        return Err(SsrfError::Blocked(sa.ip()));
                    }
                }

                // Prefer IPv4 when available for broader outbound compatibility, else first IPv6.
                let chosen = addrs
                    .iter()
                    .copied()
                    .find(|sa| sa.is_ipv4())
                    .unwrap_or(addrs[0]);
                Ok(chosen)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_link_local_cgnat_and_v4_mapped() {
        let policy = SsrfPolicy::default();

        // Allowed public IPs
        assert!(policy.is_ip_allowed("1.1.1.1".parse().unwrap()));
        assert!(policy.is_ip_allowed("8.8.8.8".parse().unwrap()));
        assert!(policy.is_ip_allowed("2606:4700:4700::1111".parse().unwrap()));

        // Blocked private/special IPs
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.10",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!policy.is_ip_allowed(ip), "expected {bad} to be blocked");
        }

        // CGNAT override
        let cgnat_policy = SsrfPolicy {
            allow_cgnat: true,
            allow_private: false,
        };
        assert!(cgnat_policy.is_ip_allowed("100.64.0.1".parse().unwrap()));
        assert!(!cgnat_policy.is_ip_allowed("127.0.0.1".parse().unwrap()));
    }
}
