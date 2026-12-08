//! Fast bitwise Radix Tree (Trie) for IPv4 & IPv6 CIDR prefix matching.
//!
//! Lookup complexity: at most 32 iterations (IPv4) or 128 iterations (IPv6) with zero heap
//! allocations per lookup. Automatically unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Default, Debug)]
struct BitNode {
    children: [Option<usize>; 2],
    is_terminal: bool,
}

#[derive(Debug)]
struct BitTrie {
    nodes: Vec<BitNode>,
}

impl Default for BitTrie {
    fn default() -> Self {
        Self {
            nodes: vec![BitNode::default()],
        }
    }
}

impl BitTrie {
    fn insert_u32(&mut self, bits: u32, prefix_len: u8) {
        let len = prefix_len.min(32);
        let mut idx = 0usize;
        for i in 0..len {
            if self.nodes[idx].is_terminal {
                // Already covered by a broader prefix.
                return;
            }
            let bit = ((bits >> (31 - i)) & 1) as usize;
            idx = match self.nodes[idx].children[bit] {
                Some(next) => next,
                None => {
                    let next = self.nodes.len();
                    self.nodes.push(BitNode::default());
                    self.nodes[idx].children[bit] = Some(next);
                    next
                }
            };
        }
        self.nodes[idx].is_terminal = true;
    }

    fn contains_u32(&self, bits: u32) -> bool {
        let mut idx = 0usize;
        if self.nodes[idx].is_terminal {
            return true;
        }
        for i in 0..32 {
            let bit = ((bits >> (31 - i)) & 1) as usize;
            match self.nodes[idx].children[bit] {
                Some(next) => {
                    idx = next;
                    if self.nodes[idx].is_terminal {
                        return true;
                    }
                }
                None => return false,
            }
        }
        false
    }

    fn insert_u128(&mut self, bits: u128, prefix_len: u8) {
        let len = prefix_len.min(128);
        let mut idx = 0usize;
        for i in 0..len {
            if self.nodes[idx].is_terminal {
                return;
            }
            let bit = ((bits >> (127 - i)) & 1) as usize;
            idx = match self.nodes[idx].children[bit] {
                Some(next) => next,
                None => {
                    let next = self.nodes.len();
                    self.nodes.push(BitNode::default());
                    self.nodes[idx].children[bit] = Some(next);
                    next
                }
            };
        }
        self.nodes[idx].is_terminal = true;
    }

    fn contains_u128(&self, bits: u128) -> bool {
        let mut idx = 0usize;
        if self.nodes[idx].is_terminal {
            return true;
        }
        for i in 0..128 {
            let bit = ((bits >> (127 - i)) & 1) as usize;
            match self.nodes[idx].children[bit] {
                Some(next) => {
                    idx = next;
                    if self.nodes[idx].is_terminal {
                        return true;
                    }
                }
                None => return false,
            }
        }
        false
    }
}

/// Dual-stack IPv4/IPv6 CIDR prefix matcher backed by compact arena-allocated bitwise tries.
#[derive(Default, Debug)]
pub struct IpRadixSet {
    v4: BitTrie,
    v6: BitTrie,
    count: usize,
}

impl IpRadixSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn insert_v4(&mut self, ip: Ipv4Addr, prefix_len: u8) {
        self.v4.insert_u32(u32::from(ip), prefix_len);
        self.count += 1;
    }

    pub fn insert_v6(&mut self, ip: Ipv6Addr, prefix_len: u8) {
        self.v6.insert_u128(u128::from(ip), prefix_len);
        self.count += 1;
    }

    /// Parses and inserts a CIDR string (supports raw CIDR, Clash YAML `- '1.2.3.0/24'`,
    /// Clash `IP-CIDR,1.2.3.0/24,no-resolve`, or a bare IP treated as `/32` or `/128`).
    pub fn insert_cidr(&mut self, raw: &str) -> bool {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.eq_ignore_ascii_case("payload:") {
            return false;
        }
        let cleaned = line
            .strip_prefix('-')
            .unwrap_or(line)
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');
        let token = cleaned
            .strip_prefix("IP-CIDR,")
            .or_else(|| cleaned.strip_prefix("IP-CIDR6,"))
            .unwrap_or(cleaned)
            .split(',')
            .next()
            .unwrap_or("")
            .trim();

        if let Some((ip_str, len_str)) = token.split_once('/') {
            let Ok(prefix_len) = len_str.trim().parse::<u8>() else {
                return false;
            };
            match ip_str.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) if prefix_len <= 32 => {
                    self.insert_v4(v4, prefix_len);
                    true
                }
                Ok(IpAddr::V6(v6)) if prefix_len <= 128 => {
                    self.insert_v6(v6, prefix_len);
                    true
                }
                _ => false,
            }
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => self.insert_v4(v4, 32),
                IpAddr::V6(v6) => self.insert_v6(v6, 128),
            }
            true
        } else {
            false
        }
    }

    pub fn insert_cidrs_text(&mut self, text: &str) {
        for line in text.lines() {
            self.insert_cidr(line);
        }
    }

    /// Checks whether `ip` matches any stored CIDR prefix.
    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.count == 0 {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.v4.contains_u32(u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.v4.contains_u32(u32::from(v4));
                }
                self.v6.contains_u128(u128::from(v6))
            }
        }
    }
}

/// Returns true if `ip` is loopback, private RFC1918/ULA, link-local, CGNAT, multicast, or unspecified.
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (a == 100 && (64..=127).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_ipv6_and_mapped_lookup() {
        let mut set = IpRadixSet::new();
        set.insert_cidrs_text(
            r#"
            # CN sample ranges
            223.5.5.0/24
            114.114.0.0/16
            2400:3200::/32
            IP-CIDR,1.12.12.12/32,DIRECT
            "#,
        );

        assert!(set.contains("223.5.5.5".parse().unwrap()));
        assert!(set.contains("::ffff:223.5.5.5".parse().unwrap()));
        assert!(set.contains("114.114.114.114".parse().unwrap()));
        assert!(set.contains("1.12.12.12".parse().unwrap()));
        assert!(set.contains("2400:3200::1".parse().unwrap()));

        assert!(!set.contains("1.1.1.1".parse().unwrap()));
        assert!(!set.contains("8.8.8.8".parse().unwrap()));
        assert!(!set.contains("2606:4700:4700::1111".parse().unwrap()));
    }
}
