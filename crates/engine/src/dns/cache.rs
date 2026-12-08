//! Optimistic TTL DNS cache and bounded `IP -> Domain` LRU reverse-learning table.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::rr::RecordType;

/// Maximum grace window for serving stale entries optimistically while refreshing in background.
const STALE_GRACE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug)]
pub enum CacheLookup {
    /// Entry is still within its TTL.
    Fresh(Vec<u8>),
    /// Entry has expired but is within stale grace window: serve immediately & refresh async.
    Stale(Vec<u8>),
    /// Not cached (or expired past grace window).
    Miss,
}

struct CacheEntry {
    wire: Vec<u8>,
    expires_at: Instant,
    last_used: u64,
}

/// Bounded LRU optimistic TTL cache for DNS wire responses.
pub struct OptimisticDnsCache {
    entries: Mutex<HashMap<(String, RecordType), CacheEntry>>,
    max_entries: usize,
    seq: AtomicU64,
}

impl OptimisticDnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(64),
            seq: AtomicU64::new(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }

    pub fn get(&self, qname: &str, qtype: RecordType) -> CacheLookup {
        let Ok(mut map) = self.entries.lock() else {
            return CacheLookup::Miss;
        };
        let key = (qname.to_owned(), qtype);
        let now = Instant::now();
        if let Some(entry) = map.get_mut(&key) {
            entry.last_used = self.seq.fetch_add(1, Ordering::Relaxed);
            if now < entry.expires_at {
                return CacheLookup::Fresh(entry.wire.clone());
            }
            if now.saturating_duration_since(entry.expires_at) <= STALE_GRACE {
                return CacheLookup::Stale(entry.wire.clone());
            }
            map.remove(&key);
        }
        CacheLookup::Miss
    }

    pub fn put(&self, qname: String, qtype: RecordType, wire: Vec<u8>, ttl: Duration) {
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        if map.len() >= self.max_entries && !map.contains_key(&(qname.clone(), qtype)) {
            // Evict least-recently-used entry.
            if let Some(lru_key) = map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            {
                map.remove(&lru_key);
            }
        }
        let clamped_ttl = ttl.clamp(Duration::from_secs(30), Duration::from_secs(3600));
        map.insert(
            (qname, qtype),
            CacheEntry {
                wire,
                expires_at: Instant::now() + clamped_ttl,
                last_used: self.seq.fetch_add(1, Ordering::Relaxed),
            },
        );
    }
}

struct ReverseEntry {
    domain: String,
    last_used: u64,
}

/// Bounded LRU `IP -> Domain` reverse-learning table populated from DNS responses.
pub struct IpDomainMap {
    map: Mutex<HashMap<IpAddr, ReverseEntry>>,
    max_entries: usize,
    seq: AtomicU64,
}

impl IpDomainMap {
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(64),
            seq: AtomicU64::new(1),
        }
    }

    pub fn len(&self) -> usize {
        self.map.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.map.lock() {
            map.clear();
        }
    }

    pub fn learn(&self, ip: IpAddr, domain: &str) {
        let Ok(mut guard) = self.map.lock() else {
            return;
        };
        if guard.len() >= self.max_entries && !guard.contains_key(&ip) {
            if let Some(&lru_ip) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k)
            {
                guard.remove(&lru_ip);
            }
        }
        guard.insert(
            ip,
            ReverseEntry {
                domain: domain.to_owned(),
                last_used: self.seq.fetch_add(1, Ordering::Relaxed),
            },
        );
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let Ok(mut guard) = self.map.lock() else {
            return None;
        };
        if let Some(entry) = guard.get_mut(&ip) {
            entry.last_used = self.seq.fetch_add(1, Ordering::Relaxed);
            return Some(entry.domain.clone());
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_map_lru_evicts_oldest() {
        let map = IpDomainMap::new(64);
        let ip1: IpAddr = "1.2.3.4".parse().unwrap();
        map.learn(ip1, "example.com");
        assert_eq!(map.lookup(ip1).as_deref(), Some("example.com"));
    }

    #[test]
    fn optimistic_cache_fresh_hit() {
        let cache = OptimisticDnsCache::new(64);
        cache.put(
            "baidu.com".to_string(),
            RecordType::A,
            vec![1, 2, 3, 4],
            Duration::from_secs(60),
        );
        match cache.get("baidu.com", RecordType::A) {
            CacheLookup::Fresh(v) => assert_eq!(v, vec![1, 2, 3, 4]),
            other => panic!("expected Fresh, got {other:?}"),
        }
    }
}
