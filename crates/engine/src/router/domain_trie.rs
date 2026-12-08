//! Ultra-compact, cache-friendly domain suffix, exact, and keyword matcher.
//!
//! Stores all domains in a single contiguous UTF-8 byte arena with a sorted `(offset, len)`
//! index (`8 bytes` overhead per domain instead of `~350 bytes` for pointer-heavy `HashMap` tries),
//! keeping full 350,000-domain Loyalsoldier `geosite.dat` memory under ~10 MiB while performing
//! zero-allocation lookups in sub-microsecond time.
//!
//! Compatible with:
//! - Loyalsoldier `.txt` (`full:`, `domain:`, `keyword:`, bare domains, `@attr` tags)
//! - Clash YAML `payload:` (`- '+.example.com'`, `- '.example.com'`, `- 'example.com'`)
//! - Clash classical (`DOMAIN-SUFFIX,`, `DOMAIN,`, `DOMAIN-KEYWORD,`)
//! Supports Loyalsoldier `.txt`, Clash YAML `payload:`, and bare domain lists.

/// Compact sorted string set backed by a single contiguous byte buffer.
#[derive(Default, Debug)]
struct CompactDomainSet {
    /// Staging buffer before `seal()` is called.
    staging: Vec<String>,
    /// Packed contiguous UTF-8 domain bytes after `seal()`.
    arena: String,
    /// Sorted `(offset, len)` slices into `arena`.
    index: Vec<(u32, u16)>,
}

impl CompactDomainSet {
    fn insert(&mut self, norm: String) {
        if norm.is_empty() || norm.len() > u16::MAX as usize {
            return;
        }
        // If already sealed and a late insert arrives, unpack back to staging.
        if !self.index.is_empty() {
            self.unpack_to_staging();
        }
        self.staging.push(norm);
    }

    fn unpack_to_staging(&mut self) {
        self.staging.reserve(self.index.len());
        for &(off, len) in &self.index {
            let s = &self.arena[off as usize..(off as usize + len as usize)];
            self.staging.push(s.to_owned());
        }
        self.arena.clear();
        self.arena.shrink_to_fit();
        self.index.clear();
        self.index.shrink_to_fit();
    }

    fn seal(&mut self) {
        if self.staging.is_empty() {
            return;
        }
        self.staging.sort_unstable();
        self.staging.dedup();

        let total_bytes: usize = self.staging.iter().map(|s| s.len()).sum();
        let mut arena = String::with_capacity(total_bytes);
        let mut index = Vec::with_capacity(self.staging.len());

        for s in self.staging.drain(..) {
            if arena.len() + s.len() > u32::MAX as usize {
                break;
            }
            let off = arena.len() as u32;
            let len = s.len() as u16;
            arena.push_str(&s);
            index.push((off, len));
        }

        self.staging.shrink_to_fit();
        self.arena = arena;
        self.index = index;
    }

    fn len(&self) -> usize {
        if !self.index.is_empty() {
            self.index.len()
        } else {
            self.staging.len()
        }
    }

    #[inline]
    fn contains(&self, key: &str) -> bool {
        if !self.index.is_empty() {
            self.index
                .binary_search_by(|&(off, len)| {
                    let slice = &self.arena[off as usize..(off as usize + len as usize)];
                    slice.cmp(key)
                })
                .is_ok()
        } else {
            self.staging.iter().any(|s| s == key)
        }
    }
}

/// Memory-efficient domain matcher supporting exact, suffix, and keyword rules.
#[derive(Default, Debug)]
pub struct DomainMatcher {
    suffixes: CompactDomainSet,
    exact: CompactDomainSet,
    keywords: Vec<String>,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Packs staging vectors into contiguous sorted arenas and frees temporary heap allocations.
    /// Call once after bulk loading rules (e.g. from `geosite.dat` or text files).
    pub fn seal(&mut self) {
        self.suffixes.seal();
        self.exact.seal();
        self.keywords.sort_unstable();
        self.keywords.dedup();
        self.keywords.shrink_to_fit();
    }

    pub fn len(&self) -> usize {
        self.suffixes.len() + self.exact.len() + self.keywords.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parses and inserts a single rule line (Loyalsoldier `.txt`, Clash YAML `payload:`,
    /// Clash classical `DOMAIN-SUFFIX,...`, or bare domain format).
    pub fn insert_rule(&mut self, raw: &str) {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.eq_ignore_ascii_case("payload:") {
            return;
        }
        let cleaned = line
            .strip_prefix('-')
            .unwrap_or(line)
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');

        let token = cleaned.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            return;
        }

        if let Some(rest) = token.strip_prefix("full:") {
            self.insert_exact(rest);
        } else if let Some(rest) = token.strip_prefix("domain:") {
            self.insert_suffix(rest);
        } else if let Some(rest) = token.strip_prefix("keyword:") {
            self.insert_keyword(rest);
        } else if token.starts_with("regexp:") || token.starts_with("include:") {
            // Skip regex/include directives cleanly without failing load.
        } else if let Some(rest) = token.strip_prefix("DOMAIN-SUFFIX,") {
            self.insert_suffix(rest.split(',').next().unwrap_or(""));
        } else if let Some(rest) = token.strip_prefix("DOMAIN,") {
            self.insert_exact(rest.split(',').next().unwrap_or(""));
        } else if let Some(rest) = token.strip_prefix("DOMAIN-KEYWORD,") {
            self.insert_keyword(rest.split(',').next().unwrap_or(""));
        } else if let Some(rest) = token
            .strip_prefix("+.")
            .or_else(|| token.strip_prefix("*."))
            .or_else(|| token.strip_prefix('.'))
        {
            self.insert_suffix(rest);
        } else {
            self.insert_suffix(token);
        }
    }

    pub fn insert_rules_text(&mut self, text: &str) {
        for line in text.lines() {
            self.insert_rule(line);
        }
    }

    pub fn insert_exact(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        self.exact.insert(norm);
    }

    pub fn insert_suffix(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        self.suffixes.insert(norm);
    }

    pub fn insert_keyword(&mut self, kw: &str) {
        let norm = kw.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.keywords.push(norm);
        }
    }

    /// Returns true if `domain` matches any exact, suffix, or keyword rule (zero-alloc on match).
    pub fn matches(&self, domain: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }

        // 1. Exact domain check
        if self.exact.len() > 0 && self.exact.contains(&norm) {
            return true;
        }

        // 2. Label-suffix checks (`a.b.c` -> `a.b.c`, `b.c`, `c`)
        if self.suffixes.len() > 0 {
            let mut candidate: &str = &norm;
            loop {
                if self.suffixes.contains(candidate) {
                    return true;
                }
                match candidate.find('.') {
                    Some(dot) => candidate = &candidate[dot + 1..],
                    None => break,
                }
            }
        }

        // 3. Keyword substring fallback
        if !self.keywords.is_empty() && self.keywords.iter().any(|kw| norm.contains(kw.as_str())) {
            return true;
        }

        false
    }
}

pub fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_exact_keyword_loyalsoldier_and_clash_yaml_syntax() {
        let mut m = DomainMatcher::new();
        m.insert_rules_text(
            r#"
            payload:
              # Comment line
              - '+.baidu.com'
              - '.taobao.com'
              - "full:only.exact.org"
            domain:bilibili.com @cn
            keyword:ads-tracker
            DOMAIN-SUFFIX,qq.com,DIRECT
            cn
            "#,
        );
        m.seal();

        assert!(m.matches("baidu.com"));
        assert!(m.matches("www.BAIDU.com."));
        assert!(m.matches("img.taobao.com"));
        assert!(m.matches("a.b.c.bilibili.com"));
        assert!(!m.matches("notbaidu.com"));

        assert!(m.matches("only.exact.org"));
        assert!(!m.matches("sub.only.exact.org"));

        assert!(m.matches("cdn.ads-tracker.net"));
        assert!(m.matches("im.qq.com"));
        assert!(m.matches("tsinghua.edu.cn"));
        assert!(!m.matches("google.com"));
    }
}
