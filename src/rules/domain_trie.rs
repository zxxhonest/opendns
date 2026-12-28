use std::collections::{HashMap, HashSet};

/// Normalize a DNS domain name to lowercase with trailing dot stripped.
pub fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Fast O(labels) domain suffix set backed by a HashMap-style HashSet.
#[derive(Debug, Default, Clone)]
pub struct DomainSuffixSet {
    entries: HashSet<String>,
}

impl DomainSuffixSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        if !norm.is_empty() {
            self.entries.insert(norm);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the longest matching suffix for `domain`, if any.
    pub fn find_match<'a>(&self, domain: &'a str) -> Option<&'a str> {
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        // Check exact normalized domain first, then walk right-to-left over label boundaries
        let lower = trimmed.to_ascii_lowercase();
        let mut start = 0usize;
        loop {
            let candidate = &lower[start..];
            if self.entries.contains(candidate) {
                return Some(&trimmed[start..]);
            }
            let dot = lower[start..].find('.')?;
            start += dot + 1;
        }
    }

    pub fn contains_match(&self, domain: &str) -> bool {
        self.find_match(domain).is_some()
    }
}

/// Fast O(labels) domain suffix map returning the value for the longest matching suffix.
#[derive(Debug, Clone)]
pub struct DomainSuffixMap<V> {
    entries: HashMap<String, V>,
}

impl<V> Default for DomainSuffixMap<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<V> DomainSuffixMap<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str, value: V) {
        let norm = normalize_domain(domain);
        if !norm.is_empty() {
            self.entries.insert(norm, value);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Walks labels from full domain up to TLD, returning `(matched_suffix, &V)` for the longest match.
    pub fn find_longest(&self, domain: &str) -> Option<(String, &V)> {
        let lower = normalize_domain(domain);
        if lower.is_empty() {
            return None;
        }
        let mut start = 0usize;
        loop {
            let candidate = &lower[start..];
            if let Some(val) = self.entries.get(candidate) {
                return Some((candidate.to_string(), val));
            }
            let dot = lower[start..].find('.')?;
            start += dot + 1;
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.entries.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suffix_map_longest_match() {
        let mut m = DomainSuffixMap::new();
        m.insert("example.com", "base");
        m.insert("sub.example.com", "sub");

        assert_eq!(
            m.find_longest("a.b.sub.example.com."),
            Some(("sub.example.com".to_string(), &"sub"))
        );
        assert_eq!(
            m.find_longest("OTHER.EXAMPLE.COM"),
            Some(("example.com".to_string(), &"base"))
        );
        assert_eq!(m.find_longest("notexample.com"), None);
    }
}
