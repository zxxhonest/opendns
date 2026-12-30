use super::domain_trie::normalize_domain;
use crate::config::HostRecord;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct HostEntry {
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub ttl: u32,
    pub source: String,
}

#[derive(Debug, Default)]
pub struct HostsTable {
    forward: HashMap<String, HostEntry>,
    reverse: HashMap<IpAddr, (String, u32)>,
    loaded_files: Vec<String>,
}

impl HostsTable {
    pub fn load(
        no_hosts: bool,
        addn_hosts: &[PathBuf],
        host_records: &[HostRecord],
        local_ttl: u32,
    ) -> Self {
        let mut table = Self::default();

        if !no_hosts {
            let sys_hosts = default_system_hosts_path();
            if sys_hosts.exists() {
                if let Err(e) = table.load_file(&sys_hosts, local_ttl) {
                    tracing::warn!("Failed to read system hosts file {}: {e}", sys_hosts.display());
                }
            }
        }

        for path in addn_hosts {
            if let Err(e) = table.load_file(path, local_ttl) {
                tracing::warn!("Failed to read addn-hosts file {}: {e}", path.display());
            }
        }

        for rec in host_records {
            let ttl = rec.ttl.unwrap_or(local_ttl);
            for name in &rec.names {
                table.insert_entry(name, &rec.ipv4, &rec.ipv6, ttl, "host-record");
            }
        }

        table
    }

    pub fn load_file(&mut self, path: &Path, default_ttl: u32) -> anyhow::Result<()> {
        let content = fs::read_to_string(path)?;
        let source = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hosts")
            .to_string();

        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let Some(ip_str) = tokens.next() else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            for host in tokens {
                let norm = normalize_domain(host);
                if norm.is_empty() {
                    continue;
                }
                match ip {
                    IpAddr::V4(v4) => {
                        self.insert_entry(&norm, &[v4], &[], default_ttl, &source);
                    }
                    IpAddr::V6(v6) => {
                        self.insert_entry(&norm, &[], &[v6], default_ttl, &source);
                    }
                }
            }
        }
        self.loaded_files.push(path.display().to_string());
        Ok(())
    }

    fn insert_entry(
        &mut self,
        name: &str,
        ipv4: &[Ipv4Addr],
        ipv6: &[Ipv6Addr],
        ttl: u32,
        source: &str,
    ) {
        let norm = normalize_domain(name);
        if norm.is_empty() {
            return;
        }
        let entry = self.forward.entry(norm.clone()).or_insert_with(|| HostEntry {
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            ttl,
            source: source.to_string(),
        });
        for ip4 in ipv4 {
            if !entry.ipv4.contains(ip4) {
                entry.ipv4.push(*ip4);
            }
            self.reverse
                .entry(IpAddr::V4(*ip4))
                .or_insert_with(|| (norm.clone(), ttl));
        }
        for ip6 in ipv6 {
            if !entry.ipv6.contains(ip6) {
                entry.ipv6.push(*ip6);
            }
            self.reverse
                .entry(IpAddr::V6(*ip6))
                .or_insert_with(|| (norm.clone(), ttl));
        }
        entry.ttl = ttl;
        entry.source = source.to_string();
    }

    pub fn lookup(&self, domain: &str) -> Option<&HostEntry> {
        let norm = normalize_domain(domain);
        self.forward.get(&norm)
    }

    pub fn lookup_ptr(&self, ptr_domain: &str) -> Option<&(String, u32)> {
        let ip = parse_ptr_ip(ptr_domain)?;
        self.reverse.get(&ip)
    }

    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    pub fn loaded_files(&self) -> &[String] {
        &self.loaded_files
    }
}

/// Parse `1.1.168.192.in-addr.arpa` or nibble `.ip6.arpa` into an `IpAddr`.
pub fn parse_ptr_ip(ptr_domain: &str) -> Option<IpAddr> {
    let norm = normalize_domain(ptr_domain);
    if let Some(prefix) = norm.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() == 4 {
            let a = parts[3].parse::<u8>().ok()?;
            let b = parts[2].parse::<u8>().ok()?;
            let c = parts[1].parse::<u8>().ok()?;
            let d = parts[0].parse::<u8>().ok()?;
            return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
    } else if let Some(prefix) = norm.strip_suffix(".ip6.arpa") {
        let nibbles: Vec<&str> = prefix.split('.').rev().collect();
        if nibbles.len() == 32 && nibbles.iter().all(|n| n.len() == 1) {
            let mut segments = [0u16; 8];
            for i in 0..8 {
                let hex = format!(
                    "{}{}{}{}",
                    nibbles[i * 4],
                    nibbles[i * 4 + 1],
                    nibbles[i * 4 + 2],
                    nibbles[i * 4 + 3]
                );
                segments[i] = u16::from_str_radix(&hex, 16).ok()?;
            }
            return Some(IpAddr::V6(Ipv6Addr::from(segments)));
        }
    }
    None
}

/// Returns true if the IP falls in RFC1918 / RFC6598 CGNAT / loopback / link-local / unspecified / ULA space (for `bogus-priv`).
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Returns true if `domain` sits inside any RFC 6303 private reverse zone (`*.in-addr.arpa` / `*.ip6.arpa`),
/// including DNS-SD subdomains such as `lb._dns-sd._udp.0.2.168.192.in-addr.arpa`.
pub fn is_private_reverse_domain(domain: &str) -> bool {
    let norm = normalize_domain(domain);
    if let Some(prefix) = norm.strip_suffix(".in-addr.arpa") {
        let rev: Vec<&str> = prefix.split('.').rev().collect();
        match rev.first().copied() {
            Some("10" | "127" | "0") => true,
            Some("192") => rev.get(1).copied() == Some("168"),
            Some("172") => rev
                .get(1)
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|b| (16..=31).contains(&b)),
            Some("169") => rev.get(1).copied() == Some("254"),
            Some("100") => rev
                .get(1)
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|b| (64..=127).contains(&b)),
            _ => false,
        }
    } else if let Some(prefix) = norm.strip_suffix(".ip6.arpa") {
        let rev: Vec<&str> = prefix.split('.').rev().collect();
        if rev.first().copied() == Some("f") && matches!(rev.get(1).copied(), Some("c" | "d")) {
            return true;
        }
        if rev.first().copied() == Some("f")
            && rev.get(1).copied() == Some("e")
            && matches!(rev.get(2).copied(), Some("8" | "9" | "a" | "b"))
        {
            return true;
        }
        rev.len() >= 32
            && rev[0..31].iter().all(|&n| n == "0")
            && matches!(rev[31], "0" | "1")
    } else {
        false
    }
}

fn default_system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ptr_parsing() {
        assert_eq!(
            parse_ptr_ip("10.1.168.192.in-addr.arpa."),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))
        );
        assert!(is_private_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_private_ip(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_private_ip(&IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_private_ip(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

        assert!(is_private_reverse_domain("lb._dns-sd._udp.0.2.168.192.in-addr.arpa"));
        assert!(is_private_reverse_domain("10.1.168.192.in-addr.arpa"));
        assert!(is_private_reverse_domain("1.0.10.in-addr.arpa"));
        assert!(is_private_reverse_domain("1.0.16.172.in-addr.arpa"));
        assert!(is_private_reverse_domain("1.0.64.100.in-addr.arpa"));
        assert!(is_private_reverse_domain("1.0.254.169.in-addr.arpa"));
        assert!(!is_private_reverse_domain("8.8.8.8.in-addr.arpa"));
        assert!(!is_private_reverse_domain("1.0.32.172.in-addr.arpa"));
        assert!(!is_private_reverse_domain("1.0.128.100.in-addr.arpa"));
        assert!(is_private_reverse_domain("lb._dns-sd._udp.1.0.0.0.d.f.ip6.arpa"));
        assert!(is_private_reverse_domain("1.0.0.0.8.e.f.ip6.arpa"));
        assert!(!is_private_reverse_domain(
            "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.0.0.2.ip6.arpa"
        ));
    }
}
