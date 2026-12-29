use crate::cache::entry::unix_now_secs;
use crate::config::{DhcpConfig, DhcpV4Range, DhcpV6Range};
use crate::dhcp::ra::derive_eui64_ipv6;
use crate::rules::domain_trie::normalize_domain;
use crate::rules::hosts::parse_ptr_ip;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

const DECLINE_QUARANTINE_SECS: u64 = 600;
const SNAPSHOT_VERSION: u32 = 1;

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV4Lease {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub client_id: Option<Vec<u8>>,
    pub hostname: Option<String>,
    /// Unix epoch seconds; `u64::MAX` means infinite
    pub expires_at: u64,
    pub is_static: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpV6Lease {
    pub ip: Ipv6Addr,
    pub duid: Vec<u8>,
    pub iaid: u32,
    pub mac: Option<[u8; 6]>,
    pub hostname: Option<String>,
    /// Unix epoch seconds; `u64::MAX` means infinite
    pub expires_at: u64,
    pub is_static: bool,
}

#[derive(Default)]
struct LeaseDb {
    v4_by_ip: HashMap<Ipv4Addr, DhcpV4Lease>,
    v4_ip_by_mac: HashMap<[u8; 6], Ipv4Addr>,
    declined_v4: HashMap<Ipv4Addr, u64>,
    v6_by_ip: HashMap<Ipv6Addr, DhcpV6Lease>,
    v6_ip_by_client: HashMap<(Vec<u8>, u32), Ipv6Addr>,
}

#[derive(Serialize, Deserialize)]
struct LeaseSnapshot {
    version: u32,
    saved_at: u64,
    v4_leases: Vec<DhcpV4Lease>,
    v6_leases: Vec<DhcpV6Lease>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpStatsView {
    pub v4_discovers: u64,
    pub v4_offers: u64,
    pub v4_acks: u64,
    pub v4_naks: u64,
    pub v4_releases: u64,
    pub v6_solicits: u64,
    pub v6_replies: u64,
    pub v6_info_replies: u64,
    pub ra_sent: u64,
    pub rs_received: u64,
}

pub struct LeaseStore {
    db: RwLock<LeaseDb>,
    pub v4_discovers: AtomicU64,
    pub v4_offers: AtomicU64,
    pub v4_acks: AtomicU64,
    pub v4_naks: AtomicU64,
    pub v4_releases: AtomicU64,
    pub v6_solicits: AtomicU64,
    pub v6_replies: AtomicU64,
    pub v6_info_replies: AtomicU64,
    pub ra_sent: AtomicU64,
    pub rs_received: AtomicU64,
    v4_status: RwLock<String>,
    v6_status: RwLock<String>,
    ra_status: RwLock<String>,
}

impl Default for LeaseStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseStore {
    pub fn new() -> Self {
        Self {
            db: RwLock::new(LeaseDb::default()),
            v4_discovers: AtomicU64::new(0),
            v4_offers: AtomicU64::new(0),
            v4_acks: AtomicU64::new(0),
            v4_naks: AtomicU64::new(0),
            v4_releases: AtomicU64::new(0),
            v6_solicits: AtomicU64::new(0),
            v6_replies: AtomicU64::new(0),
            v6_info_replies: AtomicU64::new(0),
            ra_sent: AtomicU64::new(0),
            rs_received: AtomicU64::new(0),
            v4_status: RwLock::new("disabled".to_string()),
            v6_status: RwLock::new("disabled".to_string()),
            ra_status: RwLock::new("disabled".to_string()),
        }
    }

    pub fn set_v4_status(&self, status: impl Into<String>) {
        if let Ok(mut s) = self.v4_status.write() {
            *s = status.into();
        }
    }

    pub fn set_v6_status(&self, status: impl Into<String>) {
        if let Ok(mut s) = self.v6_status.write() {
            *s = status.into();
        }
    }

    pub fn set_ra_status(&self, status: impl Into<String>) {
        if let Ok(mut s) = self.ra_status.write() {
            *s = status.into();
        }
    }

    pub fn get_statuses(&self) -> (String, String, String) {
        let v4 = self
            .v4_status
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "unknown".to_string());
        let v6 = self
            .v6_status
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "unknown".to_string());
        let ra = self
            .ra_status
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "unknown".to_string());
        (v4, v6, ra)
    }

    pub fn stats_view(&self) -> DhcpStatsView {
        DhcpStatsView {
            v4_discovers: self.v4_discovers.load(Ordering::Relaxed),
            v4_offers: self.v4_offers.load(Ordering::Relaxed),
            v4_acks: self.v4_acks.load(Ordering::Relaxed),
            v4_naks: self.v4_naks.load(Ordering::Relaxed),
            v4_releases: self.v4_releases.load(Ordering::Relaxed),
            v6_solicits: self.v6_solicits.load(Ordering::Relaxed),
            v6_replies: self.v6_replies.load(Ordering::Relaxed),
            v6_info_replies: self.v6_info_replies.load(Ordering::Relaxed),
            ra_sent: self.ra_sent.load(Ordering::Relaxed),
            rs_received: self.rs_received.load(Ordering::Relaxed),
        }
    }

    // ------------------------------------------------------------------
    // IPv4 Allocation
    // ------------------------------------------------------------------

    pub fn find_v4_static<'a>(
        cfg: &'a DhcpConfig,
        mac: &[u8; 6],
        hostname: Option<&str>,
    ) -> Option<&'a crate::config::DhcpStaticHost> {
        cfg.static_hosts.iter().find(|h| {
            if h.mac.as_ref() == Some(mac) {
                return true;
            }
            if let (Some(hh), Some(ch)) = (h.hostname.as_deref(), hostname) {
                return hh.eq_ignore_ascii_case(ch);
            }
            false
        })
    }

    pub fn find_v4_range_for_ip(cfg: &DhcpConfig, ip: Ipv4Addr) -> Option<&DhcpV4Range> {
        let val = u32::from(ip);
        cfg.v4_ranges
            .iter()
            .find(|r| val >= u32::from(r.start) && val <= u32::from(r.end))
    }

    /// Selects an IPv4 address + lease seconds + static flag for a DHCPDISCOVER/REQUEST.
    pub fn offer_or_allocate_v4(
        &self,
        mac: &[u8; 6],
        hostname: Option<&str>,
        requested_ip: Option<Ipv4Addr>,
        cfg: &DhcpConfig,
    ) -> Option<(Ipv4Addr, u32, bool)> {
        let now = unix_now_secs();
        let static_entry = Self::find_v4_static(cfg, mac, hostname);

        if let Some(st) = static_entry {
            if let Some(ip) = st.ipv4 {
                let lease = st
                    .lease_secs
                    .unwrap_or_else(|| cfg.v4_ranges.first().map(|r| r.lease_secs).unwrap_or(43_200));
                return Some((ip, lease, true));
            }
        }

        let db = self.db.read().ok()?;

        // Existing active lease for MAC
        if let Some(&existing_ip) = db.v4_ip_by_mac.get(mac) {
            if let Some(lease) = db.v4_by_ip.get(&existing_ip) {
                if lease.expires_at > now {
                    if let Some(r) = Self::find_v4_range_for_ip(cfg, existing_ip) {
                        return Some((existing_ip, r.lease_secs, false));
                    }
                }
            }
        }

        // Requested IP if free & inside a configured range
        if let Some(req) = requested_ip {
            if let Some(r) = Self::find_v4_range_for_ip(cfg, req) {
                if is_v4_available(&db, req, mac, cfg, now) {
                    return Some((req, r.lease_secs, false));
                }
            }
        }

        // First free IP in any configured range
        for r in &cfg.v4_ranges {
            let start = u32::from(r.start);
            let end = u32::from(r.end);
            for raw in start..=end {
                let candidate = Ipv4Addr::from(raw);
                if is_v4_available(&db, candidate, mac, cfg, now) {
                    return Some((candidate, r.lease_secs, false));
                }
            }
        }

        None
    }

    pub fn commit_v4(
        &self,
        ip: Ipv4Addr,
        mac: [u8; 6],
        client_id: Option<Vec<u8>>,
        hostname: Option<String>,
        lease_secs: u32,
        is_static: bool,
    ) {
        let now = unix_now_secs();
        let expires_at = if lease_secs == u32::MAX {
            u64::MAX
        } else {
            now.saturating_add(lease_secs as u64)
        };
        let norm_host = hostname
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        if let Ok(mut db) = self.db.write() {
            if let Some(old_ip) = db.v4_ip_by_mac.insert(mac, ip) {
                if old_ip != ip {
                    db.v4_by_ip.remove(&old_ip);
                }
            }
            if let Some(old_lease) = db.v4_by_ip.insert(
                ip,
                DhcpV4Lease {
                    ip,
                    mac,
                    client_id,
                    hostname: norm_host,
                    expires_at,
                    is_static,
                },
            ) {
                if old_lease.mac != mac {
                    db.v4_ip_by_mac.remove(&old_lease.mac);
                }
            }
            db.declined_v4.remove(&ip);
        }
    }

    pub fn release_v4(&self, mac: &[u8; 6], ip: Ipv4Addr) -> bool {
        let Ok(mut db) = self.db.write() else {
            return false;
        };
        let removed = if let Some(lease) = db.v4_by_ip.get(&ip) {
            if &lease.mac == mac {
                db.v4_by_ip.remove(&ip);
                db.v4_ip_by_mac.remove(mac);
                true
            } else {
                false
            }
        } else {
            false
        };
        removed
    }

    pub fn decline_v4(&self, ip: Ipv4Addr) {
        let now = unix_now_secs();
        if let Ok(mut db) = self.db.write() {
            if let Some(old) = db.v4_by_ip.remove(&ip) {
                db.v4_ip_by_mac.remove(&old.mac);
            }
            db.declined_v4
                .insert(ip, now.saturating_add(DECLINE_QUARANTINE_SECS));
        }
    }

    // ------------------------------------------------------------------
    // IPv6 Allocation
    // ------------------------------------------------------------------

    pub fn find_v6_static<'a>(
        cfg: &'a DhcpConfig,
        duid: &[u8],
        mac: Option<&[u8; 6]>,
    ) -> Option<&'a crate::config::DhcpStaticHost> {
        cfg.static_hosts.iter().find(|h| {
            if let Some(ref hd) = h.duid {
                if hd.as_slice() == duid {
                    return true;
                }
            }
            if let (Some(hm), Some(cm)) = (h.mac.as_ref(), mac) {
                if hm == cm {
                    return true;
                }
            }
            false
        })
    }

    pub fn find_stateful_v6_range(cfg: &DhcpConfig, ip: Ipv6Addr) -> Option<DhcpV6Range> {
        let val = u128::from(ip);
        super::iface::resolve_v6_ranges(cfg)
            .into_iter()
            .filter(|res| !res.deprecated && res.range.mode.is_stateful())
            .find_map(|res| {
                if let Some(end) = res.range.end {
                    if val >= u128::from(res.range.start) && val <= u128::from(end) {
                        return Some(res.range);
                    }
                }
                None
            })
    }

    pub fn allocate_v6(
        &self,
        duid: &[u8],
        iaid: u32,
        mac: Option<&[u8; 6]>,
        requested_ip: Option<Ipv6Addr>,
        cfg: &DhcpConfig,
    ) -> Option<(Ipv6Addr, u32, bool)> {
        let now = unix_now_secs();
        if let Some(st) = Self::find_v6_static(cfg, duid, mac) {
            if let Some(ip) = st.ipv6 {
                let lease = st
                    .lease_secs
                    .unwrap_or_else(|| cfg.v6_ranges.first().map(|r| r.lease_secs).unwrap_or(43_200));
                return Some((ip, lease, true));
            }
        }

        let db = self.db.read().ok()?;
        let client_key = (duid.to_vec(), iaid);

        if let Some(&existing_ip) = db.v6_ip_by_client.get(&client_key) {
            if let Some(lease) = db.v6_by_ip.get(&existing_ip) {
                if lease.expires_at > now {
                    if let Some(r) = Self::find_stateful_v6_range(cfg, existing_ip) {
                        return Some((existing_ip, r.lease_secs, false));
                    }
                }
            }
        }

        if let Some(req) = requested_ip {
            if let Some(r) = Self::find_stateful_v6_range(cfg, req) {
                if is_v6_available(&db, req, duid, iaid, cfg, now) {
                    return Some((req, r.lease_secs, false));
                }
            }
        }

        for res in super::iface::resolve_v6_ranges(cfg) {
            let r = res.range;
            if res.deprecated || !r.mode.is_stateful() {
                continue;
            }
            let Some(end) = r.end else { continue };
            let start_u = u128::from(r.start);
            let end_u = u128::from(end);
            // Cap scan per range to avoid runaway iteration on huge subnets
            let limit = end_u.min(start_u.saturating_add(4096));
            for raw in start_u..=limit {
                let candidate = Ipv6Addr::from(raw);
                if is_v6_available(&db, candidate, duid, iaid, cfg, now) {
                    return Some((candidate, r.lease_secs, false));
                }
            }
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_v6(
        &self,
        ip: Ipv6Addr,
        duid: Vec<u8>,
        iaid: u32,
        mac: Option<[u8; 6]>,
        hostname: Option<String>,
        lease_secs: u32,
        is_static: bool,
    ) {
        let now = unix_now_secs();
        let expires_at = if lease_secs == u32::MAX {
            u64::MAX
        } else {
            now.saturating_add(lease_secs as u64)
        };
        let norm_host = hostname
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        if let Ok(mut db) = self.db.write() {
            let ck = (duid.clone(), iaid);
            if let Some(old_ip) = db.v6_ip_by_client.insert(ck.clone(), ip) {
                if old_ip != ip {
                    db.v6_by_ip.remove(&old_ip);
                }
            }
            if let Some(old_lease) = db.v6_by_ip.insert(
                ip,
                DhcpV6Lease {
                    ip,
                    duid,
                    iaid,
                    mac,
                    hostname: norm_host,
                    expires_at,
                    is_static,
                },
            ) {
                let old_ck = (old_lease.duid, old_lease.iaid);
                if old_ck != ck {
                    db.v6_ip_by_client.remove(&old_ck);
                }
            }
        }
    }

    pub fn release_v6(&self, duid: &[u8], iaid: u32, ip: Ipv6Addr) -> bool {
        let Ok(mut db) = self.db.write() else {
            return false;
        };
        if let Some(lease) = db.v6_by_ip.get(&ip) {
            if lease.duid.as_slice() == duid && lease.iaid == iaid {
                db.v6_by_ip.remove(&ip);
                db.v6_ip_by_client.remove(&(duid.to_vec(), iaid));
                return true;
            }
        }
        false
    }

    pub fn revoke_ip(&self, ip: IpAddr) -> bool {
        let Ok(mut db) = self.db.write() else {
            return false;
        };
        match ip {
            IpAddr::V4(v4) => {
                if let Some(lease) = db.v4_by_ip.remove(&v4) {
                    db.v4_ip_by_mac.remove(&lease.mac);
                    true
                } else {
                    false
                }
            }
            IpAddr::V6(v6) => {
                if let Some(lease) = db.v6_by_ip.remove(&v6) {
                    db.v6_ip_by_client.remove(&(lease.duid, lease.iaid));
                    true
                } else {
                    false
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Snapshots & Views
    // ------------------------------------------------------------------

    pub fn active_v4_leases(&self) -> Vec<DhcpV4Lease> {
        let now = unix_now_secs();
        let Ok(db) = self.db.read() else {
            return Vec::new();
        };
        let mut list: Vec<DhcpV4Lease> = db
            .v4_by_ip
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect();
        list.sort_by_key(|l| u32::from(l.ip));
        list
    }

    pub fn active_v6_leases(&self) -> Vec<DhcpV6Lease> {
        let now = unix_now_secs();
        let Ok(db) = self.db.read() else {
            return Vec::new();
        };
        let mut list: Vec<DhcpV6Lease> = db
            .v6_by_ip
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect();
        list.sort_by_key(|l| u128::from(l.ip));
        list
    }

    pub fn count_v4_in_range(&self, r: &DhcpV4Range) -> usize {
        let now = unix_now_secs();
        let start = u32::from(r.start);
        let end = u32::from(r.end);
        self.db
            .read()
            .map(|db| {
                db.v4_by_ip
                    .values()
                    .filter(|l| {
                        l.expires_at > now && u32::from(l.ip) >= start && u32::from(l.ip) <= end
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<usize> {
        let v4_leases = self.active_v4_leases();
        let v6_leases = self.active_v6_leases();
        let total = v4_leases.len() + v6_leases.len();
        let snap = LeaseSnapshot {
            version: SNAPSHOT_VERSION,
            saved_at: unix_now_secs(),
            v4_leases,
            v6_leases,
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("leases.tmp");
        let bytes = serde_json::to_vec_pretty(&snap)?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, path)?;
        Ok(total)
    }

    pub fn load_from_file(&self, path: &Path) -> anyhow::Result<(usize, usize)> {
        if !path.exists() {
            return Ok((0, 0));
        }
        let bytes = fs::read(path)?;
        let snap: LeaseSnapshot = serde_json::from_slice(&bytes)?;
        if snap.version != SNAPSHOT_VERSION {
            return Ok((0, 0));
        }
        let now = unix_now_secs();
        let mut v4_cnt = 0usize;
        let mut v6_cnt = 0usize;
        if let Ok(mut db) = self.db.write() {
            for l in snap.v4_leases {
                if l.expires_at > now {
                    db.v4_ip_by_mac.insert(l.mac, l.ip);
                    db.v4_by_ip.insert(l.ip, l);
                    v4_cnt += 1;
                }
            }
            for l in snap.v6_leases {
                if l.expires_at > now {
                    db.v6_ip_by_client.insert((l.duid.clone(), l.iaid), l.ip);
                    db.v6_by_ip.insert(l.ip, l);
                    v6_cnt += 1;
                }
            }
        }
        Ok((v4_cnt, v6_cnt))
    }

    // ------------------------------------------------------------------
    // Auto Local DNS Registration & PTR (including SLAAC ra-names)
    // ------------------------------------------------------------------

    pub fn lookup_dns_host(
        &self,
        domain: &str,
        cfg: &DhcpConfig,
    ) -> Option<(Vec<Ipv4Addr>, Vec<Ipv6Addr>, u32, &'static str)> {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return None;
        }
        let suffix = cfg.domain.as_deref().map(normalize_domain);
        let matches_host = |host: &str| -> bool {
            let h = normalize_domain(host);
            if h.is_empty() {
                return false;
            }
            if norm == h {
                return true;
            }
            if let Some(ref sfx) = suffix {
                if !sfx.is_empty() && norm == format!("{h}.{sfx}") {
                    return true;
                }
            }
            false
        };

        let now = unix_now_secs();
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        let mut source = "dhcp:lease";
        let mut matched_macs: Vec<[u8; 6]> = Vec::new();

        // Active leases
        if let Ok(db) = self.db.read() {
            for lease in db.v4_by_ip.values() {
                if lease.expires_at > now {
                    if let Some(ref h) = lease.hostname {
                        if matches_host(h) {
                            if !ipv4.contains(&lease.ip) {
                                ipv4.push(lease.ip);
                            }
                            matched_macs.push(lease.mac);
                        }
                    }
                }
            }
            for lease in db.v6_by_ip.values() {
                if lease.expires_at > now {
                    if let Some(ref h) = lease.hostname {
                        if matches_host(h) && !ipv6.contains(&lease.ip) {
                            ipv6.push(lease.ip);
                        }
                    }
                }
            }
        }

        // Static hosts configured in dhcp-host
        for st in &cfg.static_hosts {
            if let Some(ref h) = st.hostname {
                if matches_host(h) {
                    if let Some(ip4) = st.ipv4 {
                        if !ipv4.contains(&ip4) {
                            ipv4.push(ip4);
                        }
                    }
                    if let Some(ip6) = st.ipv6 {
                        if !ipv6.contains(&ip6) {
                            ipv6.push(ip6);
                        }
                    }
                    if let Some(mac) = st.mac {
                        if !matched_macs.contains(&mac) {
                            matched_macs.push(mac);
                        }
                    }
                }
            }
        }

        // Derive SLAAC EUI-64 IPv6 addresses for ra-names ranges (including resolved `constructor:` prefixes)
        if !matched_macs.is_empty() {
            for res in super::iface::resolve_v6_ranges(cfg) {
                let r = res.range;
                if res.deprecated || !r.ra_names || r.start.is_unspecified() {
                    continue;
                }
                for mac in &matched_macs {
                    if let Some(slaac_ip) = derive_eui64_ipv6(r.start, r.prefix_len, *mac) {
                        if !ipv6.contains(&slaac_ip) {
                            ipv6.push(slaac_ip);
                            source = "dhcp:ra-names";
                        }
                    }
                }
            }
        }

        if ipv4.is_empty() && ipv6.is_empty() {
            None
        } else {
            Some((ipv4, ipv6, 60, source))
        }
    }

    pub fn lookup_dns_ptr(&self, ptr_domain: &str, cfg: &DhcpConfig) -> Option<(String, u32)> {
        let ip = parse_ptr_ip(ptr_domain)?;
        let suffix = cfg.domain.as_deref().map(normalize_domain);
        let format_fqdn = |host: &str| -> String {
            let h = normalize_domain(host);
            match &suffix {
                Some(s) if !s.is_empty() && !h.contains('.') => format!("{h}.{s}"),
                _ => h,
            }
        };

        let now = unix_now_secs();
        let db = self.db.read().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                if let Some(lease) = db.v4_by_ip.get(&v4) {
                    if lease.expires_at > now {
                        if let Some(ref h) = lease.hostname {
                            return Some((format_fqdn(h), 60));
                        }
                    }
                }
                for st in &cfg.static_hosts {
                    if st.ipv4 == Some(v4) {
                        if let Some(ref h) = st.hostname {
                            return Some((format_fqdn(h), 60));
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                if let Some(lease) = db.v6_by_ip.get(&v6) {
                    if lease.expires_at > now {
                        if let Some(ref h) = lease.hostname {
                            return Some((format_fqdn(h), 60));
                        }
                    }
                }
                for st in &cfg.static_hosts {
                    if st.ipv6 == Some(v6) {
                        if let Some(ref h) = st.hostname {
                            return Some((format_fqdn(h), 60));
                        }
                    }
                }
                // Check ra-names EUI-64 derived addresses
                for r in &cfg.v6_ranges {
                    if !r.ra_names {
                        continue;
                    }
                    for lease in db.v4_by_ip.values() {
                        if lease.expires_at > now {
                            if let Some(ref h) = lease.hostname {
                                if derive_eui64_ipv6(r.start, r.prefix_len, lease.mac) == Some(v6) {
                                    return Some((format_fqdn(h), 60));
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

fn is_v4_available(
    db: &LeaseDb,
    ip: Ipv4Addr,
    mac: &[u8; 6],
    cfg: &DhcpConfig,
    now: u64,
) -> bool {
    if cfg.static_hosts.iter().any(|h| h.ipv4 == Some(ip) && h.mac.as_ref() != Some(mac)) {
        return false;
    }
    if let Some(&until) = db.declined_v4.get(&ip) {
        if until > now {
            return false;
        }
    }
    if let Some(lease) = db.v4_by_ip.get(&ip) {
        if lease.expires_at > now && &lease.mac != mac {
            return false;
        }
    }
    true
}

fn is_v6_available(
    db: &LeaseDb,
    ip: Ipv6Addr,
    duid: &[u8],
    iaid: u32,
    cfg: &DhcpConfig,
    now: u64,
) -> bool {
    if cfg.static_hosts.iter().any(|h| {
        h.ipv6 == Some(ip) && h.duid.as_deref() != Some(duid)
    }) {
        return false;
    }
    if let Some(lease) = db.v6_by_ip.get(&ip) {
        if lease.expires_at > now && (lease.duid.as_slice() != duid || lease.iaid != iaid) {
            return false;
        }
    }
    true
}
