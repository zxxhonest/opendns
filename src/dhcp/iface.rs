use super::ra::mask_ipv6_prefix;
use crate::config::{DhcpConfig, DhcpV6Range};
use std::collections::HashSet;
use std::net::Ipv6Addr;

pub const IPV6_SCOPE_GLOBAL: u8 = 0x00;
pub const IPV6_SCOPE_LINK: u8 = 0x20;
pub const IFA_F_TEMPORARY: u8 = 0x01;
pub const IFA_F_DADFAILED: u8 = 0x08;
pub const IFA_F_DEPRECATED: u8 = 0x20;
pub const IFA_F_TENTATIVE: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceIpv6Addr {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
    pub scope: u8,
    pub flags: u8,
    pub ifindex: u32,
    pub ifname: String,
}

impl IfaceIpv6Addr {
    pub fn is_link_local(&self) -> bool {
        self.scope == IPV6_SCOPE_LINK || (self.addr.segments()[0] & 0xffc0) == 0xfe80
    }

    pub fn is_global_or_ula(&self) -> bool {
        self.scope == IPV6_SCOPE_GLOBAL
            && !self.addr.is_loopback()
            && !self.addr.is_unspecified()
            && !self.addr.is_multicast()
            && !self.is_link_local()
    }

    pub fn is_tentative_or_failed(&self) -> bool {
        (self.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) != 0
    }

    pub fn is_temporary(&self) -> bool {
        (self.flags & IFA_F_TEMPORARY) != 0
    }

    pub fn is_deprecated(&self) -> bool {
        (self.flags & IFA_F_DEPRECATED) != 0
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedV6Range {
    pub range: DhcpV6Range,
    pub deprecated: bool,
}

/// Parses Linux `/proc/net/if_inet6`:
/// `<32-hex-ipv6> <ifindex-hex> <prefix_len-hex> <scope-hex> <flags-hex> <ifname>`
pub fn parse_proc_if_inet6(content: &str) -> Vec<IfaceIpv6Addr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let (Some(addr_hex), Some(idx_hex), Some(pfx_hex), Some(scope_hex), Some(flags_hex), Some(ifname)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if addr_hex.len() != 32 {
            continue;
        }
        let mut octets = [0u8; 16];
        let mut valid = true;
        for (i, slot) in octets.iter_mut().enumerate() {
            match u8::from_str_radix(&addr_hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => *slot = b,
                Err(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid {
            continue;
        }
        let Ok(ifindex) = u32::from_str_radix(idx_hex, 16) else {
            continue;
        };
        let Ok(prefix_len) = u8::from_str_radix(pfx_hex, 16) else {
            continue;
        };
        let Ok(scope) = u8::from_str_radix(scope_hex, 16) else {
            continue;
        };
        let Ok(flags) = u8::from_str_radix(flags_hex, 16) else {
            continue;
        };
        out.push(IfaceIpv6Addr {
            addr: Ipv6Addr::from(octets),
            prefix_len,
            scope,
            flags,
            ifindex,
            ifname: ifname.to_string(),
        });
    }
    out
}

pub fn list_iface_ipv6_addrs(iface: &str) -> Vec<IfaceIpv6Addr> {
    #[cfg(target_os = "linux")]
    {
        let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") else {
            return Vec::new();
        };
        parse_proc_if_inet6(&content)
            .into_iter()
            .filter(|a| a.ifname == iface)
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        Vec::new()
    }
}

pub fn read_iface_ifindex(iface: &str) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let sys_path = format!("/sys/class/net/{iface}/ifindex");
        if let Ok(raw) = std::fs::read_to_string(sys_path) {
            if let Ok(idx) = raw.trim().parse::<u32>() {
                return Some(idx);
            }
        }
        list_iface_ipv6_addrs(iface).first().map(|a| a.ifindex)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        None
    }
}

pub fn read_iface_mac(iface: &str) -> Option<[u8; 6]> {
    #[cfg(target_os = "linux")]
    {
        let sys_path = format!("/sys/class/net/{iface}/address");
        let raw = std::fs::read_to_string(sys_path).ok()?;
        let parts: Vec<&str> = raw.trim().split(':').collect();
        if parts.len() != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            mac[i] = u8::from_str_radix(p, 16).ok()?;
        }
        if mac == [0u8; 6] {
            None
        } else {
            Some(mac)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        None
    }
}

/// Combines the top `prefix_len` bits of `iface_addr` with the lower `128 - prefix_len` bits
/// of `host_template`.
pub fn combine_prefix_and_host(
    iface_addr: Ipv6Addr,
    prefix_len: u8,
    host_template: Ipv6Addr,
) -> Ipv6Addr {
    if prefix_len >= 128 {
        return iface_addr;
    }
    if prefix_len == 0 {
        return host_template;
    }
    let pfx_mask = !((1u128 << (128 - prefix_len)) - 1);
    let host_mask = !pfx_mask;
    Ipv6Addr::from((u128::from(iface_addr) & pfx_mask) | (u128::from(host_template) & host_mask))
}

/// Resolves static and `constructor:<iface>` IPv6 ranges using the provided interface lookup.
pub fn resolve_v6_ranges_from_addrs<F>(ranges: &[DhcpV6Range], lookup: F) -> Vec<ResolvedV6Range>
where
    F: Fn(&str) -> Vec<IfaceIpv6Addr>,
{
    let mut out = Vec::new();
    for r in ranges {
        let Some(ref iface) = r.constructor else {
            out.push(ResolvedV6Range {
                range: r.clone(),
                deprecated: false,
            });
            continue;
        };

        let addrs = lookup(iface);
        // Deduplicate by (prefix, prefix_len), preferring non-deprecated entries.
        let mut by_prefix: Vec<(Ipv6Addr, u8, bool)> = Vec::new();
        for a in addrs {
            if !a.is_global_or_ula() || a.is_tentative_or_failed() || a.is_temporary() {
                continue;
            }
            let pfx_len = if r.prefix_len != 64 {
                r.prefix_len
            } else if a.prefix_len > 0 && a.prefix_len < 128 {
                a.prefix_len
            } else {
                64
            };
            let pfx = mask_ipv6_prefix(a.addr, pfx_len);
            if pfx.is_unspecified() {
                continue;
            }
            let deprecated = a.is_deprecated();
            if let Some(existing) = by_prefix
                .iter_mut()
                .find(|(ep, el, _)| *ep == pfx && *el == pfx_len)
            {
                if existing.2 && !deprecated {
                    existing.2 = false;
                }
            } else {
                by_prefix.push((pfx, pfx_len, deprecated));
            }
        }

        for (pfx, pfx_len, deprecated) in by_prefix {
            let start = combine_prefix_and_host(pfx, pfx_len, r.start);
            let end = r.end.map(|e| combine_prefix_and_host(pfx, pfx_len, e));
            out.push(ResolvedV6Range {
                range: DhcpV6Range {
                    start,
                    end,
                    prefix_len: pfx_len,
                    mode: r.mode,
                    ra_names: r.ra_names,
                    lease_secs: r.lease_secs,
                    constructor: r.constructor.clone(),
                },
                deprecated,
            });
        }
    }
    out
}

pub fn resolve_v6_ranges(cfg: &DhcpConfig) -> Vec<ResolvedV6Range> {
    resolve_v6_ranges_from_addrs(&cfg.v6_ranges, list_iface_ipv6_addrs)
}

fn interface_dns_candidates(iface_addrs: &[IfaceIpv6Addr]) -> Vec<Ipv6Addr> {
    let mut globals = Vec::new();
    let mut link_locals = Vec::new();
    for a in iface_addrs {
        if a.is_tentative_or_failed() || a.is_temporary() {
            continue;
        }
        if a.is_global_or_ula() && !a.is_deprecated() {
            if !globals.contains(&a.addr) {
                globals.push(a.addr);
            }
        } else if a.is_link_local() && !link_locals.contains(&a.addr) {
            link_locals.push(a.addr);
        }
    }
    if !globals.is_empty() {
        globals
    } else {
        link_locals
    }
}

/// Resolves RDNSS / DHCPv6 DNS servers, expanding `[::]` (or empty DNS when using `constructor:`)
/// to the router interface's active global/ULA IPv6 address (falling back to link-local).
pub fn resolve_v6_dns_servers_from_addrs<F>(cfg: &DhcpConfig, lookup: F) -> Vec<Ipv6Addr>
where
    F: Fn(&str) -> Vec<IfaceIpv6Addr>,
{
    let iface_addrs = cfg
        .effective_v6_interface()
        .map(lookup)
        .unwrap_or_default();
    let auto_ips = interface_dns_candidates(&iface_addrs);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |ip: Ipv6Addr| {
        if seen.insert(ip) {
            out.push(ip);
        }
    };

    if !cfg.dns_v6.is_empty() {
        for &ip in &cfg.dns_v6 {
            if ip.is_unspecified() {
                for &cand in &auto_ips {
                    push_unique(cand);
                }
            } else {
                push_unique(ip);
            }
        }
    } else if cfg.v6_ranges.iter().any(|r| r.constructor.is_some()) {
        for &cand in &auto_ips {
            push_unique(cand);
        }
    }
    out
}

pub fn resolve_v6_dns_servers(cfg: &DhcpConfig) -> Vec<Ipv6Addr> {
    resolve_v6_dns_servers_from_addrs(cfg, list_iface_ipv6_addrs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ipv6RangeMode;

    const SAMPLE_IF_INET6: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
fe8000000000000002155dfffe183893 02 40 20 80  homelan
240e0390123456000000000000000001 02 40 00 80  homelan
240e0390aaaabb000000000000000001 02 40 00 20  homelan
240e0390123456000000000000000099 02 40 00 40  homelan
240e0390123456000000000000000088 02 40 00 01  homelan
240e0390123456000000000000000002 02 40 00 80  homelan
";

    #[test]
    fn test_parse_proc_if_inet6_and_resolve_ranges() {
        let parsed = parse_proc_if_inet6(SAMPLE_IF_INET6);
        assert_eq!(parsed.len(), 7);
        assert_eq!(parsed[0].ifname, "lo");
        assert!(parsed[1].is_link_local());
        assert!(parsed[2].is_global_or_ula());
        assert!(!parsed[2].is_deprecated());
        assert!(parsed[3].is_deprecated());
        assert!(parsed[4].is_tentative_or_failed());
        assert!(parsed[5].is_temporary());

        let homelan: Vec<IfaceIpv6Addr> = parsed
            .into_iter()
            .filter(|a| a.ifname == "homelan")
            .collect();

        // 1. Stateless constructor range: `dhcp-range=::,constructor:homelan,ra-stateless`
        let stateless = vec![DhcpV6Range {
            start: Ipv6Addr::UNSPECIFIED,
            end: None,
            prefix_len: 64,
            mode: Ipv6RangeMode::RaStateless,
            ra_names: false,
            lease_secs: 43_200,
            constructor: Some("homelan".into()),
        }];
        let resolved = resolve_v6_ranges_from_addrs(&stateless, |iface| {
            if iface == "homelan" {
                homelan.clone()
            } else {
                Vec::new()
            }
        });
        // Two unique prefixes: active 240e:390:1234:5600::/64 and deprecated 240e:390:aaa:bb00::/64
        assert_eq!(resolved.len(), 2);
        assert_eq!(
            resolved[0].range.start,
            "240e:390:1234:5600::".parse::<Ipv6Addr>().unwrap()
        );
        assert!(!resolved[0].deprecated);
        assert_eq!(
            resolved[1].range.start,
            "240e:390:aaaa:bb00::".parse::<Ipv6Addr>().unwrap()
        );
        assert!(resolved[1].deprecated);

        // 2. Stateful constructor range: `dhcp-range=::100,::1ff,constructor:homelan,slaac,64,12h`
        let stateful = vec![DhcpV6Range {
            start: "::100".parse().unwrap(),
            end: Some("::1ff".parse().unwrap()),
            prefix_len: 64,
            mode: Ipv6RangeMode::SlaacStateful,
            ra_names: true,
            lease_secs: 43_200,
            constructor: Some("homelan".into()),
        }];
        let resolved_sf = resolve_v6_ranges_from_addrs(&stateful, |_| homelan.clone());
        assert_eq!(
            resolved_sf[0].range.start,
            "240e:390:1234:5600::100".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            resolved_sf[0].range.end,
            Some("240e:390:1234:5600::1ff".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn test_resolve_v6_dns_servers() {
        let homelan: Vec<IfaceIpv6Addr> = parse_proc_if_inet6(SAMPLE_IF_INET6)
            .into_iter()
            .filter(|a| a.ifname == "homelan")
            .collect();

        // (a) Empty dns_v6 with constructor:homelan auto-picks active global IPv6s (skips deprecated/temp/tentative/link-local)
        let mut cfg = DhcpConfig::default();
        cfg.v6_ranges.push(DhcpV6Range {
            start: Ipv6Addr::UNSPECIFIED,
            end: None,
            prefix_len: 64,
            mode: Ipv6RangeMode::RaStateless,
            ra_names: false,
            lease_secs: 43_200,
            constructor: Some("homelan".into()),
        });
        let auto = resolve_v6_dns_servers_from_addrs(&cfg, |_| homelan.clone());
        assert_eq!(
            auto,
            vec![
                "240e:390:1234:5600::1".parse::<Ipv6Addr>().unwrap(),
                "240e:390:1234:5600::2".parse::<Ipv6Addr>().unwrap(),
            ]
        );

        // (b) Explicit option6:dns-server,[::] expands to active global IPv6s
        cfg.dns_v6 = vec![Ipv6Addr::UNSPECIFIED];
        let expanded = resolve_v6_dns_servers_from_addrs(&cfg, |_| homelan.clone());
        assert_eq!(expanded, auto);

        // (c) Fallback to link-local when no global IPv6 exists yet
        let ll_only: Vec<IfaceIpv6Addr> = homelan
            .iter()
            .filter(|a| a.is_link_local())
            .cloned()
            .collect();
        let fallback = resolve_v6_dns_servers_from_addrs(&cfg, |_| ll_only.clone());
        assert_eq!(
            fallback,
            vec!["fe80::215:5dff:fe18:3893".parse::<Ipv6Addr>().unwrap()]
        );
    }
}
