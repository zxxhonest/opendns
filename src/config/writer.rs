use super::{DhcpConfig, Ipv6RangeMode, RaPreference};
use crate::dhcp::leases::{format_hex, format_mac};

const BLOCK_START: &str = "# --- OpenDNS DHCP Start ---";
const BLOCK_END: &str = "# --- OpenDNS DHCP End ---";

const DHCP_DIRECTIVE_KEYS: &[&str] = &[
    "dhcp-enabled",
    "dhcpv6-enabled",
    "dhcp-range",
    "dhcp-host",
    "dhcp-option",
    "dhcp-leasefile",
    "dhcp-authoritative",
    "dhcp-interface",
    "interface",
    "dhcp-server-ip",
    "dhcp-port",
    "dhcpv6-port",
    "domain",
    "enable-ra",
    "ra-param",
];

pub fn render_dhcp_block(dhcp: &DhcpConfig) -> String {
    let mut lines = Vec::new();
    lines.push(BLOCK_START.to_string());
    lines.push(format!("dhcp-enabled={}", dhcp.v4_switch_on()));
    lines.push(format!("dhcpv6-enabled={}", dhcp.v6_switch_on()));
    lines.push(format!("enable-ra={}", dhcp.enable_ra));

    if let Some(ref dom) = dhcp.domain {
        if !dom.is_empty() {
            lines.push(format!("domain={dom}"));
        }
    }
    if dhcp.authoritative {
        lines.push("dhcp-authoritative".to_string());
    }
    if let Some(ref iface) = dhcp.interface {
        if !iface.is_empty() {
            lines.push(format!("dhcp-interface={iface}"));
        }
    }
    if let Some(sip) = dhcp.server_ip {
        lines.push(format!("dhcp-server-ip={sip}"));
    }
    if dhcp.v4_port != 67 {
        lines.push(format!("dhcp-port={}", dhcp.v4_port));
    }
    if dhcp.v6_port != 547 {
        lines.push(format!("dhcpv6-port={}", dhcp.v6_port));
    }
    match &dhcp.lease_file {
        Some(p) => lines.push(format!("dhcp-leasefile={}", p.display())),
        None => lines.push("dhcp-leasefile=none".to_string()),
    }

    for r in &dhcp.v4_ranges {
        let lease = format_lease(r.lease_secs);
        if let Some(mask) = r.netmask {
            lines.push(format!("dhcp-range={},{},{},{}", r.start, r.end, mask, lease));
        } else {
            lines.push(format!("dhcp-range={},{},{}", r.start, r.end, lease));
        }
    }

    if let Some(mask) = dhcp.netmask_override {
        lines.push(format!("dhcp-option=1,{mask}"));
    }
    if !dhcp.routers.is_empty() {
        let joined = dhcp
            .routers
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!("dhcp-option=3,{joined}"));
    }
    if !dhcp.dns_v4.is_empty() {
        let joined = dhcp
            .dns_v4
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!("dhcp-option=6,{joined}"));
    }
    if let Some(mtu) = dhcp.mtu {
        lines.push(format!("dhcp-option=26,{mtu}"));
    }
    if !dhcp.ntp_servers.is_empty() {
        let joined = dhcp
            .ntp_servers
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!("dhcp-option=42,{joined}"));
    }

    for r in &dhcp.v6_ranges {
        let mut parts = vec![r.start.to_string()];
        if let Some(end) = r.end {
            parts.push(end.to_string());
        }
        if let Some(ref iface) = r.constructor {
            if !iface.is_empty() {
                parts.push(format!("constructor:{iface}"));
            }
        }
        match r.mode {
            Ipv6RangeMode::RaOnly => parts.push("ra-only".to_string()),
            Ipv6RangeMode::Slaac => parts.push("slaac".to_string()),
            Ipv6RangeMode::RaStateless => parts.push("ra-stateless".to_string()),
            Ipv6RangeMode::Stateful => {}
            Ipv6RangeMode::SlaacStateful => parts.push("slaac".to_string()),
        }
        if r.ra_names {
            parts.push("ra-names".to_string());
        }
        parts.push(r.prefix_len.to_string());
        parts.push(format_lease(r.lease_secs));
        lines.push(format!("dhcp-range={}", parts.join(",")));
    }

    if !dhcp.dns_v6.is_empty() {
        let joined = dhcp
            .dns_v6
            .iter()
            .map(|ip| format!("[{ip}]"))
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!("dhcp-option=option6:dns-server,{joined}"));
    }
    if !dhcp.domain_search_v6.is_empty() {
        lines.push(format!(
            "dhcp-option=option6:domain-search,{}",
            dhcp.domain_search_v6.join(",")
        ));
    }

    let pref = match dhcp.ra_preference {
        RaPreference::High => "high",
        RaPreference::Medium => "medium",
        RaPreference::Low => "low",
    };
    let iface = dhcp.interface.as_deref().unwrap_or("*");
    let mut ra_parts = vec![iface.to_string(), pref.to_string()];
    if let Some(mtu) = dhcp.mtu {
        if mtu >= 1280 {
            ra_parts.push(format!("mtu:{mtu}"));
        }
    }
    ra_parts.push(dhcp.ra_interval_secs.to_string());
    ra_parts.push(dhcp.ra_router_lifetime_secs.to_string());
    lines.push(format!("ra-param={}", ra_parts.join(",")));

    for h in &dhcp.static_hosts {
        let mut parts = Vec::new();
        if let Some(ref mac) = h.mac {
            parts.push(format_mac(mac));
        }
        if let Some(ref duid) = h.duid {
            parts.push(format!("id:{}", format_hex(duid)));
        }
        if let Some(ref name) = h.hostname {
            if !name.is_empty() {
                parts.push(name.clone());
            }
        }
        if let Some(ip4) = h.ipv4 {
            parts.push(ip4.to_string());
        }
        if let Some(ip6) = h.ipv6 {
            parts.push(format!("[{ip6}]"));
        }
        if let Some(secs) = h.lease_secs {
            parts.push(format_lease(secs));
        }
        if !parts.is_empty() {
            lines.push(format!("dhcp-host={}", parts.join(",")));
        }
    }

    lines.push(BLOCK_END.to_string());
    lines.join("\n")
}

/// Replaces any managed DHCP block and standalone active DHCP lines while keeping
/// all DNS / upstream / GeoSite / cache / WebUI lines and comments verbatim.
pub fn rewrite_config_with_dhcp(existing_text: &str, dhcp: &DhcpConfig) -> String {
    let mut kept = Vec::new();
    let mut in_managed_block = false;

    for raw in existing_text.lines() {
        let trimmed = raw.trim();
        if trimmed == BLOCK_START {
            in_managed_block = true;
            continue;
        }
        if trimmed == BLOCK_END {
            in_managed_block = false;
            continue;
        }
        if in_managed_block {
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let key = trimmed
                .split_once('=')
                .map(|(k, _)| k.trim().to_ascii_lowercase())
                .unwrap_or_else(|| trimmed.to_ascii_lowercase());
            if DHCP_DIRECTIVE_KEYS.contains(&key.as_str()) {
                continue;
            }
        }
        kept.push(raw);
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(&render_dhcp_block(dhcp));
    out.push('\n');
    out
}

fn format_lease(secs: u32) -> String {
    if secs == u32::MAX {
        "infinite".to_string()
    } else {
        secs.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DhcpStaticHost, DhcpV4Range, DhcpV6Range};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    #[test]
    fn test_rewrite_config_preserves_dns_and_roundtrips_dhcp() {
        let original = r#"# My DNS server
port=5353
server=223.5.5.5
optimistic-cache=true
domain=old.lan
dhcp-range=192.168.0.10,192.168.0.20,1h
webui-listen=127.0.0.1:18080
"#;
        let mut dhcp = DhcpConfig {
            v4_enabled: Some(true),
            v6_enabled: Some(false),
            enable_ra: true,
            domain: Some("home.lan".into()),
            authoritative: true,
            interface: Some("eth0".into()),
            server_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
            routers: vec![Ipv4Addr::new(192, 168, 1, 1)],
            dns_v4: vec![Ipv4Addr::new(192, 168, 1, 1)],
            dns_v6: vec!["fd00:1::1".parse::<Ipv6Addr>().unwrap()],
            domain_search_v6: vec!["home.lan".into()],
            mtu: Some(1500),
            ra_interval_secs: 300,
            ra_router_lifetime_secs: 1800,
            ra_preference: RaPreference::High,
            v4_ranges: vec![DhcpV4Range {
                start: Ipv4Addr::new(192, 168, 1, 100),
                end: Ipv4Addr::new(192, 168, 1, 200),
                netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                lease_secs: 43200,
            }],
            v6_ranges: vec![
                DhcpV6Range {
                    start: "fd00:1::".parse().unwrap(),
                    end: None,
                    prefix_len: 64,
                    mode: Ipv6RangeMode::Slaac,
                    ra_names: true,
                    lease_secs: 43200,
                    constructor: None,
                },
                DhcpV6Range {
                    start: "::".parse().unwrap(),
                    end: None,
                    prefix_len: 64,
                    mode: Ipv6RangeMode::RaStateless,
                    ra_names: false,
                    lease_secs: 43200,
                    constructor: Some("homelan".into()),
                },
            ],
            static_hosts: vec![DhcpStaticHost {
                mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11]),
                duid: None,
                hostname: Some("nas".into()),
                ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
                ipv6: Some("fd00:1::10".parse().unwrap()),
                lease_secs: Some(86400),
            }],
            ..Default::default()
        };

        let rewritten = rewrite_config_with_dhcp(original, &dhcp);
        assert!(rewritten.contains("# My DNS server"));
        assert!(rewritten.contains("port=5353"));
        assert!(rewritten.contains("optimistic-cache=true"));
        assert!(rewritten.contains("webui-listen=127.0.0.1:18080"));
        assert!(!rewritten.contains("192.168.0.10"));

        assert!(rewritten.contains("dhcp-range=::,constructor:homelan,ra-stateless,64,43200"));
        let (parsed, _) = Config::validate_str(&rewritten, Path::new(".")).unwrap();
        assert_eq!(parsed.port, 5353);
        assert_eq!(parsed.dhcp.v4_enabled, Some(true));
        assert_eq!(parsed.dhcp.v6_enabled, Some(false));
        assert!(parsed.dhcp.is_v4_enabled());
        assert!(!parsed.dhcp.is_v6_enabled());
        assert!(parsed.dhcp.is_ra_enabled());
        assert_eq!(parsed.dhcp.domain.as_deref(), Some("home.lan"));
        assert_eq!(parsed.dhcp.v4_ranges.len(), 1);
        assert_eq!(parsed.dhcp.v6_ranges.len(), 2);
        assert_eq!(
            parsed.dhcp.v6_ranges[1].constructor.as_deref(),
            Some("homelan")
        );
        assert_eq!(parsed.dhcp.v6_ranges[1].mode, Ipv6RangeMode::RaStateless);
        assert_eq!(parsed.dhcp.static_hosts.len(), 1);
        assert_eq!(parsed.dhcp.static_hosts[0].hostname.as_deref(), Some("nas"));

        // Rewriting a second time must replace cleanly without duplicating blocks
        dhcp.v4_enabled = Some(false);
        let rewritten2 = rewrite_config_with_dhcp(&rewritten, &dhcp);
        assert_eq!(rewritten2.matches(BLOCK_START).count(), 1);
        let (parsed2, _) = Config::validate_str(&rewritten2, Path::new(".")).unwrap();
        assert!(!parsed2.dhcp.is_v4_enabled());
        assert_eq!(parsed2.dhcp.v4_ranges.len(), 1);
    }
}
