use super::iface::{resolve_v6_dns_servers, resolve_v6_ranges, ResolvedV6Range};
use super::packet_v6::encode_dns_search_list;
use crate::config::{DhcpConfig, RaPreference};
use crate::dns::handler::AppState;
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::sync::watch;

pub const ICMPV6_TYPE_RS: u8 = 133;
pub const ICMPV6_TYPE_RA: u8 = 134;

pub const ND_OPT_SOURCE_LLA: u8 = 1;
pub const ND_OPT_PREFIX_INFO: u8 = 3;
pub const ND_OPT_MTU: u8 = 5;
pub const ND_OPT_RDNSS: u8 = 25;
pub const ND_OPT_DNSSL: u8 = 31;

/// Masks an IPv6 address down to the given prefix length.
pub fn mask_ipv6_prefix(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len >= 128 {
        return ip;
    }
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = !((1u128 << (128 - prefix_len)) - 1);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// Derives a Modified EUI-64 SLAAC IPv6 address from a `/64` (or shorter) prefix and 48-bit MAC.
pub fn derive_eui64_ipv6(prefix: Ipv6Addr, prefix_len: u8, mac: [u8; 6]) -> Option<Ipv6Addr> {
    if prefix_len != 64 {
        return None;
    }
    let p = mask_ipv6_prefix(prefix, 64).octets();
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&p[..8]);
    // Flip universal/local bit (bit 1 of first octet, 0x02) and insert ff:fe
    out[8] = mac[0] ^ 0x02;
    out[9] = mac[1];
    out[10] = mac[2];
    out[11] = 0xff;
    out[12] = 0xfe;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
    Some(Ipv6Addr::from(out))
}

/// Returns true if `icmpv6` payload is an ICMPv6 Router Solicitation (Type 133, Code 0).
pub fn is_router_solicitation(icmpv6: &[u8]) -> bool {
    icmpv6.len() >= 8 && icmpv6[0] == ICMPV6_TYPE_RS && icmpv6[1] == 0
}

/// Builds an RFC 4861 / RFC 4862 / RFC 8106 ICMPv6 Router Advertisement packet
/// using pre-resolved IPv6 ranges and DNS servers.
pub fn build_router_advertisement_with_resolved(
    cfg: &DhcpConfig,
    resolved: &[ResolvedV6Range],
    deprecated_prefixes: &[(Ipv6Addr, u8)],
    dns_v6: &[Ipv6Addr],
    router_lifetime_override: Option<u16>,
    source_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let (m_flag, o_flag) = cfg.effective_ra_flags();
    let mut flags: u8 = 0;
    if m_flag {
        flags |= 0x80; // M: Managed address configuration (stateful DHCPv6)
    }
    if o_flag {
        flags |= 0x40; // O: Other configuration (stateless DHCPv6 DNS/search)
    }
    flags |= match cfg.ra_preference {
        RaPreference::High => 0x08,
        RaPreference::Medium => 0x00,
        RaPreference::Low => 0x18,
    };

    let router_lifetime = router_lifetime_override.unwrap_or(cfg.ra_router_lifetime_secs);

    let mut pkt = Vec::with_capacity(160);
    pkt.push(ICMPV6_TYPE_RA);
    pkt.push(0); // Code
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum (computed by kernel or helper)
    pkt.push(64); // Cur Hop Limit
    pkt.push(flags);
    pkt.extend_from_slice(&router_lifetime.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer

    // Option 1: Source Link-Layer Address (if known)
    if let Some(mac) = source_mac {
        pkt.push(ND_OPT_SOURCE_LLA);
        pkt.push(1); // Length in 8-octet units
        pkt.extend_from_slice(&mac);
    }

    // Option 5: MTU
    if let Some(mtu) = cfg.mtu {
        pkt.push(ND_OPT_MTU);
        pkt.push(1);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // Reserved
        pkt.extend_from_slice(&(mtu as u32).to_be_bytes());
    }

    // Option 3: Prefix Information (skip unspecified `::` so uninitialized constructors never emit `::/64`)
    let mut emitted_prefixes: HashSet<(Ipv6Addr, u8)> = HashSet::new();
    for res in resolved {
        let pfx = mask_ipv6_prefix(res.range.start, res.range.prefix_len);
        if pfx.is_unspecified() {
            continue;
        }
        let mut pflags: u8 = 0x80; // L: On-link
        if res.range.mode.flag_a() {
            pflags |= 0x40; // A: Autonomous address-configuration (SLAAC)
        }
        let (valid_lifetime, preferred_lifetime) = if router_lifetime == 0 || res.deprecated {
            (0, 0)
        } else {
            (
                res.range.lease_secs.max(3600).saturating_mul(2),
                res.range.lease_secs.max(1800),
            )
        };

        pkt.push(ND_OPT_PREFIX_INFO);
        pkt.push(4); // 32 bytes / 8
        pkt.push(res.range.prefix_len);
        pkt.push(pflags);
        pkt.extend_from_slice(&valid_lifetime.to_be_bytes());
        pkt.extend_from_slice(&preferred_lifetime.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
        pkt.extend_from_slice(&pfx.octets());
        emitted_prefixes.insert((pfx, res.range.prefix_len));
    }

    // Deprecate vanished dynamic prefixes so LAN clients promptly stop using stale PPPoE prefixes
    for &(dep_pfx, dep_len) in deprecated_prefixes {
        let pfx = mask_ipv6_prefix(dep_pfx, dep_len);
        if pfx.is_unspecified() || !emitted_prefixes.insert((pfx, dep_len)) {
            continue;
        }
        pkt.push(ND_OPT_PREFIX_INFO);
        pkt.push(4);
        pkt.push(dep_len);
        pkt.push(0xC0); // L=1, A=1
        pkt.extend_from_slice(&0u32.to_be_bytes()); // valid = 0
        pkt.extend_from_slice(&0u32.to_be_bytes()); // preferred = 0
        pkt.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
        pkt.extend_from_slice(&pfx.octets());
    }

    // Option 25: Recursive DNS Server (RDNSS, RFC 8106)
    if !dns_v6.is_empty() {
        let opt_len_units = 1 + (dns_v6.len() * 2) as u8; // header(8B) + N * 16B
        let dns_lifetime = if router_lifetime == 0 {
            0
        } else {
            (cfg.ra_interval_secs.saturating_mul(3)).max(1200) as u32
        };
        pkt.push(ND_OPT_RDNSS);
        pkt.push(opt_len_units);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // Reserved
        pkt.extend_from_slice(&dns_lifetime.to_be_bytes());
        for ip6 in dns_v6 {
            pkt.extend_from_slice(&ip6.octets());
        }
    }

    // Option 31: DNS Search List (DNSSL, RFC 8106)
    let search = cfg.effective_v6_search_domains();
    if !search.is_empty() {
        let mut encoded = encode_dns_search_list(&search);
        if !encoded.is_empty() {
            // Pad to 8-byte boundary
            let pad = (8 - (encoded.len() % 8)) % 8;
            encoded.resize(encoded.len() + pad, 0);
            let opt_len_units = 1 + (encoded.len() / 8) as u8;
            let dnssl_lifetime = if router_lifetime == 0 {
                0
            } else {
                (cfg.ra_interval_secs.saturating_mul(3)).max(1200) as u32
            };
            pkt.push(ND_OPT_DNSSL);
            pkt.push(opt_len_units);
            pkt.extend_from_slice(&0u16.to_be_bytes()); // Reserved
            pkt.extend_from_slice(&dnssl_lifetime.to_be_bytes());
            pkt.extend_from_slice(&encoded);
        }
    }

    pkt
}

/// Builds an RFC 4861 / RFC 4862 / RFC 8106 ICMPv6 Router Advertisement packet
/// (checksum left as 0 because the kernel fills it on SOCK_RAW IPPROTO_ICMPV6 sockets,
/// or callers can apply `icmpv6_checksum`).
pub fn build_router_advertisement(
    cfg: &DhcpConfig,
    router_lifetime_override: Option<u16>,
    source_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let resolved = resolve_v6_ranges(cfg);
    let dns_v6 = resolve_v6_dns_servers(cfg);
    build_router_advertisement_with_resolved(
        cfg,
        &resolved,
        &[],
        &dns_v6,
        router_lifetime_override,
        source_mac,
    )
}

/// Computes RFC 4443 ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message.
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_msg: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    let add_slice = |sum: &mut u32, bytes: &[u8]| {
        let (pairs, rem) = bytes.as_chunks::<2>();
        for c in pairs {
            *sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&last) = rem.first() {
            *sum += (last as u32) << 8;
        }
    };

    add_slice(&mut sum, &src.octets());
    add_slice(&mut sum, &dst.octets());
    add_slice(&mut sum, &(icmpv6_msg.len() as u32).to_be_bytes());
    add_slice(&mut sum, &[0, 0, 0, 58]); // Next Header = ICMPv6 (58)
    add_slice(&mut sum, icmpv6_msg);

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn spawn_ra_service(state: Arc<AppState>, shutdown: watch::Receiver<bool>) {
    let enabled = state.runtime.load().config.dhcp.is_ra_enabled();
    if !enabled {
        state.dhcp.leases.set_ra_status("disabled");
        return;
    }

    #[cfg(target_os = "linux")]
    {
        spawn_ra_linux(state, shutdown);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = shutdown;
        state
            .dhcp
            .leases
            .set_ra_status("standby: ICMPv6 raw RA requires Linux + CAP_NET_RAW");
        tracing::info!(
            "IPv6 RA/SLAAC configured and ready (standby on non-Linux platform; full raw ICMPv6 RA runs on Linux with CAP_NET_RAW)"
        );
    }
}

#[cfg(target_os = "linux")]
fn format_ra_active_status(iface: Option<&str>, has_constructor: bool, active: &[String]) -> String {
    match (iface, has_constructor) {
        (Some(name), true) if !active.is_empty() => format!("active: {name} ({})", active.join(", ")),
        (Some(name), true) => format!("active: {name} (waiting for prefix)"),
        (Some(name), false) => format!("active: {name}"),
        _ => "active".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn active_constructor_prefixes(resolved: &[ResolvedV6Range]) -> HashSet<(Ipv6Addr, u8)> {
    resolved
        .iter()
        .filter(|r| r.range.constructor.is_some() && !r.deprecated)
        .filter_map(|r| {
            let pfx = mask_ipv6_prefix(r.range.start, r.range.prefix_len);
            if pfx.is_unspecified() {
                None
            } else {
                Some((pfx, r.range.prefix_len))
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn spawn_ra_linux(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    use super::iface::{read_iface_ifindex, read_iface_mac};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{SocketAddr, SocketAddrV6};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let iface = state
        .runtime
        .load()
        .config
        .dhcp
        .effective_v6_interface()
        .map(str::to_string);

    let sock = match Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("IPv6 RA raw socket failed (need CAP_NET_RAW/root): {e}");
            state.dhcp.leases.set_ra_status(format!("standby: {e}"));
            return;
        }
    };

    let init_ifindex = iface.as_deref().and_then(read_iface_ifindex).unwrap_or(0);
    let _ = sock.set_multicast_hops_v6(255);
    let _ = sock.set_unicast_hops_v6(255);
    if init_ifindex != 0 {
        let _ = sock.set_multicast_if_v6(init_ifindex);
    }
    if let Ok(all_routers) = "ff02::2".parse::<Ipv6Addr>() {
        let _ = sock.join_multicast_v6(&all_routers, init_ifindex);
    }
    if let Some(ref name) = iface {
        if let Err(e) = sock.bind_device(Some(name.as_bytes())) {
            tracing::warn!("IPv6 RA SO_BINDTODEVICE({name}) failed: {e}");
        }
    }
    if sock.set_nonblocking(true).is_err() {
        state
            .dhcp
            .leases
            .set_ra_status("standby: failed to set nonblocking");
        return;
    }

    let std_sock: std::net::UdpSocket = sock.into();
    let Ok(async_sock) = tokio::net::UdpSocket::from_std(std_sock) else {
        state
            .dhcp
            .leases
            .set_ra_status("standby: tokio wrap failed");
        return;
    };

    let all_nodes_ip: Ipv6Addr = "ff02::1".parse().unwrap();
    let notify = state.dhcp.ra_trigger.clone();

    let send_ra = |cfg: &DhcpConfig,
                   resolved: &[ResolvedV6Range],
                   vanished: &[(Ipv6Addr, u8)],
                   lifetime_override: Option<u16>,
                   target: SocketAddr| {
        let cur_iface = cfg.effective_v6_interface();
        let src_mac = cur_iface.and_then(read_iface_mac);
        let dns_v6 = resolve_v6_dns_servers(cfg);
        let pkt = build_router_advertisement_with_resolved(
            cfg,
            resolved,
            vanished,
            &dns_v6,
            lifetime_override,
            src_mac,
        );
        (pkt, target)
    };

    tokio::spawn(async move {
        let update_status = |cfg: &DhcpConfig, resolved: &[ResolvedV6Range]| {
            let has_ctor = cfg.v6_ranges.iter().any(|r| r.constructor.is_some());
            let active_labels: Vec<String> = resolved
                .iter()
                .filter(|r| !r.deprecated)
                .filter_map(|r| {
                    let pfx = mask_ipv6_prefix(r.range.start, r.range.prefix_len);
                    if pfx.is_unspecified() {
                        None
                    } else {
                        Some(format!("{pfx}/{}", r.range.prefix_len))
                    }
                })
                .collect();
            state.dhcp.leases.set_ra_status(format_ra_active_status(
                cfg.effective_v6_interface(),
                has_ctor,
                &active_labels,
            ));
        };

        let mut last_active: HashSet<(Ipv6Addr, u8)>;

        // Send initial unsolicited Router Advertisement & record initial dynamic prefixes
        {
            let cfg = state.runtime.load().config.dhcp.clone();
            let resolved = resolve_v6_ranges(&cfg);
            update_status(&cfg, &resolved);
            last_active = active_constructor_prefixes(&resolved);
            let cur_ifindex = cfg
                .effective_v6_interface()
                .and_then(read_iface_ifindex)
                .unwrap_or(0);
            let all_nodes = SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex));
            tracing::info!("IPv6 RA/SLAAC broadcaster active on ff02::1 (ifindex={cur_ifindex})");
            if cfg.is_ra_enabled() {
                let (pkt, dst) = send_ra(&cfg, &resolved, &[], None, all_nodes);
                if async_sock.send_to(&pkt, dst).await.is_ok() {
                    state.dhcp.leases.ra_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let mut poll_tick = tokio::time::interval(Duration::from_secs(5));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        poll_tick.tick().await; // consume immediate first tick

        let init_interval = state.runtime.load().config.dhcp.ra_interval_secs.max(4);
        let mut next_ra = tokio::time::Instant::now() + Duration::from_secs(init_interval);

        let mut buf = vec![0u8; 1500];
        loop {
            tokio::select! {
                _ = poll_tick.tick() => {
                    let cfg = state.runtime.load().config.dhcp.clone();
                    if cfg.is_ra_enabled() && cfg.v6_ranges.iter().any(|r| r.constructor.is_some()) {
                        let resolved = resolve_v6_ranges(&cfg);
                        let current_active = active_constructor_prefixes(&resolved);
                        if current_active != last_active {
                            let deprecated_in_resolved: HashSet<(Ipv6Addr, u8)> = resolved
                                .iter()
                                .filter(|r| r.deprecated)
                                .map(|r| (mask_ipv6_prefix(r.range.start, r.range.prefix_len), r.range.prefix_len))
                                .collect();
                            let vanished: Vec<(Ipv6Addr, u8)> = last_active
                                .difference(&current_active)
                                .copied()
                                .filter(|p| !deprecated_in_resolved.contains(p))
                                .collect();
                            update_status(&cfg, &resolved);
                            let cur_ifindex = cfg
                                .effective_v6_interface()
                                .and_then(read_iface_ifindex)
                                .unwrap_or(0);
                            let all_nodes = SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex));
                            tracing::info!(
                                "IPv6 constructor prefix change detected (active={}, vanished={}); announcing RA",
                                current_active.len(),
                                vanished.len()
                            );
                            let (pkt, dst) = send_ra(&cfg, &resolved, &vanished, None, all_nodes);
                            if async_sock.send_to(&pkt, dst).await.is_ok() {
                                state.dhcp.leases.ra_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            last_active = current_active;
                            next_ra = tokio::time::Instant::now() + Duration::from_secs(cfg.ra_interval_secs.max(4));
                        }
                    }
                }
                _ = tokio::time::sleep_until(next_ra) => {
                    let cfg = state.runtime.load().config.dhcp.clone();
                    next_ra = tokio::time::Instant::now() + Duration::from_secs(cfg.ra_interval_secs.max(4));
                    if cfg.is_ra_enabled() {
                        let resolved = resolve_v6_ranges(&cfg);
                        update_status(&cfg, &resolved);
                        last_active = active_constructor_prefixes(&resolved);
                        let cur_ifindex = cfg
                            .effective_v6_interface()
                            .and_then(read_iface_ifindex)
                            .unwrap_or(0);
                        let all_nodes = SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex));
                        let (pkt, dst) = send_ra(&cfg, &resolved, &[], None, all_nodes);
                        if async_sock.send_to(&pkt, dst).await.is_ok() {
                            state.dhcp.leases.ra_sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                _ = notify.notified() => {
                    let cfg = state.runtime.load().config.dhcp.clone();
                    next_ra = tokio::time::Instant::now() + Duration::from_secs(cfg.ra_interval_secs.max(4));
                    if cfg.is_ra_enabled() {
                        let resolved = resolve_v6_ranges(&cfg);
                        update_status(&cfg, &resolved);
                        last_active = active_constructor_prefixes(&resolved);
                        let cur_ifindex = cfg
                            .effective_v6_interface()
                            .and_then(read_iface_ifindex)
                            .unwrap_or(0);
                        let all_nodes = SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex));
                        let (pkt, dst) = send_ra(&cfg, &resolved, &[], None, all_nodes);
                        if async_sock.send_to(&pkt, dst).await.is_ok() {
                            state.dhcp.leases.ra_sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                recv = async_sock.recv_from(&mut buf) => {
                    if let Ok((len, peer)) = recv {
                        if is_router_solicitation(&buf[..len]) {
                            state.dhcp.leases.rs_received.fetch_add(1, Ordering::Relaxed);
                            let cfg = state.runtime.load().config.dhcp.clone();
                            if cfg.is_ra_enabled() {
                                let resolved = resolve_v6_ranges(&cfg);
                                let cur_ifindex = cfg
                                    .effective_v6_interface()
                                    .and_then(read_iface_ifindex)
                                    .unwrap_or(0);
                                let dst = match peer {
                                    SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                                        SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex))
                                    }
                                    SocketAddr::V6(v6) => {
                                        let scope = if v6.scope_id() != 0 { v6.scope_id() } else { cur_ifindex };
                                        SocketAddr::V6(SocketAddrV6::new(*v6.ip(), 0, 0, scope))
                                    }
                                    SocketAddr::V4(_) => continue,
                                };
                                let (pkt, dst) = send_ra(&cfg, &resolved, &[], None, dst);
                                if async_sock.send_to(&pkt, dst).await.is_ok() {
                                    state.dhcp.leases.ra_sent.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
                _ = shutdown.changed() => {
                    // Send deprecating RA (router_lifetime=0) on clean shutdown
                    let cfg = state.runtime.load().config.dhcp.clone();
                    if cfg.is_ra_enabled() {
                        let resolved = resolve_v6_ranges(&cfg);
                        let cur_ifindex = cfg
                            .effective_v6_interface()
                            .and_then(read_iface_ifindex)
                            .unwrap_or(0);
                        let all_nodes = SocketAddr::V6(SocketAddrV6::new(all_nodes_ip, 0, 0, cur_ifindex));
                        let (pkt, dst) = send_ra(&cfg, &resolved, &[], Some(0), all_nodes);
                        let _ = async_sock.send_to(&pkt, dst).await;
                    }
                    break;
                }
            }
        }
    });
}
