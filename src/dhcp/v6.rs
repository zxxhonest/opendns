use super::iface::resolve_v6_dns_servers;
use super::leases::LeaseStore;
use super::packet_v6::{
    build_ia_na_status, build_ia_na_with_addr, build_status_option, encode_dns_search_list,
    extract_mac_from_duid, server_duid_ll, DhcpV6Packet, MSG_ADVERTISE, MSG_CONFIRM, MSG_DECLINE,
    MSG_INFORMATION_REQUEST, MSG_REBIND, MSG_RELEASE, MSG_RENEW, MSG_REPLY, MSG_REQUEST,
    MSG_SOLICIT, OPT6_CLIENTID, OPT6_DNS_SERVERS, OPT6_DOMAIN_LIST, OPT6_PREFERENCE,
    OPT6_RAPID_COMMIT, OPT6_SERVERID, STATUS6_NO_ADDRS_AVAIL, STATUS6_SUCCESS,
};
use crate::config::DhcpConfig;
use crate::dns::handler::AppState;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub struct DhcpV6Reply {
    pub bytes: Vec<u8>,
    pub persist: bool,
}

pub fn handle_v6_packet(
    raw: &[u8],
    cfg: &DhcpConfig,
    store: &LeaseStore,
    server_duid: &[u8],
) -> Option<DhcpV6Reply> {
    if !cfg.is_v6_enabled() {
        return None;
    }
    let req = DhcpV6Packet::parse(raw)?;
    let client_duid = req.client_duid();

    // If client explicitly targeted another server ID, ignore
    if let Some(target_sid) = req.server_duid() {
        if target_sid != server_duid {
            return None;
        }
    }

    let mut options: Vec<(u16, Vec<u8>)> = vec![(OPT6_SERVERID, server_duid.to_vec())];
    if let Some(ref cd) = client_duid {
        options.push((OPT6_CLIENTID, cd.clone()));
    }

    let fqdn = req.client_fqdn();
    let mut persist = false;

    let msg_type = match req.msg_type {
        MSG_INFORMATION_REQUEST => {
            append_v6_dns_options(&mut options, cfg);
            store.v6_info_replies.fetch_add(1, Ordering::Relaxed);
            MSG_REPLY
        }
        MSG_SOLICIT => {
            store.v6_solicits.fetch_add(1, Ordering::Relaxed);
            let cd = client_duid?;
            let mac = extract_mac_from_duid(&cd);
            let rapid_commit = req.has_option(OPT6_RAPID_COMMIT);
            let mut assigned_any = false;

            for ia in req.ia_nas() {
                if let Some((ip, lease_secs, is_static)) =
                    store.allocate_v6(&cd, ia.iaid, mac.as_ref(), ia.requested_ip, cfg)
                {
                    assigned_any = true;
                    if rapid_commit {
                        store.commit_v6(
                            ip,
                            cd.clone(),
                            ia.iaid,
                            mac,
                            fqdn.clone(),
                            lease_secs,
                            is_static,
                        );
                        persist = true;
                    }
                    let preferred = if lease_secs == u32::MAX {
                        u32::MAX
                    } else {
                        lease_secs / 2
                    };
                    options.push(build_ia_na_with_addr(ia.iaid, ip, preferred.max(60), lease_secs));
                } else {
                    options.push(build_ia_na_status(
                        ia.iaid,
                        STATUS6_NO_ADDRS_AVAIL,
                        "No addresses available",
                    ));
                }
            }
            append_v6_dns_options(&mut options, cfg);
            options.push((OPT6_PREFERENCE, vec![255]));
            if rapid_commit && assigned_any {
                options.push((OPT6_RAPID_COMMIT, Vec::new()));
                store.v6_replies.fetch_add(1, Ordering::Relaxed);
                MSG_REPLY
            } else {
                MSG_ADVERTISE
            }
        }
        MSG_REQUEST | MSG_RENEW | MSG_REBIND | MSG_CONFIRM => {
            let cd = client_duid?;
            let mac = extract_mac_from_duid(&cd);
            for ia in req.ia_nas() {
                if let Some((ip, lease_secs, is_static)) =
                    store.allocate_v6(&cd, ia.iaid, mac.as_ref(), ia.requested_ip, cfg)
                {
                    store.commit_v6(
                        ip,
                        cd.clone(),
                        ia.iaid,
                        mac,
                        fqdn.clone(),
                        lease_secs,
                        is_static,
                    );
                    persist = true;
                    let preferred = if lease_secs == u32::MAX {
                        u32::MAX
                    } else {
                        lease_secs / 2
                    };
                    options.push(build_ia_na_with_addr(ia.iaid, ip, preferred.max(60), lease_secs));
                } else {
                    options.push(build_ia_na_status(
                        ia.iaid,
                        STATUS6_NO_ADDRS_AVAIL,
                        "No addresses available",
                    ));
                }
            }
            append_v6_dns_options(&mut options, cfg);
            store.v6_replies.fetch_add(1, Ordering::Relaxed);
            MSG_REPLY
        }
        MSG_RELEASE | MSG_DECLINE => {
            if let Some(cd) = client_duid {
                for ia in req.ia_nas() {
                    if let Some(ip) = ia.requested_ip {
                        if store.release_v6(&cd, ia.iaid, ip) {
                            persist = true;
                        }
                    }
                }
            }
            options.push(build_status_option(STATUS6_SUCCESS, "OK"));
            store.v6_replies.fetch_add(1, Ordering::Relaxed);
            MSG_REPLY
        }
        _ => return None,
    };

    let reply = DhcpV6Packet {
        msg_type,
        tx_id: req.tx_id,
        options,
    };
    Some(DhcpV6Reply {
        bytes: reply.serialize(),
        persist,
    })
}

fn append_v6_dns_options(options: &mut Vec<(u16, Vec<u8>)>, cfg: &DhcpConfig) {
    let dns_v6 = resolve_v6_dns_servers(cfg);
    if !dns_v6.is_empty() {
        let mut buf = Vec::with_capacity(dns_v6.len() * 16);
        for ip in &dns_v6 {
            buf.extend_from_slice(&ip.octets());
        }
        options.push((OPT6_DNS_SERVERS, buf));
    }
    let search = cfg.effective_v6_search_domains();
    if !search.is_empty() {
        let encoded = encode_dns_search_list(&search);
        if !encoded.is_empty() {
            options.push((OPT6_DOMAIN_LIST, encoded));
        }
    }
}

pub fn bind_dhcpv6_socket(port: u16, interface: Option<&str>) -> anyhow::Result<UdpSocket> {
    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_only_v6(true);
    if port == 547 {
        // Join All_DHCP_Relay_Agents_and_Servers multicast group (ff02::1:2)
        #[cfg(target_os = "linux")]
        let ifindex = interface
            .and_then(super::iface::read_iface_ifindex)
            .unwrap_or(0);
        #[cfg(not(target_os = "linux"))]
        let ifindex = 0u32;
        let mcast: Ipv6Addr = "ff02::1:2".parse()?;
        if let Err(e) = sock.join_multicast_v6(&mcast, ifindex) {
            tracing::debug!("DHCPv6 join_multicast_v6(ff02::1:2) failed: {e}");
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(iface) = interface {
        if let Err(e) = sock.bind_device(Some(iface.as_bytes())) {
            tracing::warn!("DHCPv6 SO_BINDTODEVICE({iface}) failed: {e}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = interface;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V6(bind_addr).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

pub fn spawn_dhcpv6_server(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    let (enabled, port, iface) = {
        let rt = state.runtime.load();
        (
            rt.config.dhcp.is_v6_enabled(),
            rt.config.dhcp.v6_port,
            rt.config
                .dhcp
                .effective_v6_interface()
                .map(str::to_string),
        )
    };
    if !enabled {
        state.dhcp.leases.set_v6_status("disabled");
        return;
    }

    let socket = match bind_dhcpv6_socket(port, iface.as_deref()) {
        Ok(s) => {
            let bound = s.local_addr().map(|a| a.port()).unwrap_or(port);
            state.dhcp.leases.set_v6_status(format!("active:{bound}"));
            tracing::info!("DHCPv6 server listening on [::]:{bound}");
            s
        }
        Err(e) => {
            tracing::warn!("DHCPv6 server failed to bind port {port}: {e}");
            state.dhcp.leases.set_v6_status(format!("error: {e}"));
            return;
        }
    };

    let server_duid = server_duid_ll([0x02, 0x00, 0x4f, 0x44, 0x4e, 0x53]); // locally administered "ODNS"

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                res = socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = res else { continue };
                    let cfg = state.runtime.load().config.dhcp.clone();
                    if let Some(reply) =
                        handle_v6_packet(&buf[..len], &cfg, &state.dhcp.leases, &server_duid)
                    {
                        if !reply.bytes.is_empty() {
                            let dest = if port == 547 {
                                SocketAddr::V6(SocketAddrV6::new(
                                    match peer {
                                        SocketAddr::V6(v6) => *v6.ip(),
                                        SocketAddr::V4(_) => continue,
                                    },
                                    546,
                                    0,
                                    0,
                                ))
                            } else {
                                peer
                            };
                            let _ = socket.send_to(&reply.bytes, dest).await;
                        }
                        if reply.persist {
                            if let Some(path) = cfg.lease_file {
                                let leases = state.dhcp.leases.clone();
                                tokio::task::spawn_blocking(move || {
                                    let _ = leases.save_to_file(&path);
                                });
                            }
                        }
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    });
}
