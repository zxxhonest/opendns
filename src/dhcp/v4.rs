use super::leases::LeaseStore;
use super::packet_v4::{
    DhcpV4MessageType, DhcpV4Packet, OPT_BROADCAST, OPT_DNS_SERVER, OPT_DOMAIN_NAME, OPT_LEASE_TIME,
    OPT_MESSAGE_TYPE, OPT_MTU, OPT_NTP_SERVER, OPT_REBINDING_TIME, OPT_RENEWAL_TIME, OPT_ROUTER,
    OPT_SERVER_ID, OPT_SUBNET_MASK,
};
use crate::config::DhcpConfig;
use crate::dns::handler::AppState;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub struct DhcpV4Reply {
    pub bytes: Vec<u8>,
    pub persist: bool,
    pub target_hint: ReplyTarget,
}

pub enum ReplyTarget {
    Broadcast,
    Unicast(Ipv4Addr),
    Relay(Ipv4Addr),
}

pub fn handle_v4_packet(raw: &[u8], cfg: &DhcpConfig, store: &LeaseStore) -> Option<DhcpV4Reply> {
    if !cfg.is_v4_enabled() {
        return None;
    }
    let req = DhcpV4Packet::parse(raw)?;
    if req.op != 1 {
        return None; // Only handle BOOTREQUEST
    }
    let msg_type = req.message_type()?;
    let mac = req.mac();
    let hostname = req.hostname();
    let server_ip = cfg.effective_v4_server_ip();
    let target_hint = if !req.giaddr.is_unspecified() {
        ReplyTarget::Relay(req.giaddr)
    } else if req.is_broadcast_flag() || req.ciaddr.is_unspecified() {
        ReplyTarget::Broadcast
    } else {
        ReplyTarget::Unicast(req.ciaddr)
    };

    match msg_type {
        DhcpV4MessageType::Discover => {
            store.v4_discovers.fetch_add(1, Ordering::Relaxed);
            let requested = req.requested_ip();
            let (yiaddr, lease_secs, _is_static) =
                store.offer_or_allocate_v4(&mac, hostname.as_deref(), requested, cfg)?;
            let mut reply = build_reply_base(&req, DhcpV4MessageType::Offer, yiaddr, server_ip);
            append_common_v4_options(&mut reply, yiaddr, lease_secs, cfg, server_ip);
            store.v4_offers.fetch_add(1, Ordering::Relaxed);
            Some(DhcpV4Reply {
                bytes: reply.serialize(),
                persist: false,
                target_hint,
            })
        }
        DhcpV4MessageType::Request => {
            let sid = req.server_id();
            if let Some(id) = sid {
                if id != server_ip {
                    return None; // Client selected a different DHCP server
                }
            }
            let req_ip = req.requested_ip().or_else(|| {
                if !req.ciaddr.is_unspecified() {
                    Some(req.ciaddr)
                } else {
                    None
                }
            });

            if let Some((allocated_ip, lease_secs, is_static)) =
                store.offer_or_allocate_v4(&mac, hostname.as_deref(), req_ip, cfg)
            {
                let acceptable = match req_ip {
                    Some(wanted) => wanted == allocated_ip,
                    None => true,
                };
                if acceptable {
                    store.commit_v4(
                        allocated_ip,
                        mac,
                        req.client_id(),
                        hostname,
                        lease_secs,
                        is_static,
                    );
                    let mut reply =
                        build_reply_base(&req, DhcpV4MessageType::Ack, allocated_ip, server_ip);
                    append_common_v4_options(&mut reply, allocated_ip, lease_secs, cfg, server_ip);
                    store.v4_acks.fetch_add(1, Ordering::Relaxed);
                    return Some(DhcpV4Reply {
                        bytes: reply.serialize(),
                        persist: true,
                        target_hint,
                    });
                }
            }

            // Send NAK if authoritative or client explicitly targeted us
            if cfg.authoritative || sid == Some(server_ip) {
                let mut reply =
                    build_reply_base(&req, DhcpV4MessageType::Nak, Ipv4Addr::UNSPECIFIED, server_ip);
                reply.push_ip(OPT_SERVER_ID, server_ip);
                store.v4_naks.fetch_add(1, Ordering::Relaxed);
                return Some(DhcpV4Reply {
                    bytes: reply.serialize(),
                    persist: false,
                    target_hint: ReplyTarget::Broadcast,
                });
            }
            None
        }
        DhcpV4MessageType::Release => {
            let ip = req.ciaddr;
            if !ip.is_unspecified() && store.release_v4(&mac, ip) {
                store.v4_releases.fetch_add(1, Ordering::Relaxed);
                return Some(DhcpV4Reply {
                    bytes: Vec::new(),
                    persist: true,
                    target_hint,
                });
            }
            None
        }
        DhcpV4MessageType::Decline => {
            if let Some(ip) = req.requested_ip() {
                store.decline_v4(ip);
            }
            None
        }
        DhcpV4MessageType::Inform => {
            let mut reply =
                build_reply_base(&req, DhcpV4MessageType::Ack, Ipv4Addr::UNSPECIFIED, server_ip);
            reply.ciaddr = req.ciaddr;
            append_inform_options(&mut reply, cfg, server_ip);
            store.v4_acks.fetch_add(1, Ordering::Relaxed);
            Some(DhcpV4Reply {
                bytes: reply.serialize(),
                persist: false,
                target_hint,
            })
        }
        _ => None,
    }
}

fn build_reply_base(
    req: &DhcpV4Packet,
    msg_type: DhcpV4MessageType,
    yiaddr: Ipv4Addr,
    server_ip: Ipv4Addr,
) -> DhcpV4Packet {
    DhcpV4Packet {
        op: 2, // BOOTREPLY
        htype: req.htype,
        hlen: req.hlen,
        hops: 0,
        xid: req.xid,
        secs: 0,
        flags: req.flags,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr,
        siaddr: server_ip,
        giaddr: req.giaddr,
        chaddr: req.chaddr,
        options: vec![(OPT_MESSAGE_TYPE, vec![msg_type as u8])],
    }
}

fn append_common_v4_options(
    reply: &mut DhcpV4Packet,
    ip: Ipv4Addr,
    lease_secs: u32,
    cfg: &DhcpConfig,
    server_ip: Ipv4Addr,
) {
    let netmask = LeaseStore::find_v4_range_for_ip(cfg, ip)
        .map(|r| cfg.effective_v4_netmask(r))
        .or(cfg.netmask_override)
        .unwrap_or(Ipv4Addr::new(255, 255, 255, 0));

    let bcast = Ipv4Addr::from(u32::from(ip) | !u32::from(netmask));

    reply.push_ip(OPT_SERVER_ID, server_ip);
    reply.push_u32(OPT_LEASE_TIME, lease_secs);
    if lease_secs != u32::MAX {
        reply.push_u32(OPT_RENEWAL_TIME, lease_secs / 2);
        reply.push_u32(OPT_REBINDING_TIME, (lease_secs as u64 * 7 / 8) as u32);
    }
    reply.push_ip(OPT_SUBNET_MASK, netmask);
    reply.push_ip(OPT_BROADCAST, bcast);
    append_inform_options(reply, cfg, server_ip);
}

fn append_inform_options(reply: &mut DhcpV4Packet, cfg: &DhcpConfig, server_ip: Ipv4Addr) {
    if !cfg.routers.is_empty() {
        reply.push_ips(OPT_ROUTER, &cfg.routers);
    } else {
        reply.push_ips(OPT_ROUTER, &[server_ip]);
    }
    if !cfg.dns_v4.is_empty() {
        reply.push_ips(OPT_DNS_SERVER, &cfg.dns_v4);
    } else {
        reply.push_ips(OPT_DNS_SERVER, &[server_ip]);
    }
    if let Some(ref dom) = cfg.domain {
        reply.push_str(OPT_DOMAIN_NAME, dom);
    }
    if !cfg.ntp_servers.is_empty() {
        reply.push_ips(OPT_NTP_SERVER, &cfg.ntp_servers);
    }
    if let Some(mtu) = cfg.mtu {
        reply.push_u16(OPT_MTU, mtu);
    }
}

pub fn bind_dhcpv4_socket(port: u16, interface: Option<&str>) -> anyhow::Result<UdpSocket> {
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_broadcast(true);
    #[cfg(target_os = "linux")]
    if let Some(iface) = interface {
        if let Err(e) = sock.bind_device(Some(iface.as_bytes())) {
            tracing::warn!("DHCPv4 SO_BINDTODEVICE({iface}) failed: {e}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = interface;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(bind_addr).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

pub fn spawn_dhcpv4_server(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    let (enabled, port, iface) = {
        let rt = state.runtime.load();
        (
            rt.config.dhcp.is_v4_enabled(),
            rt.config.dhcp.v4_port,
            rt.config.dhcp.interface.clone(),
        )
    };
    if !enabled {
        state.dhcp.leases.set_v4_status("disabled");
        return;
    }

    let socket = match bind_dhcpv4_socket(port, iface.as_deref()) {
        Ok(s) => {
            let bound = s.local_addr().map(|a| a.port()).unwrap_or(port);
            state.dhcp.leases.set_v4_status(format!("active:{bound}"));
            tracing::info!("DHCPv4 server listening on 0.0.0.0:{bound}");
            s
        }
        Err(e) => {
            tracing::warn!("DHCPv4 server failed to bind port {port}: {e}");
            state
                .dhcp
                .leases
                .set_v4_status(format!("error: {e}"));
            return;
        }
    };

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                res = socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = res else { continue };
                    let cfg = state.runtime.load().config.dhcp.clone();
                    if let Some(reply) = handle_v4_packet(&buf[..len], &cfg, &state.dhcp.leases) {
                        if !reply.bytes.is_empty() {
                            let dest = if port == 67 {
                                match reply.target_hint {
                                    ReplyTarget::Relay(gi) => SocketAddr::V4(SocketAddrV4::new(gi, 67)),
                                    ReplyTarget::Broadcast => {
                                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                                    }
                                    ReplyTarget::Unicast(ip) => SocketAddr::V4(SocketAddrV4::new(ip, 68)),
                                }
                            } else {
                                // Custom unprivileged port (testing/dev): echo straight back to peer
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
