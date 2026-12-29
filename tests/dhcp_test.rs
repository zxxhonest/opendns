use opendns::config::{Config, DhcpV6Range, Ipv6RangeMode};
use opendns::dhcp::leases::LeaseStore;
use opendns::dhcp::packet_v4::{
    DhcpV4MessageType, DhcpV4Packet, DHCP_MAGIC_COOKIE, OPT_HOSTNAME, OPT_MESSAGE_TYPE,
    OPT_REQUESTED_IP, OPT_SERVER_ID,
};
use opendns::dhcp::packet_v6::{
    server_duid_ll, DhcpV6Packet, MSG_ADVERTISE, MSG_INFORMATION_REQUEST, MSG_REPLY, MSG_REQUEST,
    MSG_SOLICIT, OPT6_CLIENTID, OPT6_CLIENT_FQDN, OPT6_DNS_SERVERS, OPT6_DOMAIN_LIST, OPT6_IA_NA,
    OPT6_RAPID_COMMIT,
};
use opendns::dhcp::iface::ResolvedV6Range;
use opendns::dhcp::ra::{
    build_router_advertisement, build_router_advertisement_with_resolved, derive_eui64_ipv6,
    icmpv6_checksum, is_router_solicitation, ICMPV6_TYPE_RA, ND_OPT_DNSSL, ND_OPT_MTU,
    ND_OPT_PREFIX_INFO, ND_OPT_RDNSS, ND_OPT_SOURCE_LLA,
};
use opendns::dhcp::v4::handle_v4_packet;
use opendns::dhcp::v6::handle_v6_packet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use tempfile::TempDir;

fn make_v4_request(
    msg_type: DhcpV4MessageType,
    mac: [u8; 6],
    hostname: Option<&str>,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut chaddr = [0u8; 16];
    chaddr[..6].copy_from_slice(&mac);
    let mut pkt = DhcpV4Packet {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 0x12345678,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        chaddr,
        options: vec![(OPT_MESSAGE_TYPE, vec![msg_type as u8])],
    };
    if let Some(h) = hostname {
        pkt.push_str(OPT_HOSTNAME, h);
    }
    if let Some(ip) = requested_ip {
        pkt.push_ip(OPT_REQUESTED_IP, ip);
    }
    if let Some(sid) = server_id {
        pkt.push_ip(OPT_SERVER_ID, sid);
    }
    let bytes = pkt.serialize();
    assert_eq!(&bytes[236..240], &DHCP_MAGIC_COOKIE);
    bytes
}

#[test]
fn test_dhcpv4_dora_persistence_and_auto_dns() {
    let dir = TempDir::new().unwrap();
    let conf = r#"
domain=home.lan
dhcp-authoritative
dhcp-server-ip=192.168.10.1
dhcp-range=192.168.10.100,192.168.10.150,255.255.255.0,1h
dhcp-option=3,192.168.10.1
dhcp-option=6,192.168.10.1
dhcp-host=aa:bb:cc:dd:ee:01,nas,192.168.10.20,2h
dhcp-range=fd00:10::,slaac,ra-names,64,12h
"#;
    let (cfg, _) = Config::validate_str(conf, Path::new(".")).unwrap();
    let store = LeaseStore::new();

    // Dynamic client DORA
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let disc = make_v4_request(DhcpV4MessageType::Discover, mac, Some("myphone"), None, None);
    let offer_raw = handle_v4_packet(&disc, &cfg.dhcp, &store).unwrap().bytes;
    let offer = DhcpV4Packet::parse(&offer_raw).unwrap();
    assert_eq!(offer.message_type(), Some(DhcpV4MessageType::Offer));
    assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 168, 10, 100));

    let req = make_v4_request(
        DhcpV4MessageType::Request,
        mac,
        Some("myphone"),
        Some(offer.yiaddr),
        Some(Ipv4Addr::new(192, 168, 10, 1)),
    );
    let ack_reply = handle_v4_packet(&req, &cfg.dhcp, &store).unwrap();
    assert!(ack_reply.persist);
    let ack = DhcpV4Packet::parse(&ack_reply.bytes).unwrap();
    assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
    assert_eq!(ack.yiaddr, Ipv4Addr::new(192, 168, 10, 100));

    // Auto-registered local DNS (A + EUI-64 ra-names AAAA) and PTR!
    let (v4s, v6s, _ttl, src) = store
        .lookup_dns_host("myphone.home.lan", &cfg.dhcp)
        .expect("expected auto-registered DNS record");
    assert_eq!(v4s, vec![Ipv4Addr::new(192, 168, 10, 100)]);
    let expected_slaac =
        derive_eui64_ipv6("fd00:10::".parse().unwrap(), 64, mac).unwrap();
    assert_eq!(v6s, vec![expected_slaac]);
    assert_eq!(src, "dhcp:ra-names");

    let (ptr_name, _) = store
        .lookup_dns_ptr("100.10.168.192.in-addr.arpa", &cfg.dhcp)
        .unwrap();
    assert_eq!(ptr_name, "myphone.home.lan");

    // Static host binding
    let nas_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let nas_disc = make_v4_request(DhcpV4MessageType::Discover, nas_mac, None, None, None);
    let nas_offer = DhcpV4Packet::parse(&handle_v4_packet(&nas_disc, &cfg.dhcp, &store).unwrap().bytes).unwrap();
    assert_eq!(nas_offer.yiaddr, Ipv4Addr::new(192, 168, 10, 20));

    // Persistence round-trip
    let lease_file = dir.path().join("dhcp.leases");
    let saved = store.save_to_file(&lease_file).unwrap();
    assert_eq!(saved, 1);
    let store2 = LeaseStore::new();
    let (v4_cnt, v6_cnt) = store2.load_from_file(&lease_file).unwrap();
    assert_eq!((v4_cnt, v6_cnt), (1, 0));
    assert!(store2.lookup_dns_host("myphone.home.lan", &cfg.dhcp).is_some());
}

#[test]
fn test_dhcpv6_stateful_rapid_commit_and_stateless() {
    let conf = r#"
domain=home.lan
dhcp-range=fd00:20::100,fd00:20::1ff,64,12h
dhcp-option=option6:dns-server,[fd00:20::1]
dhcp-option=option6:domain-search,home.lan
"#;
    let (cfg, _) = Config::validate_str(conf, Path::new(".")).unwrap();
    let store = LeaseStore::new();
    let server_duid = server_duid_ll([0x02, 0x00, 0x4f, 0x44, 0x4e, 0x53]);
    let client_duid = vec![0, 3, 0, 1, 0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33];

    // 1. Stateless INFORMATION_REQUEST -> REPLY with DNS + Search list
    let info_req = DhcpV6Packet {
        msg_type: MSG_INFORMATION_REQUEST,
        tx_id: [1, 2, 3],
        options: vec![(OPT6_CLIENTID, client_duid.clone())],
    };
    let info_reply =
        DhcpV6Packet::parse(&handle_v6_packet(&info_req.serialize(), &cfg.dhcp, &store, &server_duid).unwrap().bytes)
            .unwrap();
    assert_eq!(info_reply.msg_type, MSG_REPLY);
    assert!(info_reply.has_option(OPT6_DNS_SERVERS));
    assert!(info_reply.has_option(OPT6_DOMAIN_LIST));

    // 2. Stateful SOLICIT (without Rapid Commit) -> ADVERTISE
    let mut ia_na = Vec::new();
    ia_na.extend_from_slice(&42u32.to_be_bytes());
    ia_na.extend_from_slice(&0u32.to_be_bytes());
    ia_na.extend_from_slice(&0u32.to_be_bytes());
    let mut fqdn_opt = vec![0u8, 6];
    fqdn_opt.extend_from_slice(b"laptop");
    fqdn_opt.push(0);

    let solicit = DhcpV6Packet {
        msg_type: MSG_SOLICIT,
        tx_id: [4, 5, 6],
        options: vec![
            (OPT6_CLIENTID, client_duid.clone()),
            (OPT6_IA_NA, ia_na.clone()),
            (OPT6_CLIENT_FQDN, fqdn_opt.clone()),
        ],
    };
    let adv =
        DhcpV6Packet::parse(&handle_v6_packet(&solicit.serialize(), &cfg.dhcp, &store, &server_duid).unwrap().bytes)
            .unwrap();
    assert_eq!(adv.msg_type, MSG_ADVERTISE);
    let offered_ip = adv.ia_nas()[0].requested_ip.unwrap();
    assert_eq!(offered_ip, "fd00:20::100".parse::<Ipv6Addr>().unwrap());

    // 3. Stateful REQUEST -> REPLY + commit + auto DNS AAAA
    let req = DhcpV6Packet {
        msg_type: MSG_REQUEST,
        tx_id: [7, 8, 9],
        options: vec![
            (OPT6_CLIENTID, client_duid.clone()),
            (OPT6_IA_NA, ia_na.clone()),
            (OPT6_CLIENT_FQDN, fqdn_opt),
        ],
    };
    let rep = handle_v6_packet(&req.serialize(), &cfg.dhcp, &store, &server_duid).unwrap();
    assert!(rep.persist);
    let rep_pkt = DhcpV6Packet::parse(&rep.bytes).unwrap();
    assert_eq!(rep_pkt.msg_type, MSG_REPLY);
    let (_v4s, v6s, _ttl, _src) = store.lookup_dns_host("laptop.home.lan", &cfg.dhcp).unwrap();
    assert_eq!(v6s, vec![offered_ip]);

    // 4. Rapid Commit SOLICIT -> immediate REPLY
    let mut rc_client = client_duid;
    rc_client[9] = 0x44;
    let rc_solicit = DhcpV6Packet {
        msg_type: MSG_SOLICIT,
        tx_id: [9, 9, 9],
        options: vec![
            (OPT6_CLIENTID, rc_client),
            (OPT6_IA_NA, ia_na),
            (OPT6_RAPID_COMMIT, Vec::new()),
        ],
    };
    let rc_reply =
        DhcpV6Packet::parse(&handle_v6_packet(&rc_solicit.serialize(), &cfg.dhcp, &store, &server_duid).unwrap().bytes)
            .unwrap();
    assert_eq!(rc_reply.msg_type, MSG_REPLY);
    assert!(rc_reply.has_option(OPT6_RAPID_COMMIT));
}

#[test]
fn test_ipv6_ra_slaac_packet_and_checksum() {
    let mut cfg = Config::default().dhcp;
    cfg.enable_ra = true;
    cfg.mtu = Some(1500);
    cfg.ra_interval_secs = 300;
    cfg.ra_router_lifetime_secs = 1800;
    cfg.domain = Some("lan".to_string());
    cfg.dns_v6 = vec!["fd00:1::1".parse().unwrap()];
    cfg.v6_ranges.push(DhcpV6Range {
        start: "fd00:1::".parse().unwrap(),
        end: Some("fd00:1::1ff".parse().unwrap()),
        prefix_len: 64,
        mode: Ipv6RangeMode::SlaacStateful,
        ra_names: true,
        lease_secs: 43_200,
        constructor: None,
    });

    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let pkt = build_router_advertisement(&cfg, None, Some(mac));
    assert_eq!(pkt[0], ICMPV6_TYPE_RA);
    assert_eq!(pkt[1], 0);
    assert_eq!(pkt[4], 64); // Cur Hop Limit
    assert_eq!(pkt[5] & 0xC0, 0xC0); // M=1, O=1 for SlaacStateful

    // Walk ND options and verify presence of Source LLA, MTU, Prefix Info (L=1, A=1), RDNSS, DNSSL
    let mut i = 16usize;
    let mut seen = Vec::new();
    while i < pkt.len() {
        let opt_type = pkt[i];
        let opt_len_bytes = (pkt[i + 1] as usize) * 8;
        assert!(opt_len_bytes > 0 && i + opt_len_bytes <= pkt.len());
        if opt_type == ND_OPT_PREFIX_INFO {
            assert_eq!(pkt[i + 2], 64); // prefix_len
            assert_eq!(pkt[i + 3] & 0xC0, 0xC0); // L=1, A=1
        }
        seen.push(opt_type);
        i += opt_len_bytes;
    }
    assert!(seen.contains(&ND_OPT_SOURCE_LLA));
    assert!(seen.contains(&ND_OPT_MTU));
    assert!(seen.contains(&ND_OPT_PREFIX_INFO));
    assert!(seen.contains(&ND_OPT_RDNSS));
    assert!(seen.contains(&ND_OPT_DNSSL));

    // Verify RFC 4443 checksum helper & RS detection
    let csum = icmpv6_checksum(
        "fe80::1".parse().unwrap(),
        "ff02::1".parse().unwrap(),
        &pkt,
    );
    let mut with_csum = pkt.clone();
    with_csum[2..4].copy_from_slice(&csum.to_be_bytes());
    assert_eq!(
        icmpv6_checksum(
            "fe80::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            &with_csum
        ),
        0
    );
    assert!(is_router_solicitation(&[133, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!is_router_solicitation(&pkt));
}

#[test]
fn test_ipv6_constructor_ra_stateless_and_pppoe_prefix_change() {
    let conf = r#"
dhcp-range=::,constructor:homelan,ra-stateless
enable-ra
"#;
    let (cfg, _) = Config::validate_str(conf, Path::new(".")).unwrap();
    assert_eq!(cfg.dhcp.v6_ranges.len(), 1);
    let r = &cfg.dhcp.v6_ranges[0];
    assert_eq!(r.mode, Ipv6RangeMode::RaStateless);
    assert_eq!(r.constructor.as_deref(), Some("homelan"));
    assert!(r.mode.flag_a());
    assert!(r.mode.flag_o());
    assert!(!r.mode.flag_m());
    assert_eq!(cfg.dhcp.effective_v6_interface(), Some("homelan"));

    // When constructor has not yet resolved any prefix, RA must never advertise `::/64`
    let empty_pkt = build_router_advertisement_with_resolved(&cfg.dhcp, &[], &[], &[], None, None);
    let mut i = 16usize;
    while i < empty_pkt.len() {
        let opt_type = empty_pkt[i];
        let opt_len = (empty_pkt[i + 1] as usize) * 8;
        assert_ne!(opt_type, ND_OPT_PREFIX_INFO, "must not advertise ::/64");
        i += opt_len;
    }

    // Active PPPoE prefix + vanished previous prefix + auto-resolved RDNSS
    let new_pfx: Ipv6Addr = "240e:390:1234:5600::".parse().unwrap();
    let old_pfx: Ipv6Addr = "240e:390:aaaa:bb00::".parse().unwrap();
    let dns_ip: Ipv6Addr = "240e:390:1234:5600::1".parse().unwrap();
    let resolved = vec![ResolvedV6Range {
        range: DhcpV6Range {
            start: new_pfx,
            end: None,
            prefix_len: 64,
            mode: Ipv6RangeMode::RaStateless,
            ra_names: false,
            lease_secs: 43_200,
            constructor: Some("homelan".into()),
        },
        deprecated: false,
    }];
    let pkt = build_router_advertisement_with_resolved(
        &cfg.dhcp,
        &resolved,
        &[(old_pfx, 64)],
        &[dns_ip],
        None,
        None,
    );
    assert_eq!(pkt[0], ICMPV6_TYPE_RA);
    assert_eq!(pkt[5] & 0xC0, 0x40); // M=0, O=1 for ra-stateless

    let mut saw_new = false;
    let mut saw_old_dep = false;
    let mut saw_rdnss = false;
    let mut idx = 16usize;
    while idx < pkt.len() {
        let opt_type = pkt[idx];
        let opt_len = (pkt[idx + 1] as usize) * 8;
        assert!(opt_len > 0 && idx + opt_len <= pkt.len());
        if opt_type == ND_OPT_PREFIX_INFO {
            let pflags = pkt[idx + 3];
            let valid = u32::from_be_bytes(pkt[idx + 4..idx + 8].try_into().unwrap());
            let preferred = u32::from_be_bytes(pkt[idx + 8..idx + 12].try_into().unwrap());
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[idx + 16..idx + 32]);
            let advertised = Ipv6Addr::from(octets);
            if advertised == new_pfx {
                assert_eq!(pflags & 0xC0, 0xC0); // L=1, A=1
                assert!(valid > 0 && preferred > 0);
                saw_new = true;
            } else if advertised == old_pfx {
                assert_eq!(valid, 0);
                assert_eq!(preferred, 0);
                saw_old_dep = true;
            }
        } else if opt_type == ND_OPT_RDNSS {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[idx + 8..idx + 24]);
            if Ipv6Addr::from(octets) == dns_ip {
                saw_rdnss = true;
            }
        }
        idx += opt_len;
    }
    assert!(saw_new, "expected active PPPoE prefix in RA");
    assert!(saw_old_dep, "expected vanished PPPoE prefix deprecated in RA");
    assert!(saw_rdnss, "expected resolved RDNSS in RA");
}
