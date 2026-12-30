use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use opendns::cache::entry::CacheKey;
use opendns::config::Config;
use opendns::dns::handler::AppState;
use opendns::dns::{bind_dns_listeners, spawn_dns_servers};
use opendns::web::spawn_webui_server;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

async fn spawn_mock_upstream(
    reply_ip: Arc<AtomicU32>,
    hit_counter: Arc<AtomicUsize>,
    ttl: u32,
) -> (SocketAddr, watch::Sender<bool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                res = sock.recv_from(&mut buf) => {
                    let Ok((len, peer)) = res else { continue };
                    hit_counter.fetch_add(1, Ordering::Relaxed);
                    let Ok(req) = Message::from_vec(&buf[..len]) else { continue };
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    resp.set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        let ip = Ipv4Addr::from(reply_ip.load(Ordering::Relaxed));
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                ttl,
                                RData::A(A(ip)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = sock.send_to(&wire, peer).await;
                    }
                }
                _ = rx.changed() => break,
            }
        }
    });

    (addr, tx)
}

async fn send_udp_query(server: SocketAddr, domain: &str, qtype: RecordType) -> (Message, Duration) {
    let mut msg = Message::new();
    msg.set_id(rand::random::<u16>());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    msg.add_query(Query::query(Name::from_str(&fqdn).unwrap(), qtype));
    let wire = msg.to_vec().unwrap();

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let started = Instant::now();
    sock.send_to(&wire, server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    (Message::from_vec(&buf[..n]).unwrap(), elapsed)
}

async fn send_tcp_query(server: SocketAddr, domain: &str, qtype: RecordType) -> Message {
    let mut msg = Message::new();
    msg.set_id(rand::random::<u16>());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(
        Name::from_str(&format!("{domain}.")).unwrap(),
        qtype,
    ));
    let wire = msg.to_vec().unwrap();

    let mut stream = TcpStream::connect(server).await.unwrap();
    let len = (wire.len() as u16).to_be_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(&wire).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp_len = [0u8; 2];
    stream.read_exact(&mut resp_len).await.unwrap();
    let mut resp = vec![0u8; u16::from_be_bytes(resp_len) as usize];
    stream.read_exact(&mut resp).await.unwrap();
    Message::from_vec(&resp).unwrap()
}

fn first_ipv4(msg: &Message) -> Option<Ipv4Addr> {
    msg.answers().iter().find_map(|r| match r.data() {
        Some(RData::A(a)) => Some(a.0),
        _ => None,
    })
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).await.unwrap();
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = buf.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
    (status, body)
}

async fn http_request(addr: SocketAddr, method: &str, path: &str, json_body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = match json_body {
        Some(body) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).await.unwrap();
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = buf.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
    (status, body)
}

async fn http_post_json(addr: SocketAddr, path: &str, json_body: &str) -> (u16, String) {
    http_request(addr, "POST", path, Some(json_body)).await
}

#[tokio::test]
async fn test_end_to_end_routing_optimistic_cache_and_webui() {
    let dir = TempDir::new().unwrap();
    let cn_ip = Arc::new(AtomicU32::new(u32::from(Ipv4Addr::new(1, 1, 1, 10))));
    let overseas_ip = Arc::new(AtomicU32::new(u32::from(Ipv4Addr::new(8, 8, 8, 10))));
    let cn_hits = Arc::new(AtomicUsize::new(0));
    let overseas_hits = Arc::new(AtomicUsize::new(0));

    let (cn_addr, cn_stop) = spawn_mock_upstream(cn_ip.clone(), cn_hits.clone(), 120).await;
    let (overseas_addr, overseas_stop) =
        spawn_mock_upstream(overseas_ip.clone(), overseas_hits.clone(), 120).await;
    // Blackhole UDP socket that never replies, to test QueryStatus::Timeout classification
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_sock.local_addr().unwrap();

    let geosite_cn = dir.path().join("geosite-cn.txt");
    let blocklist = dir.path().join("blocklist.txt");
    fs::write(&geosite_cn, "domain:baidu.com\ndomain:qq.com\n").unwrap();
    fs::write(&blocklist, "||ads.example.com^\n").unwrap();

    let conf_path = dir.path().join("opendns.conf");
    let conf_text = format!(
        r#"
port=0
listen-address=127.0.0.1
no-hosts
host-record=router.lan,192.168.1.1,300
local=/lan/
upstream-group=cn,127.0.0.1#{}
upstream-group=overseas,127.0.0.1#{}
upstream-timeout-ms=200
server=127.0.0.1#{}
server=/timeout.test/127.0.0.1#{}
geosite-text=cn:{}
geosite-rule=cn,@cn
blocklist-file={}
optimistic-cache=true
serve-stale-ttl=86400
serve-stale-answer-ttl=30
min-cache-ttl=60
max-cache-ttl=3600
prefetch=true
prefetch-min-hits=2
cache-persist-file={}
webui-enabled=true
webui-listen=127.0.0.1:0
"#,
        cn_addr.port(),
        overseas_addr.port(),
        overseas_addr.port(),
        blackhole_addr.port(),
        geosite_cn.display(),
        blocklist.display(),
        dir.path().join("cache.json").display()
    );
    fs::write(&conf_path, &conf_text).unwrap();

    let (cfg, _) = Config::load_from_file(&conf_path).unwrap();
    let state = Arc::new(AppState::new(cfg.clone(), conf_path).unwrap());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dns_listeners = bind_dns_listeners(&cfg.listen_addresses, 0).unwrap();
    let dns_addr = dns_listeners.bound_addrs[0];
    spawn_dns_servers(state.clone(), dns_listeners, shutdown_rx.clone());

    let web_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_listener.local_addr().unwrap();
    spawn_webui_server(state.clone(), web_listener, shutdown_rx.clone());

    // 1. Local host over UDP & TCP
    let (resp_local, _) = send_udp_query(dns_addr, "router.lan", RecordType::A).await;
    assert_eq!(first_ipv4(&resp_local), Some(Ipv4Addr::new(192, 168, 1, 1)));
    let resp_tcp = send_tcp_query(dns_addr, "router.lan", RecordType::A).await;
    assert_eq!(first_ipv4(&resp_tcp), Some(Ipv4Addr::new(192, 168, 1, 1)));

    // 1b. local=/lan/ stops unresolved .lan PTR queries locally without hitting upstream
    let upstream_before = overseas_hits.load(Ordering::Relaxed);
    let (resp_lan_ptr, _) = send_udp_query(dns_addr, "db._dns-sd._udp.lan", RecordType::PTR).await;
    assert_eq!(resp_lan_ptr.response_code(), ResponseCode::NXDomain);
    assert_eq!(overseas_hits.load(Ordering::Relaxed), upstream_before);

    // 1c. bogus-priv blocks ALL QTypes & DNS-SD subdomains under private reverse zones
    let (resp_bp_a, _) =
        send_udp_query(dns_addr, "lb._dns-sd._udp.0.2.168.192.in-addr.arpa", RecordType::A).await;
    assert_eq!(resp_bp_a.response_code(), ResponseCode::NXDomain);
    let (resp_bp_ptr, _) =
        send_udp_query(dns_addr, "lb._dns-sd._udp.0.2.168.192.in-addr.arpa", RecordType::PTR)
            .await;
    assert_eq!(resp_bp_ptr.response_code(), ResponseCode::NXDomain);
    assert_eq!(overseas_hits.load(Ordering::Relaxed), upstream_before);

    // 2. Blocklist
    let (resp_blk, _) = send_udp_query(dns_addr, "sub.ads.example.com", RecordType::A).await;
    assert_eq!(first_ipv4(&resp_blk), Some(Ipv4Addr::new(0, 0, 0, 0)));

    // 3. GeoSite CN routing
    let (resp_cn, _) = send_udp_query(dns_addr, "www.baidu.com", RecordType::A).await;
    assert_eq!(first_ipv4(&resp_cn), Some(Ipv4Addr::new(1, 1, 1, 10)));
    assert_eq!(cn_hits.load(Ordering::Relaxed), 1);

    // 4. Overseas default routing
    let (resp_ov, _) = send_udp_query(dns_addr, "example.org", RecordType::A).await;
    assert_eq!(first_ipv4(&resp_ov), Some(Ipv4Addr::new(8, 8, 8, 10)));
    assert_eq!(overseas_hits.load(Ordering::Relaxed), 1);

    // 5. Optimistic Serve-Stale test: update CN upstream IP, force cached entry stale,
    //    verify immediate stale answer with TTL=30, then verify background refresh updates IP!
    cn_ip.store(u32::from(Ipv4Addr::new(1, 1, 1, 99)), Ordering::Relaxed);
    let cn_key = CacheKey::new("www.baidu.com", 1, 1);
    state.cache.force_stale_for_test(&cn_key);

    let (stale_resp, stale_elapsed) = send_udp_query(dns_addr, "www.baidu.com", RecordType::A).await;
    assert_eq!(first_ipv4(&stale_resp), Some(Ipv4Addr::new(1, 1, 1, 10)));
    assert_eq!(stale_resp.answers()[0].ttl(), 30);
    assert!(stale_elapsed < Duration::from_millis(200));

    // Wait briefly for async single-flight background refresh to complete
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (fresh_after, _) = send_udp_query(dns_addr, "www.baidu.com", RecordType::A).await;
    assert_eq!(first_ipv4(&fresh_after), Some(Ipv4Addr::new(1, 1, 1, 99)));
    assert_eq!(cn_hits.load(Ordering::Relaxed), 2);

    // 6. Simulate home workload -> verify >95% cache hit rate!
    for _ in 0..50 {
        let (r1, _) = send_udp_query(dns_addr, "www.baidu.com", RecordType::A).await;
        assert_eq!(first_ipv4(&r1), Some(Ipv4Addr::new(1, 1, 1, 99)));
        let (r2, _) = send_udp_query(dns_addr, "example.org", RecordType::A).await;
        assert_eq!(first_ipv4(&r2), Some(Ipv4Addr::new(8, 8, 8, 10)));
    }
    let ov = state.metrics.overview();
    assert!(
        ov.cache_hit_rate >= 95.0,
        "expected >=95% cache hit rate, got {:.2}% (fresh={}, stale={}, misses={})",
        ov.cache_hit_rate,
        ov.fresh_hits,
        ov.stale_hits,
        ov.misses
    );

    // 6b. Trigger upstream timeout against blackhole UDP socket
    let (timeout_resp, _) = send_udp_query(dns_addr, "timeout.test", RecordType::A).await;
    assert_eq!(timeout_resp.response_code(), ResponseCode::ServFail);

    // 7. Verify WebUI REST API & embedded SPA
    let (st_index, body_index) = http_get(web_addr, "/").await;
    assert_eq!(st_index, 200);
    assert!(body_index.contains("<!doctype html>") || body_index.contains("<!DOCTYPE html>"));

    let (st_ov, body_ov) = http_get(web_addr, "/api/overview").await;
    assert_eq!(st_ov, 200);
    assert!(body_ov.contains("cache_hit_rate"));
    let ov_json: serde_json::Value = serde_json::from_str(&body_ov).unwrap();
    assert!(ov_json["metrics"]["timeouts"].as_u64().unwrap_or(0) >= 1);
    let ov_p50 = ov_json["metrics"]["p50_latency_ms"].as_f64().unwrap();
    let ov_p90 = ov_json["metrics"]["p90_latency_ms"].as_f64().unwrap();
    let ov_p99 = ov_json["metrics"]["p99_latency_ms"].as_f64().unwrap();
    assert!(0.0 <= ov_p50 && ov_p50 <= ov_p90 && ov_p90 <= ov_p99);

    let (st_to_log, body_to_log) = http_get(web_addr, "/api/logs?status=timeout").await;
    assert_eq!(st_to_log, 200);
    assert!(body_to_log.contains("timeout.test"));
    assert!(body_to_log.contains("\"timeout\""));

    for (range, expected_buckets) in [
        ("15m", 15usize),
        ("30m", 30),
        ("1h", 30),
        ("6h", 36),
        ("24h", 48),
        ("all", 48),
    ] {
        let (st_ts, body_ts) = http_get(web_addr, &format!("/api/timeseries?range={range}")).await;
        assert_eq!(st_ts, 200);
        let ts_json: serde_json::Value = serde_json::from_str(&body_ts).unwrap();
        assert_eq!(ts_json["range"].as_str(), Some(range));
        assert_eq!(
            ts_json["buckets"].as_array().map(|a| a.len()),
            Some(expected_buckets),
            "bucket count mismatch for range={range}"
        );
        assert!(ts_json["summary"]["cache_hits"].as_u64().unwrap_or(0) >= 1);
        assert!(ts_json["summary"]["upstream"].as_u64().unwrap_or(0) >= 1);
        assert!(ts_json["summary"]["timeouts"].as_u64().unwrap_or(0) >= 1);
        let p50 = ts_json["summary"]["p50_latency_ms"].as_f64().unwrap();
        let p90 = ts_json["summary"]["p90_latency_ms"].as_f64().unwrap();
        let p99 = ts_json["summary"]["p99_latency_ms"].as_f64().unwrap();
        assert!(0.0 <= p50 && p50 <= p90 && p90 <= p99);
        assert!(ts_json["summary"]["overall_fast_rate"].as_f64().unwrap() > 0.0);
    }

    let (st_cache, body_cache) = http_get(web_addr, "/api/cache").await;
    assert_eq!(st_cache, 200);
    assert!(body_cache.contains("www.baidu.com"));

    let (st_logs, body_logs) = http_get(web_addr, "/api/logs?limit=200").await;
    assert_eq!(st_logs, 200);
    assert!(body_logs.contains("stale_hit"));
    assert!(body_logs.contains("db._dns-sd._udp.lan"));
    assert!(body_logs.contains("local=/lan/"));

    let (st_up, body_up) = http_get(web_addr, "/api/upstreams").await;
    assert_eq!(st_up, 200);
    assert!(body_up.contains("overseas"));

    let (st_rules, body_rules) = http_get(web_addr, "/api/rules").await;
    assert_eq!(st_rules, 200);
    assert!(body_rules.contains("geosite_categories"));

    let (st_test, body_test) =
        http_post_json(web_addr, "/api/test-query", r#"{"domain":"www.baidu.com","qtype":"A"}"#)
            .await;
    assert_eq!(st_test, 200);
    assert!(body_test.contains("group:cn"));

    let (st_bp_test, body_bp_test) = http_post_json(
        web_addr,
        "/api/test-query",
        r#"{"domain":"lb._dns-sd._udp.0.2.168.192.in-addr.arpa","qtype":"A"}"#,
    )
    .await;
    assert_eq!(st_bp_test, 200);
    assert!(body_bp_test.contains("\"bogus-priv\""));
    assert!(body_bp_test.contains("\"local_only\""));

    let (st_dhcp, body_dhcp) = http_get(web_addr, "/api/dhcp/status").await;
    assert_eq!(st_dhcp, 200);
    assert!(body_dhcp.contains("v4_pools"));
    assert!(body_dhcp.contains("v6_prefixes"));

    let (st_ra, body_ra) = http_post_json(web_addr, "/api/dhcp/ra/announce", "{}").await;
    assert_eq!(st_ra, 200);
    assert!(body_ra.contains("\"ok\":true"));

    // Interactive DHCP settings update (use unprivileged test ports so bind never conflicts)
    let dhcp_settings = r#"{
        "v4_enabled": false,
        "v6_enabled": false,
        "enable_ra": false,
        "domain": "lan",
        "authoritative": true,
        "interface": null,
        "server_ip": "192.168.50.1",
        "mtu": 1500,
        "routers": ["192.168.50.1"],
        "dns_v4": ["192.168.50.1"],
        "dns_v6": ["fd00:50::1"],
        "domain_search_v6": ["lan"],
        "ra_interval_secs": 300,
        "ra_router_lifetime_secs": 1800,
        "ra_preference": "high",
        "v4_pools": [{"start": "192.168.50.100", "end": "192.168.50.200", "netmask": "255.255.255.0", "lease_secs": 43200}],
        "v6_prefixes": [{"start": "fd00:50::", "end": null, "prefix_len": 64, "mode": "slaac", "ra_names": true, "lease_secs": 43200}]
    }"#;
    let (st_set, body_set) = http_request(web_addr, "PUT", "/api/dhcp/settings", Some(dhcp_settings)).await;
    assert_eq!(st_set, 200, "PUT /api/dhcp/settings failed: {body_set}");
    let set_json: serde_json::Value = serde_json::from_str(&body_set).unwrap();
    assert_eq!(set_json["status"]["v4_switch_on"], false);
    assert_eq!(set_json["status"]["authoritative"], true);
    assert_eq!(set_json["status"]["v4_pools"].as_array().map(|a| a.len()), Some(1));

    // Add static binding & verify immediate DNS A + AAAA resolution
    let static_body = r#"{"mac":"aa:bb:cc:dd:ee:11","hostname":"tv","ipv4":"192.168.50.25","ipv6":"fd00:50::25","lease_secs":3600}"#;
    let (st_add, body_add) = http_post_json(web_addr, "/api/dhcp/static-host", static_body).await;
    assert_eq!(st_add, 200, "POST /api/dhcp/static-host failed: {body_add}");
    let (tv_a, _) = send_udp_query(dns_addr, "tv.lan", RecordType::A).await;
    assert_eq!(first_ipv4(&tv_a), Some(Ipv4Addr::new(192, 168, 50, 25)));
    let (tv_aaaa, _) = send_udp_query(dns_addr, "tv.lan", RecordType::AAAA).await;
    assert!(!tv_aaaa.answers().is_empty());

    // Delete static binding
    let (st_del, body_del) = http_request(web_addr, "DELETE", "/api/dhcp/static-host?index=0", None).await;
    assert_eq!(st_del, 200, "DELETE /api/dhcp/static-host failed: {body_del}");
    let del_json: serde_json::Value = serde_json::from_str(&body_del).unwrap();
    assert_eq!(del_json["status"]["static_hosts"].as_array().map(|a| a.len()), Some(0));

    let (st_val, body_val) =
        http_post_json(web_addr, "/api/config/validate", r#"{"content":"port=53\nserver=1.1.1.1\n"}"#)
            .await;
    assert_eq!(st_val, 200);
    assert!(body_val.contains("\"valid\":true"));

    let _ = shutdown_tx.send(true);
    let _ = cn_stop.send(true);
    let _ = overseas_stop.send(true);
}
