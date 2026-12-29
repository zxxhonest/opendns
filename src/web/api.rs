use crate::cache::entry::CacheKey;
use crate::cache::persist::save_snapshot;
use crate::config::Config;
use crate::dhcp::DhcpStatus;
use crate::dns::handler::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::Arc;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/overview", get(get_overview))
        .route("/timeseries", get(get_timeseries))
        .route("/top", get(get_top))
        .route("/logs", get(get_logs))
        .route("/cache", get(get_cache))
        .route("/cache/flush", post(post_cache_flush))
        .route("/cache/prune", post(post_cache_prune))
        .route("/cache/persist", post(post_cache_persist))
        .route("/cache/entry", delete(delete_cache_entry))
        .route("/cache/refresh", post(post_cache_refresh))
        .route("/upstreams", get(get_upstreams))
        .route("/upstreams/probe", post(post_upstream_probe))
        .route("/rules", get(get_rules))
        .route("/test-query", post(post_test_query))
        .route("/config", get(get_config).put(put_config))
        .route("/config/validate", post(post_config_validate))
        .route("/config/reload", post(post_config_reload))
        .route("/dhcp/status", get(get_dhcp_status))
        .route("/dhcp/settings", axum::routing::put(put_dhcp_settings))
        .route("/dhcp/static-host", post(post_dhcp_static_host).delete(delete_dhcp_static_host))
        .route("/dhcp/lease", delete(delete_dhcp_lease))
        .route("/dhcp/ra/announce", post(post_dhcp_ra_announce))
        .with_state(state)
}

#[derive(Serialize)]
struct OverviewResponse {
    metrics: crate::metrics::OverviewMetrics,
    cache: crate::cache::CacheStats,
    optimistic_cache: bool,
    prefetch: bool,
    serve_stale_ttl: u64,
    upstream_strategy: crate::config::UpstreamStrategy,
    dns_port: u16,
    listen_addresses: Vec<String>,
    config_path: String,
    version: &'static str,
}

async fn get_overview(State(state): State<Arc<AppState>>) -> Json<OverviewResponse> {
    let rt = state.runtime.load();
    Json(OverviewResponse {
        metrics: state.metrics.overview(),
        cache: state.cache.stats(rt.config.cache.cache_size),
        optimistic_cache: rt.config.cache.optimistic_cache,
        prefetch: rt.config.cache.prefetch,
        serve_stale_ttl: rt.config.cache.serve_stale_ttl,
        upstream_strategy: rt.upstreams.strategy(),
        dns_port: rt.config.port,
        listen_addresses: rt.config.listen_addresses.clone(),
        config_path: state.config_path.display().to_string(),
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Deserialize)]
struct TimeSeriesQuery {
    range: Option<String>,
}

async fn get_timeseries(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TimeSeriesQuery>,
) -> Json<crate::metrics::TimeSeriesResponse> {
    Json(
        state
            .metrics
            .timeseries_range(q.range.as_deref().unwrap_or("30m")),
    )
}

#[derive(Deserialize)]
struct TopQuery {
    limit: Option<usize>,
}

async fn get_top(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TopQuery>,
) -> Json<crate::metrics::TopStats> {
    Json(state.metrics.top(q.limit.unwrap_or(10)))
}

#[derive(Deserialize)]
struct LogsQuery {
    search: Option<String>,
    status: Option<String>,
    qtype: Option<String>,
    limit: Option<usize>,
}

async fn get_logs(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LogsQuery>,
) -> Json<Vec<crate::metrics::QueryLogEntry>> {
    Json(state.metrics.query_logs(
        q.search.as_deref(),
        q.status.as_deref(),
        q.qtype.as_deref(),
        q.limit.unwrap_or(200),
    ))
}

#[derive(Deserialize)]
struct CacheQuery {
    search: Option<String>,
    state: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn get_cache(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CacheQuery>,
) -> Json<crate::cache::CacheListResponse> {
    let cap = state.runtime.load().config.cache.cache_size;
    Json(state.cache.list_entries(
        cap,
        q.search.as_deref(),
        q.state.as_deref(),
        q.offset.unwrap_or(0),
        q.limit.unwrap_or(50),
    ))
}

#[derive(Serialize)]
struct ActionCountResponse {
    ok: bool,
    count: usize,
    message: String,
}

async fn post_cache_flush(State(state): State<Arc<AppState>>) -> Json<ActionCountResponse> {
    let count = state.cache.flush();
    Json(ActionCountResponse {
        ok: true,
        count,
        message: format!("已清空 {count} 条缓存记录"),
    })
}

async fn post_cache_prune(State(state): State<Arc<AppState>>) -> Json<ActionCountResponse> {
    let count = state.cache.prune_expired();
    Json(ActionCountResponse {
        ok: true,
        count,
        message: format!("已清理 {count} 条彻底过期记录"),
    })
}

async fn post_cache_persist(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let persist_path = state.runtime.load().config.cache.persist_file.clone();
    let Some(path) = persist_path else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "message": "未配置 cache-persist-file"
            })),
        );
    };
    let cache = state.cache.clone();
    match tokio::task::spawn_blocking(move || save_snapshot(&cache, &path)).await {
        Ok(Ok(count)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "count": count,
                "message": format!("已将 {count} 条缓存记录持久化到磁盘")
            })),
        ),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "message": format!("持久化失败: {e}")
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "message": format!("任务执行异常: {e}")
            })),
        ),
    }
}

#[derive(Deserialize)]
struct CacheEntryQuery {
    domain: String,
    qtype: u16,
    qclass: Option<u16>,
}

async fn delete_cache_entry(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CacheEntryQuery>,
) -> Json<serde_json::Value> {
    let key = CacheKey::new(&q.domain, q.qtype, q.qclass.unwrap_or(1));
    let removed = state.cache.evict(&key);
    Json(serde_json::json!({
        "ok": removed,
        "domain": key.domain,
        "qtype": key.qtype,
    }))
}

#[derive(Deserialize)]
struct CacheRefreshRequest {
    domain: String,
    qtype: u16,
    qclass: Option<u16>,
}

async fn post_cache_refresh(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CacheRefreshRequest>,
) -> impl IntoResponse {
    let key = CacheKey::new(&req.domain, req.qtype, req.qclass.unwrap_or(1));
    match state.refresh_key_background(&key).await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": format!("已刷新 {} (qtype={})", key.domain, key.qtype)
            })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "ok": false,
                "message": format!("刷新失败: {e}")
            })),
        ),
    }
}

#[derive(Serialize)]
struct UpstreamsResponse {
    strategy: crate::config::UpstreamStrategy,
    timeout_ms: u64,
    groups: Vec<crate::upstream::UpstreamGroupSnapshot>,
}

async fn get_upstreams(State(state): State<Arc<AppState>>) -> Json<UpstreamsResponse> {
    let rt = state.runtime.load();
    Json(UpstreamsResponse {
        strategy: rt.upstreams.strategy(),
        timeout_ms: rt.config.upstream_timeout_ms,
        groups: rt.upstreams.snapshots(),
    })
}

#[derive(Deserialize)]
struct ProbeRequest {
    id: String,
    domain: Option<String>,
}

async fn post_upstream_probe(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProbeRequest>,
) -> impl IntoResponse {
    let rt = state.runtime.load_full();
    match rt.upstreams.probe(&req.id, req.domain.as_deref()).await {
        Ok(res) => (StatusCode::OK, Json(serde_json::json!(res))),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn get_rules(State(state): State<Arc<AppState>>) -> Json<crate::rules::RuleSummary> {
    let rt = state.runtime.load();
    Json(rt.rules.summary().clone())
}

#[derive(Deserialize)]
struct TestQueryRequest {
    domain: String,
    qtype: Option<String>,
}

async fn post_test_query(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TestQueryRequest>,
) -> Json<crate::dns::handler::TestQueryResult> {
    Json(
        state
            .test_query(&req.domain, req.qtype.as_deref().unwrap_or("A"))
            .await,
    )
}

#[derive(Serialize)]
struct ConfigResponse {
    path: String,
    exists: bool,
    content: String,
}

async fn get_config(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    let exists = state.config_path.exists();
    let content = if exists {
        fs::read_to_string(&state.config_path).unwrap_or_else(|_| Config::default_config_text())
    } else {
        Config::default_config_text()
    };
    Json(ConfigResponse {
        path: state.config_path.display().to_string(),
        exists,
        content,
    })
}

#[derive(Deserialize)]
struct ConfigTextRequest {
    content: String,
}

#[derive(Serialize)]
struct ConfigValidationResponse {
    valid: bool,
    errors: Vec<crate::config::ConfigError>,
    warnings: Vec<String>,
}

async fn post_config_validate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConfigTextRequest>,
) -> Json<ConfigValidationResponse> {
    let base_dir = state
        .config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    match Config::validate_str(&req.content, base_dir) {
        Ok((_cfg, warnings)) => Json(ConfigValidationResponse {
            valid: true,
            errors: Vec::new(),
            warnings,
        }),
        Err(errors) => Json(ConfigValidationResponse {
            valid: false,
            errors,
            warnings: Vec::new(),
        }),
    }
}

async fn put_config(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConfigTextRequest>,
) -> impl IntoResponse {
    let base_dir = state
        .config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let (cfg, warnings) = match Config::validate_str(&req.content, base_dir) {
        Ok(res) => res,
        Err(errors) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "errors": errors,
                    "warnings": []
                })),
            );
        }
    };

    if let Some(parent) = state.config_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    if let Err(e) = fs::write(&state.config_path, &req.content) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "errors": [{ "file": state.config_path.display().to_string(), "line": 0, "message": format!("写入配置文件失败: {e}") }],
                "warnings": warnings
            })),
        );
    }

    let _guard = state.reload_lock.lock().await;
    match state.apply_config(cfg) {
        Ok(()) => {
            crate::dhcp::DhcpService::restart_services(state.clone()).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "message": "配置已保存并热重载成功",
                    "warnings": warnings
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "errors": [{ "file": null, "line": 0, "message": e.to_string() }],
                "warnings": warnings
            })),
        ),
    }
}

async fn post_config_reload(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.reload_from_disk().await {
        Ok(warnings) => {
            crate::dhcp::DhcpService::restart_services(state.clone()).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "message": "配置已从磁盘重新加载",
                    "warnings": warnings
                })),
            )
        }
        Err(errors) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "errors": errors,
                "warnings": []
            })),
        ),
    }
}

async fn get_dhcp_status(State(state): State<Arc<AppState>>) -> Json<DhcpStatus> {
    let rt = state.runtime.load();
    Json(state.dhcp.status(&rt.config.dhcp))
}

#[derive(Deserialize)]
struct DhcpV4PoolInput {
    start: String,
    end: String,
    netmask: Option<String>,
    lease_secs: u32,
}

#[derive(Deserialize)]
struct DhcpV6PrefixInput {
    start: String,
    end: Option<String>,
    prefix_len: u8,
    mode: crate::config::Ipv6RangeMode,
    ra_names: bool,
    lease_secs: u32,
    #[serde(default)]
    constructor: Option<String>,
}

#[derive(Deserialize)]
struct DhcpSettingsUpdate {
    v4_enabled: bool,
    v6_enabled: bool,
    enable_ra: bool,
    domain: Option<String>,
    authoritative: bool,
    interface: Option<String>,
    server_ip: Option<String>,
    mtu: Option<u16>,
    routers: Vec<String>,
    dns_v4: Vec<String>,
    dns_v6: Vec<String>,
    domain_search_v6: Vec<String>,
    ra_interval_secs: u64,
    ra_router_lifetime_secs: u16,
    ra_preference: crate::config::RaPreference,
    v4_pools: Vec<DhcpV4PoolInput>,
    v6_prefixes: Vec<DhcpV6PrefixInput>,
}

async fn persist_dhcp_and_reload(
    state: Arc<AppState>,
    new_dhcp: crate::config::DhcpConfig,
    restart_servers: bool,
) -> Result<DhcpStatus, (StatusCode, String)> {
    let _guard = state.reload_lock.lock().await;
    let mut cfg = state.runtime.load().config.clone();
    cfg.dhcp = new_dhcp;

    let existing = if state.config_path.exists() {
        fs::read_to_string(&state.config_path).unwrap_or_else(|_| Config::default_config_text())
    } else {
        Config::default_config_text()
    };
    let rewritten = crate::config::writer::rewrite_config_with_dhcp(&existing, &cfg.dhcp);
    let base_dir = state
        .config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let (validated, _warnings) = Config::validate_str(&rewritten, base_dir).map_err(|errs| {
        let msg = errs
            .into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        (StatusCode::BAD_REQUEST, msg)
    })?;

    if let Some(parent) = state.config_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let tmp = state.config_path.with_extension("conf.tmp");
    fs::write(&tmp, &rewritten)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("write failed: {e}")))?;
    fs::rename(&tmp, &state.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("rename failed: {e}")))?;

    let status_dhcp = validated.dhcp.clone();
    state
        .apply_config(validated)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if restart_servers {
        crate::dhcp::DhcpService::restart_services(state.clone()).await;
    }

    Ok(state.dhcp.status(&status_dhcp))
}

async fn put_dhcp_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DhcpSettingsUpdate>,
) -> impl IntoResponse {
    let mut dhcp = state.runtime.load().config.dhcp.clone();
    dhcp.v4_enabled = Some(req.v4_enabled);
    dhcp.v6_enabled = Some(req.v6_enabled);
    dhcp.enable_ra = req.enable_ra;
    dhcp.authoritative = req.authoritative;
    dhcp.domain = req
        .domain
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    dhcp.interface = req
        .interface
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    dhcp.server_ip = match req.server_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match s.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid server IP: {s}") })),
                );
            }
        },
        None => None,
    };

    dhcp.mtu = req.mtu.map(|m| m.clamp(576, 9216));

    let mut routers = Vec::new();
    for s in req.routers.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
        match s.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => routers.push(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid router IP: {s}") })),
                );
            }
        }
    }
    dhcp.routers = routers;

    let mut dns_v4 = Vec::new();
    for s in req.dns_v4.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
        match s.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => dns_v4.push(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv4 DNS: {s}") })),
                );
            }
        }
    }
    dhcp.dns_v4 = dns_v4;

    let mut dns_v6 = Vec::new();
    for s in req.dns_v6.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
        match s.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => dns_v6.push(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv6 DNS: {s}") })),
                );
            }
        }
    }
    dhcp.dns_v6 = dns_v6;

    dhcp.domain_search_v6 = req
        .domain_search_v6
        .into_iter()
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    dhcp.ra_interval_secs = req.ra_interval_secs.max(4);
    dhcp.ra_router_lifetime_secs = req.ra_router_lifetime_secs.min(9000);
    dhcp.ra_preference = req.ra_preference;

    let mut v4_ranges = Vec::new();
    for p in req.v4_pools {
        let Ok(start) = p.start.trim().parse::<std::net::Ipv4Addr>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv4 pool start: {}", p.start) })),
            );
        };
        let Ok(end) = p.end.trim().parse::<std::net::Ipv4Addr>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv4 pool end: {}", p.end) })),
            );
        };
        if u32::from(start) > u32::from(end) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("IPv4 pool start ({start}) exceeds end ({end})") })),
            );
        }
        let netmask = match p.netmask.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(ms) => match ms.parse::<std::net::Ipv4Addr>() {
                Ok(m) => Some(m),
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "ok": false, "error": format!("Invalid netmask: {ms}") })),
                    );
                }
            },
            None => None,
        };
        v4_ranges.push(crate::config::DhcpV4Range {
            start,
            end,
            netmask,
            lease_secs: p.lease_secs.max(60),
        });
    }
    dhcp.v4_ranges = v4_ranges;

    let mut v6_ranges = Vec::new();
    for p in req.v6_prefixes {
        let Ok(start) = p.start.trim().parse::<std::net::Ipv6Addr>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv6 prefix start: {}", p.start) })),
            );
        };
        let end = match p.end.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(es) => match es.parse::<std::net::Ipv6Addr>() {
                Ok(ip6) => Some(ip6),
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv6 end: {es}") })),
                    );
                }
            },
            None => None,
        };
        if p.prefix_len > 128 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv6 prefix len: {}", p.prefix_len) })),
            );
        }
        let constructor = p
            .constructor
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        v6_ranges.push(crate::config::DhcpV6Range {
            start,
            end,
            prefix_len: p.prefix_len,
            mode: p.mode,
            ra_names: p.ra_names,
            lease_secs: p.lease_secs.max(60),
            constructor,
        });
    }
    dhcp.v6_ranges = v6_ranges;

    match persist_dhcp_and_reload(state, dhcp, true).await {
        Ok(status) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "status": status })),
        ),
        Err((code, msg)) => (code, Json(serde_json::json!({ "ok": false, "error": msg }))),
    }
}

#[derive(Deserialize)]
struct DhcpStaticHostRequest {
    mac: Option<String>,
    duid: Option<String>,
    hostname: Option<String>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    lease_secs: Option<u32>,
    edit_index: Option<usize>,
}

fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn parse_hex_duid(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != '-' && !c.is_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).ok()?);
    }
    Some(out)
}

async fn post_dhcp_static_host(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DhcpStaticHostRequest>,
) -> impl IntoResponse {
    let mac = match req.mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match parse_mac_str(s) {
            Some(m) => Some(m),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid MAC address: {s}") })),
                );
            }
        },
        None => None,
    };
    let duid = match req.duid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match parse_hex_duid(s) {
            Some(d) => Some(d),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid DUID hex: {s}") })),
                );
            }
        },
        None => None,
    };
    let hostname = req
        .hostname
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let ipv4 = match req.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match s.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv4 address: {s}") })),
                );
            }
        },
        None => None,
    };
    let ipv6 = match req.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match s.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("Invalid IPv6 address: {s}") })),
                );
            }
        },
        None => None,
    };

    if mac.is_none() && duid.is_none() && hostname.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Provide at least MAC, DUID, or hostname" })),
        );
    }

    let entry = crate::config::DhcpStaticHost {
        mac,
        duid: duid.clone(),
        hostname,
        ipv4,
        ipv6,
        lease_secs: req.lease_secs.map(|s| s.max(60)),
    };

    let mut dhcp = state.runtime.load().config.dhcp.clone();
    if let Some(idx) = req.edit_index {
        if idx >= dhcp.static_hosts.len() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": "static host index out of range" })),
            );
        }
        dhcp.static_hosts[idx] = entry;
    } else if let Some(pos) = dhcp.static_hosts.iter().position(|h| {
        (mac.is_some() && h.mac == mac) || (duid.is_some() && h.duid == duid)
    }) {
        dhcp.static_hosts[pos] = entry;
    } else {
        dhcp.static_hosts.push(entry);
    }

    match persist_dhcp_and_reload(state, dhcp, false).await {
        Ok(status) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "status": status })),
        ),
        Err((code, msg)) => (code, Json(serde_json::json!({ "ok": false, "error": msg }))),
    }
}

#[derive(Deserialize)]
struct DhcpStaticDeleteQuery {
    index: usize,
}

async fn delete_dhcp_static_host(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DhcpStaticDeleteQuery>,
) -> impl IntoResponse {
    let mut dhcp = state.runtime.load().config.dhcp.clone();
    if q.index >= dhcp.static_hosts.len() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "static host index out of range" })),
        );
    }
    dhcp.static_hosts.remove(q.index);

    match persist_dhcp_and_reload(state, dhcp, false).await {
        Ok(status) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "status": status })),
        ),
        Err((code, msg)) => (code, Json(serde_json::json!({ "ok": false, "error": msg }))),
    }
}

#[derive(Deserialize)]
struct DhcpLeaseDeleteQuery {
    ip: String,
}

async fn delete_dhcp_lease(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DhcpLeaseDeleteQuery>,
) -> impl IntoResponse {
    let Ok(ip) = q.ip.parse::<std::net::IpAddr>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "invalid IP address" })),
        );
    };
    let removed = state.dhcp.leases.revoke_ip(ip);
    if removed {
        if let Some(path) = state.runtime.load().config.dhcp.lease_file.clone() {
            let leases = state.dhcp.leases.clone();
            let _ = tokio::task::spawn_blocking(move || leases.save_to_file(&path)).await;
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": removed, "ip": q.ip })),
    )
}

async fn post_dhcp_ra_announce(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let cfg = state.runtime.load().config.dhcp.clone();
    let pkt = crate::dhcp::ra::build_router_advertisement(&cfg, None, None);
    let (_v4, _v6, ra_status) = state.dhcp.leases.get_statuses();
    let triggered = ra_status.starts_with("active");
    if triggered {
        state.dhcp.trigger_ra_announce();
    }
    let (flag_m, flag_o) = cfg.effective_ra_flags();
    let prefixes = crate::dhcp::iface::resolve_v6_ranges(&cfg)
        .iter()
        .filter(|r| !r.range.start.is_unspecified())
        .count();
    Json(serde_json::json!({
        "ok": true,
        "triggered": triggered,
        "ra_status": ra_status,
        "packet_bytes": pkt.len(),
        "flag_m": flag_m,
        "flag_o": flag_o,
        "prefixes": prefixes,
    }))
}
