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
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": "配置已保存并热重载成功",
                "warnings": warnings
            })),
        ),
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
        Ok(warnings) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": "配置已从磁盘重新加载",
                "warnings": warnings
            })),
        ),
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
    Json(DhcpStatus::from_reserved(&rt.config.dhcp_reserved))
}
