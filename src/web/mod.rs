pub mod api;

use crate::dns::handler::AppState;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use rust_embed::RustEmbed;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tower_http::cors::CorsLayer;

#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct WebAssets;

pub fn build_router(state: Arc<AppState>) -> Router {
    let api_router = api::router(state.clone()).layer(middleware::from_fn_with_state(
        state.clone(),
        auth_middleware,
    ));

    Router::new()
        .nest("/api", api_router)
        .fallback(static_handler)
        .layer(CorsLayer::permissive())
}

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let token_opt = state.runtime.load().config.webui.auth_token.clone();
    if let Some(expected) = token_opt {
        if !expected.is_empty() {
            let auth_header = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok());
            let authorized = auth_header
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|t| t == expected);
            if !authorized {
                return (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "ok": false,
                        "error": "需要有效的 Bearer Token"
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

async fn static_handler(uri: Uri) -> impl IntoResponse {
    let mut path = uri.path().trim_start_matches('/').to_string();
    if path.is_empty() {
        path = "index.html".to_string();
    }

    if let Some(content) = WebAssets::get(&path) {
        let mime = mime_guess::from_path(&path).first_or_octet_stream();
        return (
            [(header::CONTENT_TYPE, mime.as_ref().to_string())],
            content.data.into_owned(),
        )
            .into_response();
    }

    // SPA fallback to index.html for client-side navigation routes
    if let Some(index) = WebAssets::get("index.html") {
        return (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string())],
            index.data.into_owned(),
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "WebUI assets not found").into_response()
}

pub fn spawn_webui_server(
    state: Arc<AppState>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let app = build_router(state);
    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        });
        if let Err(e) = server.await {
            tracing::error!("WebUI server error: {e}");
        }
    });
}
