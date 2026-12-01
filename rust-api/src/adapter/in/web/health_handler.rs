use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use super::auth::{authenticate, bearer_token};
use super::{client_ip, ApiError, AppState};

/// In-process counters exposed at /metrics.
#[derive(Default)]
pub struct Metrics {
    requests: AtomicU64,
    rate_limited: AtomicU64,
    unauthorized: AtomicU64,
    lockouts: AtomicU64,
}

impl Metrics {
    pub fn record(&self, status: StatusCode) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let counter = match status {
            StatusCode::TOO_MANY_REQUESTS => &self.rate_limited,
            StatusCode::UNAUTHORIZED => &self.unauthorized,
            StatusCode::LOCKED => &self.lockouts,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

pub async fn health() -> Response {
    Json(json!({"status": "UP"})).into_response()
}

pub async fn ready(State(state): State<AppState>) -> Response {
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.ping()).await {
        Ok(Ok(())) => Json(json!({"status": "READY"})).into_response(),
        _ => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"status": "DOWN"}))).into_response(),
    }
}

/// /metrics: loopback callers, or a valid ADMIN token.
pub async fn metrics(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let ip = client_ip(req.extensions());
    let loopback = ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
    if !loopback {
        let (parts, _) = req.into_parts();
        let denied = || ApiError::forbidden("admin role or loopback access required");
        let token = bearer_token(&parts).ok_or_else(denied)?;
        let claims = authenticate(&state, token).await.map_err(|_| denied())?;
        if claims.role != "ADMIN" {
            return Err(denied());
        }
    }
    let m = &state.metrics;
    Ok(Json(json!({
        "requests_total": m.requests.load(Ordering::Relaxed),
        "rate_limited_total": m.rate_limited.load(Ordering::Relaxed),
        "unauthorized_total": m.unauthorized.load(Ordering::Relaxed),
        "lockouts_total": m.lockouts.load(Ordering::Relaxed),
    }))
    .into_response())
}

const OPENAPI_JSON: &str = include_str!("openapi.json");

/// Hand-written OpenAPI 3 document (SWAGGER_ENABLED). No UI is bundled, so
/// nothing is loaded from a CDN and the strict CSP stays in place.
pub async fn api_docs() -> Response {
    ([(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))], OPENAPI_JSON).into_response()
}

pub async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "resource not found")
}
