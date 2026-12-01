use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rand::rngs::OsRng;
use rand::RngCore;

use super::{client_ip, ApiError, AppState};
use crate::domain::{Event, EventType};

/// Per-request id, echoed in `X-Request-Id` and in the access log.
#[derive(Clone)]
pub struct RequestId(pub String);

pub async fn request_id(mut req: Request, next: Next) -> Response {
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    let id = hex::encode(raw);
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut res = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert(HeaderName::from_static("x-request-id"), v);
    }
    res
}

/// Fixed security headers from docs/CONTRACT.md on every response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let is_auth = req.uri().path().starts_with("/api/v1/auth/");
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=63072000; includeSubDomains"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if is_auth {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.remove(header::SERVER);
    h.remove("x-powered-by");
    res
}

/// Bounds in-flight requests; over the limit answers 503 at once instead of
/// queueing (load shedding).
pub async fn shed_load(State(state): State<AppState>, req: Request, next: Next) -> Response {
    match state.in_flight.clone().try_acquire_owned() {
        Ok(_permit) => next.run(req).await,
        Err(_) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "server is at capacity, try again shortly")
            .into_response(),
    }
}

/// CORS by allow-list (CORS_ALLOWED_ORIGINS). Unlisted origins get no CORS
/// headers, so the browser blocks them.
pub async fn cors(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| state.cfg.cors_allowed_origins.iter().any(|a| a == o))
        .map(str::to_string);

    let mut res = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    if let Some(origin) = origin.and_then(|o| HeaderValue::from_str(&o).ok()) {
        let h = res.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization, Content-Type"));
        h.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));
    }
    res
}

/// Structured access log plus the /metrics counters.
pub async fn access_log(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let ip = client_ip(req.extensions());
    let request_id = req.extensions().get::<RequestId>().map(|r| r.0.clone()).unwrap_or_default();

    let res = next.run(req).await;
    let status = res.status();
    state.metrics.record(status);
    tracing::info!(
        target: "http_request",
        method = %method,
        path = %path,
        status = status.as_u16(),
        duration_ms = start.elapsed().as_millis() as u64,
        request_id = %request_id,
        remote_ip = %ip,
        "http_request"
    );
    res
}

/// Token-bucket check shared by every limited route. A banned IP is refused
/// before any bucket is touched; each refusal counts toward a ban, each
/// allowed request pays one violation back.
pub(crate) fn rate_guard(state: &AppState, ip: &str, key: &str, limit: u32, window: Duration) -> Result<(), ApiError> {
    if let Some(remaining) = state.bans.banned_for(ip) {
        return Err(ApiError::too_many_requests(remaining.as_secs() + 1, "ip temporarily banned"));
    }
    match state.limiter.allow(key, limit, window, limit) {
        Ok(()) => {
            state.bans.record_success(ip);
            Ok(())
        }
        Err(wait) => {
            if state.bans.record_violation(ip) {
                state.events.publish(Event::new(EventType::IpBanned, "anonymous", ip));
            }
            state.events.publish(Event::new(EventType::RateLimited, "anonymous", ip).with("key", key));
            Err(ApiError::too_many_requests(wait.as_secs() + 1, "rate limit exceeded"))
        }
    }
}

pub(crate) const PER_MINUTE: Duration = Duration::from_secs(60);

/// Global per-IP limit (RATE_LIMIT_GLOBAL_PER_SEC) over the whole API. The
/// health/metrics probes are exempt so orchestration never trips it.
pub async fn global_rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !req.uri().path().starts_with("/api/") {
        return next.run(req).await;
    }
    let ip = client_ip(req.extensions());
    let per_sec = state.cfg.rate_limit_global_per_sec;
    match rate_guard(&state, &ip, &format!("global|ip:{ip}"), per_sec, Duration::from_secs(1)) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    }
}
