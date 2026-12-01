//! Driving HTTP adapter (axum): routing, middleware, extractors, DTOs and
//! RFC 7807 errors.

mod auth;
mod auth_handler;
mod dto;
mod health_handler;
mod middleware;
mod problem;
mod product_handler;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit};
use axum::http::Extensions;
use axum::routing::{get, post};
use axum::Router;
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;

pub use health_handler::Metrics;
pub use problem::ApiError;

use crate::adapter::outbound::persistence::Db;
use crate::adapter::outbound::ratelimit::BanTracker;
use crate::application::port::inbound::{AuthUseCase, ProductUseCase};
use crate::application::port::outbound::{EventPublisher, RateLimiter, TokenIssuer, TokenRepository};
use crate::config::Config;

/// Request bodies above this are refused with 413 (docs/CONTRACT.md).
pub const MAX_BODY_BYTES: usize = 1 << 20;
/// In-flight requests above this are shed immediately with 503.
pub const MAX_IN_FLIGHT: usize = 512;
/// Whole-request deadline (body read + handler), against slow bodies.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<dyn AuthUseCase>,
    pub products: Arc<dyn ProductUseCase>,
    pub tokens: Arc<dyn TokenRepository>,
    pub issuer: Arc<dyn TokenIssuer>,
    pub limiter: Arc<dyn RateLimiter>,
    pub bans: Arc<BanTracker>,
    pub events: Arc<dyn EventPublisher>,
    pub db: Arc<Db>,
    pub metrics: Arc<Metrics>,
    pub cfg: Arc<Config>,
    pub in_flight: Arc<Semaphore>,
}

/// Builds the full router. Layers run outside-in in the reverse order they
/// are added: request id, security headers, problem rendering, load
/// shedding, CORS, access log, timeout, body limit, global per-IP limit.
pub fn router(state: AppState) -> Router {
    use axum::middleware::{from_fn, from_fn_with_state};

    let mut app = Router::new()
        .route("/health", get(health_handler::health))
        .route("/ready", get(health_handler::ready))
        .route("/metrics", get(health_handler::metrics))
        .route("/api/v1/auth/register", post(auth_handler::register))
        .route("/api/v1/auth/login", post(auth_handler::login))
        .route("/api/v1/auth/refresh", post(auth_handler::refresh))
        .route("/api/v1/auth/logout", post(auth_handler::logout))
        .route("/api/v1/products", get(product_handler::list).post(product_handler::create))
        .route(
            "/api/v1/products/:id",
            get(product_handler::get)
                .put(product_handler::update)
                .patch(product_handler::patch)
                .delete(product_handler::delete),
        );
    if state.cfg.swagger_enabled {
        app = app.route("/v3/api-docs", get(health_handler::api_docs));
    }

    app.fallback(health_handler::not_found)
        .layer(from_fn_with_state(state.clone(), middleware::global_rate_limit))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::new(REQUEST_TIMEOUT))
        .layer(from_fn_with_state(state.clone(), middleware::access_log))
        .layer(from_fn_with_state(state.clone(), middleware::cors))
        .layer(from_fn_with_state(state.clone(), middleware::shed_load))
        .layer(from_fn(problem::render_problems))
        .layer(from_fn(middleware::security_headers))
        .layer(from_fn(middleware::request_id))
        .with_state(state)
}

/// Caller IP from the socket. X-Forwarded-For is deliberately ignored: no
/// trusted proxy is configured, so it would let any client pick its IP.
pub(crate) fn client_ip(ext: &Extensions) -> String {
    ext.get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Runs a blocking use case (Argon2id, SQLite) off the async workers.
pub(crate) async fn blocking<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> crate::domain::DomainResult<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result.map_err(ApiError::from),
        Err(e) => {
            tracing::error!(error = %e, "blocking task failed");
            Err(ApiError::internal())
        }
    }
}

/// Extractor for the caller IP (see `client_ip`).
pub(crate) struct ClientIp(pub String);

#[axum::async_trait]
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(client_ip(&parts.extensions)))
    }
}
