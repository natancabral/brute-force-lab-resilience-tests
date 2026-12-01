//! Composition root: wires every adapter behind the application ports and
//! runs the hardened HTTP server. `main` and the integration tests share it.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::adapter::inbound::web::{self, AppState, Metrics, MAX_IN_FLIGHT};
use crate::adapter::outbound::clock::SystemClock;
use crate::adapter::outbound::events::EventBus;
use crate::adapter::outbound::persistence::{
    Db, SqliteAuditRepository, SqliteProductRepository, SqliteTokenRepository, SqliteUserRepository,
};
use crate::adapter::outbound::ratelimit::{BanTracker, TokenBucketLimiter};
use crate::adapter::outbound::security::{Argon2idHasher, EdDsaIssuer, KeyPair};
use crate::application::port::outbound::{Clock, PasswordHasher};
use crate::application::service::{AuthService, ProductService};
use crate::config::Config;

/// Time allowed to receive a request's headers (slowloris).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Max bytes buffered for a request head (like Go's MaxHeaderBytes).
const MAX_HEADER_BYTES: usize = 64 * 1024;

const BAN_THRESHOLD: u32 = 10;
const BAN_DURATION: Duration = Duration::from_secs(10 * 60);

pub struct App {
    pub router: Router,
    pub state: AppState,
    pub auth: Arc<AuthService>,
}

/// Builds the application. Must run inside a Tokio runtime: it spawns the
/// audit subscriber and the limiter janitor.
pub fn build(cfg: Config) -> Result<App, String> {
    build_with_hasher(cfg, Arc::new(Argon2idHasher::new()))
}

/// Like `build`, with an injectable password hasher (tests use a cheaper
/// Argon2id cost; production always uses the contract's).
pub fn build_with_hasher(cfg: Config, hasher: Arc<dyn PasswordHasher>) -> Result<App, String> {
    let data_dir = Path::new(&cfg.data_dir);
    let db = Arc::new(Db::open(data_dir)?);
    let keys = Arc::new(KeyPair::load_or_generate(&data_dir.join("keys"))?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let users = Arc::new(SqliteUserRepository::new(db.clone()));
    let products = Arc::new(SqliteProductRepository::new(db.clone()));
    let tokens = Arc::new(SqliteTokenRepository::new(db.clone()));
    let audit = Arc::new(SqliteAuditRepository::new(db.clone()));

    let issuer = Arc::new(EdDsaIssuer::new(
        keys,
        &cfg.jwt_issuer,
        &cfg.jwt_audience,
        chrono::Duration::minutes(cfg.access_token_ttl_min),
        clock.clone(),
    ));
    let (events, _subscriber) = EventBus::start(audit);

    let auth = Arc::new(AuthService::new(
        users,
        tokens.clone(),
        hasher,
        issuer.clone(),
        events.clone(),
        clock.clone(),
        chrono::Duration::days(cfg.refresh_token_ttl_days),
    ));
    let product_service = Arc::new(ProductService::new(products, events.clone(), clock));

    let limiter = Arc::new(TokenBucketLimiter::new());
    let bans = Arc::new(BanTracker::new(BAN_THRESHOLD, BAN_DURATION));
    spawn_janitor(limiter.clone(), bans.clone());

    let state = AppState {
        auth: auth.clone(),
        products: product_service,
        tokens,
        issuer,
        limiter,
        bans,
        events,
        db,
        metrics: Arc::new(Metrics::default()),
        cfg: Arc::new(cfg),
        in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
    };
    Ok(App { router: web::router(state.clone()), state, auth })
}

fn spawn_janitor(limiter: Arc<TokenBucketLimiter>, bans: Arc<BanTracker>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5 * 60));
        loop {
            tick.tick().await;
            limiter.evict_idle(Duration::from_secs(30 * 60));
            bans.evict_expired();
        }
    });
}

/// Serves HTTP/1.1 until `shutdown` resolves. Uses hyper directly (instead
/// of `axum::serve`) to get a header read timeout against slowloris; the
/// body/handler deadline is the router's TimeoutLayer.
pub async fn serve(listener: TcpListener, router: Router, shutdown: impl Future<Output = ()>) {
    tokio::pin!(shutdown);
    loop {
        let (stream, addr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let router = router.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo::<SocketAddr>(addr));
                router.clone().oneshot(req)
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_buf_size(MAX_HEADER_BYTES)
                .serve_connection(TokioIo::new(stream), service);
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "connection closed with error");
            }
        });
    }
}
