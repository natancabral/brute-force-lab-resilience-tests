//! Binary entry point: config, logging, admin seed, then the server.

use std::sync::Arc;

use rust_api::bootstrap;
use rust_api::config::Config;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let cfg = Config::from_env();

    tracing_subscriber::fmt()
        .json()
        .with_current_span(false)
        .with_env_filter(EnvFilter::try_new(&cfg.log_level).unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let port = cfg.port;
    let (admin_email, admin_password) = (cfg.admin_email.clone(), cfg.admin_password.clone());

    let app = match bootstrap::build(cfg) {
        Ok(app) => app,
        Err(e) => {
            tracing::error!(error = %e, "startup failed");
            std::process::exit(1);
        }
    };

    if !admin_email.is_empty() && !admin_password.is_empty() {
        let auth = Arc::clone(&app.auth);
        match tokio::task::spawn_blocking(move || auth.seed_admin(&admin_email, &admin_password)).await {
            Ok(Ok(true)) => tracing::info!("admin user seeded"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "failed to seed admin user"),
            Err(e) => tracing::error!(error = %e, "failed to seed admin user"),
        }
    }

    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, port, "bind failed");
            std::process::exit(1);
        }
    };
    tracing::info!(port, "server starting");
    bootstrap::serve(listener, app.router, shutdown_signal()).await;
    tracing::info!("shutting down");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}
