use std::{net::SocketAddr, sync::Arc, time::Duration};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use pdns_web_backend::{
    auth::{middleware::IpRateLimiter, session::cleanup_expired_sessions},
    build_router,
    config::AppConfig,
    db, AppState,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pdns_web_backend=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Arc::new(AppConfig::from_env()?);
    let pool = db::init_pool(&config.database_url).await?;

    // Background expired-session & MFA challenge reaper (runs every 5 minutes)
    let rate_limiter = IpRateLimiter::default();
    let cleanup_pool = pool.clone();
    let cleanup_limiter = rate_limiter.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            if let Err(err) = cleanup_expired_sessions(&cleanup_pool).await {
                tracing::warn!(error = %err, "Expired session cleanup failed");
            }
            // Longest limiter window used by the auth handlers is 60s
            cleanup_limiter.prune(Duration::from_secs(60)).await;
        }
    });

    let bind_addr: SocketAddr = config.bind_addr.parse()?;
    let state = AppState {
        pool,
        config,
        rate_limiter,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!("PowerDNS Web Client backend listening on http://{}", bind_addr);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
