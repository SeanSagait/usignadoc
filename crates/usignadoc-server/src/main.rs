#![forbid(unsafe_code)]

mod api;
mod design;
mod state;
mod ui;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use usignadoc_pdf::generate_signing_key;
use usignadoc_store::SqliteStore;

use crate::state::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Web UI (100% pure Rust HTML rendering)
        .route("/", get(ui::dashboard))
        .route("/envelopes/demo", post(ui::create_demo_envelope))
        .route("/envelopes/upload", post(ui::upload_envelope))
        .route("/envelopes/bulk", post(ui::bulk_send_form))
        .route("/envelopes/{id}", get(ui::envelope_detail))
        .route(
            "/sign/{token}",
            get(ui::signing_portal).post(ui::submit_signature),
        )
        // REST API
        .route("/api/v1/health", get(api::health))
        .route("/api/v1/envelopes", get(api::list_envelopes))
        .route("/api/v1/envelopes/{id}/audit", get(api::get_audit))
        .route("/api/v1/envelopes/{id}/pdf", get(api::download_pdf))
        .route("/api/v1/envelopes/{id}/verify-seal", get(api::verify_seal))
        .layer(RequestBodyLimitLayer::new(25 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let db_path = std::env::var("USIGNADOC_DB").unwrap_or_else(|_| "usignadoc.db".to_string());
    let addr: SocketAddr = std::env::var("USIGNADOC_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_string())
        .parse()?;
    let webhook_secret = std::env::var("USIGNADOC_WEBHOOK_SECRET")
        .unwrap_or_else(|_| "whsec_dev_change_me".to_string());

    let store = SqliteStore::open(&db_path)?;
    let signing_key = generate_signing_key();
    let state = Arc::new(AppState {
        store,
        signing_key,
        webhook_secret,
    });

    let app = build_router(state);
    tracing::info!("Usignadoc (100% Safe Rust) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
