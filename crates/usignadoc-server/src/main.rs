#![forbid(unsafe_code)]

mod api;
mod auth;
mod design;
mod state;
mod ui;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use usignadoc_pdf::load_or_generate_signing_key;
use usignadoc_store::{BlobStore, InlineSqliteBlobStore, LocalFsBlobStore, SqliteStore};

use crate::auth::{OidcAuth, OidcConfig};
use crate::state::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    let protected_ui = Router::new()
        .route("/", get(ui::dashboard))
        .route("/envelopes/demo", post(ui::create_demo_envelope))
        .route("/envelopes/templates/{slug}", post(ui::create_from_template))
        .route("/envelopes/upload", post(ui::upload_envelope))
        .route("/envelopes/bulk", post(ui::bulk_send_form))
        .route("/envelopes/{id}", get(ui::envelope_detail))
        .route("/envelopes/{id}/signers", post(ui::add_signer_form))
        .route(
            "/webhooks",
            get(ui::webhooks_page).post(ui::create_webhook_form),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::require_auth,
        ));

    Router::new()
        .merge(protected_ui)
        // OIDC Authentication routes
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/logout", get(auth::logout))
        // Public signer portal (accessible to external signers without SSO)
        .route(
            "/sign/{token}",
            get(ui::signing_portal).post(ui::submit_signature),
        )
        // REST API
        .route("/api/v1/health", get(api::health))
        .route("/api/v1/envelopes", get(api::list_envelopes))
        .route("/api/v1/envelopes/{id}/signers", post(api::add_signer))
        .route("/api/v1/envelopes/{id}/audit", get(api::get_audit))
        .route("/api/v1/envelopes/{id}/pdf", get(api::download_pdf))
        .route("/api/v1/envelopes/{id}/verify-seal", get(api::verify_seal))
        .route("/api/v1/sign/{token}", post(api::sign_envelope))
        .route(
            "/api/v1/webhooks",
            get(api::list_webhooks).post(api::create_webhook),
        )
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
    let key_file =
        std::env::var("USIGNADOC_KEY_FILE").unwrap_or_else(|_| "usignadoc.key.json".to_string());
    let addr: SocketAddr = std::env::var("USIGNADOC_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_string())
        .parse()?;
    let webhook_secret = std::env::var("USIGNADOC_WEBHOOK_SECRET")
        .unwrap_or_else(|_| "whsec_dev_change_me".to_string());
    let siem_url = std::env::var("USIGNADOC_SIEM_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let siem_token = std::env::var("USIGNADOC_SIEM_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let resend_api_key = std::env::var("USIGNADOC_RESEND_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let email_from = std::env::var("USIGNADOC_EMAIL_FROM")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Usignadoc <noreply@usignadoc.local>".to_string());
    let public_url = std::env::var("USIGNADOC_PUBLIC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:3000".to_string());

    let store = Arc::new(SqliteStore::open(&db_path)?);
    let blobs: Arc<dyn BlobStore> = match std::env::var("USIGNADOC_BLOB_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(dir) => {
            tracing::info!(blob_dir = %dir, "Using local filesystem blob store");
            Arc::new(LocalFsBlobStore::new(dir))
        }
        None => {
            tracing::info!("Using inline SQLite blob store (set USIGNADOC_BLOB_DIR for off-DB storage)");
            Arc::new(InlineSqliteBlobStore::new(Arc::clone(&store)))
        }
    };
    let oidc = OidcConfig::from_env(&public_url).map(|cfg| {
        tracing::info!(issuer = %cfg.issuer, "OIDC SSO authentication enabled");
        Arc::new(OidcAuth::new(cfg))
    });
    let signing_key = load_or_generate_signing_key(&key_file)?;
    let http_client = AppState::build_http_client()?;
    let state = Arc::new(AppState {
        store,
        blobs,
        signing_key,
        webhook_secret,
        http_client,
        siem_url,
        siem_token,
        resend_api_key,
        email_from,
        public_url,
        oidc,
    });

    let app = build_router(state);
    tracing::info!("Usignadoc (100% Safe Rust) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
