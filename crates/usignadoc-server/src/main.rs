#![forbid(unsafe_code)]

mod api;
mod auth;
mod design;
mod state;
mod ui;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use usignadoc_pdf::load_or_generate_signing_key;
use usignadoc_store::{BlobStore, InlineSqliteBlobStore, LocalFsBlobStore, SqliteStore};

use crate::auth::{OidcAuth, OidcConfig};
use crate::state::{AppState, SmtpConfig};

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'",
        ),
    );
    resp
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let protected_ui = Router::new()
        .route("/", get(ui::dashboard))
        .route("/envelopes/demo", post(ui::create_demo_envelope))
        .route("/envelopes/templates/{slug}", post(ui::create_from_template))
        .route("/envelopes/upload", post(ui::upload_envelope))
        .route("/envelopes/bulk", post(ui::bulk_send_form))
        .route("/envelopes/{id}", get(ui::envelope_detail))
        .route("/envelopes/{id}/pdf", get(ui::envelope_pdf))
        .route("/envelopes/{id}/signers", post(ui::add_signer_form))
        .route("/envelopes/{id}/void", post(ui::void_envelope))
        .route(
            "/webhooks",
            get(ui::webhooks_page).post(ui::create_webhook_form),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::require_auth,
        ));

    let protected_api = Router::new()
        .route("/api/v1/envelopes", get(api::list_envelopes))
        .route("/api/v1/envelopes/{id}/signers", post(api::add_signer))
        .route("/api/v1/envelopes/{id}/void", post(api::void_envelope))
        .route("/api/v1/envelopes/{id}/audit", get(api::get_audit))
        .route("/api/v1/envelopes/{id}/pdf", get(api::download_pdf))
        .route("/api/v1/envelopes/{id}/verify-seal", get(api::verify_seal))
        .route("/api/v1/sign/{token}", post(api::sign_envelope))
        .route(
            "/api/v1/webhooks",
            get(api::list_webhooks).post(api::create_webhook),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::require_api_key,
        ));

    Router::new()
        .merge(protected_ui)
        .merge(protected_api)
        // OIDC Authentication routes
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/logout", get(auth::logout))
        // Public signer portal (accessible to external signers without SSO)
        .route(
            "/sign/{token}",
            get(ui::signing_portal).post(ui::submit_signature),
        )
        .route("/sign/{token}/pdf", get(ui::signer_pdf))
        .route("/sign/{token}/decline", post(ui::decline_signature))
        // Public ROI calculator & private deployment landing page
        .route("/roi", get(ui::roi_calculator))
        // Public health check endpoint
        .route("/api/v1/health", get(api::health))
        .layer(middleware::from_fn(security_headers))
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
    let api_key = std::env::var("USIGNADOC_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if api_key.is_some() {
        tracing::info!("REST API Bearer token authentication enabled (USIGNADOC_API_KEY)");
    }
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
    let smtp = SmtpConfig::from_env(&email_from);
    if let Some(ref cfg) = smtp {
        tracing::info!(
            smtp_host = %cfg.host,
            smtp_port = cfg.port,
            "Pure-Rust SMTP STARTTLS email transport enabled"
        );
    }
    let public_url = std::env::var("USIGNADOC_PUBLIC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:3000".to_string());

    let store = Arc::new(SqliteStore::open(&db_path)?);
    let (blobs, blob_mode): (Arc<dyn BlobStore>, String) = match std::env::var("USIGNADOC_BLOB_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(dir) => {
            tracing::info!(blob_dir = %dir, "Using local filesystem blob store");
            (Arc::new(LocalFsBlobStore::new(dir)), "local_fs".to_string())
        }
        None => {
            tracing::info!("Using inline SQLite blob store (set USIGNADOC_BLOB_DIR for off-DB storage)");
            (
                Arc::new(InlineSqliteBlobStore::new(Arc::clone(&store))),
                "inline_sqlite".to_string(),
            )
        }
    };
    let oidc = OidcConfig::from_env(&public_url).map(|cfg| {
        tracing::info!(issuer = %cfg.issuer, "OIDC SSO authentication enabled");
        Arc::new(OidcAuth::new(cfg))
    });
    let signing_key = load_or_generate_signing_key(&key_file)?;
    let http_client = AppState::build_http_client()?;
    let webhook_client = AppState::build_webhook_client()?;
    let allow_insecure_webhooks = std::env::var("USIGNADOC_ALLOW_INSECURE_WEBHOOKS")
        .ok()
        .as_deref()
        == Some("1");
    let state = Arc::new(AppState {
        store,
        blobs,
        blob_mode,
        signing_key,
        webhook_secret,
        api_key,
        http_client,
        webhook_client,
        allow_insecure_webhooks,
        siem_url,
        siem_token,
        smtp,
        resend_api_key,
        email_from,
        public_url,
        oidc,
    });

    let app = build_router(state);
    tracing::info!("Usignadoc (100% Safe Rust) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("Usignadoc shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "Failed to install Ctrl+C signal handler");
        return;
    }
    tracing::info!("Shutdown signal received, draining connections...");
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use tokio::sync::oneshot;
    use usignadoc_core::{
        AuditAction, Envelope, EnvelopeStatus, Signer, SignerStatus, generate_signing_token,
        sha256_hex,
    };
    use usignadoc_store::WebhookSubscription;
    use uuid::Uuid;

    fn test_state(api_key: Option<&str>) -> Arc<AppState> {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let blobs = Arc::new(InlineSqliteBlobStore::new(Arc::clone(&store)));
        Arc::new(AppState {
            store,
            blobs,
            blob_mode: "inline_sqlite".to_string(),
            signing_key: usignadoc_pdf::generate_signing_key(),
            webhook_secret: "whsec_test".to_string(),
            api_key: api_key.map(str::to_string),
            http_client: AppState::build_http_client().unwrap(),
            webhook_client: AppState::build_webhook_client().unwrap(),
            allow_insecure_webhooks: false,
            siem_url: None,
            siem_token: None,
            smtp: None,
            resend_api_key: None,
            email_from: "Usignadoc <noreply@usignadoc.local>".to_string(),
            public_url: "http://127.0.0.1:3000".to_string(),
            oidc: None,
        })
    }

    async fn spawn_app(state: Arc<AppState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn api_key_auth_protects_api_but_keeps_health_open() {
        let state = test_state(Some("sk_live_super_secret"));
        let (addr, handle) = spawn_app(state).await;
        let client = reqwest::Client::new();

        // /api/v1/health is always open and returns rich metadata
        let health_resp = client
            .get(format!("http://{addr}/api/v1/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
        let health_json: serde_json::Value = health_resp.json().await.unwrap();
        assert_eq!(health_json["status"], "ok");
        assert_eq!(
            health_json["seal_algorithm"],
            "Hybrid-TwoField-Ed25519-ML-DSA-65-SHA384-v1"
        );
        assert_eq!(health_json["api_key_enabled"], true);
        assert_eq!(health_json["oidc_enabled"], false);
        assert_eq!(health_json["siem_enabled"], false);
        assert_eq!(health_json["blob_mode"], "inline_sqlite");

        // Missing API key -> 401
        let unauth = client
            .get(format!("http://{addr}/api/v1/envelopes"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Wrong API key -> 401
        let wrong = client
            .get(format!("http://{addr}/api/v1/envelopes"))
            .bearer_auth("sk_wrong_key")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Valid API key -> 200
        let ok = client
            .get(format!("http://{addr}/api/v1/envelopes"))
            .bearer_auth("sk_live_super_secret")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);

        handle.abort();
    }

    #[tokio::test]
    async fn api_is_open_when_api_key_unset() {
        let state = test_state(None);
        let (addr, handle) = spawn_app(state).await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("http://{addr}/api/v1/envelopes"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        handle.abort();
    }

    #[tokio::test]
    async fn void_envelope_marks_voided_audits_and_dispatches_webhook() {
        let (tx, rx) = oneshot::channel::<String>();
        let tx = Arc::new(tokio::sync::Mutex::new(Some(tx)));
        let hook_app = Router::new().route(
            "/hook",
            post(move |headers: axum::http::HeaderMap| {
                let tx = Arc::clone(&tx);
                async move {
                    let event = headers
                        .get("x-usignadoc-event")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if let Some(sender) = tx.lock().await.take() {
                        let _ = sender.send(event);
                    }
                    axum::http::StatusCode::OK
                }
            }),
        );
        let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook_addr = hook_listener.local_addr().unwrap();
        let hook_handle = tokio::spawn(async move {
            let _ = axum::serve(hook_listener, hook_app).await;
        });

        let state = test_state(None);
        state
            .store
            .create_webhook(&WebhookSubscription {
                id: Uuid::new_v4(),
                url: format!("http://{hook_addr}/hook"),
                description: "Void webhook".to_string(),
                secret: "whsec_void".to_string(),
                active: true,
                created_at: Utc::now(),
            })
            .unwrap();

        let pdf = b"%PDF-1.5 void test";
        let env_id = Uuid::new_v4();
        let env = Envelope {
            id: env_id,
            title: "Voidable NDA".to_string(),
            owner_email: "owner@acme.com".to_string(),
            status: EnvelopeStatus::Sent,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        state.create_envelope_with_pdf(&env, pdf).await.unwrap();

        let (addr, handle) = spawn_app(Arc::clone(&state)).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{addr}/api/v1/envelopes/{env_id}/void"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let updated = state.store.get_envelope(env_id).unwrap();
        assert_eq!(updated.status, EnvelopeStatus::Voided);

        let audit = state.store.list_audit_entries(env_id).unwrap();
        assert!(audit.iter().any(|e| e.action == AuditAction::EnvelopeVoided));

        let received_event = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("timed out waiting for void webhook")
            .expect("webhook channel closed");
        assert_eq!(received_event, "envelope_voided");

        // Voiding a completed envelope must be rejected with 409 Conflict
        let completed_id = Uuid::new_v4();
        let completed_env = Envelope {
            id: completed_id,
            title: "Completed NDA".to_string(),
            owner_email: "owner@acme.com".to_string(),
            status: EnvelopeStatus::Completed,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: Some(sha256_hex(pdf)),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        state
            .create_envelope_with_pdf(&completed_env, pdf)
            .await
            .unwrap();
        let conflict = client
            .post(format!(
                "http://{addr}/api/v1/envelopes/{completed_id}/void"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), reqwest::StatusCode::CONFLICT);

        handle.abort();
        hook_handle.abort();
    }

    #[tokio::test]
    async fn signer_decline_marks_declined_audits_and_blocks_signing() {
        let state = test_state(None);
        let pdf = b"%PDF-1.5 decline test";
        let env_id = Uuid::new_v4();
        let env = Envelope {
            id: env_id,
            title: "Declinable Contract".to_string(),
            owner_email: "owner@acme.com".to_string(),
            status: EnvelopeStatus::Sent,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        state.create_envelope_with_pdf(&env, pdf).await.unwrap();

        let token = generate_signing_token();
        let signer = Signer {
            id: Uuid::new_v4(),
            envelope_id: env_id,
            name: "Jordan Lee".to_string(),
            email: "jordan@partner.com".to_string(),
            role: "Counterparty".to_string(),
            signing_token: token.clone(),
            status: SignerStatus::Pending,
            signed_at: None,
            ip_address: None,
            user_agent: None,
        };
        state.store.add_signer(&signer).unwrap();

        let (addr, handle) = spawn_app(Arc::clone(&state)).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // POST /sign/{token}/decline -> 303 redirect back to /sign/{token}
        let decline_resp = client
            .post(format!("http://{addr}/sign/{token}/decline"))
            .send()
            .await
            .unwrap();
        assert_eq!(decline_resp.status(), reqwest::StatusCode::SEE_OTHER);

        let updated_signer = state.store.get_signer_by_token(&token).unwrap();
        assert_eq!(updated_signer.status, SignerStatus::Declined);

        let audit = state.store.list_audit_entries(env_id).unwrap();
        assert!(audit.iter().any(|e| e.action == AuditAction::SignerDeclined));

        // Further signing on the declined token must be blocked (409 Conflict)
        let api_sign_resp = client
            .post(format!("http://{addr}/api/v1/sign/{token}"))
            .json(&serde_json::json!({"signature": "/s/ Jordan Lee"}))
            .send()
            .await
            .unwrap();
        assert_eq!(api_sign_resp.status(), reqwest::StatusCode::CONFLICT);

        let ui_sign_resp = client
            .post(format!("http://{addr}/sign/{token}"))
            .form(&[("field_1", "/s/ Jordan Lee")])
            .send()
            .await
            .unwrap();
        assert_eq!(ui_sign_resp.status(), reqwest::StatusCode::CONFLICT);

        handle.abort();
    }

    #[tokio::test]
    async fn roi_calculator_is_public_and_computes_savings() {
        let state = test_state(Some("sk_live_super_secret"));
        let (addr, handle) = spawn_app(state).await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("http://{addr}/roi?seats=25&plan=pro"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert!(body.contains("$19,000"), "expected $19,000 in ROI output");
        assert!(body.contains("$13,500"), "expected $13,500 annual DocuSign cost");
        assert!(body.contains("$5,000"), "expected $5,000 Year 1 cost");
        assert!(body.contains("$3,000"), "expected $3,000 Year 2+ cost");

        handle.abort();
    }

    #[tokio::test]
    async fn webhook_ssrf_rejection_and_secret_redaction() {
        let state = test_state(None);
        let (addr, handle) = spawn_app(state).await;
        let client = reqwest::Client::new();

        // IMDS link-local target must be rejected with 400 Bad Request
        let imds = client
            .post(format!("http://{addr}/api/v1/webhooks"))
            .json(&serde_json::json!({
                "url": "http://169.254.169.254/latest/meta-data",
                "description": "IMDS probe"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(imds.status(), reqwest::StatusCode::BAD_REQUEST);

        // Loopback target must be rejected with 400 Bad Request
        let loopback = client
            .post(format!("http://{addr}/api/v1/webhooks"))
            .json(&serde_json::json!({
                "url": "http://127.0.0.1:8080/hook",
                "description": "Loopback probe"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(loopback.status(), reqwest::StatusCode::BAD_REQUEST);

        // Valid HTTPS webhook is accepted and secret is redacted in both POST and GET
        let secret_val = "whsec_super_secret_do_not_leak";
        let created = client
            .post(format!("http://{addr}/api/v1/webhooks"))
            .json(&serde_json::json!({
                "url": "https://hooks.example.com/usignadoc",
                "description": "Prod CRM",
                "secret": secret_val
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), reqwest::StatusCode::CREATED);
        let created_body = created.text().await.unwrap();
        assert!(
            !created_body.contains(secret_val),
            "POST /api/v1/webhooks leaked webhook secret"
        );
        assert!(
            !created_body.contains("\"secret\""),
            "POST /api/v1/webhooks serialized secret field"
        );

        let listed = client
            .get(format!("http://{addr}/api/v1/webhooks"))
            .send()
            .await
            .unwrap();
        assert_eq!(listed.status(), reqwest::StatusCode::OK);
        let listed_body = listed.text().await.unwrap();
        assert!(
            !listed_body.contains(secret_val),
            "GET /api/v1/webhooks leaked webhook secret"
        );
        assert!(
            !listed_body.contains("\"secret\""),
            "GET /api/v1/webhooks serialized secret field"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn token_scoped_signer_pdf_works_with_api_key_and_sets_security_headers() {
        let state = test_state(Some("sk_live_super_secret"));
        let pdf = b"%PDF-1.5 signer pdf test";
        let env_id = Uuid::new_v4();
        let env = Envelope {
            id: env_id,
            title: "Signer PDF Test".to_string(),
            owner_email: "owner@acme.com".to_string(),
            status: EnvelopeStatus::Sent,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        state.create_envelope_with_pdf(&env, pdf).await.unwrap();

        let token = generate_signing_token();
        let signer = Signer {
            id: Uuid::new_v4(),
            envelope_id: env_id,
            name: "Casey Kim".to_string(),
            email: "casey@partner.com".to_string(),
            role: "Signer".to_string(),
            signing_token: token.clone(),
            status: SignerStatus::Pending,
            signed_at: None,
            ip_address: None,
            user_agent: None,
        };
        state.store.add_signer(&signer).unwrap();

        let (addr, handle) = spawn_app(state).await;
        let client = reqwest::Client::new();

        // /api/v1/envelopes/{id}/pdf requires API key -> 401
        let api_pdf = client
            .get(format!("http://{addr}/api/v1/envelopes/{env_id}/pdf"))
            .send()
            .await
            .unwrap();
        assert_eq!(api_pdf.status(), reqwest::StatusCode::UNAUTHORIZED);

        // /sign/{token}/pdf works without API key and returns the PDF + security headers
        let signer_pdf = client
            .get(format!("http://{addr}/sign/{token}/pdf"))
            .send()
            .await
            .unwrap();
        assert_eq!(signer_pdf.status(), reqwest::StatusCode::OK);
        assert_eq!(
            signer_pdf
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            signer_pdf
                .headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            signer_pdf
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            signer_pdf
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'")
        );
        let bytes = signer_pdf.bytes().await.unwrap();
        assert_eq!(bytes.as_ref(), pdf);

        // Invalid token -> 404 Not Found
        let bad_token = client
            .get(format!("http://{addr}/sign/not_a_real_token/pdf"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_token.status(), reqwest::StatusCode::NOT_FOUND);

        handle.abort();
    }
}
