#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use chrono::Utc;
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use usignadoc_core::{
    AuditAction, AuditEntry, Envelope, Signer, WebhookEvent, WebhookPayload, sign_webhook_payload,
};
use usignadoc_pdf::HybridSigningKey;
use usignadoc_store::{BlobStore, SqliteStore, WebhookDelivery, pdf_blob_key};
use uuid::Uuid;

use crate::auth::{OidcAuth, SessionClaims, extract_session_from_headers};

const HTTP_TIMEOUT_SECS: u64 = 10;
const RESEND_API_URL: &str = "https://api.resend.com/emails";
const DEFAULT_SMTP_PORT: u16 = 587;

#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub from: String,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("pass", &self.pass.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from)
            .finish()
    }
}

impl SmtpConfig {
    /// Load SMTP configuration from environment variables when `USIGNADOC_SMTP_HOST` is set.
    pub fn from_env(email_from: &str) -> Option<Self> {
        let host = std::env::var("USIGNADOC_SMTP_HOST")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let port = std::env::var("USIGNADOC_SMTP_PORT")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(DEFAULT_SMTP_PORT);
        let user = std::env::var("USIGNADOC_SMTP_USER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let pass = std::env::var("USIGNADOC_SMTP_PASS")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Some(Self {
            host,
            port,
            user,
            pass,
            from: email_from.to_string(),
        })
    }

    /// Build a multipart plain-text + HTML signing-link email message.
    pub fn build_signing_message(
        &self,
        to_email: &str,
        signer_name: &str,
        title: &str,
        signing_link: &str,
    ) -> Result<Message, String> {
        let from_mailbox: Mailbox = self
            .from
            .parse()
            .map_err(|e| format!("Invalid SMTP From address '{}': {e}", self.from))?;
        let to_mailbox: Mailbox = to_email
            .parse()
            .map_err(|e| format!("Invalid recipient email '{to_email}': {e}"))?;

        let subject = format!("Signature requested: {title}");
        let text = format!(
            "Hello {signer_name},\n\nYou have been invited to review and sign \"{title}\".\n\nOpen your secure signing link:\n{signing_link}\n\n— Usignadoc"
        );
        let html = format!(
            "<p>Hello {signer_name_esc},</p><p>You have been invited to review and sign <strong>{title_esc}</strong>.</p><p><a href=\"{signing_link_esc}\">Review &amp; Sign Document</a></p><p>Or copy this link: {signing_link_esc}</p>",
            signer_name_esc = crate::design::esc(signer_name),
            title_esc = crate::design::esc(title),
            signing_link_esc = crate::design::esc(signing_link),
        );

        Message::builder()
            .from(from_mailbox)
            .to(to_mailbox)
            .subject(subject)
            .multipart(MultiPart::alternative_plain_html(text, html))
            .map_err(|e| format!("Failed to build SMTP message: {e}"))
    }
}

#[derive(Debug)]
pub struct AppState {
    pub store: Arc<SqliteStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub blob_mode: String,
    pub signing_key: HybridSigningKey,
    pub webhook_secret: String,
    pub api_key: Option<String>,
    pub http_client: reqwest::Client,
    pub webhook_client: reqwest::Client,
    pub allow_insecure_webhooks: bool,
    pub siem_url: Option<String>,
    pub siem_token: Option<String>,
    pub smtp: Option<SmtpConfig>,
    pub resend_api_key: Option<String>,
    pub email_from: String,
    pub public_url: String,
    pub oidc: Option<Arc<OidcAuth>>,
}

fn is_blocked_ipv4(ip: Ipv4Addr, allow_localhost_http: bool) -> bool {
    if ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return true;
    }
    if ip.is_loopback() && !allow_localhost_http {
        return true;
    }
    false
}

fn is_blocked_ipv6(ip: Ipv6Addr, allow_localhost_http: bool) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4, allow_localhost_http);
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg0 = ip.segments()[0];
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    if is_link_local || is_unique_local {
        return true;
    }
    if ip.is_loopback() && !allow_localhost_http {
        return true;
    }
    false
}

/// Validate a webhook destination URL against SSRF targets.
///
/// Requires `https://` unless `allow_localhost_http` is enabled (for local development/tests),
/// and rejects loopback, link-local/IMDS, private RFC1918/ULA, and unspecified addresses.
pub fn validate_webhook_url(url: &str, allow_localhost_http: bool) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Webhook URL is required".to_string());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid webhook URL: {e}"))?;

    match parsed.scheme() {
        "https" => {}
        "http" if allow_localhost_http => {}
        "http" => {
            return Err("Webhook URL must use https:// (set USIGNADOC_ALLOW_INSECURE_WEBHOOKS=1 for local dev)".to_string());
        }
        other => {
            return Err(format!("Unsupported webhook URL scheme: {other}"));
        }
    }

    let Some(raw_host) = parsed.host_str() else {
        return Err("Webhook URL must include a host".to_string());
    };
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);

    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_localhost_http),
            std::net::IpAddr::V6(v6) => is_blocked_ipv6(v6, allow_localhost_http),
        };
        if blocked {
            return Err(format!("Webhook URL targets a blocked IP address: {ip}"));
        }
    } else {
        let lower = raw_host.to_ascii_lowercase();
        if lower.is_empty() {
            return Err("Webhook URL host is empty".to_string());
        }
        if !allow_localhost_http && (lower == "localhost" || lower.ends_with(".localhost")) {
            return Err("Webhook URL cannot target localhost".to_string());
        }
    }

    Ok(())
}

impl AppState {
    /// Build a pure-Rust TLS `reqwest::Client` with the standard 10s timeout.
    pub fn build_http_client() -> reqwest::Result<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .build()
    }

    /// Build a dedicated webhook `reqwest::Client` that never follows redirects (SSRF defense).
    pub fn build_webhook_client() -> reqwest::Result<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
    }

    /// Persist envelope metadata in SQLite and write the original PDF to the configured [`BlobStore`].
    pub async fn create_envelope_with_pdf(
        &self,
        envelope: &Envelope,
        pdf: &[u8],
    ) -> Result<(), String> {
        self.store
            .create_envelope(envelope, &[])
            .map_err(|e| e.to_string())?;
        let key = pdf_blob_key(envelope.id, false);
        self.blobs
            .put_pdf(&key, pdf)
            .await
            .map_err(|e| e.to_string())
    }

    /// Persist sealed PDF bytes in the configured [`BlobStore`] and mark the envelope completed in SQLite.
    pub async fn save_sealed_pdf(
        &self,
        envelope_id: Uuid,
        sealed_pdf: &[u8],
        sealed_sha256: &str,
    ) -> Result<(), String> {
        self.store
            .save_sealed_pdf(envelope_id, &[], sealed_sha256)
            .map_err(|e| e.to_string())?;
        let key = pdf_blob_key(envelope_id, true);
        self.blobs
            .put_pdf(&key, sealed_pdf)
            .await
            .map_err(|e| e.to_string())
    }

    /// Load an envelope's original or sealed PDF from the configured [`BlobStore`].
    pub async fn load_pdf(&self, envelope_id: Uuid, sealed: bool) -> Result<Vec<u8>, String> {
        let key = pdf_blob_key(envelope_id, sealed);
        self.blobs
            .get_pdf(&key)
            .await
            .map_err(|e| e.to_string())
    }

    /// Return the authenticated OIDC user session if OIDC is enabled and a valid cookie is present.
    pub fn current_user(&self, headers: &HeaderMap) -> Option<SessionClaims> {
        let oidc = self.oidc.as_ref()?;
        extract_session_from_headers(headers, &oidc.config.session_secret)
    }

    /// Sign, record, and asynchronously deliver a webhook event to every active subscriber.
    pub fn dispatch_webhook(
        self: &Arc<Self>,
        event: WebhookEvent,
        envelope_id: Uuid,
        data: serde_json::Value,
    ) {
        let payload = WebhookPayload {
            event_id: Uuid::new_v4(),
            event,
            envelope_id,
            occurred_at: Utc::now(),
            data,
        };
        let Ok(payload_json) = serde_json::to_string(&payload) else {
            return;
        };
        let event_name = match event {
            WebhookEvent::EnvelopeSent => "envelope_sent",
            WebhookEvent::SignerSigned => "signer_signed",
            WebhookEvent::EnvelopeCompleted => "envelope_completed",
            WebhookEvent::EnvelopeVoided => "envelope_voided",
        };
        let Ok(webhooks) = self.store.list_webhooks() else {
            return;
        };
        for wh in webhooks.into_iter().filter(|w| w.active) {
            let secret = if wh.secret.is_empty() {
                self.webhook_secret.as_bytes()
            } else {
                wh.secret.as_bytes()
            };
            let signature = sign_webhook_payload(secret, payload_json.as_bytes());
            let delivery_id = Uuid::new_v4();
            let delivery = WebhookDelivery {
                id: delivery_id,
                webhook_id: wh.id,
                event: event_name.to_string(),
                envelope_id,
                payload_json: payload_json.clone(),
                signature: signature.clone(),
                status: "pending".to_string(),
                created_at: Utc::now(),
            };
            let _ = self.store.record_webhook_delivery(&delivery);

            let state = Arc::clone(self);
            let url = wh.url;
            let body = payload_json.clone();
            let event_header = event_name.to_string();
            tokio::spawn(async move {
                let outcome = state
                    .webhook_client
                    .post(&url)
                    .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
                    .header("Content-Type", "application/json")
                    .header("X-Usignadoc-Signature", &signature)
                    .header("X-Usignadoc-Event", &event_header)
                    .body(body)
                    .send()
                    .await;

                let status = match outcome {
                    Ok(resp) if resp.status().is_success() => "delivered".to_string(),
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        tracing::warn!(
                            delivery_id = %delivery_id,
                            url = %url,
                            status_code = code,
                            "Webhook delivery returned non-2xx status"
                        );
                        format!("failed ({code})")
                    }
                    Err(err) => {
                        tracing::warn!(
                            delivery_id = %delivery_id,
                            url = %url,
                            error = %err,
                            "Webhook delivery failed"
                        );
                        "failed (network)".to_string()
                    }
                };
                let _ = state
                    .store
                    .update_webhook_delivery_status(delivery_id, &status);
            });
        }
    }

    /// Append a hash-chained audit entry and asynchronously drain it to the configured SIEM endpoint.
    pub fn record_audit(
        &self,
        envelope_id: Uuid,
        actor: &str,
        action: AuditAction,
        metadata_json: &str,
    ) -> usignadoc_store::Result<AuditEntry> {
        let entry = self
            .store
            .append_audit(envelope_id, actor, action, metadata_json)?;

        if let Some(siem_url) = self.siem_url.clone() {
            let client = self.http_client.clone();
            let token = self.siem_token.clone();
            let entry_clone = entry.clone();
            tokio::spawn(async move {
                let mut req = client
                    .post(&siem_url)
                    .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
                    .json(&entry_clone);
                if let Some(t) = token.as_deref().filter(|t| !t.trim().is_empty()) {
                    req = req.bearer_auth(t);
                }
                match req.send().await {
                    Ok(resp) if resp.status().is_success() => {}
                    Ok(resp) => {
                        tracing::warn!(
                            siem_url = %siem_url,
                            status_code = resp.status().as_u16(),
                            audit_id = %entry_clone.id,
                            "SIEM audit drain returned non-2xx status"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            siem_url = %siem_url,
                            error = %err,
                            audit_id = %entry_clone.id,
                            "SIEM audit drain failed"
                        );
                    }
                }
            });
        }

        Ok(entry)
    }

    /// Send a transactional signing-link email via SMTP (STARTTLS) or Resend when configured,
    /// or log the link locally.
    pub fn send_signing_email(&self, signer: &Signer, envelope_title: &str) {
        let base = self.public_url.trim_end_matches('/');
        let signing_link = format!("{base}/sign/{}", signer.signing_token);

        if let Some(smtp) = self.smtp.clone() {
            let to_email = signer.email.clone();
            let signer_name = signer.name.clone();
            let title = envelope_title.to_string();

            tokio::spawn(async move {
                let message = match smtp.build_signing_message(
                    &to_email,
                    &signer_name,
                    &title,
                    &signing_link,
                ) {
                    Ok(msg) => msg,
                    Err(err) => {
                        tracing::warn!(
                            signer_email = %to_email,
                            error = %err,
                            "Failed to construct SMTP signing email"
                        );
                        return;
                    }
                };

                let mut builder = match AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(
                    &smtp.host,
                ) {
                    Ok(b) => b
                        .port(smtp.port)
                        .timeout(Some(Duration::from_secs(HTTP_TIMEOUT_SECS))),
                    Err(err) => {
                        tracing::warn!(
                            smtp_host = %smtp.host,
                            error = %err,
                            "Failed to initialize SMTP STARTTLS transport"
                        );
                        return;
                    }
                };

                if let (Some(user), Some(pass)) = (smtp.user, smtp.pass) {
                    builder = builder.credentials(Credentials::new(user, pass));
                }

                let mailer = builder.build();
                match mailer.send(message).await {
                    Ok(_) => {
                        tracing::info!(
                            signer_email = %to_email,
                            envelope_title = %title,
                            smtp_host = %smtp.host,
                            "Transactional signing email dispatched via SMTP"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            signer_email = %to_email,
                            smtp_host = %smtp.host,
                            error = %err,
                            "Failed to dispatch signing email via SMTP"
                        );
                    }
                }
            });
            return;
        }

        let Some(api_key) = self
            .resend_api_key
            .clone()
            .filter(|k| !k.trim().is_empty())
        else {
            tracing::info!(
                signer_email = %signer.email,
                signer_name = %signer.name,
                envelope_title = %envelope_title,
                signing_link = %signing_link,
                "Signing link ready (set USIGNADOC_SMTP_HOST or USIGNADOC_RESEND_API_KEY to dispatch transactional email)"
            );
            return;
        };

        let client = self.http_client.clone();
        let from = self.email_from.clone();
        let to_email = signer.email.clone();
        let signer_name = signer.name.clone();
        let title = envelope_title.to_string();

        tokio::spawn(async move {
            let subject = format!("Signature requested: {title}");
            let text = format!(
                "Hello {signer_name},\n\nYou have been invited to review and sign \"{title}\".\n\nOpen your secure signing link:\n{signing_link}\n\n— Usignadoc"
            );
            let html = format!(
                "<p>Hello {signer_name_esc},</p><p>You have been invited to review and sign <strong>{title_esc}</strong>.</p><p><a href=\"{signing_link_esc}\">Review &amp; Sign Document</a></p><p>Or copy this link: {signing_link_esc}</p>",
                signer_name_esc = crate::design::esc(&signer_name),
                title_esc = crate::design::esc(&title),
                signing_link_esc = crate::design::esc(&signing_link),
            );
            let payload = serde_json::json!({
                "from": from,
                "to": [to_email],
                "subject": subject,
                "text": text,
                "html": html,
            });

            match client
                .post(RESEND_API_URL)
                .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
                .bearer_auth(&api_key)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    tracing::info!(
                        signer_email = %to_email,
                        envelope_title = %title,
                        "Transactional signing email dispatched via Resend"
                    );
                }
                Ok(resp) => {
                    tracing::warn!(
                        signer_email = %to_email,
                        status_code = resp.status().as_u16(),
                        "Resend email API returned non-2xx status"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        signer_email = %to_email,
                        error = %err,
                        "Failed to dispatch signing email via Resend"
                    );
                }
            }
        });
    }
}

pub type SharedState = Arc<AppState>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use tokio::sync::oneshot;
    use usignadoc_core::{Envelope, EnvelopeStatus, sha256_hex, verify_webhook_signature};
    use usignadoc_store::WebhookSubscription;

    #[tokio::test]
    async fn dispatch_webhook_delivers_signed_http_post_and_updates_status() {
        let (tx, rx) = oneshot::channel::<(String, String, String)>();
        let tx = Arc::new(tokio::sync::Mutex::new(Some(tx)));

        let receiver_app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: String| {
                let tx = Arc::clone(&tx);
                async move {
                    let sig = headers
                        .get("x-usignadoc-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let event = headers
                        .get("x-usignadoc-event")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if let Some(sender) = tx.lock().await.take() {
                        let _ = sender.send((sig, event, body));
                    }
                    axum::http::StatusCode::OK
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, receiver_app).await;
        });

        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let blobs = Arc::new(usignadoc_store::InlineSqliteBlobStore::new(Arc::clone(&store)));
        let secret = "whsec_live_delivery_test".to_string();
        let sub = WebhookSubscription {
            id: Uuid::new_v4(),
            url: format!("http://{addr}/hook"),
            description: "Local mock receiver".to_string(),
            secret: secret.clone(),
            active: true,
            created_at: Utc::now(),
        };
        store.create_webhook(&sub).unwrap();

        let state = Arc::new(AppState {
            store,
            blobs,
            blob_mode: "inline_sqlite".to_string(),
            signing_key: usignadoc_pdf::generate_signing_key(),
            webhook_secret: "whsec_default".to_string(),
            api_key: None,
            http_client: AppState::build_http_client().unwrap(),
            webhook_client: AppState::build_webhook_client().unwrap(),
            allow_insecure_webhooks: true,
            siem_url: None,
            siem_token: None,
            smtp: None,
            resend_api_key: None,
            email_from: "Usignadoc <noreply@usignadoc.local>".to_string(),
            public_url: "http://127.0.0.1:3000".to_string(),
            oidc: None,
        });

        let envelope_id = Uuid::new_v4();
        state.dispatch_webhook(
            WebhookEvent::EnvelopeCompleted,
            envelope_id,
            serde_json::json!({"sealed": true}),
        );

        let (received_sig, received_event, received_body) =
            tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .expect("timed out waiting for webhook delivery")
                .expect("receiver channel closed");

        assert_eq!(received_event, "envelope_completed");
        assert!(
            verify_webhook_signature(secret.as_bytes(), received_body.as_bytes(), &received_sig),
            "HMAC signature verification failed"
        );

        // Wait briefly for the spawned task to persist the updated status.
        let mut delivered = false;
        for _ in 0..20 {
            let deliveries = state.store.list_webhook_deliveries(10).unwrap();
            if deliveries
                .first()
                .is_some_and(|d| d.status == "delivered")
            {
                delivered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(delivered, "delivery status was not updated to 'delivered'");

        server_handle.abort();
    }

    #[tokio::test]
    async fn record_audit_drains_entry_to_siem_endpoint() {
        let (tx, rx) = oneshot::channel::<(String, AuditEntry)>();
        let tx = Arc::new(tokio::sync::Mutex::new(Some(tx)));

        let siem_app = Router::new().route(
            "/ingest",
            post(
                move |headers: HeaderMap, axum::Json(entry): axum::Json<AuditEntry>| {
                    let tx = Arc::clone(&tx);
                    async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        if let Some(sender) = tx.lock().await.take() {
                            let _ = sender.send((auth, entry));
                        }
                        axum::http::StatusCode::ACCEPTED
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, siem_app).await;
        });

        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let blobs = Arc::new(usignadoc_store::InlineSqliteBlobStore::new(Arc::clone(&store)));
        let pdf = b"%PDF-1.5 siem test";
        let env = Envelope {
            id: Uuid::new_v4(),
            title: "SIEM Test NDA".to_string(),
            owner_email: "sec@acme.com".to_string(),
            status: EnvelopeStatus::Draft,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        store.create_envelope(&env, pdf).unwrap();

        let state = AppState {
            store,
            blobs,
            blob_mode: "inline_sqlite".to_string(),
            signing_key: usignadoc_pdf::generate_signing_key(),
            webhook_secret: "whsec_default".to_string(),
            api_key: None,
            http_client: AppState::build_http_client().unwrap(),
            webhook_client: AppState::build_webhook_client().unwrap(),
            allow_insecure_webhooks: false,
            siem_url: Some(format!("http://{addr}/ingest")),
            siem_token: Some("siem_secret_token_123".to_string()),
            smtp: None,
            resend_api_key: None,
            email_from: "Usignadoc <noreply@usignadoc.local>".to_string(),
            public_url: "http://127.0.0.1:3000".to_string(),
            oidc: None,
        };

        let recorded = state
            .record_audit(env.id, "sec@acme.com", AuditAction::EnvelopeCreated, "{}")
            .unwrap();

        let (auth_header, received_entry) = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("timed out waiting for SIEM drain")
            .expect("SIEM channel closed");

        assert_eq!(auth_header, "Bearer siem_secret_token_123");
        assert_eq!(received_entry.id, recorded.id);
        assert_eq!(received_entry.envelope_id, env.id);
        assert_eq!(received_entry.entry_hash, recorded.entry_hash);

        server_handle.abort();
    }

    #[test]
    fn smtp_config_builds_escaped_multipart_signing_message() {
        let smtp = SmtpConfig {
            host: "smtp.example.com".to_string(),
            port: 587,
            user: Some("mailer@example.com".to_string()),
            pass: Some("super_secret_smtp_pass".to_string()),
            from: "Usignadoc <noreply@example.com>".to_string(),
        };

        // Debug output must redact password
        let debug_str = format!("{smtp:?}");
        assert!(!debug_str.contains("super_secret_smtp_pass"));
        assert!(debug_str.contains("[REDACTED]"));

        let msg = smtp
            .build_signing_message(
                "alice@partner.com",
                "Alice <script> & Co.",
                "MSA \"2026\" & NDA",
                "https://sign.example.com/sign/tok_123?a=1&b=2",
            )
            .expect("should build valid multipart SMTP message");

        let raw = String::from_utf8(msg.formatted()).expect("valid UTF-8 MIME message");
        assert!(raw.contains("From: Usignadoc <noreply@example.com>"));
        assert!(raw.contains("To: alice@partner.com"));
        assert!(raw.contains("Subject: Signature requested: MSA \"2026\" & NDA"));
        assert!(raw.contains("multipart/alternative"));
        assert!(raw.contains("text/plain"));
        assert!(raw.contains("text/html"));
        // Verify HTML escaping in the HTML part (quoted-printable or raw)
        assert!(
            raw.contains("&lt;script&gt; &amp; Co."),
            "expected escaped signer name in HTML part, got:\n{raw}"
        );
        assert!(
            raw.contains("&quot;2026&quot; &amp; NDA"),
            "expected escaped title in HTML part, got:\n{raw}"
        );
        assert!(
            raw.contains("https://sign.example.com/sign/tok_123?a=1&amp;b=2")
                || raw.contains("https://sign.example.com/sign/tok_123?a=3D1&amp;b=3D2"),
            "expected escaped signing link in HTML part, got:\n{raw}"
        );
    }
}
