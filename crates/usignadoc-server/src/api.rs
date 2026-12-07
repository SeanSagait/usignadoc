#![forbid(unsafe_code)]

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use usignadoc_core::{
    AuditAction, AuditEntry, Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer,
    SignerStatus, WebhookEvent, generate_signing_token, sha256_hex, verify_audit_chain,
};
use usignadoc_pdf::{seal_pdf, verify_pdf_seal};
use usignadoc_store::{WebhookDelivery, WebhookSubscription};
use uuid::Uuid;

use crate::state::SharedState;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    version: &'static str,
    seal_algorithm: &'static str,
    oidc_enabled: bool,
    api_key_enabled: bool,
    siem_enabled: bool,
    blob_mode: String,
}

pub async fn health(State(state): State<SharedState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        seal_algorithm: "Hybrid-TwoField-Ed25519-ML-DSA-65-SHA384-v1",
        oidc_enabled: state.oidc.is_some(),
        api_key_enabled: state.api_key.is_some(),
        siem_enabled: state.siem_url.is_some(),
        blob_mode: state.blob_mode.clone(),
    })
}

pub async fn list_envelopes(State(state): State<SharedState>) -> Response {
    match state.store.list_envelopes() {
        Ok(list) => Json::<Vec<Envelope>>(list).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Serialize)]
struct AuditResponse {
    envelope_id: Uuid,
    chain_valid: bool,
    entries: Vec<AuditEntry>,
}

pub async fn get_audit(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    let entries = match state.store.list_audit_entries(id) {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let chain_valid = verify_audit_chain(&entries).is_ok();
    Json(AuditResponse {
        envelope_id: id,
        chain_valid,
        entries,
    })
    .into_response()
}

pub async fn download_pdf(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    let pdf = match state.load_pdf(id, true).await {
        Ok(b) => Ok(b),
        Err(_) => state.load_pdf(id, false).await,
    };

    match pdf {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/pdf"),
                (
                    header::CONTENT_DISPOSITION,
                    "inline; filename=\"usignadoc.pdf\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "PDF not found").into_response(),
    }
}

pub async fn verify_seal(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    let sealed_pdf = match state.load_pdf(id, true).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                "Envelope has not been sealed yet",
            )
                .into_response();
        }
    };

    match verify_pdf_seal(&sealed_pdf) {
        Ok(meta) => Json(serde_json::json!({
            "valid": true,
            "seal": meta
        }))
        .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "valid": false,
                "error": e.to_string()
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct AddSignerRequest {
    pub name: String,
    pub email: String,
    pub role: Option<String>,
}

#[derive(Serialize)]
struct AddSignerResponse {
    signer_id: Uuid,
    envelope_id: Uuid,
    signing_token: String,
    signing_link: String,
}

pub async fn add_signer(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    Json(req): Json<AddSignerRequest>,
) -> Response {
    let env = match state.store.get_envelope(id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    if env.status == EnvelopeStatus::Completed || env.status == EnvelopeStatus::Voided {
        return (
            StatusCode::CONFLICT,
            "Cannot add signers to a completed or voided envelope",
        )
            .into_response();
    }
    if req.name.trim().is_empty() || req.email.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "name and email are required").into_response();
    }

    let existing_count = state.store.list_signers(id).map(|s| s.len()).unwrap_or(0);
    let signer_id = Uuid::new_v4();
    let token = generate_signing_token();
    let signer = Signer {
        id: signer_id,
        envelope_id: id,
        name: req.name.trim().to_string(),
        email: req.email.trim().to_string(),
        role: req
            .role
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("Signer")
            .trim()
            .to_string(),
        signing_token: token.clone(),
        status: SignerStatus::Pending,
        signed_at: None,
        ip_address: None,
        user_agent: None,
    };

    let field = SignatureField {
        id: Uuid::new_v4(),
        envelope_id: id,
        signer_id,
        page: 1,
        x: 72.0,
        y: 120.0 + (existing_count as f32 * 56.0),
        width: 200.0,
        height: 40.0,
        kind: FieldKind::Signature,
        value: None,
    };

    if let Err(e) = state
        .store
        .add_signer(&signer)
        .and_then(|()| state.store.add_field(&field))
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let _ = state.record_audit(
        id,
        &env.owner_email,
        AuditAction::EnvelopeSent,
        &serde_json::json!({
            "added_signer_id": signer_id,
            "added_signer_email": signer.email,
            "method": "api"
        })
        .to_string(),
    );
    state.send_signing_email(&signer, &env.title);
    state.dispatch_webhook(
        WebhookEvent::EnvelopeSent,
        id,
        serde_json::json!({
            "signer_id": signer_id,
            "signer_email": signer.email,
        }),
    );

    (
        StatusCode::CREATED,
        Json(AddSignerResponse {
            signer_id,
            envelope_id: id,
            signing_link: format!("/sign/{token}"),
            signing_token: token,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct ApiSignRequest {
    pub signature: Option<String>,
    pub fields: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct ApiSignResponse {
    status: String,
    envelope_id: Uuid,
    signer_id: Uuid,
    sealed: bool,
    sealed_pdf_sha256: Option<String>,
}

pub async fn sign_envelope(
    State(state): State<SharedState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ApiSignRequest>,
) -> Response {
    let signer = match state.store.get_signer_by_token(&token) {
        Ok(s) => s,
        Err(_) => return (StatusCode::NOT_FOUND, "Invalid signing token").into_response(),
    };
    let env = match state.store.get_envelope(signer.envelope_id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    if env.status == EnvelopeStatus::Voided {
        return (StatusCode::CONFLICT, "Envelope has been voided").into_response();
    }
    if signer.status == SignerStatus::Signed {
        return (StatusCode::CONFLICT, "Signer has already signed").into_response();
    }
    if signer.status == SignerStatus::Declined {
        return (StatusCode::CONFLICT, "Signer has declined to sign").into_response();
    }

    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let default_sig = req
        .signature
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("/s/ {}", signer.name));

    let fields = state.store.list_fields(env.id).unwrap_or_default();
    for f in fields.iter().filter(|f| f.signer_id == signer.id) {
        let val = req
            .fields
            .as_ref()
            .and_then(|map| map.get(&f.id.to_string()).or_else(|| map.get(&format!("field_{}", f.id))))
            .cloned()
            .unwrap_or_else(|| default_sig.clone());
        let _ = state.store.set_field_value(f.id, &val);
    }

    if let Err(e) = state
        .store
        .mark_signer_signed(signer.id, Some("api"), ua.as_deref())
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let _ = state.record_audit(
        env.id,
        &signer.email,
        AuditAction::SignerSigned,
        r#"{"method":"rest_api"}"#,
    );
    state.dispatch_webhook(
        WebhookEvent::SignerSigned,
        env.id,
        serde_json::json!({
            "signer_id": signer.id,
            "signer_email": signer.email,
            "method": "rest_api"
        }),
    );

    let all_signers = state.store.list_signers(env.id).unwrap_or_default();
    let all_signed = !all_signers.is_empty()
        && all_signers.iter().all(|s| s.status == SignerStatus::Signed);

    let mut sealed = false;
    let mut sealed_pdf_sha256 = None;

    if all_signed {
        if let Ok(orig_pdf) = state.load_pdf(env.id, false).await {
            let updated_fields = state.store.list_fields(env.id).unwrap_or_default();
            let audit = state.store.list_audit_entries(env.id).unwrap_or_default();
            if let Ok((sealed_pdf, seal_meta)) = seal_pdf(
                &orig_pdf,
                &env.title,
                &all_signers,
                &updated_fields,
                &audit,
                &state.signing_key,
            ) {
                let sealed_hash = sha256_hex(&sealed_pdf);
                let _ = state.save_sealed_pdf(env.id, &sealed_pdf, &sealed_hash).await;
                let _ = state.record_audit(
                    env.id,
                    "system",
                    AuditAction::EnvelopeSealed,
                    &serde_json::to_string(&seal_meta).unwrap_or_else(|_| "{}".to_string()),
                );
                state.dispatch_webhook(
                    WebhookEvent::EnvelopeCompleted,
                    env.id,
                    serde_json::json!({
                        "sealed_pdf_sha256": sealed_hash,
                        "algorithm": seal_meta.algorithm,
                    }),
                );
                sealed = true;
                sealed_pdf_sha256 = Some(sealed_hash);
            }
        }
    } else {
        let _ = state
            .store
            .update_envelope_status(env.id, EnvelopeStatus::PartiallySigned);
    }

    Json(ApiSignResponse {
        status: if sealed {
            "completed".to_string()
        } else {
            "partially_signed".to_string()
        },
        envelope_id: env.id,
        signer_id: signer.id,
        sealed,
        sealed_pdf_sha256,
    })
    .into_response()
}

#[derive(Serialize)]
struct VoidEnvelopeResponse {
    envelope_id: Uuid,
    status: &'static str,
}

pub async fn void_envelope(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    let env = match state.store.get_envelope(id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    if env.status == EnvelopeStatus::Completed {
        return (
            StatusCode::CONFLICT,
            "Cannot void a completed and sealed envelope",
        )
            .into_response();
    }
    if env.status == EnvelopeStatus::Voided {
        return (StatusCode::CONFLICT, "Envelope is already voided").into_response();
    }

    if let Err(e) = state.store.update_envelope_status(id, EnvelopeStatus::Voided) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let _ = state.record_audit(
        id,
        &env.owner_email,
        AuditAction::EnvelopeVoided,
        r#"{"method":"rest_api"}"#,
    );
    state.dispatch_webhook(
        WebhookEvent::EnvelopeVoided,
        id,
        serde_json::json!({
            "envelope_id": id,
            "title": env.title,
            "method": "rest_api"
        }),
    );

    Json(VoidEnvelopeResponse {
        envelope_id: id,
        status: "voided",
    })
    .into_response()
}

#[derive(Serialize)]
struct WebhooksResponse {
    webhooks: Vec<WebhookSubscription>,
    recent_deliveries: Vec<WebhookDelivery>,
}

pub async fn list_webhooks(State(state): State<SharedState>) -> Response {
    let webhooks = match state.store.list_webhooks() {
        Ok(w) => w,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let recent_deliveries = state.store.list_webhook_deliveries(50).unwrap_or_default();
    Json(WebhooksResponse {
        webhooks,
        recent_deliveries,
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    pub description: Option<String>,
    pub secret: Option<String>,
}

pub async fn create_webhook(
    State(state): State<SharedState>,
    Json(req): Json<CreateWebhookRequest>,
) -> Response {
    if let Err(msg) = crate::state::validate_webhook_url(&req.url, state.allow_insecure_webhooks) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    let secret = req
        .secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| state.webhook_secret.clone());
    let sub = WebhookSubscription {
        id: Uuid::new_v4(),
        url: req.url.trim().to_string(),
        description: req
            .description
            .as_deref()
            .unwrap_or("Webhook endpoint")
            .trim()
            .to_string(),
        secret,
        active: true,
        created_at: Utc::now(),
    };
    if let Err(e) = state.store.create_webhook(&sub) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }
    (StatusCode::CREATED, Json(sub)).into_response()
}
