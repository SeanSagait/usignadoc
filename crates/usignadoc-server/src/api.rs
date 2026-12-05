#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use usignadoc_core::{AuditEntry, Envelope, verify_audit_chain};
use usignadoc_pdf::verify_pdf_seal;
use uuid::Uuid;

use crate::state::SharedState;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    engine: &'static str,
}

pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        engine: "usignadoc-100-percent-safe-rust",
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
    let pdf = state
        .store
        .get_envelope_pdf(id, true)
        .or_else(|_| state.store.get_envelope_pdf(id, false));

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
    let sealed_pdf = match state.store.get_envelope_pdf(id, true) {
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
