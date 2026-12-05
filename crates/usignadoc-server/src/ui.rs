#![forbid(unsafe_code)]

use std::collections::HashMap;

use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use chrono::Utc;
use usignadoc_core::{
    AuditAction, Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer, SignerStatus,
    generate_signing_token, parse_bulk_csv, sha256_hex, verify_audit_chain,
};
use usignadoc_pdf::{create_sample_pdf, inspect_pdf, seal_pdf};
use uuid::Uuid;

use crate::state::SharedState;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn layout(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Usignadoc (100% Safe Rust)</title>
<style>
  :root {{ --bg:#0b0f17; --card:#131a26; --border:#243044; --text:#e6edf7; --muted:#93a4bc; --accent:#3b82f6; --ok:#22c55e; --warn:#f59e0b; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  header {{ border-bottom:1px solid var(--border); padding:1rem 2rem; display:flex; justify-content:space-between; align-items:center; }}
  header a {{ color:var(--text); text-decoration:none; font-weight:700; font-size:1.1rem; }}
  .badge {{ display:inline-block; padding:0.15rem 0.55rem; border-radius:999px; font-size:0.75rem; font-weight:600; background:#1e293b; color:var(--muted); }}
  .badge.completed {{ background:rgba(34,197,94,0.15); color:var(--ok); }}
  .badge.sent, .badge.partially_signed {{ background:rgba(245,158,11,0.15); color:var(--warn); }}
  main {{ max-width:980px; margin:2rem auto; padding:0 1.25rem; display:grid; gap:1.5rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.25rem 1.5rem; }}
  h1,h2,h3 {{ margin-top:0; }}
  input, textarea, select {{ width:100%; padding:0.6rem 0.75rem; border-radius:8px; border:1px solid var(--border); background:#0b0f17; color:var(--text); margin-bottom:0.75rem; }}
  button, .btn {{ display:inline-block; background:var(--accent); color:#fff; border:none; border-radius:8px; padding:0.55rem 1rem; font-weight:600; cursor:pointer; text-decoration:none; font-size:0.9rem; }}
  .btn.secondary {{ background:#1e293b; color:var(--text); }}
  table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
  th, td {{ text-align:left; padding:0.65rem 0.5rem; border-bottom:1px solid var(--border); }}
  code {{ background:#0b0f17; padding:0.15rem 0.35rem; border-radius:4px; font-size:0.85em; }}
  .row {{ display:grid; grid-template-columns:1fr 1fr; gap:1rem; }}
  @media (max-width:720px) {{ .row {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<header>
  <a href="/">Usignadoc</a>
  <span class="badge">100% Safe Rust &bull; Zero Per-Seat Fees &bull; PAdES + Hash-Chained Audit</span>
</header>
<main>{body}</main>
</body>
</html>"#,
        title = esc(title),
        body = body
    ))
}

pub async fn dashboard(State(state): State<SharedState>) -> Response {
    let envelopes = match state.store.list_envelopes() {
        Ok(list) => list,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let mut rows = String::new();
    for env in &envelopes {
        rows.push_str(&format!(
            "<tr><td><a href=\"/envelopes/{id}\" style=\"color:#60a5fa\">{title}</a></td>\
             <td><span class=\"badge {status}\">{status}</span></td>\
             <td>{owner}</td>\
             <td><code>{hash}</code></td>\
             <td>{created}</td></tr>",
            id = env.id,
            title = esc(&env.title),
            status = env.status.as_str(),
            owner = esc(&env.owner_email),
            hash = &env.original_pdf_sha256[..12.min(env.original_pdf_sha256.len())],
            created = env.created_at.format("%Y-%m-%d %H:%M UTC"),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"5\" style=\"color:#93a4bc\">No envelopes yet. Upload a PDF or create a sample agreement below.</td></tr>");
    }

    let body = format!(
        r#"
<div class="card">
  <h1>Envelopes</h1>
  <table>
    <thead><tr><th>Title</th><th>Status</th><th>Owner</th><th>SHA-256</th><th>Created</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>

<div class="row">
  <div class="card">
    <h2>Upload PDF Envelope</h2>
    <form action="/envelopes/upload" method="post" enctype="multipart/form-data">
      <label>Document Title</label>
      <input name="title" placeholder="Master Services Agreement" required>
      <label>Owner Email</label>
      <input name="owner_email" type="email" placeholder="ops@company.com" required>
      <label>Signer Name</label>
      <input name="signer_name" placeholder="Jane Doe" required>
      <label>Signer Email</label>
      <input name="signer_email" type="email" placeholder="jane@client.com" required>
      <label>PDF File</label>
      <input name="file" type="file" accept="application/pdf" required>
      <button type="submit">Create &amp; Send Envelope</button>
    </form>
  </div>

  <div class="card">
    <h2>Quick Sample Agreement</h2>
    <p style="color:#93a4bc">Generate a pure-Rust PDF in memory, attach a signer, and test the full PAdES sealing &amp; hash-chained audit workflow immediately.</p>
    <form action="/envelopes/demo" method="post">
      <button type="submit">Create Demo Envelope</button>
    </form>
    <hr style="border:none;border-top:1px solid #243044;margin:1.25rem 0">
    <h3>CSV Bulk Send</h3>
    <form action="/envelopes/bulk" method="post">
      <input name="title" placeholder="Annual Compliance Attestation" required>
      <input name="owner_email" type="email" placeholder="hr@company.com" required>
      <textarea name="csv" rows="4" placeholder="name,email,role&#10;Jane Doe,jane@acme.com,Employee&#10;John Smith,john@acme.com,Contractor" required></textarea>
      <button type="submit">Launch Bulk Send</button>
    </form>
  </div>
</div>
"#
    );

    layout("Dashboard", &body).into_response()
}

pub async fn create_demo_envelope(State(state): State<SharedState>) -> Response {
    let pdf = match create_sample_pdf(
        "Mutual Non-Disclosure Agreement",
        &[
            "This Mutual NDA is entered into via Usignadoc (100% Safe Rust).",
            "Both parties agree to keep confidential information strictly protected.",
            "Signed electronically with PAdES cryptographic seal and hash-chained audit log.",
        ],
    ) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let now = Utc::now();
    let env_id = Uuid::new_v4();
    let env = Envelope {
        id: env_id,
        title: "Mutual NDA (Demo)".to_string(),
        owner_email: "legal@usignadoc.local".to_string(),
        status: EnvelopeStatus::Sent,
        original_pdf_sha256: sha256_hex(&pdf),
        sealed_pdf_sha256: None,
        created_at: now,
        updated_at: now,
    };

    let signer_id = Uuid::new_v4();
    let signer = Signer {
        id: signer_id,
        envelope_id: env_id,
        name: "Alex Rivera".to_string(),
        email: "alex@client.example".to_string(),
        role: "Counterparty".to_string(),
        signing_token: generate_signing_token(),
        status: SignerStatus::Pending,
        signed_at: None,
        ip_address: None,
        user_agent: None,
    };

    let field = SignatureField {
        id: Uuid::new_v4(),
        envelope_id: env_id,
        signer_id,
        page: 1,
        x: 72.0,
        y: 180.0,
        width: 200.0,
        height: 40.0,
        kind: FieldKind::Signature,
        value: None,
    };

    if let Err(e) = state.store.create_envelope(&env, &pdf)
        .and_then(|()| state.store.add_signer(&signer))
        .and_then(|()| state.store.add_field(&field))
        .and_then(|()| {
            state
                .store
                .append_audit(env_id, &env.owner_email, AuditAction::EnvelopeCreated, "{}")
        })
        .and_then(|_| {
            state
                .store
                .append_audit(env_id, &env.owner_email, AuditAction::EnvelopeSent, "{}")
        })
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    Redirect::to(&format!("/envelopes/{env_id}")).into_response()
}

pub async fn upload_envelope(State(state): State<SharedState>, mut multipart: Multipart) -> Response {
    let mut title = String::new();
    let mut owner_email = String::new();
    let mut signer_name = String::new();
    let mut signer_email = String::new();
    let mut pdf_bytes = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "title" => title = field.text().await.unwrap_or_default(),
            "owner_email" => owner_email = field.text().await.unwrap_or_default(),
            "signer_name" => signer_name = field.text().await.unwrap_or_default(),
            "signer_email" => signer_email = field.text().await.unwrap_or_default(),
            "file" => {
                if let Ok(bytes) = field.bytes().await {
                    pdf_bytes = bytes.to_vec();
                }
            }
            _ => {}
        }
    }

    if title.is_empty() || owner_email.is_empty() || pdf_bytes.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing required fields or PDF").into_response();
    }
    if let Err(e) = inspect_pdf(&pdf_bytes) {
        return (StatusCode::BAD_REQUEST, format!("Invalid PDF: {e}")).into_response();
    }

    let now = Utc::now();
    let env_id = Uuid::new_v4();
    let env = Envelope {
        id: env_id,
        title,
        owner_email: owner_email.clone(),
        status: EnvelopeStatus::Sent,
        original_pdf_sha256: sha256_hex(&pdf_bytes),
        sealed_pdf_sha256: None,
        created_at: now,
        updated_at: now,
    };

    if let Err(e) = state.store.create_envelope(&env, &pdf_bytes) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }
    let _ = state
        .store
        .append_audit(env_id, &owner_email, AuditAction::EnvelopeCreated, "{}");

    if !signer_name.is_empty() && !signer_email.is_empty() {
        let signer_id = Uuid::new_v4();
        let signer = Signer {
            id: signer_id,
            envelope_id: env_id,
            name: signer_name,
            email: signer_email,
            role: "Signer".to_string(),
            signing_token: generate_signing_token(),
            status: SignerStatus::Pending,
            signed_at: None,
            ip_address: None,
            user_agent: None,
        };
        let _ = state.store.add_signer(&signer);
        let _ = state.store.add_field(&SignatureField {
            id: Uuid::new_v4(),
            envelope_id: env_id,
            signer_id,
            page: 1,
            x: 72.0,
            y: 120.0,
            width: 200.0,
            height: 40.0,
            kind: FieldKind::Signature,
            value: None,
        });
    }
    let _ = state
        .store
        .append_audit(env_id, &owner_email, AuditAction::EnvelopeSent, "{}");

    Redirect::to(&format!("/envelopes/{env_id}")).into_response()
}

#[derive(serde::Deserialize)]
pub struct BulkForm {
    title: String,
    owner_email: String,
    csv: String,
}

pub async fn bulk_send_form(
    State(state): State<SharedState>,
    Form(form): Form<BulkForm>,
) -> Response {
    let recipients = match parse_bulk_csv(&form.csv) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let pdf = match create_sample_pdf(&form.title, &["Bulk-sent document via Usignadoc."]) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let now = Utc::now();
    for rec in recipients {
        let env_id = Uuid::new_v4();
        let env = Envelope {
            id: env_id,
            title: format!("{} — {}", form.title, rec.name),
            owner_email: form.owner_email.clone(),
            status: EnvelopeStatus::Sent,
            original_pdf_sha256: sha256_hex(&pdf),
            sealed_pdf_sha256: None,
            created_at: now,
            updated_at: now,
        };
        let signer_id = Uuid::new_v4();
        let signer = Signer {
            id: signer_id,
            envelope_id: env_id,
            name: rec.name,
            email: rec.email,
            role: rec.role,
            signing_token: generate_signing_token(),
            status: SignerStatus::Pending,
            signed_at: None,
            ip_address: None,
            user_agent: None,
        };
        let _ = state.store.create_envelope(&env, &pdf);
        let _ = state.store.add_signer(&signer);
        let _ = state.store.add_field(&SignatureField {
            id: Uuid::new_v4(),
            envelope_id: env_id,
            signer_id,
            page: 1,
            x: 72.0,
            y: 140.0,
            width: 200.0,
            height: 40.0,
            kind: FieldKind::Signature,
            value: None,
        });
        let _ = state.store.append_audit(
            env_id,
            &form.owner_email,
            AuditAction::BulkSendInitiated,
            "{}",
        );
    }
    Redirect::to("/").into_response()
}

pub async fn envelope_detail(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    let env = match state.store.get_envelope(id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    let signers = state.store.list_signers(id).unwrap_or_default();
    let audit = state.store.list_audit_entries(id).unwrap_or_default();
    let chain_ok = verify_audit_chain(&audit).is_ok();

    let mut signer_rows = String::new();
    for s in &signers {
        signer_rows.push_str(&format!(
            "<tr><td>{name}</td><td>{email}</td><td>{role}</td>\
             <td><span class=\"badge {status}\">{status}</span></td>\
             <td><a href=\"/sign/{tok}\" style=\"color:#60a5fa\">Open Signing Portal</a></td></tr>",
            name = esc(&s.name),
            email = esc(&s.email),
            role = esc(&s.role),
            status = s.status.as_str(),
            tok = esc(&s.signing_token),
        ));
    }

    let mut audit_rows = String::new();
    for a in &audit {
        audit_rows.push_str(&format!(
            "<tr><td>#{seq}</td><td>{ts}</td><td>{actor}</td><td>{action}</td><td><code>{hash}</code></td></tr>",
            seq = a.seq,
            ts = a.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            actor = esc(&a.actor),
            action = a.action.as_str(),
            hash = &a.entry_hash[..16.min(a.entry_hash.len())],
        ));
    }

    let seal_badge = if env.sealed_pdf_sha256.is_some() {
        format!(
            "<a class=\"btn\" href=\"/api/v1/envelopes/{id}/pdf\">Download Sealed PDF</a> \
             <a class=\"btn secondary\" href=\"/api/v1/envelopes/{id}/verify-seal\">Verify PAdES Seal (JSON)</a>"
        )
    } else {
        format!(
            "<a class=\"btn secondary\" href=\"/api/v1/envelopes/{id}/pdf\">Download Original PDF</a>"
        )
    };

    let chain_badge = if chain_ok {
        "<span class=\"badge completed\">Audit Hash Chain Verified</span>"
    } else {
        "<span class=\"badge\">Audit Chain INVALID</span>"
    };

    let body = format!(
        r#"
<div class="card">
  <h1>{title} <span class="badge {status}">{status}</span></h1>
  <p style="color:#93a4bc">Owner: {owner} &bull; Original SHA-256: <code>{orig}</code></p>
  <div style="margin-top:1rem">{seal_badge}</div>
</div>

<div class="card">
  <h2>Signers</h2>
  <table>
    <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Signing Link</th></tr></thead>
    <tbody>{signer_rows}</tbody>
  </table>
</div>

<div class="card">
  <h2>Hash-Chained Audit Log {chain_badge}</h2>
  <table>
    <thead><tr><th>Seq</th><th>Timestamp</th><th>Actor</th><th>Action</th><th>Entry Hash</th></tr></thead>
    <tbody>{audit_rows}</tbody>
  </table>
</div>
"#,
        title = esc(&env.title),
        status = env.status.as_str(),
        owner = esc(&env.owner_email),
        orig = esc(&env.original_pdf_sha256),
    );

    layout(&env.title, &body).into_response()
}

pub async fn signing_portal(
    State(state): State<SharedState>,
    Path(token): Path<String>,
) -> Response {
    let signer = match state.store.get_signer_by_token(&token) {
        Ok(s) => s,
        Err(_) => return (StatusCode::NOT_FOUND, "Invalid signing link").into_response(),
    };
    let env = match state.store.get_envelope(signer.envelope_id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    let fields: Vec<SignatureField> = state
        .store
        .list_fields(env.id)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.signer_id == signer.id)
        .collect();

    if signer.status == SignerStatus::Signed {
        let body = format!(
            "<div class=\"card\"><h1>Already Signed</h1>\
             <p>Thank you, {name}. Your signature on <strong>{title}</strong> has been recorded and cryptographically sealed.</p>\
             <a class=\"btn\" href=\"/envelopes/{id}\">View Envelope &amp; Audit Certificate</a></div>",
            name = esc(&signer.name),
            title = esc(&env.title),
            id = env.id,
        );
        return layout("Signed", &body).into_response();
    }

    let mut field_inputs = String::new();
    for f in &fields {
        field_inputs.push_str(&format!(
            "<label>{kind} (Page {page})</label>\
             <input name=\"field_{fid}\" placeholder=\"Type your {kind}, e.g. /s/ {name}\" required>",
            kind = f.kind.as_str(),
            page = f.page,
            fid = f.id,
            name = esc(&signer.name),
        ));
    }

    let body = format!(
        r#"
<div class="card">
  <h1>Sign Document: {title}</h1>
  <p style="color:#93a4bc">Signing as <strong>{name}</strong> &lt;{email}&gt; ({role})</p>
  <p><a class="btn secondary" href="/api/v1/envelopes/{env_id}/pdf" target="_blank">Preview PDF</a></p>
  <form action="/sign/{token}" method="post">
    {field_inputs}
    <button type="submit">Adopt Signature &amp; Sign Document</button>
  </form>
</div>
"#,
        title = esc(&env.title),
        name = esc(&signer.name),
        email = esc(&signer.email),
        role = esc(&signer.role),
        env_id = env.id,
        token = esc(&token),
    );

    layout("Sign Document", &body).into_response()
}

pub async fn submit_signature(
    State(state): State<SharedState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let signer = match state.store.get_signer_by_token(&token) {
        Ok(s) => s,
        Err(_) => return (StatusCode::NOT_FOUND, "Invalid signing link").into_response(),
    };
    let env = match state.store.get_envelope(signer.envelope_id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };

    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let fields = state.store.list_fields(env.id).unwrap_or_default();
    for f in fields.iter().filter(|f| f.signer_id == signer.id) {
        let key = format!("field_{}", f.id);
        if let Some(val) = form.get(&key) {
            let _ = state.store.set_field_value(f.id, val);
        }
    }

    let _ = state
        .store
        .mark_signer_signed(signer.id, Some("127.0.0.1"), ua.as_deref());
    let _ = state.store.append_audit(
        env.id,
        &signer.email,
        AuditAction::SignerSigned,
        r#"{"method":"web_portal"}"#,
    );

    // Check if all signers have signed -> automatically seal PDF with PAdES Ed25519 seal
    let all_signers = state.store.list_signers(env.id).unwrap_or_default();
    let all_signed = !all_signers.is_empty()
        && all_signers.iter().all(|s| s.status == SignerStatus::Signed);

    if all_signed {
        if let Ok(orig_pdf) = state.store.get_envelope_pdf(env.id, false) {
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
                let _ = state.store.save_sealed_pdf(env.id, &sealed_pdf, &sealed_hash);
                let _ = state.store.append_audit(
                    env.id,
                    "system",
                    AuditAction::EnvelopeSealed,
                    &serde_json::to_string(&seal_meta).unwrap_or_else(|_| "{}".to_string()),
                );
            }
        }
    } else {
        let _ = state
            .store
            .update_envelope_status(env.id, EnvelopeStatus::PartiallySigned);
    }

    Redirect::to(&format!("/envelopes/{}", env.id)).into_response()
}
