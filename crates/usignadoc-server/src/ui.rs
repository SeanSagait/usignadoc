#![forbid(unsafe_code)]

use std::collections::HashMap;

use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use chrono::Utc;
use usignadoc_core::{
    AuditAction, Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer, SignerStatus,
    generate_signing_token, parse_bulk_csv, sha256_hex, verify_audit_chain,
};
use usignadoc_pdf::{create_sample_pdf, inspect_pdf, seal_pdf};
use uuid::Uuid;

use crate::design::{
    ICON_ARROW_RIGHT, ICON_CHECK_CIRCLE, ICON_CLOCK, ICON_DOWNLOAD, ICON_FILE_TEXT, ICON_LOCK,
    ICON_SHIELD_CHECK, ICON_SPARKLES, ICON_UPLOAD, ICON_USERS, app_shell, esc, standalone_shell,
    stat_card, status_badge,
};
use crate::state::SharedState;

pub async fn dashboard(State(state): State<SharedState>) -> Response {
    let envelopes = match state.store.list_envelopes() {
        Ok(list) => list,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let total = envelopes.len();
    let completed = envelopes
        .iter()
        .filter(|e| e.status == EnvelopeStatus::Completed)
        .count();
    let awaiting = envelopes
        .iter()
        .filter(|e| matches!(e.status, EnvelopeStatus::Sent | EnvelopeStatus::PartiallySigned))
        .count();

    let stats_html = format!(
        r#"<div class="stats-grid">{s1}{s2}{s3}{s4}</div>"#,
        s1 = stat_card("Total Envelopes", &total.to_string(), "Owned in your database", ICON_FILE_TEXT),
        s2 = stat_card("Awaiting Signature", &awaiting.to_string(), "Active signing links", ICON_CLOCK),
        s3 = stat_card("Completed & Sealed", &completed.to_string(), "Ed25519 PAdES certified", ICON_CHECK_CIRCLE),
        s4 = stat_card("Per-Seat Cost", "$0", "Unlimited team members", ICON_SHIELD_CHECK),
    );

    let table_section = if envelopes.is_empty() {
        format!(
            r#"<div class="empty-state">
  <div class="empty-icon">{ICON_FILE_TEXT}</div>
  <div style="font-weight:600;color:var(--text)">No envelopes yet</div>
  <div style="max-width:360px">Upload a PDF below or generate a sample Mutual NDA to test the full e-signature &amp; PAdES sealing pipeline.</div>
  <form action="/envelopes/demo" method="post" style="margin-top:6px">
    <button type="submit" class="btn btn-primary">{ICON_SPARKLES} Create Sample NDA</button>
  </form>
</div>"#
        )
    } else {
        let mut rows = String::new();
        for env in &envelopes {
            let short_hash = &env.original_pdf_sha256[..12.min(env.original_pdf_sha256.len())];
            rows.push_str(&format!(
                r#"<tr>
  <td>
    <div class="doc-cell">
      <div class="doc-icon">{ICON_FILE_TEXT}</div>
      <div>
        <a href="/envelopes/{id}" class="doc-title">{title}</a>
        <div class="doc-meta">{owner}</div>
      </div>
    </div>
  </td>
  <td>{badge}</td>
  <td><span class="mono">{short_hash}</span></td>
  <td style="color:var(--text-secondary);font-variant-numeric:tabular-nums">{created}</td>
  <td style="text-align:right">
    <a href="/envelopes/{id}" class="btn btn-secondary btn-sm">Open {ICON_ARROW_RIGHT}</a>
  </td>
</tr>"#,
                id = env.id,
                title = esc(&env.title),
                owner = esc(&env.owner_email),
                badge = status_badge(env.status.as_str()),
                short_hash = short_hash,
                created = env.created_at.format("%b %d, %Y %H:%M"),
            ));
        }
        format!(
            r#"<div class="table-wrap">
  <table>
    <thead>
      <tr><th>Document</th><th>Status</th><th>SHA-256 Digest</th><th>Created</th><th></th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</div>"#
        )
    };

    let topbar_actions = format!(
        r##"<form action="/envelopes/demo" method="post" style="margin:0">
  <button type="submit" class="btn btn-secondary">{ICON_SPARKLES} Sample NDA</button>
</form>
<a href="#upload" class="btn btn-primary">{ICON_UPLOAD} New Envelope</a>"##
    );

    let content = format!(
        r#"{stats_html}

<section class="card">
  <div class="card-header">
    <div>
      <h2 class="card-title">Recent Envelopes</h2>
      <p class="card-desc">Every document is hash-chained and sealed with Ed25519 upon completion.</p>
    </div>
  </div>
  {table_section}
</section>

<div class="grid-2">
  <section class="card" id="upload">
    <div class="card-header">
      <div>
        <h2 class="card-title">Send PDF for Signature</h2>
        <p class="card-desc">Upload any PDF and assign a recipient to generate a signing link.</p>
      </div>
    </div>
    <div class="card-body">
      <form action="/envelopes/upload" method="post" enctype="multipart/form-data">
        <div class="field">
          <label>Document Title</label>
          <input class="input" name="title" placeholder="Master Services Agreement" required>
        </div>
        <div class="field">
          <label>Owner Email</label>
          <input class="input" name="owner_email" type="email" placeholder="ops@company.com" required>
        </div>
        <div class="grid-2" style="gap:12px">
          <div class="field">
            <label>Signer Name</label>
            <input class="input" name="signer_name" placeholder="Jane Doe" required>
          </div>
          <div class="field">
            <label>Signer Email</label>
            <input class="input" name="signer_email" type="email" placeholder="jane@client.com" required>
          </div>
        </div>
        <div class="field">
          <label>PDF Document</label>
          <input class="input" name="file" type="file" accept="application/pdf" required>
        </div>
        <button type="submit" class="btn btn-primary btn-lg">{ICON_UPLOAD} Create &amp; Send Envelope</button>
      </form>
    </div>
  </section>

  <section class="card" id="bulk">
    <div class="card-header">
      <div>
        <h2 class="card-title">CSV Bulk Send</h2>
        <p class="card-desc">Generate individual signing envelopes for an entire roster in one click.</p>
      </div>
    </div>
    <div class="card-body">
      <form action="/envelopes/bulk" method="post">
        <div class="field">
          <label>Campaign / Agreement Title</label>
          <input class="input" name="title" placeholder="Annual Compliance Attestation" required>
        </div>
        <div class="field">
          <label>Sender Email</label>
          <input class="input" name="owner_email" type="email" placeholder="hr@company.com" required>
        </div>
        <div class="field">
          <label>Recipients CSV (name,email,role)</label>
          <textarea name="csv" rows="6" placeholder="name,email,role&#10;Jane Doe,jane@acme.com,Employee&#10;John Smith,john@acme.com,Contractor" required></textarea>
        </div>
        <button type="submit" class="btn btn-secondary btn-lg">{ICON_USERS} Launch Bulk Send</button>
      </form>
    </div>
  </section>
</div>"#
    );

    app_shell("Envelopes", "dashboard", &topbar_actions, &content).into_response()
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

    if let Err(e) = state
        .store
        .create_envelope(&env, &pdf)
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
        let action_btn = if s.status == SignerStatus::Signed {
            "<span class=\"badge badge-completed\">Completed</span>".to_string()
        } else {
            format!(
                "<a href=\"/sign/{tok}\" class=\"btn btn-accent btn-sm\">Open Signing Portal {ICON_ARROW_RIGHT}</a>",
                tok = esc(&s.signing_token)
            )
        };
        signer_rows.push_str(&format!(
            r#"<tr>
  <td>
    <div style="font-weight:600">{name}</div>
    <div class="doc-meta">{email} &bull; {role}</div>
  </td>
  <td>{badge}</td>
  <td style="text-align:right">{action_btn}</td>
</tr>"#,
            name = esc(&s.name),
            email = esc(&s.email),
            role = esc(&s.role),
            badge = status_badge(s.status.as_str()),
        ));
    }

    let mut timeline_items = String::new();
    for a in &audit {
        let short_hash = &a.entry_hash[..14.min(a.entry_hash.len())];
        timeline_items.push_str(&format!(
            r#"<div class="timeline-item">
  <div class="timeline-dot">{ICON_CHECK_CIRCLE}</div>
  <div class="timeline-content">
    <div class="timeline-action">#{seq} &middot; {action}</div>
    <div class="timeline-meta">
      <span>{actor}</span>
      <span>{ts}</span>
      <span class="mono">{short_hash}</span>
    </div>
  </div>
</div>"#,
            seq = a.seq,
            action = a.action.as_str().replace('_', " "),
            actor = esc(&a.actor),
            ts = a.timestamp.format("%b %d, %H:%M:%S UTC"),
            short_hash = short_hash,
        ));
    }

    let topbar_actions = if env.sealed_pdf_sha256.is_some() {
        format!(
            r#"<a class="btn btn-secondary" href="/api/v1/envelopes/{id}/verify-seal" target="_blank">{ICON_SHIELD_CHECK} Verify Seal JSON</a>
<a class="btn btn-primary" href="/api/v1/envelopes/{id}/pdf">{ICON_DOWNLOAD} Download Sealed PDF</a>"#
        )
    } else {
        format!(
            r#"<a class="btn btn-secondary" href="/api/v1/envelopes/{id}/pdf">{ICON_DOWNLOAD} Download PDF</a>"#
        )
    };

    let chain_badge = if chain_ok {
        "<span class=\"badge badge-completed\">Hash Chain Valid</span>"
    } else {
        "<span class=\"badge\">Integrity Error</span>"
    };

    let seal_status_card = if let Some(sealed_hash) = &env.sealed_pdf_sha256 {
        format!(
            r#"<div class="signer-card" style="background:var(--success-bg);border-color:var(--success-border)">
  <div style="display:flex;align-items:center;gap:8px;font-weight:600;color:var(--success)">{ICON_SHIELD_CHECK} PAdES Ed25519 Digital Seal Active</div>
  <div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Sealed SHA-256: <span class="mono">{sh}</span></div>
</div>"#,
            sh = &sealed_hash[..16.min(sealed_hash.len())]
        )
    } else {
        r#"<div class="signer-card">
  <div style="display:flex;align-items:center;gap:8px;font-weight:600;color:var(--text)">Awaiting Signatures</div>
  <div style="font-size:12px;color:var(--text-muted);margin-top:4px">Once all signers complete their fields, Usignadoc automatically appends the Audit Certificate and embeds an Ed25519 seal.</div>
</div>"#
            .to_string()
    };

    let content = format!(
        r#"<div class="split-detail">
  <div style="display:flex;flex-direction:column;gap:20px">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">{title}</h2>
          <p class="card-desc">Owner: {owner} &bull; Original SHA-256: <span class="mono">{orig}</span></p>
        </div>
        {status_pill}
      </div>
      <iframe class="pdf-frame" src="/api/v1/envelopes/{id}/pdf"></iframe>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Signers &amp; Recipients</h2>
          <p class="card-desc">Share the signing portal link with each recipient.</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Recipient</th><th>Status</th><th></th></tr></thead>
          <tbody>{signer_rows}</tbody>
        </table>
      </div>
    </section>
  </div>

  <div style="display:flex;flex-direction:column;gap:20px">
    <section class="card">
      <div class="card-header">
        <h2 class="card-title">Cryptographic Seal</h2>
      </div>
      <div class="card-body">{seal_status_card}</div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2 class="card-title">Audit Trail</h2>
        {chain_badge}
      </div>
      <div class="card-body">
        <div class="timeline">{timeline_items}</div>
      </div>
    </section>
  </div>
</div>"#,
        title = esc(&env.title),
        owner = esc(&env.owner_email),
        orig = &env.original_pdf_sha256[..16.min(env.original_pdf_sha256.len())],
        status_pill = status_badge(env.status.as_str()),
    );

    app_shell(&env.title, "dashboard", &topbar_actions, &content).into_response()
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
            r#"<div style="max-width:520px;margin:80px auto;padding:0 20px">
  <div class="card">
    <div class="card-body" style="text-align:center;padding:36px 28px">
      <div style="width:48px;height:48px;border-radius:12px;background:var(--success-bg);color:var(--success);display:grid;place-items:center;margin:0 auto 14px">{ICON_CHECK_CIRCLE}</div>
      <h1 style="margin:0 0 8px;font-size:20px">Document Signed &amp; Sealed</h1>
      <p style="color:var(--text-secondary);margin:0 0 22px">Thank you, <strong>{name}</strong>. Your signature on <strong>{title}</strong> has been recorded and sealed with an Ed25519 digital certificate.</p>
      <a class="btn btn-primary" href="/envelopes/{id}">View Audit Certificate {ICON_ARROW_RIGHT}</a>
    </div>
  </div>
</div>"#,
            name = esc(&signer.name),
            title = esc(&env.title),
            id = env.id,
        );
        return standalone_shell("Signed", &body).into_response();
    }

    let mut field_inputs = String::new();
    for f in &fields {
        field_inputs.push_str(&format!(
            r#"<div class="field">
  <label>{kind} &middot; Page {page}</label>
  <input class="input" name="field_{fid}" placeholder="/s/ {name}" style="font-size:15px;padding:11px 12px" required>
</div>"#,
            kind = f.kind.as_str().to_uppercase(),
            page = f.page,
            fid = f.id,
            name = esc(&signer.name),
        ));
    }

    let body = format!(
        r#"<div class="sign-shell">
  <div class="sign-viewer">
    <div class="sign-viewer-bar">
      <div style="display:flex;align-items:center;gap:8px;font-weight:600">{ICON_LOCK} {title}</div>
      <a href="/api/v1/envelopes/{env_id}/pdf" target="_blank" style="color:#a1a1aa;font-size:12px">Open PDF in new tab</a>
    </div>
    <iframe src="/api/v1/envelopes/{env_id}/pdf"></iframe>
  </div>

  <aside class="sign-panel">
    <div>
      <span class="badge badge-sent">Action Required</span>
      <h1 style="margin:12px 0 4px;font-size:20px;letter-spacing:-0.02em">Review &amp; Sign</h1>
      <p style="margin:0;color:var(--text-muted);font-size:13px">Please review the document on the left and complete your required fields below.</p>
    </div>

    <div class="signer-card">
      <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;color:var(--text-muted)">Signing As</div>
      <div style="font-weight:600;margin-top:4px">{name}</div>
      <div style="font-size:12px;color:var(--text-secondary)">{email} &bull; {role}</div>
    </div>

    <form action="/sign/{token}" method="post" style="display:flex;flex-direction:column;gap:8px">
      {field_inputs}
      <div class="legal-note">
        By clicking <strong>Adopt Signature &amp; Sign</strong>, you agree to electronically sign this document. Your timestamp, hash-chained audit record, and Ed25519 PAdES seal will be embedded into the final PDF.
      </div>
      <button type="submit" class="btn btn-accent btn-lg" style="margin-top:8px">{ICON_SHIELD_CHECK} Adopt Signature &amp; Sign</button>
    </form>
  </aside>
</div>"#,
        title = esc(&env.title),
        env_id = env.id,
        name = esc(&signer.name),
        email = esc(&signer.email),
        role = esc(&signer.role),
        token = esc(&token),
    );

    standalone_shell(&format!("Sign {}", env.title), &body).into_response()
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
