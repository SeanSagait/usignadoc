#![forbid(unsafe_code)]

use std::collections::HashMap;

use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use chrono::Utc;
use usignadoc_core::{
    AuditAction, Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer, SignerStatus,
    WebhookEvent, generate_signing_token, parse_bulk_csv, sha256_hex, verify_audit_chain,
};
use usignadoc_pdf::{create_sample_pdf, inspect_pdf, seal_pdf};
use usignadoc_store::WebhookSubscription;
use uuid::Uuid;

use crate::design::{
    ICON_ARROW_RIGHT, ICON_CHECK_CIRCLE, ICON_CLOCK, ICON_DOWNLOAD, ICON_FILE_TEXT, ICON_LOCK,
    ICON_PEN_TOOL, ICON_SHIELD_CHECK, ICON_SPARKLES, ICON_UPLOAD, ICON_USERS, app_shell, esc,
    standalone_shell, stat_card, status_badge,
};
use crate::state::SharedState;

fn topbar_with_auth(state: &SharedState, headers: &HeaderMap, actions: String) -> String {
    let Some(user) = state.current_user(headers) else {
        return actions;
    };
    format!(
        r#"{actions}<span class="badge" style="margin-left:4px">{email}</span><a href="/auth/logout" class="btn btn-secondary btn-sm">Logout</a>"#,
        email = esc(&user.email),
    )
}

pub async fn dashboard(State(state): State<SharedState>, headers: HeaderMap) -> Response {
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
        s3 = stat_card("Completed & Sealed", &completed.to_string(), "Hybrid Ed25519 + ML-DSA-65", ICON_CHECK_CIRCLE),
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

    let topbar_actions = topbar_with_auth(
        &state,
        &headers,
        format!(
            r##"<form action="/envelopes/demo" method="post" style="margin:0">
  <button type="submit" class="btn btn-secondary">{ICON_SPARKLES} Sample NDA</button>
</form>
<a href="#upload" class="btn btn-primary">{ICON_UPLOAD} New Envelope</a>"##
        ),
    );

    let content = format!(
        r#"{stats_html}

<section class="card">
  <div class="card-header">
    <div>
      <h2 class="card-title">Recent Envelopes</h2>
      <p class="card-desc">Every document is hash-chained and sealed with a Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65) upon completion.</p>
    </div>
  </div>
  {table_section}
</section>

<section class="card" id="templates">
  <div class="card-header">
    <div>
      <h2 class="card-title">Template Library</h2>
      <p class="card-desc">Launch ready-to-sign legal &amp; commercial envelopes in one click. Add additional signers on the envelope page.</p>
    </div>
  </div>
  <div class="card-body">
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px">
      <div class="signer-card" style="display:flex;flex-direction:column;justify-content:space-between;gap:12px">
        <div>
          <div style="font-weight:600;color:var(--text)">Mutual NDA</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:4px">Standard two-party confidentiality agreement with mutual non-disclosure terms.</div>
        </div>
        <form action="/envelopes/templates/mutual-nda" method="post" style="margin:0">
          <button type="submit" class="btn btn-secondary btn-sm">{ICON_SPARKLES} Use Template</button>
        </form>
      </div>
      <div class="signer-card" style="display:flex;flex-direction:column;justify-content:space-between;gap:12px">
        <div>
          <div style="font-weight:600;color:var(--text)">Conditional Progress Lien Waiver</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:4px">Construction progress payment lien waiver conditioned on receipt of funds.</div>
        </div>
        <form action="/envelopes/templates/lien-waiver" method="post" style="margin:0">
          <button type="submit" class="btn btn-secondary btn-sm">{ICON_SPARKLES} Use Template</button>
        </form>
      </div>
      <div class="signer-card" style="display:flex;flex-direction:column;justify-content:space-between;gap:12px">
        <div>
          <div style="font-weight:600;color:var(--text)">Master Services Agreement</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:4px">Commercial MSA covering scope, IP ownership, payment terms, and liability.</div>
        </div>
        <form action="/envelopes/templates/msa" method="post" style="margin:0">
          <button type="submit" class="btn btn-secondary btn-sm">{ICON_SPARKLES} Use Template</button>
        </form>
      </div>
    </div>
  </div>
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

    if let Err(e) = state.create_envelope_with_pdf(&env, &pdf).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    if let Err(e) = state
        .store
        .add_signer(&signer)
        .and_then(|()| state.store.add_field(&field))
        .and_then(|()| {
            state.record_audit(env_id, &env.owner_email, AuditAction::EnvelopeCreated, "{}")
        })
        .and_then(|_| {
            state.record_audit(env_id, &env.owner_email, AuditAction::EnvelopeSent, "{}")
        })
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    state.send_signing_email(&signer, &env.title);
    state.dispatch_webhook(
        WebhookEvent::EnvelopeSent,
        env_id,
        serde_json::json!({"title": env.title, "source": "demo"}),
    );

    Redirect::to(&format!("/envelopes/{env_id}")).into_response()
}

pub async fn create_from_template(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Response {
    let (title, pdf_heading, body_lines, signer_name, signer_email, signer_role) =
        match slug.as_str() {
            "mutual-nda" => (
                "Mutual Non-Disclosure Agreement",
                "Mutual Non-Disclosure Agreement (NDA)",
                vec![
                    "This Mutual NDA governs the exchange of confidential business and technical information.",
                    "Each party agrees to protect Confidential Information with reasonable care for 3 years.",
                    "Executed electronically with Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65).",
                ],
                "Alex Rivera",
                "alex@counterparty.example",
                "Counterparty",
            ),
            "lien-waiver" => (
                "Construction Conditional Progress Lien Waiver",
                "Conditional Waiver and Release on Progress Payment",
                vec![
                    "Upon receipt of the progress payment, Claimant waives and releases any mechanic's lien.",
                    "This release covers a progress payment for all labor, services, equipment, or material.",
                    "Executed electronically with Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65).",
                ],
                "Jordan Blake",
                "billing@subcontractor.example",
                "Subcontractor",
            ),
            "msa" => (
                "Master Services Agreement",
                "Master Services Agreement (MSA)",
                vec![
                    "This Master Services Agreement sets forth the terms governing professional services.",
                    "Deliverables, intellectual property, confidentiality, and payment terms apply to all SOWs.",
                    "Executed electronically with Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65).",
                ],
                "Morgan Chen",
                "legal@client.example",
                "Client Authorized Signatory",
            ),
            _ => return (StatusCode::NOT_FOUND, "Unknown template").into_response(),
        };

    let pdf = match create_sample_pdf(pdf_heading, &body_lines) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let now = Utc::now();
    let env_id = Uuid::new_v4();
    let env = Envelope {
        id: env_id,
        title: title.to_string(),
        owner_email: "ops@usignadoc.local".to_string(),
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
        name: signer_name.to_string(),
        email: signer_email.to_string(),
        role: signer_role.to_string(),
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
        y: 160.0,
        width: 200.0,
        height: 40.0,
        kind: FieldKind::Signature,
        value: None,
    };

    if let Err(e) = state.create_envelope_with_pdf(&env, &pdf).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    if let Err(e) = state
        .store
        .add_signer(&signer)
        .and_then(|()| state.store.add_field(&field))
        .and_then(|()| {
            state.record_audit(
                env_id,
                &env.owner_email,
                AuditAction::EnvelopeCreated,
                &serde_json::json!({"template": slug}).to_string(),
            )
        })
        .and_then(|_| {
            state.record_audit(env_id, &env.owner_email, AuditAction::EnvelopeSent, "{}")
        })
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    state.send_signing_email(&signer, &env.title);
    state.dispatch_webhook(
        WebhookEvent::EnvelopeSent,
        env_id,
        serde_json::json!({"title": env.title, "template": slug}),
    );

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

    if let Err(e) = state.create_envelope_with_pdf(&env, &pdf_bytes).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    let _ = state.record_audit(env_id, &owner_email, AuditAction::EnvelopeCreated, "{}");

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
        state.send_signing_email(&signer, &env.title);
    }
    let _ = state.record_audit(env_id, &owner_email, AuditAction::EnvelopeSent, "{}");
    state.dispatch_webhook(
        WebhookEvent::EnvelopeSent,
        env_id,
        serde_json::json!({"title": env.title, "source": "upload"}),
    );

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
        let _ = state.create_envelope_with_pdf(&env, &pdf).await;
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
        let _ = state.record_audit(
            env_id,
            &form.owner_email,
            AuditAction::BulkSendInitiated,
            "{}",
        );
        state.send_signing_email(&signer, &env.title);
    }
    Redirect::to("/").into_response()
}

pub async fn envelope_detail(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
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
        } else if s.status == SignerStatus::Declined {
            "<span class=\"badge\">Declined</span>".to_string()
        } else if env.status == EnvelopeStatus::Voided {
            "<span class=\"badge\">Voided</span>".to_string()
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

    let topbar_actions = topbar_with_auth(
        &state,
        &headers,
        if env.sealed_pdf_sha256.is_some() {
            format!(
                r#"<a class="btn btn-secondary" href="/api/v1/envelopes/{id}/verify-seal" target="_blank">{ICON_SHIELD_CHECK} Verify Seal JSON</a>
<a class="btn btn-primary" href="/envelopes/{id}/pdf">{ICON_DOWNLOAD} Download Sealed PDF</a>"#
            )
        } else if env.status != EnvelopeStatus::Voided {
            format!(
                r#"<form action="/envelopes/{id}/void" method="post" style="display:inline"><button type="submit" class="btn btn-secondary">Void Envelope</button></form>
<a class="btn btn-secondary" href="/envelopes/{id}/pdf">{ICON_DOWNLOAD} Download PDF</a>"#
            )
        } else {
            format!(
                r#"<a class="btn btn-secondary" href="/envelopes/{id}/pdf">{ICON_DOWNLOAD} Download PDF</a>"#
            )
        },
    );

    let chain_badge = if chain_ok {
        "<span class=\"badge badge-completed\">Hash Chain Valid</span>"
    } else {
        "<span class=\"badge\">Integrity Error</span>"
    };

    let seal_status_card = if let Some(sealed_hash) = &env.sealed_pdf_sha256 {
        format!(
            r#"<div class="signer-card" style="background:var(--success-bg);border-color:var(--success-border)">
  <div style="display:flex;align-items:center;gap:8px;font-weight:600;color:var(--success)">{ICON_SHIELD_CHECK} Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65)</div>
  <div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Sealed SHA-256: <span class="mono">{sh}</span></div>
</div>"#,
            sh = &sealed_hash[..16.min(sealed_hash.len())]
        )
    } else if env.status == EnvelopeStatus::Voided {
        r#"<div class="signer-card">
  <div style="display:flex;align-items:center;gap:8px;font-weight:600;color:var(--text)">Envelope Voided</div>
  <div style="font-size:12px;color:var(--text-muted);margin-top:4px">This envelope has been voided. Signing links are disabled and no further signatures will be accepted.</div>
</div>"#
            .to_string()
    } else {
        r#"<div class="signer-card">
  <div style="display:flex;align-items:center;gap:8px;font-weight:600;color:var(--text)">Awaiting Signatures</div>
  <div style="font-size:12px;color:var(--text-muted);margin-top:4px">Once all signers complete their fields, Usignadoc automatically appends the Audit Certificate and embeds a Two-Field Hybrid Seal (Ed25519 + NIST FIPS 204 ML-DSA-65).</div>
</div>"#
            .to_string()
    };

    let add_signer_section = if env.status != EnvelopeStatus::Completed && env.status != EnvelopeStatus::Voided {
        format!(
            r#"<div class="card-body" style="border-top:1px solid var(--border)">
  <form action="/envelopes/{id}/signers" method="post">
    <div style="font-weight:600;font-size:13px;margin-bottom:10px">Add Another Signer</div>
    <div style="display:grid;grid-template-columns:1fr 1fr 140px auto;gap:10px;align-items:end">
      <div class="field" style="margin:0">
        <label>Name</label>
        <input class="input" name="name" placeholder="Taylor Smith" required>
      </div>
      <div class="field" style="margin:0">
        <label>Email</label>
        <input class="input" name="email" type="email" placeholder="taylor@partner.com" required>
      </div>
      <div class="field" style="margin:0">
        <label>Role</label>
        <input class="input" name="role" placeholder="Counterparty" value="Signer">
      </div>
      <button type="submit" class="btn btn-secondary">{ICON_USERS} Add Signer</button>
    </div>
  </form>
</div>"#
        )
    } else {
        String::new()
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
      <iframe class="pdf-frame" src="/envelopes/{id}/pdf"></iframe>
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
      {add_signer_section}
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

    if env.status == EnvelopeStatus::Voided {
        let body = format!(
            r#"<div style="max-width:520px;margin:80px auto;padding:0 20px">
  <div class="card">
    <div class="card-body" style="text-align:center;padding:36px 28px">
      <h1 style="margin:0 0 8px;font-size:20px">Envelope Voided</h1>
      <p style="color:var(--text-secondary);margin:0"><strong>{title}</strong> has been voided by the sender and can no longer be signed.</p>
    </div>
  </div>
</div>"#,
            title = esc(&env.title),
        );
        return standalone_shell("Envelope Voided", &body).into_response();
    }

    if signer.status == SignerStatus::Declined {
        let body = format!(
            r#"<div style="max-width:520px;margin:80px auto;padding:0 20px">
  <div class="card">
    <div class="card-body" style="text-align:center;padding:36px 28px">
      <h1 style="margin:0 0 8px;font-size:20px">Signature Declined</h1>
      <p style="color:var(--text-secondary);margin:0">You have declined to sign <strong>{title}</strong>. This signing link is now closed.</p>
    </div>
  </div>
</div>"#,
            title = esc(&env.title),
        );
        return standalone_shell("Declined", &body).into_response();
    }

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
      <a href="/sign/{token}/pdf" target="_blank" style="color:#a1a1aa;font-size:12px">Open PDF in new tab</a>
    </div>
    <iframe src="/sign/{token}/pdf"></iframe>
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
    <form action="/sign/{token}/decline" method="post" style="margin-top:8px">
      <button type="submit" class="btn btn-secondary" style="width:100%">Decline to Sign</button>
    </form>
  </aside>
</div>"#,
        title = esc(&env.title),
        name = esc(&signer.name),
        email = esc(&signer.email),
        role = esc(&signer.role),
        token = esc(&token),
    );

    standalone_shell(&format!("Sign {}", env.title), &body).into_response()
}

pub async fn envelope_pdf(State(state): State<SharedState>, Path(id): Path<Uuid>) -> Response {
    crate::api::download_pdf(State(state), Path(id)).await
}

pub async fn signer_pdf(State(state): State<SharedState>, Path(token): Path<String>) -> Response {
    let signer = match state.store.get_signer_by_token(&token) {
        Ok(s) => s,
        Err(_) => return (StatusCode::NOT_FOUND, "Invalid signing link").into_response(),
    };
    crate::api::download_pdf(State(state), Path(signer.envelope_id)).await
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
    let _ = state.record_audit(
        env.id,
        &signer.email,
        AuditAction::SignerSigned,
        r#"{"method":"web_portal"}"#,
    );
    state.dispatch_webhook(
        WebhookEvent::SignerSigned,
        env.id,
        serde_json::json!({
            "signer_id": signer.id,
            "signer_email": signer.email,
            "method": "web_portal"
        }),
    );

    let all_signers = state.store.list_signers(env.id).unwrap_or_default();
    let all_signed = !all_signers.is_empty()
        && all_signers.iter().all(|s| s.status == SignerStatus::Signed);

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
            }
        }
    } else {
        let _ = state
            .store
            .update_envelope_status(env.id, EnvelopeStatus::PartiallySigned);
    }

    Redirect::to(&format!("/envelopes/{}", env.id)).into_response()
}

pub async fn decline_signature(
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
    if env.status == EnvelopeStatus::Completed || env.status == EnvelopeStatus::Voided {
        return (
            StatusCode::CONFLICT,
            "Cannot decline a completed or voided envelope",
        )
            .into_response();
    }
    if signer.status == SignerStatus::Signed {
        return (StatusCode::CONFLICT, "Signer has already signed").into_response();
    }
    if signer.status == SignerStatus::Declined {
        return Redirect::to(&format!("/sign/{token}")).into_response();
    }

    if let Err(e) = state.store.mark_signer_declined(signer.id) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }
    let _ = state.record_audit(
        env.id,
        &signer.email,
        AuditAction::SignerDeclined,
        r#"{"method":"web_portal"}"#,
    );

    Redirect::to(&format!("/sign/{token}")).into_response()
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
        return Redirect::to(&format!("/envelopes/{id}")).into_response();
    }

    if let Err(e) = state.store.update_envelope_status(id, EnvelopeStatus::Voided) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }
    let _ = state.record_audit(
        id,
        &env.owner_email,
        AuditAction::EnvelopeVoided,
        r#"{"method":"web_ui"}"#,
    );
    state.dispatch_webhook(
        WebhookEvent::EnvelopeVoided,
        id,
        serde_json::json!({
            "envelope_id": id,
            "title": env.title,
            "method": "web_ui"
        }),
    );

    Redirect::to(&format!("/envelopes/{id}")).into_response()
}

#[derive(serde::Deserialize)]
pub struct AddSignerForm {
    name: String,
    email: String,
    role: Option<String>,
}

pub async fn add_signer_form(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    Form(form): Form<AddSignerForm>,
) -> Response {
    let env = match state.store.get_envelope(id) {
        Ok(e) => e,
        Err(_) => return (StatusCode::NOT_FOUND, "Envelope not found").into_response(),
    };
    if env.status == EnvelopeStatus::Completed || env.status == EnvelopeStatus::Voided {
        return Redirect::to(&format!("/envelopes/{id}")).into_response();
    }
    if form.name.trim().is_empty() || form.email.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "Signer name and email are required").into_response();
    }

    let existing_count = state.store.list_signers(id).map(|s| s.len()).unwrap_or(0);
    let signer_id = Uuid::new_v4();
    let signer = Signer {
        id: signer_id,
        envelope_id: id,
        name: form.name.trim().to_string(),
        email: form.email.trim().to_string(),
        role: form
            .role
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("Signer")
            .trim()
            .to_string(),
        signing_token: generate_signing_token(),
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
            "method": "web_ui"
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

    Redirect::to(&format!("/envelopes/{id}")).into_response()
}

pub async fn webhooks_page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let webhooks = state.store.list_webhooks().unwrap_or_default();
    let deliveries = state.store.list_webhook_deliveries(50).unwrap_or_default();

    let mut sub_rows = String::new();
    for w in &webhooks {
        let status = if w.active {
            status_badge("completed")
        } else {
            status_badge("draft")
        };
        sub_rows.push_str(&format!(
            r#"<tr>
  <td>
    <div style="font-weight:600">{url}</div>
    <div class="doc-meta">{desc}</div>
  </td>
  <td>{status}</td>
  <td style="color:var(--text-secondary);font-variant-numeric:tabular-nums">{created}</td>
</tr>"#,
            url = esc(&w.url),
            desc = esc(&w.description),
            created = w.created_at.format("%b %d, %Y %H:%M"),
        ));
    }

    let subs_table = if webhooks.is_empty() {
        r#"<div class="empty-state">
  <div style="font-weight:600;color:var(--text)">No webhook endpoints registered</div>
  <div>Add an endpoint below to record HMAC-SHA256 signed event payloads whenever envelopes are sent, signed, or sealed.</div>
</div>"#
            .to_string()
    } else {
        format!(
            r#"<div class="table-wrap">
  <table>
    <thead><tr><th>Endpoint</th><th>Status</th><th>Created</th></tr></thead>
    <tbody>{sub_rows}</tbody>
  </table>
</div>"#
        )
    };

    let mut delivery_rows = String::new();
    for d in &deliveries {
        let sig_short = &d.signature[..24.min(d.signature.len())];
        delivery_rows.push_str(&format!(
            r#"<tr>
  <td><span class="badge badge-sent">{event}</span></td>
  <td><a href="/envelopes/{env_id}" class="mono">{env_short}</a></td>
  <td><span class="mono">{sig_short}...</span></td>
  <td><span class="badge badge-completed">{status}</span></td>
  <td style="color:var(--text-secondary);font-variant-numeric:tabular-nums">{ts}</td>
</tr>"#,
            event = esc(&d.event),
            env_id = d.envelope_id,
            env_short = &d.envelope_id.to_string()[..8],
            sig_short = esc(sig_short),
            status = esc(&d.status),
            ts = d.created_at.format("%b %d, %H:%M:%S UTC"),
        ));
    }

    let deliveries_table = if deliveries.is_empty() {
        r#"<div class="empty-state">
  <div style="font-weight:600;color:var(--text)">No signed deliveries yet</div>
  <div>Register a webhook endpoint and send or sign an envelope to inspect HMAC-SHA256 signed payloads here.</div>
</div>"#
            .to_string()
    } else {
        format!(
            r#"<div class="table-wrap">
  <table>
    <thead><tr><th>Event</th><th>Envelope</th><th>X-Usignadoc-Signature</th><th>Status</th><th>Timestamp</th></tr></thead>
    <tbody>{delivery_rows}</tbody>
  </table>
</div>"#
        )
    };

    let content = format!(
        r#"<div class="grid-2">
  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Register Webhook Endpoint</h2>
        <p class="card-desc">Every event payload is signed with HMAC-SHA256 (<span class="mono">X-Usignadoc-Signature: sha256=...</span>).</p>
      </div>
    </div>
    <div class="card-body">
      <form action="/webhooks" method="post">
        <div class="field">
          <label>Endpoint URL</label>
          <input class="input" name="url" type="url" placeholder="https://api.yourapp.com/webhooks/usignadoc" required>
        </div>
        <div class="field">
          <label>Description</label>
          <input class="input" name="description" placeholder="CRM Sync / Billing Trigger">
        </div>
        <div class="field">
          <label>Signing Secret (optional, defaults to server secret)</label>
          <input class="input" name="secret" placeholder="whsec_...">
        </div>
        <button type="submit" class="btn btn-primary">{ICON_LOCK} Register Webhook</button>
      </form>
    </div>
  </section>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Registered Endpoints</h2>
        <p class="card-desc">Active subscriptions receiving signed envelope lifecycle events.</p>
      </div>
    </div>
    {subs_table}
  </section>
</div>

<section class="card" style="margin-top:20px">
  <div class="card-header">
    <div>
      <h2 class="card-title">Signed Event Delivery Log</h2>
      <p class="card-desc">Recent HMAC-SHA256 signed payloads recorded for <span class="mono">envelope_sent</span>, <span class="mono">signer_signed</span>, and <span class="mono">envelope_completed</span>.</p>
    </div>
  </div>
  {deliveries_table}
</section>"#
    );

    let topbar_actions = topbar_with_auth(
        &state,
        &headers,
        format!(
            r#"<a class="btn btn-secondary" href="/api/v1/webhooks" target="_blank">{ICON_SHIELD_CHECK} Webhooks JSON API</a>"#
        ),
    );

    app_shell("Webhooks", "webhooks", &topbar_actions, &content).into_response()
}

#[derive(serde::Deserialize)]
pub struct CreateWebhookForm {
    url: String,
    description: Option<String>,
    secret: Option<String>,
}

pub async fn create_webhook_form(
    State(state): State<SharedState>,
    Form(form): Form<CreateWebhookForm>,
) -> Response {
    if let Err(msg) = crate::state::validate_webhook_url(&form.url, state.allow_insecure_webhooks) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    let secret = form
        .secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| state.webhook_secret.clone());
    let sub = WebhookSubscription {
        id: Uuid::new_v4(),
        url: form.url.trim().to_string(),
        description: form
            .description
            .as_deref()
            .filter(|d| !d.trim().is_empty())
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
    Redirect::to("/webhooks").into_response()
}

#[derive(serde::Deserialize)]
pub struct RoiQuery {
    pub seats: Option<u32>,
    pub plan: Option<String>,
}

fn format_usd(amount: i64) -> String {
    let negative = amount < 0;
    let digits = amount.unsigned_abs().to_string();
    let mut formatted = String::with_capacity(digits.len() + digits.len() / 3 + 2);
    if negative {
        formatted.push('-');
    }
    formatted.push('$');
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            formatted.push(',');
        }
        formatted.push(ch);
    }
    formatted
}

pub async fn roi_calculator(Query(q): Query<RoiQuery>) -> Response {
    let seats = q.seats.unwrap_or(15).clamp(5, 200);
    let plan = match q.plan.as_deref() {
        Some("standard") => "standard",
        _ => "pro",
    };
    let (plan_name, per_seat_mo): (&str, i64) = if plan == "standard" {
        ("DocuSign Standard", 30)
    } else {
        ("DocuSign Business Pro", 45)
    };

    let docusign_annual = i64::from(seats) * per_seat_mo * 12;
    let docusign_two_year = docusign_annual * 2;
    let usignadoc_year1: i64 = 2_000 + (250 * 12);
    let usignadoc_year2: i64 = 3_000;
    let two_year_savings = docusign_two_year - (usignadoc_year1 + usignadoc_year2);

    let pro_selected = if plan == "pro" { " selected" } else { "" };
    let std_selected = if plan == "standard" { " selected" } else { "" };

    let stats_html = format!(
        r#"<div class="stats-grid">{s1}{s2}{s3}{s4}</div>"#,
        s1 = stat_card(
            "Current Annual DocuSign Cost",
            &format_usd(docusign_annual),
            &format!("{seats} seats \u{00d7} ${per_seat_mo}/mo ({plan_name})"),
            ICON_CLOCK,
        ),
        s2 = stat_card(
            "Usignadoc Year 1 ($2,000 + $250/mo)",
            &format_usd(usignadoc_year1),
            "Private deployment + unlimited seats",
            ICON_SHIELD_CHECK,
        ),
        s3 = stat_card(
            "Usignadoc Year 2+ ($3,000/yr)",
            &format_usd(usignadoc_year2),
            "Flat $250/mo \u{2014} zero per-seat fees",
            ICON_CHECK_CIRCLE,
        ),
        s4 = stat_card(
            "2-Year Net Savings",
            &format_usd(two_year_savings),
            &format!("vs. {} over 24 months", format_usd(docusign_two_year)),
            ICON_SPARKLES,
        ),
    );

    let body = format!(
        r#"<header class="topbar">
  <a href="/" class="brand" style="padding:0">
    <span class="brand-mark">{ICON_PEN_TOOL}</span>
    <span>Usignadoc</span>
  </a>
  <div class="topbar-actions">
    <a href="/" class="btn btn-primary">Try Live Demo {ICON_ARROW_RIGHT}</a>
  </div>
</header>
<main class="content" style="max-width:1040px;padding-top:36px;padding-bottom:56px">
  <div style="display:flex;flex-direction:column;gap:8px;max-width:720px">
    <span class="badge badge-completed" style="width:fit-content">Zero Per-Seat Fees &bull; 100% Safe Rust</span>
    <h1 style="margin:4px 0 0;font-size:32px;line-height:1.15;letter-spacing:-0.03em">
      Calculate your DocuSign savings in seconds.
    </h1>
    <p style="margin:0;font-size:15px;color:var(--text-secondary)">
      Replace per-seat SaaS e-signature bills with a private, self-hosted Rust engine featuring hybrid post-quantum PAdES seals (Ed25519 + ML-DSA-65) and hash-chained audit trails.
    </p>
  </div>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Interactive ROI Calculator</h2>
        <p class="card-desc">Adjust your team size and current plan to compute exact 2-year savings.</p>
      </div>
    </div>
    <div class="card-body">
      <form method="get" action="/roi" style="display:grid;grid-template-columns:1fr 1.2fr auto;gap:16px;align-items:end">
        <div class="field" style="margin-bottom:0">
          <label for="seats">Team Sender Seats (5 &ndash; 200)</label>
          <input id="seats" class="input" type="number" name="seats" min="5" max="200" value="{seats}" required>
        </div>
        <div class="field" style="margin-bottom:0">
          <label for="plan">Current Plan</label>
          <select id="plan" class="input" name="plan">
            <option value="pro"{pro_selected}>DocuSign Business Pro ($45/seat/mo)</option>
            <option value="standard"{std_selected}>DocuSign Standard ($30/seat/mo)</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary" style="height:38px">Calculate Savings</button>
      </form>
    </div>
  </section>

  {stats_html}

  <div class="grid-2">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Try Live Demo</h2>
          <p class="card-desc">Test the full signing &amp; cryptographic sealing pipeline right now.</p>
        </div>
        {ICON_SPARKLES}
      </div>
      <div class="card-body" style="display:flex;flex-direction:column;gap:14px">
        <p style="margin:0;color:var(--text-secondary)">
          Create a sample NDA, send signing links, inspect the hash-chained audit trail, and verify hybrid Ed25519 + ML-DSA-65 PDF seals directly in the live workspace.
        </p>
        <a href="/" class="btn btn-primary btn-lg">Try Live Demo {ICON_ARROW_RIGHT}</a>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Book Private Deployment</h2>
          <p class="card-desc">$2,000 one-time setup &bull; $250/mo flat rate &bull; Unlimited seats</p>
        </div>
        {ICON_SHIELD_CHECK}
      </div>
      <div class="card-body" style="display:flex;flex-direction:column;gap:12px">
        <ul style="margin:0;padding-left:18px;color:var(--text-secondary);display:flex;flex-direction:column;gap:6px">
          <li>Dedicated single-binary deployment in your VPC or on-prem</li>
          <li>OIDC SSO (Okta, Entra ID, Google Workspace) &amp; SIEM streaming</li>
          <li>Unlimited team senders, envelopes, templates, and REST API calls</li>
          <li>100% Safe Rust (<span class="mono">#![forbid(unsafe_code)]</span>) with full data ownership</li>
        </ul>
        <a href="mailto:deploy@usignadoc.com?subject=Private%20Deployment%20Inquiry%20({seats}%20seats)" class="btn btn-secondary btn-lg">Book Private Deployment {ICON_ARROW_RIGHT}</a>
      </div>
    </section>
  </div>
</main>"#
    );

    standalone_shell("ROI Calculator & Private Deployment", &body).into_response()
}
