#![forbid(unsafe_code)]

pub mod blob;

pub use blob::{
    BlobError, BlobResult, BlobStore, InlineSqliteBlobStore, LocalFsBlobStore, pdf_blob_key,
};

use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use usignadoc_core::audit::GENESIS_HASH;
use usignadoc_core::{
    AuditAction, AuditEntry, Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer,
    SignerStatus,
};
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("data corruption: {0}")]
    Corrupt(String),

    #[error("lock poisoned")]
    LockPoisoned,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS envelopes (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    owner_email TEXT NOT NULL,
    status TEXT NOT NULL,
    original_pdf_sha256 TEXT NOT NULL,
    sealed_pdf_sha256 TEXT,
    original_pdf BLOB NOT NULL,
    sealed_pdf BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signers (
    id TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    signing_token TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    signed_at TEXT,
    ip_address TEXT,
    user_agent TEXT,
    FOREIGN KEY(envelope_id) REFERENCES envelopes(id)
);

CREATE TABLE IF NOT EXISTS signature_fields (
    id TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    page INTEGER NOT NULL,
    x REAL NOT NULL,
    y REAL NOT NULL,
    width REAL NOT NULL,
    height REAL NOT NULL,
    kind TEXT NOT NULL,
    value TEXT,
    FOREIGN KEY(envelope_id) REFERENCES envelopes(id),
    FOREIGN KEY(signer_id) REFERENCES signers(id)
);

CREATE TABLE IF NOT EXISTS audit_entries (
    id TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    UNIQUE(envelope_id, seq),
    FOREIGN KEY(envelope_id) REFERENCES envelopes(id)
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    description TEXT NOT NULL,
    secret TEXT NOT NULL,
    active INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    webhook_id TEXT NOT NULL,
    event TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(webhook_id) REFERENCES webhooks(id)
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: Uuid,
    pub url: String,
    pub description: String,
    #[serde(default, skip_serializing)]
    pub secret: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event: String,
    pub envelope_id: Uuid,
    pub payload_json: String,
    pub signature: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn create_envelope(&self, envelope: &Envelope, original_pdf: &[u8]) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO envelopes (id, title, owner_email, status, original_pdf_sha256, sealed_pdf_sha256, original_pdf, sealed_pdf, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
            params![
                envelope.id.to_string(),
                envelope.title,
                envelope.owner_email,
                envelope.status.as_str(),
                envelope.original_pdf_sha256,
                envelope.sealed_pdf_sha256,
                original_pdf,
                envelope.created_at.to_rfc3339(),
                envelope.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_envelopes(&self) -> Result<Vec<Envelope>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, title, owner_email, status, original_pdf_sha256, sealed_pdf_sha256, created_at, updated_at
             FROM envelopes ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id, title, owner_email, status, orig_hash, sealed_hash, created_at, updated_at) =
                row?;
            out.push(Envelope {
                id: parse_uuid(&id)?,
                title,
                owner_email,
                status: EnvelopeStatus::parse(&status)
                    .ok_or_else(|| StoreError::Corrupt(format!("bad status {status}")))?,
                original_pdf_sha256: orig_hash,
                sealed_pdf_sha256: sealed_hash,
                created_at: parse_dt(&created_at)?,
                updated_at: parse_dt(&updated_at)?,
            });
        }
        Ok(out)
    }

    pub fn get_envelope(&self, id: Uuid) -> Result<Envelope> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let row = conn
            .query_row(
                "SELECT id, title, owner_email, status, original_pdf_sha256, sealed_pdf_sha256, created_at, updated_at
                 FROM envelopes WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("envelope {id}")))?;

        Ok(Envelope {
            id: parse_uuid(&row.0)?,
            title: row.1,
            owner_email: row.2,
            status: EnvelopeStatus::parse(&row.3)
                .ok_or_else(|| StoreError::Corrupt(format!("bad status {}", row.3)))?,
            original_pdf_sha256: row.4,
            sealed_pdf_sha256: row.5,
            created_at: parse_dt(&row.6)?,
            updated_at: parse_dt(&row.7)?,
        })
    }

    pub fn get_envelope_pdf(&self, id: Uuid, sealed: bool) -> Result<Vec<u8>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let col = if sealed { "sealed_pdf" } else { "original_pdf" };
        let sql = format!("SELECT {col} FROM envelopes WHERE id = ?1");
        let bytes: Option<Vec<u8>> = conn
            .query_row(&sql, params![id.to_string()], |row| row.get(0))
            .optional()?
            .flatten();
        bytes.ok_or_else(|| StoreError::NotFound(format!("pdf for envelope {id}")))
    }

    pub fn set_envelope_pdf(&self, id: Uuid, sealed: bool, bytes: &[u8]) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let col = if sealed { "sealed_pdf" } else { "original_pdf" };
        let sql = format!("UPDATE envelopes SET {col} = ?1, updated_at = ?2 WHERE id = ?3");
        let updated = conn.execute(
            &sql,
            params![bytes, Utc::now().to_rfc3339(), id.to_string()],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound(format!("envelope {id}")));
        }
        Ok(())
    }

    pub fn update_envelope_status(&self, id: Uuid, status: EnvelopeStatus) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE envelopes SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status.as_str(), Utc::now().to_rfc3339(), id.to_string()],
        )?;
        Ok(())
    }

    pub fn save_sealed_pdf(
        &self,
        id: Uuid,
        sealed_pdf: &[u8],
        sealed_sha256: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE envelopes SET sealed_pdf = ?1, sealed_pdf_sha256 = ?2, status = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                sealed_pdf,
                sealed_sha256,
                EnvelopeStatus::Completed.as_str(),
                Utc::now().to_rfc3339(),
                id.to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn add_signer(&self, signer: &Signer) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO signers (id, envelope_id, name, email, role, signing_token, status, signed_at, ip_address, user_agent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                signer.id.to_string(),
                signer.envelope_id.to_string(),
                signer.name,
                signer.email,
                signer.role,
                signer.signing_token,
                signer.status.as_str(),
                signer.signed_at.map(|d| d.to_rfc3339()),
                signer.ip_address,
                signer.user_agent,
            ],
        )?;
        Ok(())
    }

    pub fn list_signers(&self, envelope_id: Uuid) -> Result<Vec<Signer>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, envelope_id, name, email, role, signing_token, status, signed_at, ip_address, user_agent
             FROM signers WHERE envelope_id = ?1",
        )?;
        let rows = stmt.query_map(params![envelope_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(Signer {
                id: parse_uuid(&r.0)?,
                envelope_id: parse_uuid(&r.1)?,
                name: r.2,
                email: r.3,
                role: r.4,
                signing_token: r.5,
                status: SignerStatus::parse(&r.6)
                    .ok_or_else(|| StoreError::Corrupt(format!("bad signer status {}", r.6)))?,
                signed_at: r.7.as_deref().map(parse_dt).transpose()?,
                ip_address: r.8,
                user_agent: r.9,
            });
        }
        Ok(out)
    }

    pub fn get_signer_by_token(&self, token: &str) -> Result<Signer> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let r = conn
            .query_row(
                "SELECT id, envelope_id, name, email, role, signing_token, status, signed_at, ip_address, user_agent
                 FROM signers WHERE signing_token = ?1",
                params![token],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("invalid signing token".to_string()))?;

        Ok(Signer {
            id: parse_uuid(&r.0)?,
            envelope_id: parse_uuid(&r.1)?,
            name: r.2,
            email: r.3,
            role: r.4,
            signing_token: r.5,
            status: SignerStatus::parse(&r.6)
                .ok_or_else(|| StoreError::Corrupt(format!("bad signer status {}", r.6)))?,
            signed_at: r.7.as_deref().map(parse_dt).transpose()?,
            ip_address: r.8,
            user_agent: r.9,
        })
    }

    pub fn mark_signer_signed(
        &self,
        signer_id: Uuid,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE signers SET status = ?1, signed_at = ?2, ip_address = ?3, user_agent = ?4 WHERE id = ?5",
            params![
                SignerStatus::Signed.as_str(),
                Utc::now().to_rfc3339(),
                ip,
                user_agent,
                signer_id.to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn mark_signer_declined(&self, signer_id: Uuid) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE signers SET status = ?1 WHERE id = ?2",
            params![SignerStatus::Declined.as_str(), signer_id.to_string()],
        )?;
        Ok(())
    }

    pub fn add_field(&self, field: &SignatureField) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO signature_fields (id, envelope_id, signer_id, page, x, y, width, height, kind, value)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                field.id.to_string(),
                field.envelope_id.to_string(),
                field.signer_id.to_string(),
                field.page,
                field.x,
                field.y,
                field.width,
                field.height,
                field.kind.as_str(),
                field.value,
            ],
        )?;
        Ok(())
    }

    pub fn list_fields(&self, envelope_id: Uuid) -> Result<Vec<SignatureField>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, envelope_id, signer_id, page, x, y, width, height, kind, value
             FROM signature_fields WHERE envelope_id = ?1",
        )?;
        let rows = stmt.query_map(params![envelope_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, f32>(4)?,
                row.get::<_, f32>(5)?,
                row.get::<_, f32>(6)?,
                row.get::<_, f32>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(SignatureField {
                id: parse_uuid(&r.0)?,
                envelope_id: parse_uuid(&r.1)?,
                signer_id: parse_uuid(&r.2)?,
                page: r.3,
                x: r.4,
                y: r.5,
                width: r.6,
                height: r.7,
                kind: FieldKind::parse(&r.8)
                    .ok_or_else(|| StoreError::Corrupt(format!("bad field kind {}", r.8)))?,
                value: r.9,
            });
        }
        Ok(out)
    }

    pub fn set_field_value(&self, field_id: Uuid, value: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE signature_fields SET value = ?1 WHERE id = ?2",
            params![value, field_id.to_string()],
        )?;
        Ok(())
    }

    /// Append a new tamper-evident entry to an envelope's hash-chained audit log.
    pub fn append_audit(
        &self,
        envelope_id: Uuid,
        actor: &str,
        action: AuditAction,
        metadata_json: &str,
    ) -> Result<AuditEntry> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let last: Option<(u64, String)> = conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_entries WHERE envelope_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![envelope_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (seq, prev_hash) = match last {
            Some((s, h)) => (s + 1, h),
            None => (1, GENESIS_HASH.to_string()),
        };

        let entry = AuditEntry::new(envelope_id, seq, actor, action, metadata_json, prev_hash);
        conn.execute(
            "INSERT INTO audit_entries (id, envelope_id, seq, timestamp, actor, action, metadata_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.id.to_string(),
                entry.envelope_id.to_string(),
                entry.seq,
                entry.timestamp.to_rfc3339(),
                entry.actor,
                entry.action.as_str(),
                entry.metadata_json,
                entry.prev_hash,
                entry.entry_hash,
            ],
        )?;
        Ok(entry)
    }

    pub fn list_audit_entries(&self, envelope_id: Uuid) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, envelope_id, seq, timestamp, actor, action, metadata_json, prev_hash, entry_hash
             FROM audit_entries WHERE envelope_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![envelope_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(AuditEntry {
                id: parse_uuid(&r.0)?,
                envelope_id: parse_uuid(&r.1)?,
                seq: r.2,
                timestamp: parse_dt(&r.3)?,
                actor: r.4,
                action: AuditAction::parse(&r.5)
                    .ok_or_else(|| StoreError::Corrupt(format!("bad audit action {}", r.5)))?,
                metadata_json: r.6,
                prev_hash: r.7,
                entry_hash: r.8,
            });
        }
        Ok(out)
    }

    pub fn create_webhook(&self, sub: &WebhookSubscription) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO webhooks (id, url, description, secret, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sub.id.to_string(),
                sub.url,
                sub.description,
                sub.secret,
                if sub.active { 1i64 } else { 0i64 },
                sub.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_webhooks(&self) -> Result<Vec<WebhookSubscription>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, url, description, secret, active, created_at
             FROM webhooks ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(WebhookSubscription {
                id: parse_uuid(&r.0)?,
                url: r.1,
                description: r.2,
                secret: r.3,
                active: r.4 != 0,
                created_at: parse_dt(&r.5)?,
            });
        }
        Ok(out)
    }

    pub fn record_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO webhook_deliveries (id, webhook_id, event, envelope_id, payload_json, signature, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                delivery.id.to_string(),
                delivery.webhook_id.to_string(),
                delivery.event,
                delivery.envelope_id.to_string(),
                delivery.payload_json,
                delivery.signature,
                delivery.status,
                delivery.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn update_webhook_delivery_status(&self, delivery_id: Uuid, status: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE webhook_deliveries SET status = ?1 WHERE id = ?2",
            params![status, delivery_id.to_string()],
        )?;
        Ok(())
    }

    pub fn list_webhook_deliveries(&self, limit: usize) -> Result<Vec<WebhookDelivery>> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, webhook_id, event, envelope_id, payload_json, signature, status, created_at
             FROM webhook_deliveries ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(WebhookDelivery {
                id: parse_uuid(&r.0)?,
                webhook_id: parse_uuid(&r.1)?,
                event: r.2,
                envelope_id: parse_uuid(&r.3)?,
                payload_json: r.4,
                signature: r.5,
                status: r.6,
                created_at: parse_dt(&r.7)?,
            });
        }
        Ok(out)
    }
}

fn parse_uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|e| StoreError::Corrupt(format!("bad uuid {s}: {e}")))
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| StoreError::Corrupt(format!("bad timestamp {s}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use usignadoc_core::{sha256_hex, verify_audit_chain};

    #[test]
    fn store_envelope_and_audit_chain() {
        let store = SqliteStore::open_in_memory().unwrap();
        let pdf = b"%PDF-1.5 dummy";
        let env = Envelope {
            id: Uuid::new_v4(),
            title: "NDA".to_string(),
            owner_email: "ops@acme.com".to_string(),
            status: EnvelopeStatus::Draft,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        store.create_envelope(&env, pdf).unwrap();
        store
            .append_audit(env.id, "ops@acme.com", AuditAction::EnvelopeCreated, "{}")
            .unwrap();
        store
            .append_audit(env.id, "ops@acme.com", AuditAction::EnvelopeSent, "{}")
            .unwrap();

        let chain = store.list_audit_entries(env.id).unwrap();
        assert_eq!(chain.len(), 2);
        verify_audit_chain(&chain).unwrap();
    }

    #[test]
    fn store_webhooks_and_deliveries() {
        let store = SqliteStore::open_in_memory().unwrap();
        let sub = WebhookSubscription {
            id: Uuid::new_v4(),
            url: "https://hooks.example.com/usignadoc".to_string(),
            description: "Production CRM".to_string(),
            secret: "whsec_test_secret".to_string(),
            active: true,
            created_at: Utc::now(),
        };
        store.create_webhook(&sub).unwrap();
        let subs = store.list_webhooks().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].url, sub.url);
        assert!(subs[0].active);

        let body = r#"{"event":"envelope_completed"}"#;
        let sig = usignadoc_core::sign_webhook_payload(sub.secret.as_bytes(), body.as_bytes());
        let delivery = WebhookDelivery {
            id: Uuid::new_v4(),
            webhook_id: sub.id,
            event: "envelope_completed".to_string(),
            envelope_id: Uuid::new_v4(),
            payload_json: body.to_string(),
            signature: sig.clone(),
            status: "recorded".to_string(),
            created_at: Utc::now(),
        };
        store.record_webhook_delivery(&delivery).unwrap();

        let deliveries = store.list_webhook_deliveries(20).unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].signature, sig);
        assert!(usignadoc_core::verify_webhook_signature(
            sub.secret.as_bytes(),
            deliveries[0].payload_json.as_bytes(),
            &deliveries[0].signature
        ));
    }
}
