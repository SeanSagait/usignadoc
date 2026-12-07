#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use uuid::Uuid;

use crate::error::{CoreError, Result};

/// Genesis prev_hash (96 hex chars = 384-bit SHA-384 zero digest) for the first entry in an envelope's audit chain.
pub const GENESIS_HASH: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_HASH_DOMAIN: &[u8] = b"usignadoc-audit-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    EnvelopeCreated,
    SignerAdded,
    FieldAdded,
    EnvelopeSent,
    DocumentViewed,
    FieldCompleted,
    SignerSigned,
    SignerDeclined,
    EnvelopeSealed,
    EnvelopeVoided,
    BulkSendInitiated,
}

impl AuditAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EnvelopeCreated => "envelope_created",
            Self::SignerAdded => "signer_added",
            Self::FieldAdded => "field_added",
            Self::EnvelopeSent => "envelope_sent",
            Self::DocumentViewed => "document_viewed",
            Self::FieldCompleted => "field_completed",
            Self::SignerSigned => "signer_signed",
            Self::SignerDeclined => "signer_declined",
            Self::EnvelopeSealed => "envelope_sealed",
            Self::EnvelopeVoided => "envelope_voided",
            Self::BulkSendInitiated => "bulk_send_initiated",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "envelope_created" => Some(Self::EnvelopeCreated),
            "signer_added" => Some(Self::SignerAdded),
            "field_added" => Some(Self::FieldAdded),
            "envelope_sent" => Some(Self::EnvelopeSent),
            "document_viewed" => Some(Self::DocumentViewed),
            "field_completed" => Some(Self::FieldCompleted),
            "signer_signed" => Some(Self::SignerSigned),
            "signer_declined" => Some(Self::SignerDeclined),
            "envelope_sealed" => Some(Self::EnvelopeSealed),
            "envelope_voided" => Some(Self::EnvelopeVoided),
            "bulk_send_initiated" => Some(Self::BulkSendInitiated),
            _ => None,
        }
    }
}

/// A single tamper-evident entry in an envelope's hash-chained audit log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: Uuid,
    pub envelope_id: Uuid,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: AuditAction,
    pub metadata_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    pub fn new(
        envelope_id: Uuid,
        seq: u64,
        actor: impl Into<String>,
        action: AuditAction,
        metadata_json: impl Into<String>,
        prev_hash: impl Into<String>,
    ) -> Self {
        let id = Uuid::new_v4();
        let timestamp = Utc::now();
        let actor = actor.into();
        let metadata_json = metadata_json.into();
        let prev_hash = prev_hash.into();
        let entry_hash = compute_entry_hash(
            id,
            envelope_id,
            seq,
            timestamp,
            &actor,
            action,
            &metadata_json,
            &prev_hash,
        );
        Self {
            id,
            envelope_id,
            seq,
            timestamp,
            actor,
            action,
            metadata_json,
            prev_hash,
            entry_hash,
        }
    }
}

fn update_framed(hasher: &mut Sha384, field: &[u8]) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field);
}

#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash(
    id: Uuid,
    envelope_id: Uuid,
    seq: u64,
    timestamp: DateTime<Utc>,
    actor: &str,
    action: AuditAction,
    metadata_json: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha384::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    update_framed(&mut hasher, prev_hash.as_bytes());
    update_framed(&mut hasher, id.to_string().as_bytes());
    update_framed(&mut hasher, envelope_id.to_string().as_bytes());
    update_framed(&mut hasher, seq.to_string().as_bytes());
    update_framed(&mut hasher, timestamp.to_rfc3339().as_bytes());
    update_framed(&mut hasher, actor.as_bytes());
    update_framed(&mut hasher, action.as_str().as_bytes());
    update_framed(&mut hasher, metadata_json.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verify that an ordered sequence of audit entries forms an unbroken,
/// untampered hash chain starting from `GENESIS_HASH`.
pub fn verify_audit_chain(entries: &[AuditEntry]) -> Result<()> {
    let expected_envelope_id = entries.first().map(|e| e.envelope_id);
    let mut expected_prev = GENESIS_HASH;
    for (idx, entry) in entries.iter().enumerate() {
        if Some(entry.envelope_id) != expected_envelope_id {
            return Err(CoreError::AuditIntegrity {
                index: idx,
                reason: "envelope_id mismatch across audit chain".to_string(),
            });
        }
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            return Err(CoreError::AuditIntegrity {
                index: idx,
                reason: format!("expected seq {expected_seq}, got {}", entry.seq),
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(CoreError::AuditIntegrity {
                index: idx,
                reason: "prev_hash does not match previous entry_hash".to_string(),
            });
        }
        let recomputed = compute_entry_hash(
            entry.id,
            entry.envelope_id,
            entry.seq,
            entry.timestamp,
            &entry.actor,
            entry.action,
            &entry.metadata_json,
            &entry.prev_hash,
        );
        if recomputed != entry.entry_hash {
            return Err(CoreError::AuditIntegrity {
                index: idx,
                reason: "entry_hash mismatch (record tampered)".to_string(),
            });
        }
        expected_prev = &entry.entry_hash;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_chain_verifies() {
        let env_id = Uuid::new_v4();
        let e1 = AuditEntry::new(
            env_id,
            1,
            "alice@example.com",
            AuditAction::EnvelopeCreated,
            "{}",
            GENESIS_HASH,
        );
        let e2 = AuditEntry::new(
            env_id,
            2,
            "bob@example.com",
            AuditAction::SignerSigned,
            r#"{"ip":"127.0.0.1"}"#,
            &e1.entry_hash,
        );
        assert!(verify_audit_chain(&[e1, e2]).is_ok());
    }

    #[test]
    fn tampered_entry_fails_verification() {
        let env_id = Uuid::new_v4();
        let e1 = AuditEntry::new(
            env_id,
            1,
            "alice@example.com",
            AuditAction::EnvelopeCreated,
            "{}",
            GENESIS_HASH,
        );
        let mut e2 = AuditEntry::new(
            env_id,
            2,
            "bob@example.com",
            AuditAction::SignerSigned,
            r#"{"ip":"127.0.0.1"}"#,
            &e1.entry_hash,
        );
        e2.actor = "mallory@example.com".to_string();
        assert!(verify_audit_chain(&[e1, e2]).is_err());
    }

    #[test]
    fn pipe_delimiter_injection_produces_distinct_hashes() {
        let id = Uuid::new_v4();
        let env_id = Uuid::new_v4();
        let ts = Utc::now();
        let h1 = compute_entry_hash(
            id,
            env_id,
            1,
            ts,
            "alice|signer_signed",
            AuditAction::EnvelopeCreated,
            "{}",
            GENESIS_HASH,
        );
        let h2 = compute_entry_hash(
            id,
            env_id,
            1,
            ts,
            "alice",
            AuditAction::SignerSigned,
            "envelope_created|{}",
            GENESIS_HASH,
        );
        assert_ne!(h1, h2);
    }

    #[test]
    fn mismatched_envelope_id_fails_chain_verification() {
        let env1 = Uuid::new_v4();
        let env2 = Uuid::new_v4();
        let e1 = AuditEntry::new(
            env1,
            1,
            "alice@example.com",
            AuditAction::EnvelopeCreated,
            "{}",
            GENESIS_HASH,
        );
        let e2 = AuditEntry::new(
            env2,
            2,
            "bob@example.com",
            AuditAction::SignerSigned,
            "{}",
            &e1.entry_hash,
        );
        assert!(verify_audit_chain(&[e1, e2]).is_err());
    }
}
