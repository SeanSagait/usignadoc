#![forbid(unsafe_code)]

pub mod audit;
pub mod bulk;
pub mod error;
pub mod model;
pub mod webhook;

pub use audit::{AuditAction, AuditEntry, verify_audit_chain};
pub use bulk::{BulkRecipient, parse_bulk_csv};
pub use error::{CoreError, Result};
pub use model::{
    Envelope, EnvelopeStatus, FieldKind, SignatureField, Signer, SignerStatus,
    generate_signing_token, sha256_hex,
};
pub use webhook::{WebhookEvent, WebhookPayload, sign_webhook_payload, verify_webhook_signature};
