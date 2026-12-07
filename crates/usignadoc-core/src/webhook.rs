#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    EnvelopeSent,
    SignerSigned,
    EnvelopeCompleted,
    EnvelopeVoided,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookPayload {
    pub event_id: Uuid,
    pub event: WebhookEvent,
    pub envelope_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub data: serde_json::Value,
}

/// Sign a raw webhook payload body using HMAC-SHA256, returning `sha256=<hex>`.
pub fn sign_webhook_payload(secret: &[u8], body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

/// Constant-time verification of an `X-Usignadoc-Signature` header (`sha256=<hex>`).
pub fn verify_webhook_signature(secret: &[u8], body: &[u8], signature_header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(hex_sig) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac =
        HmacSha256::new_from_slice(secret).unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
    mac.update(body);
    mac.verify_slice(&provided_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_roundtrip() {
        let secret = b"whsec_test_12345";
        let body = br#"{"event":"envelope_completed"}"#;
        let sig = sign_webhook_payload(secret, body);
        assert!(verify_webhook_signature(secret, body, &sig));
        assert!(!verify_webhook_signature(b"wrong", body, &sig));
        assert!(!verify_webhook_signature(secret, b"tampered", &sig));
        let empty_sig = sign_webhook_payload(b"", body);
        assert!(!verify_webhook_signature(b"", body, &empty_sig));
    }
}
