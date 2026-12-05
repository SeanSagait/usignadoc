#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::Utc;
use usignadoc_core::{WebhookEvent, WebhookPayload, sign_webhook_payload};
use usignadoc_pdf::HybridSigningKey;
use usignadoc_store::{SqliteStore, WebhookDelivery};
use uuid::Uuid;

#[derive(Debug)]
pub struct AppState {
    pub store: SqliteStore,
    pub signing_key: HybridSigningKey,
    pub webhook_secret: String,
}

impl AppState {
    /// Sign and record a webhook delivery for every active webhook subscription.
    pub fn dispatch_webhook(
        &self,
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
            let delivery = WebhookDelivery {
                id: Uuid::new_v4(),
                webhook_id: wh.id,
                event: event_name.to_string(),
                envelope_id,
                payload_json: payload_json.clone(),
                signature,
                status: "recorded".to_string(),
                created_at: Utc::now(),
            };
            let _ = self.store.record_webhook_delivery(&delivery);
        }
    }
}

pub type SharedState = Arc<AppState>;
