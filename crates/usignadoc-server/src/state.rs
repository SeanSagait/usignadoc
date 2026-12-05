#![forbid(unsafe_code)]

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use usignadoc_store::SqliteStore;

#[derive(Debug)]
pub struct AppState {
    pub store: SqliteStore,
    pub signing_key: SigningKey,
    pub webhook_secret: String,
}

pub type SharedState = Arc<AppState>;
