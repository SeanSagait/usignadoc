#![forbid(unsafe_code)]

use std::sync::Arc;

use usignadoc_pdf::HybridSigningKey;
use usignadoc_store::SqliteStore;

#[derive(Debug)]
pub struct AppState {
    pub store: SqliteStore,
    pub signing_key: HybridSigningKey,
    pub webhook_secret: String,
}

pub type SharedState = Arc<AppState>;
