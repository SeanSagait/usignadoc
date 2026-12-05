#![forbid(unsafe_code)]

use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid state transition: {0}")]
    InvalidState(String),

    #[error("audit chain integrity failure at index {index}: {reason}")]
    AuditIntegrity { index: usize, reason: String },

    #[error("validation error: {0}")]
    Validation(String),

    #[error("csv parse error: {0}")]
    Csv(#[from] csv::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
