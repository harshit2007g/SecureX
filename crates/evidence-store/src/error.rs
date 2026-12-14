use thiserror::Error;

/// Errors returned by independent evidence stores.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("evidence not found for session {0}")]
    SessionNotFound(String),

    #[error("duplicate sequence {sequence} in {store} store")]
    DuplicateSequence { store: &'static str, sequence: u64 },

    #[error("duplicate request_id {request_id} in {store} store")]
    DuplicateRequestId {
        store: &'static str,
        request_id: String,
    },

    #[error("store {0} is unavailable (crashed)")]
    StoreUnavailable(&'static str),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("filesystem persistence error: {0}")]
    Io(String),

    #[error("database error: {0}")]
    Database(String),
}
