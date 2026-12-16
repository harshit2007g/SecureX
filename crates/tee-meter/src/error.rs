use thiserror::Error;
use vuap_protocol::ProtocolError;
use vuap_receipt_engine::ReceiptError;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TeeMeterError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Receipt(#[from] ReceiptError),

    #[error("session {0} is already initialized inside TEE Meter")]
    SessionAlreadyInitialized(String),

    #[error("session {0} is not initialized inside TEE Meter")]
    SessionNotInitialized(String),

    #[error("session {session_id} expired at {expiry} (current time {now})")]
    SessionExpired {
        session_id: String,
        expiry: u64,
        now: u64,
    },

    #[error("session {0} has been revoked inside TEE Meter")]
    SessionRevoked(String),

    #[error("pricing policy hash mismatch for session {session_id}")]
    PricingPolicyMismatch { session_id: String },

    #[error("hardware attestation quote generation failed: {0}")]
    AttestationGenerationFailed(String),
}