use thiserror::Error;
use vuap_attestation_verifier::AttestationError;
use vuap_protocol::ProtocolError;

/// Errors returned by session lifecycle and budget reservation operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SessionError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("session already exists: {0}")]
    DuplicateSession(String),

    #[error(transparent)]
    Attestation(#[from] AttestationError),

    #[error("replayed session nonce {nonce} for agent {agent}")]
    ReplayedNonce { agent: String, nonce: u64 },

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("invalid session state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        from: vuap_protocol::SessionStatus,
        to: vuap_protocol::SessionStatus,
    },

    #[error("session is not active (current status: {0:?})")]
    SessionNotActive(vuap_protocol::SessionStatus),

    #[error("session expired at {expiry}, current time {now}")]
    SessionExpired { expiry: u64, now: u64 },

    #[error("session budget must be greater than zero")]
    ZeroBudget,

    #[error("duplicate request reservation for request_id {0}")]
    DuplicateReservation(String),

    #[error("reservation not found for request_id {0}")]
    ReservationNotFound(String),

    #[error(
        "settlement amount {attempted} exceeds reservation {reserved} for request_id {request_id}"
    )]
    SettlementExceedsReservation {
        request_id: String,
        reserved: u128,
        attempted: u128,
    },

    #[error("insufficient remaining budget: available {available}, requested {requested}")]
    InsufficientBudget { available: u128, requested: u128 },
}
