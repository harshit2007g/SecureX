use thiserror::Error;
use vuap_protocol::ProtocolError;

/// Errors returned during receipt issuance, signing, or chain validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("session mismatch: expected {expected}, got {actual}")]
    SessionBindingMismatch { expected: String, actual: String },

    #[error("meter public key mismatch: expected {expected}, got {actual}")]
    MeterKeyMismatch { expected: String, actual: String },

    #[error("meter measurement mismatch: expected {expected}, got {actual}")]
    MeterMeasurementMismatch { expected: String, actual: String },

    #[error("duplicate sequence {sequence} in session {session_id}")]
    DuplicateSequence { session_id: String, sequence: u64 },

    #[error("duplicate request_id {request_id} in session {session_id}")]
    DuplicateRequestId {
        session_id: String,
        request_id: String,
    },

    #[error("sequence gap or out-of-order receipt: expected {expected}, got {actual}")]
    SequenceGap { expected: u64, actual: u64 },

    #[error("hash chain broken at sequence {sequence}: expected previous {expected}, got {actual}")]
    BrokenHashChain {
        sequence: u64,
        expected: String,
        actual: String,
    },

    #[error("receipt timestamp {timestamp} exceeds session expiry {expiry}")]
    ReceiptAfterExpiry { timestamp: u64, expiry: u64 },

    #[error("receipt sequence must start at 1, got 0")]
    InvalidZeroSequence,

    #[error("invalid stream chunk index for stream {stream_id}: expected {expected}, got {actual}")]
    InvalidStreamChunk {
        stream_id: String,
        expected: u32,
        actual: u32,
    },

    #[error("received chunk after final chunk for stream {stream_id}")]
    StreamAlreadyFinalized { stream_id: String },

    #[error("provider mismatch inside stream {stream_id}: expected {expected}, got {actual}")]
    StreamProviderMismatch {
        stream_id: String,
        expected: String,
        actual: String,
    },
}
