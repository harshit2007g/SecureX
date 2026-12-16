use thiserror::Error;
use vuap_protocol::ProtocolError;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttestationError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("mock attestation rejected by production verifier policy")]
    MockAttestationNotAllowed,

    #[error("untrusted platform signer public key: {0}")]
    UntrustedPlatformSigner(String),

    #[error("quote report_data_digest does not match canonical report_data")]
    ReportDataDigestMismatch,

    #[error("quote measurement {0} has been revoked")]
    MeasurementRevoked(String),

    #[error("quote measurement {0} is not on the approved allowlist")]
    UnapprovedMeasurement(String),

    #[error("quote runtime measurement {0} is not approved")]
    UnapprovedRuntimeMeasurement(String),

    #[error("quote session_id mismatch: expected {expected}, got {actual}")]
    SessionIdMismatch { expected: String, actual: String },

    #[error("quote meter_public_key mismatch: expected {expected}, got {actual}")]
    MeterPublicKeyMismatch { expected: String, actual: String },

    #[error("quote session_challenge mismatch: expected {expected}, got {actual}")]
    ChallengeMismatch { expected: String, actual: String },

    #[error("quote quote_digest mismatch against expected attestation_ref")]
    AttestationRefMismatch,

    #[error("attestation quote expired: issued_at {issued_at}, max_age {max_age}, now {now}")]
    QuoteExpired {
        issued_at: u64,
        max_age: u64,
        now: u64,
    },

    #[error("attestation quote timestamp {issued_at} is in the future relative to {now}")]
    QuoteFromFuture { issued_at: u64, now: u64 },
}