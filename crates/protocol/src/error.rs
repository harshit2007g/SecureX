use thiserror::Error;

/// Errors returned by core VUAP protocol validation, cryptography, and billing operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("cryptographic signature verification failed for {role}")]
    InvalidSignature { role: &'static str },

    #[error("malformed public key bytes")]
    InvalidPublicKey,

    #[error("malformed hex encoding: {0}")]
    InvalidHex(String),

    #[error("receipt hash mismatch: expected {expected}, actual {actual}")]
    ReceiptHashMismatch { expected: String, actual: String },

    #[error("pricing policy hash mismatch: expected {expected}, actual {actual}")]
    PricingPolicyMismatch { expected: String, actual: String },

    #[error("invalid pricing policy: {0}")]
    InvalidPricingPolicy(String),

    #[error("invalid provider policy: {0}")]
    InvalidProviderPolicy(String),

    #[error("provider '{0}' is not authorized for this session")]
    UnauthorizedProvider(String),

    #[error("provider '{provider_id}' budget exceeded: budget {budget}, attempted {attempted}")]
    ProviderBudgetExceeded {
        provider_id: String,
        budget: u128,
        attempted: u128,
    },

    #[error("usage cost mismatch: expected {expected}, claimed {claimed}")]
    UsageCostMismatch { expected: u128, claimed: u128 },

    #[error("arithmetic overflow during financial calculation")]
    ArithmeticOverflow,

    #[error("budget exceeded: budget {budget}, attempted {attempted}")]
    BudgetExceeded { budget: u128, attempted: u128 },

    #[error("unsupported protocol or version: {protocol} v{version}")]
    UnsupportedProtocol { protocol: String, version: String },

    #[error("receipt {field} mismatch: expected {expected}, actual {actual}")]
    FieldMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
}
