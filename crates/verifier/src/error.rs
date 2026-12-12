use thiserror::Error;
use vuap_protocol::ProtocolError;
use vuap_receipt_engine::ReceiptError;

/// Errors raised when independent verification cannot even reconstruct a valid baseline.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifierError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Receipt(#[from] ReceiptError),

    #[error("no receipts found across available evidence stores")]
    NoReceiptsAvailable,

    #[error("inconsistent session IDs across evidence stores")]
    SessionMismatch,
}
