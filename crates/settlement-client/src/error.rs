use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SettlementClientError {
    #[error("cannot build merkle tree from an empty receipt list")]
    EmptyReceiptList,

    #[error("receipt index {index} out of bounds for leaf count {leaf_count}")]
    LeafIndexOutOfBounds { index: usize, leaf_count: usize },

    #[error("cumulative billable {attempted} exceeds session max budget {max_budget}")]
    SettlementExceedsBudget { attempted: u128, max_budget: u128 },

    #[error("invalid non-empty receipt sequence with zero final receipt hash")]
    InvalidFinalReceiptHash,

    #[error("receipts are not in strictly increasing sequence order at index {index}")]
    NonMonotonicSequence { index: usize },
}