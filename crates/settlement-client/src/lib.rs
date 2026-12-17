pub mod commitment;
pub mod error;
pub mod merkle;

pub use commitment::{
    build_settlement_payload, EthAddress, OnChainSessionConfig, SettlementPayload,
    TAG_SESSION_COMMITMENT,
};
pub use error::SettlementClientError;
pub use merkle::{MerkleProof, ReceiptMerkleTree, TAG_MERKLE_LEAF, TAG_MERKLE_NODE};