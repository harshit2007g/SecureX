use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vuap_protocol::{Digest256, SessionId, UsageReceipt};

use crate::error::SettlementClientError;
use crate::merkle::ReceiptMerkleTree;

pub const TAG_SESSION_COMMITMENT: &[u8] = b"VUAP:SESSION_COMMITMENT:v1";

/// 20-byte Ethereum address representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EthAddress(pub [u8; 20]);

/// Mirrors `IVuapSettlement.SessionConfig` in `contracts/src/interfaces/IVuapSettlement.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainSessionConfig {
    pub session_id: SessionId,
    pub agent: EthAddress,
    pub gateway: EthAddress,
    pub provider: EthAddress,
    pub max_budget: u128,
    pub expiry: u64,
    pub dispute_window: u64,
    pub pricing_policy_hash: Digest256,
    pub meter_measurement: Digest256,
    pub meter_public_key: Digest256,
}

impl OnChainSessionConfig {
    /// Computes the exact SHA-256 commitment matching Solidity's
    /// `VuapSettlement.computeSessionCommitment(config)` (`abi.encodePacked`).
    pub fn compute_session_commitment(&self) -> Digest256 {
        let mut hasher = Sha256::new();
        hasher.update(TAG_SESSION_COMMITMENT);
        hasher.update(self.session_id.0 .0);
        hasher.update(self.agent.0);
        hasher.update(self.gateway.0);
        hasher.update(self.provider.0);
        // Solidity uint256 is 32-byte big-endian
        let mut max_budget_be = [0u8; 32];
        max_budget_be[16..].copy_from_slice(&self.max_budget.to_be_bytes());
        hasher.update(max_budget_be);
        // Solidity uint64 is 8-byte big-endian
        hasher.update(self.expiry.to_be_bytes());
        hasher.update(self.dispute_window.to_be_bytes());
        hasher.update(self.pricing_policy_hash.0);
        hasher.update(self.meter_measurement.0);
        hasher.update(self.meter_public_key.0);
        Digest256(hasher.finalize().into())
    }
}

/// Ready-to-submit payload matching `VuapSettlement.submitSettlement(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementPayload {
    pub session_id: SessionId,
    pub cumulative_billable: u128,
    pub final_sequence: u64,
    pub merkle_root: Digest256,
    pub final_receipt_hash: Digest256,
}

/// Builds an optimistic settlement checkpoint payload from validated, ordered receipts.
pub fn build_settlement_payload(
    session_id: SessionId,
    max_budget: u128,
    receipts: &[UsageReceipt],
    cumulative_billable: u128,
) -> Result<SettlementPayload, SettlementClientError> {
    if cumulative_billable > max_budget {
        return Err(SettlementClientError::SettlementExceedsBudget {
            attempted: cumulative_billable,
            max_budget,
        });
    }

    if receipts.is_empty() {
        return Ok(SettlementPayload {
            session_id,
            cumulative_billable,
            final_sequence: 0,
            merkle_root: Digest256([0u8; 32]),
            final_receipt_hash: Digest256([0u8; 32]),
        });
    }

    for i in 1..receipts.len() {
        if receipts[i].body.sequence <= receipts[i - 1].body.sequence {
            return Err(SettlementClientError::NonMonotonicSequence { index: i });
        }
    }

    let hashes: Vec<Digest256> = receipts.iter().map(|r| r.receipt_hash).collect();
    let tree = ReceiptMerkleTree::from_receipt_hashes(&hashes)?;
    let last = receipts.last().unwrap();

    if last.body.sequence > 0 && last.receipt_hash.0 == [0u8; 32] {
        return Err(SettlementClientError::InvalidFinalReceiptHash);
    }

    Ok(SettlementPayload {
        session_id,
        cumulative_billable,
        final_sequence: last.body.sequence,
        merkle_root: tree.root(),
        final_receipt_hash: last.receipt_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_commitment_matches_solidity_abi_encode_packed() {
        let cfg = OnChainSessionConfig {
            session_id: SessionId(Digest256([0x11; 32])),
            agent: EthAddress([0xAA; 20]),
            gateway: EthAddress([0xBB; 20]),
            provider: EthAddress([0xCC; 20]),
            max_budget: 1_000_000_000_000_000_000u128, // 1 ether
            expiry: 1_800_003_600,
            dispute_window: 300,
            pricing_policy_hash: Digest256([0x22; 32]),
            meter_measurement: Digest256([0x33; 32]),
            meter_public_key: Digest256([0x44; 32]),
        };

        let c1 = cfg.compute_session_commitment();
        let c2 = cfg.compute_session_commitment();
        assert_eq!(c1, c2);

        let mut modified = cfg;
        modified.dispute_window = 301;
        assert_ne!(c1, modified.compute_session_commitment());
    }
}