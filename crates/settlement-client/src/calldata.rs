use crate::commitment::{EthAddress, OnChainSessionConfig, SettlementPayload};
use vuap_protocol::Digest256;

/// Dispute reason enum matching `IVuapSettlement.DisputeReason`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisputeReason {
    None = 0,
    HigherSequenceReceipt = 1,
    BrokenHashChain = 2,
    InvalidAcknowledgement = 3,
    InflatedClaim = 4,
}

/// Precomputed 4-byte Ethereum function selectors for `VuapSettlement`.
/// Verify against `forge inspect VuapSettlement methodIdentifiers`.
pub const SEL_OPEN_SESSION: [u8; 4] = [0x76, 0xc0, 0xf4, 0x1e];
pub const SEL_SUBMIT_SETTLEMENT: [u8; 4] = [0xc4, 0x1f, 0xfd, 0xb2];
pub const SEL_CHALLENGE_SETTLEMENT: [u8; 4] = [0x0b, 0x69, 0xfd, 0xc4];
pub const SEL_FINALIZE_SETTLEMENT: [u8; 4] = [0x19, 0xf3, 0xb0, 0x62];
pub const SEL_REFUND_EXPIRED_SESSION: [u8; 4] = [0x23, 0xcc, 0xdc, 0xba];

/// Encodes ABI words (32-byte big-endian) for `VuapSettlement` contract calls.
pub fn encode_open_session_args(cfg: &OnChainSessionConfig) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * 10);
    push_bytes32(&mut out, &cfg.session_id.0);
    push_address(&mut out, &cfg.agent);
    push_address(&mut out, &cfg.gateway);
    push_address(&mut out, &cfg.provider);
    push_u128(&mut out, cfg.max_budget);
    push_u64(&mut out, cfg.expiry);
    push_u64(&mut out, cfg.dispute_window);
    push_bytes32(&mut out, &cfg.pricing_policy_hash);
    push_bytes32(&mut out, &cfg.meter_measurement);
    push_bytes32(&mut out, &cfg.meter_public_key);
    out
}

pub fn encode_submit_settlement_args(payload: &SettlementPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * 5);
    push_bytes32(&mut out, &payload.session_id.0);
    push_u128(&mut out, payload.cumulative_billable);
    push_u64(&mut out, payload.final_sequence);
    push_bytes32(&mut out, &payload.merkle_root);
    push_bytes32(&mut out, &payload.final_receipt_hash);
    out
}

pub fn encode_challenge_settlement_args(
    session_id: &Digest256,
    reason: DisputeReason,
    evidence_hash: &Digest256,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * 3);
    push_bytes32(&mut out, session_id);
    push_u64(&mut out, reason as u64);
    push_bytes32(&mut out, evidence_hash);
    out
}

pub fn encode_session_id_call(selector: [u8; 4], session_id: &Digest256) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(&selector);
    push_bytes32(&mut out, session_id);
    out
}

fn push_bytes32(out: &mut Vec<u8>, digest: &Digest256) {
    out.extend_from_slice(&digest.0);
}

fn push_address(out: &mut Vec<u8>, addr: &EthAddress) {
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&addr.0);
}

fn push_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use vuap_protocol::SessionId;

    #[test]
    fn encodes_open_and_submit_arguments_to_exact_32_byte_words() {
        let cfg = OnChainSessionConfig {
            session_id: SessionId(Digest256([0x11; 32])),
            agent: EthAddress([0xAA; 20]),
            gateway: EthAddress([0xBB; 20]),
            provider: EthAddress([0xCC; 20]),
            max_budget: 1_000_000,
            expiry: 1_800_003_600,
            dispute_window: 300,
            pricing_policy_hash: Digest256([0x22; 32]),
            meter_measurement: Digest256([0x33; 32]),
            meter_public_key: Digest256([0x44; 32]),
        };
        let open_args = encode_open_session_args(&cfg);
        assert_eq!(open_args.len(), 32 * 10);
        // Agent address word is left-padded with 12 zero bytes
        assert_eq!(&open_args[32..44], &[0u8; 12]);
        assert_eq!(&open_args[44..64], &[0xAA; 20]);

        let payload = SettlementPayload {
            session_id: cfg.session_id,
            cumulative_billable: 400_000,
            final_sequence: 4,
            merkle_root: Digest256([0x55; 32]),
            final_receipt_hash: Digest256([0x66; 32]),
        };
        let submit_args = encode_submit_settlement_args(&payload);
        assert_eq!(submit_args.len(), 32 * 5);

        let challenge_args = encode_challenge_settlement_args(
            &cfg.session_id.0,
            DisputeReason::InflatedClaim,
            &Digest256([0x77; 32]),
        );
        assert_eq!(challenge_args.len(), 32 * 3);
        assert_eq!(challenge_args[63], 4);
    }
}