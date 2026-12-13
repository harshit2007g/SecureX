use std::collections::HashMap;

use vuap_protocol::{
    genesis_receipt_hash, BillingCalculator, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, PublicKeyBytes, ReceiptBody, RequestId, SessionId, UsageMetrics, UsageReceipt,
    PROTOCOL_NAME, PROTOCOL_VERSION,
};
use vuap_receipt_engine::{build_meter_signed_receipt, ReceiptError};

/// **DEVELOPMENT-ONLY MOCK TEE METER**
///
/// Simulates a session-bound TEE Meter for Phase 1 local testing and simulation.
/// WARNING: This component runs in standard host memory and does NOT provide
/// hardware-backed confidential computing, private key sealing, or production
/// Intel TDX remote attestation. Production attestation is implemented in Phase 2.
pub struct DevelopmentMockTeeMeter {
    meter_key: KeyPair,
    measurement: Digest256,
    attestation_ref: Digest256,
    session_cursors: HashMap<SessionId, (u64, Digest256)>,
}

impl DevelopmentMockTeeMeter {
    /// Creates a new development-only mock meter from a deterministic or random seed.
    pub fn new(meter_key: KeyPair, measurement_label: &str) -> Self {
        let measurement = Digest256::sha256_tagged(
            b"VUAP:DEV_MOCK_TEE_MEASUREMENT:v1",
            measurement_label.as_bytes(),
        );
        let attestation_ref = Digest256::sha256_tagged(
            b"VUAP:DEV_MOCK_ATTESTATION:DO_NOT_TRUST_IN_PROD",
            &meter_key.public_key().0,
        );
        Self {
            meter_key,
            measurement,
            attestation_ref,
            session_cursors: HashMap::new(),
        }
    }

    pub fn public_key(&self) -> PublicKeyBytes {
        self.meter_key.public_key()
    }

    pub fn measurement(&self) -> Digest256 {
        self.measurement
    }

    /// Meters a completed/partial/failed execution and produces a hash-chained,
    /// meter-signed `UsageReceipt`.
    #[allow(clippy::too_many_arguments)]
    pub fn meter_and_sign(
        &mut self,
        session_id: SessionId,
        request_id: RequestId,
        provider_id: &str,
        gateway_id: &str,
        request_hash: Digest256,
        response_hash: Digest256,
        policy: &PricingPolicy,
        measured_quantity: u64,
        execution_status: ExecutionStatus,
        timestamp: u64,
    ) -> Result<UsageReceipt, ReceiptError> {
        let (seq, prev_hash) = self
            .session_cursors
            .get(&session_id)
            .copied()
            .unwrap_or_else(|| (1, genesis_receipt_hash(&session_id)));

        let total_cost =
            BillingCalculator::calculate_metered_cost(policy, measured_quantity, execution_status)?;

        let body = ReceiptBody {
            protocol: PROTOCOL_NAME.to_string(),
            version: PROTOCOL_VERSION.to_string(),
            session_id,
            request_id,
            sequence: seq,
            provider_id: provider_id.to_string(),
            gateway_id: gateway_id.to_string(),
            request_hash,
            response_hash,
            meter: MeterMetadata {
                measurement: self.measurement,
                attestation_ref: self.attestation_ref,
                meter_public_key: self.meter_key.public_key(),
            },
            usage: UsageMetrics {
                unit: policy.unit_name.clone(),
                quantity: measured_quantity,
                unit_price: policy.unit_price,
                unit_scale: policy.unit_scale,
                total_cost,
            },
            execution_status,
            timestamp,
            previous_receipt_hash: prev_hash,
            stream_chunk: None,
        };

        let receipt = build_meter_signed_receipt(body, &self.meter_key)?;
        self.session_cursors
            .insert(session_id, (seq + 1, receipt.receipt_hash));
        Ok(receipt)
    }
}
