use std::collections::HashMap;

use vuap_protocol::{
    genesis_receipt_hash, BillingCalculator, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, PublicKeyBytes, ReceiptBody, RequestId, SessionId, UsageMetrics, UsageReceipt,
    PROTOCOL_NAME, PROTOCOL_VERSION,
};
use vuap_receipt_engine::build_meter_signed_receipt;

use crate::error::TeeMeterError;
use crate::quote::{QuoteReportData, RemoteAttestationQuote, TeePlatformBackend};

/// Private enclave state for a single session.
///
/// The ephemeral `signing_key` is encapsulated inside this private struct with no
/// accessor, serialization, or clone implementation so host code outside the TEE
/// boundary cannot extract raw private key material (`P2-T08`).
struct EnclaveSessionState {
    signing_key: KeyPair,
    public_key: PublicKeyBytes,
    pricing_policy: PricingPolicy,
    expiry: u64,
    revoked: bool,
    attestation_ref: Digest256,
    next_sequence: u64,
    last_receipt_hash: Digest256,
}

/// Hardware-backed (or mock-simulated) TEE Meter runtime (Section 5.4 & 9).
pub struct TeeMeter<B: TeePlatformBackend> {
    backend: B,
    runtime_config_hash: Digest256,
    sessions: HashMap<SessionId, EnclaveSessionState>,
}

impl<B: TeePlatformBackend> TeeMeter<B> {
    pub fn new(backend: B, runtime_config_hash: Digest256) -> Self {
        Self {
            backend,
            runtime_config_hash,
            sessions: HashMap::new(),
        }
    }

    pub fn code_measurement(&self) -> Digest256 {
        self.backend.code_measurement()
    }

    /// Initializes a session inside the TEE enclave:
    /// 1. Generates a fresh ephemeral OS-CSPRNG signing keypair bound solely to `session_id`.
    /// 2. Produces a remote attestation quote committing to `(session_id, ephemeral_pubkey, challenge)`.
    /// 3. Seals the pricing policy and expiry inside enclave memory.
    pub fn initialize_session(
        &mut self,
        session_id: SessionId,
        pricing_policy: PricingPolicy,
        expiry: u64,
        session_challenge: Digest256,
        now: u64,
    ) -> Result<RemoteAttestationQuote, TeeMeterError> {
        if self.sessions.contains_key(&session_id) {
            return Err(TeeMeterError::SessionAlreadyInitialized(
                session_id.to_string(),
            ));
        }
        pricing_policy.validate()?;
        if expiry <= now {
            return Err(TeeMeterError::SessionExpired {
                session_id: session_id.to_string(),
                expiry,
                now,
            });
        }

        // Ephemeral key generated strictly inside the TEE boundary
        let signing_key = KeyPair::generate();
        let public_key = signing_key.public_key();

        let report_data = QuoteReportData {
            session_id,
            meter_public_key: public_key,
            session_challenge,
            runtime_config_hash: self.runtime_config_hash,
        };

        let quote = self
            .backend
            .generate_quote(report_data, now)
            .map_err(TeeMeterError::AttestationGenerationFailed)?;

        let attestation_ref = quote.quote_digest();

        self.sessions.insert(
            session_id,
            EnclaveSessionState {
                signing_key,
                public_key,
                pricing_policy,
                expiry,
                revoked: false,
                attestation_ref,
                next_sequence: 1,
                last_receipt_hash: genesis_receipt_hash(&session_id),
            },
        );

        Ok(quote)
    }

    /// Returns the ephemeral session-bound public key for `session_id`.
    pub fn session_public_key(&self, session_id: &SessionId) -> Result<PublicKeyBytes, TeeMeterError> {
        let state = self
            .sessions
            .get(session_id)
            .ok_or_else(|| TeeMeterError::SessionNotInitialized(session_id.to_string()))?;
        Ok(state.public_key)
    }

    /// Immediately revokes a session inside the meter so no further receipts can be signed.
    pub fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), TeeMeterError> {
        let state = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| TeeMeterError::SessionNotInitialized(session_id.to_string()))?;
        state.revoked = true;
        Ok(())
    }

    /// Meters billable usage inside the TEE and signs a hash-chained `UsageReceipt`.
    #[allow(clippy::too_many_arguments)]
    pub fn meter_and_sign(
        &mut self,
        session_id: SessionId,
        request_id: RequestId,
        provider_id: &str,
        gateway_id: &str,
        request_hash: Digest256,
        response_hash: Digest256,
        measured_quantity: u64,
        execution_status: ExecutionStatus,
        timestamp: u64,
    ) -> Result<UsageReceipt, TeeMeterError> {
        let measurement = self.backend.code_measurement();
        let state = self
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| TeeMeterError::SessionNotInitialized(session_id.to_string()))?;

        if state.revoked {
            return Err(TeeMeterError::SessionRevoked(session_id.to_string()));
        }
        if timestamp > state.expiry {
            return Err(TeeMeterError::SessionExpired {
                session_id: session_id.to_string(),
                expiry: state.expiry,
                now: timestamp,
            });
        }

        let total_cost = BillingCalculator::calculate_metered_cost(
            &state.pricing_policy,
            measured_quantity,
            execution_status,
        )?;

        let body = ReceiptBody {
            protocol: PROTOCOL_NAME.to_string(),
            version: PROTOCOL_VERSION.to_string(),
            session_id,
            request_id,
            sequence: state.next_sequence,
            provider_id: provider_id.to_string(),
            gateway_id: gateway_id.to_string(),
            request_hash,
            response_hash,
            meter: MeterMetadata {
                measurement,
                attestation_ref: state.attestation_ref,
                meter_public_key: state.public_key,
            },
            usage: UsageMetrics {
                unit: state.pricing_policy.unit_name.clone(),
                quantity: measured_quantity,
                unit_price: state.pricing_policy.unit_price,
                unit_scale: state.pricing_policy.unit_scale,
                total_cost,
            },
            execution_status,
            timestamp,
            previous_receipt_hash: state.last_receipt_hash,
            stream_chunk: None,
        };

        let receipt = build_meter_signed_receipt(body, &state.signing_key)?;
        state.next_sequence += 1;
        state.last_receipt_hash = receipt.receipt_hash;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quote::IntelTdxQuoteBackend;
    use vuap_protocol::RoundingMode;

    fn sample_policy() -> PricingPolicy {
        PricingPolicy {
            provider_id: "provider-01".into(),
            unit_name: "tokens".into(),
            currency_code: "USD".into(),
            currency_decimals: 6,
            unit_price: 1_000,
            unit_scale: 1,
            minimum_charge: 0,
            error_charge: 0,
            bill_partial_execution: true,
            bill_undelivered: false,
            rounding_mode: RoundingMode::Floor,
        }
    }

    #[test]
    fn enclave_meter_generates_unique_session_keys_and_enforces_expiry_and_revocation() {
        let backend = IntelTdxQuoteBackend::new(
            Digest256([0xAA; 32]),
            Digest256([0xBB; 32]),
            KeyPair::from_seed([0x01; 32]),
        );
        let mut meter = TeeMeter::new(backend, Digest256([0xCC; 32]));

        let s1 = SessionId(Digest256([0x11; 32]));
        let s2 = SessionId(Digest256([0x22; 32]));
        let challenge = Digest256([0x33; 32]);

        let q1 = meter
            .initialize_session(s1, sample_policy(), 2_000, challenge, 1_000)
            .unwrap();
        let q2 = meter
            .initialize_session(s2, sample_policy(), 2_000, challenge, 1_000)
            .unwrap();

        assert_ne!(q1.report_data.meter_public_key, q2.report_data.meter_public_key);

        let req1 = RequestId::derive(&s1, "r1");
        let receipt = meter
            .meter_and_sign(
                s1,
                req1,
                "provider-01",
                "gateway-01",
                Digest256([0x44; 32]),
                Digest256([0x55; 32]),
                100,
                ExecutionStatus::Completed,
                1_500,
            )
            .unwrap();
        assert!(receipt.verify_meter_signature().is_ok());

        // Expired timestamp rejected (P2-T05)
        let req_exp = RequestId::derive(&s1, "r-exp");
        let exp_err = meter
            .meter_and_sign(
                s1,
                req_exp,
                "provider-01",
                "gateway-01",
                Digest256([0x44; 32]),
                Digest256([0x55; 32]),
                100,
                ExecutionStatus::Completed,
                2_001,
            )
            .unwrap_err();
        assert!(matches!(exp_err, TeeMeterError::SessionExpired { .. }));

        // Revoked session rejected
        meter.revoke_session(&s1).unwrap();
        let req_rev = RequestId::derive(&s1, "r-rev");
        let rev_err = meter
            .meter_and_sign(
                s1,
                req_rev,
                "provider-01",
                "gateway-01",
                Digest256([0x44; 32]),
                Digest256([0x55; 32]),
                100,
                ExecutionStatus::Completed,
                1_600,
            )
            .unwrap_err();
        assert!(matches!(rev_err, TeeMeterError::SessionRevoked(_)));
    }
}