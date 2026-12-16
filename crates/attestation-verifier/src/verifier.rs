use serde::{Deserialize, Serialize};
use vuap_protocol::{verify_domain, Digest256, PublicKeyBytes, SessionId};
use vuap_tee_meter::{
    RemoteAttestationQuote, TeePlatform, SIG_MOCK_QUOTE, SIG_TDX_QUOTE,
};

use crate::error::AttestationError;
use crate::registry::MeasurementRegistry;

/// Policy governing remote attestation verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationPolicy {
    /// Must be `false` in production; `true` is permitted only in local test harnesses.
    pub allow_mock_attestations: bool,
    /// Maximum allowed age (in seconds) of an attestation quote relative to `now`.
    pub max_quote_age_secs: u64,
    /// Allowed clock skew (in seconds) for `quote.issued_at > now`.
    pub max_clock_skew_secs: u64,
}

impl AttestationPolicy {
    /// Strict production policy: hardware TDX only, mock quotes rejected.
    pub fn production(max_quote_age_secs: u64) -> Self {
        Self {
            allow_mock_attestations: false,
            max_quote_age_secs,
            max_clock_skew_secs: 30,
        }
    }

    /// Development/test policy allowing `TeePlatform::DevelopmentMock` quotes.
    pub fn development_testing(max_quote_age_secs: u64) -> Self {
        Self {
            allow_mock_attestations: true,
            max_quote_age_secs,
            max_clock_skew_secs: 30,
        }
    }
}

/// Output produced upon successful verification of a `RemoteAttestationQuote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAttestation {
    pub platform: TeePlatform,
    pub session_id: SessionId,
    pub measurement: Digest256,
    pub runtime_measurement: Digest256,
    pub meter_public_key: PublicKeyBytes,
    pub session_challenge: Digest256,
    pub quote_digest: Digest256,
    pub verified_at: u64,
}

/// Cryptographic verifier for remote TEE attestation quotes (Section 9 & Phase 2).
#[derive(Debug, Clone)]
pub struct AttestationVerifier {
    registry: MeasurementRegistry,
    policy: AttestationPolicy,
}

impl AttestationVerifier {
    pub fn new(registry: MeasurementRegistry, policy: AttestationPolicy) -> Self {
        Self { registry, policy }
    }

    pub fn registry_mut(&mut self) -> &mut MeasurementRegistry {
        &mut self.registry
    }

    /// Verifies platform authenticity, quote integrity, measurement allowlist/revocation,
    /// freshness, and session/key bindings.
    pub fn verify_quote(
        &self,
        quote: &RemoteAttestationQuote,
        expected_session_id: &SessionId,
        expected_meter_pubkey: &PublicKeyBytes,
        expected_challenge: &Digest256,
        now: u64,
    ) -> Result<VerifiedAttestation, AttestationError> {
        // 1. Enforce production vs. mock platform policy
        let sig_domain = match quote.platform {
            TeePlatform::IntelTdx => SIG_TDX_QUOTE,
            TeePlatform::DevelopmentMock => {
                if !self.policy.allow_mock_attestations {
                    return Err(AttestationError::MockAttestationNotAllowed);
                }
                SIG_MOCK_QUOTE
            }
        };

        // 2. Verify platform signer trust anchor & cryptographic quote signature (`P2-T03`)
        if !self.registry.is_trusted_signer(&quote.platform_signer_pubkey) {
            return Err(AttestationError::UntrustedPlatformSigner(
                quote.platform_signer_pubkey.to_hex(),
            ));
        }

        verify_domain(
            &quote.platform_signer_pubkey,
            sig_domain,
            &quote.canonical_quote_body(),
            &quote.platform_signature,
            "platform_quote_signature",
        )?;

        // 3. Verify hardware REPORTDATA commitment integrity
        let recomputed_digest = quote.report_data.commitment_digest();
        if recomputed_digest != quote.report_data_digest {
            return Err(AttestationError::ReportDataDigestMismatch);
        }

        // 4. Verify measurement allowlist and revocation status (`P2-T02`, `P2-T06`)
        if self.registry.is_revoked(&quote.measurement) {
            return Err(AttestationError::MeasurementRevoked(
                quote.measurement.to_hex(),
            ));
        }
        if !self.registry.is_approved(&quote.measurement) {
            return Err(AttestationError::UnapprovedMeasurement(
                quote.measurement.to_hex(),
            ));
        }
        if !self
            .registry
            .is_runtime_approved(&quote.runtime_measurement)
        {
            return Err(AttestationError::UnapprovedRuntimeMeasurement(
                quote.runtime_measurement.to_hex(),
            ));
        }

        // 5. Verify quote freshness
        if quote.issued_at > now.saturating_add(self.policy.max_clock_skew_secs) {
            return Err(AttestationError::QuoteFromFuture {
                issued_at: quote.issued_at,
                now,
            });
        }
        if now.saturating_sub(quote.issued_at) > self.policy.max_quote_age_secs {
            return Err(AttestationError::QuoteExpired {
                issued_at: quote.issued_at,
                max_age: self.policy.max_quote_age_secs,
                now,
            });
        }

        // 6. Verify session, ephemeral meter public key, and freshness challenge bindings (`P2-T04`)
        if quote.report_data.session_id != *expected_session_id {
            return Err(AttestationError::SessionIdMismatch {
                expected: expected_session_id.to_string(),
                actual: quote.report_data.session_id.to_string(),
            });
        }
        if quote.report_data.meter_public_key != *expected_meter_pubkey {
            return Err(AttestationError::MeterPublicKeyMismatch {
                expected: expected_meter_pubkey.to_hex(),
                actual: quote.report_data.meter_public_key.to_hex(),
            });
        }
        if quote.report_data.session_challenge != *expected_challenge {
            return Err(AttestationError::ChallengeMismatch {
                expected: expected_challenge.to_hex(),
                actual: quote.report_data.session_challenge.to_hex(),
            });
        }

        Ok(VerifiedAttestation {
            platform: quote.platform,
            session_id: quote.report_data.session_id,
            measurement: quote.measurement,
            runtime_measurement: quote.runtime_measurement,
            meter_public_key: quote.report_data.meter_public_key,
            session_challenge: quote.report_data.session_challenge,
            quote_digest: quote.quote_digest(),
            verified_at: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vuap_protocol::{KeyPair, PricingPolicy, RoundingMode};
    use vuap_tee_meter::{DevelopmentMockTeeBackend, IntelTdxQuoteBackend, TeeMeter, TeePlatformBackend};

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
    fn verifies_valid_tdx_quote_and_rejects_mock_in_production_mode() {
        let mr_td = Digest256([0xAA; 32]);
        let rtmr = Digest256([0xBB; 32]);
        let qe_key = KeyPair::from_seed([0x01; 32]);
        let qe_pub = qe_key.public_key();

        let backend = IntelTdxQuoteBackend::new(mr_td, rtmr, qe_key);
        let mut meter = TeeMeter::new(backend, Digest256([0xCC; 32]));

        let session_id = SessionId(Digest256([0x11; 32]));
        let challenge = Digest256([0x22; 32]);
        let quote = meter
            .initialize_session(session_id, sample_policy(), 5_000, challenge, 1_000)
            .unwrap();
        let meter_pub = meter.session_public_key(&session_id).unwrap();

        let mut registry = MeasurementRegistry::new();
        registry.approve_measurement(mr_td);
        registry.approve_runtime_measurement(rtmr);
        registry.trust_platform_signer(qe_pub);

        let verifier = AttestationVerifier::new(registry.clone(), AttestationPolicy::production(300));
        let verified = verifier
            .verify_quote(&quote, &session_id, &meter_pub, &challenge, 1_050)
            .unwrap();
        assert_eq!(verified.meter_public_key, meter_pub);

        // Mock quote must be rejected under production policy
        let mock_key = KeyPair::from_seed([0x09; 32]);
        let mock_pub = mock_key.public_key();
        let mock_backend = DevelopmentMockTeeBackend::new("dev", mock_key);
        let mock_mr = mock_backend.runtime_measurement();
        let mut mock_meter = TeeMeter::new(mock_backend, Digest256([0xCC; 32]));
        let mock_quote = mock_meter
            .initialize_session(session_id, sample_policy(), 5_000, challenge, 1_000)
            .unwrap();
        let mock_meter_pub = mock_meter.session_public_key(&session_id).unwrap();

        let mut prod_reg = registry;
        prod_reg.approve_measurement(mock_mr);
        prod_reg.trust_platform_signer(mock_pub);
        let prod_verifier = AttestationVerifier::new(prod_reg, AttestationPolicy::production(300));

        let err = prod_verifier
            .verify_quote(&mock_quote, &session_id, &mock_meter_pub, &challenge, 1_050)
            .unwrap_err();
        assert_eq!(err, AttestationError::MockAttestationNotAllowed);
    }
}