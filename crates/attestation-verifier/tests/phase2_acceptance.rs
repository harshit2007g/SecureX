use vuap_attestation_verifier::{
    AttestationError, AttestationPolicy, AttestationVerifier, MeasurementRegistry,
};
use vuap_evidence_store::{
    AgentEvidenceRecord, AgentEvidenceStore, GatewayEvidenceRecord, GatewayEvidenceStore,
    IndependentEvidenceStore, ProviderEvidenceRecord, ProviderEvidenceStore,
};
use vuap_protocol::{
    Digest256, ExecutionStatus, KeyPair, PricingPolicy, ProviderBillingClaim, RequestId,
    RoundingMode, SessionId, SessionParameters, SessionStatus, SignatureBytes,
    MICRO_UNITS_PER_UNIT, SIG_PROVIDER_CLAIM,
};
use vuap_receipt_engine::{
    acknowledge_as_agent, sign_as_gateway, sign_as_provider, validate_receipt_chain, ReceiptEngine,
};
use vuap_session_manager::{SessionError, SessionManager};
use vuap_tee_meter::{
    DevelopmentMockTeeBackend, IntelTdxQuoteBackend, TeeMeter, TeeMeterError, TeePlatformBackend,
};
use vuap_verifier::{ChainVerificationStatus, EvidenceReconciliationStatus, IndependentVerifier};

fn standard_policy() -> PricingPolicy {
    PricingPolicy {
        provider_id: "provider-tdx-01".to_string(),
        unit_name: "tokens".to_string(),
        currency_code: "USD".to_string(),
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

struct TestHarness {
    agent_key: KeyPair,
    gateway_key: KeyPair,
    provider_key: KeyPair,
    mr_td: Digest256,
    rtmr: Digest256,
    runtime_cfg: Digest256,
    meter: TeeMeter<IntelTdxQuoteBackend>,
    verifier: AttestationVerifier,
}

impl TestHarness {
    fn new() -> Self {
        let agent_key = KeyPair::from_seed([0x11; 32]);
        let gateway_key = KeyPair::from_seed([0x22; 32]);
        let provider_key = KeyPair::from_seed([0x33; 32]);
        let qe_key = KeyPair::from_seed([0x44; 32]);
        let qe_pub = qe_key.public_key();

        let mr_td = Digest256::sha256_tagged(b"VUAP:MRTD", b"enclave-v1.0.0");
        let rtmr = Digest256::sha256_tagged(b"VUAP:RTMR", b"tdx-guest-v1.0.0");
        let runtime_cfg = Digest256::sha256_tagged(b"VUAP:CFG", b"prod-config");

        let backend = IntelTdxQuoteBackend::new(mr_td, rtmr, qe_key);
        let meter = TeeMeter::new(backend, runtime_cfg);

        let mut registry = MeasurementRegistry::new();
        registry.approve_measurement(mr_td);
        registry.approve_runtime_measurement(rtmr);
        registry.trust_platform_signer(qe_pub);

        let verifier = AttestationVerifier::new(registry, AttestationPolicy::production(300));

        Self {
            agent_key,
            gateway_key,
            provider_key,
            mr_td,
            rtmr,
            runtime_cfg,
            meter,
            verifier,
        }
    }
}

/// P2-T01: Valid Intel TDX attestation quote verifies cleanly and activates session.
#[test]
fn p2_t01_valid_attestation_quote_verifies_and_activates_session() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 1, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-1");

    let quote = h
        .meter
        .initialize_session(session_id, policy.clone(), expiry, challenge, now)
        .expect("enclave initializes session");
    let meter_pub = h.meter.session_public_key(&session_id).unwrap();

    let verified = h
        .verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 5)
        .expect("valid quote verifies");

    let params = SessionParameters {
        session_id,
        agent: h.agent_key.public_key(),
        gateway: h.gateway_key.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PP", b"provider-tdx-01"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: h.mr_td,
        meter_public_key: meter_pub,
        settlement_interval: 300,
        dispute_window: 3_600,
        nonce: 1,
    };
    let auth = h.agent_key.authorize_session(params);

    let mut session_mgr = SessionManager::new();
    session_mgr.create_session(auth, policy, now).unwrap();
    session_mgr
        .activate_session_with_attestation(&session_id, verified, now + 5)
        .expect("session activates with verified attestation");

    assert_eq!(
        session_mgr.get_session(&session_id).unwrap().status,
        SessionStatus::Active
    );
}

/// P2-T02: Quote bearing an unapproved enclave measurement is rejected.
#[test]
fn p2_t02_invalid_enclave_measurement_rejected() {
    let h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 2, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-2");

    let rogue_mr_td = Digest256::sha256_tagged(b"VUAP:MRTD", b"rogue-enclave-v0.9");
    let qe_key = KeyPair::from_seed([0x44; 32]);
    let rogue_backend = IntelTdxQuoteBackend::new(rogue_mr_td, h.rtmr, qe_key);
    let mut rogue_meter = TeeMeter::new(rogue_backend, h.runtime_cfg);

    let quote = rogue_meter
        .initialize_session(session_id, policy, expiry, challenge, now)
        .unwrap();
    let meter_pub = rogue_meter.session_public_key(&session_id).unwrap();

    let err = h
        .verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 1)
        .unwrap_err();
    assert!(matches!(err, AttestationError::UnapprovedMeasurement(_)));
}

/// P2-T03: Any byte modification to the attestation quote invalidates verification.
#[test]
fn p2_t03_modified_attestation_quote_rejected() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 3, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-3");

    let mut tampered_quote = h
        .meter
        .initialize_session(session_id, policy, expiry, challenge, now)
        .unwrap();
    let meter_pub = h.meter.session_public_key(&session_id).unwrap();

    tampered_quote.issued_at += 1;

    let err = h
        .verifier
        .verify_quote(
            &tampered_quote,
            &session_id,
            &meter_pub,
            &challenge,
            now + 5,
        )
        .unwrap_err();
    assert!(matches!(err, AttestationError::Protocol(_)));
}

/// P2-T04: Substituting an attacker-controlled meter public key fails verification and activation.
#[test]
fn p2_t04_session_key_substitution_rejected() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 4, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-4");

    let quote = h
        .meter
        .initialize_session(session_id, policy.clone(), expiry, challenge, now)
        .unwrap();
    let real_meter_pub = h.meter.session_public_key(&session_id).unwrap();
    let attacker_pub = KeyPair::from_seed([0x99; 32]).public_key();

    // Direct verifier check against substituted expected key fails
    let err = h
        .verifier
        .verify_quote(&quote, &session_id, &attacker_pub, &challenge, now + 1)
        .unwrap_err();
    assert!(matches!(
        err,
        AttestationError::MeterPublicKeyMismatch { .. }
    ));

    // SessionManager also blocks activation if session parameters carry a substituted key
    let verified_real = h
        .verifier
        .verify_quote(&quote, &session_id, &real_meter_pub, &challenge, now + 1)
        .unwrap();

    let params_with_attacker_key = SessionParameters {
        session_id,
        agent: h.agent_key.public_key(),
        gateway: h.gateway_key.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PP", b"provider-tdx-01"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: h.mr_td,
        meter_public_key: attacker_pub,
        settlement_interval: 300,
        dispute_window: 3_600,
        nonce: 4,
    };
    let auth = h.agent_key.authorize_session(params_with_attacker_key);
    let mut session_mgr = SessionManager::new();
    session_mgr.create_session(auth, policy, now).unwrap();

    let act_err = session_mgr
        .activate_session_with_attestation(&session_id, verified_real, now + 1)
        .unwrap_err();
    assert!(matches!(
        act_err,
        SessionError::Attestation(AttestationError::MeterPublicKeyMismatch { .. })
    ));
}

/// P2-T05: Expired sessions are rejected both at quote freshness check and inside the TEE Meter.
#[test]
fn p2_t05_expired_session_rejected_by_tee_meter_and_verifier() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 60;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 5, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-5");

    let quote = h
        .meter
        .initialize_session(session_id, policy, expiry, challenge, now)
        .unwrap();
    let meter_pub = h.meter.session_public_key(&session_id).unwrap();

    // Stale quote beyond max_quote_age_secs (300s) is rejected
    let stale_err = h
        .verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 301)
        .unwrap_err();
    assert!(matches!(stale_err, AttestationError::QuoteExpired { .. }));

    // Enclave meter refuses to meter or sign after session expiry
    let req_id = RequestId::derive(&session_id, "late-req");
    let meter_err = h
        .meter
        .meter_and_sign(
            session_id,
            req_id,
            "provider-tdx-01",
            "gateway-01",
            Digest256([0x01; 32]),
            Digest256([0x02; 32]),
            50,
            ExecutionStatus::Completed,
            expiry + 1,
        )
        .unwrap_err();
    assert!(matches!(meter_err, TeeMeterError::SessionExpired { .. }));
}

/// P2-T06: Revoking a previously approved measurement immediately invalidates attestation.
#[test]
fn p2_t06_revoked_measurement_rejected() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 6, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-6");

    let quote = h
        .meter
        .initialize_session(session_id, policy, expiry, challenge, now)
        .unwrap();
    let meter_pub = h.meter.session_public_key(&session_id).unwrap();

    // Revoke the measurement due to a discovered enclave vulnerability
    h.verifier.registry_mut().revoke_measurement(h.mr_td);

    let err = h
        .verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 5)
        .unwrap_err();
    assert!(matches!(err, AttestationError::MeasurementRevoked(_)));
}

/// P2-T07: End-to-end attested TEE metering produces receipts verified by ReceiptEngine & IndependentVerifier.
#[test]
fn p2_t07_attested_tee_receipts_verify_end_to_end_across_stores() {
    let mut h = TestHarness::new();
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&h.agent_key.public_key(), &h.gateway_key.public_key(), 7, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"nonce-7");

    let quote = h
        .meter
        .initialize_session(session_id, policy.clone(), expiry, challenge, now)
        .unwrap();
    let meter_pub = h.meter.session_public_key(&session_id).unwrap();
    let verified = h
        .verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 1)
        .unwrap();

    let params = SessionParameters {
        session_id,
        agent: h.agent_key.public_key(),
        gateway: h.gateway_key.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PP", b"provider-tdx-01"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: h.mr_td,
        meter_public_key: meter_pub,
        settlement_interval: 300,
        dispute_window: 3_600,
        nonce: 7,
    };
    let auth = h.agent_key.authorize_session(params.clone());

    let mut session_mgr = SessionManager::new();
    session_mgr
        .create_session(auth.clone(), policy.clone(), now)
        .unwrap();
    session_mgr
        .activate_session_with_attestation(&session_id, verified, now + 1)
        .unwrap();

    let mut engine = ReceiptEngine::new();
    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();

    agent_store.register_session(auth, policy.clone());
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let mut receipts = Vec::new();
    for seq in 1..=3u64 {
        let req_id = RequestId::derive(&session_id, &format!("tdx-req-{seq}"));
        let ts = now + 10 + seq;
        session_mgr
            .reserve_budget(&session_id, req_id, 500_000, ts)
            .unwrap();

        let req_hash = Digest256::sha256_tagged(b"REQ", format!("q-{seq}").as_bytes());
        let res_hash = Digest256::sha256_tagged(b"RES", format!("a-{seq}").as_bytes());

        let mut receipt = h
            .meter
            .meter_and_sign(
                session_id,
                req_id,
                "provider-tdx-01",
                "gateway-01",
                req_hash,
                res_hash,
                200,
                ExecutionStatus::Completed,
                ts,
            )
            .unwrap();

        sign_as_provider(&mut receipt, &h.provider_key).unwrap();
        engine.accept_receipt(&params, &policy, &receipt).unwrap();

        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-tdx-01".to_string(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: 200,
            claimed_total_cost: 200_000,
            provider_signature: SignatureBytes([0u8; 64]),
        };
        claim.provider_signature = h
            .provider_key
            .sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

        provider_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-tdx-01".to_string(),
                    request_hash: req_hash,
                    response_hash: res_hash,
                    execution_status: ExecutionStatus::Completed,
                    receipt: receipt.clone(),
                    billing_claim: claim,
                    recorded_at: ts,
                },
            )
            .unwrap();

        sign_as_gateway(
            &mut receipt,
            &h.gateway_key,
            vuap_protocol::DeliveryStatus::Delivered,
        )
        .unwrap();
        let ack = acknowledge_as_agent(&mut receipt, &h.agent_key, ts + 1).unwrap();
        session_mgr
            .reconcile_reservation(&session_id, &req_id, receipt.body.usage.total_cost)
            .unwrap();

        gateway_store
            .record_evidence(
                &session_id,
                GatewayEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-tdx-01".to_string(),
                    request_hash: req_hash,
                    response_hash: Some(res_hash),
                    reserved_amount: 500_000,
                    delivery_status: receipt.delivery_status,
                    receipt: Some(receipt.clone()),
                    recorded_at: ts,
                },
            )
            .unwrap();

        agent_store
            .record_evidence(
                &session_id,
                AgentEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    request_hash: req_hash,
                    response_hash: Some(res_hash),
                    receipt: Some(receipt.clone()),
                    acknowledgement: Some(ack),
                    recorded_at: ts + 1,
                },
            )
            .unwrap();

        receipts.push(receipt);
    }

    validate_receipt_chain(&params, &policy, &receipts, Some(&h.provider_key.public_key())).unwrap();

    let report = IndependentVerifier::new()
        .reconcile_session(
            &agent_store.export_snapshot(&session_id).unwrap(),
            Some(&gateway_store.export_snapshot(&session_id).unwrap()),
            Some(&provider_store.export_snapshot(&session_id).unwrap()),
            &h.provider_key.public_key(),
        )
        .unwrap();

    assert_eq!(
        report.chain_status,
        ChainVerificationStatus::Verified { total_receipts: 3 }
    );
    assert_eq!(
        report.reconciliation_status,
        EvidenceReconciliationStatus::Consistent
    );
    assert_eq!(report.verified_billable_usage, 600_000);
}

/// P2-T08: Private signing key remains sealed inside TEE Meter; mock quotes are rejected in production.
#[test]
fn p2_t08_private_key_isolated_and_mock_backend_blocked_in_production() {
    let mock_key = KeyPair::from_seed([0x77; 32]);
    let mock_pub = mock_key.public_key();
    let mock_backend = DevelopmentMockTeeBackend::new("local-dev", mock_key);
    let mock_mr = mock_backend.code_measurement();
    let mut mock_meter = TeeMeter::new(mock_backend, Digest256([0x11; 32]));

    let now = 1_800_000_000u64;
    let session_id = SessionId(Digest256([0x88; 32]));
    let challenge = Digest256([0x99; 32]);

    let quote = mock_meter
        .initialize_session(session_id, standard_policy(), now + 3_600, challenge, now)
        .unwrap();
    let ephemeral_pub = mock_meter.session_public_key(&session_id).unwrap();

    // Public API exposes only the 32-byte public key and quote digest, never the private signing seed
    assert_ne!(ephemeral_pub.0, [0u8; 32]);
    assert_ne!(ephemeral_pub.0, quote.quote_digest().0);

    // Even if an operator mistakenly approves the mock measurement & signer, production policy rejects it
    let mut registry = MeasurementRegistry::new();
    registry.approve_measurement(mock_mr);
    registry.trust_platform_signer(mock_pub);

    let prod_verifier = AttestationVerifier::new(registry, AttestationPolicy::production(300));
    let err = prod_verifier
        .verify_quote(&quote, &session_id, &ephemeral_pub, &challenge, now + 1)
        .unwrap_err();
    assert_eq!(err, AttestationError::MockAttestationNotAllowed);
}