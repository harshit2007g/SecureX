use vuap_attestation_verifier::{AttestationPolicy, AttestationVerifier, MeasurementRegistry};
use vuap_evidence_store::{
    AgentEvidenceRecord, AgentEvidenceStore, GatewayEvidenceRecord, GatewayEvidenceStore,
    IndependentEvidenceStore, ProviderEvidenceRecord, ProviderEvidenceStore,
};
use vuap_protocol::{
    DeliveryStatus, Digest256, ExecutionStatus, KeyPair, PricingPolicy, ProviderBillingClaim,
    RequestId, RoundingMode, SessionId, SessionParameters, SignatureBytes, MICRO_UNITS_PER_UNIT,
    SIG_PROVIDER_CLAIM,
};
use vuap_receipt_engine::{
    acknowledge_as_agent, sign_as_gateway, sign_as_provider, validate_receipt_chain, ReceiptEngine,
};
use vuap_session_manager::SessionManager;
use vuap_settlement_client::{
    build_settlement_payload, EthAddress, OnChainSessionConfig, ReceiptMerkleTree,
    SettlementClientError,
};
use vuap_tee_meter::{IntelTdxQuoteBackend, TeeMeter};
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

/// P3-T01: Full off-chain to on-chain payload pipeline:
/// Attested TEE metering -> 3-store reconciliation -> Merkle commitment -> SettlementPayload.
#[test]
fn p3_t01_end_to_end_reconciled_receipts_produce_verifiable_settlement_payload() {
    let agent_key = KeyPair::from_seed([0x11; 32]);
    let gateway_key = KeyPair::from_seed([0x22; 32]);
    let provider_key = KeyPair::from_seed([0x33; 32]);
    let qe_key = KeyPair::from_seed([0x44; 32]);
    let qe_pub = qe_key.public_key();

    let mr_td = Digest256::sha256_tagged(b"VUAP:MRTD", b"enclave-v1.0.0");
    let rtmr = Digest256::sha256_tagged(b"VUAP:RTMR", b"tdx-guest-v1.0.0");
    let runtime_cfg = Digest256::sha256_tagged(b"VUAP:CFG", b"prod-config");

    let mut meter = TeeMeter::new(IntelTdxQuoteBackend::new(mr_td, rtmr, qe_key), runtime_cfg);

    let mut registry = MeasurementRegistry::new();
    registry.approve_measurement(mr_td);
    registry.approve_runtime_measurement(rtmr);
    registry.trust_platform_signer(qe_pub);
    let att_verifier = AttestationVerifier::new(registry, AttestationPolicy::production(300));

    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let max_budget = 10 * MICRO_UNITS_PER_UNIT;
    let session_id =
        SessionId::derive(&agent_key.public_key(), &gateway_key.public_key(), 101, expiry);
    let challenge = Digest256::sha256_tagged(b"CHALLENGE", b"phase3-nonce");

    let quote = meter
        .initialize_session(session_id, policy.clone(), expiry, challenge, now)
        .unwrap();
    let meter_pub = meter.session_public_key(&session_id).unwrap();
    let verified_att = att_verifier
        .verify_quote(&quote, &session_id, &meter_pub, &challenge, now + 1)
        .unwrap();

    let params = SessionParameters {
        session_id,
        agent: agent_key.public_key(),
        gateway: gateway_key.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PP", b"provider-tdx-01"),
        max_budget,
        expiry,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: mr_td,
        meter_public_key: meter_pub,
        settlement_interval: 300,
        dispute_window: 300,
        nonce: 101,
    };
    let auth = agent_key.authorize_session(params.clone());

    let mut session_mgr = SessionManager::new();
    session_mgr
        .create_session(auth.clone(), policy.clone(), now)
        .unwrap();
    session_mgr
        .activate_session_with_attestation(&session_id, verified_att, now + 1)
        .unwrap();

    let mut engine = ReceiptEngine::new();
    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();

    agent_store.register_session(auth, policy.clone());
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let mut receipts = Vec::new();
    for seq in 1..=4u64 {
        let req_id = RequestId::derive(&session_id, &format!("p3-req-{seq}"));
        let ts = now + 10 + seq;
        session_mgr
            .reserve_budget(&session_id, req_id, 500_000, ts)
            .unwrap();

        let req_hash = Digest256::sha256_tagged(b"REQ", format!("prompt-{seq}").as_bytes());
        let res_hash = Digest256::sha256_tagged(b"RES", format!("output-{seq}").as_bytes());

        let mut receipt = meter
            .meter_and_sign(
                session_id,
                req_id,
                "provider-tdx-01",
                "gateway-01",
                req_hash,
                res_hash,
                250,
                ExecutionStatus::Completed,
                ts,
            )
            .unwrap();

        sign_as_provider(&mut receipt, &provider_key).unwrap();
        engine.accept_receipt(&params, &policy, &receipt).unwrap();

        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-tdx-01".to_string(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: 250,
            claimed_total_cost: 250_000,
            provider_signature: SignatureBytes([0u8; 64]),
        };
        claim.provider_signature =
            provider_key.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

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

        sign_as_gateway(&mut receipt, &gateway_key, DeliveryStatus::Delivered).unwrap();
        let ack = acknowledge_as_agent(&mut receipt, &agent_key, ts + 1).unwrap();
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

    validate_receipt_chain(&params, &policy, &receipts, Some(&provider_key.public_key())).unwrap();

    let report = IndependentVerifier::new()
        .reconcile_session(
            &agent_store.export_snapshot(&session_id).unwrap(),
            Some(&gateway_store.export_snapshot(&session_id).unwrap()),
            Some(&provider_store.export_snapshot(&session_id).unwrap()),
            &provider_key.public_key(),
        )
        .unwrap();

    assert_eq!(
        report.chain_status,
        ChainVerificationStatus::Verified { total_receipts: 4 }
    );
    assert_eq!(
        report.reconciliation_status,
        EvidenceReconciliationStatus::Consistent
    );
    assert_eq!(report.verified_billable_usage, 1_000_000);

    // Build settlement checkpoint payload matching VuapSettlement.submitSettlement(...)
    let payload = build_settlement_payload(
        session_id,
        max_budget,
        &receipts,
        report.verified_billable_usage,
    )
    .unwrap();

    assert_eq!(payload.final_sequence, 4);
    assert_eq!(payload.cumulative_billable, 1_000_000);
    assert_eq!(payload.final_receipt_hash, receipts.last().unwrap().receipt_hash);

    // Verify Merkle inclusion proof for every receipt in the settlement checkpoint
    let hashes: Vec<Digest256> = receipts.iter().map(|r| r.receipt_hash).collect();
    let tree = ReceiptMerkleTree::from_receipt_hashes(&hashes).unwrap();
    assert_eq!(tree.root(), payload.merkle_root);
    for (idx, h) in hashes.iter().enumerate() {
        let proof = tree.prove(idx).unwrap();
        assert!(ReceiptMerkleTree::verify_proof(h, &proof, &payload.merkle_root));
    }

    // Verify on-chain config commitment is deterministic and bound to session parameters
    let on_chain_cfg = OnChainSessionConfig {
        session_id,
        agent: EthAddress([0xA1; 20]),
        gateway: EthAddress([0x6A; 20]),
        provider: EthAddress([0x98; 20]),
        max_budget,
        expiry,
        dispute_window: 300,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: mr_td,
        meter_public_key: Digest256(meter_pub.0),
    };
    let c1 = on_chain_cfg.compute_session_commitment();
    assert_eq!(c1, on_chain_cfg.compute_session_commitment());
}

/// P3-T02: Settlement payload builder rejects over-budget and non-monotonic receipt sequences.
#[test]
fn p3_t02_payload_builder_rejects_over_budget_and_non_monotonic_sequences() {
    let agent_key = KeyPair::from_seed([0x12; 32]);
    let gateway_key = KeyPair::from_seed([0x23; 32]);
    let qe_key = KeyPair::from_seed([0x34; 32]);
    let mr_td = Digest256([0xAA; 32]);
    let rtmr = Digest256([0xBB; 32]);

    let mut meter = TeeMeter::new(
        IntelTdxQuoteBackend::new(mr_td, rtmr, qe_key),
        Digest256([0xCC; 32]),
    );
    let policy = standard_policy();
    let now = 1_800_000_000u64;
    let expiry = now + 3_600;
    let session_id =
        SessionId::derive(&agent_key.public_key(), &gateway_key.public_key(), 102, expiry);

    meter
        .initialize_session(session_id, policy, expiry, Digest256([0x01; 32]), now)
        .unwrap();

    let r1 = meter
        .meter_and_sign(
            session_id,
            RequestId::derive(&session_id, "r1"),
            "provider-tdx-01",
            "gateway-01",
            Digest256([0x10; 32]),
            Digest256([0x20; 32]),
            100,
            ExecutionStatus::Completed,
            now + 1,
        )
        .unwrap();
    let r2 = meter
        .meter_and_sign(
            session_id,
            RequestId::derive(&session_id, "r2"),
            "provider-tdx-01",
            "gateway-01",
            Digest256([0x11; 32]),
            Digest256([0x21; 32]),
            100,
            ExecutionStatus::Completed,
            now + 2,
        )
        .unwrap();

    // Over-budget claim rejected
    let over_err = build_settlement_payload(session_id, 500_000, &[r1.clone(), r2.clone()], 500_001)
        .unwrap_err();
    assert!(matches!(
        over_err,
        SettlementClientError::SettlementExceedsBudget { .. }
    ));

    // Reversed/non-monotonic sequence rejected
    let seq_err = build_settlement_payload(session_id, 500_000, &[r2, r1], 200_000).unwrap_err();
    assert!(matches!(
        seq_err,
        SettlementClientError::NonMonotonicSequence { index: 1 }
    ));
}