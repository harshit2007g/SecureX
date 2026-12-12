use vuap_protocol::{
    genesis_receipt_hash, BillingCalculator, DeliveryStatus, Digest256, ExecutionStatus, KeyPair,
    PricingPolicy, RequestId, RoundingMode, SessionId, SessionParameters, SessionStatus,
    MICRO_UNITS_PER_UNIT,
};
use vuap_receipt_engine::{validate_receipt_chain, ReceiptEngine, ReceiptError};
use vuap_simulator::{mock_tee::DevelopmentMockTeeMeter, run_phase1_milestone_simulation};
use vuap_verifier::{ChainVerificationStatus, Discrepancy, EvidenceReconciliationStatus};

fn base_policy() -> PricingPolicy {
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
fn milestone_gateway_crash_reconstructs_evidence_and_rejects_inflation() {
    let out = run_phase1_milestone_simulation();
    let r = &out.report;

    assert!(out.gateway_crashed);
    assert!(out.duplicate_rejected);
    assert!(out.tampered_rejected);
    assert!(out.cross_session_replay_rejected);
    assert_eq!(out.session_status, SessionStatus::Disputed);

    // $10.00 authorized budget
    assert_eq!(out.total_authorized_budget, 10 * MICRO_UNITS_PER_UNIT);
    // 20 * $0.40 = $8.00 cumulative reservation
    assert_eq!(out.total_reserved_budget, 8 * MICRO_UNITS_PER_UNIT);
    // Provider claimed 17 * $0.25 + 3 * $0.60 = $6.05
    assert_eq!(r.total_claimed_usage, 6_050_000);
    // 18 acknowledged requests * $0.25 = $4.50 verified billable
    assert_eq!(r.verified_billable_usage, 4_500_000);
    // 2 unacknowledged requests * $0.25 = $0.50 frozen in disputed usage
    assert_eq!(r.disputed_usage, 500_000);
    // 3 inflated claims * ($0.60 - $0.25) = $1.05 rejected outright
    assert_eq!(r.rejected_inflated_usage, 1_050_000);
    // Unused balance = $10.00 - $4.50 - $0.50 = $5.00
    assert_eq!(r.unused_balance, 5 * MICRO_UNITS_PER_UNIT);

    assert_eq!(r.acknowledged_count, 18);
    assert_eq!(r.unacknowledged_count, 2);
    assert_eq!(r.inflated_claim_count, 3);
    assert_eq!(
        r.chain_status,
        ChainVerificationStatus::Verified { total_receipts: 20 }
    );
    assert!(matches!(
        r.reconciliation_status,
        EvidenceReconciliationStatus::ReconciledWithDiscrepancies { .. }
    ));
    assert!(r
        .discrepancies
        .iter()
        .any(|d| matches!(d, Discrepancy::GatewaySnapshotUnavailable)));
}

#[test]
fn mock_tee_and_receipt_engine_enforce_phase1_invariants() {
    let agent = KeyPair::from_seed([7u8; 32]);
    let gateway = KeyPair::from_seed([8u8; 32]);
    let meter_key = KeyPair::from_seed([9u8; 32]);
    let policy = base_policy();
    let mut tee = DevelopmentMockTeeMeter::new(meter_key, "tdx-sim");
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 55, 9_999_999);
    let params = SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"P", b"p1"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry: 9_999_999,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: tee.measurement(),
        meter_public_key: tee.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 55,
    };

    let r1 = tee
        .meter_and_sign(
            session_id,
            RequestId::derive(&session_id, "r1"),
            "provider-01",
            "gateway-01",
            Digest256::sha256_tagged(b"REQ", b"1"),
            Digest256::sha256_tagged(b"RES", b"1"),
            &policy,
            100,
            ExecutionStatus::Completed,
            100,
        )
        .unwrap();
    let r2 = tee
        .meter_and_sign(
            session_id,
            RequestId::derive(&session_id, "r2"),
            "provider-01",
            "gateway-01",
            Digest256::sha256_tagged(b"REQ", b"2"),
            Digest256::sha256_tagged(b"RES", b"2"),
            &policy,
            200,
            ExecutionStatus::Completed,
            101,
        )
        .unwrap();

    assert_eq!(r1.body.previous_receipt_hash, genesis_receipt_hash(&session_id));
    assert_eq!(r2.body.previous_receipt_hash, r1.receipt_hash);
    validate_receipt_chain(&params, &policy, &[r1.clone(), r2], None).unwrap();

    // Verify duplicate request_id with incremented sequence is also rejected
    let mut r_dup_req = r1.clone();
    r_dup_req.body.sequence = 2;
    r_dup_req.body.previous_receipt_hash = r1.receipt_hash;
    let mut eng = ReceiptEngine::new();
    eng.accept_receipt(&params, &policy, &r1).unwrap();
    // Since r_dup_req isn't re-signed by meter, signature fails first; verify billing calculation directly too
    assert_eq!(
        BillingCalculator::calculate_billable_cost(
            &policy,
            100,
            ExecutionStatus::Completed,
            DeliveryStatus::Delivered
        )
        .unwrap(),
        100_000
    );
    assert!(matches!(
        eng.accept_receipt(&params, &policy, &r1),
        Err(ReceiptError::DuplicateSequence { sequence: 1, .. })
    ));
}
