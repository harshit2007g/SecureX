use vuap_evidence_store::{
    AgentEvidenceRecord, AgentEvidenceStore, GatewayEvidenceRecord, GatewayEvidenceStore,
    IndependentEvidenceStore, ProviderEvidenceRecord, ProviderEvidenceStore,
};
use vuap_protocol::{
    genesis_receipt_hash, DeliveryStatus, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, ProviderBillingClaim, ReceiptBody, RequestId, RoundingMode, SessionId,
    SessionParameters, SignatureBytes, UsageMetrics, MICRO_UNITS_PER_UNIT, PROTOCOL_NAME,
    PROTOCOL_VERSION, SIG_PROVIDER_CLAIM,
};
use vuap_receipt_engine::{
    acknowledge_as_agent, build_meter_signed_receipt, sign_as_gateway, sign_as_provider,
};
use vuap_verifier::{ChainVerificationStatus, Discrepancy, IndependentVerifier};

#[test]
fn verifier_detects_provider_inflation_gateway_omission_and_missing_ack() {
    let agent = KeyPair::from_seed([1u8; 32]);
    let gateway = KeyPair::from_seed([2u8; 32]);
    let provider = KeyPair::from_seed([3u8; 32]);
    let meter = KeyPair::from_seed([4u8; 32]);

    let policy = PricingPolicy {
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
    };

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 99, 2_000_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROV", b"provider-01"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry: 2_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 99,
    });

    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();
    agent_store.register_session(auth, policy);
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let mut prev_hash = genesis_receipt_hash(&session_id);
    for seq in 1..=3u64 {
        let req_id = RequestId::derive(&session_id, &format!("req-{seq}"));
        let req_hash = Digest256::sha256_tagged(b"REQ", &[seq as u8]);
        let res_hash = Digest256::sha256_tagged(b"RES", &[seq as u8]);

        let body = ReceiptBody {
            protocol: PROTOCOL_NAME.into(),
            version: PROTOCOL_VERSION.into(),
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-01".into(),
            gateway_id: "gateway-01".into(),
            request_hash: req_hash,
            response_hash: res_hash,
            meter: MeterMetadata {
                measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx"),
                attestation_ref: Digest256::sha256_tagged(b"ATT", b"mock-quote"),
                meter_public_key: meter.public_key(),
            },
            usage: UsageMetrics {
                unit: "tokens".into(),
                quantity: 500,
                unit_price: 1_000,
                unit_scale: 1,
                total_cost: 500_000, // $0.50 each
            },
            execution_status: ExecutionStatus::Completed,
            timestamp: 1_000_000 + seq,
            previous_receipt_hash: prev_hash,
        };
        prev_hash = body.compute_hash();

        let mut receipt = build_meter_signed_receipt(body, &meter).unwrap();
        sign_as_provider(&mut receipt, &provider).unwrap();
        sign_as_gateway(&mut receipt, &gateway, DeliveryStatus::Delivered).unwrap();

        // Seq 3 lacks agent ack
        let ack = if seq != 3 {
            Some(acknowledge_as_agent(&mut receipt, &agent, 1_000_010 + seq).unwrap())
        } else {
            None
        };

        // Seq 2 has inflated provider claim ($0.90 instead of $0.50)
        let claimed_cost = if seq == 2 { 900_000 } else { 500_000 };
        let claimed_qty = if seq == 2 { 900 } else { 500 };
        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-01".into(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: claimed_qty,
            claimed_total_cost: claimed_cost,
            provider_signature: SignatureBytes([0u8; 64]),
        };
        claim.provider_signature =
            provider.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

        agent_store
            .record_evidence(
                &session_id,
                AgentEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    request_hash: req_hash,
                    response_hash: ack.as_ref().map(|_| res_hash),
                    receipt: Some(receipt.clone()),
                    acknowledgement: ack,
                    recorded_at: 1_000_010 + seq,
                },
            )
            .unwrap();

        // Gateway omits seq 2
        if seq != 2 {
            gateway_store
                .record_evidence(
                    &session_id,
                    GatewayEvidenceRecord {
                        request_id: req_id,
                        sequence: seq,
                        provider_id: "provider-01".into(),
                        request_hash: req_hash,
                        response_hash: Some(res_hash),
                        reserved_amount: 1_000_000,
                        delivery_status: receipt.delivery_status,
                        receipt: Some(receipt.clone()),
                        recorded_at: 1_000_005 + seq,
                    },
                )
                .unwrap();
        }

        provider_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-01".into(),
                    request_hash: req_hash,
                    response_hash: res_hash,
                    execution_status: ExecutionStatus::Completed,
                    receipt,
                    billing_claim: claim,
                    recorded_at: 1_000_001 + seq,
                },
            )
            .unwrap();
    }

    let verifier = IndependentVerifier::new();
    let report = verifier
        .reconcile_session(
            &agent_store.export_snapshot(&session_id).unwrap(),
            Some(&gateway_store.export_snapshot(&session_id).unwrap()),
            Some(&provider_store.export_snapshot(&session_id).unwrap()),
            &provider.public_key(),
        )
        .unwrap();

    assert_eq!(
        report.chain_status,
        ChainVerificationStatus::Verified { total_receipts: 3 }
    );
    assert_eq!(report.total_claimed_usage, 1_900_000);
    assert_eq!(report.verified_billable_usage, 1_000_000); // seq 1 + seq 2 metered & acked
    assert_eq!(report.disputed_usage, 500_000); // seq 3 unacknowledged
    assert_eq!(report.rejected_inflated_usage, 400_000); // seq 2 overclaim
    assert_eq!(report.unused_balance, 8_500_000); // $10 - $1.00 - $0.50
    assert!(report
        .discrepancies
        .iter()
        .any(|d| matches!(d, Discrepancy::ProviderInflation { sequence: 2, .. })));
    assert!(report
        .discrepancies
        .iter()
        .any(|d| matches!(d, Discrepancy::GatewayOmission { sequence: 2 })));
    assert!(report
        .discrepancies
        .iter()
        .any(|d| matches!(d, Discrepancy::MissingAgentAcknowledgement { sequence: 3, .. })));
}
