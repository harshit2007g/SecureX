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
            stream_chunk: None,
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


#[test]
fn section_15_partial_failure_reconciliation_example() {
    // Matches Section 15 exact numbers:
    // Budget: $10.00
    // Req 1 completed: $1.00
    // Req 2 completed: $1.50
    // Req 3 partial delivered: $0.25
    // Req 4 failed: $0.00
    // Final billable: $2.75 | Unused: $7.25
    let agent = KeyPair::from_seed([31u8; 32]);
    let gateway = KeyPair::from_seed([32u8; 32]);
    let provider = KeyPair::from_seed([33u8; 32]);
    let meter = KeyPair::from_seed([34u8; 32]);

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

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 15, 2_000_000);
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
        nonce: 15,
    });

    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();
    agent_store.register_session(auth, policy);
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let cases = [
        (1u64, 1000u64, 1_000_000u128, ExecutionStatus::Completed, true),
        (2u64, 1500u64, 1_500_000u128, ExecutionStatus::Completed, true),
        (3u64, 250u64, 250_000u128, ExecutionStatus::Partial, true),
        (4u64, 0u64, 0u128, ExecutionStatus::Failed, false),
    ];

    let mut prev_hash = genesis_receipt_hash(&session_id);
    for (seq, qty, cost, status, ack_it) in cases {
        let req_id = RequestId::derive(&session_id, &format!("s15-req-{seq}"));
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
                quantity: qty,
                unit_price: 1_000,
                unit_scale: 1,
                total_cost: cost,
            },
            execution_status: status,
            timestamp: 1_000_000 + seq,
            previous_receipt_hash: prev_hash,
            stream_chunk: None,
        };
        prev_hash = body.compute_hash();

        let mut receipt = build_meter_signed_receipt(body, &meter).unwrap();
        sign_as_provider(&mut receipt, &provider).unwrap();
        sign_as_gateway(
            &mut receipt,
            &gateway,
            if ack_it {
                DeliveryStatus::Delivered
            } else {
                DeliveryStatus::Undelivered
            },
        )
        .unwrap();
        let ack = if ack_it {
            Some(acknowledge_as_agent(&mut receipt, &agent, 1_000_010 + seq).unwrap())
        } else {
            None
        };

        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-01".into(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: qty,
            claimed_total_cost: cost,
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
                    response_hash: if ack_it { Some(res_hash) } else { None },
                    receipt: Some(receipt.clone()),
                    acknowledgement: ack,
                    recorded_at: 1_000_010 + seq,
                },
            )
            .unwrap();
        gateway_store
            .record_evidence(
                &session_id,
                GatewayEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-01".into(),
                    request_hash: req_hash,
                    response_hash: if ack_it { Some(res_hash) } else { None },
                    reserved_amount: 2_000_000,
                    delivery_status: receipt.delivery_status,
                    receipt: Some(receipt.clone()),
                    recorded_at: 1_000_005 + seq,
                },
            )
            .unwrap();
        provider_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-01".into(),
                    request_hash: req_hash,
                    response_hash: res_hash,
                    execution_status: status,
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

    assert_eq!(report.verified_billable_usage, 2_750_000); // $2.75
    assert_eq!(report.disputed_usage, 0);
    assert_eq!(report.unused_balance, 7_250_000); // $7.25
    assert!(report.discrepancies.is_empty());
}

#[test]
fn multi_provider_and_interrupted_stream_reconciliation() {
    use std::collections::HashMap;
    use vuap_protocol::{PricingPolicySet, ProviderAllowance, ProviderPolicy, StreamChunkMetadata};

    let agent = KeyPair::from_seed([41u8; 32]);
    let gateway = KeyPair::from_seed([42u8; 32]);
    let prov_a = KeyPair::from_seed([43u8; 32]);
    let prov_b = KeyPair::from_seed([44u8; 32]);
    let meter = KeyPair::from_seed([45u8; 32]);

    let policy_a = PricingPolicy {
        provider_id: "provider-a".into(),
        unit_name: "tokens".into(),
        currency_code: "USD".into(),
        currency_decimals: 6,
        unit_price: 1_000, // $0.001/token
        unit_scale: 1,
        minimum_charge: 0,
        error_charge: 0,
        bill_partial_execution: true,
        bill_undelivered: false,
        rounding_mode: RoundingMode::Floor,
    };
    let mut policy_b = policy_a.clone();
    policy_b.provider_id = "provider-b".into();
    policy_b.unit_price = 2_000; // $0.002/token

    let policy_set = PricingPolicySet::new(vec![policy_a.clone(), policy_b.clone()]).unwrap();
    let provider_policy = ProviderPolicy::new(vec![
        ProviderAllowance {
            provider_id: "provider-a".into(),
            provider_pubkey: prov_a.public_key(),
            max_provider_budget: 3 * MICRO_UNITS_PER_UNIT,
            pricing_policy_hash: policy_a.commitment_hash(),
        },
        ProviderAllowance {
            provider_id: "provider-b".into(),
            provider_pubkey: prov_b.public_key(),
            max_provider_budget: 3 * MICRO_UNITS_PER_UNIT,
            pricing_policy_hash: policy_b.commitment_hash(),
        },
    ])
    .unwrap();

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 202, 2_000_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: provider_policy.commitment_hash(),
        max_budget: 5 * MICRO_UNITS_PER_UNIT,
        expiry: 2_000_000,
        pricing_policy_hash: policy_set.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 202,
    });

    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();
    agent_store
        .register_multi_provider_session(
            auth,
            provider_policy,
            vec![policy_a.clone(), policy_b.clone()],
        )
        .unwrap();
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let stream_id = RequestId::derive(&session_id, "stream-a");
    let mut prev_hash = genesis_receipt_hash(&session_id);
    // Seq 1 & 2: Provider A stream chunks 0 & 1 (acknowledged) -> 2 * $0.10 = $0.20
    // Seq 3: Provider A stream chunk 2 (disconnected/unacknowledged) -> $0.10 disputed
    // Seq 4: Provider B standard request (acknowledged) -> 500 tokens @ $0.002 = $1.00
    let entries = [
        (1u64, "provider-a", &prov_a, 100u64, 100_000u128, Some((0u32, false)), true),
        (2u64, "provider-a", &prov_a, 100u64, 100_000u128, Some((1u32, false)), true),
        (3u64, "provider-a", &prov_a, 100u64, 100_000u128, Some((2u32, false)), false),
        (4u64, "provider-b", &prov_b, 500u64, 1_000_000u128, None, true),
    ];

    for (seq, pid, p_key, qty, cost, chunk_info, acked) in entries {
        let req_id = RequestId::derive(&session_id, &format!("mp-req-{seq}"));
        let req_hash = Digest256::sha256_tagged(b"REQ", &[seq as u8]);
        let res_hash = Digest256::sha256_tagged(b"RES", &[seq as u8]);
        let body = ReceiptBody {
            protocol: PROTOCOL_NAME.into(),
            version: PROTOCOL_VERSION.into(),
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: pid.into(),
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
                quantity: qty,
                unit_price: if pid == "provider-a" { 1_000 } else { 2_000 },
                unit_scale: 1,
                total_cost: cost,
            },
            execution_status: ExecutionStatus::Completed,
            timestamp: 1_000_000 + seq,
            previous_receipt_hash: prev_hash,
            stream_chunk: chunk_info.map(|(chunk_index, is_final_chunk)| StreamChunkMetadata {
                stream_id,
                chunk_index,
                is_final_chunk,
            }),
        };
        prev_hash = body.compute_hash();

        let mut receipt = build_meter_signed_receipt(body, &meter).unwrap();
        sign_as_provider(&mut receipt, p_key).unwrap();
        sign_as_gateway(
            &mut receipt,
            &gateway,
            if acked {
                DeliveryStatus::Delivered
            } else {
                DeliveryStatus::Pending
            },
        )
        .unwrap();
        let ack = if acked {
            Some(acknowledge_as_agent(&mut receipt, &agent, 1_000_010 + seq).unwrap())
        } else {
            None
        };

        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: pid.into(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: qty,
            claimed_total_cost: cost,
            provider_signature: SignatureBytes([0u8; 64]),
        };
        claim.provider_signature =
            p_key.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

        agent_store
            .record_evidence(
                &session_id,
                AgentEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    request_hash: req_hash,
                    response_hash: if acked { Some(res_hash) } else { None },
                    receipt: Some(receipt.clone()),
                    acknowledgement: ack,
                    recorded_at: 1_000_010 + seq,
                },
            )
            .unwrap();
        gateway_store
            .record_evidence(
                &session_id,
                GatewayEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: pid.into(),
                    request_hash: req_hash,
                    response_hash: if acked { Some(res_hash) } else { None },
                    reserved_amount: cost,
                    delivery_status: receipt.delivery_status,
                    receipt: Some(receipt.clone()),
                    recorded_at: 1_000_005 + seq,
                },
            )
            .unwrap();
        provider_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: pid.into(),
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

    let mut pks = HashMap::new();
    pks.insert("provider-a".into(), prov_a.public_key());
    pks.insert("provider-b".into(), prov_b.public_key());

    let verifier = IndependentVerifier::new();
    let report = verifier
        .reconcile_multi_provider_session(
            &agent_store.export_snapshot(&session_id).unwrap(),
            Some(&gateway_store.export_snapshot(&session_id).unwrap()),
            Some(&provider_store.export_snapshot(&session_id).unwrap()),
            &pks,
        )
        .unwrap();

    assert_eq!(report.verified_billable_usage, 1_200_000); // $0.20 + $1.00
    assert_eq!(report.disputed_usage, 100_000); // $0.10 unacked stream chunk
    assert_eq!(report.unused_balance, 3_700_000); // $5.00 - $1.20 - $0.10
}
