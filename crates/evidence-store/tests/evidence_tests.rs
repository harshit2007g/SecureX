use vuap_evidence_store::{
    AgentEvidenceRecord, AgentEvidenceStore, GatewayEvidenceRecord, GatewayEvidenceStore,
    IndependentEvidenceStore, ProviderEvidenceRecord, ProviderEvidenceStore,
};
use vuap_protocol::{
    genesis_receipt_hash, DeliveryStatus, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, ProviderBillingClaim, ReceiptBody, RequestId, RoundingMode, SessionId,
    SessionParameters, UsageMetrics, UsageReceipt, PROTOCOL_NAME, PROTOCOL_VERSION,
    SIG_PROVIDER_CLAIM,
};
use vuap_receipt_engine::{acknowledge_as_agent, build_meter_signed_receipt, sign_as_gateway, sign_as_provider};

#[test]
fn p1_t06_three_independent_evidence_stores_operate_and_survive_gateway_crash() {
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

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 1, 2_000_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROV", b"provider-01"),
        max_budget: 10_000_000,
        expiry: 2_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 1,
    });

    let req_id = RequestId::derive(&session_id, "req-1");
    let req_hash = Digest256::sha256_tagged(b"REQ", b"hello");
    let res_hash = Digest256::sha256_tagged(b"RES", b"world");

    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.into(),
        version: PROTOCOL_VERSION.into(),
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-01".into(),
        gateway_id: "gateway-01".into(),
        request_hash: req_hash,
        response_hash: res_hash,
        meter: MeterMetadata {
            measurement: auth.parameters.meter_measurement,
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"q1"),
            meter_public_key: meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".into(),
            quantity: 500,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: 500_000,
        },
        execution_status: ExecutionStatus::Completed,
        timestamp: 1_000_001,
        previous_receipt_hash: genesis_receipt_hash(&session_id),
        stream_chunk: None,
    };
    let mut receipt: UsageReceipt = build_meter_signed_receipt(body, &meter).unwrap();
    sign_as_provider(&mut receipt, &provider).unwrap();
    sign_as_gateway(&mut receipt, &gateway, DeliveryStatus::Delivered).unwrap();
    let ack = acknowledge_as_agent(&mut receipt, &agent, 1_000_002).unwrap();

    let mut claim = ProviderBillingClaim {
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-01".into(),
        receipt_hash: receipt.receipt_hash,
        claimed_quantity: 500,
        claimed_total_cost: 500_000,
        provider_signature: vuap_protocol::SignatureBytes([0u8; 64]),
    };
    claim.provider_signature = provider.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();

    agent_store.register_session(auth, policy);
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    agent_store
        .record_evidence(
            &session_id,
            AgentEvidenceRecord {
                request_id: req_id,
                sequence: 1,
                request_hash: req_hash,
                response_hash: Some(res_hash),
                receipt: Some(receipt.clone()),
                acknowledgement: Some(ack),
                recorded_at: 1_000_002,
            },
        )
        .unwrap();

    gateway_store
        .record_evidence(
            &session_id,
            GatewayEvidenceRecord {
                request_id: req_id,
                sequence: 1,
                provider_id: "provider-01".into(),
                request_hash: req_hash,
                response_hash: Some(res_hash),
                reserved_amount: 1_000_000,
                delivery_status: DeliveryStatus::Acknowledged,
                receipt: Some(receipt.clone()),
                recorded_at: 1_000_002,
            },
        )
        .unwrap();

    provider_store
        .record_evidence(
            &session_id,
            ProviderEvidenceRecord {
                request_id: req_id,
                sequence: 1,
                provider_id: "provider-01".into(),
                request_hash: req_hash,
                response_hash: res_hash,
                execution_status: ExecutionStatus::Completed,
                receipt,
                billing_claim: claim,
                recorded_at: 1_000_001,
            },
        )
        .unwrap();

    assert_eq!(agent_store.record_count(&session_id), 1);
    assert_eq!(gateway_store.record_count(&session_id), 1);
    assert_eq!(provider_store.record_count(&session_id), 1);

    // Gateway crashes; agent & provider stores remain independently retrievable
    gateway_store.simulate_crash();
    assert!(gateway_store.export_snapshot(&session_id).is_err());
    assert_eq!(agent_store.export_snapshot(&session_id).unwrap().records.len(), 1);
    assert_eq!(
        provider_store
            .export_snapshot(&session_id)
            .unwrap()
            .records
            .len(),
        1
    );
}


#[test]
fn file_backed_independent_stores_survive_process_restart_and_gateway_crash() {
    let base_dir = std::env::temp_dir().join(format!("vuap_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_dir);
    let agent_dir = base_dir.join("agent");
    let gateway_dir = base_dir.join("gateway");
    let provider_dir = base_dir.join("provider");

    let agent = KeyPair::from_seed([51u8; 32]);
    let gateway = KeyPair::from_seed([52u8; 32]);
    let provider = KeyPair::from_seed([53u8; 32]);
    let meter = KeyPair::from_seed([54u8; 32]);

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

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 501, 2_000_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROV", b"provider-01"),
        max_budget: 10_000_000,
        expiry: 2_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 501,
    });

    let req_id = RequestId::derive(&session_id, "persist-1");
    let req_hash = Digest256::sha256_tagged(b"REQ", b"p1");
    let res_hash = Digest256::sha256_tagged(b"RES", b"r1");
    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.into(),
        version: PROTOCOL_VERSION.into(),
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-01".into(),
        gateway_id: "gateway-01".into(),
        request_hash: req_hash,
        response_hash: res_hash,
        meter: MeterMetadata {
            measurement: auth.parameters.meter_measurement,
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"q1"),
            meter_public_key: meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".into(),
            quantity: 300,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: 300_000,
        },
        execution_status: ExecutionStatus::Completed,
        timestamp: 1_000_001,
        previous_receipt_hash: genesis_receipt_hash(&session_id),
        stream_chunk: None,
    };

    let mut receipt = build_meter_signed_receipt(body, &meter).unwrap();
    sign_as_provider(&mut receipt, &provider).unwrap();
    sign_as_gateway(&mut receipt, &gateway, DeliveryStatus::Delivered).unwrap();
    let ack = acknowledge_as_agent(&mut receipt, &agent, 1_000_002).unwrap();

    let mut claim = ProviderBillingClaim {
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-01".into(),
        receipt_hash: receipt.receipt_hash,
        claimed_quantity: 300,
        claimed_total_cost: 300_000,
        provider_signature: vuap_protocol::SignatureBytes([0u8; 64]),
    };
    claim.provider_signature = provider.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

    {
        let mut a_store = vuap_evidence_store::FileBackedAgentStore::open(&agent_dir).unwrap();
        let mut g_store = vuap_evidence_store::FileBackedGatewayStore::open(&gateway_dir).unwrap();
        let mut p_store =
            vuap_evidence_store::FileBackedProviderStore::open(&provider_dir).unwrap();

        a_store.register_session(auth, policy).unwrap();
        g_store.register_session(session_id);
        p_store.register_session(session_id);

        a_store
            .record_evidence(
                &session_id,
                AgentEvidenceRecord {
                    request_id: req_id,
                    sequence: 1,
                    request_hash: req_hash,
                    response_hash: Some(res_hash),
                    receipt: Some(receipt.clone()),
                    acknowledgement: Some(ack),
                    recorded_at: 1_000_002,
                },
            )
            .unwrap();
        g_store
            .record_evidence(
                &session_id,
                GatewayEvidenceRecord {
                    request_id: req_id,
                    sequence: 1,
                    provider_id: "provider-01".into(),
                    request_hash: req_hash,
                    response_hash: Some(res_hash),
                    reserved_amount: 500_000,
                    delivery_status: DeliveryStatus::Acknowledged,
                    receipt: Some(receipt.clone()),
                    recorded_at: 1_000_002,
                },
            )
            .unwrap();
        p_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: 1,
                    provider_id: "provider-01".into(),
                    request_hash: req_hash,
                    response_hash: res_hash,
                    execution_status: ExecutionStatus::Completed,
                    receipt,
                    billing_claim: claim,
                    recorded_at: 1_000_001,
                },
            )
            .unwrap();

        // Gateway crashes in-memory
        g_store.simulate_crash();
        assert!(g_store.export_snapshot(&session_id).is_err());
    }

    // Reopen all three stores from disk after simulated process restart
    let a_reopened = vuap_evidence_store::FileBackedAgentStore::open(&agent_dir).unwrap();
    let g_reopened = vuap_evidence_store::FileBackedGatewayStore::open(&gateway_dir).unwrap();
    let p_reopened = vuap_evidence_store::FileBackedProviderStore::open(&provider_dir).unwrap();

    assert_eq!(a_reopened.record_count(&session_id), 1);
    assert_eq!(g_reopened.record_count(&session_id), 1);
    assert_eq!(p_reopened.record_count(&session_id), 1);
    assert_eq!(
        a_reopened.export_snapshot(&session_id).unwrap().records[0].sequence,
        1
    );
    assert_eq!(
        p_reopened.export_snapshot(&session_id).unwrap().records[0]
            .billing_claim
            .claimed_total_cost,
        300_000
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}
