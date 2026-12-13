use vuap_protocol::{
    genesis_receipt_hash, Digest256, KeyPair, MeterMetadata, PricingPolicy, ProtocolError,
    ReceiptBody, RequestId, RoundingMode, SessionId, SessionParameters, UsageMetrics, UsageReceipt,
    PROTOCOL_NAME, PROTOCOL_VERSION,
};
use vuap_receipt_engine::{
    acknowledge_as_agent, build_meter_signed_receipt, sign_as_gateway, sign_as_provider,
    validate_receipt_chain, ReceiptEngine, ReceiptError,
};

struct TestActors {
    agent: KeyPair,
    gateway: KeyPair,
    provider: KeyPair,
    meter: KeyPair,
    policy: PricingPolicy,
    params: SessionParameters,
}

fn setup_actors(nonce: u64) -> TestActors {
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

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), nonce, 2_000_000);
    let params = SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROV", b"provider-01"),
        max_budget: 10_000_000,
        expiry: 2_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx-v1"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce,
    };

    TestActors {
        agent,
        gateway,
        provider,
        meter,
        policy,
        params,
    }
}

fn make_signed_receipt(
    actors: &TestActors,
    seq: u64,
    prev_hash: Digest256,
    tokens: u64,
) -> UsageReceipt {
    let req_id = RequestId::derive(&actors.params.session_id, &format!("req-{seq}"));
    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.into(),
        version: PROTOCOL_VERSION.into(),
        session_id: actors.params.session_id,
        request_id: req_id,
        sequence: seq,
        provider_id: "provider-01".into(),
        gateway_id: "gateway-01".into(),
        request_hash: Digest256::sha256_tagged(b"REQ", format!("input-{seq}").as_bytes()),
        response_hash: Digest256::sha256_tagged(b"RES", format!("output-{seq}").as_bytes()),
        meter: MeterMetadata {
            measurement: actors.params.meter_measurement,
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"mock-quote"),
            meter_public_key: actors.meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".into(),
            quantity: tokens,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: u128::from(tokens) * 1_000,
        },
        execution_status: vuap_protocol::ExecutionStatus::Completed,
        timestamp: 1_000_000 + seq,
        previous_receipt_hash: prev_hash,
        stream_chunk: None,
    };

    let mut receipt = build_meter_signed_receipt(body, &actors.meter).unwrap();
    sign_as_provider(&mut receipt, &actors.provider).unwrap();
    sign_as_gateway(
        &mut receipt,
        &actors.gateway,
        vuap_protocol::DeliveryStatus::Delivered,
    )
    .unwrap();
    acknowledge_as_agent(&mut receipt, &actors.agent, 1_000_100 + seq).unwrap();
    receipt
}

#[test]
fn p1_t01_receipt_creation_and_chain_validation() {
    let actors = setup_actors(1);
    let genesis = genesis_receipt_hash(&actors.params.session_id);
    let r1 = make_signed_receipt(&actors, 1, genesis, 100);
    let r2 = make_signed_receipt(&actors, 2, r1.receipt_hash, 200);
    let r3 = make_signed_receipt(&actors, 3, r2.receipt_hash, 300);

    assert!(validate_receipt_chain(
        &actors.params,
        &actors.policy,
        &[r1, r2, r3],
        Some(&actors.provider.public_key()),
    )
    .is_ok());
}

#[test]
fn p1_t02_receipt_tampering_breaks_signature_verification() {
    let actors = setup_actors(2);
    let genesis = genesis_receipt_hash(&actors.params.session_id);
    let mut r1 = make_signed_receipt(&actors, 1, genesis, 100);

    // Modify response_hash after signing
    r1.body.response_hash = Digest256::sha256_tagged(b"RES", b"tampered-output");
    let err = validate_receipt_chain(&actors.params, &actors.policy, &[r1], None).unwrap_err();
    assert!(matches!(
        err,
        ReceiptError::Protocol(ProtocolError::ReceiptHashMismatch { .. })
    ));
}

#[test]
fn p1_t03_hash_chain_modification_detected() {
    let actors = setup_actors(3);
    let genesis = genesis_receipt_hash(&actors.params.session_id);
    let mut r1 = make_signed_receipt(&actors, 1, genesis, 100);
    let r2 = make_signed_receipt(&actors, 2, r1.receipt_hash, 200);

    // Re-sign r1 with modified usage to simulate an earlier receipt replacement
    r1.body.usage.quantity = 999;
    r1.body.usage.total_cost = 999_000;
    r1.receipt_hash = r1.body.compute_hash();
    let mut r1_resigned = build_meter_signed_receipt(r1.body, &actors.meter).unwrap();
    sign_as_provider(&mut r1_resigned, &actors.provider).unwrap();

    let err = validate_receipt_chain(&actors.params, &actors.policy, &[r1_resigned, r2], None)
        .unwrap_err();
    assert!(matches!(err, ReceiptError::BrokenHashChain { sequence: 2, .. }));
}

#[test]
fn p1_t04_sequence_duplication_rejected() {
    let actors = setup_actors(4);
    let genesis = genesis_receipt_hash(&actors.params.session_id);
    let r1 = make_signed_receipt(&actors, 1, genesis, 100);

    let mut engine = ReceiptEngine::new();
    engine
        .accept_receipt(&actors.params, &actors.policy, &r1)
        .unwrap();
    let err = engine
        .accept_receipt(&actors.params, &actors.policy, &r1)
        .unwrap_err();
    assert!(matches!(
        err,
        ReceiptError::DuplicateSequence { sequence: 1, .. }
    ));
}

#[test]
fn p1_t05_replay_across_sessions_rejected() {
    let actors_a = setup_actors(10);
    let actors_b = setup_actors(20);
    let genesis_a = genesis_receipt_hash(&actors_a.params.session_id);
    let r1_a = make_signed_receipt(&actors_a, 1, genesis_a, 100);

    let mut engine_b = ReceiptEngine::new();
    let err = engine_b
        .accept_receipt(&actors_b.params, &actors_b.policy, &r1_a)
        .unwrap_err();
    assert!(matches!(err, ReceiptError::SessionBindingMismatch { .. }));
}

#[test]
fn p1_t08_missing_intermediate_receipt_detected() {
    let actors = setup_actors(5);
    let genesis = genesis_receipt_hash(&actors.params.session_id);
    let r1 = make_signed_receipt(&actors, 1, genesis, 100);
    let r2 = make_signed_receipt(&actors, 2, r1.receipt_hash, 200);
    let r3 = make_signed_receipt(&actors, 3, r2.receipt_hash, 300);

    // Omit r2
    let err = validate_receipt_chain(&actors.params, &actors.policy, &[r1, r3], None).unwrap_err();
    assert!(matches!(
        err,
        ReceiptError::SequenceGap {
            expected: 2,
            actual: 3
        }
    ));
}


#[test]
fn streaming_chunk_receipts_validate_continuity_and_reject_gaps_or_post_final() {
    use vuap_protocol::StreamChunkMetadata;
    use vuap_receipt_engine::validate_stream_chunks;

    let actors = setup_actors(88);
    let stream_id = RequestId::derive(&actors.params.session_id, "stream-1");
    let genesis = genesis_receipt_hash(&actors.params.session_id);

    let make_chunk = |seq: u64, prev: Digest256, chunk_index: u32, is_final: bool| {
        let req_id = RequestId::derive(&actors.params.session_id, &format!("stream-1-c{chunk_index}"));
        let body = ReceiptBody {
            protocol: PROTOCOL_NAME.into(),
            version: PROTOCOL_VERSION.into(),
            session_id: actors.params.session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-01".into(),
            gateway_id: "gateway-01".into(),
            request_hash: Digest256::sha256_tagged(b"REQ", b"stream"),
            response_hash: Digest256::sha256_tagged(b"CHUNK", &[chunk_index as u8]),
            meter: MeterMetadata {
                measurement: actors.params.meter_measurement,
                attestation_ref: Digest256::sha256_tagged(b"ATT", b"mock"),
                meter_public_key: actors.meter.public_key(),
            },
            usage: UsageMetrics {
                unit: "tokens".into(),
                quantity: 50,
                unit_price: 1_000,
                unit_scale: 1,
                total_cost: 50_000,
            },
            execution_status: vuap_protocol::ExecutionStatus::Completed,
            timestamp: 1_000_000 + seq,
            previous_receipt_hash: prev,
            stream_chunk: Some(StreamChunkMetadata {
                stream_id,
                chunk_index,
                is_final_chunk: is_final,
            }),
        };
        build_meter_signed_receipt(body, &actors.meter).unwrap()
    };

    let c0 = make_chunk(1, genesis, 0, false);
    let c1 = make_chunk(2, c0.receipt_hash, 1, false);
    let c2 = make_chunk(3, c1.receipt_hash, 2, true);

    validate_receipt_chain(&actors.params, &actors.policy, &[c0.clone(), c1.clone(), c2.clone()], None)
        .unwrap();

    // Gap in chunk index (0 -> 2) rejected
    let c_gap = make_chunk(2, c0.receipt_hash, 2, true);
    assert!(matches!(
        validate_stream_chunks(&[c0.clone(), c_gap]),
        Err(ReceiptError::InvalidStreamChunk { expected: 1, actual: 2, .. })
    ));

    // Chunk after final chunk rejected
    let c3_after_final = make_chunk(4, c2.receipt_hash, 3, false);
    assert!(matches!(
        validate_stream_chunks(&[c0, c1, c2, c3_after_final]),
        Err(ReceiptError::StreamAlreadyFinalized { .. })
    ));
}
