use vuap_protocol::{
    format_base_units, genesis_receipt_hash, remaining_budget, verify_session_authorization,
    AgentAcknowledgement, AgentAcknowledgementPayload, BillingCalculator, CanonicalEncode,
    DeliveryStatus, Digest256, ExecutionStatus, KeyPair, MeterMetadata, PricingPolicy,
    ProtocolError, ReceiptBody, RequestId, RoundingMode, SessionId, SessionParameters,
    UsageMetrics, UsageReceipt, MICRO_UNITS_PER_UNIT, PROTOCOL_NAME, PROTOCOL_VERSION,
    SIG_AGENT_ACK, SIG_METER_RECEIPT,
};

fn sample_policy() -> PricingPolicy {
    PricingPolicy {
        provider_id: "provider-01".to_string(),
        unit_name: "tokens".to_string(),
        currency_code: "USD".to_string(),
        currency_decimals: 6,
        unit_price: 1_000, // $0.001 per 1 token (1000 micro-USD)
        unit_scale: 1,
        minimum_charge: 0,
        error_charge: 0,
        bill_partial_execution: true,
        bill_undelivered: false,
        rounding_mode: RoundingMode::Floor,
    }
}

#[test]
fn canonical_encoding_is_deterministic_and_sensitive_to_changes() {
    let agent = KeyPair::from_seed([1u8; 32]);
    let gateway = KeyPair::from_seed([2u8; 32]);
    let meter = KeyPair::from_seed([3u8; 32]);
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 1, 2_000_000_000);
    let request_id = RequestId::derive(&session_id, "req-1");

    let body1 = ReceiptBody {
        protocol: PROTOCOL_NAME.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        session_id,
        request_id,
        sequence: 1,
        provider_id: "provider-01".to_string(),
        gateway_id: "gateway-01".to_string(),
        request_hash: Digest256::sha256_tagged(b"REQ", b"hello"),
        response_hash: Digest256::sha256_tagged(b"RES", b"world"),
        meter: MeterMetadata {
            measurement: Digest256::sha256_tagged(b"MEAS", b"tdx-v1"),
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"quote-1"),
            meter_public_key: meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".to_string(),
            quantity: 500,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: 500_000,
        },
        execution_status: ExecutionStatus::Completed,
        timestamp: 1_797_070_000,
        previous_receipt_hash: genesis_receipt_hash(&session_id),
        stream_chunk: None,
    };

    let mut body2 = body1.clone();
    assert_eq!(body1.to_canonical_bytes(), body2.to_canonical_bytes());
    assert_eq!(body1.compute_hash(), body2.compute_hash());

    body2.usage.quantity = 501;
    assert_ne!(body1.to_canonical_bytes(), body2.to_canonical_bytes());
    assert_ne!(body1.compute_hash(), body2.compute_hash());
}

#[test]
fn session_authorization_and_domain_separated_signatures() {
    let agent = KeyPair::from_seed([10u8; 32]);
    let gateway = KeyPair::from_seed([11u8; 32]);
    let meter = KeyPair::from_seed([12u8; 32]);
    let policy = sample_policy();
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 42, 2_000_000_000);

    let params = SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROVIDERS", b"provider-01"),
        max_budget: 10 * MICRO_UNITS_PER_UNIT,
        expiry: 2_000_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"mock-tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 300,
        dispute_window: 3600,
        nonce: 42,
    };

    let mut auth = agent.authorize_session(params);
    assert!(verify_session_authorization(&auth).is_ok());

    // Tamper budget after signing
    auth.parameters.max_budget = 100 * MICRO_UNITS_PER_UNIT;
    assert_eq!(
        verify_session_authorization(&auth),
        Err(ProtocolError::InvalidSignature {
            role: "agent_session_authorization"
        })
    );
}

#[test]
fn financial_precision_integer_arithmetic_has_no_rounding_errors() {
    // P1-T07: 1000 requests of $0.000001 + exact fractional scaling
    let mut policy = sample_policy();
    policy.unit_price = 333_333; // $0.333333 per 1000 tokens
    policy.unit_scale = 1_000;
    policy.rounding_mode = RoundingMode::Floor;

    let cost = BillingCalculator::calculate_billable_cost(
        &policy,
        1_500,
        ExecutionStatus::Completed,
        DeliveryStatus::Acknowledged,
    )
    .unwrap();
    // 1500 * 333_333 / 1000 = 499_999.5 -> Floor = 499_999
    assert_eq!(cost, 499_999);

    policy.rounding_mode = RoundingMode::Ceil;
    let ceil_cost = BillingCalculator::calculate_billable_cost(
        &policy,
        1_500,
        ExecutionStatus::Completed,
        DeliveryStatus::Acknowledged,
    )
    .unwrap();
    assert_eq!(ceil_cost, 500_000);

    // Classic float trap: 0.10 + 0.20 == 0.30 exactly in micro-units
    let a = 100_000u128;
    let b = 200_000u128;
    let c = a + b;
    assert_eq!(c, 300_000);
    assert_eq!(format_base_units(c, 6), "0.300000");

    // Budget invariant: R = B - S - U
    let budget = 10 * MICRO_UNITS_PER_UNIT;
    assert_eq!(remaining_budget(budget, 2_750_000, 0).unwrap(), 7_250_000);
    assert!(matches!(
        remaining_budget(budget, 9_000_000, 1_000_001),
        Err(ProtocolError::BudgetExceeded { .. })
    ));
}

#[test]
fn executed_undelivered_is_not_billable_under_default_policy() {
    let policy = sample_policy();
    let cost = BillingCalculator::calculate_billable_cost(
        &policy,
        1_000,
        ExecutionStatus::Completed,
        DeliveryStatus::Undelivered,
    )
    .unwrap();
    assert_eq!(cost, 0);
}

#[test]
fn role_signature_cannot_be_confused_across_domains() {
    let meter = KeyPair::from_seed([5u8; 32]);
    let agent = KeyPair::from_seed([6u8; 32]);
    let gateway = KeyPair::from_seed([7u8; 32]);
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 1, 2_000_000_000);
    let request_id = RequestId::derive(&session_id, "req-1");

    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        session_id,
        request_id,
        sequence: 1,
        provider_id: "provider-01".to_string(),
        gateway_id: "gateway-01".to_string(),
        request_hash: Digest256::sha256_tagged(b"REQ", b"r1"),
        response_hash: Digest256::sha256_tagged(b"RES", b"resp1"),
        meter: MeterMetadata {
            measurement: Digest256::sha256_tagged(b"MEAS", b"tdx"),
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"q1"),
            meter_public_key: meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".to_string(),
            quantity: 100,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: 100_000,
        },
        execution_status: ExecutionStatus::Completed,
        timestamp: 1_797_070_001,
        previous_receipt_hash: genesis_receipt_hash(&session_id),
        stream_chunk: None,
    };

    let mut receipt = UsageReceipt::new(body).unwrap();
    let ack_payload = AgentAcknowledgementPayload {
        session_id,
        request_id,
        sequence: 1,
        receipt_hash: receipt.receipt_hash,
        response_hash: receipt.body.response_hash,
        timestamp: 1_797_070_002,
    };
    // Sign with meter tag instead of ack tag -> must fail verification even if agent key signed it
    let wrong_tag_sig = agent.sign_domain(SIG_METER_RECEIPT, &ack_payload.to_canonical_bytes());
    receipt.agent_acknowledgement = Some(AgentAcknowledgement {
        payload: ack_payload.clone(),
        signature: wrong_tag_sig,
    });
    assert!(receipt.verify_agent_acknowledgement(&agent.public_key()).is_err());

    // Correct tag passes
    let right_sig = agent.sign_domain(SIG_AGENT_ACK, &ack_payload.to_canonical_bytes());
    receipt.agent_acknowledgement = Some(AgentAcknowledgement {
        payload: ack_payload,
        signature: right_sig,
    });
    assert!(receipt.verify_agent_acknowledgement(&agent.public_key()).is_ok());
}


#[test]
fn minimum_charge_error_charge_and_multi_provider_commitments() {
    use vuap_protocol::{PricingPolicySet, ProviderAllowance, ProviderPolicy};

    let mut policy_a = sample_policy();
    policy_a.provider_id = "provider-a".into();
    policy_a.minimum_charge = 50_000; // $0.05 minimum
    policy_a.error_charge = 10_000; // $0.01 error charge

    // 10 tokens * $0.001 = $0.01 < $0.05 minimum -> $0.05
    let min_cost = BillingCalculator::calculate_billable_cost(
        &policy_a,
        10,
        ExecutionStatus::Completed,
        DeliveryStatus::Acknowledged,
    )
    .unwrap();
    assert_eq!(min_cost, 50_000);

    // Partial execution does not apply full completed minimum_charge
    let partial_cost = BillingCalculator::calculate_billable_cost(
        &policy_a,
        10,
        ExecutionStatus::Partial,
        DeliveryStatus::Acknowledged,
    )
    .unwrap();
    assert_eq!(partial_cost, 10_000);

    // Error response uses error_charge
    let err_cost = BillingCalculator::calculate_billable_cost(
        &policy_a,
        0,
        ExecutionStatus::Error,
        DeliveryStatus::Acknowledged,
    )
    .unwrap();
    assert_eq!(err_cost, 10_000);

    // Failed response always costs 0
    let failed_cost = BillingCalculator::calculate_billable_cost(
        &policy_a,
        500,
        ExecutionStatus::Failed,
        DeliveryStatus::Undelivered,
    )
    .unwrap();
    assert_eq!(failed_cost, 0);

    // Multi-provider commitment is order-independent (sorted by provider_id)
    let mut policy_b = sample_policy();
    policy_b.provider_id = "provider-b".into();
    policy_b.unit_price = 2_000;

    let set1 = PricingPolicySet::new(vec![policy_b.clone(), policy_a.clone()]).unwrap();
    let set2 = PricingPolicySet::new(vec![policy_a.clone(), policy_b.clone()]).unwrap();
    assert_eq!(set1.commitment_hash(), set2.commitment_hash());

    let pk_a = KeyPair::from_seed([21u8; 32]).public_key();
    let pk_b = KeyPair::from_seed([22u8; 32]).public_key();
    let pp1 = ProviderPolicy::new(vec![
        ProviderAllowance {
            provider_id: "provider-b".into(),
            provider_pubkey: pk_b,
            max_provider_budget: 3 * MICRO_UNITS_PER_UNIT,
            pricing_policy_hash: policy_b.commitment_hash(),
        },
        ProviderAllowance {
            provider_id: "provider-a".into(),
            provider_pubkey: pk_a,
            max_provider_budget: 4 * MICRO_UNITS_PER_UNIT,
            pricing_policy_hash: policy_a.commitment_hash(),
        },
    ])
    .unwrap();
    let pp2 = ProviderPolicy::new(vec![pp1.providers[1].clone(), pp1.providers[0].clone()]).unwrap();
    assert_eq!(pp1.commitment_hash(), pp2.commitment_hash());
}
