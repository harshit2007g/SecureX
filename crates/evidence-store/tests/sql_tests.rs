use vuap_evidence_store::{
    insert_provider_policy_sql, insert_receipt_sql, insert_request_sql, insert_session_sql,
    update_session_balances_sql, RequestSqlRow, SessionSqlRow, SqlParam,
};
use vuap_protocol::{
    genesis_receipt_hash, DeliveryStatus, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, ReceiptBody, RequestId, RoundingMode, SessionId, SessionParameters,
    SessionStatus, UsageMetrics, PROTOCOL_NAME, PROTOCOL_VERSION,
};
use vuap_receipt_engine::build_meter_signed_receipt;

#[test]
fn sql_generation_matches_postgres_schema_and_uses_exact_integer_numerics() {
    let agent = KeyPair::from_seed([61u8; 32]);
    let gateway = KeyPair::from_seed([62u8; 32]);
    let meter = KeyPair::from_seed([63u8; 32]);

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

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 9, 2_000_000);
    let params = SessionParameters {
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
        nonce: 9,
    };

    let s_stmt = insert_session_sql(&SessionSqlRow {
        parameters: params.clone(),
        reserved_amount: 0,
        settled_amount: 0,
        status: SessionStatus::Active,
        created_at: 1_000_000,
    })
    .unwrap();
    assert!(s_stmt.sql.contains("INSERT INTO sessions"));
    assert_eq!(s_stmt.params.len(), 12);
    assert_eq!(s_stmt.params[3], SqlParam::NumericDecimal("10000000".into()));
    assert_eq!(s_stmt.params[9], SqlParam::Text("ACTIVE".into()));

    let upd_stmt = update_session_balances_sql(&session_id, 400_000, 250_000, SessionStatus::Settling);
    assert!(upd_stmt.sql.contains("UPDATE sessions"));
    assert_eq!(upd_stmt.params.len(), 4);
    assert_eq!(upd_stmt.params[3], SqlParam::Text("SETTLING".into()));

    let req_id = RequestId::derive(&session_id, "sql-req-1");
    let r_stmt = insert_request_sql(&RequestSqlRow {
        request_id: req_id,
        session_id,
        provider_id: "provider-01".into(),
        sequence: 1,
        request_hash: Digest256::sha256_tagged(b"REQ", b"q"),
        response_hash: Some(Digest256::sha256_tagged(b"RES", b"a")),
        execution_status: ExecutionStatus::Completed,
        delivery_status: DeliveryStatus::Acknowledged,
        reserved_amount: 400_000,
        created_at: 1_000_001,
    })
    .unwrap();
    assert!(r_stmt.sql.contains("INSERT INTO requests"));
    assert_eq!(r_stmt.params.len(), 10);
    assert_eq!(r_stmt.params[6], SqlParam::Text("COMPLETED".into()));

    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.into(),
        version: PROTOCOL_VERSION.into(),
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-01".into(),
        gateway_id: "gateway-01".into(),
        request_hash: Digest256::sha256_tagged(b"REQ", b"q"),
        response_hash: Digest256::sha256_tagged(b"RES", b"a"),
        meter: MeterMetadata {
            measurement: params.meter_measurement,
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"q1"),
            meter_public_key: meter.public_key(),
        },
        usage: UsageMetrics {
            unit: "tokens".into(),
            quantity: 250,
            unit_price: 1_000,
            unit_scale: 1,
            total_cost: 250_000,
        },
        execution_status: ExecutionStatus::Completed,
        timestamp: 1_000_001,
        previous_receipt_hash: genesis_receipt_hash(&session_id),
        stream_chunk: None,
    };
    let receipt = build_meter_signed_receipt(body, &meter).unwrap();
    let rec_stmt = insert_receipt_sql(&receipt).unwrap();
    assert!(rec_stmt.sql.contains("INSERT INTO receipts"));
    assert_eq!(rec_stmt.params.len(), 16);
    assert_eq!(rec_stmt.params[9], SqlParam::NumericDecimal("250000".into()));

    let pol_stmt = insert_provider_policy_sql(&policy, "ACTIVE", 1_000_000).unwrap();
    assert!(pol_stmt.sql.contains("INSERT INTO provider_policies"));
    assert_eq!(pol_stmt.params.len(), 6);

    // Verify migration SQL contains all 7 Part XII tables
    let migration = include_str!("../../../migrations/001_initial_schema.sql");
    for table in [
        "sessions",
        "requests",
        "receipts",
        "checkpoints",
        "disputes",
        "provider_policies",
        "attestations",
    ] {
        assert!(
            migration.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
            "missing table {table} in migration"
        );
    }
}
