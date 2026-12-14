use postgres::{Client, NoTls};
use vuap_evidence_store::{
    insert_provider_policy_sql, insert_receipt_sql, insert_request_sql, insert_session_sql,
    PostgresRepository, RequestSqlRow, SessionSqlRow,
};
use vuap_protocol::{
    genesis_receipt_hash, DeliveryStatus, Digest256, ExecutionStatus, KeyPair, MeterMetadata,
    PricingPolicy, ReceiptBody, RequestId, RoundingMode, SessionId, SessionParameters,
    SessionStatus, UsageMetrics, PROTOCOL_NAME, PROTOCOL_VERSION,
};
use vuap_receipt_engine::build_meter_signed_receipt;

#[test]
#[ignore = "requires DATABASE_URL pointing to a live PostgreSQL instance"]
fn live_postgres_schema_constraints_and_roundtrip() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set when running ignored live PostgreSQL tests");
    let mut client = Client::connect(&url, NoTls).expect("failed to connect to PostgreSQL");
    let migration = include_str!("../../../migrations/001_initial_schema.sql");

    let mut repo = PostgresRepository::new(&mut client);
    repo.apply_migration_sql(migration)
        .expect("failed to apply schema migration");

    let agent = KeyPair::from_seed([71u8; 32]);
    let gateway = KeyPair::from_seed([72u8; 32]);
    let meter = KeyPair::from_seed([73u8; 32]);
    let policy = PricingPolicy {
        provider_id: "provider-pg-test".into(),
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

    let nonce = 777_777u64;
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), nonce, 2_000_000);
    let params = SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROV", b"provider-pg-test"),
        max_budget: 1_000_000,
        expiry: 2_000_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"MEAS", b"tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce,
    };

    let pol_stmt = insert_provider_policy_sql(&policy, "ACTIVE", 1_000_000).unwrap();
    let _ = repo.execute_statement(&pol_stmt);

    let ses_stmt = insert_session_sql(&SessionSqlRow {
        parameters: params.clone(),
        reserved_amount: 0,
        settled_amount: 0,
        status: SessionStatus::Active,
        created_at: 1_000_000,
    })
    .unwrap();
    repo.execute_statement(&ses_stmt)
        .expect("session insert succeeds");

    let req_id = RequestId::derive(&session_id, "pg-req-1");
    let req_stmt = insert_request_sql(&RequestSqlRow {
        request_id: req_id,
        session_id,
        provider_id: "provider-pg-test".into(),
        sequence: 1,
        request_hash: Digest256::sha256_tagged(b"REQ", b"pg"),
        response_hash: Some(Digest256::sha256_tagged(b"RES", b"pg")),
        execution_status: ExecutionStatus::Completed,
        delivery_status: DeliveryStatus::Acknowledged,
        reserved_amount: 250_000,
        created_at: 1_000_001,
    })
    .unwrap();
    repo.execute_statement(&req_stmt)
        .expect("request insert succeeds");

    let body = ReceiptBody {
        protocol: PROTOCOL_NAME.into(),
        version: PROTOCOL_VERSION.into(),
        session_id,
        request_id: req_id,
        sequence: 1,
        provider_id: "provider-pg-test".into(),
        gateway_id: "gateway-01".into(),
        request_hash: Digest256::sha256_tagged(b"REQ", b"pg"),
        response_hash: Digest256::sha256_tagged(b"RES", b"pg"),
        meter: MeterMetadata {
            measurement: params.meter_measurement,
            attestation_ref: Digest256::sha256_tagged(b"ATT", b"pg"),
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
    repo.execute_statement(&rec_stmt)
        .expect("receipt insert succeeds");

    // Duplicate sequence must be rejected by UNIQUE (session_id, sequence)
    assert!(repo.execute_statement(&rec_stmt).is_err());

    // Cleanup test rows
    let sid_bytes = session_id.0 .0.to_vec();
    client
        .execute("DELETE FROM receipts WHERE session_id = $1", &[&sid_bytes])
        .unwrap();
    client
        .execute("DELETE FROM requests WHERE session_id = $1", &[&sid_bytes])
        .unwrap();
    client
        .execute("DELETE FROM sessions WHERE id = $1", &[&sid_bytes])
        .unwrap();
}
