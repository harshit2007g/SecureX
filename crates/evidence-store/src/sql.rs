use postgres::types::ToSql;
use postgres::Client;
use vuap_protocol::{
    DeliveryStatus, Digest256, ExecutionStatus, PricingPolicy, RequestId, SessionId,
    SessionParameters, SessionStatus, UsageReceipt,
};

use crate::error::EvidenceError;

/// Typed SQL parameter values guaranteeing no floating-point financial bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    Bytes(Vec<u8>),
    OptionalBytes(Option<Vec<u8>>),
    Text(String),
    NumericDecimal(String),
    Int64(i64),
}

/// Deterministic parameterized SQL statement matching `migrations/001_initial_schema.sql`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlStatement {
    pub sql: &'static str,
    pub params: Vec<SqlParam>,
}

/// Input row for inserting into the `sessions` table.
#[derive(Debug, Clone)]
pub struct SessionSqlRow {
    pub parameters: SessionParameters,
    pub reserved_amount: u128,
    pub settled_amount: u128,
    pub status: SessionStatus,
    pub created_at: u64,
}

/// Input row for inserting into the `requests` table.
#[derive(Debug, Clone)]
pub struct RequestSqlRow {
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub provider_id: String,
    pub sequence: u64,
    pub request_hash: Digest256,
    pub response_hash: Option<Digest256>,
    pub execution_status: ExecutionStatus,
    pub delivery_status: DeliveryStatus,
    pub reserved_amount: u128,
    pub created_at: u64,
}

/// Generates a parameterized `INSERT INTO sessions ...` statement.
pub fn insert_session_sql(row: &SessionSqlRow) -> Result<SqlStatement, EvidenceError> {
    let p = &row.parameters;
    let expiry = i64::try_from(p.expiry)
        .map_err(|_| EvidenceError::Serialization("expiry exceeds i64::MAX".into()))?;
    let created_at = i64::try_from(row.created_at)
        .map_err(|_| EvidenceError::Serialization("created_at exceeds i64::MAX".into()))?;

    Ok(SqlStatement {
        sql: "INSERT INTO sessions \
              (id, agent_id, gateway_id, budget, reserved_amount, settled_amount, \
               expiry, pricing_policy_hash, meter_measurement, status, nonce, created_at) \
              VALUES ($1, $2, $3, $4::text::numeric, $5::text::numeric, $6::text::numeric, \
                      $7, $8, $9, $10, $11::text::numeric, $12)",
        params: vec![
            SqlParam::Bytes(p.session_id.0 .0.to_vec()),
            SqlParam::Bytes(p.agent.0.to_vec()),
            SqlParam::Bytes(p.gateway.0.to_vec()),
            SqlParam::NumericDecimal(p.max_budget.to_string()),
            SqlParam::NumericDecimal(row.reserved_amount.to_string()),
            SqlParam::NumericDecimal(row.settled_amount.to_string()),
            SqlParam::Int64(expiry),
            SqlParam::Bytes(p.pricing_policy_hash.0.to_vec()),
            SqlParam::Bytes(p.meter_measurement.0.to_vec()),
            SqlParam::Text(session_status_str(row.status).to_string()),
            SqlParam::NumericDecimal(p.nonce.to_string()),
            SqlParam::Int64(created_at),
        ],
    })
}

/// Generates a parameterized `UPDATE sessions` statement for atomic balance updates.
pub fn update_session_balances_sql(
    session_id: &SessionId,
    reserved_amount: u128,
    settled_amount: u128,
    status: SessionStatus,
) -> SqlStatement {
    SqlStatement {
        sql: "UPDATE sessions \
              SET reserved_amount = $2::text::numeric, \
                  settled_amount = $3::text::numeric, \
                  status = $4 \
              WHERE id = $1",
        params: vec![
            SqlParam::Bytes(session_id.0 .0.to_vec()),
            SqlParam::NumericDecimal(reserved_amount.to_string()),
            SqlParam::NumericDecimal(settled_amount.to_string()),
            SqlParam::Text(session_status_str(status).to_string()),
        ],
    }
}

/// Generates a parameterized `INSERT INTO requests ...` statement.
pub fn insert_request_sql(row: &RequestSqlRow) -> Result<SqlStatement, EvidenceError> {
    let seq = i64::try_from(row.sequence)
        .map_err(|_| EvidenceError::Serialization("sequence exceeds i64::MAX".into()))?;
    let created_at = i64::try_from(row.created_at)
        .map_err(|_| EvidenceError::Serialization("created_at exceeds i64::MAX".into()))?;

    Ok(SqlStatement {
        sql: "INSERT INTO requests \
              (id, session_id, provider_id, sequence, request_hash, response_hash, \
               execution_status, delivery_status, reserved_amount, created_at) \
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::numeric, $10)",
        params: vec![
            SqlParam::Bytes(row.request_id.0 .0.to_vec()),
            SqlParam::Bytes(row.session_id.0 .0.to_vec()),
            SqlParam::Text(row.provider_id.clone()),
            SqlParam::Int64(seq),
            SqlParam::Bytes(row.request_hash.0.to_vec()),
            SqlParam::OptionalBytes(row.response_hash.map(|d| d.0.to_vec())),
            SqlParam::Text(execution_status_str(row.execution_status).to_string()),
            SqlParam::Text(delivery_status_str(row.delivery_status).to_string()),
            SqlParam::NumericDecimal(row.reserved_amount.to_string()),
            SqlParam::Int64(created_at),
        ],
    })
}

/// Generates a parameterized `INSERT INTO receipts ...` statement from a `UsageReceipt`.
pub fn insert_receipt_sql(receipt: &UsageReceipt) -> Result<SqlStatement, EvidenceError> {
    let b = &receipt.body;
    let seq = i64::try_from(b.sequence)
        .map_err(|_| EvidenceError::Serialization("sequence exceeds i64::MAX".into()))?;
    let created_at = i64::try_from(b.timestamp)
        .map_err(|_| EvidenceError::Serialization("timestamp exceeds i64::MAX".into()))?;

    let ack_bytes = receipt
        .agent_acknowledgement
        .as_ref()
        .map(|a| a.signature.0.to_vec());

    Ok(SqlStatement {
        sql: "INSERT INTO receipts \
              (id, session_id, request_id, sequence, receipt_hash, previous_receipt_hash, \
               usage_quantity, unit, unit_price, total_cost, meter_signature, \
               provider_signature, gateway_signature, agent_acknowledgement, \
               attestation_reference, created_at) \
              VALUES ($1, $2, $3, $4, $5, $6, $7::text::numeric, $8, \
                      $9::text::numeric, $10::text::numeric, $11, $12, $13, $14, $15, $16)",
        params: vec![
            SqlParam::Bytes(receipt.receipt_hash.0.to_vec()),
            SqlParam::Bytes(b.session_id.0 .0.to_vec()),
            SqlParam::Bytes(b.request_id.0 .0.to_vec()),
            SqlParam::Int64(seq),
            SqlParam::Bytes(receipt.receipt_hash.0.to_vec()),
            SqlParam::Bytes(b.previous_receipt_hash.0.to_vec()),
            SqlParam::NumericDecimal(b.usage.quantity.to_string()),
            SqlParam::Text(b.usage.unit.clone()),
            SqlParam::NumericDecimal(b.usage.unit_price.to_string()),
            SqlParam::NumericDecimal(b.usage.total_cost.to_string()),
            SqlParam::OptionalBytes(receipt.meter_signature.map(|s| s.0.to_vec())),
            SqlParam::OptionalBytes(receipt.provider_signature.map(|s| s.0.to_vec())),
            SqlParam::OptionalBytes(receipt.gateway_signature.map(|s| s.0.to_vec())),
            SqlParam::OptionalBytes(ack_bytes),
            SqlParam::Bytes(b.meter.attestation_ref.0.to_vec()),
            SqlParam::Int64(created_at),
        ],
    })
}

/// Generates a parameterized `INSERT INTO provider_policies ...` statement.
pub fn insert_provider_policy_sql(
    policy: &PricingPolicy,
    status: &str,
    created_at: u64,
) -> Result<SqlStatement, EvidenceError> {
    let policy_hash = policy.commitment_hash();
    let doc_json =
        serde_json::to_string(policy).map_err(|e| EvidenceError::Serialization(e.to_string()))?;
    let ts = i64::try_from(created_at)
        .map_err(|_| EvidenceError::Serialization("created_at exceeds i64::MAX".into()))?;

    Ok(SqlStatement {
        sql: "INSERT INTO provider_policies \
              (id, provider_id, pricing_policy_hash, policy_document, status, created_at) \
              VALUES ($1, $2, $3, $4::text::jsonb, $5, $6)",
        params: vec![
            SqlParam::Bytes(policy_hash.0.to_vec()),
            SqlParam::Text(policy.provider_id.clone()),
            SqlParam::Bytes(policy_hash.0.to_vec()),
            SqlParam::Text(doc_json),
            SqlParam::Text(status.to_string()),
            SqlParam::Int64(ts),
        ],
    })
}

/// Synchronous PostgreSQL repository executing generated SQL statements against a live `postgres::Client`.
pub struct PostgresRepository<'a> {
    client: &'a mut Client,
}

impl<'a> PostgresRepository<'a> {
    pub fn new(client: &'a mut Client) -> Self {
        Self { client }
    }

    pub fn apply_migration_sql(&mut self, migration_sql: &str) -> Result<(), EvidenceError> {
        self.client
            .batch_execute(migration_sql)
            .map_err(|e| EvidenceError::Database(e.to_string()))
    }

    pub fn execute_statement(&mut self, stmt: &SqlStatement) -> Result<u64, EvidenceError> {
        let refs: Vec<&(dyn ToSql + Sync)> = stmt
            .params
            .iter()
            .map(|p| match p {
                SqlParam::Bytes(b) => b as &(dyn ToSql + Sync),
                SqlParam::OptionalBytes(b) => b as &(dyn ToSql + Sync),
                SqlParam::Text(s) => s as &(dyn ToSql + Sync),
                SqlParam::NumericDecimal(s) => s as &(dyn ToSql + Sync),
                SqlParam::Int64(v) => v as &(dyn ToSql + Sync),
            })
            .collect();

        self.client
            .execute(stmt.sql, &refs)
            .map_err(|e| EvidenceError::Database(e.to_string()))
    }
}

pub fn session_status_str(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Created => "CREATED",
        SessionStatus::Active => "ACTIVE",
        SessionStatus::Settling => "SETTLING",
        SessionStatus::Closing => "CLOSING",
        SessionStatus::Disputed => "DISPUTED",
        SessionStatus::Closed => "CLOSED",
    }
}

pub fn execution_status_str(status: ExecutionStatus) -> &'static str {
    match status {
        ExecutionStatus::Completed => "COMPLETED",
        ExecutionStatus::Partial => "PARTIAL",
        ExecutionStatus::Failed => "FAILED",
        ExecutionStatus::Error => "ERROR",
    }
}

pub fn delivery_status_str(status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Pending => "PENDING",
        DeliveryStatus::Delivered => "DELIVERED",
        DeliveryStatus::Acknowledged => "ACKNOWLEDGED",
        DeliveryStatus::Undelivered => "UNDELIVERED",
    }
}
