-- VUAP v1.0 Initial PostgreSQL Schema (Part XII)
-- All monetary quantities are stored as exact integer base units (NUMERIC(39, 0) for u128 compatibility).
-- Floating-point types are strictly prohibited for financial columns.

CREATE TABLE IF NOT EXISTS sessions (
    id                  BYTEA PRIMARY KEY,
    agent_id            BYTEA NOT NULL,
    gateway_id          BYTEA NOT NULL,
    budget              NUMERIC(39, 0) NOT NULL CHECK (budget >= 0),
    reserved_amount     NUMERIC(39, 0) NOT NULL DEFAULT 0 CHECK (reserved_amount >= 0),
    settled_amount      NUMERIC(39, 0) NOT NULL DEFAULT 0 CHECK (settled_amount >= 0),
    expiry              BIGINT NOT NULL,
    pricing_policy_hash BYTEA NOT NULL,
    meter_measurement   BYTEA NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('CREATED', 'ACTIVE', 'SETTLING', 'CLOSING', 'DISPUTED', 'CLOSED')),
    nonce               NUMERIC(20, 0) NOT NULL,
    created_at          BIGINT NOT NULL,
    CHECK (reserved_amount + settled_amount <= budget)
);

CREATE TABLE IF NOT EXISTS requests (
    id                  BYTEA PRIMARY KEY,
    session_id          BYTEA NOT NULL REFERENCES sessions(id),
    provider_id         TEXT NOT NULL,
    sequence            BIGINT NOT NULL CHECK (sequence > 0),
    request_hash        BYTEA NOT NULL,
    response_hash       BYTEA,
    execution_status    TEXT NOT NULL CHECK (execution_status IN ('COMPLETED', 'PARTIAL', 'FAILED', 'ERROR')),
    delivery_status     TEXT NOT NULL CHECK (delivery_status IN ('PENDING', 'DELIVERED', 'ACKNOWLEDGED', 'UNDELIVERED')),
    reserved_amount     NUMERIC(39, 0) NOT NULL CHECK (reserved_amount >= 0),
    created_at          BIGINT NOT NULL,
    UNIQUE (session_id, sequence)
);

CREATE TABLE IF NOT EXISTS receipts (
    id                      BYTEA PRIMARY KEY,
    session_id              BYTEA NOT NULL REFERENCES sessions(id),
    request_id              BYTEA NOT NULL REFERENCES requests(id),
    sequence                BIGINT NOT NULL CHECK (sequence > 0),
    receipt_hash            BYTEA NOT NULL UNIQUE,
    previous_receipt_hash   BYTEA NOT NULL,
    usage_quantity          NUMERIC(20, 0) NOT NULL CHECK (usage_quantity >= 0),
    unit                    TEXT NOT NULL,
    unit_price              NUMERIC(39, 0) NOT NULL CHECK (unit_price >= 0),
    total_cost              NUMERIC(39, 0) NOT NULL CHECK (total_cost >= 0),
    meter_signature         BYTEA,
    provider_signature      BYTEA,
    gateway_signature       BYTEA,
    agent_acknowledgement   BYTEA,
    attestation_reference   BYTEA NOT NULL,
    created_at              BIGINT NOT NULL,
    UNIQUE (session_id, sequence),
    UNIQUE (session_id, request_id)
);

CREATE TABLE IF NOT EXISTS checkpoints (
    id                  BYTEA PRIMARY KEY,
    session_id          BYTEA NOT NULL REFERENCES sessions(id),
    start_sequence      BIGINT NOT NULL CHECK (start_sequence > 0),
    end_sequence        BIGINT NOT NULL CHECK (end_sequence >= start_sequence),
    merkle_root         BYTEA NOT NULL,
    proposed_amount     NUMERIC(39, 0) NOT NULL CHECK (proposed_amount >= 0),
    disputed_amount     NUMERIC(39, 0) NOT NULL DEFAULT 0 CHECK (disputed_amount >= 0),
    status              TEXT NOT NULL,
    challenge_deadline  BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS disputes (
    id                  BYTEA PRIMARY KEY,
    checkpoint_id       BYTEA NOT NULL REFERENCES checkpoints(id),
    initiator           TEXT NOT NULL,
    disputed_amount     NUMERIC(39, 0) NOT NULL CHECK (disputed_amount >= 0),
    reason              TEXT NOT NULL,
    evidence_reference  BYTEA NOT NULL,
    status              TEXT NOT NULL,
    resolution          TEXT,
    created_at          BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_policies (
    id                  BYTEA PRIMARY KEY,
    provider_id         TEXT NOT NULL,
    pricing_policy_hash BYTEA NOT NULL UNIQUE,
    policy_document     JSONB NOT NULL,
    status              TEXT NOT NULL,
    created_at          BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS attestations (
    id                  BYTEA PRIMARY KEY,
    meter_public_key    BYTEA NOT NULL,
    measurement         BYTEA NOT NULL,
    platform            TEXT NOT NULL,
    quote_reference     BYTEA NOT NULL,
    verification_status TEXT NOT NULL,
    revocation_status   TEXT NOT NULL,
    created_at          BIGINT NOT NULL
);
