# VUAP — Verifiable Usage Accounting Protocol (v1.0)

VUAP is a cryptographic, session-based usage accounting protocol for autonomous AI agents and third-party API providers, designed for integration with x402 gateways and Ethereum settlement.

## Phase 1 & Phase 1.1 Status

Implemented:
- `crates/protocol`: Core session, multi-provider & pricing policies, canonical binary encoding, Ed25519 + SHA-256 cryptography, streaming chunk metadata, and deterministic integer-only billing arithmetic.
- `crates/session-manager`: Session lifecycle state machine, agent authorization verification, and atomic global + per-provider budget reservation/release.
- `crates/receipt-engine`: Receipt creation, hash-chain enforcement, sequence and stream-chunk validation, replay/duplicate rejection, and separated multi-party signatures.
- `crates/evidence-store`: Three independent evidence stores (Agent, Gateway, Provider), durable file-backed JSONL stores, deterministic PostgreSQL SQL generation, and `DATABASE_URL`-gated live PostgreSQL integration tests.
- `crates/verifier`: Independent multi-store evidence reconciliation, inflation/omission detection, partial execution & streaming settlement calculation.
- `crates/simulator`: Local Phase 1 simulator (Agent, Gateway, Provider, development-only `DevelopmentMockTeeMeter`, Independent Verifier) and acceptance test suite (`P1-T01` through `P1-T08` + Gateway Crash scenario).
- `migrations/001_initial_schema.sql`: PostgreSQL schema matching Part XII of the specification.
- `docs/`: Architecture, protocol mapping, and cryptographic design documentation.

## Build, Test, and Run

```powershell
cargo build --workspace
cargo test --workspace
cargo run -p vuap-simulator
```

To run the `DATABASE_URL`-gated live PostgreSQL integration test against a running database:

```powershell
$env:DATABASE_URL="postgres://postgres:postgres@localhost:5432/vuap"
cargo test -p vuap-evidence-store --test postgres_tests -- --ignored
```
