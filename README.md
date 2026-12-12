# VUAP — Verifiable Usage Accounting Protocol (v1.0)

VUAP is a cryptographic, session-based usage accounting protocol for autonomous AI agents and third-party API providers, designed for integration with x402 gateways and Ethereum settlement.

## Phase 1 Status: Protocol Foundation

Implemented in Phase 1:
- `crates/protocol`: Core session, pricing policy, receipt, canonical binary encoding, Ed25519 + SHA-256 cryptography, and deterministic integer-only billing arithmetic.
- `crates/session-manager`: Session lifecycle state machine, agent authorization verification, and atomic budget reservation/release.
- `crates/receipt-engine`: Receipt creation, hash-chain enforcement, sequence validation, replay/duplicate rejection, and separated multi-party signatures.
- `crates/evidence-store`: Three independent evidence stores (Agent, Gateway, Provider) with snapshot export and crash-recovery semantics.
- `crates/verifier`: Independent evidence reconciliation across all three stores, inflation/omission detection, and billable settlement calculation.
- `crates/simulator`: Local Phase 1 simulator (Agent, Gateway, Provider, development-only `MockTeeMeter`, Independent Verifier) and acceptance test suite (`P1-T01` through `P1-T08` + Gateway Crash scenario).
- `migrations/001_initial_schema.sql`: PostgreSQL schema matching Part XII of the specification.

## Build, Test, and Run

```bash
cargo build --workspace
cargo test --workspace
cargo run -p vuap-simulator
```
