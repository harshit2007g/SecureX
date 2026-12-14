# VUAP Architecture (Phase 1.1 Implementation)

## Overview

VUAP (Verifiable Usage Accounting Protocol) decouples request routing, hardware-backed metering, payment authorization, independent evidence maintenance, and dispute/settlement verification so no single off-chain party holds unilateral billing authority.

## Implemented Workspace Crates (Phase 1 / 1.1)

- `vuap-protocol` (`crates/protocol`): Deterministic canonical binary encoding, Ed25519 + SHA-256 primitives, `SessionParameters`, `ProviderPolicy`, `PricingPolicy` / `PricingPolicySet`, `ReceiptBody`, `UsageReceipt`, `StreamChunkMetadata`, and integer-only `BillingCalculator`.
- `vuap-session-manager` (`crates/session-manager`): Session lifecycle state machine (`Created -> Active -> Settling -> Closing -> Disputed -> Closed`), nonce replay protection, and atomic global + per-provider budget reservation/release (`ConcurrentSessionManager`).
- `vuap-receipt-engine` (`crates/receipt-engine`): Receipt construction, multi-party domain-separated signing, hash-chain and sequence continuity enforcement, duplicate/replay rejection, and streaming chunk continuity validation.
- `vuap-evidence-store` (`crates/evidence-store`): Three physically separate evidence stores (`AgentEvidenceStore`, `GatewayEvidenceStore`, `ProviderEvidenceStore`), durable file-backed persistence (`FileBackedAgentStore`, `FileBackedGatewayStore`, `FileBackedProviderStore`), and parameterized PostgreSQL SQL generation (`sql.rs` + `PostgresRepository`) aligned with `migrations/001_initial_schema.sql`.
- `vuap-verifier` (`crates/verifier`): `IndependentVerifier` for cross-store chain reconstruction, inflation/omission/unacknowledged-delivery detection, and single-/multi-provider settlement reconciliation.
- `vuap-simulator` (`crates/simulator`): Local end-to-end simulation binary featuring `DevelopmentMockTeeMeter` (non-hardware simulator for Phase 1/1.1 only).

## Trust Boundaries & Current Limitations

- **Development Mock TEE**: `DevelopmentMockTeeMeter` runs in standard host memory and does not provide Intel TDX hardware isolation or remote attestation quote verification (deferred to Phase 2).
- **Merkle Checkpoints & On-Chain Settlement**: Merkle checkpoint trees, bonded disputes (Phase 3), Ethereum contracts (Phase 4), and x402 gateway integration (Phase 5) are not yet implemented.
- **Database Persistence**: Deterministic SQL generation and `PostgresRepository` are implemented and schema-tested; live PostgreSQL execution tests require `DATABASE_URL`.
