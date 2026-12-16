# VUAP Architecture Overview

## 1. System Components

VUAP (Verifiable Usage Accounting Protocol) separates session authorization, hardware-backed usage metering, off-chain evidence persistence, and dispute reconciliation across independent trust boundaries:

1. **`vuap-protocol` (`crates/protocol`)**
   - Defines canonical deterministic binary encoding (`CanonicalEncode`), SHA-256 digests (`Digest256`), domain-separated Ed25519 signatures, integer-only `BillingCalculator`, `SessionAuthorization`, `ProviderPolicy`, and `UsageReceipt`.
2. **`vuap-tee-meter` (`crates/tee-meter`)**
   - Hardware-agnostic TEE metering runtime (`TeeMeter<B: TeePlatformBackend>`).
   - Generates ephemeral session-bound Ed25519 signing keypairs strictly inside the enclave boundary (`EnclaveSessionState`), sealing private key material away from host memory.
   - Supports Intel TDX hardware quote generation (`IntelTdxQuoteBackend`) alongside an explicitly isolated `DevelopmentMockTeeBackend` for local testing.
   - Enforces session expiry and explicit session revocation prior to signing hash-chained usage receipts.
3. **`vuap-attestation-verifier` (`crates/attestation-verifier`)**
   - Validates remote attestation quotes (`RemoteAttestationQuote`) against a `MeasurementRegistry` (approved `MRTD` allowlist, `RTMR` allowlist, revoked measurement list, and trusted platform signer keys).
   - Enforces `AttestationPolicy::production`, which unconditionally rejects `TeePlatform::DevelopmentMock` quotes.
4. **`vuap-session-manager` (`crates/session-manager`)**
   - Manages session creation, replay-protected nonces, lifecycle state transitions, atomic per-request budget reservations, and attestation-bound activation (`activate_session_with_attestation`).
5. **`vuap-receipt-engine` (`crates/receipt-engine`)**
   - Validates monotonic receipt sequences (`1..=N`), hash-chain continuity anchored to `genesis_receipt_hash(session_id)`, streaming chunk continuity, multi-party signatures, and pricing policy conformance.
6. **`vuap-evidence-store` (`crates/evidence-store`)**
   - Independent evidence stores for Agent, Gateway, and Provider (in-memory, crash-tolerant append-only JSONL file stores, and PostgreSQL schema/SQL builders).
7. **`vuap-verifier` (`crates/verifier`)**
   - Reconciles surviving evidence across Agent, Gateway, and Provider snapshots without trusting any single off-chain party, isolating disputed/unacknowledged usage and rejecting inflated provider billing claims.

## 2. Phase 2 TEE Trust Boundary

```text
+-------------------------------------------------------------------+
| Host Environment (Untrusted Provider / Gateway Infrastructure)    |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  | Intel TDX Confidential VM / Enclave (TeeMeter)              |  |
|  |                                                             |  |
|  |  - Ephemeral Ed25519 SigningKey (non-exportable, per-sess)  |  |
|  |  - Sealed PricingPolicy, SessionId, Expiry, Revocation flag |  |
|  |  - Monotonic Sequence Counter & Last Receipt Hash           |  |
|  |  - TDREPORT -> QuoteReportData(session_id, pubkey, nonce)   |  |
|  +-------------------------------------------------------------+  |
|          | RemoteAttestationQuote             | UsageReceipt      |
+----------|------------------------------------|-------------------+
           v                                    v
+-----------------------+            +------------------------------+
| AttestationVerifier   |            | ReceiptEngine & Verifier     |
| - Platform Sig Check  |            | - Chain & Policy Validation  |
| - MRTD/RTMR Allowlist |            | - 3-Store Reconciliation     |
| - Revocation Registry |            +------------------------------+
+-----------------------+