# VUAP Cryptographic Design

## 1. Domain-Separated Signatures & Digests

All hashes use SHA-256 (`Digest256`) with explicit ASCII domain tags to eliminate cross-protocol or cross-role signature confusion:

| Purpose | Domain Tag |
| :--- | :--- |
| Session Genesis Hash | `VUAP:GENESIS:v1` |
| Session Authorization | `VUAP:SESSION_AUTH:v1` |
| TEE Meter Receipt Signature | `VUAP:METER_RECEIPT:v1` |
| Provider Receipt Signature | `VUAP:PROVIDER_RECEIPT:v1` |
| Gateway Receipt Signature | `VUAP:GATEWAY_RECEIPT:v1` |
| Agent Delivery Acknowledgement | `VUAP:AGENT_ACK:v1` |
| Provider Billing Claim | `VUAP:PROVIDER_CLAIM:v1` |
| TDX `REPORTDATA` Commitment | `VUAP:TDX:REPORT_DATA:v1` |
| TDX Platform Quote Signature | `VUAP:TDX:QUOTE_SIG:v1` |
| Development Mock Quote Signature | `VUAP:DEV_MOCK:QUOTE_SIG:DO_NOT_TRUST_IN_PROD` |
| Attestation Quote Digest | `VUAP:ATTESTATION_QUOTE:v1` |

## 2. Ephemeral Key Isolation & Attestation Binding

1. **Per-Session Ephemeral Keys:** When `TeeMeter::initialize_session` runs, a fresh 32-byte Ed25519 keypair is generated from OS CSPRNG inside `EnclaveSessionState`. The private key exposes no getter, serialization, or clone implementation.
2. **Cryptographic Quote Binding:** `QuoteReportData` commits canonically to:
   - `session_id`
   - `meter_public_key` (the enclave-generated ephemeral public key)
   - `session_challenge` (verifier freshness nonce)
   - `runtime_config_hash`
3. **Activation Enforcement:** `SessionManager::activate_session_with_attestation` verifies that `VerifiedAttestation` matches the session's `session_id`, `meter_public_key`, and `meter_measurement` before transitioning the session from `Created` to `Active`.
4. **Production vs. Development Isolation:** `AttestationPolicy::production` hard-rejects any quote with `TeePlatform::DevelopmentMock` (`AttestationError::MockAttestationNotAllowed`), even if its measurement and signer were added to a registry.

## 3. Deterministic Integer Financial Arithmetic

- All monetary quantities and unit prices are represented in integer micro-units (`u128` / `u64`), with zero floating-point operations.
- Checked arithmetic (`checked_add`, `checked_mul`, `checked_sub`) prevents overflow across budget reservations, settlements, and multi-provider caps.