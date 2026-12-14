# VUAP Cryptographic Design (Phase 1.1)

## Primitives

- **Signatures**: Ed25519 (`ed25519-dalek` v2) for all off-chain participant authorizations, metering receipts, billing claims, and delivery acknowledgements.
- **Hashing**: SHA-256 (`sha2` v0.10) with explicit length-prefixed domain separation tags (`Digest256::sha256_tagged`).

## Canonical Encoding (`CanonicalEncode`)

Signed and hashed payloads are never serialized as uncanonical JSON. `CanonicalEncode` produces deterministic byte streams:
- `u8`, `bool` (`0x00` / `0x01`): 1 byte
- `u32`, `u64`, `u128`: big-endian fixed width
- `[u8]`, `String`: `u32` big-endian length prefix followed by raw bytes
- `Digest256`, `PublicKeyBytes`: fixed 32 bytes; `SignatureBytes`: fixed 64 bytes
- `Option<T>`: `0x00` for `None`, `0x01 || encode(T)` for `Some(T)`

## Domain Separation Tags

Every hash and signature includes a length-prefixed domain tag to prevent cross-protocol and cross-role replay attacks:

| Purpose | Tag |
|---|---|
| Chain genesis link | `VUAP:CHAIN_GENESIS:v1` |
| Receipt body digest | `VUAP:RECEIPT_BODY:v1` |
| Session ID derivation | `VUAP:SESSION_ID:v1` |
| Request ID derivation | `VUAP:REQUEST_ID:v1` |
| Pricing policy commitment | `VUAP:PRICING_POLICY:v1` |
| Pricing policy set commitment | `VUAP:PRICING_POLICY_SET:v1` |
| Provider policy commitment | `VUAP:PROVIDER_POLICY:v1` |
| Agent session authorization | `VUAP:SIG:SESSION_AUTH:v1` |
| TEE Meter receipt signature | `VUAP:SIG:METER_RECEIPT:v1` |
| Provider receipt attestation | `VUAP:SIG:PROVIDER_RECEIPT:v1` |
| Provider billing claim | `VUAP:SIG:PROVIDER_CLAIM:v1` |
| Gateway routing/delivery record | `VUAP:SIG:GATEWAY_RECEIPT:v1` |
| Agent delivery acknowledgement | `VUAP:SIG:AGENT_ACK:v1` |
