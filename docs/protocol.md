# VUAP Protocol Specification Mapping (Phase 1.1)

## Session Model & Multi-Provider Policies

A session is bounded by `SessionParameters` and signed by the agent (`SessionAuthorization`):

- Global budget `max_budget` in exact `u128` base units (`MICRO_UNITS_PER_UNIT = 1_000_000` for USD micro-units).
- Optional `ProviderPolicy` specifying per-provider `ProviderAllowance` (`provider_id`, `provider_pubkey`, `max_provider_budget`, `pricing_policy_hash`), committed via `provider_policy_hash`.
- `PricingPolicySet` (or single `PricingPolicy`) committed via `pricing_policy_hash`.

Before dispatching a request, `SessionManager::reserve_budget_for_provider` atomically verifies:
1. Session is `Active` and `now < expiry`.
2. `settled_amount + reserved_amount + max_exposure <= max_budget`.
3. If `ProviderPolicy` is configured, `provider_settled[p] + provider_reserved[p] + max_exposure <= max_provider_budget`.

## Receipt Lifecycle & Hash Chain

Each receipt splits into:
- **`ReceiptBody`** (immutable): `protocol`, `version`, `session_id`, `request_id`, `sequence` (1-indexed), `provider_id`, `gateway_id`, `request_hash`, `response_hash`, `meter` (`measurement`, `attestation_ref`, `meter_public_key`), `usage`, `execution_status`, `timestamp`, `previous_receipt_hash`, and optional `stream_chunk`.
- **`UsageReceipt`** (envelope): `body`, `receipt_hash`, `delivery_status`, `state`, `meter_signature`, `provider_signature`, `gateway_signature`, and `agent_acknowledgement`.

Chain link rule:
- Sequence 1 links to `genesis_receipt_hash(session_id) = SHA256("VUAP:CHAIN_GENESIS:v1" || session_id)`.
- Sequence `i > 1` links to `receipt[i - 1].receipt_hash`.

## Billing Rules (`BillingCalculator`)

All financial math uses checked `u128` arithmetic (no floating-point types):
- `Completed`: `max(scaled_cost, minimum_charge)`.
- `Partial`: `scaled_cost` if `bill_partial_execution == true`, else `0`.
- `Error`: `error_charge`.
- `Failed`: `0` (never billed, and requires no delivery acknowledgement).
- Delivery gating: when `bill_undelivered == false`, metered receipts (`total_cost > 0`) lacking a valid `AgentAcknowledgement` are held in `disputed_usage` rather than `verified_billable_usage`.

## Streaming Chunk Receipts

Streamed responses emit per-chunk `UsageReceipt`s carrying `StreamChunkMetadata { stream_id, chunk_index, is_final_chunk }`. `validate_stream_chunks` enforces `chunk_index = 0, 1, 2, ...` with no gaps, no provider switches mid-stream, and no chunks after `is_final_chunk = true`.
