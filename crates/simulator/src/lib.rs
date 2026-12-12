pub mod mock_tee;

use vuap_evidence_store::{
    AgentEvidenceRecord, AgentEvidenceStore, GatewayEvidenceRecord, GatewayEvidenceStore,
    IndependentEvidenceStore, ProviderEvidenceRecord, ProviderEvidenceStore,
};
use vuap_protocol::{
    format_base_units, DeliveryStatus, Digest256, ExecutionStatus, KeyPair, PricingPolicy,
    ProviderBillingClaim, RequestId, RoundingMode, SessionId, SessionParameters, SessionStatus,
    SignatureBytes, MICRO_UNITS_PER_UNIT, SIG_PROVIDER_CLAIM,
};
use vuap_receipt_engine::{
    acknowledge_as_agent, sign_as_gateway, sign_as_provider, ReceiptEngine, ReceiptError,
};
use vuap_session_manager::SessionManager;
use vuap_verifier::{IndependentVerifier, ReconciliationReport};

use crate::mock_tee::DevelopmentMockTeeMeter;

/// Structured output returned by the Phase 1 milestone simulator.
#[derive(Debug, Clone)]
pub struct MilestoneSimulationOutput {
    pub session_status: SessionStatus,
    pub total_authorized_budget: u128,
    pub total_reserved_budget: u128,
    pub gateway_crashed: bool,
    pub duplicate_rejected: bool,
    pub tampered_rejected: bool,
    pub cross_session_replay_rejected: bool,
    pub report: ReconciliationReport,
}

/// Executes the Phase 1 First Milestone Demonstration (Part XVII Section 30):
///
/// 1. Agent authorizes a $10.00 session.
/// 2. Provider processes 20 requests.
/// 3. Development Mock TEE Meter generates signed, hash-chained receipts.
/// 4. Agent, Gateway, and Provider maintain independent evidence.
/// 5. Three provider receipts contain deliberately inflated billing claims (seq 4, 11, 17).
/// 6. Two agent acknowledgements are missing (seq 19, 20).
/// 7. Gateway crashes.
/// 8. Verifier reconstructs available evidence from Agent + Provider stores.
/// 9. Valid billable usage is calculated.
/// 10. Duplicate and inconsistent records are rejected.
pub fn run_phase1_milestone_simulation() -> MilestoneSimulationOutput {
    let agent_key = KeyPair::from_seed([0x11; 32]);
    let gateway_key = KeyPair::from_seed([0x22; 32]);
    let provider_key = KeyPair::from_seed([0x33; 32]);
    let meter_key = KeyPair::from_seed([0x44; 32]);

    let mut mock_tee = DevelopmentMockTeeMeter::new(meter_key, "dev-mock-tdx-phase1");

    let policy = PricingPolicy {
        provider_id: "provider-01".to_string(),
        unit_name: "tokens".to_string(),
        currency_code: "USD".to_string(),
        currency_decimals: 6,
        unit_price: 1_000, // $0.001 per token
        unit_scale: 1,
        minimum_charge: 0,
        error_charge: 0,
        bill_partial_execution: true,
        bill_undelivered: false,
        rounding_mode: RoundingMode::Floor,
    };

    let now = 1_797_070_000u64;
    let expiry = now + 3_600;
    let authorized_budget = 10 * MICRO_UNITS_PER_UNIT; // $10.00
    let session_id = SessionId::derive(&agent_key.public_key(), &gateway_key.public_key(), 1, expiry);

    let params = SessionParameters {
        session_id,
        agent: agent_key.public_key(),
        gateway: gateway_key.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"PROVIDER_POLICY", b"provider-01"),
        max_budget: authorized_budget,
        expiry,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: mock_tee.measurement(),
        meter_public_key: mock_tee.public_key(),
        settlement_interval: 300,
        dispute_window: 3600,
        nonce: 1,
    };
    let auth = agent_key.authorize_session(params.clone());

    let mut session_mgr = SessionManager::new();
    session_mgr
        .create_session(auth.clone(), policy.clone(), now)
        .expect("session creation succeeds");
    session_mgr
        .activate_session(&session_id, now)
        .expect("session activation succeeds");

    let mut gateway_receipt_engine = ReceiptEngine::new();
    gateway_receipt_engine.init_session(session_id);

    let mut agent_store = AgentEvidenceStore::new();
    let mut gateway_store = GatewayEvidenceStore::new();
    let mut provider_store = ProviderEvidenceStore::new();

    agent_store.register_session(auth, policy.clone());
    gateway_store.register_session(session_id);
    provider_store.register_session(session_id);

    let per_request_reservation = 400_000u128; // $0.40 max exposure per request
    let mut total_reserved_budget = 0u128;
    let inflated_sequences = [4u64, 11, 17];
    let missing_ack_sequences = [19u64, 20];

    let mut duplicate_rejected = false;
    let mut tampered_rejected = false;
    let mut cross_session_replay_rejected = false;

    for seq in 1..=20u64 {
        let req_id = RequestId::derive(&session_id, &format!("milestone-req-{seq}"));
        let req_ts = now + seq;

        // Gateway reserves budget before dispatching
        session_mgr
            .reserve_budget(&session_id, req_id, per_request_reservation, req_ts)
            .expect("budget reservation succeeds");
        total_reserved_budget += per_request_reservation;

        let req_hash =
            Digest256::sha256_tagged(b"REQUEST", format!("prompt-{seq}").as_bytes());
        let res_hash =
            Digest256::sha256_tagged(b"RESPONSE", format!("completion-{seq}").as_bytes());

        // Provider executes 250 tokens ($0.25) per request inside TEE Meter boundary
        let mut receipt = mock_tee
            .meter_and_sign(
                session_id,
                req_id,
                "provider-01",
                "gateway-01",
                req_hash,
                res_hash,
                &policy,
                250,
                ExecutionStatus::Completed,
                req_ts,
            )
            .expect("mock TEE metering succeeds");

        sign_as_provider(&mut receipt, &provider_key).expect("provider signs receipt");

        // Gateway validates and accepts the receipt
        gateway_receipt_engine
            .accept_receipt(&params, &policy, &receipt)
            .expect("gateway accepts valid receipt");

        // Test duplicate rejection on sequence 1
        if seq == 1 {
            duplicate_rejected = matches!(
                gateway_receipt_engine.accept_receipt(&params, &policy, &receipt),
                Err(ReceiptError::DuplicateSequence { sequence: 1, .. })
            );

            // Test tampered receipt rejection
            let mut tampered = receipt.clone();
            tampered.body.response_hash = Digest256::sha256_tagged(b"RESPONSE", b"forged");
            tampered_rejected = tampered.verify_meter_signature().is_err();

            // Test cross-session replay rejection
            let other_session =
                SessionId::derive(&agent_key.public_key(), &gateway_key.public_key(), 999, expiry);
            let mut other_params = params.clone();
            other_params.session_id = other_session;
            let mut other_engine = ReceiptEngine::new();
            cross_session_replay_rejected = matches!(
                other_engine.accept_receipt(&other_params, &policy, &receipt),
                Err(ReceiptError::SessionBindingMismatch { .. })
            );
        }

        // Provider builds independent billing claim (inflated on 3 requests)
        let is_inflated = inflated_sequences.contains(&seq);
        let claimed_qty = if is_inflated { 600 } else { 250 };
        let claimed_cost = if is_inflated { 600_000 } else { 250_000 };
        let mut claim = ProviderBillingClaim {
            session_id,
            request_id: req_id,
            sequence: seq,
            provider_id: "provider-01".to_string(),
            receipt_hash: receipt.receipt_hash,
            claimed_quantity: claimed_qty,
            claimed_total_cost: claimed_cost,
            provider_signature: SignatureBytes([0u8; 64]),
        };
        claim.provider_signature =
            provider_key.sign_domain(SIG_PROVIDER_CLAIM, &claim.canonical_payload());

        provider_store
            .record_evidence(
                &session_id,
                ProviderEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-01".to_string(),
                    request_hash: req_hash,
                    response_hash: res_hash,
                    execution_status: ExecutionStatus::Completed,
                    receipt: receipt.clone(),
                    billing_claim: claim,
                    recorded_at: req_ts,
                },
            )
            .expect("provider records evidence");

        // Gateway delivers and signs; requests 19 & 20 fail to obtain agent ack before crash
        let ack_missing = missing_ack_sequences.contains(&seq);
        let delivery = if ack_missing {
            DeliveryStatus::Pending
        } else {
            DeliveryStatus::Delivered
        };
        sign_as_gateway(&mut receipt, &gateway_key, delivery).expect("gateway signs receipt");

        let ack = if ack_missing {
            None
        } else {
            let a = acknowledge_as_agent(&mut receipt, &agent_key, req_ts + 1)
                .expect("agent acknowledges receipt");
            session_mgr
                .reconcile_reservation(&session_id, &req_id, receipt.body.usage.total_cost)
                .expect("reconcile reservation succeeds");
            Some(a)
        };

        gateway_store
            .record_evidence(
                &session_id,
                GatewayEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    provider_id: "provider-01".to_string(),
                    request_hash: req_hash,
                    response_hash: if ack_missing { None } else { Some(res_hash) },
                    reserved_amount: per_request_reservation,
                    delivery_status: receipt.delivery_status,
                    receipt: Some(receipt.clone()),
                    recorded_at: req_ts,
                },
            )
            .expect("gateway records evidence");

        agent_store
            .record_evidence(
                &session_id,
                AgentEvidenceRecord {
                    request_id: req_id,
                    sequence: seq,
                    request_hash: req_hash,
                    response_hash: if ack_missing { None } else { Some(res_hash) },
                    receipt: if ack_missing { None } else { Some(receipt) },
                    acknowledgement: ack,
                    recorded_at: req_ts + 1,
                },
            )
            .expect("agent records evidence");
    }

    // Step 7: Gateway crashes! Volatile state is lost.
    gateway_store.simulate_crash();
    session_mgr
        .transition_status(&session_id, SessionStatus::Closing)
        .expect("transition to closing");

    let agent_snapshot = agent_store
        .export_snapshot(&session_id)
        .expect("agent evidence survives gateway crash");
    let gateway_snapshot = gateway_store.export_snapshot(&session_id).ok();
    let provider_snapshot = provider_store
        .export_snapshot(&session_id)
        .expect("provider evidence survives gateway crash");

    let verifier = IndependentVerifier::new();
    let report = verifier
        .reconcile_session(
            &agent_snapshot,
            gateway_snapshot.as_ref(),
            Some(&provider_snapshot),
            &provider_key.public_key(),
        )
        .expect("reconciliation succeeds from independent stores");

    // If disputed usage exists, session enters DISPUTED state awaiting resolution
    if report.disputed_usage > 0 {
        session_mgr
            .transition_status(&session_id, SessionStatus::Disputed)
            .expect("transition to disputed");
    }

    let final_status = session_mgr
        .get_session(&session_id)
        .expect("session exists")
        .status;

    MilestoneSimulationOutput {
        session_status: final_status,
        total_authorized_budget: authorized_budget,
        total_reserved_budget,
        gateway_crashed: gateway_store.is_crashed(),
        duplicate_rejected,
        tampered_rejected,
        cross_session_replay_rejected,
        report,
    }
}

/// Formats micro-USD (`decimals = 6`) as `$X.YYYYYY`.
pub fn fmt_usd(micro_usd: u128) -> String {
    format!("${}", format_base_units(micro_usd, 6))
}
