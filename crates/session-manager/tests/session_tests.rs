use std::thread;

use vuap_protocol::{
    Digest256, KeyPair, PricingPolicy, RequestId, RoundingMode, SessionId, SessionParameters,
    SessionStatus, MICRO_UNITS_PER_UNIT,
};
use vuap_session_manager::{ConcurrentSessionManager, SessionError, SessionManager};

fn setup_session() -> (SessionManager, SessionId) {
    let agent = KeyPair::from_seed([1u8; 32]);
    let gateway = KeyPair::from_seed([2u8; 32]);
    let meter = KeyPair::from_seed([3u8; 32]);
    let policy = PricingPolicy {
        provider_id: "provider-01".into(),
        unit_name: "tokens".into(),
        currency_code: "USD".into(),
        currency_decimals: 6,
        unit_price: 1_000,
        unit_scale: 1,
        minimum_charge: 0,
        error_charge: 0,
        bill_partial_execution: true,
        bill_undelivered: false,
        rounding_mode: RoundingMode::Floor,
    };
    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 1, 2_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: Digest256::sha256_tagged(b"P", b"p1"),
        max_budget: 5 * MICRO_UNITS_PER_UNIT,
        expiry: 2_000,
        pricing_policy_hash: policy.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"M", b"tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 1,
    });

    let mut mgr = SessionManager::new();
    mgr.create_session(auth, policy, 1_000).unwrap();
    mgr.activate_session(&session_id, 1_000).unwrap();
    (mgr, session_id)
}

#[test]
fn atomic_reservation_prevents_parallel_overspending() {
    let (mgr, session_id) = setup_session();
    let concurrent = ConcurrentSessionManager::new();
    // Move session into concurrent manager
    let record = mgr.get_session(&session_id).unwrap().clone();
    concurrent.with_lock(|m| {
        m.create_session(record.authorization, record.pricing_policy, 1_000)
            .unwrap();
        m.activate_session(&session_id, 1_000).unwrap();
    });

    // Budget is $5; spawn 5 threads each trying to reserve $3. Only 1 can succeed!
    let mut handles = Vec::new();
    for i in 0..5 {
        let cm = concurrent.clone();
        handles.push(thread::spawn(move || {
            let req_id = RequestId::derive(&session_id, &format!("req-{i}"));
            cm.with_lock(|m| m.reserve_budget(&session_id, req_id, 3 * MICRO_UNITS_PER_UNIT, 1_010))
        }));
    }

    let successes = handles
        .into_iter()
        .map(|h| h.join().unwrap().is_ok())
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1);

    let remaining =
        concurrent.with_lock(|m| m.get_session(&session_id).unwrap().available_budget());
    assert_eq!(remaining, 2 * MICRO_UNITS_PER_UNIT);
}

#[test]
fn session_lifecycle_transitions_and_expiry_enforced() {
    let (mut mgr, session_id) = setup_session();
    // Cannot jump directly from Active to Closed without Closing
    assert!(matches!(
        mgr.transition_status(&session_id, SessionStatus::Closed),
        Err(SessionError::InvalidStateTransition { .. })
    ));

    // Expired reservation rejected
    let req_id = RequestId::derive(&session_id, "late-req");
    assert!(matches!(
        mgr.reserve_budget(&session_id, req_id, 100_000, 2_000),
        Err(SessionError::SessionExpired { .. })
    ));

    mgr.transition_status(&session_id, SessionStatus::Closing)
        .unwrap();
    mgr.transition_status(&session_id, SessionStatus::Closed)
        .unwrap();
}

#[test]
fn multi_provider_session_enforces_per_provider_caps() {
    use vuap_protocol::{PricingPolicySet, ProtocolError, ProviderAllowance, ProviderPolicy};

    let agent = KeyPair::from_seed([11u8; 32]);
    let gateway = KeyPair::from_seed([12u8; 32]);
    let meter = KeyPair::from_seed([13u8; 32]);
    let pk_a = KeyPair::from_seed([14u8; 32]).public_key();
    let pk_b = KeyPair::from_seed([15u8; 32]).public_key();

    let policy_a = PricingPolicy {
        provider_id: "provider-a".into(),
        unit_name: "tokens".into(),
        currency_code: "USD".into(),
        currency_decimals: 6,
        unit_price: 1_000,
        unit_scale: 1,
        minimum_charge: 0,
        error_charge: 0,
        bill_partial_execution: true,
        bill_undelivered: false,
        rounding_mode: RoundingMode::Floor,
    };
    let mut policy_b = policy_a.clone();
    policy_b.provider_id = "provider-b".into();
    policy_b.unit_price = 2_000;

    let policy_set = PricingPolicySet::new(vec![policy_a.clone(), policy_b.clone()]).unwrap();
    let provider_policy = ProviderPolicy::new(vec![
        ProviderAllowance {
            provider_id: "provider-a".into(),
            provider_pubkey: pk_a,
            max_provider_budget: 2 * MICRO_UNITS_PER_UNIT, // $2.00 cap for A
            pricing_policy_hash: policy_a.commitment_hash(),
        },
        ProviderAllowance {
            provider_id: "provider-b".into(),
            provider_pubkey: pk_b,
            max_provider_budget: 4 * MICRO_UNITS_PER_UNIT, // $4.00 cap for B
            pricing_policy_hash: policy_b.commitment_hash(),
        },
    ])
    .unwrap();

    let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 7, 5_000);
    let auth = agent.authorize_session(SessionParameters {
        session_id,
        agent: agent.public_key(),
        gateway: gateway.public_key(),
        provider_policy_hash: provider_policy.commitment_hash(),
        max_budget: 5 * MICRO_UNITS_PER_UNIT, // $5.00 global budget
        expiry: 5_000,
        pricing_policy_hash: policy_set.commitment_hash(),
        meter_measurement: Digest256::sha256_tagged(b"M", b"tdx"),
        meter_public_key: meter.public_key(),
        settlement_interval: 60,
        dispute_window: 300,
        nonce: 7,
    });

    let mut mgr = SessionManager::new();
    mgr.create_multi_provider_session(auth, provider_policy, vec![policy_a, policy_b], 1_000)
        .unwrap();
    mgr.activate_session(&session_id, 1_000).unwrap();

    // Unauthorized provider rejected
    let r_unauth = RequestId::derive(&session_id, "r-unauth");
    assert!(matches!(
        mgr.reserve_budget_for_provider(&session_id, r_unauth, "provider-c", 500_000, 1_001),
        Err(SessionError::Protocol(ProtocolError::UnauthorizedProvider(
            _
        )))
    ));

    // Provider A reserves $1.50, then tries another $1.00 -> exceeds A's $2.00 cap even though global has $3.50 left
    let r1 = RequestId::derive(&session_id, "r1");
    let r2 = RequestId::derive(&session_id, "r2");
    mgr.reserve_budget_for_provider(&session_id, r1, "provider-a", 1_500_000, 1_001)
        .unwrap();
    assert!(matches!(
        mgr.reserve_budget_for_provider(&session_id, r2, "provider-a", 1_000_000, 1_002),
        Err(SessionError::Protocol(
            ProtocolError::ProviderBudgetExceeded { .. }
        ))
    ));

    // Provider B can still reserve $3.00 within its $4.00 cap and global $3.50 remaining
    let r3 = RequestId::derive(&session_id, "r3");
    mgr.reserve_budget_for_provider(&session_id, r3, "provider-b", 3_000_000, 1_003)
        .unwrap();
    assert_eq!(
        mgr.get_session(&session_id)
            .unwrap()
            .provider_available_budget("provider-b")
            .unwrap(),
        500_000 // global available is $0.50 < B's $1.00 remaining cap
    );
}

#[test]
fn reconciliation_at_reserved_amount_succeeds_and_clears_exposure() {
    let (mut mgr, session_id) = setup_session();
    let request_id = RequestId::derive(&session_id, "reconcile-exact");
    let reserved = 2 * MICRO_UNITS_PER_UNIT;

    mgr.reserve_budget(&session_id, request_id, reserved, 1_010)
        .unwrap();
    mgr.reconcile_reservation(&session_id, &request_id, reserved)
        .unwrap();

    let record = mgr.get_session(&session_id).unwrap();
    assert!(!record.active_reservations.contains_key(&request_id));
    assert_eq!(record.reserved_amount, 0);
    assert_eq!(record.settled_amount, reserved);
    assert_eq!(record.provider_reserved.get("provider-01"), Some(&0));
    assert_eq!(record.provider_settled.get("provider-01"), Some(&reserved));
}

#[test]
fn reconciliation_below_reserved_amount_releases_unused_exposure() {
    let (mut mgr, session_id) = setup_session();
    let request_id = RequestId::derive(&session_id, "reconcile-below");
    let reserved = 2 * MICRO_UNITS_PER_UNIT;
    let actual = 1_250_000;

    mgr.reserve_budget(&session_id, request_id, reserved, 1_010)
        .unwrap();
    mgr.reconcile_reservation(&session_id, &request_id, actual)
        .unwrap();

    let record = mgr.get_session(&session_id).unwrap();
    assert!(!record.active_reservations.contains_key(&request_id));
    assert_eq!(record.reserved_amount, 0);
    assert_eq!(record.settled_amount, actual);
    assert_eq!(record.provider_reserved.get("provider-01"), Some(&0));
    assert_eq!(record.provider_settled.get("provider-01"), Some(&actual));
    assert_eq!(record.available_budget(), 5 * MICRO_UNITS_PER_UNIT - actual);
}

#[test]
fn reconciliation_above_reserved_amount_is_atomic_and_retryable() {
    let (mut mgr, session_id) = setup_session();
    let request_id = RequestId::derive(&session_id, "reconcile-above");
    let reserved = 2 * MICRO_UNITS_PER_UNIT;

    mgr.reserve_budget(&session_id, request_id, reserved, 1_010)
        .unwrap();

    let err = mgr
        .reconcile_reservation(&session_id, &request_id, reserved + 1)
        .unwrap_err();
    assert!(matches!(
        err,
        SessionError::SettlementExceedsReservation { .. }
    ));

    let record = mgr.get_session(&session_id).unwrap();
    assert!(record.active_reservations.contains_key(&request_id));
    assert_eq!(record.reserved_amount, reserved);
    assert_eq!(record.settled_amount, 0);
    assert_eq!(record.provider_reserved.get("provider-01"), Some(&reserved));
    assert_eq!(
        record
            .provider_settled
            .get("provider-01")
            .copied()
            .unwrap_or(0),
        0
    );

    let valid_cost = 1_500_000;
    mgr.reconcile_reservation(&session_id, &request_id, valid_cost)
        .unwrap();
    let record = mgr.get_session(&session_id).unwrap();
    assert!(!record.active_reservations.contains_key(&request_id));
    assert_eq!(record.reserved_amount, 0);
    assert_eq!(record.settled_amount, valid_cost);

    assert!(matches!(
        mgr.reconcile_reservation(&session_id, &request_id, valid_cost),
        Err(SessionError::ReservationNotFound(_))
    ));
}
