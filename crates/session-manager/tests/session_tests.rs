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

    let remaining = concurrent.with_lock(|m| m.get_session(&session_id).unwrap().available_budget());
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
