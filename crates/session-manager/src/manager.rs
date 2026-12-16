use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use vuap_attestation_verifier::{AttestationError, VerifiedAttestation};
use vuap_protocol::{
    verify_session_authorization, PricingPolicy, PricingPolicySet, ProtocolError, ProviderPolicy,
    PublicKeyBytes, RequestId, SessionAuthorization, SessionId, SessionStatus,
};

use crate::error::SessionError;

/// Active budget reservation tied to a specific request and provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveReservation {
    pub provider_id: String,
    pub amount: u128,
}

/// In-memory state of an active or historical VUAP session.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub authorization: SessionAuthorization,
    pub pricing_policy: PricingPolicy,
    pub pricing_policies: HashMap<String, PricingPolicy>,
    pub provider_policy: Option<ProviderPolicy>,
    pub verified_attestation: Option<VerifiedAttestation>,
    pub status: SessionStatus,
    pub reserved_amount: u128,
    pub settled_amount: u128,
    pub provider_reserved: HashMap<String, u128>,
    pub provider_settled: HashMap<String, u128>,
    pub active_reservations: HashMap<RequestId, ActiveReservation>,
    pub created_at: u64,
}

impl SessionRecord {
    /// Returns `B - S - reserved`, the budget immediately available for new reservations.
    pub fn available_budget(&self) -> u128 {
        self.authorization
            .parameters
            .max_budget
            .saturating_sub(self.settled_amount)
            .saturating_sub(self.reserved_amount)
    }

    /// Returns remaining available budget for `provider_id`, bounded by both the
    /// per-provider allowance cap (if configured) and the global session available budget.
    pub fn provider_available_budget(&self, provider_id: &str) -> Result<u128, SessionError> {
        let global = self.available_budget();
        if let Some(pp) = &self.provider_policy {
            let allowance = pp
                .get(provider_id)
                .ok_or_else(|| ProtocolError::UnauthorizedProvider(provider_id.to_string()))?;
            let p_settled = self.provider_settled.get(provider_id).copied().unwrap_or(0);
            let p_reserved = self
                .provider_reserved
                .get(provider_id)
                .copied()
                .unwrap_or(0);
            let p_avail = allowance
                .max_provider_budget
                .saturating_sub(p_settled)
                .saturating_sub(p_reserved);
            Ok(global.min(p_avail))
        } else {
            Ok(global)
        }
    }

    /// Returns `B - S`, the remaining unspent budget excluding temporary reservations.
    pub fn unsettled_budget(&self) -> u128 {
        self.authorization
            .parameters
            .max_budget
            .saturating_sub(self.settled_amount)
    }
}

/// Manages session creation, lifecycle transitions, and atomic budget reservations.
#[derive(Debug, Default)]
pub struct SessionManager {
    sessions: HashMap<SessionId, SessionRecord>,
    used_nonces: HashSet<(PublicKeyBytes, u64)>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new session after verifying agent authorization signature,
    /// pricing policy commitment, expiry, and nonce uniqueness.
    pub fn create_session(
        &mut self,
        authorization: SessionAuthorization,
        pricing_policy: PricingPolicy,
        now: u64,
    ) -> Result<SessionId, SessionError> {
        verify_session_authorization(&authorization)?;
        pricing_policy.validate()?;

        let params = &authorization.parameters;
        if params.max_budget == 0 {
            return Err(SessionError::ZeroBudget);
        }
        if params.expiry <= now {
            return Err(SessionError::SessionExpired {
                expiry: params.expiry,
                now,
            });
        }
        let actual_policy_hash = pricing_policy.commitment_hash();
        if actual_policy_hash != params.pricing_policy_hash {
            return Err(ProtocolError::PricingPolicyMismatch {
                expected: params.pricing_policy_hash.to_hex(),
                actual: actual_policy_hash.to_hex(),
            }
            .into());
        }

        let session_id = params.session_id;
        if self.sessions.contains_key(&session_id) {
            return Err(SessionError::DuplicateSession(session_id.to_string()));
        }
        let nonce_key = (params.agent, params.nonce);
        if self.used_nonces.contains(&nonce_key) {
            return Err(SessionError::ReplayedNonce {
                agent: params.agent.to_hex(),
                nonce: params.nonce,
            });
        }

        self.used_nonces.insert(nonce_key);
        let mut pricing_policies = HashMap::new();
        pricing_policies.insert(pricing_policy.provider_id.clone(), pricing_policy.clone());
        self.sessions.insert(
            session_id,
            SessionRecord {
                authorization,
                pricing_policy,
                pricing_policies,
                provider_policy: None,
                verified_attestation: None,
                status: SessionStatus::Created,
                reserved_amount: 0,
                settled_amount: 0,
                provider_reserved: HashMap::new(),
                provider_settled: HashMap::new(),
                active_reservations: HashMap::new(),
                created_at: now,
            },
        );
        Ok(session_id)
    }

    /// Registers a multi-provider session with per-provider spending caps and pricing policies (Section 7.1).
    pub fn create_multi_provider_session(
        &mut self,
        authorization: SessionAuthorization,
        provider_policy: ProviderPolicy,
        pricing_policies_vec: Vec<PricingPolicy>,
        now: u64,
    ) -> Result<SessionId, SessionError> {
        verify_session_authorization(&authorization)?;
        let policy_set = PricingPolicySet::new(pricing_policies_vec)?;

        let params = &authorization.parameters;
        if params.max_budget == 0 {
            return Err(SessionError::ZeroBudget);
        }
        if params.expiry <= now {
            return Err(SessionError::SessionExpired {
                expiry: params.expiry,
                now,
            });
        }

        let actual_provider_hash = provider_policy.commitment_hash();
        if actual_provider_hash != params.provider_policy_hash {
            return Err(ProtocolError::FieldMismatch {
                field: "provider_policy_hash",
                expected: params.provider_policy_hash.to_hex(),
                actual: actual_provider_hash.to_hex(),
            }
            .into());
        }

        let actual_pricing_hash = policy_set.commitment_hash();
        if actual_pricing_hash != params.pricing_policy_hash {
            return Err(ProtocolError::PricingPolicyMismatch {
                expected: params.pricing_policy_hash.to_hex(),
                actual: actual_pricing_hash.to_hex(),
            }
            .into());
        }

        for allowance in &provider_policy.providers {
            let p_policy = policy_set.get(&allowance.provider_id).ok_or_else(|| {
                ProtocolError::UnauthorizedProvider(allowance.provider_id.clone())
            })?;
            let p_hash = p_policy.commitment_hash();
            if p_hash != allowance.pricing_policy_hash {
                return Err(ProtocolError::PricingPolicyMismatch {
                    expected: allowance.pricing_policy_hash.to_hex(),
                    actual: p_hash.to_hex(),
                }
                .into());
            }
        }

        let session_id = params.session_id;
        if self.sessions.contains_key(&session_id) {
            return Err(SessionError::DuplicateSession(session_id.to_string()));
        }
        let nonce_key = (params.agent, params.nonce);
        if self.used_nonces.contains(&nonce_key) {
            return Err(SessionError::ReplayedNonce {
                agent: params.agent.to_hex(),
                nonce: params.nonce,
            });
        }

        self.used_nonces.insert(nonce_key);
        let default_policy = policy_set.policies[0].clone();
        let pricing_policies = policy_set
            .policies
            .into_iter()
            .map(|p| (p.provider_id.clone(), p))
            .collect();

        self.sessions.insert(
            session_id,
            SessionRecord {
                authorization,
                pricing_policy: default_policy,
                pricing_policies,
                provider_policy: Some(provider_policy),
                verified_attestation: None,
                status: SessionStatus::Created,
                reserved_amount: 0,
                settled_amount: 0,
                provider_reserved: HashMap::new(),
                provider_settled: HashMap::new(),
                active_reservations: HashMap::new(),
                created_at: now,
            },
        );
        Ok(session_id)
    }

    /// Transitions a session from `Created` to `Active`.
    pub fn activate_session(
        &mut self,
        session_id: &SessionId,
        now: u64,
    ) -> Result<(), SessionError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?;
        if session.authorization.parameters.expiry <= now {
            return Err(SessionError::SessionExpired {
                expiry: session.authorization.parameters.expiry,
                now,
            });
        }
        validate_transition(session.status, SessionStatus::Active)?;
        session.status = SessionStatus::Active;
        Ok(())
    }

    /// Activates a session only after verifying that `attestation` cryptographically binds
    /// to the session's `session_id`, `meter_public_key`, and `meter_measurement` (`P2-T01` – `P2-T06`).
    pub fn activate_session_with_attestation(
        &mut self,
        session_id: &SessionId,
        attestation: VerifiedAttestation,
        now: u64,
    ) -> Result<(), SessionError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?;

        if session.authorization.parameters.expiry <= now {
            return Err(SessionError::SessionExpired {
                expiry: session.authorization.parameters.expiry,
                now,
            });
        }
        validate_transition(session.status, SessionStatus::Active)?;

        let params = &session.authorization.parameters;
        if attestation.session_id != params.session_id {
            return Err(AttestationError::SessionIdMismatch {
                expected: params.session_id.to_string(),
                actual: attestation.session_id.to_string(),
            }
            .into());
        }
        if attestation.meter_public_key != params.meter_public_key {
            return Err(AttestationError::MeterPublicKeyMismatch {
                expected: params.meter_public_key.to_hex(),
                actual: attestation.meter_public_key.to_hex(),
            }
            .into());
        }
        if attestation.measurement != params.meter_measurement {
            return Err(AttestationError::UnapprovedMeasurement(
                attestation.measurement.to_hex(),
            )
            .into());
        }

        session.verified_attestation = Some(attestation);
        session.status = SessionStatus::Active;
        Ok(())
    }

    /// Enforces the state machine from Section 7.2.
    pub fn transition_status(
        &mut self,
        session_id: &SessionId,
        next: SessionStatus,
    ) -> Result<(), SessionError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?;
        validate_transition(session.status, next)?;
        session.status = next;
        Ok(())
    }

    /// Atomically reserves `max_exposure` before dispatching a request (Section 7.4).
    pub fn reserve_budget(
        &mut self,
        session_id: &SessionId,
        request_id: RequestId,
        max_exposure: u128,
        now: u64,
    ) -> Result<(), SessionError> {
        let default_provider = self
            .sessions
            .get(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?
            .pricing_policy
            .provider_id
            .clone();
        self.reserve_budget_for_provider(
            session_id,
            request_id,
            &default_provider,
            max_exposure,
            now,
        )
    }

    /// Atomically reserves `max_exposure` for a specific `provider_id`, enforcing both the
    /// global session budget and any per-provider cap in `ProviderPolicy` (Section 7.1 & 7.4).
    pub fn reserve_budget_for_provider(
        &mut self,
        session_id: &SessionId,
        request_id: RequestId,
        provider_id: &str,
        max_exposure: u128,
        now: u64,
    ) -> Result<(), SessionError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?;

        if session.status != SessionStatus::Active {
            return Err(SessionError::SessionNotActive(session.status));
        }
        if session.authorization.parameters.expiry <= now {
            return Err(SessionError::SessionExpired {
                expiry: session.authorization.parameters.expiry,
                now,
            });
        }
        if session.active_reservations.contains_key(&request_id) {
            return Err(SessionError::DuplicateReservation(request_id.to_string()));
        }

        if let Some(pp) = &session.provider_policy {
            let allowance = pp
                .get(provider_id)
                .ok_or_else(|| ProtocolError::UnauthorizedProvider(provider_id.to_string()))?;
            let p_settled = session
                .provider_settled
                .get(provider_id)
                .copied()
                .unwrap_or(0);
            let p_reserved = session
                .provider_reserved
                .get(provider_id)
                .copied()
                .unwrap_or(0);
            let p_available = allowance
                .max_provider_budget
                .saturating_sub(p_settled)
                .saturating_sub(p_reserved);
            if max_exposure > p_available {
                let attempted = p_settled
                    .checked_add(p_reserved)
                    .and_then(|v| v.checked_add(max_exposure))
                    .ok_or(ProtocolError::ArithmeticOverflow)?;
                return Err(ProtocolError::ProviderBudgetExceeded {
                    provider_id: provider_id.to_string(),
                    budget: allowance.max_provider_budget,
                    attempted,
                }
                .into());
            }
        }

        let available = session.available_budget();
        if max_exposure > available {
            return Err(SessionError::InsufficientBudget {
                available,
                requested: max_exposure,
            });
        }

        session.reserved_amount = session
            .reserved_amount
            .checked_add(max_exposure)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        let entry = session
            .provider_reserved
            .entry(provider_id.to_string())
            .or_insert(0);
        *entry = entry
            .checked_add(max_exposure)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        session.active_reservations.insert(
            request_id,
            ActiveReservation {
                provider_id: provider_id.to_string(),
                amount: max_exposure,
            },
        );
        Ok(())
    }

    /// Releases a request's reservation and records its settled cost, returning unused exposure.
    pub fn reconcile_reservation(
        &mut self,
        session_id: &SessionId,
        request_id: &RequestId,
        actual_cost: u128,
    ) -> Result<(), SessionError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))?;

        let reservation = session
            .active_reservations
            .get(request_id)
            .ok_or_else(|| SessionError::ReservationNotFound(request_id.to_string()))?;
        let reservation = reservation.clone();

        if actual_cost > reservation.amount {
            return Err(SessionError::SettlementExceedsReservation {
                request_id: request_id.to_string(),
                reserved: reservation.amount,
                attempted: actual_cost,
            });
        }

        let provider_id = reservation.provider_id.clone();

        let new_reserved_amount = session
            .reserved_amount
            .checked_sub(reservation.amount)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        let new_provider_reserved = session
            .provider_reserved
            .get(&provider_id)
            .copied()
            .unwrap_or(0)
            .checked_sub(reservation.amount)
            .ok_or(ProtocolError::ArithmeticOverflow)?;

        let new_settled_amount = session
            .settled_amount
            .checked_add(actual_cost)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        let max_budget = session.authorization.parameters.max_budget;
        if new_settled_amount > max_budget {
            return Err(ProtocolError::BudgetExceeded {
                budget: max_budget,
                attempted: new_settled_amount,
            }
            .into());
        }

        let provider_cap = match &session.provider_policy {
            Some(pp) => Some(
                pp.get(&provider_id)
                    .ok_or_else(|| ProtocolError::UnauthorizedProvider(provider_id.clone()))?
                    .max_provider_budget,
            ),
            None => None,
        };
        let current_provider_settled = session
            .provider_settled
            .get(&provider_id)
            .copied()
            .unwrap_or(0);
        let new_provider_settled = current_provider_settled
            .checked_add(actual_cost)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        if let Some(provider_cap) = provider_cap {
            if new_provider_settled > provider_cap {
                return Err(ProtocolError::ProviderBudgetExceeded {
                    provider_id,
                    budget: provider_cap,
                    attempted: new_provider_settled,
                }
                .into());
            }
        }

        session.active_reservations.remove(request_id);
        session.reserved_amount = new_reserved_amount;
        session
            .provider_reserved
            .insert(provider_id.clone(), new_provider_reserved);
        session
            .provider_settled
            .insert(provider_id, new_provider_settled);
        session.settled_amount = new_settled_amount;
        Ok(())
    }

    /// Returns a read-only copy of the session record.
    pub fn get_session(&self, session_id: &SessionId) -> Result<&SessionRecord, SessionError> {
        self.sessions
            .get(session_id)
            .ok_or_else(|| SessionError::SessionNotFound(session_id.to_string()))
    }
}

/// Thread-safe wrapper for concurrent request reservation across threads.
#[derive(Debug, Clone, Default)]
pub struct ConcurrentSessionManager {
    inner: Arc<Mutex<SessionManager>>,
}

impl ConcurrentSessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_lock<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut SessionManager) -> R,
    {
        let mut guard = self.inner.lock().expect("session manager mutex poisoned");
        f(&mut guard)
    }
}

fn validate_transition(from: SessionStatus, to: SessionStatus) -> Result<(), SessionError> {
    let valid = matches!(
        (from, to),
        (SessionStatus::Created, SessionStatus::Active)
            | (SessionStatus::Active, SessionStatus::Settling)
            | (SessionStatus::Active, SessionStatus::Closing)
            | (SessionStatus::Settling, SessionStatus::Active)
            | (SessionStatus::Settling, SessionStatus::Closing)
            | (SessionStatus::Closing, SessionStatus::Disputed)
            | (SessionStatus::Closing, SessionStatus::Closed)
            | (SessionStatus::Disputed, SessionStatus::Closing)
    );
    if valid {
        Ok(())
    } else {
        Err(SessionError::InvalidStateTransition { from, to })
    }
}

#[cfg(test)]
mod tests {
    use super::{ActiveReservation, SessionError, SessionManager};
    use vuap_attestation_verifier::{AttestationError, VerifiedAttestation};
    use vuap_protocol::{
        Digest256, KeyPair, PricingPolicy, PricingPolicySet, ProtocolError, ProviderAllowance,
        ProviderPolicy, RequestId, RoundingMode, SessionId, SessionParameters, SessionStatus,
        MICRO_UNITS_PER_UNIT,
    };
    use vuap_tee_meter::TeePlatform;

    fn setup_multi_provider_session() -> (SessionManager, SessionId) {
        let agent = KeyPair::from_seed([21u8; 32]);
        let gateway = KeyPair::from_seed([22u8; 32]);
        let meter = KeyPair::from_seed([23u8; 32]);
        let pk_a = KeyPair::from_seed([24u8; 32]).public_key();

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
        let policy_set = PricingPolicySet::new(vec![policy_a.clone()]).unwrap();
        let provider_policy = ProviderPolicy::new(vec![ProviderAllowance {
            provider_id: "provider-a".into(),
            provider_pubkey: pk_a,
            max_provider_budget: 2 * MICRO_UNITS_PER_UNIT,
            pricing_policy_hash: policy_a.commitment_hash(),
        }])
        .unwrap();

        let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 21, 5_000);
        let auth = agent.authorize_session(SessionParameters {
            session_id,
            agent: agent.public_key(),
            gateway: gateway.public_key(),
            provider_policy_hash: provider_policy.commitment_hash(),
            max_budget: 5 * MICRO_UNITS_PER_UNIT,
            expiry: 5_000,
            pricing_policy_hash: policy_set.commitment_hash(),
            meter_measurement: Digest256::sha256_tagged(b"M", b"tdx"),
            meter_public_key: meter.public_key(),
            settlement_interval: 60,
            dispute_window: 300,
            nonce: 21,
        });

        let mut mgr = SessionManager::new();
        mgr.create_multi_provider_session(auth, provider_policy, vec![policy_a], 1_000)
            .unwrap();
        mgr.activate_session(&session_id, 1_000).unwrap();
        (mgr, session_id)
    }

    #[test]
    fn activate_session_with_attestation_binds_key_measurement_and_session() {
        let agent = KeyPair::from_seed([31u8; 32]);
        let gateway = KeyPair::from_seed([32u8; 32]);
        let meter_pub = KeyPair::from_seed([33u8; 32]).public_key();
        let wrong_meter_pub = KeyPair::from_seed([34u8; 32]).public_key();
        let measurement = Digest256::sha256_tagged(b"M", b"tdx-prod");

        let policy = PricingPolicy {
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

        let session_id = SessionId::derive(&agent.public_key(), &gateway.public_key(), 31, 5_000);
        let auth = agent.authorize_session(SessionParameters {
            session_id,
            agent: agent.public_key(),
            gateway: gateway.public_key(),
            provider_policy_hash: Digest256::sha256_tagged(b"PP", b"default"),
            max_budget: 5 * MICRO_UNITS_PER_UNIT,
            expiry: 5_000,
            pricing_policy_hash: policy.commitment_hash(),
            meter_measurement: measurement,
            meter_public_key: meter_pub,
            settlement_interval: 60,
            dispute_window: 300,
            nonce: 31,
        });

        let mut mgr = SessionManager::new();
        mgr.create_session(auth, policy, 1_000).unwrap();

        let bad_attestation = VerifiedAttestation {
            platform: TeePlatform::IntelTdx,
            session_id,
            measurement,
            runtime_measurement: Digest256([0xBB; 32]),
            meter_public_key: wrong_meter_pub,
            session_challenge: Digest256([0xCC; 32]),
            quote_digest: Digest256([0xDD; 32]),
            verified_at: 1_000,
        };

        let err = mgr
            .activate_session_with_attestation(&session_id, bad_attestation, 1_000)
            .unwrap_err();
        assert!(matches!(
            err,
            SessionError::Attestation(AttestationError::MeterPublicKeyMismatch { .. })
        ));
        assert_eq!(
            mgr.get_session(&session_id).unwrap().status,
            SessionStatus::Created
        );

        let good_attestation = VerifiedAttestation {
            platform: TeePlatform::IntelTdx,
            session_id,
            measurement,
            runtime_measurement: Digest256([0xBB; 32]),
            meter_public_key: meter_pub,
            session_challenge: Digest256([0xCC; 32]),
            quote_digest: Digest256([0xDD; 32]),
            verified_at: 1_000,
        };

        mgr.activate_session_with_attestation(&session_id, good_attestation, 1_000)
            .unwrap();
        let record = mgr.get_session(&session_id).unwrap();
        assert_eq!(record.status, SessionStatus::Active);
        assert!(record.verified_attestation.is_some());
    }

    #[test]
    fn failed_provider_cap_check_does_not_mutate_balances() {
        let (mut mgr, session_id) = setup_multi_provider_session();
        let request_id = RequestId::derive(&session_id, "provider-cap-failure");
        let cap = 2 * MICRO_UNITS_PER_UNIT;
        let reserved = 500_000;

        {
            let record = mgr.sessions.get_mut(&session_id).unwrap();
            record.settled_amount = cap;
            record.reserved_amount = reserved;
            record
                .provider_settled
                .insert("provider-a".to_string(), cap);
            record
                .provider_reserved
                .insert("provider-a".to_string(), reserved);
            record.active_reservations.insert(
                request_id,
                ActiveReservation {
                    provider_id: "provider-a".to_string(),
                    amount: reserved,
                },
            );
        }

        let before = {
            let record = mgr.sessions.get(&session_id).unwrap();
            (
                record.authorization.clone(),
                record.pricing_policy.clone(),
                record.pricing_policies.clone(),
                record.provider_policy.clone(),
                record.status,
                record.reserved_amount,
                record.settled_amount,
                record.provider_reserved.clone(),
                record.provider_settled.clone(),
                record.active_reservations.clone(),
                record.created_at,
            )
        };

        let err = mgr
            .reconcile_reservation(&session_id, &request_id, reserved)
            .unwrap_err();
        assert!(matches!(
            err,
            SessionError::Protocol(ProtocolError::ProviderBudgetExceeded { .. })
        ));

        let after = {
            let record = mgr.sessions.get(&session_id).unwrap();
            (
                record.authorization.clone(),
                record.pricing_policy.clone(),
                record.pricing_policies.clone(),
                record.provider_policy.clone(),
                record.status,
                record.reserved_amount,
                record.settled_amount,
                record.provider_reserved.clone(),
                record.provider_settled.clone(),
                record.active_reservations.clone(),
                record.created_at,
            )
        };
        assert_eq!(after, before);
    }
}