use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use vuap_protocol::{
    verify_session_authorization, PricingPolicy, ProtocolError, PublicKeyBytes, RequestId,
    SessionAuthorization, SessionId, SessionStatus,
};

use crate::error::SessionError;

/// In-memory state of an active or historical VUAP session.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub authorization: SessionAuthorization,
    pub pricing_policy: PricingPolicy,
    pub status: SessionStatus,
    pub reserved_amount: u128,
    pub settled_amount: u128,
    pub active_reservations: HashMap<RequestId, u128>,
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
        self.sessions.insert(
            session_id,
            SessionRecord {
                authorization,
                pricing_policy,
                status: SessionStatus::Created,
                reserved_amount: 0,
                settled_amount: 0,
                active_reservations: HashMap::new(),
                created_at: now,
            },
        );
        Ok(session_id)
    }

    /// Transitions a session from `Created` to `Active`.
    pub fn activate_session(&mut self, session_id: &SessionId, now: u64) -> Result<(), SessionError> {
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
        session.active_reservations.insert(request_id, max_exposure);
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

        let reserved = session
            .active_reservations
            .remove(request_id)
            .ok_or_else(|| SessionError::ReservationNotFound(request_id.to_string()))?;

        session.reserved_amount = session
            .reserved_amount
            .checked_sub(reserved)
            .ok_or(ProtocolError::ArithmeticOverflow)?;

        let new_settled = session
            .settled_amount
            .checked_add(actual_cost)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        let max_budget = session.authorization.parameters.max_budget;
        if new_settled > max_budget {
            return Err(ProtocolError::BudgetExceeded {
                budget: max_budget,
                attempted: new_settled,
            }
            .into());
        }
        session.settled_amount = new_settled;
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
