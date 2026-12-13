use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use vuap_protocol::{
    AgentAcknowledgement, DeliveryStatus, Digest256, ExecutionStatus, PricingPolicy,
    ProviderBillingClaim, ProviderPolicy, RequestId, SessionAuthorization, SessionId, UsageReceipt,
};

use crate::error::EvidenceError;

/// Authenticated export interface implemented by all three independent participant stores.
pub trait IndependentEvidenceStore {
    type Record;
    type Snapshot: Serialize;

    fn store_name(&self) -> &'static str;
    fn record_count(&self, session_id: &SessionId) -> usize;
    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError>;

    fn export_snapshot_json(&self, session_id: &SessionId) -> Result<String, EvidenceError> {
        let snapshot = self.export_snapshot(session_id)?;
        serde_json::to_string_pretty(&snapshot)
            .map_err(|e| EvidenceError::Serialization(e.to_string()))
    }
}

/// Agent-side evidence for a single request/response (Section 16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEvidenceRecord {
    pub request_id: RequestId,
    pub sequence: u64,
    pub request_hash: Digest256,
    pub response_hash: Option<Digest256>,
    pub receipt: Option<UsageReceipt>,
    pub acknowledgement: Option<AgentAcknowledgement>,
    pub recorded_at: u64,
}

/// Exportable snapshot of Agent evidence for independent verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEvidenceSnapshot {
    pub session_authorization: SessionAuthorization,
    pub pricing_policy: PricingPolicy,
    #[serde(default)]
    pub provider_policy: Option<ProviderPolicy>,
    #[serde(default)]
    pub extra_pricing_policies: BTreeMap<String, PricingPolicy>,
    pub records: Vec<AgentEvidenceRecord>,
}

#[derive(Debug, Clone)]
struct AgentSessionBucket {
    session_authorization: SessionAuthorization,
    pricing_policy: PricingPolicy,
    provider_policy: Option<ProviderPolicy>,
    extra_pricing_policies: BTreeMap<String, PricingPolicy>,
    records: BTreeMap<u64, AgentEvidenceRecord>,
    seen_requests: HashSet<RequestId>,
}

/// Independent evidence store owned and operated by the AI Agent.
#[derive(Debug, Default)]
pub struct AgentEvidenceStore {
    sessions: HashMap<SessionId, AgentSessionBucket>,
}

impl AgentEvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_session(
        &mut self,
        session_authorization: SessionAuthorization,
        pricing_policy: PricingPolicy,
    ) {
        let session_id = session_authorization.parameters.session_id;
        self.sessions.insert(
            session_id,
            AgentSessionBucket {
                session_authorization,
                pricing_policy,
                provider_policy: None,
                extra_pricing_policies: BTreeMap::new(),
                records: BTreeMap::new(),
                seen_requests: HashSet::new(),
            },
        );
    }

    /// Registers a multi-provider session with per-provider pricing policies and caps.
    pub fn register_multi_provider_session(
        &mut self,
        session_authorization: SessionAuthorization,
        provider_policy: ProviderPolicy,
        pricing_policies: Vec<PricingPolicy>,
    ) -> Result<(), EvidenceError> {
        let mut iter = pricing_policies.into_iter();
        let first = iter.next().ok_or_else(|| {
            EvidenceError::Serialization("at least one pricing policy required".into())
        })?;
        let mut extra = BTreeMap::new();
        extra.insert(first.provider_id.clone(), first.clone());
        for p in iter {
            extra.insert(p.provider_id.clone(), p);
        }
        let session_id = session_authorization.parameters.session_id;
        self.sessions.insert(
            session_id,
            AgentSessionBucket {
                session_authorization,
                pricing_policy: first,
                provider_policy: Some(provider_policy),
                extra_pricing_policies: extra,
                records: BTreeMap::new(),
                seen_requests: HashSet::new(),
            },
        );
        Ok(())
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: AgentEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        let bucket = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| EvidenceError::SessionNotFound(session_id.to_string()))?;
        if bucket.records.contains_key(&record.sequence) {
            return Err(EvidenceError::DuplicateSequence {
                store: "agent",
                sequence: record.sequence,
            });
        }
        if !bucket.seen_requests.insert(record.request_id) {
            return Err(EvidenceError::DuplicateRequestId {
                store: "agent",
                request_id: record.request_id.to_string(),
            });
        }
        bucket.records.insert(record.sequence, record);
        Ok(())
    }
}

impl IndependentEvidenceStore for AgentEvidenceStore {
    type Record = AgentEvidenceRecord;
    type Snapshot = AgentEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "agent"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.sessions
            .get(session_id)
            .map(|b| b.records.len())
            .unwrap_or(0)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        let bucket = self
            .sessions
            .get(session_id)
            .ok_or_else(|| EvidenceError::SessionNotFound(session_id.to_string()))?;
        Ok(AgentEvidenceSnapshot {
            session_authorization: bucket.session_authorization.clone(),
            pricing_policy: bucket.pricing_policy.clone(),
            provider_policy: bucket.provider_policy.clone(),
            extra_pricing_policies: bucket.extra_pricing_policies.clone(),
            records: bucket.records.values().cloned().collect(),
        })
    }
}

/// Gateway-side routing, reservation, delivery, and receipt metadata (Section 16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayEvidenceRecord {
    pub request_id: RequestId,
    pub sequence: u64,
    pub provider_id: String,
    pub request_hash: Digest256,
    pub response_hash: Option<Digest256>,
    pub reserved_amount: u128,
    pub delivery_status: DeliveryStatus,
    pub receipt: Option<UsageReceipt>,
    pub recorded_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayEvidenceSnapshot {
    pub session_id: SessionId,
    pub records: Vec<GatewayEvidenceRecord>,
}

#[derive(Debug, Default)]
struct GatewaySessionBucket {
    records: BTreeMap<u64, GatewayEvidenceRecord>,
    seen_requests: HashSet<RequestId>,
}

/// Independent evidence store owned by the x402 Gateway.
#[derive(Debug, Default)]
pub struct GatewayEvidenceStore {
    crashed: bool,
    sessions: HashMap<SessionId, GatewaySessionBucket>,
}

impl GatewayEvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_session(&mut self, session_id: SessionId) {
        self.sessions.entry(session_id).or_default();
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: GatewayEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        if self.crashed {
            return Err(EvidenceError::StoreUnavailable("gateway"));
        }
        let bucket = self.sessions.entry(*session_id).or_default();
        if bucket.records.contains_key(&record.sequence) {
            return Err(EvidenceError::DuplicateSequence {
                store: "gateway",
                sequence: record.sequence,
            });
        }
        if !bucket.seen_requests.insert(record.request_id) {
            return Err(EvidenceError::DuplicateRequestId {
                store: "gateway",
                request_id: record.request_id.to_string(),
            });
        }
        bucket.records.insert(record.sequence, record);
        Ok(())
    }

    /// Simulates a catastrophic gateway crash wiping volatile gateway state.
    pub fn simulate_crash(&mut self) {
        self.crashed = true;
        self.sessions.clear();
    }

    /// Returns whether the gateway store is currently marked crashed.
    pub fn is_crashed(&self) -> bool {
        self.crashed
    }
}

impl IndependentEvidenceStore for GatewayEvidenceStore {
    type Record = GatewayEvidenceRecord;
    type Snapshot = GatewayEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "gateway"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.sessions
            .get(session_id)
            .map(|b| b.records.len())
            .unwrap_or(0)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        if self.crashed {
            return Err(EvidenceError::StoreUnavailable("gateway"));
        }
        let bucket = self
            .sessions
            .get(session_id)
            .ok_or_else(|| EvidenceError::SessionNotFound(session_id.to_string()))?;
        Ok(GatewayEvidenceSnapshot {
            session_id: *session_id,
            records: bucket.records.values().cloned().collect(),
        })
    }
}

/// Provider-side execution record, receipt copy, and signed billing claim (Section 16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEvidenceRecord {
    pub request_id: RequestId,
    pub sequence: u64,
    pub provider_id: String,
    pub request_hash: Digest256,
    pub response_hash: Digest256,
    pub execution_status: ExecutionStatus,
    pub receipt: UsageReceipt,
    pub billing_claim: ProviderBillingClaim,
    pub recorded_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEvidenceSnapshot {
    pub session_id: SessionId,
    pub records: Vec<ProviderEvidenceRecord>,
}

#[derive(Debug, Default)]
struct ProviderSessionBucket {
    records: BTreeMap<u64, ProviderEvidenceRecord>,
    seen_requests: HashSet<RequestId>,
}

/// Independent evidence store owned and operated by the API Provider.
#[derive(Debug, Default)]
pub struct ProviderEvidenceStore {
    sessions: HashMap<SessionId, ProviderSessionBucket>,
}

impl ProviderEvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_session(&mut self, session_id: SessionId) {
        self.sessions.entry(session_id).or_default();
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: ProviderEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        let bucket = self.sessions.entry(*session_id).or_default();
        if bucket.records.contains_key(&record.sequence) {
            return Err(EvidenceError::DuplicateSequence {
                store: "provider",
                sequence: record.sequence,
            });
        }
        if !bucket.seen_requests.insert(record.request_id) {
            return Err(EvidenceError::DuplicateRequestId {
                store: "provider",
                request_id: record.request_id.to_string(),
            });
        }
        bucket.records.insert(record.sequence, record);
        Ok(())
    }
}

impl IndependentEvidenceStore for ProviderEvidenceStore {
    type Record = ProviderEvidenceRecord;
    type Snapshot = ProviderEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "provider"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.sessions
            .get(session_id)
            .map(|b| b.records.len())
            .unwrap_or(0)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        let bucket = self
            .sessions
            .get(session_id)
            .ok_or_else(|| EvidenceError::SessionNotFound(session_id.to_string()))?;
        Ok(ProviderEvidenceSnapshot {
            session_id: *session_id,
            records: bucket.records.values().cloned().collect(),
        })
    }
}
