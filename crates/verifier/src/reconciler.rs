use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use vuap_evidence_store::{
    AgentEvidenceSnapshot, GatewayEvidenceSnapshot, ProviderEvidenceSnapshot,
};
use vuap_protocol::{
    verify_session_authorization, BillingCalculator, DeliveryStatus, ExecutionStatus,
    PricingPolicy, PricingPolicySet, ProtocolError, PublicKeyBytes, RequestId, SessionId,
    UsageReceipt,
};
use vuap_receipt_engine::validate_receipt_chain_multi;

use crate::error::VerifierError;

/// Specific discrepancy detected during independent 3-store evidence reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Discrepancy {
    ProviderInflation {
        sequence: u64,
        request_id: RequestId,
        metered_cost: u128,
        claimed_cost: u128,
    },
    ProviderUnderClaim {
        sequence: u64,
        request_id: RequestId,
        metered_cost: u128,
        claimed_cost: u128,
    },
    InvalidProviderClaimSignature {
        sequence: u64,
        request_id: RequestId,
    },
    MissingAgentAcknowledgement {
        sequence: u64,
        request_id: RequestId,
        metered_cost: u128,
    },
    InvalidAgentAcknowledgement {
        sequence: u64,
        request_id: RequestId,
    },
    GatewayOmission {
        sequence: u64,
    },
    GatewaySnapshotUnavailable,
    ConflictingReceiptInStore {
        store: String,
        sequence: u64,
    },
    DuplicateRequestDetected {
        request_id: RequestId,
        sequence: u64,
    },
}

/// Overall verification result for the receipt hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainVerificationStatus {
    Verified { total_receipts: usize },
    Failed { reason: String },
}

/// Overall reconciliation outcome across Agent, Gateway, and Provider evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceReconciliationStatus {
    Consistent,
    ReconciledWithDiscrepancies { count: usize },
    Failed { reason: String },
}

/// Full reconciliation report produced by the Independent Verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub session_id: SessionId,
    pub authorized_budget: u128,
    pub total_claimed_usage: u128,
    pub verified_billable_usage: u128,
    pub disputed_usage: u128,
    pub rejected_inflated_usage: u128,
    pub unused_balance: u128,
    pub acknowledged_count: usize,
    pub unacknowledged_count: usize,
    pub inflated_claim_count: usize,
    pub chain_status: ChainVerificationStatus,
    pub reconciliation_status: EvidenceReconciliationStatus,
    pub discrepancies: Vec<Discrepancy>,
}

/// Independent Verifier that reconciles evidence across Agent, Gateway, and Provider stores
/// without trusting any single off-chain participant (Section 5.5).
#[derive(Debug, Default)]
pub struct IndependentVerifier;

impl IndependentVerifier {
    pub fn new() -> Self {
        Self
    }

    /// Reconstructs the receipt chain and calculates verified billable, disputed,
    /// rejected-inflated, and unused balances from independent snapshots.
    pub fn reconcile_session(
        &self,
        agent: &AgentEvidenceSnapshot,
        gateway: Option<&GatewayEvidenceSnapshot>,
        provider: Option<&ProviderEvidenceSnapshot>,
        provider_pubkey: &PublicKeyBytes,
    ) -> Result<ReconciliationReport, VerifierError> {
        let mut pubkeys = HashMap::new();
        pubkeys.insert(agent.pricing_policy.provider_id.clone(), *provider_pubkey);
        self.reconcile_multi_provider_session(agent, gateway, provider, &pubkeys)
    }

    /// Reconstructs and reconciles a single- or multi-provider session across all three
    /// independent evidence stores, validating per-provider policies and spending caps.
    pub fn reconcile_multi_provider_session(
        &self,
        agent: &AgentEvidenceSnapshot,
        gateway: Option<&GatewayEvidenceSnapshot>,
        provider: Option<&ProviderEvidenceSnapshot>,
        provider_pubkeys: &HashMap<String, PublicKeyBytes>,
    ) -> Result<ReconciliationReport, VerifierError> {
        verify_session_authorization(&agent.session_authorization)?;
        let params = &agent.session_authorization.parameters;

        let mut policy_map: HashMap<String, PricingPolicy> = HashMap::new();
        if let Some(pp) = &agent.provider_policy {
            let actual_pp_hash = pp.commitment_hash();
            if actual_pp_hash != params.provider_policy_hash {
                return Err(ProtocolError::FieldMismatch {
                    field: "provider_policy_hash",
                    expected: params.provider_policy_hash.to_hex(),
                    actual: actual_pp_hash.to_hex(),
                }
                .into());
            }
            let policies_vec: Vec<PricingPolicy> = if agent.extra_pricing_policies.is_empty() {
                vec![agent.pricing_policy.clone()]
            } else {
                agent.extra_pricing_policies.values().cloned().collect()
            };
            let policy_set = PricingPolicySet::new(policies_vec)?;
            let set_hash = policy_set.commitment_hash();
            if set_hash != params.pricing_policy_hash {
                return Err(ProtocolError::PricingPolicyMismatch {
                    expected: params.pricing_policy_hash.to_hex(),
                    actual: set_hash.to_hex(),
                }
                .into());
            }
            for p in policy_set.policies {
                policy_map.insert(p.provider_id.clone(), p);
            }
            for allowance in &pp.providers {
                let p = policy_map.get(&allowance.provider_id).ok_or_else(|| {
                    ProtocolError::UnauthorizedProvider(allowance.provider_id.clone())
                })?;
                if p.commitment_hash() != allowance.pricing_policy_hash {
                    return Err(ProtocolError::PricingPolicyMismatch {
                        expected: allowance.pricing_policy_hash.to_hex(),
                        actual: p.commitment_hash().to_hex(),
                    }
                    .into());
                }
            }
        } else {
            agent.pricing_policy.validate()?;
            let expected_policy_hash = agent.pricing_policy.commitment_hash();
            if expected_policy_hash != params.pricing_policy_hash {
                return Err(ProtocolError::PricingPolicyMismatch {
                    expected: params.pricing_policy_hash.to_hex(),
                    actual: expected_policy_hash.to_hex(),
                }
                .into());
            }
            policy_map.insert(
                agent.pricing_policy.provider_id.clone(),
                agent.pricing_policy.clone(),
            );
        }

        // Merge explicit provider public keys with those committed in ProviderPolicy
        let mut effective_provider_pubkeys = provider_pubkeys.clone();
        if let Some(pp) = &agent.provider_policy {
            for allowance in &pp.providers {
                effective_provider_pubkeys
                    .entry(allowance.provider_id.clone())
                    .or_insert(allowance.provider_pubkey);
            }
        }

        if let Some(gw) = gateway {
            if gw.session_id != params.session_id {
                return Err(VerifierError::SessionMismatch);
            }
        }
        if let Some(pv) = provider {
            if pv.session_id != params.session_id {
                return Err(VerifierError::SessionMismatch);
            }
        }

        let mut discrepancies = Vec::new();
        if gateway.is_none() {
            discrepancies.push(Discrepancy::GatewaySnapshotUnavailable);
        }

        // Index records by sequence from all available stores
        let mut agent_by_seq = BTreeMap::new();
        for rec in &agent.records {
            agent_by_seq.insert(rec.sequence, rec);
        }

        let mut gateway_by_seq = BTreeMap::new();
        if let Some(gw) = gateway {
            for rec in &gw.records {
                gateway_by_seq.insert(rec.sequence, rec);
            }
        }

        let mut provider_by_seq = BTreeMap::new();
        if let Some(pv) = provider {
            for rec in &pv.records {
                provider_by_seq.insert(rec.sequence, rec);
            }
        }

        let mut all_sequences: BTreeMap<u64, UsageReceipt> = BTreeMap::new();
        let mut seq_keys: HashSet<u64> = HashSet::new();
        seq_keys.extend(agent_by_seq.keys().copied());
        seq_keys.extend(gateway_by_seq.keys().copied());
        seq_keys.extend(provider_by_seq.keys().copied());

        let mut sorted_seqs: Vec<u64> = seq_keys.into_iter().collect();
        sorted_seqs.sort_unstable();

        for seq in &sorted_seqs {
            let mut chosen: Option<UsageReceipt> = None;

            if let Some(p_rec) = provider_by_seq.get(seq) {
                chosen = Some(p_rec.receipt.clone());
            }
            if let Some(a_rec) = agent_by_seq.get(seq) {
                if let Some(a_receipt) = &a_rec.receipt {
                    match &chosen {
                        Some(existing) if existing.receipt_hash != a_receipt.receipt_hash => {
                            discrepancies.push(Discrepancy::ConflictingReceiptInStore {
                                store: "agent_vs_provider".to_string(),
                                sequence: *seq,
                            });
                            if existing.verify_meter_signature().is_err()
                                && a_receipt.verify_meter_signature().is_ok()
                            {
                                chosen = Some(a_receipt.clone());
                            }
                        }
                        None => chosen = Some(a_receipt.clone()),
                        _ => {}
                    }
                }
            }
            if let Some(g_rec) = gateway_by_seq.get(seq) {
                if let Some(g_receipt) = &g_rec.receipt {
                    if let Some(existing) = &chosen {
                        if existing.receipt_hash != g_receipt.receipt_hash {
                            discrepancies.push(Discrepancy::ConflictingReceiptInStore {
                                store: "gateway".to_string(),
                                sequence: *seq,
                            });
                        }
                    } else {
                        chosen = Some(g_receipt.clone());
                    }
                }
            } else if gateway.is_some() {
                discrepancies.push(Discrepancy::GatewayOmission { sequence: *seq });
            }

            if let Some(mut receipt) = chosen {
                if receipt.agent_acknowledgement.is_none() {
                    if let Some(a_rec) = agent_by_seq.get(seq) {
                        if let Some(ack) = &a_rec.acknowledgement {
                            receipt.agent_acknowledgement = Some(ack.clone());
                        }
                    }
                }
                all_sequences.insert(*seq, receipt);
            }
        }

        if all_sequences.is_empty() {
            return Err(VerifierError::NoReceiptsAvailable);
        }

        let ordered_receipts: Vec<UsageReceipt> = all_sequences.into_values().collect();

        // Validate hash-chain continuity, meter/provider/gateway/agent signatures, session binding, and pricing policies
        let chain_status = match validate_receipt_chain_multi(
            params,
            agent.provider_policy.as_ref(),
            &policy_map,
            &ordered_receipts,
            &effective_provider_pubkeys,
        ) {
            Ok(()) => ChainVerificationStatus::Verified {
                total_receipts: ordered_receipts.len(),
            },
            Err(err) => {
                return Ok(ReconciliationReport {
                    session_id: params.session_id,
                    authorized_budget: params.max_budget,
                    total_claimed_usage: 0,
                    verified_billable_usage: 0,
                    disputed_usage: 0,
                    rejected_inflated_usage: 0,
                    unused_balance: params.max_budget,
                    acknowledged_count: 0,
                    unacknowledged_count: 0,
                    inflated_claim_count: 0,
                    chain_status: ChainVerificationStatus::Failed {
                        reason: err.to_string(),
                    },
                    reconciliation_status: EvidenceReconciliationStatus::Failed {
                        reason: err.to_string(),
                    },
                    discrepancies,
                });
            }
        };

        let mut total_claimed_usage: u128 = 0;
        let mut verified_billable_usage: u128 = 0;
        let mut disputed_usage: u128 = 0;
        let mut rejected_inflated_usage: u128 = 0;
        let mut acknowledged_count: usize = 0;
        let mut unacknowledged_count: usize = 0;
        let mut inflated_claim_count: usize = 0;

        let mut per_provider_locked: HashMap<String, u128> = HashMap::new();

        for receipt in &ordered_receipts {
            let seq = receipt.body.sequence;
            let provider_id = &receipt.body.provider_id;
            let policy = policy_map.get(provider_id).ok_or_else(|| {
                ProtocolError::UnauthorizedProvider(provider_id.clone())
            })?;
            let provider_pk = effective_provider_pubkeys.get(provider_id).copied();
            let metered_cost = receipt.body.usage.total_cost;
            let mut effective_cost = metered_cost;

            // Check provider billing claim against TEE Meter receipt
            if let Some(p_rec) = provider_by_seq.get(&seq) {
                let claim = &p_rec.billing_claim;
                let claim_sig_valid = provider_pk
                    .as_ref()
                    .map(|pk| claim.verify_signature(pk).is_ok())
                    .unwrap_or(true);

                if !claim_sig_valid {
                    discrepancies.push(Discrepancy::InvalidProviderClaimSignature {
                        sequence: seq,
                        request_id: receipt.body.request_id,
                    });
                }

                total_claimed_usage = total_claimed_usage
                    .checked_add(claim.claimed_total_cost)
                    .ok_or(ProtocolError::ArithmeticOverflow)?;

                if claim.claimed_total_cost > metered_cost {
                    let excess = claim.claimed_total_cost - metered_cost;
                    rejected_inflated_usage = rejected_inflated_usage
                        .checked_add(excess)
                        .ok_or(ProtocolError::ArithmeticOverflow)?;
                    inflated_claim_count += 1;
                    discrepancies.push(Discrepancy::ProviderInflation {
                        sequence: seq,
                        request_id: receipt.body.request_id,
                        metered_cost,
                        claimed_cost: claim.claimed_total_cost,
                    });
                } else if claim.claimed_total_cost < metered_cost && claim_sig_valid {
                    // Validly signed provider discount/under-claim caps the agent's payable amount
                    effective_cost = claim.claimed_total_cost;
                    discrepancies.push(Discrepancy::ProviderUnderClaim {
                        sequence: seq,
                        request_id: receipt.body.request_id,
                        metered_cost,
                        claimed_cost: claim.claimed_total_cost,
                    });
                }
            } else {
                total_claimed_usage = total_claimed_usage
                    .checked_add(metered_cost)
                    .ok_or(ProtocolError::ArithmeticOverflow)?;
            }

            // Check agent delivery acknowledgement
            match &receipt.agent_acknowledgement {
                Some(ack) => {
                    if ack
                        .verify(&params.agent, &receipt.body, &receipt.receipt_hash)
                        .is_ok()
                    {
                        acknowledged_count += 1;
                        let policy_billable = BillingCalculator::calculate_billable_cost(
                            policy,
                            receipt.body.usage.quantity,
                            receipt.body.execution_status,
                            DeliveryStatus::Acknowledged,
                        )?;
                        let billable = policy_billable.min(effective_cost);
                        verified_billable_usage = verified_billable_usage
                            .checked_add(billable)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        let p_entry = per_provider_locked.entry(provider_id.clone()).or_insert(0);
                        *p_entry = p_entry
                            .checked_add(billable)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                    } else {
                        unacknowledged_count += 1;
                        disputed_usage = disputed_usage
                            .checked_add(effective_cost)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        let p_entry = per_provider_locked.entry(provider_id.clone()).or_insert(0);
                        *p_entry = p_entry
                            .checked_add(effective_cost)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        discrepancies.push(Discrepancy::InvalidAgentAcknowledgement {
                            sequence: seq,
                            request_id: receipt.body.request_id,
                        });
                    }
                }
                None => {
                    if receipt.body.execution_status == ExecutionStatus::Failed
                        && effective_cost == 0
                    {
                        continue;
                    }
                    unacknowledged_count += 1;
                    if policy.bill_undelivered {
                        let policy_billable = BillingCalculator::calculate_billable_cost(
                            policy,
                            receipt.body.usage.quantity,
                            receipt.body.execution_status,
                            DeliveryStatus::Undelivered,
                        )?;
                        let billable = policy_billable.min(effective_cost);
                        verified_billable_usage = verified_billable_usage
                            .checked_add(billable)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        let p_entry = per_provider_locked.entry(provider_id.clone()).or_insert(0);
                        *p_entry = p_entry
                            .checked_add(billable)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                    } else if effective_cost > 0 {
                        disputed_usage = disputed_usage
                            .checked_add(effective_cost)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        let p_entry = per_provider_locked.entry(provider_id.clone()).or_insert(0);
                        *p_entry = p_entry
                            .checked_add(effective_cost)
                            .ok_or(ProtocolError::ArithmeticOverflow)?;
                        discrepancies.push(Discrepancy::MissingAgentAcknowledgement {
                            sequence: seq,
                            request_id: receipt.body.request_id,
                            metered_cost: effective_cost,
                        });
                    }
                }
            }
        }

        // Enforce per-provider caps when ProviderPolicy is present
        if let Some(pp) = &agent.provider_policy {
            for (provider_id, locked) in &per_provider_locked {
                let allowance = pp.get(provider_id).ok_or_else(|| {
                    ProtocolError::UnauthorizedProvider(provider_id.clone())
                })?;
                if *locked > allowance.max_provider_budget {
                    return Err(ProtocolError::ProviderBudgetExceeded {
                        provider_id: provider_id.clone(),
                        budget: allowance.max_provider_budget,
                        attempted: *locked,
                    }
                    .into());
                }
            }
        }

        let locked_or_spent = verified_billable_usage
            .checked_add(disputed_usage)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
        if locked_or_spent > params.max_budget {
            return Err(ProtocolError::BudgetExceeded {
                budget: params.max_budget,
                attempted: locked_or_spent,
            }
            .into());
        }
        let unused_balance = params.max_budget - locked_or_spent;

        let reconciliation_status = if discrepancies.is_empty() {
            EvidenceReconciliationStatus::Consistent
        } else {
            EvidenceReconciliationStatus::ReconciledWithDiscrepancies {
                count: discrepancies.len(),
            }
        };

        Ok(ReconciliationReport {
            session_id: params.session_id,
            authorized_budget: params.max_budget,
            total_claimed_usage,
            verified_billable_usage,
            disputed_usage,
            rejected_inflated_usage,
            unused_balance,
            acknowledged_count,
            unacknowledged_count,
            inflated_claim_count,
            chain_status,
            reconciliation_status,
            discrepancies,
        })
    }
}