use std::collections::{HashMap, HashSet};

use vuap_protocol::{
    genesis_receipt_hash, receipt_signing_payload, AgentAcknowledgement,
    AgentAcknowledgementPayload, BillingCalculator, DeliveryStatus, Digest256, KeyPair,
    PricingPolicy, ProviderPolicy, PublicKeyBytes, ReceiptBody, ReceiptState, RequestId,
    SessionId, SessionParameters, UsageReceipt, SIG_AGENT_ACK, SIG_GATEWAY_RECEIPT,
    SIG_METER_RECEIPT, SIG_PROVIDER_RECEIPT,
};

use crate::error::ReceiptError;

#[derive(Debug, Clone)]
struct StreamState {
    next_index: u32,
    finalized: bool,
    provider_id: String,
}

/// Per-session state maintained by a `ReceiptEngine` instance to enforce
/// monotonic sequences, hash chaining, stream chunk continuity, and duplicate/replay rejection.
#[derive(Debug, Clone)]
struct SessionChainState {
    next_sequence: u64,
    last_receipt_hash: Digest256,
    seen_sequences: HashSet<u64>,
    seen_requests: HashSet<RequestId>,
    streams: HashMap<RequestId, StreamState>,
}

/// Stateful engine for building, signing, accepting, and verifying VUAP receipts.
#[derive(Debug, Default)]
pub struct ReceiptEngine {
    chains: HashMap<SessionId, SessionChainState>,
}

impl ReceiptEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initializes chain tracking for a session starting at sequence 1 with the session genesis hash.
    pub fn init_session(&mut self, session_id: SessionId) {
        self.chains.entry(session_id).or_insert_with(|| SessionChainState {
            next_sequence: 1,
            last_receipt_hash: genesis_receipt_hash(&session_id),
            seen_sequences: HashSet::new(),
            seen_requests: HashSet::new(),
            streams: HashMap::new(),
        });
    }

    /// Returns `(next_sequence, previous_receipt_hash)` for the given session.
    pub fn next_chain_cursor(&mut self, session_id: SessionId) -> (u64, Digest256) {
        self.init_session(session_id);
        let state = &self.chains[&session_id];
        (state.next_sequence, state.last_receipt_hash)
    }

    /// Validates and records an incoming meter-signed receipt for `session_params` and `policy`.
    pub fn accept_receipt(
        &mut self,
        session_params: &SessionParameters,
        policy: &PricingPolicy,
        receipt: &UsageReceipt,
    ) -> Result<(), ReceiptError> {
        let session_id = session_params.session_id;
        self.init_session(session_id);

        verify_receipt_core(session_params, policy, receipt)?;

        let state = self
            .chains
            .get_mut(&session_id)
            .expect("session initialized above");

        if receipt.body.sequence == 0 {
            return Err(ReceiptError::InvalidZeroSequence);
        }
        if state.seen_sequences.contains(&receipt.body.sequence) {
            return Err(ReceiptError::DuplicateSequence {
                session_id: session_id.to_string(),
                sequence: receipt.body.sequence,
            });
        }
        if state.seen_requests.contains(&receipt.body.request_id) {
            return Err(ReceiptError::DuplicateRequestId {
                session_id: session_id.to_string(),
                request_id: receipt.body.request_id.to_string(),
            });
        }
        if receipt.body.sequence != state.next_sequence {
            return Err(ReceiptError::SequenceGap {
                expected: state.next_sequence,
                actual: receipt.body.sequence,
            });
        }
        if receipt.body.previous_receipt_hash != state.last_receipt_hash {
            return Err(ReceiptError::BrokenHashChain {
                sequence: receipt.body.sequence,
                expected: state.last_receipt_hash.to_hex(),
                actual: receipt.body.previous_receipt_hash.to_hex(),
            });
        }

        if let Some(chunk) = &receipt.body.stream_chunk {
            if let Some(stream) = state.streams.get(&chunk.stream_id) {
                if stream.provider_id != receipt.body.provider_id {
                    return Err(ReceiptError::StreamProviderMismatch {
                        stream_id: chunk.stream_id.to_string(),
                        expected: stream.provider_id.clone(),
                        actual: receipt.body.provider_id.clone(),
                    });
                }
                if stream.finalized {
                    return Err(ReceiptError::StreamAlreadyFinalized {
                        stream_id: chunk.stream_id.to_string(),
                    });
                }
                if chunk.chunk_index != stream.next_index {
                    return Err(ReceiptError::InvalidStreamChunk {
                        stream_id: chunk.stream_id.to_string(),
                        expected: stream.next_index,
                        actual: chunk.chunk_index,
                    });
                }
            } else if chunk.chunk_index != 0 {
                return Err(ReceiptError::InvalidStreamChunk {
                    stream_id: chunk.stream_id.to_string(),
                    expected: 0,
                    actual: chunk.chunk_index,
                });
            }
        }

        if let Some(chunk) = &receipt.body.stream_chunk {
            let entry = state.streams.entry(chunk.stream_id).or_insert_with(|| StreamState {
                next_index: 0,
                finalized: false,
                provider_id: receipt.body.provider_id.clone(),
            });
            entry.next_index = entry.next_index.saturating_add(1);
            entry.finalized = chunk.is_final_chunk;
        }

        state.seen_sequences.insert(receipt.body.sequence);
        state.seen_requests.insert(receipt.body.request_id);
        state.next_sequence += 1;
        state.last_receipt_hash = receipt.receipt_hash;
        Ok(())
    }
}

/// Signs `receipt` as the TEE Meter and transitions state to `MeterSigned`.
pub fn sign_as_meter(receipt: &mut UsageReceipt, meter_key: &KeyPair) -> Result<(), ReceiptError> {
    if meter_key.public_key() != receipt.body.meter.meter_public_key {
        return Err(ReceiptError::MeterKeyMismatch {
            expected: receipt.body.meter.meter_public_key.to_hex(),
            actual: meter_key.public_key().to_hex(),
        });
    }
    receipt.verify_hash()?;
    let payload = receipt_signing_payload(
        &receipt.body.session_id,
        receipt.body.sequence,
        &receipt.receipt_hash,
    );
    receipt.meter_signature = Some(meter_key.sign_domain(SIG_METER_RECEIPT, &payload));
    receipt.state = ReceiptState::MeterSigned;
    Ok(())
}

/// Signs `receipt` as the API Provider and transitions state to `ProviderAttested`.
pub fn sign_as_provider(
    receipt: &mut UsageReceipt,
    provider_key: &KeyPair,
) -> Result<(), ReceiptError> {
    receipt.verify_hash()?;
    let payload = receipt_signing_payload(
        &receipt.body.session_id,
        receipt.body.sequence,
        &receipt.receipt_hash,
    );
    receipt.provider_signature = Some(provider_key.sign_domain(SIG_PROVIDER_RECEIPT, &payload));
    receipt.state = ReceiptState::ProviderAttested;
    Ok(())
}

/// Signs `receipt` as the x402 Gateway and records delivery status.
pub fn sign_as_gateway(
    receipt: &mut UsageReceipt,
    gateway_key: &KeyPair,
    delivery_status: DeliveryStatus,
) -> Result<(), ReceiptError> {
    receipt.verify_hash()?;
    let payload = receipt_signing_payload(
        &receipt.body.session_id,
        receipt.body.sequence,
        &receipt.receipt_hash,
    );
    receipt.gateway_signature = Some(gateway_key.sign_domain(SIG_GATEWAY_RECEIPT, &payload));
    receipt.delivery_status = delivery_status;
    receipt.state = match delivery_status {
        DeliveryStatus::Delivered => ReceiptState::Delivered,
        DeliveryStatus::Acknowledged => ReceiptState::Acknowledged,
        _ => ReceiptState::GatewayRecorded,
    };
    Ok(())
}

/// Produces and attaches a signed Agent delivery acknowledgement for `receipt`.
pub fn acknowledge_as_agent(
    receipt: &mut UsageReceipt,
    agent_key: &KeyPair,
    timestamp: u64,
) -> Result<AgentAcknowledgement, ReceiptError> {
    receipt.verify_hash()?;
    let payload = AgentAcknowledgementPayload {
        session_id: receipt.body.session_id,
        request_id: receipt.body.request_id,
        sequence: receipt.body.sequence,
        receipt_hash: receipt.receipt_hash,
        response_hash: receipt.body.response_hash,
        timestamp,
    };
    let canonical = vuap_protocol::CanonicalEncode::to_canonical_bytes(&payload);
    let signature = agent_key.sign_domain(SIG_AGENT_ACK, &canonical);
    let ack = AgentAcknowledgement { payload, signature };
    receipt.agent_acknowledgement = Some(ack.clone());
    receipt.delivery_status = DeliveryStatus::Acknowledged;
    receipt.state = ReceiptState::Acknowledged;
    Ok(ack)
}

/// Verifies single-receipt cryptographic integrity, session binding, meter binding, and pricing policy.
pub fn verify_receipt_core(
    session_params: &SessionParameters,
    policy: &PricingPolicy,
    receipt: &UsageReceipt,
) -> Result<(), ReceiptError> {
    if receipt.body.session_id != session_params.session_id {
        return Err(ReceiptError::SessionBindingMismatch {
            expected: session_params.session_id.to_string(),
            actual: receipt.body.session_id.to_string(),
        });
    }
    if receipt.body.meter.meter_public_key != session_params.meter_public_key {
        return Err(ReceiptError::MeterKeyMismatch {
            expected: session_params.meter_public_key.to_hex(),
            actual: receipt.body.meter.meter_public_key.to_hex(),
        });
    }
    if receipt.body.meter.measurement != session_params.meter_measurement {
        return Err(ReceiptError::MeterMeasurementMismatch {
            expected: session_params.meter_measurement.to_hex(),
            actual: receipt.body.meter.measurement.to_hex(),
        });
    }
    if receipt.body.timestamp > session_params.expiry {
        return Err(ReceiptError::ReceiptAfterExpiry {
            timestamp: receipt.body.timestamp,
            expiry: session_params.expiry,
        });
    }
    receipt.verify_meter_signature()?;
    BillingCalculator::verify_usage_against_policy(
        policy,
        &receipt.body.usage,
        receipt.body.execution_status,
    )?;
    Ok(())
}

/// Statelessly validates a complete ordered slice of receipts belonging to one session.
///
/// Checks sequence continuity (1..=N), duplicate sequences/request_ids, hash chaining,
/// meter signatures, session binding, and pricing policy conformance.
pub fn validate_receipt_chain(
    session_params: &SessionParameters,
    policy: &PricingPolicy,
    receipts: &[UsageReceipt],
    provider_pubkey: Option<&PublicKeyBytes>,
) -> Result<(), ReceiptError> {
    let mut policies = HashMap::new();
    policies.insert(policy.provider_id.clone(), policy.clone());
    let mut pubkeys = HashMap::new();
    if let Some(pk) = provider_pubkey {
        pubkeys.insert(policy.provider_id.clone(), *pk);
    }
    validate_receipt_chain_multi(session_params, None, &policies, receipts, &pubkeys)
}

/// Validates a session's receipt chain across one or more authorized providers,
/// checking provider policy authorization, per-provider pricing policies,
/// hash chaining, signatures, and streaming chunk sequence continuity.
pub fn validate_receipt_chain_multi(
    session_params: &SessionParameters,
    provider_policy: Option<&ProviderPolicy>,
    pricing_policies: &HashMap<String, PricingPolicy>,
    receipts: &[UsageReceipt],
    provider_pubkeys: &HashMap<String, PublicKeyBytes>,
) -> Result<(), ReceiptError> {
    let mut engine = ReceiptEngine::new();
    engine.init_session(session_params.session_id);

    for receipt in receipts {
        if let Some(pp) = provider_policy {
            if pp.get(&receipt.body.provider_id).is_none() {
                return Err(vuap_protocol::ProtocolError::UnauthorizedProvider(
                    receipt.body.provider_id.clone(),
                )
                .into());
            }
        }
        let policy = pricing_policies.get(&receipt.body.provider_id).ok_or_else(|| {
            vuap_protocol::ProtocolError::UnauthorizedProvider(receipt.body.provider_id.clone())
        })?;

        engine.accept_receipt(session_params, policy, receipt)?;
        if let Some(pk) = provider_pubkeys.get(&receipt.body.provider_id) {
            if receipt.provider_signature.is_some() {
                receipt.verify_provider_signature(pk)?;
            }
        }
        if receipt.gateway_signature.is_some() {
            receipt.verify_gateway_signature(&session_params.gateway)?;
        }
        if receipt.agent_acknowledgement.is_some() {
            receipt.verify_agent_acknowledgement(&session_params.agent)?;
        }
    }
    validate_stream_chunks(receipts)?;
    Ok(())
}

/// Validates chunk-level continuity for streamed receipts (`stream_chunk: Some(...)`).
pub fn validate_stream_chunks(receipts: &[UsageReceipt]) -> Result<(), ReceiptError> {
    let mut streams: HashMap<RequestId, StreamState> = HashMap::new();

    for receipt in receipts {
        if let Some(chunk) = &receipt.body.stream_chunk {
            let entry = streams.entry(chunk.stream_id).or_insert_with(|| StreamState {
                next_index: 0,
                finalized: false,
                provider_id: receipt.body.provider_id.clone(),
            });

            if entry.provider_id != receipt.body.provider_id {
                return Err(ReceiptError::StreamProviderMismatch {
                    stream_id: chunk.stream_id.to_string(),
                    expected: entry.provider_id.clone(),
                    actual: receipt.body.provider_id.clone(),
                });
            }
            if entry.finalized {
                return Err(ReceiptError::StreamAlreadyFinalized {
                    stream_id: chunk.stream_id.to_string(),
                });
            }
            if chunk.chunk_index != entry.next_index {
                return Err(ReceiptError::InvalidStreamChunk {
                    stream_id: chunk.stream_id.to_string(),
                    expected: entry.next_index,
                    actual: chunk.chunk_index,
                });
            }
            entry.next_index = entry.next_index.saturating_add(1);
            entry.finalized = chunk.is_final_chunk;
        }
    }
    Ok(())
}

/// Helper to construct a `UsageReceipt` from a `ReceiptBody` and sign it with the meter key.
pub fn build_meter_signed_receipt(
    body: ReceiptBody,
    meter_key: &KeyPair,
) -> Result<UsageReceipt, ReceiptError> {
    let mut receipt = UsageReceipt::new(body)?;
    sign_as_meter(&mut receipt, meter_key)?;
    Ok(receipt)
}