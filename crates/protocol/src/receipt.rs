use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalEncode;
use crate::crypto::{
    verify_domain, SIG_AGENT_ACK, SIG_GATEWAY_RECEIPT, SIG_METER_RECEIPT, SIG_PROVIDER_CLAIM,
    SIG_PROVIDER_RECEIPT, TAG_RECEIPT_BODY,
};
use crate::error::ProtocolError;
use crate::types::{
    DeliveryStatus, Digest256, ExecutionStatus, PublicKeyBytes, ReceiptState, RequestId,
    SessionId, SignatureBytes, PROTOCOL_NAME, PROTOCOL_VERSION,
};

/// TEE Meter metadata bound to a usage receipt (Section 11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterMetadata {
    pub measurement: Digest256,
    pub attestation_ref: Digest256,
    pub meter_public_key: PublicKeyBytes,
}

impl CanonicalEncode for MeterMetadata {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.measurement.encode_canonical(buf);
        self.attestation_ref.encode_canonical(buf);
        self.meter_public_key.encode_canonical(buf);
    }
}

/// Deterministic integer usage measurement and calculated cost (Section 11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMetrics {
    pub unit: String,
    pub quantity: u64,
    pub unit_price: u128,
    pub unit_scale: u64,
    pub total_cost: u128,
}

impl CanonicalEncode for UsageMetrics {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.unit.encode_canonical(buf);
        self.quantity.encode_canonical(buf);
        self.unit_price.encode_canonical(buf);
        self.unit_scale.encode_canonical(buf);
        self.total_cost.encode_canonical(buf);
    }
}

/// Chunk metadata for streamed responses (Section 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunkMetadata {
    pub stream_id: RequestId,
    pub chunk_index: u32,
    pub is_final_chunk: bool,
}

impl CanonicalEncode for StreamChunkMetadata {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.stream_id.encode_canonical(buf);
        self.chunk_index.encode_canonical(buf);
        self.is_final_chunk.encode_canonical(buf);
    }
}

/// Immutable core of a VUAP usage receipt.
///
/// Every field affecting session binding, ordering, execution identity, meter identity,
/// or financial amounts is committed into `receipt_hash` so no field can be silently
/// mutated after TEE Meter signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptBody {
    pub protocol: String,
    pub version: String,
    pub session_id: SessionId,
    pub request_id: RequestId,
    pub sequence: u64,
    pub provider_id: String,
    pub gateway_id: String,
    pub request_hash: Digest256,
    pub response_hash: Digest256,
    pub meter: MeterMetadata,
    pub usage: UsageMetrics,
    pub execution_status: ExecutionStatus,
    pub timestamp: u64,
    pub previous_receipt_hash: Digest256,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_chunk: Option<StreamChunkMetadata>,
}

impl ReceiptBody {
    /// Computes the deterministic SHA-256 `receipt_hash` over canonical bytes.
    pub fn compute_hash(&self) -> Digest256 {
        Digest256::sha256_tagged(TAG_RECEIPT_BODY, &self.to_canonical_bytes())
    }

    /// Validates static protocol version invariants on the receipt body.
    pub fn validate_header(&self) -> Result<(), ProtocolError> {
        if self.protocol != PROTOCOL_NAME || self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedProtocol {
                protocol: self.protocol.clone(),
                version: self.version.clone(),
            });
        }
        Ok(())
    }
}

impl CanonicalEncode for ReceiptBody {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.protocol.encode_canonical(buf);
        self.version.encode_canonical(buf);
        self.session_id.encode_canonical(buf);
        self.request_id.encode_canonical(buf);
        self.sequence.encode_canonical(buf);
        self.provider_id.encode_canonical(buf);
        self.gateway_id.encode_canonical(buf);
        self.request_hash.encode_canonical(buf);
        self.response_hash.encode_canonical(buf);
        self.meter.encode_canonical(buf);
        self.usage.encode_canonical(buf);
        self.execution_status.encode_canonical(buf);
        self.timestamp.encode_canonical(buf);
        self.previous_receipt_hash.encode_canonical(buf);
        self.stream_chunk.encode_canonical(buf);
    }
}

/// Canonical payload signed by the TEE Meter, Provider, and Gateway to attest to a receipt hash.
pub fn receipt_signing_payload(
    session_id: &SessionId,
    sequence: u64,
    receipt_hash: &Digest256,
) -> Vec<u8> {
    let mut buf = Vec::new();
    session_id.encode_canonical(&mut buf);
    sequence.encode_canonical(&mut buf);
    receipt_hash.encode_canonical(&mut buf);
    buf
}

/// Canonical payload signed by the AI Agent to acknowledge delivery of a specific response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAcknowledgementPayload {
    pub session_id: SessionId,
    pub request_id: RequestId,
    pub sequence: u64,
    pub receipt_hash: Digest256,
    pub response_hash: Digest256,
    pub timestamp: u64,
}

impl CanonicalEncode for AgentAcknowledgementPayload {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.session_id.encode_canonical(buf);
        self.request_id.encode_canonical(buf);
        self.sequence.encode_canonical(buf);
        self.receipt_hash.encode_canonical(buf);
        self.response_hash.encode_canonical(buf);
        self.timestamp.encode_canonical(buf);
    }
}

/// Agent delivery acknowledgement with signature (Section 5.1 & 11.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAcknowledgement {
    pub payload: AgentAcknowledgementPayload,
    pub signature: SignatureBytes,
}

impl AgentAcknowledgement {
    /// Verifies that `signature` is a valid Ed25519 signature by `agent_pubkey`
    /// and matches the expected receipt binding.
    pub fn verify(
        &self,
        agent_pubkey: &PublicKeyBytes,
        expected_body: &ReceiptBody,
        expected_receipt_hash: &Digest256,
    ) -> Result<(), ProtocolError> {
        if self.payload.session_id != expected_body.session_id {
            return Err(ProtocolError::FieldMismatch {
                field: "session_id",
                expected: expected_body.session_id.to_string(),
                actual: self.payload.session_id.to_string(),
            });
        }
        if self.payload.request_id != expected_body.request_id {
            return Err(ProtocolError::FieldMismatch {
                field: "request_id",
                expected: expected_body.request_id.to_string(),
                actual: self.payload.request_id.to_string(),
            });
        }
        if self.payload.sequence != expected_body.sequence {
            return Err(ProtocolError::FieldMismatch {
                field: "sequence",
                expected: expected_body.sequence.to_string(),
                actual: self.payload.sequence.to_string(),
            });
        }
        if self.payload.receipt_hash != *expected_receipt_hash {
            return Err(ProtocolError::ReceiptHashMismatch {
                expected: expected_receipt_hash.to_hex(),
                actual: self.payload.receipt_hash.to_hex(),
            });
        }
        if self.payload.response_hash != expected_body.response_hash {
            return Err(ProtocolError::FieldMismatch {
                field: "response_hash",
                expected: expected_body.response_hash.to_hex(),
                actual: self.payload.response_hash.to_hex(),
            });
        }
        verify_domain(
            agent_pubkey,
            SIG_AGENT_ACK,
            &self.payload.to_canonical_bytes(),
            &self.signature,
            "agent_acknowledgement",
        )
    }
}

/// Independent billing claim submitted by an API Provider (Section 5.3 & 16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderBillingClaim {
    pub session_id: SessionId,
    pub request_id: RequestId,
    pub sequence: u64,
    pub provider_id: String,
    pub receipt_hash: Digest256,
    pub claimed_quantity: u64,
    pub claimed_total_cost: u128,
    pub provider_signature: SignatureBytes,
}

impl ProviderBillingClaim {
    /// Returns the canonical byte representation of the claim excluding the signature.
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.session_id.encode_canonical(&mut buf);
        self.request_id.encode_canonical(&mut buf);
        self.sequence.encode_canonical(&mut buf);
        self.provider_id.encode_canonical(&mut buf);
        self.receipt_hash.encode_canonical(&mut buf);
        self.claimed_quantity.encode_canonical(&mut buf);
        self.claimed_total_cost.encode_canonical(&mut buf);
        buf
    }

    /// Verifies the provider's signature over this billing claim.
    pub fn verify_signature(&self, provider_pubkey: &PublicKeyBytes) -> Result<(), ProtocolError> {
        verify_domain(
            provider_pubkey,
            SIG_PROVIDER_CLAIM,
            &self.canonical_payload(),
            &self.provider_signature,
            "provider_billing_claim",
        )
    }
}

/// Complete VUAP usage receipt envelope with separated participant signatures (Section 11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageReceipt {
    pub body: ReceiptBody,
    pub receipt_hash: Digest256,
    pub delivery_status: DeliveryStatus,
    pub state: ReceiptState,
    pub meter_signature: Option<SignatureBytes>,
    pub provider_signature: Option<SignatureBytes>,
    pub gateway_signature: Option<SignatureBytes>,
    pub agent_acknowledgement: Option<AgentAcknowledgement>,
}

impl UsageReceipt {
    /// Creates an unsigned receipt in `ReceiptState::Generated` with computed `receipt_hash`.
    pub fn new(body: ReceiptBody) -> Result<Self, ProtocolError> {
        body.validate_header()?;
        let receipt_hash = body.compute_hash();
        Ok(Self {
            body,
            receipt_hash,
            delivery_status: DeliveryStatus::Pending,
            state: ReceiptState::Generated,
            meter_signature: None,
            provider_signature: None,
            gateway_signature: None,
            agent_acknowledgement: None,
        })
    }

    /// Recomputes `body.compute_hash()` and verifies it matches `self.receipt_hash`.
    pub fn verify_hash(&self) -> Result<(), ProtocolError> {
        self.body.validate_header()?;
        let actual = self.body.compute_hash();
        if actual != self.receipt_hash {
            return Err(ProtocolError::ReceiptHashMismatch {
                expected: self.receipt_hash.to_hex(),
                actual: actual.to_hex(),
            });
        }
        Ok(())
    }

    /// Verifies the TEE Meter signature against `self.body.meter.meter_public_key`.
    pub fn verify_meter_signature(&self) -> Result<(), ProtocolError> {
        self.verify_hash()?;
        let sig = self
            .meter_signature
            .as_ref()
            .ok_or(ProtocolError::InvalidSignature { role: "meter" })?;
        let payload =
            receipt_signing_payload(&self.body.session_id, self.body.sequence, &self.receipt_hash);
        verify_domain(
            &self.body.meter.meter_public_key,
            SIG_METER_RECEIPT,
            &payload,
            sig,
            "meter",
        )
    }

    /// Verifies the Provider signature against `provider_pubkey`.
    pub fn verify_provider_signature(&self, provider_pubkey: &PublicKeyBytes) -> Result<(), ProtocolError> {
        self.verify_hash()?;
        let sig = self
            .provider_signature
            .as_ref()
            .ok_or(ProtocolError::InvalidSignature { role: "provider" })?;
        let payload =
            receipt_signing_payload(&self.body.session_id, self.body.sequence, &self.receipt_hash);
        verify_domain(provider_pubkey, SIG_PROVIDER_RECEIPT, &payload, sig, "provider")
    }

    /// Verifies the Gateway signature against `gateway_pubkey`.
    pub fn verify_gateway_signature(&self, gateway_pubkey: &PublicKeyBytes) -> Result<(), ProtocolError> {
        self.verify_hash()?;
        let sig = self
            .gateway_signature
            .as_ref()
            .ok_or(ProtocolError::InvalidSignature { role: "gateway" })?;
        let payload =
            receipt_signing_payload(&self.body.session_id, self.body.sequence, &self.receipt_hash);
        verify_domain(gateway_pubkey, SIG_GATEWAY_RECEIPT, &payload, sig, "gateway")
    }

    /// Verifies the Agent delivery acknowledgement against `agent_pubkey`.
    pub fn verify_agent_acknowledgement(&self, agent_pubkey: &PublicKeyBytes) -> Result<(), ProtocolError> {
        self.verify_hash()?;
        let ack = self
            .agent_acknowledgement
            .as_ref()
            .ok_or(ProtocolError::InvalidSignature {
                role: "agent_acknowledgement",
            })?;
        ack.verify(agent_pubkey, &self.body, &self.receipt_hash)
    }
}
