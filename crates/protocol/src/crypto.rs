use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

use crate::canonical::CanonicalEncode;
use crate::error::ProtocolError;
use crate::types::{Digest256, PublicKeyBytes, SessionAuthorization, SessionId, SignatureBytes};

/// Domain separation tag for the genesis link of a session's receipt hash chain.
pub const TAG_CHAIN_GENESIS: &[u8] = b"VUAP:CHAIN_GENESIS:v1";
/// Domain separation tag for hashing `ReceiptBody`.
pub const TAG_RECEIPT_BODY: &[u8] = b"VUAP:RECEIPT_BODY:v1";

/// Domain tag for Agent session authorization signature.
pub const SIG_SESSION_AUTH: &[u8] = b"VUAP:SIG:SESSION_AUTH:v1";
/// Domain tag for TEE Meter receipt signature.
pub const SIG_METER_RECEIPT: &[u8] = b"VUAP:SIG:METER_RECEIPT:v1";
/// Domain tag for Provider receipt attestation signature.
pub const SIG_PROVIDER_RECEIPT: &[u8] = b"VUAP:SIG:PROVIDER_RECEIPT:v1";
/// Domain tag for Provider billing claim signature.
pub const SIG_PROVIDER_CLAIM: &[u8] = b"VUAP:SIG:PROVIDER_CLAIM:v1";
/// Domain tag for Gateway receipt recording signature.
pub const SIG_GATEWAY_RECEIPT: &[u8] = b"VUAP:SIG:GATEWAY_RECEIPT:v1";
/// Domain tag for Agent delivery acknowledgement signature.
pub const SIG_AGENT_ACK: &[u8] = b"VUAP:SIG:AGENT_ACK:v1";

/// Ed25519 signing keypair wrapper. Secret key material is never logged or serialized.
pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    /// Generates a fresh random Ed25519 keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Creates a deterministic keypair from a 32-byte seed (intended for tests/simulators).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Returns the corresponding 32-byte public key.
    pub fn public_key(&self) -> PublicKeyBytes {
        PublicKeyBytes(self.signing_key.verifying_key().to_bytes())
    }

    /// Signs a domain-separated canonical message.
    pub fn sign_domain(&self, domain_tag: &[u8], payload: &[u8]) -> SignatureBytes {
        let msg = domain_separated_message(domain_tag, payload);
        let sig: Signature = self.signing_key.sign(&msg);
        SignatureBytes(sig.to_bytes())
    }

    /// Signs a session authorization payload as the AI Agent.
    pub fn authorize_session(&self, parameters: crate::types::SessionParameters) -> SessionAuthorization {
        let sig = self.sign_domain(SIG_SESSION_AUTH, &parameters.to_canonical_bytes());
        SessionAuthorization {
            parameters,
            authorization_signature: sig,
        }
    }
}

/// Verifies an Ed25519 signature over a domain-separated payload.
pub fn verify_domain(
    public_key: &PublicKeyBytes,
    domain_tag: &[u8],
    payload: &[u8],
    signature: &SignatureBytes,
    role: &'static str,
) -> Result<(), ProtocolError> {
    let vk = VerifyingKey::from_bytes(&public_key.0).map_err(|_| ProtocolError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(&signature.0);
    let msg = domain_separated_message(domain_tag, payload);
    vk.verify(&msg, &sig)
        .map_err(|_| ProtocolError::InvalidSignature { role })
}

/// Verifies the agent's signature over `SessionAuthorization`.
pub fn verify_session_authorization(auth: &SessionAuthorization) -> Result<(), ProtocolError> {
    verify_domain(
        &auth.parameters.agent,
        SIG_SESSION_AUTH,
        &auth.parameters.to_canonical_bytes(),
        &auth.authorization_signature,
        "agent_session_authorization",
    )
}

/// Computes the deterministic genesis `previous_receipt_hash` for sequence 1 of a session.
pub fn genesis_receipt_hash(session_id: &SessionId) -> Digest256 {
    Digest256::sha256_tagged(TAG_CHAIN_GENESIS, &session_id.to_canonical_bytes())
}

fn domain_separated_message(domain_tag: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + domain_tag.len() + payload.len());
    let tag_len = u32::try_from(domain_tag.len()).expect("domain tag exceeds u32::MAX");
    out.extend_from_slice(&tag_len.to_be_bytes());
    out.extend_from_slice(domain_tag);
    out.extend_from_slice(payload);
    out
}
