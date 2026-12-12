use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::canonical::CanonicalEncode;
use crate::error::ProtocolError;

/// Protocol identifier constant embedded in every receipt.
pub const PROTOCOL_NAME: &str = "VUAP";
/// Protocol version constant embedded in every receipt.
pub const PROTOCOL_VERSION: &str = "1.0";

/// Default monetary scale: 1 USD = 1_000_000 micro-USD.
pub const MICRO_UNITS_PER_UNIT: u128 = 1_000_000;

/// 32-byte cryptographic digest (SHA-256 in the off-chain pipeline).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest256(pub [u8; 32]);

impl Digest256 {
    /// Returns the zero digest `[0u8; 32]`.
    pub const fn zero() -> Self {
        Self([0u8; 32])
    }

    /// Computes a domain-separated SHA-256 digest over `tag` and `data`.
    pub fn sha256_tagged(tag: &[u8], data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        let tag_len = u32::try_from(tag.len()).expect("domain tag exceeds u32::MAX");
        hasher.update(tag_len.to_be_bytes());
        hasher.update(tag);
        hasher.update(data);
        let result = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        Self(out)
    }

    /// Parses a 32-byte hex digest with optional `0x` prefix.
    pub fn from_hex(s: &str) -> Result<Self, ProtocolError> {
        let trimmed = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(trimmed).map_err(|e| ProtocolError::InvalidHex(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(ProtocolError::InvalidHex(format!(
                "expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// Returns the lowercase `0x`-prefixed hex encoding.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Returns a reference to the underlying bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Digest256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Display for Digest256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl CanonicalEncode for Digest256 {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.0.encode_canonical(buf);
    }
}

impl Serialize for Digest256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Unique identifier for a VUAP payment session.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SessionId(pub Digest256);

impl SessionId {
    /// Derives a deterministic session identifier from authorization parameters.
    pub fn derive(
        agent: &PublicKeyBytes,
        gateway: &PublicKeyBytes,
        nonce: u64,
        expiry: u64,
    ) -> Self {
        let mut payload = Vec::new();
        agent.encode_canonical(&mut payload);
        gateway.encode_canonical(&mut payload);
        nonce.encode_canonical(&mut payload);
        expiry.encode_canonical(&mut payload);
        Self(Digest256::sha256_tagged(b"VUAP:SESSION_ID:v1", &payload))
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({})", self.0)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl CanonicalEncode for SessionId {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.0.encode_canonical(buf);
    }
}

/// Unique identifier for an API request within a session.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequestId(pub Digest256);

impl RequestId {
    /// Derives a request identifier bound to `session_id` and a caller-provided request label/nonce.
    pub fn derive(session_id: &SessionId, label: &str) -> Self {
        let mut payload = Vec::new();
        session_id.encode_canonical(&mut payload);
        label.encode_canonical(&mut payload);
        Self(Digest256::sha256_tagged(b"VUAP:REQUEST_ID:v1", &payload))
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({})", self.0)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl CanonicalEncode for RequestId {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.0.encode_canonical(buf);
    }
}

/// 32-byte Ed25519 verifying key wrapper.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKeyBytes(pub [u8; 32]);

impl PublicKeyBytes {
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtocolError> {
        let d = Digest256::from_hex(s)?;
        Ok(Self(d.0))
    }
}

impl fmt::Debug for PublicKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Display for PublicKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl CanonicalEncode for PublicKeyBytes {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.0.encode_canonical(buf);
    }
}

impl Serialize for PublicKeyBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for PublicKeyBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 64-byte Ed25519 signature wrapper.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes(pub [u8; 64]);

impl SignatureBytes {
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtocolError> {
        let trimmed = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(trimmed).map_err(|e| ProtocolError::InvalidHex(e.to_string()))?;
        if bytes.len() != 64 {
            return Err(ProtocolError::InvalidHex(format!(
                "expected 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Display for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl CanonicalEncode for SignatureBytes {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.0.encode_canonical(buf);
    }
}

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Session lifecycle states (Section 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionStatus {
    Created,
    Active,
    Settling,
    Closing,
    Disputed,
    Closed,
}

/// Execution outcomes for an API request (Section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Completed,
    Partial,
    Failed,
    Error,
}

impl CanonicalEncode for ExecutionStatus {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        let tag: u8 = match self {
            Self::Completed => 1,
            Self::Partial => 2,
            Self::Failed => 3,
            Self::Error => 4,
        };
        tag.encode_canonical(buf);
    }
}

/// Delivery state of the API response (Section 11 & 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Pending,
    Delivered,
    Acknowledged,
    Undelivered,
}

impl CanonicalEncode for DeliveryStatus {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        let tag: u8 = match self {
            Self::Pending => 1,
            Self::Delivered => 2,
            Self::Acknowledged => 3,
            Self::Undelivered => 4,
        };
        tag.encode_canonical(buf);
    }
}

/// Lifecycle state of an individual usage receipt (Section 11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptState {
    Generated,
    MeterSigned,
    ProviderAttested,
    GatewayRecorded,
    Delivered,
    Acknowledged,
    Verified,
    IncludedInCheckpoint,
    Settled,
    Disputed,
}

/// Integer-only rounding modes for partial-unit billing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    Floor,
    Ceil,
    NearestHalfUp,
}

impl CanonicalEncode for RoundingMode {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        let tag: u8 = match self {
            Self::Floor => 1,
            Self::Ceil => 2,
            Self::NearestHalfUp => 3,
        };
        tag.encode_canonical(buf);
    }
}

/// Machine-readable provider pricing policy committed by hash in the session authorization.
///
/// All monetary fields (`unit_price`, `minimum_charge`, `error_charge`) are exact
/// integer base units with `currency_decimals` scale (never floating-point).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricingPolicy {
    pub provider_id: String,
    pub unit_name: String,
    pub currency_code: String,
    pub currency_decimals: u8,
    /// Price in base monetary units per `unit_scale` billable units.
    pub unit_price: u128,
    /// Number of billable units priced by `unit_price` (must be >= 1).
    pub unit_scale: u64,
    /// Minimum charge applied to billable completed requests.
    pub minimum_charge: u128,
    /// Fixed charge for `ExecutionStatus::Error` responses (0 if errors are free).
    pub error_charge: u128,
    /// Whether `ExecutionStatus::Partial` responses are billable for measured delivered units.
    pub bill_partial_execution: bool,
    /// Whether executed-but-undelivered responses are billable (default false per Section 13).
    pub bill_undelivered: bool,
    pub rounding_mode: RoundingMode,
}

impl PricingPolicy {
    /// Validates invariants of the pricing policy.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.provider_id.is_empty() {
            return Err(ProtocolError::InvalidPricingPolicy(
                "provider_id cannot be empty".into(),
            ));
        }
        if self.unit_name.is_empty() {
            return Err(ProtocolError::InvalidPricingPolicy(
                "unit_name cannot be empty".into(),
            ));
        }
        if self.unit_scale == 0 {
            return Err(ProtocolError::InvalidPricingPolicy(
                "unit_scale must be >= 1".into(),
            ));
        }
        Ok(())
    }

    /// Computes the deterministic SHA-256 commitment hash of this pricing policy.
    pub fn commitment_hash(&self) -> Digest256 {
        Digest256::sha256_tagged(b"VUAP:PRICING_POLICY:v1", &self.to_canonical_bytes())
    }
}

impl CanonicalEncode for PricingPolicy {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.provider_id.encode_canonical(buf);
        self.unit_name.encode_canonical(buf);
        self.currency_code.encode_canonical(buf);
        self.currency_decimals.encode_canonical(buf);
        self.unit_price.encode_canonical(buf);
        self.unit_scale.encode_canonical(buf);
        self.minimum_charge.encode_canonical(buf);
        self.error_charge.encode_canonical(buf);
        self.bill_partial_execution.encode_canonical(buf);
        self.bill_undelivered.encode_canonical(buf);
        self.rounding_mode.encode_canonical(buf);
    }
}

/// Core session parameters authorized by the AI Agent (Section 7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionParameters {
    pub session_id: SessionId,
    pub agent: PublicKeyBytes,
    pub gateway: PublicKeyBytes,
    pub provider_policy_hash: Digest256,
    pub max_budget: u128,
    pub expiry: u64,
    pub pricing_policy_hash: Digest256,
    pub meter_measurement: Digest256,
    pub meter_public_key: PublicKeyBytes,
    pub settlement_interval: u64,
    pub dispute_window: u64,
    pub nonce: u64,
}

impl CanonicalEncode for SessionParameters {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.session_id.encode_canonical(buf);
        self.agent.encode_canonical(buf);
        self.gateway.encode_canonical(buf);
        self.provider_policy_hash.encode_canonical(buf);
        self.max_budget.encode_canonical(buf);
        self.expiry.encode_canonical(buf);
        self.pricing_policy_hash.encode_canonical(buf);
        self.meter_measurement.encode_canonical(buf);
        self.meter_public_key.encode_canonical(buf);
        self.settlement_interval.encode_canonical(buf);
        self.dispute_window.encode_canonical(buf);
        self.nonce.encode_canonical(buf);
    }
}

/// Signed session authorization produced by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAuthorization {
    pub parameters: SessionParameters,
    pub authorization_signature: SignatureBytes,
}

/// Formats integer micro-units (`decimals = 6`) as a human-readable decimal string without floats.
pub fn format_base_units(amount: u128, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let scale = 10u128.pow(u32::from(decimals));
    let whole = amount / scale;
    let frac = amount % scale;
    format!("{whole}.{frac:0width$}", width = decimals as usize)
}
