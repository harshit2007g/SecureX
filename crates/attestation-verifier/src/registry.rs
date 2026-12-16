use std::collections::HashSet;

use vuap_protocol::{Digest256, PublicKeyBytes};

/// Approved measurement allowlist, revocation registry, and trusted platform keys.
#[derive(Debug, Clone, Default)]
pub struct MeasurementRegistry {
    approved_measurements: HashSet<Digest256>,
    revoked_measurements: HashSet<Digest256>,
    approved_runtime_measurements: HashSet<Digest256>,
    trusted_platform_signers: HashSet<PublicKeyBytes>,
}

impl MeasurementRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a code measurement (`MRTD`) to the approved allowlist.
    pub fn approve_measurement(&mut self, measurement: Digest256) {
        self.approved_measurements.insert(measurement);
    }

    /// Revokes a code measurement (`MRTD`), immediately invalidating quotes using it (`P2-T06`).
    pub fn revoke_measurement(&mut self, measurement: Digest256) {
        self.revoked_measurements.insert(measurement);
    }

    /// Optionally restricts approved runtime measurement registers (`RTMR`).
    pub fn approve_runtime_measurement(&mut self, rtmr: Digest256) {
        self.approved_runtime_measurements.insert(rtmr);
    }

    /// Registers a trusted platform attestation signer public key (e.g., Intel TDX Quoting Enclave).
    pub fn trust_platform_signer(&mut self, signer: PublicKeyBytes) {
        self.trusted_platform_signers.insert(signer);
    }

    pub fn is_revoked(&self, measurement: &Digest256) -> bool {
        self.revoked_measurements.contains(measurement)
    }

    pub fn is_approved(&self, measurement: &Digest256) -> bool {
        !self.is_revoked(measurement) && self.approved_measurements.contains(measurement)
    }

    pub fn is_runtime_approved(&self, rtmr: &Digest256) -> bool {
        self.approved_runtime_measurements.is_empty()
            || self.approved_runtime_measurements.contains(rtmr)
    }

    pub fn is_trusted_signer(&self, signer: &PublicKeyBytes) -> bool {
        self.trusted_platform_signers.contains(signer)
    }
}