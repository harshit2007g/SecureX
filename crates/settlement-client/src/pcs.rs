use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default Intel Provisioning Certification Service (PCS) v4 base URL.
pub const DEFAULT_INTEL_PCS_V4_URL: &str = "https://api.trustedservices.intel.com/tdx/certification/v4";

/// Validation errors for Intel PCS / PCCS collateral configuration and TCB freshness.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PcsConfigError {
    #[error("PCS/PCCS base URL must use https:// in production mode: {0}")]
    InsecureUrl(String),
    #[error("PCS/PCCS base URL cannot be empty")]
    EmptyUrl,
    #[error("collateral max age must be greater than zero seconds")]
    ZeroMaxAge,
    #[error("PCK CRL revocation check cannot be disabled in production mode")]
    CrlDisabledInProduction,
    #[error("TCB evaluation data number {found} is older than minimum required {required}")]
    StaleTcbEvaluationDataNumber { found: u64, required: u64 },
    #[error("collateral expired: age {age_secs}s exceeds max allowed {max_age_secs}s")]
    CollateralExpired { age_secs: u64, max_age_secs: u64 },
    #[error("TCB status '{0}' is not accepted by policy")]
    RejectedTcbStatus(String),
}

/// Configuration for fetching and validating Intel TDX PCS v4 / PCCS collateral.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcsCollateralConfig {
    /// Base URL for Intel PCS v4 or a self-hosted PCCS instance.
    pub base_url: String,
    /// Maximum allowed age (in seconds) for cached TCB Info, QE Identity, and CRLs.
    pub max_collateral_age_secs: u64,
    /// Minimum acceptable Intel `tcbEvaluationDataNumber` to block downgraded collateral.
    pub min_tcb_evaluation_data_number: u64,
    /// Whether to require PCK CRL revocation checks during quote verification.
    pub enforce_pck_crl: bool,
    /// Accepted Intel TCB status strings (e.g., `["UpToDate"]`).
    pub accepted_tcb_statuses: Vec<String>,
    /// When `true`, enforces HTTPS and mandatory CRL verification.
    pub production_mode: bool,
}

impl Default for PcsCollateralConfig {
    fn default() -> Self {
        Self::production()
    }
}

impl PcsCollateralConfig {
    /// Strict production defaults targeting Intel PCS v4 directly.
    pub fn production() -> Self {
        Self {
            base_url: DEFAULT_INTEL_PCS_V4_URL.to_string(),
            max_collateral_age_secs: 86_400, // 24 hours
            min_tcb_evaluation_data_number: 1,
            enforce_pck_crl: true,
            accepted_tcb_statuses: vec!["UpToDate".to_string()],
            production_mode: true,
        }
    }

    /// Relaxed local PCCS defaults for devnet / staging testing.
    pub fn staging(pccs_url: impl Into<String>) -> Self {
        Self {
            base_url: pccs_url.into(),
            max_collateral_age_secs: 7 * 86_400, // 7 days
            min_tcb_evaluation_data_number: 0,
            enforce_pck_crl: true,
            accepted_tcb_statuses: vec!["UpToDate".to_string(), "SWHardeningNeeded".to_string()],
            production_mode: false,
        }
    }

    /// Validates that this configuration satisfies security invariants.
    pub fn validate(&self) -> Result<(), PcsConfigError> {
        let trimmed = self.base_url.trim();
        if trimmed.is_empty() {
            return Err(PcsConfigError::EmptyUrl);
        }
        if self.production_mode && !trimmed.starts_with("https://") {
            return Err(PcsConfigError::InsecureUrl(trimmed.to_string()));
        }
        if self.max_collateral_age_secs == 0 {
            return Err(PcsConfigError::ZeroMaxAge);
        }
        if self.production_mode && !self.enforce_pck_crl {
            return Err(PcsConfigError::CrlDisabledInProduction);
        }
        Ok(())
    }

    /// Checks collateral freshness, evaluation data number, and TCB status against this policy.
    pub fn check_collateral(
        &self,
        tcb_evaluation_data_number: u64,
        collateral_age_secs: u64,
        tcb_status: &str,
    ) -> Result<(), PcsConfigError> {
        self.validate()?;

        if tcb_evaluation_data_number < self.min_tcb_evaluation_data_number {
            return Err(PcsConfigError::StaleTcbEvaluationDataNumber {
                found: tcb_evaluation_data_number,
                required: self.min_tcb_evaluation_data_number,
            });
        }
        if collateral_age_secs > self.max_collateral_age_secs {
            return Err(PcsConfigError::CollateralExpired {
                age_secs: collateral_age_secs,
                max_age_secs: self.max_collateral_age_secs,
            });
        }
        if !self.accepted_tcb_statuses.iter().any(|s| s == tcb_status) {
            return Err(PcsConfigError::RejectedTcbStatus(tcb_status.to_string()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_config_validates_and_accepts_fresh_uptodate_collateral() {
        let cfg = PcsCollateralConfig::production();
        assert!(cfg.validate().is_ok());
        assert!(cfg.check_collateral(18, 3600, "UpToDate").is_ok());
    }

    #[test]
    fn rejects_insecure_url_or_disabled_crl_in_production() {
        let mut cfg = PcsCollateralConfig::production();
        cfg.base_url = "http://localhost:8081/sgx/certification/v4".to_string();
        assert!(matches!(cfg.validate(), Err(PcsConfigError::InsecureUrl(_))));

        let mut cfg = PcsCollateralConfig::production();
        cfg.enforce_pck_crl = false;
        assert_eq!(cfg.validate(), Err(PcsConfigError::CrlDisabledInProduction));
    }

    #[test]
    fn rejects_stale_tcb_eval_expired_collateral_and_bad_status() {
        let mut cfg = PcsCollateralConfig::production();
        cfg.min_tcb_evaluation_data_number = 15;

        assert_eq!(
            cfg.check_collateral(14, 100, "UpToDate"),
            Err(PcsConfigError::StaleTcbEvaluationDataNumber {
                found: 14,
                required: 15,
            })
        );
        assert_eq!(
            cfg.check_collateral(15, 90_000, "UpToDate"),
            Err(PcsConfigError::CollateralExpired {
                age_secs: 90_000,
                max_age_secs: 86_400,
            })
        );
        assert_eq!(
            cfg.check_collateral(15, 100, "OutOfDate"),
            Err(PcsConfigError::RejectedTcbStatus("OutOfDate".to_string()))
        );
    }
}