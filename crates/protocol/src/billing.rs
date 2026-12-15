use crate::error::ProtocolError;
use crate::receipt::UsageMetrics;
use crate::types::{DeliveryStatus, ExecutionStatus, PricingPolicy, RoundingMode};

/// Deterministic integer-only billing calculator (Section 12, 13, 14).
///
/// Never uses floating-point arithmetic.
pub struct BillingCalculator;

impl BillingCalculator {
    /// Calculates the raw metered cost for `quantity` units under `policy`,
    /// independent of delivery status (used when the TEE Meter creates a receipt).
    pub fn calculate_metered_cost(
        policy: &PricingPolicy,
        quantity: u64,
        execution_status: ExecutionStatus,
    ) -> Result<u128, ProtocolError> {
        policy.validate()?;

        match execution_status {
            ExecutionStatus::Failed => Ok(0),
            ExecutionStatus::Error => Ok(policy.error_charge),
            ExecutionStatus::Partial if !policy.bill_partial_execution => Ok(0),
            ExecutionStatus::Completed | ExecutionStatus::Partial => {
                if quantity == 0 {
                    return match execution_status {
                        ExecutionStatus::Completed if policy.minimum_charge > 0 => {
                            Ok(policy.minimum_charge)
                        }
                        ExecutionStatus::Completed => Err(ProtocolError::InvalidPricingPolicy(
                            "completed execution cannot have zero measured units when minimum_charge is 0"
                                .into(),
                        )),
                        _ => Ok(0),
                    };
                }

                let qty = u128::from(quantity);
                let scale = u128::from(policy.unit_scale);
                let numerator = qty
                    .checked_mul(policy.unit_price)
                    .ok_or(ProtocolError::ArithmeticOverflow)?;

                let scaled = match policy.rounding_mode {
                    RoundingMode::Floor => numerator / scale,
                    RoundingMode::Ceil => {
                        let rem = numerator % scale;
                        let q = numerator / scale;
                        if rem == 0 {
                            q
                        } else {
                            q.checked_add(1).ok_or(ProtocolError::ArithmeticOverflow)?
                        }
                    }
                    RoundingMode::NearestHalfUp => {
                        let rem = numerator % scale;
                        let q = numerator / scale;
                        let double_rem = rem.checked_mul(2).ok_or(ProtocolError::ArithmeticOverflow)?;
                        if double_rem >= scale {
                            q.checked_add(1).ok_or(ProtocolError::ArithmeticOverflow)?
                        } else {
                            q
                        }
                    }
                };

                if execution_status == ExecutionStatus::Completed {
                    Ok(scaled.max(policy.minimum_charge))
                } else {
                    Ok(scaled)
                }
            }
        }
    }

    /// Calculates the billable cost to the Agent considering both execution and delivery status (Section 13).
    pub fn calculate_billable_cost(
        policy: &PricingPolicy,
        quantity: u64,
        execution_status: ExecutionStatus,
        delivery_status: DeliveryStatus,
    ) -> Result<u128, ProtocolError> {
        let metered = Self::calculate_metered_cost(policy, quantity, execution_status)?;
        if metered == 0 {
            return Ok(0);
        }

        let is_delivered = matches!(
            delivery_status,
            DeliveryStatus::Delivered | DeliveryStatus::Acknowledged
        );

        if is_delivered || policy.bill_undelivered {
            Ok(metered)
        } else {
            Ok(0)
        }
    }

    /// Verifies that a receipt's `UsageMetrics` conforms to the committed `PricingPolicy`.
    pub fn verify_usage_against_policy(
        policy: &PricingPolicy,
        usage: &UsageMetrics,
        execution_status: ExecutionStatus,
    ) -> Result<(), ProtocolError> {
        policy.validate()?;
        if usage.unit != policy.unit_name {
            return Err(ProtocolError::FieldMismatch {
                field: "usage.unit",
                expected: policy.unit_name.clone(),
                actual: usage.unit.clone(),
            });
        }
        if usage.unit_price != policy.unit_price {
            return Err(ProtocolError::FieldMismatch {
                field: "usage.unit_price",
                expected: policy.unit_price.to_string(),
                actual: usage.unit_price.to_string(),
            });
        }
        if usage.unit_scale != policy.unit_scale {
            return Err(ProtocolError::FieldMismatch {
                field: "usage.unit_scale",
                expected: policy.unit_scale.to_string(),
                actual: usage.unit_scale.to_string(),
            });
        }

        let expected_cost =
            Self::calculate_metered_cost(policy, usage.quantity, execution_status)?;
        if usage.total_cost != expected_cost {
            return Err(ProtocolError::UsageCostMismatch {
                expected: expected_cost,
                claimed: usage.total_cost,
            });
        }
        Ok(())
    }
}

/// Computes remaining budget `R = B - S - U` enforcing invariant `S + U <= B` (Section 14).
pub fn remaining_budget(
    authorized_budget: u128,
    previously_settled: u128,
    newly_billable: u128,
) -> Result<u128, ProtocolError> {
    let total_settled = previously_settled
        .checked_add(newly_billable)
        .ok_or(ProtocolError::ArithmeticOverflow)?;
    if total_settled > authorized_budget {
        return Err(ProtocolError::BudgetExceeded {
            budget: authorized_budget,
            attempted: total_settled,
        });
    }
    Ok(authorized_budget - total_settled)
}