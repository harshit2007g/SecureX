use vuap_simulator::{fmt_usd, run_phase1_milestone_simulation};

fn main() {
    println!("=== VUAP Phase 1 Local Protocol Simulator ===");
    println!("NOTE: Uses DevelopmentMockTeeMeter (non-hardware simulator for Phase 1 only).\n");

    let out = run_phase1_milestone_simulation();
    let r = &out.report;

    println!("Session ID:                      {}", r.session_id);
    println!("Session status:                  {:?}", out.session_status);
    println!("Gateway crashed:                 {}", out.gateway_crashed);
    println!("Total authorized budget:         {}", fmt_usd(out.total_authorized_budget));
    println!("Total reserved budget (cumul.):  {}", fmt_usd(out.total_reserved_budget));
    println!("Total claimed usage (provider):  {}", fmt_usd(r.total_claimed_usage));
    println!("Total verified billable usage:   {}", fmt_usd(r.verified_billable_usage));
    println!("Disputed usage (unacked/frozen): {}", fmt_usd(r.disputed_usage));
    println!("Rejected inflated provider claims:{}", fmt_usd(r.rejected_inflated_usage));
    println!("Unused balance:                  {}", fmt_usd(r.unused_balance));
    println!("Acknowledged receipts:           {}", r.acknowledged_count);
    println!("Missing acknowledgements:        {}", r.unacknowledged_count);
    println!("Inflated claims detected:        {}", r.inflated_claim_count);
    println!("Receipt-chain verification:      {:?}", r.chain_status);
    println!("Evidence reconciliation status:  {:?}", r.reconciliation_status);
    println!("Duplicate sequence rejected:     {}", out.duplicate_rejected);
    println!("Tampered receipt rejected:       {}", out.tampered_rejected);
    println!("Cross-session replay rejected:   {}", out.cross_session_replay_rejected);

    if !r.discrepancies.is_empty() {
        println!("\nDetected Discrepancies ({}):", r.discrepancies.len());
        for (idx, d) in r.discrepancies.iter().enumerate() {
            println!("  {}. {:?}", idx + 1, d);
        }
    }
}
