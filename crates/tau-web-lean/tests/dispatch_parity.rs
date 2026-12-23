//! Native Lean 4 differential parity harness and negative controls for `tau_web_lean::dispatch`.

#![forbid(unsafe_code)]

#[path = "support/dispatch_oracle.rs"]
mod oracle;

use std::collections::BTreeSet;
use tau_web_lean::dispatch::Params;

/// Every recorded trace. With `TAU_WEB_LEAN_DISPATCH_ORACLE_FULL` naming a full step dump, a
/// divergence names its exact step and field.
#[test]
fn native_lean_differential_parity_of_every_trace_variant_and_boundary() {
    let full = std::env::var("TAU_WEB_LEAN_DISPATCH_ORACLE_FULL")
        .ok()
        .map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")));
    let compared = oracle::check(oracle::GOLDEN, full.as_deref(), 1)
        .unwrap_or_else(|e| panic!("native Lean differential parity failed: {e}"));
    assert_eq!(
        compared,
        oracle::variants().len() * oracle::TRACES_PER_VARIANT
    );
    assert!(compared >= 1000);
}

/// Breaking any one guard changes some trace the current rules decide, so the corpus reaches
/// every guard and a facade that dropped one could not pass.
#[test]
fn negative_control_every_broken_guard_changes_a_trace() {
    let variants = oracle::variants();
    let current = variants[0].1;
    let guards: BTreeSet<_> = variants[1..].iter().map(|(name, _)| *name).collect();
    // Exhaustive on purpose: a new guard must be added to the broken variants too.
    let Params {
        resource_key: _,
        durable_before_apply: _,
        ended_below_succeeded: _,
        disposition_binds_continuation: _,
        reach: _,
        destructive_stops: _,
        lapse: _,
        reset_into_rescue_only: _,
        newest_activation_read: _,
        disposition_own_resource: _,
        session_destroy_refused: _,
        reset_offer_current_installation: _,
        approved_reinstall_boundary: _,
        failed_prerequisite_withdraws: _,
        approval_reset_requires_rescue: _,
        reset_offer_fresh_keys: _,
        reinstall_withdrawal_effective: _,
        command_hold: _,
        reboot_boot_change: _,
        order_association: _,
        identity_exclusion: _,
        deletion_contact: _,
        pending_cleared: _,
    } = current;
    assert_eq!(guards.len(), 23);
    let run = |id, p| oracle::trace(id, p, |_, _| Ok(())).expect("trace");
    let count = variants.len() as u64;
    let unreached: Vec<_> = (0u64..)
        .zip(&variants)
        .skip(1)
        .filter(|(at, (_, broken))| {
            !(0..oracle::TRACES_PER_VARIANT as u64)
                .map(|n| n * count + at)
                .any(|id| run(id, *broken) != run(id, current))
        })
        .map(|(_, (name, _))| *name)
        .collect();
    assert!(unreached.is_empty(), "no trace depends on {unreached:?}");
}

#[test]
fn negative_control_oracle_mutation_reports_case_id_and_field() {
    // The shape checks at either end need no trace replayed beyond the first.
    let report = |oracle: String, stride| oracle::check(&oracle, None, stride).unwrap_err();
    let golden = oracle::GOLDEN;

    let err = report(golden.replacen("CONST|0", "CONST|1", 1), 1);
    assert!(err.starts_with("CONST: field `current`"), "{err}");

    let err = report(
        golden.replacen("DEEP|2147483648|32|33|", "DEEP|2147483648|32|32|", 1),
        1,
    );
    assert!(err.starts_with("DEEP/2147483648/32:"), "{err}");

    for (at, field) in oracle::FIELDS.iter().enumerate() {
        let mutated: Vec<String> = golden
            .lines()
            .map(|line| {
                let mut cells: Vec<&str> = line.split('|').collect();
                if line.starts_with("TRACE|3|") {
                    cells[2 + at] = "00000000";
                }
                cells.join("|")
            })
            .collect();
        let err = report(mutated.join("\n"), 1);
        assert!(
            err.starts_with("TRACE/3/") && err.contains(&format!("field `{field}`")),
            "{err}"
        );
    }

    let err = report(
        golden.trim_end().rsplit_once('\n').unwrap().0.to_owned(),
        usize::MAX,
    );
    assert!(err.contains("missing line"), "{err}");
    let err = report(format!("{golden}extra\n"), usize::MAX);
    assert!(err.contains("unexpected trailing line"), "{err}");
}
