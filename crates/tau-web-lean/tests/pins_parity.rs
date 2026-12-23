//! Native Lean 4 differential parity harness and negative controls for `tau_web_lean::pins`.

#![forbid(unsafe_code)]

#[path = "support/pins_oracle.rs"]
mod oracle;

use std::collections::BTreeSet;
use tau_web_lean::pins::Event;

/// Every recorded trace. With `TAU_WEB_LEAN_PINS_ORACLE_FULL` naming a full step dump, a
/// divergence names its exact step and field.
#[test]
fn native_lean_differential_parity_of_every_trace_variant_and_boundary() {
    let full = std::env::var("TAU_WEB_LEAN_PINS_ORACLE_FULL")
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
/// every guard and a facade that dropped one could not pass; and every event occurs in it.
#[test]
fn negative_control_every_broken_guard_changes_a_trace() {
    let variants = oracle::variants();
    let current = variants[0].1;
    assert_eq!(variants.len(), 16);
    let ids = |at| (0..oracle::TRACES_PER_VARIANT).map(move |n| n * 16 + at);
    let mut events = BTreeSet::new();
    let mut run = |id, p| {
        let note = |_, event: &Event, _: &_| {
            events.insert(match event {
                Event::Reset { .. } => 0,
                Event::RescueLast { .. } => 1,
                Event::ReadyToReset { .. } => 2,
                Event::Attest { .. } => 3,
                Event::Published { .. } => 4,
                Event::Reinstall { .. } => 5,
                Event::Restore { .. } => 6,
                Event::Verify { .. } => 7,
                Event::Restart => 8,
                Event::Claim { .. } => 9,
                Event::Connect { .. } => 10,
            });
            Ok(())
        };
        oracle::trace(id, p, note).expect("trace")
    };
    let mut unreached = Vec::new();
    for (at, (name, broken)) in variants.iter().enumerate().skip(1) {
        if !ids(at).any(|id| run(id, *broken) != run(id, current)) {
            unreached.push(name);
        }
    }
    assert!(unreached.is_empty(), "no trace depends on {unreached:?}");
    assert_eq!(events.len(), 11, "events reached: {events:?}");
}

#[test]
fn negative_control_oracle_mutation_reports_case_id_step_and_field() {
    // The shape checks at either end need no trace replayed beyond the first.
    let report = |oracle: &str, stride| oracle::check(oracle, None, stride).unwrap_err();
    let golden = oracle::GOLDEN;

    let err = report(&golden.replacen("CONST|1", "CONST|0", 1), 1);
    assert!(err.starts_with("CONST:"), "{err}");
    let err = report(&golden.replacen("ADMITS|0", "ADMITS|1", 1), 1);
    assert!(err.starts_with("ADMITS/source_admits_pin:"), "{err}");
    let deep = golden.replacen("DEEP|2147483648|32|32|", "DEEP|2147483648|32|31|", 1);
    let err = report(&deep, 1);
    assert!(err.starts_with("DEEP/2147483648/32:"), "{err}");

    // One cell of one row changed, for a hashed trace and for a single recorded step.
    let break_cell = |text: &str, row: &str, at: usize| -> String {
        let change = |line: &str| {
            let mut cells: Vec<&str> = line.split('|').collect();
            if line.starts_with(row) {
                cells[at] = "00000000";
            }
            cells.join("|")
        };
        text.lines().map(change).collect::<Vec<_>>().join("\n")
    };
    let mut steps = Vec::new();
    for id in 0..4 {
        oracle::trace(id, oracle::variants()[id].1, |n, _, now| {
            steps.push(format!("STEP|{id}|{n}|{}", now.join("|")));
            Ok(())
        })
        .expect("trace");
    }
    let steps = steps.join("\n");
    for (at, field) in oracle::FIELDS.iter().enumerate() {
        let named = format!("field `{field}`");
        let err = report(&break_cell(golden, "TRACE|3|", 2 + at), 1);
        assert!(err.starts_with("TRACE/3/attest_single_use:"), "{err}");
        assert!(err.contains(&named), "{err}");
        let full = break_cell(&steps, "STEP|2|17|", 3 + at);
        let err = oracle::check(golden, Some(&full), 1).unwrap_err();
        let step = "TRACE/2/attest_author_matches/step-17:";
        assert!(err.starts_with(step) && err.contains(&named), "{err}");
    }

    let cut = golden.trim_end().rsplit_once('\n').unwrap().0;
    let err = report(cut, usize::MAX);
    assert!(err.contains("missing line"), "{err}");
    let err = report(&format!("{golden}extra\n"), usize::MAX);
    assert!(err.contains("unexpected trailing line"), "{err}");
}
