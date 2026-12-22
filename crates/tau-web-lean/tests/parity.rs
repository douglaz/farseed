//! Native Lean 4 differential parity harness and negative controls for `tau_web_lean::allocation`.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use tau_web_lean::allocation::{
    self as lean, Completion, Credential, Event, Family, Identity, Journal, Mapping, Next, Params,
    RoleRow, Secret, World,
};

const ORACLE_GOLDEN: &str = include_str!("allocation-oracle.txt");

fn fam_str(f: Family) -> &'static str {
    ["M", "P", "H"][f as usize]
}

fn id_str(i: Identity) -> String {
    format!(
        "{}:{}:{}:{}",
        i.epoch,
        i.version,
        fam_str(i.family),
        i.index
    )
}

fn ids_str(ids: &[Identity]) -> String {
    let ids: Vec<String> = ids.iter().copied().map(id_str).collect();
    format!("[{}]", ids.join(","))
}

fn mapping_str(m: &Mapping) -> String {
    format!(
        "{}>{}/{}/{}",
        id_str(m.allocation),
        m.entry,
        m.predecessor.map_or_else(|| "-".into(), id_str),
        m.machine.map_or_else(|| "-".into(), |n| n.to_string()),
    )
}

fn journal_str(j: &Journal) -> String {
    let cer = j.ceremony.map_or("-", |c| ["full", "skip"][c as usize]);
    let ents: Vec<String> = j
        .entries
        .iter()
        .map(|e| {
            format!(
                "{}={}",
                id_str(e.id),
                ["R", "C", "F", "D"][e.status as usize]
            )
        })
        .collect();
    let mappings: Vec<String> = j.mappings.iter().map(mapping_str).collect();
    let failures: Vec<String> = j
        .failures
        .iter()
        .map(|f| format!("{}@{}", id_str(f.id), f.checked_sequence))
        .collect();
    format!(
        "{};{};{}/{}/{};{};{};[{}];{};[{}];{};[{}]",
        j.epoch,
        j.version,
        j.next.machine,
        j.next.pass,
        j.next.handoff,
        u8::from(j.restored),
        cer,
        ents.join(","),
        ids_str(&j.create_intents),
        mappings.join(","),
        j.sequence,
        failures.join(",")
    )
}

fn world_str(p: Params, w: &World) -> String {
    let adm = format!(
        "{}{}{}",
        u8::from(lean::admits(p, &w.journal, Family::Machine)),
        u8::from(lean::admits(p, &w.journal, Family::Pass)),
        u8::from(lean::admits(p, &w.journal, Family::Handoff)),
    );
    let sh = w.sheet.as_ref().map_or_else(|| "-".into(), journal_str);
    format!(
        "{adm}|{}|{sh}|{}|{}|{}|{}",
        journal_str(&w.journal),
        w.next_seed,
        ids_str(&w.issued),
        ids_str(&w.pending),
        ids_str(&w.sent),
    )
}

fn machine(index: u32) -> Identity {
    Identity {
        epoch: 0,
        version: 1,
        family: Family::Machine,
        index,
    }
}

/// Opaque associations every transition must retain: both optional members present, then absent.
fn mappings() -> Vec<Mapping> {
    vec![
        Mapping {
            allocation: machine(1),
            entry: 7,
            predecessor: Some(machine(0)),
            machine: Some(3),
        },
        Mapping {
            allocation: machine(0),
            entry: 8,
            predecessor: None,
            machine: None,
        },
    ]
}

fn fnv1a_line(mut h: u64, s: &str) -> u64 {
    for &b in s.as_bytes().iter().chain(b"\n") {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn pick_event(rng: u64, w: &World) -> (Event, u64) {
    let r1 = rng
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let r2 = r1
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let (kind, arg) = ((r1 >> 32) % 15, r2 >> 32);
    // Bits the identity choice does not use.
    let coin = (r2 >> 40) % 4 != 3;
    let fam = [Family::Machine, Family::Pass, Family::Handoff][(arg % 3) as usize];
    let pick_id = || {
        let len = w.journal.entries.len();
        if len > 0 && arg % 4 != 3 {
            w.journal.entries[(arg % len as u64) as usize].id
        } else {
            Identity {
                epoch: w.journal.epoch,
                version: 1,
                family: fam,
                index: (arg % 5) as u32,
            }
        }
    };
    let ev = match kind {
        0 => Event::Ceremony {
            completion: if arg.is_multiple_of(2) {
                Completion::FullReentry
            } else {
                Completion::Skipped
            },
            appended: !arg.is_multiple_of(3),
        },
        1..=3 => Event::Allocate(fam),
        4 => Event::Created(pick_id()),
        5 => Event::Failed {
            id: pick_id(),
            checked_sequence: w.journal.sequence + u32::from(!coin),
            appended: !arg.is_multiple_of(5),
        },
        6 => Event::Destroy(pick_id()),
        7 => Event::ExportSheet,
        8 => Event::Restore,
        9 => Event::Replace,
        10 => Event::BeginCreate(pick_id()),
        11 => Event::CreateIntent {
            id: pick_id(),
            appended: coin,
        },
        12 => Event::SendCreate {
            id: w.pending.first().copied().unwrap_or_else(pick_id),
            appended: coin,
        },
        13 => Event::Inconclusive((arg % 4) as u32),
        _ => Event::Replay,
    };
    (ev, r2)
}

fn diff_world(case_id: &str, expected: &str, actual: &str) -> Result<(), String> {
    if expected == actual {
        return Ok(());
    }
    let names = [
        "admits",
        "journal",
        "sheet",
        "next_seed",
        "issued",
        "pending",
        "sent",
    ];
    let (ep, ap): (Vec<_>, Vec<_>) = (expected.split('|').collect(), actual.split('|').collect());
    for (i, name) in names.iter().enumerate() {
        let (e, a) = (
            ep.get(i).copied().unwrap_or("<missing>"),
            ap.get(i).copied().unwrap_or("<missing>"),
        );
        if e != a {
            return Err(format!(
                "{case_id}: field `{name}` diverged: expected `{e}`, got `{a}`"
            ));
        }
    }
    Err(format!("{case_id}: world state diverged"))
}

fn compare_oracle(oracle_text: &str, full_steps: Option<&str>) -> Result<(), String> {
    let mut lines = oracle_text.lines();
    let p = lean::current_params();

    let exp_const = lines.next().ok_or("CONST: missing oracle header")?;
    let act_const = format!(
        "CONST|count={}|indexLimit={}|current={},{},{},{},{}",
        lean::role_count(),
        lean::index_limit(),
        u8::from(p.restored_allocates_none),
        u8::from(p.backup_recorded),
        u8::from(p.unsent_failure),
        u8::from(p.failure_durable),
        u8::from(p.sender_fence),
    );
    if exp_const != act_const {
        return Err(format!(
            "CONST: field `constants` diverged: expected `{exp_const}`, got `{act_const}`"
        ));
    }

    let creds = [
        "sshClient",
        "attestSender",
        "attestRecipient",
        "relay",
        "postHarness",
        "attestAuthority",
    ];
    let secs = ["ed25519Seed", "secp256k1"];
    for role in 0..=15u32 {
        let exp = lines
            .next()
            .ok_or_else(|| format!("ROLE/{role}: missing line"))?;
        let desc = match lean::role_row(role) {
            None => "none".into(),
            Some(RoleRow {
                family,
                credential,
                secret,
            }) => {
                let (c, s): (Credential, Secret) = (credential, secret);
                format!(
                    "some:{},{},{}",
                    fam_str(family),
                    creds[c as usize],
                    secs[s as usize]
                )
            }
        };
        let act = format!("ROLE|{role}|{desc}");
        if exp != act {
            return Err(format!(
                "ROLE/{role}: field `row` diverged: expected `{exp}`, got `{act}`"
            ));
        }
    }

    let limit = lean::index_limit();
    for fam in [Family::Machine, Family::Pass, Family::Handoff] {
        for start in [limit - 1, limit] {
            let mut w0 = lean::init_world();
            w0.journal.ceremony = Some(Completion::FullReentry);
            w0.journal.next = match fam {
                Family::Machine => Next {
                    machine: start,
                    ..Default::default()
                },
                Family::Pass => Next {
                    pass: start,
                    ..Default::default()
                },
                Family::Handoff => Next {
                    handoff: start,
                    ..Default::default()
                },
            };
            let w1 = lean::step(p, &w0, &Event::Allocate(fam));
            let w2 = lean::step(p, &w1, &Event::Allocate(fam));
            for (step_idx, w) in [&w0, &w1, &w2].into_iter().enumerate() {
                let id = format!("BOUND/{}/{start}/step-{step_idx}", fam_str(fam));
                let exp = lines.next().ok_or_else(|| format!("{id}: missing line"))?;
                let rest = exp
                    .strip_prefix(&format!("BOUND|{}|{start}|{step_idx}|", fam_str(fam)))
                    .ok_or_else(|| format!("{id}: bad prefix `{exp}`"))?;
                diff_world(&id, rest, &world_str(p, w))?;
            }
        }
    }

    let mut full_iter = full_steps.map(str::lines);
    let prefix = [
        Event::Allocate(Family::Machine),
        Event::Ceremony {
            completion: Completion::Skipped,
            appended: false,
        },
        Event::Ceremony {
            completion: Completion::FullReentry,
            appended: true,
        },
        Event::Allocate(Family::Machine),
        Event::ExportSheet,
        Event::Allocate(Family::Pass),
        Event::BeginCreate(machine(0)),
        Event::SendCreate {
            id: machine(0),
            appended: true,
        },
        Event::Created(machine(0)),
        Event::Destroy(machine(0)),
        Event::Allocate(Family::Machine),
        Event::BeginCreate(machine(1)),
        Event::Failed {
            id: machine(1),
            checked_sequence: 4,
            appended: true,
        },
        Event::SendCreate {
            id: machine(1),
            appended: true,
        },
        Event::Restore,
        Event::Allocate(Family::Handoff),
        Event::Replace,
    ];
    for trace_id in 0..2000u64 {
        let mut rng = (trace_id + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut w = lean::init_world();
        w.journal.mappings = mappings();
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let mut check_step = |step_idx: usize, st: &str| -> Result<(), String> {
            h = fnv1a_line(h, st);
            if let Some(ref mut it) = full_iter {
                let id = format!("TRACE/{trace_id}/step-{step_idx}");
                let line = it.next().ok_or_else(|| format!("{id}: missing full row"))?;
                let exp = line
                    .strip_prefix(&format!("STEP|{trace_id}|{step_idx}|"))
                    .ok_or_else(|| format!("{id}: bad prefix `{line}`"))?;
                diff_world(&id, exp, st)?;
            }
            Ok(())
        };
        check_step(0, &world_str(p, &w))?;
        for (i, ev) in prefix.into_iter().enumerate() {
            w = lean::step(p, &w, &ev);
            check_step(i + 1, &world_str(p, &w))?;
        }
        for step_idx in prefix.len() + 1..=prefix.len() + 24 {
            let (ev, next) = pick_event(rng, &w);
            rng = next;
            w = lean::step(p, &w, &ev);
            check_step(step_idx, &world_str(p, &w))?;
        }
        let id = format!("TRACE/{trace_id}");
        let exp = lines.next().ok_or_else(|| format!("{id}: missing line"))?;
        let rest = exp
            .strip_prefix(&format!("TRACE|{trace_id}|"))
            .ok_or_else(|| format!("{id}: bad prefix `{exp}`"))?;
        let (exp_hash, exp_world) = rest
            .split_once('|')
            .ok_or_else(|| format!("{id}: malformed"))?;
        let act_hash = format!("{h:016x}");
        if exp_hash != act_hash {
            return Err(format!(
                "{id}: field `trace_steps_digest` diverged: expected `{exp_hash}`, got `{act_hash}`"
            ));
        }
        diff_world(&id, exp_world, &world_str(p, &w))?;
    }
    if let Some(extra) = lines.next() {
        return Err(format!("ORACLE: unexpected trailing line `{extra}`"));
    }
    if let Some(mut it) = full_iter
        && let Some(extra) = it.next()
    {
        return Err(format!("ORACLE_FULL: unexpected trailing line `{extra}`"));
    }
    Ok(())
}

#[test]
fn native_lean_differential_parity_2000_traces_bounds_and_roles() {
    let full = std::env::var("TAU_WEB_LEAN_ORACLE_FULL")
        .ok()
        .map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")));
    compare_oracle(ORACLE_GOLDEN, full.as_deref())
        .unwrap_or_else(|e| panic!("native Lean differential parity failed: {e}"));
}

#[test]
fn negative_control_restored_allocates_none_false_emits_duplicate_identity() {
    let events = [
        Event::Ceremony {
            completion: Completion::FullReentry,
            appended: true,
        },
        Event::ExportSheet,
        Event::Allocate(Family::Machine),
        Event::Restore,
        Event::Allocate(Family::Machine),
    ];
    let run = |p| {
        events
            .iter()
            .fold(lean::init_world(), |w, ev| lean::step(p, &w, ev))
    };
    let w_prod = run(lean::current_params());
    let w_weak = run(Params {
        restored_allocates_none: false,
        ..lean::current_params()
    });
    let unique: HashSet<_> = w_weak
        .issued
        .iter()
        .map(|i| (i.epoch, i.version, i.family as u8, i.index))
        .collect();
    assert_eq!(w_prod.issued.len(), 1);
    assert!(unique.len() < w_weak.issued.len());
    assert_ne!(w_weak, w_prod);
}

#[test]
fn negative_control_backup_recorded_false_admits_index_zero_without_ceremony() {
    let w_prod = lean::step(
        lean::current_params(),
        &lean::init_world(),
        &Event::Allocate(Family::Machine),
    );
    let w_weak = lean::step(
        Params {
            backup_recorded: false,
            ..lean::current_params()
        },
        &lean::init_world(),
        &Event::Allocate(Family::Machine),
    );
    assert!(w_prod.issued.is_empty());
    assert_eq!(w_weak.issued.len(), 1);
    assert_eq!(w_weak.issued[0].index, 0);
    assert_ne!(w_weak, w_prod);
}

/// Each unsent-create guard alone decides its case: a proof against a stale sequence, a proof whose
/// append failed, and a sender the writer already terminalized.
#[test]
fn negative_controls_of_the_unsent_create_guards_change_their_own_case() {
    let current = lean::current_params();
    let failed = |checked_sequence, appended| Event::Failed {
        id: machine(0),
        checked_sequence,
        appended,
    };
    let send = Event::SendCreate {
        id: machine(0),
        appended: true,
    };
    let cases = [
        (
            Params {
                unsent_failure: false,
                ..current
            },
            vec![failed(0, true)],
        ),
        (
            Params {
                failure_durable: false,
                ..current
            },
            vec![failed(1, false)],
        ),
        (
            Params {
                sender_fence: false,
                ..current
            },
            vec![Event::BeginCreate(machine(0)), failed(1, true), send],
        ),
    ];
    for (weak, events) in cases {
        let start = [
            Event::Ceremony {
                completion: Completion::Skipped,
                appended: true,
            },
            Event::Allocate(Family::Machine),
        ];
        let run = |p| {
            (start.iter().chain(&events)).fold(lean::init_world(), |world, event| {
                lean::step(p, &world, event)
            })
        };
        let (prod, broken) = (run(current), run(weak));
        assert_ne!(prod, broken, "{weak:?}");
        assert!(prod.sent.is_empty(), "{weak:?}");
        assert_eq!(broken.journal.entries[0].status, lean::Status::Failed);
    }
}

#[test]
fn negative_control_oracle_mutation_reports_case_id_and_field() {
    let mutated =
        ORACLE_GOLDEN.replacen("BOUND|M|2147483647|0|111|", "BOUND|M|2147483647|0|011|", 1);
    let err = compare_oracle(&mutated, None).unwrap_err();
    assert!(
        err.contains("BOUND/M/2147483647/step-0") && err.contains("`admits`"),
        "{err}"
    );

    let mut lines: Vec<String> = ORACLE_GOLDEN.lines().map(str::to_string).collect();
    let idx = lines
        .iter()
        .position(|l| l.starts_with("TRACE|42|"))
        .unwrap();
    let mut parts: Vec<String> = lines[idx].split('|').map(str::to_string).collect();
    parts[2] = "0000000000000000".into();
    lines[idx] = parts.join("|");
    let err = compare_oracle(&(lines.join("\n") + "\n"), None).unwrap_err();
    assert!(
        err.contains("TRACE/42") && err.contains("`trace_steps_digest`"),
        "{err}"
    );
}
