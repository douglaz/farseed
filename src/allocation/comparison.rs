//! The companion comparison (ADR-0032, "How the implementation is compared"; `CNF-3`): the
//! allocation witness file, read at run time from the pinned tree and never compiled in
//! (ADR-0031), drives the production core, [`Metadata`], through every trace: its seed table, its
//! event translation, and its persisted JSON form, which every step reloads from. After each step
//! the outcome and the `journal` projection (`spec/docs/design/witness-file-v1.md`) are compared.
//! Anything the reader does not know fails, and every failure names its trace and step.

use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const FILE: &str = "spec/docs/design/allocation-witnesses-v2.json";

/// The module's guard parameters, sorted (witness-file-v1.md).
const GUARDS: [&str; 2] = ["backupRecorded", "restoredAllocatesNone"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    #[allow(
        dead_code,
        reason = "required; a witness is labelled from it before parsing"
    )]
    declarations: Vec<String>,
    assumptions: BTreeMap<String, bool>,
    pair: Option<Pair>,
    start: Value,
    steps: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    side: Outcome,
    with: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    event: Value,
    allocation: Option<Outcome>,
    identity: Option<Value>,
    recorded: Option<bool>,
    journal: Value,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Admitted,
    Refused,
}

/// witness-file-v1.md's allocation events, read once their provenance is checked.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Witnessed {
    SeedBackup {
        completion: Completion,
        append: Append,
    },
    Allocate {
        family: Family,
    },
    Created {
        identity: Identity,
    },
    Failed {
        identity: Identity,
    },
    Destroyed {
        identity: Identity,
    },
    ExportSheet,
    Restore,
    Replace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Append {
    provenance: String,
    durable: bool,
}

/// The provenance ADR-0032's closed vocabulary gives each event kind.
fn provenance(kind: &str) -> &'static str {
    match kind {
        "allocate" => "model request",
        "created" | "failed" | "destroyed" => "adapter observation",
        "restore" => "import or restore",
        _ => "operator act",
    }
}

/// The driver names seed ordinal `n` `seed-n`, the same seed in every trace.
fn seed(ordinal: u64) -> String {
    format!("seed-{ordinal}")
}

fn ordinal(seed: &str) -> Result<u64, String> {
    let n = seed.strip_prefix("seed-").and_then(|n| n.parse().ok());
    n.ok_or_else(|| format!("a seed the driver never named ({seed})"))
}

/// Rewrites every `seed` member at any depth: the file's ordinal `n` to the core's identifier
/// `seed-n` when `named`, or back.
fn reseed(v: &mut Value, named: bool) -> Result<(), String> {
    if let Some(s) = v.get_mut("seed") {
        let swapped = match (named, s.as_u64(), s.as_str()) {
            (true, Some(n), _) => seed(n).into(),
            (false, _, Some(s)) => ordinal(s)?.into(),
            _ => return Err(format!("not a seed: {s}")),
        };
        *s = swapped;
    }
    match v {
        Value::Array(items) => items.iter_mut().try_for_each(|v| reseed(v, named)),
        Value::Object(members) => {
            (members.iter_mut().filter(|m| m.0 != "seed")).try_for_each(|m| reseed(m.1, named))
        }
        _ => Ok(()),
    }
}

/// `core`'s persisted JSON in the projection's vocabulary: seeds as ordinals, each identity
/// flattened into its entry, and no ceremony record spelled `none`.
fn project(core: &Metadata) -> Result<Value, String> {
    let mut v = serde_json::to_value(core).map_err(|e| e.to_string())?;
    reseed(&mut v, false)?;
    for e in v["entries"].as_array_mut().into_iter().flatten() {
        let status = e["status"].take();
        *e = e["identity"].take();
        e["status"] = status;
    }
    if v["seed_backup"].is_null() {
        v["seed_backup"] = "none".into();
    }
    Ok(v)
}

/// The core `journal` projects, loaded through its persisted JSON form.
fn load(journal: &Value) -> Result<Metadata, String> {
    let mut v = journal.clone();
    reseed(&mut v, true)?;
    for e in v["entries"]
        .as_array_mut()
        .ok_or("entries is not an array")?
    {
        let status = e.as_object_mut().and_then(|m| m.remove("status"));
        *e = json!({ "identity": e.take(), "status": status });
    }
    if v["seed_backup"] == "none" {
        v["seed_backup"] = Value::Null;
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Drives the core through `trace`. A step the reader cannot read is an error; each step where
/// the core differs from the file is one entry of the result, with its step number.
fn drive(label: &str, trace: &Trace) -> Result<Vec<(usize, String)>, String> {
    let mut core = load(&trace.start).map_err(|e| format!("{label}: start: {e}"))?;
    // A Replace takes the next ordinal after every one the trace has named.
    let named = core.entries.iter().map(|e| &e.identity.seed);
    let named = named.chain([&core.seed]).filter_map(|s| ordinal(s).ok());
    let mut fresh = named.max().unwrap_or(0);
    let (mut exported, mut differences) = (None, Vec::new());
    for (n, step) in (1..).zip(&trace.steps) {
        let at = format!("{label}, step {n}");
        let step: Step = serde_json::from_value(step.clone()).map_err(|e| format!("{at}: {e}"))?;
        let (mut event, kind) = (step.event.clone(), step.event["kind"].as_str());
        let given = event.as_object_mut().and_then(|m| m.remove("provenance"));
        let kind = kind.unwrap_or_default();
        if given.as_ref().and_then(Value::as_str) != Some(provenance(kind)) {
            return Err(format!("{at}: {kind} with provenance {given:?}"));
        }
        let event = reseed(&mut event, true)
            .and_then(|()| serde_json::from_value::<Witnessed>(event).map_err(|e| e.to_string()));
        let event = event.map_err(|e| format!("{at}: {e}"))?;
        let fail = |e: String| format!("{at} ({kind}): {e}");
        let (mut allocation, mut admitted, mut recorded) = (None, None, None);
        let unchecked = match event {
            Witnessed::SeedBackup { completion, append } => {
                if append.provenance != "storage outcome of an append" {
                    return Err(fail(format!("append provenance {}", append.provenance)));
                }
                let event = Event::SeedBackup {
                    seed: core.seed.clone(),
                    completion,
                };
                recorded = Some(append.durable && core.apply(&event).is_ok());
                None
            }
            Witnessed::Allocate { family } => {
                let issued = core.issue(family).and_then(|identity| {
                    core.apply(&Event::Reserve(identity.clone()))
                        .map(|()| identity)
                });
                allocation = Some(
                    issued
                        .as_ref()
                        .map_or(Outcome::Refused, |_| Outcome::Admitted),
                );
                if let Ok(identity) = issued {
                    let mut v = serde_json::to_value(identity).map_err(|e| fail(e.to_string()))?;
                    reseed(&mut v, false).map_err(fail)?;
                    admitted = Some(v);
                }
                None
            }
            Witnessed::Created { identity } => Some(Event::Created(identity)),
            Witnessed::Failed { identity } => Some(Event::Failed(identity)),
            Witnessed::Destroyed { identity } => Some(Event::Destroyed(identity)),
            Witnessed::ExportSheet => {
                exported = Some(core.export());
                None
            }
            // With no sheet exported, there is nothing to restore.
            Witnessed::Restore => exported.clone().map(Event::Restore),
            Witnessed::Replace => {
                fresh += 1;
                Some(Event::Replace { seed: seed(fresh) })
            }
        };
        // A refused observation, restore or Replace changes nothing, which is what the file
        // expects of one the journal cannot apply; only the journal after it is compared.
        if let Some(event) = unchecked {
            let _ = core.apply(&event);
        }
        let actual =
            json!({ "allocation": allocation, "identity": admitted, "recorded": recorded });
        let (allocation, identity, recorded) = (step.allocation, step.identity, step.recorded);
        let expected =
            json!({ "allocation": allocation, "identity": identity, "recorded": recorded });
        if actual != expected {
            differences.push((
                n,
                fail(format!("outcome: expected {expected}, actual {actual}")),
            ));
        }
        // The next step starts from the persisted form, as the store reloads it.
        let journal = project(&core).map_err(fail)?;
        core = load(&journal).map_err(fail)?;
        if journal != step.journal {
            let expected = &step.journal;
            differences.push((
                n,
                fail(format!("journal: expected {expected}, actual {journal}")),
            ));
        }
    }
    Ok(differences)
}

/// Compares the core with the witness file `bytes`: the record a pass prints, or every failure,
/// each naming its trace and step.
fn compare(bytes: &[u8]) -> Result<String, String> {
    let file: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("not a witness file: {e}"))?;
    let (schema, module) = (&file["schema"], &file["module"]);
    if (schema, module) != (&json!(2), &json!("allocation")) {
        return Err(format!(
            "schema {schema}, module {module}: not 2, allocation"
        ));
    }
    let traces = |member: &str| file[member].as_array().filter(|l| !l.is_empty());
    let (Some(witnesses), Some(enumeration)) = (traces("witnesses"), traces("enumeration")) else {
        return Err("no witnesses or no enumeration: nothing to compare".into());
    };
    let events = file["bound"]["events"].as_u64().unwrap_or_default() as u32;
    let letters = file["bound"]["alphabet"].as_array().map_or(0, Vec::len);
    let (held, mut failures) = (enumeration.len(), Vec::new());
    // Every trace of at most `events` events over the alphabet: a truncated file fails.
    let expected: usize = (0..=events).map(|k| letters.pow(k)).sum();
    if held != expected {
        failures.push(format!(
            "the enumeration holds {held} traces, not the {expected}"
        ));
    }
    let mut record = format!(
        "schema 2, module allocation, bound: {events} events over an alphabet of {letters}\n  \
         compared: {} witnesses and {held} enumerated traces, every step",
        witnesses.len()
    );
    // Every enumerated trace runs from a fresh seed's metadata, projected.
    let initial = project(&Metadata::new(seed(0)))?;
    let mut guarded = Vec::new();
    let named = witnesses.iter().enumerate().map(|(i, w)| {
        let name = w["declarations"][0].as_str().map(str::to_string);
        (name.unwrap_or_else(|| format!("witnesses[{i}]")), w, false)
    });
    let enumerated = enumeration.iter().enumerate();
    let enumerated = enumerated.map(|(i, t)| (format!("enumeration[{i}]"), t, true));
    for (label, value, enumerated) in named.chain(enumerated) {
        let trace = serde_json::from_value::<Trace>(value.clone());
        let trace = match trace.map_err(|e| format!("{label}: {e}")) {
            Ok(trace) if enumerated && trace.start != initial => {
                failures.push(format!("{label}: its start is not the initial journal"));
                continue;
            }
            Ok(trace) => trace,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        // Unpaired traces and refused sides keep both guards; an admitted side drops one alone.
        let admitted = trace.pair.as_ref().filter(|p| p.side == Outcome::Admitted);
        let off: Vec<&String> = trace
            .assumptions
            .iter()
            .filter(|a| !a.1)
            .map(|a| a.0)
            .collect();
        if !trace.assumptions.keys().eq(GUARDS) || off.len() != usize::from(admitted.is_some()) {
            let found = &trace.assumptions;
            failures.push(format!("{label}: assumptions {found:?}: not {GUARDS:?}"));
            continue;
        }
        match (drive(&label, &trace), admitted) {
            (Err(e), _) => failures.push(e),
            (Ok(differences), None) => failures.extend(differences.into_iter().map(|d| d.1)),
            (Ok(differences), Some(pair)) => match differences.first() {
                Some((step, _)) => {
                    guarded.push(off[0].clone());
                    let with = &pair.with;
                    record += &format!("\n  pair: {with} matched; {label} differed at step {step}");
                }
                None => failures.push(format!("{label}: the admitted side matches the core")),
            },
        }
    }
    // Each guard has its own negative control: an admitted side without it alone, which differs.
    let unguarded = GUARDS
        .into_iter()
        .filter(|g| !guarded.iter().any(|o| o == g));
    failures.extend(unguarded.map(|g| format!("no admitted side without {g} differs")));
    match failures.len() {
        0 => Ok(record),
        n => Err(format!(
            "{n} failures, the first:\n{}",
            failures[..n.min(12)].join("\n")
        )),
    }
}

fn pinned_path() -> String {
    format!("{}/{FILE}", env!("CARGO_MANIFEST_DIR"))
}

fn compare_file(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    compare(&bytes).map_err(|e| format!("{path}: {e}"))
}

/// The record: the file, its bound, what was compared, both pairs and the spec commit.
#[test]
fn the_allocation_core_passes_the_companion_comparison() {
    let (path, commit) = (pinned_path(), crate::SPEC_COMMIT);
    let record = compare_file(&path).unwrap_or_else(|e| panic!("{e}"));
    println!("allocation companion comparison: passed\n  file: {path}\n  {record}");
    println!("  spec commit: {commit}");
    assert_eq!(record.matches("pair:").count(), GUARDS.len());
}

/// `CNF-3`'s breaks, made in memory from the pinned file: each must fail, naming the trace.
mod breaks {
    use super::*;

    fn pinned() -> Value {
        serde_json::from_slice(&std::fs::read(pinned_path()).unwrap()).unwrap()
    }

    fn failure(file: &Value) -> String {
        compare(&serde_json::to_vec(file).unwrap()).expect_err("the comparison passed")
    }

    fn witness<'a>(file: &'a mut Value, name: &str) -> &'a mut Value {
        let mut all = file["witnesses"].as_array_mut().unwrap().iter_mut();
        all.find(|w| w["declarations"][0] == name).unwrap()
    }

    #[test]
    fn one_expected_outcome_flipped() {
        let (mut file, name) = (pinned(), "TauWeb.Allocation.successful_trace");
        let steps = witness(&mut file, name)["steps"].as_array_mut().unwrap();
        let at = steps
            .iter()
            .position(|s| s["allocation"] == "admitted")
            .unwrap();
        steps[at]["allocation"] = "refused".into();
        steps[at].as_object_mut().unwrap().remove("identity");
        let e = failure(&file);
        assert!(
            e.contains(&format!("{name}, step {} (allocate): outcome", at + 1)),
            "{e}"
        );
    }

    #[test]
    fn the_file_missing_or_empty() {
        assert!(compare(b"").unwrap_err().contains("not a witness file"));
        let absent = format!(
            "{}/spec/docs/design/absent.json",
            env!("CARGO_MANIFEST_DIR")
        );
        assert!(compare_file(&absent).unwrap_err().starts_with(&absent));
        for member in ["witnesses", "enumeration"] {
            let mut file = pinned();
            file[member] = json!([]);
            assert!(failure(&file).contains("nothing to compare"));
        }
    }

    #[test]
    fn an_unrecognised_event_kind_or_outcome() {
        let mut file = pinned();
        let step = &mut file["enumeration"][1]["steps"][0];
        assert_eq!(step["event"]["kind"], "allocate");
        step["event"]["kind"] = "reallocate".into();
        assert!(failure(&file).contains("enumeration[1], step 1: reallocate with provenance"));
        file["enumeration"][1]["steps"][0]["event"]["provenance"] = "operator act".into();
        let e = failure(&file);
        assert!(
            e.contains("enumeration[1], step 1: unknown variant `reallocate`"),
            "{e}"
        );

        let mut file = pinned();
        file["enumeration"][1]["steps"][0]["allocation"] = "granted".into();
        let e = failure(&file);
        assert!(
            e.contains("enumeration[1], step 1: unknown variant `granted`"),
            "{e}"
        );
    }

    /// A broken guard: dropping the ceremony gate's admitted side, or running it without the other
    /// guard instead, leaves `backupRecorded` with no negative control.
    #[test]
    fn a_guard_without_its_negative_control() {
        let admitted = "TauWeb.Allocation.backup_missing_admitted";
        let mut file = pinned();
        let witnesses = file["witnesses"].as_array_mut().unwrap();
        witnesses.retain(|w| w["declarations"][0] != admitted);
        let e = failure(&file);
        assert!(e.contains("no admitted side without backupRecorded"), "{e}");
        assert!(!e.contains("without restoredAllocatesNone"), "{e}");

        let mut file = pinned();
        let assumptions = json!({ "backupRecorded": true, "restoredAllocatesNone": false });
        witness(&mut file, admitted)["assumptions"] = assumptions;
        let e = failure(&file);
        assert!(e.contains("no admitted side without backupRecorded"), "{e}");
    }
}
