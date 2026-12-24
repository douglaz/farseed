use super::*;
use crate::jobs::Elevation;
use crate::poc::restore_points::{FORMAT, Point, Tool, point_name};
use crate::poc::targets::TargetRecord;
use crate::store::poc_targets::Enrollment;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"utility session test passphrase".to_vec())
}
fn target(machine: &str) -> TargetRecord {
    TargetRecord {
        machine: machine.into(),
        relay: "wss://relay.invalid/".into(),
        profile: "v1".into(),
        host: "192.0.2.1".into(),
        port: 22,
        user: "arch".into(),
        elevation: Elevation::SudoNoninteractive,
        pin: format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode([3; 32])
        ),
    }
}
fn paired(machines: &[&str]) -> Store<MemoryStorage> {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    for machine in machines {
        block_on(store.poc_enroll(Enrollment {
            target: target(machine),
            approve_existing: true,
            class_answer: Some(crate::dispatch::ClassAnswer::No),
            approve_maintained_access: true,
            key_index: None,
        }))
        .unwrap();
    }
    store
}
fn reopen(store: &Store<MemoryStorage>) -> Result<Store<MemoryStorage>, String> {
    block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        pass(),
    ))
}
fn open(store: &mut Store<MemoryStorage>, machine: &str) -> Rc<Session> {
    let session = block_on(store.probe_open(machine, vec![Read::Vitals])).unwrap();
    store.live_probe_session(&session).unwrap()
}

#[test]
fn a_health_session_needs_no_inference_approval_and_allocates_nothing() {
    let mut store = paired(&["machine-a"]);
    let allocation = store.allocation().export();
    let records = store.next;
    let session = open(&mut store, "machine-a");

    // One record, written before anything is sent, and it names no endpoint or approval.
    assert_eq!(store.next, records + 1);
    let record = serde_json::to_string(&Record::Open {
        session: session.identity.clone(),
        bound: BoundMachine {
            machine: "machine-a".into(),
            identity: store.dispatch.approved_entries["machine-a"]
                .approved
                .identity
                .clone(),
        },
        plan: Plan::Reads {
            reads: vec![Read::Vitals],
        },
    })
    .unwrap();
    assert!(!record.contains("inference"), "{record}");
    assert_eq!(store.allocation().export(), allocation);
    assert!(store.exposure_ledger.is_empty());
    assert!(store.sessions.is_empty());
    assert!(store.credit.sessions.is_empty());
    assert!(store.ai_keys.is_empty());

    // Nothing that starts or pays for model work accepts it.
    assert!(store.live_goal_session(&session.identity).is_err());
    assert!(store.session_configuration(&session.identity).is_err());
    assert!(block_on(store.enter_goal(&session.identity, "install a tool".into(), None)).is_err());
    assert!(store.goals.is_empty());
    assert!(store.inference.limits.borrow().is_empty());
}

#[test]
fn a_health_session_sends_only_the_reads_recorded_for_it() {
    let mut store = paired(&["machine-a"]);
    for refused in [
        vec![],
        vec![Read::Listeners],
        vec![
            Read::Vitals,
            Read::SignIn {
                url: "https://example.invalid/".into(),
            },
        ],
        vec![Read::Vitals, Read::Vitals, Read::Vitals],
    ] {
        assert!(block_on(store.probe_open("machine-a", refused)).is_err());
    }
    assert_eq!(store.utility_sessions_opened(), 0);

    let name = block_on(store.probe_open(
        "machine-a",
        vec![
            Read::Vitals,
            Read::UnitLog {
                service: crate::poc::completion::Unit::Hermes,
            },
        ],
    ))
    .unwrap();
    let session = store.live_probe_session(&name).unwrap();
    assert_eq!(
        store.probe_command(&session, 0).unwrap(),
        crate::jobs::fixed_read(&Read::Vitals.command(), Elevation::SudoNoninteractive)
    );
    assert_eq!(
        store.probe_command(&session, 1).unwrap(),
        "sudo -n sh -c 'journalctl -u hermes.service -n 200 --no-pager -o short-iso'"
    );
    assert!(store.probe_command(&session, 2).is_err());

    // The ordinary command path has no session for it, so no free text can be journaled.
    assert!(store.check_current_session(&session).is_err());
    assert!(
        store
            .check_connection_session_for("machine-a", None)
            .is_err()
    );
    assert!(store.commands.is_empty());
    assert!(store.dispatch.calls.is_empty());
}

#[test]
fn one_open_session_per_machine_and_the_goal_comes_first() {
    let mut store = paired(&["machine-a", "machine-b"]);
    let first = open(&mut store, "machine-a");
    assert_eq!(
        block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap_err(),
        "already bound"
    );
    // Another machine is another session.
    let other = open(&mut store, "machine-b");
    assert_ne!(first.identity, other.identity);

    // Starting a goal ends the read in flight and takes its key holding.
    let goal = block_on(store.poc_bind("machine-a")).unwrap();
    assert!(store.live_goal_session(&goal).is_ok());
    assert!(store.live_probe_session(&first.identity).is_err());
    assert!(store.check_probe_session(&first).is_err());
    assert!(store.probe_command(&first, 0).is_err());
    assert!(first.client_key("machine-a").is_none());
    assert_eq!(
        block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap_err(),
        "already bound"
    );
    assert!(store.live_probe_session(&other.identity).is_ok());

    block_on(store.end_session(&goal)).unwrap();
    open(&mut store, "machine-a");
}

#[test]
fn a_closed_session_is_gone_and_a_reading_names_no_secret() {
    let mut store = paired(&["machine-a"]);
    assert!(block_on(store.probe_open("machine-x", vec![Read::Vitals])).is_err());
    let session = open(&mut store, "machine-a");
    store.probe_close(&session.identity);
    assert!(store.live_probe_session(&session.identity).is_err());
    assert!(session.client_key("machine-a").is_none());
    open(&mut store, "machine-a");

    let observation = Read::Vitals.observe(
        0,
        "load 0.10\ncores 2\nmem_total 8000000\nmem_available 5000000\nuptime 5\nboot 0123abcd-0123-4abc-8def-0123456789ab\ndisk 100 50\nunit hermes active enabled\nunit openclaw inactive disabled\nunit demo-harness inactive disabled\nend\n",
    );
    let reading = json!(Reading::from_observation(160, &observation));
    assert_eq!(reading["checked_utc"], 160);
    assert_eq!(reading["state"], "read");
    assert_eq!(reading["mem_available"], 5_000_000);
    assert_eq!(store.protect_publication(&reading, &[]).unwrap(), reading);
    assert_eq!(
        json!(Reading::unreachable(200, Unreachable::HostKey)),
        json!({"checked_utc":200,"state":"unreachable","reason":"host_key"})
    );
    // A reading the machine did not produce in the fixed shape is no reading.
    assert_eq!(
        json!(Reading::from_observation(
            7,
            &Read::Vitals.observe(0, "load 0.10\n")
        )),
        json!({"checked_utc":7,"state":"unreachable","reason":"reading"})
    );
}

#[test]
fn a_reopened_store_has_no_open_health_session() {
    let mut store = paired(&["machine-a"]);
    let session = open(&mut store, "machine-a");
    let mut reopened = reopen(&store).unwrap();
    assert_eq!(reopened.utility_sessions_opened(), 1);
    assert!(reopened.live_probe_session(&session.identity).is_err());
    assert!(reopened.sessions.is_empty());
    open(&mut reopened, "machine-a");

    // A record for a machine this store never approved stops replay.
    let identity = store.dispatch.approved_entries["machine-a"]
        .approved
        .identity
        .clone();
    block_on(store.commit(&Event::Utility(Record::Open {
        session: "probe-forged".into(),
        bound: BoundMachine {
            machine: "machine-z".into(),
            identity,
        },
        plan: Plan::Reads {
            reads: vec![Read::Vitals],
        },
    })))
    .unwrap();
    assert!(
        reopen(&store)
            .err()
            .unwrap()
            .contains("utility session names no approved machine")
    );
}

// Restore-point steps.

fn hermes() -> Tool {
    crate::poc::restore_points::shipped().remove(0)
}
fn name(number: u8) -> String {
    point_name(1_800_000_000 + u64::from(number), [number; 4])
}
fn snapshot(number: u8) -> Step {
    Step::Snapshot {
        name: name(number),
        tools: vec![hermes()],
    }
}
fn point(name: &str, kind: &str) -> Point {
    serde_json::from_value(json!({"manifest":{"format":FORMAT,"name":name,"created_utc":"2027-01-15T08:00:01Z","kind":kind,
        "tools":[{"id":"hermes","archive":"hermes.tar","sha256":"ab".repeat(32),"bytes":10240,"files":4,
            "present":["~/.hermes"],"absent":[],"unit":{"name":"hermes.service","file":true,"enabled":true,"active":true},
            "local_bin":{"name":"hermes","present":true,"included":true,"target":null},"npm":null,"version":"Hermes v1",
            "checks":[{"command":"hermes --version","passed":true,"advisory":false}]}]},
        "verified":true,"bytes":10240}))
    .unwrap()
}
fn listing(points: Vec<Point>) -> Listing {
    Listing {
        points,
        more: 0,
        foreign: 0,
        damaged: 0,
        leftover: 0,
        free_kib: 4_000_000,
        interrupted: None,
    }
}
fn done(outcome: Outcome) -> Settled {
    Settled::Done {
        outcome: Box::new(outcome),
    }
}
fn saved(number: u8, others: Vec<Point>) -> Settled {
    let mut points = vec![point(&name(number), "manual")];
    points.extend(others);
    done(Outcome::Saved {
        name: name(number),
        verified: true,
        bytes: 10240,
        files: 4,
        listing: listing(points),
    })
}
/// A snapshot from its approval to its recorded outcome.
fn save(store: &mut Store<MemoryStorage>, number: u8, others: Vec<Point>) {
    let session = block_on(store.step_open("machine-a", snapshot(number))).unwrap();
    block_on(store.step_close(&session, saved(number, others))).unwrap();
}

#[test]
fn a_step_session_sends_only_its_recorded_step() {
    let mut store = paired(&["machine-a"]);
    // A path outside the tools' own settings never becomes a step, so it never opens a session.
    let mut outside = hermes();
    outside.paths = vec!["~/.ssh/".into()];
    let refused = Step::Snapshot {
        name: name(1),
        tools: vec![outside],
    };
    assert!(block_on(store.step_open("machine-a", refused)).is_err());
    // A tool that passes the grammar but is not a shipped one, check for check, opens none either.
    let mut reworded = hermes();
    reworded.checks[1] = "hermes gateway stop".into();
    let refused = Step::Snapshot {
        name: name(1),
        tools: vec![reworded],
    };
    assert!(refused.command().is_ok());
    assert_eq!(
        block_on(store.step_open("machine-a", refused)).unwrap_err(),
        "a restore point covers only the Standard AI Bundle's tools, as shipped"
    );
    assert_eq!(store.utility_sessions_opened(), 0);

    let records = store.next;
    let step = snapshot(1);
    let opened = block_on(store.step_open("machine-a", step.clone())).unwrap();
    assert_eq!(store.next, records + 1, "recorded before anything is sent");
    let session = store.live_probe_session(&opened).unwrap();
    let sent = store.probe_command(&session, 0).unwrap();
    let job = &sent[sent.find("/var/lib/tau-web/jobs/").unwrap() + 22..][..48];
    assert!(crate::jobs::valid_id(job), "{job}");
    assert_eq!(
        sent,
        crate::jobs::launch_fixed(
            job,
            "machine-a",
            step.command().unwrap().as_bytes(),
            Elevation::SudoNoninteractive
        )
    );
    assert!(store.probe_command(&session, 1).is_err());
    assert_eq!(store.step_of(&opened), Some(step));

    // No goal, no approval of an endpoint, no credit, and no way to add a command.
    assert!(store.exposure_ledger.is_empty() && store.sessions.is_empty());
    assert!(store.credit.sessions.is_empty() && store.ai_keys.is_empty());
    assert!(store.live_goal_session(&opened).is_err());
    assert!(block_on(store.enter_goal(&opened, "install a tool".into(), None)).is_err());
    assert!(store.check_current_session(&session).is_err());
    assert!(store.commands.is_empty() && store.dispatch.calls.is_empty());

    block_on(store.step_close(&opened, saved(1, Vec::new()))).unwrap();
    // A listing is read directly: it changes nothing, so it needs no job.
    let opened = block_on(store.step_open("machine-a", Step::List)).unwrap();
    let session = store.live_probe_session(&opened).unwrap();
    assert_eq!(
        store.probe_command(&session, 0).unwrap(),
        crate::jobs::fixed_read(
            &Step::List.command().unwrap(),
            Elevation::SudoNoninteractive
        )
    );
}

#[test]
fn a_goal_waits_for_a_step_and_a_step_for_a_goal() {
    let mut store = paired(&["machine-a"]);
    let opened = block_on(store.step_open("machine-a", snapshot(1))).unwrap();
    assert!(
        block_on(store.poc_bind("machine-a"))
            .unwrap_err()
            .contains("restore point step is still open")
    );
    assert!(
        store.live_probe_session(&opened).is_ok(),
        "the step is not ended for a goal"
    );
    assert_eq!(
        block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap_err(),
        "already bound"
    );
    block_on(store.step_close(&opened, saved(1, Vec::new()))).unwrap();

    let goal = block_on(store.poc_bind("machine-a")).unwrap();
    assert_eq!(
        block_on(store.step_open("machine-a", snapshot(2))).unwrap_err(),
        "already bound"
    );
    block_on(store.end_session(&goal)).unwrap();
    block_on(store.step_open("machine-a", snapshot(2))).unwrap();
}

#[test]
fn an_interrupted_step_is_collected_and_never_sent_again_blindly() {
    let mut store = paired(&["machine-a"]);
    let step = snapshot(1);
    let opened = block_on(store.step_open("machine-a", step.clone())).unwrap();
    let session = store.live_probe_session(&opened).unwrap();
    let launch = store.probe_command(&session, 0).unwrap();

    // The page went away before the outcome arrived. The reopened vault still knows the step.
    let mut store = reopen(&store).unwrap();
    assert!(store.live_probe_session(&opened).is_err());
    assert_eq!(
        store.points_view("machine-a")["unsettled"],
        json!(step.approval()[0])
    );
    for next in [snapshot(2), Step::Prune { keep: 5 }, Step::List] {
        assert_eq!(
            block_on(store.step_open("machine-a", next)).unwrap_err(),
            UNSETTLED
        );
    }
    assert!(block_on(store.poc_bind("machine-a")).is_err());

    // Only the job's own record is read back, by the job name the launch carried.
    let collecting = block_on(store.step_collect_open("machine-a")).unwrap();
    let session = store.live_probe_session(&collecting).unwrap();
    let collect = store.probe_command(&session, 0).unwrap();
    let job = &launch[launch.find("/var/lib/tau-web/jobs/").unwrap() + 22..][..48];
    assert_eq!(
        collect,
        crate::jobs::collect_fixed(job, Elevation::SudoNoninteractive)
    );
    assert_ne!(collect, launch);
    assert_eq!(store.step_of(&collecting), Some(step));

    // An outcome nobody can establish allows a listing and nothing else, also after a reopen.
    block_on(store.step_close(&collecting, Settled::Unknown)).unwrap();
    let mut store = reopen(&store).unwrap();
    assert!(store.points_view("machine-a")["unsettled"].is_null());
    assert_eq!(store.points_view("machine-a")["relist"], true);
    assert!(
        block_on(store.step_open("machine-a", snapshot(2)))
            .unwrap_err()
            .contains("read this server's restore points again")
    );
    assert!(block_on(store.step_collect_open("machine-a")).is_err());
    let listed = block_on(store.step_open("machine-a", Step::List)).unwrap();
    block_on(store.step_close(
        &listed,
        done(Outcome::Listed {
            listing: listing(Vec::new()),
        }),
    ))
    .unwrap();
    let mut store = reopen(&store).unwrap();
    assert_eq!(store.points_view("machine-a")["relist"], false);

    // A launch that never arrived ran nothing: the step may be offered again, as a new job.
    let again = block_on(store.step_open("machine-a", snapshot(2))).unwrap();
    let session = store.live_probe_session(&again).unwrap();
    let second = store.probe_command(&session, 0).unwrap();
    store.probe_close(&again);
    let collecting = block_on(store.step_collect_open("machine-a")).unwrap();
    block_on(store.step_close(&collecting, Settled::NotRun)).unwrap();
    assert_eq!(store.points_view("machine-a")["relist"], false);
    let third = block_on(store.step_open("machine-a", snapshot(2))).unwrap();
    let session = store.live_probe_session(&third).unwrap();
    assert_ne!(store.probe_command(&session, 0).unwrap(), second);
}

#[test]
fn a_rollback_takes_only_the_manifest_this_vault_recorded() {
    let mut store = paired(&["machine-a"]);
    // The server also lists a point this vault never saved.
    let foreign = point(&name(9), "manual");
    save(&mut store, 1, vec![foreign.clone()]);
    let view = store.points_view("machine-a");
    assert_eq!(view["points"][0]["verified"], true);
    assert_eq!(view["points"][1]["verified"], false);
    assert_eq!(view["points"][0]["tools"], json!(["hermes"]));
    assert_eq!(store.protect_publication(&view, &[]).unwrap(), view);
    assert!(
        store
            .rollback_step("machine-a", &name(9), vec![hermes()], 1_800_000_100, [7; 4])
            .is_err()
    );

    let step = store
        .rollback_step("machine-a", &name(1), vec![hermes()], 1_800_000_100, [7; 4])
        .unwrap();
    let Step::Restore {
        point: manifest,
        safety,
        resume,
        ..
    } = &step
    else {
        panic!("a rollback is a restore step");
    };
    assert_eq!(manifest, &point(&name(1), "manual").manifest);
    assert_eq!(safety, &point_name(1_800_000_100, [7; 4]));
    assert!(resume.is_none());

    // The same step with a manifest that differs from the recorded one never opens.
    let mut changed = step.clone();
    if let Step::Restore { point, .. } = &mut changed {
        point.tools[0].sha256 = "cd".repeat(32);
    }
    assert!(
        block_on(store.step_open("machine-a", changed))
            .unwrap_err()
            .contains("not saved and verified from this vault")
    );
    let unrecorded = Step::Restore {
        name: name(9),
        safety: safety.clone(),
        point: foreign.manifest.clone(),
        tools: vec![hermes()],
        resume: None,
    };
    assert!(block_on(store.step_open("machine-a", unrecorded)).is_err());

    // The rollback's own safety point is recorded with it, so the rollback can be undone.
    let opened = block_on(store.step_open("machine-a", step.clone())).unwrap();
    let restored = done(Outcome::Restored {
        name: name(1),
        safety: safety.clone(),
        verdict: Verdict::Verified,
        checks: Vec::new(),
        units: Vec::new(),
        npm: Vec::new(),
        listing: listing(vec![
            point(safety, "pre_rollback"),
            point(&name(1), "manual"),
            foreign,
        ]),
    });
    block_on(store.step_close(&opened, restored)).unwrap();
    let store = reopen(&store).unwrap();
    let view = store.points_view("machine-a");
    assert_eq!(
        view["rollback"],
        json!({"name":name(1),"safety":safety,"verdict":{"kind":"verified"},"checks":[],"npm":[]})
    );
    assert_eq!(view["points"][0]["before_rollback"], true);
    let undo = store
        .rollback_step("machine-a", safety, vec![hermes()], 1_800_000_200, [8; 4])
        .unwrap();
    assert!(matches!(undo, Step::Restore { name, .. } if &name == safety));
}

/// Runs a rollback to the first point and settles it as `result`, given its safety point's name.
fn roll_back(store: &mut Store<MemoryStorage>, at: u64, result: impl Fn(&str) -> Settled) {
    let step = store
        .rollback_step("machine-a", &name(1), vec![hermes()], at, [7; 4])
        .unwrap();
    let Step::Restore { safety, .. } = &step else {
        panic!("a rollback is a restore step");
    };
    let result = result(safety);
    let opened = block_on(store.step_open("machine-a", step)).unwrap();
    block_on(store.step_close(&opened, result)).unwrap();
}
fn restored(safety: &str, verdict: Verdict, checks: Value, npm: Value) -> Settled {
    done(Outcome::Restored {
        name: name(1),
        safety: safety.into(),
        verdict,
        checks: serde_json::from_value(checks).unwrap(),
        units: Vec::new(),
        npm: serde_json::from_value(npm).unwrap(),
        listing: listing(vec![
            point(safety, "pre_rollback"),
            point(&name(1), "manual"),
        ]),
    })
}
/// The page's view, the same live and rebuilt from the journal.
fn journaled(store: &Store<MemoryStorage>) -> Value {
    let live = store.points_view("machine-a");
    assert_eq!(live, reopen(store).unwrap().points_view("machine-a"));
    assert_eq!(store.protect_publication(&live, &[]).unwrap(), live);
    live
}

#[test]
fn the_journal_names_what_the_latest_rollback_did_not_bring_back() {
    let mut store = paired(&["machine-a"]);
    save(&mut store, 1, Vec::new());
    roll_back(&mut store, 1_800_000_100, |safety| {
        restored(safety, Verdict::Verified, json!([]), json!([]))
    });
    assert_eq!(journaled(&store)["rollback"]["verdict"]["kind"], "verified");

    // Partial: every package and version npm could not reinstall, and no other.
    let missing = json!([{"package":"@openai/codex","version":"0.46.0","installed":false},
        {"package":"openclaw","version":"2026.12.1","installed":false}]);
    let mut npm = missing.as_array().unwrap().clone();
    npm.push(json!({"package":"other","version":"1.0.0","installed":true}));
    roll_back(&mut store, 1_800_000_200, |safety| {
        restored(
            safety,
            Verdict::Partial,
            json!([{"tool":"hermes","command":"hermes --version","passed":true,"required":true}]),
            json!(npm),
        )
    });
    let view = journaled(&store);
    assert_eq!(view["rollback"]["verdict"]["kind"], "partial");
    assert_eq!(view["rollback"]["npm"], missing);
    assert_eq!(view["rollback"]["checks"], json!([]));

    // Incomplete: the checks that failed.
    let failed =
        json!([{"tool":"hermes","command":"hermes --version","passed":false,"required":true}]);
    roll_back(&mut store, 1_800_000_300, |safety| {
        let verdict = Verdict::Incomplete { reverted: true };
        restored(safety, verdict, failed.clone(), json!([]))
    });
    let view = journaled(&store);
    assert_eq!(view["rollback"]["checks"], failed);

    save(&mut store, 2, vec![point(&name(1), "manual")]);
    assert_eq!(journaled(&store)["rollback"], view["rollback"]);
}

#[test]
fn a_rollback_with_no_readable_result_replaces_the_verified_one_before_it() {
    let mut store = paired(&["machine-a"]);
    save(&mut store, 1, Vec::new());
    let garbled = done(Outcome::Failed {
        why: "garbled".into(),
    });
    for lost in [Settled::Unknown, garbled] {
        roll_back(&mut store, 1_800_000_400, |safety| {
            restored(safety, Verdict::Verified, json!([]), json!([]))
        });
        roll_back(&mut store, 1_800_000_500, |_| lost.clone());
        let unknown = json!({"name":name(1),"safety":point_name(1_800_000_500, [7; 4]),
            "verdict":null,"checks":[],"npm":[]});
        assert_eq!(journaled(&store)["rollback"], unknown);
        // The listing that follows names what is on the server, not how the rollback ended.
        let listed = block_on(store.step_open("machine-a", Step::List)).unwrap();
        let still = done(Outcome::Listed {
            listing: listing(vec![point(&name(1), "manual")]),
        });
        block_on(store.step_close(&listed, still)).unwrap();
        assert_eq!(journaled(&store)["rollback"], unknown);
        // A rollback that never ran leaves the last result standing.
        roll_back(&mut store, 1_800_000_600, |_| Settled::NotRun);
        assert_eq!(journaled(&store)["rollback"], unknown);
    }
}

#[test]
fn a_listing_that_changes_nothing_is_not_written_again() {
    let mut store = paired(&["machine-a"]);
    save(&mut store, 1, Vec::new());
    let same = || {
        done(Outcome::Listed {
            listing: listing(vec![point(&name(1), "manual")]),
        })
    };
    let listed = block_on(store.step_open("machine-a", Step::List)).unwrap();
    let records = store.next;
    block_on(store.step_close(&listed, same())).unwrap();
    assert_eq!(store.next, records);
    assert!(store.live_probe_session(&listed).is_err());

    // A point that is gone from the server is gone from the vault too.
    let listed = block_on(store.step_open("machine-a", Step::List)).unwrap();
    block_on(store.step_close(
        &listed,
        done(Outcome::Listed {
            listing: listing(Vec::new()),
        }),
    ))
    .unwrap();
    assert_eq!(store.next, records + 2);
    assert!(
        store
            .rollback_step("machine-a", &name(1), vec![hermes()], 1_800_000_100, [7; 4])
            .is_err()
    );
    assert_eq!(
        reopen(&store).unwrap().points_view("machine-a")["points"],
        json!([])
    );
}

#[test]
fn a_connection_test_journals_nothing_and_signs_in_with_the_next_saved_key() {
    let mut store = paired(&["machine-a"]);
    let allocation = store.allocation().export();
    let records = store.next;
    let keys = store.poc_pairing_keys().unwrap();
    let (name, session, index) = store.trial_open(target("machine-b")).unwrap();

    // Nothing is written and nothing is reserved: an abandoned test leaks no key index.
    assert_eq!(store.next, records);
    assert_eq!(store.allocation().export(), allocation);
    assert_eq!(store.poc_pairing_keys().unwrap(), keys);
    // The session signs in with the key the pairing command authorized.
    assert_eq!(keys["key_index"], index);
    let expected = store
        .seed()
        .unwrap()
        .ssh_client_key(allocation.derivation_version(), index)
        .unwrap();
    assert_eq!(
        session.client_key("machine-b").unwrap().public_key(),
        expected.public_key()
    );
    // It is live for the pin check, reads health only, with the access the code reported.
    assert!(store.check_probe_session(&session).is_ok());
    assert_eq!(
        store.probe_command(&session, 0).unwrap(),
        crate::jobs::fixed_read(&Read::Vitals.command(), Elevation::SudoNoninteractive)
    );
    assert!(store.probe_command(&session, 1).is_err());

    // Closing ends it, and the save then takes the same index.
    store.probe_close(&name);
    assert!(store.check_probe_session(&session).is_err());
    assert!(session.client_key("machine-b").is_none());
    block_on(store.poc_enroll(Enrollment {
        target: target("machine-b"),
        approve_existing: true,
        class_answer: Some(crate::dispatch::ClassAnswer::No),
        approve_maintained_access: true,
        key_index: Some(index),
    }))
    .unwrap();
    assert_eq!(
        store.dispatch.approved_entries["machine-b"]
            .approved
            .identity
            .index,
        index
    );
    assert_ne!(store.poc_pairing_keys().unwrap(), keys);
}

#[test]
fn a_connection_test_refuses_a_saved_name_and_gives_way_to_a_newer_one() {
    let mut store = paired(&["machine-a"]);
    assert_eq!(
        store.trial_open(target("machine-a")).err().unwrap(),
        "Machine name already in use. Choose a new name."
    );
    let mut bad = target("machine-b");
    bad.pin = "SHA256:short".into();
    assert!(store.trial_open(bad).is_err());
    let (_, first, _) = store.trial_open(target("machine-b")).unwrap();
    let (_, second, _) = store.trial_open(target("machine-c")).unwrap();
    assert!(store.check_probe_session(&first).is_err());
    assert!(store.check_probe_session(&second).is_ok());
    // A saved machine's own health session is unaffected by a test.
    let health = open(&mut store, "machine-a");
    assert!(store.check_probe_session(&health).is_ok());
}

#[test]
fn a_save_with_a_moved_key_index_is_refused() {
    let mut store = paired(&[]);
    let index = store.poc_pairing_keys().unwrap()["key_index"]
        .as_u64()
        .unwrap() as u32;
    let records = store.next;
    let refused = block_on(store.poc_enroll(Enrollment {
        target: target("machine-a"),
        approve_existing: true,
        class_answer: Some(crate::dispatch::ClassAnswer::No),
        approve_maintained_access: true,
        key_index: Some(index + 1),
    }));
    assert_eq!(refused.unwrap_err(), crate::store::poc_targets::STALE_KEY);
    assert_eq!(store.next, records);
    // Before any save the relay key is the one the first save reserves.
    let relay = store.pairing_relay_key().unwrap();
    assert!(store.relay_key().is_none());
    block_on(store.poc_enroll(Enrollment {
        target: target("machine-a"),
        approve_existing: true,
        class_answer: Some(crate::dispatch::ClassAnswer::No),
        approve_maintained_access: true,
        key_index: Some(index),
    }))
    .unwrap();
    assert_eq!(store.relay_key().unwrap().public_key(), relay.public_key());
}

#[test]
fn rollback_order_and_answers_survive_reopen_and_short_reports() {
    use crate::poc::completion::{DELIVERED, FINDINGS};
    const A: &str = "machine-a";
    const B: &str = "machine-b";
    let mut store = paired(&[A, B]);
    save(&mut store, 1, vec![]);
    roll_back(&mut store, 1_800_000_100, |safety| {
        restored(safety, Verdict::Verified, json!([]), json!([]))
    });
    let first = journaled(&store);
    let next = store
        .rollback_step(A, &name(1), vec![hermes()], 1_800_000_099, [8; 4])
        .unwrap();
    let tap = crate::store::held::Tap::Step {
        machine: A.into(),
        step: Box::new(next.clone()),
    };
    let id = block_on(store.hold(tap)).unwrap();
    assert_eq!(reopen(&store).unwrap().held_view()[0]["rollback"], name(1));
    block_on(store.hold_cancel(&id)).unwrap();
    assert_eq!(journaled(&store)["rollback_at"], first["rollback_at"]);
    let opened = block_on(store.step_open(A, next)).unwrap();
    let pending = journaled(&store);
    assert_eq!(pending["unsettled_rollback"], name(1));
    assert!(pending["position"].as_u64() > first["position"].as_u64());
    assert!(store.points_view(B)["unsettled_rollback"].is_null());
    block_on(store.step_close(&opened, Settled::Unknown)).unwrap();
    let lost = journaled(&store);
    assert!(lost["rollback_at"].as_u64() > first["rollback_at"].as_u64());
    let list = block_on(store.step_open(A, Step::List)).unwrap();
    block_on(store.step_close(
        &list,
        done(Outcome::Listed {
            listing: listing(vec![]),
        }),
    ))
    .unwrap();
    save(&mut store, 2, vec![]);
    let view = journaled(&store);
    assert_eq!(view["rollback"], lost["rollback"]);
    assert_eq!(view["rollback_at"], lost["rollback_at"]);
    assert_eq!(view["answered"], false);
    assert_eq!(view["points"][0]["name"], name(2));
    assert!(store.points_view(B)["rollback"].is_null());

    block_on(
        store.set_inference_account(crate::credential::InferenceAccountCredential::new(
            b"fixture-account-private-value".to_vec(),
        )),
    )
    .unwrap();
    for machine in [A, B] {
        store.fixture_requirements(machine);
    }
    let backup = "Back up the settings of the AI tools";
    let restore = "Restore the settings of the AI tools";
    let version = ("hermes --version", 0);
    let config = ("hermes config check", 0);
    let running = ("systemctl is-active hermes.service", 0);
    let mut wrong = Vec::new();
    let mut work = |store: &mut Store<MemoryStorage>,
                    machine: &str,
                    goal: &str,
                    commands: &[(&str, u32)],
                    verdict: &str,
                    expected: bool| {
        let session = block_on(store.poc_bind(machine)).unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        block_on(store.enter_goal(&session, goal.into(), None)).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
        let task = block_on(store.poc_create(&session)).unwrap();
        let view = store.points_view(A);
        if view["rollback"]["verdict"]["kind"] == "partial" && view["answered"] != false {
            wrong.push("partial cleared at task creation".to_string());
        }
        let sockets = if verdict == FINDINGS {
            "tcp LISTEN 0 128 192.0.2.1:8080 *:*\n"
        } else {
            ""
        };
        let task = poc::tests::finish_work(store, task, commands, sockets);
        assert_eq!(task.verdict.as_deref(), Some(verdict));
        block_on(store.end_session(&session)).unwrap();
        let view = journaled(store);
        if view["answered"] != expected {
            wrong.push(format!("{machine} {goal} {commands:?} wanted {expected}"));
        }
        task.id
    };
    let backup_id = work(&mut store, A, backup, &[], DELIVERED, false);
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let full = local.report(None);
    assert_eq!(
        full["tasks"][0]["verification"].as_array().unwrap().len(),
        1
    );
    let store = local.store().unwrap();
    assert_eq!(full["journal_position"], store.points_view(A)["position"]);
    work(
        store,
        B,
        "other",
        &[version, config, running],
        DELIVERED,
        false,
    );
    let compact = local.report(None);
    let summary = compact["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == backup_id)
        .unwrap();
    assert_eq!(summary["summary"], true);
    assert!(summary.get("verification").is_none());
    let store = local.store().unwrap();
    let before = journaled(store);
    let wrapped = (
        " sudo -n -u arch -H ~/.local/bin/hermes config check 2>&1 ",
        0,
    );
    let wrong_command = ("hermes config check && true", 0);
    for (goal, commands, verdict, expected) in [
        ("fixed reads", &[][..], DELIVERED, false),
        ("finding", &[version, config, running], FINDINGS, false),
        (
            "wrong commands",
            &[("echo hermes --version", 0), wrong_command, running],
            DELIVERED,
            false,
        ),
        (
            "checks",
            &[version, config, (running.0, 1)],
            DELIVERED,
            false,
        ),
        ("failed again", &[running, (config.0, 1)], DELIVERED, false),
        (restore, &[wrapped], DELIVERED, true),
    ] {
        work(store, A, goal, commands, verdict, expected);
    }
    let after = journaled(store);
    if let Some(path) = std::env::var_os("ROLLBACK_VIEWS") {
        std::fs::write(path, json!([before, after]).to_string()).unwrap();
    }

    save(store, 1, vec![]);
    for (i, checks) in [
        json!([]),
        json!([{"tool":"hermes","command":"hermes config check","passed":false,"required":true}]),
    ]
    .into_iter()
    .enumerate()
    {
        roll_back(store, 1_800_000_200 + i as u64, |safety| {
            restored(
                safety,
                Verdict::Incomplete { reverted: true },
                checks.clone(),
                json!([]),
            )
        });
        if i == 0 {
            work(store, A, "unrelated", &[], DELIVERED, false);
        }
        work(store, A, restore, &[config], DELIVERED, i == 1);
        if i == 0 {
            work(store, A, "service", &[version, running], DELIVERED, true);
        }
    }

    // With no warning a later task still supersedes a verified result.
    roll_back(store, 1_800_000_210, |safety| {
        restored(safety, Verdict::Verified, json!([]), json!([]))
    });
    work(store, A, "new work", &[], DELIVERED, true);

    let claw = crate::poc::restore_points::shipped().remove(1);
    let mut saved = point(&name(3), "manual");
    saved.manifest.tools[0] = serde_json::from_value(json!({"id":"openclaw","archive":"openclaw.tar","sha256":"ab".repeat(32),"bytes":10240,"files":4,
        "present":["~/.openclaw"],"absent":[],"unit":{"name":"openclaw.service","file":true,"enabled":true,"active":true},
        "local_bin":null,"npm":{"package":"openclaw","version":"1.2.3"},"version":"1.2.3","checks":[]})).unwrap();
    let opened = block_on(store.step_open(
        A,
        Step::Snapshot {
            name: name(3),
            tools: vec![claw.clone()],
        },
    ))
    .unwrap();
    block_on(store.step_close(
        &opened,
        done(Outcome::Saved {
            name: name(3),
            verified: true,
            bytes: 10240,
            files: 4,
            listing: listing(vec![saved.clone()]),
        }),
    ))
    .unwrap();
    let step = store
        .rollback_step(A, &name(3), vec![claw], 1_800_000_300, [8; 4])
        .unwrap();
    let Step::Restore { safety, .. } = &step else {
        unreachable!()
    };
    let result = done(Outcome::Restored {
        name: name(3),
        safety: safety.clone(),
        verdict: Verdict::Partial,
        checks: vec![],
        units: vec![],
        npm: vec![NpmResult {
            package: "openclaw".into(),
            version: "1.2.3".into(),
            installed: false,
        }],
        listing: listing(vec![saved]),
    });
    let opened = block_on(store.step_open(A, step)).unwrap();
    block_on(store.step_close(&opened, result)).unwrap();
    let pass = ("openclaw config validate", 0);
    let fail = (pass.0, 1);
    for (goal, commands, expected) in [
        ("partial without repair", &[][..], false),
        ("only version", &[("/usr/bin/openclaw --version", 0)], false),
        ("last failure", &[pass, fail], false),
        (restore, &[fail, pass], true),
    ] {
        work(store, A, goal, commands, DELIVERED, expected);
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
