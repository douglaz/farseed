use super::*;
use crate::declaration::*;
use crate::delivery::tests::{clean, service};
use crate::delivery::{Measured, ServiceFact, ServiceState};
use crate::goals::Tool;
use crate::store::inference::tests::Fixed;

fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"delivery fixture passphrase".to_vec())
}
fn ready() -> (Store<MemoryStorage>, String) {
    let mut s = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
    block_on(s.approve_setup(crate::dispatch::fixture_setup())).unwrap();
    for m in ["fixture", "fixture-other"] {
        block_on(s.answer_class(m.into(), crate::dispatch::ClassAnswer::No)).unwrap();
    }
    let session = block_on(s.admit_fixture("fixture")).unwrap();
    block_on(s.enter_goal(&session, "fixture delivery".into(), None)).unwrap();
    block_on(s.accept_mode(&session, Mode::NoBrief)).unwrap();
    (s, session)
}
fn approve(s: &mut Store<MemoryStorage>, session: &str, d: Declaration, n: u64) {
    s.propose_requirements(
        session,
        n,
        Proposal::Declaration {
            machine: "fixture".into(),
            declaration: d,
        },
        &Tool::Done {
            machine: "fixture".into(),
            urls: vec![],
            checks: vec![],
        },
    )
    .unwrap();
    block_on(s.approve_requirements(session, "fixture", n)).unwrap();
}
fn reopen(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    block_on(unlock(
        MemoryStorage::with_files(s.storage.files()),
        &Fixed,
        pass(),
    ))
    .unwrap()
}
fn check(s: &mut Store<MemoryStorage>, session: &str, m: Measurements) {
    let a = s.delivery_authority(session, "fixture").unwrap();
    block_on(s.delivery_check(session, a, m)).unwrap();
}
fn view(s: &Store<MemoryStorage>) -> Value {
    s.delivery_entry_view("fixture").unwrap().0
}

#[test]
fn jb6_report_delivery_uses_indexed_revisions_and_keeps_late_evidence() {
    use crate::dispatch::fixture::TERMINAL_RECORD_VISITS;
    use crate::dispatch::{CallState, Intent, Terminal};
    use crate::jobs::{Evidence, Record as JobRecord};
    use std::cell::Cell;

    for count in [4, 32] {
        let (mut store, _) = ready();
        let add_call = |store: &mut Store<MemoryStorage>, call, machine: &str| {
            store
                .dispatch
                .intent(
                    call,
                    Intent {
                        call,
                        machine: machine.into(),
                        command: hex::encode("true"),
                        approval: None,
                        job: Some(format!("{call:048x}")),
                        provenance: None,
                    },
                )
                .unwrap();
            store.dispatch.calls.get_mut(&call).unwrap().state = CallState::Disposed {
                disposition: 1000 + call,
                outcome: crate::dispatch::Unknown::Unknown,
            };
        };
        let add_job = |store: &mut Store<MemoryStorage>, call| {
            let intent = &store.dispatch.calls[&call].intent;
            let evidence = Evidence {
                call,
                job: intent.job.clone().unwrap(),
                record: JobRecord::Missing,
            };
            store
                .dispatch
                .job_evidence(2000 + call, evidence, false)
                .unwrap();
        };
        let add_terminal = |store: &mut Store<MemoryStorage>, call| {
            store
                .dispatch
                .terminal(
                    3000 + call,
                    Terminal {
                        call,
                        exit_status: 0,
                    },
                )
                .unwrap();
        };
        for call in 1..=count {
            add_call(
                &mut store,
                call,
                if call % 2 == 0 {
                    "fixture"
                } else {
                    "fixture-other"
                },
            );
            add_job(&mut store, call);
            add_terminal(&mut store, call);
        }
        add_call(&mut store, count + 1, "fixture");
        let mut local = Local::new(MemoryStorage::default(), Fixed);
        local.state = crate::store::State::Unlocked(Box::new(store));
        let mut previous: Option<Value> = None;
        for late in 0..=2 {
            TERMINAL_RECORD_VISITS.with(|visits| visits.set(0));
            JOB_REPORT_VISITS.with(|visits| visits.set(0));
            let report = local.try_build_report(None).unwrap();
            let visited = (
                TERMINAL_RECORD_VISITS.with(Cell::get),
                JOB_REPORT_VISITS.with(Cell::get),
            );
            let store = local.store().unwrap();
            let in_use = store.page_in_use_machines(store.page_latest_ended_task());
            let mut scanning_rows = Vec::new();
            for machine in store.dispatch.approved_entries.keys() {
                let calls = store
                    .dispatch
                    .calls
                    .values()
                    .filter(|call| call.intent.machine == machine.as_str());
                let expected_count = calls.clone().count();
                let expected_revision: usize = calls
                    .map(|call| {
                        1 + store
                            .dispatch
                            .terminals
                            .iter()
                            .filter(|terminal| terminal.terminal.call == call.intent.call)
                            .count()
                            + store
                                .dispatch
                                .jobs
                                .iter()
                                .filter(|job| job.evidence.call == call.intent.call)
                                .count()
                    })
                    .sum();
                let (detail, detail_revision) = store.delivery_entry_view(machine).unwrap();
                assert_eq!(detail["reports_count"], expected_count);
                assert_eq!(detail_revision, expected_revision);
                scanning_rows.push(if in_use.contains(machine.as_str()) {
                    detail
                } else {
                    json!({
                        "machine": machine,
                        "verdict": detail["verdict"],
                        "findings_count": detail["findings"].as_array().unwrap().len(),
                        "summary": true,
                        "reports_revision": expected_revision,
                    })
                });
            }
            assert_eq!(report["delivery"], Value::Array(scanning_rows));
            assert_eq!(
                visited,
                (0, 0),
                "history visits at {count} calls after {late} late records"
            );
            if let Some(previous) = &previous {
                let mut expected: Value = previous.clone();
                let row = expected["delivery"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|row| row["machine"] == "fixture")
                    .unwrap();
                row["reports_revision"] = (row["reports_revision"].as_u64().unwrap() + 1).into();
                assert_eq!(
                    report, expected,
                    "same-verdict evidence changes only the revision"
                );
            }
            previous = Some(report);
            match late {
                0 => add_job(store, count + 1),
                1 => add_terminal(store, count + 1),
                _ => (),
            }
        }
        let store = local.store().unwrap();
        store.dispatch.approved_entries.clear();
        TERMINAL_RECORD_VISITS.with(|visits| visits.set(0));
        JOB_REPORT_VISITS.with(|visits| visits.set(0));
        assert_eq!(store.delivery_view(), json!([]));
        assert_eq!(TERMINAL_RECORD_VISITS.with(Cell::get), 0);
        assert_eq!(JOB_REPORT_VISITS.with(Cell::get), 0);
    }
}

#[test]
fn routine_publications_keep_fixed_setup_and_live_session_with_more_history() {
    let (mut store, live) = ready();
    approve(&mut store, &live, ad_hoc_minimum(), 1);
    store.fixture_requirements("fixture-other");
    let mut local = Local::new(MemoryStorage::default(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let publications = |local: &Local<_, _>| {
        let entry = local.report(None);
        let progress = serde_json::from_str::<Value>(&local.encode_report(local.report(None)))
            .expect("progress report encodes");
        [entry, progress]
    };
    let before = publications(&local);
    let store = local.store().unwrap();
    for n in 0..25 {
        let session = block_on(store.admit_fixture("fixture-other")).unwrap();
        block_on(store.enter_goal(&session, format!("older fixture goal {n}"), None)).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
        let proposal = Proposal::Declaration {
            machine: "fixture-other".into(),
            declaration: ad_hoc_minimum(),
        };
        block_on(
            store.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(
                ApprovalRecord {
                    session: session.clone(),
                    candidate: 1,
                    access: store.dispatch.approved_entries["fixture-other"]
                        .approved
                        .access
                        .clone()
                        .unwrap(),
                    proposal,
                },
            ))),
        )
        .unwrap();
        block_on(store.end_session(&session)).unwrap();
    }
    for (mut before, mut after) in before.into_iter().zip(publications(&local)) {
        assert_eq!(after["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(after["sessions"], before["sessions"]);
        assert_eq!(after["sessions"][0]["identity"], live);
        assert_eq!(after["setup"].as_array().unwrap().len(), 2);
        assert_eq!(after["setup"][1]["requirements_count"], 26);
        assert_eq!(after["setup"][1]["earlier_session_count"], 25);
        assert_eq!(after["goal_count"], 26);
        assert_eq!(after["mode_acceptance_count"], 26);
        assert_eq!(after["exposure_count"], 26);
        for field in ["goals", "mode_acceptances", "exposure_ledger"] {
            assert!(after.get(field).is_none(), "{field}");
        }
        for row in after["setup"].as_array().unwrap() {
            assert!(row.get("requirements").is_none());
        }
        assert_eq!(
            after["setup"][1]["declaration"],
            serde_json::to_value(ad_hoc_minimum()).unwrap()
        );
        for report in [&mut before, &mut after] {
            for row in report["setup"].as_array_mut().unwrap() {
                let row = row.as_object_mut().unwrap();
                row.remove("requirements_count");
                row.remove("earlier_session_count");
            }
        }
        assert_eq!(before["setup"], after["setup"]);
    }
}

#[test]
fn clock_retirement_invalidates_the_published_session_history_window() {
    let store = crate::store::inference::tests::ready();
    let session = store.sessions.last().unwrap().identity.clone();
    let mut local = Local::new(MemoryStorage::default(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let read = |store: &Store<MemoryStorage>| {
        store.protect_session_history_page(store.authority.generation(), "fixture", 0, "request")
    };

    local.report(None);
    let store = local.store().unwrap();
    assert_eq!(read(store).unwrap()["task_details"]["count"], 0);
    let position = store.next;
    let generation = store.authority.generation();
    store
        .synthetic_session_transition(&session, "exhausted")
        .unwrap();
    assert_eq!(store.next, position);
    assert_eq!(store.authority.generation(), generation);
    assert!(
        read(store).is_none(),
        "retirement invalidates the old report"
    );

    let report = local.report(None);
    assert_eq!(report["setup"][0]["earlier_session_count"], 1);
    let fresh = read(local.store().unwrap()).unwrap();
    assert_eq!(fresh["task_details"]["count"], 1);
    assert_eq!(fresh["task_details"]["sessions"][0]["identity"], session);
}

#[test]
fn ended_session_pages_read_protected_rows_in_admission_order() {
    let (store, _) = ready();
    let mut local = Local::new(MemoryStorage::default(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let read = |store: &Store<MemoryStorage>, machine, page| {
        store.protect_session_history_page(
            store.authority.generation(),
            machine,
            page,
            "fixture-request",
        )
    };
    local.report(None);
    let store = local.store().unwrap();
    let empty = read(store, "fixture-other", 0).unwrap();
    assert_eq!(empty["task_details"]["sessions"], json!([]));
    assert_eq!(empty["task_details"]["count"], 0);
    let held = "held-value-in-an-ended-session-fixture";
    let mut ids = Vec::new();
    for n in 0..25 {
        let session = block_on(store.admit_fixture("fixture-other")).unwrap();
        let goal = if n == 0 {
            held.to_string()
        } else {
            format!("earlier goal {n}")
        };
        block_on(store.enter_goal(&session, goal, None)).unwrap();
        block_on(store.end_session(&session)).unwrap();
        ids.push(session);
    }
    block_on(
        store.set_inference_account(crate::credential::InferenceAccountCredential::new(
            held.as_bytes().to_vec(),
        )),
    )
    .unwrap();
    assert!(
        read(store, "fixture-other", 0).is_none(),
        "the report window predates these bindings and End records"
    );
    local.report(None);
    let store = local.store().unwrap();
    goals::INDEXED_GOAL_HITS.with(|hits| hits.set(0));
    let first = read(store, "fixture-other", 0).unwrap();
    let later = read(store, "fixture-other", 1).unwrap();
    assert_eq!(first["task_details"]["count"], 25);
    assert_eq!(
        first["task_details"]["sessions"][0]["goal"]["text"],
        "<redacted>"
    );
    assert!(!first.to_string().contains(held));
    for (reply, expected) in [(first, &ids[..20]), (later, &ids[20..])] {
        let rows = reply["task_details"]["sessions"].as_array().unwrap();
        assert_eq!(rows.len(), expected.len());
        for (row, id) in rows.iter().zip(expected) {
            assert_eq!(row["identity"], *id);
            assert_eq!(row["session_state"], "ended");
        }
    }
    goals::INDEXED_GOAL_HITS.with(|hits| assert_eq!(hits.get(), 25));
    let next = block_on(store.admit_fixture("fixture-other")).unwrap();
    assert!(
        read(store, "fixture-other", 1).is_none(),
        "a new binding invalidates the old window"
    );
    let report = local.report(None);
    assert_eq!(report["sessions"][1]["identity"], next);
    let store = local.store().unwrap();
    assert_eq!(
        read(store, "fixture-other", 1).unwrap()["task_details"]["sessions"][4]["identity"],
        ids[24]
    );
    assert!(
        store
            .protect_session_history_page(
                store.authority.generation() + 1,
                "fixture-other",
                1,
                "fixture-request"
            )
            .is_none()
    );
}

#[test]
fn approved_setup_delivery_and_direct_export_keep_the_journaled_declarations() {
    let (mut store, prior) = ready();
    let mut old = ad_hoc_minimum();
    let Field::Value(services) = &mut old.services else {
        panic!("fixture declares services")
    };
    services.push(service("earlier-service", Lifecycle::RunningAtDelivery));
    approve(&mut store, &prior, old.clone(), 1);
    check(&mut store, &prior, clean());
    block_on(store.end_session(&prior)).unwrap();
    let live = block_on(store.admit_fixture("fixture")).unwrap();
    block_on(store.enter_goal(&live, "approve a revised service".into(), None)).unwrap();
    block_on(store.accept_mode(&live, Mode::NoBrief)).unwrap();
    let current = ad_hoc_minimum();
    approve(&mut store, &live, current.clone(), 1);
    let mut local = Local::new(MemoryStorage::default(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(reopen(&store)));
    let report = local.report(None);
    assert_eq!(report["setup"][0]["declaration"], json!(current));
    assert!(report["setup"][0].get("requirements").is_none());
    let export = local.inspect();
    assert_eq!(
        export["setup"][0]["requirements"][0]["proposal"]["declaration"],
        json!(old)
    );
    assert_eq!(
        export["setup"][0]["requirements"][1]["proposal"]["declaration"],
        json!(current)
    );
    assert_eq!(export["sessions"][0]["identity"], prior);
    assert_eq!(export["goals"].as_array().unwrap().len(), 2);
    assert_eq!(export["mode_acceptances"].as_array().unwrap().len(), 2);
    assert_eq!(export["exposure_ledger"].as_array().unwrap().len(), 2);
    let store = local.store().unwrap();
    let authority = store.delivery_authority(&live, "fixture").unwrap();
    assert_eq!(authority.requirements, 2);
    assert_eq!(authority.declaration, current);
    assert_eq!(
        view(store)["last_check"]["authority"]["declaration"],
        json!(old)
    );
    let record = store.dispatch.approved_entries["fixture"].requirements[0].clone();
    let result =
        block_on(store.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(record))));
    assert_eq!(result.unwrap_err(), "repeated requirements approval");
}

#[test]
fn jb6_report_resolves_each_session_goal_once() {
    for count in [4, 32] {
        let (mut store, mut session) = ready();
        for _ in 1..count {
            block_on(store.end_session(&session)).unwrap();
            session = block_on(store.admit_fixture("fixture")).unwrap();
            block_on(store.enter_goal(&session, "fixture goal".into(), None)).unwrap();
        }
        block_on(store.admit_fixture("fixture-other")).unwrap();
        let mut local = Local::new(MemoryStorage::default(), Fixed);
        local.state = crate::store::State::Unlocked(Box::new(store));
        goals::INDEXED_GOAL_HITS.with(|hits| hits.set(0));
        let report = local.try_build_report(None).unwrap();
        let store = local.store().unwrap();
        let sessions = report["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 2);
        for row in sessions {
            let scanning_goal = store
                .goals
                .iter()
                .find(|goal| row["identity"] == goal.session);
            assert_eq!(row["goal"], serde_json::to_value(scanning_goal).unwrap());
        }
        goals::INDEXED_GOAL_HITS.with(|hits| assert_eq!(hits.get(), 1));
    }
}
fn stopped() -> (Declaration, Measurements) {
    let mut d = ad_hoc_minimum();
    let service = service("daemon", Lifecycle::RunningAtDelivery);
    d.services = Field::Value(vec![service.clone()]);
    let mut m = clean();
    m.services = Measured::Value(vec![ServiceFact {
        service,
        state: ServiceState::Difference,
        running_after_last_placement: false,
    }]);
    (d, m)
}
#[test]
fn delivery_journals_replays_all_findings_and_amendment_requires_recheck() {
    let (mut s, session) = ready();
    assert!(
        s.delivery_authority(&session, "fixture").is_err(),
        "no declaration cannot pass"
    );
    let (d, mut m) = stopped();
    approve(&mut s, &session, d, 1);
    check(&mut s, &session, m.clone());
    assert_eq!(view(&s)["verdict"], "handed over with findings");
    assert_eq!(
        view(&s)["findings"].as_array().unwrap().len(),
        1,
        "lifecycle-only finding stays visible"
    );
    assert_eq!(view(&s)["placement_eligible"], true);
    let files = s.storage.files();
    assert!(s.refuse_finding_acceptance().is_err());
    assert_eq!(files, s.storage.files());
    assert_eq!(
        view(&reopen(&s))["findings"],
        view(&s)["findings"],
        "encrypted replay restores lifecycle finding"
    );
    m.sshd_posture = Measured::Value(false);
    check(&mut s, &session, m.clone());
    assert_eq!(view(&s)["findings"].as_array().unwrap().len(), 2);
    assert_eq!(view(&s)["placement_eligible"], false);
    let authority = s.delivery_authority(&session, "fixture").unwrap();
    approve(&mut s, &session, ad_hoc_minimum(), 2);
    assert_eq!(
        view(&s)["findings"].as_array().unwrap().len(),
        2,
        "amendment alone retains every finding"
    );
    assert!(
        block_on(s.delivery_check(&session, authority, clean())).is_err(),
        "stale check cannot confer authority"
    );
    m.services = Measured::Value(vec![]);
    check(&mut s, &session, m);
    assert_eq!(
        view(&s)["findings"].as_array().unwrap().len(),
        1,
        "fixed lockdown cannot be amended away"
    );
    check(&mut s, &session, clean());
    assert_eq!(view(&s)["verdict"], "Delivered");
    let reopened = reopen(&s);
    assert_eq!(view(&reopened)["verdict"], "Delivered");
    assert_eq!(
        reopened.sessions[0].identity, session,
        "replay retains delivery session identity"
    );
    approve(&mut s, &session, ad_hoc_minimum(), 3);
    assert_ne!(
        view(&s)["verdict"],
        "Delivered",
        "amendment never reinterprets the previous check"
    );
}
#[test]
fn delivery_appends_fail_closed_and_landed_error_replays_without_current_authority() {
    for fault in [
        Fault::Fail(1),
        Fault::Fail(2),
        Fault::Fail(3),
        Fault::LandThenFail(3),
    ] {
        let (mut s, session) = ready();
        let (d, m) = stopped();
        approve(&mut s, &session, d, 1);
        check(&mut s, &session, m);
        let mut before = view(&s);
        before["verdict_is_historical"] = true.into();
        before["placement_eligible"] = false.into();
        let mut fixed = clean();
        if let Field::Value(services) = &s.dispatch.approved_entries["fixture"]
            .declaration
            .as_ref()
            .unwrap()
            .services
        {
            fixed.services = Measured::Value(
                services
                    .iter()
                    .map(|service| ServiceFact {
                        service: service.clone(),
                        state: ServiceState::Running,
                        running_after_last_placement: false,
                    })
                    .collect(),
            );
        }
        let a = s.delivery_authority(&session, "fixture").unwrap();
        s.storage.fault(fault);
        assert!(block_on(s.delivery_check(&session, a.clone(), fixed.clone())).is_err());
        assert_eq!(
            view(&s),
            before,
            "failed append cannot clear findings or deliver"
        );
        assert!(
            block_on(s.delivery_check(&session, a, fixed)).is_err(),
            "failure latch stops another append"
        );
        let r = reopen(&s);
        assert_eq!(
            view(&r)["verdict"] == "Delivered",
            matches!(fault, Fault::LandThenFail(3)),
            "only landed result replays"
        );
    }
}
#[test]
fn delivery_unknown_restore_and_ended_session_do_not_manufacture_delivery() {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    check(&mut s, &session, clean());
    block_on(s.fixture_delivery_record(Record::FindingsUnknown {
        machine: "fixture".into(),
    }))
    .unwrap();
    assert_ne!(view(&s)["verdict"], "Delivered");
    assert_eq!(view(&s)["placement_eligible"], false);
    assert_eq!(view(&reopen(&s))["findings_unknown"], true);
    let mut m = clean();
    m.inbound = Measured::Missing;
    check(&mut s, &session, m);
    assert_eq!(
        view(&s)["findings_unknown"],
        true,
        "missing evidence cannot become empty findings"
    );
    check(&mut s, &session, clean());
    assert_eq!(view(&s)["verdict"], "Delivered");
    block_on(s.fixture_delivery_record(Record::SubsequentPlacement {
        machine: "fixture".into(),
        session: session.clone(),
    }))
    .unwrap();
    let before = view(&s);
    let a = s.delivery_authority(&session, "fixture").unwrap();
    s.end_inference_sessions();
    assert!(block_on(s.delivery_check(&session, a, clean())).is_err());
    assert_eq!(
        view(&s),
        before,
        "ending preserves the last verdict and subsequent placement evidence"
    );
    assert_eq!(
        view(&reopen(&s))["subsequent_placement_sessions"],
        json!([session])
    );
}

#[test]
fn delivery_pending_placement_withholds_eligibility_until_complete_recheck() {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    check(&mut s, &session, clean());
    let completed = view(&s)["last_check"].clone();
    assert_eq!(view(&s)["placement_eligible"], true);
    block_on(s.fixture_delivery_record(Record::SubsequentPlacement {
        machine: "fixture".into(),
        session: session.clone(),
    }))
    .unwrap();
    for partial in [false, true] {
        if partial {
            let mut m = clean();
            m.fixed_default_credentials = Measured::Missing;
            check(&mut s, &session, m);
        }
        for shown in [view(&s), view(&reopen(&s))] {
            assert_eq!(shown["verdict"], "Delivered");
            assert_eq!(shown["last_completed_check"], completed);
            assert_eq!(shown["verdict_is_historical"], true);
            assert_eq!(shown["subsequent_placement_sessions"], json!([session]));
            assert_eq!(
                shown["placement_eligible"], false,
                "pending placement cannot borrow eligibility from the preceding check"
            );
        }
    }
    check(&mut s, &session, clean());
    for shown in [view(&s), view(&reopen(&s))] {
        assert_eq!(shown["verdict"], "Delivered");
        assert_eq!(shown["subsequent_placement_sessions"], json!([]));
        assert_eq!(shown["verdict_is_historical"], false);
        assert_eq!(shown["placement_eligible"], true);
    }
}

#[test]
fn delivery_incomplete_attempt_retains_completed_verdict_and_placement_through_replay() {
    for unavailable in [Measured::Failed, Measured::Missing] {
        for finding in [false, true] {
            let (mut s, session) = ready();
            let (d, mut m) = stopped();
            approve(&mut s, &session, d, 1);
            if !finding && let Measured::Value(facts) = &mut m.services {
                facts[0].state = ServiceState::Running;
            }
            check(&mut s, &session, m.clone());
            let completed = view(&s)["last_check"].clone();
            let verdict = if finding {
                "handed over with findings"
            } else {
                "Delivered"
            };
            assert_eq!(view(&s)["verdict"], verdict);
            block_on(s.fixture_delivery_record(Record::SubsequentPlacement {
                machine: "fixture".into(),
                session: session.clone(),
            }))
            .unwrap();
            m.services = unavailable.clone();
            check(&mut s, &session, m);
            let attempt = view(&s)["last_check"].clone();
            assert_eq!(attempt["result"]["complete"], false);
            s.end_inference_sessions();
            for shown in [view(&s), view(&reopen(&s))] {
                assert_eq!(
                    shown["verdict"], verdict,
                    "incomplete attempt retains the completed verdict"
                );
                assert_eq!(
                    shown["last_completed_check"], completed,
                    "completed evidence is retained separately"
                );
                assert_eq!(
                    shown["last_check"], attempt,
                    "partial observations remain distinct"
                );
                assert_eq!(
                    shown["last_check"]["measurements"]["services"],
                    serde_json::to_value(&unavailable).unwrap()
                );
                assert_eq!(
                    shown["subsequent_placement_sessions"],
                    json!([session]),
                    "incomplete attempt cannot retire placement evidence"
                );
                assert_eq!(
                    shown["findings"].as_array().unwrap().len(),
                    usize::from(finding),
                    "incomplete attempt cannot clear a finding"
                );
                assert_eq!(
                    shown["verdict_is_historical"], true,
                    "retained verdict is historical, not a final demonstration"
                );
                assert_eq!(
                    shown["placement_eligible"], false,
                    "historical result grants no current placement eligibility"
                );
            }
        }
    }
}

#[test]
fn delivery_historical_clean_check_never_hides_unknown_new_findings_or_changed_authority() {
    for change in ["first", "unknown", "new_finding", "amendment", "class"] {
        let (mut s, session) = ready();
        let (d, mut m) = stopped();
        approve(&mut s, &session, d.clone(), 1);
        if let Measured::Value(facts) = &mut m.services {
            facts[0].state = ServiceState::Running;
        }
        if change != "first" {
            check(&mut s, &session, m.clone());
            assert_eq!(view(&s)["verdict"], "Delivered");
        }
        match change {
            "unknown" => block_on(s.fixture_delivery_record(Record::FindingsUnknown {
                machine: "fixture".into(),
            }))
            .unwrap(),
            "new_finding" => m.sshd_posture = Measured::Value(false),
            "amendment" => approve(&mut s, &session, d, 2),
            "class" => {
                s.propose_requirements(
                    &session,
                    2,
                    Proposal::TightenClass {
                        machine: "fixture".into(),
                        class: crate::dispatch::MachineClass::MultiTenant,
                    },
                    &Tool::Done {
                        machine: "fixture".into(),
                        urls: vec![],
                        checks: vec![],
                    },
                )
                .unwrap();
                block_on(s.approve_requirements(&session, "fixture", 2)).unwrap();
            }
            "first" => {}
            _ => unreachable!(),
        }
        m.services = Measured::Failed;
        check(&mut s, &session, m);
        s.end_inference_sessions();
        for shown in [view(&s), view(&reopen(&s))] {
            assert_ne!(
                shown["verdict"], "Delivered",
                "{change}: historical clean result is not current authority"
            );
            assert_eq!(shown["last_check"]["result"]["complete"], false);
            if change == "first" {
                assert!(shown["last_completed_check"].is_null());
            }
            if change == "unknown" {
                assert_eq!(shown["findings_unknown"], true);
            }
            if change == "new_finding" {
                assert_eq!(shown["verdict"], "handed over with findings");
                assert_eq!(shown["findings"][0]["field"], "sshd_posture");
            }
            if matches!(change, "amendment" | "class") {
                assert_eq!(shown["completed_declaration_current"], false);
            }
        }
    }
}

#[test]
fn delivery_complete_recheck_retires_placement_and_preserves_historical_notes_until_then() {
    let (mut s, session) = ready();
    let (mut d, mut m) = stopped();
    let enabled = service("enabled", Lifecycle::EnabledSurvivesReboot);
    if let Field::Value(services) = &mut d.services {
        services.push(enabled.clone());
    }
    if let Measured::Value(facts) = &mut m.services {
        facts[0].state = ServiceState::StoppedSinceRestart;
        facts.push(ServiceFact {
            service: enabled,
            state: ServiceState::EnabledRestartNotDemonstrated,
            running_after_last_placement: false,
        });
    }
    approve(&mut s, &session, d, 1);
    check(&mut s, &session, m.clone());
    let completed = view(&s)["last_check"].clone();
    assert_eq!(completed["result"]["notes"].as_array().unwrap().len(), 2);
    block_on(s.fixture_delivery_record(Record::SubsequentPlacement {
        machine: "fixture".into(),
        session: session.clone(),
    }))
    .unwrap();
    let mut missing = m.clone();
    missing.services = Measured::Missing;
    check(&mut s, &session, missing);
    assert_eq!(
        view(&reopen(&s))["last_completed_check"]["result"]["notes"],
        completed["result"]["notes"],
        "historical Delivered keeps both applicable evidence labels"
    );
    check(&mut s, &session, m.clone());
    assert_eq!(
        view(&s)["verdict"],
        "handed over with findings",
        "complete stopped post-placement read cannot reuse a historical pass"
    );
    if let Measured::Value(facts) = &mut m.services {
        facts[0].state = ServiceState::Running;
        facts[0].running_after_last_placement = true;
    }
    check(&mut s, &session, m);
    let shown = view(&reopen(&s));
    assert_eq!(shown["verdict"], "Delivered");
    assert_eq!(shown["subsequent_placement_sessions"], json!([]));
    assert_eq!(shown["last_completed_check"], shown["last_check"]);
    assert_eq!(shown["verdict_is_historical"], false);
}

#[test]
fn delivery_recorded_placing_session_cannot_be_omitted_by_later_evidence() {
    let (mut s, session) = ready();
    let mut d = ad_hoc_minimum();
    let service = service("volatile", Lifecycle::RunningAtDelivery);
    d.services = Field::Value(vec![service.clone()]);
    approve(&mut s, &session, d, 1);
    let mut m = clean();
    m.services = Measured::Value(vec![ServiceFact {
        service,
        state: ServiceState::StoppedSinceRestart,
        running_after_last_placement: false,
    }]);
    check(&mut s, &session, m.clone());
    assert_eq!(view(&s)["verdict"], "Delivered");
    block_on(s.fixture_delivery_record(Record::SubsequentPlacement {
        machine: "fixture".into(),
        session: session.clone(),
    }))
    .unwrap();
    check(&mut s, &session, m);
    assert_eq!(
        view(&s)["verdict"],
        "handed over with findings",
        "recorded placing session overrides an omitted qualification"
    );
    assert_eq!(view(&reopen(&s))["findings"][0]["class"], "lifecycle");
}
#[test]
fn delivery_application_names_are_exact_unique_per_machine_and_credential_safe() {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    for name in ["Hermes", "hermes", "<img src=x onerror=alert(1)>"] {
        block_on(s.record_application(&session, "fixture", name.into())).unwrap();
    }
    assert!(block_on(s.record_application(&session, "fixture", "Hermes".into())).is_err());
    block_on(s.fixture_delivery_record(Record::Application {
        machine: "fixture-other".into(),
        name: "Hermes".into(),
    }))
    .unwrap();
    block_on(
        s.set_inference_account(crate::credential::InferenceAccountCredential::new(
            b"fixture-private-account".to_vec(),
        )),
    )
    .unwrap();
    let files = s.storage.files();
    assert!(
        block_on(s.record_application(&session, "fixture", "fixture-private-account".into()))
            .is_err()
    );
    assert_eq!(
        files,
        s.storage.files(),
        "credential-bearing name never appended"
    );
    assert_eq!(
        view(&reopen(&s))["applications"],
        json!(["Hermes", "hermes", "<img src=x onerror=alert(1)>"])
    );
}

#[test]
fn delivery_display_rechecks_current_credential_holdings() {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    block_on(s.record_application(&session, "fixture", "later-held-fixture-value".into())).unwrap();
    block_on(
        s.set_inference_account(crate::credential::InferenceAccountCredential::new(
            b"later-held-fixture-value".to_vec(),
        )),
    )
    .unwrap();
    let shown = view(&s);
    assert_eq!(
        shown["applications"],
        json!([crate::redaction::MARKER]),
        "current credential holdings redact a previously safe application name"
    );
    assert!(!shown.to_string().contains("later-held-fixture-value"));
}
fn craft(s: &mut Store<MemoryStorage>, event: Value) {
    let n = s.next;
    let previous = hex::encode(s.previous.0);
    let nonce = [44u8; 12];
    let bytes = serde_json::to_vec(&journal::journal(&event)).unwrap();
    let ciphertext = cipher(&s.key.0)
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &bytes,
                aad: record_aad(&s.id, EVENT, n, &previous).as_bytes(),
            },
        )
        .unwrap();
    let record = RecordJson {
        id: s.id.clone(),
        kind: EVENT.into(),
        number: n,
        previous,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    };
    block_on(
        s.storage
            .write(&n.to_string(), &serde_json::to_vec(&record).unwrap()),
    )
    .unwrap();
}
#[test]
fn delivery_replay_rejects_fabricated_results_authority_schema_and_session() {
    for change in [
        "result",
        "authority",
        "machine",
        "session",
        "extra",
        "missing",
    ] {
        let (mut s, session) = ready();
        approve(&mut s, &session, ad_hoc_minimum(), 1);
        let a = s.delivery_authority(&session, "fixture").unwrap();
        let m = clean();
        let result = crate::delivery::evaluate(&a.declaration, a.class, &m, &[], false);
        let mut event = json!({"delivery":{"kind":"check","check":{"session":session,"authority":a,"measurements":m,"result":result}}});
        let c = &mut event["delivery"]["check"];
        match change {
            "result" => c["result"]["delivered"] = json!(false),
            "authority" => c["authority"]["requirements"] = json!(100),
            "machine" => c["authority"]["machine"] = json!("fixture-other"),
            "session" => c["session"] = json!("foreign-session"),
            "extra" => c["extra"] = json!(true),
            "missing" => {
                c["measurements"].as_object_mut().unwrap().remove("inbound");
            }
            _ => unreachable!(),
        }
        let number = s.next;
        craft(&mut s, event);
        let why = block_on(unlock(
            MemoryStorage::with_files(s.storage.files()),
            &Fixed,
            pass(),
        ))
        .err()
        .expect("fabricated delivery must refuse replay");
        assert!(why.contains(&format!("record {number}")), "{change}: {why}");
    }
}
#[test]
fn delivery_forbidden_amendments_refuse_approval_append_and_replay() {
    for private in [false, true] {
        let (mut s, session) = ready();
        approve(&mut s, &session, ad_hoc_minimum(), 1);
        // The operator's existing tightening path journals the class change first.
        s.propose_requirements(
            &session,
            2,
            Proposal::TightenClass {
                machine: "fixture".into(),
                class: crate::dispatch::MachineClass::MultiTenant,
            },
            &Tool::Done {
                machine: "fixture".into(),
                urls: vec![],
                checks: vec![],
            },
        )
        .unwrap();
        block_on(s.approve_requirements(&session, "fixture", 2)).unwrap();
        let mut d = ad_hoc_minimum();
        if private {
            d.key_material.permitted = Field::Value(vec![Material {
                kind: MaterialKind::PrivateNonSpendable,
                r#where: "/private".into(),
            }]);
        } else {
            d.key_material.spendable = Field::Value(true);
        }
        let proposal = Proposal::Declaration {
            machine: "fixture".into(),
            declaration: d,
        };
        assert!(
            s.propose_requirements(
                &session,
                3,
                proposal.clone(),
                &Tool::Done {
                    machine: "fixture".into(),
                    urls: vec![],
                    checks: vec![]
                }
            )
            .is_err(),
            "forbidden amendment refuses before approval"
        );
        // Bypass retention to exercise the approval and append defenses independently.
        s.pending_requirements.insert(
            session.clone(),
            goals::Pending {
                candidate: 3,
                proposal: proposal.clone(),
            },
        );
        let files = s.storage.files();
        assert!(block_on(s.approve_requirements(&session, "fixture", 3)).is_err());
        assert_eq!(files, s.storage.files());
        let record = ApprovalRecord {
            session,
            candidate: 3,
            access: crate::dispatch::Access::ad_hoc(),
            proposal,
        };
        assert!(
            block_on(
                s.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(
                    record.clone()
                )))
            )
            .is_err(),
            "append revalidates class/material"
        );
        let n = s.next;
        craft(&mut s, json!({"setup":{"requirements":record}}));
        let why = block_on(unlock(
            MemoryStorage::with_files(s.storage.files()),
            &Fixed,
            pass(),
        ))
        .err()
        .expect("forbidden amendment replay");
        assert!(why.contains(&format!("record {n}")), "{why}");
    }
}

#[test]
fn delivery_bound_machine_cannot_borrow_another_machines_complete_requirements() {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    block_on(
        s.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(
            ApprovalRecord {
                session: "independent-contract".into(),
                candidate: 2,
                access: crate::dispatch::Access::ad_hoc(),
                proposal: Proposal::Declaration {
                    machine: "fixture-other".into(),
                    declaration: ad_hoc_minimum(),
                },
            },
        ))),
    )
    .unwrap();
    let before = s.storage.files();
    assert!(
        s.delivery_authority(&session, "fixture-other").is_err(),
        "a fully declared foreign machine is still outside this session"
    );
    let a = s.journaled_delivery_authority("fixture-other").unwrap();
    assert!(
        block_on(s.delivery_check(&session, a, clean())).is_err(),
        "foreign machine receives no delivery authority"
    );
    assert_eq!(s.storage.files(), before);
}

fn forbidden_amendment(boundary: &str) {
    let (mut s, session) = ready();
    approve(&mut s, &session, ad_hoc_minimum(), 1);
    block_on(
        s.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(
            ApprovalRecord {
                session: session.clone(),
                candidate: 2,
                access: crate::dispatch::Access::ad_hoc(),
                proposal: Proposal::TightenClass {
                    machine: "fixture".into(),
                    class: crate::dispatch::MachineClass::MultiTenant,
                },
            },
        ))),
    )
    .unwrap();
    let mut d = ad_hoc_minimum();
    d.key_material.spendable = Field::Value(true);
    let proposal = Proposal::Declaration {
        machine: "fixture".into(),
        declaration: d,
    };
    let record = ApprovalRecord {
        session: session.clone(),
        candidate: 3,
        access: crate::dispatch::Access::ad_hoc(),
        proposal: proposal.clone(),
    };
    match boundary {
        "approval" => {
            s.pending_requirements.insert(
                session.clone(),
                goals::Pending {
                    candidate: 3,
                    proposal,
                },
            );
            assert!(
                block_on(s.approve_requirements(&session, "fixture", 3)).is_err(),
                "forbidden material refuses at approval"
            );
        }
        "append" => assert!(
            block_on(s.setup_record(crate::dispatch::SetupRecord::Requirements(Box::new(record))))
                .is_err(),
            "forbidden material refuses at append"
        ),
        "replay" => {
            craft(&mut s, json!({"setup":{"requirements":record}}));
            assert!(
                block_on(unlock(
                    MemoryStorage::with_files(s.storage.files()),
                    &Fixed,
                    pass()
                ))
                .is_err(),
                "forbidden material refuses at replay"
            );
        }
        _ => unreachable!(),
    }
}
#[test]
fn delivery_material_is_rechecked_at_approval() {
    forbidden_amendment("approval");
}
#[test]
fn delivery_material_is_rechecked_at_append() {
    forbidden_amendment("append");
}
#[test]
fn delivery_material_is_rechecked_at_replay() {
    forbidden_amendment("replay");
}

fn read_command_history(store: &Store<MemoryStorage>, offset: u32, revision: Option<u32>) -> Value {
    store
        .protect_command_history_page(1, "fixture", "fixture-request", offset, revision)
        .unwrap()
}

fn command_history_fixture(older: u64, unrelated: u64) -> Store<MemoryStorage> {
    use crate::dispatch::{CallState, Intent, Terminal};
    use crate::jobs::{Evidence, Record as JobRecord};

    let (mut store, _) = ready();
    for call in (1..=older + unrelated).chain(100..=103) {
        let machine = if call <= unrelated {
            "fixture-other"
        } else {
            "fixture"
        };
        let intent = Intent {
            call,
            machine: machine.into(),
            command: hex::encode(format!("command-{call:03}")),
            approval: None,
            job: Some(format!("{call:048x}")),
            provenance: None,
        };
        store.dispatch.intent(call, intent).unwrap();
        store.dispatch.calls.get_mut(&call).unwrap().state = CallState::Disposed {
            disposition: 1000 + call,
            outcome: crate::dispatch::Unknown::Unknown,
        };
        store
            .dispatch
            .job_evidence(
                2000 + call,
                Evidence {
                    call,
                    job: format!("{call:048x}"),
                    record: JobRecord::Missing,
                },
                false,
            )
            .unwrap();
        store
            .dispatch
            .terminal(
                3000 + call,
                Terminal {
                    call,
                    exit_status: 0,
                },
            )
            .unwrap();
    }
    store
}

#[test]
fn command_history_first_page_cost_is_bounded() {
    use crate::dispatch::fixture::{COMMAND_INTENT_VISITS, TERMINAL_RECORD_VISITS};
    use std::cell::Cell;

    let mut pages = Vec::new();
    for (older, unrelated) in [(0, 0), (15, 80)] {
        let store = command_history_fixture(older, unrelated);
        COMMAND_INTENT_VISITS.set(0);
        TERMINAL_RECORD_VISITS.with(|visits| visits.set(0));
        JOB_REPORT_VISITS.with(|visits| visits.set(0));
        let page = read_command_history(&store, 0, None);
        assert_eq!(COMMAND_INTENT_VISITS.get(), 3, "only three intents qualify");
        let visits = TERMINAL_RECORD_VISITS.with(Cell::get);
        assert_eq!(JOB_REPORT_VISITS.with(Cell::get), 3);
        assert_eq!(
            visits, 3,
            "first page reads one terminal for each of three calls"
        );
        let records = page["delivery_details"]["value"].as_array().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(page["delivery_details"]["count"], 4 + older);
        assert_eq!(
            page["delivery_details"]["reports_revision"],
            3 * (4 + older)
        );
        assert_eq!(page["delivery_details"]["next"], 3);
        assert!(page.to_string().len() <= 80 * 1024);
        for (report, call) in records.iter().zip([103, 102, 101]) {
            assert_eq!(report["command"], hex::encode(format!("command-{call:03}")));
            assert_eq!(report["evidence"].as_array().unwrap().len(), 1);
        }
        pages.push(records.clone());
    }
    assert_eq!(pages[0], pages[1]);
}

#[test]
fn command_history_pages_reset_on_change_and_keep_late_evidence() {
    let (store, _) = ready();
    let empty = read_command_history(&store, 0, None);
    assert_eq!(empty["delivery_details"]["value"], json!([]));
    assert_eq!(empty["delivery_details"]["next"], Value::Null);

    let mut store = command_history_fixture(3, 0);
    let middle = read_command_history(&store, 3, Some(21));
    assert_eq!(middle["delivery_details"]["next"], 6);
    let last = read_command_history(&store, 6, Some(21));
    assert_eq!(
        last["delivery_details"]["value"][0]["terminal"]["exit_status"],
        0
    );
    assert_eq!(last["delivery_details"]["next"], Value::Null);
    // Disposed calls may record later terminals without changing their disposition.
    store
        .dispatch
        .terminal(
            4001,
            crate::dispatch::Terminal {
                call: 1,
                exit_status: 7,
            },
        )
        .unwrap();
    assert_eq!(
        read_command_history(&store, 6, Some(21))["delivery_details"]["offset"],
        0
    );
    // The projection keeps the original terminal in the command row.
    assert_eq!(
        read_command_history(&store, 6, Some(22))["delivery_details"]["value"],
        last["delivery_details"]["value"]
    );

    let call = 104;
    store
        .dispatch
        .intent(
            call,
            crate::dispatch::Intent {
                call,
                machine: "fixture".into(),
                command: hex::encode("new call"),
                approval: None,
                job: None,
                provenance: None,
            },
        )
        .unwrap();
    let reset = read_command_history(&store, 3, Some(22));
    assert_eq!(reset["delivery_details"]["offset"], 0);
    assert_eq!(reset["delivery_details"]["reports_revision"], 23);
    assert_eq!(
        reset["delivery_details"]["value"][0]["command"],
        hex::encode("new call")
    );
}

#[test]
fn command_history_page_withholds_oversize_and_keeps_the_next_cursor() {
    let (mut store, _) = ready();
    for (call, size) in [(1, 10), (2, 42_000), (3, 25_000), (4, 25_000)] {
        store
            .dispatch
            .intent(
                call,
                crate::dispatch::Intent {
                    call,
                    machine: "fixture".into(),
                    command: hex::encode("x".repeat(size)),
                    approval: None,
                    job: None,
                    provenance: None,
                },
            )
            .unwrap();
    }
    let first = read_command_history(&store, 0, None);
    assert_eq!(
        first["delivery_details"]["value"].as_array().unwrap().len(),
        1
    );
    assert_eq!(first["delivery_details"]["next"], 1);
    assert_eq!(
        first["delivery_details"]["value"][0]["command"]
            .as_str()
            .unwrap()
            .len(),
        50_000
    );
    assert!(first.to_string().len() <= COMMAND_PAGE_BYTES);

    let second = read_command_history(&store, 1, Some(4));
    assert_eq!(
        second["delivery_details"]["value"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(second["delivery_details"]["next"], 2);
    let oversized = read_command_history(&store, 2, Some(4));
    assert_eq!(
        oversized["delivery_details"]["value"],
        json!([{"withheld":"size"}])
    );
    assert_eq!(oversized["delivery_details"]["next"], 3);
    let last = read_command_history(&store, 3, Some(4));
    assert_eq!(
        last["delivery_details"]["value"][0]["command"],
        hex::encode("x".repeat(10))
    );
    assert_eq!(last["delivery_details"]["next"], Value::Null);
}

#[test]
fn command_history_replay_protects_older_commands_and_late_evidence() {
    use crate::dispatch::{Approval, Intent};
    use crate::jobs::{Evidence, Record as JobRecord};

    let (mut store, _) = ready();
    let held = "held-old-command-734559";
    let mut calls = Vec::new();
    for command in [held, "second", "third", "fourth"] {
        let call = store.next;
        let intent = Intent {
            call,
            machine: "fixture".into(),
            command: hex::encode(command),
            approval: Some(Approval::HarnessPin {
                machine: "fixture".into(),
                fingerprint: "SHA256:test-pin".into(),
            }),
            job: Some(format!("{call:048x}")),
            provenance: None,
        };
        assert_eq!(
            block_on(store.commit(&Event::Intent(intent.clone()))).unwrap(),
            call
        );
        store.apply_intent(call, intent).unwrap();
        calls.push(call);
    }

    let before = read_command_history(&store, 3, Some(4));
    assert_eq!(
        before["delivery_details"]["value"][0]["evidence"],
        json!([])
    );
    let call = calls[0];
    let evidence = Evidence {
        call,
        job: format!("{call:048x}"),
        record: JobRecord::Present {
            machine: hex::encode("fixture"),
            command: hex::encode(held),
            boot: "boot".into(),
            current_boot: "boot".into(),
            pid: 10,
            alive: false,
            exit_status: Some(7),
            stdout: hex::encode(format!("old output {held}")),
            stderr: String::new(),
        },
    };
    let number = block_on(store.commit(&Event::JobTerminal(evidence.clone()))).unwrap();
    store.dispatch.job_evidence(number, evidence, true).unwrap();
    block_on(
        store.set_inference_account(crate::credential::InferenceAccountCredential::new(
            held.as_bytes().to_vec(),
        )),
    )
    .unwrap();
    let routine = store.protect_report_publication(json!({}), true).unwrap();
    let custody = before["delivery_details"]["custody_revision"]
        .as_u64()
        .unwrap()
        + 1;
    assert_eq!(routine, json!({}));
    assert_eq!(store.current_command_history_custody(), Some(custody));
    let current = read_command_history(&store, 3, Some(6));
    assert_eq!(current["delivery_details"]["custody_revision"], custody);
    let row = &current["delivery_details"]["value"][0];
    assert_eq!(row["terminal"]["exit_status"], 7);
    assert_eq!(row["evidence"].as_array().unwrap().len(), 1);
    assert!(
        row["evidence"][0]["stdout"]
            .as_str()
            .unwrap()
            .contains("old output")
    );
    assert!(!current.to_string().contains(held));
    assert!(!current.to_string().contains(&hex::encode(held)));
    let mut replayed = read_command_history(&reopen(&store), 3, Some(6));
    assert_eq!(replayed["delivery_details"]["custody_revision"], 1);
    replayed["delivery_details"]["custody_revision"] = custody.into();
    assert_eq!(replayed, current);
}

#[test]
fn holdings_stamp_advances_only_when_the_held_inventory_changes() {
    let (mut store, _) = ready();
    let first = store.holdings_stamp().unwrap();
    assert_eq!(
        store.holdings_stamp(),
        Some(first),
        "unchanged holdings keep the stamp"
    );
    let held = "held-after-a-kept-reply-5512";
    block_on(
        store.set_inference_account(crate::credential::InferenceAccountCredential::new(
            held.as_bytes().to_vec(),
        )),
    )
    .unwrap();
    let second = store.holdings_stamp().unwrap();
    assert_eq!(
        second,
        first + 1,
        "a new held value makes every kept body older"
    );
    assert_eq!(store.holdings_stamp(), Some(second));
}
