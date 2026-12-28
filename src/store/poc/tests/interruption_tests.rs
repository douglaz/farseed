use super::*;
use crate::dispatch::LaunchAttempt;
use crate::poc::inference::{ReplyError, TRANSPORT_INTERRUPTED};

fn prepared() -> (Store<MemoryStorage>, Task, LaunchAttempt) {
    let mut store = ready();
    let task = create_task(&mut store);
    let task = proposal(&mut store, &task);
    let call = append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    let pending = task.pending.as_ref().unwrap();
    assert_eq!(pending.call, call);
    let attempt = LaunchAttempt {
        call,
        job: pending.job.clone(),
    };
    let fence = &store.dispatch.launches[&call];
    let command = hex::decode(&store.dispatch.calls[&call].intent.command).unwrap();
    let elevation = store.poc_target(&task.machine).unwrap().elevation;
    let wrapper =
        crate::jobs::launch_with_elevation(&attempt.job, &task.machine, &command, elevation);
    assert_eq!(fence.prepared.call, call);
    assert_eq!(fence.prepared.job, attempt.job);
    assert_eq!(fence.prepared.elevation, elevation);
    assert_eq!(
        fence.prepared.wrapper_sha256,
        hex::encode(Sha256::digest(wrapper.as_bytes()))
    );
    assert!(!fence.attempted && !fence.resent);
    (store, task, attempt)
}

pub(super) fn reserve(store: &mut Store<MemoryStorage>, attempt: &LaunchAttempt, resend: bool) {
    let mut dispatch = store.dispatch.clone();
    dispatch.launch_attempt(attempt, resend).unwrap();
    let event = if resend {
        Event::Resend(attempt.clone())
    } else {
        Event::LaunchTransmission(attempt.clone())
    };
    block_on(store.commit(&event)).unwrap();
    store.dispatch = dispatch;
}

fn refused(store: &mut Store<MemoryStorage>, attempt: &LaunchAttempt, reason: &str) {
    let files = store.storage.files();
    let next = store.next;
    let calls = store.dispatch.calls.clone();
    assert_eq!(
        store.dispatch.launch_attempt(attempt, true),
        Err(reason.into())
    );
    assert_eq!(store.storage.files(), files);
    assert_eq!(store.next, next);
    assert_eq!(store.dispatch.calls, calls);
}

fn refused_on_replay(store: &Store<MemoryStorage>, event: Event, reason: &str) {
    let mut invalid = reopen(store);
    block_on(invalid.commit(&event)).unwrap();
    let why = block_on(unlock(
        MemoryStorage::with_files(invalid.storage.files()),
        &Fixed,
        pass(),
    ))
    .err()
    .expect("invalid reservation must refuse replay");
    assert!(why.contains("replay stopped"), "{why}");
    assert!(why.contains(reason), "{why}");
}

#[test]
fn poc_transmission_reservation_survives_missing_and_reopen_without_resend() {
    let (mut store, task, attempt) = prepared();
    let preparation = store.dispatch.launches[&attempt.call].prepared.clone();
    let original = store.dispatch.calls.clone();
    reserve(&mut store, &attempt, false);
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    assert!(
        store
            .poc_committed(task.pending.as_ref().unwrap())
            .unwrap()
            .number
            .is_some()
    );
    refused(&mut store, &attempt, "launch transmission already reserved");
    refused_on_replay(
        &store,
        Event::Resend(attempt.clone()),
        "launch transmission already reserved",
    );
    let mut replay = reopen(&store);
    let fence = &replay.dispatch.launches[&attempt.call];
    assert_eq!(fence.prepared, preparation);
    assert!(fence.attempted && !fence.resent);
    assert_eq!(replay.dispatch.calls, original);
    assert_eq!(replay.poc_task(&task.id).unwrap().pending, task.pending);
    refused(
        &mut replay,
        &attempt,
        "launch transmission already reserved",
    );
    assert_eq!(replay.dispatch.calls.len(), 1);
}

#[test]
fn poc_prepared_missing_reserves_one_resend_after_reopen() {
    let (mut store, task, attempt) = prepared();
    let preparation = store.dispatch.launches[&attempt.call].prepared.clone();
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    let mut store = reopen(&store);
    let before = store.next;
    reserve(&mut store, &attempt, true);
    assert_eq!(store.next, before + 1);
    refused(&mut store, &attempt, "launch transmission already reserved");
    refused_on_replay(
        &store,
        Event::Resend(attempt.clone()),
        "launch transmission already reserved",
    );
    let mut replay = reopen(&store);
    let fence = &replay.dispatch.launches[&attempt.call];
    assert_eq!(fence.prepared, preparation);
    assert!(fence.attempted && fence.resent);
    assert_eq!(replay.poc_task(&task.id).unwrap(), task);
    assert_eq!(replay.dispatch.calls, store.dispatch.calls);
    assert_eq!(replay.dispatch.calls.len(), 1);
    refused(
        &mut replay,
        &attempt,
        "launch transmission already reserved",
    );
}

#[test]
fn a_launch_saved_by_an_earlier_build_goes_out_with_its_saved_bytes() {
    let texts: [crate::jobs::LaunchText; 2] = [
        crate::jobs::launch_with_input,
        crate::jobs::launch_with_input_1_0,
    ];
    for (saved, known) in [
        (Some(texts[0]), true),
        (Some(texts[1]), true),
        (None, false),
    ] {
        let (mut store, task, attempt) = prepared();
        let command = hex::decode(&store.dispatch.calls[&attempt.call].intent.command).unwrap();
        let target = store.poc_target(&task.machine).unwrap().clone();
        let wrapper = saved.map_or("another text".into(), |text| {
            text(
                &attempt.job,
                &task.machine,
                &command,
                target.elevation,
                false,
            )
        });
        let fence = store.dispatch.launches.get_mut(&attempt.call).unwrap();
        fence.prepared.wrapper_sha256 = hex::encode(Sha256::digest(wrapper.as_bytes()));
        store
            .dispatch
            .calls
            .get_mut(&attempt.call)
            .unwrap()
            .intent
            .approval = Some(Approval::HarnessPin {
            machine: task.machine.clone(),
            fingerprint: target.pin.clone(),
        });
        evidence(&mut store, &task, crate::jobs::Record::Missing);
        let session = store.poc_authority(&task.id, &task.start_session).unwrap();
        let resent = block_on(store.poc_resend(
            &binding(&task, &task.start_session),
            &session,
            attempt.call,
            &attempt.job,
            target.elevation,
            &target.pin,
        ));
        if known {
            assert_eq!(resent.unwrap().unwrap().wrapper, wrapper.into_bytes());
        } else {
            assert!(resent.is_err_and(|why| why.to_string().contains("launch bytes differ")));
        }
    }
}

#[test]
fn poc_resend_requires_committed_missing_and_no_other_evidence() {
    let (mut store, task, attempt) = prepared();
    refused(
        &mut store,
        &attempt,
        "resend requires committed missing evidence only",
    );
    refused_on_replay(
        &store,
        Event::Resend(attempt.clone()),
        "resend requires committed missing evidence only",
    );
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    let mut projection = store.dispatch.clone();
    projection.jobs.last_mut().unwrap().number = None;
    assert_eq!(
        projection.launch_attempt(&attempt, true),
        Err("resend requires committed missing evidence only".into())
    );
    assert!(!projection.launches[&attempt.call].attempted);
    for case in 0..7 {
        let (mut store, task, attempt) = prepared();
        let mut observed = record(&task, if case == 0 { Some(0) } else { None }, "seen");
        if let crate::jobs::Record::Present { machine, alive, .. } = &mut observed {
            if case == 2 || case == 6 {
                *alive = false;
            }
            if case == 3 {
                *machine = hex::encode("another-machine");
            }
        }
        if case == 4 {
            observed = crate::jobs::Record::Incomplete {
                machine: None,
                command: None,
            };
        }
        if case == 5 {
            observed = crate::jobs::Record::Background {
                machine: hex::encode(&task.machine),
                command: store.dispatch.calls[&attempt.call].intent.command.clone(),
                boot: "boot-one".into(),
                current_boot: "boot-one".into(),
                pid: 123,
                alive: true,
                stdout: String::new(),
                stderr: String::new(),
            };
        }
        let state = observed.classify(&task.machine);
        assert_ne!(state, crate::jobs::State::Missing);
        if state == crate::jobs::State::Running {
            let why = block_on(store.job_evidence(&crate::jobs::Evidence {
                call: attempt.call,
                job: attempt.job.clone(),
                record: observed,
            }))
            .unwrap_err();
            assert_eq!(
                why,
                "job evidence kind differs from what the record establishes"
            );
            assert!(store.dispatch.jobs.is_empty());
        } else {
            evidence(&mut store, &task, observed);
        }
        if case == 6 {
            evidence(&mut store, &task, crate::jobs::Record::Missing);
        }
        let reason = if matches!(
            state,
            crate::jobs::State::Finished | crate::jobs::State::Background
        ) {
            "launch call is terminal or job differs"
        } else {
            "resend requires committed missing evidence only"
        };
        refused(&mut store, &attempt, reason);
        refused_on_replay(&store, Event::Resend(attempt.clone()), reason);
        let replay = reopen(&store);
        assert!(!replay.dispatch.launches[&attempt.call].attempted);
        assert_eq!(replay.dispatch.calls.len(), 1);
    }
}

#[test]
fn poc_historical_command_without_preparation_is_never_eligible_for_resend() {
    let mut store = ready();
    let task = create_task(&mut store);
    let task = proposal(&mut store, &task);
    let mut historical = reopen(&store);
    let call = append(&mut store, &task, &task.start_session);
    let intent = store.dispatch.calls[&call].intent.clone();
    let attempt = LaunchAttempt {
        call,
        job: intent.job.clone().unwrap(),
    };
    let record = Record::Command {
        binding: binding(&task, &task.start_session),
        intent,
        launch: None,
    };
    let number = block_on(historical.commit(&Event::Poc(record.clone()))).unwrap();
    historical.apply_poc(number, &record).unwrap();
    let task = historical.poc_task(&task.id).unwrap();
    evidence(&mut historical, &task, crate::jobs::Record::Missing);
    assert!(historical.dispatch.launches.is_empty());
    refused(&mut historical, &attempt, "launch is not prepared");
    refused_on_replay(
        &historical,
        Event::Resend(attempt.clone()),
        "launch is not prepared",
    );
    let mut replay = reopen(&historical);
    assert!(replay.dispatch.launches.is_empty());
    assert_eq!(replay.dispatch.calls.len(), 1);
    assert_eq!(replay.poc_task(&task.id).unwrap(), task);
    refused(&mut replay, &attempt, "launch is not prepared");
}

fn interrupted() -> Script {
    Script {
        calls: VecDeque::from([Err(ReplyError::Pause(TRANSPORT_INTERRUPTED.into()))]),
        ..Default::default()
    }
}

fn recovery_records(store: &Store<MemoryStorage>) -> usize {
    let mut reader = Store::new(
        store.storage.clone(),
        DataKey(store.key.0),
        store.id.clone(),
    );
    let files = store.storage.files();
    store
        .records()
        .filter(|number| {
            let bytes = &files[&number.to_string()];
            let event = reader.open(*number, bytes).unwrap();
            reader.previous = Address(Sha256::digest(bytes).into());
            matches!(
                event,
                Event::Poc(Record::Change {
                    change: Change::RecoverRequest,
                    ..
                })
            )
        })
        .count()
}

fn report() -> Tool {
    Tool::OfferFile {
        machine: "fixture".into(),
        path: "/tmp/report.txt".into(),
        label: "report".into(),
        why: "requested report".into(),
    }
}

fn eligible(runtime: &Fixture, id: &str) -> bool {
    runtime
        .store
        .borrow()
        .eligible_tasks()
        .iter()
        .any(|task| task.id == id)
}

#[test]
fn poc_cut_off_request_pauses_and_one_resume_sends_it_once() {
    let (mut runtime, original, session) = Fixture::new();
    let mut script = interrupted();
    let task = block_on(run::resume(
        &mut runtime,
        &mut script,
        &original.id,
        &session,
    ))
    .unwrap();
    assert_eq!(script.seen.len(), 1);
    assert_eq!(task.requests, 1);
    assert_eq!(task.status, Status::Paused);
    assert_eq!(
        task.pause_reason.as_deref(),
        Some(crate::poc::wait::CUT_OFF)
    );
    assert!(!task.requesting && task.pending.is_none() && task.proposal.is_none());
    assert_eq!(task.request_recoveries, 0);
    assert!(task.completed.is_empty());
    assert_eq!(recovery_records(&runtime.store.borrow()), 0);
    assert!(runtime.remote.borrow().sends.is_empty());
    // No wake continues it, before or after a reopen.
    assert!(!eligible(&runtime, &original.id));
    assert_eq!(
        reopen(&runtime.store.borrow())
            .poc_task(&original.id)
            .unwrap(),
        task
    );
    assert_eq!(runtime.reload(), session);
    assert_eq!(runtime.task(&original.id), task);
    assert!(!eligible(&runtime, &original.id));
    // One press sends it once.
    let mut press = Script::one("report", report());
    let task = block_on(run::resume(
        &mut runtime,
        &mut press,
        &original.id,
        &session,
    ))
    .unwrap();
    assert_eq!(press.seen.len(), 1);
    assert_eq!(task.requests, 2);
    assert_eq!(task.completed.len(), 1);
    assert_eq!(task.completed[0].0, "report");
    assert_eq!(recovery_records(&runtime.store.borrow()), 0);
}

#[test]
fn poc_unsent_request_keeps_its_count_and_goes_by_itself() {
    let (mut runtime, original, session) = Fixture::new();
    let mut script = Script {
        unsent: true,
        ..interrupted()
    };
    let refused = block_on(run::resume(
        &mut runtime,
        &mut script,
        &original.id,
        &session,
    ))
    .unwrap_err();
    assert_eq!(refused, TRANSPORT_INTERRUPTED);
    let task = runtime.task(&original.id);
    assert_eq!(task.requests, 1);
    assert!(task.requesting);
    assert_eq!(task.status, Status::Running);
    assert!(task.pause_reason.is_none());
    assert_eq!(recovery_records(&runtime.store.borrow()), 0);
    assert!(run::unstarted(&task.id, task.revision));
    assert!(eligible(&runtime, &original.id));
    // Raise limits keeps it unsent at its new revision.
    let raised = change(
        &mut runtime.store.borrow_mut(),
        &task,
        Change::Raise(Limits {
            requests: task.limits.requests + 1,
            steps: task.limits.steps,
        }),
    );
    assert!(raised.requesting && raised.revision != task.revision);
    assert!(run::unstarted(&raised.id, raised.revision));
    assert!(eligible(&runtime, &original.id));
    // The next wake sends that same counted request, with no second Request record.
    let mut wake = Script::one("report", report());
    let task = block_on(run::resume(&mut runtime, &mut wake, &original.id, &session)).unwrap();
    assert_eq!(wake.seen.len(), 1);
    assert_eq!(wake.readied, 1);
    assert_eq!(task.requests, 1);
    assert_eq!(task.completed.len(), 1);
    assert!(!run::unstarted(&task.id, task.revision));
    assert_eq!(recovery_records(&runtime.store.borrow()), 0);
}

#[test]
fn poc_sent_request_with_no_recorded_pause_is_ineligible_for_wake() {
    let (runtime, original, _) = Fixture::new();
    let task = change(&mut runtime.store.borrow_mut(), &original, Change::Request);
    assert!(task.requesting);
    assert!(eligible(&runtime, &task.id));

    // Fetch started, then a freeze fenced the runner before it could record a pause.
    run::started(&task.id);
    assert_eq!(runtime.task(&task.id), task);
    assert!(!eligible(&runtime, &task.id));
}

#[test]
fn poc_unsent_mark_does_not_survive_a_new_worker() {
    let (mut runtime, original, session) = Fixture::new();
    let mut script = Script {
        unsent: true,
        ..interrupted()
    };
    assert!(
        block_on(run::resume(
            &mut runtime,
            &mut script,
            &original.id,
            &session
        ))
        .is_err()
    );
    assert!(eligible(&runtime, &original.id));
    // A new worker cannot prove the request was never sent: no wake sends it again.
    assert_eq!(runtime.reload(), session);
    let task = runtime.task(&original.id);
    assert!(task.requesting);
    assert!(!run::unstarted(&task.id, task.revision));
    assert!(!eligible(&runtime, &original.id));
}

#[test]
fn poc_machine_work_is_prepared_before_any_request_is_readied() {
    let (mut runtime, original, session) =
        Fixture::with_store(ready_without_requirements(), Limits::default());
    let mut script = Script::default();
    let _ = block_on(run::resume(
        &mut runtime,
        &mut script,
        &original.id,
        &session,
    ));
    let task = runtime.task(&original.id);
    // The listener pre-read comes first; nothing readied (no key minted) and nothing asked.
    assert!(task.before_setup.is_some());
    assert_eq!(script.readied, 0);
    assert!(script.seen.is_empty());
    assert_eq!(task.requests, 0);
}

#[test]
fn poc_committed_and_malformed_replies_reset_request_recoveries() {
    for malformed in [false, true] {
        let (mut runtime, original, session) = Fixture::new();
        // Recoveries now come only from recorded RecoverRequest changes (renewals, Q1 b or c).
        let mut task = original.clone();
        for count in 1..=2 {
            task = change(&mut runtime.store.borrow_mut(), &task, Change::Request);
            task = change(
                &mut runtime.store.borrow_mut(),
                &task,
                Change::RecoverRequest,
            );
            assert_eq!(task.request_recoveries, count);
        }
        let reply = if malformed {
            Err(ReplyError::Malformed {
                reason: "arguments: malformed JSON".into(),
                cut_off: false,
            })
        } else {
            Ok((
                "report".into(),
                Tool::OfferFile {
                    machine: "fixture".into(),
                    path: "/tmp/report.txt".into(),
                    label: "report".into(),
                    why: "requested report".into(),
                },
            ))
        };
        let mut script = Script {
            calls: VecDeque::from([reply]),
            ..Default::default()
        };
        let task = block_on(run::resume(
            &mut runtime,
            &mut script,
            &original.id,
            &session,
        ))
        .unwrap();
        assert_eq!(task.requests, 3);
        assert_eq!(task.request_recoveries, 0);
        assert!(!task.requesting && task.pending.is_none() && task.proposal.is_none());
        if malformed {
            assert_eq!(task.malformed.as_ref().unwrap().count, 1);
            assert!(task.completed.is_empty());
        } else {
            assert!(task.malformed.is_none());
            assert_eq!(task.completed.len(), 1);
            assert_eq!(task.completed[0].0, "report");
        }
        assert!(runtime.remote.borrow().sends.is_empty());
        assert!(runtime.store.borrow().dispatch.calls.is_empty());
        assert_eq!(
            reopen(&runtime.store.borrow())
                .poc_task(&original.id)
                .unwrap(),
            task
        );
    }
}
