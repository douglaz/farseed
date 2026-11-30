use super::*;
use crate::dispatch::{
    CallState, Continuation, Dispatch, LaunchAttempt, Operation, Reports, Resource,
};
use crate::harness::Journal;
use crate::store::poc::disposition::LOOK_FIRST;

/// The browser commits this once it has sent a prepared launch; only then can its outcome be unknown.
fn transmitted(s: &mut Store<MemoryStorage>, call: u64, job: &str) {
    let attempt = LaunchAttempt {
        call,
        job: job.into(),
    };
    block_on(s.commit(&Event::LaunchTransmission(attempt.clone()))).unwrap();
    s.dispatch.launch_attempt(&attempt, false).unwrap();
}

/// The agent's command recorded and sent once; the machine then keeps no record of it.
fn sent_command(f: &Fixture, task: &Task, session: &str, sent: bool) -> (u64, String) {
    let proposed = proposal(&mut f.store.borrow_mut(), task);
    let call = append(&mut f.store.borrow_mut(), &proposed, session);
    let job = f.task(&task.id).pending.unwrap().job;
    if sent {
        transmitted(&mut f.store.borrow_mut(), call, &job);
    }
    f.remote.borrow_mut().sends.insert(job.clone(), 1);
    (call, job)
}

/// The old searches the indexes replace.
fn walk(d: &Dispatch, resource: &Resource) -> Vec<u64> {
    d.intent_order
        .iter()
        .copied()
        .filter(|id| {
            d.call_resource(*id).as_ref() == Some(resource)
                && d.calls
                    .get(id)
                    .map(|c| &c.state)
                    .or_else(|| d.typed_calls.get(id).map(|c| &c.state))
                    == Some(&CallState::Unresolved)
        })
        .collect()
}
fn same_as_walks(d: &Dispatch) {
    for resource in [
        Resource::Entry("fixture".into()),
        Resource::Entry("other".into()),
        Resource::Inference,
    ] {
        assert_eq!(d.unresolved(&resource), walk(d, &resource), "{resource:?}");
    }
    let collectable = d.collectable("fixture");
    for call in d.calls.keys() {
        let latest = d.jobs.iter().rev().find(|r| r.evidence.call == *call);
        assert_eq!(d.latest_job(*call), latest, "call {call}");
        assert_eq!(
            d.collectable_call(*call, "fixture"),
            collectable.iter().find(|i| i.call == *call).cloned(),
            "call {call}"
        );
    }
}

#[test]
fn unresolved_set_and_evidence_index_equal_the_old_walks_live_and_after_replay() {
    let (storage, mut s, extra) = crate::dispatch::typed_tests::fresh();
    let command = Entry {
        provenance: None,
        machine: "fixture".into(),
        command: b"true".to_vec(),
    };
    let pin = Approval::HarnessPin {
        machine: "fixture".into(),
        fingerprint: "SHA256:fixture".into(),
    };
    same_as_walks(&s.dispatch);
    // A typed reset holds the machine until its observation confirms it.
    let reset =
        block_on(s.operation(&crate::dispatch::typed_tests::request(Operation::Reset))).unwrap();
    same_as_walks(&s.dispatch);
    assert_eq!(
        s.dispatch.unresolved(&Resource::Entry("fixture".into())),
        [reset.call]
    );
    let read = s.dispatch.observation(
        Resource::Entry("fixture".into()),
        Operation::Reset,
        Reports::Confirmed,
    );
    block_on(s.operation_observation(read)).unwrap();
    same_as_walks(&s.dispatch);
    // A command that finishes, one disposed after a missing read, and one left unresolved.
    let first = block_on(s.append(&command, &pin)).unwrap();
    same_as_walks(&s.dispatch);
    block_on(s.terminal(&Terminal {
        call: first,
        exit_status: 0,
    }))
    .unwrap();
    same_as_walks(&s.dispatch);
    let second = block_on(s.append(&command, &pin)).unwrap();
    let job = s.dispatch.calls[&second].intent.job.clone().unwrap();
    block_on(s.job_evidence(&crate::jobs::Evidence {
        call: second,
        job,
        record: crate::jobs::Record::Missing,
    }))
    .unwrap();
    same_as_walks(&s.dispatch);
    let report = block_on(s.dispose(Disposition {
        machine: "fixture".into(),
        calls: vec![second],
        continuation: Continuation::AsIfNotDone,
        uncertainty: "effect not established".into(),
    }))
    .unwrap();
    assert!(matches!(report, DispositionReport::Accepted { .. }));
    same_as_walks(&s.dispatch);
    let third = block_on(s.append(&command, &pin)).unwrap();
    same_as_walks(&s.dispatch);
    assert_eq!(
        s.dispatch.unresolved(&Resource::Entry("fixture".into())),
        [third]
    );

    let replayed = crate::dispatch::typed_tests::reopen(&storage, extra);
    same_as_walks(&replayed.dispatch);
    assert_eq!(
        replayed
            .dispatch
            .unresolved(&Resource::Entry("fixture".into())),
        [third]
    );
    for call in [first, second, third] {
        assert_eq!(
            replayed.dispatch.latest_job(call),
            s.dispatch.latest_job(call)
        );
    }
}

#[test]
fn poc_missing_record_tells_the_agent_unknown_once_runs_nothing_and_replays() {
    let (mut f, task, session) = Fixture::new();
    f.decide_unknown = true;
    let (call, job) = sent_command(&f, &task, &session, true);
    let sent = f.task(&task.id);
    let mut model = Script::one("look", exec("test -e /etc/hostname"));

    // One wake: an Inspect, the read, then the page's own record; no Wait lands between them.
    let disposed = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
    assert_eq!(disposed.revision, sent.revision + 2);
    assert_eq!(disposed.status, Status::Running);
    assert!(disposed.pending.is_none() && disposed.proposal.is_none());
    let (id, _, outcome) = disposed.completed.last().unwrap();
    assert_eq!(id, "install");
    assert_eq!(outcome["content"]["outcome"], "unknown");
    assert_eq!(outcome["content"]["automatic"], true);
    assert_eq!(outcome["content"]["look_first"], LOOK_FIRST);
    assert_eq!(outcome["content"]["continuation"], "as_if_not_done");
    assert!(model.seen.is_empty());
    {
        let store = f.store.borrow();
        assert!(matches!(
            store.dispatch.calls[&call].state,
            CallState::Disposed { .. }
        ));
        assert!(
            store
                .dispatch
                .unresolved(&Resource::Entry("fixture".into()))
                .is_empty()
        );
        assert_eq!(store.dispatch.dispositions.len(), 1);
    }

    // The next request is the agent's, with the unknown result in its history; nothing was sent again.
    let after = block_on(run::drive(&mut f, &mut model, &task.id, &session)).unwrap();
    assert_eq!(model.seen.len(), 2);
    assert_eq!(
        model.seen[0].last().unwrap().2["content"]["outcome"],
        "unknown"
    );
    assert_eq!(f.remote.borrow().sends[&job], 1);
    assert!(
        after
            .completed
            .iter()
            .all(|(id, _, _)| !id.starts_with("$rerun:"))
    );

    // Replay rebuilds the same task from the record.
    let replayed = reopen(&f.store.borrow());
    assert_eq!(replayed.poc_task(&task.id).unwrap(), f.task(&task.id));
    assert!(matches!(
        replayed.dispatch.calls[&call].state,
        CallState::Disposed { .. }
    ));
}

#[test]
fn poc_unknown_outcome_request_carries_the_whole_result_and_the_look_first_line() {
    let (mut f, task, session) = Fixture::new();
    f.decide_unknown = true;
    sent_command(&f, &task, &session, true);
    let mut model = Script::default();
    let disposed = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
    let task = change(&mut f.store.borrow_mut(), &disposed, Change::Request);
    let config = crate::poc::inference::Configuration::new(
        "https://example.invalid/completion".into(),
        "example".into(),
    )
    .unwrap();
    let body: Value = serde_json::from_slice(
        &crate::poc::inference::request_for_task(&f.store.borrow(), &config, &task, &[]).unwrap(),
    )
    .unwrap();
    let messages = body["messages"].as_array().unwrap();
    let tool = messages.iter().rev().find(|m| m["role"] == "tool").unwrap()["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(tool.contains(r#""outcome":"unknown""#), "{tool}");
    assert!(tool.contains(r#""automatic":true"#), "{tool}");
    assert!(tool.contains(LOOK_FIRST), "{tool}");
    assert!(messages.iter().any(|m| {
        m["role"] == "user"
            && m["content"].as_str().is_some_and(|c| {
                c.starts_with("Your last command's outcome is unknown") && c.contains(LOOK_FIRST)
            })
    }));
}

#[test]
fn poc_unsent_launch_keeps_the_card_and_nothing_is_recorded_by_the_page() {
    let (mut f, task, session) = Fixture::new();
    f.decide_unknown = true;
    // A prepared launch the page never sent: its own first-send recovery owns it, never an unknown outcome.
    sent_command(&f, &task, &session, false);
    let mut model = Script::default();
    let waited = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
    assert_eq!(waited.status, Status::Paused);
    assert!(waited.pending.is_some());
    let store = f.store.borrow();
    assert!(store.dispatch.dispositions.is_empty());
    assert!(store.poc_disposition_offer(&task.id, &session).is_ok());
}

#[test]
fn poc_no_result_needs_this_collections_own_clean_read() {
    let (f, task, session) = Fixture::new();
    sent_command(&f, &task, &session, true);
    let current = f.task(&task.id);
    let mut s = f.store.borrow_mut();
    let inspecting = change(&mut s, &current, Change::Inspect);
    evidence(&mut s, &inspecting, crate::jobs::Record::Missing);
    let pending = inspecting.pending.clone().unwrap();
    let report = serde_json::to_value(s.poc_committed(&pending).unwrap()).unwrap();
    let number = report["number"].as_u64().unwrap();
    assert_eq!(
        s.poc_no_result(&inspecting, std::slice::from_ref(&report)),
        Some((number, crate::jobs::Record::Missing))
    );
    // A read that failed, was not journaled, lost its connection or is historical does not count.
    for flag in [
        "failed",
        "not_read",
        "connection_lost",
        "not_journaled",
        "historical",
    ] {
        let mut flagged = report.clone();
        flagged[flag] = true.into();
        assert_eq!(s.poc_no_result(&inspecting, &[flagged]), None, "{flag}");
    }
    // Nor a report that names another record, another job, or no report at all.
    let mut other = report.clone();
    other["number"] = (number + 1).into();
    assert_eq!(s.poc_no_result(&inspecting, &[other]), None);
    let mut other = report.clone();
    other["job"] = "0".repeat(48).into();
    assert_eq!(s.poc_no_result(&inspecting, &[other]), None);
    assert_eq!(s.poc_no_result(&inspecting, &[]), None);
    // A read from before the latest inspection is old.
    let again = change(&mut s, &inspecting, Change::Inspect);
    assert_eq!(s.poc_no_result(&again, &[report]), None);
}

#[test]
fn poc_unknown_record_refuses_a_stale_duplicate_and_an_ended_session() {
    let (f, task, session) = Fixture::new();
    sent_command(&f, &task, &session, true);
    let current = f.task(&task.id);
    let mut s = f.store.borrow_mut();
    let inspecting = change(&mut s, &current, Change::Inspect);
    evidence(&mut s, &inspecting, crate::jobs::Record::Missing);
    let confirmation = s.unknown_confirmation(&inspecting).unwrap();
    // A different read number keeps the card.
    assert!(matches!(
        block_on(s.poc_dispose_unknown(&inspecting, confirmation.observation + 1)),
        Ok(None)
    ));
    let disposed = block_on(s.poc_dispose_unknown(&inspecting, confirmation.observation))
        .unwrap()
        .unwrap();
    assert!(disposed.pending.is_none());
    // The same record again, on append or replay, refuses against the changed prefix.
    let record = Record::DisposeUnknown {
        disposition: Disposition {
            machine: confirmation.machine.clone(),
            calls: vec![confirmation.pending.call],
            continuation: Continuation::AsIfNotDone,
            uncertainty: "again".into(),
        },
        confirmation,
    };
    assert!(s.project_poc(s.next, &record).is_err());
    drop(s);

    // An ended session: the page records nothing, and the card is not offered either.
    let (f, task, session) = Fixture::new();
    sent_command(&f, &task, &session, true);
    let current = f.task(&task.id);
    let mut s = f.store.borrow_mut();
    let inspecting = change(&mut s, &current, Change::Inspect);
    evidence(&mut s, &inspecting, crate::jobs::Record::Missing);
    let observation = s.unknown_confirmation(&inspecting).unwrap().observation;
    block_on(s.end_session(&session)).unwrap();
    let current = s.poc_task(&task.id).unwrap();
    assert!(matches!(
        block_on(s.poc_dispose_unknown(&current, observation)),
        Ok(None)
    ));
    assert!(s.dispatch.dispositions.is_empty());
}

#[test]
fn poc_request_hold_is_checked_before_a_key_for_a_held_machine() {
    let mut s = ready_without_requirements();
    let task = create_task(&mut s);
    assert!(s.poc_needs_declaration("fixture"));
    let prepared = block_on(s.poc_prepare_next(&task, &task.start_session)).unwrap();
    let mut settled = prepared.clone();
    settled.before_setup.as_mut().unwrap().settled = true;
    assert_eq!(s.check_request_hold(&settled), Ok(()));
    assert_eq!(
        s.check_request_hold(&prepared),
        Err("listeners observation has not settled".into())
    );
    // The pre-read is now an unresolved command on the machine: the request would be refused, so no key either.
    append(&mut s, &prepared, &task.start_session);
    let refusal = s.check_request_hold(&settled).unwrap_err();
    assert!(refusal.starts_with("Held(CommandHold"), "{refusal}");
}
