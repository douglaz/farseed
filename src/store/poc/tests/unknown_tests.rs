use super::*;
use crate::dispatch::{
    CallState, Continuation, Dispatch, LaunchAttempt, Operation, Reports, Resource,
};
use crate::harness::Journal;
use crate::store::poc::disposition::LOOK_FIRST;

/// The browser commits this once it has sent a prepared launch; only then can its outcome be unknown.
pub(super) fn transmitted(s: &mut Store<MemoryStorage>, call: u64, job: &str) {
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

#[test]
fn poc_timed_reread_still_unreachable_builds_no_full_report() {
    let (local, waiting) = waiting_for_timed_reread();
    let reports = RefCell::new(Vec::new());
    let builds_before = run::report_builds();

    let reread = block_on(timed_reread(&local, &waiting, &reports, false, None));

    assert_eq!(reread.status, Status::Waiting);
    assert_eq!(
        reread.pause_reason.as_deref(),
        Some(crate::poc::wait::UNREACHABLE)
    );
    assert_eq!(reread.pending, waiting.pending);
    assert!(reread.inspection_record > waiting.inspection_record);
    assert_eq!(run::report_builds() - builds_before, 0);
    assert!(reports.borrow().is_empty());
}

#[test]
fn poc_timed_reread_publishes_a_changed_waiting_card() {
    let (local, waiting) = waiting_for_timed_reread();
    let reports = RefCell::new(Vec::new());
    let builds_before = run::report_builds();

    let paused = block_on(timed_reread(&local, &waiting, &reports, true, None));

    assert_eq!(paused.status, Status::Paused);
    assert_eq!(paused.pending, waiting.pending);
    let reports = reports.borrow();
    assert_eq!(run::report_builds() - builds_before, reports.len() as u64);
    let first = &reports.first().unwrap()["tasks"][0];
    assert!(
        first["pause_reason"]
            .as_str()
            .unwrap()
            .starts_with("inspecting the recorded job")
    );
    let shown = &reports.last().unwrap()["tasks"][0];
    assert_eq!(shown["status"], "paused");
    assert_eq!(
        shown["pause_reason"],
        "record read failed; pending identity retained"
    );
}

#[test]
fn poc_timed_reread_refreshes_a_card_shown_during_inspect() {
    let (local, waiting) = waiting_for_timed_reread();
    let (reread, reports) = reread_with_intervening_change(&local, &waiting, || {
        let report = local.borrow().report(None);
        let shown = &report["tasks"][0];
        assert!(
            shown["pause_reason"]
                .as_str()
                .unwrap()
                .starts_with("inspecting the recorded job")
        );
    });

    assert_eq!(reread.pause_reason, waiting.pause_reason);
    assert_eq!(reports.len(), 1);
    assert_eq!(
        reports[0]["tasks"][0]["pause_reason"],
        crate::poc::wait::UNREACHABLE
    );
}

#[test]
fn poc_timed_reread_publishes_new_job_evidence_before_transport_drops() {
    let (local, waiting) = waiting_for_timed_reread();
    let (reread, reports) = reread_with_intervening_change(&local, &waiting, || {
        let mut writer = local.borrow_mut();
        evidence(
            writer.store().unwrap(),
            &waiting,
            crate::jobs::Record::Missing,
        );
    });

    assert_eq!(reread.pause_reason, waiting.pause_reason);
    assert_eq!(reread.pending, waiting.pending);
    assert_eq!(reports.len(), 1);
}

fn reread_with_intervening_change(
    local: &RereadStore,
    waiting: &Task,
    intervene: impl FnOnce(),
) -> (Task, Vec<Value>) {
    let reports = RefCell::new(Vec::new());
    let release = Cell::new(false);
    let after = {
        let mut read = std::pin::pin!(timed_reread(
            local,
            waiting,
            &reports,
            false,
            Some(&release)
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        intervene();
        let builds = run::report_builds();
        release.set(true);
        let Poll::Ready(after) = read.as_mut().poll(&mut cx) else {
            panic!("timed read did not finish");
        };
        assert_eq!(run::report_builds() - builds, 1);
        after
    };
    (after, reports.into_inner())
}

#[test]
fn poc_timed_rereads_for_two_unreachable_machines_build_no_full_report() {
    let mut store = goal_ready(crate::store::inference::tests::ready());
    let target = ready().poc_target("fixture").unwrap().clone();
    let relay_identity = store.allocation().issue(Family::Passes).unwrap();
    for (machine, host) in [("fixture", "192.0.2.1"), ("fixture-other", "192.0.2.2")] {
        let target = crate::poc::targets::TargetRecord {
            machine: machine.into(),
            host: host.into(),
            ..target.clone()
        };
        let machine_identity = store.dispatch.approved_entries[machine]
            .approved
            .identity
            .clone();
        store.poc_targets.insert(
            machine.into(),
            Store::<MemoryStorage>::purchase_target_record(
                target,
                machine_identity,
                relay_identity.clone(),
                Some(crate::dispatch::ClassAnswer::No),
                crate::dispatch::Access::ad_hoc(),
            ),
        );
        store.fixture_requirements(machine);
    }
    let (local, waiting) = timed_reread_store(Fixture::with_store(store, Limits::default()));
    let other = {
        let mut writer = local.borrow_mut();
        let store = writer.store().unwrap();
        let approval = Approval::HarnessPin {
            machine: "fixture-other".into(),
            fingerprint: store.poc_target("fixture-other").unwrap().pin.clone(),
        };
        let session = block_on(store.admit_fixture("fixture-other")).unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        block_on(store.enter_goal(&session, "check another machine".into(), None)).unwrap();
        let task = block_on(store.poc_start(&session)).unwrap();
        let task = change(store, &task, Change::Request);
        let task = change(
            store,
            &task,
            Change::Propose {
                call_id: "inspect-service".into(),
                tool: Tool::Exec {
                    machine: "fixture-other".into(),
                    command: "inspect-example-service".into(),
                },
            },
        );
        block_on(store.poc_append(
            &binding(&task, &session),
            &entry(&task, &session),
            &approval,
        ))
        .unwrap();
        let task = store.poc_task(&task.id).unwrap();
        change(
            store,
            &task,
            Change::Wait {
                why: crate::poc::wait::UNREACHABLE.into(),
                running: true,
            },
        )
    };
    let reports = RefCell::new(Vec::new());
    let release = Cell::new(false);
    let mut first = std::pin::pin!(timed_reread(
        &local,
        &waiting,
        &reports,
        false,
        Some(&release)
    ));
    let mut second = std::pin::pin!(timed_reread(
        &local,
        &other,
        &reports,
        false,
        Some(&release)
    ));
    let mut cx = Context::from_waker(Waker::noop());

    let builds_before = run::report_builds();
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    release.set(true);
    let Poll::Ready(after_first) = first.as_mut().poll(&mut cx) else {
        panic!("first timed read did not finish");
    };
    let Poll::Ready(after_second) = second.as_mut().poll(&mut cx) else {
        panic!("second timed read did not finish");
    };

    assert!(after_first.inspection_record > waiting.inspection_record);
    assert!(after_second.inspection_record > other.inspection_record);
    assert_eq!(run::report_builds() - builds_before, 0);
    assert!(reports.borrow().is_empty());
}

type RereadStore = RefCell<crate::store::Local<MemoryStorage, Fixed>>;

fn waiting_for_timed_reread() -> (RereadStore, Task) {
    timed_reread_store(Fixture::new())
}

fn timed_reread_store(
    (mut fixture, task, session): (Fixture, Task, String),
) -> (RereadStore, Task) {
    sent_command(&fixture, &task, &session, true);
    fixture.unreachable = true;
    let waiting = block_on(run::drive(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(waiting.status, Status::Waiting);
    assert_eq!(
        waiting.pause_reason.as_deref(),
        Some(crate::poc::wait::UNREACHABLE)
    );
    let store = Rc::try_unwrap(fixture.store).ok().unwrap().into_inner();
    let mut local = crate::store::Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    (RefCell::new(local), waiting)
}

async fn timed_reread(
    local: &RereadStore,
    waiting: &Task,
    reports: &RefCell<Vec<Value>>,
    reachable: bool,
    release: Option<&Cell<bool>>,
) -> Task {
    let reread = run::RereadPublication::start(waiting, local.borrow_mut().store().unwrap())
        .expect("timer selected a waiting unreachable task");
    let mut runtime = RereadFixture {
        local,
        reports,
        reachable,
        release,
        reread: &reread,
    };
    let after = run::drive_with_reread(
        &mut runtime,
        &mut Script::default(),
        &waiting.id,
        &waiting.start_session,
        Some(&reread),
    )
    .await
    .unwrap();
    let report = local
        .borrow_mut()
        .report_after_reread(Some((reread, after.clone())), None);
    if let Some(report) = report {
        reports.borrow_mut().push(report);
    }
    after
}

struct RereadFixture<'a> {
    local: &'a RereadStore,
    reports: &'a RefCell<Vec<Value>>,
    reachable: bool,
    release: Option<&'a Cell<bool>>,
    reread: &'a run::RereadPublication,
}

impl Runtime for RereadFixture<'_> {
    async fn progress(&mut self, _: &Task) {
        self.publish().await;
    }

    async fn load(&mut self, id: &str) -> Result<Task, String> {
        self.local.borrow_mut().store().unwrap().poc_task(id)
    }

    async fn authority(&mut self, id: &str, session: &str) -> Result<(), String> {
        self.local
            .borrow_mut()
            .store()
            .unwrap()
            .poc_authority(id, session)?;
        Ok(())
    }

    async fn change(&mut self, task: &Task, action: Change) -> Result<Task, String> {
        block_on(self.local.borrow_mut().store().unwrap().poc_change(
            &task.id,
            task.revision,
            action,
        ))
    }

    async fn observe(&mut self, task: &Task, _: &str) -> Result<Observation, String> {
        if let Some(release) = self.release {
            wait_release(release).await;
        }
        let mut progress = run::CollectionProgress::new(Some(self.reread), task);
        for _ in 0..5 {
            progress.before_read(self.publish()).await;
            if self.reachable {
                progress.reached_machine(self.publish()).await;
                return Err("record read failed; pending identity retained".into());
            }
        }
        Ok(Observation::Unreachable)
    }

    async fn prepare(&mut self, _: &Task, _: &str) -> Result<Task, String> {
        panic!("a timed reread must keep the pending job");
    }

    async fn propose(
        &mut self,
        _: &Task,
        _: &str,
        _: String,
        _: Tool,
        _: Option<BlockOrigin>,
    ) -> Result<Task, String> {
        panic!("a timed reread must keep the pending job");
    }

    async fn execute(&mut self, _: Binding, _: &Task) -> Result<(), String> {
        panic!("a timed reread must not send another command");
    }
}

impl RereadFixture<'_> {
    async fn publish(&self) {
        self.reports
            .borrow_mut()
            .push(self.local.borrow().report(None));
    }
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
fn poc_launch_refused_by_a_full_disk_keeps_that_cause_beside_the_missing_record() {
    use crate::poc::wait::{DISK_FULL as FULL, MISSING};
    for (stderr, full) in [
        (
            "mkdir: cannot create directory '/var/lib/tau-web/jobs/x': No space left on device\n",
            true,
        ),
        (
            "mkdir: cannot create directory '/var/lib/tau-web/jobs/x': Permission denied\n",
            false,
        ),
    ] {
        let (mut f, task, session) = Fixture::new();
        f.decide_unknown = true;
        f.launch_error = Some(stderr);
        let mut model = Script::one("install", exec("install"));
        let paused = block_on(run::drive(&mut f, &mut model, &task.id, &session)).unwrap();
        assert_eq!(paused.status, Status::Paused);
        let pending = paused.pending.clone().unwrap();
        let why = paused.pause_reason.clone().unwrap();
        assert!(why.contains(MISSING), "{why}");
        assert_eq!(why.ends_with(FULL), full, "{why}");
        // Another read of the same missing record keeps the cause, once, and sends nothing.
        let again = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
        let why = again.pause_reason.clone().unwrap();
        assert_eq!(why.matches(FULL).count(), usize::from(full), "{why}");
        assert_eq!(again.pending.as_ref(), Some(&pending));
        assert_eq!(f.remote.borrow().sends[&pending.job], 1);
        // The saved reason survives a reload.
        let replayed = reopen(&f.store.borrow());
        assert_eq!(
            replayed.poc_task(&task.id).unwrap().pause_reason,
            again.pause_reason
        );
    }
}

#[test]
fn poc_full_disk_pauses_an_ai_command_the_page_would_settle_until_resume() {
    let (mut f, task, session) = Fixture::new();
    f.decide_unknown = true;
    f.launch_sent = true;
    f.launch_error = Some("mkdir: cannot create directory: No space left on device\n");
    let mut model = Script::one("install", exec("install"));
    let paused = block_on(run::drive(&mut f, &mut model, &task.id, &session)).unwrap();
    assert_eq!(paused.status, Status::Paused);
    let job = paused.pending.clone().unwrap().job;
    let why = paused.pause_reason.unwrap();
    assert!(why.ends_with(crate::poc::wait::DISK_FULL), "{why}");
    // One model reply, and no further one is asked for while the disk is full.
    assert_eq!(model.seen.len(), 1);
    // Resume settles the missing record as before, and the command is not sent again.
    let settled = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
    assert!(settled.pending.is_none());
    let (id, _, outcome) = settled.completed.last().unwrap();
    assert_eq!(id, "install");
    assert_eq!(outcome["content"]["outcome"], "unknown");
    assert_eq!(f.remote.borrow().sends[&job], 1);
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
