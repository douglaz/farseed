//! Durable actions run serially. Every turn rebuilds its input from the journal.
use crate::goals::Tool;
use crate::store::poc::{Binding, Change, Pending, Status, Task};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::future::Future;

thread_local! {
    static ACTIVE: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    static WAKE_PENDING: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    // Recorded requests this worker has not yet handed to fetch, by task and revision.
    static UNSTARTED: RefCell<std::collections::BTreeMap<String, u64>> = const { RefCell::new(std::collections::BTreeMap::new()) };
    static UNSENT_PLACEMENTS: RefCell<std::collections::BTreeMap<String, (Pending, crate::jobs::Elevation)>> = const { RefCell::new(std::collections::BTreeMap::new()) };
    // Card-paused tasks this worker reads once more after unlock, by task and revision.
    static REINSPECT: RefCell<std::collections::BTreeMap<String, u64>> = const { RefCell::new(std::collections::BTreeMap::new()) };
}

/// Owner question Q1 (a): an app switch (freeze) cuts off an AI request like a reload or a
/// kill. Answer (c) sets this to false, and a freeze then retires it with RecoverRequest again.
#[cfg(target_arch = "wasm32")]
pub(crate) const FREEZE_CUTS_OFF: bool = true;
/// Owner question Q1 (a): a connection lost while the page stays open cuts it off too.
/// Answers (b) and (c) set this to false, and the runner then retries it by itself again.
pub(crate) const NETWORK_DROP_CUTS_OFF: bool = true;

/// True while the recorded request at this revision has provably not been sent.
pub(crate) fn unstarted(id: &str, revision: u64) -> bool {
    UNSTARTED.with_borrow(|set| set.get(id) == Some(&revision))
}
/// Called by the store in the same writer section that commits the Request.
pub(crate) fn mark_unstarted(id: &str, revision: u64) {
    UNSTARTED.with_borrow_mut(|set| set.insert(id.to_owned(), revision));
}
#[cfg(target_arch = "wasm32")]
pub(crate) fn mark_reinspect(id: &str, revision: u64) {
    REINSPECT.with_borrow_mut(|set| set.insert(id.to_owned(), revision));
}
/// True only at the marked revision: the read's own Inspect ends it.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn reinspect(id: &str, revision: u64) -> bool {
    REINSPECT.with_borrow(|set| set.get(id) == Some(&revision))
}
/// Called immediately before the request is handed to fetch.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn started(id: &str) {
    UNSTARTED.with_borrow_mut(|set| set.remove(id));
}
/// Only live append creates this proof. Replay cannot tell whether SSH received the wrapper.
pub(crate) fn mark_unsent_placement(id: &str, pending: Pending, elevation: crate::jobs::Elevation) {
    UNSENT_PLACEMENTS.with_borrow_mut(|marks| marks.insert(id.into(), (pending, elevation)));
}
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn unsent_placement(id: &str, call: u64, job: &str) -> Option<crate::jobs::Elevation> {
    UNSENT_PLACEMENTS.with_borrow(|marks| {
        let (pending, elevation) = marks.get(id)?;
        (pending.call == call && pending.job == job).then_some(*elevation)
    })
}
/// Both paths take the same one-shot proof synchronously before enqueuing the wrapper.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn start_placement(id: &str, call: u64, job: &str) -> Result<(), String> {
    if unsent_placement(id, call, job).is_none() {
        return Err("placement transmission may already have started".into());
    }
    UNSENT_PLACEMENTS.with_borrow_mut(|marks| marks.remove(id));
    Ok(())
}
/// A reopened store in a host test stands for a new worker, which starts with no unsent marks.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn forget_unstarted() {
    UNSTARTED.with_borrow_mut(std::collections::BTreeMap::clear);
    UNSENT_PLACEMENTS.with_borrow_mut(std::collections::BTreeMap::clear);
}
struct Active(String);
impl Drop for Active {
    fn drop(&mut self) {
        #[cfg(target_arch = "wasm32")]
        super::timings::close_after_settle(&self.0, super::timings::now());
        ACTIVE.with_borrow_mut(|set| set.remove(&self.0));
        if WAKE_PENDING.with_borrow_mut(|set| set.remove(&self.0)) {
            #[cfg(target_arch = "wasm32")]
            crate::poc::web::wake_task(&self.0);
        }
    }
}
#[cfg(target_arch = "wasm32")]
pub(crate) fn defer_if_active(id: &str) -> bool {
    let active = ACTIVE.with_borrow(|set| set.contains(id));
    if active {
        WAKE_PENDING.with_borrow_mut(|set| set.insert(id.into()));
    }
    active
}
pub(crate) fn check_raise(id: &str) -> Result<(), String> {
    if ACTIVE.with_borrow(|set| set.contains(id)) {
        return Err("task action already active; raise limits after it pauses or waits".into());
    }
    Ok(())
}

/// The commit future must release its writer before returning. Publishing may acquire that
/// writer again; the existing command path rechecks authority and revision before sending.
pub async fn commit_command(
    commit: impl Future<Output = Result<u64, crate::harness::AppendRefusal>>,
    progress: impl Future<Output = ()>,
) -> Result<u64, crate::harness::AppendRefusal> {
    let call = commit.await?;
    progress.await;
    Ok(call)
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn reserve_execution_response(
    task: &Task,
    response: &mut Option<super::inference::CommandResponse>,
) {
    // A renewal can queue behind Start's session-key mint. Reserving a machine response
    // before key custody exists makes that mint refuse response_pending(). Web reserves
    // after preparation, before the machine write, so protection still covers its result.
    if !super::key_renewal::is_renewal(task)
        || !task
            .proposal
            .as_ref()
            .is_some_and(|proposal| matches!(proposal.tool, Tool::RequestAiKey { .. }))
    {
        response.get_or_insert_with(super::inference::CommandResponse::reserve);
    }
}

/// Retain an early refusal from the protected store report alongside the durable identity.
pub fn page_outcome(id: &str, report: &Value) -> Value {
    let mut outcome = serde_json::json!({"task":id});
    if let Some(error) = report.get("error") {
        outcome["refused"] = error.clone();
    }
    outcome
}

#[allow(async_fn_in_trait, reason = "single worker or host fixture")]
pub trait Model {
    async fn ready(&mut self, _task: &Task, _session: &str) -> Result<(), String> {
        Ok(())
    }
    async fn next(
        &mut self,
        task: &Task,
        session: &str,
    ) -> Result<super::inference::ModelReply, super::inference::ReplyError>;
}

pub struct Unconfigured;
impl Model for Unconfigured {
    async fn next(
        &mut self,
        _: &Task,
        _: &str,
    ) -> Result<super::inference::ModelReply, super::inference::ReplyError> {
        Err("no inference endpoint configured".into())
    }
}

pub enum Observation {
    Committed,
    Running,
    /// The machine or relay could not be reached; nothing was read.
    Unreachable,
    /// This inspection's committed read `observation` shows no usable result.
    NoResult {
        why: String,
        observation: u64,
    },
    Unknown(String),
}

/// A timer retry can leave the previous waiting card in place while it reads the same job.
pub(crate) struct RereadPublication {
    before: Task,
    #[cfg(any(target_arch = "wasm32", test))]
    latest_evidence: Option<u64>,
    #[cfg(any(target_arch = "wasm32", test))]
    report_builds: u64,
}

thread_local! {
    #[cfg(any(target_arch = "wasm32", test))]
    static REPORT_BUILDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn report_build_started() {
    REPORT_BUILDS.set(REPORT_BUILDS.get().wrapping_add(1));
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn report_builds() -> u64 {
    REPORT_BUILDS.get()
}

impl RereadPublication {
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn start<S: crate::store::Storage>(
        task: &Task,
        store: &crate::store::Store<S>,
    ) -> Option<Self> {
        let pending = task.pending.as_ref().filter(|_| Self::waiting(task))?;
        Some(Self {
            before: task.clone(),
            latest_evidence: store
                .poc_committed(pending)
                .and_then(|report| report.number),
            report_builds: report_builds(),
        })
    }

    fn waiting(task: &Task) -> bool {
        task.status == Status::Waiting
            && task.pause_reason.as_deref() == Some(super::wait::UNREACHABLE)
    }

    pub(crate) fn defers_progress(&self, task: &Task) -> bool {
        task.id == self.before.id
            && task.pending == self.before.pending
            && task.status == Status::Waiting
            && (Self::waiting(task)
                || (task.revision.checked_sub(self.before.revision) == Some(1)
                    && task.inspection_record != self.before.inspection_record))
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn unchanged<S: crate::store::Storage>(
        mut self,
        task: &Task,
        store: &crate::store::Store<S>,
    ) -> bool {
        let evidence = task
            .pending
            .as_ref()
            .and_then(|pending| store.poc_committed(pending))
            .and_then(|report| report.number);
        // Inspect and Wait advance the durable fence, but this waiting card has no
        // revision-bound controls. New evidence on this job or a report that could
        // have shown Inspect requires a fresh publication.
        if self.report_builds != report_builds()
            || evidence != self.latest_evidence
            || task.revision.checked_sub(self.before.revision) != Some(2)
            || !store
                .eligible_task(&task.id)
                .is_some_and(|current| current.revision == task.revision)
        {
            return false;
        }
        self.before.revision = task.revision;
        self.before.inspection_record = task.inspection_record;
        self.before == *task
    }
}

/// Publishes at the collection boundary, deferring only repeated transport failures
/// for the pending job on a timed unreachable reread.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) struct CollectionProgress {
    deferred: bool,
}

#[cfg(any(target_arch = "wasm32", test))]
impl CollectionProgress {
    pub(crate) fn new(reread: Option<&RereadPublication>, task: &Task) -> Self {
        Self {
            deferred: reread.is_some_and(|reread| reread.defers_progress(task)),
        }
    }

    pub(crate) async fn before_read(&self, publish: impl Future<Output = ()>) {
        if !self.deferred {
            publish.await;
        }
    }

    pub(crate) async fn reached_machine(&mut self, publish: impl Future<Output = ()>) {
        if std::mem::take(&mut self.deferred) {
            publish.await;
        }
    }
}

/// Classify durable terminal evidence before the worker publishes its protected result.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn committed_observation(report: &crate::jobs::Report) -> Option<Observation> {
    if !report.settles_call() {
        return None;
    }
    Some(
        if matches!(report.comparison, crate::jobs::Comparison::AdvisoryMatch) {
            Observation::Committed
        } else {
            Observation::Unknown(crate::poc::wait::COMMITTED_MISMATCH.into())
        },
    )
}

/// Only a fresh read of this verification's original call and job can confirm liveness.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn verification_running(task: &Task, reports: &[Value]) -> bool {
    let Some(pending) = task.verification_pending() else {
        return false;
    };
    reports
        .iter()
        .rfind(|report| report["call"] == pending.call)
        .is_some_and(|report| {
            report["job"] == pending.job
                && report.get("number") == Some(&Value::Null)
                && matches!(report["state"].as_str(), Some("running" | "background"))
                && report["agreement"] == "advisory_match"
                && [
                    "failed",
                    "not_read",
                    "not_journaled",
                    "historical",
                    "connection_lost",
                ]
                .iter()
                .all(|flag| report[*flag] != true)
                && report["actionable"] != false
        })
}

/// Implementations take the store writer only for an individual transaction. Execution uses
/// the existing command journal; inspection collects the pending identity and never launches.
#[allow(async_fn_in_trait, reason = "single worker or host fixture")]
pub trait Runtime {
    async fn progress(&mut self, _task: &Task) {}
    async fn load(&mut self, id: &str) -> Result<Task, String>;
    async fn authority(&mut self, id: &str, session: &str) -> Result<(), String>;
    async fn change(&mut self, task: &Task, change: Change) -> Result<Task, String>;
    // A runtime may rule out waiting only when preparation needs neither a writer wait
    // nor an asynchronous read or change. Otherwise publish before entering prepare.
    fn prepare_may_wait(&self, _task: &Task) -> bool {
        true
    }
    async fn prepare(&mut self, task: &Task, session: &str) -> Result<Task, String>;
    async fn propose(
        &mut self,
        task: &Task,
        session: &str,
        call_id: String,
        tool: Tool,
        origin: Option<crate::store::poc::BlockOrigin>,
    ) -> Result<Task, String>;
    async fn execute(&mut self, binding: Binding, task: &Task) -> Result<(), String>;
    async fn observe(&mut self, task: &Task, session: &str) -> Result<Observation, String>;
    /// Record the unknown outcome, running nothing; None keeps today's card.
    async fn dispose_unknown(
        &mut self,
        _task: &Task,
        _observation: u64,
    ) -> Result<Option<Task>, String> {
        Ok(None)
    }
}

async fn publish_on_pending<T>(
    work: impl Future<Output = T>,
    progress: impl Future<Output = ()>,
) -> (T, bool) {
    let mut work = std::pin::pin!(work);
    if let std::task::Poll::Ready(result) =
        std::future::poll_fn(|cx| std::task::Poll::Ready(work.as_mut().poll(cx))).await
    {
        return (result, false);
    }
    let mut progress = std::pin::pin!(progress);
    let mut published = false;
    let mut result = None;
    let result = std::future::poll_fn(|cx| {
        if !published {
            published = progress.as_mut().poll(cx).is_ready();
        }
        // Keep polling work too: it may need to release a writer queued before progress.
        if result.is_none()
            && let std::task::Poll::Ready(value) = work.as_mut().poll(cx)
        {
            result = Some(value);
        }
        if published && result.is_some() {
            std::task::Poll::Ready(result.take().expect("work completed"))
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    (result, true)
}

/// Continue only after the previous action has checkpointed. Budgets bound unavailable and
/// refused proposals too; a pending job returns control to the caller between inspections.
pub async fn drive(
    runtime: &mut impl Runtime,
    model: &mut impl Model,
    id: &str,
    session: &str,
) -> Result<Task, String> {
    drive_with_reread(runtime, model, id, session, None).await
}

pub(crate) async fn drive_with_reread(
    runtime: &mut impl Runtime,
    model: &mut impl Model,
    id: &str,
    session: &str,
    reread: Option<&RereadPublication>,
) -> Result<Task, String> {
    if !ACTIVE.with_borrow_mut(|set| set.insert(id.into())) {
        return Err("task action already active; collection may be waiting for the recorded job; let it finish or interrupt the session before Resume".into());
    }
    let _active = Active(id.into());
    let mut publish_initial = true;
    loop {
        let task = match resume_with_progress(runtime, model, id, session, publish_initial, reread)
            .await
        {
            Ok(task) => task,
            Err(why) => {
                if !publish_initial && let Ok(task) = runtime.load(id).await {
                    runtime.progress(&task).await;
                }
                return Err(why);
            }
        };
        let continues = task.pending.is_none()
            && task.proposal.is_none()
            && task.status == Status::Running
            && !task.verifying
            && !task.requesting;
        if !continues && !reread.is_some_and(|reread| reread.defers_progress(&task)) {
            runtime.progress(&task).await;
        }
        if task.pending.is_some() || !matches!(task.status, Status::Running | Status::Verifying) {
            return Ok(task);
        }
        // The next recorded request publishes this settlement together with its request
        // count. Preserve progress when returning, checking, or waiting on a proposal.
        publish_initial = !continues;
    }
}

/// Advance one action, also usable independently by fixtures and incremental callers.
pub async fn resume(
    runtime: &mut impl Runtime,
    model: &mut impl Model,
    id: &str,
    session: &str,
) -> Result<Task, String> {
    resume_with_progress(runtime, model, id, session, true, None).await
}

async fn resume_with_progress(
    runtime: &mut impl Runtime,
    model: &mut impl Model,
    id: &str,
    session: &str,
    publish_initial: bool,
    reread: Option<&RereadPublication>,
) -> Result<Task, String> {
    let mut task = runtime.load(id).await?;
    if task.ended()
        || (super::key_renewal::is_renewal(&task) && task.disposed_ai_key(super::key_renewal::KEY))
    {
        return Ok(task);
    }
    if publish_initial && !reread.is_some_and(|reread| reread.defers_progress(&task)) {
        runtime.progress(&task).await;
    }
    if let Err(why) = runtime.authority(id, session).await {
        return pause_authority(runtime, &task, why).await;
    }
    if task.pending.is_some() {
        return inspect(runtime, &task, session, reread, false).await;
    }
    if (task.template.as_deref() == Some(super::template::ID)
        || task
            .findings
            .iter()
            .any(|finding| finding.field == crate::delivery::FieldId::UnmetCommand))
        && task.status == Status::Paused
        && task.pause_reason.as_deref() == Some(super::completion::FINDINGS)
        && task.verifying
    {
        task = runtime.change(&task, Change::RepairFindings).await?;
    } else if super::standard_setup::fixed(&task)
        && task.status == Status::Paused
        && task.pause_reason.as_deref() == Some(super::completion::FINDINGS)
    {
        task = runtime.change(&task, Change::RetryChecks).await?;
    }
    if task.proposal.is_none() {
        if task.verifying {
            task = runtime.change(&task, Change::PrepareCheckJobs).await?;
        } else {
            // A request recorded by a runner that stopped before fetch was never sent:
            // send that same counted request, with no new Request record.
            let resend = task.requesting && unstarted(id, task.revision);
            let mut deferred = !publish_initial;
            if !resend {
                if deferred && runtime.prepare_may_wait(&task) {
                    runtime.progress(&task).await;
                    deferred = false;
                }
                // Prepare first: machine work needs no AI key, so none is created for it.
                task = runtime.prepare(&task, session).await?;
                if !publish_initial && task.proposal.is_some() {
                    runtime.progress(&task).await;
                }
                if super::standard_setup::fixed(&task) && task.proposal.is_none() {
                    return Ok(task);
                }
            }
            if task.proposal.is_none() {
                if deferred {
                    let (ready, _) =
                        publish_on_pending(model.ready(&task, session), runtime.progress(&task))
                            .await;
                    ready?;
                } else {
                    model.ready(&task, session).await?;
                }
                if !resend {
                    task = runtime.change(&task, Change::Request).await?;
                    if !task.requesting {
                        return Ok(task);
                    }
                }
                // Show the recorded request (running, one more reply used) while the reply is awaited; otherwise a
                // resumed task keeps showing its old pause until the reply lands.
                // The durable request count is consumed even if this future is lost.
                let next = {
                    let mut request = std::pin::pin!(model.next(&task, session));
                    let mut progress = std::pin::pin!(runtime.progress(&task));
                    let mut next = None;
                    let mut published = false;
                    std::future::poll_fn(|cx| {
                        if next.is_none()
                            && let std::task::Poll::Ready(reply) = request.as_mut().poll(cx)
                        {
                            next = Some(reply);
                        }
                        if !published {
                            published = progress.as_mut().poll(cx).is_ready();
                        }
                        if published && next.is_some() {
                            std::task::Poll::Ready(next.take().expect("request completed"))
                        } else {
                            std::task::Poll::Pending
                        }
                    })
                    .await
                };
                if let Err(why) = runtime.authority(id, session).await {
                    return pause_authority(runtime, &task, why).await;
                }
                task = match next {
                    Ok((call_id, tool, origin)) => {
                        match runtime.propose(&task, session, call_id, tool, origin).await {
                            Ok(task) => task,
                            Err(why) => {
                                return runtime
                                    .change(&task, Change::Pause(concrete_pause(why)))
                                    .await;
                            }
                        }
                    }
                    Err(super::inference::ReplyError::Malformed { reason, cut_off }) => {
                        let change = if cut_off {
                            Change::CutOffAtLimit { reason }
                        } else {
                            Change::Malformed { reason, cut_off }
                        };
                        return runtime.change(&task, change).await;
                    }
                    Err(super::inference::ReplyError::Pause(why))
                        if why == super::inference::TRANSPORT_INTERRUPTED =>
                    {
                        // One that expired before fetch was never sent: keep its counted request
                        // for the next wake. One that may have left is never sent again by itself.
                        if unstarted(id, task.revision) {
                            return Err(why);
                        }
                        let change = if NETWORK_DROP_CUTS_OFF {
                            Change::Pause(super::wait::CUT_OFF.into())
                        } else {
                            Change::RecoverRequest
                        };
                        return runtime.change(&task, change).await;
                    }
                    Err(super::inference::ReplyError::Pause(why)) => {
                        return runtime
                            .change(&task, Change::Pause(concrete_pause(why)))
                            .await;
                    }
                };
            }
        }
    }
    if task.awaiting_ai_key() || task.awaiting_operator() {
        return Ok(task);
    }
    if task.proposal.is_some() {
        if let Err(why) = runtime.authority(id, session).await {
            return pause_authority(runtime, &task, why).await;
        }
        let binding = Binding {
            task: id.into(),
            revision: task.revision,
            session: session.into(),
        };
        let result = runtime.execute(binding, &task).await;
        // A command may have committed its intent or terminal before losing its response.
        // Neither the return value nor an absent unresolved-collector entry settles it.
        let current = runtime.load(id).await?;
        if current.ended() {
            return Ok(current);
        }
        if current.pending.is_some() {
            let disk_full = result
                .as_ref()
                .is_err_and(|why| why.contains(super::wait::NO_SPACE));
            return inspect(runtime, &current, session, None, disk_full).await;
        }
        if current.revision != task.revision {
            if task.proposal.as_ref().is_some_and(|proposal| {
                matches!(proposal.tool, Tool::RequestAiKey { .. })
                    && current.proposal.is_none()
                    && current
                        .completed
                        .iter()
                        .any(|(id, _, _)| id == &proposal.call_id)
            }) {
                return Ok(current);
            }
            return Err("stale task execution".into());
        }
        return runtime
            .change(
                &current,
                if current.preparing_read() {
                    Change::SkipRead(
                        result.err().unwrap_or_else(|| {
                            "read returned without a durable task intent".into()
                        }),
                    )
                } else if current
                    .proposal
                    .as_ref()
                    .is_some_and(|p| p.report.is_some())
                {
                    Change::SkipReport(
                        result.err().unwrap_or_else(|| {
                            "command returned without a durable task intent".into()
                        }),
                    )
                } else if current.proposal.as_ref().is_some_and(|p| p.check_batch()) {
                    Change::SkipCheckBatch(
                        result.err().unwrap_or_else(|| {
                            "command returned without a durable task intent".into()
                        }),
                    )
                } else {
                    Change::Pause(match result {
                        Err(why) => why,
                        Ok(()) => "command returned without a durable task intent".into(),
                    })
                },
            )
            .await;
    }
    Ok(task)
}

async fn inspect(
    runtime: &mut impl Runtime,
    task: &Task,
    session: &str,
    timed_reread: Option<&RereadPublication>,
    // The launch just made was refused because the server's disk is full.
    disk_full: bool,
) -> Result<Task, String> {
    // Read before the inspection clears it: a later read of the same job keeps the cause.
    let known_full = disk_full
        || task
            .pause_reason
            .as_deref()
            .is_some_and(|why| why.ends_with(super::wait::DISK_FULL));
    if let Err(why) = runtime.authority(&task.id, session).await {
        return pause_authority(runtime, task, why).await;
    }
    // A live reread keeps the waiting checkpoint. If the read failed or was
    // unconfirmed, put the inspection boundary after any older observations so
    // they cannot support a disposition when the task pauses.
    let reread = if task.waiting_for_verification() {
        Some(runtime.observe(task, session).await)
    } else {
        None
    };
    let inspecting;
    let task = if matches!(&reread, None | Some(Ok(Observation::Unknown(_)) | Err(_))) {
        inspecting = runtime.change(task, Change::Inspect).await?;
        if !timed_reread.is_some_and(|reread| reread.defers_progress(&inspecting)) {
            runtime.progress(&inspecting).await;
        }
        &inspecting
    } else {
        task
    };
    let observation = match reread {
        Some(observation) => observation,
        None => runtime.observe(task, session).await,
    };
    // Rechecking the inspection revision also rejects Abandon or another Resume's outcome.
    if let Err(why) = runtime.authority(&task.id, session).await {
        return pause_authority(runtime, task, why).await;
    }
    match observation {
        Ok(Observation::Committed) => match runtime.change(task, Change::Settle).await {
            Ok(task) => Ok(task),
            Err(why) => {
                runtime
                    .change(
                        task,
                        Change::Wait {
                            why: crate::poc::wait::checkpoint(&why),
                            running: false,
                        },
                    )
                    .await
            }
        },
        Ok(Observation::Running) if task.waiting_for_verification() => Ok(task.clone()),
        Ok(Observation::Running) => {
            let why = if task.verification_pending().is_some() {
                crate::poc::wait::VERIFICATION_RUNNING
            } else {
                crate::poc::wait::RUNNING
            };
            runtime
                .change(
                    task,
                    Change::Wait {
                        why: why.into(),
                        running: true,
                    },
                )
                .await
        }
        // Waits with no press; a later wake reads again. Renewals keep their own pause.
        Ok(Observation::Unreachable) => {
            runtime
                .change(
                    task,
                    Change::Wait {
                        why: crate::poc::wait::UNREACHABLE.into(),
                        running: !super::key_renewal::is_renewal(task),
                    },
                )
                .await
        }
        // One record from the inspection: nothing lands between a pause and the outcome.
        Ok(Observation::NoResult { why, observation }) => {
            // A full disk refuses the next command too: say so before the page settles this one
            // and asks the model for another. Resume settles it as usual.
            if !disk_full && let Some(disposed) = runtime.dispose_unknown(task, observation).await?
            {
                return Ok(disposed);
            }
            runtime
                .change(
                    task,
                    Change::Wait {
                        why: with_disk_cause(why, known_full),
                        running: false,
                    },
                )
                .await
        }
        Ok(Observation::Unknown(why)) | Err(why) => {
            runtime
                .change(
                    task,
                    Change::Wait {
                        why: with_disk_cause(why, known_full),
                        running: false,
                    },
                )
                .await
        }
    }
}

/// A launch refused by a full disk leaves no record, or part of one: only then is it the cause.
fn with_disk_cause(why: String, disk_full: bool) -> String {
    use super::wait::{DISK_FULL, INCOMPLETE, MISSING};
    if disk_full
        && [MISSING, INCOMPLETE]
            .iter()
            .any(|cause| why.contains(cause))
    {
        format!("{why} {DISK_FULL}")
    } else {
        why
    }
}

async fn pause_authority(
    runtime: &mut impl Runtime,
    task: &Task,
    why: String,
) -> Result<Task, String> {
    runtime
        .change(
            task,
            Change::Pause(if why.starts_with("proposal approval pending") {
                why
            } else {
                format!(
                    "original accepted session authority for the task machine is required: {}",
                    concrete_pause(why)
                )
            }),
        )
        .await
}

fn concrete_pause(why: String) -> String {
    if why.trim().is_empty() {
        "inference returned no usable pause reason; configure inference and Resume".into()
    } else {
        why
    }
}

/// Render selected structured causes; callers protect the report before rendering diagnostics.
pub fn refusal_reason(report: &Value) -> String {
    let category = report["refused"].as_str().unwrap_or_else(|| {
        if report["held"] == true {
            "held"
        } else if report["unresolved"] == true {
            "unresolved"
        } else if report["historical"] == true {
            "historical"
        } else {
            "command"
        }
    });
    if matches!(category, "held" | "command-held")
        && let Some(failed) = report["calls"].as_array().and_then(|calls| {
            calls.iter().find(|r| {
                r["not_read"] == true || r["failed"] == true || r["not_journaled"] == true
            })
        })
    {
        let identity = format!(
            "call {}{}",
            failed["call"],
            failed["job"]
                .as_str()
                .map(|j| format!(" job {j}"))
                .unwrap_or_default()
        );
        return format!(
            "machine held by an unresolved command; {identity}: {}",
            collection_cause(failed)
        );
    }
    let action = match category {
        "host-key" => "host-key mismatch; verify the trusted host pin before Resume",
        "reset-landed" => "the server restarted into its new system; Resume to connect to it",
        "held" | "command-held" => {
            "machine held by an unresolved command; inspect its recorded job"
        }
        "unresolved" => "command outcome unresolved; inspect the original pending job",
        "barrier" => "machine barrier; inspect unresolved operations",
        "disposition" => "machine disposition prevents this command",
        "launch-too-long" => "command is too long to launch; shorten the command",
        "signature-lowering" => "signature-lowering refused",
        "journal" => "command journal or storage refused",
        "failed" => "transport or authentication failed; check connection configuration",
        "relay" => "relay refused the connection",
        "no-pin" => crate::poc::wait::PIN_REQUIRED,
        "no-credentials" => "connection credentials missing; restore session authority",
        "unbound" => "machine is unbound; bind the task machine before Resume",
        "no-entry" => "machine has no approved entry; review setup before Resume",
        "provenance" => "command provenance refused; restore the task session binding",
        _ => "tracked command refused; inspect task and connection configuration",
    };
    let detail = report.get("why").or_else(|| report.get("reason"));
    match detail {
        Some(Value::String(why)) if !why.trim().is_empty() => format!("{action}: {why}"),
        Some(why) if !why.is_null() => format!("{action}: {why}"),
        _ => action.into(),
    }
}

pub fn collection_reason(pending: &crate::store::poc::Pending, reports: &[Value]) -> String {
    let Some(report) = reports.iter().find(|r| r["call"] == pending.call) else {
        return crate::poc::wait::NO_OUTCOME.render(pending.call, &pending.job, "");
    };
    if report.get("job").is_some_and(|job| job != &pending.job) {
        return crate::poc::wait::IDENTITY_MISMATCH.render(pending.call, &pending.job, "");
    }
    let cause = collection_cause(report);
    crate::poc::wait::COLLECTION.render(pending.call, &pending.job, &cause)
}

fn collection_cause(report: &Value) -> String {
    let category = if report["not_journaled"] == true
        || (report["failed"] == true && report.get("job_record").is_some())
    {
        // The collector includes job_record (possibly null) only after a successful read.
        // An append error or stopped wait does not prove whether its commit landed.
        crate::poc::wait::CHECKPOINT_UNCERTAIN
    } else if report["not_read"] == true {
        crate::poc::wait::NOT_READ
    } else if report["failed"] == true {
        crate::poc::wait::READ_FAILED
    } else {
        // These are the production collector's flattened Report fields, not synthetic reasons.
        let Ok(observed) = serde_json::from_value::<crate::jobs::Report>(report.clone()) else {
            return crate::poc::wait::MALFORMED.into();
        };
        if observed.number.is_none() || observed.evidence.record.validate().is_err() {
            return crate::poc::wait::NO_METADATA.into();
        }
        if observed.state == crate::jobs::State::OtherMachine {
            return crate::poc::wait::FOREIGN.into();
        }
        if matches!(observed.comparison, crate::jobs::Comparison::Finding { .. }) {
            return crate::poc::wait::COMMAND_MISMATCH.into();
        }
        return match observed.state {
            crate::jobs::State::Missing => crate::poc::wait::MISSING,
            crate::jobs::State::Ended => crate::poc::wait::ENDED,
            crate::jobs::State::Incomplete => crate::poc::wait::INCOMPLETE,
            crate::jobs::State::Running => crate::poc::wait::STILL_RUNNING,
            crate::jobs::State::Finished | crate::jobs::State::Background => {
                crate::poc::wait::FINISHED
            }
            crate::jobs::State::OtherMachine => unreachable!(),
        }
        .into();
    };
    match report.get("why") {
        Some(why) => crate::poc::wait::with_detail(category, &read_detail(why)),
        None => category.into(),
    }
}

fn read_detail(why: &Value) -> String {
    if let Some(unreachable) = why.get("unreachable") {
        return format!("unreachable: {}", refusal_reason(unreachable));
    }
    why.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| why.to_string())
}
