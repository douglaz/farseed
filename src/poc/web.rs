//! Durable browser execution through configured inference and stored connection authority.
use super::run::{self, Observation, Runtime};
use crate::binding::Session;
use crate::dispatch::{Approval, Intent, Terminal};
use crate::harness::{AppendRefusal, BoundJournal, Entry, Journal, PinSource, Target};
use crate::store::poc::{Binding, Change, Status, Task};
use crate::worker::{StoreJournal, local};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use wasm_bindgen::JsCast;
pub(crate) type Response = Rc<RefCell<Option<crate::poc::inference::CommandResponse>>>;

const TRANSPORT_FAILURE_LIMIT: u8 = 5;

#[derive(PartialEq, Eq)]
struct Progress {
    generation: u64,
    session: String,
    revision: u64,
    status: Status,
    pending: bool,
    proposal: bool,
    requesting: bool,
}

thread_local! {
    static WAKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static WAKE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LAST_PROGRESS: RefCell<BTreeMap<String, Progress>> = const { RefCell::new(BTreeMap::new()) };
    static PAGE_READY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static ONLINE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PAGE_CHANGED: Rc<tokio::sync::Notify> = Rc::new(tokio::sync::Notify::new());
    // Jobs this worker will read again after a confirmed running or unreachable result.
    static REREAD_AT: RefCell<BTreeMap<String, RereadAttempt>> = const { RefCell::new(BTreeMap::new()) };
    static REREAD: RefCell<Option<Reread>> = const { RefCell::new(None) };
    static VISIBLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// An unreachable machine is read again at most once per interval, whatever wakes it, by one timer
/// while the page is visible and online: 1, 2, 4 and 8 minutes after failed attempts, then 15.
const REREAD_MS: f64 = 60_000.0;
const RUNNING_REREAD_MS: f64 = 5_000.0;
const REREAD_CAP_MS: f64 = 900_000.0;
#[derive(Clone, Copy)]
enum RereadReason {
    Running(u32),
    Unreachable(u32),
}
#[derive(Clone, Copy)]
struct RereadAttempt {
    call: u64,
    at: f64,
    reason: RereadReason,
}
impl RereadAttempt {
    fn due(self) -> f64 {
        let (base, attempts) = match self.reason {
            RereadReason::Running(attempts) => (RUNNING_REREAD_MS, attempts),
            RereadReason::Unreachable(attempts) => (REREAD_MS, attempts),
        };
        let interval = base * f64::from(1u32 << attempts.saturating_sub(1).min(8));
        self.at + interval.min(REREAD_CAP_MS)
    }
}
struct Reread {
    worker: web_sys::WorkerGlobalScope,
    timer: i32,
    _callback: wasm_bindgen::closure::Closure<dyn FnMut()>,
}
impl Drop for Reread {
    fn drop(&mut self) {
        self.worker.clear_timeout_with_handle(self.timer);
    }
}
/// Hidden, frozen and locked pages stop the timer; a visible and online page starts it again.
pub(crate) fn stop_reread() {
    REREAD.take();
}
fn arm_reread() {
    stop_reread();
    let due = REREAD_AT.with_borrow(|at| at.values().map(|read| read.due()).reduce(f64::min));
    let Some(due) = due.filter(|_| page_ready()) else {
        return;
    };
    let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    // The callback only schedules: the timer is dropped after it returns, never inside it.
    let callback = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(|| {
        wasm_bindgen_futures::spawn_local(async { reread() });
    });
    let delay = (due - js_sys::Date::now())
        .ceil()
        .clamp(1_000.0, REREAD_CAP_MS) as i32;
    if let Ok(timer) = worker.set_timeout_with_callback_and_timeout_and_arguments_0(
        callback.as_ref().unchecked_ref(),
        delay,
    ) {
        REREAD.set(Some(Reread {
            worker,
            timer,
            _callback: callback,
        }));
    }
}
fn schedule_running(task: &Task) {
    let Some(pending) = task.verification_pending() else {
        return;
    };
    REREAD_AT.with_borrow_mut(|at| {
        let attempts = match at.get(&task.id).filter(|read| read.call == pending.call) {
            Some(RereadAttempt {
                reason: RereadReason::Running(attempts),
                ..
            }) => attempts.saturating_add(1),
            _ => 1,
        };
        at.insert(
            task.id.clone(),
            RereadAttempt {
                call: pending.call,
                at: js_sys::Date::now(),
                reason: RereadReason::Running(attempts),
            },
        );
    });
    arm_reread();
}

fn reread() {
    stop_reread();
    // A locked or suspended page reads nothing and leaves the timer stopped.
    if !page_ready() || crate::lifecycle::owner().ordinary().is_err() {
        return;
    }
    let now = js_sys::Date::now();
    // Each due task's attempt starts now, so other wakes during it wait their turn.
    let due: Vec<String> = REREAD_AT.with_borrow_mut(|at| {
        at.iter_mut()
            .filter(|(_, read)| now >= read.due())
            .map(|(id, read)| {
                read.at = now;
                id.clone()
            })
            .collect()
    });
    for id in due {
        wake_with(&id, true);
    }
    arm_reread();
}
/// Whether this worker scheduled another read of the task's current pending job.
fn rereading(task: &Task) -> bool {
    let read = REREAD_AT.with_borrow(|at| at.get(&task.id).copied());
    task.pending
        .as_ref()
        .is_some_and(|pending| read.is_some_and(|read| read.call == pending.call))
}
/// One attempt per interval for a scheduled job, whatever its recorded reason (a freeze can leave
/// an Inspect without its Wait). Taking the turn marks the attempt for every other wake.
fn turn(task: &Task) -> bool {
    let now = js_sys::Date::now();
    let Some(call) = task.pending.as_ref().map(|pending| pending.call) else {
        return true;
    };
    REREAD_AT.with_borrow_mut(|at| {
        let last = at.get(&task.id).filter(|read| read.call == call);
        if last.is_some_and(|read| now < read.due()) {
            return false;
        }
        let reason = last
            .map(|read| read.reason)
            .or(match task.pause_reason.as_deref() {
                Some(crate::poc::wait::UNREACHABLE) => Some(RereadReason::Unreachable(0)),
                Some(crate::poc::wait::VERIFICATION_RUNNING) => Some(RereadReason::Running(0)),
                _ => None,
            });
        if let Some(reason) = reason {
            at.insert(
                task.id.clone(),
                RereadAttempt {
                    call,
                    at: now,
                    reason,
                },
            );
        }
        true
    })
}

#[wasm_bindgen::prelude::wasm_bindgen]
pub fn task_presence(visible: bool, online: bool) {
    crate::harness::first_contact::visibility(visible);
    // The operator returning to the page, or the network returning, reads an unreachable
    // machine again now, and restarts its spacing at one minute.
    let returned = (visible && !VISIBLE.get()) || (online && !ONLINE.get());
    if returned {
        REREAD_AT.with_borrow_mut(|at| {
            for read in at.values_mut() {
                if matches!(read.reason, RereadReason::Unreachable(_)) {
                    read.reason = RereadReason::Unreachable(0);
                    read.at = f64::NEG_INFINITY;
                }
            }
        });
    }
    VISIBLE.set(visible);
    PAGE_READY.set(visible && online);
    ONLINE.set(online);
    PAGE_CHANGED.with(|changed| changed.notify_waiters());
    if visible && online {
        wake();
    }
    arm_reread();
}

/// Back off a lost transport, then wait without polling while hidden or offline.
/// The wait holds no store writer and grants no transmission authority.
async fn wait_for_return(continuation: &crate::lifecycle::Continuation) -> Result<(), String> {
    wait_ms(continuation, 1_000.0).await?;
    wait_for_page(continuation).await
}
/// A no-result read counts only once it still shows so this long after this inspection first
/// saw it: a launcher gives up its start within 120 s (jobs/runner.sh), and a supervisor
/// still publishing an exit has finished by then.
const LAUNCH_START_MS: f64 = 150_000.0;
async fn wait_ms(continuation: &crate::lifecycle::Continuation, ms: f64) -> Result<(), String> {
    use wasm_bindgen::closure::Closure;
    struct Delay {
        worker: web_sys::WorkerGlobalScope,
        timer: i32,
        _callback: Closure<dyn FnMut()>,
    }
    impl Drop for Delay {
        fn drop(&mut self) {
            self.worker.clear_timeout_with_handle(self.timer);
        }
    }
    continuation.check()?;
    let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let (send, receive) = tokio::sync::oneshot::channel();
    let mut send = Some(send);
    let callback = Closure::<dyn FnMut()>::new(move || {
        if let Some(send) = send.take() {
            let _ = send.send(());
        }
    });
    let timer = worker
        .set_timeout_with_callback_and_timeout_and_arguments_0(
            callback.as_ref().unchecked_ref(),
            ms.ceil() as i32,
        )
        .map_err(|_| "could not wait for the connection to return")?;
    let _delay = Delay {
        worker,
        timer,
        _callback: callback,
    };
    receive.await.map_err(|_| "connection wait interrupted")?;
    continuation.check()
}

pub(crate) fn page_ready() -> bool {
    PAGE_READY.get()
}
pub(crate) fn online() -> bool {
    ONLINE.get()
}

pub(crate) async fn wait_for_page(
    continuation: &crate::lifecycle::Continuation,
) -> Result<(), String> {
    wait_until(continuation, page_ready).await
}
/// A request is never started offline; a hidden page still sends.
pub(crate) async fn wait_for_online(
    continuation: &crate::lifecycle::Continuation,
) -> Result<(), String> {
    wait_until(continuation, online).await
}
async fn wait_until(
    continuation: &crate::lifecycle::Continuation,
    ready: fn() -> bool,
) -> Result<(), String> {
    let changed = PAGE_CHANGED.with(Rc::clone);
    loop {
        let notified = changed.notified();
        continuation.check()?;
        if ready() {
            return Ok(());
        }
        notified.await;
    }
}

#[wasm_bindgen::prelude::wasm_bindgen]
pub fn wake_tasks() {
    wake();
}

/// The task by ID, looked up fresh, if this wake may read it now.
async fn fresh(id: &str, timed: bool) -> Option<Task> {
    let candidate = {
        let local = local();
        let mut writer = local.lock().await;
        // A timed wake that waited for the writer reads nothing once the page hid or went offline.
        if writer.dispatch_refusal().is_some()
            || crate::lifecycle::owner().ordinary().is_err()
            || (timed && !page_ready())
        {
            None
        } else {
            writer.store().map(|store| store.eligible_task(id).cloned())
        }
    };
    if timed
        && candidate
            .as_ref()
            .is_some_and(|task| !task.as_ref().is_some_and(rereading))
    {
        REREAD_AT.with_borrow_mut(|at| at.remove(id));
    }
    candidate
        .flatten()
        .filter(|task| if timed { rereading(task) } else { turn(task) })
}

pub(crate) fn wake_task(id: &str) {
    wake_with(id, false);
}
fn wake_with(id: &str, timed: bool) {
    let id = id.to_owned();
    wasm_bindgen_futures::spawn_local(async move {
        let candidate = fresh(&id, timed).await;
        if let Some(task) = candidate {
            if run::defer_if_active(&task.id) {
                return;
            }
            let generation = crate::harness::inference::publication_generation();
            let response = Response::default();
            let report = request_with_mode(
                serde_json::json!({"action":"resume","id":task.id,"session":task.start_session})
                    .to_string(),
                response.clone(),
                if timed {
                    RequestMode::Timed
                } else {
                    RequestMode::Automatic
                },
            )
            .await;
            let _response = response.borrow_mut().take();
            if let Some(report) = report {
                crate::harness::inference::publish_report(generation, task.start_session, report)
                    .await;
            }
        }
    });
}

pub(crate) fn wake() {
    WAKE.set(true);
    if WAKING.replace(true) {
        return;
    }
    wasm_bindgen_futures::spawn_local(async {
        while WAKE.replace(false) {
            let candidates = {
                let local = local();
                let mut writer = local.lock().await;
                if writer.dispatch_refusal().is_some()
                    || crate::lifecycle::owner().ordinary().is_err()
                {
                    Vec::new()
                } else if let Some(store) = writer.store() {
                    store.eligible_tasks()
                } else {
                    Vec::new()
                }
            };
            // A saved running check must get its own read after a worker restart,
            // even while another machine is stuck in collection.
            for task in candidates
                .iter()
                .filter(|task| task.waiting_for_verification())
            {
                wake_task(&task.id);
            }
            for task in candidates
                .into_iter()
                .filter(|task| !task.waiting_for_verification())
            {
                // Looked up again when its turn comes: an earlier task may take minutes.
                let Some(task) = fresh(&task.id, false).await else {
                    continue;
                };
                if run::defer_if_active(&task.id) {
                    continue;
                }
                let generation = crate::harness::inference::publication_generation();
                let session = task.start_session.clone();
                let response = Response::default();
                let report = request_with_mode(
                    serde_json::json!({"action":"resume","id":task.id,"session":session})
                        .to_string(),
                    response.clone(),
                    RequestMode::Automatic,
                )
                .await;
                let _response = response.borrow_mut().take();
                if let Some(report) = report {
                    crate::harness::inference::publish_report(generation, session, report).await;
                }
            }
        }
        WAKING.set(false);
    });
}

pub(crate) async fn publish_progress(session: &str) {
    publish_cycle_progress(session, None).await;
}

async fn publish_cycle_progress(session: &str, cycle: Option<u64>) {
    let _timing = super::timings::Timer::new(cycle, super::timings::Mark::Progress);
    let generation = crate::harness::inference::publication_generation();
    #[cfg(feature = "tracer")]
    crate::testonly::session_point("poc_progress_publication").await;
    crate::harness::inference::publish_report_timed(generation, session.into(), "{}".into(), cycle)
        .await;
}

struct Web<'a, P> {
    response: Response,
    target: &'a Target,
    pins: &'a P,
    session: &'a str,
    continuation: crate::lifecycle::Continuation,
    reread: Option<&'a run::RereadPublication>,
}
impl<P: PinSource> Web<'_, P> {
    async fn resume(&mut self, task: &Task, model: &mut impl run::Model) -> Result<Task, String> {
        {
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            writer
                .store()
                .ok_or(crate::poc::wait::LOCKED)?
                .check_task_session(task, self.session)?;
        }
        let session = self.session;
        let reread = self.reread;
        run::drive_with_reread(self, model, &task.id, session, reread).await
    }
}

impl<P: PinSource> Runtime for Web<'_, P> {
    async fn progress(&mut self, task: &Task) {
        if self.continuation.check().is_err() {
            return;
        }
        if task.pending.is_some() {
            self.response
                .borrow_mut()
                .get_or_insert_with(crate::poc::inference::CommandResponse::reserve);
        }
        let progress = Progress {
            generation: crate::harness::inference::publication_generation(),
            session: self.session.into(),
            revision: task.revision,
            status: task.status,
            pending: task.pending.is_some(),
            proposal: task.proposal.is_some(),
            requesting: task.requesting,
        };
        if LAST_PROGRESS.with_borrow(|last| last.get(&task.id) == Some(&progress)) {
            return;
        }
        publish_cycle_progress(self.session, super::timings::recording(&task.id)).await;
        // Worker-local only; other publication paths never populate this memory.
        if self.continuation.check().is_ok() {
            LAST_PROGRESS.with_borrow_mut(|last| last.insert(task.id.clone(), progress));
        }
    }
    async fn load(&mut self, id: &str) -> Result<Task, String> {
        local()
            .lock()
            .await
            .store()
            .ok_or(crate::poc::wait::LOCKED)?
            .poc_task(id)
    }
    async fn authority(&mut self, id: &str, session: &str) -> Result<(), String> {
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        if let Some(why) = writer.dispatch_refusal() {
            return Err(why.into());
        }
        writer
            .store()
            .ok_or(crate::poc::wait::LOCKED)?
            .poc_authority(id, session)
            .map(|_| ())
    }
    async fn change(&mut self, task: &Task, change: Change) -> Result<Task, String> {
        if task.pending.is_some() {
            super::timings::resume(task);
        }
        let local = local();
        let mut writer = local.lock().await;
        // Do not start a scheduled inspection while the page is hidden or offline.
        let gate = matches!(change, Change::Inspect) && rereading(task);
        while gate && !page_ready() {
            drop(writer);
            wait_for_page(&self.continuation).await?;
            writer = local.lock().await;
        }
        self.continuation.check()?;
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        store.check_task_session(task, self.session)?;
        let changed = store.poc_change(&task.id, task.revision, change).await?;
        self.continuation.check()?;
        drop(writer);
        if changed.waiting_for_verification() {
            schedule_running(&changed);
        }
        Ok(changed)
    }
    fn prepare_may_wait(&self, task: &Task) -> bool {
        let local = local();
        let Ok(mut writer) = local.try_lock() else {
            return true;
        };
        writer.store().is_some_and(|store| {
            store.poc_needs_declaration(&task.machine) && task.before_setup.is_none()
        })
    }
    async fn prepare(&mut self, task: &Task, session: &str) -> Result<Task, String> {
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        store.check_task_session(task, session)?;
        store.poc_prepare_next(task, session).await
    }
    async fn propose(
        &mut self,
        task: &Task,
        session: &str,
        call_id: String,
        tool: crate::goals::Tool,
        origin: Option<crate::store::poc::BlockOrigin>,
    ) -> Result<Task, String> {
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        let changed = store
            .poc_propose(task, session, call_id, tool, origin)
            .await?;
        drop(writer);
        Ok(changed)
    }

    async fn execute(&mut self, binding: Binding, task: &Task) -> Result<(), String> {
        super::timings::resume(task);
        run::reserve_execution_response(task, &mut self.response.borrow_mut());
        {
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            writer
                .store()
                .ok_or(crate::poc::wait::LOCKED)?
                .poc_prepare_execution(task, &binding.session)?;
        }
        if self.target.machine != task.machine {
            return Err(crate::poc::wait::TARGET_DIFFERS.into());
        }
        if self.target.relay.is_empty()
            || self.target.host.is_empty()
            || self.target.user.is_empty()
        {
            return Err(crate::poc::wait::TARGET_REQUIRED.into());
        }
        if self.pins.pin(&task.machine).is_none() {
            return Err(crate::poc::wait::PIN_REQUIRED.into());
        }
        let origin = local()
            .lock()
            .await
            .store()
            .ok_or(crate::poc::wait::LOCKED)?
            .poc_authority(&task.id, &binding.session)?;
        let proposal = task.proposal.as_ref().ok_or("missing command proposal")?;
        let (command, input) = match &proposal.tool {
            crate::goals::Tool::Exec { command, .. } => (command.clone(), None),
            crate::goals::Tool::RequestAiKey { .. } => {
                if !crate::poc::credit::browser::prepare_ai_key(task, &self.continuation).await? {
                    return Ok(());
                }
                self.response
                    .borrow_mut()
                    .get_or_insert_with(crate::poc::inference::CommandResponse::reserve);
                let local = local();
                let mut writer = local.lock().await;
                self.continuation.check()?;
                let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
                store.check_task_session(task, &binding.session)?;
                let entry = store
                    .ai_key(&task.id, &proposal.call_id)
                    .ok_or("AI key custody missing")?;
                let key = entry.key.as_ref().ok_or("AI key custody missing")?;
                (
                    crate::store::ai_keys::command(&entry.path, key.0.len()),
                    Some(zeroize::Zeroizing::new(key.0.as_bytes().to_vec())),
                )
            }
            _ => return Err("command required".into()),
        };
        let mut journal = ScopedJournal {
            base: StoreJournal {
                local: local(),
                unavailable: false,
            },
            binding,
            origin: origin.clone(),
            collecting: false,
            recover_missing: false,
            continuation: self.continuation.clone(),
        };
        let mut transport_failures = 0;
        loop {
            {
                let local = local();
                let mut writer = local.lock().await;
                self.continuation.check()?;
                if let Some(why) = writer.dispatch_refusal() {
                    return Err(why.into());
                }
                let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
                let current = store.poc_task(&task.id)?;
                // A committed intent changes the revision and installs pending atomically.
                // Return to the driver's collection path instead of issuing it again.
                if current.pending.is_some()
                    || current.revision != task.revision
                    || current.proposal != task.proposal
                {
                    return Err("stale task execution".into());
                }
                store.poc_prepare_execution(&current, &journal.binding.session)?;
            }
            let result = crate::harness::run_command_input(
                self.pins,
                &mut journal,
                self.target,
                command.as_bytes(),
                input.as_deref().map(Vec::as_slice),
                Some(&origin),
                #[cfg(feature = "tracer")]
                false,
            )
            .await;
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("poc_execution_return").await;
            let why = match result {
                Ok(_) => return Ok(()),
                Err(why) => why,
            };
            let reason = {
                let local = local();
                let mut writer = local.lock().await;
                self.continuation.check()?;
                let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
                let current = store.poc_task(&task.id)?;
                let reason = store.poc_refusal(&why.to_json());
                if !matches!(&why, crate::harness::Refusal::Transport(_))
                    || current.pending.is_some()
                    || current.revision != task.revision
                    || current.proposal != task.proposal
                {
                    return Err(reason);
                }
                reason
            };
            // Hidden/offline failures and the wait consume no visible attempt.
            if PAGE_READY.get() {
                transport_failures += 1;
            }
            if transport_failures >= TRANSPORT_FAILURE_LIMIT {
                // The page tells a stopped relay from a dropped machine by the saved cause.
                return Err(format!(
                    "{reason}. The command has not been sent; Resume will try connecting again."
                ));
            }
            wait_for_return(&self.continuation).await?;
        }
    }
    async fn observe(&mut self, task: &Task, session: &str) -> Result<Observation, String> {
        self.response
            .borrow_mut()
            .get_or_insert_with(crate::poc::inference::CommandResponse::reserve);
        if let Some(observation) = committed(task, &self.continuation).await? {
            return Ok(observation);
        }
        if self.target.machine != task.machine {
            return Err(crate::poc::wait::TARGET_DIFFERS.into());
        }
        if self.target.relay.is_empty()
            || self.target.host.is_empty()
            || self.target.user.is_empty()
        {
            return Err(crate::poc::wait::TARGET_REQUIRED.into());
        }
        if self.pins.pin(&task.machine).is_none() {
            return Err(crate::poc::wait::PIN_REQUIRED.into());
        }
        let origin = local()
            .lock()
            .await
            .store()
            .ok_or(crate::poc::wait::LOCKED)?
            .poc_authority(&task.id, session)?;
        let mut journal = ScopedJournal {
            base: StoreJournal {
                local: local(),
                unavailable: false,
            },
            binding: Binding {
                task: task.id.clone(),
                revision: task.revision,
                session: session.into(),
            },
            origin,
            collecting: true,
            recover_missing: false,
            continuation: self.continuation.clone(),
        };
        let pending = task
            .pending
            .as_ref()
            .ok_or(crate::poc::wait::MISSING_PENDING_JOB)?;
        let mut transport_failures = 0;
        let mut no_result_since = None;
        let mut progress = run::CollectionProgress::new(self.reread, task);
        loop {
            if !PAGE_READY.get() {
                wait_for_return(&self.continuation).await?;
            }
            self.authority(&task.id, session).await?;
            // A completed append stands even when its network response was lost.
            if let Some(observation) = committed(task, &self.continuation).await? {
                return Ok(observation);
            }
            progress
                .before_read(publish_cycle_progress(
                    session,
                    super::timings::active(&task.id),
                ))
                .await;
            // A transport failure can follow a recovery launch that consumed
            // the reservation. Check it again before every collection attempt.
            journal.recover_missing = local()
                .lock()
                .await
                .store()
                .ok_or(crate::poc::wait::LOCKED)?
                .poc_may_recover_missing_launch(task);
            // Hidden or offline during the awaits above: start no read until the page returns.
            if !PAGE_READY.get() {
                continue;
            }
            let collect_timing = super::timings::Timer::new(
                super::timings::active(&task.id),
                super::timings::Mark::Collect,
            );
            let result = crate::harness::collect_jobs(
                self.pins,
                &mut journal,
                self.target,
                #[cfg(feature = "tracer")]
                false,
            )
            .await;
            drop(collect_timing);
            if let Some(observation) = committed(task, &self.continuation).await? {
                return Ok(observation);
            }
            let interrupted = match &result {
                Ok(reports) => reports.iter().any(|report| {
                    report["call"].as_u64() == Some(pending.call)
                        && report["job"].as_str() == Some(pending.job.as_str())
                        && report["connection_lost"] == true
                }),
                Err(crate::harness::Refusal::Transport(_)) => true,
                _ => false,
            };
            if interrupted {
                if PAGE_READY.get() {
                    transport_failures += 1;
                }
                if transport_failures >= TRANSPORT_FAILURE_LIMIT {
                    REREAD_AT.with_borrow_mut(|at| {
                        let failures =
                            match at.get(&task.id).filter(|read| read.call == pending.call) {
                                Some(RereadAttempt {
                                    reason: RereadReason::Unreachable(failures),
                                    ..
                                }) => failures.saturating_add(1),
                                _ => 1,
                            };
                        at.insert(
                            task.id.clone(),
                            RereadAttempt {
                                call: pending.call,
                                at: js_sys::Date::now(),
                                reason: RereadReason::Unreachable(failures),
                            },
                        )
                    });
                    arm_reread();
                    return Ok(Observation::Unreachable);
                }
                // Inspect is already durable and retains this exact call/job.
                // A consumed transmission reservation forbids any later resend.
                wait_for_return(&self.continuation).await?;
                continue;
            }
            // Resume progress publication during the wait for a possible launch record.
            progress
                .reached_machine(publish_cycle_progress(
                    session,
                    super::timings::active(&task.id),
                ))
                .await;
            let running = result
                .as_ref()
                .is_ok_and(|reports| run::verification_running(task, reports));
            if !running {
                REREAD_AT.with_borrow_mut(|at| at.remove(&task.id));
            }
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
            if running {
                if store.poc_task(&task.id)?.revision != task.revision {
                    return Err("stale task collection".into());
                }
                if task.waiting_for_verification() {
                    schedule_running(task);
                }
                return Ok(Observation::Running);
            }
            return match result {
                Ok(reports) => {
                    let mut why = store.poc_collection_reason(pending, &reports);
                    let waiting_verification = task.waiting_for_verification();
                    let no_result = store.poc_no_result(task, &reports);
                    // Only a fresh committed read may claim that we checked the machine.
                    // Keep the collection diagnostic and identity in the durable pause.
                    if store.poc_committed(pending).is_some_and(|report| {
                        report.state == crate::jobs::State::Missing
                            && report.number > task.inspection_record
                            && (!waiting_verification
                                || no_result
                                    .as_ref()
                                    .is_some_and(|(number, _)| report.number == Some(*number)))
                    }) {
                        let checked_at = js_sys::Date::new_0()
                            .to_iso_string()
                            .as_string()
                            .ok_or("machine check time unavailable")?;
                        why = format!(
                            "Checked the machine at {checked_at}: it has no record of this command. {why}"
                        );
                    }
                    if let Some((observation, record)) = no_result {
                        if waiting_verification {
                            return Ok(Observation::NoResult { why, observation });
                        }
                        // A launch still starting, or an exit still being written: read again after.
                        // A record that changes at all (Missing, then a directory, then its files)
                        // starts the window again.
                        let now = js_sys::Date::now();
                        let since = match &no_result_since {
                            Some((since, seen)) if *seen == record => *since,
                            _ => no_result_since.insert((now, record)).0,
                        };
                        let left = since + LAUNCH_START_MS - now;
                        if left > 0.0 {
                            drop(writer);
                            wait_ms(&self.continuation, left).await?;
                            continue;
                        }
                        return Ok(Observation::NoResult { why, observation });
                    }
                    Ok(Observation::Unknown(why))
                }
                Err(why) => Err(crate::poc::wait::COLLECTION_FAILED.render(
                    pending.call,
                    "",
                    &store.poc_refusal(&why.to_json()),
                )),
            };
        }
    }
    async fn dispose_unknown(
        &mut self,
        task: &Task,
        observation: u64,
    ) -> Result<Option<Task>, String> {
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        if writer.dispatch_refusal().is_some() {
            return Ok(None);
        }
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        store.check_task_session(task, self.session)?;
        store.poc_dispose_unknown(task, observation).await
    }
}
async fn committed(
    task: &Task,
    continuation: &crate::lifecycle::Continuation,
) -> Result<Option<Observation>, String> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
    let pending = task
        .pending
        .as_ref()
        .ok_or(crate::poc::wait::MISSING_PENDING_IDENTITY)?;
    let Some(report) = store.poc_committed(pending).cloned() else {
        return Ok(None);
    };
    let Some(observation) = run::committed_observation(&report) else {
        return Ok(None);
    };
    REREAD_AT.with_borrow_mut(|at| at.remove(&task.id));

    let mut value = if super::key_renewal::is_renewal(task) {
        let call = task
            .proposal
            .as_ref()
            .ok_or(crate::poc::wait::NO_PROPOSAL)?;
        let status = match &observation {
            Observation::Committed => {
                if report.exit_status == Some(0) {
                    "finished"
                } else {
                    "failed"
                }
            }
            Observation::Running => "still running",
            _ => "result unknown",
        };
        serde_json::json!({"command_result":{
            "call":pending.call,"ai_key_renewal":true,
            "step":super::key_renewal::step_name(&call.call_id),"status":status
        }})
    } else {
        serde_json::json!({"command_result":report})
    };
    if task
        .proposal
        .as_ref()
        .is_some_and(|proposal| proposal.report.is_some())
    {
        value["command_result"]["optional_report"] = true.into();
    }
    let mut safe = store.protect_publication(&value, &[])?;
    if store.current_command_results(&mut safe) {
        safe = store.protect_publication(&safe, &[])?;
    }
    let worker: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    loop {
        if continuation.check().is_err() && safe["historical"] != true {
            crate::jobs::historical(&mut safe, "stale result after suspension");
            safe = store.protect_publication(&safe, &[])?;
        }
        let encoded = safe.to_string();
        store.check_output_bytes(encoded.as_bytes())?;
        let message =
            js_sys::JSON::parse(&encoded).map_err(|_| crate::poc::wait::RESULT_ENCODING)?;
        if store.current_command_results(&mut safe) {
            safe = store.protect_publication(&safe, &[])?;
            continue;
        }
        // The same writer and response reservation cover scanning, encoding and post.
        worker
            .post_message(&message)
            .map_err(|_| crate::poc::wait::RESULT_PUBLICATION)?;
        break;
    }
    Ok(Some(observation))
}

/// This isolated adapter owns one task/step binding; no ambient tag can leak across awaits.
struct ScopedJournal {
    base: StoreJournal,
    binding: Binding,
    origin: Rc<Session>,
    collecting: bool,
    recover_missing: bool,
    continuation: crate::lifecycle::Continuation,
}
impl Journal for ScopedJournal {
    async fn check_signature(
        &mut self,
        machine: &str,
        command: &[u8],
    ) -> Result<(), AppendRefusal> {
        self.base.check_signature(machine, command).await
    }
    async fn check(&self, machine: &str) -> Result<(), AppendRefusal> {
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check().map_err(AppendRefusal::Storage)?;
        if let Some(why) = writer.dispatch_refusal() {
            return Err(AppendRefusal::Storage(why.into()));
        }
        writer
            .store()
            .ok_or_else(|| AppendRefusal::Storage(crate::poc::wait::LOCKED.into()))?
            .poc_check_command(&self.binding, machine)
            .await
    }
    async fn append(&mut self, _: &Entry, _: &Approval) -> Result<u64, AppendRefusal> {
        Err(AppendRefusal::Storage(
            "task commands require bound append".into(),
        ))
    }
    async fn terminal(&mut self, terminal: &Terminal) -> Result<u64, String> {
        self.base.terminal(terminal).await
    }
    async fn read(&self, seq: u64) -> Option<Entry> {
        self.base.read(seq).await
    }
    async fn intent(&self, call: u64) -> Option<Intent> {
        self.base.intent(call).await
    }
    async fn collectable(&self, machine: &str) -> Result<Vec<Intent>, String> {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        let pending = store
            .poc_task(&self.binding.task)?
            .pending
            .ok_or("no pending task job")?;
        // The pending call by number: no walk over the machine's calls or job history.
        Ok(store
            .dispatch()
            .collectable_call(pending.call, machine)
            .filter(|i| i.job.as_ref() == Some(&pending.job))
            .into_iter()
            .collect())
    }
    async fn job_evidence(
        &mut self,
        evidence: &crate::jobs::Evidence,
    ) -> Result<crate::jobs::Report, String> {
        self.base.job_evidence(evidence).await
    }
    async fn job_evidence_unless_stopped(
        &mut self,
        evidence: &crate::jobs::Evidence,
        stop: &crate::harness::Stop,
    ) -> Option<Result<crate::jobs::Report, String>> {
        self.base.job_evidence_unless_stopped(evidence, stop).await
    }
}
impl BoundJournal for ScopedJournal {
    fn recovers_missing(&self) -> bool {
        self.recover_missing
    }
    fn placement_task(&self) -> Option<&str> {
        Some(&self.binding.task)
    }
    async fn launch_transmission(&mut self, call: u64, sent: &[u8]) -> Result<(), String> {
        self.current(&self.origin).await?;
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        if let Some(why) = writer.dispatch_refusal() {
            return Err(why.into());
        }
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        store.check_current_session(&self.origin)?;
        store.poc_binding_current(&self.binding)?;
        store.poc_launch_transmission(call, sent).await
    }
    async fn prepare_recovery_launch(
        &mut self,
        session: &Session,
        call: u64,
        job: &str,
        elevation: crate::jobs::Elevation,
        pinned: &str,
    ) -> Result<Option<crate::harness::RecoveryLaunch>, AppendRefusal> {
        self.current(session)
            .await
            .map_err(AppendRefusal::Storage)?;
        if !self.recovers_missing() {
            return Ok(None);
        }
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check().map_err(AppendRefusal::Storage)?;
        if let Some(why) = writer.dispatch_refusal() {
            return Err(AppendRefusal::Storage(why.into()));
        }
        writer
            .store()
            .ok_or_else(|| AppendRefusal::Storage(crate::poc::wait::LOCKED.into()))?
            .poc_resend(&self.binding, session, call, job, elevation, pinned)
            .await
    }
    fn command_cycle(&self) -> Option<u64> {
        super::timings::active(&self.binding.task)
    }
    async fn append_bound(
        &mut self,
        session: &Session,
        entry: &Entry,
        approval: &Approval,
    ) -> Result<u64, AppendRefusal> {
        run::commit_command(
            async {
                let local = local();
                let mut writer = local.lock().await;
                self.continuation.check().map_err(AppendRefusal::Storage)?;
                if let Some(why) = writer.dispatch_refusal() {
                    return Err(AppendRefusal::Storage(why.into()));
                }
                let store = writer
                    .store()
                    .ok_or_else(|| AppendRefusal::Storage(crate::poc::wait::LOCKED.into()))?;
                store
                    .check_current_session(session)
                    .map_err(AppendRefusal::Storage)?;
                if self.collecting
                    || !std::ptr::eq(session, self.origin.as_ref())
                    || session.identity != self.binding.session
                {
                    return Err(AppendRefusal::Storage("stale task session".into()));
                }
                store.poc_append(&self.binding, entry, approval).await
            },
            publish_cycle_progress(&self.binding.session, self.command_cycle()),
        )
        .await
    }
    async fn machine_contact(&self, session: &Session, machine: &str) -> Result<(), String> {
        self.base.machine_contact(session, machine).await
    }
    async fn current(&self, session: &Session) -> Result<(), String> {
        self.base.current(session).await?;
        if !std::ptr::eq(session, self.origin.as_ref()) {
            return Err("stale task session".into());
        }
        let local = local();
        let mut writer = local.lock().await;
        self.continuation.check()?;
        if let Some(why) = writer.dispatch_refusal() {
            return Err(why.into());
        }
        let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
        if self.collecting {
            store.poc_authority(&self.binding.task, &self.binding.session)?;
            if store.poc_task(&self.binding.task)?.revision != self.binding.revision {
                return Err("stale task collection".into());
            }
            Ok(())
        } else {
            store.poc_binding_current(&self.binding)
        }
    }
    async fn release(&self, value: Value) -> Result<Value, String> {
        self.base.release(value).await
    }
    async fn uncommitted(
        &self,
        evidence: &crate::jobs::Evidence,
        machine: &str,
        command: &str,
    ) -> Result<crate::jobs::Report, String> {
        self.base.uncommitted(evidence, machine, command).await
    }
    async fn connection_session(
        &mut self,
        machine: &str,
        _: Option<&Rc<Session>>,
    ) -> Result<Rc<Session>, crate::binding::AdmissionRefusal> {
        self.current(&self.origin)
            .await
            .map_err(crate::binding::AdmissionRefusal::Journal)?;
        self.base
            .connection_session(machine, Some(&self.origin))
            .await
    }
    async fn relay_key(&self) -> Option<crate::credential::RelayKey> {
        self.base.relay_key().await
    }
}

pub(crate) async fn request(request: String) -> String {
    request_with(request, Response::default()).await
}
pub(crate) async fn request_with(request: String, response: Response) -> String {
    request_with_mode(request, response, RequestMode::Manual)
        .await
        .expect("manual request builds a report")
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestMode {
    Manual,
    Automatic,
    Timed,
}

// Only a timed wake can omit the report.
async fn request_with_mode(
    request: String,
    response: Response,
    mode: RequestMode,
) -> Option<String> {
    let automatic = mode != RequestMode::Manual;
    let owner = crate::lifecycle::owner();
    let continuation = owner.continuation();
    // End shares the suspension-capable lifecycle fence; no issuer readiness is needed.
    let ending = owner.clock_continuation();
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        action: String,
        machine: Option<String>,
        id: Option<String>,
        session: Option<String>,
        limits: Option<crate::store::poc::Limits>,
        confirmation: Option<crate::store::poc::disposition::Confirmation>,
        continuation: Option<crate::dispatch::Continuation>,
        call_id: Option<String>,
        revision: Option<u64>,
        obligation: Option<u64>,
        machine_class_answer: Option<crate::store::poc_targets::KeyCardAnswer>,
        answer: Option<String>,
    }
    let mut woken: Option<String> = None;
    let mut completed_reread = None;
    let result = async {
        let value: Value = serde_json::from_str(&request).map_err(|_| "task request")?;
        if !value.is_object() {
            return Err("task request".into());
        }
        let request: Request = serde_json::from_value(value).map_err(|_| "task request")?;
        if request.action == "end-session" {
            ending.as_ref().map_err(Clone::clone)?.check()?;
        } else {
            continuation.as_ref().map_err(Clone::clone)?.check()?;
        }
        if matches!(
            request.action.as_str(),
            "resume"
                | "dispose-pending"
                | "ai-key-create"
                | "renew-ai-key"
                | "ai-key-decline"
                | "ai-key-class"
                | "operator-answer"
                | "fixed-help"
                | "fixed-steps"
        ) {
            let continuation = continuation.as_ref().map_err(Clone::clone)?;
            let id = request.id.as_deref().ok_or("task ID required")?;
            woken = automatic.then(|| id.to_owned());
            #[cfg(feature = "tracer")]
            if automatic {
                crate::testonly::session_point(&format!("poc_automatic_resume_{id}")).await;
            }
            let session = request
                .session
                .as_deref()
                .ok_or("original session required")?;
            #[cfg(feature = "tracer")]
            if request.action == "dispose-pending" {
                crate::testonly::session_point("pending_disposition_writer").await;
            }
            let task = {
                let local = local();
                let mut writer = local.lock().await;
                continuation.check()?;
                if request.action == "dispose-pending"
                    && let Some(why) = writer.dispatch_refusal()
                {
                    return Err(why.into());
                }
                let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
                let task = if request.action == "renew-ai-key" {
                    use crate::store::poc_targets::{KeyCardAnswer, KeyClass};
                    let machine = request.machine.as_deref().ok_or("machine required")?;
                    let class = store.ai_key_class(machine);
                    if class == KeyClass::Refused {
                        return Err(crate::store::KEY_CLASS_REFUSED.into());
                    }
                    if automatic
                        || match request.machine_class_answer {
                            Some(KeyCardAnswer::OnlyMe) => false,
                            None => class == KeyClass::Ask,
                            _ => true,
                        }
                    {
                        return Err("AI key decision is no longer available".into());
                    }
                    store.poc_renew_ai_key(machine, session, id).await?
                } else {
                    store.poc_task(id)?
                };
                let id = task.id.as_str();
                // A queued wake may have selected this task before recovery paused or Stop ended it.
                if automatic && store.eligible_task(id).is_none() {
                    return Ok(());
                }
                store.check_task_session(&task, session)?;
                if request.action == "dispose-pending"
                    && super::key_renewal::is_renewal(&task)
                    && !task.pending_ai_key_placement()
                {
                    return Err(
                        "AI key renewal only collects the recorded job; it cannot run it twice."
                            .into(),
                    );
                }
                if request.action == "dispose-pending" {
                    let confirmation = request
                        .confirmation
                        .as_ref()
                        .ok_or("confirmation required")?;
                    if confirmation.task != id || confirmation.session != session {
                        return Err("confirmation task or session differs".into());
                    }

                    continuation.check()?;
                    response
                        .borrow_mut()
                        .get_or_insert_with(crate::poc::inference::CommandResponse::reserve);
                    store
                        .poc_dispose(
                            confirmation,
                            request
                                .continuation
                                .ok_or("continuing assumption required")?,
                        )
                        .await?
                } else if request.action == "operator-answer" {
                    crate::poc::run::check_raise(id)?;
                    store.poc_authority(id, session)?;
                    if automatic || request.revision != Some(task.revision) {
                        return Err("The question is no longer available.".into());
                    }
                    store
                        .poc_change(
                            id,
                            task.revision,
                            Change::OperatorAnswer {
                                call_id: request
                                    .call_id
                                    .ok_or("The question is no longer available.")?,
                                answer: request
                                    .answer
                                    .ok_or("Choose an answer on the question card.")?,
                            },
                        )
                        .await?
                } else if matches!(request.action.as_str(), "fixed-help" | "fixed-steps") {
                    crate::poc::run::check_raise(id)?;
                    store.poc_authority(id, session)?;
                    if automatic || request.revision != Some(task.revision) {
                        return Err("The failed step changed; look at it again.".into());
                    }
                    let help = request.action == "fixed-help";
                    if help {
                        store.check_ai_connection(session)?;
                    }
                    if help
                        && crate::poc::inference::uses_credit(store.credit_session(session))
                        && !crate::poc::credit::browser::has_key(session)
                        && !store.credit_can_start()
                    {
                        return Err("Add AI credit before the AI looks at this step.".into());
                    }
                    store
                        .poc_change(id, task.revision, Change::FixedHelp(help))
                        .await?
                } else if matches!(
                    request.action.as_str(),
                    "ai-key-create" | "ai-key-decline" | "ai-key-class" | "renew-ai-key"
                ) {
                    crate::poc::run::check_raise(id)?;
                    store.poc_key_decision_authority(&task, session)?;
                    if automatic
                        || (request.action != "renew-ai-key"
                            && (request.revision != Some(task.revision)
                                || request.call_id.as_deref()
                                    != task
                                        .proposal
                                        .as_ref()
                                        .map(|proposal| proposal.call_id.as_str())))
                    {
                        return Err("AI key decision is no longer available".into());
                    }
                    let decision = match (request.action.as_str(), request.machine_class_answer) {
                        (
                            "ai-key-create" | "renew-ai-key",
                            Some(crate::store::poc_targets::KeyCardAnswer::OnlyMe),
                        )
                        | (
                            "ai-key-class",
                            Some(
                                crate::store::poc_targets::KeyCardAnswer::OthersToo
                                | crate::store::poc_targets::KeyCardAnswer::NotSure,
                            ),
                        ) => Change::AiKeyClassDecision {
                            answer: request.machine_class_answer.expect("matched answer"),
                            at: (js_sys::Date::now() / 1000.0) as u64,
                            approved_cap: None,
                            approved_policy: None,
                        },
                        ("ai-key-create" | "ai-key-decline" | "renew-ai-key", None) => {
                            Change::AiKeyDecision {
                                create: request.action != "ai-key-decline",
                                approved_cap: None,
                                approved_policy: None,
                            }
                        }
                        _ => return Err("AI key decision is no longer available".into()),
                    };
                    if request.action == "renew-ai-key" {
                        store.poc_renew_ai_key_decision(task, decision).await?
                    } else {
                        store.poc_change(id, task.revision, decision).await?
                    }
                } else {
                    task
                }
            };
            let task = if task.template.as_deref() == Some(super::key_renewal::LEGACY_ID)
                && !task.ended()
            {
                crate::poc::run::check_raise(&task.id)?;
                let local = local();
                let mut writer = local.lock().await;
                continuation.check()?;
                writer
                    .store()
                    .ok_or(crate::poc::wait::LOCKED)?
                    .prepare_key_retirement(&task)
                    .await?
            } else {
                task
            };
            if !automatic && !super::key_renewal::is_renewal(&task) {
                crate::poc::credit::browser::retry_mint(session);
            }
            let mut reread = None;
            let resolved = {
                let local = local();
                let mut writer = local.lock().await;
                continuation.check()?;
                let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
                store.check_task_session(&task, session)?;
                if mode == RequestMode::Timed {
                    reread = run::RereadPublication::start(&task, store);
                }
                match crate::poc::targets::resolve(store, &task.machine) {
                    Ok(resolved) => Ok(resolved),
                    Err(reason) => {
                        let reason = if let Some(profile) =
                            reason.strip_prefix("unsupported relay profile: ")
                        {
                            let safe = store.protect_output(&serde_json::json!(profile))?;
                            format!(
                                "unsupported relay profile: {}",
                                safe.as_str().ok_or("profile protection")?
                            )
                        } else {
                            reason
                        };
                        let safe = store.protect_output(&serde_json::json!(reason))?;
                        Err(safe.as_str().ok_or("resolver protection")?.to_string())
                    }
                }
            };
            match resolved {
                Ok((target, pins)) => {
                    let mut runtime = Web {
                        target: &target,
                        pins: &pins,
                        response: response.clone(),
                        session,
                        continuation: continuation.clone(),
                        reread: reread.as_ref(),
                    };
                    let mut model = Configured {
                        response: response.clone(),
                        automatic,
                        continuation: continuation.clone(),
                    };
                    let resumed = runtime.resume(&task, &mut model).await;
                    // An automatic wake beaten to the task by another action waits for it.
                    if automatic && resumed.is_err() && run::defer_if_active(&task.id) {
                        return Ok(());
                    }
                    let task = resumed?;
                    completed_reread = reread.map(|reread| (reread, task));
                }
                Err(reason) => return Err(reason),
            }
        } else {
            let local = local();
            #[cfg(feature = "tracer")]
            if request.action == "end-session" {
                crate::testonly::session_point("poc_end_writer").await;
            }
            let mut writer = local.lock().await;
            if request.action == "end-session" {
                ending.as_ref().map_err(Clone::clone)?.check()?;
            } else {
                continuation.as_ref().map_err(Clone::clone)?.check()?;
            }
            let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
            match request.action.as_str() {
                "start" => {
                    store
                        .poc_start(request.session.as_deref().ok_or("session required")?)
                        .await?;
                }
                "end-session" => {
                    store
                        .end_session(request.session.as_deref().ok_or("session required")?)
                        .await?;
                }
                "command-already-ran" => {
                    let id = request.id.as_deref().ok_or("task ID required")?;
                    crate::poc::run::check_raise(id)?;
                    let task = store.poc_task(id)?;
                    store.check_task_session(
                        &task,
                        request.session.as_deref().ok_or("session required")?,
                    )?;
                    store.poc_authority(id, &task.start_session)?;
                    if automatic || request.revision != Some(task.revision) {
                        return Err(
                            "The command choice changed; review it again. Nothing was sent.".into(),
                        );
                    }
                    store
                        .poc_change(
                            id,
                            task.revision,
                            Change::CommandAlreadyRan {
                                obligation: request
                                    .obligation
                                    .ok_or("command obligation required")?,
                            },
                        )
                        .await?;
                }
                "retry-checks" => {
                    let id = request.id.as_deref().ok_or("task ID required")?;
                    crate::poc::run::check_raise(id)?;
                    store
                        .poc_authority(id, request.session.as_deref().ok_or("session required")?)?;
                    let task = store.poc_task(id)?;
                    store
                        .poc_change(id, task.revision, Change::RetryChecks)
                        .await?;
                }
                "abandon" => {
                    let id = request.id.as_deref().ok_or("task ID required")?;
                    let task = store.poc_task(id)?;
                    store.poc_change(id, task.revision, Change::Abandon).await?;
                    crate::poc::inference::stop_task(id);
                }
                "raise" => {
                    let id = request.id.as_deref().ok_or("task ID required")?;
                    store
                        .poc_raise(id, request.limits.ok_or("limits required")?)
                        .await?;
                }
                _ => return Err("unknown task action".into()),
            }
        }
        Ok::<(), String>(())
    }
    .await;
    let local = local();
    let mut writer = local.lock().await;
    let gone = woken.is_some_and(|id| {
        writer
            .store()
            .is_some_and(|s| s.eligible_task(&id).is_none())
    });
    let shown = result
        .as_ref()
        .err()
        .filter(|w| !gone || *w != "stale task session or revision");
    let completed_reread = completed_reread.filter(|_| {
        continuation
            .as_ref()
            .is_ok_and(|continuation| continuation.check().is_ok())
    });
    writer
        .report_after_reread(completed_reread, shown.map(String::as_str))
        .map(|report| report.to_string())
}

struct Configured {
    continuation: crate::lifecycle::Continuation,
    response: Response,
    automatic: bool,
}
impl run::Model for Configured {
    async fn ready(&mut self, task: &Task, session: &str) -> Result<(), String> {
        self.continuation.check()?;
        if super::key_renewal::is_renewal(task) {
            return Ok(());
        }
        #[cfg(feature = "tracer")]
        if crate::testonly::poc_model_configured() {
            return Ok(());
        }
        self.continuation.check()?;
        if task.request_recoveries > 0 {
            wait_for_return(&self.continuation).await?;
        } else {
            wait_for_online(&self.continuation).await?;
        }
        let credit = {
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            let store = writer.store().ok_or("locked")?;
            store.check_task_session(task, session)?;
            store.poc_authority(&task.id, session)?;
            // Fetch admission would refuse this request: pause before any key is minted for it.
            if let Err(why) = store.check_request_hold(task) {
                store
                    .poc_change(&task.id, task.revision, Change::Pause(why.clone()))
                    .await?;
                return Err(why);
            }
            crate::poc::inference::uses_credit(store.credit_session(session))
        };
        if credit && (task.steps >= task.limits.steps || task.requests >= task.limits.requests) {
            // Let the runner record its budget pause without requesting another allowance.
            return Ok(());
        }
        if credit && !crate::poc::credit::browser::has_key(session) {
            self.response.borrow_mut().take();
        }
        // RecoverRequest's durable counter survives Pause and replay. An explicit
        // Resume enters with automatic=false; a later live transport loss sets it
        // true again, so that new recovery cannot mint on its own either.
        let allow_mint = !self.automatic || task.request_recoveries == 0;
        let ready =
            crate::poc::credit::browser::ensure(task, session, &self.continuation, allow_mint)
                .await;
        if matches!(&ready, Err(why) if why == crate::poc::credit::RECOVERY_KEY_PRESS) {
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            let store = writer.store().ok_or("locked")?;
            store.check_task_session(task, session)?;
            store
                .poc_change(
                    &task.id,
                    task.revision,
                    Change::Pause(crate::poc::credit::RECOVERY_KEY_PRESS.into()),
                )
                .await?;
        }
        ready?;
        if !crate::poc::inference::key_is_set() {
            return Err("waiting for the admitted inference key; no request consumed".into());
        }
        if self.automatic {
            let local = local();
            let mut writer = local.lock().await;
            let admitted = writer
                .store()
                .ok_or("locked")?
                .session_configuration(session)?;
            if crate::poc::inference::configuration().as_ref() != Some(&admitted) {
                return Err("automatic continuation waits for the admitted endpoint and model; restore them or explicitly Resume with the displayed configuration; no request consumed".into());
            }
        }
        Ok(())
    }
    async fn next(
        &mut self,
        task: &Task,
        session: &str,
    ) -> Result<crate::poc::inference::ModelReply, crate::poc::inference::ReplyError> {
        // Progress has released the preceding result. Configuration may change during
        // the next request, whose adapter detects changes and aborts honestly.
        self.response.borrow_mut().take();
        if super::key_renewal::is_renewal(task) {
            if task.template.as_deref() == Some(super::key_renewal::ID)
                && super::key_renewal::checked(task)
            {
                crate::poc::credit::browser::retire_ai_key(task, &self.continuation).await?;
            }
            let local = local();
            let mut writer = local.lock().await;
            self.continuation.check()?;
            let store = writer.store().ok_or("locked")?;
            store.check_task_session(task, session)?;
            return super::key_renewal::next(store, task).map_err(Into::into);
        }
        #[cfg(feature = "tracer")]
        if let Some(next) = crate::testonly::poc_model_next(
            &task.machine,
            local()
                .lock()
                .await
                .store()
                .ok_or("locked")?
                .poc_needs_declaration(&task.machine),
        ) {
            *self.response.borrow_mut() = Some(crate::poc::inference::CommandResponse::reserve());
            super::timings::reply(&task.id, Some(&next));
            return Ok(next);
        }
        let next = crate::poc::inference::next(task, session).await;
        if matches!(&next, Err(crate::poc::inference::ReplyError::Pause(why)) if why == crate::poc::inference::TRANSPORT_INTERRUPTED)
        {
            self.automatic = true;
        }
        // Malformed JSON is rejected by the browser before the shared completion path.
        if matches!(&next, Err(why) if &**why == "inference response malformed JSON") {
            super::timings::reply(&task.id, None);
        }
        // A failed request has no new command result to release. In particular, let
        // the operator configure an endpoint/key while its pause is being recorded.
        if next.is_ok() {
            *self.response.borrow_mut() = Some(crate::poc::inference::CommandResponse::reserve());
        }
        #[cfg(feature = "tracer")]
        crate::testonly::session_point("poc_model_return").await;
        next
    }
}

/// Stored targets select the durable page route in fixture builds as well.
/// The legacy exercises have no enrolled target and keep their original route.
#[cfg(feature = "tracer")]
pub(crate) async fn page_uses_runner(session: &str) -> bool {
    #[cfg(not(feature = "tracer"))]
    {
        let _ = session;
        true
    }
    #[cfg(feature = "tracer")]
    {
        local()
            .lock()
            .await
            .store()
            .and_then(|store| {
                let live = store.live_goal_session(session).ok()?;
                live.bound_set
                    .first()
                    .and_then(|machine| store.poc_target(machine))
                    .map(|_| ())
            })
            .is_some()
    }
}

/// The page owns this scope through its actual final post. Each execution acquires a
/// reservation; requests release it while awaiting inference and reacquire on return.
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct TaskPublication {
    response: Response,
}
#[wasm_bindgen::prelude::wasm_bindgen]
impl TaskPublication {
    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            response: Response::default(),
        }
    }
    pub async fn request(&self, request: String) -> String {
        request_with(request, self.response.clone()).await
    }
    pub async fn continue_task(&self, id: String, session: String) -> String {
        {
            let local = local();
            let mut writer = local.lock().await;
            if !writer.store().is_some_and(|store| {
                store
                    .eligible_tasks()
                    .iter()
                    .any(|task| task.id == id && task.start_session == session)
            }) {
                return writer.report(None).to_string();
            }
        }
        request_with_mode(
            serde_json::json!({"action":"resume","id":id,"session":session}).to_string(),
            self.response.clone(),
            RequestMode::Automatic,
        )
        .await
        .expect("automatic continuation builds a report")
    }
    pub async fn run_goal(&self, session: String) -> String {
        crate::worker::run_page_goal_with(session, self.response.clone()).await
    }
    pub async fn publish(&self, generation: u64, session: String, report: String) {
        // Take ownership before awaiting the publisher: destruction covers every exit,
        // without a writer held during transport or an operator wait.
        let _response = self.response.borrow_mut().take();
        crate::harness::inference::publish_report(generation, session, report).await;
    }
}
impl Default for TaskPublication {
    fn default() -> Self {
        Self::new()
    }
}

/// Read task details or a history page under the writer without restoring action authority.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn publish_task_details(
    generation: u64,
    id: Option<String>,
    page: Option<u32>,
    machine: Option<String>,
    history: Option<String>,
    request: String,
) -> bool {
    let local = local();
    let mut writer = local.lock().await;
    let owner = crate::lifecycle::owner();
    // The ended report retains durable summaries. The same read-only projection
    // supplies the rest of those summaries, never an actionable full card.
    let ended_task_page = page.is_some() && machine.is_none() && history.is_none();
    let ending_read_refused = || {
        ((machine.is_some() || history.is_some()) && (owner.state() == "ended" || !VISIBLE.get()))
            || crate::harness::inference::ending() && !(ended_task_page && owner.state() == "ended")
    };
    if generation != owner.generation()
        || owner.state() == "reconciling"
        || ending_read_refused()
        || writer.dispatch_refusal().is_some()
    {
        return false;
    }
    let Some(store) = writer.store() else {
        return false;
    };
    let protected = match (id, page, machine.as_deref(), history.as_deref()) {
        (Some(id), None, None, None) => store.poc_task_details_view(&id).ok().and_then(|task| {
            let value = serde_json::json!({"task_details":{"id":id,"request":request,
                "generation":generation.to_string(),"task":task}});
            let protected = store.protect_page_publication(&value).ok()?;
            // A protected correlation field must still identify this exact request and task.
            (protected["task_details"]["id"] == id
                && protected["task_details"]["request"] == request
                && protected["task_details"]["generation"] == value["task_details"]["generation"]
                && protected["task_details"]["task"]["id"] == id)
                .then_some(protected)
        }),
        (Some(id), None, None, Some("key-metadata")) => {
            store.protect_task_key_details(generation, &id, &request)
        }
        (None, Some(page), None, None) => {
            store.protect_task_history_page(generation, page, &request)
        }
        (None, Some(page), Some(machine), None) => {
            store.protect_session_history_page(generation, machine, page, &request)
        }
        (None, Some(page), None, Some("purchases")) => {
            store.protect_purchase_history_page(generation, page, &request)
        }
        _ => return false,
    };
    let protected = if let Some(mut protected) = protected {
        let Some(stamp) = store.holdings_stamp() else {
            return false;
        };
        let Some(details) = protected["task_details"].as_object_mut() else {
            return false;
        };
        details.insert("holdings_stamp".into(), stamp.into());
        protected
    } else {
        let refusal = serde_json::json!({"task_details_unavailable":request});
        let Ok(protected) = store.protect_publication(&refusal, &[]) else {
            return false;
        };
        // Even fixed framing and the page's token must survive protection unchanged.
        if protected != refusal {
            return false;
        }
        protected
    };
    let encoded = protected.to_string();
    if store.check_output_bytes(encoded.as_bytes()).is_err()
        || generation != owner.generation()
        || owner.state() == "reconciling"
        || ending_read_refused()
    {
        return false;
    }
    let Ok(message) = js_sys::JSON::parse(&encoded) else {
        return false;
    };
    let worker: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    worker.post_message(&message).is_ok()
}

/// The page's assembled output, checked as a whole (`twr-xkh51`). Every publication is checked
/// before release; a held value that only forms where the page joins separate parts (a heading and
/// an attribute, adjacent text nodes) is caught here, over the page's own rendered text. Only a yes
/// or no goes back. A stale snapshot stays pending until the page asks with the current stamp.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn check_page_aggregate(text: String, holdings: u64) -> Option<bool> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store()?;
    (store.holdings_stamp() == Some(holdings))
        .then(|| store.check_output_bytes(text.as_bytes()).is_ok())
}

/// The stamp of what the vault holds now, for a page whose stamp is older: a step may save a secret
/// and send no report. Only the ordinal crosses, and the page asks for its check again with it.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn page_holdings() -> Option<f64> {
    let local = local();
    let mut writer = local.lock().await;
    // A plain number, as in the report: a `u64` would need one more import from the page.
    writer.store()?.holdings_stamp().map(|stamp| stamp as f64)
}

/// Read one delivery entry or one page of its commands without restoring authority.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn publish_delivery_details(
    generation: u64,
    machine: String,
    request: String,
    commands: bool,
    offset: Option<u32>,
    revision: Option<u32>,
) -> bool {
    let local = local();
    let mut writer = local.lock().await;
    let owner = crate::lifecycle::owner();
    let refused = || {
        generation != owner.generation()
            || owner.state() == "reconciling"
            || !VISIBLE.get()
            || crate::harness::inference::ending()
    };
    if refused() || writer.dispatch_refusal().is_some() {
        return false;
    }
    let Some(store) = writer.store() else {
        return false;
    };
    let protected = if commands {
        store.protect_command_history_page(
            generation,
            &machine,
            &request,
            offset.unwrap_or(0),
            revision,
        )
    } else {
        store.delivery_details_view(&machine).and_then(|(details, revision)| {
            let value = serde_json::json!({"delivery_details":{"machine":machine,"request":request,
                "generation":generation.to_string(),"kind":"entry","value":details,
                "reports_revision":revision}});
            let protected = store.protect_page_publication(&value).ok()?;
            (protected["delivery_details"]["machine"] == machine
                && protected["delivery_details"]["request"] == request
                && protected["delivery_details"]["generation"] == value["delivery_details"]["generation"]
                && protected["delivery_details"]["kind"] == "entry"
                && protected["delivery_details"]["value"]["machine"] == machine)
                .then_some(protected)
        })
    };
    let protected = if let Some(mut protected) = protected {
        let Some(stamp) = store.holdings_stamp() else {
            return false;
        };
        let Some(details) = protected["delivery_details"].as_object_mut() else {
            return false;
        };
        details.insert("holdings_stamp".into(), stamp.into());
        protected
    } else {
        let refusal = serde_json::json!({"delivery_details_unavailable":request});
        let Ok(protected) = store.protect_publication(&refusal, &[]) else {
            return false;
        };
        if protected != refusal {
            return false;
        }
        protected
    };
    let encoded = protected.to_string();
    if store.check_output_bytes(encoded.as_bytes()).is_err() || refused() {
        return false;
    }
    let Ok(message) = js_sys::JSON::parse(&encoded) else {
        return false;
    };
    let worker: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    worker.post_message(&message).is_ok()
}

/// The caller supplies an offer identity, never a path. This result is private binary data,
/// outside the report publisher; the worker transfers it only to the download handler.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_download(
    id: String,
    offer: String,
) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
    let result = async {
        let continuation = crate::lifecycle::owner().continuation()?;
        let (file, target, pins) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer
                .store()
                .ok_or("Unlock before downloading the file.")?;
            let task = store.poc_task(&id)?;
            let file = task
                .file_offers()
                .into_iter()
                .find(|file| file.id == offer)
                .ok_or("This file offer is no longer available.")?;
            if !crate::poc::files::allowed_path(&file.path) {
                return Err("This file path cannot be downloaded.".into());
            }
            store.check_transmitted_path(&file.path)?;
            let (target, pins) = crate::poc::targets::resolve(store, &file.machine)
                .map_err(|_| "The machine connection is unavailable. Try again.")?;
            (file, target, pins)
        };
        let mut journal = StoreJournal {
            local: local(),
            unavailable: false,
        };
        let bytes = crate::harness::download_file(&pins, &mut journal, &target, &file.path).await?;
        let name = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer
                .store()
                .ok_or("Unlock before downloading the file.")?;
            if !store
                .poc_task(&id)?
                .file_offers()
                .iter()
                .any(|current| current.id == offer)
            {
                return Err("This file offer is no longer available.".into());
            }
            // The name is cut and rewritten from the path, so both must pass the publication check.
            let unchanged = |text: &str| {
                matches!(
                    store.protect_publication(&serde_json::Value::String(text.into()), &[]),
                    Ok(serde_json::Value::String(protected)) if protected == text
                )
            };
            let name = crate::poc::files::filename(&file.path);
            if unchanged(&file.path) && unchanged(&name) {
                name
            } else {
                "download".into()
            }
        };
        let result = js_sys::Object::new();
        js_sys::Reflect::set(&result, &"filename".into(), &name.into())
            .map_err(|_| "The download could not be prepared. Try again.")?;
        let data = js_sys::Uint8Array::from(bytes.as_slice());
        js_sys::Reflect::set(&result, &"bytes".into(), &data)
            .map_err(|_| "The download could not be prepared. Try again.")?;
        Ok::<_, String>(result.into())
    }
    .await;
    result.map_err(Into::into)
}

/// Machine file metadata is a private page response, never a task or report publication.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_machine_files(machine: String) -> Result<String, wasm_bindgen::JsValue> {
    let result = async {
        let continuation = crate::lifecycle::owner().continuation()?;
        let (target, pins) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer
                .store()
                .ok_or("Unlock before downloading the file.")?;
            store
                .check_connection_session_for(&machine, None)
                .map_err(|_| crate::poc::files::LIVE_SESSION_REQUIRED)?;
            crate::poc::targets::resolve(store, &machine)
                .map_err(|_| "The machine connection is unavailable. Try again.")?
        };
        let mut journal = StoreJournal {
            local: local(),
            unavailable: false,
        };
        let listing = crate::harness::list_files(&pins, &mut journal, &target).await?;
        let local = local();
        let mut writer = local.lock().await;
        continuation.check()?;
        let store = writer
            .store()
            .ok_or("Unlock before downloading the file.")?;
        store
            .check_connection_session_for(&machine, None)
            .map_err(|_| crate::poc::files::LIVE_SESSION_REQUIRED)?;
        crate::poc::targets::resolve(store, &machine)
            .map_err(|_| "The machine connection is unavailable. Try again.")?;
        let value =
            serde_json::to_value(listing).map_err(|_| "The file list could not be prepared.")?;
        if store
            .protect_publication(&value, &[])
            .map_err(|_| "The file list could not be shown safely.")?
            != value
        {
            return Err("The file list could not be shown safely.".into());
        }
        Ok::<_, String>(value.to_string())
    }
    .await;
    result.map_err(Into::into)
}

/// A validated name selects one confined file; bytes use the same private offer save path.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_machine_download(
    machine: String,
    name: String,
) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
    let result = async {
        if !crate::poc::files::valid_name(&name) {
            return Err("This file name cannot be downloaded.".into());
        }
        let continuation = crate::lifecycle::owner().continuation()?;
        let path = format!("{}/{name}", crate::poc::files::DIRECTORY);
        let (target, pins) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer
                .store()
                .ok_or("Unlock before downloading the file.")?;
            store.check_transmitted_path(&path)?;
            store
                .check_connection_session_for(&machine, None)
                .map_err(|_| crate::poc::files::LIVE_SESSION_REQUIRED)?;
            crate::poc::targets::resolve(store, &machine)
                .map_err(|_| "The machine connection is unavailable. Try again.")?
        };
        let mut journal = StoreJournal {
            local: local(),
            unavailable: false,
        };
        let bytes = crate::harness::download_file_with_confinement(
            &pins,
            &mut journal,
            &target,
            &path,
            true,
        )
        .await?;
        let filename = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer
                .store()
                .ok_or("Unlock before downloading the file.")?;
            store
                .check_connection_session_for(&machine, None)
                .map_err(|_| crate::poc::files::LIVE_SESSION_REQUIRED)?;
            crate::poc::targets::resolve(store, &machine)
                .map_err(|_| "The machine connection is unavailable. Try again.")?;
            let unchanged = |text: &str| {
                matches!(
                    store.protect_publication(&serde_json::Value::String(text.into()), &[]),
                    Ok(serde_json::Value::String(protected)) if protected == text
                )
            };
            if unchanged(&path) && unchanged(&name) {
                name
            } else {
                "download".into()
            }
        };
        let result = js_sys::Object::new();
        js_sys::Reflect::set(&result, &"filename".into(), &filename.into())
            .map_err(|_| "The download could not be prepared. Try again.")?;
        let data = js_sys::Uint8Array::from(bytes.as_slice());
        js_sys::Reflect::set(&result, &"bytes".into(), &data)
            .map_err(|_| "The download could not be prepared. Try again.")?;
        Ok::<_, String>(result.into())
    }
    .await;
    result.map_err(Into::into)
}
