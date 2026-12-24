//! Sessions that run only fixed steps on one saved machine. No goal, no approval of an
//! inference endpoint, no credit: what such a session may send is a typed plan recorded before
//! anything leaves, and its commands are written here from that plan alone.
use super::*;
use crate::poc::completion::{Observation, Read, UnitState};
use crate::poc::restore_points::{
    CheckResult, Kind, Listing, Manifest, NpmResult, Outcome, Step, Verdict,
};
use std::collections::BTreeMap;

/// What one utility session does. Every variant is a closed type: no field holds command text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Plan {
    Reads {
        reads: Vec<Read>,
    },
    /// One restore-point step. A step that changes the server runs as the detached job `job`,
    /// so its record outlives the connection; `list` is read directly and has no job.
    Step {
        step: Box<Step>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job: Option<String>,
    },
    /// Reads the record of a step that an earlier session launched as `job`.
    Collect {
        job: String,
    },
    /// One step on the login's own `authorized_keys`, run as the login. With `rotating`, the
    /// session signs in with the key a rotation reserved.
    Access {
        step: crate::poc::devices::Access,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        rotating: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    /// Appended before the session's first byte leaves.
    Open {
        session: String,
        bound: BoundMachine,
        plan: Plan,
    },
    /// What the step that `session` opened did, appended once it is known. A step that changes
    /// the server and has no `Close` is unsettled: nothing else may change that server first.
    Close {
        session: String,
        machine: String,
        result: Settled,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Settled {
    /// The step's own typed output.
    Done { outcome: Box<Outcome> },
    /// The server holds no record of the job: the launch never arrived, so nothing ran.
    NotRun,
    /// The step may have run in part. Only a listing says what it left behind.
    Unknown,
}

/// A step that was sent and whose outcome is not recorded yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    session: String,
    job: String,
    step: Step,
}

/// The last rollback on a server: its result, what did not come back, and what an undo restores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rollback {
    pub name: String,
    pub safety: String,
    /// `None` when the rollback ran and its result could not be established.
    pub verdict: Option<Verdict>,
    /// The checks that failed.
    pub checks: Vec<CheckResult>,
    /// The tool versions npm could not reinstall.
    pub npm: Vec<NpmResult>,
}

/// What the vault knows of one server's restore points, rebuilt from the journal at unlock.
#[derive(Default)]
struct Points {
    /// What the server held when a step last listed it.
    listing: Option<Listing>,
    /// The manifests of points this vault's own steps saved and saw verified. A rollback takes
    /// its manifest from here, never from a later listing.
    recorded: BTreeMap<String, Manifest>,
    rollback: Option<Rollback>,
    /// Journal position of the result and the first task rank that can answer it.
    rollback_at: u64,
    tasks_before: usize,
    /// Commands that must pass, even if a later listing drops the point.
    required: Vec<String>,
    unsettled: Option<Pending>,
    /// A step's outcome is unknown: the next step on this server must be a listing.
    relist: bool,
}

impl Points {
    /// `step` is the settled step that changed the server; a listing has none.
    fn apply(&mut self, step: Option<&Step>, result: &Settled, position: u64, tasks: usize) {
        let outcome = match result {
            Settled::NotRun => return,
            Settled::Unknown => None,
            Settled::Done { outcome } => Some(outcome.as_ref()),
        };
        // A refusal leaves the previous result standing. An unreadable result replaces it.
        if let Some(Step::Restore {
            name,
            safety,
            tools,
            ..
        }) = step
        {
            let (verdict, checks, npm): (_, Vec<_>, Vec<_>) = match outcome {
                Some(Outcome::Restored {
                    verdict,
                    checks,
                    npm,
                    ..
                }) => (
                    Some(*verdict),
                    checks
                        .iter()
                        .filter(|check| !check.passed)
                        .cloned()
                        .collect(),
                    npm.iter().filter(|tool| !tool.installed).cloned().collect(),
                ),
                _ => (None, Vec::new(), Vec::new()),
            };
            if !matches!(outcome, Some(Outcome::Refused { .. })) {
                self.rollback_at = position;
                self.tasks_before = tasks;
                // Without a named failure, recheck each recipe and service.
                let all = verdict != Some(Verdict::Verified) && checks.is_empty() && npm.is_empty();
                self.required.clear();
                for check in &checks {
                    self.required.push(check.command.clone());
                }
                for tool in tools {
                    if all
                        || npm
                            .iter()
                            .any(|item| tool.npm.as_ref() == Some(&item.package))
                    {
                        for check in &tool.checks {
                            if !tool.advisory.contains(check) {
                                self.required.push(check.clone());
                            }
                        }
                    }
                    if all && let Some(unit) = &tool.service {
                        self.required.push(format!("systemctl is-active {unit}"));
                    }
                }
                self.rollback = Some(Rollback {
                    name: name.clone(),
                    safety: safety.clone(),
                    verdict,
                    checks,
                    npm,
                });
            }
        }
        let Some(outcome) = outcome else {
            self.relist = true;
            return;
        };
        match outcome {
            Outcome::Listed { .. } => self.relist = false,
            Outcome::Saved {
                name,
                verified,
                listing,
                ..
            } => {
                if let Some(point) = listing
                    .point(name)
                    .filter(|point| *verified && point.verified)
                {
                    self.recorded.insert(name.clone(), point.manifest.clone());
                }
            }
            Outcome::Restored {
                safety, listing, ..
            } => {
                if let Some(point) = listing.point(safety).filter(|point| point.verified) {
                    self.recorded.insert(safety.clone(), point.manifest.clone());
                }
            }
            Outcome::Pruned { .. } | Outcome::Refused { .. } => {}
            Outcome::Failed { .. } => self.relist = true,
        }
        if let Some(listing) = outcome.listing() {
            // Removing a point withdraws the ability to use it, never the result of a rollback.
            if listing.more == 0 {
                self.recorded
                    .retain(|name, _| listing.point(name).is_some());
            }
            self.listing = Some(listing.clone());
        }
    }
}

/// The same single-command forms as matchesCheck in recipes.js.
fn matches_check(command: &str, check: &str) -> bool {
    fn flags(mut text: &str) -> &str {
        while text.starts_with("-n ") || text.starts_with("-H ") {
            text = &text[3..];
        }
        text
    }
    let command = command.trim();
    let mut text = command.strip_suffix(" 2>&1").unwrap_or(command);
    if let Some(rest) = text.strip_prefix("sudo ") {
        let Some((user, command)) = flags(rest)
            .strip_prefix("-u ")
            .and_then(|s| s.split_once(' '))
        else {
            return false;
        };
        if user.is_empty()
            || user.starts_with('-')
            || !user
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return false;
        }
        text = flags(command);
    }
    text.strip_suffix(check).is_some_and(|path| {
        path.is_empty()
            || (path.starts_with(['~', '/'])
                && path.ends_with('/')
                && path.len() >= 2
                && path[1..]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(&c)))
    })
}

/// A fixed service observation comes after the task's commands.
fn check_passed(task: &poc::Task, check: &str) -> Option<bool> {
    if let Some(unit) = check.strip_prefix("systemctl is-active ") {
        for (read, result) in task.read_plan.iter().zip(&task.verification).rev() {
            if let (Read::Running { service }, Some(Observation::Running(active))) =
                (read, &result.observation)
                && (service.name == unit
                    || Some(service.name.as_str()) == unit.strip_suffix(".service"))
            {
                return Some(*active);
            }
        }
    }
    for (_, tool, output) in task.completed.iter().rev() {
        if let crate::goals::Tool::Exec { machine, command } = tool
            && machine == &task.machine
            && matches_check(command, check)
            && let Some(exit) = output["content"]["exit_status"].as_i64()
        {
            return Some(exit == 0);
        }
    }
    None
}

/// One health reading, as the asking page receives it. The store keeps none: the page holds
/// the latest one per machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Reading {
    pub checked_utc: u64,
    #[serde(flatten)]
    pub result: Health,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Health {
    Read {
        load1: u32,
        cores: u32,
        mem_total: u64,
        mem_available: u64,
        disk_total: u64,
        disk_available: u64,
        uptime_secs: u64,
        boot_id: String,
        failed_units: Vec<String>,
        units: Vec<UnitState>,
    },
    /// The machine was not read; `reason` is a fixed word the page explains.
    Unreachable { reason: Unreachable },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unreachable {
    /// The machine answered with a host key that is not the saved one.
    HostKey,
    /// The relay or the machine did not answer.
    Connection,
    /// The machine answered, but the reading was not one this page understands.
    Reading,
}

struct Live {
    session: Rc<Session>,
    plan: Plan,
}

/// A connection test of a server that is not saved yet. It lives in this worker's memory only:
/// nothing is journalled, and the key it signs in with is the one the next save will take.
struct Trial {
    session: Rc<Session>,
    target: crate::poc::targets::TargetRecord,
}

#[derive(Default)]
pub(super) struct State {
    /// At most one open utility session per machine, and only in this worker's memory: a
    /// reopened store has none, so a session never outlives the worker that opened it.
    live: BTreeMap<String, Live>,
    opened: u64,
    points: BTreeMap<String, Points>,
    trial: Option<Trial>,
    trials: u64,
}

const NOT_LIVE: &str = "no live utility session";
pub const UNSETTLED: &str = "an earlier restore point step on this server has not been settled";

impl<S: Storage> Store<S> {
    /// Opens a read-only session on one saved machine. It allocates nothing and holds no
    /// inference approval; a goal session on the same machine refuses it.
    pub async fn probe_open(&mut self, machine: &str, reads: Vec<Read>) -> Result<String, String> {
        if reads.is_empty() || reads.len() > 2 || !reads.iter().all(Read::model_free) {
            return Err("a health session runs only the fixed health reads".into());
        }
        self.utility_open(machine, Plan::Reads { reads }).await
    }

    /// Admits one closed session on a saved machine and records its plan before anything is
    /// sent. One unended session per machine: a goal session or another utility session
    /// refuses it.
    pub(super) async fn utility_open_access(
        &mut self,
        machine: &str,
        plan: Plan,
    ) -> Result<String, String> {
        self.utility_open(machine, plan).await
    }

    pub(super) fn utility_live(&self, machine: &str) -> bool {
        self.utility.live.contains_key(machine)
    }

    async fn utility_open(&mut self, machine: &str, plan: Plan) -> Result<String, String> {
        self.authority.ordinary()?;
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        crate::poc::targets::resolve(self, machine)?;
        self.dispatch
            .check_binding(machine)
            .map_err(|e| format!("{e:?}"))?;
        if self.machine_bound(machine) || self.utility.live.contains_key(machine) {
            return Err("already bound".into());
        }
        let identity = self.dispatch.approved_entries[machine]
            .approved
            .identity
            .clone();
        self.check_bindable_identity(&identity, "binding")?;
        // The key the session signs in with: the server's active one, or a rotation's new one.
        let signing = match &plan {
            Plan::Access { rotating: true, .. } => self
                .rotation_key(machine)
                .ok_or("no key rotation is under way on this server")?,
            _ => self.active_identity(machine).ok_or("no approved machine")?,
        };
        self.check_bindable_identity(&signing, "binding")?;
        let key = self
            .seed()
            .ok_or("seed unavailable")?
            .ssh_client_key(signing.derivation_version, signing.index)
            .map_err(|_| "client key derivation refused")?;
        let session = format!("probe-{}", self.next);
        self.commit(&Event::Utility(Record::Open {
            session: session.clone(),
            bound: BoundMachine {
                machine: machine.into(),
                identity,
            },
            plan: plan.clone(),
        }))
        .await?;
        self.utility.opened += 1;
        self.utility.live.insert(
            machine.into(),
            Live {
                session: Rc::new(Session::new(session.clone(), machine.into(), key)),
                plan,
            },
        );
        Ok(session)
    }

    pub(crate) fn machine_bound(&self, machine: &str) -> bool {
        self.exposure_ledger.iter().any(|e| {
            !self.ended_sessions.contains(&e.session)
                && e.bound_set.iter().any(|bound| bound.machine == machine)
        })
    }

    pub(super) fn replay_utility(&mut self, record: &Record) -> Result<(), String> {
        match record {
            Record::Open {
                session,
                bound,
                plan,
            } => {
                if !session.starts_with("probe-")
                    || self
                        .dispatch
                        .approved_entries
                        .get(&bound.machine)
                        .is_none_or(|entry| entry.approved.identity != bound.identity)
                {
                    return Err("utility session names no approved machine".into());
                }
                self.utility.opened += 1;
                if let Plan::Step {
                    step,
                    job: Some(job),
                } = plan
                {
                    let points = self
                        .utility
                        .points
                        .entry(bound.machine.clone())
                        .or_default();
                    if points.unsettled.is_some() {
                        return Err("a step was opened over an unsettled step".into());
                    }
                    points.unsettled = Some(Pending {
                        session: session.clone(),
                        job: job.clone(),
                        step: step.as_ref().clone(),
                    });
                }
                Ok(())
            }
            Record::Close {
                session,
                machine,
                result,
            } => {
                if !self.dispatch.approved_entries.contains_key(machine) {
                    return Err("a step outcome names no approved machine".into());
                }
                let points = self.utility.points.entry(machine.clone()).or_default();
                let settles = points
                    .unsettled
                    .as_ref()
                    .is_some_and(|pending| &pending.session == session);
                let listed = matches!(result, Settled::Done { outcome } if matches!(outcome.as_ref(), Outcome::Listed { .. } | Outcome::Refused { .. } | Outcome::Failed { .. }));
                if !settles && !listed {
                    return Err("a step outcome names no open step".into());
                }
                let step = if settles {
                    points.unsettled.take().map(|pending| pending.step)
                } else {
                    None
                };
                points.apply(
                    step.as_ref(),
                    result,
                    self.next,
                    self.poc_creation_order.len(),
                );
                Ok(())
            }
        }
    }

    fn live_utility(&self, session: &str) -> Option<&Live> {
        self.utility
            .live
            .values()
            .find(|live| live.session.identity == session)
    }

    /// The health-session counterpart of `live_goal_session`. Neither accepts the other's.
    pub fn live_probe_session(&self, session: &str) -> Result<Rc<Session>, String> {
        if self.failed.is_some() {
            return Err(
                "journal append outcome uncertain; reopen to validate before further work".into(),
            );
        }
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        self.authority.ordinary()?;
        self.live_utility(session)
            .map(|live| &live.session)
            .or_else(|| {
                self.utility
                    .trial
                    .as_ref()
                    .map(|trial| &trial.session)
                    .filter(|trial| trial.identity == session)
            })
            .filter(|live| !live.ended.get())
            .map(Rc::clone)
            .ok_or_else(|| NOT_LIVE.into())
    }

    pub fn check_probe_session(&self, session: &Session) -> Result<(), String> {
        let live = self.live_probe_session(&session.identity)?;
        if !std::ptr::eq(live.as_ref(), session) {
            return Err("stale session binding".into());
        }
        Ok(())
    }

    /// The only source of a utility session's command bytes: read `index` of its recorded plan.
    pub fn probe_command(&self, session: &Session, index: usize) -> Result<String, String> {
        self.check_probe_session(session)?;
        if let Some(trial) = self
            .utility
            .trial
            .as_ref()
            .filter(|trial| trial.session.identity == session.identity)
        {
            // A connection test reads the server's health once, with the access the code reported.
            return match index {
                0 => Ok(crate::jobs::fixed_read(
                    &Read::Vitals.command(),
                    trial.target.elevation,
                )),
                _ => Err("the plan has no such read".into()),
            };
        }
        let live = self.live_utility(&session.identity).ok_or(NOT_LIVE)?;
        let machine = &session.bound_set[0];
        // The machine's recorded privilege route, as its other reads use: a unit's journal and
        // its state are often closed to the login user.
        let elevation = self
            .poc_target(machine)
            .ok_or("stored target missing")?
            .elevation;
        match (&live.plan, index) {
            (Plan::Reads { reads }, _) => reads
                .get(index)
                .map(|read| crate::jobs::fixed_read(&read.command(), elevation))
                .ok_or_else(|| "the plan has no such read".into()),
            (Plan::Step { step, job: None }, 0) => {
                Ok(crate::jobs::fixed_read(&step.command()?, elevation))
            }
            (
                Plan::Step {
                    step,
                    job: Some(job),
                },
                0,
            ) => Ok(crate::jobs::launch_fixed(
                job,
                machine,
                step.command()?.as_bytes(),
                elevation,
            )),
            (Plan::Collect { job }, 0) => Ok(crate::jobs::collect_fixed(job, elevation)),
            // `authorized_keys` is the login's own file: no elevation.
            (Plan::Access { step, .. }, 0) => {
                let signing = session
                    .client_key(machine)
                    .ok_or("client key unavailable")?;
                let public = crate::poc::devices::PublicKey::from_bytes(&signing.public_key());
                Ok(crate::jobs::fixed_read(
                    &step.command_as(&public)?,
                    crate::jobs::Elevation::None,
                ))
            }
            _ => Err("the plan has no such read".into()),
        }
    }

    /// Opens the closed session of one restore-point step. The step is validated here and its
    /// command is written from it alone. A step that changes the server is refused while an
    /// earlier one is unsettled, and after an unknown outcome until a listing has been read.
    pub async fn step_open(&mut self, machine: &str, step: Step) -> Result<String, String> {
        let command = step.command()?;
        step.shipped_only()?;
        let empty = Points::default();
        let points = self.utility.points.get(machine).unwrap_or(&empty);
        if points.unsettled.is_some() {
            return Err(UNSETTLED.into());
        }
        if step.mutating() && points.relist {
            return Err("read this server's restore points again before changing it".into());
        }
        if let Some(interrupted) = points
            .listing
            .as_ref()
            .and_then(|listing| listing.interrupted.as_ref())
            && match &step {
                Step::Snapshot { .. } => true,
                Step::Restore {
                    name,
                    safety,
                    resume,
                    ..
                } => {
                    name != &interrupted.point || safety != &interrupted.safety || resume.is_none()
                }
                Step::List | Step::Prune { .. } => false,
            }
        {
            return Err(
                "finish the interrupted rollback before saving or restoring another point".into(),
            );
        }
        if let Step::Restore { name, point, .. } = &step
            && points.recorded.get(name) != Some(point)
        {
            return Err("this restore point was not saved and verified from this vault".into());
        }
        let job = if step.mutating() {
            let elevation = self
                .poc_target(machine)
                .ok_or("stored target missing")?
                .elevation;
            let size =
                crate::jobs::launch_fixed(&"0".repeat(48), machine, command.as_bytes(), elevation)
                    .len();
            if !crate::jobs::launch_fits(size) {
                return Err("the step is too long to send".into());
            }
            let mut random = [0; 24];
            getrandom::fill(&mut random).map_err(|_| "no randomness for the job name")?;
            Some(hex::encode(random))
        } else {
            None
        };
        let session = self
            .utility_open(
                machine,
                Plan::Step {
                    step: Box::new(step.clone()),
                    job: job.clone(),
                },
            )
            .await?;
        if let Some(job) = job {
            self.utility
                .points
                .entry(machine.into())
                .or_default()
                .unsettled = Some(Pending {
                session: session.clone(),
                job,
                step,
            });
        }
        Ok(session)
    }

    /// Opens a session that only reads back the record of the unsettled step on `machine`.
    pub async fn step_collect_open(&mut self, machine: &str) -> Result<String, String> {
        let job = self
            .utility
            .points
            .get(machine)
            .and_then(|points| points.unsettled.as_ref())
            .map(|pending| pending.job.clone())
            .ok_or("no step is waiting on this server")?;
        self.utility_open(machine, Plan::Collect { job }).await
    }

    /// The step a live session runs or collects: what its output is read as.
    pub fn step_of(&self, session: &str) -> Option<Step> {
        let live = self.live_utility(session)?;
        match &live.plan {
            Plan::Step { step, .. } => Some(step.as_ref().clone()),
            Plan::Collect { job } => self
                .utility
                .points
                .get(&live.session.bound_set[0])
                .and_then(|points| points.unsettled.as_ref())
                .filter(|pending| &pending.job == job)
                .map(|pending| pending.step.clone()),
            Plan::Reads { .. } | Plan::Access { .. } => None,
        }
    }

    /// Records what a step did and ends its session. A listing that changes nothing the vault
    /// knows is not written again.
    pub async fn step_close(&mut self, session: &str, result: Settled) -> Result<(), String> {
        let live = self.live_utility(session).ok_or(NOT_LIVE)?;
        let machine = live.session.bound_set[0].clone();
        let listing = matches!(&live.plan, Plan::Step { job: None, .. });
        let points = self.utility.points.entry(machine.clone()).or_default();
        let opened = if listing {
            session.to_string()
        } else {
            points
                .unsettled
                .as_ref()
                .map(|pending| pending.session.clone())
                .ok_or("no step is waiting on this server")?
        };
        if listing && !matches!(&result, Settled::Done { .. }) {
            return Err("a listing has only its own outcome".into());
        }
        let known = listing
            && !points.relist
            && matches!(&result, Settled::Done { outcome } if outcome.listing().is_some() && outcome.listing() == points.listing.as_ref());
        if !known {
            self.commit(&Event::Utility(Record::Close {
                session: opened,
                machine: machine.clone(),
                result: result.clone(),
            }))
            .await?;
        }
        let points = self.utility.points.entry(machine.clone()).or_default();
        let step = if listing {
            None
        } else {
            points.unsettled.take().map(|pending| pending.step)
        };
        points.apply(
            step.as_ref(),
            &result,
            self.next - 1,
            self.poc_creation_order.len(),
        );
        self.end_utility(&machine);
        Ok(())
    }

    /// A goal session waits for a restore-point step: one that is running, or one whose outcome
    /// has not been collected yet.
    pub(super) fn step_holds(&self, machine: &str) -> bool {
        self.utility
            .live
            .get(machine)
            .is_some_and(|live| !matches!(live.plan, Plan::Reads { .. }))
            || self.utility.points.get(machine).is_some_and(|points| {
                points.unsettled.is_some()
                    || points
                        .listing
                        .as_ref()
                        .is_some_and(|listing| listing.interrupted.is_some())
            })
    }

    /// The step a rollback to `name` runs: the manifest this vault recorded, a new safety point
    /// named from `now` and `random`, or the safety point an interrupted rollback already saved.
    pub fn rollback_step(
        &self,
        machine: &str,
        name: &str,
        tools: Vec<crate::poc::restore_points::Tool>,
        now: u64,
        random: [u8; 4],
    ) -> Result<Step, String> {
        let points = self
            .utility
            .points
            .get(machine)
            .ok_or("no restore point is recorded for this server")?;
        let point = points
            .recorded
            .get(name)
            .ok_or("this restore point was not saved and verified from this vault")?
            .clone();
        let resume = points
            .listing
            .as_ref()
            .and_then(|listing| listing.resumable(name))
            .cloned();
        let tools = tools
            .into_iter()
            .filter(|tool| point.tools.iter().any(|saved| saved.id == tool.id))
            .collect();
        let step = Step::Restore {
            name: name.into(),
            safety: resume.as_ref().map_or_else(
                || crate::poc::restore_points::point_name(now, random),
                |manifest| manifest.name.clone(),
            ),
            point,
            tools,
            resume: resume.map(Box::new),
        };
        step.validate()?;
        Ok(step)
    }

    /// Only tasks created after the result count. Read the full journal projection even
    /// when the page has only a summary, or no longer has the task at all.
    fn rollback_answered(&self, machine: &str, points: &Points) -> bool {
        let Some(last) = &points.rollback else {
            return false;
        };
        use crate::poc::completion::{DELIVERED, DELIVERED_CONTROL_CENTER, DELIVERED_SIGN_IN};
        let mut later = self.poc_creation_order[points.tasks_before..]
            .iter()
            .rev()
            .map(|id| &self.poc[id])
            .filter(|task| task.machine == machine && !crate::poc::key_renewal::is_renewal(task));
        if last.verdict == Some(Verdict::Verified) {
            return later.next().is_some();
        }
        // Different finished tasks may supply different checks. Findings can withdraw proof.
        !points.required.is_empty()
            && points.required.iter().all(|check| {
                for task in later.clone() {
                    if task.status == poc::Status::Complete
                        && let Some(pass) = check_passed(task, check)
                    {
                        return pass
                            && matches!(
                                task.verdict.as_deref(),
                                Some(DELIVERED | DELIVERED_SIGN_IN | DELIVERED_CONTROL_CENTER)
                            );
                    }
                }
                false
            })
    }

    /// One server's restore points as the page shows them: no archive, hash or path.
    pub fn points_view(&self, machine: &str) -> Value {
        let empty = Points::default();
        let points = self.utility.points.get(machine).unwrap_or(&empty);
        let listing = points.listing.as_ref();
        let mut view = json!({
            "known": listing.is_some(),
            "rollback": points.rollback,
            "unsettled": points.unsettled.as_ref().map(|pending| pending.step.approval().first().cloned()),
            "relist": points.relist,
        });
        view["position"] = (self.next - 1).into();
        view["rollback_at"] = points.rollback_at.into();
        view["answered"] = self.rollback_answered(machine, points).into();
        view["unsettled_rollback"] = match points.unsettled.as_ref().map(|p| &p.step) {
            Some(Step::Restore { name, .. }) => name.as_str().into(),
            _ => Value::Null,
        };
        view["more"] = listing.map_or(0, |l| l.more).into();
        view["free_kib"] = listing.map(|l| l.free_kib).into();
        view["leftover"] = listing.map_or(0, |l| l.leftover).into();
        view["interrupted"] = listing
            .and_then(|l| l.interrupted.as_ref())
            .map(|state| json!({"point": state.point, "safety": state.safety}))
            .into();
        view["points"] = Value::Array(listing.into_iter().flat_map(|l| &l.points).map(|point| {
            let manifest = &point.manifest;
            json!({
                "name": manifest.name,
                "created_utc": manifest.created_utc,
                "before_rollback": manifest.kind == Kind::PreRollback,
                "tools": manifest.tools.iter().map(|tool| tool.id.as_str()).collect::<Vec<_>>(),
                "bytes": point.bytes,
                "verified": point.verified && points.recorded.get(&manifest.name) == Some(manifest),
            })
        }).collect());
        view
    }

    /// Ends the session and its key holding.
    pub fn probe_close(&mut self, session: &str) {
        if self
            .utility
            .trial
            .as_ref()
            .is_some_and(|trial| trial.session.identity == session)
        {
            self.end_trial();
            return;
        }
        if let Some(machine) = self
            .utility
            .live
            .iter()
            .find(|(_, live)| live.session.identity == session)
            .map(|(machine, _)| machine.clone())
        {
            self.end_utility(&machine);
        }
    }

    /// A goal session takes the machine from a read in flight: the read ends, never the goal.
    pub(super) fn end_utility(&mut self, machine: &str) {
        if let Some(live) = self.utility.live.remove(machine) {
            live.session.ended.set(true);
            live.session.given.borrow_mut().clear();
        }
    }

    /// Opens the connection test of a server before it is saved. The target is checked as a
    /// save would check it; the session signs in with the key index the next save takes, and
    /// the pin is the pasted one. A newer test replaces an older one.
    pub fn trial_open(
        &mut self,
        target: crate::poc::targets::TargetRecord,
    ) -> Result<(String, Rc<Session>, u32), String> {
        self.authority.ordinary()?;
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        target.validate()?;
        target.relay_url()?;
        if !crate::poc::inference::safe(
            self,
            &serde_json::to_value(&target).map_err(|_| "target encoding")?,
            &[],
        ) {
            return Err(
                "existing-machine target contains protected or unscannable material".into(),
            );
        }
        if self.dispatch.approved_entries.contains_key(&target.machine) {
            return Err("Machine name already in use. Choose a new name.".into());
        }
        let identity = self
            .allocation()
            .issue(crate::allocation::Family::Machines)
            .map_err(|e| e.to_string())?;
        let key = self
            .seed()
            .ok_or("seed unavailable")?
            .ssh_client_key(identity.derivation_version, identity.index)
            .map_err(|_| "client key derivation refused")?;
        self.end_trial();
        self.utility.trials += 1;
        let name = format!("trial-{}", self.utility.trials);
        let session = Rc::new(Session::new(name.clone(), target.machine.clone(), key));
        self.utility.trial = Some(Trial {
            session: Rc::clone(&session),
            target,
        });
        Ok((name, session, identity.index))
    }

    fn end_trial(&mut self) {
        if let Some(trial) = self.utility.trial.take() {
            trial.session.ended.set(true);
            trial.session.given.borrow_mut().clear();
        }
    }

    pub fn utility_sessions_opened(&self) -> u64 {
        self.utility.opened
    }
}

impl Reading {
    pub fn from_observation(checked_utc: u64, observation: &Observation) -> Reading {
        let result = match observation {
            Observation::Vitals {
                load1,
                cores,
                mem_total,
                mem_available,
                disk_total,
                disk_available,
                uptime_secs,
                boot_id,
                failed_units,
                units,
            } => Health::Read {
                load1: *load1,
                cores: *cores,
                mem_total: *mem_total,
                mem_available: *mem_available,
                disk_total: *disk_total,
                disk_available: *disk_available,
                uptime_secs: *uptime_secs,
                boot_id: boot_id.clone(),
                failed_units: failed_units.clone(),
                units: units.clone(),
            },
            _ => Health::Unreachable {
                reason: Unreachable::Reading,
            },
        };
        Reading {
            checked_utc,
            result,
        }
    }
    pub fn unreachable(checked_utc: u64, reason: Unreachable) -> Reading {
        Reading {
            checked_utc,
            result: Health::Unreachable { reason },
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
