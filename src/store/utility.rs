//! Sessions that run only fixed steps on one saved machine. No goal, no approval of an
//! inference endpoint, no credit: what such a session may send is a typed plan recorded before
//! anything leaves, and its commands are written here from that plan alone.
use super::*;
use crate::poc::completion::{Observation, Read, UnitState};

/// What one utility session does. Every variant is a closed type: no field holds command text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Plan {
    Reads { reads: Vec<Read> },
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
}

/// The latest health reading of one machine. An earlier reading is replaced, never kept.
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

#[derive(Default)]
pub(super) struct State {
    /// At most one open utility session per machine, and only in this worker's memory: a
    /// reopened store has none, so a session never outlives the worker that opened it.
    live: std::collections::BTreeMap<String, Live>,
    readings: std::collections::BTreeMap<String, Reading>,
    opened: u64,
}

const NOT_LIVE: &str = "no live utility session";

impl<S: Storage> Store<S> {
    /// Opens a read-only session on one saved machine. It allocates nothing and holds no
    /// inference approval; a goal session on the same machine refuses it.
    pub async fn probe_open(&mut self, machine: &str, reads: Vec<Read>) -> Result<String, String> {
        self.authority.ordinary()?;
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        if reads.is_empty() || reads.len() > 2 || !reads.iter().all(Read::model_free) {
            return Err("a health session runs only the fixed health reads".into());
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
        let key = self
            .seed()
            .ok_or("seed unavailable")?
            .ssh_client_key(identity.derivation_version, identity.index)
            .map_err(|_| "client key derivation refused")?;
        let session = format!("probe-{}", self.next);
        let plan = Plan::Reads { reads };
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

    pub(super) fn machine_bound(&self, machine: &str) -> bool {
        self.exposure_ledger.iter().any(|e| {
            !self.ended_sessions.contains(&e.session)
                && e.bound_set.iter().any(|bound| bound.machine == machine)
        })
    }

    pub(super) fn replay_utility(&mut self, record: &Record) -> Result<(), String> {
        let Record::Open { session, bound, .. } = record;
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
        Ok(())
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
            .filter(|live| !live.session.ended.get())
            .map(|live| Rc::clone(&live.session))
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
        let live = self.live_utility(&session.identity).ok_or(NOT_LIVE)?;
        let Plan::Reads { reads } = &live.plan;
        let read = reads.get(index).ok_or("the plan has no such read")?;
        let elevation = match read {
            // A unit's journal is usually closed to the login user.
            Read::UnitLog { .. } => {
                self.poc_target(&session.bound_set[0])
                    .ok_or("stored target missing")?
                    .elevation
            }
            _ => crate::jobs::Elevation::None,
        };
        Ok(crate::jobs::fixed_read(&read.command(), elevation))
    }

    /// Ends the session and its key holding. A health result replaces the machine's reading.
    pub fn probe_close(&mut self, session: &str, reading: Option<Reading>) {
        let Some(machine) = self
            .utility
            .live
            .iter()
            .find(|(_, live)| live.session.identity == session)
            .map(|(machine, _)| machine.clone())
        else {
            return;
        };
        self.end_utility(&machine);
        if let Some(reading) = reading {
            self.utility.readings.insert(machine, reading);
        }
    }

    /// A goal session takes the machine from a read in flight: the read ends, never the goal.
    pub(super) fn end_utility(&mut self, machine: &str) {
        if let Some(live) = self.utility.live.remove(machine) {
            live.session.ended.set(true);
            live.session.given.borrow_mut().clear();
        }
    }

    /// Every machine's latest reading: one row per saved machine at most.
    pub fn health_view(&self) -> Value {
        Value::Object(
            self.utility
                .readings
                .iter()
                .filter(|(machine, _)| self.poc_targets.contains_key(*machine))
                .map(|(machine, reading)| (machine.clone(), json!(reading)))
                .collect(),
        )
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
