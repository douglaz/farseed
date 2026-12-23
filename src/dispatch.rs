//! Journal-derived calls across both planes and operator dispositions (`STA-4`, `STA-8`, `STA-24`).
//! No clock, transport or storage enters this core. `STA-20`'s unresolved-command hold
//! and destructive dispositions are both derived from committed records.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

mod contact;
mod model;
mod setup;
mod typed;
pub use contact::*;
pub use setup::*;
pub use typed::*;
mod evidence;
pub use evidence::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod comparison;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod fixture;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod freed_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod receipt_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod typed_tests;

/// The identity of what admitted a command, not approval of its contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Approval {
    HarnessPin {
        machine: String,
        fingerprint: String,
    },
    /// Projection marker only: old command records preceded transmission.
    #[serde(skip_deserializing)]
    LegacyCommand,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub call: u64,
    pub machine: String,
    /// Exact command bytes in lowercase hex.
    pub command: String,
    pub approval: Option<Approval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// Request provenance, separate from the scope admission above (`ARC-4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CommandProvenance>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terminal {
    pub call: u64,
    pub exit_status: u32,
}

/// A replayable pre-transmission fence. Only a prepared, never-attempted launch may
/// recover automatically: arbitrary root commands can remove their own job records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedLaunch {
    pub call: u64,
    pub job: String,
    pub elevation: crate::jobs::Elevation,
    pub wrapper_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchAttempt {
    pub call: u64,
    pub job: String,
}

#[derive(Clone, Debug)]
pub struct LaunchFence {
    pub prepared: PreparedLaunch,
    pub attempted: bool,
    pub resent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Continuation {
    DestructiveReinstall,
    Abandonment,
    AsIfDone,
    AsIfNotDone,
}

impl Continuation {
    pub fn destructive(self) -> bool {
        matches!(self, Self::DestructiveReinstall | Self::Abandonment)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disposition {
    pub machine: String,
    pub calls: Vec<u64>,
    pub continuation: Continuation,
    pub uncertainty: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CallState {
    Unresolved,
    Background {
        observation: u64,
    },
    Finished {
        terminal: u64,
        exit_status: u32,
    },
    Disposed {
        disposition: u64,
        outcome: Unknown,
    },
    Cancelled,
    NoEffect,
    Confirmed {
        observation: u64,
    },
    ReceiptConfirmed {
        receipt: u64,
        association: Option<u64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unknown {
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Call {
    #[serde(flatten)]
    pub intent: Intent,
    #[serde(flatten)]
    pub state: CallState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TerminalRecord {
    pub number: u64,
    #[serde(flatten)]
    pub terminal: Terminal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DispositionIssue {
    pub call: Option<u64>,
    pub why: String,
    pub settled_by: Option<u64>,
    pub settling_record: Option<SettlingRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub enum SettlingRecord {
    Terminal(TerminalRecord),
    Observation(ObservationRecord),
    Receipt {
        receipt: Box<ReceiptRecord>,
        association: Option<AssociationRecord>,
    },
    Disposition {
        number: u64,
        disposition: Disposition,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum DispositionReport {
    Accepted {
        number: u64,
        replaces: Option<u64>,
        dropped: Vec<u64>,
        assumption: Option<Assumption>,
    },
    Refused {
        issues: Vec<DispositionIssue>,
        unresolved: Vec<u64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DispositionRecord {
    pub number: u64,
    #[serde(flatten)]
    pub disposition: Disposition,
    pub report: DispositionReport,
    pub resource: Resource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DestructiveDisposition {
    pub disposition: u64,
    pub continuation: Continuation,
}

/// The calls that hold this machine, including unreadable legacy calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CommandHold {
    pub calls: Vec<Intent>,
    pub disposition: Option<DestructiveDisposition>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchRefusal {
    NoEntry {
        machine: String,
    },
    Provenance,
    Held(CommandHold),
    Disposition(DestructiveDisposition),
    TypedBarrier {
        calls: Vec<OperationIntent>,
    },
    /// The deletion-contact check refused the command's target: `Deleted` or `Unmapped`.
    Contact(RequestRefusal),
}

/// All projections come from committed records applied in journal order.
#[derive(Clone, Debug, Default)]
pub struct Dispatch {
    pub launches: BTreeMap<u64, LaunchFence>,
    pub approved_entries: BTreeMap<String, ApprovedMachine>,
    pub setup_approval: Option<u64>,
    pub(crate) poc_approvals: BTreeMap<String, u64>,
    pub intent_order: Vec<u64>,
    #[cfg(not(all(test, not(target_arch = "wasm32"))))]
    pub calls: BTreeMap<u64, Call>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub calls: fixture::MeasuredCalls,
    #[cfg(not(all(test, not(target_arch = "wasm32"))))]
    pub terminals: Vec<TerminalRecord>,
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub terminals: fixture::MeasuredTerminals,
    pub dispositions: Vec<DispositionRecord>,
    pub standing: BTreeMap<String, DispositionRecord>,
    pub jobs: Vec<crate::jobs::Report>,
    pub typed_calls: BTreeMap<u64, OperationCall>,
    pub observations: Vec<ObservationRecord>,
    pub associations: Vec<Association>,
    pub association_records: Vec<AssociationRecord>,
    pub receipts: Vec<ReceiptRecord>,
    pub current_installations: BTreeMap<String, u64>,
    pub inference_standing: Option<DispositionRecord>,
    /// Admitted alias-to-machine facts and deleted vendor machines, oldest first (`contact`).
    pub contact_mappings: Vec<ContactMapping>,
    pub deleted_machines: Vec<String>,
    // Append-only indexes, maintained only by intent and terminal application
    // in live operation and replay. They never replace call state or authority.
    command_jobs: std::rc::Rc<std::collections::BTreeSet<String>>,
    command_sessions: std::rc::Rc<std::collections::BTreeSet<String>>,
    // Highest terminal record number for each call, including late evidence on disposed calls.
    terminal_numbers: std::rc::Rc<HashMap<u64, u64>>,
    // Unresolved calls by resource, so holds never walk the whole intent order.
    unresolved_calls: BTreeMap<Resource, std::collections::BTreeSet<u64>>,
    command_history: HashMap<String, CommandHistory>,
    // Positions in the canonical logs. Keep the first terminal and every job observation.
    first_terminal: HashMap<u64, usize>,
    jobs_by_call: HashMap<u64, Vec<usize>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CommandHistory {
    pub(crate) calls: Vec<u64>,
    pub(crate) revision: usize,
}

impl Dispatch {
    fn launch_call(&self, call: u64, job: &str) -> Result<&Intent, String> {
        let call = self.calls.get(&call).ok_or("unknown launch call")?;
        if !matches!(call.state, CallState::Unresolved) || call.intent.job.as_deref() != Some(job) {
            return Err("launch call is terminal or job differs".into());
        }
        Ok(&call.intent)
    }

    pub fn prepare_launch(&mut self, prepared: PreparedLaunch) -> Result<(), String> {
        self.launch_call(prepared.call, &prepared.job)?;
        self.check_launch_preparation(&prepared)?;
        self.launches.insert(
            prepared.call,
            LaunchFence {
                prepared,
                attempted: false,
                resent: false,
            },
        );
        Ok(())
    }

    /// Check preparation against the intent that will be inserted at this record.
    pub(crate) fn check_new_launch(
        &self,
        intent: &Intent,
        prepared: &PreparedLaunch,
    ) -> Result<(), String> {
        if prepared.call != intent.call {
            return Err("unknown launch call".into());
        }
        if intent.approval.is_none() || intent.job.as_deref() != Some(prepared.job.as_str()) {
            return Err("launch call is terminal or job differs".into());
        }
        self.check_launch_preparation(prepared)
    }

    fn check_launch_preparation(&self, prepared: &PreparedLaunch) -> Result<(), String> {
        // Validate the recorded digest without depending on this build's scripts.
        // A later bundle may change the wrapper; replay still works, but sending
        // must reconcile against this original digest and will then refuse.
        if self.launches.contains_key(&prepared.call)
            || prepared.wrapper_sha256.len() != 64
            || !prepared
                .wrapper_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("launch preparation differs or already exists".into());
        }
        Ok(())
    }

    pub fn launch_attempt(&mut self, attempt: &LaunchAttempt, resend: bool) -> Result<(), String> {
        self.check_launch_attempt(attempt, resend)?;
        let fence = self
            .launches
            .get_mut(&attempt.call)
            .expect("checked launch");
        fence.attempted = true;
        fence.resent = resend;
        Ok(())
    }

    pub(crate) fn check_launch_attempt(
        &self,
        attempt: &LaunchAttempt,
        resend: bool,
    ) -> Result<(), String> {
        if resend {
            self.check_missing_launch(attempt.call, &attempt.job)?;
        } else {
            self.launch_call(attempt.call, &attempt.job)?;
        }
        let fence = self
            .launches
            .get(&attempt.call)
            .ok_or("launch is not prepared")?;
        if fence.attempted || fence.resent || fence.prepared.job != attempt.job {
            return Err("launch transmission already reserved".into());
        }
        Ok(())
    }

    pub(crate) fn check_missing_launch(&self, call: u64, job: &str) -> Result<&Intent, String> {
        let intent = self.launch_call(call, job)?;
        if self
            .jobs
            .iter()
            .rev()
            .find(|r| r.evidence.call == call)
            .is_none_or(|r| {
                r.number.is_none()
                    || r.evidence.job != job
                    || r.state != crate::jobs::State::Missing
            })
            || self
                .jobs
                .iter()
                .any(|r| r.evidence.call == call && r.state != crate::jobs::State::Missing)
        {
            return Err("resend requires committed missing evidence only".into());
        }
        Ok(intent)
    }

    pub fn check_command(&self, machine: &str) -> Result<(), DispatchRefusal> {
        self.check_command_except(machine, None)
    }

    /// A resend exempts only its own unresolved command from admission barriers.
    pub(crate) fn check_command_except(
        &self,
        machine: &str,
        except: Option<u64>,
    ) -> Result<(), DispatchRefusal> {
        if !self.approved_entries.contains_key(machine) {
            return Err(DispatchRefusal::NoEntry {
                machine: machine.into(),
            });
        }
        let resource = Resource::Entry(machine.into());
        match self.check_operation_except(&resource, Operation::Exec, Requester::Session, except) {
            Ok(()) => Ok(()),
            Err(RequestRefusal::Barrier { calls }) => {
                let running: Vec<_> = calls
                    .iter()
                    .filter_map(|id| self.typed_calls.get(id).map(|c| c.intent.clone()))
                    .collect();
                if !running.is_empty() {
                    return Err(DispatchRefusal::TypedBarrier { calls: running });
                }
                let calls = calls
                    .iter()
                    .map(|id| self.calls[id].intent.clone())
                    .collect();
                let disposition = self.standing.get(machine).and_then(|record| {
                    record.disposition.continuation.destructive().then_some(
                        DestructiveDisposition {
                            disposition: record.number,
                            continuation: record.disposition.continuation,
                        },
                    )
                });
                Err(DispatchRefusal::Held(CommandHold { calls, disposition }))
            }
            Err(RequestRefusal::Continuation { in_force }) => {
                Err(DispatchRefusal::Disposition(in_force))
            }
            Err(_) => unreachable!("operation admission checks only barriers and continuations"),
        }
    }

    pub fn intent(&mut self, number: u64, intent: Intent) -> Result<(), String> {
        self.check_intent(number, &intent)?;
        let state = if intent.approval.is_some() {
            CallState::Unresolved
        } else {
            CallState::Cancelled
        };
        if let Some(job) = &intent.job {
            std::rc::Rc::make_mut(&mut self.command_jobs).insert(job.clone());
        }
        if let Some(session) = intent.provenance.as_ref().and_then(|p| p.session.as_ref()) {
            std::rc::Rc::make_mut(&mut self.command_sessions).insert(session.clone());
        }
        if state == CallState::Unresolved {
            self.unresolved_calls
                .entry(Resource::Entry(intent.machine.clone()))
                .or_default()
                .insert(number);
        }
        let history = self
            .command_history
            .entry(intent.machine.clone())
            .or_default();
        // Journal application is ordered. Dispatch fixtures can apply explicit numbers.
        let position = history.calls.partition_point(|&call| call < number);
        history.calls.insert(position, number);
        history.revision += 1;
        self.calls.insert(number, Call { intent, state });
        self.intent_order.push(number);
        self.current_installations
            .entry(self.calls[&number].intent.machine.clone())
            .or_default();
        Ok(())
    }

    pub(crate) fn check_intent(&self, number: u64, intent: &Intent) -> Result<(), String> {
        if intent.call != number || self.call_state(number).is_some() {
            return Err("intent identity is not its unique record number".into());
        }
        let bytes = hex::decode(&intent.command).map_err(|_| "intent command is not hex")?;
        if hex::encode(bytes) != intent.command {
            return Err("intent command is not lowercase hex".into());
        }
        if let Some(job) = &intent.job
            && (!crate::jobs::valid_id(job) || self.command_jobs.contains(job))
        {
            return Err("intent job identity is invalid or reused".into());
        }
        Ok(())
    }

    pub(crate) fn has_session_command(&self, session: &str) -> bool {
        self.command_sessions.contains(session)
    }

    pub fn terminal(&mut self, number: u64, terminal: Terminal) -> Result<(), String> {
        self.check_terminal(&terminal)?;
        let state = self.call_state_mut(terminal.call).expect("checked command");
        if matches!(state, CallState::Unresolved) {
            *state = CallState::Finished {
                terminal: number,
                exit_status: terminal.exit_status,
            };
        }
        self.resolved(terminal.call);
        // Later evidence is shown but cannot reopen a disposed call or remove its disposition.
        std::rc::Rc::make_mut(&mut self.terminal_numbers)
            .entry(terminal.call)
            .and_modify(|latest| *latest = (*latest).max(number))
            .or_insert(number);
        self.first_terminal
            .entry(terminal.call)
            .or_insert(self.terminals.len());
        self.advance_command_history(terminal.call);
        self.terminals.push(TerminalRecord { number, terminal });
        Ok(())
    }

    pub(crate) fn terminal_number(&self, call: u64) -> Option<u64> {
        self.terminal_numbers.get(&call).copied()
    }

    pub(crate) fn check_terminal(&self, terminal: &Terminal) -> Result<(), String> {
        match self.call_operation(terminal.call) {
            None => return Err("terminal names no call".into()),
            Some(Operation::Exec) => {}
            Some(_) => return Err("terminal names no box-plane call".into()),
        }
        let state = self.call_state(terminal.call).expect("recorded command");
        if matches!(
            state,
            CallState::Cancelled | CallState::Finished { .. } | CallState::Background { .. }
        ) {
            return Err("terminal names a cancelled or already finished call".into());
        }
        Ok(())
    }

    /// Unresolved calls and disposed calls without job evidence are eligible for collection.
    pub fn collectable(&self, machine: &str) -> Vec<Intent> {
        self.calls
            .values()
            .filter(|call| self.collects(call, machine))
            .map(|call| call.intent.clone())
            .collect()
    }

    /// The same rule for one call, looked up by number.
    pub fn collectable_call(&self, number: u64, machine: &str) -> Option<Intent> {
        let call = self
            .calls
            .get(&number)
            .filter(|call| self.collects(call, machine))?;
        Some(call.intent.clone())
    }

    fn collects(&self, call: &Call, machine: &str) -> bool {
        call.intent.machine == machine
            && call.intent.job.is_some()
            && (matches!(call.state, CallState::Unresolved)
                || (matches!(call.state, CallState::Disposed { .. })
                    && !self.jobs_by_call.contains_key(&call.intent.call)))
    }

    pub(crate) fn command_history(&self, machine: &str) -> Option<&CommandHistory> {
        self.command_history.get(machine)
    }

    pub(crate) fn advance_command_history(&mut self, call: u64) {
        if let Some(call) = self.calls.get(&call) {
            let history = self
                .command_history
                .get_mut(&call.intent.machine)
                .expect("recorded command has a history");
            history.revision += 1;
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn command_terminal(&self, call: u64) -> Option<&TerminalRecord> {
        self.first_terminal
            .get(&call)
            .map(|index| &self.terminals[*index])
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn command_jobs(&self, call: u64) -> impl Iterator<Item = &crate::jobs::Report> {
        self.jobs_by_call
            .get(&call)
            .into_iter()
            .flatten()
            .map(|index| &self.jobs[*index])
    }

    pub fn latest_job(&self, call: u64) -> Option<&crate::jobs::Report> {
        self.jobs_by_call
            .get(&call)
            .and_then(|indexes| indexes.last())
            .and_then(|index| self.jobs.get(*index))
    }

    pub fn job_evidence(
        &mut self,
        number: u64,
        evidence: crate::jobs::Evidence,
        terminal: bool,
    ) -> Result<crate::jobs::Report, String> {
        let report = self.check_job_evidence(number, &evidence, terminal)?;
        let unresolved = self.call_state(evidence.call) == Some(&CallState::Unresolved);
        if terminal {
            self.terminal(
                number,
                Terminal {
                    call: evidence.call,
                    exit_status: report.exit_status.expect("finished record"),
                },
            )?;
        }
        if report.state == crate::jobs::State::Background && unresolved {
            *self.call_state_mut(evidence.call).expect("recorded call") = CallState::Background {
                observation: number,
            };
            self.resolved(evidence.call);
        }
        self.jobs_by_call
            .entry(evidence.call)
            .or_default()
            .push(self.jobs.len());
        self.advance_command_history(evidence.call);
        self.jobs.push(report.clone());
        Ok(report)
    }

    pub(crate) fn check_job_evidence(
        &self,
        number: u64,
        evidence: &crate::jobs::Evidence,
        terminal: bool,
    ) -> Result<crate::jobs::Report, String> {
        use crate::jobs::State;
        evidence.record.validate()?;
        let call = self
            .calls
            .get(&evidence.call)
            .ok_or("job evidence names no call")?;
        if matches!(
            call.state,
            CallState::Cancelled | CallState::Finished { .. } | CallState::Background { .. }
        ) || self.terminal_numbers.contains_key(&evidence.call)
        {
            return Err("job evidence names a cancelled or already finished call".into());
        }
        if call.intent.job.as_ref() != Some(&evidence.job) {
            return Err("job evidence identity differs from the intent".into());
        }
        let report = evidence.report(number, &call.intent.machine, &call.intent.command);
        if terminal != (report.state == State::Finished) || report.state == State::Running {
            return Err("job evidence kind differs from what the record establishes".into());
        }
        if terminal {
            self.check_terminal(&Terminal {
                call: evidence.call,
                exit_status: report.exit_status.expect("finished record"),
            })?;
        }
        Ok(report)
    }

    /// The same test is used before recording and during replay (`STA-24`).
    pub fn check_disposition(&self, number: u64, disposition: &Disposition) -> DispositionReport {
        self.check_resource_disposition(
            number,
            &Resource::Entry(disposition.machine.clone()),
            disposition,
        )
    }

    pub fn check_resource_disposition(
        &self,
        number: u64,
        resource: &Resource,
        disposition: &Disposition,
    ) -> DispositionReport {
        let standing = self.standing_for(resource);
        let mut issues = Vec::new();
        let mut projection = model::Projection::new(self);
        projection.barrier(resource, None);
        // A call unresolved on another resource is projected too, so the model refuses it there.
        for id in &disposition.calls {
            if self.call_state(*id) == Some(&CallState::Unresolved) {
                projection.call(*id);
            }
        }
        let accepts = projection.accepts(resource, disposition.continuation);
        let accepted = accepts(&disposition.calls);
        if disposition.calls.is_empty() {
            issues.push(DispositionIssue {
                call: None,
                why: "names no call".into(),
                settled_by: None,
                settling_record: None,
            });
        }
        for id in &disposition.calls {
            let call = self.call_state(*id);
            if !accepted && !accepts(&[*id]) {
                let settled_by = call.and_then(|state| match state {
                    CallState::Finished { terminal, .. } => Some(*terminal),
                    CallState::Confirmed { observation }
                    | CallState::Background { observation } => Some(*observation),
                    CallState::ReceiptConfirmed {
                        receipt,
                        association,
                    } => Some(association.map_or(*receipt, |a| a.max(*receipt))),
                    CallState::Disposed { disposition, .. } => Some(*disposition),
                    _ => None,
                });
                let settling_record = settled_by.and_then(|number| {
                    if let Some(CallState::ReceiptConfirmed {
                        receipt,
                        association,
                    }) = call
                    {
                        return self
                            .receipts
                            .iter()
                            .find(|r| r.number == *receipt)
                            .map(|r| SettlingRecord::Receipt {
                                receipt: Box::new(r.clone()),
                                association: association.and_then(|n| {
                                    self.association_records
                                        .iter()
                                        .find(|a| a.number == n)
                                        .cloned()
                                }),
                            });
                    }
                    self.terminals
                        .iter()
                        .find(|record| record.number == number)
                        .cloned()
                        .map(SettlingRecord::Terminal)
                        .or_else(|| {
                            self.observations
                                .iter()
                                .find(|r| r.number == number)
                                .cloned()
                                .map(SettlingRecord::Observation)
                        })
                        .or_else(|| {
                            self.dispositions
                                .iter()
                                .find(|record| record.number == number)
                                .map(|record| SettlingRecord::Disposition {
                                    number,
                                    disposition: record.disposition.clone(),
                                })
                        })
                });
                let why = match call {
                    None => "call does not exist",
                    Some(_) if self.call_resource(*id).as_ref() != Some(resource) => {
                        "call names another machine"
                    }
                    Some(_) => {
                        "call is neither unresolved nor disposed by the standing disposition"
                    }
                };
                issues.push(DispositionIssue {
                    call: Some(*id),
                    why: why.into(),
                    settled_by,
                    settling_record,
                });
            }
        }
        if accepted {
            DispositionReport::Accepted {
                number,
                replaces: standing.map(|record| record.number),
                dropped: standing
                    .map(|record| {
                        record
                            .disposition
                            .calls
                            .iter()
                            .filter(|id| !disposition.calls.contains(id))
                            .copied()
                            .collect()
                    })
                    .unwrap_or_default(),
                assumption: (!disposition.continuation.destructive()).then_some(Assumption {
                    continuation: disposition.continuation,
                    outcome: Unknown::Unknown,
                }),
            }
        } else {
            DispositionReport::Refused {
                issues,
                unresolved: self.unresolved(resource),
            }
        }
    }

    pub fn disposition(&mut self, number: u64, disposition: Disposition) -> DispositionReport {
        self.resource_disposition(
            number,
            Resource::Entry(disposition.machine.clone()),
            disposition,
        )
    }

    pub fn resource_disposition(
        &mut self,
        number: u64,
        resource: Resource,
        disposition: Disposition,
    ) -> DispositionReport {
        let report = self.check_resource_disposition(number, &resource, &disposition);
        let record = DispositionRecord {
            number,
            disposition,
            report: report.clone(),
            resource: resource.clone(),
        };
        if matches!(report, DispositionReport::Accepted { .. }) {
            for id in &record.disposition.calls {
                *self.call_state_mut(*id).expect("checked call") = CallState::Disposed {
                    disposition: number,
                    outcome: Unknown::Unknown,
                };
                self.resolved(*id);
            }
            match resource {
                Resource::Entry(entry) => {
                    self.standing.insert(entry, record.clone());
                }
                Resource::Inference => self.inference_standing = Some(record.clone()),
            }
        }
        self.dispositions.push(record);
        report
    }

    /// Every move off Unresolved calls this; readers still check call state.
    fn resolved(&mut self, id: u64) {
        if let Some(resource) = self.call_resource(id)
            && let Some(calls) = self.unresolved_calls.get_mut(&resource)
        {
            calls.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(call: u64, approval: Option<Approval>) -> Intent {
        Intent {
            call,
            machine: "fixture".into(),
            command: hex::encode("true"),
            approval,
            job: None,
            provenance: None,
        }
    }

    #[test]
    fn unresolved_command_hold_includes_every_legacy_and_unreadable_call_only_on_its_machine() {
        let mut dispatch = Dispatch::default();
        let mut allocation = crate::allocation::Metadata::new("fixture-seed".into());
        allocation
            .apply(&crate::allocation::Event::SeedBackup {
                seed: "fixture-seed".into(),
                completion: crate::allocation::Completion::Skipped,
            })
            .unwrap();
        let entries = ["fixture", "other"]
            .into_iter()
            .map(|name| {
                let mut entry = fixture_setup().remove(0);
                entry.machine = name.into();
                let identity = allocation
                    .issue(crate::allocation::Family::Machines)
                    .unwrap();
                allocation
                    .apply(&crate::allocation::Event::Reserve(identity.clone()))
                    .unwrap();
                ApprovedEntry {
                    entry,
                    identity,
                    access: Some(Access::ad_hoc()),
                }
            })
            .collect();
        let mut original = crate::allocation::Metadata::new("fixture-seed".into());
        original
            .apply(&crate::allocation::Event::SeedBackup {
                seed: "fixture-seed".into(),
                completion: crate::allocation::Completion::Skipped,
            })
            .unwrap();
        dispatch
            .apply_setup(
                &mut original,
                &SetupRecord::Approval(SetupApproval {
                    entries,
                    monthly_sat: 2000,
                    annual_sat: 24000,
                    class_default: false,
                }),
            )
            .unwrap();
        dispatch
            .intent(1, intent(1, Some(Approval::LegacyCommand)))
            .unwrap();
        dispatch
            .intent(
                2,
                intent(
                    2,
                    Some(Approval::HarnessPin {
                        machine: "fixture".into(),
                        fingerprint: "SHA256:fixture".into(),
                    }),
                ),
            )
            .unwrap();
        dispatch.intent(3, intent(3, None)).unwrap();
        let Err(DispatchRefusal::Held(hold)) = dispatch.check_command("fixture") else {
            panic!("criteria 1, 3: legacy and unreadable unresolved commands hold their machine")
        };
        assert_eq!(
            hold.calls.iter().map(|c| c.call).collect::<Vec<_>>(),
            [1, 2],
            "criterion 7: names every holding call, excludes cancelled calls"
        );
        assert!(
            dispatch.check_command("other").is_ok(),
            "criterion 4: other machine unaffected while this machine is held"
        );
        dispatch
            .terminal(
                4,
                Terminal {
                    call: 1,
                    exit_status: 0,
                },
            )
            .unwrap();
        assert!(
            matches!(
                dispatch.check_command("fixture"),
                Err(DispatchRefusal::Held(_))
            ),
            "criterion 3: a finished call releases only its own hold"
        );
        dispatch
            .terminal(
                5,
                Terminal {
                    call: 2,
                    exit_status: 7,
                },
            )
            .unwrap();
        assert!(
            dispatch.check_command("fixture").is_ok(),
            "criterion 3: finished and cancelled calls hold nothing"
        );
    }
}
