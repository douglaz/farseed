//! Dedicated-path standing approval consumption. No vendor adapter or stage admission.
use super::*;
use crate::dispatch::{
    Facts, Operation, OperationApproval, OperationIntent, Request, Requester, Resource, Target,
};
use std::collections::{BTreeMap, BTreeSet};
use tau_web_lean::dispatch as lean;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub reset: String,
    pub entry: String,
    pub session: String,
    pub facts: Facts,
    pub modes: Vec<Mode>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    Approve(Approval),
    Activation {
        entry: String,
    },
    Read {
        entry: String,
        activation: u64,
        confirmed: bool,
    },
    Withdraw {
        approval: u64,
        reset: String,
        entry: String,
    },
    Dispatch {
        approval: u64,
        reset: String,
        read: u64,
        intent: Box<OperationIntent>,
    },
}

#[derive(Clone, Default)]
pub(super) struct State {
    approvals: BTreeMap<u64, Approval>,
    withdrawn: BTreeMap<u64, u64>,
    dispatched: BTreeMap<u64, u64>,
    activations: BTreeMap<String, u64>,
    reads: BTreeMap<u64, (String, u64, bool)>,
    // An adapter's admitted dedicated path, never inferred from a disposition or machine class.
    paths: BTreeSet<String>,
}
/// This approval's one entry, as `TauWeb.Dispatch` names it.
const MACHINE: lean::Resource = lean::Resource::Machine(0);

/// An intent on the approval's machine. The approval's own number stands for its reset identity.
fn intent(call: u64, kind: lean::Kind, approval: lean::Approval) -> lean::Intent {
    lean::Intent {
        call,
        target: lean::Target::Entry(0),
        resource: MACHINE,
        kind,
        session: approval.session,
        approval,
    }
}

/// The approval as recorded: its session and approved facts are what every other is compared to.
const RECORDED: lean::Approval = lean::Approval {
    session: 0,
    facts: 0,
    receipt_binding: None,
};

fn newest_first(mut records: Vec<(u64, lean::Rec)>) -> Vec<lean::Rec> {
    records.sort_by_key(|(number, _)| *number);
    records.into_iter().rev().map(|(_, r)| r).collect()
}

impl State {
    /// One approval's records for the model, which decides whether it can still be used
    /// (`STG-20`): its withdrawal and its dispatched reset, where they exist.
    fn records(&self, id: u64) -> Vec<(u64, lean::Rec)> {
        let (entry, call, approval) = (0, id, RECORDED);
        let mut records = vec![(
            id,
            lean::Rec::ReinstallApproval {
                entry,
                call,
                approval,
            },
        )];
        if let Some(n) = self.withdrawn.get(&id) {
            let withdrawal = lean::Rec::ReinstallWithdrawal {
                entry,
                call,
                approval,
            };
            records.push((*n, withdrawal));
        }
        if let Some(n) = self.dispatched.get(&id) {
            let reset = intent(id, lean::Kind::Reset, approval);
            records.push((*n, lean::Rec::Intent(reset)));
        }
        records
    }

    fn matching(&self, id: u64, reset: &str, entry: &str) -> Result<&Approval, String> {
        let a = self
            .approvals
            .get(&id)
            .ok_or("unknown reinstall approval")?;
        if a.reset != reset || a.entry != entry {
            return Err("reinstall approval identity differs".into());
        }
        let journal = newest_first(self.records(id));
        if !lean::accepts_withdrawal(&journal, 0, id, &RECORDED) {
            return Err("reinstall reset already dispatched".into());
        }
        let reset = intent(id, lean::Kind::Reset, RECORDED);
        if lean::approval_withdrawn(lean::current_params(), &journal, &reset) {
            return Err("reinstall approval withdrawn".into());
        }
        Ok(a)
    }
    fn apply(&mut self, n: u64, record: &Record) -> Result<(), String> {
        match record {
            Record::Approve(a) => {
                if a.reset.is_empty()
                    || a.entry.is_empty()
                    || a.session.is_empty()
                    || self.approvals.values().any(|old| old.reset == a.reset)
                {
                    return Err("invalid or reused reinstall reset identity".into());
                }
                self.approvals.insert(n, a.clone());
            }
            Record::Activation { entry } => {
                if entry.is_empty() {
                    return Err("activation entry".into());
                }
                self.activations.insert(entry.clone(), n);
            }
            Record::Read {
                entry,
                activation,
                confirmed,
            } => {
                if self.activations.get(entry) != Some(activation) {
                    return Err("read does not name newest dispatched activation".into());
                }
                self.reads
                    .insert(n, (entry.clone(), *activation, *confirmed));
            }
            Record::Withdraw {
                approval,
                reset,
                entry,
            } => {
                self.matching(*approval, reset, entry)?;
                self.withdrawn.insert(*approval, n);
            }
            Record::Dispatch {
                approval,
                reset,
                read,
                intent,
            } => {
                let a = self.matching(
                    *approval,
                    reset,
                    match &intent.resource {
                        Resource::Entry(entry) => entry,
                        _ => return Err("dedicated reset resource".into()),
                    },
                )?;
                let (entry, activation, confirmed) =
                    self.reads.get(read).ok_or("missing activation read")?;
                let mut records = self.records(*approval);
                let activate = self::intent(*activation, lean::Kind::Activate, RECORDED);
                records.push((*activation, lean::Rec::Intent(activate)));
                records.push((
                    *read,
                    lean::Rec::Observation(lean::Observation {
                        provenance: lean::Provenance::AdapterRead,
                        resource: MACHINE,
                        kind: lean::Kind::Activate,
                        standing: if *confirmed {
                            lean::Standing::Succeeded
                        } else {
                            lean::Standing::Unknown
                        },
                    }),
                ));
                // The reset is approved only for the original session and facts.
                let requested = lean::Approval {
                    session: u64::from(intent.session != a.session),
                    facts: u64::from(intent.facts != a.facts),
                    receipt_binding: None,
                };
                if !lean::approved_rescue_reset(
                    lean::current_params(),
                    &newest_first(records),
                    &self::intent(*approval, lean::Kind::Reset, requested),
                ) || read.checked_add(1) != Some(n)
                    || entry != &a.entry
                    || self.activations.get(entry) != Some(activation)
                    || intent.call != n
                    || intent.operation != Operation::Reinstall
                    || intent.target != Target::Entry(a.entry.clone())
                    || intent.requester != Requester::Operator
                    || intent.receipt_binding.is_some()
                    || intent.restated_modes != a.modes
                {
                    return Err("reinstall original facts or immediate activation read".into());
                }
                self.dispatched.insert(*approval, n);
            }
        }
        Ok(())
    }
}

pub struct PendingReset {
    pub intent: OperationIntent,
    approval: u64,
    live: Rc<Session>,
    ticket: crate::lifecycle::Continuation,
    sent: std::cell::Cell<bool>,
    standing: Option<u64>,
}

impl<S: Storage> Store<S> {
    /// Fixture-only adapter admission. It supplies no stage-1 or vendor authority.
    #[cfg(any(test, feature = "tracer"))]
    pub fn synthetic_dedicated_path(&mut self, entry: &str) -> Result<(), String> {
        if !self.dispatch.approved_entries.contains_key(entry) {
            return Err("missing fixture entry".into());
        }
        self.reinstall.paths.insert(entry.into());
        Ok(())
    }
    fn dedicated_session(&self, session: &str, entry: &str) -> Result<Rc<Session>, String> {
        if !self.reinstall.paths.contains(entry) {
            return Err("no admitted dedicated path".into());
        }
        let live = self
            .sessions
            .iter()
            .find(|s| s.identity == session)
            .ok_or("rendering session ended")?;
        self.check_current_session(live)?;
        if live.bound_set != [entry] {
            return Err("dedicated reset binding".into());
        }
        Ok(live.clone())
    }
    pub async fn approve_reinstall(&mut self, approval: Approval) -> Result<u64, String> {
        self.dedicated_session(&approval.session, &approval.entry)?;
        if approval.modes != self.standing_modes(&approval.entry) {
            return Err("reinstall modes changed".into());
        }
        let n = self.next;
        self.reinstall_record(Record::Approve(approval)).await?;
        Ok(n)
    }
    /// Adapter entry: call only after the original rescue activation was dispatched.
    pub async fn dedicated_activation(
        &mut self,
        session: &str,
        entry: &str,
    ) -> Result<u64, String> {
        self.dedicated_session(session, entry)?;
        let n = self.next;
        self.reinstall_record(Record::Activation {
            entry: entry.into(),
        })
        .await?;
        Ok(n)
    }
    /// Adapter entry: journal the actual newest activation read, even when it does not confirm.
    pub async fn dedicated_activation_read(
        &mut self,
        session: &str,
        entry: &str,
        activation: u64,
        confirmed: bool,
    ) -> Result<u64, String> {
        self.dedicated_session(session, entry)?;
        let n = self.next;
        self.reinstall_record(Record::Read {
            entry: entry.into(),
            activation,
            confirmed,
        })
        .await?;
        Ok(n)
    }
    pub async fn withdraw_reinstall(
        &mut self,
        approval: u64,
        reset: &str,
        entry: &str,
    ) -> Result<(), String> {
        let a = self.reinstall.matching(approval, reset, entry)?;
        self.dedicated_session(&a.session, entry)?;
        self.reinstall_record(Record::Withdraw {
            approval,
            reset: reset.into(),
            entry: entry.into(),
        })
        .await
    }
    /// Durable reset boundary, under the same Store owner and normal typed barrier. An adapter
    /// must recheck `dedicated_reset_current` immediately before its actual transport send.
    pub async fn dispatch_reinstall(
        &mut self,
        approval: u64,
        reset: &str,
        entry: &str,
        read: u64,
    ) -> Result<PendingReset, String> {
        let a = self.reinstall.matching(approval, reset, entry)?.clone();
        let live = self.dedicated_session(&a.session, entry)?;
        let ticket = self.authority.continuation()?;
        let request = reinstall_request(&a);
        self.check_operation(&request)
            .map_err(|e| format!("{e:?}"))?;
        let intent = self
            .dispatch
            .prepare(self.next, &request)
            .map_err(|e| format!("{e:?}"))?;
        self.reinstall_record(Record::Dispatch {
            approval,
            reset: reset.into(),
            read,
            intent: Box::new(intent.clone()),
        })
        .await?;
        ticket.check()?;
        self.check_current_session(&live)?;
        Ok(PendingReset {
            intent: intent.clone(),
            approval,
            live,
            ticket,
            sent: std::cell::Cell::new(false),
            standing: self
                .dispatch
                .standing_for(&intent.resource)
                .map(|d| d.number),
        })
    }
    pub fn dedicated_reset_current(&self, pending: &PendingReset) -> Result<(), String> {
        pending.ticket.check()?;
        self.check_current_session(&pending.live)?;
        if self.failed.is_some() || pending.sent.get() {
            return Err("failed writer or possibly transmitted reset".into());
        }
        if pending.standing
            != self
                .dispatch
                .standing_for(&pending.intent.resource)
                .map(|d| d.number)
            || self
                .dispatch
                .unresolved(&pending.intent.resource)
                .iter()
                .any(|id| *id != pending.intent.call)
        {
            return Err("reset holdings or references changed".into());
        }
        let approval = pending.approval;
        let intent = &pending.intent;
        let a = self
            .reinstall
            .approvals
            .get(&approval)
            .ok_or("unknown approval")?;
        self.dedicated_session(&a.session, &a.entry)?;
        if self.reinstall.dispatched.get(&approval) != Some(&intent.call)
            || self
                .dispatch
                .typed_calls
                .get(&intent.call)
                .is_none_or(|c| c.intent != *intent)
            || self.reinstall.withdrawn.contains_key(&approval)
        {
            return Err("not the original dispatched reset".into());
        }
        pending.sent.set(true);
        Ok(())
    }
    async fn reinstall_record(&mut self, record: Record) -> Result<(), String> {
        let mut next = self.reinstall.clone();
        next.apply(self.next, &record)?;
        let mut dispatch = self.measured_dispatch_copy();
        let mut pins = None;
        if let Record::Dispatch { intent, .. } = &record {
            dispatch.operation_intent(self.next, intent.as_ref().clone())?;
            pins = Some(self.pins_reinstalling(intent)?);
        }
        self.commit(&Event::DedicatedReinstall(record)).await?;
        self.pins = pins.unwrap_or_else(|| self.pins.clone());
        self.reinstall = next;
        self.dispatch = dispatch;
        Ok(())
    }
    pub(super) fn replay_reinstall(&mut self, n: u64, record: &Record) -> Result<(), String> {
        if let Record::Approve(a) = record
            && (!self.dispatch.approved_entries.contains_key(&a.entry)
                || !self.exposure_ledger.iter().any(|e| {
                    e.session == a.session
                        && e.bound_set.len() == 1
                        && e.bound_set[0].machine == a.entry
                }))
        {
            return Err("reinstall approval has no original bound entry/session".into());
        }
        self.reinstall.apply(n, record)?;
        if let Record::Dispatch { intent, .. } = record {
            self.pins = self.pins_reinstalling(intent)?;
            self.dispatch.operation_intent(n, intent.as_ref().clone())?;
        }
        Ok(())
    }
    /// The host pins once the approved destructive reset leaves: the old installation's pin holds
    /// no longer.
    fn pins_reinstalling(&self, intent: &OperationIntent) -> Result<crate::pins::Book, String> {
        let Resource::Entry(entry) = &intent.resource else {
            return Err("dedicated reset resource".into());
        };
        let approved = self.dispatch.approved_entries.get(entry);
        let approved = approved.ok_or("dedicated reset names no approved entry")?;
        Ok(self.pins.reinstalling(entry, &approved.approved.identity))
    }
    pub fn reinstall_approvals(&self) -> Value {
        self.reinstall_view(true).into()
    }

    pub(super) fn reinstall_report(&self) -> (Vec<Value>, usize) {
        (self.reinstall_view(false), self.reinstall.approvals.len())
    }

    fn reinstall_view(&self, include_history: bool) -> Vec<Value> {
        let verified = self.authority.verification();
        let mut latest = BTreeSet::new();
        let mut rows: Vec<_> =
            self.reinstall
                .approvals
                .iter()
                .rev()
                .filter_map(|(id, a)| {
                    let state = if self.reinstall.dispatched.contains_key(id) {
                        "dispatched"
                    } else if self.reinstall.withdrawn.contains_key(id) {
                        "withdrawn"
                    } else if verified
                        && self
                            .stored_session(&a.session)
                            .is_some_and(|s| !s.ended.get())
                    {
                        "standing"
                    } else {
                        "no longer usable"
                    };
                    let current = include_history || latest.insert(&a.entry);
                    (current || state == "standing").then(|| json!({
                "approval": id, "reset": a.reset, "entry": a.entry, "session": a.session,
                "facts": a.facts, "state": state, "withdrawal_offer": state == "standing",
            }))
                })
                .collect();
        rows.reverse();
        rows
    }
}
fn reinstall_request(a: &Approval) -> Request {
    let approved = OperationApproval {
        receipt_binding: None,
        restated_modes: a.modes.clone(),
        resource: Resource::Entry(a.entry.clone()),
        target: Target::Entry(a.entry.clone()),
        operation: Operation::Reinstall,
        session: a.session.clone(),
        requester: Requester::Operator,
        facts: a.facts.clone(),
    };
    Request {
        receipt_binding: None,
        target: approved.target.clone(),
        operation: approved.operation,
        session: a.session.clone(),
        requester: approved.requester,
        read_route: None,
        facts: a.facts.clone(),
        approved: Some(approved),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
