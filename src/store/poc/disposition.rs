//! Owner admission and journal-prefix projection of a pending unknown outcome.
use super::*;
use crate::dispatch::{CallState, Continuation, DispositionRecord};
use crate::jobs::{Record as JobRecord, State};

pub(crate) const UNSENT_RERUN: &str = "Farseed has not sent this command yet, so It already ran is not available; Resume sends it once.";
pub(crate) const LOOK_FIRST: &str = "The page could not establish whether this command ran. Check the machine before deciding whether to run it again.";
const RECORDED: &str = "The machine has no usable result for this command, so Farseed recorded its outcome as unknown by itself and did not run it again. It may have run, run in part, or not run.";

enum RerunRefusal {
    Reason(String),
    CommandDifference { recorded: String, current: String },
}

impl From<String> for RerunRefusal {
    fn from(reason: String) -> Self {
        Self::Reason(reason)
    }
}

pub(in crate::store) struct TaskPageDisposition {
    confirmation: Confirmation,
    rerun_refusal: Option<RerunRefusal>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub task: String,
    pub revision: u64,
    pub session: String,
    pub machine: String,
    pub pending: Pending,
    pub observation: u64,
    pub read: State,
    pub standing: Option<Standing>,
    pub remaining: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Standing {
    pub number: u64,
    pub continuation: Continuation,
    pub calls: Vec<u64>,
}
impl From<&DispositionRecord> for Standing {
    fn from(record: &DispositionRecord) -> Self {
        Self {
            number: record.number,
            continuation: record.disposition.continuation,
            calls: record.disposition.calls.clone(),
        }
    }
}

impl Task {
    pub(super) fn record_command_as_run(&mut self, obligation: u64) -> Result<(), String> {
        let index = self
            .unmet_commands
            .iter()
            .position(|command| command.created == obligation)
            .ok_or("This command obligation is no longer available; nothing was sent.")?;
        self.commands_recorded_as_run
            .push(self.unmet_commands.remove(index));
        self.reconcile_command_findings();
        Ok(())
    }

    pub(super) fn reconcile_command_findings(&mut self) {
        self.findings.retain(|finding| {
            finding.field != crate::delivery::FieldId::UnmetCommand
                || self
                    .unmet_commands
                    .iter()
                    .chain(&self.recovery_commands)
                    .any(|command| finding.obligation == Some(command.created))
        });
    }

    pub(super) fn rerun_proposed(&self) -> bool {
        self.proposal
            .as_ref()
            .is_some_and(|proposal| proposal.call_id.starts_with("$rerun:"))
    }

    pub(super) fn restart_checks(&mut self) {
        self.proposal = None;
        for report in &mut self.reports {
            if matches!(report.status.as_str(), "queued" | "attempted") {
                report.status = "not run".into();
                report.excerpt = "Complete re-check schedules only harness reads".into();
            }
        }
        self.previous_reads
            .push(std::mem::take(&mut self.verification));
        self.verdict = None;
        self.requesting = false;
        self.active();
    }

    fn ai_command(&self) -> Option<(&str, &str)> {
        self.proposal.as_ref()?.ai_command()
    }

    fn recoverable_command(&self, read: State, continuation: Continuation) -> Option<(&str, &str)> {
        if continuation == Continuation::AsIfNotDone
            && matches!(read, State::Incomplete | State::Ended)
            && self.template.is_none()
            && !self.rerun_proposed()
        {
            self.ai_command()
        } else {
            None
        }
    }

    /// The one-press choice applies only to an AI exec, never a harness read/report.
    fn missing_command(&self, read: State) -> bool {
        self.status == Status::Paused
            && read == State::Missing
            && self.proposal.as_ref().is_some_and(|proposal| {
                matches!(proposal.tool, Tool::Exec { .. })
                    && proposal.check.is_none()
                    && proposal.report.is_none()
                    && !proposal.call_id.starts_with('$')
            })
    }

    pub(crate) fn pending_ai_key_placement(&self) -> bool {
        self.pending.is_some()
            && self
                .proposal
                .as_ref()
                .is_some_and(|proposal| matches!(proposal.tool, Tool::RequestAiKey { .. }))
    }

    pub(crate) fn disposed_ai_key(&self, call_id: &str) -> bool {
        self.completed.iter().any(|(id, tool, result)| {
            id == call_id
                && matches!(tool, Tool::RequestAiKey { .. })
                && result["content"]["outcome"] == "unknown"
                && result["content"]["disposition"].is_u64()
        })
    }

    pub fn disposed_check(&self, check: &Verification) -> bool {
        check.exit_status.is_none()
            && self.completed.iter().any(|(_, _, result)| {
                result["content"]["job"] == check.job
                    && result["content"]["outcome"] == "unknown"
                    && result["content"]["disposition"].is_u64()
            })
    }
}

impl<S: Storage> Store<S> {
    fn disposition_read(&self, task: &Task) -> Result<&crate::jobs::Report, String> {
        let pending = task
            .pending
            .as_ref()
            .ok_or("disposition requires a pending call")?;
        let call = self
            .dispatch
            .calls
            .get(&pending.call)
            .ok_or("pending call is absent")?;
        if call.intent.machine != task.machine
            || call.intent.job.as_ref() != Some(&pending.job)
            || !matches!(call.state, CallState::Unresolved)
        {
            return Err("pending call is settled or its machine/job differs".into());
        }
        let report = self
            .poc_committed(pending)
            .ok_or("pending job has no committed read")?;
        let number = report.number.ok_or("pending read was not committed")?;
        if task
            .inspection_record
            .is_some_and(|inspection| number <= inspection)
        {
            return Err("latest inspection has no eligible committed read".into());
        }
        if !matches!(
            report.state,
            State::Missing | State::Incomplete | State::Ended
        ) {
            return Err("latest committed read is not missing, incomplete or ended".into());
        }
        let (machine, command) = match &report.evidence.record {
            JobRecord::Missing => (None, None),
            JobRecord::Incomplete { machine, command } => (machine.as_ref(), command.as_ref()),
            JobRecord::Present {
                machine, command, ..
            }
            | JobRecord::Background {
                machine, command, ..
            } => (Some(machine), Some(command)),
        };
        if machine.is_some_and(|m| *m != hex::encode(&task.machine))
            || command.is_some_and(|c| *c != call.intent.command)
        {
            return Err("committed read names a foreign machine or mismatched command".into());
        }
        Ok(report)
    }

    pub fn poc_disposition_offer(&self, id: &str, session: &str) -> Result<Confirmation, String> {
        if let Some(why) = &self.failed {
            return Err(why.clone());
        }
        let task = self.poc_task(id)?;
        self.check_task_session(&task, session)?;
        self.poc_authority(id, session)?;
        crate::poc::run::check_raise(id)?;
        #[cfg(target_arch = "wasm32")]
        if crate::harness::inspection_active(session) {
            return Err("collection or wait is active for this session".into());
        }
        self.disposition_confirmation(&task)
    }

    // Prefix-only checks also run on replay, without requiring live session keys.
    fn disposition_confirmation(&self, task: &Task) -> Result<Confirmation, String> {
        if task.status != Status::Paused {
            return Err("disposition requires a paused task".into());
        }
        self.confirmation(task)
    }

    fn confirmation(&self, task: &Task) -> Result<Confirmation, String> {
        let standing = self
            .dispatch
            .standing
            .get(&task.machine)
            .map(Standing::from);
        if let Some(standing) = &standing
            && standing.continuation.destructive()
        {
            return Err(format!(
                "standing disposition {} is {:?}; this control cannot replace it",
                standing.number, standing.continuation
            ));
        }
        let pending = task
            .pending
            .clone()
            .ok_or("disposition requires a pending call")?;
        let read = self.disposition_read(task)?;
        Ok(Confirmation {
            task: task.id.clone(),
            revision: task.revision,
            session: task.start_session.clone(),
            machine: task.machine.clone(),
            observation: read.number.expect("committed read"),
            read: read.state,
            standing,
            remaining: self
                .dispatch
                .unresolved(&crate::dispatch::Resource::Entry(task.machine.clone()))
                .into_iter()
                .filter(|call| *call != pending.call)
                .collect(),
            pending,
        })
    }

    pub async fn poc_dispose(
        &mut self,
        confirmation: &Confirmation,
        continuation: Continuation,
    ) -> Result<Task, String> {
        if continuation.destructive() {
            return Err("only continuing assumptions are offered".into());
        }
        let current = self.poc_disposition_offer(&confirmation.task, &confirmation.session)?;
        if &current != confirmation {
            return Err("stale disposition confirmation: task, read or standing disposition changed; review the card again".into());
        }
        let disposition = Disposition {
            machine: confirmation.machine.clone(), calls: vec![confirmation.pending.call], continuation,
            uncertainty: "The owner accepted an unknown outcome; the earlier command may arrive or run late, overlap later commands, and the page will never show it.".into(),
        };
        let original = self.poc_task(&confirmation.task)?;
        if continuation == Continuation::AsIfNotDone && original.missing_command(confirmation.read)
        {
            let record = self
                .prepare_rerun(&original, confirmation, disposition, None)
                .map_err(|refusal| match refusal {
                    RerunRefusal::Reason(reason) => reason,
                    RerunRefusal::CommandDifference { recorded, current } => {
                        let held = self.held_credentials();
                        Self::command_difference_with(&recorded, &current, &|value| {
                            self.protect_value_with(
                                &value,
                                held.as_ref().map_err(Clone::clone)?,
                                true,
                                false,
                            )
                        })
                    }
                })?;
            let number = self.commit(&Event::Poc(record.clone())).await?;
            self.apply_poc(number, &record)
                .expect("validated rerun applies after commit");
            return self.poc_task(&confirmation.task);
        }
        if original
            .recoverable_command(confirmation.read, continuation)
            .is_some()
        {
            let record = Record::RecoverCommand {
                confirmation: confirmation.clone(),
                disposition,
            };
            self.project_poc(self.next, &record)?;
            self.poc_record_safe(&record)?;
            let number = self.commit(&Event::Poc(record.clone())).await?;
            self.apply_poc(number, &record)
                .expect("validated command recovery applies after commit");
            return self.poc_task(&confirmation.task);
        }
        let report = self.dispose(disposition).await?;
        if !matches!(report, DispositionReport::Accepted { .. }) {
            return Err("disposition refused; pending call remains held".into());
        }
        self.poc_task(&confirmation.task)
    }

    pub(super) fn project_recover_command(
        &self,
        number: u64,
        confirmation: &Confirmation,
        disposition: &Disposition,
    ) -> Result<Task, String> {
        let original = self.poc_task(&confirmation.task)?;
        let (machine, command) = original
            .recoverable_command(confirmation.read, disposition.continuation)
            .ok_or("disposition has no eligible command to recover")?;
        if self.disposition_confirmation(&original)? != *confirmation
            || disposition.machine != original.machine
            || disposition.calls != [confirmation.pending.call]
            || !matches!(
                self.dispatch.check_disposition(number, disposition),
                DispositionReport::Accepted { .. }
            )
        {
            return Err("stale or duplicate command recovery disposition".into());
        }
        let mut task = self
            .project_disposition_of(number, disposition, Some(&original.id), None)?
            .pop()
            .ok_or("command recovery disposition did not settle its pending task")?;
        task.recovery_commands.push(UnmetCommand {
            created: number,
            call: confirmation.pending.call,
            machine: machine.into(),
            command: command.into(),
        });
        Ok(task)
    }

    /// Only a free-form AI exec whose launch was sent; everything else keeps today's card.
    fn page_decides(&self, task: &Task) -> bool {
        task.template.is_none()
            && task.ai_command().is_some()
            && task.pending.as_ref().is_some_and(|pending| {
                self.dispatch
                    .launches
                    .get(&pending.call)
                    .is_none_or(|fence| fence.attempted || fence.resent)
            })
    }

    /// The committed read and its record when the last collection read the pending job itself
    /// and found no usable result, with nothing else holding the machine.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn poc_no_result(&self, task: &Task, reports: &[Value]) -> Option<(u64, JobRecord)> {
        let pending = task.pending.as_ref()?;
        let read = reports
            .iter()
            .rev()
            .find(|report| report["call"] == pending.call)?;
        if read["job"].as_str() != Some(pending.job.as_str())
            || [
                "failed",
                "not_read",
                "connection_lost",
                "not_journaled",
                "historical",
            ]
            .iter()
            .any(|flag| read[*flag] == true)
            || (!task.waiting_for_verification()
                && (!self.page_decides(task)
                    || self
                        .dispatch
                        .unresolved(&crate::dispatch::Resource::Entry(task.machine.clone()))
                        != [pending.call]))
        {
            return None;
        }
        let report = self.disposition_read(task).ok()?;
        let number = report.number?;
        (read["number"].as_u64() == Some(number)).then(|| (number, report.evidence.record.clone()))
    }

    /// The card a page-made disposition would replace; also what unlock reads again first.
    pub(super) fn unknown_confirmation(&self, task: &Task) -> Result<Confirmation, String> {
        if !self.page_decides(task) {
            return Err("the operator decides this outcome".into());
        }
        let confirmation = self.confirmation(task)?;
        if !confirmation.remaining.is_empty() {
            return Err("other unresolved commands hold the machine".into());
        }
        Ok(confirmation)
    }

    /// Under the card's own checks; Ok(None) keeps the card. Nothing is sent to the machine.
    pub async fn poc_dispose_unknown(
        &mut self,
        task: &Task,
        observation: u64,
    ) -> Result<Option<Task>, String> {
        let current = self.poc_task(&task.id)?;
        let Ok(confirmation) = self.unknown_confirmation(&current) else {
            return Ok(None);
        };
        if current.revision != task.revision
            || confirmation.observation != observation
            || self
                .check_task_session(&current, &current.start_session)
                .is_err()
            || self
                .poc_authority(&current.id, &current.start_session)
                .is_err()
        {
            return Ok(None);
        }
        let record = Record::DisposeUnknown {
            disposition: Disposition {
                machine: confirmation.machine.clone(),
                calls: vec![confirmation.pending.call],
                continuation: Continuation::AsIfNotDone,
                uncertainty: RECORDED.into(),
            },
            confirmation,
        };
        self.project_poc(self.next, &record)?;
        self.poc_record_safe(&record)?;
        let number = self.commit(&Event::Poc(record.clone())).await?;
        self.apply_poc(number, &record)
            .expect("validated unknown outcome applies after commit");
        self.poc_task(&task.id).map(Some)
    }

    /// Replay checks the confirmation against the prior state, as the rerun does.
    pub(super) fn project_dispose_unknown(
        &self,
        number: u64,
        confirmation: &Confirmation,
        disposition: &Disposition,
    ) -> Result<Task, String> {
        let original = self.poc_task(&confirmation.task)?;
        if self.unknown_confirmation(&original)? != *confirmation
            || disposition.machine != original.machine
            || disposition.calls != [confirmation.pending.call]
            || disposition.continuation != Continuation::AsIfNotDone
            || !matches!(
                self.dispatch.check_disposition(number, disposition),
                DispositionReport::Accepted { .. }
            )
        {
            return Err("stale or duplicate unknown outcome".into());
        }
        let mut tasks =
            self.project_disposition_of(number, disposition, Some(&original.id), None)?;
        if tasks.len() != 1 || tasks[0].id != original.id {
            return Err("unknown outcome must settle exactly its pending task".into());
        }
        let mut task = tasks.pop().expect("one task");
        let outcome = &mut task.completed.last_mut().expect("disposed step").2["content"];
        outcome["automatic"] = true.into();
        outcome["look_first"] = LOOK_FIRST.into();
        Ok(task)
    }

    /// The view and writer use the same refusal checks; a stale card grants nothing.
    fn prepare_rerun(
        &self,
        original: &Task,
        confirmation: &Confirmation,
        disposition: Disposition,
        mut report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<Record, RerunRefusal> {
        let projected = self.project_rerun_with(
            self.next,
            confirmation,
            &disposition,
            true,
            report.as_deref_mut(),
        )?;
        let record = Record::Rerun {
            confirmation: confirmation.clone(),
            disposition,
            track_command: true,
        };
        let proposal = projected.proposal.as_ref().expect("rerun proposal");
        if let Some(origin) = projected.block_origins.get(&proposal.call_id) {
            use crate::poc::inference;
            let (resolved, _) =
                inference::resolve_task_block_with(self, original, origin, |value| {
                    if let Some(report) = report.as_deref_mut() {
                        report.check(|held| {
                            let protected = self.protect_value_with(value, held, false, false)?;
                            inference::protect_inference_json(protected, |bytes| {
                                crate::redaction::redact(bytes, &[], held)
                            })
                        }).is_ok_and(|safe| safe == *value)
                    } else {
                        inference::safe(self, value, &[])
                    }
                }).map_err(
                    |why| -> String { match why.as_str() {
                        "only the current step's blocks can run" =>
                            "Cannot run it again: the task has moved to another step.".into(),
                        "Recovery has not been sent for this task" =>
                            "Cannot run it again: this recovery command is no longer available for the task.".into(),
                        _ => "Cannot run it again: the page cannot safely reconstruct this saved command from the current task setup.".into(),
                    } },
                )?;
            if resolved != proposal.tool {
                let Tool::Exec {
                    command: recorded, ..
                } = &proposal.tool
                else {
                    unreachable!("rerun exec")
                };
                let Tool::Exec {
                    command: current, ..
                } = &resolved
                else {
                    unreachable!("resolved block exec")
                };
                return Err(RerunRefusal::CommandDifference {
                    recorded: recorded.clone(),
                    current: current.clone(),
                });
            }
        }
        // The tool's authority check can retire holdings before its exact scan.
        self.poc_tool_with(
            &projected.id,
            &projected.start_session,
            &proposal.tool,
            report.as_deref_mut(),
        )?;
        self.poc_record_safe_with(&record, report.as_deref_mut())?;
        self.poc_safe_with(proposal, report)?;
        Ok(record)
    }

    fn command_difference_with(
        recorded: &str,
        current: &str,
        protect: &impl Fn(Value) -> Result<Value, String>,
    ) -> String {
        let protected = protect(json!([recorded, current]));
        let Ok(protected) = protected else {
            return "Cannot run it again: the command has changed. Recorded and current command summaries were withheld for protection. Nothing will be sent.".into();
        };
        let recorded = protected[0].as_str().expect("protected string");
        let current = protected[1].as_str().expect("protected string");
        let difference = recorded
            .bytes()
            .zip(current.bytes())
            .position(|(old, new)| old != new)
            .unwrap_or(recorded.len().min(current.len()));
        let start = difference.saturating_sub(40);
        let excerpt = |command: &str| {
            let mut start = start.min(command.len());
            while !command.is_char_boundary(start) {
                start -= 1;
            }
            format!(
                "from byte {start}: {}",
                Self::command_summary_with(&command[start..], protect)
            )
        };
        format!(
            "Cannot run it again: the command has changed. Recorded ({}). Current ({}). Nothing will be sent.",
            excerpt(recorded),
            excerpt(current),
        )
    }

    pub(super) fn command_summary(&self, command: &str) -> String {
        let held = self.held_credentials();
        Self::command_summary_with(command, &|value| {
            self.protect_value_with(&value, held.as_ref().map_err(Clone::clone)?, true, false)
        })
    }

    fn command_summary_with(
        command: &str,
        protect: &impl Fn(Value) -> Result<Value, String>,
    ) -> String {
        // Protect before cutting, then protect the newly exposed boundary as well.
        let summary = protect(json!(command)).and_then(|safe| {
            let text = safe.as_str().ok_or("command summary encoding")?;
            let mut summary: String = text.chars().take(160).collect();
            if summary.len() < text.len() {
                summary.push('…');
            }
            protect(json!(summary))
        });
        summary
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "[command summary withheld]".into())
    }

    /// This small record is the durable link: its own number is the disposition,
    /// and $rerun:<number>:<old call> is the only proposal it can create.
    /// Repeating it on append or replay fails against the original pending prefix.
    pub(super) fn project_rerun(
        &self,
        number: u64,
        confirmation: &Confirmation,
        disposition: &Disposition,
        track_command: bool,
    ) -> Result<Task, String> {
        self.project_rerun_with(number, confirmation, disposition, track_command, None)
    }

    fn project_rerun_with(
        &self,
        number: u64,
        confirmation: &Confirmation,
        disposition: &Disposition,
        track_command: bool,
        report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<Task, String> {
        let original = self.poc_task(&confirmation.task)?;
        if !original.missing_command(confirmation.read)
            || self.disposition_confirmation(&original)? != *confirmation
            || disposition.machine != original.machine
            || disposition.calls != [confirmation.pending.call]
            || disposition.continuation != Continuation::AsIfNotDone
            || !matches!(
                self.dispatch.check_disposition(number, disposition),
                DispositionReport::Accepted { .. }
            )
        {
            return Err("stale or duplicate command rerun".into());
        }
        if original.steps >= original.limits.steps {
            return Err("Cannot run it again: step limit reached; raise limits first.".into());
        }
        let old = original.proposal.as_ref().expect("AI exec checked");
        let mut tasks = self.project_disposition_of(number, disposition, None, report)?;
        if tasks.len() != 1 || tasks[0].id != original.id {
            return Err("rerun disposition must replace exactly its pending task".into());
        }
        let mut task = tasks.pop().expect("one task");
        if track_command {
            let (machine, command) = original.ai_command().expect("AI exec checked");
            task.unmet_commands.push(UnmetCommand {
                created: number,
                call: confirmation.pending.call,
                machine: machine.into(),
                command: command.into(),
            });
        }
        let call_id = format!("$rerun:{number}:{}", confirmation.pending.call);
        if task.completed.iter().any(|(id, _, _)| id == &call_id)
            || task.block_origins.contains_key(&call_id)
        {
            return Err("duplicate command rerun".into());
        }
        if let Some(origin) = original.block_origins.get(&old.call_id) {
            task.block_origins.insert(call_id.clone(), origin.clone());
        }
        task.proposal = Some(Proposal {
            call_id,
            tool: old.tool.clone(),
            check: None,
            report: None,
        });
        task.steps += 1;
        Ok(task)
    }

    fn add_retirement_outcome(&self, task: &Task, value: &mut Value) {
        if !task.ended()
            && let Some(retirement) = self.ai_key_retirements_for(task)
            && crate::poc::key_renewal::checked(task)
        {
            use crate::store::ai_keys::RetirementState;
            value["ai_key_retirement"] = json!(retirement.state);
            value["ai_key_retirement_message"] = json!(match retirement.state {
                RetirementState::Needed | RetirementState::Pending =>
                    crate::poc::key_renewal::RETIRE_PENDING,
                RetirementState::Failed => crate::poc::key_renewal::RETIRE_FAILED,
                RetirementState::Revoked =>
                    "The old key was revoked. Its file still needs removal. Resume collects any recorded removal job before continuing.",
            });
        }
    }

    pub(in crate::store) fn poc_task_summary_view(&self, task: &Task) -> Value {
        let mut value = task.summary_view();
        if crate::poc::key_renewal::is_renewal(task) {
            self.add_retirement_outcome(task, &mut value);
        }
        value
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn poc_task_view(&self, task: &Task) -> Value {
        self.poc_task_page_view(task).expect("fixture page view")
    }

    #[cfg(any(target_arch = "wasm32", feature = "history-bench"))]
    pub(crate) fn poc_task_details_view(&self, id: &str) -> Result<Value, String> {
        let task = self.poc.get(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        self.poc_task_page_view(task)
    }

    #[cfg(any(test, target_arch = "wasm32", feature = "history-bench"))]
    fn poc_task_page_view(&self, task: &Task) -> Result<Value, String> {
        let mut protection = crate::store::ReportProtection::new(self);
        let mut value =
            protection.check(|held| task.page_view(&Self::protect_task_excerpts(held)))?;
        let disposition = self.prepare_task_page_disposition(task, &mut protection);
        self.add_task_page_controls(task, &mut value, disposition, &mut protection);
        Ok(value)
    }

    /// One credential set for every stream excerpt it is applied to.
    pub(in crate::store) fn protect_task_excerpts<'a>(
        held: &'a crate::redaction::Held<'_>,
    ) -> impl Fn(&str, usize) -> Result<String, String> + 'a {
        let longest_match = held.longest_match();
        move |text: &str, cut| {
            let safe = crate::redaction::redact_publication_prefix(
                text.as_bytes(),
                cut,
                longest_match,
                held,
            )?;
            Ok(String::from_utf8_lossy(safe.as_bytes()).into_owned())
        }
    }

    /// Run authority checks outside the short-lived borrows used for credential scans.
    pub(in crate::store) fn prepare_task_page_disposition(
        &self,
        task: &Task,
        protection: &mut ReportProtection<'_, S>,
    ) -> Option<Result<TaskPageDisposition, String>> {
        let renewal = crate::poc::key_renewal::is_renewal(task);
        if task.status != Status::Paused
            || task.pending.is_none()
            || (renewal && !task.pending_ai_key_placement())
        {
            return None;
        }
        Some(self.poc_disposition_offer(&task.id, &task.start_session).map(|confirmation| {
            let rerun_refusal = if task.missing_command(confirmation.read) {
                let disposition = Disposition {
                    machine: confirmation.machine.clone(),
                    calls: vec![confirmation.pending.call],
                    continuation: Continuation::AsIfNotDone,
                    uncertainty: "The owner accepted an unknown outcome; the earlier command may arrive or run late, overlap later commands, and the page will never show it.".into(),
                };
                self.prepare_rerun(task, &confirmation, disposition, Some(protection)).err()
            } else {
                None
            };
            TaskPageDisposition { confirmation, rerun_refusal }
        }))
    }

    pub(in crate::store) fn add_task_page_controls(
        &self,
        task: &Task,
        value: &mut Value,
        disposition: Option<Result<TaskPageDisposition, String>>,
        protection: &mut crate::store::ReportProtection<'_, S>,
    ) {
        if let Some(disposition) = disposition {
            match disposition {
                Ok(TaskPageDisposition {
                    confirmation,
                    rerun_refusal,
                }) => {
                    if task.missing_command(confirmation.read) {
                        value["rerun_refusal"] = rerun_refusal.map_or(Value::Null, |refusal| {
                            protection.check(|held| {
                                let protect = |value| self.protect_value_with(&value, held, true, false);
                                let why = match refusal {
                                    RerunRefusal::Reason(reason) => reason,
                                    RerunRefusal::CommandDifference { recorded, current } => {
                                        Self::command_difference_with(&recorded, &current, &protect)
                                    }
                                };
                                protect(json!(why))
                            }).unwrap_or_else(|_| {
                                json!(
                                    "Cannot run it again: the reason could not be safely displayed."
                                )
                            })
                        });
                    }
                    value["disposition_offer"] =
                        serde_json::to_value(confirmation).expect("confirmation serializes");
                    value["rerun_unsent"] = self.rerun_unsent(task).into();
                }
                Err(why) => value["disposition_refusal"] = why.into(),
            }
        }
        if crate::poc::key_renewal::is_renewal(task) {
            self.add_retirement_outcome(task, value);
            return;
        }
        #[cfg(any(target_arch = "wasm32", all(test, feature = "history-bench")))]
        if task.awaiting_operator() {
            let display = task
                .proposal
                .as_ref()
                .and_then(|proposal| crate::poc::question::display(&proposal.tool));
            Self::add_operator_question(value, display, |display| {
                protection.check(|held| self.protect_value_with(display, held, false, false))
            });
        }
        value["acknowledgeable_commands"] = json!(
            task.unmet_commands
                .iter()
                .filter(|command| self.command_acknowledgment_available(task, command))
                .map(|command| command.created)
                .collect::<Vec<_>>()
        );
        value["disposed_check_retry"] = task
            .verification
            .iter()
            .any(|check| task.disposed_check(check))
            .into();
        #[cfg(target_arch = "wasm32")]
        {
            value["cycle_timings"] = crate::poc::timings::view(&task.id);
            value["reply_tools"] = crate::poc::timings::reply_tools(&task.id);
            if task.requesting
                && !task.ended()
                && !self.ended_sessions.contains(&task.start_session)
                && let Some((revision, why)) = self.poc_reconciliation_failures.get(&task.id)
                && *revision == task.revision
            {
                value["status"] = "paused".into();
                value["pause_reason"] = why.clone().into();
            }
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(super) fn add_operator_question(
        value: &mut Value,
        display: Option<Value>,
        protect: impl FnOnce(&Value) -> Result<Value, String>,
    ) {
        if let Some(display) =
            display.filter(|display| protect(display).is_ok_and(|safe| safe == *display))
        {
            value["operator_question"] = display;
        } else {
            value["proposal"] = Value::Null;
            value["status"] = "paused".into();
            value["pause_reason"] =
                "The operator question was withheld because its display could not be protected."
                    .into();
        }
    }

    pub(super) fn command_obligation_met(&self, task: &Task, command: &UnmetCommand) -> bool {
        self.command_obligation_calls(task, command).any(|id| {
            self.dispatch
                .terminal_number(id)
                .is_some_and(|number| number > command.created)
                || self.dispatch.calls.get(&id).is_some_and(|call| {
                    matches!(call.state, CallState::Background { observation } if observation > command.created)
                })
        })
    }

    /// A moved-on playbook can leave a real obligation that repair cannot repeat
    /// by name. Offer the escape only after done, with all commands settled.
    pub(super) fn command_acknowledgment_available(
        &self,
        task: &Task,
        command: &UnmetCommand,
    ) -> bool {
        if task.status != Status::Paused
            || task.pause_reason.as_deref() != Some(crate::poc::completion::FINDINGS)
            || !task.verifying
            || task.pending.is_some()
            || task.proposal.is_some()
            || self.command_obligation_met(task, command)
            || !task.findings.iter().any(|finding| {
                finding.obligation == Some(command.created)
                    && finding.field == crate::delivery::FieldId::UnmetCommand
            })
        {
            return false;
        }
        let origin = task
            .completed
            .iter()
            .find(|(_, _, output)| output["content"]["call"].as_u64() == Some(command.call))
            .and_then(|(id, _, _)| task.block_origins.get(id));
        let Some(origin) = origin else {
            return false;
        };
        // Match the state Resume's RepairFindings will give to the resolver.
        let mut repair = task.clone();
        repair.verifying = false;
        crate::poc::template::CONTROL_CENTER
            .block(
                &repair,
                self.poc_needs_declaration(&task.machine),
                origin.step,
                &origin.block,
            )
            .is_err()
    }

    fn command_obligation_calls<'a>(
        &'a self,
        task: &'a Task,
        command: &'a UnmetCommand,
    ) -> impl Iterator<Item = u64> + 'a {
        task.completed
            .iter()
            .filter_map(|(_, _, output)| output["content"]["call"].as_u64())
            .chain(task.pending.iter().map(|pending| pending.call))
            .filter(move |call| *call > command.created)
            .filter(move |id| {
                self.dispatch.calls.get(id).is_some_and(|call| {
                    call.intent.machine == command.machine
                        && call.intent.command == hex::encode(&command.command)
                })
            })
    }

    pub(super) fn command_obligation_finding(&self, command: &UnmetCommand) -> String {
        let summary = self.command_summary(&command.command);
        format!(
            "A command you chose to run again never ran: {}: {summary}. Resume lets the AI run it, or choose It already ran if you know it did.",
            command.machine,
        )
    }

    /// A pending product re-issue whose launch was prepared but never attempted has not been sent: Resume sends it
    /// once (the i55 first-send recovery). Until then "It already ran" is refused; "Let the AI decide" stays
    /// available, so a launch that can never be sent (e.g. a changed wrapper) still has a way on.
    pub(in crate::store) fn rerun_unsent(&self, task: &Task) -> bool {
        task.rerun_proposed()
            && task.pending.as_ref().is_some_and(|pending| {
                self.dispatch
                    .launches
                    .get(&pending.call)
                    .is_some_and(|fence| !fence.attempted && !fence.resent)
            })
    }

    /// Continuing assumptions never create obligations. Only a pending AI
    /// command recorded as run can clear existing obligations for its bytes.
    pub(in crate::store) fn project_command_disposition(
        &self,
        number: u64,
        disposition: &Disposition,
    ) -> Result<Vec<Task>, String> {
        if disposition.continuation == Continuation::AsIfDone
            && self.poc.values().any(|task| {
                task.pending
                    .as_ref()
                    .is_some_and(|pending| disposition.calls.contains(&pending.call))
                    && self.rerun_unsent(task)
            })
        {
            return Err(UNSENT_RERUN.into());
        }
        let mut tasks = self.project_disposition(number, disposition)?;
        if disposition.continuation != Continuation::AsIfDone {
            return Ok(tasks);
        }
        for task in &mut tasks {
            let original = self.poc.get(&task.id).expect("projected task");
            if let Some((machine, bytes)) = original.ai_command() {
                let recorded: Vec<_> = task
                    .unmet_commands
                    .iter()
                    .filter(|command| command.machine == machine && command.command == bytes)
                    .map(|command| command.created)
                    .collect();
                for obligation in recorded {
                    task.record_command_as_run(obligation)?;
                }
            }
        }
        Ok(tasks)
    }

    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) async fn test_pending_context(&mut self, kind: &str) -> Result<(), String> {
        let task = self
            .poc
            .values()
            .find(|task| task.status == Status::Paused && task.pending.is_some())
            .ok_or("paused fixture task")?
            .clone();
        let pending = task.pending.as_ref().expect("fixture pending");
        let command = self.dispatch.calls[&pending.call].intent.command.clone();
        let record = if kind == "incomplete" {
            crate::jobs::Record::Incomplete {
                machine: Some(hex::encode(&task.machine)),
                command: Some(command),
            }
        } else {
            crate::jobs::Record::Present {
                machine: hex::encode(&task.machine),
                command,
                boot: "earlier".into(),
                current_boot: "later".into(),
                pid: 12,
                alive: false,
                exit_status: None,
                stdout: String::new(),
                stderr: String::new(),
            }
        };
        self.job_evidence(&crate::jobs::Evidence {
            call: pending.call,
            job: pending.job.clone(),
            record,
        })
        .await?;
        if kind == "incomplete" {
            let mut calls = Vec::new();
            // Historical fixtures retain older overlapping calls without changing admission.
            for _ in 0..2 {
                let number = self.next;
                let intent = Intent {
                    call: number,
                    machine: task.machine.clone(),
                    command: hex::encode("earlier-command"),
                    approval: Some(crate::dispatch::Approval::HarnessPin {
                        machine: task.machine.clone(),
                        fingerprint: "fixture-pin".into(),
                    }),
                    job: Some(hex::encode(random::<24>()?)),
                    provenance: None,
                };
                self.commit(&Event::Intent(intent.clone())).await?;
                self.apply_intent(number, intent)?;
                calls.push(number);
            }
            self.dispose(Disposition {
                machine: task.machine,
                calls: vec![calls[0]],
                continuation: Continuation::AsIfDone,
                uncertainty: "Owner accepted an unknown outcome.".into(),
            })
            .await?;
        }
        Ok(())
    }

    /// No live authority or transient keys are needed to reconstruct committed history.
    pub(in crate::store) fn project_disposition(
        &self,
        number: u64,
        disposition: &Disposition,
    ) -> Result<Vec<Task>, String> {
        self.project_disposition_of(number, disposition, None, None)
    }

    fn project_disposition_of(
        &self,
        number: u64,
        disposition: &Disposition,
        only: Option<&str>,
        mut report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<Vec<Task>, String> {
        if disposition.continuation.destructive() {
            return Ok(Vec::new());
        }
        let mut projected = Vec::new();
        let tasks: Vec<&Task> = match only {
            Some(id) => self.poc.get(id).into_iter().collect(),
            None => self.poc.values().collect(),
        };
        for original in tasks.into_iter().filter(|task| {
            !task.ended()
                && !self.ended_sessions.contains(&task.start_session)
                && task.machine == disposition.machine
                && task
                    .pending
                    .as_ref()
                    .is_some_and(|p| disposition.calls.contains(&p.call))
        }) {
            let mut task = original.clone();
            let pending = task.pending.as_ref().expect("pending filter");
            let call = self
                .dispatch
                .calls
                .get(&pending.call)
                .ok_or("pending disposition call absent")?;
            if call.intent.machine != task.machine || call.intent.job.as_ref() != Some(&pending.job)
            {
                return Err("pending disposition identity differs".into());
            }
            let before_setup = task.preparing_read();
            let proposal = task
                .proposal
                .take()
                .ok_or("pending disposition proposal absent")?;
            let placement = matches!(proposal.tool, Tool::RequestAiKey { .. });
            let command_matches = match &proposal.tool {
                Tool::Exec { command, .. } => hex::encode(command) == call.intent.command,
                Tool::RequestAiKey { .. } => {
                    self.ai_key(&task.id, &proposal.call_id)
                        .is_some_and(|entry| {
                            entry.key.as_ref().is_some_and(|key| {
                                hex::encode(crate::store::ai_keys::command(
                                    &entry.path,
                                    key.0.len(),
                                )) == call.intent.command
                            })
                        })
                }
                _ => false,
            };
            if proposal.tool.machine() != task.machine
                || !command_matches
                || task
                    .completed
                    .iter()
                    .any(|(id, _, _)| *id == proposal.call_id)
            {
                return Err("pending disposition proposal association differs".into());
            }
            let read = self
                .poc_committed(pending)
                .map(|r| json!({"record":r.number,"state":r.state}));
            let remaining: Vec<_> = self
                .dispatch
                .unresolved(&crate::dispatch::Resource::Entry(task.machine.clone()))
                .into_iter()
                .filter(|call| !disposition.calls.contains(call))
                .collect();
            let mut outcome = json!({"call":pending.call,"job":pending.job,"machine":task.machine,"outcome":"unknown","disposition":number,"continuation":disposition.continuation,"collection_read":read,"remaining_unresolved":remaining,"machine_held":!remaining.is_empty(),"uncertainty":disposition.uncertainty});
            if !remaining.is_empty() {
                outcome["hold_reason"] =
                    format!("The machine remains held by other unresolved calls: {remaining:?}.")
                        .into();
            }
            if self.protect_admission_value(&outcome, report.as_deref_mut())? != outcome {
                return Err(crate::poc::wait::CHECKPOINT_PROTECTION.into());
            }
            if let Some(index) = proposal.check {
                let batch = proposal.check_batch();
                let end = if batch {
                    proposal.check_batch_end(task.checks.len())
                } else {
                    index + 1
                };
                if batch
                    && !matches!(&proposal.tool, Tool::Exec {command, ..}
                    if command == &crate::poc::check_batch::command(&task.checks[..end], index))
                {
                    return Err("pending disposition verification differs".into());
                }
                for index in index..end {
                    let check = task
                        .verification
                        .get_mut(index)
                        .ok_or("pending disposition verification absent")?;
                    if check.job != pending.job
                        || check.exit_status.is_some()
                        || task.checks.get(index) != Some(&check.command)
                        || (!batch
                            && !matches!(&proposal.tool, Tool::Exec {command, ..} if command == &check.command))
                    {
                        return Err("pending disposition verification differs".into());
                    }
                    check.excerpt =
                        "Outcome unknown; owner recorded a continuing assumption.".into();
                }
            }
            if let Some(index) = proposal.report {
                task.reports[index].status = "outcome unknown".into();
                task.reports[index].excerpt =
                    "Owner recorded a continuing assumption; this report will not be repeated."
                        .into();
            }
            if before_setup {
                task.before_setup.as_mut().expect("attempt").settled = true;
            }
            task.completed.push((
                proposal.call_id,
                proposal.tool,
                crate::goals::untrusted("tool_output", outcome),
            ));
            task.pending = None;
            if placement && crate::poc::key_renewal::is_renewal(&task) {
                task.pause(crate::poc::key_renewal::PLACEMENT_UNKNOWN);
            } else {
                task.active();
            }
            task.revision = task
                .revision
                .checked_add(1)
                .ok_or(crate::poc::wait::REVISION_EXHAUSTED)?;
            projected.push(task);
        }
        Ok(projected)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! { pub(super) static CRASH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(in crate::store) async fn crash_point(point: u8) {
    if CRASH.get() == point {
        std::future::pending::<()>().await;
    }
}
