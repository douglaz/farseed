//! Durable local orchestration. A session supplies current authority, never continuation state.
use super::poc_targets::KeyClass;
use super::*;
use crate::goals::Tool;
use std::collections::BTreeMap;

pub type Step = (String, Tool, Value);

const PAGE_STREAM_CHARS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockOrigin {
    pub step: usize,
    pub block: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub requests: u32,
    pub steps: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            requests: 250,
            steps: 500,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Running,
    Waiting,
    Verifying,
    Paused,
    Complete,
    Abandoned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub call_id: String,
    pub tool: Tool,
    pub check: Option<usize>,
    pub report: Option<usize>,
}
impl Proposal {
    fn ai_command(&self) -> Option<(&str, &str)> {
        if self.check.is_some()
            || self.report.is_some()
            || (self.call_id.starts_with('$') && !self.call_id.starts_with("$rerun:"))
        {
            return None;
        }
        match &self.tool {
            Tool::Exec { machine, command } => Some((machine, command)),
            _ => None,
        }
    }

    pub(crate) fn check_batch(&self) -> bool {
        self.check.is_some()
            && (self.call_id.starts_with("$verify-batch:")
                || self.call_id.starts_with("$verify-batch-to:"))
    }
    pub(crate) fn check_batch_end(&self, checks: usize) -> usize {
        // Historical batches cover every remaining read. New batches record their
        // exclusive end so dispatch, collection and replay use the same range.
        self.call_id
            .strip_prefix("$verify-batch-to:")
            .map(|suffix| {
                suffix
                    .split(':')
                    .next()
                    .expect("batch end")
                    .parse()
                    .expect("batch end index")
            })
            .unwrap_or(checks)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub call: u64,
    pub job: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub command: String,
    pub job: String,
    pub exit_status: Option<u32>,
    pub excerpt: String,
    pub observation: Option<crate::poc::completion::Observation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalReport {
    pub command: String,
    pub status: String,
    pub job: Option<String>,
    pub exit_status: Option<u32>,
    pub excerpt: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Malformed {
    pub count: u32,
    pub reason: String,
    pub cut_off: bool,
}
fn initial_completion_tokens() -> u32 {
    // Historical journal state only; requests use the fixed inference reply limit.
    4000
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeforeSetup {
    pub settled: bool,
    pub observation: Option<crate::poc::completion::Observation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmetCommand {
    pub created: u64,
    pub call: u64,
    pub machine: String,
    /// Exact UTF-8 command bytes, without normalization.
    pub command: String,
}
/// Absent policy means legacy consent, never approval of monthly/no-expiry terms.
/// Fresh AiKeyDecision and OnlyMe AiKeyClassDecision records write approved_policy
/// on Create key (initial or renewal). That approval append precedes Request and
/// is incompatible with older closed-schema approval readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiKeyPolicy {
    MonthlyNoExpiry,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub id: String,
    pub start_session: String,
    pub goal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<crate::poc::template::Options>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<crate::poc::template::Inputs>,
    pub machine: String,
    pub approved_plan: Option<String>,
    pub completed: Vec<Step>,
    pub proposal: Option<Proposal>,
    pub ai_key_approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_key_approved_cap: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_key_approved_policy: Option<AiKeyPolicy>,
    pub pending: Option<Pending>,
    pub status: Status,
    pub pause_reason: Option<String>,
    pub requests: u32,
    pub steps: u32,
    pub limits: Limits,
    pub checks: Vec<String>,
    pub verification: Vec<Verification>,
    pub read_plan: Vec<crate::poc::completion::Read>,
    pub previous_reads: Vec<Vec<Verification>>,
    pub reports: Vec<OptionalReport>,
    pub findings: Vec<crate::delivery::Finding>,
    pub notes: Vec<crate::delivery::Note>,
    pub verdict: Option<String>,
    pub verifying: bool,
    pub requesting: bool,
    /// Consecutive interrupted requests for this turn; survives worker loss.
    #[serde(default)]
    pub request_recoveries: u32,
    pub malformed: Option<Malformed>,
    #[serde(default = "initial_completion_tokens")]
    pub completion_tokens: u32,
    pub before_setup: Option<BeforeSetup>,
    /// Compare-and-append token: stale requests cannot publish or arm a command.
    pub revision: u64,
    pub inspection_record: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub block_origins: BTreeMap<String, BlockOrigin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmet_commands: Vec<UnmetCommand>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands_recorded_as_run: Vec<UnmetCommand>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) recovery_commands: Vec<UnmetCommand>,
    /// The AI is looking at one failed fixed step of the standard setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) help: Option<Help>,
    /// What 1.0.0 found in the checks that this build reads as delivered. The journal holds the
    /// checks, not the verdict, so only a later record of the task shows that 1.0.0 judged them.
    #[serde(skip)]
    pub(crate) found_by_1_0: Vec<crate::delivery::Finding>,
}
/// Bounds the AI to what it does from `from` on, and to replies counted up to `until`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Help {
    pub from: usize,
    pub until: u32,
}
impl Task {
    pub(crate) fn ai_key_monthly_approved(&self) -> bool {
        !self.ended()
            && self.ai_key_approved
            && self.ai_key_approved_cap == Some(crate::poc::credit::AI_KEY_CAP)
            && self.ai_key_approved_policy == Some(AiKeyPolicy::MonthlyNoExpiry)
    }
    pub(crate) fn ai_key_cap(&self) -> f64 {
        self.ai_key_approved_cap.unwrap_or(if self.ai_key_approved {
            // Use the lowest limit shown before approvals recorded the cap.
            0.25
        } else {
            crate::poc::credit::AI_KEY_CAP
        })
    }
    pub fn awaiting_operator(&self) -> bool {
        self.pending.is_none()
            && self
                .proposal
                .as_ref()
                .is_some_and(|proposal| matches!(proposal.tool, Tool::AskOperator { .. }))
    }
    pub fn awaiting_ai_key(&self) -> bool {
        !self.ai_key_approved
            && self.pending.is_none()
            && self
                .proposal
                .as_ref()
                .is_some_and(|proposal| matches!(proposal.tool, Tool::RequestAiKey { .. }))
    }
    pub fn preparing_read(&self) -> bool {
        self.before_setup.as_ref().is_some_and(|r| !r.settled)
            && self.proposal.as_ref().is_some_and(|p| {
                p.call_id.starts_with("$before:")
                    && p.check.is_none()
                    && p.report.is_none()
                    && p.tool
                        == (Tool::Exec {
                            machine: self.machine.clone(),
                            command: crate::poc::completion::Read::Listeners.command(),
                        })
            })
    }
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn view(&self) -> Value {
        self.page_view(&|text, cut| Ok(text[..cut].into()))
            .expect("test view serializes")
    }

    pub(super) fn page_view(
        &self,
        protect_prefix: &impl Fn(&str, usize) -> Result<String, String>,
    ) -> Result<Value, String> {
        let renewal = crate::poc::key_renewal::is_renewal(self);
        let completed = self
            .completed
            .iter()
            .map(|(id, tool, outcome)| {
                let renewal_step = renewal && matches!(tool, Tool::Exec { .. });
                let mut result = serde_json::Map::new();
                let fixed_step = crate::poc::standard_setup::step_name(id);
                let Some(fields) = outcome.as_object() else {
                    if renewal_step && outcome.is_null() {
                        let content = json!({"step":crate::poc::key_renewal::step_name(id)});
                        return Ok(json!([id, tool, {"content":content}]));
                    }
                    return Ok(json!([id, tool, outcome]));
                };
                for (name, field) in fields {
                    let value = if name == "content" {
                        if renewal_step {
                            continue;
                        }
                        match field.as_object() {
                            Some(content) => {
                                Self::page_step_content(content, protect_prefix)?.into()
                            }
                            None => field.clone(),
                        }
                    } else {
                        field.clone()
                    };
                    result.insert(name.clone(), value);
                }
                if let (Some(step), Some(content)) = (
                    fixed_step,
                    result.get_mut("content").and_then(Value::as_object_mut),
                ) {
                    content.insert("step".into(), step.into());
                }
                if renewal_step {
                    result.insert(
                        "content".into(),
                        json!({"step":crate::poc::key_renewal::step_name(id)}),
                    );
                }
                Ok(json!([id, tool, result]))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut value = json!({
            "id":self.id,"start_session":self.start_session,"goal":self.goal,"machine":self.machine,
            "approved_plan":self.approved_plan,"completed":completed,"proposal":self.proposal,
            "ai_key_approved":self.ai_key_approved,"pending":self.pending,"status":self.status,
            "pause_reason":self.publication_pause_reason(),"requests":self.requests,"steps":self.steps,
            "limits":self.limits,"checks":self.checks,"verification":self.verification,
            "read_plan":self.read_plan,"previous_reads":self.previous_reads,"reports":self.reports,
            "findings":self.findings,"notes":self.notes,"verdict":self.verdict,"verifying":self.verifying,
            "requesting":self.requesting,"request_recoveries":self.request_recoveries,
            "malformed":self.malformed,"completion_tokens":self.completion_tokens,
            "before_setup":self.before_setup,"revision":self.revision,
            "inspection_record":self.inspection_record,"file_offers":self.file_offers(),
        });
        for (name, field) in [
            ("template", json!(self.template)),
            ("options", json!(self.options)),
            ("inputs", json!(self.inputs)),
            ("ai_key_approved_cap", json!(self.ai_key_approved_cap)),
            ("ai_key_approved_policy", json!(self.ai_key_approved_policy)),
        ] {
            if !field.is_null() {
                value[name] = field;
            }
        }
        if !self.block_origins.is_empty() {
            value["block_origins"] = json!(self.block_origins);
        }
        for (name, commands) in [
            ("unmet_commands", &self.unmet_commands),
            ("commands_recorded_as_run", &self.commands_recorded_as_run),
            ("recovery_commands", &self.recovery_commands),
        ] {
            if !commands.is_empty() {
                value[name] = json!(commands);
            }
        }
        if crate::poc::standard_setup::is_standard(self) {
            value["standard_setup"] = crate::poc::standard_setup::view(self);
        }
        if renewal {
            value["ai_key_renewal"] = json!(true);
        }
        if self.awaiting_ai_key() {
            value["ai_key_limit_usd"] = json!(self.ai_key_cap());
            value["ai_key_reset_period"] = json!(crate::poc::credit::ResetPeriod::Monthly);
        }
        Ok(value)
    }
    fn page_step_content(
        content: &serde_json::Map<String, Value>,
        protect_prefix: &impl Fn(&str, usize) -> Result<String, String>,
    ) -> Result<serde_json::Map<String, Value>, String> {
        let mut view = serde_json::Map::new();
        for (name, field) in content {
            let value = if matches!(name.as_str(), "stdout" | "stderr")
                && let Some(text) = field.as_str()
                && let Some((cut, _)) = text.char_indices().nth(PAGE_STREAM_CHARS)
            {
                view.insert(format!("{name}_truncated"), true.into());
                protect_prefix(text, cut)?.into()
            } else {
                field.clone()
            };
            view.entry(name.clone()).or_insert(value);
        }
        Ok(view)
    }
    fn publication_pause_reason(&self) -> Value {
        if let Some(reason) = &self.pause_reason
            && let Some(malformed) = self.malformed.as_ref().filter(|m| m.count == 3)
            && let Some(prefix) = Self::malformed_pause_prefix(reason)
        {
            // Rebuild from the complete recorded diagnostic; append/replay keep their old cut.
            return format!("{prefix}{}. Resume asks the model again.", malformed.reason).into();
        }
        json!(self.pause_reason)
    }
    fn malformed_pause_prefix(reason: &str) -> Option<&'static str> {
        [
            "the AI's reply was cut off; 3 unusable replies in a row; last reason: ",
            "3 malformed replies in a row; last reason: ",
        ]
        .into_iter()
        .find(|prefix| {
            reason.starts_with(prefix) && reason.ends_with(". Resume asks the model again.")
        })
    }
    /// Only the card heading and the cross-card lookups; never serialize old outcomes here.
    pub(super) fn summary_view(&self) -> Value {
        let delivered_urls = self
            .completed
            .iter()
            .rev()
            .find_map(|(_, tool, outcome)| {
                let Tool::Done { urls, .. } = tool else {
                    return None;
                };
                if outcome["content"]["verification_required"] != true {
                    return None;
                }
                Some(
                    urls.iter()
                        .map(|entry| {
                            let mut value =
                                serde_json::to_value(entry).expect("address serializes");
                            if let Some(label) = outcome["content"]["unvisited_urls"]
                                .as_array()
                                .and_then(|skipped| {
                                    skipped.iter().find(|skipped| skipped["url"] == entry.url)
                                })
                                .and_then(|skipped| skipped.get("label"))
                            {
                                value["notVisited"] = label.clone();
                            }
                            value
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .unwrap_or_default();
        let mut value = json!({"summary":true,"id":self.id,"revision":self.revision,"start_session":self.start_session,
            "machine":self.machine,"status":self.status,
            "goal":self.goal,
            "pause_reason":self.publication_pause_reason(),"verdict":self.verdict,
            "delivered_urls":delivered_urls});
        if crate::poc::key_renewal::is_renewal(self) {
            value["ai_key_renewal"] = json!(true);
        }
        value
    }
    pub(super) fn truncate_view(
        value: &mut Value,
        protect_cut: &impl Fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        if let Some(steps) = value.get_mut("completed").and_then(Value::as_array_mut) {
            for step in steps {
                Self::truncate_step_view(step, protect_cut)?;
            }
        }
        if let Some(reason) = value["pause_reason"].as_str()
            && reason.len() > 512
            && Self::malformed_pause_prefix(reason).is_some()
        {
            const SUFFIX: &str = ". Resume asks the model again.";
            let mut end = 512 - SUFFIX.len() - "…".len();
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            // Recheck the newly exposed end before adding the pause framing.
            value["pause_reason"] = format!("{}…{SUFFIX}", protect_cut(&reason[..end])?).into();
        }
        Ok(())
    }
    fn truncate_step_view(
        step: &mut Value,
        protect_cut: &impl Fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        let content = &mut step[2]["content"];
        for field in ["stdout", "stderr"] {
            if let Some(text) = content[field].as_str() {
                let excerpt: String = text.chars().take(PAGE_STREAM_CHARS).collect();
                if excerpt.len() < text.len() {
                    content[field] = protect_cut(&excerpt)?.into();
                    content[format!("{field}_truncated")] = true.into();
                }
            }
        }
        Ok(())
    }
    pub fn ended(&self) -> bool {
        matches!(self.status, Status::Complete | Status::Abandoned)
    }
    /// A delivered task takes no more records, so a build that wrote one had paused it on findings.
    /// Only replay gets here with such a task: a live change is projected first, and refused.
    fn read_as_1_0(&mut self) {
        if !self.found_by_1_0.is_empty() {
            self.findings = std::mem::take(&mut self.found_by_1_0);
            self.verdict = Some(crate::poc::completion::FINDINGS.into());
            self.pause(crate::poc::completion::FINDINGS);
        }
    }
    pub(crate) fn verification_pending(&self) -> Option<&Pending> {
        self.pending
            .as_ref()
            .filter(|_| self.verifying && self.proposal.as_ref().is_some_and(|p| p.check.is_some()))
    }
    pub(crate) fn waiting_for_verification(&self) -> bool {
        self.status == Status::Waiting
            && self.pause_reason.as_deref() == Some(crate::poc::wait::VERIFICATION_RUNNING)
            && self.verification_pending().is_some()
    }
    fn pause(&mut self, why: impl Into<String>) {
        self.status = Status::Paused;
        self.pause_reason = Some(why.into());
        self.requesting = false;
    }
    fn active(&mut self) {
        self.pause_reason = None;
        self.status =
            if self.pending.is_some() || self.awaiting_ai_key() || self.awaiting_operator() {
                Status::Waiting
            } else if self.verifying {
                Status::Verifying
            } else {
                Status::Running
            };
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub task: String,
    pub revision: u64,
    pub session: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Change {
    Request,
    RecoverRequest,
    PrepareRead,
    SkipRead(String),
    Malformed {
        reason: String,
        cut_off: bool,
    },
    CutOff {
        reason: String,
    },
    // New fixed-limit cutoffs always count a strike. Keep CutOff's replay meaning.
    CutOffAtLimit {
        reason: String,
    },
    Propose {
        call_id: String,
        tool: Tool,
    },
    // New done calls pin template hashes and add sign-in reads; keep Propose's read plan.
    ProposeDone {
        call_id: String,
        tool: Tool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control_center_hashes: Option<[String; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unvisited_urls: Option<Vec<crate::goals::DeliveredUrl>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        missing_files: Option<Vec<String>>,
    },
    // Record admission once; URL parsing must never change a question during replay.
    ProposeOperator {
        call_id: String,
        tool: Tool,
        refusal: Option<String>,
    },
    ProposeBlock {
        call_id: String,
        tool: Tool,
        origin: BlockOrigin,
    },
    PrepareCheck,
    // New attempts batch harness reads; PrepareCheck keeps its historical replay meaning.
    PrepareCheckBatch,
    // Keep both historical preparation changes unchanged when replaying journals.
    PrepareCheckJobs,
    SkipCheckBatch(String),
    RetryChecks,
    CommandAlreadyRan {
        obligation: u64,
    },
    RepairFindings,
    SkipReport(String),
    RejectDeclaration,
    AiKeyFailed(String),
    AiKeyDecision {
        create: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_cap: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_policy: Option<AiKeyPolicy>,
    },
    OperatorAnswer {
        call_id: String,
        answer: String,
    },
    AiKeyClassDecision {
        answer: super::poc_targets::KeyCardAnswer,
        at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_cap: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_policy: Option<AiKeyPolicy>,
    },
    Settle,
    Inspect,
    Wait {
        why: String,
        running: bool,
    },
    Pause(String),
    Raise(Limits),
    Abandon,
    // Farseed's own next step of the standard setup; no request to the AI comes before it.
    ProposeFixed {
        call_id: String,
        tool: Tool,
    },
    // The same, with the approved requirements of the server and what a new tool adds to them.
    // Builds that read journal format 6 have no record for requirements that grow.
    ProposeAddition {
        call_id: String,
        tool: Tool,
    },
    // The person asks the AI to look at the failed fixed step, or takes the task back from it.
    FixedHelp(bool),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) enum Record {
    Create {
        id: String,
        session: String,
        limits: Limits,
    },
    Start {
        id: String,
        session: String,
        limits: Limits,
    },
    // A separate maintenance task retains the setup task and all old key custody.
    RenewAiKey {
        id: String,
        session: String,
        limits: Limits,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replacement: Option<super::ai_keys::MachineKey>,
    },
    // Explicit Renew from a new live session continues the same maintenance task.
    TakeOverRenewal {
        id: String,
        expected: u64,
        session: String,
    },
    Change {
        id: String,
        expected: u64,
        change: Change,
    },
    // The disposition and its single replacement proposal share one commit.
    // Its record number links the replacement to the unknown historical outcome.
    Rerun {
        confirmation: disposition::Confirmation,
        disposition: Disposition,
        // Absent in old journals: those replay without command obligations.
        #[serde(default)]
        track_command: bool,
    },
    // The page's own unknown outcome after a fresh read; older builds refuse it.
    DisposeUnknown {
        confirmation: disposition::Confirmation,
        disposition: Disposition,
    },
    // Only new manual choices carry the task's recovery obligation on replay.
    RecoverCommand {
        confirmation: disposition::Confirmation,
        disposition: Disposition,
    },
    Command {
        binding: Binding,
        intent: Intent,
        // Part of the existing page intent append, absent in historical journals.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        launch: Option<crate::dispatch::PreparedLaunch>,
    },
}

// A renewal task can withhold its pending command and the calls in its transcript.
#[derive(Default)]
pub(super) struct RenewalCommandCalls {
    by_task: std::collections::HashMap<String, std::collections::HashSet<u64>>,
    pub(super) counts: std::collections::HashMap<u64, usize>,
}

fn renewal_output_calls(task: &Task) -> impl Iterator<Item = u64> + '_ {
    let renewal = crate::poc::key_renewal::is_renewal(task);
    let pending = task.pending.as_ref().map(|pending| pending.call);
    let completed = if renewal {
        task.completed.as_slice()
    } else {
        &[]
    };
    pending
        .filter(|_| renewal && task.proposal.is_some())
        .into_iter()
        .chain(
            completed
                .iter()
                .filter_map(|(_, _, output)| output["content"]["call"].as_u64())
                .filter(move |call| Some(*call) != pending),
        )
}

impl<S: Storage> Store<S> {
    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) fn test_application_key_history(&mut self) -> Result<(), String> {
        use super::ai_keys::{MachineKey, Retirement, RetirementState};

        let mut task = self
            .poc
            .values()
            .next()
            .ok_or("missing fixture task")?
            .clone();
        let target = self
            .poc_targets
            .get_mut(&task.machine)
            .ok_or("missing fixture target")?;
        let key = |stage| MachineKey {
            name: format!("fixture-{stage}-application"),
            record_id: format!("fixture-{stage}-record"),
            application: "Fixture application".into(),
            path: format!("/run/fixture-{stage}-application"),
            expires: None,
        };
        let retired = key("retired");
        target
            .application_inference_keys
            .extend([retired.clone(), key("current")]);
        task.id = "79".repeat(24);
        task.template = Some(crate::poc::key_renewal::ID.into());
        task.status = Status::Complete;
        task.proposal = None;
        task.pending = None;
        self.ai_key_retirements.insert(
            task.id.clone(),
            Retirement {
                key: retired,
                state: RetirementState::Revoked,
            },
        );
        self.poc_creation_order.push(task.id.clone());
        self.poc.insert(task.id.clone(), task);
        Ok(())
    }

    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) fn test_task_history(&mut self, update: bool) -> Result<(), String> {
        if update {
            let opened = self
                .poc
                .get_mut(&fixture_history_task_id(43))
                .ok_or("missing archived fixture card")?;
            opened.revision += 1;
            opened.verdict = Some("Updated archive verdict".into());
            return Ok(());
        }
        let template = self
            .poc
            .values()
            .next()
            .ok_or("missing setup fixture")?
            .clone();
        let mut earlier = Vec::new();
        for rank in 0..48 {
            let id = fixture_history_task_id(rank);
            let mut task = template.clone();
            task.id = id.clone();
            task.start_session = "retired-fixture-session".into();
            task.machine = "archived-fixture-machine".into();
            task.goal = if rank == 43 {
                "0000000000000043".into()
            } else {
                format!("Archived setup {rank}")
            };
            task.status = Status::Complete;
            task.proposal = None;
            task.pending = None;
            task.pause_reason = None;
            task.verdict = Some("Original archive verdict".into());
            self.poc.insert(id.clone(), task);
            earlier.push(id);
        }
        self.poc_creation_order.splice(..0, earlier);
        Ok(())
    }

    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) async fn test_approval_neighbor(&mut self) -> Result<String, String> {
        let mut paused = None;
        for machine in ["machine-b", "machine-c"] {
            let mut entry = self
                .dispatch
                .approved_entries
                .get("machine-a")
                .ok_or("fixture entry")?
                .clone();
            entry.approved.entry.machine = machine.into();
            entry.approved.identity = self
                .allocation()
                .issue(Family::Machines)
                .map_err(|e| e.to_string())?;
            self.record(allocation::Event::Reserve(entry.approved.identity.clone()))
                .await?;
            // Independent fixture sessions retain ordinary journaled task transitions.
            self.dispatch.approved_entries.insert(machine.into(), entry);
            let session = self.admit_fixture(machine).await?;
            self.enter_goal(&session, "retain an independent task".into(), None)
                .await?;
            let task = if machine == "machine-c" {
                // Run the eligible sentinel before the approved task in a broad wake.
                let record = Record::Start {
                    id: "0".repeat(48),
                    session: session.clone(),
                    limits: Limits::default(),
                };
                self.project_poc(self.next, &record)?;
                let number = self.commit(&Event::Poc(record.clone())).await?;
                self.apply_poc(number, &record)?;
                self.poc_task(&"0".repeat(48))?
            } else {
                self.poc_start(&session).await?
            };
            if machine == "machine-b" {
                self.poc_change(
                    &task.id,
                    task.revision,
                    Change::Pause("independent fixture pause".into()),
                )
                .await?;
                paused = Some(task.id);
            }
        }
        Ok(paused.expect("paused neighbour created"))
    }
    pub(super) fn apply_requirements_task(
        &mut self,
        number: u64,
        record: &crate::dispatch::SetupRecord,
    ) {
        if let crate::dispatch::SetupRecord::Requirements(approval) = record {
            for task in self.poc.values_mut() {
                if task.start_session == approval.session && task.machine == approval.proposal.machine()
                    && task.status == Status::Paused
                    && task.pause_reason.as_deref().is_some_and(|why| {
                        why == "propose and explicitly approve the installation declaration to continue"
                            || why == "installation facts: approved declaration missing; review the proposed requirements and approve explicitly to continue"
                            || why == crate::poc::wait::APPROVAL_PENDING
                    }) {
                    if let Some(proposal) = task.proposal.take() {
                        if matches!(proposal.tool, Tool::ProposeDeclaration { .. }) {
                            task.completed.push((proposal.call_id, proposal.tool, crate::goals::untrusted("tool_output", json!({"approved":true}))));
                        } else { task.proposal = Some(proposal); }
                    }
                    task.active();
                    task.revision = number;
                }
            }
        }
    }
    pub(crate) fn poc_machine_distribution(&self, machine: &str) -> Option<&str> {
        self.procurement
            .iter()
            .chain(&self.completed_purchases)
            .find(|p| p.machine == machine && p.target.is_some())
            .and_then(|p| p.selected.image["distribution"].as_str())
    }
    pub(crate) fn poc_inference_facts(&self, task: &Task) -> Option<Value> {
        let machine = task.machine.as_str();
        let exposure = self
            .exposure_ledger
            .iter()
            .find(|e| e.session == task.start_session)?;
        let approved = self.dispatch.approved_entries.get(machine)?;
        Some(json!({
            "session":task.start_session,
            "task":task.id,
            "distribution":self.poc_machine_distribution(machine),
            "user":self.poc_target(machine).map(|target| &target.user),
            "goal_source":self.goal(&task.start_session),
            "bound_set":exposure.bound_set.iter().map(|bound| &bound.machine).collect::<Vec<_>>(),
            "approved_entry":{"entry":approved.approved.entry,"access":approved.approved.access},
            "class":approved.class,
            "declaration_in_force":approved.declaration,
            "requirements":approved.requirements.iter().filter(|r| r.session == task.start_session).collect::<Vec<_>>(),
            "requests_consumed":task.requests,
            "steps_consumed":task.steps,
            "limits":task.limits,
            "uncertainty":"Earlier requests without a committed proposal may have lost their responses. Counts are not refunded and imply no machine outcome.",
            "unresolved_commands":self.dispatch.calls.values().filter(|c| c.intent.machine == machine && matches!(c.state, crate::dispatch::CallState::Unresolved)).map(|c| json!({"call":c.intent.call,"job":c.intent.job})).collect::<Vec<_>>()
        }))
    }
    /// Recovery retires uncertain requests; it grants no session or dispatch authority.
    /// Failed transitions remain requesting and are reported without blocking other tasks.
    /// At unlock (a new worker) it also rebuilds saved declaration approval cards in memory.
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn poc_recover_interrupted_requests(&mut self, unlock: bool) {
        use crate::poc::{key_renewal::is_renewal, run, wait::CUT_OFF};
        self.poc_reconciliation_failures.clear();
        let mut cards = Vec::new();
        let interrupted: Vec<_> = self
            .poc
            .values()
            .filter(|task| !task.ended() && !self.ended_sessions.contains(&task.start_session))
            .filter_map(|task| {
                let change = if task.requesting {
                    if run::unstarted(&task.id, task.revision) {
                        // Never sent: the next wake sends this same counted request.
                        return None;
                    }
                    if is_renewal(task) || (!unlock && !run::FREEZE_CUTS_OFF) {
                        Change::RecoverRequest
                    } else {
                        Change::Pause(CUT_OFF.into())
                    }
                } else if unlock
                    && task.status == Status::Running
                    && task.request_recoveries > 0
                    && task.pending.is_none()
                    && task.proposal.is_none()
                    && !task.verifying
                    && !is_renewal(task)
                {
                    // An older build retired the request; its replacement was never recorded.
                    Change::Pause(CUT_OFF.into())
                } else {
                    if unlock
                        && task.status == Status::Paused
                        && task.pending.is_none()
                        && task.pause_reason.as_deref() == Some(crate::poc::wait::APPROVAL_PENDING)
                        && let Some(Proposal {
                            tool: Tool::ProposeDeclaration { machine, declaration },
                            ..
                        }) = &task.proposal
                    {
                        cards.push((
                            task.start_session.clone(),
                            json!({"kind":"declaration", "machine":machine, "declaration":declaration}),
                        ));
                    }
                    use crate::poc::wait::{ENDED, INCOMPLETE, MISSING};
                    if unlock
                        && task.status == Status::Paused
                        && task.pending.is_some()
                        // Only a no-result pause; others never pay the evidence search.
                        && task.pause_reason.as_deref().is_some_and(|why| {
                            [MISSING, ENDED, INCOMPLETE].iter().any(|cause| why.contains(cause))
                        })
                        && self.unknown_confirmation(task).is_ok()
                    {
                        // A card left before the outcome was recorded: read it once more first.
                        run::mark_reinspect(&task.id, task.revision);
                    }
                    return None;
                };
                Some((task.id.clone(), task.revision, change))
            })
            .collect();
        for (id, revision, change) in interrupted {
            let result = self.poc_change(&id, revision, change).await;
            if let Err(why) = result {
                self.poc_reconciliation_failures.insert(
                    id,
                    (revision, format!("Could not record recovery of the interrupted AI request: {why}. Work is paused so the request cannot be applied twice.")),
                );
            }
        }
        for (session, proposal) in cards {
            // The same in-memory card Resume would rebuild; a refusal leaves Resume as today.
            let _ = self.poc_propose_requirements(&session, &proposal);
        }
    }
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn eligible_tasks(&self) -> Vec<Task> {
        self.poc
            .values()
            .filter(|t| self.eligible(t))
            .cloned()
            .collect()
    }
    /// One task by its ID, with no walk over the other tasks.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn eligible_task(&self, id: &str) -> Option<&Task> {
        self.poc.get(id).filter(|t| self.eligible(t))
    }
    #[cfg(any(target_arch = "wasm32", test))]
    fn eligible(&self, t: &Task) -> bool {
        (matches!(
            t.status,
            Status::Running | Status::Verifying | Status::Waiting
        ) && (!t.requesting || crate::poc::run::unstarted(&t.id, t.revision))
            && !self.ended_sessions.contains(&t.start_session)
            && (t.status != Status::Waiting
                || t.pending.is_some()
                    && (t.pause_reason.is_none()
                        || t.pause_reason.as_deref() == Some(crate::poc::wait::RUNNING)
                        || t.pause_reason.as_deref() == Some(crate::poc::wait::VERIFICATION_RUNNING)
                        || t.pause_reason.as_deref() == Some(crate::poc::wait::UNREACHABLE)
                        || t.pause_reason.as_deref().is_some_and(|why| {
                            why.starts_with("inspecting the recorded job")
                        }))))
            // A card marked at unlock is read once more, at that revision only.
            || (t.status == Status::Paused
                && t.pending.is_some()
                && !self.ended_sessions.contains(&t.start_session)
                && crate::poc::run::reinspect(&t.id, t.revision))
    }
    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) async fn test_poc_inference_request(
        &mut self,
        machine: &str,
        goal: String,
        completed: Vec<Step>,
    ) -> Result<(Task, String), String> {
        let session = self
            .sessions
            .iter()
            .find(|s| !s.ended.get() && s.bound_set == [machine])
            .ok_or("no admitted fixture session")?
            .identity
            .clone();
        if self.goal(&session).is_none() {
            self.enter_goal(&session, goal.clone(), None).await?;
        }
        let task = match self.poc_session_task(&session) {
            Some(task) => task.clone(),
            None => self.poc_start(&session).await?,
        };
        let task = self
            .poc_change(
                &task.id,
                task.revision,
                Change::Raise(Limits {
                    requests: 1000,
                    steps: 2000,
                }),
            )
            .await?;
        let mut task = self
            .poc_change(&task.id, task.revision, Change::Request)
            .await?;
        task.goal = goal;
        task.completed = completed;
        Ok((task, session))
    }

    fn poc_safe(&self, value: &impl Serialize) -> Result<(), String> {
        self.poc_safe_with(value, None)
    }

    fn poc_safe_with(
        &self,
        value: &impl Serialize,
        report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<(), String> {
        let value = serde_json::to_value(value).map_err(|_| crate::poc::wait::TASK_ENCODING)?;
        if !self
            .protect_admission_value(&value, report)
            .is_ok_and(|safe| safe == value)
        {
            return Err(crate::poc::wait::TASK_BOUNDARY.into());
        }
        Ok(())
    }

    fn poc_record_safe(&self, record: &Record) -> Result<(), String> {
        self.poc_record_safe_with(record, None)
    }

    fn poc_record_safe_with(
        &self,
        record: &Record,
        mut report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<(), String> {
        let timing = super::unlock_marks::Timer::new(super::unlock_marks::Mark::RecordCheck);
        timing.count(super::unlock_marks::Counter::RecordChecks, 1);
        let event = Event::Poc(record.clone());
        self.poc_safe_with(&event, report.as_deref_mut())?;
        let encoded = Zeroizing::new(
            serde_json::to_vec(&super::journal::versioned(&event))
                .map_err(|_| crate::poc::wait::TASK_ENCODING)?,
        );
        let safe = if let Some(report) = report {
            report.check(|held| crate::redaction::redact(&encoded, &[], held))
        } else {
            crate::redaction::Redacted::for_store(self, &encoded, &[])
        };
        if safe.is_ok_and(|safe| safe.as_bytes() == encoded.as_slice()) {
            Ok(())
        } else {
            Err(crate::poc::wait::TASK_BOUNDARY.into())
        }
    }
    pub(super) fn measured_dispatch_copy(&self) -> crate::dispatch::Dispatch {
        let timing = super::unlock_marks::Timer::new(super::unlock_marks::Mark::DispatchCopy);
        timing.count(super::unlock_marks::Counter::DispatchCopies, 1);
        timing.count(
            super::unlock_marks::Counter::DispatchCopyEntries,
            (self.dispatch.calls.len() + self.dispatch.jobs.len()) as u64,
        );
        self.dispatch.clone()
    }
    pub fn poc_task(&self, id: &str) -> Result<Task, String> {
        let task = self.poc.get(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        // Internal orchestration reads durable metadata without releasing the transcript.
        // Reports and inference independently scan their payloads against current custody.
        Ok(task.clone())
    }
    pub(crate) fn check_task_session(&self, task: &Task, session: &str) -> Result<(), String> {
        let current = self
            .poc
            .get(&task.id)
            .ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        if current.revision != task.revision || current.start_session != session || current.ended()
        {
            return Err("stale task session or revision".into());
        }
        let live = self.live_goal_session(session)?;
        if live.bound_set != [task.machine.as_str()] {
            return Err("task binding differs".into());
        }
        Ok(())
    }

    pub fn check_inference_request(&self, task: &Task, session: &str) -> Result<(), String> {
        self.check_task_session(task, session)?;
        self.poc_authority(&task.id, session)?;
        if !task.requesting || task.pending.is_some() || task.proposal.is_some() {
            return Err("no current task request".into());
        }
        self.check_request_hold(task)
    }
    /// Admission's machine conditions; also checked before a key is minted for a request.
    pub fn check_request_hold(&self, task: &Task) -> Result<(), String> {
        if self.poc_needs_declaration(&task.machine) {
            if !task.before_setup.as_ref().is_some_and(|r| r.settled) {
                return Err("listeners observation has not settled".into());
            }
            self.dispatch
                .check_command(&task.machine)
                .map_err(|why| format!("{why:?}"))?;
        }
        Ok(())
    }
    pub fn poc_authority(&self, id: &str, session: &str) -> Result<Rc<Session>, String> {
        let task = self.poc.get(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        if task.ended() {
            return Err(crate::poc::wait::TASK_ENDED.into());
        }
        if task.start_session != session {
            return Err("task requires its original session".into());
        }
        let live = self.live_goal_session(session)?;
        if !crate::poc::key_renewal::is_renewal(task)
            && self
                .poc_session_task(session)
                .is_some_and(|owner| owner.id != id)
        {
            return Err(crate::poc::wait::SESSION_OWNER.into());
        }
        if live.bound_set != [task.machine.as_str()] {
            return Err(crate::poc::wait::BOUND_MACHINE.into());
        }
        if self.pending_requirements.contains_key(session) {
            return Err(crate::poc::wait::APPROVAL_PENDING.into());
        }
        if !self.accepted_no_brief(session) {
            return Err(crate::poc::wait::ACCEPTANCE.into());
        }
        Ok(live)
    }
    /// Recording an operator's renewal approval has no external effect. Execution still
    /// requires full authority, including resolution of an open requirements card.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn poc_key_decision_authority(
        &self,
        task: &Task,
        session: &str,
    ) -> Result<(), String> {
        if crate::poc::key_renewal::is_renewal(task) {
            self.check_task_session(task, session)?;
            if !self.accepted_no_brief(session) {
                return Err(crate::poc::wait::ACCEPTANCE.into());
            }
            Ok(())
        } else {
            self.poc_authority(&task.id, session).map(|_| ())
        }
    }
    pub(super) fn poc_session_task(&self, session: &str) -> Option<&Task> {
        self.poc_by_session
            .get(session)
            .and_then(|id| self.poc.get(id))
    }
    fn poc_new_acceptance(&self, session: &str) -> Result<Option<Acceptance>, String> {
        if self.accepted_no_brief(session) {
            return Ok(None);
        }
        let acceptance = Acceptance {
            session: session.into(),
            mode: Mode::NoBrief,
        };
        self.check_acceptance(&acceptance)?;
        Ok(Some(acceptance))
    }
    pub async fn poc_raise(&mut self, id: &str, limits: Limits) -> Result<Task, String> {
        crate::poc::run::check_raise(id)?;
        let task = self.poc_task(id)?;
        self.poc_change(id, task.revision, Change::Raise(limits))
            .await
    }
    pub fn poc_tool(&self, id: &str, session: &str, tool: &Tool) -> Result<(), String> {
        self.poc_tool_with(id, session, tool, None)
    }

    fn poc_tool_with(
        &self,
        id: &str,
        session: &str,
        tool: &Tool,
        report: Option<&mut ReportProtection<'_, S>>,
    ) -> Result<(), String> {
        let live = self.poc_authority(id, session)?;
        self.poc_safe_with(tool, report)?;
        if !live.bound_set.iter().any(|m| m == tool.machine()) {
            return Err("bound set".into());
        }
        // Reuse the legacy installation check without granting stored goals session authority.
        if matches!(tool, Tool::Exec { .. } | Tool::RequestAiKey { .. }) {
            self.dispatch.check_installation(tool.machine())?;
        }
        Ok(())
    }
    /// Record a safe proposal before testing prerequisites for its eventual effect.
    pub async fn poc_propose(
        &mut self,
        task: &Task,
        session: &str,
        call_id: String,
        mut tool: Tool,
        origin: Option<BlockOrigin>,
    ) -> Result<Task, String> {
        self.poc_authority(&task.id, session)?;
        self.poc_safe(&tool)?;
        #[cfg(target_arch = "wasm32")]
        if let Some(display) = crate::poc::question::display(&tool) {
            self.poc_safe(&display)?;
        }
        // Normalize only new admissions; recorded done calls keep their replay meaning.
        // The control-center template's final check supplies its proof.
        if task.template.as_deref() == Some(crate::poc::template::ID)
            && let Tool::Done { checks, .. } = &mut tool
        {
            checks.clear();
        }
        let change = if let Some(origin) = origin {
            self.poc_safe(&origin)?;
            Change::ProposeBlock {
                call_id,
                tool,
                origin,
            }
        } else if matches!(tool, Tool::AskOperator { .. }) {
            Change::ProposeOperator {
                call_id,
                refusal: crate::poc::question::validate(&tool)
                    .err()
                    .map(str::to_owned),
                tool,
            }
        } else if let Tool::Done { urls, .. } = &tool {
            let unvisited: Vec<_> = urls
                .iter()
                .filter_map(|entry| {
                    (task.template.as_deref() == Some(crate::poc::template::ID))
                        .then(|| crate::poc::template::third_party_label(&entry.url))
                        .flatten()
                        .map(|label| crate::goals::DeliveredUrl {
                            url: entry.url.clone(),
                            label: Some(label.into()),
                        })
                })
                .collect();
            let mut missing_files = Vec::new();
            if task.template.as_deref() == Some(crate::poc::template::ID) {
                let offers = task.file_offers();
                for name in crate::poc::template::REQUIRED_FILES {
                    if !offers
                        .iter()
                        .any(|offer| offer.path.rsplit('/').next() == Some(*name))
                    {
                        missing_files.push((*name).to_owned());
                    }
                }
            }
            Change::ProposeDone {
                call_id,
                tool,
                unvisited_urls: (!unvisited.is_empty()).then_some(unvisited),
                missing_files: (!missing_files.is_empty()).then_some(missing_files),
                control_center_hashes: (task.template.as_deref() == Some(crate::poc::template::ID))
                    .then(|| {
                        crate::poc::template::CONTROL_CENTER
                            .hashes
                            .map(str::to_owned)
                    }),
            }
        } else {
            Change::Propose { call_id, tool }
        };
        let task = self.poc_change(&task.id, task.revision, change).await?;
        // `ARC-1b`: a class the operator chose refuses the key before any card is shown.
        if task.awaiting_ai_key() && self.ai_key_class(&task.machine) == KeyClass::Refused {
            let refusal = Change::AiKeyFailed(super::KEY_CLASS_REFUSED.into());
            return self.poc_change(&task.id, task.revision, refusal).await;
        }
        Ok(task)
    }

    /// An admitted declaration uses the same approval path as other requirements.
    pub fn poc_prepare_execution(&mut self, task: &Task, session: &str) -> Result<(), String> {
        let tool = &task
            .proposal
            .as_ref()
            .ok_or("missing command proposal")?
            .tool;
        self.poc_authority(&task.id, session)?;
        if self.poc_task(&task.id)?.revision != task.revision || task.pending.is_some() {
            return Err("stale task execution".into());
        }
        if task.awaiting_ai_key() {
            return Err("AI key request needs the operator's decision".into());
        }
        if task.awaiting_operator() {
            return Err("The question needs the operator's answer.".into());
        }
        if let Tool::ProposeDeclaration {
            machine,
            declaration,
        } = tool
        {
            self.poc_propose_requirements(
                session,
                &json!({"kind":"declaration", "machine":machine, "declaration":declaration}),
            )?;
            return Err(crate::poc::wait::APPROVAL_PENDING.into());
        }
        if task.preparing_read() {
            self.poc_safe(tool)
        } else {
            self.poc_tool(&task.id, session, tool)
        }
    }

    pub async fn poc_prepare_next(&mut self, task: &Task, session: &str) -> Result<Task, String> {
        self.poc_authority(&task.id, session)?;
        if crate::poc::key_renewal::is_renewal(task) && self.poc_needs_declaration(&task.machine) {
            return Err("AI key renewal is unavailable for this machine.".into());
        }
        if self.poc_needs_declaration(&task.machine) && task.before_setup.is_none() {
            self.poc_change(&task.id, task.revision, Change::PrepareRead)
                .await
        } else if crate::poc::standard_setup::fixed(task) {
            let target = self
                .poc_target(&task.machine)
                .ok_or(crate::poc::wait::TARGET_REQUIRED)?;
            let next = crate::poc::standard_setup::next(
                task,
                &target.user,
                target.elevation != crate::jobs::Elevation::None,
                self.dispatch
                    .approved_entries
                    .get(&task.machine)
                    .and_then(|entry| entry.declaration.as_ref()),
            );
            let change = match next {
                Ok((call_id, tool)) => {
                    self.poc_safe(&tool)?;
                    let approved = !self.poc_needs_declaration(&task.machine);
                    if approved && matches!(tool, Tool::ProposeDeclaration { .. }) {
                        Change::ProposeAddition { call_id, tool }
                    } else {
                        Change::ProposeFixed { call_id, tool }
                    }
                }
                Err(why) => Change::Pause(why),
            };
            self.poc_change(&task.id, task.revision, change).await
        } else {
            Ok(task.clone())
        }
    }

    pub async fn poc_check_command(
        &self,
        binding: &Binding,
        machine: &str,
    ) -> Result<(), AppendRefusal> {
        self.poc_binding_current(binding)
            .map_err(AppendRefusal::Storage)?;
        let task = self
            .poc_task(&binding.task)
            .map_err(AppendRefusal::Storage)?;
        if task.machine != machine {
            return Err(AppendRefusal::Storage("task machine differs".into()));
        }
        if task.preparing_read() {
            self.check_box_job(machine)
        } else {
            self.check(machine).await
        }
    }

    pub fn poc_needs_declaration(&self, machine: &str) -> bool {
        self.dispatch
            .approved_entries
            .get(machine)
            .is_none_or(|entry| entry.declaration.is_none())
    }

    pub async fn poc_reject_requirements(
        &mut self,
        session: &str,
        machine: &str,
        candidate: u64,
    ) -> Result<(), String> {
        if !self.pending_requirements_matches(session, machine, candidate) {
            return Err("stale proposal approval".into());
        }
        if let Some(task) = self.poc_session_task(session).cloned()
            && task
                .proposal
                .as_ref()
                .is_some_and(|p| matches!(p.tool, Tool::ProposeDeclaration { .. }))
        {
            self.poc_change(&task.id, task.revision, Change::RejectDeclaration)
                .await?;
        }
        self.reject_requirements(session, machine, candidate)
    }

    /// Map structured transport reports only after passing the existing protection boundary.
    pub fn poc_refusal(&self, report: &Value) -> String {
        match self.protect_output(report) {
            Ok(safe) => crate::poc::run::refusal_reason(&safe),
            Err(_) => "command refused; diagnostic protection failed; inspect connection and task configuration".into(),
        }
    }
    pub fn poc_collection_reason(&self, pending: &Pending, reports: &[Value]) -> String {
        match self.protect_output(&json!(reports)) {
            Ok(safe) => crate::poc::run::collection_reason(
                pending,
                safe.as_array().expect("protected reports"),
            ),
            Err(_) => {
                crate::poc::wait::COLLECTION_PROTECTION.render(pending.call, &pending.job, "")
            }
        }
    }

    fn poc_check_start(&self, session: &str) -> Result<(), String> {
        let live = self.live_goal_session(session)?;
        self.goal(session).ok_or("missing goal")?;
        if live.bound_set.len() != 1 {
            return Err("task start requires exactly one bound machine".into());
        }
        Ok(())
    }
    /// Acceptance and task inputs share one durable boundary, including a lost append reply.
    pub async fn poc_accept_start(&mut self, session: &str) -> Result<(), String> {
        self.poc_start(session).await.map(|_| ())
    }
    pub(crate) fn renewal_calls(&self) -> std::collections::HashSet<u64> {
        self.poc.values().flat_map(renewal_output_calls).collect()
    }

    pub(super) fn save_poc_task(&mut self, task: Task) {
        if crate::poc::key_renewal::is_renewal(&task)
            || self.renewal_command_calls.by_task.contains_key(&task.id)
        {
            let next: std::collections::HashSet<_> = renewal_output_calls(&task).collect();
            let previous = self
                .renewal_command_calls
                .by_task
                .remove(&task.id)
                .unwrap_or_default();
            let calls = &mut self.renewal_command_calls.counts;
            for call in previous.difference(&next) {
                let count = calls.get_mut(call).expect("indexed renewal call");
                *count -= 1;
                if *count == 0 {
                    calls.remove(call);
                    self.dispatch.advance_command_history(*call);
                }
            }
            for call in next.difference(&previous) {
                let count = calls.entry(*call).or_default();
                if *count == 0 {
                    self.dispatch.advance_command_history(*call);
                }
                *count += 1;
            }
            if !next.is_empty() {
                self.renewal_command_calls
                    .by_task
                    .insert(task.id.clone(), next);
            }
        }
        self.poc.insert(task.id.clone(), task);
    }
    /// Remove renewal output, including encoded job-record streams, at inspection publication.
    pub(crate) fn withhold_renewal_output(&self, value: &mut Value) {
        fn strip(value: &mut Value) {
            match value {
                Value::Object(fields) => {
                    fields.remove("stdout");
                    fields.remove("stderr");
                    for child in fields.values_mut() {
                        strip(child);
                    }
                }
                Value::Array(values) => {
                    for child in values {
                        strip(child);
                    }
                }
                _ => {}
            }
        }
        fn withhold(value: &mut Value, calls: &std::collections::HashSet<u64>) {
            if value
                .get("call")
                .and_then(Value::as_u64)
                .is_some_and(|call| calls.contains(&call))
            {
                strip(value);
            } else {
                match value {
                    Value::Object(fields) => {
                        for child in fields.values_mut() {
                            withhold(child, calls);
                        }
                    }
                    Value::Array(values) => {
                        for child in values {
                            withhold(child, calls);
                        }
                    }
                    _ => {}
                }
            }
        }
        withhold(value, &self.renewal_calls());
    }
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) async fn poc_renew_ai_key(
        &mut self,
        machine: &str,
        session: &str,
        id: &str,
    ) -> Result<Task, String> {
        let live = self
            .check_connection_session_for(machine, None)
            .map_err(|_| crate::poc::key_renewal::LIVE_REQUIRED)?;
        if live.identity != session {
            return Err(crate::poc::key_renewal::LIVE_REQUIRED.into());
        }
        let session = live.identity.clone();
        self.live_goal_session(&session)?;
        if let Some(task) = self.poc.get(id) {
            if task.machine == machine
                && task.start_session == session
                && crate::poc::key_renewal::is_renewal(task)
            {
                return Ok(task.clone());
            }
            if task.machine != machine
                || !crate::poc::key_renewal::is_renewal(task)
                || task.ended()
                || !self.ended_sessions.contains(&task.start_session)
            {
                return Err("AI key decision is no longer available".into());
            }
        }
        if let Some(task) = self
            .poc
            .values()
            .find(|task| {
                task.machine == machine
                    && crate::poc::key_renewal::is_renewal(task)
                    && !task.ended()
            })
            .cloned()
        {
            if !self.ended_sessions.contains(&task.start_session) {
                return Ok(task);
            }
            let record = Record::TakeOverRenewal {
                id: task.id,
                expected: task.revision,
                session,
            };
            let task = self.project_poc(self.next, &record)?;
            self.poc_record_safe(&record)?;
            let number = self.commit(&Event::Poc(record.clone())).await?;
            self.apply_poc(number, &record)?;
            return Ok(task);
        }
        let replacement = self
            .installed_hermes_key(machine)
            .cloned()
            .ok_or("No installed Hermes key is recorded for this machine.")?;
        let record = Record::RenewAiKey {
            id: id.into(),
            session,
            limits: Limits::default(),
            replacement: Some(replacement),
        };
        let task = self.project_poc(self.next, &record)?;
        self.poc_record_safe(&record)?;
        let number = self.commit(&Event::Poc(record.clone())).await?;
        self.apply_poc(number, &record)?;
        Ok(task)
    }
    /// Renew also resumes an existing renewal. Its recorded key approval/custody
    /// must survive takeover rather than receiving a second creation decision.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) async fn poc_renew_ai_key_decision(
        &mut self,
        task: Task,
        decision: Change,
    ) -> Result<Task, String> {
        self.poc_key_decision_authority(&task, &task.start_session)?;
        if !crate::poc::key_renewal::is_renewal(&task) {
            return Err("AI key renewal required".into());
        }
        if task.awaiting_ai_key() {
            self.poc_change(&task.id, task.revision, decision).await
        } else {
            Ok(task)
        }
    }
    pub async fn poc_start(&mut self, session: &str) -> Result<Task, String> {
        self.poc_create_inner(session, true).await
    }
    pub async fn poc_page_start(&mut self, session: &str) -> Result<Task, String> {
        self.poc_create(session).await
    }
    pub async fn poc_create(&mut self, session: &str) -> Result<Task, String> {
        self.poc_create_inner(session, false).await
    }
    async fn poc_create_inner(&mut self, session: &str, accept: bool) -> Result<Task, String> {
        self.poc_check_start(session)?;
        if self.pending_requirements.contains_key(session) {
            return Err("proposal approval pending".into());
        }
        if let Some(task) = self.poc_session_task(session) {
            return self.poc_task(&task.id);
        }
        let id = hex::encode(random::<24>()?);
        let session = session.into();
        let limits = Limits::default();
        let record = if accept {
            Record::Start {
                id,
                session,
                limits,
            }
        } else {
            self.check_goal_start(&session)?;
            Record::Create {
                id,
                session,
                limits,
            }
        };
        let task = self.project_poc(self.next, &record)?;
        self.poc_safe(&task)?;
        self.poc_record_safe(&record)?;
        let number = self.commit(&Event::Poc(record.clone())).await?;
        #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
        crate::testonly::session_point("poc_start_committed").await;
        self.apply_poc(number, &record)?;
        Ok(task)
    }
    pub async fn poc_change(
        &mut self,
        id: &str,
        expected: u64,
        mut change: Change,
    ) -> Result<Task, String> {
        let task = self.poc.get(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        if crate::poc::key_renewal::is_renewal(task) {
            let unknown_key = task.proposal.as_ref().is_some_and(|proposal| {
                matches!(proposal.tool, Tool::RequestAiKey { .. })
                    && self
                        .ai_key(id, &proposal.call_id)
                        .is_some_and(|entry| entry.key.is_none())
            });
            change = crate::poc::key_renewal::local_change(task, change, unknown_key);
        }
        #[cfg(target_arch = "wasm32")]
        let timing_started = crate::poc::timings::now();
        #[cfg(target_arch = "wasm32")]
        let timing_label = crate::poc::timings::change_label(&change);
        match &mut change {
            Change::Malformed { reason, .. }
            | Change::CutOff { reason }
            | Change::CutOffAtLimit { reason } => {
                if reason.is_empty() || reason.len() > 512 {
                    return Err("malformed-reply reason exceeds its bound".into());
                }
                if self.protect_output(&json!(reason))? != json!(reason) {
                    return Err("malformed-reply reason contains protected material".into());
                }
            }
            Change::AiKeyDecision {
                create: true,
                approved_cap,
                approved_policy,
            } => {
                // New approvals require the class answer; recorded approvals retain their meaning.
                match self.ai_key_class(&self.poc_task(id)?.machine) {
                    KeyClass::Allowed => {}
                    KeyClass::Ask => {
                        return Err("answer the machine question on the key card first".into());
                    }
                    KeyClass::Refused => return Err(super::KEY_CLASS_REFUSED.into()),
                }
                *approved_cap = Some(crate::poc::credit::AI_KEY_CAP);
                *approved_policy = Some(AiKeyPolicy::MonthlyNoExpiry);
            }
            // Only a machine the harness defaulted is asked (`ARC-36a`).
            Change::AiKeyClassDecision { .. }
                if self.ai_key_class(&self.poc_task(id)?.machine) == KeyClass::Refused =>
            {
                return Err(super::KEY_CLASS_REFUSED.into());
            }
            Change::AiKeyClassDecision {
                answer: super::poc_targets::KeyCardAnswer::OnlyMe,
                approved_cap,
                approved_policy,
                ..
            } => {
                *approved_cap = Some(crate::poc::credit::AI_KEY_CAP);
                *approved_policy = Some(AiKeyPolicy::MonthlyNoExpiry);
            }
            Change::Pause(why) | Change::Wait { why, .. } | Change::SkipRead(why) => {
                *why = self
                    .protect_output(&json!(why))
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| crate::poc::wait::FALLBACK.into());
            }
            _ => {}
        }
        // Pauses and excerpts are data too. Refuse rather than persist a transformed command.
        let record = Record::Change {
            id: id.into(),
            expected,
            change,
        };
        self.poc_record_safe(&record)?;
        let task = self.project_poc(self.next, &record)?;
        #[cfg(target_arch = "wasm32")]
        let timing = {
            use crate::poc::timings::{self, Mark, Timer};
            timings::proposal(&task, &record, timing_started);
            Timer::since(
                timings::recording(id),
                Mark::Journal(timing_label),
                timing_started,
            )
        };
        self.commit(&Event::Poc(record.clone())).await?;
        self.apply_poc_key_class(&record, &task);
        self.save_poc_task(task.clone());
        if task.requesting
            && (crate::poc::run::unstarted(id, expected)
                || matches!(
                    &record,
                    Record::Change {
                        change: Change::Request,
                        ..
                    }
                ))
        {
            // Under the same writer as the commit: a freeze cannot see the request unmarked,
            // and a change such as Raise keeps an unsent request unsent at its new revision.
            crate::poc::run::mark_unstarted(id, task.revision);
        }
        #[cfg(target_arch = "wasm32")]
        {
            drop(timing);
            if matches!(
                &record,
                Record::Change {
                    change: Change::Settle,
                    ..
                }
            ) {
                crate::poc::timings::finish(id);
            }
            if matches!(
                &record,
                Record::Change {
                    change: Change::Request,
                    ..
                }
            ) || matches!(task.status, Status::Paused | Status::Waiting)
                || task.ended()
            {
                crate::poc::timings::close_after_settle(id, crate::poc::timings::now());
            }
        }
        Ok(task)
    }
    /// A terminal awaiting its task checkpoint still needs a full current-inventory
    /// release. This durable barrier survives loss of the volatile response reservation.
    pub fn poc_configuration_ready(&self) -> Result<(), String> {
        for task in self.poc.values().filter(|task| !task.ended()) {
            let report = task
                .pending
                .as_ref()
                .and_then(|pending| self.poc_committed(pending));
            if let Some(report) = report.filter(|report| report.settles_call()) {
                if !matches!(report.comparison, crate::jobs::Comparison::AdvisoryMatch) {
                    return Err("inference configuration refused: recorded task result differs from its intent and cannot checkpoint; inspect the finding, then Stop task before configuring; remote effects and command holds remain".into());
                }
                return Err("inference configuration refused: recorded task result awaits recovery; Resume collection in the original session before configuring; then retry configuration".into());
            }
        }
        Ok(())
    }
    pub fn poc_committed(&self, pending: &Pending) -> Option<&crate::jobs::Report> {
        self.dispatch
            .latest_job(pending.call)
            .filter(|r| r.evidence.job == pending.job)
    }
    pub fn poc_binding_current(&self, binding: &Binding) -> Result<(), String> {
        self.poc_authority(&binding.task, &binding.session)?;
        let task = self
            .poc
            .get(&binding.task)
            .ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        // After append, current authority also gates the final send and response boundary.
        let revision = if task.pending.is_some() {
            binding.revision.checked_add(1)
        } else {
            Some(binding.revision)
        };
        if revision != Some(task.revision) {
            return Err("stale task command".into());
        }
        Ok(())
    }
    pub async fn poc_append(
        &mut self,
        binding: &Binding,
        entry: &Entry,
        approval: &Approval,
    ) -> Result<u64, AppendRefusal> {
        self.poc_binding_current(binding)
            .map_err(AppendRefusal::Storage)?;
        let task = self
            .poc_task(&binding.task)
            .map_err(AppendRefusal::Storage)?;
        let proposal = task
            .proposal
            .as_ref()
            .ok_or_else(|| AppendRefusal::Storage("missing task proposal".into()))?;
        let replayable = matches!(proposal.tool, Tool::Exec { .. });
        let placement_elevation = if matches!(proposal.tool, Tool::RequestAiKey { .. }) {
            Some(
                self.poc_target(&entry.machine)
                    .ok_or_else(|| AppendRefusal::Storage("stored target missing".into()))?
                    .elevation,
            )
        } else {
            None
        };
        if !task.preparing_read() {
            self.poc_tool(&binding.task, &binding.session, &proposal.tool)
                .map_err(AppendRefusal::Storage)?;
        }
        if task.pending.is_some()
            || task.revision != binding.revision
            || entry.provenance.as_ref().and_then(|p| p.session.as_deref())
                != Some(&binding.session)
        {
            return Err(AppendRefusal::Storage("stale task command".into()));
        }
        self.check_signature(&entry.machine, &entry.command).await?;
        self.poc_check_command(binding, &entry.machine).await?;
        let intent = Intent {
            call: self.next,
            machine: entry.machine.clone(),
            command: hex::encode(&entry.command),
            approval: Some(approval.clone()),
            job: Some(hex::encode(random::<24>().map_err(AppendRefusal::Storage)?)),
            provenance: entry.provenance.clone(),
        };
        // Standard input is deliberately absent from the journal. Only ordinary
        // command wrappers can carry an exact, replayable launch preparation.
        let prepared = if replayable {
            let elevation = self
                .poc_target(&entry.machine)
                .ok_or_else(|| AppendRefusal::Storage("stored target missing".into()))?
                .elevation;
            let wrapper = crate::jobs::launch_with_elevation(
                intent.job.as_deref().expect("new job"),
                &entry.machine,
                &entry.command,
                elevation,
            );
            Some(crate::dispatch::PreparedLaunch {
                call: intent.call,
                job: intent.job.clone().expect("new job"),
                elevation,
                wrapper_sha256: hex::encode(Sha256::digest(wrapper.as_bytes())),
            })
        } else {
            None
        };
        let record = Record::Command {
            binding: binding.clone(),
            intent,
            launch: prepared,
        };
        let projected = self
            .project_poc(self.next, &record)
            .map_err(AppendRefusal::Storage)?;
        self.poc_record_safe(&record)
            .map_err(AppendRefusal::Storage)?;
        let number = self
            .commit(&Event::Poc(record.clone()))
            .await
            .map_err(AppendRefusal::Storage)?;
        self.apply_poc(number, &record)
            .expect("validated task intent applies after commit");
        if let Some(elevation) = placement_elevation {
            crate::poc::run::mark_unsent_placement(
                &binding.task,
                projected
                    .pending
                    .expect("command installs pending identity"),
                elevation,
            );
        }
        Ok(number)
    }

    #[cfg(any(
        target_arch = "wasm32",
        all(feature = "history-bench", not(target_arch = "wasm32"))
    ))]
    pub(crate) async fn poc_launch_transmission(
        &mut self,
        call: u64,
        sent: &[u8],
    ) -> Result<(), String> {
        let Some(fence) = self.dispatch.launches.get(&call) else {
            // Historical calls and standard-input jobs retain the original dispatch path.
            return Ok(());
        };
        if hex::encode(Sha256::digest(sent)) != fence.prepared.wrapper_sha256 {
            return Err("prepared launch bytes differ".into());
        }
        let attempt = crate::dispatch::LaunchAttempt {
            call,
            job: fence.prepared.job.clone(),
        };
        self.dispatch.check_launch_attempt(&attempt, false)?;
        self.commit(&Event::LaunchTransmission(attempt.clone()))
            .await?;
        self.dispatch
            .launch_attempt(&attempt, false)
            .expect("validated launch reservation applies after commit");
        Ok(())
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn poc_may_recover_missing_launch(&self, task: &Task) -> bool {
        let Some(check) = task.verification_pending() else {
            return task.pending.is_some();
        };
        // A verification is an exec. It needs a saved, unused reservation for
        // recovery, regardless of the task's current wait or pause reason.
        self.dispatch
            .launches
            .get(&check.call)
            .is_some_and(|fence| {
                fence.prepared.job == check.job && !fence.attempted && !fence.resent
            })
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) async fn poc_resend(
        &mut self,
        binding: &Binding,
        session: &Session,
        call: u64,
        job: &str,
        elevation: crate::jobs::Elevation,
        pinned: &str,
    ) -> Result<Option<crate::harness::RecoveryLaunch>, AppendRefusal> {
        let storage = AppendRefusal::Storage;
        self.poc_authority(&binding.task, &binding.session)
            .map_err(storage)?;
        self.check_current_session(session).map_err(storage)?;
        let task = self.poc_task(&binding.task).map_err(storage)?;
        if session.identity != binding.session
            || task.revision != binding.revision
            || task.pending.as_ref()
                != Some(&Pending {
                    call,
                    job: job.into(),
                })
        {
            return Err(storage("stale task collection".into()));
        }
        let fence = self.dispatch.launches.get(&call);
        let placement = crate::poc::run::unsent_placement(&task.id, call, job);
        let Some(prepared_elevation) = fence.map(|fence| fence.prepared.elevation).or(placement)
        else {
            return Ok(None);
        };
        if fence.is_some_and(|fence| fence.attempted || fence.resent) {
            return Ok(None);
        }
        let intent = self
            .dispatch
            .check_missing_launch(call, job)
            .map_err(storage)?;
        if fence.is_some_and(|fence| fence.prepared.job != job)
            || prepared_elevation != elevation
            || intent.machine != task.machine
            || intent.provenance.as_ref().is_none_or(|p| {
                p.session.as_deref() != Some(&binding.session)
                    || p.target != crate::dispatch::Target::Entry(task.machine.clone())
                    || p.requester != crate::dispatch::Requester::Session
            })
        {
            return Err(storage("prepared launch authority differs".into()));
        }
        if intent.approval
            != Some(Approval::HarnessPin {
                machine: task.machine.clone(),
                fingerprint: pinned.into(),
            })
        {
            return Err(storage("prepared launch approval differs".into()));
        }
        let proposal = task
            .proposal
            .as_ref()
            .ok_or_else(|| storage("missing task proposal".into()))?;
        let stdin = match &proposal.tool {
            Tool::Exec { machine, command }
                if fence.is_some()
                    && machine == &intent.machine
                    && hex::encode(command.as_bytes()) == intent.command =>
            {
                None
            }
            Tool::RequestAiKey { machine, .. }
                if fence.is_none() && task.ai_key_approved && machine == &intent.machine =>
            {
                self.poc_target(machine)
                    .filter(|target| target.pin == pinned && target.elevation == elevation)
                    .ok_or_else(|| storage("placement target authority differs".into()))?;
                let entry = self
                    .ai_key(&task.id, &proposal.call_id)
                    .ok_or_else(|| storage("AI key custody missing".into()))?;
                let key = entry
                    .key
                    .as_ref()
                    .ok_or_else(|| storage("AI key custody missing".into()))?;
                if hex::encode(super::ai_keys::command(&entry.path, key.0.len())) != intent.command
                {
                    return Err(storage(
                        "placement command differs from recorded intent".into(),
                    ));
                }
                Some(zeroize::Zeroizing::new(key.0.as_bytes().to_vec()))
            }
            _ => return Ok(None),
        };
        let preparing = task.preparing_read();
        let machine = task.machine.clone();
        if !preparing {
            self.poc_tool(&binding.task, &binding.session, &proposal.tool)
                .map_err(storage)?;
        }
        let command =
            hex::decode(&intent.command).map_err(|_| storage("launch command hex".into()))?;
        let texts = [
            crate::jobs::launch_with_input,
            crate::jobs::launch_with_input_1_0,
        ];
        let wrapper = texts
            .iter()
            .map(|text| text(job, &machine, &command, elevation, stdin.is_some()).into_bytes())
            .find(|wrapper| {
                fence.is_none_or(|fence| {
                    hex::encode(Sha256::digest(wrapper)) == fence.prepared.wrapper_sha256
                })
            })
            .ok_or_else(|| storage("prepared launch bytes differ".into()))?;
        self.check_signature(&machine, &command).await?;
        // Exempt exactly this call's hold. Its authoritative state stays unresolved.
        self.dispatch
            .check_command_except(&machine, Some(call))
            .map_err(AppendRefusal::Policy)?;
        if !preparing {
            self.dispatch
                .check_installation(&machine)
                .map_err(storage)?;
        }
        if self.pending_machine(&machine) {
            return Err(storage("proposal approval pending".into()));
        }
        if stdin.is_none() {
            let attempt = crate::dispatch::LaunchAttempt {
                call,
                job: job.into(),
            };
            self.dispatch
                .check_launch_attempt(&attempt, true)
                .map_err(storage)?;
            self.commit(&Event::Resend(attempt.clone()))
                .await
                .map_err(storage)?;
            self.dispatch
                .launch_attempt(&attempt, true)
                .expect("validated resend reservation applies after commit");
        } else {
            // The channel is already open. Returning this placement reaches the first
            // exec poll without yielding, so check its contact here under the writer.
            self.check_bound_contact(session, &machine)
                .map_err(storage)?;
        }
        Ok(Some(crate::harness::RecoveryLaunch { wrapper, stdin }))
    }
    pub(super) fn apply_poc(&mut self, number: u64, record: &Record) -> Result<(), String> {
        // Validate the new record, not previously committed transcript bytes. Settle
        // protects its derived outcome separately before checkpointing it.
        self.poc_record_safe(record)?;
        let task = match record {
            Record::Create { .. }
            | Record::Start { .. }
            | Record::RenewAiKey { .. }
            | Record::TakeOverRenewal { .. }
            | Record::Rerun { .. }
            | Record::DisposeUnknown { .. }
            | Record::RecoverCommand { .. } => self.project_poc(number, record)?,
            Record::Change { id, .. }
            | Record::Command {
                binding: Binding { task: id, .. },
                ..
            } => {
                // Replay refuses the store on error; it does not need a rollback copy.
                // Live callers have already projected successfully before committing.
                let mut task = self.poc.remove(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
                task.read_as_1_0();
                self.project_poc_task(number, record, task)?
            }
        };
        self.apply_poc_key_class(record, &task);
        if let Record::Rerun { disposition, .. }
        | Record::DisposeUnknown { disposition, .. }
        | Record::RecoverCommand { disposition, .. } = record
        {
            // The projection has checked this exact prefix, including duplicate refusal.
            let report = self.dispatch.disposition(number, disposition.clone());
            if !matches!(report, DispositionReport::Accepted { .. }) {
                return Err("rerun disposition refused".into());
            }
        }
        if let Record::Command { intent, launch, .. } = record {
            self.apply_intent(number, intent.clone())?;
            if let Some(prepared) = launch {
                self.dispatch.prepare_launch(prepared.clone())?;
            }
        }
        if let Record::Start { session, .. } = record
            && let Some(acceptance) = self.poc_new_acceptance(session)?
        {
            self.push_acceptance(acceptance);
        }
        if let Record::RenewAiKey {
            replacement: Some(key),
            ..
        } = record
        {
            self.ai_key_retirements.insert(
                task.id.clone(),
                super::ai_keys::Retirement {
                    key: key.clone(),
                    state: super::ai_keys::RetirementState::Needed,
                },
            );
        }
        if matches!(record, Record::RenewAiKey { .. }) {
            self.poc_creation_order.push(task.id.clone());
        }
        if matches!(record, Record::Create { .. } | Record::Start { .. }) {
            self.poc_creation_order.push(task.id.clone());
            self.poc_by_session
                .insert(task.start_session.clone(), task.id.clone());
        }
        self.save_poc_task(task);
        Ok(())
    }
    fn apply_poc_key_class(&mut self, record: &Record, task: &Task) {
        if let Record::Change {
            change:
                Change::AiKeyClassDecision {
                    answer: super::poc_targets::KeyCardAnswer::OnlyMe,
                    at,
                    ..
                },
            ..
        } = record
        {
            self.apply_key_card_class(&task.machine, *at);
        }
    }
    fn project_poc(&self, number: u64, record: &Record) -> Result<Task, String> {
        if let Record::TakeOverRenewal {
            id,
            expected,
            session,
        } = record
        {
            let mut task = self.poc_task(id)?;
            let exposure = self
                .session_exposure(session)
                .ok_or("renewal takeover requires binding")?;
            if task.ended()
                || !crate::poc::key_renewal::is_renewal(&task)
                || task.revision != *expected
                || !self.ended_sessions.contains(&task.start_session)
                || self.ended_sessions.contains(session)
                || exposure.bound_set.len() != 1
                || exposure.bound_set[0].machine != task.machine
                || !self.accepted_no_brief(session)
                || self.goal(session).is_none()
                || self.poc.values().any(|other| {
                    other.id != task.id
                        && other.machine == task.machine
                        && !other.ended()
                        && crate::poc::key_renewal::is_renewal(other)
                })
            {
                return Err("AI key renewal takeover refused".into());
            }
            task.start_session = session.clone();
            task.revision = task
                .revision
                .checked_add(1)
                .ok_or(crate::poc::wait::REVISION_EXHAUSTED)?;
            // Pending call/job, proposal, custody and retirement evidence are unchanged.
            return Ok(task);
        }
        if let Record::Rerun {
            confirmation,
            disposition,
            track_command,
        } = record
        {
            return self.project_rerun(number, confirmation, disposition, *track_command);
        }
        if let Record::DisposeUnknown {
            confirmation,
            disposition,
        } = record
        {
            return self.project_dispose_unknown(number, confirmation, disposition);
        }
        if let Record::RecoverCommand {
            confirmation,
            disposition,
        } = record
        {
            return self.project_recover_command(number, confirmation, disposition);
        }
        if let Record::Create {
            id,
            session,
            limits,
        }
        | Record::Start {
            id,
            session,
            limits,
        }
        | Record::RenewAiKey {
            id,
            session,
            limits,
            ..
        } = record
        {
            let renewal = matches!(record, Record::RenewAiKey { .. });
            if matches!(record, Record::Start { .. }) {
                self.poc_new_acceptance(session)?;
            }
            let goal = self.goal(session).ok_or("task requires recorded goal")?;
            let exposure = self
                .session_exposure(session)
                .ok_or("task requires binding")?;
            if self.ended_sessions.contains(session)
                || id.len() != 48
                || hex::decode(id).is_err()
                || self.poc.contains_key(id)
                || (!renewal && self.poc_session_task(session).is_some())
                || exposure.bound_set.len() != 1
                || limits.requests == 0
                || limits.steps == 0
                || ((matches!(record, Record::Create { .. }) || renewal)
                    && !self.accepted_no_brief(session))
            {
                return Err("invalid task creation".into());
            }
            if renewal
                && (self.poc_needs_declaration(&exposure.bound_set[0].machine)
                    || !self
                        .poc_targets
                        .get(&exposure.bound_set[0].machine)
                        .is_some_and(|target| {
                            target
                                .application_inference_keys
                                .iter()
                                .any(|key| key.application == "Hermes Agent")
                        })
                    || self.poc.values().any(|task| {
                        task.machine == exposure.bound_set[0].machine
                            && (task.start_session == *session
                                || matches!(
                                    record,
                                    Record::RenewAiKey {
                                        replacement: Some(_),
                                        ..
                                    }
                                ))
                            && crate::poc::key_renewal::is_renewal(task)
                            && !task.ended()
                    }))
            {
                return Err("AI key renewal is unavailable for this machine.".into());
            }
            if let Record::RenewAiKey {
                replacement: Some(key),
                ..
            } = record
                && self.installed_hermes_key(&exposure.bound_set[0].machine) != Some(key)
            {
                return Err("AI key replacement is not the installed key".into());
            }
            return Ok(Task {
                id: id.clone(),
                start_session: session.clone(),
                goal: if renewal {
                    crate::poc::key_renewal::GOAL.into()
                } else {
                    goal.text.clone()
                },
                template: if renewal {
                    Some(
                        if matches!(
                            record,
                            Record::RenewAiKey {
                                replacement: Some(_),
                                ..
                            }
                        ) {
                            crate::poc::key_renewal::ID
                        } else {
                            crate::poc::key_renewal::LEGACY_ID
                        }
                        .into(),
                    )
                } else {
                    goal.template.clone()
                },
                options: if renewal { None } else { goal.options.clone() },
                inputs: if renewal { None } else { goal.inputs.clone() },
                help: None,
                found_by_1_0: vec![],
                machine: exposure.bound_set[0].machine.clone(),
                approved_plan: None,
                completed: vec![],
                proposal: renewal.then(|| Proposal {
                    call_id: crate::poc::key_renewal::KEY.into(),
                    tool: Tool::RequestAiKey {
                        machine: exposure.bound_set[0].machine.clone(),
                        application: "Hermes Agent".into(),
                        purpose: "The control center's own AI agent".into(),
                    },
                    check: None,
                    report: None,
                }),
                ai_key_approved: false,
                ai_key_approved_cap: None,
                ai_key_approved_policy: None,
                pending: None,
                status: if renewal {
                    Status::Waiting
                } else {
                    Status::Running
                },
                pause_reason: None,
                requests: 0,
                steps: 0,
                limits: limits.clone(),
                checks: vec![],
                read_plan: vec![],
                previous_reads: vec![],
                reports: vec![],
                findings: vec![],
                notes: vec![],
                verdict: None,
                verification: vec![],
                verifying: false,
                requesting: false,
                request_recoveries: 0,
                malformed: None,
                completion_tokens: initial_completion_tokens(),
                before_setup: None,
                revision: 0,
                inspection_record: None,
                block_origins: BTreeMap::new(),
                unmet_commands: Vec::new(),
                commands_recorded_as_run: Vec::new(),
                recovery_commands: Vec::new(),
            });
        }
        let id = match record {
            Record::Change { id, .. } => id,
            Record::Command { binding, .. } => &binding.task,
            _ => unreachable!(),
        };
        let task = self.poc.get(id).ok_or(crate::poc::wait::UNKNOWN_TASK)?;
        let task = {
            let timing = super::unlock_marks::Timer::new(super::unlock_marks::Mark::TaskCopy);
            timing.count(super::unlock_marks::Counter::TaskCopies, 1);
            timing.count(
                super::unlock_marks::Counter::TaskCopySteps,
                task.completed.len() as u64,
            );
            task.clone()
        };
        self.project_poc_task(number, record, task)
    }

    fn project_poc_task(
        &self,
        number: u64,
        record: &Record,
        mut task: Task,
    ) -> Result<Task, String> {
        let expected = match record {
            Record::Change { expected, .. } => *expected,
            Record::Command { binding, .. } => binding.revision,
            _ => unreachable!(),
        };
        if task.revision != expected || task.ended() {
            return Err(crate::poc::wait::STALE_TASK.into());
        }
        task.unmet_commands = task
            .unmet_commands
            .iter()
            .filter(|command| !self.command_obligation_met(&task, command))
            .cloned()
            .collect();
        task.reconcile_command_findings();
        if self.ended_sessions.contains(&task.start_session)
            && !matches!(
                record,
                Record::Change {
                    change: Change::Abandon,
                    ..
                }
            )
        {
            return Err("task session ended".into());
        }
        match record {
            Record::Command {
                binding,
                intent,
                launch,
            } => {
                let proposal = task.proposal.as_ref().ok_or("missing task proposal")?;
                if let Some(prepared) = launch
                    && (!matches!(proposal.tool, Tool::Exec { .. })
                        || prepared.call != intent.call
                        || intent.job.as_deref() != Some(prepared.job.as_str()))
                {
                    return Err("launch preparation differs from task intent".into());
                }
                let (machine, command) = match &proposal.tool {
                    Tool::Exec { machine, command } => (machine, command.clone()),
                    Tool::RequestAiKey { machine, .. } => {
                        let entry = self
                            .ai_key(&task.id, &proposal.call_id)
                            .ok_or("AI key custody missing")?;
                        if entry.key.is_none() {
                            return Err("AI key custody missing".into());
                        }
                        (
                            machine,
                            super::ai_keys::command(
                                &entry.path,
                                entry.key.as_ref().ok_or("AI key custody missing")?.0.len(),
                            ),
                        )
                    }
                    _ => return Err("task command tool".into()),
                };
                if binding.session != task.start_session
                    || self.ended_sessions.contains(&binding.session)
                    || task.pending.is_some()
                    || task.requesting
                    || intent.call != number
                    || intent.machine != task.machine
                    || machine != &task.machine
                    || intent.command != hex::encode(&command)
                    || intent.provenance.as_ref().is_none_or(|p| {
                        p.session.as_ref() != Some(&binding.session)
                            || p.target != crate::dispatch::Target::Entry(task.machine.clone())
                            || p.requester != crate::dispatch::Requester::Session
                    })
                {
                    return Err("task command association differs".into());
                }
                let job = intent
                    .job
                    .as_ref()
                    .ok_or("task command requires job identity")?
                    .clone();
                self.dispatch.check_intent(number, intent)?;
                if let Some(prepared) = launch {
                    self.dispatch.check_new_launch(intent, prepared)?;
                }
                task.pending = Some(Pending {
                    call: number,
                    job: job.clone(),
                });
                if let Some(index) = proposal.check {
                    if index != task.verification.len() {
                        return Err("verification order".into());
                    }
                    let commands = if proposal.check_batch() {
                        task.checks[index..proposal.check_batch_end(task.checks.len())].to_vec()
                    } else {
                        vec![command.clone()]
                    };
                    task.verification
                        .extend(commands.into_iter().map(|command| Verification {
                            command,
                            job: job.clone(),
                            exit_status: None,
                            excerpt: String::new(),
                            observation: None,
                        }));
                }
                if let Some(index) = proposal.report {
                    let report = task
                        .reports
                        .get_mut(index)
                        .ok_or("missing optional report")?;
                    report.job = Some(job);
                    report.status = "pending".into();
                }
                task.active();
            }
            Record::Change { change, .. } => {
                match change {
                    Change::PrepareRead => {
                        if task.before_setup.is_some()
                            || task.proposal.is_some()
                            || task.pending.is_some()
                            || task.verifying
                            || !self.poc_needs_declaration(&task.machine)
                        {
                            return Err("pre-proposal listeners read is not eligible".into());
                        }
                        task.requesting = false;
                        if task.steps >= task.limits.steps {
                            task.pause("step limit reached; raise limits and Resume");
                        } else if task.requests >= task.limits.requests {
                            task.pause("request limit reached; raise limits and Resume");
                        } else {
                            task.steps += 1;
                            task.before_setup = Some(BeforeSetup {
                                settled: false,
                                observation: None,
                            });
                            task.proposal = Some(Proposal {
                                call_id: format!("$before:{}", task.steps),
                                tool: Tool::Exec {
                                    machine: task.machine.clone(),
                                    command: crate::poc::completion::Read::Listeners.command(),
                                },
                                check: None,
                                report: None,
                            });
                            task.active();
                        }
                    }
                    Change::SkipRead(why) => {
                        if !task.preparing_read() || task.pending.is_some() {
                            return Err("no refused pre-proposal read".into());
                        }
                        task.before_setup.as_mut().expect("attempt").settled = true;
                        let p = task.proposal.take().expect("read");
                        task.completed.push((
                            p.call_id,
                            p.tool,
                            crate::goals::untrusted("tool_output", json!({"refused":why})),
                        ));
                        task.active();
                    }
                    Change::Abandon => {
                        task.status = Status::Abandoned;
                        task.ai_key_approved_policy = None;
                        task.pause_reason = Some(
                        "local orchestration abandoned; remote effects and command holds remain"
                            .into(),
                    );
                        task.requesting = false;
                    }
                    Change::Pause(why) => {
                        if why.trim().is_empty() {
                            return Err("empty pause".into());
                        }
                        if task.verifying
                            && task.proposal.as_ref().is_some_and(|p| p.check.is_some())
                        {
                            task.verdict = None;
                            task.pause(format!("{}. {why}", crate::poc::completion::UNKNOWN));
                        } else {
                            task.pause(why);
                        }
                    }
                    Change::Raise(limits) => {
                        if limits.requests < task.limits.requests
                            || limits.steps < task.limits.steps
                            || limits.requests > 1000
                            || limits.steps > 2000
                        {
                            return Err(
                                "limits may only increase, up to 1000 requests and 2000 steps"
                                    .into(),
                            );
                        }
                        task.limits = limits.clone();
                    }
                    Change::RecoverRequest => {
                        if !task.requesting
                            || task.pending.is_some()
                            || task.proposal.is_some()
                            || task.verifying
                        {
                            return Err("no interrupted task request".into());
                        }
                        // Keep the consumed Request and all committed history. A fresh
                        // Request passes normal readiness and limits before any fetch.
                        task.requesting = false;
                        if task.request_recoveries >= crate::poc::inference::MAX_RETRIES {
                            task.pause("The AI connection was interrupted repeatedly. Check the connection, then Resume to try again.");
                        } else {
                            task.request_recoveries += 1;
                            task.active();
                        }
                    }
                    Change::Request => {
                        if task.pending.is_some() || task.proposal.is_some() || task.verifying {
                            return Err("task has a next action already".into());
                        }
                        task.requesting = false;
                        if task.steps >= task.limits.steps {
                            task.pause("step limit reached; raise limits and Resume");
                        } else if task.requests >= task.limits.requests {
                            task.pause("request limit reached; raise limits and Resume");
                        } else if task
                            .help
                            .as_ref()
                            .is_some_and(|help| task.requests >= help.until)
                        {
                            task.help = None;
                            task.pause("The AI used its replies for this step without finishing. Try the step again, or let the AI look once more.");
                        } else {
                            if task.status == Status::Paused {
                                // Only an explicit Resume reaches a paused task.
                                task.request_recoveries = 0;
                            }
                            if task.status == Status::Paused
                                && task.malformed.as_ref().is_some_and(|m| m.count >= 3)
                            {
                                task.malformed = None;
                            }
                            task.requests += 1;
                            task.requesting = true;
                            task.active();
                        }
                    }
                    Change::Malformed { reason, .. }
                    | Change::CutOff { reason }
                    | Change::CutOffAtLimit { reason } => {
                        if !task.requesting
                            || task.pending.is_some()
                            || task.proposal.is_some()
                            || reason.is_empty()
                            || reason.len() > 512
                        {
                            return Err(
                                "no current request or invalid malformed-reply reason".into()
                            );
                        }
                        let cut_off = matches!(
                            change,
                            Change::CutOff { .. }
                                | Change::CutOffAtLimit { .. }
                                | Change::Malformed { cut_off: true, .. }
                        );
                        // Only legacy CutOff records raise the historical cap without a strike.
                        // Malformed and new fixed-limit cutoffs always count a strike.
                        let raising_cap = matches!(change, Change::CutOff { .. })
                            && task.completion_tokens < 16000;
                        if raising_cap {
                            task.completion_tokens = (task.completion_tokens * 2).min(16000);
                        } else if !cut_off {
                            task.completion_tokens = initial_completion_tokens();
                        }
                        let previous = task.malformed.as_ref().map_or(0, |m| m.count);
                        let count = previous + u32::from(!raising_cap);
                        if count > 3 {
                            return Err("malformed-reply bound exhausted".into());
                        }
                        task.requesting = false;
                        task.request_recoveries = 0;
                        task.malformed = Some(Malformed {
                            count,
                            reason: reason.clone(),
                            cut_off,
                        });
                        if count == 3 {
                            let prefix = if matches!(
                                change,
                                Change::CutOff { .. } | Change::CutOffAtLimit { .. }
                            ) {
                                "the AI's reply was cut off; 3 unusable replies in a row; last reason: "
                            } else {
                                "3 malformed replies in a row; last reason: "
                            };
                            const SUFFIX: &str = ". Resume asks the model again.";
                            let available = 512 - prefix.len() - SUFFIX.len();
                            let last = if reason.len() > available {
                                let mut end = available - "…".len();
                                while !reason.is_char_boundary(end) {
                                    end -= 1;
                                }
                                format!("{}…", &reason[..end])
                            } else {
                                reason.clone()
                            };
                            task.pause(format!("{prefix}{last}{SUFFIX}"));
                        } else {
                            task.active();
                        }
                    }
                    Change::Propose { call_id, tool }
                    | Change::ProposeBlock { call_id, tool, .. }
                    | Change::ProposeDone { call_id, tool, .. }
                    | Change::ProposeOperator { call_id, tool, .. }
                    | Change::ProposeFixed { call_id, tool }
                    | Change::ProposeAddition { call_id, tool } => {
                        let addition = matches!(change, Change::ProposeAddition { .. });
                        if addition && !matches!(tool, Tool::ProposeDeclaration { .. }) {
                            return Err("only requirements can be added to".into());
                        }
                        let fixed = addition || matches!(change, Change::ProposeFixed { .. });
                        if fixed != crate::poc::standard_setup::fixed(&task) {
                            return Err("the standard setup runs only its fixed steps".into());
                        }
                        if matches!(change, Change::ProposeBlock { .. })
                            && (task.template.as_deref() != Some(crate::poc::template::ID)
                                || !matches!(tool, Tool::Exec { machine, .. } if machine == &task.machine))
                        {
                            return Err(
                                "block origin requires an exec on the control-center machine"
                                    .into(),
                            );
                        }
                        if matches!(change, Change::ProposeDone { .. })
                            && !matches!(tool, Tool::Done { .. })
                        {
                            return Err("done proposal requires a done tool".into());
                        }
                        let operator_refusal =
                            if let Change::ProposeOperator { refusal, .. } = change {
                                if !matches!(tool, Tool::AskOperator { .. }) {
                                    return Err("No operator question is pending.".into());
                                }
                                refusal.as_ref()
                            } else {
                                if matches!(tool, Tool::AskOperator { .. }) {
                                    return Err("The question needs a recorded admission.".into());
                                }
                                None
                            };
                        if task.requesting == fixed
                            || task.verifying
                            || task.pending.is_some()
                            || task.proposal.is_some()
                        {
                            return Err("no current task request".into());
                        }
                        task.requesting = false;
                        task.request_recoveries = 0;
                        task.malformed = None;
                        task.completion_tokens = initial_completion_tokens();
                        task.ai_key_approved = false;
                        task.ai_key_approved_cap = None;
                        task.ai_key_approved_policy = None;
                        let wire = serde_json::to_value(tool).map_err(|_| "tool encoding")?;
                        Tool::parse(&wire)?;
                        if call_id.is_empty()
                            || call_id.len() > 256
                            || call_id.starts_with('$') != fixed
                            || (fixed && !call_id.starts_with(crate::poc::standard_setup::PREFIX))
                            || task.completed.iter().any(|(id, _, _)| id == call_id)
                        {
                            return Err("invalid or duplicate task call ID".into());
                        }
                        if let Change::ProposeBlock { origin, .. } = change {
                            task.block_origins.insert(call_id.clone(), origin.clone());
                        }
                        if task.steps >= task.limits.steps {
                            task.pause("step limit reached; raise limits and Resume");
                        } else {
                            task.steps += 1;
                            task.active();
                            if task.help.is_some()
                                && !matches!(tool, Tool::Exec { .. } | Tool::AskOperator { .. })
                            {
                                // `done` hands the step back to the fixed steps, which check it.
                                let outcome = if matches!(tool, Tool::Done { .. }) {
                                    task.help = None;
                                    json!({"handed_back":true})
                                } else {
                                    json!({"refused":"only exec, ask_operator and done are available for this step"})
                                };
                                task.completed.push((
                                    call_id.clone(),
                                    tool.clone(),
                                    crate::goals::untrusted("tool_output", outcome),
                                ));
                            } else if !matches!(tool, Tool::AskOperator { .. })
                                && tool.machine() != task.machine
                            {
                                task.completed.push((
                                    call_id.clone(),
                                    tool.clone(),
                                    crate::goals::untrusted(
                                        "tool_output",
                                        json!({"refused":"bound set"}),
                                    ),
                                ));
                            } else {
                                let admission = match tool {
                                Tool::ProposeDeclaration { declaration, .. } => {
                                    if addition == self.poc_needs_declaration(&task.machine) { Err("declaration: installation declaration is already approved".into()) }
                                    else { crate::poc::completion::proposal(declaration).and_then(|parsed| self.dispatch.check_proposal(&crate::declaration::Proposal::Declaration { machine: task.machine.clone(), declaration: parsed }).map_err(|why| crate::poc::proposal::semantic(declaration, &why))) }
                                }
                                _ if self.poc_needs_declaration(&task.machine) => Err("propose the installation declaration before commands or done".into()),
                                _ => Ok(()),
                            };
                                if let Err(why) = admission {
                                    if fixed {
                                        return Err(why);
                                    }
                                    task.completed.push((
                                        call_id.clone(),
                                        tool.clone(),
                                        crate::goals::untrusted(
                                            "tool_output",
                                            json!({"refused":why}),
                                        ),
                                    ));
                                } else {
                                    match tool {
                                        Tool::Exec { .. }
                                        | Tool::ProposeDeclaration { .. }
                                        | Tool::RequestAiKey { .. } => {
                                            task.proposal = Some(Proposal {
                                                call_id: call_id.clone(),
                                                tool: tool.clone(),
                                                check: None,
                                                report: None,
                                            });
                                            task.active();
                                        }
                                        Tool::AskOperator { .. } => {
                                            if let Some(reason) = operator_refusal {
                                                task.completed.push((
                                                    call_id.clone(),
                                                    tool.clone(),
                                                    crate::goals::untrusted(
                                                        "tool_output",
                                                        json!({"refused":reason}),
                                                    ),
                                                ));
                                            } else {
                                                task.proposal = Some(Proposal {
                                                    call_id: call_id.clone(),
                                                    tool: tool.clone(),
                                                    check: None,
                                                    report: None,
                                                });
                                                task.active();
                                            }
                                        }
                                        Tool::OfferFile { path, label, .. } => {
                                            let result = if crate::poc::files::allowed_path(path) {
                                                json!({"status":"offered","label":label})
                                            } else {
                                                json!({"refused":"Only absolute file paths outside /var/lib/tau-web/ can be offered."})
                                            };
                                            task.completed.push((
                                                call_id.clone(),
                                                tool.clone(),
                                                crate::goals::untrusted("tool_output", result),
                                            ));
                                        }
                                        Tool::Done { checks, urls, .. } => {
                                            let unvisited = match change {
                                                Change::ProposeDone { unvisited_urls, .. } => {
                                                    unvisited_urls.as_deref().unwrap_or_default()
                                                }
                                                _ => &[],
                                            };
                                            let declaration = self.dispatch.approved_entries
                                                [&task.machine]
                                                .declaration
                                                .as_ref()
                                                .ok_or("approved declaration missing")?;
                                            task.read_plan =
                                                if matches!(change, Change::ProposeDone { .. }) {
                                                    crate::poc::completion::reads_for_urls(
                                                        declaration,
                                                        urls,
                                                    )?
                                                } else {
                                                    crate::poc::completion::reads(declaration)?
                                                };
                                            task.read_plan.retain(|read| {
                                                !matches!(read,
                                                crate::poc::completion::Read::SignIn { url }
                                                if unvisited.iter().any(|entry| &entry.url == url))
                                            });
                                            if task.template.as_deref()
                                                == Some(crate::poc::template::ID)
                                            {
                                                let Change::ProposeDone {
                                                    control_center_hashes: Some(hashes),
                                                    ..
                                                } = change
                                                else {
                                                    return Err("template done requires recorded script hashes".into());
                                                };
                                                if !hashes.iter().all(|hash| {
                                                    hash.len() == 64
                                                        && hash.bytes().all(|b| {
                                                            b.is_ascii_digit()
                                                                || (b'a'..=b'f').contains(&b)
                                                        })
                                                }) {
                                                    return Err(
                                                        "invalid recorded script hashes".into()
                                                    );
                                                }
                                                task.read_plan.push(
                                                    crate::poc::completion::Read::ControlCenter {
                                                        hashes: hashes.clone(),
                                                    },
                                                );
                                            }
                                            task.checks = task
                                                .read_plan
                                                .iter()
                                                .map(crate::poc::completion::Read::command)
                                                .collect();
                                            task.reports = checks
                                                .iter()
                                                .filter(|command| {
                                                    !task
                                                        .checks
                                                        .iter()
                                                        .any(|check| command.trim() == check.trim())
                                                })
                                                .map(|command| OptionalReport {
                                                    command: command.clone(),
                                                    status: "queued".into(),
                                                    job: None,
                                                    exit_status: None,
                                                    excerpt: String::new(),
                                                })
                                                .collect();
                                            task.verifying = true;
                                            task.status = Status::Verifying;
                                            let mut outcome = json!({"verification_required":true});
                                            if !unvisited.is_empty() {
                                                outcome["unvisited_urls"] = json!(unvisited);
                                            }
                                            if let Change::ProposeDone {
                                                missing_files: Some(names),
                                                ..
                                            } = change
                                                && !names.is_empty()
                                            {
                                                outcome["missing_files"] = json!(names);
                                            }
                                            task.completed.push((
                                                call_id.clone(),
                                                tool.clone(),
                                                crate::goals::untrusted("tool_output", outcome),
                                            ));
                                        }
                                        Tool::Job { .. } | Tool::Typed { .. } => {
                                            task.completed.push((call_id.clone(), tool.clone(), crate::goals::untrusted("tool_output", json!({"unavailable":"operation unavailable in this task runner"}))));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Change::OperatorAnswer { call_id, answer } => {
                        let proposal = task
                            .proposal
                            .as_ref()
                            .ok_or("The question is no longer available.")?;
                        let Tool::AskOperator { choices, .. } = &proposal.tool else {
                            return Err("The question is no longer available.".into());
                        };
                        if !task.awaiting_operator()
                            || &proposal.call_id != call_id
                            || !choices.contains(answer)
                        {
                            return Err("The question is no longer available.".into());
                        }
                        let proposal = task.proposal.take().expect("pending question");
                        task.completed.push((
                            proposal.call_id,
                            proposal.tool,
                            json!({"answer":answer}),
                        ));
                        task.active();
                    }
                    Change::AiKeyDecision {
                        create,
                        approved_cap,
                        approved_policy,
                    } => {
                        if !task.awaiting_ai_key()
                            || (approved_policy.is_some()
                                && (!*create
                                    || *approved_cap != Some(crate::poc::credit::AI_KEY_CAP)))
                            || self
                                .ai_key(&task.id, &task.proposal.as_ref().expect("request").call_id)
                                .is_some()
                        {
                            return Err("AI key decision is no longer available".into());
                        }
                        if *create {
                            task.ai_key_approved = true;
                            task.ai_key_approved_cap = *approved_cap;
                            task.ai_key_approved_policy = *approved_policy;
                        } else {
                            task.ai_key_approved_policy = None;
                            let proposal = task.proposal.take().expect("request");
                            task.completed.push((
                                proposal.call_id,
                                proposal.tool,
                                crate::goals::untrusted(
                                    "tool_output",
                                    json!({"status":"declined"}),
                                ),
                            ));
                        }
                        task.active();
                        if !create
                            && (crate::poc::key_renewal::is_renewal(&task)
                                || crate::poc::standard_setup::gives_key(&task))
                        {
                            task.status = Status::Abandoned;
                        }
                    }
                    Change::AiKeyClassDecision {
                        answer,
                        at,
                        approved_cap,
                        approved_policy,
                    } => {
                        if !task.awaiting_ai_key()
                            || (approved_policy.is_some()
                                && (*answer != super::poc_targets::KeyCardAnswer::OnlyMe
                                    || *approved_cap != Some(crate::poc::credit::AI_KEY_CAP)))
                            || !self.key_card_answer_replays(&task.machine)
                            || !self.poc_targets.contains_key(&task.machine)
                            || !self.dispatch.approved_entries.contains_key(&task.machine)
                            || *at == 0
                            || self
                                .ai_key(&task.id, &task.proposal.as_ref().expect("request").call_id)
                                .is_some()
                        {
                            return Err("AI key decision is no longer available".into());
                        }
                        if *answer == super::poc_targets::KeyCardAnswer::OnlyMe {
                            task.ai_key_approved = true;
                            task.ai_key_approved_cap = *approved_cap;
                            task.ai_key_approved_policy = *approved_policy;
                        } else {
                            task.ai_key_approved_policy = None;
                            let proposal = task.proposal.take().expect("request");
                            let reason = if *answer == super::poc_targets::KeyCardAnswer::OthersToo
                            {
                                "the operator said this machine may serve others; no key was created"
                            } else {
                                "the operator is not sure this machine serves only them; no key was created"
                            };
                            task.completed.push((
                                proposal.call_id,
                                proposal.tool,
                                crate::goals::untrusted(
                                    "tool_output",
                                    json!({"status":"refused","reason":reason}),
                                ),
                            ));
                        }
                        task.active();
                        if let Some(why) = crate::poc::standard_setup::no_key(&task) {
                            task.pause(why);
                        }
                    }
                    Change::AiKeyFailed(reason) => {
                        let proposal = task.proposal.take().ok_or("AI key request missing")?;
                        if !matches!(proposal.tool, Tool::RequestAiKey { .. })
                            || task.pending.is_some()
                            || reason.trim().is_empty()
                        {
                            return Err("AI key failure record refused".into());
                        }
                        let entry = self.ai_key(&task.id, &proposal.call_id);
                        let cap = entry.map_or_else(|| task.ai_key_cap(), |e| e.mint.requested_cap);
                        task.completed.push((proposal.call_id, proposal.tool, crate::goals::untrusted("tool_output", json!({"status":"failed","reason":reason,"path":entry.map(|e| &e.path),"limit_usd":cap}))));
                        task.active();
                        if let Some(why) = crate::poc::standard_setup::no_key(&task) {
                            task.pause(why);
                        }
                    }
                    Change::RejectDeclaration => {
                        let proposal = task.proposal.take().ok_or("no declaration proposal")?;
                        if !matches!(proposal.tool, Tool::ProposeDeclaration { .. }) {
                            return Err("no declaration proposal".into());
                        }
                        task.completed.push((proposal.call_id, proposal.tool, crate::goals::untrusted("tool_output", json!({"rejected":"The operator rejected this declaration. Propose a new declaration."}))));
                        task.pause(if crate::poc::standard_setup::is_standard(&task) {
                            "You did not approve what the standard setup needs, so nothing was installed. Resume shows it again."
                        } else {
                            "Installation declaration rejected; Resume to request another proposal."
                        });
                    }
                    Change::SkipReport(why) => {
                        let proposal = task.proposal.take().ok_or("no optional report")?;
                        let index = proposal.report.ok_or("not an optional report")?;
                        if task.pending.is_some() {
                            return Err("optional report has a pending call".into());
                        }
                        task.reports[index].status = "not run".into();
                        task.reports[index].excerpt = why.clone();
                        task.active();
                    }
                    Change::FixedHelp(on) => {
                        let findings = task.verifying
                            && task.pause_reason.as_deref()
                                == Some(crate::poc::completion::FINDINGS);
                        if !crate::poc::standard_setup::is_standard(&task)
                            || crate::poc::standard_setup::gives_key(&task)
                            || task.status != Status::Paused
                            || task.pending.is_some()
                            || task.proposal.is_some()
                            || *on == task.help.is_some()
                            || (*on
                                && !findings
                                && crate::poc::standard_setup::failure(&task).is_none())
                        {
                            return Err("There is no failed step to look at.".into());
                        }
                        task.requesting = false;
                        task.malformed = None;
                        task.help = on.then(|| Help {
                            from: task.completed.len(),
                            until: task.requests + crate::poc::standard_setup::HELP_REPLIES,
                        });
                        if findings {
                            task.previous_reads
                                .push(std::mem::take(&mut task.verification));
                            task.verifying = false;
                            task.verdict = None;
                        }
                        task.active();
                    }
                    Change::RepairFindings => {
                        if (task.template.as_deref() != Some(crate::poc::template::ID)
                            && !task.findings.iter().any(|finding| {
                                finding.field == crate::delivery::FieldId::UnmetCommand
                            }))
                            || task.status != Status::Paused
                            || task.pause_reason.as_deref()
                                != Some(crate::poc::completion::FINDINGS)
                            || !task.verifying
                            || task.pending.is_some()
                            || task.proposal.is_some()
                            || task.findings.is_empty()
                        {
                            return Err("repair requires paused handover findings".into());
                        }
                        task.previous_reads
                            .push(std::mem::take(&mut task.verification));
                        task.verifying = false;
                        task.verdict = None;
                        task.active();
                    }
                    Change::CommandAlreadyRan { obligation } => {
                        let available = task.unmet_commands.iter().any(|command| {
                            command.created == *obligation
                                && self.command_acknowledgment_available(&task, command)
                        });
                        if !available {
                            return Err("It already ran is available here only for a settled command that the AI cannot repeat, from the findings pause. Nothing was sent.".into());
                        }
                        task.record_command_as_run(*obligation)?;
                        task.restart_checks();
                    }
                    Change::RetryChecks => {
                        if !task.verifying || task.pending.is_some() {
                            return Err("re-check requires no pending call".into());
                        }
                        if task.status != Status::Paused {
                            return Err("re-check requires a paused task".into());
                        }
                        if task.rerun_proposed() {
                            return Err("finish the queued command before re-checking".into());
                        }
                        task.restart_checks();
                    }
                    Change::SkipCheckBatch(why) => {
                        let proposal = task.proposal.as_ref().ok_or("no check batch")?;
                        if !proposal.check_batch() || task.pending.is_some() {
                            return Err("check batch cannot be skipped".into());
                        }
                        let index = proposal.check.expect("batch start");
                        let end = proposal.check_batch_end(task.checks.len());
                        if index != task.verification.len() {
                            return Err("verification order".into());
                        }
                        task.verification
                            .extend(task.checks[index..end].iter().map(|command| Verification {
                                command: command.clone(),
                                job: String::new(),
                                exit_status: None,
                                excerpt: String::new(),
                                observation: None,
                            }));
                        let proposal = task.proposal.take().expect("batch");
                        task.completed.push((
                            proposal.call_id,
                            proposal.tool,
                            crate::goals::untrusted("tool_output", json!({"refused":why})),
                        ));
                        task.active();
                    }
                    Change::PrepareCheck | Change::PrepareCheckBatch | Change::PrepareCheckJobs => {
                        let split = matches!(change, Change::PrepareCheckJobs);
                        let batch = split || matches!(change, Change::PrepareCheckBatch);
                        if !task.verifying || task.proposal.is_some() || task.pending.is_some() {
                            return Err("verification not ready".into());
                        }
                        let declaration = self
                            .dispatch
                            .approved_entries
                            .get(&task.machine)
                            .and_then(|entry| entry.declaration.as_ref())
                            .ok_or("approved declaration missing")?;
                        if let Some(field) = crate::poc::completion::unstated(declaration) {
                            task.verdict = None;
                            task.pause(format!(
                                "{field}: not stated; the task cannot be delivered"
                            ));
                        } else if let Some(index) = task
                            .reports
                            .iter()
                            .position(|report| report.status == "queued")
                        {
                            let remaining =
                                task.checks.len().saturating_sub(task.verification.len());
                            let reserved = if split {
                                let control_centers = task.read_plan[task.verification.len()..]
                                    .iter()
                                    .filter(|read| {
                                        matches!(
                                            read,
                                            crate::poc::completion::Read::ControlCenter { .. }
                                        )
                                    })
                                    .count();
                                control_centers + usize::from(remaining > control_centers)
                            } else if batch {
                                usize::from(remaining > 0)
                            } else {
                                remaining
                            };
                            if (task.limits.steps.saturating_sub(task.steps) as usize) <= reserved {
                                task.reports[index].status = "not run".into();
                                task.reports[index].excerpt =
                                    "Steps reserved for harness reads".into();
                                task.active();
                            } else {
                                task.steps += 1;
                                task.reports[index].status = "attempted".into();
                                task.proposal = Some(Proposal {
                                    call_id: format!("$report:{index}"),
                                    tool: Tool::Exec {
                                        machine: task.machine.clone(),
                                        command: task.reports[index].command.clone(),
                                    },
                                    check: None,
                                    report: Some(index),
                                });
                                task.active();
                            }
                        } else if (!split
                            && task.verification.iter().any(|v| v.observation.is_none()))
                            || task.verification.len() == task.checks.len()
                        {
                            let observations = task
                                .verification
                                .iter()
                                .map(|v| v.observation.clone())
                                .collect::<Vec<_>>();
                            let missing_files = task
                                .completed
                                .iter()
                                .rev()
                                .find(|(_, tool, _)| matches!(tool, Tool::Done { .. }))
                                .and_then(|(_, _, outcome)| {
                                    outcome["content"]["missing_files"].as_array()
                                })
                                .map(|names| {
                                    names.iter().filter_map(Value::as_str).collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            let mut result = crate::poc::completion::judge_with_files(
                                declaration,
                                &task.read_plan,
                                &observations,
                                &task.findings,
                                &missing_files,
                            );
                            for command in &task.unmet_commands {
                                result.delivered = false;
                                result.findings.push(crate::delivery::Finding {
                                    field: crate::delivery::FieldId::UnmetCommand,
                                    service: None,
                                    obligation: Some(command.created),
                                    detail: self.command_obligation_finding(command),
                                });
                            }
                            for command in &task.recovery_commands {
                                result.delivered = false;
                                if !result.findings.iter().any(|finding| {
                                    finding.field == crate::delivery::FieldId::UnmetCommand
                                        && finding.obligation == Some(command.created)
                                }) {
                                    result.findings.push(crate::delivery::Finding {
                                        field: crate::delivery::FieldId::UnmetCommand,
                                        service: None,
                                        obligation: Some(command.created),
                                        detail: format!(
                                            "The result of this command is unknown: {}. No later run of the same command has succeeded.",
                                            self.command_summary(&command.command),
                                        ),
                                    });
                                }
                            }
                            task.findings = result.findings;
                            task.notes = result.notes;
                            if !result.complete {
                                task.verdict = None;
                                task.pause(crate::poc::completion::UNKNOWN);
                            } else if result.delivered {
                                task.verdict = Some(
                                    if task.template.as_deref() == Some(crate::poc::template::ID) {
                                        crate::poc::completion::DELIVERED_CONTROL_CENTER
                                    } else if task.read_plan.iter().any(|read| {
                                        matches!(read, crate::poc::completion::Read::SignIn { .. })
                                    }) {
                                        crate::poc::completion::DELIVERED_SIGN_IN
                                    } else {
                                        crate::poc::completion::DELIVERED
                                    }
                                    .into(),
                                );
                                task.status = Status::Complete;
                                task.pause_reason = None;
                                task.found_by_1_0 = crate::poc::completion::dropped_findings(
                                    declaration,
                                    &task.read_plan,
                                    &observations,
                                );
                            } else {
                                task.verdict = Some(crate::poc::completion::FINDINGS.into());
                                task.pause(crate::poc::completion::FINDINGS);
                            }
                        } else if task.steps >= task.limits.steps {
                            task.pause(
                                format!("{}; step limit reached during verification; raise limits and Resume", crate::poc::completion::UNKNOWN),
                            );
                        } else {
                            let index = task.verification.len();
                            let end = if split {
                                task.read_plan
                                    .iter()
                                    .enumerate()
                                    .skip(index)
                                    .find(|(_, read)| {
                                        matches!(
                                            read,
                                            crate::poc::completion::Read::ControlCenter { .. }
                                        )
                                    })
                                    .map(|(index, _)| index)
                                    .unwrap_or(task.checks.len())
                            } else {
                                task.checks.len()
                            };
                            // A control-center read has the full job window to itself.
                            let batch = batch && end > index;
                            task.steps += 1;
                            task.proposal = Some(Proposal {
                                call_id: if batch && split {
                                    format!("$verify-batch-to:{end}:{index}:{}", task.steps)
                                } else if batch {
                                    format!("$verify-batch:{index}:{}", task.steps)
                                } else {
                                    format!("$verify:{index}:{}", task.steps)
                                },
                                tool: Tool::Exec {
                                    machine: task.machine.clone(),
                                    command: if batch {
                                        crate::poc::check_batch::command(&task.checks[..end], index)
                                    } else {
                                        task.checks[index].clone()
                                    },
                                },
                                check: Some(index),
                                report: None,
                            });
                            task.active();
                        }
                    }
                    Change::Inspect => {
                        task.inspection_record = Some(number);
                        if task.pending.is_none() {
                            return Err("inspection requires pending identity".into());
                        }
                        task.active();
                        task.pause_reason = Some("inspecting the recorded job; collection may wait for completion; an active collection must finish or be interrupted before Resume".into());
                    }
                    Change::Settle => {
                        let pending = task.pending.as_ref().ok_or(crate::poc::wait::NO_PENDING)?;
                        let report = self
                            .poc_committed(pending)
                            .ok_or(crate::poc::wait::NO_EVIDENCE)?;
                        if !report.settles_call()
                            || !matches!(report.comparison, crate::jobs::Comparison::AdvisoryMatch)
                        {
                            return Err(crate::poc::wait::UNTRUSTWORTHY.into());
                        }
                        let before_setup = task.preparing_read();
                        let proposal = task
                            .proposal
                            .as_ref()
                            .ok_or(crate::poc::wait::NO_PROPOSAL)?;
                        let exit = report.exit_status;
                        let background = report.state == crate::jobs::State::Background;
                        if !background && exit.is_none() && !proposal.check_batch() {
                            return Err(crate::poc::wait::NO_EXIT.into());
                        }
                        let mut outcome = if matches!(proposal.tool, Tool::RequestAiKey { .. }) {
                            if background {
                                return Err("AI key write is still running; inspect the recorded job before Resume".into());
                            }
                            self.ai_key_outcome(&task, exit)?
                        } else if background {
                            report.background_outcome()
                        } else {
                            json!({"call":pending.call,"job":pending.job,"exit_status":exit,"stdout":report.stdout,"stderr":report.stderr})
                        };
                        if crate::poc::key_renewal::is_renewal(&task) {
                            outcome["call"] = json!(pending.call);
                        }
                        let proposal = task.proposal.take().expect("checked proposal");
                        // The checkpoint derives from already committed, protected evidence. Do not
                        // make its bytes depend on credentials that disappear at worker restart.
                        if self.protect_output(&outcome)? != outcome {
                            return Err(crate::poc::wait::CHECKPOINT_PROTECTION.into());
                        }
                        if before_setup {
                            let attempt = task.before_setup.as_mut().expect("attempt");
                            attempt.settled = true;
                            attempt.observation = exit.map(|exit| {
                                crate::poc::completion::Read::Listeners
                                    .observe(exit, &report.stdout)
                            });
                        }
                        if proposal.check_batch() {
                            let start = proposal.check.expect("batch start");
                            let end = proposal.check_batch_end(task.checks.len());
                            let stdout = match &report.evidence.record {
                                crate::jobs::Record::Present { stdout, .. }
                                    if !background && exit == Some(0) =>
                                {
                                    hex::decode(stdout).ok()
                                }
                                _ => None,
                            };
                            let reads = stdout
                                .as_deref()
                                .map(|bytes| crate::poc::check_batch::parse(bytes, start, end))
                                .unwrap_or_default();
                            for index in start..end {
                                let check = task
                                    .verification
                                    .get_mut(index)
                                    .ok_or(crate::poc::wait::NO_VERIFICATION)?;
                                if check.job != pending.job || check.exit_status.is_some() {
                                    return Err(crate::poc::wait::VERIFICATION_MISMATCH.into());
                                }
                                if let Some((exit, bytes)) = reads.get(index - start) {
                                    let stdout = String::from_utf8_lossy(bytes);
                                    if self.protect_output(&json!(stdout))? != json!(stdout) {
                                        return Err(crate::poc::wait::CHECKPOINT_PROTECTION.into());
                                    }
                                    // The standalone supervisor treats statuses above 128
                                    // as signal-or-high-exit evidence, without an exit record.
                                    check.exit_status = (*exit <= 128).then_some(*exit);
                                    check.observation = check
                                        .exit_status
                                        .map(|exit| task.read_plan[index].observe(exit, &stdout));
                                    check.excerpt = stdout.chars().take(1024).collect();
                                    if self.protect_output(&json!(check.excerpt))?
                                        != json!(check.excerpt)
                                    {
                                        return Err(crate::poc::wait::EXCERPT_PROTECTION.into());
                                    }
                                }
                            }
                        } else if let Some(index) = proposal.check {
                            let check = task
                                .verification
                                .get_mut(index)
                                .ok_or(crate::poc::wait::NO_VERIFICATION)?;
                            if check.job != pending.job || check.exit_status.is_some() {
                                return Err(crate::poc::wait::VERIFICATION_MISMATCH.into());
                            }
                            check.exit_status = exit;
                            check.observation = exit
                                .map(|exit| task.read_plan[index].observe(exit, &report.stdout));
                            // Protect complete output before taking the excerpt, then protect it again.
                            check.excerpt = outcome["stdout"]
                                .as_str()
                                .unwrap_or_default()
                                .chars()
                                .take(1024)
                                .collect();
                            if self.protect_output(&json!(check.excerpt))? != json!(check.excerpt) {
                                return Err(crate::poc::wait::EXCERPT_PROTECTION.into());
                            }
                        }
                        if let Some(index) = proposal.report {
                            let optional = &mut task.reports[index];
                            optional.status = if background {
                                "still running in the background"
                            } else {
                                "recorded"
                            }
                            .into();
                            optional.exit_status = exit;
                            optional.excerpt = report.stdout.chars().take(1024).collect();
                        }
                        if !task.recovery_commands.is_empty()
                            && report.state == crate::jobs::State::Finished
                            && exit == Some(0)
                            && let Some((machine, command)) = proposal.ai_command()
                        {
                            task.recovery_commands.retain(|recovery| {
                                recovery.created >= pending.call
                                    || recovery.machine != machine
                                    || recovery.command != command
                            });
                            task.reconcile_command_findings();
                        }
                        task.completed.push((
                            proposal.call_id,
                            proposal.tool,
                            crate::goals::untrusted("tool_output", outcome),
                        ));
                        task.pending = None;
                        task.active();
                        if crate::poc::standard_setup::fixed(&task)
                            && !task.verifying
                            && let Some(why) = crate::poc::standard_setup::failure(&task)
                        {
                            task.pause(why);
                        }
                        if crate::poc::key_renewal::is_renewal(&task) {
                            let call = &task.completed.last().expect("settled command").0;
                            if call == crate::poc::key_renewal::CHECK {
                                if crate::poc::key_renewal::check_passed(exit, &report.stdout) {
                                    if task.template.as_deref() != Some(crate::poc::key_renewal::ID)
                                    {
                                        task.status = Status::Complete;
                                        task.verdict = Some(
                                            "Hermes's AI key was renewed. The Hermes check passed."
                                                .into(),
                                        );
                                    }
                                } else {
                                    task.pause(crate::poc::key_renewal::failed(call));
                                }
                            } else if call.starts_with(crate::poc::key_renewal::REMOVE) {
                                let retirement = self
                                    .ai_key_retirements_for(&task)
                                    .ok_or("key retirement missing")?;
                                if retirement.state != super::ai_keys::RetirementState::Revoked
                                    || !matches!(&task.completed.last().expect("settled command").1,
                                        Tool::Exec { command, .. } if command == &crate::poc::key_renewal::remove_command(&retirement.key))
                                {
                                    return Err("old key removal was not authorized".into());
                                }
                                if exit == Some(0) {
                                    task.status = Status::Complete;
                                    task.verdict = Some(crate::poc::key_renewal::SUCCESS.into());
                                } else {
                                    task.pause(crate::poc::key_renewal::REMOVE_FAILED);
                                }
                            } else if crate::poc::key_renewal::next(self, &task).is_err() {
                                task.pause(crate::poc::key_renewal::failed(call));
                            }
                        }
                    }
                    Change::Wait { why, running } => {
                        if task.pending.is_none() || why.trim().is_empty() {
                            return Err("waiting requires pending identity and reason".into());
                        }
                        let check = task.verification_pending().is_some();
                        let waiting = *running
                            && (!check
                                || why == crate::poc::wait::UNREACHABLE
                                || why == crate::poc::wait::VERIFICATION_RUNNING);
                        if check {
                            task.verdict = None;
                        }
                        if check && !waiting {
                            task.pause(format!("{}. {why}", crate::poc::completion::UNKNOWN));
                        } else {
                            task.pause(why);
                        }
                        if waiting {
                            task.status = Status::Waiting;
                        }
                    }
                }
            }
            _ => unreachable!(),
        }
        task.revision = task
            .revision
            .checked_add(1)
            .ok_or(crate::poc::wait::REVISION_EXHAUSTED)?;
        Ok(task)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod tests;

pub(crate) mod disposition;
