use super::*;
use crate::delivery::{self, Measurements, ResultSet};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub machine: String,
    pub requirements: u64,
    pub class: crate::dispatch::MachineClass,
    pub declaration: crate::declaration::Declaration,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub session: String,
    pub authority: Authority,
    pub measurements: Measurements,
    pub result: ResultSet,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    Check {
        check: Box<Check>,
    },
    Application {
        machine: String,
        name: String,
    },
    /// The smallest recovery seam: no sheet import/recovery machinery is supplied here.
    FindingsUnknown {
        machine: String,
    },
    /// Evidence from the later placing-session producer, with no secret value or provider.
    SubsequentPlacement {
        machine: String,
        session: String,
    },
}
#[derive(Clone, Default)]
pub(super) struct Machine {
    checks: Vec<Check>,
    findings: Vec<delivery::Finding>,
    unknown: bool,
    applications: Vec<String>,
    placements_since_check: Vec<String>,
    placing_sessions: std::collections::BTreeSet<String>,
}
#[derive(Clone, Default)]
pub(super) struct State(BTreeMap<String, Machine>);

#[derive(Clone, Copy, Default)]
struct CommandSummary {
    count: usize,
    revision: usize,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! {
    static JOB_REPORT_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<S: Storage> Store<S> {
    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) fn test_command_history(&mut self, stage: &str) -> Result<(), String> {
        use crate::dispatch::{CallState, Intent, Terminal, Unknown};
        use crate::jobs::{Evidence, Record as JobRecord};
        const FIRST: u64 = 1_000_001;
        const MACHINE: &str = "machine-a";
        const HELD: &str = "old-command-history-value-734559";
        const NEXT_HELD: &str = "second-command-history-value-187517";

        match stage {
            "seed" | "append" => {
                let range = if stage == "seed" { 1..=7 } else { 8..=8 };
                for rank in range {
                    let call = FIRST + rank - 1;
                    let command = match rank {
                        1 => format!("earliest {HELD}"),
                        4 => "x".repeat(42_000),
                        _ => format!("fixture command {rank}"),
                    };
                    self.dispatch.intent(
                        call,
                        Intent {
                            call,
                            machine: MACHINE.into(),
                            command: hex::encode(command),
                            approval: None,
                            job: Some(format!("{call:048x}")),
                            provenance: None,
                        },
                    )?;
                    self.dispatch.calls.get_mut(&call).unwrap().state = CallState::Disposed {
                        disposition: 1000 + call,
                        outcome: Unknown::Unknown,
                    };
                }
            }
            "late" => {
                let command = self.dispatch.calls[&FIRST].intent.command.clone();
                self.dispatch.job_evidence(
                    2000 + FIRST,
                    Evidence {
                        call: FIRST,
                        job: format!("{FIRST:048x}"),
                        record: JobRecord::Background {
                            machine: hex::encode(MACHINE),
                            command,
                            boot: "boot".into(),
                            current_boot: "boot".into(),
                            pid: 10,
                            alive: true,
                            stdout: hex::encode(format!("late evidence {HELD} {NEXT_HELD}")),
                            stderr: String::new(),
                        },
                    },
                    false,
                )?;
                self.dispatch.terminal(
                    3000 + FIRST,
                    Terminal {
                        call: FIRST,
                        exit_status: 7,
                    },
                )?;
            }
            _ => return Err("unknown command history fixture".into()),
        }
        Ok(())
    }

    pub fn delivery_authority(&self, session: &str, machine: &str) -> Result<Authority, String> {
        let live = self.live_goal_session(session)?;
        if !live.bound_set.iter().any(|m| m == machine) {
            return Err("bound set".into());
        }
        if self.pending_requirements.contains_key(session) {
            return Err("proposal approval pending".into());
        }
        self.journaled_delivery_authority(machine)
    }
    fn journaled_delivery_authority(&self, machine: &str) -> Result<Authority, String> {
        self.dispatch.check_installation(machine)?;
        let m = &self.dispatch.approved_entries[machine];
        let declaration = m
            .declaration
            .clone()
            .ok_or("approved declaration missing")?;
        declaration.validate_ad_hoc_minimum()?;
        Ok(Authority {
            machine: machine.into(),
            requirements: m.requirements.len() as u64,
            class: m.class.ok_or("class missing")?,
            declaration,
        })
    }
    pub async fn delivery_check(
        &mut self,
        session: &str,
        authority: Authority,
        mut measurements: Measurements,
    ) -> Result<(), String> {
        if self.delivery_authority(session, &authority.machine)? != authority {
            return Err("stale delivery authority".into());
        }
        let m = self
            .delivery
            .0
            .get(&authority.machine)
            .cloned()
            .unwrap_or_default();
        // A recorded placement in this session cannot be forgotten by a later producer.
        measurements.placing_session |= m.placing_sessions.contains(session);
        let result = delivery::evaluate(
            &authority.declaration,
            authority.class,
            &measurements,
            &m.findings,
            m.unknown,
        );
        self.delivery_record(Record::Check {
            check: Box::new(Check {
                session: session.into(),
                authority,
                measurements,
                result,
            }),
        })
        .await
    }
    pub fn refuse_finding_acceptance(&self) -> Result<(), String> {
        Err(
            "a finding clears only on a re-check after a fix or journaled declaration amendment"
                .into(),
        )
    }
    pub async fn record_application(
        &mut self,
        session: &str,
        machine: &str,
        name: String,
    ) -> Result<(), String> {
        self.delivery_authority(session, machine)?;
        self.delivery_record(Record::Application {
            machine: machine.into(),
            name,
        })
        .await
    }
    async fn delivery_record(&mut self, record: Record) -> Result<(), String> {
        let state = self.validate_delivery(&record)?;
        self.commit(&Event::Delivery(record)).await?;
        self.delivery = state;
        Ok(())
    }
    pub(super) fn validate_delivery(&self, record: &Record) -> Result<State, String> {
        if !crate::redaction::Redacted::inference_value_is_safe(
            self,
            &serde_json::to_value(record).expect("delivery serializes"),
            &[],
        ) {
            return Err("delivery credential boundary".into());
        }
        let machine = match record {
            Record::Check { check } => &check.authority.machine,
            Record::Application { machine, .. }
            | Record::FindingsUnknown { machine }
            | Record::SubsequentPlacement { machine, .. } => machine,
        };
        if !self.dispatch.approved_entries.contains_key(machine) {
            return Err("delivery machine missing".into());
        }
        let mut state = self.delivery.clone();
        let m = state.0.entry(machine.clone()).or_default();
        match record {
            Record::Check { check } => {
                if m.placing_sessions.contains(&check.session)
                    && !check.measurements.placing_session
                {
                    return Err("delivery omits placing-session qualification".into());
                }
                if check.authority != self.journaled_delivery_authority(machine)? {
                    return Err("stale delivery authority".into());
                }
                if !self.exposure_ledger.iter().any(|e| {
                    e.session == check.session && e.bound_set.iter().any(|b| b.machine == *machine)
                }) {
                    return Err("delivery session provenance".into());
                }
                let result = delivery::evaluate(
                    &check.authority.declaration,
                    check.authority.class,
                    &check.measurements,
                    &m.findings,
                    m.unknown,
                );
                if result != check.result {
                    return Err("delivery result differs from evidence".into());
                }
                m.findings = result.findings.clone();
                m.unknown = m.unknown && !result.complete;
                m.checks.push(check.as_ref().clone());
                // An unavailable/partial attempt is not the final demonstration. Keep
                // placement evidence until a complete re-check, including across replay.
                if result.complete {
                    m.placements_since_check.clear();
                }
            }
            Record::Application { name, .. } => {
                if name.is_empty() || m.applications.contains(name) {
                    return Err("empty or repeated application name on machine".into());
                }
                m.applications.push(name.clone());
            }
            Record::FindingsUnknown { .. } => {
                m.unknown = true;
            }
            Record::SubsequentPlacement { session, .. } => {
                if !self.exposure_ledger.iter().any(|e| {
                    e.session == *session && e.bound_set.iter().any(|b| b.machine == *machine)
                }) {
                    return Err("placement session provenance".into());
                }
                m.placements_since_check.push(session.clone());
                m.placing_sessions.insert(session.clone());
            }
        }
        Ok(state)
    }
    #[cfg(any(test, feature = "tracer"))]
    pub async fn fixture_delivery_record(&mut self, record: Record) -> Result<(), String> {
        self.delivery_record(record).await
    }
    pub fn delivery_view(&self) -> Value {
        self.delivery_view_with_latest_ended(self.page_latest_ended_task())
    }

    pub(super) fn delivery_view_with_latest_ended(&self, latest_ended: Option<&str>) -> Value {
        self.delivery_entries(latest_ended, |entry| {
            self.protect_publication(&entry, &[]).ok()
        })
        .into()
    }

    pub(super) fn delivery_entries(
        &self,
        latest_ended: Option<&str>,
        mut project: impl FnMut(Value) -> Option<Value>,
    ) -> Vec<Value> {
        if self.dispatch.approved_entries.is_empty() {
            return Vec::new();
        }
        let in_use = self.page_in_use_machines(latest_ended);
        self.dispatch
            .approved_entries
            .keys()
            .filter_map(|machine| {
                project(self.delivery_entry_projection(
                    machine,
                    !in_use.contains(machine.as_str()),
                    self.delivery_command_summary(machine),
                ))
            })
            .collect()
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn delivery_entry_view(&self, machine: &str) -> Option<(Value, usize)> {
        if !self.dispatch.approved_entries.contains_key(machine) {
            return None;
        }
        let commands = self.delivery_command_summary(machine);
        let value = self.delivery_entry_projection(machine, false, commands);
        let view = self.protect_publication(&value, &[]).ok()?;
        Some((view, commands.revision))
    }

    /// What the page is sent when it asks for one machine's details: the delivery entry as a
    /// report carries it for a machine in use, and the machine's full setup row beside it,
    /// because a long list carries only a short one.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn delivery_details_view(&self, machine: &str) -> Option<(Value, usize)> {
        let (mut view, revision) = self.delivery_entry_view(machine)?;
        let setup = self
            .dispatch
            .setup_entry(machine, self.earlier_session_count(machine));
        view["setup"] = self.protect_publication(&setup.into(), &[]).ok()?;
        Some((view, revision))
    }

    fn delivery_entry_projection(
        &self,
        machine: &str,
        summary: bool,
        commands: CommandSummary,
    ) -> Value {
        let empty = Machine::default();
        let m = self.delivery.0.get(machine).unwrap_or(&empty);
        let last = m.checks.last();
        let completed = m.checks.iter().rfind(|c| c.result.complete);
        let current = last.is_some_and(|c| {
            self.journaled_delivery_authority(machine).as_ref() == Ok(&c.authority)
        });
        let completed_current = completed.is_some_and(|c| {
            self.journaled_delivery_authority(machine).as_ref() == Ok(&c.authority)
        });
        // A completed verdict may stand through unavailable reads, but must never
        // conceal new findings, restored unknown state or changed requirements.
        let unavailable_only = last.is_some_and(|c| {
            c.result.fields.iter().all(|f| {
                matches!(
                    f.status,
                    delivery::Status::Checked | delivery::Status::Unavailable
                )
            })
        });
        let verdict = if m.unknown {
            "findings unknown — re-check required"
        } else if !m.findings.is_empty() {
            "handed over with findings"
        } else if completed_current
            && unavailable_only
            && completed.is_some_and(|c| c.result.delivered)
        {
            "Delivered"
        } else {
            "delivery evidence not yet supplied"
        };
        let entitled = self.sessions.iter().any(|session| {
            !session.ended.get()
                && session.bound_set.iter().any(|bound| bound == machine)
                && self.check_current_session(session).is_ok()
        });
        let CommandSummary {
            count: reports_count,
            revision: reports_revision,
        } = commands;
        if summary {
            json!({"machine":machine,"verdict":verdict,"findings_count":m.findings.len(),"summary":true,
                "reports_revision":reports_revision})
        } else {
            json!({"machine":machine,"verdict":verdict,"fixture_limit":delivery::FIXTURE_LIMIT,
                "findings":m.findings.iter().map(|f|json!({"field":f.field,"class":f.class(),"detail":f.detail})).collect::<Vec<_>>(),
                "findings_unknown":m.unknown,"last_check":last,"current_declaration_checked":current,
                "last_completed_check":completed,"completed_declaration_current":completed_current,
                "verdict_is_historical":!entitled || last.is_some_and(|c|!c.result.complete) || !completed_current || !m.placements_since_check.is_empty(),
                "placement_eligible":entitled && !m.unknown && current && m.placements_since_check.is_empty() && last.is_some_and(|c|c.result.placement_eligible),
                "applications":m.applications,"subsequent_placement_sessions":m.placements_since_check,
                "report_label":delivery::REPORT_LABEL,"report_note":delivery::REPORT_NOTE,
                "reports_count":reports_count,"reports_revision":reports_revision})
        }
    }

    fn delivery_command_summary(&self, machine: &str) -> CommandSummary {
        self.dispatch
            .command_history(machine)
            .map_or(CommandSummary::default(), |history| CommandSummary {
                count: history.calls.len(),
                revision: history.revision,
            })
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(super) fn command_history_custody(&self, held: &crate::redaction::Held<'_>) -> u64 {
        // Only the local ordinal crosses the publication boundary.
        let digest = held.custody_digest();
        let revision = match self.command_history_protection.get() {
            Some((revision, prior)) if prior == digest => return revision,
            Some((revision, _)) => revision + 1,
            None => 1,
        };
        self.command_history_protection
            .set(Some((revision, digest)));
        revision
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn current_command_history_custody(&self) -> Option<u64> {
        self.command_history_protection.get()?;
        let held = self.held_credentials().ok()?;
        Some(self.command_history_custody(&held))
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn protect_command_history_page(
        &self,
        generation: u64,
        machine: &str,
        request: &str,
        offset: u32,
        revision: Option<u32>,
    ) -> Option<Value> {
        if !self.dispatch.approved_entries.contains_key(machine) {
            return None;
        }
        let history = self.dispatch.command_history(machine);
        let calls = history.map_or(&[][..], |history| history.calls.as_slice());
        let count = calls.len();
        let current_revision = history.map_or(0, |history| history.revision);
        // Offsets are only meaningful for the revision that supplied them.
        let offset = if revision.map(|r| r as usize) == Some(current_revision) {
            offset as usize
        } else {
            0
        };
        if offset != 0 && offset >= count {
            return None;
        }

        let held = self.held_credentials().ok()?;
        let custody_revision = self.command_history_custody(&held);
        let withheld = json!({"withheld":"size"});
        let mut rows = Vec::new();
        for &call in calls[..count - offset]
            .iter()
            .rev()
            .take(COMMAND_PAGE_CALLS)
        {
            match self.command_history_record(call) {
                Some(row) => rows.push(row),
                None => {
                    if rows.is_empty() {
                        rows.push(withheld.clone());
                    }
                    break;
                }
            }
        }
        loop {
            let end = offset + rows.len();
            let next = (end < count).then_some(end);
            let mut value = json!({"delivery_details":{
                "machine":machine,"request":request,"generation":generation.to_string(),
                "kind":"commands","reports_revision":current_revision,"count":count,
                "custody_revision":custody_revision,
                "offset":offset,"next":next,"page_size":COMMAND_PAGE_CALLS,"byte_limit":COMMAND_PAGE_BYTES,
                "value":rows
            }});
            if encoded_size_within(&value, COMMAND_PAGE_BYTES).is_some() {
                for record in value["delivery_details"]["value"].as_array_mut()? {
                    protect_command_history_hex(record, &held).ok()?;
                }
                let mut protected = self.protect_value_with(&value, &held, true, true).ok()?;
                if encoded_size_within(&protected, COMMAND_PAGE_BYTES).is_some() {
                    let protected_rows = protected["delivery_details"]
                        .as_object_mut()?
                        .remove("value")?;
                    let records = protected_rows.as_array()?;
                    value["delivery_details"].as_object_mut()?.remove("value");
                    // Protection may withhold row fields, but paging and correlation must survive intact.
                    if protected != value
                        || records.len() != rows.len()
                        || (rows.first() == Some(&withheld) && records.first() != Some(&withheld))
                    {
                        return None;
                    }
                    protected["delivery_details"]["value"] = protected_rows;
                    return Some(protected);
                }
            }
            if rows.len() > 1 {
                rows.pop();
            } else if rows.first().is_some_and(|row| row != &withheld) {
                rows[0] = withheld.clone();
            } else {
                return None;
            }
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    fn command_history_record(&self, call: u64) -> Option<Value> {
        let command = &self.dispatch.calls[&call].intent.command;
        let mut remaining = COMMAND_PAGE_BYTES.checked_sub(command.len())?;
        if self.renewal_command_calls.counts.contains_key(&call) {
            // Renewal streams can contain private material even in explicit history.
            return Some(json!({"command":command, "terminal":{
                "exit_status":self.dispatch.latest_job(call).and_then(|job| job.exit_status)
            },"evidence":[]}));
        }
        let terminal = self.dispatch.command_terminal(call);
        let mut evidence = Vec::new();
        for job in self.dispatch.command_jobs(call) {
            #[cfg(all(test, not(target_arch = "wasm32")))]
            JOB_REPORT_VISITS.with(|visits| visits.set(visits.get() + 1));
            remaining -= encoded_size_within(job, remaining)?;
            evidence.push(job);
        }
        Some(json!({"command":command,"terminal":terminal,"evidence":evidence}))
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
const COMMAND_PAGE_CALLS: usize = 3;
#[cfg(any(test, target_arch = "wasm32"))]
const COMMAND_PAGE_BYTES: usize = 80 * 1024;

#[cfg(any(test, target_arch = "wasm32"))]
fn protect_command_history_hex(
    record: &mut Value,
    held: &crate::redaction::Held<'_>,
) -> Result<(), String> {
    fn protect_fields(
        value: &mut Value,
        fields: &[&str],
        held: &crate::redaction::Held<'_>,
    ) -> Result<(), String> {
        for field in fields {
            let Some(encoded) = value.get_mut(field) else {
                continue;
            };
            let Some(text) = encoded.as_str() else {
                continue;
            };
            let bytes =
                Zeroizing::new(hex::decode(text).map_err(|_| crate::poc::wait::JOB_OUTPUT_HEX)?);
            let safe = crate::redaction::redact_publication(&bytes, held)?;
            if safe.as_bytes() != bytes.as_slice() {
                *encoded = hex::encode(safe.as_bytes()).into();
            }
        }
        Ok(())
    }

    // These byte fields also reach the page as decoded text or can be read in hex.
    protect_fields(record, &["command"], held)?;
    if let Some(evidence) = record.get_mut("evidence").and_then(Value::as_array_mut) {
        for report in evidence {
            protect_fields(report, &["journal", "received"], held)?;
            protect_fields(
                &mut report["record"],
                &["machine", "command", "stdout", "stderr"],
                held,
            )?;
        }
    }
    Ok(())
}

#[cfg(any(test, target_arch = "wasm32"))]
fn encoded_size_within(value: &impl Serialize, limit: usize) -> Option<usize> {
    struct Budget(usize);
    impl std::io::Write for Budget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or(std::io::ErrorKind::WriteZero)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut budget = Budget(limit);
    serde_json::to_writer(&mut budget, value).ok()?;
    Some(limit - budget.0)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
