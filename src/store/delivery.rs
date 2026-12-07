use super::*;
use crate::delivery::{self, Measurements, ResultSet};
use std::collections::{BTreeMap, HashMap};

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
        let commands = self.delivery_command_summaries();
        self.dispatch
            .approved_entries
            .keys()
            .filter_map(|machine| {
                project(self.delivery_entry_projection(
                    machine,
                    !in_use.contains(machine.as_str()),
                    commands.get(machine.as_str()).copied().unwrap_or_default(),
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

    fn delivery_evidence_calls(&self) -> impl Iterator<Item = u64> {
        let terminals = self.dispatch.terminals.iter().map(|t| t.terminal.call);
        let jobs = self.dispatch.jobs.iter().map(|job| {
            #[cfg(all(test, not(target_arch = "wasm32")))]
            JOB_REPORT_VISITS.with(|visits| visits.set(visits.get() + 1));
            job.evidence.call
        });
        terminals.chain(jobs)
    }

    fn delivery_command_summaries(&self) -> HashMap<&str, CommandSummary> {
        let mut evidence = HashMap::<u64, usize>::new();
        for call in self.delivery_evidence_calls() {
            *evidence.entry(call).or_default() += 1;
        }
        let mut machines = HashMap::<&str, CommandSummary>::new();
        for call in self.dispatch.calls.values() {
            let commands = machines.entry(&call.intent.machine).or_default();
            commands.count += 1;
            commands.revision += 1 + evidence.get(&call.intent.call).copied().unwrap_or_default();
        }
        machines
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn delivery_command_summary(&self, machine: &str) -> CommandSummary {
        let calls: std::collections::HashSet<_> = self
            .dispatch
            .calls
            .values()
            .filter(|call| call.intent.machine == machine)
            .map(|call| call.intent.call)
            .collect();
        if calls.is_empty() {
            return CommandSummary::default();
        }
        CommandSummary {
            count: calls.len(),
            revision: calls.len()
                + self
                    .delivery_evidence_calls()
                    .filter(|id| calls.contains(id))
                    .count(),
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn delivery_command_revision(&self, machine: &str) -> usize {
        self.delivery_command_summary(machine).revision
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn delivery_command_records(&self, machine: &str) -> Option<Value> {
        self.dispatch.approved_entries.contains_key(machine).then(|| {
            let renewal_calls = self.renewal_calls();
            self.dispatch.calls.values().filter(|c| c.intent.machine == machine)
                .map(|c| {
                    if renewal_calls.contains(&c.intent.call) {
                        // Even explicit command-history details must not publish renewal output.
                        json!({"command":c.intent.command,
                            "terminal":{"exit_status":self.dispatch.jobs.iter().rev()
                                .find(|report| report.evidence.call == c.intent.call)
                                .and_then(|report| report.exit_status)},"evidence":[]})
                    } else {
                        json!({"command":c.intent.command,
                            "terminal":self.dispatch.terminals.iter().find(|t| t.terminal.call == c.intent.call),
                            "evidence":self.dispatch.jobs.iter().filter(|e| e.evidence.call == c.intent.call).collect::<Vec<_>>()})
                    }
                })
                .collect::<Vec<_>>().into()
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
