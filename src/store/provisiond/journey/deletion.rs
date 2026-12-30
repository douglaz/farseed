//! The operator's typed destroy approval, polling, and immutable contact fence.
use super::*;
use crate::dispatch::{
    ContactMapping, Facts, Operation, OperationApproval, Request, Requester, Resource, Target,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteApproval {
    pub machine: String,
    pub vendor_id: String,
    pub acknowledge_destruction: bool,
    #[serde(default)]
    pub abandon_unfinished: bool,
    pub session: Option<String>,
    #[serde(default)]
    pub modes: Vec<crate::modes::Mode>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeletionIntent {
    pub(super) origin: String,
    pub(super) key: String,
    pub(super) approval: DeleteApproval,
    pub(super) bundle_commit: String,
}

impl Purchase {
    fn contact_mappings(&self) -> Option<[ContactMapping; 2]> {
        let vendor = format!(
            "provisiond:{}:{}:{}",
            self.plan.origin,
            self.plan.account,
            self.vendor_machine.as_ref()?,
        );
        Some(
            [
                Target::Entry(self.plan.approval.machine.clone()),
                Target::AllocationIndex(self.plan.identity.index),
            ]
            .map(|target| ContactMapping {
                target,
                vendor: vendor.clone(),
            }),
        )
    }

    pub(super) fn same_machine(&self, machine: &Value) -> bool {
        self.vendor_machine.as_deref() == provisiond::id(&machine["id"])
            && self.vendor_machine.is_some()
            && machine_in_plan(&self.plan, machine)
    }
}

impl<S: Storage> Store<S> {
    pub(super) fn check_provisiond_contact_mapping(
        &self,
        purchase: &Purchase,
    ) -> Result<(), String> {
        if let Some(id) = &purchase.vendor_machine
            && self
                .purchase_for_id(&purchase.plan.origin, id)
                .is_ok_and(|existing| existing.approved_at != purchase.approved_at)
        {
            return Err(REFUSED.into());
        }
        for mapping in purchase.contact_mappings().ok_or(REFUSED)? {
            self.dispatch.check_contact_mapping(&mapping)?;
        }
        Ok(())
    }

    pub(super) fn provisiond_contact_mapping(&mut self, purchase: &Purchase) -> Result<(), String> {
        self.check_provisiond_contact_mapping(purchase)?;
        for mapping in purchase.contact_mappings().ok_or(REFUSED)? {
            if !self.dispatch.check_contact_mapping(&mapping)? {
                self.dispatch.contact_mapping(mapping);
            }
        }
        Ok(())
    }

    pub(super) fn check_delete_intent(
        &self,
        p: &Purchase,
        deletion: &DeletionIntent,
    ) -> Result<(), String> {
        let approval = &deletion.approval;
        if !approval.acknowledge_destruction
            || approval.machine != p.plan.approval.machine
            || p.vendor_machine.as_deref() != Some(approval.vendor_id.as_str())
            || approval.session.is_some() == approval.abandon_unfinished
            || deletion.bundle_commit.len() != 40
            || !deletion
                .bundle_commit
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || !provisioning::valid_order_id(&deletion.key)
            || self.provisiond_attempts.contains_key(&deletion.key)
            || p.vendor_machine.is_none()
            || p.gone.is_some()
            || self.extension_open(p)
            || p.deleting
                .as_ref()
                .is_some_and(|(key, call)| !self.replaceable_delete(key, *call))
        {
            return Err(REFUSED.into());
        }
        Ok(())
    }

    pub(super) fn apply_provisiond_gone(
        &mut self,
        number: u64,
        purchase: &Purchase,
        confirmed: bool,
    ) -> Result<(), String> {
        let [_, mapping] = purchase.contact_mappings().ok_or(REFUSED)?;
        if !self.dispatch.check_deletion(&mapping.vendor)? {
            self.dispatch.deletion(mapping.vendor);
        }
        if confirmed && let Some((_, call)) = &purchase.deleting {
            self.dispatch.observe(
                number,
                crate::dispatch::Observation {
                    resource: Resource::Entry(purchase.plan.approval.machine.clone()),
                    operation: Operation::Destroy,
                    reports: crate::dispatch::Reports::Confirmed,
                    calls: vec![*call],
                },
            )?;
        }
        Ok(())
    }

    fn clear_delete_refusal(&self, key: &str) -> bool {
        self.provisiond_attempts
            .get(key)
            .is_some_and(|a| a.refusal.is_some() && !a.earlier_unanswered)
    }

    fn replaceable_delete(&self, key: &str, call: u64) -> bool {
        self.clear_delete_refusal(key)
            || (!self.provisiond_attempts.contains_key(key)
                && self.dispatch.typed_calls.get(&call).is_some_and(|call| {
                    matches!(call.state, crate::dispatch::CallState::Disposed { .. })
                }))
    }

    pub(super) fn confirmed_delete(&self, p: &Purchase, operation: &Value) -> bool {
        p.deleting.as_ref().is_some_and(|(key, _)| {
            operation["status"] == "succeeded"
                && self.delete_operation_matches(p, key, operation)
                && self
                    .accepted(key)
                    .is_some_and(|accepted| same_operation(accepted, operation))
        })
    }

    fn delete_operation_matches(&self, p: &Purchase, key: &str, operation: &Value) -> bool {
        operation["idempotency_key"] == key
            && operation["kind"] == "delete_machine"
            && operation["machine_id"].as_str() == p.vendor_machine.as_deref()
            && self.balance_account(&p.plan.origin).is_some_and(|account| {
                account.scope == p.plan.account
                    && account
                        .tenant
                        .as_ref()
                        .is_none_or(|tenant| operation["tenant"] == *tenant)
            })
    }

    fn authorize_delete(&self, approval: &DeleteApproval) -> Result<(), String> {
        match approval.session.as_deref() {
            Some(session) if !approval.abandon_unfinished => {
                self.check_session_authority(session, self.session_pair(session))?;
                if self
                    .stored_session(session)
                    .is_none_or(|bound| !bound.bound_set.contains(&approval.machine))
                {
                    return Err(REFUSED.into());
                }
            }
            None if approval.abandon_unfinished
                && self.poc_target(&approval.machine).is_none()
                && !self
                    .sessions
                    .iter()
                    .any(|s| !s.ended.get() && s.bound_set.contains(&approval.machine)) => {}
            _ => return Err(REFUSED.into()),
        }
        Ok(())
    }

    pub(crate) async fn provisiond_delete(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        approval: DeleteApproval,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let p = self.purchase_for_entry(origin, &approval.machine)?.clone();
        let account = self.spending_account(origin)?;
        if p.plan.approval.machine != approval.machine
            || p.plan.account != account.scope
            || Some(approval.vendor_id.as_str()) != p.vendor_machine.as_deref()
            || !approval.acknowledge_destruction
        {
            return Err(REFUSED.into());
        }
        if let Some((machine, at)) = &p.gone {
            return Ok(gone_view(machine, *at));
        }
        if self.extension_open(&p) {
            return Err(REFUSED.into());
        }
        if self.is_closed(account) {
            return Ok(self.closed_view(account));
        }
        // Reconciliation owns every dispatched delete. An approval separated from its send by a
        // reload is used only after another press with the same facts and live authority.
        self.authorize_delete(&approval)?;
        let request = delete_request(&p, &approval, crate::SPEC_COMMIT);
        let key = match &p.deleting {
            Some((key, call)) if !self.replaceable_delete(key, *call) => {
                if self.provisiond_attempts.contains_key(key) {
                    return self
                        .provisiond_machine_status(api, origin, &p.plan.approval.machine, now_ms)
                        .await;
                }
                let previous = self.dispatch.typed_calls.get(call).ok_or(REFUSED)?;
                if previous.state != crate::dispatch::CallState::Unresolved
                    || request.approved.as_ref() != Some(&previous.intent.approved)
                {
                    return Err(REFUSED.into());
                }
                self.check_operation_except(&request, Some(*call))
                    .map_err(|_| REFUSED)?;
                key.clone()
            }
            _ => {
                self.check_operation(&request).map_err(|_| REFUSED)?;
                let key = provisioning::new_order_id()?;
                self.commit_journey(Journey::DeleteIntent(Box::new(DeletionIntent {
                    origin: origin.into(),
                    key: key.clone(),
                    approval,
                    bundle_commit: crate::SPEC_COMMIT.into(),
                })))
                .await?;
                key
            }
        };
        let machine = p.vendor_machine.as_deref().ok_or(REFUSED)?;
        let result = self
            .provisiond_write(
                api,
                Write {
                    origin,
                    key: &key,
                    path: &format!("/v1/machines/{machine}/actions/delete"),
                    mutation: Mutation::Delete,
                    body: r#"{"acknowledge_destruction":true}"#,
                    machine: Some(machine),
                    cap: None,
                    now_ms,
                    invoice_deadline_ms: None,
                },
            )
            .await?;
        Ok(match result.get("accepted") {
            Some(operation) => json!({"phase":"deletion_accepted","operation":operation}),
            None => result,
        })
    }

    async fn deletion_view(
        &mut self,
        api: &mut impl Transport,
        p: &Purchase,
        now_ms: u64,
    ) -> Result<Value, String> {
        let Some((key, call)) = &p.deleting else {
            return Ok(Value::Null);
        };
        let Some(attempt) = self.provisiond_attempts.get(key) else {
            return Ok(if self.replaceable_delete(key, *call) {
                Value::Null
            } else {
                json!({"phase":"delete_approved"})
            });
        };
        if let Some(refusal) = attempt.refusal {
            return Ok(json!({"phase":"delete_refused","refused":refusal}));
        }
        let origin = &p.plan.origin;
        let mut accepted = attempt.accepted.clone();
        if accepted.is_none() {
            let found = self
                .find_provisiond_row(api, origin, "operations", |row| {
                    row["idempotency_key"] == *key
                })
                .await;
            if let Ok(Some(row)) = found
                && row["provider_account"] == p.plan.approval.offer["provider_account"]
                && let Some(op) = provisiond::operation_view(&row, None, true)
                && self.delete_operation_matches(p, key, &op)
                && super::super::safe_view(self, &op)
            {
                self.commit_provisiond(Record::Accepted {
                    key: key.clone(),
                    evidence: op.clone(),
                })
                .await?;
                accepted = Some(op);
            }
        }
        let Some(accepted) = accepted else {
            return Ok(json!({"phase":"deletion_unknown"}));
        };
        let id = provisiond::id(&accepted["id"]).ok_or(REFUSED)?.into();
        let current = self
            .provisiond_read_at(api, origin, Read::Operation { id }, now_ms)
            .await?;
        if !same_operation(&accepted, &current) || !self.delete_operation_matches(p, key, &current)
        {
            return Ok(
                json!({"phase":"deletion_unknown","read":current,"read_at_ms":observed_now(now_ms)}),
            );
        }
        let phase = if current["status"] == "failed" {
            "deletion_failed"
        } else {
            "deletion_accepted"
        };
        Ok(json!({"phase":phase,"operation":current,"read_at_ms":observed_now(now_ms)}))
    }

    pub(crate) async fn provisiond_machine_status(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        entry: &str,
        now_ms: u64,
    ) -> Result<Value, String> {
        let purchase = self.purchase_for_entry(origin, entry)?.clone();
        let account = self.spending_account(origin)?;
        if purchase.plan.approval.machine != entry || purchase.plan.account != account.scope {
            return Err(REFUSED.into());
        }
        let deletion;
        let (machine, machine_read_at) = if let Some((machine, at)) = &purchase.gone {
            deletion = Value::Null;
            (machine.clone(), Some(*at))
        } else {
            deletion = self.deletion_view(api, &purchase, now_ms).await?;
            let machine_id = purchase
                .vendor_machine
                .as_deref()
                .or_else(|| {
                    purchase
                        .late_machine
                        .as_ref()
                        .and_then(|row| provisiond::id(&row["id"]))
                })
                .or_else(|| {
                    self.accepted_create(&purchase.plan)
                        .and_then(|op| provisiond::id(&op["machine_id"]))
                })
                .map(str::to_owned);
            if let Some(id) = machine_id {
                let machine = self
                    .provisiond_read_at(api, origin, Read::Machine { id }, now_ms)
                    .await?;
                if (!machine["provider_account"].is_null()
                    && machine["provider_account"]
                        != purchase.plan.approval.offer["provider_account"])
                    || (!machine["region"].is_null()
                        && machine["region"] != purchase.plan.approval.region)
                {
                    return Err(REFUSED.into());
                }
                let at = observed_now(now_ms);
                if machine["state"] == "deleted" && purchase.same_machine(&machine) {
                    let operation = &deletion["operation"];
                    self.commit_journey(Journey::Gone {
                        origin: origin.into(),
                        machine: machine.clone(),
                        observed_at_ms: at,
                        operation: self
                            .confirmed_delete(&purchase, operation)
                            .then(|| operation.clone()),
                    })
                    .await?;
                }
                (machine, Some(at))
            } else {
                (Value::Null, None)
            }
        };
        let balance = self
            .provisiond_read_at(api, origin, Read::Balance, now_ms)
            .await?;
        let phase = match machine["state"].as_str() {
            Some("deleted") if self.purchase_for_entry(origin, entry)?.gone.is_some() => "gone",
            _ if deletion["phase"] == "deletion_accepted" => "deletion_accepted",
            Some("cancellation_scheduled") => "deletion_accepted",
            Some(state @ ("running" | "stopped" | "creating" | "failed")) => state,
            _ => machine["phase"].as_str().unwrap_or("unknown"),
        };
        let reads = [&machine, &balance];
        let suspended = reads.iter().any(|read| read["refused"] == "suspended");
        let halted = reads.iter().find_map(|read| read["refused"].get("halted"));
        let extension = self
            .machine_extension_view(&purchase, &machine, machine_read_at)
            .await?;
        Ok(
            json!({"phase":phase,"machine":machine,"machine_read_at_ms":machine_read_at,
            "balance":balance,"balance_read_at_ms":observed_now(now_ms),"deletion":deletion,
            "account_suspended":suspended.then_some(true),"provider_halted":halted,
            "extension":extension}),
        )
    }
}

pub(super) fn delete_request(
    p: &Purchase,
    approval: &DeleteApproval,
    bundle_commit: &str,
) -> Request {
    let requester = if approval.abandon_unfinished {
        Requester::HarnessFlow
    } else {
        Requester::Operator
    };
    let session = approval.session.clone().unwrap_or_default();
    let target = Target::AllocationIndex(p.plan.identity.index);
    let facts = Facts {
        arguments: [
            ("origin".into(), p.plan.origin.clone()),
            ("machine_id".into(), approval.vendor_id.clone()),
            ("acknowledge_destruction".into(), "true".into()),
        ]
        .into(),
        cost_bound: 0,
        bundle_commit: bundle_commit.into(),
    };
    Request {
        receipt_binding: None,
        target: target.clone(),
        read_route: None,
        operation: Operation::Destroy,
        requester,
        session: session.clone(),
        facts: facts.clone(),
        approved: Some(OperationApproval {
            receipt_binding: None,
            restated_modes: approval.modes.clone(),
            resource: Resource::Entry(approval.machine.clone()),
            target,
            operation: Operation::Destroy,
            session,
            requester,
            facts,
        }),
    }
}
