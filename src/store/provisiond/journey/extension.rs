//! Journaled approvals and exact answers for prepaid runway extensions.
use super::*;
use crate::dispatch::{Continuation, Operation, Resource};
use provisiond::WireReply;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExtendApproval {
    pub machine: String,
    pub vendor_id: String,
    pub additional_seconds: u64,
    pub max_commitment_sats: u64,
    pub acknowledge_extension: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modes: Vec<crate::modes::Mode>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExtensionRead {
    runway_until: Option<String>,
    state: String,
    committed_sats: Option<u64>,
    grace_ends_at: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    grace_unknown: bool,
    observed_at_ms: u64,
}

impl ExtensionRead {
    fn from_machine(machine: &Value, observed_at_ms: u64) -> Self {
        Self {
            runway_until: machine["runway_until"].as_str().map(str::to_owned),
            state: machine["state"].as_str().unwrap_or("unknown").into(),
            committed_sats: provisiond::number(&machine["committed_sats"]),
            grace_ends_at: machine["grace"]["ends_at"].as_str().map(str::to_owned),
            grace_unknown: !machine["grace"].is_null() && machine["grace"]["ends_at"].is_null(),
            observed_at_ms,
        }
    }

    fn grace_deadline(&self) -> Option<u64> {
        crate::poc::provisioning::timestamp(self.grace_ends_at.as_deref()?)
            .ok()?
            .checked_mul(1000)
    }

    fn can_extend(&self) -> bool {
        !matches!(self.state.as_str(), "deleted" | "cancellation_scheduled")
    }

    fn can_fund(&self, now_ms: u64) -> bool {
        matches!(self.state.as_str(), "running" | "stopped")
            && !self.grace_unknown
            && self
                .grace_ends_at
                .as_ref()
                .is_none_or(|_| self.grace_deadline().is_some_and(|end| now_ms < end))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExtensionAnswer {
    Accepted {
        machine_id: String,
        read: ExtensionRead,
    },
    Refused(ProvisiondRefusal),
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExtensionRecord {
    Approved {
        origin: String,
        enrollment: String,
        key: String,
        approval: ExtendApproval,
        read: ExtensionRead,
    },
    Sent {
        key: String,
        before: ExtensionRead,
    },
    Answered {
        key: String,
        answer: ExtensionAnswer,
    },
    RevivalObserved {
        key: String,
        read: ExtensionRead,
    },
    Disposed {
        key: String,
        continuation: Continuation,
    },
}

/// The machine that an extension names, and the balance that pays for it.
#[derive(Clone)]
pub(super) struct ExtensionTarget {
    origin: String,
    enrollment: String,
    machine: String,
    vendor_id: String,
    /// The order made here. A machine that a restore brought back has none (`SEC-4`): only an exact
    /// read of its id, for the approval and again before the request, lets an extension go.
    order: Option<Purchase>,
}

impl ExtensionTarget {
    pub(super) fn of(purchase: &Purchase) -> Option<Self> {
        Some(Self {
            origin: purchase.plan.origin.clone(),
            enrollment: purchase.plan.account.clone(),
            machine: purchase.plan.approval.machine.clone(),
            vendor_id: purchase.vendor_machine.clone()?,
            order: Some(purchase.clone()),
        })
    }

    pub(super) fn vendor_id(&self) -> &str {
        &self.vendor_id
    }

    fn same_machine(&self, machine: &Value) -> bool {
        self.order.as_ref().map_or_else(
            || provisiond::id(&machine["id"]) == Some(&self.vendor_id),
            |order| order.same_machine(machine),
        )
    }
}

#[derive(Clone)]
pub(in crate::store) struct Extension {
    origin: String,
    enrollment: String,
    key: String,
    approval: ExtendApproval,
    read: ExtensionRead,
    sequence: usize,
    before: Option<ExtensionRead>,
    answer: Option<ExtensionAnswer>,
    disposition: Option<Continuation>,
    revival: Option<ExtensionRead>,
}

impl Extension {
    fn matches(&self, target: &ExtensionTarget) -> bool {
        self.origin == target.origin
            && self.enrollment == target.enrollment
            && self.approval.vendor_id == target.vendor_id
            && self.approval.machine == target.machine
    }

    fn open(&self) -> bool {
        self.before.is_some() && self.answer.is_none() && self.disposition.is_none()
    }

    fn retry_at(&self) -> Option<u64> {
        if self.disposition.is_some() {
            return None;
        }
        let Some(ExtensionAnswer::Refused(receipt)) = &self.answer else {
            return None;
        };
        let Refusal::RateLimited { retry_after_ms } = receipt.reason else {
            return None;
        };
        Some(receipt.observed_at_ms.saturating_add(retry_after_ms))
    }

    fn lost(&self) -> bool {
        matches!(&self.answer, Some(ExtensionAnswer::Refused(receipt))
            if receipt.reason == Refusal::CancellationCommitted)
    }

    fn revival_failed(read: &ExtensionRead, ends_at: &str) -> bool {
        read.state == "stopped"
            && read.committed_sats == Some(0)
            && read.grace_ends_at.as_deref() == Some(ends_at)
    }

    fn reviving(&self, observed: Option<&ExtensionRead>) -> bool {
        self.disposition.is_none()
            && self.revival.is_none()
            && matches!(self.answer, Some(ExtensionAnswer::Accepted { .. }))
            && self.prior_grace_end().is_some()
            && !observed.is_some_and(|read| self.revival_observed(read))
    }

    fn prior_grace_end(&self) -> Option<&str> {
        self.before.as_ref()?.grace_ends_at.as_deref()
    }

    fn revival_observed(&self, read: &ExtensionRead) -> bool {
        read.state == "running"
            || self.prior_grace_end().is_some_and(|end| {
                read.grace_ends_at
                    .as_deref()
                    .is_some_and(|current| current != end)
                    || Self::revival_failed(read, end)
            })
    }

    fn view(&self, observed: Option<&ExtensionRead>) -> Value {
        let phase = if self.lost()
            || (!self.open()
                && observed.is_some_and(|read| {
                    matches!(read.state.as_str(), "deleted" | "cancellation_scheduled")
                })) {
            "lost"
        } else if self.disposition.is_some() {
            "extension_disposed"
        } else {
            match &self.answer {
                Some(ExtensionAnswer::Refused(_)) => "extension_refused",
                Some(ExtensionAnswer::Accepted { .. }) if self.reviving(observed) => {
                    "extension_reviving"
                }
                Some(ExtensionAnswer::Accepted { .. })
                    if self.prior_grace_end().is_some_and(|end| {
                        self.revival
                            .as_ref()
                            .or(observed)
                            .is_some_and(|read| Self::revival_failed(read, end))
                    }) =>
                {
                    "extension_revival_failed"
                }
                Some(ExtensionAnswer::Accepted { .. }) => "extension_accepted",
                None if self.open() => "extension_open",
                None => "extension_approved",
            }
        };
        json!({"phase":phase,"extension_key":self.key,"approval":self.approval,
            "before":self.before.as_ref().unwrap_or(&self.read),"observed":observed,
            "answer":self.answer,"disposition":self.disposition,
            "revival":self.revival,"retry_at_ms":self.retry_at(),
            "outcome_unknown":self.disposition.is_some() || self.open(),
            "repeat_may_charge_twice":self.disposition.is_some() || self.open()})
    }
}

fn extend_path(vendor_id: &str) -> String {
    format!("/v1/machines/{vendor_id}/actions/extend-runway")
}

/// The answer to a maximum of zero. The price can stand beside other refusals, or behind them.
fn price_view(reply: &WireReply, now_ms: u64) -> Value {
    if (200..300).contains(&reply.status) {
        return json!({"phase":"extension_price_accepted"});
    }
    if let Some(view) = turned_away(reply, now_ms) {
        return view;
    }
    let body = provisiond::read_reply(&reply.body).unwrap_or_default();
    let price = body["error"]["details"]["refusals"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|refusal| &refusal["details"])
        .filter(|details| details["field"] == "/max_commitment_sats")
        .find_map(|details| provisiond::number(&details["required_sats"]).filter(|sats| *sats > 0));
    if let Some(price) = price {
        return json!({"phase":"extension_price","price_sats":price});
    }
    match provisiond::read_refusal(Mutation::Extend, reply.status, None, &reply.body) {
        Some(reason) => json!({"refused":{"reason":reason,"observed_at_ms":reply.received_at_ms}}),
        None => json!({"phase":"no_network"}),
    }
}

fn definitive_refusal(reason: Refusal) -> bool {
    // The extension contract lists these as refusals that leave the transaction unapplied.
    matches!(
        reason,
        Refusal::CancellationCommitted
            | Refusal::MachineState
            | Refusal::Halted(_)
            | Refusal::CapTooLow { .. }
            | Refusal::InsufficientBalance { .. }
            | Refusal::ExtensionUnsupported
            | Refusal::Suspended
            | Refusal::InvalidRequest
            | Refusal::CeilingExceeded { .. }
            | Refusal::RateLimited { .. }
    )
}

impl<S: Storage> Store<S> {
    pub(in crate::store::provisiond) fn funding_approval_matches(
        &self,
        intent: &ProvisiondIntent,
        key: &str,
    ) -> bool {
        self.provisiond_extensions
            .get(key)
            .is_some_and(|extension| {
                extension.origin == intent.origin && extension.enrollment == intent.tenant
            })
    }

    fn latest_extension(&self, target: &ExtensionTarget) -> Option<&Extension> {
        self.provisiond_extensions
            .values()
            .filter(|e| e.matches(target))
            .max_by_key(|e| e.sequence)
    }

    pub(super) async fn machine_extension_view(
        &mut self,
        entry: &str,
        target: Option<&ExtensionTarget>,
        machine: &Value,
        at: Option<u64>,
    ) -> Result<Option<Value>, String> {
        let Some((target, extension)) =
            target.and_then(|target| Some((target, self.latest_extension(target)?.clone())))
        else {
            return Ok(self.extension_command_wait(entry));
        };
        let read = at
            .filter(|_| target.same_machine(machine))
            .map(|at| ExtensionRead::from_machine(machine, at));
        self.view_extension_after_read(entry, extension, read.as_ref())
            .await
            .map(Some)
    }

    async fn view_extension_after_read(
        &mut self,
        entry: &str,
        extension: Extension,
        read: Option<&ExtensionRead>,
    ) -> Result<Value, String> {
        self.record_revival(&extension, read).await?;
        let mut view = self.provisiond_extensions[&extension.key].view(read);
        if let Some(mut wait) = self.extension_command_wait(entry) {
            for calls in ["waiting_for_commands", "standing_calls"] {
                view[calls] = wait[calls].take();
            }
        }
        Ok(view)
    }

    async fn record_revival(
        &mut self,
        extension: &Extension,
        read: Option<&ExtensionRead>,
    ) -> Result<(), String> {
        if let Some(read) =
            read.filter(|read| extension.reviving(None) && extension.revival_observed(read))
        {
            self.commit_extension(ExtensionRecord::RevivalObserved {
                key: extension.key.clone(),
                read: read.clone(),
            })
            .await?;
        }
        Ok(())
    }

    pub(super) fn extension_open(&self, purchase: &Purchase) -> bool {
        ExtensionTarget::of(purchase).is_some_and(|target| self.target_open(&target))
    }

    pub(super) fn target_open(&self, target: &ExtensionTarget) -> bool {
        self.latest_extension(target).is_some_and(Extension::open)
    }

    pub(super) fn extension_target(
        &self,
        origin: &str,
        machine: &str,
    ) -> Result<ExtensionTarget, String> {
        if let Ok(purchase) = self.purchase_for_entry(origin, machine) {
            return ExtensionTarget::of(purchase).ok_or_else(|| REFUSED.into());
        }
        // The id that the restored entry records, once the balance was opened with its recovery
        // credential. A balance enrolled here never paid for a restored machine.
        let account = self.balance_account(origin).ok_or(REFUSED)?;
        let rental = self
            .restored_rental(machine)
            .filter(|rental| rental.origin == origin && account.opened_by_recovery())
            .ok_or(REFUSED)?;
        Ok(ExtensionTarget {
            origin: origin.into(),
            enrollment: account.scope.clone(),
            machine: machine.into(),
            vendor_id: rental.vendor_id.clone(),
            order: None,
        })
    }

    fn extension_account(&self, target: &ExtensionTarget) -> Result<&BalanceAccount, String> {
        let account = self.spending_account(&target.origin)?;
        if account.scope == target.enrollment && !self.is_closed(account) {
            Ok(account)
        } else {
            Err(REFUSED.into())
        }
    }

    fn extension_command_wait(&self, entry: &str) -> Option<Value> {
        let resource = Resource::Entry(entry.into());
        let mut commands = self.dispatch.unresolved(&resource);
        commands.retain(|call| self.dispatch.call_operation(*call) == Some(Operation::Exec));
        let named = |calls: &[u64]| -> Value {
            let row = |call: &u64| json!({"call":call,"kind":self.dispatch.call_operation(*call)});
            calls.iter().map(row).collect()
        };
        (!commands.is_empty()).then(|| {
            // Going on without these commands replaces the standing choice, and drops its calls.
            let standing = self.dispatch.standing_for(&resource);
            json!({"phase":"extension_waiting_for_command","waiting_for_commands":named(&commands),
                "standing_calls":standing.map(|record| named(&record.disposition.calls))})
        })
    }

    fn extension_can_start(&self, target: &ExtensionTarget) -> bool {
        let resource = Resource::Entry(target.machine.clone());
        let deleted = |order: &Purchase| {
            order.gone.is_some()
                || order.deleting.as_ref().is_some_and(|(key, _)| {
                    order.delete_failed.is_none() && self.accepted(key).is_some()
                })
        };
        !target.order.as_ref().is_some_and(deleted)
            && !self
                .dispatch
                .standing_for(&resource)
                .is_some_and(|record| record.disposition.continuation.destructive())
            && self.dispatch.unresolved(&resource).is_empty()
    }

    fn project_extension(&self, record: &ExtensionRecord) -> Result<Extension, String> {
        let key = match record {
            ExtensionRecord::Approved {
                origin,
                enrollment,
                key,
                approval,
                read,
            } => {
                let target = self.extension_target(origin, &approval.machine)?;
                if self.provisiond_extensions.contains_key(key)
                    || self.provisiond_attempts.contains_key(key)
                    || !provisioning::valid_order_id(key)
                    || self.extension_account(&target)?.scope != *enrollment
                    || target.vendor_id != approval.vendor_id
                    || !approval.acknowledge_extension
                    || !provisiond::number(&json!(approval.additional_seconds))
                        .is_some_and(|n| n > 0)
                    || provisiond::number(&json!(approval.max_commitment_sats)).is_none()
                    || !read.can_extend()
                    || self.target_open(&target)
                {
                    return Err(REFUSED.into());
                }
                return Ok(Extension {
                    origin: origin.clone(),
                    enrollment: enrollment.clone(),
                    key: key.clone(),
                    approval: approval.clone(),
                    read: read.clone(),
                    sequence: self.provisiond_extensions.len(),
                    before: None,
                    answer: None,
                    disposition: None,
                    revival: None,
                });
            }
            ExtensionRecord::Sent { key, .. }
            | ExtensionRecord::Answered { key, .. }
            | ExtensionRecord::RevivalObserved { key, .. }
            | ExtensionRecord::Disposed { key, .. } => key,
        };
        let mut extension = self
            .provisiond_extensions
            .get(key)
            .cloned()
            .ok_or(REFUSED)?;
        match record {
            ExtensionRecord::Sent { before, .. } => {
                let target =
                    self.extension_target(&extension.origin, &extension.approval.machine)?;
                if extension.before.is_some()
                    || !extension.matches(&target)
                    || self
                        .latest_extension(&target)
                        .is_none_or(|current| current.key != *key)
                    || self.extension_account(&target)?.scope != extension.enrollment
                    || !before.can_extend()
                {
                    return Err(REFUSED.into());
                }
                extension.before = Some(before.clone());
            }
            ExtensionRecord::Answered { answer, .. }
                if extension.before.is_some() && extension.answer.is_none() =>
            {
                match answer {
                    ExtensionAnswer::Refused(receipt)
                        if !definitive_refusal(receipt.reason)
                            || !receipt.reason.valid_for(Mutation::Extend) =>
                    {
                        return Err(REFUSED.into());
                    }
                    ExtensionAnswer::Accepted { machine_id, .. }
                        if *machine_id != extension.approval.vendor_id =>
                    {
                        return Err(REFUSED.into());
                    }
                    _ => {}
                }
                extension.answer = Some(answer.clone());
            }
            ExtensionRecord::RevivalObserved { read, .. }
                if extension.reviving(None) && extension.revival_observed(read) =>
            {
                extension.revival = Some(read.clone());
            }
            ExtensionRecord::Disposed { continuation, .. }
                if extension.open()
                    && matches!(
                        continuation,
                        Continuation::AsIfDone | Continuation::AsIfNotDone
                    ) =>
            {
                extension.disposition = Some(*continuation);
            }
            _ => return Err(REFUSED.into()),
        }
        Ok(extension)
    }

    pub(in crate::store) fn replay_extension(
        &mut self,
        record: &ExtensionRecord,
    ) -> Result<(), String> {
        let extension = self.project_extension(record)?;
        self.provisiond_extensions
            .insert(extension.key.clone(), extension);
        Ok(())
    }

    async fn commit_extension(&mut self, record: ExtensionRecord) -> Result<(), String> {
        self.procurement_ready()?;
        let extension = self.project_extension(&record)?;
        self.commit(&Event::Provisiond(Record::Extension(record)))
            .await?;
        self.provisiond_extensions
            .insert(extension.key.clone(), extension);
        Ok(())
    }

    async fn read_extension_machine(
        &mut self,
        api: &mut impl Transport,
        target: &ExtensionTarget,
        now_ms: u64,
    ) -> Result<Option<ExtensionRead>, String> {
        self.extension_account(target)?;
        let id = target.vendor_id.clone();
        let view = self
            .provisiond_read_at(api, &target.origin, Read::Machine { id }, now_ms)
            .await?;
        if target.same_machine(&view) {
            Ok(Some(ExtensionRead::from_machine(
                &view,
                observed_now(now_ms),
            )))
        } else if view["phase"] == "no_network" {
            Ok(None)
        } else {
            Err(REFUSED.into())
        }
    }

    pub(crate) async fn provisiond_approve_extension(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        approval: ExtendApproval,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let target = self.extension_target(origin, &approval.machine)?;
        if let Some(wait) = self.extension_command_wait(&target.machine) {
            return Ok(wait);
        }
        if !self.extension_can_start(&target)
            || approval.modes != self.standing_modes(&approval.machine)
        {
            return Err(REFUSED.into());
        }
        if let Some(prior) = self.latest_extension(&target)
            && prior.retry_at().is_some_and(|at| observed_now(now_ms) < at)
        {
            return Ok(prior.view(None));
        }
        let observed = self.read_extension_machine(api, &target, now_ms).await?;
        let read = observed
            .clone()
            .or_else(|| {
                target.order.as_ref()?;
                let prior = self.latest_extension(&target)?;
                prior.disposition?;
                prior.before.clone()
            })
            .ok_or(REFUSED)?;
        if let Some(prior) = self.latest_extension(&target).cloned() {
            self.record_revival(&prior, observed.as_ref()).await?;
        }
        let key = provisioning::new_order_id()?;
        self.commit_extension(ExtensionRecord::Approved {
            origin: origin.into(),
            enrollment: target.enrollment,
            key: key.clone(),
            approval,
            read,
        })
        .await?;
        Ok(self.provisiond_extensions[&key].view(observed.as_ref()))
    }

    /// What more time costs now (`SEC-4`): the refusal of a maximum of zero names it. The question
    /// records nothing, so a lost answer leaves nothing open.
    pub(crate) async fn provisiond_extension_price(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        machine: &str,
        additional_seconds: u64,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let target = self.extension_target(origin, machine)?;
        if let Some(wait) = self.extension_command_wait(machine) {
            return Ok(wait);
        }
        self.extension_account(&target)?;
        if !self.extension_can_start(&target)
            || self.target_open(&target)
            || provisiond::number(&json!(additional_seconds)).is_none_or(|seconds| seconds == 0)
        {
            return Err(REFUSED.into());
        }
        let retry_at = self.latest_extension(&target).and_then(Extension::retry_at);
        if let Some(at) = retry_at.filter(|at| observed_now(now_ms) < *at) {
            return Ok(json!({"phase":"rate_limited","retry_at_ms":at}));
        }
        let id = target.vendor_id.clone();
        let view = self
            .provisiond_read_at(api, origin, Read::Machine { id }, now_ms)
            .await?;
        if matches!(
            view["phase"].as_str(),
            Some("no_network" | "rate_limited" | "credential_rejected")
        ) {
            return Ok(view);
        }
        if !target.same_machine(&view) || !ExtensionRead::from_machine(&view, 0).can_extend() {
            return Err(REFUSED.into());
        }
        let account = self.extension_account(&target)?;
        let body = json!({"additional_seconds":additional_seconds,"max_commitment_sats":0});
        let reply = api
            .exchange(
                origin,
                &extend_path(&target.vendor_id),
                Some(&body.to_string()),
                Some(account.spending_token.text()),
                Some(&provisioning::new_order_id()?),
            )
            .await;
        Ok(reply.map_or_else(
            || json!({"phase":"no_network"}),
            |reply| price_view(&reply, now_ms),
        ))
    }

    pub(crate) async fn provisiond_extension_status(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        machine: &str,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let target = self.extension_target(origin, machine)?;
        let Some(extension) = self.latest_extension(&target).cloned() else {
            return self
                .extension_command_wait(&target.machine)
                .ok_or_else(|| REFUSED.into());
        };
        let read = if let Some((machine, at)) = target.order.as_ref().and_then(|p| p.gone.as_ref())
        {
            Some(ExtensionRead::from_machine(machine, *at))
        } else if !extension.lost() {
            self.read_extension_machine(api, &target, now_ms)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        self.view_extension_after_read(&target.machine, extension, read.as_ref())
            .await
    }

    pub(crate) async fn provisiond_dispose_extension(
        &mut self,
        origin: &str,
        machine: &str,
        key: &str,
        continuation: Continuation,
    ) -> Result<Value, String> {
        let target = self.extension_target(origin, machine)?;
        let extension = self.latest_extension(&target).ok_or(REFUSED)?;
        if extension.key != key {
            return Err(REFUSED.into());
        }
        self.commit_extension(ExtensionRecord::Disposed {
            key: key.into(),
            continuation,
        })
        .await?;
        Ok(self.provisiond_extensions[key].view(None))
    }

    pub(crate) async fn provisiond_advance_extension(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        machine: &str,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let target = self.extension_target(origin, machine)?;
        let Some(extension) = self.latest_extension(&target).cloned() else {
            return self
                .extension_command_wait(&target.machine)
                .ok_or_else(|| REFUSED.into());
        };
        // The recorded send spends the approval, whether the request went out or not.
        if extension.before.is_some() {
            return self
                .provisiond_extension_status(api, origin, machine, now_ms)
                .await;
        }
        if let Some(wait) = self.extension_command_wait(&target.machine) {
            return Ok(wait);
        }
        if !self.extension_can_start(&target)
            || extension.approval.modes != self.standing_modes(machine)
        {
            return Err(REFUSED.into());
        }
        let observed = self.read_extension_machine(api, &target, now_ms).await?;
        if target.order.is_none() && observed.is_none() {
            return Ok(json!({"phase":"no_network"}));
        }
        let before = observed.as_ref().unwrap_or(&extension.read);
        if !before.can_extend() {
            return Ok(json!({"phase":"extension_unavailable","observed":observed}));
        }
        let funding = self
            .fund_extension(api, &extension, observed.as_ref(), another_deposit, now_ms)
            .await?;
        // This writer owns the machine barrier through invoice display or the send.
        if let Some(wait) = self.extension_command_wait(&target.machine) {
            return Ok(wait);
        }
        if !self.extension_can_start(&target) {
            return Err(REFUSED.into());
        }
        if let Some(funding) = funding {
            return Ok(funding);
        }
        let path = extend_path(&extension.approval.vendor_id);
        let body = json!({"additional_seconds":extension.approval.additional_seconds,
            "max_commitment_sats":extension.approval.max_commitment_sats})
        .to_string();
        self.commit_extension(ExtensionRecord::Sent {
            key: extension.key.clone(),
            before: before.clone(),
        })
        .await?;
        let account = self.extension_account(&target)?;
        if let Some(reply) = api
            .exchange(
                origin,
                &path,
                Some(&body),
                Some(account.spending_token.text()),
                Some(&extension.key),
            )
            .await
        {
            return self
                .provisiond_extension_answer(origin, &extension.key, reply)
                .await;
        }
        Ok(self.provisiond_extensions[&extension.key].view(None))
    }

    async fn fund_extension(
        &mut self,
        api: &mut impl Transport,
        extension: &Extension,
        observed: Option<&ExtensionRead>,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Option<Value>, String> {
        let origin = &extension.origin;
        let cap = extension.approval.max_commitment_sats;
        let balance = self
            .provisiond_read_at(api, origin, Read::Balance, now_ms)
            .await?;
        let Some(available) = provisiond::number(&balance["available_sats"]) else {
            return Ok(Some(balance));
        };
        let mut gap = cap.saturating_sub(available);
        if gap == 0 {
            return Ok(None);
        }
        let Some(before) = observed else {
            return Ok(Some(
                json!({"phase":"extension_needs_fresh_read","deposit_sats":gap}),
            ));
        };
        if !before.can_fund(observed_now(now_ms)) {
            return Ok(Some(
                json!({"phase":"extension_unavailable","observed":before}),
            ));
        }
        let account = self.spending_account(origin)?;
        let had_invoice = self
            .latest_deposit(account)
            .is_some_and(|key| self.accepted(key).is_some());
        let funding = ExtensionFunding {
            approval_key: extension.key.clone(),
            deadline_ms: before.grace_deadline(),
        };
        let progress = self
            .deposit_progress(api, origin, another_deposit, now_ms, Some(&funding))
            .await?;
        let credited = progress.as_ref().is_some_and(deposit_credited);
        let replacing = another_deposit
            && progress
                .as_ref()
                .is_some_and(|view| invoice_above(view, gap));
        if credited || had_invoice && (progress.is_none() || replacing) {
            let balance = self
                .provisiond_read_at(api, origin, Read::Balance, now_ms)
                .await?;
            let Some(available) = provisiond::number(&balance["available_sats"]) else {
                return Ok(Some(balance));
            };
            gap = cap.saturating_sub(available);
            if gap == 0 {
                return Ok(None);
            }
            if credited && !another_deposit {
                return Ok(Some(
                    json!({"phase":"extension_needs_funding","deposit_sats":gap}),
                ));
            }
        }
        if !before.can_fund(observed_now(now_ms)) {
            return Ok(Some(
                json!({"phase":"extension_unavailable","observed":before}),
            ));
        }
        if let Some(mut view) = progress
            && !credited
        {
            if !invoice_above(&view, gap) {
                return Ok(Some(view));
            }
            if !another_deposit {
                view["deposit"]["lightning"]["invoice"] = Value::Null;
                view["above_approval"] = json!(true);
                return Ok(Some(view));
            }
        }
        self.submit_deposit_for(api, origin, gap, now_ms, Some(&funding))
            .await
            .map(Some)
    }

    pub(crate) async fn provisiond_extension_answer(
        &mut self,
        origin: &str,
        key: &str,
        reply: WireReply,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let extension = self
            .provisiond_extensions
            .get(key)
            .filter(|e| e.origin == origin && e.before.is_some())
            .ok_or(REFUSED)?;
        if extension.answer.is_some() {
            return Ok(extension.view(None));
        }
        let answer = if reply.status == 200 {
            let balance = (extension.origin.clone(), extension.enrollment.clone());
            let target = self
                .purchases_for_balance(balance)
                .filter_map(ExtensionTarget::of)
                .find(|target| extension.matches(target))
                .or_else(|| {
                    self.extension_target(&extension.origin, &extension.approval.machine)
                        .ok()
                        .filter(|target| extension.matches(target))
                })
                .ok_or(REFUSED)?;
            provisiond::read_reply(&reply.body).and_then(|wire| {
                let valid_time = |value: &Value| {
                    value
                        .as_str()
                        .is_some_and(|text| crate::poc::provisioning::timestamp(text).is_ok())
                };
                let runway = wire.get("runway_until")?;
                let grace = wire.get("grace")?;
                if !grace.is_null() || (!runway.is_null() && !valid_time(runway)) {
                    return None;
                }
                let view = provisiond::machine_view(&wire, &extension.approval.vendor_id, false)?;
                (target.same_machine(&view) && safe_view(self, &view)).then(|| {
                    ExtensionAnswer::Accepted {
                        machine_id: extension.approval.vendor_id.clone(),
                        read: ExtensionRead::from_machine(&view, reply.received_at_ms),
                    }
                })
            })
        } else {
            provisiond::read_reply(&reply.body).and_then(|body| {
                let details = &body["error"]["details"];
                provisiond::read_refusal(
                    Mutation::Extend,
                    reply.status,
                    reply.retry_after.as_deref(),
                    &reply.body,
                )
                .filter(|reason| match reason {
                    Refusal::CapTooLow { required_sats } => {
                        details["field"] == "/max_commitment_sats"
                            && details["max_commitment_sats"]
                                == extension.approval.max_commitment_sats
                            && *required_sats > extension.approval.max_commitment_sats
                    }
                    Refusal::InvalidRequest => matches!(
                        details["field"].as_str(),
                        Some("/max_commitment_sats" | "/additional_seconds")
                    ),
                    reason => definitive_refusal(*reason),
                })
                .map(|reason| {
                    ExtensionAnswer::Refused(ProvisiondRefusal {
                        reason,
                        observed_at_ms: reply.received_at_ms,
                    })
                })
            })
        };
        if let Some(answer) = answer {
            self.commit_extension(ExtensionRecord::Answered {
                key: key.into(),
                answer,
            })
            .await?;
        }
        Ok(self.provisiond_extensions[key].view(None))
    }
}
