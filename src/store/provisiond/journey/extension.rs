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
    Retry {
        key: String,
        next_key: String,
        at_ms: u64,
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

#[derive(Clone)]
pub(in crate::store) struct Extension {
    origin: String,
    enrollment: String,
    key: String,
    approval_key: String,
    approval: ExtendApproval,
    read: ExtensionRead,
    sequence: usize,
    before: Option<ExtensionRead>,
    answer: Option<ExtensionAnswer>,
    disposition: Option<Continuation>,
    revival: Option<ExtensionRead>,
}

impl Extension {
    fn matches(&self, purchase: &Purchase) -> bool {
        self.origin == purchase.plan.origin
            && self.enrollment == purchase.plan.account
            && purchase.vendor_machine.as_deref() == Some(&self.approval.vendor_id)
            && self.approval.machine == purchase.plan.approval.machine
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

    pub(in crate::store::provisiond) fn balance_has_extension_approval(
        &self,
        intent: &ProvisiondIntent,
    ) -> bool {
        self.provisiond_extensions.values().any(|extension| {
            extension.origin == intent.origin
                && extension.enrollment == intent.tenant
                && extension.before.is_none()
        })
    }

    fn latest_extension(&self, purchase: &Purchase) -> Option<&Extension> {
        self.provisiond_extensions
            .values()
            .filter(|e| e.matches(purchase))
            .max_by_key(|e| e.sequence)
    }

    pub(super) async fn machine_extension_view(
        &mut self,
        purchase: &Purchase,
        machine: &Value,
        at: Option<u64>,
    ) -> Result<Option<Value>, String> {
        let Some(extension) = self.latest_extension(purchase).cloned() else {
            return Ok(self.extension_command_wait(purchase));
        };
        let read = at
            .filter(|_| purchase.same_machine(machine))
            .map(|at| ExtensionRead::from_machine(machine, at));
        self.view_extension_after_read(purchase, extension, read.as_ref())
            .await
            .map(Some)
    }

    async fn view_extension_after_read(
        &mut self,
        purchase: &Purchase,
        extension: Extension,
        read: Option<&ExtensionRead>,
    ) -> Result<Value, String> {
        self.record_revival(&extension, read).await?;
        let mut view = self.provisiond_extensions[&extension.key].view(read);
        if let Some(mut wait) = self.extension_command_wait(purchase) {
            view["waiting_for_commands"] = wait["waiting_for_commands"].take();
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
        self.latest_extension(purchase).is_some_and(Extension::open)
    }

    fn extension_purchase(&self, origin: &str, machine: &str) -> Result<Purchase, String> {
        let purchase = self.purchase_for_entry(origin, machine)?.clone();
        if purchase.vendor_machine.is_some() {
            Ok(purchase)
        } else {
            Err(REFUSED.into())
        }
    }

    fn extension_account(&self, purchase: &Purchase) -> Result<&BalanceAccount, String> {
        let account = self.spending_account(&purchase.plan.origin)?;
        if account.scope == purchase.plan.account && !self.is_closed(account) {
            Ok(account)
        } else {
            Err(REFUSED.into())
        }
    }

    fn extension_command_wait(&self, purchase: &Purchase) -> Option<Value> {
        let resource = Resource::Entry(purchase.plan.approval.machine.clone());
        let commands: Vec<_> = self
            .dispatch
            .unresolved(&resource)
            .into_iter()
            .filter(|call| self.dispatch.call_operation(*call) == Some(Operation::Exec))
            .map(|call| json!({"call":call,"kind":Operation::Exec}))
            .collect();
        (!commands.is_empty()).then(
            || json!({"phase":"extension_waiting_for_command","waiting_for_commands":commands}),
        )
    }

    fn extension_can_start(&self, purchase: &Purchase) -> bool {
        let resource = Resource::Entry(purchase.plan.approval.machine.clone());
        purchase.gone.is_none()
            && !self
                .dispatch
                .standing_for(&resource)
                .is_some_and(|record| record.disposition.continuation.destructive())
            && self.dispatch.unresolved(&resource).is_empty()
            && !purchase.deleting.as_ref().is_some_and(|(key, _)| {
                purchase.delete_failed.is_none() && self.accepted(key).is_some()
            })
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
                let purchase = self.extension_purchase(origin, &approval.machine)?;
                if self.provisiond_extensions.contains_key(key)
                    || self.provisiond_attempts.contains_key(key)
                    || !provisioning::valid_order_id(key)
                    || self.extension_account(&purchase)?.scope != *enrollment
                    || purchase.vendor_machine.as_deref() != Some(&approval.vendor_id)
                    || !approval.acknowledge_extension
                    || !provisiond::number(&json!(approval.additional_seconds))
                        .is_some_and(|n| n > 0)
                    || provisiond::number(&json!(approval.max_commitment_sats)).is_none()
                    || !read.can_extend()
                    || self.extension_open(&purchase)
                {
                    return Err(REFUSED.into());
                }
                return Ok(Extension {
                    origin: origin.clone(),
                    enrollment: enrollment.clone(),
                    key: key.clone(),
                    approval_key: key.clone(),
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
            | ExtensionRecord::Retry { key, .. }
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
            ExtensionRecord::Retry {
                next_key, at_ms, ..
            } => {
                let purchase =
                    self.extension_purchase(&extension.origin, &extension.approval.machine)?;
                if self.provisiond_extensions.contains_key(next_key)
                    || self.provisiond_attempts.contains_key(next_key)
                    || !provisioning::valid_order_id(next_key)
                    || extension
                        .retry_at()
                        .is_none_or(|retry_at| *at_ms < retry_at)
                    || self
                        .latest_extension(&purchase)
                        .is_none_or(|current| current.key != *key)
                {
                    return Err(REFUSED.into());
                }
                extension.key.clone_from(next_key);
                extension.sequence = self.provisiond_extensions.len();
                extension.read = extension.before.take().ok_or(REFUSED)?;
                extension.answer = None;
            }
            ExtensionRecord::Sent { before, .. } => {
                let purchase =
                    self.extension_purchase(&extension.origin, &extension.approval.machine)?;
                if extension.before.is_some()
                    || !extension.matches(&purchase)
                    || self
                        .latest_extension(&purchase)
                        .is_none_or(|current| current.key != *key)
                    || self.extension_account(&purchase)?.scope != extension.enrollment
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
        purchase: &Purchase,
        now_ms: u64,
    ) -> Result<Option<ExtensionRead>, String> {
        self.extension_account(purchase)?;
        let id = purchase.vendor_machine.clone().ok_or(REFUSED)?;
        let view = self
            .provisiond_read_at(api, &purchase.plan.origin, Read::Machine { id }, now_ms)
            .await?;
        if purchase.same_machine(&view) {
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
        let purchase = self.extension_purchase(origin, &approval.machine)?;
        if let Some(wait) = self.extension_command_wait(&purchase) {
            return Ok(wait);
        }
        if !self.extension_can_start(&purchase) {
            return Err(REFUSED.into());
        }
        let observed = self.read_extension_machine(api, &purchase, now_ms).await?;
        let read = observed
            .clone()
            .or_else(|| {
                let prior = self.latest_extension(&purchase)?;
                prior.disposition?;
                prior.before.clone()
            })
            .ok_or(REFUSED)?;
        if let Some(prior) = self.latest_extension(&purchase).cloned() {
            self.record_revival(&prior, observed.as_ref()).await?;
        }
        let key = provisioning::new_order_id()?;
        self.commit_extension(ExtensionRecord::Approved {
            origin: origin.into(),
            enrollment: purchase.plan.account,
            key: key.clone(),
            approval,
            read,
        })
        .await?;
        Ok(self.provisiond_extensions[&key].view(observed.as_ref()))
    }

    pub(crate) async fn provisiond_extension_status(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        machine: &str,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let purchase = self.extension_purchase(origin, machine)?;
        let Some(extension) = self.latest_extension(&purchase).cloned() else {
            return self
                .extension_command_wait(&purchase)
                .ok_or_else(|| REFUSED.into());
        };
        let read = if purchase.gone.is_none() && !extension.lost() {
            self.read_extension_machine(api, &purchase, now_ms)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        self.view_extension_after_read(&purchase, extension, read.as_ref())
            .await
    }

    pub(crate) async fn provisiond_dispose_extension(
        &mut self,
        origin: &str,
        machine: &str,
        key: &str,
        continuation: Continuation,
    ) -> Result<Value, String> {
        let purchase = self.extension_purchase(origin, machine)?;
        let extension = self.latest_extension(&purchase).ok_or(REFUSED)?;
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
        let purchase = self.extension_purchase(origin, machine)?;
        let Some(mut extension) = self.latest_extension(&purchase).cloned() else {
            return self
                .extension_command_wait(&purchase)
                .ok_or_else(|| REFUSED.into());
        };
        let retry_at = extension.retry_at();
        if extension.before.is_some() && retry_at.is_none() {
            return self
                .provisiond_extension_status(api, origin, machine, now_ms)
                .await;
        }
        if let Some(wait) = self.extension_command_wait(&purchase) {
            return Ok(wait);
        }
        let at = observed_now(now_ms);
        if retry_at.is_some_and(|retry_at| at < retry_at) {
            return Ok(extension.view(None));
        }
        if !self.extension_can_start(&purchase) {
            return Err(REFUSED.into());
        }
        if retry_at.is_some() {
            let next_key = provisioning::new_order_id()?;
            self.commit_extension(ExtensionRecord::Retry {
                key: extension.key,
                next_key: next_key.clone(),
                at_ms: at,
            })
            .await?;
            extension = self.provisiond_extensions[&next_key].clone();
        }
        let observed = self.read_extension_machine(api, &purchase, now_ms).await?;
        let before = observed.as_ref().unwrap_or(&extension.read);
        if !before.can_extend() {
            return Ok(json!({"phase":"extension_unavailable","observed":observed}));
        }
        let funding = self
            .fund_extension(api, &extension, observed.as_ref(), another_deposit, now_ms)
            .await?;
        // This writer owns the machine barrier through invoice display or the send.
        if let Some(wait) = self.extension_command_wait(&purchase) {
            return Ok(wait);
        }
        if !self.extension_can_start(&purchase) {
            return Err(REFUSED.into());
        }
        if let Some(funding) = funding {
            return Ok(funding);
        }
        let path = format!(
            "/v1/machines/{}/actions/extend-runway",
            extension.approval.vendor_id
        );
        let body = json!({"additional_seconds":extension.approval.additional_seconds,
            "max_commitment_sats":extension.approval.max_commitment_sats})
        .to_string();
        self.commit_extension(ExtensionRecord::Sent {
            key: extension.key.clone(),
            before: before.clone(),
        })
        .await?;
        let account = self.extension_account(&purchase)?;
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
            approval_key: extension.approval_key.clone(),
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
            let purchase = self
                .purchases_for_balance(balance)
                .find(|purchase| extension.matches(purchase))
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
                (purchase.same_machine(&view) && safe_view(self, &view)).then(|| {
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
