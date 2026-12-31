//! Atomic existing-machine enrollment, replay and public connection identities.
use super::*;
use crate::dispatch::{
    Access, ApprovedEntry, ClassAnswer, MachineEntry, Period, RecurringCost, Unit,
};
use crate::pins::{History, Hold, Route, Vendor};
use crate::poc::targets::TargetRecord;

/// A save whose key index moved since the pairing command was shown.
pub const STALE_KEY: &str = "The key in the pairing command is out of date. Copy the command again and run it on the server.";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    target: TargetRecord,
    machine_identity: Identity,
    relay_identity: Identity,
    /// The operator's explicit answer; `None` is the harness's multi-tenant default (`ARC-36a`).
    class_answer: Option<ClassAnswer>,
    access: Access,
    #[serde(default)]
    pub(super) application_inference_keys: Vec<super::ai_keys::MachineKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_card_class: Option<KeyCardClass>,
    /// What the server list a restore read said of the machine's pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_pins: Option<History>,
    /// The provider's id of a restored server, as the list named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rental: Option<super::restore::Rental>,
}

/// What the machine's class says about holding a key that can spend (`ARC-36a`, `ARC-37`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyClass {
    Allowed,
    Ask,
    Refused,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyCardAnswer {
    #[serde(rename = "only-me")]
    OnlyMe,
    #[serde(rename = "others-too")]
    OthersToo,
    #[serde(rename = "not-sure")]
    NotSure,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyCardClass {
    class: crate::dispatch::MachineClass,
    provenance: String,
    at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub target: TargetRecord,
    pub approve_existing: bool,
    /// An explicit answer, such as one another vault's list carries. Pairing asks no class
    /// question, so its enrollment has none and the harness default is journaled (`ARC-36a`).
    #[serde(default)]
    pub class_answer: Option<ClassAnswer>,
    pub approve_maintained_access: bool,
    /// The key index the pairing command authorized: the save is refused when it would take
    /// another one, so a server is never saved with a key it does not hold.
    #[serde(default)]
    pub key_index: Option<u32>,
}

impl Record {
    /// A target as a restore brings it back: its connection, its recorded machine identity, the
    /// vault's relay pass and its class answer. Application keys and key-card answers stay in
    /// the browser that made them.
    pub(super) fn restored(
        target: TargetRecord,
        machine_identity: Identity,
        relay_identity: Identity,
        class_answer: ClassAnswer,
        host_pins: Option<History>,
        rental: Option<super::restore::Rental>,
    ) -> Record {
        Record {
            target,
            machine_identity,
            relay_identity,
            class_answer: Some(class_answer),
            access: Access::ad_hoc(),
            application_inference_keys: Vec::new(),
            key_card_class: None,
            host_pins,
            rental,
        }
    }

    /// These facts describe an already owned machine; zero is no new procurement charge.
    fn approved(&self) -> ApprovedEntry {
        ApprovedEntry {
            entry: MachineEntry {
                machine: self.target.machine.clone(),
                vendor: "operator".into(),
                product: "existing machine".into(),
                region: "operator supplied".into(),
                cost: RecurringCost {
                    amount: 0,
                    unit: Unit::Sat,
                    period: Period::Month,
                },
            },
            identity: self.machine_identity.clone(),
            access: Some(self.access.clone()),
        }
    }

    /// What the exported server list names: the target, its machine identity and class answer.
    /// The list carries the class, not its provenance (`STA-16`): a harness default is listed as
    /// "not sure", which is the same multi-tenant class.
    pub(super) fn listed(&self) -> (&TargetRecord, &Identity, ClassAnswer) {
        (
            &self.target,
            &self.machine_identity,
            self.class_answer.unwrap_or(ClassAnswer::NotSure),
        )
    }

    pub(super) fn machine_identity(&self) -> &Identity {
        &self.machine_identity
    }

    /// A re-pair's new connection; the identity, class and keys stay.
    pub(super) fn replace_target(&mut self, target: TargetRecord) {
        self.target = target;
    }

    pub(super) fn swap_target(&mut self, target: &mut TargetRecord) {
        std::mem::swap(&mut self.target, target);
    }

    /// Names one of the fingerprints the server is held to: the saved one while it is among them.
    pub(super) fn hold_to(&mut self, keys: &[String]) {
        if !keys.contains(&self.target.pin)
            && let Some(first) = keys.first()
        {
            self.target.pin = first.clone();
        }
    }

    pub(super) fn needs_certificate_journal(&self) -> bool {
        self.rental.is_some()
            || self
                .host_pins
                .as_ref()
                .is_some_and(History::has_certificate)
    }

    /// Whether 1.0 cannot read this record: it has no harness-default class, and it admits a
    /// `restored` target under its own profile revision alone.
    pub(super) fn needs_newer_journal(&self, restored: bool) -> bool {
        self.class_answer.is_none()
            || self.host_pins.is_some()
            || restored && self.access.revision > crate::dispatch::LEGACY_AD_HOC_REVISION
    }

    pub(super) fn uses_relay_identity(&self, identity: &Identity) -> bool {
        &self.relay_identity == identity
    }

    /// Updates a target's relay locator and/or pass identity during an in-place paid-pass renewal
    /// or domain rollover, keeping address, pin, machine identity, keys, and class intact.
    pub(super) fn migrate_relay(&mut self, new_relay: Option<String>, new_identity: Identity) {
        if let Some(relay) = new_relay {
            self.target.relay = relay;
        }
        self.relay_identity = new_identity;
    }
}

pub(super) fn eligible_pass(allocation: &Metadata) -> Option<&Identity> {
    allocation
        .entries()
        .iter()
        .find(|entry| {
            entry.identity.family == Family::Passes
                && entry.identity.seed == allocation.seed()
                && matches!(
                    entry.status,
                    allocation::Status::Reserved | allocation::Status::Created
                )
        })
        .map(|entry| &entry.identity)
}

impl<S: Storage> Store<S> {
    /// Whether an application inference key may go on this machine. Only a class the harness
    /// defaulted is asked about: an operator's multi-tenant answer, a tightening and a restored
    /// class each refuse without a question (`ARC-36a`).
    pub(crate) fn ai_key_class(&self, machine: &str) -> KeyClass {
        match self.dispatch.approved_entries.get(machine) {
            Some(entry) if entry.class == Some(crate::dispatch::MachineClass::SinglePurpose) => {
                KeyClass::Allowed
            }
            Some(entry) if entry.harness_default() && !self.restored_targets.contains(machine) => {
                KeyClass::Ask
            }
            _ => KeyClass::Refused,
        }
    }

    /// The rule recorded key-card answers were admitted under before `ai_key_class`; replay
    /// keeps it, since those journals hold answers given over an explicit multi-tenant class.
    pub(super) fn key_card_answer_replays(&self, machine: &str) -> bool {
        self.dispatch
            .approved_entries
            .get(machine)
            .is_none_or(|record| {
                record.class != Some(crate::dispatch::MachineClass::SinglePurpose)
                    || record.answer != Some(ClassAnswer::No)
            })
    }

    /// An answer given during initial admission is the target's too, so an exported server
    /// list carries it.
    pub(super) fn apply_class_answer(&mut self, record: &crate::dispatch::SetupRecord) {
        if let crate::dispatch::SetupRecord::Class(class) = record
            && let Some(target) = self.poc_targets.get_mut(&class.machine)
        {
            target.class_answer = Some(class.answer);
        }
    }

    pub(super) fn apply_key_card_class(&mut self, machine: &str, at: u64) {
        let record = self
            .poc_targets
            .get_mut(machine)
            .expect("validated machine");
        record.class_answer = Some(ClassAnswer::No);
        record.key_card_class = Some(KeyCardClass {
            class: crate::dispatch::MachineClass::SinglePurpose,
            provenance: "operator answer on the key card".into(),
            at,
        });
        let approved = self
            .dispatch
            .approved_entries
            .get_mut(machine)
            .expect("validated machine");
        approved.answer = Some(ClassAnswer::No);
        approved.class = Some(crate::dispatch::MachineClass::SinglePurpose);
    }

    #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
    pub(crate) fn test_poc_replace_target(
        &mut self,
        machine: &str,
        target: TargetRecord,
    ) -> Result<TargetRecord, String> {
        let record = self
            .poc_targets
            .get_mut(machine)
            .ok_or("missing fixture target")?;
        self.pins = self.pins.operator(
            machine,
            &record.machine_identity,
            &target.pin,
            Route::Operator,
        );
        Ok(std::mem::replace(&mut record.target, target))
    }

    pub fn poc_target(&self, machine: &str) -> Option<&TargetRecord> {
        self.poc_targets.get(machine).map(|record| &record.target)
    }

    pub(super) fn poc_target_matches_identity(&self, machine: &str, identity: &Identity) -> bool {
        self.poc_targets
            .get(machine)
            .is_some_and(|record| &record.machine_identity == identity)
    }

    pub(crate) fn hermes_key_installed(&self, key: &super::ai_keys::MachineKey) -> bool {
        let Some(entry) = self
            .ai_keys
            .iter()
            .find(|entry| entry.mint.name == key.name)
        else {
            return true;
        };
        self.poc.get(&entry.task).is_none_or(|task| {
            if task.disposed_ai_key(&entry.call) {
                return false;
            }
            !crate::poc::key_renewal::is_renewal(task)
                || (task.template.as_deref() == Some(crate::poc::key_renewal::ID)
                    && crate::poc::key_renewal::checked(task))
                || (task.status == super::poc::Status::Complete
                    && task.completed.last().is_some_and(|(call, _, output)| {
                        call == crate::poc::key_renewal::CHECK
                            && crate::poc::key_renewal::check_passed(
                                output["content"]["exit_status"]
                                    .as_u64()
                                    .and_then(|exit| u32::try_from(exit).ok()),
                                output["content"]["stdout"].as_str().unwrap_or_default(),
                            )
                    }))
        })
    }

    pub(crate) fn installed_hermes_key(
        &self,
        machine: &str,
    ) -> Option<&super::ai_keys::MachineKey> {
        self.poc_targets
            .get(machine)?
            .application_inference_keys
            .iter()
            .rev()
            .find(|key| key.application == "Hermes Agent" && self.hermes_key_installed(key))
    }

    pub fn poc_targets_view(&self) -> Value {
        self.poc_targets_view_with_history(false)
    }

    pub(super) fn poc_targets_view_with_history(&self, include_history: bool) -> Value {
        use super::ai_keys::RetirementState;
        use std::collections::HashSet;

        let retired: HashSet<_> = if include_history {
            HashSet::new()
        } else {
            self.ai_key_retirements
                .iter()
                .filter(|(task, retirement)| {
                    // A revocation alone leaves the old file to be removed. Only the
                    // recorded successful removal completes this renewal.
                    retirement.state == RetirementState::Revoked
                        && self.poc[*task].status == super::poc::Status::Complete
                })
                .map(|(_, retirement)| retirement.key.record_id.as_str())
                .collect()
        };
        let control_center_started = self
            .poc
            .values()
            .filter(|task| task.template.as_deref() == Some(crate::poc::template::ID))
            .map(|task| task.machine.as_str())
            .collect::<std::collections::HashSet<_>>();
        let keys_by_name = self
            .ai_keys
            .iter()
            .map(|entry| (entry.mint.name.as_str(), entry))
            .collect::<std::collections::HashMap<_, _>>();
        self.poc_targets
            .values()
            .map(|record| {
                let mut value = serde_json::to_value(&record.target).expect("target serializes");
                value["control_center_started"] =
                    json!(control_center_started.contains(record.target.machine.as_str()));
                let resolves = crate::poc::targets::resolve(self, &record.target.machine).is_ok();
                if let Some(hold) = self.pins.hold(&record.target.machine, &record.target.pin) {
                    value["host_key_hold"] = json!(crate::poc::targets::held(hold));
                    value["host_key_check"] =
                        json!(self.host_key_check(&record.target.machine, hold));
                }
                let live_session = self
                    .check_connection_session_for(&record.target.machine, None)
                    .is_ok();
                value["file_access_available"] = json!(resolves && live_session);
                value["file_access_unavailable_message"] = json!(
                    (resolves && !live_session).then_some(crate::poc::files::LIVE_SESSION_REQUIRED)
                );
                let hermes_keys = record
                    .application_inference_keys
                    .iter()
                    .filter(|key| key.application == "Hermes Agent")
                    .collect::<Vec<_>>();
                let installed = hermes_keys
                    .iter()
                    .rposition(|key| self.hermes_key_installed(key));
                let hermes_key = installed.map(|index| hermes_keys[index]);
                let placement_unknown = hermes_keys
                    .last()
                    .and_then(|key| keys_by_name.get(key.name.as_str()))
                    .is_some_and(|entry| {
                        self.poc
                            .get(&entry.task)
                            .is_some_and(|task| task.disposed_ai_key(&entry.call))
                    });
                value["hermes_ai_key_placement_unknown"] = json!(placement_unknown);
                value["hermes_ai_key_not_installed"] = json!(
                    !placement_unknown
                        && !hermes_keys.is_empty()
                        && installed != Some(hermes_keys.len() - 1)
                );
                value["ai_key_limit_usd"] = json!(crate::poc::credit::AI_KEY_CAP);
                value["ai_key_reset_period"] = json!(crate::poc::credit::ResetPeriod::Monthly);
                let refused = self.ai_key_class(&record.target.machine) == KeyClass::Refused;
                value["ai_key_renewal_available"] =
                    json!(hermes_key.is_some() && live_session && !refused);
                value["ai_key_renewal_unavailable_message"] = json!(
                    (!hermes_keys.is_empty() && (refused || !live_session)).then_some(if refused {
                        super::KEY_CLASS_REFUSED
                    } else {
                        crate::poc::key_renewal::LIVE_REQUIRED
                    })
                );
                if let Some(key) = hermes_key {
                    let mint = keys_by_name.get(key.name.as_str()).map(|entry| &entry.mint);
                    value["hermes_ai_key"] =
                        json!({"cap":mint.map(|mint| mint.requested_cap),"expires":key.expires});
                    if let Some(period) = mint.and_then(|mint| mint.requested_reset_period) {
                        value["hermes_ai_key"]["reset_period"] = json!(period);
                    }
                }
                let keys: Vec<_> = record
                    .application_inference_keys
                    .iter()
                    .filter(|key| !retired.contains(key.record_id.as_str()))
                    .collect();
                // A key that was made for work that failed is on the server, but Hermes does not use it.
                value["hermes_key_given"] = json!(keys.iter().any(|key| {
                    matches!(key.application.as_str(), "Hermes" | "Hermes Agent")
                        && keys_by_name
                            .get(key.name.as_str())
                            .and_then(|entry| self.poc.get(&entry.task))
                            .is_none_or(|task| task.status == super::poc::Status::Complete)
                }));
                value["application_inference_keys"] = json!(keys);
                let key_class = self.ai_key_class(&record.target.machine);
                value["ai_key_needs_class_answer"] = json!(key_class == KeyClass::Ask);
                value["ai_key_refusal"] =
                    json!((key_class == KeyClass::Refused).then_some(super::KEY_CLASS_REFUSED));
                // Work that needs a key opens the question while initial admission lasts.
                value["ai_key_class_conflict"] = json!(
                    (key_class == KeyClass::Ask && !self.ever_bound(&record.target.machine))
                        .then_some(super::KEY_CLASS_CONFLICT)
                );
                value["key_card_class"] = json!(record.key_card_class);
                if self.restored_targets.contains(&record.target.machine) {
                    value["restored"] = true.into();
                    if let Some(rental) = &record.rental {
                        value["rental"] = json!(rental);
                    }
                }
                value
            })
            .collect::<Vec<_>>()
            .into()
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn protect_task_key_details(
        &self,
        generation: u64,
        id: &str,
        request: &str,
    ) -> Option<Value> {
        let task = self.poc.get(id)?;
        let target = self.poc_targets.get(&task.machine)?;
        let paths: std::collections::HashSet<_> = task
            .completed
            .iter()
            .filter(|(_, tool, _)| matches!(tool, crate::goals::Tool::RequestAiKey { .. }))
            .filter_map(|(_, _, outcome)| outcome["content"]["path"].as_str())
            .collect();
        let keys: Vec<_> = target
            .application_inference_keys
            .iter()
            .filter(|key| paths.contains(key.path.as_str()))
            .collect();
        let held = self.held_credentials().ok()?;
        let value = json!({"task_details": {
            "id": id,
            "machine": task.machine,
            "revision": task.revision,
            "history": "key-metadata",
            "generation": generation.to_string(),
            "request": request,
            "custody_revision": self.command_history_custody(&held),
            "keys": keys,
        }});
        let protected = self.protect_value_with(&value, &held, true, true).ok()?;
        let before = &value["task_details"];
        let after = &protected["task_details"];
        ([
            "id",
            "machine",
            "revision",
            "history",
            "generation",
            "request",
            "custody_revision",
        ]
        .iter()
        .all(|field| before[*field] == after[*field]))
        .then_some(protected)
    }

    fn poc_projections(&self, record: &Record) -> Result<(Dispatch, Metadata), String> {
        record.target.validate()?;
        if !record.application_inference_keys.is_empty()
            || record.key_card_class.is_some()
            || record.host_pins.is_some()
        {
            return Err("machine enrollment cannot supply application inference keys".into());
        }
        if let Some(old) = self.poc_targets.get(&record.target.machine) {
            return if old == record {
                Ok((self.measured_dispatch_copy(), self.allocation().clone()))
            } else {
                Err("stored target is immutable; use a fresh store and a new machine name".into())
            };
        }
        if let Some(purchase) = self
            .procurement
            .as_ref()
            .filter(|p| p.machine == record.target.machine)
        {
            if purchase.target.as_ref() != Some(&record.target)
                || purchase.identity != record.machine_identity
                || purchase.relay_identity != record.relay_identity
                || purchase.class_answer != record.class_answer
                || record.access != purchase.access()
            {
                return Err("purchase handoff identity conflicts".into());
            }
            return Ok((self.measured_dispatch_copy(), self.allocation().clone()));
        }
        if self
            .commands
            .iter()
            .any(|(_, entry)| entry.machine == record.target.machine)
            || self
                .dispatch
                .calls
                .values()
                .any(|call| call.intent.machine == record.target.machine)
            || self.exposure_ledger.iter().any(|exposure| {
                exposure
                    .bound_set
                    .iter()
                    .any(|bound| bound.machine == record.target.machine)
            })
        {
            return Err("machine name already has unrelated command history".into());
        }
        let mut allocation = self.allocation().clone();
        let mut dispatch = self.measured_dispatch_copy();
        dispatch.apply_poc_machine(&mut allocation, record.approved(), record.class_answer)?;
        if let Some(existing) = eligible_pass(&allocation) {
            if existing != &record.relay_identity {
                return Err("enrollment relay identity differs from eligible pass".into());
            }
        } else {
            if record.relay_identity.family != Family::Passes {
                return Err("enrollment needs a relay-pass identity".into());
            }
            allocation
                .apply(&allocation::Event::Reserve(record.relay_identity.clone()))
                .map_err(|e| e.to_string())?;
        }
        Ok((dispatch, allocation))
    }

    pub async fn poc_enroll(&mut self, enrollment: Enrollment) -> Result<(), String> {
        self.authority.ordinary()?;
        if self.inference.ended {
            return Err("sessions ended".into());
        }
        enrollment.target.validate()?;
        // Reject authority rather than persist redacted connection fields. This precedes
        // even identity selection, and includes active/retained credential generations.
        if !crate::poc::inference::safe(
            self,
            &serde_json::to_value(&enrollment.target).map_err(|_| "target encoding")?,
            &[],
        ) {
            return Err(
                "existing-machine target contains protected or unscannable material".into(),
            );
        }
        if !enrollment.approve_existing || !enrollment.approve_maintained_access {
            return Err("existing-machine and maintained-access approvals are required".into());
        }
        if self
            .dispatch
            .approved_entries
            .contains_key(&enrollment.target.machine)
        {
            return Err("Machine name already in use. Choose a new name.".into());
        }
        let machine_identity = self
            .allocation()
            .issue(Family::Machines)
            .map_err(|e| e.to_string())?;
        if enrollment
            .key_index
            .is_some_and(|index| index != machine_identity.index)
        {
            return Err(STALE_KEY.into());
        }
        let relay_identity = match eligible_pass(self.allocation()) {
            Some(identity) => identity.clone(),
            None => self
                .allocation()
                .issue(Family::Passes)
                .map_err(|e| e.to_string())?,
        };
        self.enroll_target(
            enrollment.target,
            machine_identity,
            relay_identity,
            enrollment.class_answer,
        )
        .await
    }

    /// Commits one approved target; no class answer records the harness default.
    pub(super) async fn enroll_target(
        &mut self,
        target: TargetRecord,
        machine_identity: Identity,
        relay_identity: Identity,
        class_answer: Option<ClassAnswer>,
    ) -> Result<(), String> {
        let record = Record {
            target,
            machine_identity,
            relay_identity,
            class_answer,
            access: Access::ad_hoc(),
            application_inference_keys: Vec::new(),
            key_card_class: None,
            host_pins: None,
            rental: None,
        };
        let (mut dispatch, allocation) = self.poc_projections(&record)?;
        let pins = self.pins_with(&record);
        let number = self.commit(&Event::PocTarget(record.clone())).await?;
        dispatch
            .poc_approvals
            .insert(record.target.machine.clone(), number);
        self.dispatch = dispatch;
        self.allocation = Some(allocation);
        self.pins = pins;
        self.poc_targets
            .insert(record.target.machine.clone(), record);
        Ok(())
    }

    /// The host pins with this target's own pin held for its machine. A rental's pin is what its
    /// provider published and never the target record's word.
    fn pins_with(&self, record: &Record) -> crate::pins::Book {
        let (machine, pin) = (&record.target.machine, &record.target.pin);
        let rental = self.procurement.as_ref();
        if rental.is_some_and(|p| p.machine == *machine) {
            return self.pins.clone();
        }
        let identity = &record.machine_identity;
        self.pins.operator(machine, identity, pin, Route::Operator)
    }

    /// Where `machine`'s provider can be asked for its host keys: every server bought here, and
    /// every restored one its list says was, whether or not a pin of its provider's holds it.
    pub(crate) fn rented_from(&self, machine: &str) -> Option<Vendor> {
        let bought = self.purchased(machine).and_then(|p| p.vendor_machine());
        bought.or_else(|| {
            let restored = self.poc_targets.get(machine)?.host_pins.as_ref()?;
            restored.vendor.clone()
        })
    }

    /// The provider's id of `machine` when a prepaid balance paid for it: from its order here, or
    /// from the list that a restore read.
    pub(super) fn rental(&self, machine: &str) -> Option<super::restore::Rental> {
        self.provisiond_rental(machine)
            .or_else(|| self.restored_rental(machine).cloned())
    }

    pub(super) fn restored_rental(&self, machine: &str) -> Option<&super::restore::Rental> {
        self.poc_targets.get(machine)?.rental.as_ref()
    }

    /// The purchase `machine` was bought with here.
    pub(super) fn purchased(&self, machine: &str) -> Option<&super::provisioning::Purchase> {
        let record = self.poc_targets.get(machine)?;
        let mut bought = self.completed_purchases.iter().chain(&self.procurement);
        bought.find(|p| p.machine == machine && p.identity == record.machine_identity)
    }

    /// What a server list says of `machine`'s pins, with where its provider can confirm them.
    pub(super) fn pin_history(&self, machine: &str) -> Option<History> {
        self.pins.history(machine, self.rented_from(machine))
    }

    /// Whether a reading of the provider's status could still end `hold`.
    fn host_key_check(&self, machine: &str, hold: Hold) -> bool {
        matches!(hold, Hold::Unverified | Hold::Unpublished) && self.rented_from(machine).is_some()
    }

    pub(super) fn replay_poc_target(&mut self, number: u64, record: &Record) -> Result<(), String> {
        let (mut dispatch, allocation) = self.poc_projections(record)?;
        self.pins = self.pins_with(record);
        if !self.poc_targets.contains_key(&record.target.machine) {
            if self
                .procurement
                .as_ref()
                .is_some_and(|p| p.machine == record.target.machine)
            {
                dispatch.setup_approval = Some(number);
            }
            dispatch
                .poc_approvals
                .insert(record.target.machine.clone(), number);
        }
        self.dispatch = dispatch;
        self.allocation = Some(allocation);
        self.poc_targets
            .insert(record.target.machine.clone(), record.clone());
        self.hold_to(&record.target.machine, self.pins.clone());
        Ok(())
    }

    /// A target a restore brought back (`STA-17`'s Restore). Its machine identity is already
    /// listed, usable and its own in the restored allocation metadata, and its relay pass is the
    /// vault's, so the same seed re-derives the same keys and nothing is reserved (`STA-22b`).
    pub(super) fn replay_restored_target(
        &mut self,
        number: u64,
        record: &Record,
    ) -> Result<(), String> {
        if !self.allocation().restored_from_import() {
            return Err("a restored target outside a restored store".into());
        }
        record.target.validate()?;
        if record.rental.as_ref().is_some_and(|rental| !rental.valid()) {
            return Err("a restored target names no machine of its provider".into());
        }
        let current_access = Access::ad_hoc();
        let legacy_access = Access {
            revision: crate::dispatch::LEGACY_AD_HOC_REVISION,
            ..current_access.clone()
        };
        if !record.application_inference_keys.is_empty()
            || record.key_card_class.is_some()
            || (record.access != current_access && record.access != legacy_access)
        {
            return Err("a restored target carries more than its connection and identity".into());
        }
        let machine = &record.target.machine;
        if self.poc_targets.contains_key(machine)
            || self
                .poc_targets
                .values()
                .any(|other| other.machine_identity == record.machine_identity)
        {
            return Err("a restored target repeats a machine name or identity".into());
        }
        self.check_bindable_identity(&record.machine_identity, "restored client key")?;
        if eligible_pass(self.allocation()) != Some(&record.relay_identity) {
            return Err("a restored target names another relay pass".into());
        }
        self.pins = self.pins.restored(
            machine,
            &record.machine_identity,
            &record.target.pin,
            record.host_pins.as_ref(),
        )?;
        self.dispatch
            .apply_restored_machine(record.approved(), record.class_answer)?;
        self.dispatch.poc_approvals.insert(machine.clone(), number);
        self.restored_targets.insert(machine.clone());
        self.poc_targets.insert(machine.clone(), record.clone());
        Ok(())
    }

    pub async fn poc_bind(&mut self, machine: &str) -> Result<String, String> {
        self.authority.ordinary()?;
        if let Some(session) = self.sessions.iter().find(|session| {
            !session.ended.get() && session.bound_set.iter().any(|name| name == machine)
        }) {
            return Ok(session.identity.clone());
        }
        crate::poc::targets::resolve(self, machine)?;
        #[cfg(target_arch = "wasm32")]
        let approval = crate::poc::inference::approval()?;
        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "tracer")))]
        let approval = crate::binding::InferenceApproval::synthetic();
        #[cfg(all(not(target_arch = "wasm32"), not(any(test, feature = "tracer"))))]
        let approval = native_approval()?;
        #[cfg(target_arch = "wasm32")]
        let credit = crate::poc::credit::browser::selected();
        #[cfg(not(target_arch = "wasm32"))]
        let credit = false;
        self.admit_with_credit(machine, &[], approval, credit).await
    }

    /// Typed declaration candidate from the task proposal. It uses the ordinary goal/session,
    /// classification, access and journaled requirements approval checks.
    pub fn poc_propose_requirements(&mut self, session: &str, value: &Value) -> Result<(), String> {
        let proposal = crate::declaration::Proposal::parse(value)?;
        if let crate::declaration::Proposal::Declaration { declaration, .. } = &proposal {
            crate::poc::completion::proposal(
                &serde_json::to_value(declaration).map_err(|_| "declaration encoding")?,
            )?;
        }
        if !matches!(proposal, crate::declaration::Proposal::Declaration { .. }) {
            return Err("PoC requires a declaration proposal".into());
        }
        self.poc_target(proposal.machine())
            .ok_or("machine has no stored target or pin")?;
        if !crate::poc::inference::safe(self, value, &[]) {
            return Err("declaration contains protected or unscannable material".into());
        }
        let candidate = self
            .poc_requirement_candidate
            .checked_add(1)
            .ok_or("proposal counter exhausted")?;
        let candidate = candidate.max(self.next);
        self.poc_requirement_candidate = candidate;
        let tool = crate::goals::Tool::Done {
            machine: proposal.machine().into(),
            checks: vec![],
            urls: vec![],
        };
        self.propose_requirements(session, candidate, proposal, &tool)
    }

    pub fn poc_public_keys(&self, machine: &str) -> Result<Value, String> {
        self.authority.ordinary()?;
        let record = self
            .poc_targets
            .get(machine)
            .ok_or("machine has no stored target or pin")?;
        self.check_bindable_identity(&record.machine_identity, "public client key")?;
        self.check_bindable_identity(&record.relay_identity, "public relay key")?;
        if eligible_pass(self.allocation()) != Some(&record.relay_identity) {
            return Err("enrolled relay pass is no longer transport authority".into());
        }
        let active = self
            .active_identity(machine)
            .unwrap_or_else(|| record.machine_identity.clone());
        self.check_bindable_identity(&active, "public client key")?;
        let mut keys = self.poc_identity_public_keys(machine, &active)?;
        // The same line with this vault's tag, so it can later be rotated or revoked.
        let key = self.client_public_key(&active)?;
        keys["tagged"] = format!(
            "{} # farseed:{}:{}",
            key.as_str(),
            self.device_label()?,
            key.fingerprint()
        )
        .into();
        Ok(keys)
    }

    /// The keys the next saved server will use, changing nothing: this device's tagged
    /// `authorized_keys` line for the pairing command, its key index and the relay public key.
    /// A page that is left without saving shows the same keys next time, so no index is lost.
    pub fn poc_pairing_keys(&self) -> Result<Value, String> {
        self.authority.ordinary()?;
        let identity = self
            .allocation()
            .issue(Family::Machines)
            .map_err(|e| e.to_string())?;
        let key = self.client_public_key(&identity)?;
        let relay = self
            .pairing_relay_key()
            .ok_or("relay public key unavailable")?;
        Ok(json!({
            "key_index": identity.index,
            "authorized_keys": key.as_str(),
            "tagged": format!("{} # farseed:{}:{}", key.as_str(), self.device_label()?, key.fingerprint()),
            "relay_pubkey": hex::encode(relay.public_key()),
        }))
    }

    pub(super) fn poc_identity_public_keys(
        &self,
        machine: &str,
        identity: &Identity,
    ) -> Result<Value, String> {
        let seed = self.seed().ok_or("seed unavailable")?;
        let client = seed
            .ssh_client_key(identity.derivation_version, identity.index)
            .map_err(|_| "client public key unavailable")?;
        let relay = self.relay_key().ok_or("relay public key unavailable")?;
        let mut wire = Vec::with_capacity(51);
        wire.extend_from_slice(&11u32.to_be_bytes());
        wire.extend_from_slice(b"ssh-ed25519");
        wire.extend_from_slice(&32u32.to_be_bytes());
        wire.extend_from_slice(&client.public_key());
        let authorized_keys = format!(
            "ssh-ed25519 {}",
            base64::engine::general_purpose::STANDARD.encode(wire)
        );
        Ok(
            json!({"machine":machine,"authorized_keys":authorized_keys,"relay_pubkey":hex::encode(relay.public_key())}),
        )
    }

    pub(super) fn purchase_target_record(
        target: TargetRecord,
        identity: Identity,
        relay_identity: Identity,
        class_answer: Option<ClassAnswer>,
        access: Access,
    ) -> Record {
        Record {
            target,
            machine_identity: identity,
            relay_identity,
            class_answer,
            access,
            application_inference_keys: Vec::new(),
            key_card_class: None,
            host_pins: None,
            rental: None,
        }
    }
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
impl<S: Storage + Clone> Store<S> {
    pub(crate) async fn test_poc_prepare_release(
        &mut self,
        output: String,
    ) -> Result<crate::jobs::Evidence, String> {
        let session = self.poc_bind("machine-a").await?;
        self.enter_goal(&session, "Inspect a small service".into(), None)
            .await?;
        self.accept_mode(&session, crate::modes::Mode::NoBrief)
            .await?;
        self.poc_propose_requirements(&session, &json!({"kind":"declaration","machine":"machine-a","declaration":crate::declaration::ad_hoc_minimum()}))?;
        let candidate = self.pending_requirements[&session].candidate;
        self.approve_requirements(&session, "machine-a", candidate)
            .await?;
        let entry = Entry {
            machine: "machine-a".into(),
            command: b"true".to_vec(),
            provenance: None,
        };
        let pin = self
            .poc_target("machine-a")
            .ok_or("fixture target")?
            .pin
            .clone();
        let call = self
            .append(
                &entry,
                &Approval::HarnessPin {
                    machine: entry.machine.clone(),
                    fingerprint: pin,
                },
            )
            .await
            .map_err(|_| "fixture intent")?;
        let intent = &self.dispatch.calls[&call].intent;
        Ok(crate::jobs::Evidence {
            call,
            job: intent.job.clone().ok_or("fixture job")?,
            record: crate::jobs::Record::Present {
                machine: hex::encode("machine-a"),
                command: intent.command.clone(),
                boot: "boot-a".into(),
                current_boot: "boot-a".into(),
                pid: 42,
                alive: false,
                exit_status: Some(7),
                stdout: hex::encode(output),
                stderr: String::new(),
            },
        })
    }

    pub(crate) fn test_poc_release_counts(&self) -> Value {
        json!({"terminals": self.dispatch.terminals.len(),
            "collectable": self.dispatch.collectable("machine-a").len(),
            "launches": self.dispatch.calls.len()})
    }
}

#[cfg(any(
    all(test, not(target_arch = "wasm32")),
    all(feature = "tracer", target_arch = "wasm32")
))]
impl<S: Storage + Clone> Store<S> {
    pub(crate) async fn test_poc_journal(&self, needle: &str) -> Result<Value, String> {
        let mut reader = Store::new(self.storage.clone(), DataKey(self.key.0), self.id.clone());
        let mut contains = false;
        let mut provider_protection = 0;
        let mut procurement_counts = std::collections::BTreeMap::<String, usize>::new();
        let mut poc_pauses = 0;
        let mut poc_requests = 0;
        let mut account_records = 0;
        let mut provider_account_records = 0;
        let mut provider_account_contains = false;
        let mut account_contains = false;
        let mut operator_key_records = 0;
        let mut operator_key_contains = false;
        let mut mint_names = Vec::new();
        for number in 0..self.next {
            let bytes = self.storage.read(&number.to_string()).await?;
            let (event, plaintext) = reader.open_record(number, &bytes)?;
            if let Event::Procurement(record) = &event {
                let value =
                    serde_json::to_value(record).map_err(|_| "fixture procurement encoding")?;
                let name = value
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| value.as_object().and_then(|o| o.keys().next()).cloned())
                    .ok_or("fixture procurement shape")?;
                *procurement_counts.entry(name).or_default() += 1;
            }
            provider_protection += usize::from(matches!(event, Event::ProviderProtection(_)));
            poc_requests += usize::from(matches!(
                &event,
                Event::Poc(poc::Record::Change {
                    change: poc::Change::Request,
                    ..
                })
            ));
            poc_pauses += usize::from(matches!(
                &event,
                Event::Poc(poc::Record::Change {
                    change: poc::Change::Pause(_),
                    ..
                })
            ));
            let encoded = Zeroizing::new(
                serde_json::to_string(&event).map_err(|_| "fixture event encoding")?,
            );
            if let Event::PocCreditAccount(account) = &event {
                account_records += 1;
                if !needle.is_empty()
                    && (account.credit_id.0.as_str() == needle
                        || account.default_key.0.as_str() == needle)
                {
                    account_contains = true;
                } else {
                    contains |= encoded.contains(needle);
                }
            } else if let Event::OperatorKey { credential } = &event {
                // The record is the key's own typed custody field (`twr-tbj`) and has no other.
                operator_key_records += 1;
                if !needle.is_empty() && credential.as_str() == needle {
                    operator_key_contains = true;
                }
                let (public, _) = journal::public_bytes(&event, &plaintext)?;
                contains |= std::str::from_utf8(&public)
                    .map_err(|_| "fixture record text")?
                    .contains(needle);
                if credential.as_str() != needle {
                    contains |= credential.contains(needle);
                }
            } else if let Event::PocProviderAccount(account) = &event {
                provider_account_records += 1;
                provider_account_contains |= !needle.is_empty() && account.key.0.as_str() == needle;
                // Exclude only the typed custody field, never its neighboring fields.
                contains |= serde_json::to_string(&(account.source, &account.origin))
                    .map_err(|_| "fixture account encoding")?
                    .contains(needle);
            } else {
                contains |= encoded.contains(needle)
                    || std::str::from_utf8(&plaintext)
                        .map_err(|_| "fixture record text")?
                        .contains(needle);
            }
            if let Event::PocCredit(crate::store::credit::Record::MintName(mint)) = &event {
                mint_names.push(mint.name.clone());
            }
            reader.previous = Address(Sha256::digest(&bytes).into());
        }
        // A provider key carried by another account's field is still a leak.
        contains |= provider_account_contains && account_contains;
        contains |= operator_key_contains && (provider_account_contains || account_contains);
        Ok(
            json!({"contains":contains,"provider_account_records":provider_account_records,"provider_account_contains":provider_account_contains,"account_records":account_records,"account_contains":account_contains,"operator_key_records":operator_key_records,"operator_key_contains":operator_key_contains,"mint_names":mint_names,"records":self.next,"provider_protection":provider_protection,"procurement_counts":procurement_counts,"poc_pauses":poc_pauses,"poc_requests":poc_requests,"dispositions":self.dispatch.dispositions.len(),"machines":self.allocation().next_unused().machines,"passes":self.allocation().next_unused().passes,"targets":self.poc_targets.len()}),
        )
    }
}

impl<S: Storage + Clone, K: Kdf> Local<S, K> {
    pub async fn poc_enroll(&mut self, request: &str) -> Value {
        if let Some(why) = self.dispatch_refusal() {
            return self.report(Some(why));
        }
        let Ok(value) = serde_json::from_str::<Value>(request) else {
            return self.report(Some("invalid existing-machine enrollment"));
        };
        if !value.is_object() || !value.get("target").is_some_and(Value::is_object) {
            return self.report(Some("invalid existing-machine enrollment"));
        }
        // Parse the original again so duplicate fields remain invalid as well.
        let Ok(enrollment) = serde_json::from_str::<Enrollment>(request) else {
            return self.report(Some("invalid existing-machine enrollment"));
        };
        let result = self.store().expect("unlocked").poc_enroll(enrollment).await;
        self.report(result.as_ref().err().map(String::as_str))
    }
    pub async fn poc_bind(&mut self, machine: &str) -> Value {
        if let Some(why) = self.dispatch_refusal() {
            return self.report(Some(why));
        }
        let result = self.store().expect("unlocked").poc_bind(machine).await;
        self.report(result.as_ref().err().map(String::as_str))
    }
    pub async fn poc_bind_start(&mut self, machine: &str, request: &str) -> Value {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Start {
            machine: String,
            goal: String,
            document_source: Option<String>,
            #[serde(default)]
            template: Option<String>,
            #[serde(default)]
            options: Option<crate::poc::template::Options>,
            #[serde(default)]
            inputs: Option<crate::poc::template::Inputs>,
        }
        let result = async {
            if let Some(why) = self.dispatch_refusal() {
                return Err(why.into());
            }
            let start: Start =
                serde_json::from_str(request).map_err(|_| "invalid Start request")?;
            if start.machine != machine {
                return Err("invalid Start request".into());
            }
            let store = self.store().ok_or("locked")?;
            if start.template.is_some() || start.options.is_some() || start.inputs.is_some() {
                let mut goal = crate::goals::Goal {
                    session: String::new(),
                    text: start.goal,
                    source: crate::goals::SOURCE.into(),
                    document_source: start.document_source,
                    template: start.template,
                    options: start.options,
                    inputs: start.inputs,
                };
                store.prepare_template_goal(Some(machine), &mut goal)?;
            } else if start.goal.trim().is_empty() {
                return Err("Enter a goal before Start session.".into());
            }
            store.poc_bind(machine).await.map(|_| ())
        }
        .await;
        self.report(result.as_ref().err().map(String::as_str))
    }
    pub async fn poc_accept(&mut self, request: &str) -> Value {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            session: String,
        }
        let result = async {
            if let Some(why) = self.dispatch_refusal() {
                return Err(why.into());
            }
            if !serde_json::from_str::<Value>(request).is_ok_and(|v| v.is_object()) {
                return Err("invalid PoC acceptance".into());
            }
            let request: Request =
                serde_json::from_str(request).map_err(|_| "invalid PoC acceptance")?;
            let store = self.store().ok_or("locked")?;
            store.poc_start(&request.session).await.map(|_| ())
        }
        .await;
        self.report(result.as_ref().err().map(String::as_str))
    }

    pub fn poc_propose_requirements(&mut self, request: &str) -> Value {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            session: String,
            proposal: Value,
        }
        let result = (|| {
            if let Some(why) = self.dispatch_refusal() {
                return Err(why.into());
            }
            if !serde_json::from_str::<Value>(request).is_ok_and(|v| v.is_object()) {
                return Err("invalid PoC declaration request".into());
            }
            let request: Request =
                serde_json::from_str(request).map_err(|_| "invalid PoC declaration request")?;
            self.store()
                .ok_or("locked")?
                .poc_propose_requirements(&request.session, &request.proposal)
        })();
        self.report(result.as_ref().err().map(String::as_str))
    }

    pub fn poc_public_keys(&mut self, machine: &str) -> Value {
        if let Some(why) = self.dispatch_refusal() {
            return json!({"refused":why});
        }
        match self.store().expect("unlocked").poc_public_keys(machine) {
            Ok(keys) => keys,
            Err(why) => json!({"refused":why}),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

/// Isolated in-memory fixture for measuring the production durable transition in actual WASM.
/// No transport, OPFS writes, real credential or active operator session is used.
#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
pub(crate) async fn test_poc_job_evidence(
    output: String,
    stderr: String,
    key: String,
    previous_key: String,
    command: Option<String>,
    sudo: bool,
) -> Result<Value, String> {
    struct Fixed;
    impl Kdf for Fixed {
        async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
            Ok(WrappingKey([9; 32]))
        }
    }
    let pass = || LocalPassphrase::new(b"fixture job settlement passphrase".to_vec());
    let mut store = create(MemoryStorage::default(), &Fixed, pass())
        .await
        .map_err(|_| "fixture create")?;
    store.seed_backup(allocation::Completion::Skipped).await?;
    let target = TargetRecord {
        machine: "machine-a".into(),
        relay: "wss://relay.invalid/".into(),
        profile: "v1".into(),
        host: "192.0.2.1".into(),
        port: 22,
        user: "arch".into(),
        elevation: if sudo {
            crate::jobs::Elevation::SudoNoninteractive
        } else {
            crate::jobs::Elevation::None
        },
        pin: format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode([7; 32])
        ),
    };
    store
        .poc_enroll(Enrollment {
            target: target.clone(),
            approve_existing: true,
            class_answer: Some(ClassAnswer::No),
            approve_maintained_access: true,
            key_index: None,
        })
        .await?;
    let session = store.poc_bind("machine-a").await?;
    store
        .enter_goal(&session, "Inspect a small service".into(), None)
        .await?;
    store
        .accept_mode(&session, crate::modes::Mode::NoBrief)
        .await?;
    store.poc_propose_requirements(&session, &json!({"kind":"declaration","machine":"machine-a","declaration":crate::declaration::ad_hoc_minimum()}))?;
    let candidate = store.pending_requirements[&session].candidate;
    store
        .approve_requirements(&session, "machine-a", candidate)
        .await?;
    let entry = Entry {
        machine: "machine-a".into(),
        command: command.unwrap_or_else(|| "true".into()).into_bytes(),
        provenance: None,
    };
    let call = store
        .append(
            &entry,
            &Approval::HarnessPin {
                machine: entry.machine.clone(),
                fingerprint: target.pin.clone(),
            },
        )
        .await
        .map_err(|_| "fixture append")?;
    let intent = &store.dispatch.calls[&call].intent;
    let evidence = crate::jobs::Evidence {
        call,
        job: intent.job.clone().ok_or("fixture job")?,
        record: crate::jobs::Record::Present {
            machine: hex::encode("machine-a"),
            command: intent.command.clone(),
            boot: "boot-a".into(),
            current_boot: "boot-a".into(),
            pid: 42,
            alive: false,
            exit_status: Some(7),
            stdout: hex::encode(output),
            stderr: hex::encode(stderr),
        },
    };
    let before = store.storage.files();
    let report = match store.job_evidence(&evidence).await {
        Ok(report) => report,
        Err(why) => {
            let recovered = unlock(
                MemoryStorage::with_files(store.storage.files()),
                &Fixed,
                pass(),
            )
            .await?;
            return Ok(json!({"withheld":why,"phase":"settlement",
                "terminals":store.dispatch.terminals.len(),
                "collectable":store.collectable("machine-a").await?.len(),
                "admitted":store.check("machine-a").await.is_ok(),
                "unchanged":store.storage.files()==before,
                "replayed":recovered.dispatch.calls==store.dispatch.calls
                    && recovered.dispatch.jobs==store.dispatch.jobs,
                "launches":store.dispatch.calls.len()}));
        }
    };
    let done = crate::harness::Done {
        seq: call,
        sent: crate::jobs::launch_with_elevation(
            &evidence.job,
            &entry.machine,
            &entry.command,
            target.elevation,
        )
        .into_bytes(),
        recorded: entry,
        stdout: report.stdout.as_bytes().to_vec(),
        stderr: report.stderr.as_bytes().to_vec(),
        exit_status: report.exit_status.unwrap_or(0),
        terminal: report.number.unwrap(),
        host_key: target.pin,
        evidence: report.clone(),
    };
    let mut releases = Vec::new();
    let mut values = vec![serde_json::to_value(&report).map_err(|_| "fixture report")?];
    values.extend(crate::harness::release_forms(&done));
    for value in values {
        match store.protect_command_results(&value) {
            Ok(value) => releases.push(value),
            Err(why) => {
                return Ok(json!({"withheld":why,"phase":"release",
                "terminals":store.dispatch.terminals.len(),
                "collectable":store.collectable("machine-a").await?.len()}));
            }
        }
    }
    let released = &releases[0];
    let admitted = store.check("machine-a").await.is_ok();
    let settled = store.storage.files();
    let duplicate_refused =
        store.job_evidence(&evidence).await.is_err() && store.storage.files() == settled;
    let recovered = unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        pass(),
    )
    .await?;
    let canonical_replayed = recovered.dispatch.jobs == store.dispatch.jobs
        && recovered.dispatch.calls == store.dispatch.calls;
    let replayed = canonical_replayed
        && recovered.dispatch.jobs == store.dispatch.jobs
        && recovered.dispatch.calls == store.dispatch.calls
        && recovered.collectable("machine-a").await?.is_empty()
        && recovered.dispatch.calls.len() == 1
        && recovered.dispatch.terminals.len() == 1
        && recovered.protect_command_results(
            &serde_json::to_value(recovered.dispatch.jobs.last()).map_err(|_| "fixture replay")?,
        )? == *released;
    let mut reader = Store::new(
        store.storage.clone(),
        DataKey(store.key.0),
        store.id.clone(),
    );
    let mut contains = false;
    for number in 0..store.next {
        let bytes = store.storage.read(&number.to_string()).await?;
        let event = reader.open(number, &bytes)?;
        let serialized = serde_json::to_string(&event).map_err(|_| "fixture event")?;
        for key in [&key, &previous_key]
            .into_iter()
            .filter(|key| !key.is_empty())
        {
            contains |= [
                key.to_string(),
                hex::encode(key),
                base64::engine::general_purpose::STANDARD.encode(key),
            ]
            .iter()
            .any(|form| serialized.contains(form));
        }
        reader.previous = Address(Sha256::digest(&bytes).into());
    }
    Ok(
        json!({"report":released,"served":releases[2],"collected":releases[3],"held_dispatch":releases[6],"canonical_replayed":canonical_replayed,"admitted":admitted,"replayed":replayed,"journal_contains_key":contains,
        "collectable":store.collectable("machine-a").await?.len(),
        "terminals":store.dispatch.terminals.len(),"launches":store.dispatch.calls.len(),
        "duplicate_refused":duplicate_refused}),
    )
}

#[cfg(all(not(target_arch = "wasm32"), not(any(test, feature = "tracer"))))]
fn native_approval() -> Result<crate::binding::InferenceApproval, String> {
    Err("explicit inference approval required".into())
}
