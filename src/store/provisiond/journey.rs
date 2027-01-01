//! The approved purchase and its replayable funding and ordering steps.
use super::*;
use crate::dispatch::{
    Access, ApprovedEntry, BillingInterval, MachineEntry, Period, RecurringCost, Unit,
};
use crate::poc::targets::TargetRecord;
use crate::store::restore::{Rental, RentalProvider};
use provisiond::{Mutation, Refusal, Transport};
mod deletion;
pub(super) mod extension;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use deletion::DeleteApproval;
use deletion::{DeletionIntent, delete_request};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub offer: Value,
    pub machine: String,
    pub relay: String,
    pub user: String,
    pub region: String,
    pub runway_seconds: u64,
    pub max_commitment_sats: u64,
    pub acknowledge_purchase: bool,
    pub approve_maintained_access: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    origin: String,
    account: String,
    approval: Approval,
    identity: Identity,
    relay_identity: Identity,
    profile: String,
    prior_deposit: Option<String>,
    create_key: String,
    #[serde(default)]
    activation_minimum_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_deposit_sats: Option<u64>,
}

impl Plan {
    /// Whether a replacement pass at `relay` would take this rental's relay away. Over a relay set
    /// by hand every replacement does, because it changes the vault's relay key.
    fn cut_off_by(&self, relay: &str) -> bool {
        self.profile != "paid-v2" || self.approval.relay != relay
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Journey {
    Approved(Box<Plan>),
    OfferPaused {
        origin: String,
        key: String,
        phase: OfferPause,
    },
    OrderSearch {
        origin: String,
        key: String,
        absent_at_ms: Option<u64>,
        #[serde(default)]
        checked_at_ms: Option<u64>,
    },
    OrderDisposition {
        origin: String,
        key: String,
    },
    EarlierOrder {
        origin: String,
        key: String,
        operation: Option<Value>,
        machine: Option<Value>,
    },
    DeleteIntent(Box<DeletionIntent>),
    DeleteSearch {
        origin: String,
        machine: String,
        key: String,
        checked_at_ms: u64,
    },
    DeleteFailed {
        origin: String,
        machine: String,
        operation: Value,
        observed_at_ms: u64,
    },
    Gone {
        origin: String,
        machine: Value,
        operation: Option<Value>,
        observed_at_ms: u64,
    },
    Failed {
        origin: String,
        operation: Value,
    },
    Endpoint {
        origin: String,
        machine: String,
        operation: Option<Value>,
        machine_view: Value,
        endpoint: Option<Box<TargetRecord>>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OfferPause {
    NotOnSale,
    TermsChanged,
}

impl OfferPause {
    fn from_view(view: &Value) -> Option<Self> {
        match view["phase"].as_str()? {
            "not_on_sale" => Some(Self::NotOnSale),
            "terms_changed" => Some(Self::TermsChanged),
            _ => None,
        }
    }

    fn phase(self) -> &'static str {
        match self {
            Self::NotOnSale => "not_on_sale",
            Self::TermsChanged => "terms_changed",
        }
    }
}

#[derive(Clone)]
pub(in crate::store) struct Purchase {
    plan: Plan,
    failed: Option<Value>,
    endpoint: Option<TargetRecord>,
    vendor_machine: Option<String>,
    deleting: Option<(String, u64)>,
    delete_search: Option<(u64, bool)>,
    delete_failed: Option<(Value, u64)>,
    gone: Option<(Value, u64)>,
    approved_at: u64,
    absent_at_ms: Option<u64>,
    first_complete_at_ms: Option<u64>,
    verified_absence: bool,
    offer_pause: Option<(OfferPause, u64)>,
    disposed: bool,
    earlier: Vec<PreviousOrder>,
    late_operation: Option<Value>,
    late_machine: Option<Value>,
}

#[derive(Clone)]
struct PreviousOrder {
    plan: Plan,
    approved_at: u64,
}

/// What the paid relay has just confirmed for one pass, named by its public key: a free place on
/// it, or this server's address.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RelayStep {
    Checked(String),
    Registered(String),
}

#[allow(async_fn_in_trait)]
pub(crate) trait Introduction<S: Storage> {
    async fn boot_data(
        &mut self,
        store: &mut Store<S>,
        machine: &str,
        dedicated: bool,
    ) -> Result<Zeroizing<String>, String>;
}

pub(crate) struct CertificateIntroduction;
impl<S: Storage> Introduction<S> for CertificateIntroduction {
    async fn boot_data(
        &mut self,
        store: &mut Store<S>,
        machine: &str,
        dedicated: bool,
    ) -> Result<Zeroizing<String>, String> {
        if let Ok(replay) = store.resume_host_certificate(machine) {
            return Ok(replay);
        }
        store.prepare_host_certificate(machine, dedicated).await
    }
}

impl Plan {
    fn balance_key(&self) -> BalanceKey {
        (self.origin.clone(), self.account.clone())
    }

    fn entry(&self) -> Result<ApprovedEntry, String> {
        let a = &self.approval;
        let product = a.offer["id"]
            .as_str()
            .filter(|v| provisiond::label(v))
            .ok_or(REFUSED)?;
        a.offer["provider_account"]
            .as_str()
            .filter(|v| provisiond::label(v))
            .ok_or(REFUSED)?;
        if !a.acknowledge_purchase
            || !a.approve_maintained_access
            || a.machine.is_empty()
            || a.machine.len() > 64
            || !a.machine.as_bytes()[0].is_ascii_alphanumeric()
            || !a
                .machine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !crate::poc::targets::valid_login_user(&a.user)
            || !a.offer["regions"]
                .as_array()
                .is_some_and(|regions| regions.contains(&json!(a.region)))
            || a.offer["sold_out"] != false
            || provisiond::number(&a.offer["min_runway_seconds"])
                .is_none_or(|min| a.runway_seconds < min)
            || !(1..=9_007_199_254_740_991).contains(&a.max_commitment_sats)
            || !(1..=9_007_199_254_740_991).contains(&a.runway_seconds)
            || !provisiond::safe_id(&self.create_key)
        {
            return Err(REFUSED.into());
        }
        let price = &a.offer["recurring_price"];
        let period = match price["period"].as_str() {
            Some("hour") => BillingInterval::Hour,
            Some("month") => BillingInterval::Month,
            _ => return Err(REFUSED.into()),
        };
        Ok(ApprovedEntry {
            entry: MachineEntry {
                machine: a.machine.clone(),
                vendor: "provisiond".into(),
                product: product.into(),
                region: a.region.clone(),
                cost: RecurringCost {
                    amount: provisiond::number(&price["amount_sats"]).ok_or(REFUSED)?,
                    unit: Unit::Sat,
                    period: Period::Billing {
                        count: 1,
                        interval: period,
                    },
                },
            },
            identity: self.identity.clone(),
            access: Some(Access::ad_hoc()),
        })
    }
}

/// How far this device's clock may be from the provider's when an order is approved.
const CLOCK_LIMIT_SECONDS: u64 = 120;

impl<S: Storage> Store<S> {
    pub(crate) async fn provisiond_approve(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        approval: Approval,
    ) -> Result<Value, String> {
        if self.provisiond_name_used(&approval.machine) {
            return Ok(json!({"phase":"name_already_used"}));
        }
        let mut approval = approval;
        let provider = approval.offer["provider_account"].as_str().ok_or(REFUSED)?;
        let offers = self
            .provisiond_read(
                api,
                origin,
                Read::Offers {
                    provider: provider.into(),
                },
            )
            .await?;
        // The time for the first connection runs on this device's clock, and the server's on the provider's.
        if let Some(at) = offers["now"].as_str() {
            let (there, here) = (
                crate::poc::provisioning::timestamp(at)?,
                crate::store::host_certificate::now()?,
            );
            if there.abs_diff(here) > CLOCK_LIMIT_SECONDS {
                return Ok(json!({"phase":"clock_wrong","provider_now":at}));
            }
        }
        if let Some(view) = offer_change(&approval.offer, &offers) {
            return Ok(view);
        }
        let normalized = provisiond::offers_view(&json!({"offers":[approval.offer]}), provider)
            .ok_or(REFUSED)?;
        approval.offer = normalized["offers"][0].clone();
        let balance = self.provisiond_read(api, origin, Read::Balance).await?;
        let activation_minimum_sats =
            provisiond::number(&balance["activation_minimum_sats"]).unwrap_or(0);
        let Some(deposit_sats) = funding_gap(&balance, approval.max_commitment_sats) else {
            return Ok(balance);
        };
        let allocation = self.allocation();
        let pass = super::super::poc_targets::eligible_pass(allocation);
        let profile = if allocation
            .paid_pass
            .as_ref()
            .is_some_and(|p| p.relay_locator.url == approval.relay)
        {
            "paid-v2"
        } else {
            "v1"
        };
        let plan = Plan {
            origin: origin.into(),
            account: self.balance_account(origin).ok_or(REFUSED)?.scope.clone(),
            approval,
            identity: allocation
                .issue(Family::Machines)
                .map_err(|e| e.to_string())?,
            relay_identity: match pass {
                Some(pass) => pass.clone(),
                None => allocation
                    .issue(Family::Passes)
                    .map_err(|e| e.to_string())?,
            },
            profile: profile.into(),
            prior_deposit: self
                .balance_account(origin)
                .and_then(|account| self.latest_deposit(account))
                .cloned(),
            create_key: provisioning::new_order_id()?,
            activation_minimum_sats,
            approved_deposit_sats: Some(deposit_sats),
        };
        self.commit_journey(Journey::Approved(Box::new(plan)))
            .await?;
        Ok(json!({"phase":"approved","deposit_sats":deposit_sats}))
    }

    fn purchase_for(&self, origin: &str) -> Result<&Purchase, String> {
        self.balance_account(origin)
            .and_then(|account| self.provisiond_purchases.get(&account.key()))
            .ok_or_else(|| "Approve a provisiond purchase first.".into())
    }

    fn purchase_for_entry(&self, origin: &str, entry: &str) -> Result<&Purchase, String> {
        let account = self.balance_account(origin).ok_or(REFUSED)?;
        self.purchases_for_balance(account.key())
            .find(|p| p.plan.approval.machine == entry)
            .ok_or_else(|| REFUSED.into())
    }

    fn purchase_for_id(&self, origin: &str, machine: &str) -> Result<&Purchase, String> {
        let account = self.balance_account(origin).ok_or(REFUSED)?;
        self.provisiond_purchases
            .get(&account.key())
            .filter(|p| p.vendor_machine.as_deref() == Some(machine))
            .or_else(|| {
                self.provisiond_owned
                    .get(&(origin.into(), machine.into()))
                    .filter(|p| p.plan.account == account.scope)
            })
            .ok_or_else(|| REFUSED.into())
    }

    fn purchases_for_balance(&self, balance: BalanceKey) -> impl Iterator<Item = &Purchase> {
        self.provisiond_purchases.get(&balance).into_iter().chain(
            self.provisiond_owned
                .values()
                .filter(move |p| p.plan.origin == balance.0 && p.plan.account == balance.1),
        )
    }

    fn apply_plan(&self, plan: &Plan) -> Result<(Dispatch, Metadata), String> {
        let mut dispatch = self.measured_dispatch_copy();
        let mut allocation = self.allocation().clone();
        if self
            .balance_account(&plan.origin)
            .is_none_or(|account| account.scope != plan.account)
            || self.provisiond_name_used(&plan.approval.machine)
            || self.provisiond_attempts.contains_key(&plan.create_key)
            || plan.prior_deposit.as_ref()
                != self.provisiond_latest_deposits.get(&plan.balance_key())
        {
            return Err(REFUSED.into());
        }
        if let Ok(prior) = self.purchase_for(&plan.origin)
            && prior.vendor_machine.is_none()
        {
            let replaceable = self
                .provisiond_attempts
                .get(&prior.plan.create_key)
                .is_none_or(|attempt| {
                    (!attempt.earlier_unanswered && attempt.refusal.is_some())
                        || (prior.disposed
                            && prior.late_operation.is_none()
                            && prior.late_machine.is_none())
                        || prior
                            .failed
                            .as_ref()
                            .is_some_and(|op| op["machine_id"].is_null())
                });
            if prior.endpoint.is_some() || !replaceable {
                return Err(REFUSED.into());
            }
            self.release_purchase_entry(&mut dispatch, &prior.plan)?;
        }
        if !(match plan.profile.as_str() {
            "v1" => crate::poc::targets::valid_relay(&plan.approval.relay),
            "paid-v2" => crate::poc::targets::paid_origin(&plan.approval.relay),
            _ => false,
        }) {
            return Err(REFUSED.into());
        }
        dispatch.apply_poc_machine(&mut allocation, plan.entry()?, None)?;
        if let Some(pass) = super::super::poc_targets::eligible_pass(&allocation) {
            if pass != &plan.relay_identity {
                return Err(REFUSED.into());
            }
        } else {
            allocation
                .apply(&allocation::Event::Reserve(plan.relay_identity.clone()))
                .map_err(|e| e.to_string())?;
        }
        Ok((dispatch, allocation))
    }

    fn release_purchase_entry(&self, dispatch: &mut Dispatch, plan: &Plan) -> Result<(), String> {
        let old = &plan.approval.machine;
        if self.poc_targets.contains_key(old)
            || dispatch
                .approved_entries
                .get(old)
                .is_none_or(|entry| entry.approved.identity != plan.identity)
        {
            return Err(REFUSED.into());
        }
        dispatch.approved_entries.remove(old);
        dispatch.poc_approvals.remove(old);
        dispatch.associations.retain(|association| {
            association.target != crate::dispatch::Target::AllocationIndex(plan.identity.index)
        });
        Ok(())
    }

    /// Whether any order of this vault still names `machine`, also one that was given up as lost
    /// and may turn up.
    pub(in crate::store) fn provisiond_holds_name(&self, machine: &str) -> bool {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .flat_map(|p| std::iter::once(&p.plan).chain(p.earlier.iter().map(|old| &old.plan)))
            .any(|plan| plan.approval.machine == machine)
    }

    fn provisiond_name_used(&self, machine: &str) -> bool {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .any(|purchase| {
                purchase.plan.approval.machine == machine
                    && (purchase.vendor_machine.is_some()
                        || purchase.late_machine.is_some()
                        || self
                            .accepted_create(&purchase.plan)
                            .is_some_and(|operation| {
                                provisiond::id(&operation["machine_id"]).is_some()
                            }))
            })
    }

    pub(super) fn provisiond_has_machine(&self, account: &BalanceAccount) -> bool {
        self.purchases_for_balance(account.key()).any(|purchase| {
            purchase.vendor_machine.is_some()
                || purchase.late_operation.is_some()
                || purchase.late_machine.is_some()
        })
    }

    fn owned_machines(&self, account: &BalanceAccount) -> Vec<Value> {
        self.purchases_for_balance(account.key())
            .filter_map(|p| {
                let id = p.vendor_machine.as_ref()?;
                if p.gone.is_some() {
                    return None;
                }
                let mut server = json!({"machine":p.plan.approval.machine,"vendor_id":id});
                // The provider ended this order as failed and still named the machine.
                if let Some(operation) = &p.failed {
                    server["failed_order"] = operation["id"].clone();
                }
                Some(server)
            })
            .collect()
    }

    /// The servers that the provider deleted, from this vault's own record.
    pub(super) fn gone_machines(&self, account: &BalanceAccount) -> Vec<&str> {
        self.purchases_for_balance(account.key())
            .filter(|p| p.gone.is_some())
            .map(|p| p.plan.approval.machine.as_str())
            .collect()
    }

    pub(super) fn provisiond_purchase_status(&self, origin: &str) -> Value {
        let Some(account) = self.balance_account(origin) else {
            return json!({"phase":"no_account"});
        };
        let Ok(p) = self.purchase_for(origin) else {
            return json!({"phase":"enrolled","machines":self.owned_machines(account)});
        };
        let key = &p.plan.create_key;
        let attempt = self.provisiond_attempts.get(key);
        let open = !p.disposed
            && p.late_machine.is_none()
            && p.late_operation.is_none()
            && attempt.is_some_and(order_unresolved);
        let phase = if p.gone.is_some() {
            "gone"
        } else if p.deleting.is_some() {
            "deleting"
        } else if p.endpoint.is_some() {
            "first_contact"
        } else if p.failed.is_some() {
            "failed"
        } else if p.late_machine.is_some()
            || p.late_operation.is_some()
            || self.accepted(key).is_some()
        {
            "operation"
        } else if p.disposed {
            "order_disposed"
        } else if open && p.verified_absence {
            "order_not_found"
        } else if open {
            "unknown"
        } else if let Some((pause, transmission)) = p.offer_pause
            && transmission == attempt.map_or(0, |attempt| attempt.transmission)
        {
            pause.phase()
        } else if attempt.is_some() {
            "refused"
        } else {
            "approved"
        };
        let approval = (!p.disposed && p.endpoint.is_none() && p.failed.is_none()).then(|| {
            let mut view = json!(&p.plan.approval);
            view["deposit_sats"] = json!(p.plan.approved_deposit_sats);
            view
        });
        // The time runs from the first sending of the order, also while its answer is unknown.
        let contact_until_ms = self
            .certificate_deadline(&p.plan.approval.machine)
            .map(|seconds| seconds * 1000);
        // What was ordered, for a server that runs and may have to be replaced by the same one.
        let bought = (p.endpoint.is_some() && p.gone.is_none()).then_some(&p.plan.approval);
        json!({"phase":phase,"approval":approval,"bought":bought,"machines":self.owned_machines(account),
            "contact_until_ms":contact_until_ms,
            // The provider ended this order and names no machine: nothing was bought.
            "without_server":(p.failed.is_some() && p.vendor_machine.is_none() && p.late_machine.is_none())
                .then_some(&p.plan.approval.machine),
            "open_lost_order":open.then(|| json!({"key":key,"observed_at_ms":p.absent_at_ms.filter(|_| p.verified_absence)}))})
    }

    pub(crate) async fn provisiond_dispose_order(
        &mut self,
        origin: &str,
        key: &str,
    ) -> Result<Value, String> {
        if !self.open_lost_order(origin, key)?.verified_absence {
            return Err(REFUSED.into());
        }
        self.commit_journey(Journey::OrderDisposition {
            origin: origin.into(),
            key: key.into(),
        })
        .await?;
        Ok(json!({"phase":"order_disposed","outcome":"unknown"}))
    }

    fn project_journey(&self, number: u64, change: &Journey) -> Result<Purchase, String> {
        Ok(match change {
            Journey::Approved(plan) => {
                let mut earlier = Vec::new();
                if let Some(prior) = self.provisiond_purchases.get(&plan.balance_key()) {
                    earlier.clone_from(&prior.earlier);
                    if prior.disposed {
                        earlier.push(PreviousOrder {
                            plan: prior.plan.clone(),
                            approved_at: prior.approved_at,
                        });
                    }
                }
                Purchase {
                    plan: *plan.clone(),
                    failed: None,
                    endpoint: None,
                    vendor_machine: None,
                    deleting: None,
                    delete_search: None,
                    delete_failed: None,
                    gone: None,
                    approved_at: number,
                    absent_at_ms: None,
                    first_complete_at_ms: None,
                    verified_absence: false,
                    offer_pause: None,
                    disposed: false,
                    earlier,
                    late_operation: None,
                    late_machine: None,
                }
            }
            Journey::OfferPaused { origin, key, phase } => {
                let mut p = self.purchase_for(origin)?.clone();
                let attempt = self.provisiond_attempts.get(key);
                if p.plan.create_key != *key
                    || p.vendor_machine.is_some()
                    || p.disposed
                    || attempt.is_some_and(|a| a.accepted.is_some() || order_unresolved(a))
                {
                    return Err(REFUSED.into());
                }
                p.offer_pause = Some((*phase, attempt.map_or(0, |a| a.transmission)));
                p
            }
            Journey::OrderSearch {
                origin,
                key,
                absent_at_ms,
                checked_at_ms,
            } => {
                let mut p = self.open_lost_order(origin, key)?;
                if let Some(at) = checked_at_ms
                    && *absent_at_ms != self.order_absence(&p, *at)
                {
                    return Err(REFUSED.into());
                }
                p.first_complete_at_ms =
                    p.first_complete_at_ms.or(p.absent_at_ms).or(*checked_at_ms);
                p.verified_absence = checked_at_ms.is_some() && absent_at_ms.is_some();
                p.absent_at_ms = *absent_at_ms;
                p
            }
            Journey::OrderDisposition { origin, key } => {
                let mut p = self.open_lost_order(origin, key)?;
                if p.absent_at_ms.is_none() {
                    return Err(REFUSED.into());
                }
                p.disposed = true;
                p
            }
            Journey::EarlierOrder {
                origin,
                key,
                operation,
                machine,
            } => {
                let mut p = self.purchase_for(origin)?.clone();
                if self
                    .provisiond_attempts
                    .get(&p.plan.create_key)
                    .is_some_and(|a| a.accepted.is_some() || order_unresolved(a))
                    || p.disposed
                {
                    return Err(REFUSED.into());
                }
                let previous = p
                    .earlier
                    .iter()
                    .position(|old| old.plan.create_key == *key)
                    .ok_or(REFUSED)?;
                let old = p.earlier.remove(previous);
                match (operation, machine) {
                    (Some(operation), None)
                        if self.create_operation_matches(&old.plan, operation) => {}
                    (None, Some(machine))
                        if machine_in_plan(&old.plan, machine)
                            && self.matches_mark(&old.plan, machine) => {}
                    _ => return Err(REFUSED.into()),
                }
                p.plan = old.plan;
                p.approved_at = old.approved_at;
                p.absent_at_ms = None;
                p.first_complete_at_ms = None;
                p.verified_absence = false;
                p.offer_pause = None;
                p.late_operation = operation.clone();
                p.late_machine = machine.clone();
                p
            }
            Journey::DeleteIntent(deletion) => {
                let mut p = self
                    .purchase_for_entry(&deletion.origin, &deletion.approval.machine)?
                    .clone();
                self.check_delete_intent(&p, deletion)?;
                p.deleting = Some((deletion.key.clone(), number));
                p.delete_search = None;
                p.delete_failed = None;
                p
            }
            Journey::DeleteSearch {
                origin,
                machine,
                key,
                checked_at_ms,
            } => {
                let mut p = self.purchase_for_entry(origin, machine)?.clone();
                p.delete_search = Some((
                    *checked_at_ms,
                    self.delete_absence(&p, key, *checked_at_ms)?,
                ));
                p
            }
            Journey::DeleteFailed {
                origin,
                machine,
                operation,
                observed_at_ms,
            } => {
                let mut p = self.purchase_for_entry(origin, machine)?.clone();
                if p.delete_failed.is_some()
                    || p.gone.is_some()
                    || !self.terminal_delete(&p, operation, "failed")
                {
                    return Err(REFUSED.into());
                }
                p.delete_failed = Some((operation.clone(), *observed_at_ms));
                p
            }
            Journey::Gone {
                origin,
                machine,
                operation,
                observed_at_ms,
            } => {
                let id = provisiond::id(&machine["id"]).ok_or(REFUSED)?;
                let mut p = self.purchase_for_id(origin, id)?.clone();
                if p.gone.is_some() || !p.same_machine(machine) || machine["state"] != "deleted" {
                    return Err(REFUSED.into());
                }
                if let Some(operation) = operation
                    && !self.confirmed_delete(&p, operation)
                {
                    return Err(REFUSED.into());
                }
                p.gone = Some((machine.clone(), *observed_at_ms));
                p
            }
            Journey::Failed { origin, operation } => {
                let key = operation["idempotency_key"].as_str().ok_or(REFUSED)?;
                let balance = self.balance_account(origin).ok_or(REFUSED)?.key();
                let mut p = self
                    .purchases_for_balance(balance)
                    .find(|purchase| purchase.plan.create_key == key)
                    .ok_or(REFUSED)?
                    .clone();
                if p.failed.is_some()
                    || p.endpoint.is_some()
                    || operation["status"] != "failed"
                    || self
                        .accepted_create(&p.plan)
                        .is_none_or(|accepted| !same_operation(accepted, operation))
                {
                    return Err(REFUSED.into());
                }
                p.vendor_machine = provisiond::id(&operation["machine_id"]).map(str::to_owned);
                p.failed = Some(operation.clone());
                p
            }
            Journey::Endpoint {
                origin,
                machine,
                operation,
                machine_view,
                endpoint,
            } => {
                let mut p = self
                    .purchase_for_id(origin, machine)
                    .or_else(|_| self.purchase_for(origin))?
                    .clone();
                let accepted = self.accepted_create(&p.plan);
                if p.failed.is_some()
                    || p.endpoint.is_some()
                    || p.gone.is_some()
                    || p.vendor_machine.as_ref().is_some_and(|id| id != machine)
                    || !provisiond::safe_id(machine)
                    || machine_view["id"] != *machine
                    || !machine_in_plan(&p.plan, machine_view)
                    || self
                        .provisiond_attempts
                        .get(&p.plan.create_key)
                        .is_none_or(|attempt| {
                            attempt.refusal.is_some()
                                || match operation {
                                    Some(operation) => {
                                        operation["status"] != "succeeded"
                                            || operation["machine_id"] != *machine
                                            || accepted.is_none_or(|accepted| {
                                                !same_operation(accepted, operation)
                                            })
                                            || accepted.is_some_and(|accepted| {
                                                !accepted["machine_id"].is_null()
                                                    && accepted["machine_id"] != *machine
                                            })
                                    }
                                    None => {
                                        !self.matches_mark(&p.plan, machine_view)
                                            || accepted.is_some_and(|accepted| {
                                                !accepted["machine_id"].is_null()
                                                    && accepted["machine_id"] != *machine
                                            })
                                    }
                                }
                        })
                    || endpoint.as_ref().is_some_and(|endpoint| {
                        machine_view["state"] != "running"
                            || !machine_view["public_ips"]
                                .as_array()
                                .is_some_and(|ips| ips.contains(&json!(endpoint.host)))
                            || !endpoint.pin.is_empty()
                            || endpoint.machine != p.plan.approval.machine
                            || endpoint.relay != p.plan.approval.relay
                            || endpoint.profile != p.plan.profile
                            || endpoint.user != p.plan.approval.user
                            || endpoint.port != 22
                            || endpoint.elevation != crate::jobs::Elevation::SudoNoninteractive
                            || endpoint.host.parse::<std::net::IpAddr>().is_err()
                    })
                {
                    return Err(REFUSED.into());
                }
                p.endpoint = endpoint.as_deref().cloned();
                p.vendor_machine = Some(machine.clone());
                p
            }
        })
    }

    pub(in crate::store) fn replay_provisiond_journey(
        &mut self,
        number: u64,
        change: &Journey,
    ) -> Result<(), String> {
        let next = self.project_journey(number, change)?;
        match change {
            Journey::Approved(_) => {
                let plan = &next.plan;
                let (mut dispatch, allocation) = self.apply_plan(plan)?;
                dispatch
                    .poc_approvals
                    .insert(plan.approval.machine.clone(), number);
                if let Some(prior) = self.provisiond_purchases.remove(&plan.balance_key())
                    && let Some(id) = &prior.vendor_machine
                {
                    self.provisiond_owned
                        .insert((plan.origin.clone(), id.clone()), prior);
                }
                self.dispatch = dispatch;
                self.allocation = Some(allocation);
            }
            Journey::EarlierOrder { origin, .. } => {
                self.dispatch = self.restore_purchase_entry(origin, &next)?;
            }
            Journey::Endpoint { .. } | Journey::Failed { .. } if next.vendor_machine.is_some() => {
                self.provisiond_contact_mapping(&next)?;
            }
            Journey::DeleteIntent(deletion) => {
                let intent = self
                    .dispatch
                    .prepare(
                        number,
                        &delete_request(&next, &deletion.approval, &deletion.bundle_commit),
                    )
                    .map_err(|_| REFUSED)?;
                self.dispatch.operation_intent(number, intent)?;
            }
            Journey::DeleteFailed { .. } => {
                let (_, call) = next.deleting.as_ref().ok_or(REFUSED)?;
                self.dispatch.refuse_provisiond_delete(*call);
            }
            Journey::Gone { operation, .. } => {
                self.apply_provisiond_gone(number, &next, operation.is_some())?
            }
            _ => {}
        }
        if matches!(
            change,
            Journey::Gone { .. }
                | Journey::DeleteIntent(_)
                | Journey::DeleteSearch { .. }
                | Journey::DeleteFailed { .. }
                | Journey::Endpoint { .. }
                | Journey::Failed { .. }
        ) && self
            .provisiond_purchases
            .get(&next.plan.balance_key())
            .is_some_and(|current| current.approved_at != next.approved_at)
        {
            let id = next.vendor_machine.as_ref().ok_or(REFUSED)?;
            self.provisiond_owned
                .insert((next.plan.origin.clone(), id.clone()), next);
        } else {
            self.provisiond_purchases
                .insert(next.plan.balance_key(), next);
        }
        Ok(())
    }

    async fn commit_journey(&mut self, change: Journey) -> Result<(), String> {
        self.procurement_ready()?;
        let next = self.project_journey(self.next, &change)?;
        match &change {
            Journey::Approved(plan) => {
                self.apply_plan(plan)?;
            }
            Journey::EarlierOrder { origin, .. } => {
                self.restore_purchase_entry(origin, &next)?;
            }
            Journey::Endpoint { .. } | Journey::Failed { .. } if next.vendor_machine.is_some() => {
                self.check_provisiond_contact_mapping(&next)?;
            }
            _ => {}
        }
        let event = Event::ProvisiondPurchase(change);
        let number = self.commit(&event).await?;
        let Event::ProvisiondPurchase(ref change) = event else {
            unreachable!()
        };
        self.replay_provisiond_journey(number, change)
    }

    fn restore_purchase_entry(&self, origin: &str, next: &Purchase) -> Result<Dispatch, String> {
        let mut dispatch = self.measured_dispatch_copy();
        self.release_purchase_entry(&mut dispatch, &self.purchase_for(origin)?.plan)?;
        dispatch.apply_restored_machine(next.plan.entry()?, None)?;
        dispatch
            .poc_approvals
            .insert(next.plan.approval.machine.clone(), next.approved_at);
        Ok(dispatch)
    }

    fn open_lost_order(&self, origin: &str, key: &str) -> Result<Purchase, String> {
        let p = self.purchase_for(origin)?;
        if p.plan.create_key != key
            || p.vendor_machine.is_some()
            || p.disposed
            || p.endpoint.is_some()
            || p.late_operation.is_some()
            || p.late_machine.is_some()
            || !self
                .provisiond_attempts
                .get(key)
                .is_some_and(order_unresolved)
        {
            return Err(REFUSED.into());
        }
        Ok(p.clone())
    }

    fn accepted_create(&self, plan: &Plan) -> Option<&Value> {
        self.accepted(&plan.create_key).or_else(|| {
            self.purchase_for_entry(&plan.origin, &plan.approval.machine)
                .ok()
                .filter(|p| p.plan.create_key == plan.create_key)?
                .late_operation
                .as_ref()
        })
    }

    fn accepted(&self, key: &str) -> Option<&Value> {
        self.provisiond_attempts.get(key)?.accepted.as_ref()
    }

    async fn fund_purchase(
        &mut self,
        api: &mut impl Transport,
        plan: &Plan,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Option<Value>, String> {
        let origin = &plan.origin;
        let balance = self
            .provisiond_read_at(api, origin, Read::Balance, now_ms)
            .await?;
        let mut gap = match approved_funding_gap(plan, balance) {
            Ok(gap) => gap,
            Err(view) => return Ok(Some(view)),
        };
        let latest = self
            .balance_account(origin)
            .and_then(|account| self.latest_deposit(account));
        let initial = latest == plan.prior_deposit.as_ref();
        let had_invoice = latest
            .and_then(|key| self.provisiond_attempts.get(key))
            .is_some_and(|attempt| {
                attempt.intent.tenant == plan.account && attempt.accepted.is_some()
            });
        let progress = self
            .deposit_progress(api, origin, another_deposit && gap != 0, now_ms, None)
            .await;
        if gap == 0 {
            return Ok(None);
        }
        let mut progress = progress?;
        let credited = progress.as_ref().is_some_and(deposit_credited);
        let replacing_invoice = another_deposit
            && initial
            && progress
                .as_ref()
                .is_some_and(|view| invoice_above(view, gap));
        if credited || had_invoice && (progress.is_none() || replacing_invoice) {
            let balance = self
                .provisiond_read_at(api, origin, Read::Balance, now_ms)
                .await?;
            gap = match approved_funding_gap(plan, balance) {
                Ok(0) => return Ok(None),
                Ok(gap) => gap,
                Err(view) => return Ok(Some(view)),
            };
        }
        if let Some(view) = progress.as_mut()
            && !(credited && (initial || another_deposit))
        {
            if view["phase"] == "funding" {
                view["approved_deposit_sats"] = json!(plan.approved_deposit_sats);
            }
            if !initial || !invoice_above(view, gap) {
                return Ok(progress);
            }
            if !another_deposit {
                view["deposit"]["lightning"]["invoice"] = Value::Null;
                view["above_approval"] = json!(true);
                return Ok(progress);
            }
        }
        let mut view = self.submit_deposit(api, origin, gap, now_ms).await?;
        if view["phase"] == "funding" {
            view["approved_deposit_sats"] = json!(plan.approved_deposit_sats);
        }
        Ok(Some(view))
    }

    fn paused_refusal(&self, key: &str, retry_sold_out: bool) -> Option<Value> {
        let attempt = self.provisiond_attempts.get(key)?;
        let refusal = attempt.refusal?;
        if attempt.earlier_unanswered
            || matches!(
                refusal.reason,
                Refusal::RateLimited { .. } | Refusal::CeilingExceeded { .. }
            )
            || (retry_sold_out && refusal.reason == Refusal::SoldOut)
        {
            return None;
        }
        Some(json!({"refused":refusal}))
    }

    /// None means a complete list with no matching row. Incomplete or ambiguous reads
    /// never authorize an endpoint.
    async fn find_provisiond_row(
        &self,
        api: &mut impl Transport,
        origin: &str,
        collection: &str,
        matches: impl Fn(&Value) -> bool,
    ) -> Result<Option<Value>, String> {
        let account = self.spending_account(origin)?;
        let mut path = format!("/v1/{collection}");
        let mut match_found = None;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..20 {
            let reply = api
                .exchange(
                    origin,
                    &path,
                    None,
                    Some(account.spending_token.text()),
                    None,
                )
                .await
                .ok_or(REFUSED)?;
            if reply.status != 200 {
                return Err(REFUSED.into());
            }
            let page = provisiond::read_reply(&reply.body).ok_or(REFUSED)?;
            for row in page[collection].as_array().ok_or(REFUSED)? {
                let id = provisiond::id(&row["id"]).ok_or(REFUSED)?;
                if !seen.insert(id.to_owned())
                    || (collection == "operations" && row["idempotency_key"].as_str().is_none())
                    || (collection == "machines" && row["name"].as_str().is_none())
                {
                    return Err(REFUSED.into());
                }
                if matches(row) {
                    if match_found.is_some() {
                        return Err(REFUSED.into());
                    }
                    match_found = Some(row.clone());
                }
            }
            match page.get("next_cursor") {
                Some(Value::Null) => return Ok(match_found),
                Some(Value::String(cursor))
                    if !cursor.is_empty()
                        && cursor.len() <= 2048
                        && cursor
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) =>
                {
                    path = format!("/v1/{collection}?cursor={cursor}");
                }
                _ => return Err(REFUSED.into()),
            }
        }
        Err(REFUSED.into())
    }

    /// The provider names the machine after the host name and the first part of its operation.
    fn matches_mark(&self, plan: &Plan, row: &Value) -> bool {
        let operation = self
            .accepted_create(plan)
            .and_then(|operation| operation["id"].as_str());
        row["name"]
            .as_str()
            .and_then(|name| name.strip_prefix(&order_hostname(plan))?.strip_prefix('-'))
            .is_some_and(|suffix| {
                suffix.len() == 8
                    && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                    && operation.is_none_or(|id| id.starts_with(suffix))
            })
    }

    fn create_operation_matches(&self, plan: &Plan, operation: &Value) -> bool {
        self.balance_account(&plan.origin).is_some_and(|account| {
            account.scope == plan.account
                && account
                    .tenant
                    .as_ref()
                    .is_none_or(|tenant| operation["tenant"] == *tenant)
                && operation["kind"] == "create_machine"
                && operation["idempotency_key"] == plan.create_key
                && operation["committed_sats"]
                    .as_u64()
                    .is_none_or(|sats| sats <= plan.approval.max_commitment_sats)
        })
    }

    async fn create_operation(
        &self,
        api: &mut impl Transport,
        plan: &Plan,
    ) -> Result<Option<Value>, String> {
        let Some(row) = self
            .find_provisiond_row(api, &plan.origin, "operations", |row| {
                row["idempotency_key"] == plan.create_key
            })
            .await?
        else {
            return Ok(None);
        };
        let operation = provisiond::operation_view(&row, None, true).ok_or(REFUSED)?;
        if row["provider_account"] != plan.approval.offer["provider_account"]
            || !self.create_operation_matches(plan, &operation)
            || !super::safe_view(self, &operation)
        {
            return Err(REFUSED.into());
        }
        Ok(Some(operation))
    }

    async fn create_machine(
        &self,
        api: &mut impl Transport,
        plan: &Plan,
    ) -> Result<Option<Value>, String> {
        let Some(row) = self
            .find_provisiond_row(api, &plan.origin, "machines", |row| {
                machine_in_plan(plan, row) && self.matches_mark(plan, row)
            })
            .await?
        else {
            return Ok(None);
        };
        let machine =
            provisiond::machine_view(&row, provisiond::id(&row["id"]).ok_or(REFUSED)?, true)
                .ok_or(REFUSED)?;
        if !super::safe_view(self, &machine) {
            return Err(REFUSED.into());
        }
        Ok(Some(machine))
    }

    fn order_absence(&self, purchase: &Purchase, checked_at_ms: u64) -> Option<u64> {
        // Older records and interrupted sends have no post-send time. A prior
        // complete read is a conservative lower bound for when the send ended.
        let since = self
            .provisiond_attempts
            .get(&purchase.plan.create_key)?
            .unanswered_at_ms
            .or(purchase.first_complete_at_ms)
            .or(purchase.absent_at_ms)?;
        (checked_at_ms.saturating_sub(since) >= 120_000).then_some(checked_at_ms)
    }

    async fn reconcile_provisiond_create(
        &mut self,
        api: &mut impl Transport,
        plan: &Plan,
        now_ms: u64,
    ) -> Result<Value, String> {
        let scan_started_at_ms = observed_now(now_ms);
        let operation = self.create_operation(api, plan).await;
        let machine = match operation {
            Ok(Some(operation)) => {
                self.commit_provisiond(Record::Accepted {
                    key: plan.create_key.clone(),
                    evidence: operation,
                })
                .await?;
                return self.machine_for_create(api, plan, None, now_ms).await;
            }
            Ok(None) => self.create_machine(api, plan).await,
            Err(error) => Err(error),
        };
        if let Ok(Some(machine)) = machine {
            return self
                .machine_for_create(api, plan, Some(machine), now_ms)
                .await;
        }
        let checked_at_ms = machine.is_ok().then_some(scan_started_at_ms);
        let purchase = self.open_lost_order(&plan.origin, &plan.create_key)?;
        let absent_at_ms = checked_at_ms.and_then(|at| self.order_absence(&purchase, at));
        self.commit_journey(Journey::OrderSearch {
            origin: plan.origin.clone(),
            key: plan.create_key.clone(),
            absent_at_ms,
            checked_at_ms,
        })
        .await?;
        Ok(absent_at_ms.map_or_else(
            || json!({"phase":"unknown","unknown":true}),
            |at| json!({"phase":"order_not_found","order_key":plan.create_key,"observed_at_ms":at}),
        ))
    }

    async fn machine_for_create(
        &mut self,
        api: &mut impl Transport,
        plan: &Plan,
        found: Option<Value>,
        now_ms: u64,
    ) -> Result<Value, String> {
        let origin = &plan.origin;
        let mut operation = None;
        let machine = if let Some(accepted) = self.accepted_create(plan).cloned() {
            let id = provisiond::id(&accepted["id"]).ok_or(REFUSED)?.into();
            let current = self
                .provisiond_read_at(api, origin, Read::Operation { id }, now_ms)
                .await?;
            if current.get("phase").is_some() || current.get("refused").is_some() {
                return Ok(current);
            }
            if current["gone"] == true {
                None
            } else {
                if !same_operation(&accepted, &current) {
                    return Err(REFUSED.into());
                }
                match current["status"].as_str() {
                    Some("failed") => {
                        self.commit_journey(Journey::Failed {
                            origin: origin.clone(),
                            operation: current.clone(),
                        })
                        .await?;
                        return Ok(json!({"phase":"failed","operation":current}));
                    }
                    Some("succeeded") => {}
                    _ => return Ok(json!({"phase":"operation","operation":current})),
                }
                let id = provisiond::id(&current["machine_id"])
                    .ok_or(REFUSED)?
                    .into();
                operation = Some(current);
                Some(
                    self.provisiond_read_at(api, origin, Read::Machine { id }, now_ms)
                        .await?,
                )
            }
        } else {
            None
        };
        let machine = match machine.or(found) {
            Some(machine) => machine,
            None => match self.create_machine(api, plan).await {
                Ok(Some(machine)) => machine,
                _ => return Ok(json!({"phase":"unknown","unknown":true})),
            },
        };
        if machine.get("phase").is_some() || machine.get("refused").is_some() {
            return Ok(machine);
        }
        if !machine_in_plan(plan, &machine) {
            return Err(REFUSED.into());
        }
        let endpoint = machine["public_ips"]
            .as_array()
            .and_then(|ips| {
                ips.iter()
                    .filter_map(Value::as_str)
                    .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
            })
            .filter(|_| machine["state"] == "running")
            .map(|host| TargetRecord {
                machine: plan.approval.machine.clone(),
                relay: plan.approval.relay.clone(),
                profile: plan.profile.clone(),
                host: host.into(),
                port: 22,
                user: plan.approval.user.clone(),
                elevation: crate::jobs::Elevation::SudoNoninteractive,
                pin: String::new(),
            });
        let id = provisiond::id(&machine["id"]).ok_or(REFUSED)?;
        if endpoint.is_some()
            || self
                .purchase_for_entry(origin, &plan.approval.machine)?
                .vendor_machine
                .as_deref()
                != Some(id)
        {
            self.commit_journey(Journey::Endpoint {
                origin: origin.clone(),
                machine: id.into(),
                operation,
                machine_view: machine.clone(),
                endpoint: endpoint.clone().map(Box::new),
            })
            .await?;
        }
        if machine["state"] == "deleted" {
            let at = observed_now(now_ms);
            self.commit_journey(Journey::Gone {
                origin: origin.clone(),
                machine: machine.clone(),
                operation: None,
                observed_at_ms: at,
            })
            .await?;
            return Ok(gone_view(&machine, at));
        }
        Ok(match endpoint {
            Some(endpoint) => json!({"phase":"first_contact","endpoint":endpoint}),
            None => json!({"phase":"machine","machine":machine}),
        })
    }

    pub(super) fn provisiond_delete_call(&self, balance: BalanceKey, key: &str) -> Option<u64> {
        self.purchases_for_balance(balance).find_map(|p| {
            let (current, call) = p.deleting.as_ref()?;
            (current == key).then_some(*call)
        })
    }

    pub(super) fn provisiond_saved_gone(&self, origin: &str, id: &str) -> Option<Value> {
        let purchase = self.purchase_for_id(origin, id).ok()?;
        let (machine, at) = purchase.gone.as_ref()?;
        (purchase.vendor_machine.as_deref() == Some(id)).then(|| gone_view(machine, *at))
    }

    fn purchase_with_endpoint(&self, machine: &str) -> Option<(&Purchase, &TargetRecord)> {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .filter(|p| p.gone.is_none() && p.plan.approval.machine == machine)
            .find_map(|p| Some((p, p.endpoint.as_ref()?)))
    }

    /// Saves the server once its first contact is complete. `target` is the purchased endpoint with
    /// the pin that contact proved.
    pub(in crate::store) fn save_provisiond_target(&mut self, target: TargetRecord) {
        let Some(identity) = self
            .purchase_with_endpoint(&target.machine)
            .filter(|(_, endpoint)| {
                TargetRecord {
                    pin: String::new(),
                    ..target.clone()
                } == **endpoint
            })
            .map(|(purchase, _)| purchase.plan.identity.clone())
        else {
            return;
        };
        let Some(pass) = super::super::poc_targets::eligible_pass(self.allocation()).cloned()
        else {
            return;
        };
        if target.validate().is_err() || self.poc_targets.contains_key(&target.machine) {
            return;
        }
        let machine = target.machine.clone();
        let record = Self::purchase_target_record(target, identity, pass, None, Access::ad_hoc());
        self.poc_targets.insert(machine.clone(), record);
        self.hold_to(&machine, self.pins.clone());
    }

    /// Whether a new pass at `relay` would cut off a server that is ordered, or may be, and that
    /// is not saved yet.
    pub(in crate::store) fn provisiond_needs_other_relay(&self, relay: &str) -> bool {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .any(|p| {
                p.gone.is_none()
                    && p.failed.is_none()
                    && !p.disposed
                    && !self.poc_targets.contains_key(&p.plan.approval.machine)
                    && p.plan.cut_off_by(relay)
                    && (p.vendor_machine.is_some()
                        || p.late_machine.is_some()
                        || self.accepted_create(&p.plan).is_some()
                        || self
                            .provisiond_attempts
                            .get(&p.plan.create_key)
                            .is_some_and(order_unresolved))
            })
    }

    /// Asked directly before a payment request and before the order: what keeps the vault's relay
    /// pass from reaching this server.
    fn relay_hold(&self, plan: &Plan, confirmed: Option<&RelayStep>) -> Option<Value> {
        if self
            .pending_paid_pass()
            .is_some_and(|pending| plan.cut_off_by(&pending.pass.relay_locator.url))
        {
            return Some(json!({"phase":"relay_replacement_open"}));
        }
        if plan.profile != "paid-v2" {
            return None;
        }
        let Some(pass) = self
            .active_paid_pass()
            .filter(|pass| pass.relay_locator.url == plan.approval.relay)
        else {
            return Some(json!({"phase":"relay_changed"}));
        };
        (confirmed != Some(&RelayStep::Checked(pass.public_key.clone())))
            .then(|| json!({"phase":"relay_check","pass":pass.public_key}))
    }

    /// The provider's id of this saved server, which its create order brought. A deleted one keeps it.
    pub(in crate::store) fn provisiond_rental(&self, machine: &str) -> Option<Rental> {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .filter(|p| p.plan.approval.machine == machine)
            .find(|p| self.poc_target_matches_identity(machine, &p.plan.identity))
            .and_then(|p| {
                Some(Rental {
                    provider: RentalProvider::Provisiond,
                    origin: p.plan.origin.clone(),
                    vendor_id: p.vendor_machine.clone()?,
                })
            })
    }

    /// Whether the provider has deleted this saved server.
    pub(in crate::store) fn provisiond_target_gone(&self, machine: &str) -> bool {
        self.provisiond_purchases
            .values()
            .chain(self.provisiond_owned.values())
            .any(|p| {
                p.gone.is_some()
                    && p.plan.approval.machine == machine
                    && self.poc_target_matches_identity(machine, &p.plan.identity)
            })
    }

    /// The address the active paid pass must carry for this server. It is needed before the first
    /// contact, when the server is not saved yet.
    pub(in crate::store) fn provisiond_handover_target(
        &self,
        machine: &str,
    ) -> Option<&TargetRecord> {
        let (purchase, endpoint) = self.purchase_with_endpoint(machine)?;
        if self.poc_targets.contains_key(machine) {
            return self
                .paid_v2_target(machine)
                .ok()
                .filter(|_| self.poc_target_matches_identity(machine, &purchase.plan.identity));
        }
        let pass = self.active_paid_pass()?;
        (endpoint.profile == "paid-v2" && endpoint.relay == pass.relay_locator.url)
            .then_some(endpoint)
    }

    pub(in crate::store) fn check_provisiond_endpoint(
        &self,
        target: &TargetRecord,
    ) -> Result<(), String> {
        if self
            .dispatch
            .approved_entries
            .get(&target.machine)
            .filter(|machine| machine.approved.entry.vendor == "provisiond")
            .is_some_and(|machine| {
                !self
                    .provisiond_purchases
                    .values()
                    .chain(self.provisiond_owned.values())
                    .any(|purchase| {
                        purchase.plan.identity == machine.approved.identity
                            && purchase.gone.is_none()
                            && purchase.endpoint.as_ref() == Some(target)
                    })
            })
        {
            return Err(REFUSED.into());
        }
        Ok(())
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) async fn provisiond_advance(
        &mut self,
        api: &mut impl Transport,
        intro: &mut impl Introduction<S>,
        origin: &str,
        retry_sold_out: bool,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        let checked = self
            .active_paid_pass()
            .map(|pass| RelayStep::Checked(pass.public_key.clone()));
        self.provisiond_advance_named(
            api,
            intro,
            (origin, None, checked.as_ref()),
            retry_sold_out,
            another_deposit,
            now_ms,
        )
        .await
    }

    pub(crate) async fn provisiond_advance_named(
        &mut self,
        api: &mut impl Transport,
        intro: &mut impl Introduction<S>,
        named: (&str, Option<&str>, Option<&RelayStep>),
        retry_sold_out: bool,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        let mut view = self
            .advance_purchase(api, intro, named, retry_sold_out, another_deposit, now_ms)
            .await?;
        // The first contact has a time limit, so it waits until the relay lets it through.
        if view["phase"] == "first_contact" && view["endpoint"]["profile"] == "paid-v2" {
            let pass = self.active_paid_pass().map(|pass| pass.public_key.clone());
            if pass.is_none() || named.2 != pass.clone().map(RelayStep::Registered).as_ref() {
                view["phase"] = json!("relay_registration");
                view["pass"] = json!(pass);
            }
        }
        Ok(view)
    }

    async fn advance_purchase(
        &mut self,
        api: &mut impl Transport,
        intro: &mut impl Introduction<S>,
        (origin, machine, relay): (&str, Option<&str>, Option<&RelayStep>),
        retry_sold_out: bool,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let p = match machine {
            Some(entry) => self.purchase_for_entry(origin, entry)?,
            None => self.purchase_for(origin)?,
        }
        .clone();
        if let Some((machine, at)) = &p.gone {
            return Ok(gone_view(machine, *at));
        }
        if let Some(endpoint) = p.endpoint {
            // A change of relay or address since then is in the saved record alone.
            if self.poc_target_matches_identity(&p.plan.approval.machine, &p.plan.identity) {
                return Ok(
                    json!({"phase":"pinned","target":self.poc_target(&p.plan.approval.machine)}),
                );
            }
            return Ok(json!({"phase":"first_contact","endpoint":endpoint}));
        }
        if let Some(operation) = p.failed {
            return Ok(json!({"phase":"failed","operation":operation}));
        }
        let plan = &p.plan;
        let key = &plan.create_key;
        let account = self.spending_account(origin)?;
        if account.scope != plan.account {
            return Err(REFUSED.into());
        }
        if self.is_closed(account) {
            return Ok(self.closed_view(account));
        }
        if p.disposed {
            return Ok(json!({"phase":"order_disposed","outcome":"unknown"}));
        }
        if self.accepted_create(plan).is_some()
            || p.vendor_machine.is_some()
            || p.late_machine.is_some()
        {
            return self
                .machine_for_create(api, plan, p.late_machine, now_ms)
                .await;
        }
        if self
            .provisiond_attempts
            .get(key)
            .is_some_and(order_unresolved)
        {
            return self.reconcile_provisiond_create(api, plan, now_ms).await;
        }
        if let Some(paused) = self.paused_refusal(key, retry_sold_out) {
            return Ok(paused);
        }
        let a = &plan.approval;
        for old in &p.earlier {
            let scan = async {
                let operation = self.create_operation(api, &old.plan).await?;
                let machine = if operation.is_none() {
                    self.create_machine(api, &old.plan).await?
                } else {
                    None
                };
                Ok::<_, String>((operation, machine))
            }
            .await;
            let Ok((operation, machine)) = scan else {
                return Ok(
                    json!({"phase":"unknown","unknown":true,"order_key":old.plan.create_key}),
                );
            };
            if operation.is_some() || machine.is_some() {
                self.commit_journey(Journey::EarlierOrder {
                    origin: origin.into(),
                    key: old.plan.create_key.clone(),
                    operation,
                    machine: machine.clone(),
                })
                .await?;
                return self
                    .machine_for_create(api, &old.plan, machine, now_ms)
                    .await;
            }
        }
        // Before a payment is asked for: this order can no longer give a server that Farseed can use.
        let dedicated = a.offer["dedicated"] == true;
        let ready = provisiond::number(&a.offer["min_ready_seconds"]).filter(|_| dedicated);
        if !self.certificate_time_left(&a.machine, ready)? {
            return Ok(json!({"phase":"out_of_time"}));
        }
        if !self.provisiond_attempts.contains_key(key) {
            if let Some(hold) = self.relay_hold(plan, relay) {
                return Ok(hold);
            }
            if let Some(view) = self
                .fund_purchase(api, plan, another_deposit, now_ms)
                .await?
            {
                return Ok(view);
            }
        }
        // Also before a retry: the terms may have changed since the refusal.
        let provider = a.offer["provider_account"].as_str().ok_or(REFUSED)?.into();
        let offers = self
            .provisiond_read(api, origin, Read::Offers { provider })
            .await?;
        if let Some(view) = offer_change(&a.offer, &offers) {
            if let Some(phase) = OfferPause::from_view(&view)
                && p.offer_pause
                    != Some((
                        phase,
                        self.provisiond_attempts
                            .get(key)
                            .map_or(0, |a| a.transmission),
                    ))
            {
                self.commit_journey(Journey::OfferPaused {
                    origin: origin.into(),
                    key: key.clone(),
                    phase,
                })
                .await?;
            }
            return Ok(view);
        }
        if let Some(hold) = self.relay_hold(plan, relay) {
            return Ok(hold);
        }
        // The reads since the first look took time too.
        if !self.certificate_time_left(&a.machine, ready)? {
            return Ok(json!({"phase":"out_of_time"}));
        }
        let key_material = self.poc_identity_public_keys(&a.machine, &plan.identity)?;
        let public_key = key_material["authorized_keys"].as_str().ok_or(REFUSED)?;
        let boot = intro.boot_data(self, &a.machine, dedicated).await?;
        if boot.len() > 32 * 1024 || boot.contains('\0') {
            return Err(REFUSED.into());
        }
        // Keep the public body as the canonical order recipe. Serialize the protected first-boot
        // bytes separately so no unzeroized Value ever holds them.
        let mut public_body = json!({"provider_account":a.offer["provider_account"],"offer":a.offer["id"],
            "region":a.region,"hostname":order_hostname(plan),"image":a.offer["image"],"labels":{},"provider_options":{},
            "ssh_public_keys":[public_key],"runway_seconds":a.runway_seconds,
            "max_commitment_sats":a.max_commitment_sats,"acknowledge_purchase":a.acknowledge_purchase});
        if dedicated {
            let ready_by = self.certificate_ready_by(&a.machine)?.ok_or(REFUSED)?;
            let [year, month, day, hour, minute, second] =
                crate::poc::restore_points::civil(ready_by);
            public_body["ready_by"] = json!(format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            ));
        }
        let public_body = public_body.to_string();
        let boot_json = Zeroizing::new(serde_json::to_string(&boot.as_str()).map_err(|_| REFUSED)?);
        let body = Zeroizing::new(format!(
            r#"{},"user_data":{}}}"#,
            public_body.strip_suffix('}').ok_or(REFUSED)?,
            *boot_json
        ));
        self.provisiond_write(
            api,
            Write {
                origin,
                key,
                path: "/v1/machines",
                mutation: Mutation::Create,
                body: &body,
                machine: None,
                cap: Some(a.max_commitment_sats),
                now_ms,
                extension_funding: None,
            },
        )
        .await
    }
}

fn gone_view(machine: &Value, at: u64) -> Value {
    json!({"phase":"gone","machine":machine,"machine_read_at_ms":at})
}

fn order_unresolved(attempt: &Attempt) -> bool {
    attempt.accepted.is_none() && (attempt.refusal.is_none() || attempt.earlier_unanswered)
}

fn approved_funding_gap(plan: &Plan, balance: Value) -> Result<u64, Value> {
    let Some(gap) = funding_gap(&balance, plan.approval.max_commitment_sats) else {
        return Err(balance);
    };
    if provisiond::number(&balance["activation_minimum_sats"])
        .is_some_and(|minimum| minimum > plan.activation_minimum_sats)
    {
        return Err(json!({"phase":"activation_minimum_changed","deposit_sats":gap}));
    }
    Ok(gap)
}

fn invoice_above(view: &Value, gap: u64) -> bool {
    view["deposit"]["lightning"]["invoice"].is_string()
        && provisiond::number(&view["deposit"]["requested_sats"])
            .is_none_or(|requested| requested > gap)
}

pub(super) fn deposit_credited(view: &Value) -> bool {
    provisiond::number(&view["deposit"]["credited_sats"]).is_some_and(|amount| amount > 0)
}

fn funding_gap(balance: &Value, maximum: u64) -> Option<u64> {
    if let Some(minimum) = provisiond::number(&balance["activation_minimum_sats"]) {
        return Some(maximum.max(minimum));
    }
    Some(maximum.saturating_sub(provisiond::number(&balance["available_sats"])?))
}

fn offer_change(approved: &Value, offers: &Value) -> Option<Value> {
    let Some(offers) = offers["offers"].as_array() else {
        return Some(offers.clone());
    };
    let Some(current) = offers.iter().find(|offer| offer["id"] == approved["id"]) else {
        return Some(json!({"phase":"not_on_sale"}));
    };
    if current["sold_out"] == true {
        return Some(json!({"phase":"not_on_sale"}));
    }
    fn terms(offer: &Value) -> Value {
        let mut offer = offer.clone();
        if let Some(fields) = offer.as_object_mut() {
            fields.remove("setup_fee_sats");
            fields.remove("first_unit_sats");
            if fields.get("size") == Some(&Value::Null) {
                fields.remove("size");
            }
        }
        if let Some(price) = offer["recurring_price"].as_object_mut() {
            price.remove("amount_sats");
        }
        offer
    }
    (terms(approved) != terms(current)).then(|| json!({"phase":"terms_changed","offer":current}))
}

fn order_hostname(plan: &Plan) -> String {
    let machine = plan.approval.machine.replace('_', "-");
    let key = plan.create_key.replace('-', "");
    format!("{}-{}", &machine[..machine.len().min(41)], &key[..12])
}

fn machine_in_plan(plan: &Plan, row: &Value) -> bool {
    row["provider_account"] == plan.approval.offer["provider_account"]
        && row["region"] == plan.approval.region
}

fn same_operation(accepted: &Value, polled: &Value) -> bool {
    ["id", "kind", "tenant", "idempotency_key"]
        .iter()
        .all(|field| accepted[*field] == polled[*field])
}

pub(super) fn payment_view(mut deposit: Value) -> Value {
    let invoice = deposit["lightning"]["invoice"].as_str();
    let network = if deposit["test_only"] == true {
        if invoice.is_some_and(|invoice| invoice.starts_with("lntbs")) {
            "lntbs"
        } else {
            "lnbcrt"
        }
    } else {
        "lnbc"
    };
    let max = deposit["requested_sats"]
        .as_u64()
        .and_then(|amount| amount.checked_mul(1000));
    let valid = invoice
        .and_then(|invoice| crate::bolt11::decode(invoice, network, max))
        .is_some_and(|invoice| Some(invoice.amount_millisats) == max);
    if !valid
        || deposit["lightning"]["cancelled"] == true
        || deposit["expired"] == true
        || deposit["credited_sats"]
            .as_u64()
            .is_some_and(|paid| paid != 0)
    {
        deposit["lightning"]["invoice"] = Value::Null;
    }
    json!({"phase":"funding","deposit":deposit})
}
