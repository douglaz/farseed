//! The approved purchase and its replayable funding and ordering steps.
use super::*;
use crate::dispatch::{
    Access, ApprovedEntry, BillingInterval, MachineEntry, Period, RecurringCost, Unit,
};
use crate::poc::targets::TargetRecord;
use provisiond::{Mutation, Refusal, Transport};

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
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Journey {
    Approved(Box<Plan>),
    Failed {
        origin: String,
        operation: Value,
    },
    Endpoint {
        origin: String,
        machine: String,
        operation: Option<Value>,
        machine_view: Value,
        endpoint: Box<TargetRecord>,
    },
}

#[derive(Clone)]
pub(in crate::store) struct Purchase {
    plan: Plan,
    failed: Option<Value>,
    endpoint: Option<TargetRecord>,
}

#[allow(async_fn_in_trait)]
pub(crate) trait Introduction<S: Storage> {
    async fn boot_data(
        &mut self,
        store: &mut Store<S>,
        machine: &str,
    ) -> Result<Zeroizing<String>, String>;
}

pub(crate) struct CertificateIntroduction;
impl<S: Storage> Introduction<S> for CertificateIntroduction {
    async fn boot_data(
        &mut self,
        store: &mut Store<S>,
        machine: &str,
    ) -> Result<Zeroizing<String>, String> {
        if let Ok(replay) = store.resume_host_certificate(machine) {
            return Ok(replay);
        }
        store.prepare_host_certificate(machine).await
    }
}

impl Plan {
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

impl<S: Storage> Store<S> {
    pub(crate) async fn provisiond_approve(
        &mut self,
        api: &mut impl Transport,
        origin: &str,
        approval: Approval,
    ) -> Result<Value, String> {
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
        if !offers["offers"]
            .as_array()
            .is_some_and(|offers| offers.contains(&approval.offer))
        {
            return Err("The provider offer changed. Review and approve the current terms.".into());
        }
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
            prior_deposit: self.provisiond_latest_deposits.get(origin).cloned(),
            create_key: provisioning::new_order_id()?,
        };
        self.commit_journey(Journey::Approved(Box::new(plan)))
            .await?;
        Ok(json!({"phase":"approved"}))
    }

    fn purchase_for(&self, origin: &str) -> Result<&Purchase, String> {
        self.provisiond_purchases
            .get(origin)
            .ok_or_else(|| "Approve a provisiond purchase first.".into())
    }

    fn apply_plan(&self, plan: &Plan) -> Result<(Dispatch, Metadata), String> {
        let mut dispatch = self.measured_dispatch_copy();
        let mut allocation = self.allocation().clone();
        if self
            .balance_account(&plan.origin)
            .is_none_or(|account| account.scope != plan.account)
            || self.provisiond_attempts.contains_key(&plan.create_key)
            || plan.prior_deposit != self.provisiond_latest_deposits.get(&plan.origin).cloned()
        {
            return Err(REFUSED.into());
        }
        if let Ok(prior) = self.purchase_for(&plan.origin) {
            let replaceable = self
                .provisiond_attempts
                .get(&prior.plan.create_key)
                .is_none_or(|attempt| {
                    (!attempt.earlier_unanswered && attempt.refusal.is_some())
                        || prior
                            .failed
                            .as_ref()
                            .is_some_and(|op| op["machine_id"].is_null())
                });
            if prior.endpoint.is_some() || !replaceable {
                return Err(REFUSED.into());
            }
            // The abandoned plan gives its name back. Its identity stays reserved.
            let old = &prior.plan.approval.machine;
            if self.poc_targets.contains_key(old)
                || dispatch
                    .approved_entries
                    .get(old)
                    .is_none_or(|entry| entry.approved.identity != prior.plan.identity)
            {
                return Err(REFUSED.into());
            }
            dispatch.approved_entries.remove(old);
            dispatch.associations.retain(|association| {
                association.target
                    != crate::dispatch::Target::AllocationIndex(prior.plan.identity.index)
            });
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

    fn project_journey(&self, change: &Journey) -> Result<Purchase, String> {
        Ok(match change {
            Journey::Approved(plan) => Purchase {
                plan: *plan.clone(),
                failed: None,
                endpoint: None,
            },
            Journey::Failed { origin, operation } => {
                let mut p = self.purchase_for(origin)?.clone();
                if p.failed.is_some()
                    || p.endpoint.is_some()
                    || operation["status"] != "failed"
                    || self
                        .accepted(&p.plan.create_key)
                        .is_none_or(|accepted| !same_operation(accepted, operation))
                {
                    return Err(REFUSED.into());
                }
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
                let mut p = self.purchase_for(origin)?.clone();
                if p.failed.is_some()
                    || p.endpoint.is_some()
                    || !provisiond::safe_id(machine)
                    || machine_view["id"] != *machine
                    || machine_view["state"] != "running"
                    || !machine_in_plan(&p.plan, machine_view)
                    || !machine_view["public_ips"]
                        .as_array()
                        .is_some_and(|ips| ips.contains(&json!(endpoint.host)))
                    || self
                        .provisiond_attempts
                        .get(&p.plan.create_key)
                        .is_none_or(|attempt| {
                            attempt.refusal.is_some()
                                || match operation {
                                    Some(operation) => {
                                        operation["status"] != "succeeded"
                                            || operation["machine_id"] != *machine
                                            || attempt.accepted.as_ref().is_none_or(|accepted| {
                                                !same_operation(accepted, operation)
                                            })
                                            || attempt.accepted.as_ref().is_some_and(|accepted| {
                                                !accepted["machine_id"].is_null()
                                                    && accepted["machine_id"] != *machine
                                            })
                                    }
                                    None => {
                                        !self.matches_mark(&p.plan, machine_view)
                                            || attempt.accepted.as_ref().is_some_and(|accepted| {
                                                !accepted["machine_id"].is_null()
                                                    && accepted["machine_id"] != *machine
                                            })
                                    }
                                }
                        })
                    || !endpoint.pin.is_empty()
                    || endpoint.machine != p.plan.approval.machine
                    || endpoint.relay != p.plan.approval.relay
                    || endpoint.profile != p.plan.profile
                    || endpoint.user != p.plan.approval.user
                    || endpoint.port != 22
                    || endpoint.elevation != crate::jobs::Elevation::SudoNoninteractive
                    || endpoint.host.parse::<std::net::IpAddr>().is_err()
                {
                    return Err(REFUSED.into());
                }
                p.endpoint = Some(endpoint.as_ref().clone());
                p
            }
        })
    }

    pub(in crate::store) fn replay_provisiond_journey(
        &mut self,
        number: u64,
        change: &Journey,
    ) -> Result<(), String> {
        let next = self.project_journey(change)?;
        if let Journey::Approved(plan) = change {
            let (mut dispatch, allocation) = self.apply_plan(plan)?;
            dispatch
                .poc_approvals
                .insert(plan.approval.machine.clone(), number);
            self.dispatch = dispatch;
            self.allocation = Some(allocation);
        }
        self.provisiond_purchases
            .insert(next.plan.origin.clone(), next);
        Ok(())
    }

    async fn commit_journey(&mut self, change: Journey) -> Result<(), String> {
        self.procurement_ready()?;
        self.project_journey(&change)?;
        if let Journey::Approved(plan) = &change {
            self.apply_plan(plan)?;
        }
        let event = Event::ProvisiondPurchase(change);
        let number = self.commit(&event).await?;
        let Event::ProvisiondPurchase(ref change) = event else {
            unreachable!()
        };
        self.replay_provisiond_journey(number, change)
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
        let balance = self.provisiond_read(api, origin, Read::Balance).await?;
        let Some(available) = provisiond::number(&balance["available_sats"]) else {
            return Ok(Some(balance));
        };
        let gap = plan.approval.max_commitment_sats.saturating_sub(available);
        let initial = self.provisiond_latest_deposits.get(origin) == plan.prior_deposit.as_ref();
        let progress = self
            .deposit_progress(api, origin, another_deposit && gap != 0, initial, now_ms)
            .await;
        if gap == 0 {
            return Ok(None);
        }
        if let Some(mut view) = progress? {
            // An open invoice from an earlier approval may ask for more than this one allows.
            let above = initial
                && view["deposit"]["lightning"]["invoice"].is_string()
                && provisiond::number(&view["deposit"]["requested_sats"])
                    .is_none_or(|requested| requested > gap);
            if !above {
                return Ok(Some(view));
            }
            if !another_deposit {
                view["deposit"]["lightning"]["invoice"] = Value::Null;
                view["above_approval"] = json!(true);
                return Ok(Some(view));
            }
        }
        self.submit_deposit(api, origin, gap, now_ms)
            .await
            .map(Some)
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
            .accepted(&plan.create_key)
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

    async fn reconcile_provisiond_create(
        &mut self,
        api: &mut impl Transport,
        plan: &Plan,
    ) -> Result<(), String> {
        let Some(row) = self
            .find_provisiond_row(api, &plan.origin, "operations", |row| {
                row["idempotency_key"] == plan.create_key
            })
            .await?
        else {
            return Ok(());
        };
        let operation = provisiond::operation_view(&row, None, true).ok_or(REFUSED)?;
        let account = self.spending_account(&plan.origin)?;
        if row["provider_account"] != plan.approval.offer["provider_account"]
            || operation["kind"] != "create_machine"
            || account
                .tenant
                .as_ref()
                .is_some_and(|tenant| operation["tenant"] != *tenant)
            || operation["committed_sats"]
                .as_u64()
                .is_some_and(|sats| sats > plan.approval.max_commitment_sats)
            || !super::safe_view(self, &operation)
        {
            return Err(REFUSED.into());
        }
        self.commit_provisiond(Record::Accepted {
            key: plan.create_key.clone(),
            evidence: operation,
        })
        .await
    }

    async fn machine_for_create(
        &mut self,
        api: &mut impl Transport,
        plan: &Plan,
    ) -> Result<Value, String> {
        let origin = &plan.origin;
        let mut operation = None;
        let machine = if let Some(accepted) = self.accepted(&plan.create_key) {
            let id = provisiond::id(&accepted["id"]).ok_or(REFUSED)?.into();
            let current = self
                .provisiond_read(api, origin, Read::Operation { id })
                .await?;
            if current["gone"] == true {
                None
            } else {
                if !same_operation(accepted, &current) {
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
                    self.provisiond_read(api, origin, Read::Machine { id })
                        .await?,
                )
            }
        } else {
            None
        };
        let machine = match machine {
            Some(machine) => machine,
            None => {
                let Some(row) = self
                    .find_provisiond_row(api, origin, "machines", |row| {
                        machine_in_plan(plan, row) && self.matches_mark(plan, row)
                    })
                    .await?
                else {
                    return Ok(json!({"unknown":true}));
                };
                let machine = provisiond::machine_view(
                    &row,
                    provisiond::id(&row["id"]).ok_or(REFUSED)?,
                    true,
                )
                .ok_or(REFUSED)?;
                if !super::safe_view(self, &machine) {
                    return Err(REFUSED.into());
                }
                machine
            }
        };
        if !machine_in_plan(plan, &machine) {
            return Err(REFUSED.into());
        }
        let Some(host) = machine["public_ips"]
            .as_array()
            .and_then(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .find(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
            })
            .filter(|_| machine["state"] == "running")
        else {
            return Ok(json!({"phase":"machine","machine":machine}));
        };
        let endpoint = TargetRecord {
            machine: plan.approval.machine.clone(),
            relay: plan.approval.relay.clone(),
            profile: plan.profile.clone(),
            host: host.into(),
            port: 22,
            user: plan.approval.user.clone(),
            elevation: crate::jobs::Elevation::SudoNoninteractive,
            pin: String::new(),
        };
        self.commit_journey(Journey::Endpoint {
            origin: origin.clone(),
            machine: provisiond::id(&machine["id"]).ok_or(REFUSED)?.into(),
            operation,
            machine_view: machine,
            endpoint: Box::new(endpoint.clone()),
        })
        .await?;
        Ok(json!({"phase":"first_contact","endpoint":endpoint}))
    }

    pub(in crate::store) fn check_provisiond_endpoint(
        &self,
        target: &TargetRecord,
    ) -> Result<(), String> {
        if self
            .dispatch
            .approved_entries
            .get(&target.machine)
            .is_some_and(|machine| machine.approved.entry.vendor == "provisiond")
            && !self
                .provisiond_purchases
                .values()
                .any(|purchase| purchase.endpoint.as_ref() == Some(target))
        {
            return Err(REFUSED.into());
        }
        Ok(())
    }

    pub(crate) async fn provisiond_advance(
        &mut self,
        api: &mut impl Transport,
        intro: &mut impl Introduction<S>,
        origin: &str,
        retry_sold_out: bool,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let p = self.purchase_for(origin)?.clone();
        if let Some(endpoint) = p.endpoint {
            return Ok(json!({"phase":"first_contact","endpoint":endpoint}));
        }
        if let Some(operation) = p.failed {
            return Ok(json!({"phase":"failed","operation":operation}));
        }
        let plan = &p.plan;
        let key = &plan.create_key;
        if self.provisiond_attempts.get(key).is_some_and(|attempt| {
            attempt.accepted.is_none() && (attempt.refusal.is_none() || attempt.earlier_unanswered)
        }) {
            self.reconcile_provisiond_create(api, plan).await?;
            return self.machine_for_create(api, plan).await;
        }
        if self.accepted(key).is_some() {
            return self.machine_for_create(api, plan).await;
        }
        if let Some(paused) = self.paused_refusal(key, retry_sold_out) {
            return Ok(paused);
        }
        let a = &plan.approval;
        if !self.provisiond_attempts.contains_key(key)
            && let Some(view) = self
                .fund_purchase(api, plan, another_deposit, now_ms)
                .await?
        {
            return Ok(view);
        }
        // Also before a retry: the terms may have changed since the refusal.
        let provider = a.offer["provider_account"].as_str().ok_or(REFUSED)?.into();
        let offers = self
            .provisiond_read(api, origin, Read::Offers { provider })
            .await?;
        let offers = offers["offers"].as_array().ok_or(REFUSED)?;
        if !offers.contains(&a.offer) {
            let current = offers.iter().find(|offer| offer["id"] == a.offer["id"]);
            return Ok(json!({"phase":"terms_changed","offer":current}));
        }
        let key_material = self.poc_identity_public_keys(&a.machine, &plan.identity)?;
        let public_key = key_material["authorized_keys"].as_str().ok_or(REFUSED)?;
        let boot = intro.boot_data(self, &a.machine).await?;
        if boot.len() > 32 * 1024 || boot.contains('\0') {
            return Err(REFUSED.into());
        }
        // Keep the public body as the canonical order recipe. Serialize the protected first-boot
        // bytes separately so no unzeroized Value ever holds them.
        let public_body = json!({"provider_account":a.offer["provider_account"],"offer":a.offer["id"],
            "region":a.region,"hostname":order_hostname(plan),"image":a.offer["image"],"labels":{},"provider_options":{},
            "ssh_public_keys":[public_key],"runway_seconds":a.runway_seconds,
            "max_commitment_sats":a.max_commitment_sats,"acknowledge_purchase":a.acknowledge_purchase}).to_string();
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
            },
        )
        .await
    }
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
        || deposit["expired"] == true
        || deposit["credited_sats"]
            .as_u64()
            .is_some_and(|paid| paid != 0)
    {
        deposit["lightning"]["invoice"] = Value::Null;
    }
    json!({"phase":"funding","deposit":deposit})
}
