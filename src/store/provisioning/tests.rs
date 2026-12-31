use super::*;
use crate::poc::provisioning::tests as fixtures;

const FIXTURE_ORIGIN: &str = "https://provider.example.invalid";

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"local provisioning fixture".to_vec())
}
fn ready() -> Store<MemoryStorage> {
    let mut s = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
    s.provider_origin = FIXTURE_ORIGIN.into();
    s
}
fn reopen(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    block_on(unlock(
        MemoryStorage::with_files(s.storage.files()),
        &Fixed,
        pass(),
    ))
    .unwrap()
}
struct Fixture {
    vendor: Vendor,
    custom: bool,
    current_selection: Selection,
    fail_catalogue: bool,
    returned_popularity: Option<f64>,
    billing_terms: BillingTerms,
    fail_quote: bool,
    after_read_clock: Option<(String, u64)>,
    response_echo: Option<String>,
    vm_change: Option<(String, Value)>,
    // A change to the create reply only, not to the machine the provider made.
    reply_change: Option<(String, Value)>,
    created: Option<String>,
    advance_before_create: u64,
    calls: Vec<String>,
    urls: Vec<String>,
    signed_requests: Vec<Value>,
    record_signatures: bool,
    create_journal: Option<MemoryStorage>,
    create_bodies: Vec<Value>,
    machines: Vec<Value>,
    payments: Vec<Value>,
    history_response: Option<Value>,
    // B947: adopting a created machine first reads its payment history and requires it empty. Tests about the
    // later initial-invoice history set this to answer that adoption read with [] and only later reads with theirs.
    empty_history_reads: usize,
    read_errors: std::collections::BTreeMap<String, protocol::ReadError>,
    read_values: std::collections::BTreeMap<String, Value>,
    email_account: Option<Value>,
    email_channels: Option<Value>,
    email_updates: Vec<Value>,
    order_response: Option<(u16, Vec<u8>)>,
    status: u16,
    lose_create: bool,
    lose_invoice: bool,
    invoice_nanoseconds: bool,
    lose_registration: bool,
    account: String,
    clock: u64,
    fault_after: Option<(String, MemoryStorage, Fault)>,
    // The catalogue's `honours_order_id` member on every templates reply, when set.
    catalogue_claim: Option<Value>,
    // A Honouring provider: a create repeating a seen Order ID returns the original machine.
    honours: bool,
    create_order_ids: Vec<Value>,
    create_bytes: Vec<String>,
    // Paths whose next request gets no HTTP answer at all (status 0), as a lost connection.
    no_answer: Vec<String>,
    // Paths whose next request is answered with this error status.
    answer_errors: Vec<(String, u16)>,
    // A one-request status from either of the above; the browser sets the status per request.
    restore_status: Option<u16>,
    // Answer detail, empty history and the quote for any machine in `machines`, not only 11 and 12.
    any_vm_reads: bool,
}
impl Fixture {
    fn new(custom: bool) -> Self {
        Self {
            vendor: Vendor::Lnvps,
            custom,
            current_selection: fixtures::selection(custom),
            fail_catalogue: false,
            returned_popularity: None,
            billing_terms: fixtures::billing_terms(),
            fail_quote: false,
            after_read_clock: None,
            response_echo: None,
            vm_change: None,
            reply_change: None,
            created: None,
            advance_before_create: 0,
            calls: Vec::new(),
            urls: Vec::new(),
            signed_requests: Vec::new(),
            record_signatures: false,
            create_journal: None,
            create_bodies: Vec::new(),
            machines: Vec::new(),
            payments: Vec::new(),
            history_response: None,
            empty_history_reads: 0,
            read_errors: Default::default(),
            read_values: Default::default(),
            email_account: None,
            email_channels: None,
            email_updates: Vec::new(),
            order_response: None,
            status: 200,
            lose_create: false,
            lose_invoice: false,
            invoice_nanoseconds: false,
            lose_registration: false,
            account: "a".repeat(64),
            clock: timestamp("2026-11-06T14:00:00Z").unwrap(),
            fault_after: None,
            catalogue_claim: None,
            honours: false,
            create_order_ids: Vec::new(),
            create_bytes: Vec::new(),
            no_answer: Vec::new(),
            answer_errors: Vec::new(),
            restore_status: None,
            any_vm_reads: false,
        }
    }
    fn count(&self, request: &str) -> usize {
        self.calls.iter().filter(|c| c.as_str() == request).count()
    }
    fn refuse_create_for_email(&mut self) {
        let body = serde_json::to_vec(&json!({"error":protocol::EMAIL_REQUIRED})).unwrap();
        self.order_response = Some((403, body));
    }
    fn finish_read(&mut self, method: &str, path: &str) {
        if self
            .fault_after
            .as_ref()
            .is_some_and(|(route, _, _)| route == &format!("{method} {path}"))
        {
            let (_, storage, fault) = self.fault_after.take().unwrap();
            storage.fault(fault);
        }
        if self
            .after_read_clock
            .as_ref()
            .is_some_and(|(route, _)| route == path)
        {
            self.clock = self.after_read_clock.take().unwrap().1;
        }
    }
}
impl Api for Fixture {
    fn check_provider(&self, vendor: Vendor, _: &str) -> Result<(), String> {
        if self.vendor != vendor {
            return Err(REFUSED.into());
        }
        Ok(())
    }
    fn response_status(&self) -> u16 {
        self.status
    }
    fn account(&self) -> String {
        self.account.clone()
    }
    fn now(&self) -> u64 {
        self.clock
    }
    fn current(&self) -> Result<(), String> {
        Ok(())
    }
    async fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, protocol::ReadError> {
        if self.record_signatures {
            let auth = protocol::Account::parse(hex::encode([7; 32]).as_bytes())
                .unwrap()
                .authorization(
                    path,
                    method,
                    body.as_ref()
                        .map(Value::to_string)
                        .as_deref()
                        .map(str::as_bytes),
                    self.clock,
                    &[5; 32],
                )
                .unwrap();
            self.signed_requests.push(
                serde_json::from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(auth.strip_prefix("Nostr ").unwrap())
                        .unwrap(),
                )
                .unwrap(),
            );
        }
        self.urls.push(path.into());
        if self.record_signatures {
            assert_eq!(
                self.signed_requests.last().unwrap()["tags"][0],
                json!(["u", path])
            );
        }
        let path = path
            .split_once("/api/v1/")
            .map(|(_, p)| format!("/api/v1/{p}"))
            .ok_or(REFUSED)?;
        self.calls.push(format!("{method} {path}"));
        if let Some(status) = self.restore_status.take() {
            self.status = status;
        }
        if let Some(index) = self.no_answer.iter().position(|silent| *silent == path) {
            self.no_answer.remove(index);
            self.restore_status = Some(self.status);
            self.status = 0;
            return Err("no answer".into());
        }
        if let Some(index) = self
            .answer_errors
            .iter()
            .position(|(answered, _)| *answered == path)
        {
            let (_, status) = self.answer_errors.remove(index);
            self.restore_status = Some(self.status);
            self.status = status;
            return Err(protocol::READ_REFUSED.into());
        }
        let result = if let Some(error) = self.read_errors.remove(&path) {
            Err(error)
        } else if let Some(value) = self.read_values.remove(&path) {
            Ok(value)
        } else {
            let result: Result<Value, String> = match (method, path.as_str()) {
                ("GET", "/api/v1/account") => self
                    .email_account
                    .clone()
                    .ok_or_else(|| "account unavailable".into()),
                ("PATCH", "/api/v1/account") => {
                    self.email_updates.push(body.unwrap());
                    self.email_account
                        .clone()
                        .ok_or_else(|| "account unavailable".into())
                }
                ("GET", "/api/v1/notification/channels") => self
                    .email_channels
                    .clone()
                    .ok_or_else(|| "channels unavailable".into()),
                ("GET", "/api/v1/vm/templates") => {
                    if self.fail_catalogue {
                        // An unavailable catalogue gives no HTTP answer.
                        self.restore_status = Some(self.status);
                        self.status = 0;
                        return Err("catalogue unavailable".into());
                    }
                    let mut fixed = if self.custom {
                        fixtures::offer()
                    } else {
                        self.current_selection.offer.clone()
                    };
                    if let Some(echo) = &self.response_echo {
                        fixed["name"] = echo.clone().into();
                    }
                    let mut reply = json!({"templates":[fixed],"custom_template":[if self.custom { self.current_selection.offer.clone() } else { fixtures::custom() }]});
                    if let Some(claim) = &self.catalogue_claim {
                        reply["honours_order_id"] = claim.clone();
                    }
                    Ok(reply)
                }
                ("GET", "/api/v1/image") => Ok(json!([self.current_selection.image])),
                ("POST", "/api/v1/vm/custom-template/price") => {
                    Ok(serde_json::to_value(&self.current_selection.charge).unwrap())
                }
                ("POST", "/api/v1/ssh-key") => {
                    if self.lose_registration {
                        Err("lost".into())
                    } else {
                        Ok(json!({"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"}))
                    }
                }
                ("GET", "/api/v1/ssh-key") => {
                    Ok(json!([{"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"}]))
                }
                ("GET", "/api/v1/vm") => Ok(json!(self.machines)),
                ("POST", "/api/v1/vm" | "/api/v1/vm/custom-template") => {
                    let sent_id = body.as_ref().map_or(Value::Null, |b| b["order_id"].clone());
                    let repeat = self.create_order_ids.contains(&sent_id);
                    self.create_order_ids.push(sent_id.clone());
                    let sends = self
                        .create_order_ids
                        .iter()
                        .filter(|id| **id == sent_id)
                        .count();
                    self.create_bytes
                        .push(body.as_ref().map(Value::to_string).unwrap_or_default());
                    if let Some(storage) = &self.create_journal {
                        let store =
                            unlock(MemoryStorage::with_files(storage.files()), &Fixed, pass())
                                .await
                                .unwrap();
                        let events = purchase_events(&store);
                        // Each send has its own durable intent, except a re-send of the same Order ID.
                        let intents = events
                            .iter()
                            .filter(|event| matches!(event, Event::Procurement(Record::CreateSentWithOrderId { order_id, .. }) if json!(order_id) == sent_id))
                            .count();
                        let order_id = match events.last() {
                            Some(Event::Procurement(
                                record @ Record::CreateSentWithOrderId { order_id, .. },
                            )) if intents == sends => {
                                let encoded = serde_json::to_value(record).unwrap();
                                assert_eq!(
                                    encoded["create_sent_with_order_id"]["order_id"],
                                    *order_id
                                );
                                order_id.clone()
                            }
                            // A re-send of a seen Order ID follows its own durable record.
                            Some(Event::Procurement(Record::CreateResent { .. }))
                                if repeat && intents < sends =>
                            {
                                let saved = store.procurement.as_ref().unwrap();
                                assert!(saved.resent_at.is_some());
                                saved.order_id.clone().unwrap()
                            }
                            _ => panic!("the create intent must be durable before the request"),
                        };
                        let body = body.unwrap();
                        assert_eq!(body["order_id"], order_id);
                        self.create_bodies.push(body);
                    }
                    if let Some((status, body)) = self.order_response.take() {
                        self.status = status;
                        return Err(
                            if protocol::decoded_email_required(method, &path, status, &body) {
                                protocol::ReadError::EmailRequired
                            } else {
                                protocol::ReadError::Refused("Provider mutation outcome unknown or browser access unavailable; the saved intent is retained. Use read-only Refresh/Resume to reconcile or remain paused; never retry the mutation.".into())
                            },
                        );
                    }
                    if self.honours && repeat && !self.machines.is_empty() {
                        self.status = 200;
                        return Ok(self.machines[0].clone());
                    }
                    self.clock += self.advance_before_create;
                    self.advance_before_create = 0;
                    let mut vm = fixtures::vm(&self.current_selection, 11);
                    if let Some(popularity) = self.returned_popularity {
                        vm["image"]["popularity"] = json!(popularity);
                    }
                    if let Some(created) = &self.created {
                        vm["created"] = created.clone().into();
                    }
                    if let Some((pointer, value)) = &self.vm_change {
                        *vm.pointer_mut(pointer).unwrap() = value.clone();
                    }
                    self.machines.push(vm.clone());
                    if let Some((pointer, value)) = &self.reply_change {
                        *vm.pointer_mut(pointer).unwrap() = value.clone();
                    }
                    if self.lose_create {
                        Err("lost".into())
                    } else {
                        Ok(vm)
                    }
                }
                ("GET", "/api/v1/vm/11/payments?limit=100&offset=0")
                    if self.empty_history_reads > 0 =>
                {
                    self.empty_history_reads -= 1;
                    Ok(json!([]))
                }
                ("GET", "/api/v1/vm/11/payments?limit=100&offset=0") => Ok(self
                    .history_response
                    .clone()
                    .unwrap_or_else(|| json!(self.payments))),
                ("GET", "/api/v1/vm/11/renew/quote?method=lightning&intervals=1") => {
                    if self.fail_quote {
                        Err("quote unavailable".into())
                    } else {
                        Ok(serde_json::to_value(&self.billing_terms).unwrap())
                    }
                }
                ("GET", "/api/v1/vm/11/renew?method=lightning&intervals=1") => {
                    let mut p = fixtures::payment(11);
                    if let Some(created) = &self.created {
                        p["created"] = created.clone().into();
                    }
                    for field in ["amount", "currency", "tax", "processing_fee", "time"] {
                        p[field] =
                            serde_json::to_value(&self.billing_terms).unwrap()[field].clone();
                    }
                    if self.invoice_nanoseconds {
                        p["created"] = json!("2026-11-06T14:00:00.999999999Z");
                        p["expires"] = json!("2026-11-07T14:00:00.841873964Z");
                    }
                    self.payments.push(p.clone());
                    if self.lose_invoice {
                        Err("lost".into())
                    } else {
                        Ok(p)
                    }
                }
                ("GET", "/api/v1/vm/11") => Ok(self.machines[0].clone()),
                ("GET", "/api/v1/vm/12") => Ok(self.machines[1].clone()),
                ("GET", fixtures::FIXTURE_PAYMENT_PATH) => Ok(self.payments[0].clone()),
                ("GET", other) if self.any_vm_reads => {
                    let read = other.strip_prefix("/api/v1/vm/").and_then(|rest| {
                        let (vm, tail) = rest.split_once('/').unwrap_or((rest, ""));
                        Some((vm.parse::<u64>().ok()?, tail))
                    });
                    match read {
                        Some((vm, "")) => self
                            .machines
                            .iter()
                            .find(|machine| machine["id"] == vm)
                            .cloned()
                            .ok_or_else(|| "unexpected fixture route".into()),
                        Some((_, "payments?limit=100&offset=0")) => Ok(json!([])),
                        Some((_, "renew/quote?method=lightning&intervals=1")) => {
                            Ok(serde_json::to_value(&self.billing_terms).unwrap())
                        }
                        _ => Err("unexpected fixture route".into()),
                    }
                }
                _ => Err("unexpected fixture route".into()),
            };
            result.map_err(Into::into)
        };
        self.finish_read(method, &path);
        result
    }
}
fn approve(s: &mut Store<MemoryStorage>, api: &mut Fixture) {
    if s.procurement_origin().is_empty() {
        // The mock catalogue needs its fixture origin again after reopening a store without a purchase.
        s.provider_origin = FIXTURE_ORIGIN.into();
    }
    block_on(s.procurement_select(
        api,
        Choice {
            offer_id: (if api.custom { 2 } else { 1 }).into(),
            image_id: 3.into(),
            resources: api.current_selection.resources.clone(),
        },
    ))
    .unwrap();
    block_on(s.procurement_approve(
        api,
        Approval {
            vendor: api.vendor,
            origin: s.procurement_origin().into(),
            machine: "machine-a".into(),
            relay: "wss://relay.invalid/".into(),
            class_answer: Some(ClassAnswer::No),
            approve_charge: true,
            approve_maintained_access: true,
        },
    ))
    .unwrap();
}
#[test]
fn provisioning_rental_journals_the_harness_default_class_without_a_question() {
    // `ARC-36a`: the page sends no class answer; the approval journals the conservative class.
    let approval: Approval = serde_json::from_value(json!({
        "origin": FIXTURE_ORIGIN, "machine": "machine-a", "relay": "wss://relay.invalid/",
        "approve_charge": true, "approve_maintained_access": true,
    }))
    .unwrap();
    assert_eq!(approval.class_answer, None);
    let mut s = ready();
    let mut api = Fixture::new(false);
    block_on(s.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    block_on(s.procurement_approve(&mut api, approval)).unwrap();
    let machine = &s.dispatch.approved_entries["machine-a"];
    assert!(machine.harness_default(), "{machine:?}");
    assert_eq!(s.dispatch.check_binding("machine-a"), Ok(()));
    let reopened = reopen(&s);
    let machine = &reopened.dispatch.approved_entries["machine-a"];
    assert!(
        machine.harness_default(),
        "replay keeps the default provenance"
    );
    assert_eq!(
        machine.class,
        Some(crate::dispatch::MachineClass::MultiTenant)
    );
    // An explicit answer is kept as the operator's, on replay too.
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    let reopened = reopen(&s);
    let machine = &reopened.dispatch.approved_entries["machine-a"];
    assert_eq!(machine.answer, Some(ClassAnswer::No));
    assert!(!machine.harness_default());
}

#[test]
fn provisioning_control_center_opens_the_class_question_only_before_the_first_binding() {
    use crate::store::{CLASS_BOUND, KEY_CLASS_CONFLICT, KEY_CLASS_REFUSED};
    let rented = || {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.current_selection.image["distribution"] = "nixos".into();
        block_on(s.procurement_select(
            &mut api,
            Choice {
                offer_id: 1.into(),
                image_id: 3.into(),
                resources: None,
            },
        ))
        .unwrap();
        let approval = Approval {
            class_answer: None,
            ..approval()
        };
        block_on(s.procurement_approve(&mut api, approval)).unwrap();
        // Later purchase records restate the approved class, so the answer waits for the handoff.
        assert!(block_on(s.answer_class("machine-a".into(), ClassAnswer::No)).is_err());
        issue_invoice(&mut s, &mut api).unwrap_err();
        api.payments[0]["is_paid"] = true.into();
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert!(s.poc_target("machine-a").is_some());
        s
    };
    let start = |s: &Store<MemoryStorage>, template: bool| {
        let mut goal = crate::goals::Goal {
            session: String::new(),
            text: if template { "" } else { "say hello" }.into(),
            source: crate::goals::SOURCE.into(),
            document_source: None,
            template: template.then(|| crate::poc::template::ID.into()),
            options: None,
            inputs: None,
        };
        s.prepare_template_goal(Some("machine-a"), &mut goal)
    };
    let field = |s: &Store<MemoryStorage>, name: &str| s.poc_targets_view()[0][name].clone();

    // A defaulted class never blocks work it allows, and explains the work it does not.
    let mut s = rented();
    assert!(s.dispatch.approved_entries["machine-a"].harness_default());
    assert_eq!(start(&s, false), Ok(()));
    let files = s.storage.files();
    assert_eq!(start(&s, true), Err(KEY_CLASS_CONFLICT.into()));
    assert_eq!(s.storage.files(), files, "asking journals nothing");
    assert_eq!(field(&s, "ai_key_class_conflict"), KEY_CLASS_CONFLICT);
    block_on(s.answer_class("machine-a".into(), ClassAnswer::No)).unwrap();
    for s in [&s, &reopen(&s)] {
        assert_eq!(start(s, true), Ok(()));
        assert_eq!(field(s, "ai_key_class_conflict"), Value::Null);
        assert_eq!(field(s, "ai_key_needs_class_answer"), false);
        assert_eq!(field(s, "ai_key_refusal"), Value::Null);
        // The exported server list carries the answer, not "not sure".
        assert_eq!(s.poc_targets["machine-a"].listed().2, ClassAnswer::No);
    }

    // An explicit restrictive answer stands: refused, not asked again, and not relaxed.
    for answer in [ClassAnswer::Yes, ClassAnswer::NotSure] {
        let mut s = rented();
        block_on(s.answer_class("machine-a".into(), answer)).unwrap();
        for s in [&s, &reopen(&s)] {
            assert_eq!(start(s, true), Err(KEY_CLASS_REFUSED.into()));
            assert_eq!(start(s, false), Ok(()));
            assert_eq!(field(s, "ai_key_class_conflict"), Value::Null);
            assert_eq!(field(s, "ai_key_needs_class_answer"), false);
            assert_eq!(field(s, "ai_key_refusal"), KEY_CLASS_REFUSED);
        }
        assert!(block_on(s.answer_class("machine-a".into(), ClassAnswer::No)).is_err());
        assert_eq!(
            s.dispatch.approved_entries["machine-a"].answer,
            Some(answer)
        );
    }

    // Bound under the default: only the key's own card may still ask.
    let mut s = rented();
    block_on(s.poc_bind("machine-a")).unwrap();
    for s in [&s, &reopen(&s)] {
        assert_eq!(start(s, true), Ok(()));
        assert_eq!(field(s, "ai_key_class_conflict"), Value::Null);
        assert_eq!(field(s, "ai_key_needs_class_answer"), true);
    }
    assert_eq!(
        block_on(s.answer_class("machine-a".into(), ClassAnswer::No)),
        Err(CLASS_BOUND.into())
    );
}

fn issue_invoice(s: &mut Store<MemoryStorage>, api: &mut Fixture) -> Result<(), String> {
    if s.procurement.as_ref().is_none_or(|p| p.billing.is_none()) {
        let result = block_on(s.procurement_resume(api, false));
        if s.procurement.as_ref().is_none_or(|p| p.billing.is_none()) {
            return result;
        }
    }
    block_on(s.procurement_resume(api, true))
}

fn nanosecond_invoice() -> (Store<MemoryStorage>, Fixture) {
    nanosecond_invoice_from(Fixture::new(false))
}
fn nanosecond_invoice_from(mut api: Fixture) -> (Store<MemoryStorage>, Fixture) {
    let mut s = ready();
    api.invoice_nanoseconds = true;
    approve(&mut s, &mut api);
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    assert_eq!(
        s.procurement.as_ref().unwrap().payment,
        Some(api.payments[0].clone())
    );
    (s, api)
}

fn whole_second_reading(api: &mut Fixture) {
    api.payments[0]["created"] = json!("2026-11-06T14:00:00Z");
    api.payments[0]["expires"] = json!("2026-11-07T14:00:00Z");
}

#[test]
fn provisioning_payment_timestamps_truncate_through_handoff_and_replay() {
    let (mut s, mut api) = nanosecond_invoice();
    let purchase = s.procurement.clone().unwrap();
    whole_second_reading(&mut api);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    assert_eq!(
        s.procurement.as_ref().unwrap().payment,
        Some(api.payments[0].clone())
    );
    api.payments[0]["is_paid"] = json!(true);
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    let mut loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    block_on(loaded.procurement_resume(&mut api, false)).unwrap();
    let accepted = loaded.procurement.as_ref().unwrap();
    assert_eq!(accepted.payment, Some(api.payments[0].clone()));
    assert_eq!(accepted.identity, purchase.identity);
    assert_eq!(accepted.relay_identity, purchase.relay_identity);
    assert_eq!(accepted.machine, purchase.machine);
    assert_eq!(accepted.invoice, purchase.invoice);
    assert_eq!(
        accepted.vm.as_ref().unwrap()["id"],
        purchase.vm.as_ref().unwrap()["id"]
    );
    assert_eq!(
        accepted.payment.as_ref().unwrap()["id"],
        purchase.payment.as_ref().unwrap()["id"]
    );
    assert_eq!(loaded.poc_target("machine-a").unwrap().host, "192.0.2.10");
    assert_eq!(
        loaded.dispatch.approved_entries["machine-a"]
            .approved
            .identity,
        purchase.identity
    );
    assert_eq!(api.count("POST /api/v1/vm"), 1);
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        1
    );
}

#[test]
fn provisioning_payment_timestamps_base_shape_reopens_before_paid_reading() {
    let (s, mut api) = nanosecond_invoice();
    let purchase = s.procurement.clone();
    let mut loaded = reopen(&s);
    assert_eq!(loaded.procurement, purchase);
    whole_second_reading(&mut api);
    api.payments[0]["is_paid"] = json!(true);
    block_on(loaded.procurement_resume(&mut api, false)).unwrap();
    assert_eq!(
        loaded.procurement.as_ref().unwrap().payment,
        Some(api.payments[0].clone())
    );
    assert!(loaded.poc_target("machine-a").is_some());
    assert_eq!(reopen(&loaded).procurement, loaded.procurement);
    assert_eq!(api.count("POST /api/v1/vm"), 1);
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        1
    );
}

#[test]
fn provisioning_payment_timestamps_and_exact_identity_refusals_preserve_saved_state() {
    for (field, value) in [
        ("created", json!("2026-11-06T14:00:01Z")),
        ("expires", json!("2026-11-07T14:00:01Z")),
        ("id", json!("aabc")),
        ("data", json!({"lightning":"lnbc1otherfixtureinvoice"})),
        ("created", json!("not a timestamp")),
        ("expires", json!("not a timestamp")),
    ] {
        let (mut s, mut api) = nanosecond_invoice();
        let saved = s.procurement.clone();
        let files = s.storage.files();
        whole_second_reading(&mut api);
        let mut reading = api.payments[0].clone();
        reading[field] = value;
        if field == "id" || field == "data" || reading[field].as_str().unwrap().ends_with('Z') {
            assert!(protocol::suitable_payment(
                &reading,
                11,
                &api.billing_terms,
                api.clock
            ));
        }
        assert_eq!(
            block_on(s.procurement_commit(s.payment_record(reading, api.now()))).unwrap_err(),
            REFUSED
        );
        assert_eq!(s.procurement, saved, "{field}");
        assert_eq!(s.storage.files(), files, "{field}");
        assert_eq!(reopen(&s).procurement, saved);
    }
}

#[test]
fn provisioning_payment_timestamps_paid_cannot_regress() {
    let (mut s, mut api) = nanosecond_invoice();
    api.payments[0]["is_paid"] = json!(true);
    block_on(s.procurement_commit(s.payment_record(api.payments[0].clone(), api.now()))).unwrap();
    let saved = s.procurement.clone();
    let files = s.storage.files();
    whole_second_reading(&mut api);
    for paid in [json!(false), Value::Null] {
        api.payments[0]["is_paid"] = paid;
        assert_eq!(
            block_on(s.procurement_commit(s.payment_record(api.payments[0].clone(), api.now())))
                .unwrap_err(),
            REFUSED
        );
        assert_eq!(s.procurement, saved);
        assert_eq!(s.storage.files(), files);
    }
    assert_eq!(reopen(&s).procurement, saved);
}

#[test]
fn provisioning_payment_timestamps_expired_unpaid_still_pauses() {
    for elapsed in [0, 1] {
        let (mut s, mut api) = nanosecond_invoice();
        whole_second_reading(&mut api);
        api.clock = timestamp(api.payments[0]["expires"].as_str().unwrap()).unwrap() + elapsed;
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("expired")
        );
        assert_eq!(
            s.procurement.as_ref().unwrap().payment,
            Some(api.payments[0].clone())
        );
        assert!(s.poc_target("machine-a").is_none());
        api.payments[0]["is_paid"] = json!(true);
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert!(s.poc_target("machine-a").is_some());
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
        assert_eq!(reopen(&s).procurement, s.procurement);
    }
}

#[test]
fn provisioning_initial_invoice_subscription_id_does_not_establish_billing() {
    for subscription in [Some(json!(21)), None, Some(Value::Null)] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        let p = s.procurement.as_ref().unwrap();
        assert_eq!(p.vm.as_ref().unwrap()["subscription_id"], 21);
        assert!(p.vm.as_ref().unwrap()["expires"].is_null());
        assert_eq!(p.billing.as_ref().unwrap().terms, api.billing_terms);
        assert!(p.invoice.is_none());
        assert!(api.payments.is_empty());
        match subscription {
            Some(value) => api.machines[0]["subscription_id"] = value,
            None => {
                api.machines[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("subscription_id");
            }
        }
        let before = api.calls.len();
        assert_eq!(
            issue_invoice(&mut s, &mut api).unwrap_err(),
            "Waiting for external payment of the displayed initial invoice; Refresh later."
        );
        let p = s.procurement.as_ref().unwrap();
        assert!(p.invoice.is_some());
        assert!(p.payment.is_some());
        assert!(p.target.is_none());
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
        let calls = &api.calls[before..];
        let position = |route| calls.iter().position(|call| call == route).unwrap();
        assert!(
            position("GET /api/v1/vm/11/payments?limit=100&offset=0")
                < position("GET /api/v1/vm/11/renew?method=lightning&intervals=1")
        );
        assert_eq!(reopen(&s).procurement, s.procurement);
    }
}

#[test]
fn provisioning_initial_invoice_fresh_expiry_prevents_issuance() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    let p = s.procurement.as_ref().unwrap();
    assert!(p.vm.as_ref().unwrap()["expires"].is_null());
    assert_eq!(p.billing.as_ref().unwrap().terms, api.billing_terms);
    assert!(p.invoice.is_none());
    assert!(api.payments.is_empty());
    api.machines[0]["expires"] = json!("2026-12-06T14:00:00Z");
    let before_status = api.count("GET /api/v1/vm/11");
    let before_history = api.count("GET /api/v1/vm/11/payments?limit=100&offset=0");
    assert_eq!(
        issue_invoice(&mut s, &mut api).unwrap_err(),
        "Existing billing evidence prevents initial invoice issuance."
    );
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(
        p.vm.as_ref().unwrap()["expires"],
        api.machines[0]["expires"]
    );
    assert!(p.invoice.is_none());
    assert!(p.payment.is_none());
    assert!(api.payments.is_empty());
    assert_eq!(api.count("GET /api/v1/vm/11"), before_status + 1);
    assert_eq!(
        api.count("GET /api/v1/vm/11/payments?limit=100&offset=0"),
        before_history + 1
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
}

fn history_rows(count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| {
            let mut row = fixtures::payment(11);
            row["id"] = json!(format!("{n:04x}"));
            row
        })
        .collect()
}

fn assert_history_refused(api: &mut Fixture, reason: &str) {
    let mut s = ready();
    approve(&mut s, api);
    // The created machine is adopted on an empty history (B947); the crafted history answers the initial-invoice read.
    api.empty_history_reads = 1;
    assert_eq!(
        block_on(s.procurement_resume(api, true)).unwrap_err(),
        reason
    );
    assert_eq!(api.empty_history_reads, 0, "the adoption read happened");
    let p = s.procurement.as_ref().unwrap();
    assert!(p.payment.is_none());
    assert!(p.invoice.is_none());
    assert!(p.billing.is_none());
    // One adoption read plus exactly one initial-invoice history read.
    assert_eq!(
        api.count("GET /api/v1/vm/11/payments?limit=100&offset=0"),
        2
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_history_empty_array_saves_quote_without_issuance() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        "Review the current initial Lightning quote and explicitly approve issuance for the first approved billing period."
    );
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.billing.as_ref().unwrap().terms, fixtures::billing_terms());
    assert!(p.payment.is_none());
    assert!(p.invoice.is_none());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1"),
        1
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_history_exactly_100_rows_is_incomplete() {
    let mut api = Fixture::new(false);
    api.payments = history_rows(100);
    assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
}

#[test]
fn provisioning_history_101_through_128_rows_is_incomplete() {
    for count in [101, 127, 128] {
        let mut api = Fixture::new(false);
        api.payments = history_rows(count);
        assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
    }
}

#[test]
fn provisioning_history_129_rows_exceeds_array_bound() {
    let mut api = Fixture::new(false);
    api.payments = history_rows(129);
    assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
}

#[test]
fn provisioning_history_nested_pagination_is_refused() {
    let mut api = Fixture::new(false);
    api.history_response = Some(json!({"data":[],"total":0,"limit":100,"offset":0}));
    assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
}

#[test]
fn provisioning_history_other_nonarrays_are_refused() {
    for value in [Value::Null, json!(true), json!(0), json!(""), json!({})] {
        let mut api = Fixture::new(false);
        api.history_response = Some(value);
        assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
    }
}

#[test]
fn provisioning_history_complete_multiple_rows_remain_ambiguous() {
    for count in [2, 99] {
        let mut api = Fixture::new(false);
        api.payments = history_rows(count);
        assert_history_refused(
            &mut api,
            "The provider shows more than one invoice for this machine. This purchase is paused.",
        );
    }
}

#[test]
fn provisioning_history_duplicate_wrong_vm_and_missing_identity_are_refused() {
    for mode in ["duplicate", "wrong_vm", "missing_id", "missing_vm"] {
        let mut api = Fixture::new(false);
        api.payments = history_rows(1);
        match mode {
            "duplicate" => api.payments.push(api.payments[0].clone()),
            "wrong_vm" => api.payments[0]["vm_id"] = json!(12),
            "missing_id" => {
                api.payments[0].as_object_mut().unwrap().remove("id");
            }
            _ => {
                api.payments[0].as_object_mut().unwrap().remove("vm_id");
            }
        }
        if matches!(mode, "wrong_vm" | "missing_vm") {
            // B947 keeps rows naming another (or no) machine as evidence and lets suitability decide: the read is
            // accepted, the row is unusable, and no payment or invoice results.
            assert_history_conflict(&mut api);
        } else {
            assert_history_refused(&mut api, INVOICE_HISTORY_INCOMPLETE);
        }
    }
}

fn assert_history_conflict(api: &mut Fixture) {
    let mut s = ready();
    approve(&mut s, api);
    api.empty_history_reads = 1;
    assert_eq!(
        block_on(s.procurement_resume(api, true)).unwrap_err(),
        INVOICE_TERMS_UNVERIFIED
    );
    assert_eq!(api.empty_history_reads, 0, "the adoption read happened");
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.billing.as_ref().unwrap().terms, fixtures::billing_terms());
    assert!(p.payment.is_none());
    assert!(p.invoice.is_none());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_history_missing_payment_terms_cannot_issue_invoice() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    api.payments.push(fixtures::payment(11));
    api.payments[0].as_object_mut().unwrap().remove("time");
    // The created machine is adopted on an empty history (B947); the incomplete row answers the initial-invoice read.
    api.empty_history_reads = 1;
    assert_eq!(
        block_on(s.procurement_resume(&mut api, true)).unwrap_err(),
        INVOICE_TERMS_UNVERIFIED
    );
    assert_eq!(api.empty_history_reads, 0, "the adoption read happened");
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.billing.as_ref().unwrap().terms, fixtures::billing_terms());
    assert!(p.payment.is_none());
    assert!(p.invoice.is_none());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_replays_the_profile_of_approvals_without_a_profile_revision() {
    let mut current = ready();
    let mut legacy = reopen(&current);
    approve(&mut current, &mut Fixture::new(false));
    let approved = current.procurement.as_ref().unwrap();
    assert_eq!(
        approved.access().revision,
        crate::dispatch::ad_hoc_revision()
    );

    let mut approval = serde_json::to_value(approved).unwrap();
    assert!(
        approval
            .as_object_mut()
            .unwrap()
            .remove("profile_revision")
            .is_some()
    );
    let record = Record::Approved(serde_json::from_value(approval).unwrap());
    block_on(legacy.commit(&Event::Procurement(record))).unwrap();
    let replayed = reopen(&legacy);
    assert_eq!(
        replayed.dispatch.approved_entries["machine-a"]
            .approved
            .access
            .as_ref()
            .unwrap()
            .revision,
        3
    );
}

#[test]
fn provisioning_fixed_and_custom_encrypted_same_identity_handoff_and_replay() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.create_journal = Some(s.storage.clone());
        approve(&mut s, &mut api);
        let identity = s.procurement.as_ref().unwrap().identity.clone();
        let before = s.poc_identity_public_keys("machine-a", &identity).unwrap();
        assert!(s.poc_target("machine-a").is_none());
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        let order_id = api.create_bodies[0]["order_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let groups: Vec<_> = order_id.split('-').collect();
        assert_eq!(
            groups.iter().map(|group| group.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(
            groups
                .iter()
                .flat_map(|group| group.bytes())
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert!(groups[2].starts_with('4'));
        assert!(matches!(groups[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'));
        assert!(
            issue_invoice(&mut s, &mut api)
                .unwrap_err()
                .contains("Waiting for external payment")
        );
        api.payments[0]["is_paid"] = true.into();
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        let mut loaded = reopen(&s);
        assert_eq!(loaded.procurement, s.procurement);
        assert_eq!(
            loaded.procurement.as_ref().unwrap().order_id.as_deref(),
            Some(order_id.as_str())
        );
        block_on(loaded.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
        assert_eq!(loaded.poc_target("machine-a").unwrap().host, "192.0.2.10");
        // The same keys, and the line to install carries this vault's tag.
        let mut keys = loaded.poc_public_keys("machine-a").unwrap();
        let tagged = keys.as_object_mut().unwrap().remove("tagged").unwrap();
        assert_eq!(keys, before);
        assert!(tagged.as_str().unwrap().starts_with(&format!(
            "{} # farseed:device-",
            before["authorized_keys"].as_str().unwrap()
        )));
        assert_eq!(
            loaded.dispatch.approved_entries["machine-a"]
                .approved
                .identity,
            identity
        );
        assert_eq!(
            loaded.dispatch.approved_entries["machine-a"]
                .approved
                .entry
                .cost
                .amount,
            1000000
        );
        assert_eq!(loaded.procurement_view()["auto_renewal_enabled"], true);
        assert_eq!(
            api.count(if custom {
                "POST /api/v1/vm/custom-template"
            } else {
                "POST /api/v1/vm"
            }),
            1
        );
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
        for bytes in s.storage.files().values() {
            assert!(!String::from_utf8_lossy(bytes).contains("192.0.2.10"));
        }
        assert!(block_on(loaded.poc_bind("machine-a")).is_ok());
        assert!(
            loaded.dispatch.check_installation("machine-a").is_err(),
            "ordinary declaration remains necessary"
        );
    }
}
#[test]
fn provisioning_lost_create_and_invoice_reconcile_without_resend() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.lose_create = true;
    approve(&mut s, &mut api);
    let order_message = "The outcome of your machine order is unknown. The page asks the browser to send one request per attempt. Press “Check the order again” to see if your order went through.";
    let invoice_message = "The outcome of your invoice request is unknown. The page asks the browser to send one request per attempt. Press “Check the order again” to see if your invoice is ready.";
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        order_message
    );
    let mut s = reopen(&s);
    assert_eq!(s.procurement_view()["confirmation_message"], order_message);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert_eq!(s.procurement_view()["phase"], "initial_invoice");
    assert!(s.procurement_view()["payment"].is_null());
    assert!(s.procurement_view()["confirmation_message"].is_null());
    api.lose_invoice = true;
    assert_eq!(
        issue_invoice(&mut s, &mut api).unwrap_err(),
        invoice_message
    );
    let mut s = reopen(&s);
    assert_eq!(
        s.procurement_view()["confirmation_message"],
        invoice_message
    );
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("external payment")
    );
    assert_eq!(s.procurement_view()["vm_id"], 11);
    assert_eq!(
        s.procurement_view()["payment"]["id"],
        fixtures::FIXTURE_PAYMENT_ID
    );
    assert_eq!(api.count("POST /api/v1/vm"), 1);
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        1
    );
}
#[test]
fn provisioning_unknown_create_stays_read_only_across_reload_and_empty_conflicting_multiple_evidence()
 {
    for mode in ["empty", "incomplete", "conflicting", "multiple"] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        let order_id = s.procurement.as_ref().unwrap().order_id.clone().unwrap();
        match mode {
            "empty" => api.machines.clear(),
            "incomplete" => {
                api.machines[0].as_object_mut().unwrap().remove("ssh_key");
            }
            "conflicting" => api.machines[0]["image"]["id"] = 999.into(),
            _ => {
                let mut spare = fixtures::vm(&fixtures::selection(false), 12);
                spare["expires"] = json!("2026-12-06T14:00:00Z");
                api.machines.push(spare);
            }
        }
        let mut s = reopen(&s);
        let before = api.calls.len();
        // Resume and checking the order again use the same read-only path here.
        for _ in 0..2 {
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        }
        assert_eq!(
            api.calls[before..]
                .iter()
                .filter(|call| *call == "GET /api/v1/vm")
                .count(),
            2
        );
        assert!(api.calls[before..].iter().all(|call| matches!(
            call.as_str(),
            "GET /api/v1/vm"
                | "GET /api/v1/vm/11"
                | "GET /api/v1/vm/12"
                | "GET /api/v1/vm/11/payments?limit=100&offset=0"
                | "GET /api/v1/vm/12/payments?limit=100&offset=0"
        )));
        assert_eq!(api.count("POST /api/v1/vm"), 1);
        assert_eq!(
            s.procurement.as_ref().unwrap().order_id.as_deref(),
            Some(order_id.as_str())
        );
        assert!(s.procurement.as_ref().unwrap().vm.is_none());
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            match mode {
                "empty" | "incomplete" => vec![],
                "multiple" => vec![11, 12],
                _ => vec![11],
            }
        );
        assert!(
            block_on(s.procurement_select(
                &mut api,
                Choice {
                    offer_id: 1.into(),
                    image_id: 3.into(),
                    resources: None
                }
            ))
            .is_err()
        );
    }
}
#[test]
fn provisioning_registration_uncertainty_never_inserts_or_creates_again() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.lose_registration = true;
    approve(&mut s, &mut api);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    let mut s = reopen(&s);
    let error = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
    assert_eq!(api.count("POST /api/v1/ssh-key"), 1);
    assert!(error.contains("no public-key material"));
    assert_eq!(api.count("POST /api/v1/vm"), 0);
}
#[test]
fn provisioning_expired_invoice_and_empty_publication_preserve_identities() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(issue_invoice(&mut s, &mut api).is_err());
    api.clock += 2 * 86400;
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("expired")
    );
    api.clock -= 2 * 86400;
    api.payments[0]["is_paid"] = true.into();
    api.machines[0]["host_ssh_keys"] = json!([]);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("published host key")
    );
    assert!(s.poc_target("machine-a").is_none());
    api.machines[0]["host_ssh_keys"] = json!(fixtures::publications(false));
    let mut s = reopen(&s);
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    assert_eq!(s.procurement_view()["vm_id"], 11);
    assert_eq!(api.count("POST /api/v1/vm"), 1);
}

#[test]
fn provisioning_pre_send_gap_and_uncertain_identity_appends_never_create_twice() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    block_on(s.procurement_commit(Record::RegistrationSent)).unwrap();
    block_on(s.procurement_commit(Record::Registered(
        json!({"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"}),
    )))
    .unwrap();
    let legacy: Record = serde_json::from_value(json!({
        "create_sent": {"before": [], "started": api.now()}
    }))
    .unwrap();
    block_on(s.procurement_commit(legacy)).unwrap();
    let mut loaded = reopen(&s);
    let purchase = loaded.procurement.as_ref().unwrap();
    assert!(purchase.create.is_some());
    assert!(purchase.order_id.is_none());
    assert_eq!(loaded.procurement_view()["phase"], "create_uncertain");
    assert_eq!(loaded.procurement, s.procurement);
    let before = api.calls.len();
    for _ in 0..2 {
        assert_eq!(
            block_on(loaded.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
    }
    assert_eq!(&api.calls[before..], ["GET /api/v1/vm", "GET /api/v1/vm"]);
    api.machines.push(fixtures::vm(&api.current_selection, 11));
    assert!(
        block_on(loaded.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    let reconciled = reopen(&loaded);
    assert_eq!(reconciled.procurement_view()["vm_id"], 11);
    assert!(reconciled.procurement.as_ref().unwrap().order_id.is_none());
    assert_eq!(api.count("POST /api/v1/vm"), 0);
    for fault in [Fault::Fail(1), Fault::LandThenFail(3)] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        api.fault_after = Some(("POST /api/v1/vm".into(), s.storage.clone(), fault));
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        let mut loaded = reopen(&s);
        assert!(
            block_on(loaded.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        assert_eq!(api.count("POST /api/v1/vm"), 1);
        assert_eq!(loaded.procurement_view()["vm_id"], 11);
    }
}

#[test]
fn provisioning_create_and_invoice_intent_failures_send_no_effect() {
    for route in [
        "GET /api/v1/vm",
        "GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1",
    ] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        if route.contains("renew/quote") {
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        }
        // An unchanged quote is the final read before the initial invoice intent.
        api.fault_after = Some((route.into(), s.storage.clone(), Fault::Fail(1)));
        assert!(issue_invoice(&mut s, &mut api).is_err());
        assert!(
            api.fault_after.is_none(),
            "The intended response must arm the append fault"
        );
        assert_eq!(
            api.count("POST /api/v1/vm"),
            usize::from(route.contains("renew/quote"))
        );
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            0
        );
    }
}
#[test]
fn provisioning_failed_intent_write_sends_nothing_and_account_cannot_change() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    api.account = "b".repeat(64);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("recorded provider account does not match")
    );
    assert_eq!(api.count("POST /api/v1/ssh-key"), 0);
    api.account = "a".repeat(64);
    s.storage.fault(Fault::Fail(1));
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    assert_eq!(api.count("POST /api/v1/ssh-key"), 0);
}

#[test]
fn provisioning_fresh_store_preserves_report_shape_until_selection() {
    let s = ready();
    let mut local = Local::new(s.storage.clone(), Fixed);
    block_on(local.open());
    block_on(local.unlock(pass()));
    assert!(local.report(None).get("procurement").is_none());
    assert!(local.inspect().get("procurement").is_none());
    local.store().unwrap().provider_origin = FIXTURE_ORIGIN.into();
    let mut api = Fixture::new(false);
    block_on(local.store().unwrap().procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    assert!(local.report(None)["procurement"]["selection"].is_object());
}

fn approval() -> Approval {
    Approval {
        vendor: Vendor::Lnvps,
        origin: FIXTURE_ORIGIN.into(),
        machine: "machine-a".into(),
        relay: "wss://relay.invalid/".into(),
        class_answer: Some(ClassAnswer::No),
        approve_charge: true,
        approve_maintained_access: true,
    }
}

#[test]
fn provisioning_relay_approval_uses_the_saved_paid_locator() {
    let mut store = ready();
    let mut api = Fixture::new(false);
    block_on(store.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    for relay in ["wss://relay.invalid:0/", "wss://[2001:db8::1]:8443/"] {
        let approval = Approval {
            relay: relay.into(),
            ..approval()
        };
        assert!(
            block_on(store.procurement_approve(&mut api, approval)).is_err(),
            "{relay}"
        );
    }

    let relay = "wss://[2001:db8::1]:8443/";
    let terms = crate::allocation::PaidTerms {
        operator: "Example relay".into(),
        price_sat: 100,
        length_secs: 86400,
        max_destinations: 1,
    };
    block_on(store.reserve_paid_pass(relay, &terms)).unwrap();
    let approval = Approval {
        relay: relay.into(),
        ..approval()
    };
    block_on(store.procurement_approve(&mut api, approval)).unwrap();
    assert_eq!(store.procurement.as_ref().unwrap().relay, relay);
}

#[test]
fn provisioning_delayed_fixed_and_custom_terms_require_same_identity_reapproval_across_reload() {
    for custom in [false, true] {
        for reload in [false, true] {
            for change in ["price", "resources"] {
                let mut s = ready();
                let mut api = Fixture::new(custom);
                approve(&mut s, &mut api);
                let original = s.procurement.clone().unwrap();
                let public = s
                    .poc_identity_public_keys(&original.machine, &original.identity)
                    .unwrap();
                if change == "price" {
                    api.current_selection.charge.amount *= 2;
                    if !custom {
                        api.current_selection.offer["cost_plan"]["amount"] =
                            api.current_selection.charge.amount.into();
                    }
                } else if custom {
                    api.current_selection.offer["max_cpu"] = json!(9);
                } else {
                    api.current_selection.offer["cpu"] = json!(2);
                }
                if reload {
                    s = reopen(&s);
                }
                assert!(
                    block_on(s.procurement_resume(&mut api, false))
                        .unwrap_err()
                        .contains("review and approve")
                );
                assert_eq!(api.count("POST /api/v1/vm"), 0);
                assert_eq!(api.count("POST /api/v1/vm/custom-template"), 0);
                assert_eq!(api.count("POST /api/v1/ssh-key"), 1);
                assert!(s.procurement.as_ref().unwrap().create.is_none());
                assert_eq!(s.procurement.as_ref().unwrap().selected, original.selected);
                assert_eq!(s.procurement_view()["phase"], "terms_changed");
                let pending = s
                    .procurement
                    .as_ref()
                    .unwrap()
                    .pending_selection
                    .clone()
                    .unwrap();
                let mut s = reopen(&s);
                assert_eq!(
                    s.procurement.as_ref().unwrap().pending_selection.as_ref(),
                    Some(&pending)
                );
                assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
                let mut changed_identity = approval();
                changed_identity.machine = "machine-b".into();
                assert!(block_on(s.procurement_approve(&mut api, changed_identity)).is_err());
                let mut missing_consent = approval();
                missing_consent.approve_charge = false;
                assert!(block_on(s.procurement_approve(&mut api, missing_consent)).is_err());
                block_on(s.procurement_approve(&mut api, approval())).unwrap();
                let renewed = s.procurement.as_ref().unwrap();
                assert_eq!(renewed.identity, original.identity);
                assert_eq!(renewed.relay_identity, original.relay_identity);
                assert_eq!(renewed.account, original.account);
                assert_eq!(renewed.selected, pending);
                assert!(renewed.pending_selection.is_none());
                assert_eq!(
                    s.poc_identity_public_keys(&original.machine, &original.identity)
                        .unwrap(),
                    public
                );
                assert_eq!(s.dispatch.approved_entries.len(), 1);
                assert_eq!(
                    s.dispatch.approved_entries["machine-a"]
                        .approved
                        .entry
                        .cost
                        .amount,
                    api.current_selection.charge.amount
                );
                let mut s = reopen(&s);
                assert!(
                    block_on(s.procurement_resume(&mut api, false))
                        .unwrap_err()
                        .contains("initial Lightning")
                );
                assert_eq!(api.count("POST /api/v1/ssh-key"), 1);
                assert_eq!(
                    api.count(if custom {
                        "POST /api/v1/vm/custom-template"
                    } else {
                        "POST /api/v1/vm"
                    }),
                    1
                );
                assert_eq!(s.procurement.as_ref().unwrap().identity, original.identity);
            }
        }
    }
}

#[test]
fn provisioning_unavailable_terms_never_create_and_pending_approval_is_checked_again() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    api.fail_catalogue = true;
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    assert!(s.procurement.as_ref().unwrap().create.is_none());
    assert_eq!(api.count("POST /api/v1/vm"), 0);
    api.fail_catalogue = false;
    api.current_selection.offer["cpu"] = json!(2);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    api.current_selection.offer["cpu"] = json!(3);
    assert!(
        block_on(s.procurement_approve(&mut api, approval()))
            .unwrap_err()
            .contains("review and approve")
    );
    assert_eq!(s.procurement.as_ref().unwrap().selected.offer["cpu"], 1);
    assert_eq!(s.procurement_view()["selection"]["offer"]["cpu"], 3);
    assert_eq!(api.count("POST /api/v1/vm"), 0);
    let pending = s
        .procurement
        .as_ref()
        .unwrap()
        .pending_selection
        .clone()
        .unwrap();
    assert!(
        s.procurement_projection(&Record::CreateSent(Create {
            before: vec![],
            started: api.clock
        }))
        .is_err()
    );
    let mut loaded = reopen(&s);
    block_on(loaded.procurement_approve(&mut api, approval())).unwrap();
    assert_eq!(loaded.procurement.as_ref().unwrap().selected, pending);
}

#[test]
fn provisioning_reapproval_and_reselection_cannot_reset_uncertain_create() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    api.lose_create = true;
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    let original = s.procurement.clone().unwrap();
    api.machines.clear();
    let mut selected = original.selected.clone();
    selected.charge.amount *= 2;
    selected.offer["cost_plan"]["amount"] = selected.charge.amount.into();
    for _ in 0..2 {
        let mut loaded = reopen(&s);
        assert!(block_on(loaded.procurement_approve(&mut api, approval())).is_err());
        assert!(
            block_on(loaded.procurement_select(
                &mut api,
                Choice {
                    offer_id: 1.into(),
                    image_id: 3.into(),
                    resources: None
                }
            ))
            .is_err()
        );
        assert!(
            loaded
                .procurement_projection(&Record::TermsChanged(selected.clone()))
                .is_err()
        );
        assert!(
            loaded
                .procurement_projection(&Record::Reapproved {
                    selected: selected.clone(),
                    approved_at: api.clock
                })
                .is_err()
        );
        assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
        assert_eq!(loaded.procurement, Some(original.clone()));
        s = loaded;
    }
    assert_eq!(api.count("POST /api/v1/vm"), 1);
}

#[test]
fn provisioning_image_statistic_drift_survives_association_reconciliation_observation_and_replay() {
    for lost in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        api.current_selection.image["popularity"] = json!(0.1001);
        api.returned_popularity = Some(0.1002);
        api.lose_create = lost;
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        let mut s = reopen(&s);
        if lost {
            assert!(
                block_on(s.procurement_resume(&mut api, false))
                    .unwrap_err()
                    .contains("initial Lightning")
            );
        }
        assert_eq!(s.procurement_view()["vm_id"], 11);
        assert!(issue_invoice(&mut s, &mut api).is_err());
        api.payments[0]["is_paid"] = json!(true);
        api.machines[0]["image"]["popularity"] = json!(0.1003);
        let good = api.machines[0].clone();
        api.machines[0]["image"]["version"] = json!("different");
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert!(s.poc_target("machine-a").is_none());
        api.machines[0] = good;
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        let loaded = reopen(&s);
        assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
        assert_eq!(api.count("POST /api/v1/vm"), 1);
    }
}

#[test]
fn provisioning_multiple_incomplete_and_conflicting_invoice_evidence_never_reissues() {
    for mode in ["multiple", "incomplete", "conflicting", "empty"] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        api.lose_invoice = true;
        assert!(issue_invoice(&mut s, &mut api).is_err());
        let original = s.procurement.clone().unwrap();
        let reason = match mode {
            "multiple" => {
                let mut second = api.payments[0].clone();
                second["id"] = json!("aabc");
                api.payments.push(second);
                // Matching row fields alone cannot use two opaque wallet strings safely.
                INVOICE_TERMS_UNVERIFIED
            }
            "incomplete" => {
                api.payments[0].as_object_mut().unwrap().remove("time");
                INVOICE_TERMS_UNVERIFIED
            }
            "conflicting" => {
                api.payments[0]["amount"] = json!(2);
                INVOICE_TERMS_UNVERIFIED
            }
            _ => {
                api.payments.clear();
                INVOICE_CONFIRMATION_MISSING
            }
        };
        for _ in 0..2 {
            let mut loaded = reopen(&s);
            assert_eq!(issue_invoice(&mut loaded, &mut api).unwrap_err(), reason);
            let p = loaded.procurement.as_ref().unwrap();
            assert_eq!(p.invoice, original.invoice);
            assert_eq!(p.vm, original.vm);
            assert_eq!(p.billing, original.billing);
            assert!(p.payment.is_none());
            assert_eq!(
                p.invoice_history_ids,
                api.payments
                    .iter()
                    .map(|row| row["id"].as_str().unwrap().to_owned())
                    .collect()
            );
            s = loaded;
        }
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
        assert_eq!(api.count("POST /api/v1/vm"), 1);
    }
}

#[test]
fn provisioning_invalidated_custom_resources_can_be_reselected_on_the_same_purchase() {
    let mut s = ready();
    let mut api = Fixture::new(true);
    approve(&mut s, &mut api);
    let original = s.procurement.clone().unwrap();
    api.current_selection.offer["min_cpu"] = json!(3);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 0);
    let mut resources = fixtures::custom_resources();
    resources["cpu"] = json!(3);
    api.current_selection.resources = Some(resources.clone());
    block_on(s.procurement_select(
        &mut api,
        Choice {
            offer_id: 2.into(),
            image_id: 3.into(),
            resources: Some(resources),
        },
    ))
    .unwrap();
    let mut s = reopen(&s);
    block_on(s.procurement_approve(&mut api, approval())).unwrap();
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert_eq!(s.procurement.as_ref().unwrap().identity, original.identity);
    assert_eq!(
        s.procurement.as_ref().unwrap().relay_identity,
        original.relay_identity
    );
    assert_eq!(api.count("POST /api/v1/ssh-key"), 1);
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
}

#[test]
fn provisioning_returned_registration_and_payment_append_uncertainty_preserves_no_retry() {
    for route in [
        "POST /api/v1/ssh-key",
        "GET /api/v1/vm/11/renew?method=lightning&intervals=1",
    ] {
        for fault in [Fault::Fail(1), Fault::LandThenFail(3)] {
            let landed = matches!(fault, Fault::LandThenFail(_));
            let mut s = ready();
            let mut api = Fixture::new(false);
            approve(&mut s, &mut api);
            if route.contains("renew") {
                assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            }
            api.fault_after = Some((route.into(), s.storage.clone(), fault));
            assert!(issue_invoice(&mut s, &mut api).is_err());
            let mut loaded = reopen(&s);
            if route.contains("renew") {
                assert!(
                    issue_invoice(&mut loaded, &mut api)
                        .unwrap_err()
                        .contains("external payment")
                );
                assert_eq!(
                    loaded.procurement_view()["payment"]["id"],
                    fixtures::FIXTURE_PAYMENT_ID
                );
            } else {
                let result = block_on(loaded.procurement_resume(&mut api, false)).unwrap_err();
                if landed {
                    assert!(result.contains("initial Lightning"));
                } else {
                    assert!(result.contains("no public-key material"));
                }
            }
            assert_eq!(api.count(route), 1);
            assert!(api.count("POST /api/v1/vm") <= 1);
        }
    }
}

#[test]
fn provisioning_invoice_pre_send_gap_replays_without_issuance() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    block_on(s.procurement_commit(Record::InvoiceSent(Invoice {
        before: vec![],
        started: api.clock,
    })))
    .unwrap();
    let mut expected = s.procurement.clone().unwrap();
    expected.invoice_history_at_ms = Some(api.now_millis());
    let mut loaded = reopen(&s);
    for _ in 0..2 {
        assert_eq!(
            issue_invoice(&mut loaded, &mut api).unwrap_err(),
            INVOICE_CONFIRMATION_MISSING
        );
    }
    assert_eq!(loaded.procurement.as_ref(), Some(&expected));
    assert_eq!(reopen(&loaded).procurement.as_ref(), Some(&expected));
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
}

#[test]
fn provisioning_associated_vm_and_payment_identities_are_immutable_after_replay() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(issue_invoice(&mut s, &mut api).is_err());
    let loaded = reopen(&s);
    let p = loaded.procurement.as_ref().unwrap();
    let mut other_vm = p.vm.clone().unwrap();
    other_vm["id"] = json!(12);
    assert!(
        loaded
            .procurement_projection(&Record::Associated(other_vm.clone()))
            .is_err()
    );
    assert!(
        loaded
            .procurement_projection(&Record::Observation(other_vm))
            .is_err()
    );
    let mut other_payment = p.payment.clone().unwrap();
    other_payment["id"] = json!("aabc");
    assert!(
        loaded
            .procurement_projection(&s.payment_record(other_payment, api.now()))
            .is_err()
    );
    let mut other_creation = p.vm.clone().unwrap();
    other_creation["created"] = json!("2026-11-06T14:00:01Z");
    assert!(
        loaded
            .procurement_projection(&Record::Observation(other_creation))
            .is_err()
    );
    assert_eq!(loaded.procurement, s.procurement);
}

fn handoff(p: &Purchase) -> Record {
    let vm = p.vm.as_ref().unwrap();
    let (key, pin) = protocol::published_pin(vm).unwrap();
    Record::Handoff {
        target: TargetRecord {
            machine: p.machine.clone(),
            relay: p.relay.clone(),
            profile: "v1".into(),
            host: protocol::allocated_ipv4(vm).unwrap(),
            port: 22,
            user: "arch".into(),
            elevation: crate::jobs::Elevation::SudoNoninteractive,
            pin,
        },
        publication: json!({"origin":p.origin,"vm_id":vm["id"],"created":vm["created"],"selected_key":key,"host_ssh_keys":vm["host_ssh_keys"]}),
    }
}

#[test]
fn provisioning_unpaid_unknown_payment_and_boot_cannot_handoff_or_overwrite_a_target() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(issue_invoice(&mut s, &mut api).is_err());
    let loaded = reopen(&s);
    assert!(
        loaded
            .procurement_projection(&handoff(loaded.procurement.as_ref().unwrap()))
            .is_err()
    );
    assert!(loaded.poc_target("machine-a").is_none());
    for paid in [json!(null), json!(false)] {
        api.payments[0]["is_paid"] = paid;
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert!(s.poc_target("machine-a").is_none());
    }
    api.payments[0]["is_paid"] = json!(true);
    for state in [json!(null), json!("starting"), json!("unknown")] {
        api.machines[0]["status"]["state"] = state;
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("boot readiness")
        );
        assert!(s.poc_target("machine-a").is_none());
        let loaded = reopen(&s);
        assert!(
            loaded
                .procurement_projection(&handoff(loaded.procurement.as_ref().unwrap()))
                .is_err()
        );
    }
    api.machines[0]["status"]["state"] = json!("running");
    block_on(s.procurement_commit(Record::Observation(api.machines[0].clone()))).unwrap();
    let mut conflict = handoff(s.procurement.as_ref().unwrap());
    if let Record::Handoff { target, .. } = &mut conflict {
        target.pin = format!("SHA256:{}", "A".repeat(43));
    }
    assert!(s.procurement_projection(&conflict).is_err());
    let mut foreign = handoff(s.procurement.as_ref().unwrap());
    if let Record::Handoff { publication, .. } = &mut foreign {
        publication["vm_id"] = json!(12);
    }
    assert!(s.procurement_projection(&foreign).is_err());
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    let target = s.poc_target("machine-a").cloned();
    let original = s.procurement.clone();
    let mut changed_address = api.machines[0].clone();
    changed_address["ip_assignments"][0]["ip"] = json!("192.0.2.11/24");
    assert!(
        s.procurement_projection(&Record::Observation(changed_address))
            .is_err()
    );
    assert!(
        s.procurement_projection(&handoff(s.procurement.as_ref().unwrap()))
            .is_err()
    );
    assert_eq!(s.poc_target("machine-a").cloned(), target);
    assert_eq!(s.procurement, original);
    assert_eq!(reopen(&s).poc_target("machine-a").cloned(), target);
}

#[test]
fn poc_targets_existing_machine_coexists_with_purchase_without_name_collision() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    let target = TargetRecord {
        machine: "existing".into(),
        relay: "wss://relay.invalid/".into(),
        profile: "v1".into(),
        host: "192.0.2.9".into(),
        port: 22,
        user: "arch".into(),
        elevation: crate::jobs::Elevation::SudoNoninteractive,
        pin: fixtures::publications(false)[0]["fingerprint_sha256"]
            .as_str()
            .unwrap()
            .into(),
    };
    block_on(s.poc_enroll(super::super::poc_targets::Enrollment {
        target: target.clone(),
        approve_existing: true,
        class_answer: Some(ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }))
    .unwrap();
    let original_approval = s.dispatch.entry_setup_approval("existing");
    let mut loaded = reopen(&s);
    loaded.provider_origin = FIXTURE_ORIGIN.into();
    block_on(loaded.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    let mut collision = approval();
    collision.machine = "existing".into();
    assert!(block_on(loaded.procurement_approve(&mut api, collision)).is_err());
    assert!(loaded.procurement.is_none());
    assert_eq!(api.count("POST /api/v1/vm"), 0);
    block_on(loaded.procurement_approve(&mut api, approval())).unwrap();
    let mut another = target.clone();
    another.machine = "another".into();
    block_on(loaded.poc_enroll(super::super::poc_targets::Enrollment {
        target: another.clone(),
        approve_existing: true,
        class_answer: Some(ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }))
    .unwrap();
    assert!(issue_invoice(&mut loaded, &mut api).is_err());
    api.payments[0]["is_paid"] = true.into();
    block_on(loaded.procurement_resume(&mut api, false)).unwrap();
    let loaded = reopen(&loaded);
    assert!(loaded.poc_target("machine-a").is_some());
    assert_eq!(loaded.poc_target("existing"), Some(&target));
    assert_eq!(loaded.poc_target("another"), Some(&another));
    assert_eq!(
        loaded.dispatch.entry_setup_approval("existing"),
        original_approval
    );
    assert_ne!(
        loaded.dispatch.entry_setup_approval("machine-a"),
        original_approval
    );
}

#[test]
fn provisioning_cpu_constraints_gate_direct_lost_create_observation_and_replay() {
    for custom in [false, true] {
        for mode in ["direct", "lost", "later"] {
            for (field, bad) in [
                ("cpu_arch", json!(null)),
                ("cpu_arch", json!("arm64")),
                ("cpu_mfg", json!(null)),
                ("cpu_mfg", json!("amd")),
                ("cpu_features", json!(null)),
                ("cpu_features", json!(["AES"])),
            ] {
                let mut s = ready();
                let mut api = Fixture::new(custom);
                api.current_selection.offer["cpu_mfg"] = json!("intel");
                api.current_selection.offer["cpu_features"] = json!(["AES", "AVX2"]);
                approve(&mut s, &mut api);
                let original_identity = s.procurement.as_ref().unwrap().identity.clone();
                let pointer = format!("/template/{field}");
                if mode != "later" {
                    api.vm_change = Some((pointer.clone(), bad.clone()));
                }
                api.lose_create = mode == "lost";
                assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
                if mode == "later" {
                    assert!(issue_invoice(&mut s, &mut api).is_err());
                    api.payments[0]["is_paid"] = json!(true);
                    *api.machines[0].pointer_mut(&pointer).unwrap() = bad;
                }
                let mut loaded = reopen(&s);
                assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
                assert!(loaded.poc_target("machine-a").is_none());
                assert_eq!(
                    loaded.procurement.as_ref().unwrap().identity,
                    original_identity
                );
                assert_eq!(
                    api.count(if custom {
                        "POST /api/v1/vm/custom-template"
                    } else {
                        "POST /api/v1/vm"
                    }),
                    1
                );
                if mode == "later" {
                    assert_eq!(loaded.procurement_view()["vm_id"], 11);
                    let mut good = api.machines[0].clone();
                    for (field, value) in [
                        ("cpu_arch", json!("x86_64")),
                        ("cpu_mfg", json!("INTEL")),
                        ("cpu_features", json!(["avx2", "AES", "FMA"])),
                    ] {
                        good["template"][field] = value;
                    }
                    api.machines[0] = good;
                    block_on(loaded.procurement_resume(&mut api, false)).unwrap();
                    assert!(reopen(&loaded).poc_target("machine-a").is_some());
                } else {
                    assert!(loaded.procurement.as_ref().unwrap().vm.is_none());
                }
            }
        }
    }
}

#[test]
fn provisioning_documented_clock_skew_survives_direct_reconciliation_readiness_and_replay() {
    for custom in [false, true] {
        for lost in [false, true] {
            for skew in [-60i64, -2, 2, 60] {
                let mut s = ready();
                let mut api = Fixture::new(custom);
                api.clock = api.clock.checked_add_signed(skew).unwrap();
                approve(&mut s, &mut api);
                api.lose_create = lost;
                assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
                let mut loaded = reopen(&s);
                assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
                assert_eq!(loaded.procurement_view()["vm_id"], 11);
                assert!(issue_invoice(&mut loaded, &mut api).is_err());
                api.payments[0]["is_paid"] = json!(true);
                block_on(loaded.procurement_resume(&mut api, false)).unwrap();
                assert!(reopen(&loaded).poc_target("machine-a").is_some());
                assert_eq!(
                    api.count(if custom {
                        "POST /api/v1/vm/custom-template"
                    } else {
                        "POST /api/v1/vm"
                    }),
                    1
                );
            }
        }
    }
}

#[test]
fn provisioning_outside_clock_evidence_preserves_uncertain_intent_without_resend() {
    for lost in [false, true] {
        for skew in [-121i64, 61] {
            let mut s = ready();
            let mut api = Fixture::new(false);
            api.clock = api.clock.checked_add_signed(skew).unwrap();
            approve(&mut s, &mut api);
            api.lose_create = lost;
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            let mut expected = s.procurement.clone().unwrap();
            let mut loaded = reopen(&s);
            for _ in 0..2 {
                assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
            }
            expected.unverified_machines = vec![11.into()];
            assert_eq!(loaded.procurement.as_ref(), Some(&expected));
            assert_eq!(reopen(&loaded).procurement.as_ref(), Some(&expected));
            assert!(loaded.procurement.as_ref().unwrap().vm.is_none());
            assert_eq!(api.count("POST /api/v1/vm"), 1);
        }
    }
}

#[test]
fn provisioning_fiat_plan_uses_authoritative_lightning_quote_and_provider_period() {
    for currency in ["EUR", "USD"] {
        let mut s = ready();
        let mut api = Fixture::new(true);
        api.current_selection.charge.currency = currency.into();
        api.current_selection.charge.amount = 1500;
        api.billing_terms.time = 2678400;
        api.billing_terms.amount = 2345678;
        approve(&mut s, &mut api);
        assert!(
            block_on(s.procurement_resume(&mut api, true))
                .unwrap_err()
                .contains("Review the current initial Lightning quote")
        );
        assert!(s.procurement.as_ref().unwrap().invoice.is_none());
        let billing = s.procurement.as_ref().unwrap().billing.clone().unwrap();
        assert_eq!(billing.terms.time, 2678400);
        assert_eq!(billing.terms.currency, "BTC");
        let mut loaded = reopen(&s);
        assert!(
            block_on(loaded.procurement_resume(&mut api, true))
                .unwrap_err()
                .contains("external payment")
        );
        assert_eq!(loaded.procurement.as_ref().unwrap().billing, Some(billing));
        assert_eq!(
            loaded
                .procurement
                .as_ref()
                .unwrap()
                .selected
                .charge
                .currency,
            currency
        );
        api.payments[0]["is_paid"] = json!(true);
        block_on(loaded.procurement_resume(&mut api, false)).unwrap();
        assert!(reopen(&loaded).poc_target("machine-a").is_some());
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
    }
}

#[test]
fn provisioning_changed_or_unavailable_initial_quote_requires_review_and_never_resets_sent_invoice()
{
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    let original = s.procurement.as_ref().unwrap().billing.clone().unwrap();
    api.billing_terms.amount += 1;
    api.billing_terms.tax += 1;
    api.billing_terms.processing_fee += 1;
    api.billing_terms.time += 86400;
    assert!(
        block_on(s.procurement_resume(&mut api, true))
            .unwrap_err()
            .contains("Review the current initial Lightning quote")
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert!(s.procurement.as_ref().unwrap().billing.as_ref() != Some(&original));
    let mut loaded = reopen(&s);
    api.fail_quote = true;
    assert!(block_on(loaded.procurement_resume(&mut api, true)).is_err());
    assert!(loaded.procurement.as_ref().unwrap().invoice.is_none());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    api.fail_quote = false;
    api.lose_invoice = true;
    assert!(block_on(loaded.procurement_resume(&mut api, true)).is_err());
    let saved = loaded
        .procurement
        .as_ref()
        .unwrap()
        .billing
        .clone()
        .unwrap();
    let mut sent_replacement = saved.clone();
    sent_replacement.terms.amount += 1;
    assert!(
        loaded
            .procurement_projection(&Record::BillingQuoted(sent_replacement))
            .is_err()
    );
    let quotes = api.count("GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1");
    api.billing_terms.amount += 99;
    let mut loaded = reopen(&loaded);
    assert!(
        block_on(loaded.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("external payment")
    );
    assert_eq!(
        loaded.procurement.as_ref().unwrap().billing,
        Some(saved.clone())
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1"),
        quotes
    );
    let mut replacement = saved;
    replacement.terms.amount += 1;
    assert!(
        loaded
            .procurement_projection(&Record::BillingQuoted(replacement))
            .is_err()
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        1
    );
}

#[test]
fn provisioning_existing_paid_or_unpaid_initial_history_reuses_authoritative_quote_without_issuance()
 {
    for paid in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        api.fault_after = Some((
            "GET /api/v1/vm/11/payments?limit=100&offset=0".into(),
            s.storage.clone(),
            Fault::LandThenFail(3),
        ));
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        let mut loaded = reopen(&s);
        assert_eq!(loaded.procurement_view()["vm_id"], 11);
        assert!(loaded.procurement_view()["billing"].is_null());
        let mut payment = fixtures::payment(11);
        payment["is_paid"] = json!(paid);
        api.payments.push(payment);
        let result = block_on(loaded.procurement_resume(&mut api, false));
        assert_eq!(
            loaded.procurement_view()["payment"]["id"],
            fixtures::FIXTURE_PAYMENT_ID
        );
        if paid {
            result.unwrap();
            assert!(loaded.poc_target("machine-a").is_some());
        } else {
            assert!(result.unwrap_err().contains("external payment"));
        }
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            0
        );
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1"),
            1
        );
    }
}

#[test]
fn provisioning_billing_intent_requires_saved_terms_and_failed_quote_append_sends_no_invoice() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    api.fault_after = Some((
        "GET /api/v1/vm/11/payments?limit=100&offset=0".into(),
        s.storage.clone(),
        Fault::LandThenFail(3),
    ));
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    let mut loaded = reopen(&s);
    assert!(loaded.procurement.as_ref().unwrap().vm.is_some());
    assert!(loaded.procurement.as_ref().unwrap().billing.is_none());
    assert!(
        loaded
            .procurement_projection(&Record::BillingQuoted(Billing {
                vm_id: 12.into(),
                terms: fixtures::billing_terms()
            }))
            .is_err()
    );
    assert!(
        loaded
            .procurement_projection(&Record::InvoiceSent(Invoice {
                before: vec![],
                started: api.clock
            }))
            .is_err()
    );
    api.fault_after = Some((
        "GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1".into(),
        loaded.storage.clone(),
        Fault::Fail(1),
    ));
    assert!(block_on(loaded.procurement_resume(&mut api, true)).is_err());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    let mut loaded = reopen(&loaded);
    assert!(loaded.procurement.as_ref().unwrap().billing.is_none());
    assert!(
        block_on(loaded.procurement_resume(&mut api, true))
            .unwrap_err()
            .contains("Review the current initial Lightning quote")
    );
    assert!(loaded.procurement.as_ref().unwrap().invoice.is_none());
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
}

#[test]
fn provisioning_delayed_creation_evidence_within_action_and_clock_bounds_replays_same_machine() {
    for custom in [false, true] {
        for lost in [false, true] {
            let mut s = ready();
            let mut api = Fixture::new(custom);
            approve(&mut s, &mut api);
            // Model 30s intent/dispatch latency and a provider clock 60s ahead at dispatch.
            api.advance_before_create = 30;
            api.created = Some("2026-11-06T14:01:30Z".into());
            api.lose_create = lost;
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            let mut loaded = reopen(&s);
            assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
            assert_eq!(loaded.procurement_view()["vm_id"], 11);
            assert!(issue_invoice(&mut loaded, &mut api).is_err());
            api.payments[0]["is_paid"] = json!(true);
            block_on(loaded.procurement_resume(&mut api, false)).unwrap();
            let target = loaded.poc_target("machine-a").cloned();
            assert!(target.is_some());
            assert_eq!(reopen(&loaded).poc_target("machine-a").cloned(), target);
            let mut outside = api.machines[0].clone();
            outside["created"] = json!("2026-11-06T14:02:01Z");
            assert!(
                loaded
                    .procurement_projection(&Record::Observation(outside))
                    .is_err()
            );
            assert_eq!(
                api.count(if custom {
                    "POST /api/v1/vm/custom-template"
                } else {
                    "POST /api/v1/vm"
                }),
                1
            );
        }
    }
}

#[test]
fn provisioning_custom_caps_gate_direct_reconciliation_status_and_authenticated_replay() {
    for mode in ["direct", "lost", "later"] {
        for missing in [false, true] {
            let mut s = ready();
            let mut api = Fixture::new(true);
            api.current_selection = fixtures::capped_selection();
            approve(&mut s, &mut api);
            let approved = s.procurement.clone().unwrap();
            let mut bad = fixtures::vm(&approved.selected, 11);
            if missing {
                bad["template"]["limits"] = json!({"network_mbps":500});
            } else {
                bad["template"]["limits"]["cpu_limit"] = json!(0.25);
                bad["template"]["limits"]["disk_iops_read"] = json!(2500);
            }
            if mode != "later" {
                api.vm_change =
                    Some(("/template/limits".into(), bad["template"]["limits"].clone()));
            }
            api.lose_create = mode == "lost";
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            if mode == "later" {
                assert!(issue_invoice(&mut s, &mut api).is_err());
                api.payments[0]["is_paid"] = json!(true);
                api.machines[0] = bad.clone();
            }
            let invalid = if mode == "later" {
                Record::Observation(bad.clone())
            } else {
                Record::Associated(bad.clone())
            };
            assert!(
                s.procurement_projection(&invalid).is_err(),
                "shared replay projection refuses caps"
            );
            let mut forged = reopen(&s);
            block_on(forged.commit(&Event::Procurement(invalid))).unwrap();
            assert!(
                block_on(unlock(
                    MemoryStorage::with_files(forged.storage.files()),
                    &Fixed,
                    pass()
                ))
                .is_err(),
                "authenticated journal replay must refuse conflicting caps"
            );
            for _ in 0..2 {
                let mut loaded = reopen(&s);
                assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
                let p = loaded.procurement.as_ref().unwrap();
                assert_eq!(p.identity, approved.identity);
                assert_eq!(p.relay_identity, approved.relay_identity);
                assert_eq!(p.selected, approved.selected);
                assert_eq!(p.account, approved.account);
                assert!(p.create.is_some());
                assert!(p.target.is_none());
                assert_eq!(p.vm.is_some(), mode == "later");
                assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
                assert_eq!(
                    api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
                    usize::from(mode == "later")
                );
                assert!(loaded.poc_target("machine-a").is_none());
                s = loaded;
            }
            api.machines[0] = fixtures::vm(&approved.selected, 11);
            if mode == "later" {
                block_on(s.procurement_resume(&mut api, false)).unwrap();
                assert!(reopen(&s).poc_target("machine-a").is_some());
            } else {
                assert!(
                    block_on(s.procurement_resume(&mut api, false))
                        .unwrap_err()
                        .contains("initial Lightning")
                );
                assert_eq!(reopen(&s).procurement_view()["vm_id"], 11);
            }
            assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
        }
    }
}

#[test]
fn provisioning_unmetered_transfer_gates_direct_reconciliation_status_and_authenticated_replay() {
    for custom in [false, true] {
        for mode in ["direct", "lost", "later"] {
            let mut s = ready();
            let mut api = Fixture::new(custom);
            if custom {
                api.current_selection
                    .offer
                    .as_object_mut()
                    .unwrap()
                    .remove("transfer");
                api.current_selection
                    .resources
                    .as_mut()
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove("transfer_gb");
            }
            approve(&mut s, &mut api);
            let approved = s.procurement.clone().unwrap();
            let mut bad = fixtures::vm(&approved.selected, 11);
            bad["template"]["transfer_gb"] = json!(1);
            if mode != "later" {
                api.vm_change = Some(("/template".into(), bad["template"].clone()));
            }
            api.lose_create = mode == "lost";
            assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            if mode == "later" {
                assert!(issue_invoice(&mut s, &mut api).is_err());
                api.payments[0]["is_paid"] = json!(true);
                api.machines[0] = bad.clone();
            }
            let invalid = if mode == "later" {
                Record::Observation(bad.clone())
            } else {
                Record::Associated(bad.clone())
            };
            assert!(
                s.procurement_projection(&invalid).is_err(),
                "shared projection refuses an unapproved transfer cap"
            );
            let mut forged = reopen(&s);
            block_on(forged.commit(&Event::Procurement(invalid))).unwrap();
            assert!(
                block_on(unlock(
                    MemoryStorage::with_files(forged.storage.files()),
                    &Fixed,
                    pass()
                ))
                .is_err(),
                "authenticated replay refuses an unapproved transfer cap"
            );
            for _ in 0..2 {
                let mut loaded = reopen(&s);
                assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
                let p = loaded.procurement.as_ref().unwrap();
                assert_eq!(p.identity, approved.identity);
                assert_eq!(p.relay_identity, approved.relay_identity);
                assert_eq!(p.selected, approved.selected);
                assert_eq!(p.account, approved.account);
                assert!(p.create.is_some() && p.target.is_none());
                assert_eq!(p.vm.is_some(), mode == "later");
                assert_eq!(
                    api.count(if custom {
                        "POST /api/v1/vm/custom-template"
                    } else {
                        "POST /api/v1/vm"
                    }),
                    1
                );
                assert_eq!(
                    api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
                    usize::from(mode == "later")
                );
                s = loaded;
            }
            api.machines[0] = fixtures::vm(&approved.selected, 11);
            if mode == "later" {
                block_on(s.procurement_resume(&mut api, false)).unwrap();
                assert!(reopen(&s).poc_target("machine-a").is_some());
            } else {
                assert!(
                    block_on(s.procurement_resume(&mut api, false))
                        .unwrap_err()
                        .contains("initial Lightning")
                );
                assert_eq!(reopen(&s).procurement_view()["vm_id"], 11);
            }
            assert_eq!(
                api.count(if custom {
                    "POST /api/v1/vm/custom-template"
                } else {
                    "POST /api/v1/vm"
                }),
                1
            );
        }
    }
}

#[test]
fn provisioning_missing_limits_refuse_before_approval_and_authenticated_replay() {
    for custom in [false, true] {
        let mut s = ready();
        let original_files = s.storage.files();
        let allocation = s.allocation().clone();
        let mut api = Fixture::new(custom);
        api.current_selection
            .offer
            .as_object_mut()
            .unwrap()
            .remove("limits");
        assert!(
            block_on(s.procurement_select(
                &mut api,
                Choice {
                    offer_id: (if custom { 2 } else { 1 }).into(),
                    image_id: 3.into(),
                    resources: custom.then(fixtures::custom_resources),
                }
            ))
            .is_err()
        );
        assert!(s.procurement.is_none());
        assert_eq!(s.storage.files(), original_files);
        assert_eq!(s.allocation(), &allocation);
        assert!(api.calls.iter().all(|call| call.starts_with("GET ")));
        api.current_selection = fixtures::selection(custom);
        approve(&mut s, &mut api);
        let mut invalid = s.procurement.clone().unwrap();
        invalid
            .selected
            .offer
            .as_object_mut()
            .unwrap()
            .remove("limits");
        let mut before = block_on(unlock(
            MemoryStorage::with_files(original_files),
            &Fixed,
            pass(),
        ))
        .unwrap();
        assert!(
            before
                .procurement_projection(&Record::Approved(Box::new(invalid.clone())))
                .is_err()
        );
        block_on(before.commit(&Event::Procurement(Record::Approved(Box::new(invalid))))).unwrap();
        assert!(
            block_on(unlock(
                MemoryStorage::with_files(before.storage.files()),
                &Fixed,
                pass()
            ))
            .is_err(),
            "authenticated approval cannot replay without limits evidence"
        );
        assert!(s.procurement.as_ref().unwrap().create.is_none());
    }
}

fn configure_origin(s: &mut Store<MemoryStorage>, origin: &str) {
    let secret = hex::encode([7; 32]);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    block_on(s.provider_install(&account, secret.as_bytes(), origin, generated())).unwrap();
}

// B947/D3: the page no longer enters a typed provider account (procurement_configure always refuses), so these
// tests install the account the way the live page does, as generated; the install checks they assert are shared.
fn generated() -> protocol::AccountSource {
    protocol::AccountSource::Generated
}

fn assert_origin_fixed(s: &mut Store<MemoryStorage>, origin: &str) {
    let secret = hex::encode([7; 32]);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    assert_eq!(
        block_on(s.provider_install(&account, secret.as_bytes(), origin, generated())).unwrap_err(),
        "Provider account already recorded"
    );
}

#[test]
fn provisioning_origin_invalid_configuration_is_atomic_and_credential_safe() {
    let mut s = ready();
    let secret = hex::encode([7; 32]);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    let mut api = Fixture::new(false);
    s.hold_test_credential(b"guarded-origin");
    let origin = "https://guarded-origin.invalid";
    assert_eq!(protocol::provider_origin(origin).unwrap(), origin);
    let initial_origin = s.procurement_origin().to_string();
    let initial_selection = s.procurement_selection.clone();
    let initial_files = s.storage.files();
    let initial_allocation = s.allocation().clone();
    let initial_next = s.next;
    let initial_previous = s.previous.0;
    assert_eq!(
        block_on(s.provider_install(&account, secret.as_bytes(), origin, generated())).unwrap_err(),
        "Provider origin contains protected or unscannable material."
    );
    assert!(s.provider_account().is_none());
    assert_eq!(s.protect_output(&json!(secret)).unwrap(), json!(secret));
    assert_eq!(s.procurement_origin(), initial_origin);
    assert_eq!(s.procurement_selection, initial_selection);
    assert_eq!(s.storage.files(), initial_files);
    assert_eq!(s.allocation(), &initial_allocation);
    assert_eq!(s.next, initial_next);
    assert_eq!(s.previous.0, initial_previous);
    assert!(api.calls.is_empty());
    assert!(s.procurement.is_none());
    assert_ne!(s.protect_output(&json!(origin)).unwrap(), json!(origin));
    configure_origin(&mut s, "https://first.invalid:8443/");
    api.account = account.public();
    block_on(s.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    let selection = s.procurement_selection.clone();
    let files = s.storage.files();
    let allocation = s.allocation().clone();
    let requests = api.calls.len();
    for input in [
        "https://@second.invalid",
        "https://second.invalid?",
        "https://second.invalid/..",
        "https://guarded-origin.invalid",
    ] {
        let reason = block_on(s.provider_install(&account, secret.as_bytes(), input, generated()))
            .unwrap_err();
        assert_eq!(reason, "Provider account already recorded");
        assert!(!reason.contains(input));
        assert_eq!(s.procurement_origin(), "https://first.invalid:8443");
        assert_eq!(s.procurement_selection, selection);
        assert_eq!(s.storage.files(), files);
        assert_eq!(s.allocation(), &allocation);
        assert_eq!(api.calls.len(), requests);
        assert!(s.procurement.is_none());
    }
    let alias = base64::engine::general_purpose::STANDARD_NO_PAD.encode([7; 32]);
    assert!(
        block_on(s.provider_install(
            &account,
            secret.as_bytes(),
            &format!("https://{alias}.invalid"),
            generated()
        ))
        .is_err()
    );
    assert_eq!(s.procurement_origin(), "https://first.invalid:8443");
    assert_eq!(s.storage.files(), files);
}

#[test]
fn provisioning_origin_stale_consent_cannot_cross_identical_providers() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    configure_origin(&mut s, "https://first.invalid");
    let choice = || Choice {
        offer_id: 1.into(),
        image_id: 3.into(),
        resources: None,
    };
    block_on(s.procurement_select(&mut api, choice())).unwrap();
    let mut old = approval();
    old.origin = s.procurement_origin().into();
    let selected = s.procurement_selection.clone();
    let account = protocol::Account::parse(hex::encode([7; 32]).as_bytes()).unwrap();
    assert_eq!(
        block_on(s.provider_install(
            &account,
            hex::encode([7; 32]).as_bytes(),
            "https://second.invalid",
            generated()
        ))
        .unwrap_err(),
        "Provider account already recorded"
    );
    assert_eq!(selected, s.procurement_selection);
    old.origin = "https://second.invalid".into();
    let before = s.storage.files();
    let allocation = s.allocation().clone();
    let calls = api.calls.len();
    assert!(
        block_on(s.procurement_approve(&mut api, old))
            .unwrap_err()
            .contains("origin is stale")
    );
    assert_eq!(api.calls.len(), calls);
    assert_eq!(s.storage.files(), before);
    assert_eq!(s.allocation(), &allocation);
    assert!(s.procurement.is_none());
    let mut current = approval();
    current.origin = s.procurement_origin().into();
    block_on(s.procurement_approve(&mut api, current)).unwrap();
    assert_eq!(
        s.procurement.as_ref().unwrap().origin,
        "https://first.invalid"
    );
}

#[test]
fn provisioning_choice_no_longer_listed_says_so_and_orders_nothing() {
    for custom in [false, true] {
        for (part, reason) in [
            ("offer", protocol::OFFER_GONE),
            ("image", protocol::IMAGE_GONE),
        ] {
            let mut s = ready();
            let mut api = Fixture::new(custom);
            configure_origin(&mut s, FIXTURE_ORIGIN);
            let resources = api.current_selection.resources.clone();
            let choice = || Choice {
                offer_id: (if custom { 2 } else { 1 }).into(),
                image_id: 3.into(),
                resources: resources.clone(),
            };
            let listed = api.current_selection.clone();
            block_on(s.procurement_select(&mut api, choice())).unwrap();
            let files = s.storage.files();
            // An unanswered catalogue read says nothing about the offer and keeps the review.
            api.fail_catalogue = true;
            assert_ne!(
                block_on(s.procurement_approve(&mut api, approval())).unwrap_err(),
                reason
            );
            assert!(s.procurement_selection.is_some());
            api.fail_catalogue = false;
            // Gone between the review and the order: nothing is approved, saved or sent.
            match part {
                "offer" => api.current_selection.offer["id"] = json!(99),
                _ => api.current_selection.image["id"] = json!(98),
            }
            assert_eq!(
                block_on(s.procurement_approve(&mut api, approval())).unwrap_err(),
                reason
            );
            assert!(s.procurement.is_none() && s.procurement_selection.is_none());
            // Gone before the review.
            api.current_selection = listed;
            block_on(s.procurement_select(&mut api, choice())).unwrap();
            match part {
                "offer" => api.current_selection.offer["id"] = json!(99),
                _ => api.current_selection.image["id"] = json!(98),
            }
            assert_eq!(
                block_on(s.procurement_select(&mut api, choice())).unwrap_err(),
                reason
            );
            assert!(s.procurement.is_none() && s.procurement_selection.is_none());
            assert_eq!(s.storage.files(), files);
            assert!(
                !api.calls
                    .iter()
                    .any(|call| call.starts_with("POST ") && !call.ends_with("/price"))
            );
        }
    }
    // A provider that sells no custom size any more may leave their list out.
    let catalogue = json!({"offers":{"templates":[]},"images":[]});
    let gone = protocol::Vendor::Lnvps.selection_inputs(
        &catalogue,
        Some(&json!({})),
        &2.into(),
        &3.into(),
    );
    assert_eq!(gone.unwrap_err(), protocol::OFFER_GONE);
}

#[test]
fn provisioning_origin_every_route_signed_and_bound_across_resume_reapproval() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.record_signatures = true;
        api.account = protocol::Account::parse(hex::encode([7; 32]).as_bytes())
            .unwrap()
            .public();
        configure_origin(&mut s, "https://bound.invalid:18443/");
        approve(&mut s, &mut api);
        let original = s.procurement.clone().unwrap();
        assert_origin_fixed(&mut s, "https://wrong.invalid");
        assert_eq!(s.procurement_origin(), original.origin);
        api.current_selection.charge.amount += 1;
        if !custom {
            api.current_selection.offer["cost_plan"]["amount"] =
                json!(api.current_selection.charge.amount);
        }
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        let mut loaded = reopen(&s);
        assert_origin_fixed(&mut loaded, "https://another.invalid");
        let mut renewed = approval();
        renewed.origin = original.origin.clone();
        block_on(loaded.procurement_approve(&mut api, renewed)).unwrap();
        assert_eq!(
            loaded.procurement.as_ref().unwrap().identity,
            original.identity
        );
        assert_eq!(
            loaded.procurement.as_ref().unwrap().relay_identity,
            original.relay_identity
        );
        assert!(issue_invoice(&mut loaded, &mut api).is_err());
        api.payments[0]["is_paid"] = json!(true);
        block_on(loaded.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(
            loaded.procurement_view()["publication"]["origin"],
            original.origin
        );
        let target = loaded.poc_target("machine-a").cloned();
        let mut replayed = reopen(&loaded);
        assert_origin_fixed(&mut replayed, "https://wrong.invalid");
        block_on(replayed.procurement_catalogue(&mut api)).unwrap();
        block_on(replayed.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(replayed.poc_target("machine-a").cloned(), target);
        assert_eq!(
            replayed.procurement.as_ref().unwrap().origin,
            original.origin
        );
        // Registration reconciliation is another bound read, with no registration resend.
        let mut uncertain = ready();
        configure_origin(&mut uncertain, &original.origin);
        let mut lost = Fixture::new(custom);
        lost.record_signatures = true;
        lost.account = api.account.clone();
        lost.lose_registration = true;
        approve(&mut uncertain, &mut lost);
        assert!(block_on(uncertain.procurement_resume(&mut lost, false)).is_err());
        uncertain = reopen(&uncertain);
        assert_origin_fixed(&mut uncertain, "https://wrong.invalid");
        assert!(block_on(uncertain.procurement_resume(&mut lost, false)).is_err());
        assert_eq!(lost.count("POST /api/v1/ssh-key"), 1);
        assert_eq!(lost.count("GET /api/v1/ssh-key"), 1);
        let urls: Vec<_> = api.urls.iter().chain(&lost.urls).collect();
        for url in urls {
            assert!(
                url.starts_with("https://bound.invalid:18443/api/v1/"),
                "wrong origin: {url}"
            );
        }
        for event in api.signed_requests.iter().chain(&lost.signed_requests) {
            crate::relay_auth::verify_signature(event).unwrap();
            assert!(
                event["tags"][0][1]
                    .as_str()
                    .unwrap()
                    .starts_with("https://bound.invalid:18443/api/v1/")
            );
        }
        for route in [
            "GET /api/v1/vm/templates",
            "GET /api/v1/image",
            "POST /api/v1/ssh-key",
            "GET /api/v1/vm",
            "GET /api/v1/vm/11",
            "GET /api/v1/vm/11/payments?limit=100&offset=0",
            "GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1",
            "GET /api/v1/vm/11/renew?method=lightning&intervals=1",
            &format!("GET {}", fixtures::FIXTURE_PAYMENT_PATH),
        ] {
            assert!(api.count(route) > 0, "route not covered: {route}");
        }
        let create = if custom {
            "POST /api/v1/vm/custom-template"
        } else {
            "POST /api/v1/vm"
        };
        assert_eq!(api.count(create), 1);
        assert_eq!(api.count("POST /api/v1/ssh-key"), 1);
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1
        );
        if custom {
            assert!(api.count("POST /api/v1/vm/custom-template/price") > 0);
        }
    }
}

/// Rewrite authenticated fixture records with fresh nonces and a complete hash chain.
fn origin_journal(s: &Store<MemoryStorage>, mut edit: impl FnMut(&mut Value)) -> MemoryStorage {
    let storage = MemoryStorage::with_files(s.storage.files());
    let mut previous = hex::encode([0u8; 32]);
    for n in s.records() {
        let mut record: RecordJson =
            serde_json::from_slice(&s.storage.files()[&n.to_string()]).unwrap();
        let nonce: [u8; 12] = decode("nonce", &record.nonce).unwrap();
        let plaintext = cipher(&s.key.0)
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &URL_SAFE_NO_PAD.decode(&record.ciphertext).unwrap(),
                    aad: record_aad(&s.id, EVENT, n, &record.previous).as_bytes(),
                },
            )
            .unwrap();
        let mut value: Value = serde_json::from_slice(&plaintext).unwrap();
        edit(&mut value["event"]);
        let nonce: [u8; 12] = random().unwrap();
        record.previous = previous;
        record.nonce = URL_SAFE_NO_PAD.encode(nonce);
        record.ciphertext = URL_SAFE_NO_PAD.encode(
            cipher(&s.key.0)
                .encrypt(
                    &nonce.into(),
                    Payload {
                        msg: &serde_json::to_vec(&value).unwrap(),
                        aad: record_aad(&s.id, EVENT, n, &record.previous).as_bytes(),
                    },
                )
                .unwrap(),
        );
        let bytes = serde_json::to_vec(&record).unwrap();
        block_on(storage.write(&n.to_string(), &bytes)).unwrap();
        previous = hex::encode(Sha256::digest(bytes));
    }
    storage
}

#[test]
fn provisioning_origin_explicit_invalid_refuses_replay() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    configure_origin(&mut s, "https://bound.invalid:18443");
    approve(&mut s, &mut api);
    for origin in [
        "",
        "http://bad.invalid",
        "https://bad.invalid/..",
        "https://@bad.invalid",
        "https://bad.invalid?",
        "https://bound.invalid:18443/",
    ] {
        let storage = origin_journal(&s, |event| {
            if let Some(p) = event.pointer_mut("/procurement/approved") {
                p["origin"] = json!(origin);
            }
        });
        assert!(
            block_on(unlock(storage, &Fixed, pass())).is_err(),
            "invalid stored origin admitted: {origin}"
        );
    }
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_origin_foreign_publication_refuses_replay() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    configure_origin(&mut s, "https://bound.invalid:18443");
    approve(&mut s, &mut api);
    assert!(issue_invoice(&mut s, &mut api).is_err());
    api.payments[0]["is_paid"] = json!(true);
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    let storage = origin_journal(&s, |event| {
        if let Some(p) = event.pointer_mut("/procurement/handoff/publication") {
            p["origin"] = json!(FIXTURE_ORIGIN);
        }
    });
    assert!(
        block_on(unlock(storage, &Fixed, pass())).is_err(),
        "foreign publication origin cannot establish a target"
    );
    assert_eq!(
        reopen(&s).poc_target("machine-a"),
        s.poc_target("machine-a")
    );
}

#[test]
fn provisioning_origin_normalization_cannot_introduce_candidate_key_material() {
    let mut s = ready();
    s.provider_origin = "https://first.invalid:8443".into();
    let before = s.storage.files();
    let allocation = s.allocation().clone();
    let alias = format!("{}c", "a".repeat(42));
    let raw = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(&alias)
        .unwrap();
    let secret = hex::encode(&raw);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    s.hold_test_credential(alias.as_bytes());
    let input = format!("https://{}.invalid", alias.to_uppercase());
    assert_eq!(
        protocol::provider_origin(&input).unwrap(),
        format!("https://{alias}.invalid")
    );
    let reason = block_on(s.provider_install(&account, secret.as_bytes(), &input, generated()))
        .expect_err("normalized origin must not introduce an exact held value");
    assert!(reason.contains("protected or unscannable"));
    assert_eq!(s.procurement_origin(), "https://first.invalid:8443");
    assert_eq!(s.storage.files(), before);
    assert_eq!(s.allocation(), &allocation);
    assert!(s.procurement.is_none());
    let mut s = ready();
    let input = format!("https://{}.invalid", alias.to_uppercase());
    assert_eq!(
        protocol::provider_origin(&input).unwrap(),
        format!("https://{alias}.invalid")
    );
    block_on(s.provider_install(&account, secret.as_bytes(), &input, generated())).unwrap();
    assert_eq!(s.procurement_origin(), format!("https://{alias}.invalid"));
    assert_eq!(s.protect_output(&json!(alias)).unwrap(), json!(alias));
    assert_ne!(s.protect_output(&json!(secret)).unwrap(), json!(secret));
    assert_eq!(reopen(&s).procurement_origin(), s.procurement_origin());
}

#[test]
#[ignore = "requires an explicitly supplied synthetic base-written fixture"]
fn provisioning_base_compatibility_fixture() {
    let path = std::env::var("PURCHASE_COMPAT_FIXTURE")
        .expect("explicit synthetic base-written fixture path");
    let files = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let s = block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass())).unwrap();
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
    assert_eq!(loaded.procurement_view(), s.procurement_view());
    assert_eq!(
        loaded.dispatch.approved_entries["machine-a"]
            .approved
            .identity,
        s.procurement.as_ref().unwrap().identity
    );
    assert_eq!(
        serde_json::to_value(loaded.sessions()).unwrap(),
        serde_json::to_value(s.sessions()).unwrap()
    );
    assert_eq!(loaded.poc_targets_view(), s.poc_targets_view());
    let snapshot = json!({"procurement":s.procurement_view(),"sessions":s.sessions(),"targets":s.poc_targets_view(),"setup":s.dispatch.setup_view(),"tasks":s.poc.values().map(poc::Task::view).collect::<Vec<_>>()});
    let expected = format!("{path}.expected");
    assert_eq!(
        snapshot,
        serde_json::from_slice::<Value>(&std::fs::read(expected).unwrap()).unwrap()
    );
}

fn purchase_events(s: &Store<MemoryStorage>) -> Vec<Event> {
    let mut reader = Store::new(s.storage.clone(), DataKey(s.key.0), s.id.clone());
    s.records()
        .map(|n| {
            let bytes = &s.storage.files()[&n.to_string()];
            let event = reader.open(n, bytes).unwrap();
            reader.previous = Address(Sha256::digest(bytes).into());
            event
        })
        .collect()
}

const I49_EMAIL: &str = "operator.i49@example.invalid";

fn i49_account(verified: bool, email: &str) -> Value {
    json!({
        "email_verified": verified, "email": email,
        "contact_nip17": true, "contact_email": false,
        "contact_telegram": true, "contact_whatsapp": false,
        "billing_address": "must not be copied"
    })
}

fn i49_email_records(s: &Store<MemoryStorage>) -> Vec<Value> {
    purchase_events(s)
        .into_iter()
        .filter_map(|event| match &event {
            Event::Procurement(
                record @ (Record::EmailRequired
                | Record::EmailEntered { .. }
                | Record::EmailVerified
                | Record::CreateEmailRefused),
            ) => Some(serde_json::to_value(record).unwrap()),
            _ => None,
        })
        .collect()
}

fn i49_assert_ordered(s: &Store<MemoryStorage>, api: &Fixture) {
    assert!(!s.procurement_email.required);
    assert!(!s.procurement_email_eligible());
    assert_eq!(api.machines.len(), 1);
    assert_eq!(
        s.procurement.as_ref().unwrap().vm,
        Some(api.machines[0].clone())
    );
    let route = if api.custom {
        "POST /api/v1/vm/custom-template"
    } else {
        "POST /api/v1/vm"
    };
    assert_eq!(api.count(route), 1);
    assert_ne!(s.procurement_view()["phase"], "email_verification");
    assert!(s.procurement_view().get("email_entered").is_none());
}

fn i49_assert_replay(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    let loaded = reopen(s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.procurement_view(), s.procurement_view());
    assert_eq!(
        loaded.procurement_email.required,
        s.procurement_email.required
    );
    assert_eq!(
        loaded.procurement_email.expected,
        s.procurement_email.expected
    );
    assert_eq!(loaded.provider_emails, s.provider_emails);
    loaded
}

#[test]
fn provisioning_i49_verified_account_orders_without_gate() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.email_account = Some(i49_account(true, "provider-only@example.invalid"));
        approve(&mut s, &mut api);
        // Creation completes; the existing invoice approval remains a separate step.
        let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
        assert!(
            why.contains("Review the current initial Lightning quote"),
            "{why}"
        );
        i49_assert_ordered(&s, &api);
        assert_eq!(api.count("GET /api/v1/account"), 1);
        assert_eq!(api.count("GET /api/v1/notification/channels"), 0);
        assert_eq!(api.count("PATCH /api/v1/account"), 0);
        assert!(i49_email_records(&s).is_empty());
        assert!(s.provider_emails.is_empty());
    }
}

#[test]
fn provisioning_i49_email_disabled_orders_without_gate() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.email_account = Some(i49_account(false, ""));
    api.email_channels = Some(json!({"email":false}));
    approve(&mut s, &mut api);
    let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
    assert!(
        why.contains("Review the current initial Lightning quote"),
        "{why}"
    );
    i49_assert_ordered(&s, &api);
    assert_eq!(api.count("GET /api/v1/notification/channels"), 1);
    assert_eq!(api.count("PATCH /api/v1/account"), 0);
    assert!(i49_email_records(&s).is_empty());
}

#[test]
fn provisioning_i49_unreadable_optional_reads_order_without_gate() {
    for route in ["/api/v1/account", "/api/v1/notification/channels"] {
        for reply in [
            None,
            Some(Value::Null),
            Some(json!([])),
            Some(json!({})),
            Some(json!({"email_verified":null,"email":null})),
            Some(json!({"email_verified":"false","email":"true"})),
            Some(json!({"email_verified":0,"email":1})),
        ] {
            let mut s = ready();
            let mut api = Fixture::new(false);
            api.email_account = Some(i49_account(false, ""));
            api.email_channels = Some(json!({"email":true}));
            match reply {
                Some(value) => {
                    api.read_values.insert(route.into(), value);
                }
                None => {
                    api.read_errors.insert(
                        route.into(),
                        protocol::ReadError::Refused("read failed".into()),
                    );
                }
            }
            approve(&mut s, &mut api);
            let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
            assert!(
                why.contains("Review the current initial Lightning quote"),
                "{route}: {why}"
            );
            i49_assert_ordered(&s, &api);
            assert!(i49_email_records(&s).is_empty(), "{route}");
            assert_eq!(api.count("PATCH /api/v1/account"), 0);
        }
    }
}

#[test]
fn provisioning_i49_gate_records_address_preserves_flags_and_requires_exact_match() {
    // Exercise the same admission predicate used before the browser signs and fetches.
    let origin = "https://provider.invalid:8443";
    let account = format!("{origin}/api/v1/account");
    assert!(protocol::request_method_allowed(origin, "PATCH", &account));
    for url in [
        "https://other.invalid:8443/api/v1/account",
        "https://provider.invalid/api/v1/account",
        "https://provider.invalid:8443/api/v1/account/",
        "https://provider.invalid:8443/api/v1/account?email=value",
        "https://provider.invalid:8443/api/v1/account#fragment",
        "https://provider.invalid:8443/api/v1/account/verify-email",
        "https://provider.invalid:8443/api/v1/vm",
        "https://provider.invalid:8443/api/v1/../api/v1/account",
        "https://provider.invalid:8443/api/v1/%61ccount",
    ] {
        assert!(!protocol::request_method_allowed(origin, "PATCH", url));
        for method in ["GET", "POST"] {
            assert!(protocol::request_method_allowed(origin, method, url));
        }
    }
    for method in ["PUT", "DELETE", "OPTIONS", "patch"] {
        assert!(!protocol::request_method_allowed(origin, method, &account));
    }
    for custom in [false, true] {
        for interruption in ["terms", "read"] {
            let mut s = ready();
            let mut api = Fixture::new(custom);
            api.email_account = Some(i49_account(false, "provider-only@example.invalid"));
            api.email_channels = Some(json!({"email":true}));
            approve(&mut s, &mut api);
            block_on(s.procurement_resume(&mut api, false)).unwrap();
            assert!(s.procurement_email_eligible());
            assert_eq!(s.procurement_view()["phase"], "email_verification");
            assert_eq!(s.procurement_view()["email_entered"], false);
            assert_eq!(i49_email_records(&s), vec![json!("email_required")]);
            assert!(api.machines.is_empty());
            assert_eq!(api.count("POST /api/v1/ssh-key"), 0);
            s = i49_assert_replay(&s);

            block_on(s.procurement_email_send(&mut api, Some(I49_EMAIL.into()))).unwrap();
            assert_eq!(
                s.procurement_email.expected.as_deref().map(String::as_str),
                Some(I49_EMAIL)
            );
            assert_eq!(s.procurement_view()["email_entered"], true);
            assert_eq!(
                api.email_updates,
                vec![json!({
                    "email":I49_EMAIL, "contact_nip17":true, "contact_email":false,
                    "contact_telegram":true, "contact_whatsapp":false
                })]
            );
            assert_eq!(
                i49_email_records(&s),
                vec![
                    json!("email_required"),
                    json!({"email_entered":{"email":I49_EMAIL}})
                ]
            );
            assert!(api.machines.is_empty());
            s = i49_assert_replay(&s);

            // A verified account with any other address cannot release the saved expectation.
            api.email_account = Some(i49_account(true, "Operator.i49@example.invalid"));
            block_on(s.procurement_resume(&mut api, false)).unwrap();
            assert!(s.procurement_email_eligible());
            assert!(api.machines.is_empty());
            assert_eq!(i49_email_records(&s).len(), 2);
            s = i49_assert_replay(&s);

            // An unreadable read after entry also keeps the existing gate.
            api.read_errors
                .insert("/api/v1/account".into(), "read failed".into());
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                "Could not read the provider account. Check again; no new order was sent."
            );
            assert!(s.procurement_email_eligible());
            assert!(api.machines.is_empty());

            // Verification can be followed by a pause before CreateSent. Its expectation
            // must survive both replay and a subsequent approval of changed terms.
            api.email_account = Some(i49_account(true, I49_EMAIL));
            if interruption == "terms" {
                api.current_selection.charge.amount *= 2;
                if !custom {
                    api.current_selection.offer["cost_plan"]["amount"] =
                        api.current_selection.charge.amount.into();
                }
            } else {
                api.fail_catalogue = true;
            }
            let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
            assert!(
                why.contains(if interruption == "terms" {
                    "review and approve"
                } else {
                    "catalogue unavailable"
                }),
                "{why}"
            );
            assert!(!s.procurement_email.required);
            assert_eq!(i49_email_records(&s).last(), Some(&json!("email_verified")));
            assert!(s.procurement.as_ref().unwrap().create.is_none());
            assert!(api.machines.is_empty());
            s = i49_assert_replay(&s);
            if interruption == "terms" {
                block_on(s.procurement_approve(&mut api, approval())).unwrap();
            } else {
                api.fail_catalogue = false;
            }
            s = i49_assert_replay(&s);

            let email_records = i49_email_records(&s);
            let channel_reads = api.count("GET /api/v1/notification/channels");
            // Disabled channels cannot waive an already recorded address expectation.
            api.email_channels = Some(json!({"email":false}));
            for reply in [
                None,
                Some(Value::Null),
                Some(json!([])),
                Some(json!({})),
                Some(json!({"email_verified":null,"email":I49_EMAIL})),
                Some(json!({"email_verified":"true","email":I49_EMAIL})),
                Some(json!({"email_verified":true,"email":null})),
            ] {
                match reply {
                    Some(value) => {
                        api.read_values.insert("/api/v1/account".into(), value);
                    }
                    None => {
                        api.read_errors
                            .insert("/api/v1/account".into(), "read failed".into());
                    }
                }
                assert_eq!(
                    block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                    "Could not read the provider account. Check again; no new order was sent."
                );
                assert_eq!(i49_email_records(&s), email_records);
                assert!(s.procurement.as_ref().unwrap().create.is_none());
                assert!(api.machines.is_empty());
                s = i49_assert_replay(&s);
            }
            api.email_account = Some(i49_account(true, "Operator.i49@example.invalid"));
            block_on(s.procurement_resume(&mut api, false)).unwrap();
            assert!(s.procurement_email_eligible());
            assert_eq!(s.procurement_view()["phase"], "email_verification");
            assert_eq!(i49_email_records(&s).last(), Some(&json!("email_required")));
            assert_eq!(
                api.count("GET /api/v1/notification/channels"),
                channel_reads
            );
            assert!(s.procurement.as_ref().unwrap().create.is_none());
            assert!(api.machines.is_empty());
            s = i49_assert_replay(&s);

            api.email_account = Some(i49_account(true, I49_EMAIL));
            let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
            assert!(
                why.contains("Review the current initial Lightning quote"),
                "{why}"
            );
            i49_assert_ordered(&s, &api);
            assert_eq!(i49_email_records(&s).last(), Some(&json!("email_verified")));
            assert_eq!(api.count("PATCH /api/v1/account"), 1);
            i49_assert_replay(&s);
        }
    }
}

#[test]
fn provisioning_i49_order_403_exact_refusal_clears_intent_other_text_stays_uncertain() {
    for custom in [false, true] {
        for error in [
            protocol::EMAIL_REQUIRED,
            "Forbidden",
            "Email verification is required before creating a VM ",
        ] {
            let mut s = ready();
            let mut api = Fixture::new(custom);
            api.order_response = Some((403, serde_json::to_vec(&json!({"error":error})).unwrap()));
            approve(&mut s, &mut api);
            let result = block_on(s.procurement_resume(&mut api, false));
            let exact = error == protocol::EMAIL_REQUIRED;
            if exact {
                result.unwrap();
                assert!(s.procurement.as_ref().unwrap().create.is_none());
                assert!(s.procurement_email_eligible());
                assert_eq!(s.procurement_view()["phase"], "email_verification");
                assert_eq!(i49_email_records(&s), vec![json!("create_email_refused")]);
            } else {
                assert_eq!(result.unwrap_err(), ORDER_CONFIRMATION_MISSING);
                assert!(s.procurement.as_ref().unwrap().create.is_some());
                assert!(!s.procurement_email_eligible());
                assert_eq!(s.procurement_view()["phase"], "create_uncertain");
                assert!(i49_email_records(&s).is_empty());
            }
            assert!(s.procurement.as_ref().unwrap().vm.is_none());
            assert!(api.machines.is_empty());
            let mut loaded = i49_assert_replay(&s);
            api.status = 200;
            // An unavailable account cannot clear a recorded refusal; uncertain orders
            // instead reconcile inventory and never send another order.
            let result = block_on(loaded.procurement_resume(&mut api, false));
            if exact {
                result.unwrap();
                assert!(loaded.procurement_email_eligible());
            } else {
                assert_eq!(result.unwrap_err(), ORDER_CONFIRMATION_MISSING);
                assert_eq!(loaded.procurement, s.procurement);
            }
            assert_eq!(
                api.count(if custom {
                    "POST /api/v1/vm/custom-template"
                } else {
                    "POST /api/v1/vm"
                }),
                1
            );
            i49_assert_replay(&loaded);
        }
    }
    // The production classifier must reject other statuses/routes and incomplete bodies.
    let body = serde_json::to_vec(&json!({"error":protocol::EMAIL_REQUIRED})).unwrap();
    for (method, path, status, body) in [
        ("GET", "/api/v1/vm", 403, body.as_slice()),
        ("POST", "/api/v1/ssh-key", 403, body.as_slice()),
        (
            "POST",
            "/api/v1/vm/custom-template/price",
            403,
            body.as_slice(),
        ),
        ("POST", "/api/v1/vm", 500, body.as_slice()),
        ("POST", "/api/v1/vm", 403, &body[..body.len() - 1]),
        ("POST", "/api/v1/vm", 403, b"{\"error\":true}".as_slice()),
    ] {
        assert!(!protocol::decoded_email_required(
            method, path, status, body
        ));
    }
}

#[test]
fn provisioning_order_id_survives_email_refusal_and_changes_with_new_approval() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.create_journal = Some(s.storage.clone());
        api.refuse_create_for_email();
        approve(&mut s, &mut api);
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(api.create_bodies.len(), 1);
        let order_id = api.create_bodies[0]["order_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(s.procurement.as_ref().unwrap().create.is_none());
        assert_eq!(i49_email_records(&s), [json!("create_email_refused")]);

        let mut s = i49_assert_replay(&s);
        assert_eq!(
            s.procurement.as_ref().unwrap().order_id.as_deref(),
            Some(order_id.as_str())
        );
        api.create_journal = Some(s.storage.clone());
        api.status = 200;
        api.email_account = Some(i49_account(true, I49_EMAIL));
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        assert_eq!(api.create_bodies.len(), 2);
        assert_eq!(api.create_bodies[0], api.create_bodies[1]);
        assert_eq!(s.procurement_view()["vm_id"], 11);

        disappear(&mut api);
        block_on(s.procurement_close(&mut api)).unwrap();
        let mut s = i49_assert_replay(&s);
        assert_eq!(
            s.closed_purchases.last().unwrap().order_id.as_deref(),
            Some(order_id.as_str())
        );
        api.create_journal = Some(s.storage.clone());
        approve(&mut s, &mut api);
        // Refuse the new order before creating a machine so the fixture can keep using VM 11.
        api.refuse_create_for_email();
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(api.create_bodies.len(), 3);
        assert_ne!(api.create_bodies[2]["order_id"], order_id);
        i49_assert_replay(&s);
    }
}

#[test]
fn provisioning_order_id_changes_when_terms_are_reapproved_after_email_refusal() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.create_journal = Some(s.storage.clone());
        api.refuse_create_for_email();
        approve(&mut s, &mut api);
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(api.create_bodies.len(), 1);
        let refused_id = api.create_bodies[0]["order_id"].clone();
        let identity = s.procurement.as_ref().unwrap().identity.clone();
        assert_eq!(i49_email_records(&s), [json!("create_email_refused")]);

        let mut s = i49_assert_replay(&s);
        api.status = 200;
        api.email_account = Some(i49_account(true, I49_EMAIL));
        api.current_selection.charge.amount *= 2;
        if !custom {
            api.current_selection.offer["cost_plan"]["amount"] =
                api.current_selection.charge.amount.into();
        }
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("review and approve")
        );
        assert_eq!(s.procurement_view()["phase"], "terms_changed");
        assert_eq!(api.create_bodies.len(), 1);
        assert_eq!(
            s.procurement.as_ref().unwrap().order_id.as_deref(),
            refused_id.as_str()
        );

        block_on(s.procurement_approve(&mut api, approval())).unwrap();
        let mut s = i49_assert_replay(&s);
        api.create_journal = Some(s.storage.clone());
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        assert_eq!(api.create_bodies.len(), 2);
        assert_ne!(api.create_bodies[1]["order_id"], refused_id);
        assert_eq!(s.procurement.as_ref().unwrap().identity, identity);
        assert_eq!(s.procurement_view()["vm_id"], 11);
    }
}

#[test]
fn provisioning_i49_old_journal_without_email_records_replays_unchanged() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(i49_email_records(&s).is_empty());
    s = i49_assert_replay(&s);
    let why = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
    assert!(
        why.contains("Review the current initial Lightning quote"),
        "{why}"
    );
    assert!(i49_email_records(&s).is_empty());
    i49_assert_ordered(&s, &api);
    let mut loaded = i49_assert_replay(&s);
    let live_reason = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
    let why = block_on(loaded.procurement_resume(&mut api, false)).unwrap_err();
    assert!(
        why.contains("Approve issuance of the initial Lightning invoice"),
        "{why}"
    );
    assert_eq!(
        why, live_reason,
        "live and replayed purchases ask for the same approval"
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    assert_eq!(api.count("POST /api/v1/vm"), 1);
    assert_eq!(loaded.procurement, s.procurement);
    assert!(i49_email_records(&loaded).is_empty());
}

#[test]
fn provisioning_i49_entered_address_absent_from_encoded_page_report() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.email_account = Some(i49_account(false, ""));
    api.email_channels = Some(json!({"email":true}));
    approve(&mut s, &mut api);
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    block_on(s.procurement_email_send(&mut api, Some(I49_EMAIL.into()))).unwrap();
    let mut local = Local::new(s.storage.clone(), Fixed);
    block_on(local.open());
    block_on(local.unlock(pass()));
    for address in [I49_EMAIL, "changed.i49@example.invalid"] {
        if address != I49_EMAIL {
            block_on(
                local
                    .store()
                    .unwrap()
                    .procurement_email_send(&mut api, Some(address.into())),
            )
            .unwrap();
        }
        let report = local.report(None);
        assert_eq!(report["state"], "unlocked");
        assert_eq!(report["procurement"]["phase"], "email_verification");
        assert_eq!(report["procurement"]["email_entered"], true);
        let encoded = local.encode_report(report);
        assert!(!encoded.is_empty());
        assert!(!encoded.contains(I49_EMAIL));
        assert!(!encoded.contains(address));
        let store = local.store().unwrap();
        assert!(store.check_output_bytes(address.as_bytes()).is_err());
        assert!(!store.procurement_view().to_string().contains(address));
        assert!(
            store
                .provider_emails
                .iter()
                .any(|email| email.as_str() == I49_EMAIL)
        );
        // Publication protection must also catch addresses inserted by a report caller.
        let mut injected = local.report(None);
        injected["progress"] = json!({"message":format!("{I49_EMAIL} {address}")});
        let encoded = local.encode_report(injected);
        assert!(!encoded.contains(I49_EMAIL));
        assert!(!encoded.contains(address));
    }
    let store = local.store().unwrap();
    assert_eq!(store.provider_emails.len(), 2);
    i49_assert_replay(store);
}

fn associated_purchase() -> (Store<MemoryStorage>, Fixture) {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    assert!(s.procurement.as_ref().unwrap().vm.is_some());
    (s, api)
}
fn disappear(api: &mut Fixture) {
    api.machines.clear();
    for path in ["/api/v1/vm/11", "/api/v1/vm/11/payments?limit=100&offset=0"] {
        api.read_errors
            .insert(path.into(), protocol::ReadError::NotFound);
    }
    api.calls.clear();
    api.urls.clear();
}
#[test]
fn provisioning_close_success_releases_setup_and_consumes_identities() {
    for stage in 0..3 {
        let (mut s, mut api) = associated_purchase();
        if stage > 0 {
            api.lose_invoice = stage == 1;
            assert!(issue_invoice(&mut s, &mut api).is_err());
            assert!(s.procurement.as_ref().unwrap().invoice.is_some());
        }
        if stage == 2 {
            api.clock = timestamp(
                s.procurement.as_ref().unwrap().payment.as_ref().unwrap()["expires"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        }
        let old = s.procurement.clone().unwrap();
        let allocation = s.allocation().clone();
        let prior = purchase_events(&s);
        let prior_files = s.storage.files();
        let before = s.next;
        disappear(&mut api);
        block_on(s.procurement_close(&mut api)).unwrap();
        assert_eq!(
            api.calls,
            [
                "GET /api/v1/vm",
                "GET /api/v1/vm/11",
                "GET /api/v1/vm/11/payments?limit=100&offset=0"
            ]
        );
        assert!(api.urls.iter().all(|u| u.starts_with(&old.origin)));
        assert_eq!(s.next, before + 1);
        let events = purchase_events(&s);
        for (name, bytes) in prior_files {
            assert_eq!(s.storage.files()[&name], bytes);
        }
        assert_eq!(
            serde_json::to_value(&events[..prior.len()]).unwrap(),
            serde_json::to_value(&prior).unwrap()
        );
        assert!(
            matches!(events.last().unwrap(), Event::Procurement(Record::Closed {vm_id:ProviderId::Number(11), inventory_status:200, detail_status:404, history_status:404, checked_at}) if *checked_at == api.clock)
        );
        assert!(s.procurement.is_none());
        assert!(s.dispatch.approved_entries.is_empty());
        assert!(s.dispatch.associations.is_empty());
        assert!(s.dispatch.current_installations.is_empty());
        assert!(s.dispatch.setup_approval.is_none());
        assert_eq!(s.allocation(), &allocation);
        assert!(
            s.procurement_view()["closed"]
                .as_str()
                .unwrap()
                .contains("recorded no payment")
        );
        assert_eq!(
            s.procurement_view()["closed"]
                .as_str()
                .unwrap()
                .contains("keep your proof of payment"),
            stage == 2
        );
        let mut loaded = reopen(&s);
        assert!(loaded.procurement.is_none());
        assert!(
            block_on(loaded.procurement_close(&mut api)).is_err(),
            "closure is final"
        );
        approve(&mut loaded, &mut api);
        let new = loaded.procurement.as_ref().unwrap();
        assert_ne!(new.identity, old.identity);
        assert_eq!(new.identity.index, old.identity.index + 1);
        assert!(loaded.closed_purchases.iter().any(|p| p == &old));
        let replayed = reopen(&loaded);
        assert_eq!(replayed.procurement, loaded.procurement);
        assert_eq!(replayed.closed_purchases, loaded.closed_purchases);
        assert_eq!(
            replayed.dispatch.approved_entries["machine-a"]
                .approved
                .identity,
            new.identity
        );
    }
}

#[test]
fn provisioning_close_local_refusals_write_and_send_nothing() {
    for case in [
        "paid",
        "unexpired",
        "handoff",
        "unsent",
        "uncertain",
        "wrong-account",
    ] {
        let (mut s, mut api) = if case == "unsent" || case == "uncertain" {
            let mut s = ready();
            let mut api = Fixture::new(false);
            approve(&mut s, &mut api);
            if case == "uncertain" {
                api.lose_create = true;
                assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
            }
            (s, api)
        } else {
            associated_purchase()
        };
        if ["paid", "unexpired", "handoff"].contains(&case) {
            assert!(issue_invoice(&mut s, &mut api).is_err());
            if case != "unexpired" {
                api.payments[0]["is_paid"] = true.into();
                if case == "paid" {
                    block_on(
                        s.procurement_commit(s.payment_record(api.payments[0].clone(), api.now())),
                    )
                    .unwrap();
                } else {
                    block_on(s.procurement_resume(&mut api, false)).unwrap();
                }
            }
        }
        if case == "wrong-account" {
            api.account = "b".repeat(64);
        }
        let files = s.storage.files();
        let p = s.procurement.clone();
        let setup = s.dispatch.setup_view();
        let allocation = s.allocation().clone();
        api.calls.clear();
        let error = block_on(s.procurement_close(&mut api)).unwrap_err();
        if case != "wrong-account" {
            assert_eq!(error, Vendor::Lnvps.close_refused(), "{case}");
        }
        assert!(api.calls.is_empty(), "{case}");
        assert_eq!(s.storage.files(), files, "{case}");
        assert_eq!(s.procurement, p);
        assert_eq!(s.dispatch.setup_view(), setup);
        assert_eq!(s.allocation(), &allocation);
    }
}

#[test]
fn provisioning_close_provider_refusals_keep_only_dispatched_protections() {
    for case in [
        "detail-ok",
        "403",
        "history-ok",
        "bare-404",
        "500",
        "timeout",
        "transport",
        "inventory-present",
        "inventory-refused",
        "inventory-over-bound",
        "inventory-malformed",
    ] {
        let (mut s, mut api) = associated_purchase();
        let vm = api.machines[0].clone();
        disappear(&mut api);
        let expected = match case {
            "inventory-present" => {
                api.machines.push(vm.clone());
                1
            }
            "inventory-over-bound" => {
                api.machines = (1..=129)
                    .map(|i| {
                        let mut v = vm.clone();
                        v["id"] = json!(100 + i);
                        v
                    })
                    .collect();
                1
            }
            "inventory-malformed" => {
                api.machines.push(json!({"id":99}));
                1
            }
            "inventory-refused" => {
                api.read_errors
                    .insert("/api/v1/vm".into(), "inventory refused".into());
                1
            }
            "history-ok" => {
                api.read_errors
                    .remove("/api/v1/vm/11/payments?limit=100&offset=0");
                3
            }
            "detail-ok" => {
                api.read_errors.remove("/api/v1/vm/11");
                api.read_values.insert("/api/v1/vm/11".into(), vm);
                2
            }
            other => {
                api.read_errors.insert(
                    "/api/v1/vm/11".into(),
                    protocol::ReadError::Refused(if other == "bare-404" {
                        protocol::READ_REFUSED.into()
                    } else {
                        other.into()
                    }),
                );
                2
            }
        };
        let p = s.procurement.clone();
        let setup = s.dispatch.setup_view();
        let allocation = s.allocation().clone();
        let before = s.next;
        assert!(block_on(s.procurement_close(&mut api)).is_err(), "{case}");
        assert_eq!(api.calls.len(), expected, "{case}");
        let mut p = p.unwrap();
        if case == "inventory-over-bound" {
            assert_eq!(s.next, before + 1);
            p.unverified_machines = (101..=108).map(ProviderId::from).collect();
            assert!(matches!(
                purchase_events(&s).last().unwrap(),
                Event::Procurement(Record::MachineEvidenceObserved { vm_ids })
                    if *vm_ids == p.unverified_machines
            ));
        } else {
            assert_eq!(s.next, before);
        }
        assert_eq!(s.procurement.as_ref(), Some(&p));
        assert_eq!(s.dispatch.setup_view(), setup);
        assert_eq!(s.allocation(), &allocation);
        assert_eq!(reopen(&s).procurement, Some(p));
    }
}

#[test]
fn provisioning_close_append_failures_do_not_release_purchase() {
    for fault in [Fault::Fail(1), Fault::LandThenFail(3)] {
        let (mut s, mut api) = associated_purchase();
        disappear(&mut api);
        let p = s.procurement.clone();
        let setup = s.dispatch.setup_view();
        let allocation = s.allocation().clone();
        api.fault_after = Some((
            "GET /api/v1/vm/11/payments?limit=100&offset=0".into(),
            s.storage.clone(),
            fault,
        ));
        assert!(block_on(s.procurement_close(&mut api)).is_err());
        assert_eq!(s.procurement, p);
        assert_eq!(s.dispatch.setup_view(), setup);
        assert_eq!(s.allocation(), &allocation);
        assert_eq!(api.calls.len(), 3);
    }
}

#[test]
fn provisioning_close_replay_checks_recorded_time_statuses_and_finality() {
    let (mut s, mut api) = associated_purchase();
    assert!(issue_invoice(&mut s, &mut api).is_err());
    let expiry = timestamp(
        s.procurement.as_ref().unwrap().payment.as_ref().unwrap()["expires"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let record = Record::Closed {
        vm_id: 11.into(),
        inventory_status: 206,
        detail_status: 404,
        history_status: 404,
        checked_at: expiry,
    };
    let mut missing_id = serde_json::to_value(&record).unwrap();
    missing_id["closed"]
        .as_object_mut()
        .unwrap()
        .remove("vm_id");
    assert!(serde_json::from_value::<Record>(missing_id).is_err());
    assert!(s.procurement_projection(&record).is_ok());
    for edit in [
        json!({"vm_id":12}),
        json!({"inventory_status":404}),
        json!({"detail_status":200}),
        json!({"history_status":200}),
        json!({"checked_at":expiry-1}),
    ] {
        let mut value = serde_json::to_value(&record).unwrap();
        for (k, v) in edit.as_object().unwrap() {
            value["closed"][k] = v.clone();
        }
        let bad: Record = serde_json::from_value(value).unwrap();
        assert!(s.procurement_projection(&bad).is_err());
    }
    block_on(s.procurement_commit(record.clone())).unwrap();
    assert!(s.procurement_projection(&record).is_err());
    for edit in [
        json!({"vm_id":12}),
        json!({"inventory_status":404}),
        json!({"detail_status":200}),
        json!({"history_status":200}),
        json!({"checked_at":expiry-1}),
    ] {
        let tampered = origin_journal(&s, |event| {
            if let Some(closed) = event.pointer_mut("/procurement/closed") {
                for (k, v) in edit.as_object().unwrap() {
                    closed[k] = v.clone();
                }
            }
        });
        assert!(block_on(unlock(tampered, &Fixed, pass())).is_err());
    }
    let missing_association = origin_journal(&s, |event| {
        if event.pointer("/procurement/associated").is_some() {
            *event = json!({"procurement":{"registration_sent":null}});
        }
    });
    assert!(block_on(unlock(missing_association, &Fixed, pass())).is_err());
    assert!(reopen(&s).procurement.is_none());
    let mut duplicate = reopen(&s);
    assert!(
        duplicate
            .replay_procurement(duplicate.next, &record)
            .is_err()
    );
    api.account = "b".repeat(64);
    approve(&mut duplicate, &mut api);
    // The reply is lost, so no machine is named and the hand-built association below decides.
    api.lose_create = true;
    assert!(block_on(duplicate.procurement_resume(&mut api, false)).is_err());
    let p = duplicate.procurement.as_ref().unwrap().clone();
    let old_vm = fixtures::vm(&p.selected, 11);
    assert!(
        duplicate
            .procurement_projection(&Record::Associated(old_vm))
            .is_err()
    );
    let new_vm = fixtures::vm(&p.selected, 12);
    block_on(duplicate.procurement_commit(Record::Associated(new_vm))).unwrap();
    block_on(duplicate.procurement_commit(Record::BillingQuoted(Billing {
        vm_id: 12.into(),
        terms: fixtures::billing_terms(),
    })))
    .unwrap();
    for spelling in [
        fixtures::FIXTURE_PAYMENT_ID,
        &fixtures::FIXTURE_PAYMENT_ID.to_ascii_uppercase(),
    ] {
        let mut reused = fixtures::payment(12);
        reused["id"] = json!(spelling);
        assert!(
            duplicate
                .procurement_projection(&duplicate.payment_record(reused, api.now()))
                .is_err(),
            "closed payment id cannot enter a new purchase with spelling {spelling}"
        );
    }
    assert_eq!(reopen(&duplicate).procurement_view()["vm_id"], 12);
    let mut next_payment = fixtures::payment(12);
    next_payment["id"] = json!("bbcc");
    next_payment["is_paid"] = json!(true);
    block_on(duplicate.procurement_commit(duplicate.payment_record(next_payment, api.now())))
        .unwrap();
    let next_handoff = handoff(duplicate.procurement.as_ref().unwrap());
    block_on(duplicate.procurement_commit(next_handoff)).unwrap();
    let final_store = reopen(&duplicate);
    assert_eq!(final_store.procurement_view()["vm_id"], 12);
    assert_eq!(final_store.procurement_view()["payment"]["id"], "bbcc");
    assert!(final_store.poc_target("machine-a").is_some());
    assert_eq!(final_store.closed_purchases.len(), 1);
    assert_eq!(
        final_store.closed_purchases[0].vm.as_ref().unwrap()["id"],
        11
    );
}

#[test]
fn provisioning_close_post_read_recheck_uses_current_time() {
    let (mut s, mut api) = associated_purchase();
    assert!(issue_invoice(&mut s, &mut api).is_err());
    api.clock = timestamp(
        s.procurement.as_ref().unwrap().payment.as_ref().unwrap()["expires"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    disappear(&mut api);
    api.after_read_clock = Some((
        "/api/v1/vm/11/payments?limit=100&offset=0".into(),
        api.clock - 1,
    ));
    let before = s.next;
    let p = s.procurement.clone();
    assert_eq!(
        block_on(s.procurement_close(&mut api)).unwrap_err(),
        Vendor::Lnvps.close_refused()
    );
    assert_eq!(s.next, before);
    assert_eq!(s.procurement, p);
}

#[test]
fn provisioning_missing_refresh_keeps_earlier_paid_reading() {
    for route in [
        "/api/v1/vm/11",
        "/api/v1/vm/11/payments?limit=100&offset=0",
        fixtures::FIXTURE_PAYMENT_PATH,
    ] {
        let (mut s, mut api) = associated_purchase();
        let saved_payment = route != "/api/v1/vm/11/payments?limit=100&offset=0";
        if saved_payment {
            assert!(issue_invoice(&mut s, &mut api).is_err());
        }
        if route == "/api/v1/vm/11" {
            api.payments[0]["is_paid"] = true.into();
        }
        api.read_errors
            .insert(route.into(), protocol::ReadError::NotFound);
        let before = s.next;
        let error = block_on(s.procurement_resume(&mut api, false)).unwrap_err();
        assert_eq!(error, Vendor::Lnvps.missing_pause(&11.into()));
        assert_eq!(s.next, before + u64::from(route == "/api/v1/vm/11"));
        if route == "/api/v1/vm/11" {
            assert_eq!(
                s.procurement.as_ref().unwrap().payment.as_ref().unwrap()["is_paid"],
                true
            );
            assert!(!close_eligible(s.procurement.as_ref().unwrap(), u64::MAX));
            assert!(
                matches!(purchase_events(&s).last().unwrap(),Event::Procurement(Record::Payment { payment: pay, .. }) if pay["is_paid"]==true)
            );
        } else if !saved_payment {
            assert!(close_eligible(s.procurement.as_ref().unwrap(), api.clock));
        }
        let before = s.next;
        api.read_errors.insert(
            route.into(),
            protocol::ReadError::Refused(protocol::READ_REFUSED.into()),
        );
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            protocol::READ_REFUSED
        );
        assert_eq!(s.next, before + u64::from(route == "/api/v1/vm/11"));
    }
}

#[test]
fn poc_machine_payment_poll_reads_only_saved_payment_without_effects() {
    let (mut store, mut api) = nanosecond_invoice();
    let before = api.calls.len();
    let saved = store.procurement.as_ref().unwrap().clone();
    for _ in 0..3 {
        block_on(store.procurement_payment_check(&mut api)).unwrap();
    }
    assert_eq!(api.calls.len(), before + 3);
    assert!(
        api.calls[before..]
            .iter()
            .all(|call| call == &format!("GET {}", fixtures::FIXTURE_PAYMENT_PATH))
    );
    assert_eq!(store.procurement.as_ref().unwrap().invoice, saved.invoice);
    assert_eq!(store.procurement.as_ref().unwrap().vm, saved.vm);
    assert!(store.procurement.as_ref().unwrap().target.is_none());
    api.payments[0]["is_paid"] = json!(true);
    block_on(store.procurement_payment_check(&mut api)).unwrap();
    let after = api.calls.len();
    block_on(store.procurement_payment_check(&mut api)).unwrap();
    assert_eq!(api.calls.len(), after);
    let mut replayed = reopen(&store);
    block_on(replayed.procurement_payment_check(&mut api)).unwrap();
    assert_eq!(api.calls.len(), after);
}

fn paid_wait() -> (Store<MemoryStorage>, Fixture) {
    paid_wait_from(Fixture::new(false))
}
/// The same wait for a machine whose provider had published no host key when it was made.
fn paid_wait_unpublished() -> (Store<MemoryStorage>, Fixture) {
    let mut api = Fixture::new(false);
    api.vm_change = Some(("/host_ssh_keys".into(), json!([])));
    let (store, mut api) = paid_wait_from(api);
    api.vm_change = None;
    (store, api)
}
fn paid_wait_from(api: Fixture) -> (Store<MemoryStorage>, Fixture) {
    let (mut store, mut api) = nanosecond_invoice_from(api);
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(store.procurement_payment_check(&mut api)).unwrap();
    api.calls.clear();
    (store, api)
}
fn observations(store: &Store<MemoryStorage>) -> usize {
    purchase_events(store)
        .iter()
        .filter(|event| matches!(event, Event::Procurement(Record::Observation(_))))
        .count()
}

#[test]
fn provisioning_readiness_boundary_is_paid_only_and_stops_at_handoff() {
    let mut store = ready();
    let mut api = Fixture::new(false);
    for stage in 0..5 {
        let before = store.storage.files();
        let traffic = api.calls.len();
        block_on(store.procurement_readiness_check(&mut api)).unwrap();
        assert_eq!(
            store.storage.files(),
            before,
            "ineligible stage {stage} writes nothing"
        );
        assert_eq!(api.calls.len(), traffic);
        match stage {
            0 => approve(&mut store, &mut api),
            1 => {
                store.procurement.as_mut().unwrap().registration_sent = true;
            }
            2 => {
                store.procurement.as_mut().unwrap().registration_sent = false;
                assert!(issue_invoice(&mut store, &mut api).is_err());
            }
            3 => {
                store.procurement.as_mut().unwrap().pending_selection =
                    Some(api.current_selection.clone());
            }
            _ => {}
        }
    }
    let (mut store, mut api) = paid_wait();
    let mut pending = reopen(&store);
    pending.procurement.as_mut().unwrap().pending_selection = Some(api.current_selection.clone());
    let before = pending.storage.files();
    block_on(pending.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(pending.storage.files(), before);
    assert!(api.calls.is_empty());
    block_on(store.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(api.calls, ["GET /api/v1/vm/11"]);
    assert!(store.procurement.as_ref().unwrap().target.is_some());
    let before = store.storage.files();
    block_on(store.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(store.storage.files(), before);
    assert_eq!(api.calls.len(), 1);
    assert!(
        reopen(&store)
            .procurement
            .as_ref()
            .unwrap()
            .target
            .is_some()
    );
}

#[test]
fn provisioning_first_contact_timeout_archives_a_paid_purchase_only_on_request() {
    let (store, mut api) = paid_wait();
    let paid = store.procurement.as_ref().unwrap().paid_at.unwrap();
    let wait = protocol::readiness_wait_seconds();
    // Inside the wait the purchase cannot be archived, and the refusal writes nothing.
    let mut early = reopen(&store);
    api.clock = paid + wait - 1;
    let before = early.storage.files();
    assert!(block_on(early.procurement_stop(&mut api, StopStage::FirstContact)).is_err());
    assert_eq!(early.storage.files(), before);
    assert!(early.procurement.is_some());
    // The timeout alone archives nothing: the purchase stays until the operator asks.
    let mut late = reopen(&store);
    api.clock = paid + wait;
    api.calls.clear();
    assert_eq!(
        block_on(late.procurement_readiness_check(&mut api)).unwrap_err(),
        protocol::READINESS_STOP
    );
    assert!(late.procurement.is_some());
    assert!(!late.procurement_can_start());
    // On request it is archived without a provider request, and another purchase can start.
    block_on(late.procurement_stop(&mut api, StopStage::FirstContact)).unwrap();
    assert!(api.calls.is_empty());
    assert!(late.procurement.is_none());
    assert!(late.procurement_can_start());
    let closed = late.procurement_view()["closed"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(closed.starts_with("Stopped: machine 11 never answered its first contact"));
    assert!(closed.contains("stays paid for and untouched at the provider"));
    let loaded = reopen(&late);
    assert!(loaded.procurement.is_none());
    assert_eq!(loaded.closed_purchases, late.closed_purchases);
    assert_eq!(loaded.procurement_view()["closed"], closed.as_str());
    // Replay enforces the same wait and excludes records that claim a provider read.
    for (read_status, checked_at) in [(200, paid + wait), (0, paid + wait - 1)] {
        let mut forged = reopen(&store);
        assert!(
            block_on(forged.procurement_commit(Record::PurchaseStopped(Stopped {
                checked_at,
                stage: StopStage::FirstContact,
                read_status,
                failing_ids: Vec::new(),
                history: Vec::new(),
            })))
            .is_err()
        );
    }
}

#[test]
fn provisioning_readiness_paid_clock_is_atomic_immutable_and_fences_late_reads() {
    let (store, mut api) = paid_wait();
    let paid = store.procurement.as_ref().unwrap().paid_at.unwrap();
    assert_eq!(paid, api.clock);
    assert_eq!(protocol::readiness_poll_seconds(), 60);
    assert_eq!(protocol::readiness_wait_seconds(), 10800);
    assert!(purchase_events(&store).iter().any(|event| matches!(event, Event::Procurement(Record::Payment { payment, paid_at: Some(at) }) if payment["is_paid"] == true && *at == paid)));
    let mut later = reopen(&store);
    api.clock += 300;
    block_on(later.procurement_commit(later.payment_record(api.payments[0].clone(), api.now())))
        .unwrap();
    assert_eq!(
        reopen(&later).procurement.as_ref().unwrap().paid_at,
        Some(paid)
    );
    for automatic in [true, false] {
        let mut late = reopen(&store);
        api.clock = paid + 10800;
        api.calls.clear();
        let error = if automatic {
            block_on(late.procurement_readiness_check(&mut api))
        } else {
            block_on(late.procurement_resume(&mut api, false))
        }
        .unwrap_err();
        assert_eq!(error, protocol::READINESS_STOP);
        assert!(api.calls.is_empty());
        assert!(late.procurement.as_ref().unwrap().target.is_none());
        let mut crossing = reopen(&store);
        api.clock = paid + 10799;
        api.after_read_clock = Some(("/api/v1/vm/11".into(), paid + 10800));
        let count = observations(&crossing);
        let error = if automatic {
            block_on(crossing.procurement_readiness_check(&mut api))
        } else {
            block_on(crossing.procurement_resume(&mut api, false))
        }
        .unwrap_err();
        assert_eq!(error, protocol::READINESS_STOP);
        assert_eq!(observations(&crossing), count);
        assert!(crossing.procurement.as_ref().unwrap().target.is_none());
    }
    let mut before_deadline = reopen(&store);
    api.clock = paid + 10799;
    block_on(before_deadline.procurement_readiness_check(&mut api)).unwrap();
    assert!(
        before_deadline
            .procurement
            .as_ref()
            .unwrap()
            .target
            .is_some()
    );
    let (mut failed, mut api) = nanosecond_invoice();
    api.payments[0]["is_paid"] = true.into();
    failed.storage.fault(Fault::Fail(1));
    assert!(block_on(failed.procurement_payment_check(&mut api)).is_err());
    let restored = reopen(&failed);
    assert_eq!(restored.procurement.as_ref().unwrap().paid_at, None);
    assert_eq!(
        restored
            .procurement
            .as_ref()
            .unwrap()
            .payment
            .as_ref()
            .unwrap()["is_paid"],
        false
    );
}

#[test]
fn provisioning_readiness_clock_ignores_invoice_dates_and_lost_append_reply() {
    for offset in [-86400i64, 86400] {
        let (mut store, mut api) = nanosecond_invoice();
        api.clock = api.clock.checked_add_signed(offset).unwrap();
        api.payments[0]["is_paid"] = true.into();
        block_on(store.procurement_payment_check(&mut api)).unwrap();
        let saved = reopen(&store);
        assert_eq!(saved.procurement.as_ref().unwrap().paid_at, Some(api.clock));
        assert_ne!(
            api.clock,
            timestamp(text(&api.payments[0], "created", 40).unwrap()).unwrap()
        );
    }
    let (mut store, mut api) = nanosecond_invoice();
    api.payments[0]["is_paid"] = true.into();
    store.storage.fault(Fault::LandThenFail(3));
    assert!(block_on(store.procurement_payment_check(&mut api)).is_err());
    let saved = reopen(&store);
    assert_eq!(saved.procurement.as_ref().unwrap().paid_at, Some(api.clock));
    assert_eq!(
        saved
            .procurement
            .as_ref()
            .unwrap()
            .payment
            .as_ref()
            .unwrap()["is_paid"],
        true
    );
}

#[test]
fn provisioning_readiness_suppresses_only_valid_unchanged_observations_and_keeps_protection() {
    let (mut store, mut api) = paid_wait();
    let read = |store: &mut Store<MemoryStorage>, api: &mut Fixture| {
        block_on(store.procurement_readiness_check(api)).unwrap_err()
    };
    api.machines[0]["host_ssh_keys"] = json!([]);
    read(&mut store, &mut api);
    let baseline = observations(&store);
    for _ in 0..3 {
        api.clock += 60;
        read(&mut store, &mut api);
    }
    assert_eq!(
        observations(&store),
        baseline,
        "unchanged automatic readings append zero procurement Observations"
    );
    for (field, value) in [
        ("status", json!({"state":"starting"})),
        ("host_ssh_keys", json!(fixtures::publications(false))),
        ("ip_assignments", json!([{"ip":"192.0.2.20/24"}])),
    ] {
        let before = observations(&store);
        api.machines[0][field] = value;
        read(&mut store, &mut api);
        assert_eq!(observations(&store), before + 1, "only {field} changed");
    }
    let before = observations(&store);
    api.machines[0]["template"]["cpu"] = json!(999);
    assert_eq!(
        read(&mut store, &mut api),
        REFUSED,
        "invalid matching response must fail projection rather than enter the boot wait"
    );
    assert_eq!(
        observations(&store),
        before,
        "matching status/key/address cannot conceal invalid complete response"
    );
    let restored = reopen(&store);
    assert_eq!(observations(&restored), observations(&store));
    assert_eq!(
        purchase_events(&restored)
            .iter()
            .filter(|event| matches!(event, Event::Procurement(Record::Handoff { .. })))
            .count(),
        0,
        "Handoff is counted separately from observations"
    );
}

#[test]
fn provisioning_readiness_skips_reordered_keys_and_handoff_uses_recorded_publication() {
    let (mut store, mut api) = paid_wait();
    let extra =
        json!({"key_type":"ssh-other","public_key":"test-only","fingerprint_sha256":"test-only"});
    api.machines[0]["host_ssh_keys"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    block_on(store.procurement_commit(Record::Observation(api.machines[0].clone()))).unwrap();
    let recorded =
        store.procurement.as_ref().unwrap().vm.as_ref().unwrap()["host_ssh_keys"].clone();
    api.machines[0]["host_ssh_keys"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let before = observations(&store);
    block_on(store.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(
        observations(&store),
        before,
        "same-set reordered reading must be skipped"
    );
    assert_eq!(
        store
            .procurement
            .as_ref()
            .unwrap()
            .publication
            .as_ref()
            .unwrap()["host_ssh_keys"],
        recorded
    );
    assert!(
        reopen(&store)
            .procurement
            .as_ref()
            .unwrap()
            .target
            .is_some()
    );
}

/// A custom order for one IPv4 and one IPv6 address whose machine the provider creates without
/// addresses, as public LNVPS does until payment.
fn addressless_custom() -> Fixture {
    let mut api = Fixture::new(true);
    api.current_selection = fixtures::dual_stack_selection();
    api.vm_change = Some(("/ip_assignments".into(), json!([])));
    api
}
fn ips(list: &[&str]) -> Value {
    json!(list.iter().map(|ip| json!({"ip":ip})).collect::<Vec<_>>())
}
fn readiness_kind(result: Result<(), String>) -> &'static str {
    Vendor::Lnvps.readiness_kind(&result)
}

#[test]
fn provisioning_custom_machine_without_addresses_associates_and_hands_off_on_ordered_addresses() {
    let mut s = ready();
    let mut api = addressless_custom();
    approve(&mut s, &mut api);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert_eq!(s.procurement_view()["vm_id"], 11);
    assert_eq!(
        s.procurement.as_ref().unwrap().vm.as_ref().unwrap()["ip_assignments"],
        json!([])
    );
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    // After payment the purchase waits in the address state until exactly the ordered counts appear.
    for list in [&[][..], &["2001:db8::10/64"][..], &["192.0.2.10/24"][..]] {
        api.machines[0]["ip_assignments"] = ips(list);
        api.clock += 60;
        assert_eq!(
            readiness_kind(block_on(s.procurement_readiness_check(&mut api))),
            "address",
            "{list:?}"
        );
        assert!(s.procurement.as_ref().unwrap().target.is_none());
        assert!(s.poc_target("machine-a").is_none());
    }
    // The recorded machine has its IPv4 only, so no Handoff can be recorded on any path.
    assert_eq!(
        s.procurement.as_ref().unwrap().vm.as_ref().unwrap()["ip_assignments"],
        ips(&["192.0.2.10/24"])
    );
    assert_eq!(
        readiness_kind(
            s.procurement_projection(&handoff(s.procurement.as_ref().unwrap()))
                .map(drop)
        ),
        "address"
    );
    // More addresses than ordered, or an unusable entry, wait on automatic readiness and on
    // Resume: the reading is recorded as usual and never hands off.
    for list in [
        &["192.0.2.10/24", "2001:db8::10/64", "2001:db8::11/64"][..],
        &["192.0.2.10/24", "192.0.2.11/24", "2001:db8::10/64"][..],
        &["192.0.2.10/24", "invalid:ipv6"][..],
    ] {
        api.machines[0]["ip_assignments"] = ips(list);
        api.clock += 60;
        let before = observations(&s);
        assert_eq!(
            readiness_kind(block_on(s.procurement_readiness_check(&mut api))),
            "address",
            "{list:?}"
        );
        assert_eq!(
            readiness_kind(block_on(s.procurement_resume(&mut api, false))),
            "address",
            "{list:?}"
        );
        assert!(s.procurement.as_ref().unwrap().target.is_none());
        assert!(s.poc_target("machine-a").is_none());
        // Resume always records its reading.
        assert!(observations(&s) > before, "{list:?}");
        assert_eq!(
            s.procurement.as_ref().unwrap().vm.as_ref().unwrap()["ip_assignments"],
            ips(list)
        );
        assert_eq!(reopen(&s).procurement, s.procurement, "{list:?}");
    }
    // State, key set and IPv4 are unchanged from the recorded reading; the new IPv6 alone is
    // recorded and the purchase hands off.
    let before = observations(&s);
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24", "2001:db8::10/64"]);
    api.clock += 60;
    block_on(s.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(observations(&s), before + 1);
    assert_eq!(s.poc_target("machine-a").unwrap().host, "192.0.2.10");
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
}

#[test]
fn provisioning_custom_handoff_waits_on_explicit_resume_as_on_automatic_readiness() {
    let mut s = ready();
    let mut api = addressless_custom();
    approve(&mut s, &mut api);
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24"]);
    assert_eq!(
        readiness_kind(block_on(s.procurement_resume(&mut api, false))),
        "address"
    );
    assert!(s.poc_target("machine-a").is_none());
    api.machines[0]["ip_assignments"] = ips(&["2001:db8::10/64", "192.0.2.10/24"]);
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    assert_eq!(s.poc_target("machine-a").unwrap().host, "192.0.2.10");
}

#[test]
fn provisioning_addressless_custom_machines_keep_the_one_create_tie() {
    for case in ["twin", "late", "other_key"] {
        let mut s = ready();
        let mut api = addressless_custom();
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        api.lose_create = false;
        assert!(s.procurement.as_ref().unwrap().vm.is_none());
        // Beside the order's machine 11, another unpaid machine without addresses.
        let mut other = api.machines[0].clone();
        other["id"] = json!(10);
        match case {
            "twin" => {}
            "late" => other["created"] = json!("2026-11-06T14:10:00Z"),
            _ => other["ssh_key"]["id"] = json!(8),
        }
        api.machines.push(other);
        api.any_vm_reads = true;
        let mut s = reopen(&s);
        let result = block_on(s.procurement_resume(&mut api, false));
        match case {
            // Two matching machines and no reply naming one: neither is adopted, nothing is
            // recorded as a spare, and the purchase can be stopped after the stop window.
            "twin" => assert_uncertain_with_stop(&mut s, &mut api, result, case),
            // A machine outside the creation window keeps the order uncertain.
            "late" => {
                assert!(
                    result.unwrap_err().contains("Create evidence incomplete"),
                    "{case}"
                );
                assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{case}");
            }
            // A machine under another key is never a candidate.
            _ => {
                assert!(result.unwrap_err().contains("initial Lightning"), "{case}");
                assert_eq!(s.procurement_view()["vm_id"], 11, "{case}");
                assert_eq!(s.procurement_view()["duplicate_orders"], json!([]));
            }
        }
        assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1, "{case}");
        assert_eq!(reopen(&s).procurement, s.procurement, "{case}");
    }
}

fn create_answers(s: &Store<MemoryStorage>) -> Vec<ProviderId> {
    purchase_events(s)
        .iter()
        .filter_map(|event| match event {
            Event::Procurement(Record::CreateAnswered { vm_id }) => Some(vm_id.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn provisioning_create_reply_ties_the_purchase_to_the_machine_it_names() {
    for custom in [false, true] {
        for case in ["named", "other_key", "absent", "text_id", "no_id"] {
            let label = format!("{case} custom={custom}");
            let mut s = ready();
            let mut api = Fixture::new(custom);
            match case {
                "named" => {}
                // The reply names machine 11, which the provider made under another key.
                "other_key" => api.vm_change = Some(("/ssh_key/id".into(), json!(8))),
                // The reply names machine 13, which never shows up; the machine made is 11.
                "absent" => api.reply_change = Some(("/id".into(), json!(13))),
                // A reply whose machine id can't be read counts as lost.
                "text_id" => api.reply_change = Some(("/id".into(), json!("11"))),
                _ => api.reply_change = Some(("/id".into(), Value::Null)),
            }
            approve(&mut s, &mut api);
            // The first check cannot finish (its detail read fails or nothing matches), so a
            // second matching machine can appear before association.
            api.read_errors
                .insert("/api/v1/vm/11".into(), "lost".into());
            assert!(
                block_on(s.procurement_resume(&mut api, false)).is_err(),
                "{label}"
            );
            assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
            let named = match case {
                "named" | "other_key" => Some(11),
                "absent" => Some(13),
                _ => None,
            };
            assert_eq!(
                s.procurement.as_ref().unwrap().create_vm,
                named.map(ProviderId::from),
                "{label}"
            );
            assert_eq!(create_answers(&s), Vec::from_iter(named), "{label}");
            // Beside it, a matching unpaid machine 10 from the same create window and key.
            api.machines.push(fixtures::vm(&api.current_selection, 10));
            api.any_vm_reads = true;
            api.read_errors.clear();
            // Replay restores the named machine.
            let mut s = reopen(&s);
            assert_eq!(
                s.procurement.as_ref().unwrap().create_vm,
                named.map(ProviderId::from),
                "{label}"
            );
            let result = block_on(s.procurement_resume(&mut api, false));
            match case {
                // The named machine is adopted; the lower matching one is a spare.
                "named" => {
                    assert!(result.unwrap_err().contains("initial Lightning"), "{label}");
                    assert_eq!(s.procurement_view()["vm_id"], 11, "{label}");
                    assert_eq!(s.procurement_view()["duplicate_orders"], json!([10]));
                }
                // The named machine failed a check or never appeared: no other machine stands
                // in for it, though machine 10 (and in "absent" also 11) matches.
                "other_key" | "absent" => {
                    assert_eq!(
                        result.unwrap_err(),
                        "Create evidence incomplete or conflicting; no order is retried.",
                        "{label}"
                    );
                    assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
                    assert!(
                        s.procurement.as_ref().unwrap().duplicate_orders.is_empty(),
                        "{label}"
                    );
                    // Five minutes after the send the purchase can be stopped instead.
                    api.clock += 300;
                    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
                    assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
                    assert_eq!(
                        s.procurement_view()["stop"]["stage"],
                        "before_machine",
                        "{label}"
                    );
                }
                // Without a readable name it is as for a lost reply: two machines pass, so
                // neither is adopted.
                _ => assert_uncertain_with_stop(&mut s, &mut api, result, &label),
            }
            let create = if custom {
                "POST /api/v1/vm/custom-template"
            } else {
                "POST /api/v1/vm"
            };
            assert_eq!(api.count(create), 1, "{label}");
            assert_eq!(reopen(&s).procurement, s.procurement, "{label}");
        }
    }
}

#[test]
fn provisioning_create_answer_is_saved_once_and_binds_association() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.lose_create = true;
    approve(&mut s, &mut api);
    let event = purchase_events(&s).pop();
    let Some(Event::Procurement(Record::Approved(approved))) = &event else {
        panic!("the approval is the last event");
    };
    let approved = approved.clone();
    let answer = |vm_id: u64| Record::CreateAnswered {
        vm_id: vm_id.into(),
    };
    assert!(commit(&mut s, answer(11)).is_err(), "no send yet");
    // An approval cannot arrive with a named machine.
    let mut prefilled = serde_json::to_value(&*approved).unwrap();
    prefilled["create_vm"] = json!(11);
    let prefilled: Purchase = serde_json::from_value(prefilled).unwrap();
    let mut files = s.storage.files();
    files.remove(&s.records().last().unwrap().to_string());
    let before = block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass())).unwrap();
    assert!(
        before
            .procurement_projection(&Record::Approved(approved))
            .is_ok()
    );
    assert!(
        before
            .procurement_projection(&Record::Approved(Box::new(prefilled)))
            .is_err()
    );
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    let mut twin = api.machines[0].clone();
    twin["id"] = json!(10);
    api.machines.push(twin.clone());
    // Without a named machine the lower one could be chosen.
    assert!(
        s.procurement_projection(&Record::Associated(twin.clone()))
            .is_ok()
    );
    assert!(commit(&mut s, answer(0)).is_err());
    commit(&mut s, answer(11)).unwrap();
    assert!(commit(&mut s, answer(11)).is_err(), "saved once");
    assert!(commit(&mut s, answer(12)).is_err(), "saved once");
    // Machine 10 passes every other check but is not the machine the reply named.
    assert!(
        s.procurement_projection(&Record::Associated(twin.clone()))
            .is_err()
    );
    assert!(
        s.procurement_projection(&Record::AssociatedWithSpares {
            vm: twin,
            spare_ids: vec![11.into()],
        })
        .is_err()
    );
    // The named machine may be chosen over the lower spare, and nothing is saved after it.
    commit(
        &mut s,
        Record::AssociatedWithSpares {
            vm: api.machines[0].clone(),
            spare_ids: vec![10.into()],
        },
    )
    .unwrap();
    assert!(commit(&mut s, answer(11)).is_err(), "after association");
    let saved = reopen(&s);
    assert_eq!(saved.procurement, s.procurement);
    assert_eq!(
        saved.procurement.as_ref().unwrap().create_vm,
        Some(11.into())
    );
    // The record is the documented shape.
    assert_eq!(
        serde_json::to_value(answer(11)).unwrap(),
        json!({"create_answered": {"vm_id": 11}})
    );
}

#[test]
fn provisioning_lost_reply_still_adopts_the_sole_passing_machine() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.lose_create = false;
        assert_eq!(s.procurement.as_ref().unwrap().create_vm, None);
        // Beside it, a machine under another key: never a candidate.
        let mut other = api.machines[0].clone();
        other["id"] = json!(10);
        other["ssh_key"]["id"] = json!(8);
        api.machines.push(other);
        api.any_vm_reads = true;
        let mut s = reopen(&s);
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning"),
            "{custom}"
        );
        assert_eq!(s.procurement_view()["vm_id"], 11, "{custom}");
        assert_eq!(
            s.procurement_view()["duplicate_orders"],
            json!([]),
            "{custom}"
        );
        let associations: Vec<_> = purchase_events(&s)
            .iter()
            .filter_map(|event| match event {
                Event::Procurement(Record::Associated(vm)) => Some(vm["id"].clone()),
                Event::Procurement(Record::AssociatedWithSpares { vm, .. }) => {
                    Some(json!({"with_spares": vm["id"]}))
                }
                _ => None,
            })
            .collect();
        assert_eq!(associations, [json!(11)], "{custom}");
        let create = if custom {
            "POST /api/v1/vm/custom-template"
        } else {
            "POST /api/v1/vm"
        };
        assert_eq!(api.count(create), 1, "{custom}");
        assert_eq!(reopen(&s).procurement, s.procurement, "{custom}");
    }
}

#[test]
fn provisioning_unnamed_association_records_no_spare_but_older_journals_replay() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.lose_create = true;
    approve(&mut s, &mut api);
    // New approvals carry the rule; an approval saved before it does not.
    let event = purchase_events(&s).pop();
    let Some(Event::Procurement(Record::Approved(approved))) = &event else {
        panic!("the approval is the last event");
    };
    assert_eq!(
        serde_json::to_value(&**approved).unwrap()["sole_unnamed"],
        json!(true)
    );
    let mut legacy = approved_before_sole_rule(&s);
    assert!(
        serde_json::to_value(legacy.procurement.as_ref().unwrap())
            .unwrap()
            .get("sole_unnamed")
            .is_none()
    );
    let mut legacy_api = Fixture::new(false);
    legacy_api.lose_create = true;
    for (store, api) in [(&mut s, &mut api), (&mut legacy, &mut legacy_api)] {
        assert_eq!(
            block_on(store.procurement_resume(api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        assert_eq!(api.machines.len(), 1);
    }
    let eleven = api.machines[0].clone();
    let mut ten = eleven.clone();
    ten["id"] = json!(10);
    let mut twelve = eleven.clone();
    twelve["id"] = json!(12);
    let with_spares = |vm: &Value, spare_ids: Vec<u64>| Record::AssociatedWithSpares {
        vm: vm.clone(),
        spare_ids: spare_ids.into_iter().map(ProviderId::from).collect(),
    };
    // No reply named a machine: an association may record no spare with it or before it.
    assert!(
        s.procurement_projection(&with_spares(&ten, vec![11]))
            .is_err()
    );
    assert!(
        s.procurement_projection(&with_spares(&eleven, vec![12]))
            .is_err()
    );
    let mut spared = reopen(&s);
    commit(
        &mut spared,
        Record::SpareOrdersObserved {
            vm_ids: vec![12.into()],
        },
    )
    .unwrap();
    assert!(
        spared
            .procurement_projection(&Record::Associated(eleven.clone()))
            .is_err()
    );
    // Written directly, such a record refuses replay.
    block_on(spared.commit(&Event::Procurement(Record::Associated(eleven.clone())))).unwrap();
    assert!(
        block_on(unlock(
            MemoryStorage::with_files(spared.storage.files()),
            &Fixed,
            pass(),
        ))
        .is_err()
    );
    let mut forged = reopen(&s);
    block_on(forged.commit(&Event::Procurement(with_spares(&ten, vec![11])))).unwrap();
    assert!(
        block_on(unlock(
            MemoryStorage::with_files(forged.storage.files()),
            &Fixed,
            pass(),
        ))
        .is_err()
    );
    // The sole machine alone is accepted and replays.
    commit(&mut s, Record::Associated(eleven.clone())).unwrap();
    assert_eq!(reopen(&s).procurement, s.procurement);
    // A journal saved before the rule keeps its lowest-id association with a spare.
    commit(&mut legacy, with_spares(&ten, vec![11])).unwrap();
    let loaded = reopen(&legacy);
    assert_eq!(loaded.procurement, legacy.procurement);
    assert_eq!(loaded.procurement_view()["vm_id"], 10);
    assert_eq!(loaded.procurement_view()["duplicate_orders"], json!([11]));
}

#[test]
fn provisioning_named_first_reply_is_never_sent_again_to_a_honouring_provider() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.catalogue_claim = Some(json!(true));
        api.honours = true;
        approve(&mut s, &mut api);
        // The reply names 11, but its detail read is lost, so reconciliation pauses.
        api.read_errors
            .insert("/api/v1/vm/11".into(), "lost".into());
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        let saved = s.procurement.as_ref().unwrap();
        assert!(saved.honours_order_id, "{custom}");
        assert_eq!(saved.create_vm, Some(11.into()), "{custom}");
        assert!(saved.vm.is_none(), "{custom}");
        let create = if custom {
            "POST /api/v1/vm/custom-template"
        } else {
            "POST /api/v1/vm"
        };
        assert_eq!(api.count(create), 1, "{custom}");
        // A re-send record is refused once the first reply named the machine.
        assert!(
            s.procurement_projection(&Record::CreateResent { at: api.now() })
                .is_err(),
            "{custom}"
        );
        // Resume, still with the detail read lost, only reads: no catalogue read, no create.
        let mut s = reopen(&s);
        api.read_errors
            .insert("/api/v1/vm/11".into(), "lost".into());
        let before = api.calls.len();
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        assert!(
            api.calls[before..].iter().all(
                |call| call.starts_with("GET /api/v1/vm") && call != "GET /api/v1/vm/templates"
            ),
            "{custom}: {:?}",
            &api.calls[before..]
        );
        assert_eq!(api.count(create), 1, "{custom}");
        // Once the named machine passes, it is adopted, still with one create sent.
        let mut s = reopen(&s);
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning"),
            "{custom}"
        );
        assert_eq!(s.procurement_view()["vm_id"], 11, "{custom}");
        assert_eq!(api.count(create), 1, "{custom}");
        assert_eq!(api.create_order_ids.len(), 1, "{custom}");
        assert!(!has_event(&honour_events(&s), "create_resent"), "{custom}");
        assert_eq!(s.procurement.as_ref().unwrap().resent_at, None, "{custom}");
        assert_eq!(reopen(&s).procurement, s.procurement, "{custom}");
    }
}

#[test]
fn provisioning_refused_create_answer_stops_procurement_in_the_open_store() {
    for custom in [false, true] {
        for honours in [false, true] {
            let label = format!("custom={custom} honours={honours}");
            let mut s = ready();
            let mut api = Fixture::new(custom);
            if honours {
                api.catalogue_claim = Some(json!(true));
                api.honours = true;
            }
            approve(&mut s, &mut api);
            // These bytes appear only in the record that saves the reply's machine, so the
            // journal's output guard refuses that record before anything is written.
            s.hold_test_credential(b"create_answered");
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                crate::poc::wait::JOURNAL_REFUSED,
                "{label}"
            );
            let saved = s.procurement.as_ref().unwrap();
            assert_eq!(saved.honours_order_id, honours, "{label}");
            assert_eq!(saved.create_vm, None, "{label}");
            assert!(saved.vm.is_none(), "{label}");
            assert!(create_answers(&s).is_empty(), "{label}");
            let create = if custom {
                "POST /api/v1/vm/custom-template"
            } else {
                "POST /api/v1/vm"
            };
            assert_eq!(api.count(create), 1, "{label}");
            // A further Resume in the same open store sends no create or re-send and does not
            // adopt machine 11, the sole match; it reads nothing and writes nothing.
            let files = s.storage.files();
            let before = api.calls.len();
            let result = block_on(s.procurement_resume(&mut api, false));
            assert_eq!(api.count(create), 1, "{label}");
            assert_eq!(api.create_order_ids.len(), 1, "{label}");
            assert_eq!(s.procurement.as_ref().unwrap().resent_at, None, "{label}");
            assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
            assert!(
                api.calls[before..].is_empty(),
                "{label}: {:?}",
                &api.calls[before..]
            );
            assert_eq!(s.storage.files(), files, "{label}");
            // Purchasing reports blocked until the store is reopened; the store itself is not
            // stopped, as nothing was written.
            assert_eq!(
                result.unwrap_err(),
                crate::poc::wait::JOURNAL_REFUSED,
                "{label}"
            );
            assert!(s.procurement_ready().is_err(), "{label}");
            assert_eq!(s.failed, None, "{label}");
            assert_eq!(
                s.procurement_failed.as_deref(),
                Some(crate::poc::wait::JOURNAL_REFUSED),
                "{label}"
            );
            assert_eq!(reopen(&s).procurement, s.procurement, "{label}");
        }
    }
}

#[test]
fn provisioning_refused_resend_answer_stops_procurement_in_the_open_store() {
    for custom in [false, true] {
        for refused in [false, true] {
            for withdrawn in [false, true] {
                let label = format!("custom={custom} refused={refused} withdrawn={withdrawn}");
                let (s, mut api, route) = lost_reply_to_a_honouring_provider(custom);
                let create = format!("POST {route}");
                if refused {
                    // The re-send is refused with a 4xx: the answer and the refusal in one record.
                    api.order_response = Some((
                        409,
                        serde_json::to_vec(&json!({"error":"order_id has already been used"}))
                            .unwrap(),
                    ));
                } else {
                    // The re-send's reply names 13, which never appears; 11 is the one machine
                    // that passes, so only the saved name keeps 11 from standing in.
                    let mut absent = api.machines[0].clone();
                    absent["id"] = json!(13);
                    api.read_values.insert(route.into(), absent);
                }
                let mut s = reopen(&s);
                // These bytes appear only in the record that saves the re-send's answer, so the
                // journal's output guard refuses that record before anything is written.
                s.hold_test_credential(b"resend_answered\"");
                assert_eq!(
                    block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                    crate::poc::wait::JOURNAL_REFUSED,
                    "{label}"
                );
                api.status = 200;
                assert_eq!(api.count(&create), 2, "{label}");
                let saved = s.procurement.as_ref().unwrap();
                assert!(saved.resent_at.is_some(), "{label}");
                assert!(!saved.resend_answered, "{label}");
                assert_eq!(saved.resend_vm, None, "{label}");
                assert_eq!(saved.create_vm, None, "{label}");
                assert!(saved.honours_order_id, "{label}");
                assert!(saved.vm.is_none(), "{label}");
                assert!(!has_event(&honour_events(&s), "resend_answered"), "{label}");
                if withdrawn {
                    // Without the saved name, a withdrawn claim would lead to the lone match 11.
                    api.catalogue_claim = Some(json!(false));
                }
                // A further Resume in the same open store sends no re-send and does not adopt a
                // machine; it reads nothing and writes nothing.
                let files = s.storage.files();
                let before = api.calls.len();
                let result = block_on(s.procurement_resume(&mut api, false));
                assert_eq!(api.count(&create), 2, "{label}");
                assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
                assert!(
                    api.calls[before..].is_empty(),
                    "{label}: {:?}",
                    &api.calls[before..]
                );
                assert_eq!(s.storage.files(), files, "{label}");
                // Purchasing reports blocked until the store is reopened; the store itself is
                // not stopped, as nothing was written.
                assert_eq!(
                    result.unwrap_err(),
                    crate::poc::wait::JOURNAL_REFUSED,
                    "{label}"
                );
                assert!(s.procurement_ready().is_err(), "{label}");
                assert_eq!(s.failed, None, "{label}");
                assert_eq!(
                    s.procurement_failed.as_deref(),
                    Some(crate::poc::wait::JOURNAL_REFUSED),
                    "{label}"
                );
                assert_eq!(reopen(&s).procurement, s.procurement, "{label}");
            }
        }
    }
}

/// A further Resume in the same open store makes no provider call, so it sends no create or
/// re-send and adopts no machine; it writes nothing and reports the purchase stop's reason. The
/// store itself is not stopped, as nothing was written.
fn assert_blocked_in_the_open_store(
    s: &mut Store<MemoryStorage>,
    api: &mut Fixture,
    create: &str,
    failed: &str,
    label: &str,
) {
    let creates = api.count(create);
    let order_ids = api.create_order_ids.len();
    let saved = s.procurement.clone();
    let files = s.storage.files();
    let before = api.calls.len();
    let result = block_on(s.procurement_resume(api, false));
    assert_eq!(api.count(create), creates, "{label}");
    assert_eq!(api.create_order_ids.len(), order_ids, "{label}");
    assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
    assert!(
        api.calls[before..].is_empty(),
        "{label}: {:?}",
        &api.calls[before..]
    );
    assert_eq!(s.procurement, saved, "{label}");
    assert_eq!(s.storage.files(), files, "{label}");
    assert_eq!(result.unwrap_err(), failed, "{label}");
    assert!(s.procurement_ready().is_err(), "{label}");
    assert_eq!(s.failed, None, "{label}");
    assert_eq!(s.procurement_failed.as_deref(), Some(failed), "{label}");
    assert_eq!(reopen(s).procurement, s.procurement, "{label}");
}

fn machine_evidence(s: &Store<MemoryStorage>) -> Vec<Vec<ProviderId>> {
    purchase_events(s)
        .into_iter()
        .filter_map(|event| match &event {
            Event::Procurement(Record::MachineEvidenceObserved { vm_ids }) => Some(vm_ids.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn provisioning_refused_machine_evidence_stops_procurement_in_the_open_store() {
    for custom in [false, true] {
        for honours in [false, true] {
            let label = format!("custom={custom} honours={honours}");
            // The first send's reply is lost after the provider made machine 11.
            let (mut s, mut api, route) = if honours {
                lost_reply_to_a_honouring_provider(custom)
            } else {
                let mut s = ready();
                let mut api = Fixture::new(custom);
                api.lose_create = true;
                approve(&mut s, &mut api);
                assert_eq!(
                    block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                    ORDER_CONFIRMATION_MISSING,
                    "{label}"
                );
                api.lose_create = false;
                let route = if custom {
                    "/api/v1/vm/custom-template"
                } else {
                    "/api/v1/vm"
                };
                (s, api, route)
            };
            let create = format!("POST {route}");
            assert_eq!(api.machines.len(), 1, "{label}");
            assert!(machine_evidence(&s).is_empty(), "{label}");
            // These bytes appear only in the record that saves the recovery inventory's machine
            // evidence, so the journal's output guard refuses that record before any write.
            s.hold_test_credential(b"machine_evidence_observed");
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                crate::poc::wait::JOURNAL_REFUSED,
                "{label}"
            );
            // A Honouring provider got its one re-send, whose reply named 11; nothing more.
            assert_eq!(api.count(&create), if honours { 2 } else { 1 }, "{label}");
            let saved = s.procurement.as_ref().unwrap();
            assert_eq!(saved.resend_vm, honours.then_some(11.into()), "{label}");
            assert!(saved.vm.is_none(), "{label}");
            assert!(machine_evidence(&s).is_empty(), "{label}");
            assert_blocked_in_the_open_store(
                &mut s,
                &mut api,
                &create,
                crate::poc::wait::JOURNAL_REFUSED,
                &label,
            );
        }
    }
}

// Bytes of a held credential that the provider's reply carries in a field the page never uses.
const HELD_IN_REPLY: &str = "held-reply-credential-5517";

fn reply_events_hold_nothing_of_the_reply(s: &Store<MemoryStorage>, label: &str) {
    let events = serde_json::to_string(&purchase_events(s)).unwrap();
    assert!(!events.contains(HELD_IN_REPLY), "{label}");
}

#[test]
fn provisioning_rejected_create_reply_stops_procurement_in_the_open_store() {
    for custom in [false, true] {
        for honours in [false, true] {
            let label = format!("custom={custom} honours={honours}");
            let mut s = ready();
            let mut api = Fixture::new(custom);
            if honours {
                api.catalogue_claim = Some(json!(true));
                api.honours = true;
            }
            // The successful reply names machine 11, the sole match, and also carries held bytes.
            api.reply_change = Some(("/ip_assignments/0/gateway".into(), json!(HELD_IN_REPLY)));
            approve(&mut s, &mut api);
            s.hold_test_credential(HELD_IN_REPLY.as_bytes());
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                REFUSED,
                "{label}"
            );
            let create = if custom {
                "POST /api/v1/vm/custom-template"
            } else {
                "POST /api/v1/vm"
            };
            assert_eq!(api.count(create), 1, "{label}");
            assert_eq!(api.machines.len(), 1, "{label}");
            let saved = s.procurement.as_ref().unwrap();
            assert_eq!(saved.honours_order_id, honours, "{label}");
            assert_eq!(saved.create_vm, None, "{label}");
            assert!(saved.vm.is_none(), "{label}");
            assert!(create_answers(&s).is_empty(), "{label}");
            reply_events_hold_nothing_of_the_reply(&s, &label);
            assert_blocked_in_the_open_store(&mut s, &mut api, create, REFUSED, &label);
        }
    }
}

#[test]
fn provisioning_rejected_resend_reply_stops_procurement_in_the_open_store() {
    for custom in [false, true] {
        for withdrawn in [false, true] {
            let label = format!("custom={custom} withdrawn={withdrawn}");
            let (mut s, mut api, route) = lost_reply_to_a_honouring_provider(custom);
            let create = format!("POST {route}");
            // The re-send's successful reply names 13, which never appears, and also carries held
            // bytes; 11 is the one machine that passes.
            let mut absent = api.machines[0].clone();
            absent["id"] = json!(13);
            absent["ip_assignments"][0]["gateway"] = json!(HELD_IN_REPLY);
            api.read_values.insert(route.into(), absent);
            s.hold_test_credential(HELD_IN_REPLY.as_bytes());
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                REFUSED,
                "{label}"
            );
            assert_eq!(api.count(&create), 2, "{label}");
            let saved = s.procurement.as_ref().unwrap();
            assert!(saved.resent_at.is_some(), "{label}");
            assert!(!saved.resend_answered, "{label}");
            assert_eq!(saved.resend_vm, None, "{label}");
            assert_eq!(saved.create_vm, None, "{label}");
            assert!(saved.honours_order_id, "{label}");
            assert!(saved.vm.is_none(), "{label}");
            assert!(!has_event(&honour_events(&s), "resend_answered"), "{label}");
            reply_events_hold_nothing_of_the_reply(&s, &label);
            if withdrawn {
                // Without the stop, a withdrawn claim would lead to the lone match 11.
                api.catalogue_claim = Some(json!(false));
            }
            assert_blocked_in_the_open_store(&mut s, &mut api, &create, REFUSED, &label);
        }
    }
}

#[test]
fn provisioning_purchase_stop_leaves_end_session_available_in_the_open_store() {
    for custom in [false, true] {
        let label = format!("custom={custom}");
        let mut s = ready();
        let mut api = Fixture::new(custom);
        // The successful create reply carries held bytes, so purchasing stops.
        api.reply_change = Some(("/ip_assignments/0/gateway".into(), json!(HELD_IN_REPLY)));
        approve(&mut s, &mut api);
        // A session bound to a machine while the purchase is open.
        let session = block_on(s.admit_fixture("machine-a")).unwrap();
        s.hold_test_credential(HELD_IN_REPLY.as_bytes());
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            REFUSED,
            "{label}"
        );
        assert_eq!(s.procurement_failed.as_deref(), Some(REFUSED), "{label}");
        assert_eq!(s.failed, None, "{label}");
        assert_eq!(
            block_on(s.admit_fixture("machine-a")),
            Err("already bound".into()),
            "{label}"
        );
        // End commits in the same open store and releases the session's binding.
        let next = s.next;
        block_on(s.end_session(&session)).unwrap();
        assert_eq!(s.next, next + 1, "{label}");
        assert!(s.ended_sessions.contains(&session), "{label}");
        assert!(s.sessions[0].ended.get(), "{label}");
        assert!(s.sessions[0].client_key("machine-a").is_none(), "{label}");
        // Purchasing stays blocked: no provider call, nothing written.
        let files = s.storage.files();
        let before = api.calls.len();
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            REFUSED,
            "{label}"
        );
        assert!(api.calls[before..].is_empty(), "{label}");
        assert_eq!(s.storage.files(), files, "{label}");
        assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
        // Replay keeps the End and the released binding; the reopened store has no purchase stop.
        let mut r = reopen(&s);
        assert_eq!(r.sessions[0].identity, session, "{label}");
        assert!(r.sessions[0].ended.get(), "{label}");
        assert!(r.ended_sessions.contains(&session), "{label}");
        assert!(r.sessions[0].client_key("machine-a").is_none(), "{label}");
        assert_eq!(r.procurement, s.procurement, "{label}");
        assert_eq!(r.procurement_failed, None, "{label}");
        assert_eq!(r.failed, None, "{label}");
        let successor = block_on(r.admit_fixture("machine-a")).unwrap();
        assert_ne!(successor, session, "{label}");
    }
}

#[test]
fn provisioning_legacy_request_fingerprints_replay_without_changing_purchase() {
    let (mut store, _) = associated_purchase();
    let before = store.procurement.clone();
    let fingerprints = serde_json::from_value(json!({
        "patterns": [[16, null, vec![0; 32], vec![0; 32], null]]
    }))
    .unwrap();
    let event = Event::ProviderProtection(fingerprints);
    block_on(store.commit(&event)).unwrap();
    let restored = reopen(&store);
    assert_eq!(restored.procurement, before);
    assert_eq!(store.procurement, before);
    assert_eq!(
        serde_json::to_value(purchase_events(&restored).last().unwrap()).unwrap(),
        serde_json::to_value(&event).unwrap()
    );
}

fn honour_events(s: &Store<MemoryStorage>) -> Vec<Value> {
    purchase_events(s)
        .into_iter()
        .filter_map(|event| match event {
            Event::Procurement(
                ref record @ (Record::CreateSentWithOrderId { .. }
                | Record::CreateResent { .. }
                | Record::ResendRefused
                | Record::ResendAnswered { .. }),
            ) => Some(serde_json::to_value(record).unwrap()),
            _ => None,
        })
        .collect()
}
fn has_event(events: &[Value], name: &str) -> bool {
    events
        .iter()
        .any(|record| record == &json!(name) || record.get(name).is_some())
}
const MAIN_ORDER_ID: &str = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

#[test]
fn provisioning_honours_order_id_is_saved_only_from_an_explicit_true_before_the_first_send() {
    for claim in [
        None,
        Some(json!(false)),
        Some(json!(null)),
        Some(json!("true")),
        Some(json!(1)),
        Some(json!(true)),
    ] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = claim.clone();
        api.create_journal = Some(s.storage.clone());
        approve(&mut s, &mut api);
        let reads = api.count("GET /api/v1/vm/templates");
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        // The first send uses the catalogue read it always made: no extra request.
        assert_eq!(api.count("GET /api/v1/vm/templates"), reads + 1);
        assert_eq!(api.count("POST /api/v1/vm"), 1);
        let honours = claim == Some(json!(true));
        let saved = honour_events(&s);
        assert_eq!(saved.len(), 1, "{claim:?}");
        assert_eq!(
            saved[0]["create_sent_with_order_id"].get("honours_order_id"),
            honours.then_some(&json!(true)),
            "{claim:?}"
        );
        assert_eq!(s.procurement.as_ref().unwrap().honours_order_id, honours);
        assert_eq!(reopen(&s).procurement, s.procurement);
    }
    // Selection and approval see one claim, the first send's own read another: the latter is saved.
    for (approval_claim, send_claim) in [(json!(true), json!(false)), (json!(false), json!(true))] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = Some(approval_claim);
        approve(&mut s, &mut api);
        api.catalogue_claim = Some(send_claim.clone());
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        assert_eq!(
            s.procurement.as_ref().unwrap().honours_order_id,
            send_claim == json!(true)
        );
    }
}

#[test]
fn provisioning_uncertain_purchase_saved_without_the_capability_recovers_read_only() {
    for (mut shape, started) in [
        (
            json!({"create_sent_with_order_id": {"intent": {"before": [], "started": 0}, "order_id": MAIN_ORDER_ID}}),
            "/create_sent_with_order_id/intent/started",
        ),
        (
            json!({"create_sent": {"before": [], "started": 0}}),
            "/create_sent/started",
        ),
    ] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = Some(json!(true));
        api.honours = true;
        approve(&mut s, &mut api);
        block_on(s.procurement_commit(Record::RegistrationSent)).unwrap();
        block_on(s.procurement_commit(Record::Registered(
            json!({"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"}),
        )))
        .unwrap();
        // The shapes the build on main writes: no capability member.
        *shape.pointer_mut(started).unwrap() = json!(api.now());
        let record: Record = serde_json::from_value(shape).unwrap();
        block_on(s.procurement_commit(record)).unwrap();
        let mut loaded = reopen(&s);
        assert!(!loaded.procurement.as_ref().unwrap().honours_order_id);
        let before = api.calls.len();
        for _ in 0..2 {
            assert_eq!(
                block_on(loaded.procurement_resume(&mut api, false)).unwrap_err(),
                ORDER_CONFIRMATION_MISSING
            );
        }
        assert_eq!(&api.calls[before..], ["GET /api/v1/vm", "GET /api/v1/vm"]);
        assert_eq!(api.count("POST /api/v1/vm"), 0);
        assert!(honour_events(&loaded).len() <= 1);
    }
}

#[test]
fn provisioning_honouring_provider_gets_one_resend_with_the_saved_order_id_and_bytes() {
    for (custom, recorded) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.catalogue_claim = Some(json!(true));
        api.honours = true;
        if recorded {
            api.lose_create = true;
        } else {
            api.order_response = Some((0, Vec::new()));
        }
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.lose_create = false;
        api.status = 200;
        assert_eq!(api.machines.len(), usize::from(recorded));
        let route = if custom {
            "POST /api/v1/vm/custom-template"
        } else {
            "POST /api/v1/vm"
        };
        let mut s = reopen(&s);
        api.create_journal = Some(s.storage.clone());
        let before = api.calls.len();
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning")
        );
        // The fixture found `create_resent` durable when the re-send arrived.
        assert_eq!(api.create_bodies.len(), 1);
        let after: Vec<_> = api.calls[before..].iter().map(String::as_str).collect();
        // The fresh catalogue read comes first; the one create follows the first send's reads.
        assert_eq!(after[0], "GET /api/v1/vm/templates");
        assert_eq!(after.iter().filter(|call| **call == route).count(), 1);
        let create_at = after.iter().position(|call| *call == route).unwrap();
        assert!(
            after[..create_at]
                .iter()
                .all(|call| call.starts_with("GET ") || call.ends_with("/price"))
        );
        assert_eq!(api.count(route), 2);
        assert_eq!(api.create_bytes[0], api.create_bytes[1]);
        assert_eq!(api.create_order_ids[0], api.create_order_ids[1]);
        assert_eq!(
            api.create_order_ids[0],
            json!(s.procurement.as_ref().unwrap().order_id.clone().unwrap())
        );
        assert_eq!(api.machines.len(), 1);
        assert_eq!(s.procurement_view()["vm_id"], 11);
        assert_eq!(s.procurement_view()["phase"], "initial_invoice");
        assert!(s.procurement.as_ref().unwrap().resent_at.is_some());
        assert!(has_event(&honour_events(&s), "create_resent"));
        let mut s = reopen(&s);
        assert_eq!(s.procurement_view()["vm_id"], 11);
        let _ = block_on(s.procurement_resume(&mut api, false));
        assert_eq!(api.count(route), 2, "a later check never sends again");
    }
}

#[test]
fn provisioning_resend_needs_a_fresh_explicit_true_on_the_approved_terms() {
    for case in ["false", "null", "string", "absent", "failed", "price"] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = Some(json!(true));
        api.honours = true;
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.lose_create = false;
        match case {
            "false" => api.catalogue_claim = Some(json!(false)),
            "null" => api.catalogue_claim = Some(json!(null)),
            "string" => api.catalogue_claim = Some(json!("true")),
            "absent" => api.catalogue_claim = None,
            "failed" => api.fail_catalogue = true,
            _ => api.current_selection.offer["cost_plan"]["amount"] = json!(2000000),
        }
        let mut s = reopen(&s);
        let before = api.calls.len();
        let result = block_on(s.procurement_resume(&mut api, false));
        assert_eq!(api.count("POST /api/v1/vm"), 1, "{case}");
        assert!(
            api.calls[before..]
                .iter()
                .all(|call| call.starts_with("GET ")),
            "{case}"
        );
        // Today's read-only check still attaches the recorded machine.
        assert!(result.unwrap_err().contains("initial Lightning"), "{case}");
        assert_eq!(s.procurement_view()["vm_id"], 11, "{case}");
        // An answered read ends re-sending; a failed read only skips it this time.
        assert_eq!(
            s.procurement.as_ref().unwrap().honours_order_id,
            case == "failed",
            "{case}"
        );
        assert_eq!(
            has_event(&honour_events(&s), "resend_refused"),
            case != "failed",
            "{case}"
        );
        assert!(!has_event(&honour_events(&s), "create_resent"), "{case}");
    }
}

#[test]
fn provisioning_refused_resend_pauses_with_the_same_order_id_and_never_creates_again() {
    for status in [409u16, 404, 403] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = Some(json!(true));
        api.honours = true;
        api.order_response = Some((0, Vec::new()));
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.status = 200;
        let order_id = s.procurement.as_ref().unwrap().order_id.clone().unwrap();
        let body = if status == 403 {
            serde_json::to_vec(&json!({"error":protocol::EMAIL_REQUIRED})).unwrap()
        } else {
            serde_json::to_vec(&json!({"error":"order_id has already been used"})).unwrap()
        };
        api.order_response = Some((status, body));
        let mut s = reopen(&s);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING,
            "{status}"
        );
        api.status = 200;
        assert_eq!(api.count("POST /api/v1/vm"), 2);
        let saved = s.procurement.as_ref().unwrap();
        assert!(!saved.honours_order_id);
        assert_eq!(saved.order_id.as_deref(), Some(order_id.as_str()));
        // One record carries the answer and the refusal, so no interruption can split them.
        let events = honour_events(&s);
        assert_eq!(
            events.last().unwrap(),
            &json!({"resend_answered": {"refused": true}}),
            "{status}"
        );
        assert!(!has_event(&events, "resend_refused"), "{status}");
        assert!(saved.resend_answered);
        assert_eq!(saved.resend_vm, None);
        assert_eq!(s.procurement_view()["phase"], "create_uncertain");
        assert_eq!(
            s.procurement_view()["confirmation_message"],
            ORDER_CONFIRMATION_MISSING
        );
        let mut s = reopen(&s);
        let before = api.calls.len();
        for _ in 0..2 {
            assert_eq!(
                block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
                ORDER_CONFIRMATION_MISSING
            );
        }
        // Later checks only read: no fresh catalogue read, no create.
        assert_eq!(&api.calls[before..], ["GET /api/v1/vm", "GET /api/v1/vm"]);
        assert!(block_on(s.procurement_approve(&mut api, approval())).is_err());
        assert_eq!(api.count("POST /api/v1/vm"), 2);
        assert_eq!(
            s.procurement.as_ref().unwrap().order_id.as_deref(),
            Some(order_id.as_str())
        );
    }
}

#[test]
fn provisioning_machine_made_by_a_late_resend_attaches_and_replays() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.catalogue_claim = Some(json!(true));
    api.honours = true;
    api.order_response = Some((0, Vec::new()));
    approve(&mut s, &mut api);
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    api.status = 200;
    // Ten minutes later the first Order never reached the provider; the re-send makes it.
    api.clock += 600;
    api.created = Some("2026-11-06T14:10:00Z".into());
    let mut s = reopen(&s);
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert_eq!(s.procurement.as_ref().unwrap().resent_at, Some(api.clock));
    assert_eq!(s.procurement_view()["vm_id"], 11);
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(api.count("POST /api/v1/vm"), 2);
}

#[test]
fn provisioning_new_capability_members_cannot_be_prefilled_and_a_new_first_send_resets_them() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    let last = s.records().last().unwrap();
    let event = purchase_events(&s).pop();
    let Some(Event::Procurement(Record::Approved(approved))) = &event else {
        panic!("the approval is the last event");
    };
    let mut files = s.storage.files();
    files.remove(&last.to_string());
    let before = block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass())).unwrap();
    assert!(
        before
            .procurement_projection(&Record::Approved(approved.clone()))
            .is_ok()
    );
    for (member, value) in [
        ("honours_order_id", json!(true)),
        ("resent_at", json!(api.now())),
        ("resend_answered", json!(true)),
        ("lost_resent_at", json!(api.now())),
        ("resend_vm", json!(11)),
    ] {
        let mut prefilled = serde_json::to_value(&**approved).unwrap();
        prefilled[member] = value;
        let prefilled: Purchase = serde_json::from_value(prefilled).unwrap();
        assert!(
            before
                .procurement_projection(&Record::Approved(Box::new(prefilled)))
                .is_err(),
            "{member}"
        );
    }
    // A re-send record needs a saved true; after an email refusal the next first send starts afresh.
    api.catalogue_claim = Some(json!(true));
    api.order_response = Some((0, Vec::new()));
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    api.status = 200;
    let order_id = s.procurement.as_ref().unwrap().order_id.clone().unwrap();
    assert!(s.procurement.as_ref().unwrap().honours_order_id);
    block_on(s.procurement_commit(Record::CreateResent { at: api.now() })).unwrap();
    assert!(block_on(s.procurement_commit(Record::CreateResent { at: api.now() - 1 })).is_err());
    block_on(s.procurement_commit(Record::CreateEmailRefused)).unwrap();
    assert!(block_on(s.procurement_commit(Record::ResendRefused)).is_err());
    block_on(s.procurement_commit(Record::EmailVerified)).unwrap();
    block_on(s.procurement_commit(Record::CreateSentWithOrderId {
        intent: Create {
            before: Vec::new(),
            started: api.now(),
        },
        order_id: order_id.clone(),
        honours_order_id: false,
    }))
    .unwrap();
    let saved = s.procurement.as_ref().unwrap();
    assert_eq!(saved.resent_at, None);
    assert!(!saved.honours_order_id);
    assert_eq!(saved.order_id.as_deref(), Some(order_id.as_str()));
    assert!(block_on(s.procurement_commit(Record::CreateResent { at: api.now() })).is_err());
    assert_eq!(reopen(&s).procurement, s.procurement);
}

/// A purchase whose first send to a Honouring provider got no reply and made no machine.
fn lost_first_send(custom: bool) -> (Store<MemoryStorage>, Fixture) {
    let mut s = ready();
    let mut api = Fixture::new(custom);
    api.catalogue_claim = Some(json!(true));
    api.honours = true;
    api.order_response = Some((0, Vec::new()));
    approve(&mut s, &mut api);
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    api.status = 200;
    assert!(api.machines.is_empty());
    (s, api)
}

/// `lost_first_send`, on a purchase approved before the sole-candidate rule.
fn lost_first_send_before_sole_rule(custom: bool) -> (Store<MemoryStorage>, Fixture) {
    let mut s = ready();
    let mut api = Fixture::new(custom);
    api.catalogue_claim = Some(json!(true));
    api.honours = true;
    approve(&mut s, &mut api);
    let mut s = approved_before_sole_rule(&s);
    api.order_response = Some((0, Vec::new()));
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    api.status = 200;
    assert!(api.machines.is_empty());
    assert!(!s.procurement.as_ref().unwrap().sole_unnamed);
    (s, api)
}

fn commit(s: &mut Store<MemoryStorage>, record: Record) -> Result<(), String> {
    block_on(s.procurement_commit(record))
}

/// The same store with its last record, an approval, saved as a build before the sole-candidate
/// rule saved it: without `sole_unnamed`.
fn approved_before_sole_rule(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    let event = purchase_events(s).pop();
    let Some(Event::Procurement(Record::Approved(approved))) = &event else {
        panic!("the approval is the last event");
    };
    let mut legacy = serde_json::to_value(&**approved).unwrap();
    assert_eq!(legacy["sole_unnamed"], json!(true));
    legacy.as_object_mut().unwrap().remove("sole_unnamed");
    let legacy: Purchase = serde_json::from_value(legacy).unwrap();
    let mut files = s.storage.files();
    files.remove(&s.records().last().unwrap().to_string());
    let mut before = block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass())).unwrap();
    if let Some(accounts) = s.provider_accounts.get(&Vendor::Lnvps) {
        for (origin, held) in accounts {
            before
                .provider_accounts
                .get_mut(&Vendor::Lnvps)
                .unwrap()
                .get_mut(origin)
                .unwrap()
                .source = held.source;
        }
    }
    commit(&mut before, Record::Approved(Box::new(legacy))).unwrap();
    assert!(!before.procurement.as_ref().unwrap().sole_unnamed);
    before
}

/// A fixture whose clock a test can move forward.
trait Advance: Api {
    fn advance(&mut self, seconds: u64);
}
impl Advance for Fixture {
    fn advance(&mut self, seconds: u64) {
        self.clock += seconds;
    }
}

/// The purchase paused with no machine, offering Stop once five minutes have passed.
fn assert_uncertain_with_stop(
    s: &mut Store<MemoryStorage>,
    api: &mut impl Advance,
    result: Result<(), String>,
    label: &str,
) {
    assert_eq!(
        result.unwrap_err(),
        "Create evidence incomplete or conflicting; no order is retried.",
        "{label}"
    );
    let p = s.procurement.as_ref().unwrap();
    assert!(p.vm.is_none(), "{label}");
    assert!(p.duplicate_orders.is_empty(), "{label}");
    assert!(s.procurement_view()["vm_id"].is_null(), "{label}");
    api.advance(300);
    assert_eq!(
        block_on(s.procurement_resume(api, false)).unwrap_err(),
        "Create evidence incomplete or conflicting; no order is retried.",
        "{label}"
    );
    assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{label}");
    assert_eq!(
        s.procurement_view()["stop"]["stage"],
        "before_machine",
        "{label}"
    );
}

#[test]
fn provisioning_resend_keeps_the_machine_its_reply_names_over_a_lower_matching_machine() {
    for case in ["returned", "no_resend", "foreign"] {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.catalogue_claim = Some(json!(case != "no_resend"));
        api.honours = true;
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.lose_create = false;
        // Beside the Order's machine 11, a second matching unpaid machine with the lower id 10.
        let mut twin = api.machines[0].clone();
        twin["id"] = json!(10);
        api.machines.push(twin);
        api.any_vm_reads = true;
        if case == "foreign" {
            // The re-send's reply names machine 9 under another key, which no check can verify.
            let mut foreign = api.machines[0].clone();
            foreign["id"] = json!(9);
            foreign["ssh_key"]["id"] = json!(8);
            api.read_values.insert("/api/v1/vm".into(), foreign);
        }
        let mut s = reopen(&s);
        let result = block_on(s.procurement_resume(&mut api, false));
        if case == "returned" {
            // The re-send's reply named 11, which passes: it is adopted, 10 is a spare.
            assert!(result.unwrap_err().contains("initial Lightning"), "{case}");
            assert_eq!(s.procurement_view()["vm_id"], 11, "{case}");
            assert_eq!(
                s.procurement_view()["duplicate_orders"],
                json!([10]),
                "{case}"
            );
        } else {
            // No reply named a passing machine and two pass: neither is adopted.
            assert_eq!(
                result.unwrap_err(),
                "Create evidence incomplete or conflicting; no order is retried.",
                "{case}"
            );
            assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{case}");
            assert_eq!(
                s.procurement_view()["duplicate_orders"],
                json!([]),
                "{case}"
            );
        }
        let named = honour_events(&s)
            .into_iter()
            .find_map(|event| event.get("resend_answered").cloned());
        let expected = match case {
            "returned" => Some(json!({"vm_id": 11})),
            "foreign" => Some(json!({"vm_id": 9})),
            _ => None,
        };
        assert_eq!(named, expected, "{case}");
        assert_eq!(
            api.count("POST /api/v1/vm"),
            if case == "no_resend" { 1 } else { 2 },
            "{case}"
        );
        assert_eq!(reopen(&s).procurement, s.procurement, "{case}");
    }
}

/// The first send's reply is lost after the provider made machine 11; a Honouring catalogue.
fn lost_reply_to_a_honouring_provider(
    custom: bool,
) -> (Store<MemoryStorage>, Fixture, &'static str) {
    let mut s = ready();
    let mut api = Fixture::new(custom);
    api.catalogue_claim = Some(json!(true));
    api.honours = true;
    api.lose_create = true;
    approve(&mut s, &mut api);
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    api.lose_create = false;
    assert_eq!(api.machines.len(), 1);
    assert_eq!(s.procurement.as_ref().unwrap().create_vm, None);
    let route = if custom {
        "/api/v1/vm/custom-template"
    } else {
        "/api/v1/vm"
    };
    (s, api, route)
}

#[test]
fn provisioning_resend_reply_naming_a_machine_that_never_passes_adopts_no_other() {
    for custom in [false, true] {
        let (s, mut api, route) = lost_reply_to_a_honouring_provider(custom);
        let create = format!("POST {route}");
        // The re-send's reply names 13, which never appears; 11 is the one machine that passes.
        let mut absent = api.machines[0].clone();
        absent["id"] = json!(13);
        api.read_values.insert(route.into(), absent);
        let mut s = reopen(&s);
        let result = block_on(s.procurement_resume(&mut api, false));
        assert_eq!(api.count(&create), 2, "{custom}");
        let saved = s.procurement.as_ref().unwrap();
        assert_eq!(saved.resend_vm, Some(13.into()), "{custom}");
        assert!(saved.honours_order_id, "{custom}");
        assert!(
            s.procurement_projection(&Record::CreateResent { at: api.now() })
                .is_err(),
            "{custom}"
        );
        assert!(
            s.procurement_projection(&Record::Associated(api.machines[0].clone()))
                .is_err(),
            "{custom}"
        );
        let before = api.calls.len();
        assert_uncertain_with_stop(&mut s, &mut api, result, &format!("{custom}"));
        // Resume only read the inventory and the passing machine: no catalogue read, no create.
        assert!(
            api.calls[before..].iter().all(
                |call| call.starts_with("GET /api/v1/vm") && call != "GET /api/v1/vm/templates"
            ),
            "{custom}: {:?}",
            &api.calls[before..]
        );
        let mut s = reopen(&s);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{custom}");
        assert_eq!(api.count(&create), 2, "{custom}");
        assert_eq!(
            honour_events(&s)
                .iter()
                .filter(|event| event.get("create_resent").is_some())
                .count(),
            1,
            "{custom}"
        );
        assert_eq!(reopen(&s).procurement, s.procurement, "{custom}");
    }
}

#[test]
fn provisioning_resend_reply_naming_a_machine_that_later_passes_adopts_it() {
    for custom in [false, true] {
        let (s, mut api, route) = lost_reply_to_a_honouring_provider(custom);
        let create = format!("POST {route}");
        // A lower matching twin 10 passes throughout; the re-send's reply names 11, whose
        // detail read is lost at first.
        let mut twin = api.machines[0].clone();
        twin["id"] = json!(10);
        api.machines.push(twin);
        api.any_vm_reads = true;
        api.read_errors
            .insert("/api/v1/vm/11".into(), "lost".into());
        let mut s = reopen(&s);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        let saved = s.procurement.as_ref().unwrap();
        assert_eq!(saved.resend_vm, Some(11.into()), "{custom}");
        assert!(saved.vm.is_none(), "{custom}");
        assert!(saved.duplicate_orders.is_empty(), "{custom}");
        assert_eq!(api.count(&create), 2, "{custom}");
        // Still lost: 10 does not stand in, and Resume sends nothing.
        let mut s = reopen(&s);
        api.read_errors
            .insert("/api/v1/vm/11".into(), "lost".into());
        let before = api.calls.len();
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        assert!(s.procurement.as_ref().unwrap().vm.is_none(), "{custom}");
        assert!(
            api.calls[before..].iter().all(
                |call| call.starts_with("GET /api/v1/vm") && call != "GET /api/v1/vm/templates"
            ),
            "{custom}: {:?}",
            &api.calls[before..]
        );
        // Once 11 passes, it is adopted and 10 is its spare.
        let mut s = reopen(&s);
        assert!(
            block_on(s.procurement_resume(&mut api, false))
                .unwrap_err()
                .contains("initial Lightning"),
            "{custom}"
        );
        assert_eq!(s.procurement_view()["vm_id"], 11, "{custom}");
        assert_eq!(
            s.procurement_view()["duplicate_orders"],
            json!([10]),
            "{custom}"
        );
        assert_eq!(api.count(&create), 2, "{custom}");
        assert_eq!(api.create_order_ids.len(), 2, "{custom}");
        assert_eq!(reopen(&s).procurement, s.procurement, "{custom}");
    }
}

#[test]
fn provisioning_stop_names_each_failing_machine_once_when_the_inventory_reads_disagree() {
    for custom in [false, true] {
        let mut s = ready();
        let mut api = Fixture::new(custom);
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        api.lose_create = false;
        api.clock += 300;
        let eleven = api.machines[0].clone();
        let mut twelve = eleven.clone();
        twelve["id"] = json!(12);
        // 11 and 12 pass the opening inventory, detail and history reads; the closing
        // inventory read lists only 11. Twelve fails the closing read and both fail as
        // ambiguous.
        let disagree = |api: &mut Fixture| {
            api.read_values
                .insert("/api/v1/vm".into(), json!([eleven, twelve]));
            api.read_values
                .insert("/api/v1/vm/12".into(), twelve.clone());
            api.read_values.insert(
                "/api/v1/vm/12/payments?limit=100&offset=0".into(),
                json!([]),
            );
        };
        let mut s = reopen(&s);
        disagree(&mut api);
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            "Create evidence incomplete or conflicting; no order is retried.",
            "{custom}"
        );
        assert!(api.read_values.is_empty(), "{custom}");
        assert_eq!(
            s.procurement_view()["stop"]["failing_ids"],
            json!([11, 12]),
            "{custom}"
        );
        // Stop reads the same disagreement again and saves each machine once.
        let mut s = reopen(&s);
        disagree(&mut api);
        let reads = api.count("GET /api/v1/vm");
        block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).unwrap();
        assert!(api.read_values.is_empty(), "{custom}");
        assert_eq!(api.count("GET /api/v1/vm"), reads + 2, "{custom}");
        assert!(s.procurement.is_none(), "{custom}");
        assert!(s.procurement_can_start(), "{custom}");
        let closed = s.closed_purchases.last().unwrap();
        assert!(closed.vm.is_none(), "{custom}");
        assert_eq!(
            closed.stopped.as_ref().unwrap().failing_ids,
            [json!(11), json!(12)],
            "{custom}"
        );
        assert_eq!(
            s.procurement_view()["closed"],
            "Stopped: order abandoned; no machine adopted. Any late order will be ignored.",
            "{custom}"
        );
        let loaded = reopen(&s);
        assert!(loaded.procurement.is_none(), "{custom}");
        assert_eq!(loaded.closed_purchases, s.closed_purchases, "{custom}");
        let create = if custom {
            "POST /api/v1/vm/custom-template"
        } else {
            "POST /api/v1/vm"
        };
        assert_eq!(api.count(create), 1, "{custom}");
    }
}

#[test]
fn provisioning_resend_answer_needs_a_resend_and_is_recorded_once_per_send() {
    let (mut s, api) = lost_first_send(false);
    let now = api.now();
    let answer = |vm_id: Option<u64>, refused: bool| Record::ResendAnswered {
        vm_id: vm_id.map(ProviderId::from),
        refused,
    };
    assert!(
        commit(&mut s, answer(Some(11), false)).is_err(),
        "no re-send yet"
    );
    commit(&mut s, Record::CreateResent { at: now }).unwrap();
    assert!(commit(&mut s, answer(Some(0), false)).is_err());
    assert!(
        commit(&mut s, answer(Some(11), true)).is_err(),
        "a refusal names no machine"
    );
    commit(&mut s, answer(Some(11), false)).unwrap();
    assert!(
        commit(&mut s, answer(Some(12), false)).is_err(),
        "one answer per re-send"
    );
    let saved = s.procurement.as_ref().unwrap();
    assert!(saved.resend_answered && saved.honours_order_id);
    assert_eq!(saved.resend_vm, Some(11.into()));
    // A reply named the machine: nothing may be sent again.
    assert!(commit(&mut s, Record::CreateResent { at: now + 10 }).is_err());
    assert_eq!(reopen(&s).procurement, s.procurement);
    // A journal saved before the sole-candidate rule keeps re-sending after a named reply: the
    // latest reply that names a machine wins; a reply naming none keeps it.
    let (mut s, api) = lost_first_send_before_sole_rule(false);
    let now = api.now();
    commit(&mut s, Record::CreateResent { at: now }).unwrap();
    commit(&mut s, answer(Some(11), false)).unwrap();
    assert_eq!(s.procurement.as_ref().unwrap().resend_vm, Some(11.into()));
    commit(&mut s, Record::CreateResent { at: now + 10 }).unwrap();
    assert!(!s.procurement.as_ref().unwrap().resend_answered);
    commit(&mut s, answer(None, false)).unwrap();
    assert_eq!(s.procurement.as_ref().unwrap().resend_vm, Some(11.into()));
    commit(&mut s, Record::CreateResent { at: now + 20 }).unwrap();
    commit(&mut s, answer(Some(12), false)).unwrap();
    assert_eq!(s.procurement.as_ref().unwrap().resend_vm, Some(12.into()));
    // A refusal answers the re-send and ends re-sending in the same record.
    commit(&mut s, Record::CreateResent { at: now + 30 }).unwrap();
    commit(&mut s, answer(None, true)).unwrap();
    let saved = s.procurement.as_ref().unwrap();
    assert!(saved.resend_answered && !saved.honours_order_id);
    assert_eq!(saved.resend_vm, Some(12.into()));
    assert!(commit(&mut s, Record::ResendRefused).is_err());
    assert!(commit(&mut s, Record::CreateResent { at: now + 40 }).is_err());
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_stop_counts_five_minutes_from_the_latest_unanswered_send() {
    let (mut s, mut api) = lost_first_send(false);
    let started = s
        .procurement
        .as_ref()
        .unwrap()
        .create
        .as_ref()
        .unwrap()
        .started;
    let after = |s: &Store<MemoryStorage>| stop_after(s.procurement.as_ref().unwrap());
    assert_eq!(after(&s), Some(started + 300));
    assert_eq!(s.procurement_view()["stop_after"], started + 300);
    commit(&mut s, Record::CreateResent { at: started + 100 }).unwrap();
    assert_eq!(after(&s), Some(started + 400), "a lost re-send moves Stop");
    let none = Record::ResendAnswered {
        vm_id: None,
        refused: false,
    };
    commit(&mut s, none.clone()).unwrap();
    assert_eq!(
        after(&s),
        Some(started + 300),
        "an answered re-send leaves the first send"
    );
    commit(&mut s, Record::CreateResent { at: started + 200 }).unwrap();
    commit(&mut s, Record::CreateResent { at: started + 260 }).unwrap();
    assert_eq!(after(&s), Some(started + 560));
    commit(&mut s, none).unwrap();
    assert_eq!(
        after(&s),
        Some(started + 500),
        "the latest earlier lost re-send"
    );
    assert_eq!(s.procurement_view()["stop_after"], started + 500);
    let mut s = reopen(&s);
    assert_eq!(after(&s), Some(started + 500));
    // A re-send withdraws an earlier Stop offer.
    s.procurement_recovery.stop = Some(Stopped {
        checked_at: started + 300,
        stage: StopStage::BeforeMachine,
        read_status: 200,
        failing_ids: Vec::new(),
        history: Vec::new(),
    });
    commit(&mut s, Record::CreateResent { at: started + 270 }).unwrap();
    assert!(s.procurement_recovery.stop.is_none());
    assert!(s.procurement_view()["stop"].is_null());
    // A check inside the latest unanswered send's five minutes offers no Stop, though the first send's have passed;
    // the catalogue gives no answer, so the check sends nothing and reads as today.
    api.fail_catalogue = true;
    for (at, offered) in [(started + 569, false), (started + 570, true)] {
        api.clock = at;
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING
        );
        assert_eq!(!s.procurement_view()["stop"].is_null(), offered, "{at}");
    }
    assert_eq!(s.procurement_view()["stop"]["stage"], "before_machine");
    assert!(!has_event(&honour_events(&s), "resend_refused"));
    api.fail_catalogue = false;
    // Stop itself is refused before the latest unanswered send's five minutes.
    api.clock = started + 569;
    let reads = api.calls.len();
    assert!(block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).is_err());
    assert_eq!(api.calls.len(), reads, "refused before any read");
    api.clock = started + 570;
    block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).unwrap();
    assert!(s.procurement.is_none());
    assert!(closed_message(s.closed_purchases.last().unwrap(), false).starts_with("Stopped:"));
}

#[test]
fn provisioning_stop_saved_by_the_build_on_main_after_a_lost_resend_still_replays() {
    let (mut s, _api) = lost_first_send(false);
    let started = s
        .procurement
        .as_ref()
        .unwrap()
        .create
        .as_ref()
        .unwrap()
        .started;
    commit(&mut s, Record::CreateResent { at: started + 100 }).unwrap();
    // The build on main stopped at the first send's five minutes, before the re-send's.
    commit(
        &mut s,
        Record::PurchaseStopped(Stopped {
            checked_at: started + 300,
            stage: StopStage::BeforeMachine,
            read_status: 200,
            failing_ids: Vec::new(),
            history: Vec::new(),
        }),
    )
    .unwrap();
    let loaded = reopen(&s);
    assert!(loaded.procurement.is_none());
    assert_eq!(loaded.closed_purchases, s.closed_purchases);
}

#[test]
fn provisioning_refusal_before_resend_comes_from_the_first_answer_without_the_terms() {
    // (case, custom, refused, the fresh reads of the first check before its inventory read)
    let cases: [(&str, bool, bool, &[&str]); 9] = [
        ("false", false, true, &["GET /api/v1/vm/templates"]),
        ("withdrawn", false, true, &["GET /api/v1/vm/templates"]),
        ("price", false, true, &["GET /api/v1/vm/templates"]),
        (
            "image_gone",
            false,
            true,
            &["GET /api/v1/vm/templates", "GET /api/v1/image"],
        ),
        (
            "image_error",
            false,
            true,
            &["GET /api/v1/vm/templates", "GET /api/v1/image"],
        ),
        (
            "catalogue_silent",
            false,
            false,
            &["GET /api/v1/vm/templates"],
        ),
        (
            "image_silent",
            false,
            false,
            &["GET /api/v1/vm/templates", "GET /api/v1/image"],
        ),
        (
            "price_bad",
            true,
            true,
            &[
                "GET /api/v1/vm/templates",
                "GET /api/v1/image",
                "POST /api/v1/vm/custom-template/price",
            ],
        ),
        (
            "price_silent",
            true,
            false,
            &[
                "GET /api/v1/vm/templates",
                "GET /api/v1/image",
                "POST /api/v1/vm/custom-template/price",
            ],
        ),
    ];
    for (case, custom, refused, reads) in cases {
        let (s, mut api) = lost_first_send(custom);
        match case {
            "false" => api.catalogue_claim = Some(json!(false)),
            "withdrawn" => api.current_selection.offer["id"] = json!(99),
            "price" => api.current_selection.offer["cost_plan"]["amount"] = json!(2000000),
            "image_gone" => api.current_selection.image["id"] = json!(98),
            "image_error" => api.answer_errors.push(("/api/v1/image".into(), 500)),
            "catalogue_silent" => api.no_answer.push("/api/v1/vm/templates".into()),
            "image_silent" => api.no_answer.push("/api/v1/image".into()),
            "price_bad" => {
                api.read_values.insert(
                    "/api/v1/vm/custom-template/price".into(),
                    json!({"unexpected": 1}),
                );
            }
            _ => api
                .no_answer
                .push("/api/v1/vm/custom-template/price".into()),
        }
        let mut s = reopen(&s);
        let before = api.calls.len();
        assert_eq!(
            block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
            ORDER_CONFIRMATION_MISSING,
            "{case}"
        );
        let mut expected: Vec<&str> = reads.to_vec();
        expected.push("GET /api/v1/vm");
        assert_eq!(&api.calls[before..], expected.as_slice(), "{case}");
        let saved = s.procurement.as_ref().unwrap();
        assert_eq!(saved.honours_order_id, !refused, "{case}");
        assert_eq!(
            has_event(&honour_events(&s), "resend_refused"),
            refused,
            "{case}"
        );
        assert!(!has_event(&honour_events(&s), "create_resent"), "{case}");
        let mut s = reopen(&s);
        let before = api.calls.len();
        if refused {
            // Three more checks make no catalogue, image or price read: only the inventory.
            for _ in 0..3 {
                let _ = block_on(s.procurement_resume(&mut api, false));
            }
            assert!(
                api.calls[before..]
                    .iter()
                    .all(|call| call == "GET /api/v1/vm"),
                "{case}: {:?}",
                &api.calls[before..]
            );
        } else {
            // A read with no answer is tried again at the next check, which then sends again.
            let _ = block_on(s.procurement_resume(&mut api, false));
            assert_eq!(api.calls[before], "GET /api/v1/vm/templates", "{case}");
            assert!(has_event(&honour_events(&s), "create_resent"), "{case}");
        }
    }
}

/// The calls a check after unlock made, which must all be reads.
fn recovery_check(
    s: &mut Store<MemoryStorage>,
    api: &mut Fixture,
) -> (Result<(), String>, Vec<String>) {
    let before = api.calls.len();
    let result = block_on(s.procurement_recovery_check(api));
    let calls = api.calls[before..].to_vec();
    assert!(
        calls.iter().all(|call| call.starts_with("GET ")),
        "{calls:?}"
    );
    (result, calls)
}

#[test]
fn provisioning_check_after_unlock_runs_only_where_the_press_only_reads() {
    // Approved, then registered: the press would register or create, so nothing starts.
    let mut s = ready();
    let mut api = Fixture::new(false);
    approve(&mut s, &mut api);
    assert!(!s.procurement_recovery_eligible());
    assert_eq!(recovery_check(&mut s, &mut api), (Ok(()), Vec::new()));
    commit(&mut s, Record::RegistrationSent).unwrap();
    assert!(
        s.procurement_recovery_eligible(),
        "registration sent, no key saved"
    );
    let (result, calls) = recovery_check(&mut reopen(&s), &mut api);
    assert!(result.unwrap_err().contains("no public-key material"));
    assert_eq!(
        calls.last().map(String::as_str),
        Some("GET /api/v1/ssh-key")
    );
    commit(
        &mut s,
        Record::Registered(json!({"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"})),
    )
    .unwrap();
    assert!(!s.procurement_recovery_eligible());
    assert_eq!(recovery_check(&mut s, &mut api), (Ok(()), Vec::new()));

    // An Uncertain purchase the press may send again is left to the press.
    let (s, mut api) = lost_first_send(false);
    let mut s = reopen(&s);
    assert!(!s.procurement_recovery_eligible());
    assert_eq!(recovery_check(&mut s, &mut api), (Ok(()), Vec::new()));

    // A create sent with no reply saved and no re-send possible: the press's own read-only check.
    let mut s = ready();
    let mut api = Fixture::new(false);
    api.lose_create = true;
    approve(&mut s, &mut api);
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    let mut s = reopen(&s);
    assert!(s.procurement_recovery_eligible());
    let (result, calls) = recovery_check(&mut s, &mut api);
    assert!(result.unwrap_err().contains("initial Lightning"));
    assert_eq!(
        calls
            .iter()
            .filter(|call| *call == "GET /api/v1/vm")
            .count(),
        2
    );
    assert_eq!(s.procurement_view()["phase"], "initial_invoice");
    assert_eq!(s.procurement_identity(), s.procurement_view()["identity"]);
    // Once a machine is saved before any invoice request, nothing starts again.
    assert!(!s.procurement_recovery_eligible());
    assert_eq!(recovery_check(&mut s, &mut api), (Ok(()), Vec::new()));

    // An invoice requested with no payment saved: the history is read; no second invoice request.
    api.lose_invoice = true;
    assert!(issue_invoice(&mut s, &mut api).is_err());
    let mut s = reopen(&s);
    assert!(s.procurement_recovery_eligible());
    let (result, calls) = recovery_check(&mut s, &mut api);
    assert!(result.unwrap_err().contains("external payment"));
    assert_eq!(calls[0], "GET /api/v1/vm/11/payments?limit=100&offset=0");
    assert_eq!(
        s.procurement_view()["payment"]["id"],
        fixtures::FIXTURE_PAYMENT_ID
    );
    assert_eq!(
        api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        1
    );
    assert!(!s.procurement_recovery_eligible());
    assert_eq!(api.count("POST /api/v1/vm"), 1);
}

/// A custom purchase whose one create's reply was lost, approved by a build before the
/// sole-candidate rule (`earlier`) or by this one. The provider made machine 11, with `addresses`
/// in place of the fixture's single IPv4 when given.
fn lost_custom_create(
    earlier: bool,
    dual_stack: bool,
    addresses: Option<Value>,
) -> (Store<MemoryStorage>, Fixture) {
    let mut s = ready();
    let mut api = Fixture::new(true);
    if dual_stack {
        api.current_selection = fixtures::dual_stack_selection();
    }
    api.vm_change = addresses.map(|list| ("/ip_assignments".into(), list));
    api.lose_create = true;
    approve(&mut s, &mut api);
    let mut s = if earlier {
        approved_before_sole_rule(&s)
    } else {
        s
    };
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        ORDER_CONFIRMATION_MISSING
    );
    api.lose_create = false;
    assert_eq!(api.machines.len(), 1);
    assert_eq!(s.procurement.as_ref().unwrap().sole_unnamed, !earlier);
    (s, api)
}
/// A record as a build before the template counts saved it, written without this build's checks.
fn saved_by_earlier_build(s: &mut Store<MemoryStorage>, record: Record) {
    block_on(s.commit(&Event::Procurement(record))).unwrap();
}
fn unlocks(s: &Store<MemoryStorage>) -> bool {
    block_on(unlock(
        MemoryStorage::with_files(s.storage.files()),
        &Fixed,
        pass(),
    ))
    .is_ok()
}
/// A custom machine whose template carries no address counts, associated and
/// then read on its live address list alone, as the earlier build did. Returns the store, the
/// fixture (whose provider keeps answering with that machine) and the purchase the two records make.
fn templateless_association(earlier: bool) -> (Store<MemoryStorage>, Fixture, Purchase) {
    let (mut s, mut api) = lost_custom_create(earlier, false, None);
    let template = api.machines[0]["template"].as_object_mut().unwrap();
    template.remove("ip4_count");
    template.remove("ip6_count");
    let vm = api.machines[0].clone();
    // This build never chooses such a machine live.
    assert!(
        s.procurement_projection_live(&Record::Associated(vm.clone()))
            .is_err()
    );
    let mut expected = s.procurement.clone().unwrap();
    expected.unverified_machines.clear();
    expected.vm = Some(vm.clone());
    saved_by_earlier_build(&mut s, Record::Associated(vm.clone()));
    saved_by_earlier_build(&mut s, Record::Observation(vm));
    (s, api, expected)
}
/// A journal up to the handoff: the earlier build associated a dual-stack machine listing
/// one usable IPv4 and an IPv6 entry this build does not count, then it was invoiced, paid and read
/// running. Returns the store, with the Associated record replayed, and the fixture.
fn loopback_ipv6_association(earlier: bool) -> (Store<MemoryStorage>, Fixture) {
    let listed = ips(&["192.0.2.10/24", "::1/128"]);
    let (mut s, mut api) = lost_custom_create(earlier, true, Some(listed.clone()));
    let vm = api.machines[0].clone();
    assert!(
        s.procurement_projection(&Record::Associated(vm.clone()))
            .is_err()
    );
    saved_by_earlier_build(&mut s, Record::Associated(vm));
    if !earlier {
        return (s, api);
    }
    let mut s = reopen(&s);
    assert_eq!(s.procurement_view()["vm_id"], 11);
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    // The paid machine is read running, beside the unusable entry, and not yet handed off.
    commit(&mut s, Record::Observation(api.machines[0].clone())).unwrap();
    let p = s.procurement.as_ref().unwrap();
    assert!(p.target.is_none());
    let vm = p.vm.as_ref().unwrap();
    assert_eq!(vm["ip_assignments"], listed);
    // The current rule alone waits on the unusable entry; the earlier rule's single IPv4 does not.
    assert_eq!(
        readiness_kind(p.vendor.handoff_host(&p.selected, vm).map(drop)),
        "address"
    );
    assert_eq!(handoff_host(p, vm).unwrap(), "192.0.2.10");
    (s, api)
}

#[test]
fn provisioning_earlier_purchase_associated_without_template_counts_unlocks() {
    let (s, _, expected) = templateless_association(true);
    assert!(unlocks(&s));
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, Some(expected));
    assert_eq!(loaded.procurement_view()["vm_id"], 11);
    assert_eq!(reopen(&loaded).procurement, loaded.procurement);
}

#[test]
fn provisioning_earlier_purchase_without_template_counts_is_quoted_paid_and_handed_off_live() {
    let (s, mut api, _) = templateless_association(true);
    // Open across the upgrade: the reopened purchase continues live on the same machine.
    let mut s = reopen(&s);
    let p = s.procurement.clone().unwrap();
    assert!(!p.sole_unnamed);
    // The current rule alone refuses a reading of the machine.
    let reading = Record::Observation(api.machines[0].clone());
    assert!(s.procurement_projection(&reading).is_err());
    // The quote's live reading of the machine is recorded, and the invoice follows.
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    assert_eq!(
        s.procurement.as_ref().unwrap().payment,
        Some(api.payments[0].clone())
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    // Resume records a fresh reading, through the readiness preflight and commit, then hands off.
    block_on(s.procurement_resume(&mut api, false)).unwrap();
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.vm.as_ref().unwrap(), &api.machines[0]);
    assert_eq!(p.target.as_ref().unwrap().host, "192.0.2.10");
    assert_eq!(s.poc_target("machine-a").unwrap().host, "192.0.2.10");
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
    assert_eq!(reopen(&loaded).procurement, loaded.procurement);
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
}

#[test]
fn provisioning_marked_purchase_still_refuses_a_live_reading_without_template_counts() {
    let (mut s, mut api) = lost_custom_create(false, false, None);
    // This build adopts the machine on its template counts.
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    let counted = api.machines[0].clone();
    let strip = |api: &mut Fixture| {
        let template = api.machines[0]["template"].as_object_mut().unwrap();
        template.remove("ip4_count");
        template.remove("ip6_count");
    };
    let p = s.procurement.clone().unwrap();
    assert!(p.sole_unnamed);
    // The same machine read without the counts: the earlier rule would accept it, the purchase may not.
    strip(&mut api);
    let reading = Record::Observation(api.machines[0].clone());
    let key = &p.vendor.id(p.ssh_key.as_ref().unwrap()).unwrap();
    assert!(earlier_rule_order_matches(&p, &api.machines[0], key));
    assert!(s.procurement_projection_live(&reading).is_err());
    assert_eq!(commit(&mut s, reading).unwrap_err(), REFUSED);
    // The quote's reading is refused, so no invoice is issued.
    assert_eq!(issue_invoice(&mut s, &mut api).unwrap_err(), REFUSED);
    assert!(s.procurement.as_ref().unwrap().payment.is_none());
    // With the counts the invoice is issued and paid; readiness then refuses the reading without them.
    api.machines[0] = counted;
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    strip(&mut api);
    assert_eq!(
        block_on(s.procurement_readiness_check(&mut api)).unwrap_err(),
        REFUSED
    );
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        REFUSED
    );
    assert!(s.procurement.as_ref().unwrap().target.is_none());
    assert!(s.poc_target("machine-a").is_none());
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn provisioning_earlier_purchase_handoff_beside_an_unusable_ipv6_unlocks() {
    let (mut s, _) = loopback_ipv6_association(true);
    // The earlier build handed off on the single allocated IPv4.
    let record = handoff(s.procurement.as_ref().unwrap());
    assert!(s.procurement_projection(&record).is_err());
    saved_by_earlier_build(&mut s, record);
    assert!(unlocks(&s));
    let loaded = reopen(&s);
    assert_eq!(loaded.poc_target("machine-a").unwrap().host, "192.0.2.10");
    let target = loaded
        .procurement
        .as_ref()
        .unwrap()
        .target
        .as_ref()
        .unwrap();
    assert_eq!(target.host, "192.0.2.10");
    assert_eq!(reopen(&loaded).procurement, loaded.procurement);
    assert_eq!(
        reopen(&loaded).poc_target("machine-a"),
        loaded.poc_target("machine-a")
    );
}

#[test]
fn provisioning_earlier_purchase_hands_off_live_on_its_ipv4_beside_an_unusable_ipv6() {
    let (mut s, mut api) = loopback_ipv6_association(true);
    block_on(s.procurement_readiness_check(&mut api)).unwrap();
    let target = s.procurement.as_ref().unwrap().target.clone().unwrap();
    assert_eq!(target.host, "192.0.2.10");
    assert_eq!(s.poc_target("machine-a").unwrap().host, "192.0.2.10");
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
}

#[test]
fn provisioning_earlier_purchase_associated_and_handed_off_under_the_current_rule_replays() {
    let (mut s, mut api) = lost_custom_create(true, true, Some(json!([])));
    // After the upgrade, this build adopts the sole machine on its template counts with no address.
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    let p = s.procurement.clone().unwrap();
    let vm = p.vm.clone().unwrap();
    assert_eq!(vm["ip_assignments"], json!([]));
    // The earlier rule would refuse this association; only the current one accepts it.
    let key = &p.vendor.id(p.ssh_key.as_ref().unwrap()).unwrap();
    assert!(!earlier_rule_order_matches(&p, &vm, key));
    assert_eq!(reopen(&s).procurement, s.procurement);
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    // A partial list, then the ordered one: readings the earlier rule would refuse, and the handoff.
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24"]);
    assert_eq!(
        readiness_kind(block_on(s.procurement_resume(&mut api, false))),
        "address"
    );
    assert_eq!(reopen(&s).procurement, s.procurement);
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24", "2001:db8::10/64"]);
    api.clock += 60;
    block_on(s.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(s.poc_target("machine-a").unwrap().host, "192.0.2.10");
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.poc_target("machine-a"), s.poc_target("machine-a"));
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
}

#[test]
fn provisioning_earlier_purchase_refuses_a_handoff_of_a_machine_short_of_its_ordered_addresses() {
    let (mut s, mut api) = lost_custom_create(true, true, Some(json!([])));
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    // The paid, running dual-stack machine is read with its IPv4 alone; readiness waits.
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24"]);
    assert_eq!(
        readiness_kind(block_on(s.procurement_readiness_check(&mut api))),
        "address"
    );
    let p = s.procurement.clone().unwrap();
    let vm = p.vm.clone().unwrap();
    assert_eq!(vm["ip_assignments"], ips(&["192.0.2.10/24"]));
    assert!(p.target.is_none());
    assert!(unlocks(&s));
    // Neither rule hands that machine off: the current one waits for the IPv6, and the earlier one
    // required the ordered counts.
    let key = &p.vendor.id(p.ssh_key.as_ref().unwrap()).unwrap();
    assert!(!earlier_rule_order_matches(&p, &vm, key));
    let record = handoff(&p);
    assert!(s.procurement_projection(&record).is_err());
    saved_by_earlier_build(&mut s, record);
    assert!(!unlocks(&s));
}

#[test]
fn provisioning_purchase_approved_under_the_marker_still_refuses_earlier_rule_records() {
    // The association and reading of a machine whose template carries no address counts.
    let (s, _, _) = templateless_association(false);
    assert!(!unlocks(&s));
    // The association of a machine listing an unusable IPv6 entry.
    let (s, _) = loopback_ipv6_association(false);
    assert!(!unlocks(&s));
    // The handoff beside that entry, on a machine this build associated with its IPv4 and later
    // read with the unusable IPv6 entry.
    let (mut s, mut api) = lost_custom_create(false, true, Some(ips(&["192.0.2.10/24"])));
    assert!(
        block_on(s.procurement_resume(&mut api, false))
            .unwrap_err()
            .contains("initial Lightning")
    );
    assert!(
        issue_invoice(&mut s, &mut api)
            .unwrap_err()
            .contains("Waiting for external payment")
    );
    api.payments[0]["is_paid"] = true.into();
    api.clock += 3600;
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    api.machines[0]["ip_assignments"] = ips(&["192.0.2.10/24", "::1/128"]);
    assert_eq!(
        readiness_kind(block_on(s.procurement_readiness_check(&mut api))),
        "address"
    );
    assert!(unlocks(&s));
    let record = handoff(s.procurement.as_ref().unwrap());
    assert!(s.procurement_projection(&record).is_err());
    saved_by_earlier_build(&mut s, record);
    assert!(!unlocks(&s));
}

const SPARES_PAUSED: &str = "The page could not verify the other machines for this order are unpaid. Invoice issuance is paused.";
fn without_template_counts(vm: &mut Value) {
    let template = vm["template"].as_object_mut().unwrap();
    template.remove("ip4_count");
    template.remove("ip6_count");
}
fn spare_records(s: &Store<MemoryStorage>) -> usize {
    purchase_events(s)
        .iter()
        .filter(|event| {
            matches!(
                event,
                Event::Procurement(Record::SpareOrdersObserved { .. })
            )
        })
        .count()
}
/// Machine 12, a copy of the machine the purchase's one create made, with `counted` template
/// address counts or none.
fn second_machine(api: &mut Fixture, counted: bool) {
    let mut twelve = api.machines[0].clone();
    twelve["id"] = json!(12);
    if !counted {
        without_template_counts(&mut twelve);
    }
    api.machines.push(twelve);
    // Detail and empty history for every listed machine, 12 and later ones included.
    api.any_vm_reads = true;
}
/// The current rule refuses machine 12's inventory row; the earlier rule accepts it.
fn spare_needs_the_earlier_rule(s: &Store<MemoryStorage>, api: &Fixture) {
    let p = s.procurement.as_ref().unwrap();
    let key = &p.vendor.id(p.ssh_key.as_ref().unwrap()).unwrap();
    assert!(!order_matches(p, &api.machines[1], key));
    assert!(earlier_rule_order_matches(p, &api.machines[1], key));
}
/// A purchase the earlier build approved and associated with machine 11, recording 12 as its
/// spare, in one record (`together`) or as the association and then the spare. Neither machine's
/// template carries the address counts. Returns the reopened store and a fixture that keeps
/// listing both machines that way.
fn templateless_spare(together: bool) -> (Store<MemoryStorage>, Fixture) {
    let (mut s, mut api) = lost_custom_create(true, false, None);
    without_template_counts(&mut api.machines[0]);
    second_machine(&mut api, false);
    let eleven = api.machines[0].clone();
    if together {
        saved_by_earlier_build(
            &mut s,
            Record::AssociatedWithSpares {
                vm: eleven,
                spare_ids: vec![12.into()],
            },
        );
    } else {
        saved_by_earlier_build(&mut s, Record::Associated(eleven));
        saved_by_earlier_build(
            &mut s,
            Record::SpareOrdersObserved {
                vm_ids: vec![12.into()],
            },
        );
    }
    let s = reopen(&s);
    let p = s.procurement.as_ref().unwrap();
    assert!(!p.sole_unnamed);
    assert_eq!(p.vm.as_ref().unwrap()["id"], 11);
    assert_eq!(p.duplicate_orders, [12]);
    spare_needs_the_earlier_rule(&s, &api);
    (s, api)
}
/// Resume pauses before the quote on the spare check, with nothing billed and no machine made.
fn assert_spare_check_paused(s: &mut Store<MemoryStorage>, api: &mut Fixture, label: &str) {
    assert_eq!(issue_invoice(s, api).unwrap_err(), SPARES_PAUSED, "{label}");
    let p = s.procurement.as_ref().unwrap();
    assert!(p.billing.is_none(), "{label}");
    assert!(p.invoice.is_none(), "{label}");
    assert!(p.payment.is_none(), "{label}");
    assert_eq!(p.vm.as_ref().unwrap()["id"], 11, "{label}");
    assert_eq!(p.duplicate_orders, [12], "{label}");
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1, "{label}");
    assert_eq!(reopen(s).procurement, s.procurement, "{label}");
}

#[test]
fn provisioning_earlier_purchase_with_a_templateless_recorded_spare_reaches_its_invoice() {
    for together in [true, false] {
        let (mut s, mut api) = templateless_spare(together);
        let spares = spare_records(&s);
        let lists = api.count("GET /api/v1/vm");

        let quote_route = "GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1";
        let approval = block_on(s.procurement_resume(&mut api, false));
        let quotes = api.count(quote_route);
        assert_eq!(
            quotes, 1,
            "initial renew quote for machine 11, together={together}"
        );
        assert!(
            approval
                .unwrap_err()
                .contains("Review the current initial Lightning quote"),
            "{together}"
        );

        // Issuance rechecks the approved quote before requesting the invoice.
        let issuance = block_on(s.procurement_resume(&mut api, true));
        assert_eq!(
            api.count(quote_route) - quotes,
            1,
            "fresh renew quote for machine 11, together={together}"
        );
        assert_eq!(
            api.count("GET /api/v1/vm/12/renew/quote?method=lightning&intervals=1"),
            0,
            "renew quote for spare 12, together={together}"
        );
        assert_eq!(
            api.count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            1,
            "invoice for machine 11, together={together}"
        );
        assert_eq!(
            api.count("GET /api/v1/vm/12/renew?method=lightning&intervals=1"),
            0,
            "invoice for spare 12, together={together}"
        );
        assert!(
            issuance
                .unwrap_err()
                .contains("Waiting for external payment"),
            "{together}"
        );
        let p = s.procurement.as_ref().unwrap();
        assert_eq!(p.vm.as_ref().unwrap()["id"], 11, "{together}");
        assert_eq!(p.duplicate_orders, [12], "{together}");
        assert_eq!(p.payment, Some(api.payments[0].clone()), "{together}");
        assert_eq!(spare_records(&s), spares, "{together}");
        // Both Resumes read the inventory twice, the spare without its counts each time, and
        // checked the spare on its inventory row and its empty history.
        assert!(
            api.machines
                .iter()
                .all(|vm| vm["template"].get("ip4_count").is_none()
                    && vm["template"].get("ip6_count").is_none())
        );
        assert_eq!(api.count("GET /api/v1/vm"), lists + 4, "{together}");
        assert_eq!(api.count("GET /api/v1/vm/12"), 0, "{together}");
        assert_eq!(
            api.count("GET /api/v1/vm/12/payments?limit=100&offset=0"),
            2,
            "{together}"
        );
        assert_eq!(
            api.count("POST /api/v1/vm/custom-template"),
            1,
            "{together}"
        );
        let loaded = reopen(&s);
        assert_eq!(loaded.procurement, s.procurement, "{together}");
        assert_eq!(
            reopen(&loaded).procurement,
            loaded.procurement,
            "{together}"
        );
    }
}

#[test]
fn provisioning_earlier_purchase_still_pauses_on_a_recorded_spare_failing_another_check() {
    // The spare was paid.
    let (mut s, mut api) = templateless_spare(true);
    api.machines[1]["expires"] = json!("2026-12-06T14:00:00Z");
    assert_spare_check_paused(&mut s, &mut api, "paid spare");
    // The spare has a payment history.
    let (mut s, mut api) = templateless_spare(true);
    api.read_values.insert(
        "/api/v1/vm/12/payments?limit=100&offset=0".into(),
        json!([fixtures::payment(12)]),
    );
    assert_spare_check_paused(&mut s, &mut api, "spare with history");
    assert_eq!(
        api.count("GET /api/v1/vm/12/payments?limit=100&offset=0"),
        1
    );
    // The closing read lists a different machine under the spare's id.
    let (mut s, mut api) = templateless_spare(true);
    api.read_values
        .insert("/api/v1/vm".into(), json!(api.machines.clone()));
    api.machines[1]["created"] = json!("2026-11-06T14:00:01Z");
    spare_needs_the_earlier_rule(&s, &api);
    assert_spare_check_paused(&mut s, &mut api, "spare changing identity");
    assert_eq!(api.count("GET /api/v1/vm"), 2 + 1);
}

#[test]
fn provisioning_earlier_purchase_still_pauses_on_an_unrecorded_templateless_machine() {
    for counted_detail in [false, true] {
        let (mut s, mut api) = templateless_spare(true);
        // Machine 13 has the purchase's key and was never recorded as a spare.
        let mut thirteen = api.machines[1].clone();
        thirteen["id"] = json!(13);
        api.machines.push(thirteen);
        if counted_detail {
            // Only its inventory rows lack the counts.
            api.read_values.insert(
                "/api/v1/vm/13".into(),
                fixtures::vm(&api.current_selection, 13),
            );
        }
        assert_spare_check_paused(&mut s, &mut api, "unrecorded machine");
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            [13],
            "{counted_detail}"
        );
    }
}

#[test]
fn provisioning_marked_purchase_still_pauses_on_a_templateless_recorded_spare() {
    for together in [true, false] {
        let (mut s, mut api) = lost_custom_create(false, false, None);
        // A marked purchase holds only a machine with its counts (an association without them
        // refuses replay), and records a spare beside it only when a reply named it.
        second_machine(&mut api, false);
        let eleven = api.machines[0].clone();
        commit(&mut s, Record::CreateAnswered { vm_id: 11.into() }).unwrap();
        if together {
            commit(
                &mut s,
                Record::AssociatedWithSpares {
                    vm: eleven,
                    spare_ids: vec![12.into()],
                },
            )
            .unwrap();
        } else {
            commit(&mut s, Record::Associated(eleven)).unwrap();
            commit(
                &mut s,
                Record::SpareOrdersObserved {
                    vm_ids: vec![12.into()],
                },
            )
            .unwrap();
        }
        let mut s = reopen(&s);
        assert!(s.procurement.as_ref().unwrap().sole_unnamed);
        spare_needs_the_earlier_rule(&s, &api);
        assert_spare_check_paused(&mut s, &mut api, "marked purchase");
    }
}

#[test]
fn provisioning_templateless_recorded_spare_never_lets_an_association_pass() {
    let (mut s, mut api) = lost_custom_create(true, false, None);
    second_machine(&mut api, false);
    // The spare's detail carries the counts: only its inventory rows lack them.
    api.read_values.insert(
        "/api/v1/vm/12".into(),
        fixtures::vm(&api.current_selection, 12),
    );
    // A reply named 11; the earlier build recorded 12 as a spare before any association.
    commit(&mut s, Record::CreateAnswered { vm_id: 11.into() }).unwrap();
    saved_by_earlier_build(
        &mut s,
        Record::SpareOrdersObserved {
            vm_ids: vec![12.into()],
        },
    );
    let mut s = reopen(&s);
    let p = s.procurement.as_ref().unwrap();
    assert!(!p.sole_unnamed);
    assert!(p.vm.is_none());
    assert_eq!(p.create_vm, Some(11.into()));
    assert_eq!(p.duplicate_orders, [12]);
    spare_needs_the_earlier_rule(&s, &api);
    assert_eq!(
        block_on(s.procurement_resume(&mut api, false)).unwrap_err(),
        "Create evidence incomplete or conflicting; no order is retried."
    );
    let p = s.procurement.as_ref().unwrap();
    assert!(p.vm.is_none());
    assert!(p.billing.is_none());
    assert_eq!(p.duplicate_orders, [12]);
    assert_eq!(spare_records(&s), 1);
    assert_eq!(api.count("POST /api/v1/vm/custom-template"), 1);
    assert_eq!(reopen(&s).procurement, s.procurement);
}

mod b947;
mod crossing;
mod pins;
mod verify;

fn append_approval_history(store: &mut Store<MemoryStorage>, machine: &str, jobs: usize) {
    use crate::dispatch::{Approval, Intent};
    use crate::jobs::{Evidence, Record as JobRecord};

    let command = hex::encode("true");
    for _ in 0..jobs {
        let call = store.next;
        let job = format!("{call:048x}");
        block_on(store.commit(&Event::Intent(Intent {
            call,
            machine: machine.into(),
            command: command.clone(),
            approval: Some(Approval::HarnessPin {
                machine: machine.into(),
                fingerprint: "SHA256:test-pin".into(),
            }),
            job: Some(job.clone()),
            provenance: None,
        })))
        .unwrap();
        block_on(store.commit(&Event::JobTerminal(Evidence {
            call,
            job,
            record: JobRecord::Present {
                machine: hex::encode(machine),
                command: command.clone(),
                boot: "fixture-boot".into(),
                current_boot: "fixture-boot".into(),
                pid: 1,
                alive: false,
                exit_status: Some(0),
                stdout: hex::encode("fixture output"),
                stderr: String::new(),
            },
        })))
        .unwrap();
    }
}

fn assert_approval_state(store: &Store<MemoryStorage>, expected: &Store<MemoryStorage>) {
    assert_eq!(store.procurement, expected.procurement);
    assert_eq!(store.completed_purchases, expected.completed_purchases);
    assert_eq!(store.allocation(), expected.allocation());
    assert_eq!(
        store.dispatch.setup_approval,
        expected.dispatch.setup_approval
    );
    assert_eq!(
        store.dispatch.poc_approvals,
        expected.dispatch.poc_approvals
    );
    assert_eq!(
        store.dispatch.approved_entries,
        expected.dispatch.approved_entries
    );
    assert_eq!(store.dispatch.associations, expected.dispatch.associations);
    assert_eq!(
        store.dispatch.current_installations,
        expected.dispatch.current_installations
    );
    assert_eq!(store.dispatch.calls, expected.dispatch.calls);
    assert_eq!(store.dispatch.jobs, expected.dispatch.jobs);
    assert_eq!(store.dispatch.intent_order, expected.dispatch.intent_order);
    assert_eq!(store.commands, expected.commands);
}

#[test]
fn provisioning_approval_replay_keeps_state_without_copying_job_history() {
    let copies = [1, 16].map(|jobs| {
        let mut seed = ready();
        append_approval_history(&mut seed, "historical-machine", jobs);
        let mut live = reopen(&seed);
        assert_eq!(live.dispatch.calls.len(), jobs);
        assert_eq!(live.dispatch.jobs.len(), jobs);
        unlock_marks::take_dispatch_copy_entries();
        approve(&mut live, &mut Fixture::new(false));
        assert_eq!(
            unlock_marks::take_dispatch_copy_entries(),
            (jobs * 2) as u64
        );
        let replayed = reopen(&live);
        let copies = unlock_marks::take_dispatch_copy_entries();
        assert_approval_state(&replayed, &live);
        copies
    });
    assert_eq!(
        copies,
        [0, 0],
        "approval replay copied historical call/job entries"
    );
}

#[test]
fn provisioning_approval_replay_matches_earlier_approval_and_reapproval() {
    let mut store = ready();
    append_approval_history(&mut store, "historical-machine", 2);
    let mut current = reopen(&store);
    let mut api = Fixture::new(false);
    approve(&mut current, &mut api);
    let mut earlier = approved_before_sole_rule(&current);
    assert_approval_state(&reopen(&earlier), &earlier);
    let mut selected = earlier.procurement.as_ref().unwrap().selected.clone();
    selected.charge.amount *= 2;
    selected.offer["cost_plan"]["amount"] = selected.charge.amount.into();
    let new_amount = selected.charge.amount;
    commit(&mut earlier, Record::TermsChanged(selected.clone())).unwrap();
    commit(
        &mut earlier,
        Record::Reapproved {
            selected,
            approved_at: api.now(),
        },
    )
    .unwrap();
    let machine = &earlier.procurement.as_ref().unwrap().machine;
    assert_eq!(
        earlier.dispatch.approved_entries[machine]
            .approved
            .entry
            .cost
            .amount,
        new_amount
    );
    assert_approval_state(&reopen(&earlier), &earlier);
}

#[test]
fn provisioning_approval_replay_keeps_existing_identity_and_allocation_refusals() {
    let prefix = ready();
    let mut expected = reopen(&prefix);
    approve(&mut expected, &mut Fixture::new(false));
    let original = expected.procurement.unwrap();

    let mut reused_name = reopen(&prefix);
    append_approval_history(&mut reused_name, &original.machine, 1);

    let mut reused_identity = reopen(&prefix);
    block_on(reused_identity.allocate(Family::Machines)).unwrap();

    let mut restored = reopen(&prefix);
    let allocation = restored.allocation().clone();
    block_on(restored.commit(&Event::Allocation(allocation::Event::Restore(allocation)))).unwrap();

    for (mut store, expected) in [
        (reused_name, REFUSED.to_string()),
        (reused_identity, REFUSED.to_string()),
        (restored, allocation::Refusal::Restored.to_string()),
    ] {
        let record = Record::Approved(Box::new(original.clone()));
        assert_approval_replay_refusal(&mut store, record, expected);
    }
}

fn assert_approval_replay_refusal(
    store: &mut Store<MemoryStorage>,
    record: Record,
    expected: String,
) {
    let number = block_on(store.commit(&Event::Procurement(record))).unwrap();
    // A corrupt successor must not preempt the earlier approval refusal.
    block_on(store.storage.write(&(number + 1).to_string(), b"corrupt")).unwrap();
    let files = store.storage.files();
    let loaded = block_on(unlock(store.storage.clone(), &Fixed, pass()));
    assert_eq!(loaded.err().unwrap(), journal::refusal(expected));
    assert_eq!(store.storage.files(), files);
}

#[test]
fn provisioning_approval_replay_preserves_late_relay_reservation_refusal() {
    let mut store = ready();
    let mut api = Fixture::new(false);
    approve(&mut store, &mut api);
    let purchase = store.procurement.as_ref().unwrap();
    let relay = purchase.relay_identity.clone();
    let mut selected = purchase.selected.clone();
    selected.charge.amount *= 2;
    selected.offer["cost_plan"]["amount"] = selected.charge.amount.into();

    block_on(store.fail_unsent(relay.clone())).unwrap();
    commit(&mut store, Record::TermsChanged(selected.clone())).unwrap();
    let record = Record::Reapproved {
        selected,
        approved_at: api.now(),
    };
    // Reapproval projects successfully and then attempts to reserve the failed pass again.
    store.procurement_projection(&record).unwrap();
    assert_approval_replay_refusal(
        &mut store,
        record,
        allocation::Refusal::NotNext(relay).to_string(),
    );
}

#[test]
fn provisioning_approval_replay_applies_a_landed_uncertain_approval_once() {
    let mut seed = ready();
    append_approval_history(&mut seed, "historical-machine", 2);
    let mut expected = reopen(&seed);
    let mut api = Fixture::new(false);
    approve(&mut expected, &mut api);
    let approval_event = purchase_events(&expected).pop().unwrap();
    let Event::Procurement(Record::Approved(approved)) = &approval_event else {
        panic!("approval record")
    };

    for (fault, landed) in [(Fault::Fail(1), false), (Fault::LandThenFail(3), true)] {
        let mut interrupted = reopen(&seed);
        interrupted.storage.fault(fault);
        assert!(commit(&mut interrupted, Record::Approved(approved.clone())).is_err());
        assert!(interrupted.failed.is_some());
        let before = reopen(&seed);
        assert_approval_state(&interrupted, &before);
        let loaded = reopen(&interrupted);
        assert_approval_state(&loaded, if landed { &expected } else { &before });
        assert_eq!(loaded.next, before.next + u64::from(landed));
        assert_approval_state(&reopen(&loaded), &loaded);
    }
}

/// A paid purchase and the current purchase awaiting payment, both backed by the fixture provider.
fn purchase_history_fixture() -> (Store<MemoryStorage>, Purchase) {
    let (mut store, mut api) = associated_purchase();
    assert!(issue_invoice(&mut store, &mut api).is_err());
    let current = store.procurement.clone().unwrap();
    api.payments[0]["is_paid"] = json!(true);
    block_on(store.procurement_resume(&mut api, false)).unwrap();
    let paid = store.procurement.take().unwrap();
    store.procurement = Some(current);
    (store, paid)
}

#[test]
fn procurement_history_baseline_old_target_can_bind_again() {
    let (mut store, paid) = purchase_history_fixture();
    assert!(paid.target.is_some());
    let first = block_on(store.poc_bind(&paid.machine)).unwrap();
    block_on(store.end_session(&first)).unwrap();
    assert_eq!(store.earlier_session_count(&paid.machine), 1);
    let second = block_on(store.poc_bind(&paid.machine)).unwrap();
    assert_ne!(second, first);
    assert_eq!(store.poc_target(&paid.machine), paid.target.as_ref());
}

#[test]
fn procurement_history_report_is_bounded() {
    let (store, paid) = purchase_history_fixture();
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = State::Unlocked(Box::new(store));
    let current = local.report(None);
    let target_bytes = serde_json::to_vec(&current["poc_targets"]).unwrap();
    {
        let store = local.store().unwrap();
        for index in 0..32 {
            let mut archived = paid.clone();
            archived.machine = format!("archive-{index:02}");
            archived.payment.as_mut().unwrap()["id"] = json!(format!("{index:08x}"));
            store.completed_purchases.push(archived);
            let purchase = store.procurement.as_mut().unwrap();
            purchase.invoice_history_ids.insert(format!("{index:08x}"));
        }
    }
    let entry = local.report(None);
    let progress = local.protect_built_report(local.try_build_report(None));
    for report in [&entry, &progress] {
        assert_eq!(report["poc_targets"].as_array().unwrap().len(), 1);
        assert_eq!(
            serde_json::to_vec(&report["poc_targets"]).unwrap(),
            target_bytes
        );
        let mut actual = report["procurement"].clone();
        assert_eq!(actual["completed_count"], 32);
        assert_eq!(actual["latest_completed_machine"], "archive-31");
        assert!(actual.get("completed").is_none());
        assert!(actual.get("archive").is_none());
        assert!(actual.get("invoice_history_ids").is_none());
        let mut initial = current["procurement"].clone();
        for field in ["completed_count", "latest_completed_machine"] {
            initial.as_object_mut().unwrap().remove(field);
            actual.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(actual, initial);
    }
    let exported = local.inspect();
    assert_eq!(
        exported["procurement"]["completed"]
            .as_array()
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        exported["procurement"]["completed"][31]["payment_id"],
        "0000001f"
    );
}

#[test]
fn procurement_history_page_keeps_purchase_details_protected_and_current() {
    let (store, paid) = purchase_history_fixture();
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = State::Unlocked(Box::new(store));
    let report = local.report(None);
    assert!(report["procurement"].get("completed_count").is_none());
    let generation = local.store().unwrap().authority.generation();
    let request = "fixture-purchase-page";
    let read = |store: &Store<MemoryStorage>, page| {
        store.protect_purchase_history_page(generation, page, request)
    };
    {
        let store = local.store().unwrap();
        let empty = read(store, 0).unwrap();
        assert_eq!(empty["task_details"]["count"], 0);
        assert_eq!(empty["task_details"]["purchases"], json!([]));
        for index in 0..21 {
            let mut archived = paid.clone();
            archived.machine = format!("archive-{index:02}");
            archived.payment.as_mut().unwrap()["id"] = json!(format!("{index:08x}"));
            if index == 0 {
                archived.origin = "https://held-origin.invalid".into();
            }
            store.completed_purchases.push(archived);
        }
        store.hold_test_credential(b"held-origin");
        assert!(read(store, 0).is_none());
    }
    assert_eq!(local.report(None)["procurement"]["completed_count"], 21);
    let store = local.store().unwrap();
    let first = read(store, 0).unwrap();
    let rows = first["task_details"]["purchases"].as_array().unwrap();
    assert_eq!(rows.len(), 20);
    assert_eq!(rows[0]["machine"], "archive-00");
    assert_eq!(rows[0]["origin"], "https://<redacted>.invalid");
    assert_eq!(rows[19]["payment_id"], "00000013");
    assert!(!first.to_string().contains("held-origin"));
    let last = read(store, 1).unwrap();
    assert_eq!(last["task_details"]["count"], 21);
    assert_eq!(
        last["task_details"]["purchases"][0]["machine"],
        "archive-20"
    );
    assert_eq!(
        read(store, u32::MAX).unwrap()["task_details"]["purchases"],
        json!([])
    );
    store.authority.suspend();
    assert!(read(store, 0).is_none());
    store.authority.revalidated().unwrap();
    assert!(read(store, 0).is_none());
    assert!(
        store
            .protect_purchase_history_page(store.authority.generation(), 0, request)
            .is_none()
    );
}

#[test]
fn unpaid_order_stop_cancels_pre_create_phases_and_replays() {
    // 1. Approved (before key registration or create)
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        assert_eq!(s.procurement_current_view()["phase"], "approved");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], true);
        let calls_before = api.calls.len();
        block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).unwrap();
        assert_eq!(
            api.calls.len(),
            calls_before,
            "no provider network call needed"
        );
        assert!(s.procurement.is_none());
        assert!(
            s.procurement_current_view()["closed"]
                .as_str()
                .unwrap()
                .starts_with("Stopped: unpaid order cancelled")
        );
        let reloaded = reopen(&s);
        assert!(reloaded.procurement.is_none());
        assert!(reloaded.procurement_can_start());
    }

    // 2. Stalled email_verification
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.email_account = Some(json!({
            "email": "",
            "email_verified": false,
            "contact_nip17": false,
            "contact_email": true,
            "country_code": null,
            "state": null
        }));
        api.email_channels = Some(json!({"email": true}));
        approve(&mut s, &mut api);
        block_on(s.procurement_resume(&mut api, false)).unwrap();
        assert_eq!(s.procurement_current_view()["phase"], "email_verification");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], true);
        block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).unwrap();
        assert!(s.procurement.is_none());
        assert!(!s.procurement_email_eligible());
        let mut reloaded = reopen(&s);
        assert!(reloaded.procurement.is_none());
        // Fresh purchase can start immediately after cancelling stalled email verification.
        api.email_account = None;
        api.email_channels = None;
        approve(&mut reloaded, &mut api);
        assert_eq!(reloaded.procurement_current_view()["phase"], "approved");
    }

    // 3. Stalled registration_uncertain (otherwise dead-ended) and terms_changed
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.lose_registration = true;
        approve(&mut s, &mut api);
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert_eq!(
            s.procurement_current_view()["phase"],
            "registration_uncertain"
        );
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], true);
        block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).unwrap();
        assert!(reopen(&s).procurement.is_none());
    }
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        api.current_selection.charge.amount *= 2;
        api.current_selection.offer["cost_plan"]["amount"] =
            api.current_selection.charge.amount.into();
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert_eq!(s.procurement_current_view()["phase"], "terms_changed");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], true);
        block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).unwrap();
        assert!(reopen(&s).procurement.is_none());
    }
}

#[test]
fn unpaid_order_stop_strictly_refuses_committed_or_in_flight_orders() {
    // 1. create_uncertain (create already sent; single-send invariant applies)
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        api.lose_create = true;
        approve(&mut s, &mut api);
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert_eq!(s.procurement_current_view()["phase"], "create_uncertain");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], false);
        assert!(block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).is_err());
        assert!(s.procurement.is_some());
    }

    // 2. initial_invoice (VM already created at provider)
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        let _ = block_on(s.procurement_resume(&mut api, false));
        assert_eq!(s.procurement_current_view()["phase"], "initial_invoice");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], false);
        assert!(block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).is_err());
        assert!(s.procurement.is_some());
    }

    // 3. payment_readiness (unpaid and paid)
    {
        let mut s = ready();
        let mut api = Fixture::new(false);
        approve(&mut s, &mut api);
        let _ = block_on(s.procurement_resume(&mut api, false));
        let _ = block_on(s.procurement_resume(&mut api, true));
        assert_eq!(s.procurement_current_view()["phase"], "payment_readiness");
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], false);
        assert!(block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).is_err());

        // Mark paid -> still strictly refused
        api.payments[0]["is_paid"] = json!(true);
        api.machines[0]["status"]["state"] = json!("creating");
        let _ = block_on(s.procurement_payment_check(&mut api));
        assert_eq!(s.procurement_current_view()["payment"]["is_paid"], true);
        assert_eq!(s.procurement_current_view()["can_cancel_unpaid"], false);
        assert!(block_on(s.procurement_stop(&mut api, StopStage::UnpaidOrder)).is_err());
    }
}

#[test]
fn paid_pass_domain_rollover_refuses_activation_during_open_purchase_and_allows_next_purchase_after_handoff()
 {
    let old_url = "wss://old-relay.example/";
    let new_url = "wss://new-relay.example/";
    let terms = crate::allocation::PaidTerms {
        operator: "Example relay".into(),
        price_sat: 100,
        length_secs: 86400,
        max_destinations: 4,
    };
    let mut s = ready();
    let mut api = Fixture::new(false);
    block_on(s.reserve_paid_pass(old_url, &terms)).unwrap();
    block_on(s.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    block_on(s.procurement_approve(
        &mut api,
        Approval {
            relay: old_url.into(),
            ..approval()
        },
    ))
    .unwrap();
    // Staging is fine, but activating while an unfinished purchase is open must be refused.
    let now = 1_800_000_000;
    crate::store::paid_pass::tests::commit(&mut s, |s| {
        s.stage_paid_pass_renewal(
            new_url,
            &terms,
            crate::store::paid_pass::Route::Publisher,
            Default::default(),
        )
    })
    .unwrap();
    assert!(
        crate::store::paid_pass::tests::commit(&mut s, |s| s.activate_paid_pass_renewal(
            new_url,
            now + 3600,
            now
        ))
        .is_err()
    );

    // Complete the purchase through handoff.
    let _ = block_on(s.procurement_resume(&mut api, false));
    let _ = block_on(s.procurement_resume(&mut api, true));
    api.payments[0]["is_paid"] = json!(true);
    api.machines[0]["status"]["state"] = json!("running");
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    block_on(s.procurement_readiness_check(&mut api)).unwrap();
    assert_eq!(s.procurement_current_view()["phase"], "handed_off");
    let machine = s.procurement_current_view()["machine"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(s.procurement_current_view()["relay"], old_url);
    assert!(s.procurement_current_view().get("relay_recorded").is_none());

    // The server handed over after the replacement was bought needs its own approval, then a
    // registration at its current address, before the rollover activates.
    let host = s.poc_target(&machine).unwrap().host.clone();
    assert!(
        crate::store::paid_pass::tests::commit(&mut s, |s| s
            .record_pending_pass_host(new_url, &machine, &host))
        .is_err()
    );
    crate::store::paid_pass::tests::commit(&mut s, |s| {
        s.approve_pending_pass_hosts(new_url, [machine.clone()].into())
    })
    .unwrap();
    crate::store::paid_pass::tests::commit(&mut s, |s| {
        s.record_pending_pass_host(new_url, &machine, &host)
    })
    .unwrap();
    crate::store::paid_pass::tests::commit(&mut s, |s| {
        s.activate_paid_pass_renewal(new_url, now + 3600, now)
    })
    .unwrap();
    assert_eq!(s.poc_target(&machine).unwrap().relay, new_url);
    // The purchase keeps what it handed over; the live handover follows the cutover and its
    // durable registration, also after a reload.
    for view in [
        s.procurement_current_view(),
        reopen(&s).procurement_current_view(),
    ] {
        assert_eq!(view["phase"], "handed_off");
        assert_eq!(view["relay"], new_url);
        assert_eq!(view["target"]["relay"], new_url);
        assert_eq!(view["target"]["host"], host.as_str());
        assert_eq!(view["purchased_relay"], old_url);
        assert_eq!(view["purchased_target"]["relay"], old_url);
        assert_eq!(view["relay_recorded"], true);
    }
    assert!(
        s.procurement_can_start(),
        "subsequent purchases remain allowed after domain rollover"
    );
}

#[test]
fn a_provider_without_offers_is_told_although_its_image_list_fails() {
    let mut s = ready();
    let mut api = Fixture::new(false);
    for none in [
        json!({"templates": []}),
        json!({"templates": [], "custom_template": []}),
    ] {
        api.read_values.insert("/api/v1/vm/templates".into(), none);
        api.read_errors
            .insert("/api/v1/image".into(), protocol::READ_REFUSED.into());
        assert_eq!(
            block_on(s.procurement_catalogue(&mut api)).unwrap()["offers"]["templates"],
            json!([])
        );
    }
    assert!(!api.calls.iter().any(|call| call.contains("/image")));
}

/// An order through another relay moves the paid purchase into the history before the paid relay has
/// confirmed its server. The registration can still be sent, to the server that purchase pinned only.
#[test]
fn a_finished_purchase_keeps_its_relay_registration_until_the_relay_confirms_it() {
    let url = "wss://paid-relay.example/";
    let terms = crate::allocation::PaidTerms {
        operator: "Example relay".into(),
        price_sat: 100,
        length_secs: 86400,
        max_destinations: 4,
    };
    let choice = || Choice {
        offer_id: 1.into(),
        image_id: 3.into(),
        resources: None,
    };
    let mut s = ready();
    let mut api = Fixture::new(false);
    block_on(s.reserve_paid_pass(url, &terms)).unwrap();
    block_on(s.procurement_select(&mut api, choice())).unwrap();
    let first = Approval {
        relay: url.into(),
        ..approval()
    };
    let machine = first.machine.clone();
    block_on(s.procurement_approve(&mut api, first)).unwrap();
    assert!(s.paid_handover_target(&machine).is_err(), "not handed over");
    let _ = block_on(s.procurement_resume(&mut api, false));
    let _ = block_on(s.procurement_resume(&mut api, true));
    api.payments[0]["is_paid"] = json!(true);
    api.machines[0]["status"]["state"] = json!("running");
    block_on(s.procurement_payment_check(&mut api)).unwrap();
    block_on(s.procurement_readiness_check(&mut api)).unwrap();
    let pinned = s.paid_handover_target(&machine).unwrap().clone();
    assert!(s.procurement_report().get("earlier_handovers").is_none());

    block_on(s.procurement_select(&mut api, choice())).unwrap();
    block_on(s.procurement_approve(
        &mut api,
        Approval {
            relay: "wss://manual-relay.example/".into(),
            machine: "second".into(),
            ..approval()
        },
    ))
    .unwrap();
    for s in [&s, &reopen(&s)] {
        assert_eq!(s.procurement_current_view()["machine"], "second");
        assert_eq!(s.paid_handover_target(&machine).unwrap(), &pinned);
        assert!(s.paid_handover_target("second").is_err());
        assert_eq!(
            s.procurement_report()["earlier_handovers"],
            json!([{"machine": machine, "relay": url}])
        );
    }
    // A server that is reached elsewhere now is not the one this purchase pinned.
    s.completed_purchases[0].target.as_mut().unwrap().host = "203.0.113.77".into();
    assert!(s.paid_handover_target(&machine).is_err());
    assert!(s.procurement_report().get("earlier_handovers").is_none());
}

#[test]
fn provisioning_accounts_and_purchases_coexist_in_either_provider_order() {
    let fixture: Vendor = serde_json::from_value(json!("fixture")).unwrap();
    for (first, second) in [(Vendor::Lnvps, fixture), (fixture, Vendor::Lnvps)] {
        let mut store = ready();
        let mut api = Fixture::new(false);
        for (provider, machine) in [(first, "machine-a"), (second, "machine-b")] {
            let secret = if provider.is_lnvps() {
                "12".repeat(32)
            } else {
                "fixture-only-token".into()
            };
            let account = provider.parse_account(secret.as_bytes()).unwrap();
            block_on(store.provider_install(
                &account,
                secret.as_bytes(),
                FIXTURE_ORIGIN,
                generated(),
            ))
            .unwrap();
            api.vendor = provider;
            api.account = account.public();
            block_on(store.procurement_select(
                &mut api,
                Choice {
                    offer_id: 1.into(),
                    image_id: 3.into(),
                    resources: None,
                },
            ))
            .unwrap();
            let mut consent = approval();
            consent.vendor = provider;
            consent.machine = machine.into();
            block_on(store.procurement_approve(&mut api, consent)).unwrap();
            if provider == first {
                if provider.is_lnvps() {
                    assert!(issue_invoice(&mut store, &mut api).is_err());
                    api.payments[0]["is_paid"] = json!(true);
                } else {
                    let mut status = fixtures::vm(&api.current_selection, 11)["status"].clone();
                    status["balance_receipt"] = json!(true);
                    api.vm_change = Some(("/status".into(), status));
                }
                block_on(store.procurement_resume(&mut api, false)).unwrap();
            }
        }
        let loaded = reopen(&store);
        assert!(loaded.provider_account_for(first, FIXTURE_ORIGIN).is_some());
        assert!(
            loaded
                .provider_account_for(second, FIXTURE_ORIGIN)
                .is_some()
        );
        assert_eq!(loaded.completed_purchases[0].vendor, first);
        assert_eq!(loaded.procurement.unwrap().vendor, second);
    }
}

#[test]
fn provisioning_identifier_records_keep_text_and_legacy_numbers() {
    for id in [json!(11), json!("00011"), json!("machine-a/01")] {
        let answer = json!({"create_answered": {"vm_id": id}});
        let record: Record = serde_json::from_value(answer.clone()).unwrap();
        assert_eq!(serde_json::to_value(record).unwrap(), answer);
    }
    let choice = json!({"offer_id":"standard-x86","image_id":"arch-2026"});
    assert!(serde_json::from_value::<Choice>(choice).is_ok());
    let text = json!({"id": "00011"});
    assert!(Vendor::Lnvps.id(&text).is_err());
    assert_eq!(
        Vendor::Fixture.id(&text).unwrap(),
        ProviderId::Text("00011".into())
    );
}

#[test]
fn provisioning_new_unpaid_invoice_is_validated_before_append() {
    const RENEW: &str = "/api/v1/vm/11/renew?method=lightning&intervals=1";
    let (mut store, mut api) = associated_purchase();
    let mut old = fixtures::payment(11);
    old["data"]["lightning"] = json!("lnbc1legacyinvoice");
    api.read_values.insert(RENEW.into(), old.clone());
    assert_eq!(
        block_on(store.associate_payment(&mut api, true)).unwrap_err(),
        INVOICE_UNUSABLE
    );
    assert!(store.procurement.as_ref().unwrap().payment.is_none());
    let mut loaded = reopen(&store);
    assert!(issue_invoice(&mut loaded, &mut api).is_err());
    assert_eq!(api.count(&format!("GET {RENEW}")), 1);
    let record = loaded.payment_record(old.clone(), api.clock);
    commit(&mut loaded, record).unwrap();
    assert_eq!(reopen(&loaded).procurement.unwrap().payment, Some(old));
}

#[test]
fn provisioning_arrival_uses_earliest_invoice_deadline() {
    const RENEW: &str = "/api/v1/vm/11/renew?method=lightning&intervals=1";
    for (history, remaining, signed_lifetime) in [
        (false, 0, 60),
        (true, 0, 60),
        (false, 1, 60),
        (true, 1, 120),
    ] {
        let (mut store, mut api) = associated_purchase();
        let mut payment = fixtures::recovered_invoice(17, "12300n", Some(signed_lifetime));
        if signed_lifetime > 60 {
            payment["expires"] = json!("2026-11-06T14:01:00Z");
        }
        if history {
            api.lose_invoice = true;
            assert!(block_on(store.associate_payment(&mut api, true)).is_err());
            api.payments = vec![payment.clone()];
        }
        api.clock += 60 - remaining;
        if !history {
            api.read_values.insert(RENEW.into(), payment);
        }
        let result = block_on(store.associate_payment(&mut api, true));
        assert!(result.is_ok(), "{result:?}");
        // An expired arrival keeps its identity, so the payment check still works.
        let view = reopen(&store).procurement_current_view();
        assert!(!view["payment"].is_null());
        assert_eq!(view["invoice_deadline_ms"], (api.clock + remaining) * 1000);
        assert_eq!(api.count(&format!("GET {RENEW}")), 1);
    }
}
#[test]
fn provisioning_refused_invoice_keeps_recovery_contact_after_reload() {
    const RENEW: &str = "/api/v1/vm/11/renew?method=lightning&intervals=1";
    let (mut store, mut api) = associated_purchase();
    let mut payment = fixtures::payment(11);
    payment["data"]["lightning"] = json!("lnbc1legacyinvoice");
    api.read_values.insert(RENEW.into(), payment.clone());
    assert_eq!(
        block_on(store.associate_payment(&mut api, true)).unwrap_err(),
        INVOICE_UNUSABLE
    );
    api.payments.push(payment);
    let mut loaded = reopen(&store);
    assert_eq!(
        issue_invoice(&mut loaded, &mut api).unwrap_err(),
        INVOICE_UNUSABLE
    );
    for store in [&store, &loaded] {
        let view = store.procurement_current_view();
        assert_eq!(view["confirmation_message"], INVOICE_CONFIRMATION_MISSING);
        assert_eq!(view["invoice_recovery_contact"], FIXTURE_ORIGIN);
        assert!(view["payment"].is_null() && view["stop"].is_null());
    }
    for stage in [StopStage::PaymentConflict, StopStage::UnpaidOrder] {
        assert!(block_on(loaded.procurement_stop(&mut api, stage)).is_err());
    }
    api.payments[0]["is_paid"] = json!(true);
    assert_eq!(
        issue_invoice(&mut loaded, &mut api).unwrap_err(),
        INVOICE_ALREADY_PAID
    );
    assert!(loaded.procurement_current_view()["stop"].is_null());
    assert_eq!(api.count(&format!("GET {RENEW}")), 1);
    assert_eq!(api.count("POST /api/v1/vm"), 1);
}

#[test]
fn balance_funded_purchase_reaches_readiness_without_an_invoice() {
    let mut store = ready();
    let mut api = Fixture::new(false);
    let secret = b"fixture-only-token";
    let account = Vendor::Fixture.parse_account(secret).unwrap();
    block_on(store.provider_install(&account, secret, FIXTURE_ORIGIN, generated())).unwrap();
    api.vendor = Vendor::Fixture;
    api.account = account.public();
    let mut status = fixtures::vm(&api.current_selection, 11)["status"].clone();
    status["state"] = json!("stopped");
    api.vm_change = Some(("/status".into(), status));
    approve(&mut store, &mut api);

    let _ = block_on(store.procurement_resume(&mut api, false));
    assert!(!store.procurement_readiness_eligible());
    assert!(store.procurement.as_ref().unwrap().billing.is_none());
    assert!(
        !api.calls
            .iter()
            .any(|call| call.contains("/payments") || call.contains("/renew"))
    );
    api.machines[0]["status"]["balance_receipt"] = json!(true);
    let mut store = reopen(&store);
    let _ = block_on(store.procurement_resume(&mut api, false));
    assert!(store.procurement_readiness_eligible());
    let purchase = store.procurement.as_ref().unwrap();
    assert!(purchase.billing.is_none() && purchase.invoice.is_none() && purchase.payment.is_none());
    assert_eq!(purchase.summary()["is_paid"], true);
    assert!(
        !api.calls
            .iter()
            .any(|call| call.contains("/payments") || call.contains("/renew"))
    );

    api.machines[0]["status"]["state"] = json!("running");
    block_on(store.procurement_readiness_check(&mut api)).unwrap();
    assert!(reopen(&store).procurement.unwrap().target.is_some());
}

#[test]
fn approval_cannot_cross_providers_with_identical_terms_at_one_origin() {
    let mut store = ready();
    let mut api = Fixture::new(false);
    let choice = || Choice {
        offer_id: 1.into(),
        image_id: 3.into(),
        resources: None,
    };
    block_on(store.procurement_select(&mut api, choice())).unwrap();
    let first = store.procurement_review_selection().unwrap().clone();
    let stale = approval();
    let secret = b"fixture-only-token";
    let account = Vendor::Fixture.parse_account(secret).unwrap();
    block_on(store.provider_install(&account, secret, FIXTURE_ORIGIN, generated())).unwrap();
    api.vendor = Vendor::Fixture;
    api.account = account.public();
    block_on(store.procurement_select(&mut api, choice())).unwrap();
    assert!(
        api.vendor
            .same_terms(&first, store.procurement_review_selection().unwrap())
    );

    let files = store.storage.files();
    api.calls.clear();
    assert!(
        block_on(store.procurement_approve(&mut api, stale))
            .unwrap_err()
            .contains("displayed provider is stale")
    );
    assert!(api.calls.is_empty());
    assert_eq!(store.storage.files(), files);
    assert_eq!(
        store.procurement_current_view()["review_scope"],
        json!({"vendor": "fixture", "origin": FIXTURE_ORIGIN})
    );
    block_on(store.procurement_approve(
        &mut api,
        Approval {
            vendor: Vendor::Fixture,
            ..approval()
        },
    ))
    .unwrap();
}

#[test]
fn provisiond_refusal_survives_reload_without_resolving_a_lost_answer() {
    use crate::poc::provisioning::provisiond::{Mutation, Refusal};
    let mut store = ready();
    let reply = br#"{"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"reason":"offer_not_sellable","sold_out":true}}}"#;
    let intent = |key, body: &[u8]| {
        ProvisiondIntent::new(
            key,
            FIXTURE_ORIGIN,
            "00000000-0000-4000-8000-000000000001",
            Mutation::Create,
            "/v1/machines",
            body,
        )
        .unwrap()
    };
    let first = "00000000-0000-4000-8000-000000000002";
    let second = "00000000-0000-4000-8000-000000000003";
    let refused = intent(first, b"{}");
    let lost = intent(second, b"{}");
    assert!(block_on(store.journal_provisiond_refusal(&refused, 1, 400, None, reply, 1)).is_err());
    block_on(store.journal_provisiond_send(refused.clone())).unwrap();
    assert_eq!(
        block_on(store.journal_provisiond_refusal(&refused, 1, 400, None, reply, 1))
            .unwrap()
            .unwrap()
            .reason,
        Refusal::SoldOut
    );
    block_on(store.journal_provisiond_send(lost.clone())).unwrap();
    let mut store = reopen(&store);
    assert_eq!(
        store.provisiond_refusal(&refused).unwrap().reason,
        Refusal::SoldOut
    );
    assert!(store.provisiond_refusal(&lost).is_none());
    assert!(
        block_on(store.journal_provisiond_send(intent(second, b"{\"changed\":true}"))).is_err()
    );
    block_on(store.journal_provisiond_send(lost.clone())).unwrap();
    assert!(
        block_on(store.journal_provisiond_refusal(&lost, 2, 400, None, reply, 2))
            .unwrap()
            .is_none()
    );
    assert!(reopen(&store).provisiond_refusal(&lost).is_none());

    let storage = MemoryStorage::with_files(store.storage.files());
    let before = storage.files();
    let error = crate::store::journal::as_reader_of(7, || {
        block_on(unlock(storage.clone(), &Fixed, pass()))
            .err()
            .unwrap()
    });
    assert!(error.contains(crate::store::journal::NEWER));
    assert_eq!(storage.files(), before);
}
