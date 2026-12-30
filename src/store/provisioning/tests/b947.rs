use super::*;
use std::collections::VecDeque;

const INVENTORY: &str = "/api/v1/vm";
const HISTORY: &str = "/api/v1/vm/11/payments?limit=100&offset=0";
const ISSUE: &str = "GET /api/v1/vm/11/renew?method=lightning&intervals=1";

struct ReadStep {
    path: &'static str,
    response: Value,
    millis: Option<u64>,
    fault: Option<(MemoryStorage, Fault)>,
}

struct B947Api {
    inner: Fixture,
    duplicate_create: bool,
    list_status: u16,
    history_status: u16,
    scripted_reads: VecDeque<ReadStep>,
    subsecond_millis: u64,
    clock_after_append: Vec<(MemoryStorage, u64, u64)>,
}
impl B947Api {
    fn new() -> Self {
        Self {
            inner: Fixture::new(false),
            duplicate_create: false,
            list_status: 200,
            history_status: 200,
            scripted_reads: VecDeque::new(),
            subsecond_millis: 0,
            clock_after_append: Vec::new(),
        }
    }
    fn queue_read(&mut self, path: &'static str, response: Value) -> &mut ReadStep {
        self.scripted_reads.push_back(ReadStep {
            path,
            response,
            millis: None,
            fault: None,
        });
        self.scripted_reads.back_mut().unwrap()
    }
    fn set_millis(&mut self, millis: u64) {
        self.inner.clock = millis / 1_000;
        self.subsecond_millis = millis % 1_000;
    }
}
impl Api for B947Api {
    fn account(&self) -> String {
        self.inner.account()
    }
    fn now(&self) -> u64 {
        self.now_millis() / 1_000
    }
    fn now_millis(&self) -> u64 {
        self.clock_after_append
            .iter()
            .rev()
            .find_map(|(storage, number, millis)| {
                storage
                    .memory()
                    .files
                    .contains_key(&number.to_string())
                    .then_some(*millis)
            })
            .unwrap_or(self.inner.now_millis() + self.subsecond_millis)
    }
    fn current(&self) -> Result<(), String> {
        self.inner.current()
    }
    fn response_status(&self) -> u16 {
        self.inner.status
    }
    async fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<Value>,
    ) -> Result<Value, protocol::ReadError> {
        let path = format!("/api/v1/{}", url.split_once("/api/v1/").ok_or(REFUSED)?.1);
        let read = if method == "GET" && path == "/api/v1/vm" {
            self.inner.status = self.list_status;
            Some(Ok(json!(self.inner.machines)))
        } else if method == "GET" && path.ends_with("/payments?limit=100&offset=0") {
            self.inner.status = self.history_status;
            let vm = path.split('/').nth(4).unwrap().parse::<u64>().unwrap();
            Some(Ok(self.inner.history_response.clone().unwrap_or_else(
                || {
                    json!(
                        self.inner
                            .payments
                            .iter()
                            .filter(|pay| pay["vm_id"] == vm)
                            .collect::<Vec<_>>()
                    )
                },
            )))
        } else if method == "GET"
            && path
                .strip_prefix("/api/v1/vm/")
                .is_some_and(|tail| tail.parse::<u64>().is_ok())
        {
            let vm = path.rsplit('/').next().unwrap().parse::<u64>().unwrap();
            Some(
                self.inner
                    .machines
                    .iter()
                    .find(|row| row["id"] == vm)
                    .cloned()
                    .ok_or(protocol::ReadError::NotFound),
            )
        } else if method == "GET" && path.starts_with("/api/v1/payment/") {
            let id = path.rsplit('/').next().unwrap();
            Some(
                self.inner
                    .payments
                    .iter()
                    .find(|row| row["id"] == id)
                    .cloned()
                    .ok_or(protocol::ReadError::NotFound),
            )
        } else {
            None
        };
        if let Some(read) = read {
            self.inner.calls.push(format!("{method} {path}"));
            self.inner.urls.push(url.into());
            self.inner.finish_read(method, &path);
            if let Some(step) = self.scripted_reads.pop_front_if(|step| step.path == path) {
                if let Some(millis) = step.millis {
                    self.set_millis(millis);
                }
                if let Some((storage, fault)) = step.fault {
                    storage.fault(fault);
                }
                return Ok(step.response);
            }
            if let Some(error) = self.inner.read_errors.remove(&path) {
                return Err(error);
            }
            return self.inner.read_values.remove(&path).map_or(read, Ok);
        }
        let result = self.inner.request(method, url, body).await;
        if method == "POST" && path == "/api/v1/vm" {
            for vm in &mut self.inner.machines {
                vm["deleting_on"] = Value::Null;
            }
        }
        if self.duplicate_create && method == "POST" && path == "/api/v1/vm" {
            self.inner
                .machines
                .push(b947_vm(&self.inner.current_selection, 10));
        }
        result
    }
}
impl Advance for B947Api {
    fn advance(&mut self, seconds: u64) {
        self.inner.clock += seconds;
    }
}
fn b947_vm(selected: &Selection, vm_id: u64) -> Value {
    let mut vm = fixtures::vm(selected, vm_id);
    vm["deleting_on"] = Value::Null;
    vm
}
fn b947_approved(entered: bool) -> (Store<MemoryStorage>, B947Api) {
    let mut s = ready();
    let mut api = B947Api::new();
    let secret = hex::encode([7; 32]);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    let source = if entered {
        protocol::AccountSource::Entered
    } else {
        protocol::AccountSource::Generated
    };
    block_on(s.provider_install(
        &account,
        secret.as_bytes(),
        "https://fixture.invalid",
        source,
    ))
    .unwrap();
    api.inner.account = account.public();
    // Historical approvals on entered accounts remain replayable.
    s.provider_accounts
        .get_mut(&Vendor::Lnvps)
        .unwrap()
        .get_mut("https://fixture.invalid")
        .unwrap()
        .source = protocol::AccountSource::Generated;
    approve(&mut s, &mut api.inner);
    s.provider_accounts
        .get_mut(&Vendor::Lnvps)
        .unwrap()
        .get_mut("https://fixture.invalid")
        .unwrap()
        .source = source;
    (s, api)
}
fn b947_intent(entered: bool) -> (Store<MemoryStorage>, B947Api) {
    let (mut s, mut api) = b947_approved(entered);
    b947_send(&mut s, &mut api);
    (s, api)
}
/// Registers the key and saves a sent create with no reply.
fn b947_send(s: &mut Store<MemoryStorage>, api: &mut B947Api) {
    block_on(s.procurement_commit(Record::RegistrationSent)).unwrap();
    block_on(s.procurement_commit(Record::Registered(
        json!({"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"}),
    )))
    .unwrap();
    block_on(s.procurement_commit(Record::CreateSent(Create {
        before: Vec::new(),
        started: api.now(),
    })))
    .unwrap();
    api.inner.calls.clear();
}
fn b947_invoice_intent(entered: bool) -> (Store<MemoryStorage>, B947Api) {
    let (mut s, mut api) = b947_intent(entered);
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    if entered {
        block_on(s.procurement_choose(&mut api, 11.into())).unwrap();
    } else {
        block_on(s.associate_create(&mut api, None)).unwrap();
    }
    block_on(s.procurement_commit(Record::BillingQuoted(Billing {
        vm_id: 11.into(),
        terms: fixtures::billing_terms(),
    })))
    .unwrap();
    block_on(s.procurement_commit(Record::InvoiceSent(Invoice {
        before: Vec::new(),
        started: api.now(),
    })))
    .unwrap();
    (s, api)
}

fn recovery_local(store: &Store<MemoryStorage>) -> Local<MemoryStorage, Fixed> {
    let mut local = Local::new(MemoryStorage::with_files(store.storage.files()), Fixed);
    block_on(local.open());
    assert_eq!(block_on(local.unlock(pass()))["state"], "unlocked");
    local
}

fn recovery_report(
    local: &mut Local<MemoryStorage, Fixed>,
    api: &mut B947Api,
) -> (Option<Value>, Result<(), String>) {
    let store = local.store().unwrap();
    let continuation = store.authority.continuation().unwrap();
    let before = store.procurement_recovery_publication();
    assert!(store.procurement_recovery_eligible());
    api.inner.calls.clear();
    let outcome = block_on(store.procurement_recovery_check(api));
    assert!(!api.inner.calls.is_empty());
    assert!(api.inner.calls.iter().all(|call| call.starts_with("GET ")));
    let builds = crate::poc::run::report_builds();
    let encoded = local.report_after_purchase_recovery(before, outcome.clone(), &continuation);
    assert_eq!(
        crate::poc::run::report_builds() - builds,
        u64::from(!encoded.is_empty())
    );
    let report = (!encoded.is_empty()).then(|| serde_json::from_str(&encoded).unwrap());
    if let Some(value) = &report {
        assert_eq!(
            value,
            &local.report(outcome.as_ref().err().map(String::as_str))
        );
    }
    (report, outcome)
}

#[test]
fn jb6_purchase_recovery_reads_without_building_an_unchanged_report() {
    let (store, mut api) = b947_intent(false);
    let mut local = recovery_local(&store);
    let after = stop_after(store.procurement.as_ref().unwrap()).unwrap();
    let records = local.store().unwrap().records();
    for (at, publish, stop) in [
        (after - 1, false, false),
        (after, true, true),
        (after + 1, false, true),
        (after - 1, true, false),
    ] {
        api.inner.clock = at;
        let builds = crate::poc::run::report_builds();
        let (report, outcome) = recovery_report(&mut local, &mut api);
        assert_eq!(outcome, Err(ORDER_CONFIRMATION_MISSING.into()));
        assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
        let store = local.store().unwrap();
        assert_eq!(store.records(), records);
        assert_eq!(store.procurement_recovery.stop.is_some(), stop);
        assert_eq!(report.is_some(), publish, "time {at}, Stop {stop}");
        if let Some(report) = report {
            assert_eq!(!report["procurement"]["stop"].is_null(), stop);
        } else {
            assert_eq!(crate::poc::run::report_builds(), builds);
        }
    }
}

#[test]
fn jb6_purchase_recovery_publishes_candidate_and_evidence_changes() {
    let (store, mut api) = b947_intent(true);
    let mut local = recovery_local(&store);
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    let (report, _) = recovery_report(&mut local, &mut api);
    assert_eq!(report.unwrap()["procurement"]["candidates"][0]["id"], 11);

    api.inner.machines.clear();
    let (report, outcome) = recovery_report(&mut local, &mut api);
    let conflict = outcome.unwrap_err();
    let report = report.unwrap();
    assert_eq!(report["procurement"]["candidates"], json!([]));
    assert_eq!(report["error"], conflict);

    // Another relevant inventory row adds evidence with the same conflict and visible purchase.
    let visible = local.store().unwrap().procurement_report();
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 12));
    let (report, outcome) = recovery_report(&mut local, &mut api);
    assert_eq!(
        local
            .store()
            .unwrap()
            .procurement
            .as_ref()
            .unwrap()
            .unverified_machines,
        [11, 12]
    );
    assert_eq!(outcome, Err(conflict));
    assert_eq!(report.unwrap()["procurement"], visible);
}

#[test]
fn jb6_purchase_recovery_saves_receipt_without_publishing_and_uses_it_for_expiry() {
    let (store, mut api) = b947_invoice_intent(false);
    let mut local = recovery_local(&store);
    let view = local.store().unwrap().procurement_report();
    let start = api.now_millis();
    let invoice = fixtures::payment(11);
    let expiry = store
        .procurement
        .as_ref()
        .unwrap()
        .vendor
        .payment_expires(&invoice)
        .unwrap();
    let watermark = expiry * 1_000;
    assert!(start < watermark);

    for (at, saved, appended) in [
        (start, start, true),
        (start, start, false),
        (watermark, watermark, true),
        (start, watermark, false),
    ] {
        api.set_millis(at);
        let next = local.store().unwrap().next;
        let (report, outcome) = recovery_report(&mut local, &mut api);
        assert_eq!(outcome, Err(INVOICE_CONFIRMATION_MISSING.into()));
        assert!(
            api.inner
                .calls
                .iter()
                .any(|call| call == &format!("GET {HISTORY}"))
        );
        let store = local.store().unwrap();
        let purchase = store.procurement.as_ref().unwrap();
        assert_eq!(purchase.invoice_history_at_ms, Some(saved));
        assert!(purchase.invoice_history_ids.is_empty());
        assert_eq!(store.next - next, u64::from(appended));
        assert_eq!(store.procurement_report(), view);
        assert!(report.is_none(), "receipt time {at}, saved {saved}");
    }

    let mut local = recovery_local(local.store().unwrap());
    let store = local.store().unwrap();
    let continuation = store.authority.continuation().unwrap();
    let before = store.procurement_recovery_publication();
    block_on(store.check_invoice_recovery_history(&11.into(), &json!([&invoice]), start)).unwrap();
    let encoded = local.report_after_purchase_recovery(
        before,
        Err(INVOICE_CONFIRMATION_MISSING.into()),
        &continuation,
    );
    let report: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(report["procurement"], view);

    assert!(api.now() < expiry);
    api.inner.payments.push(invoice);
    let (report, outcome) = recovery_report(&mut local, &mut api);
    assert_eq!(outcome, Err(INVOICES_EXPIRED.into()));
    let report = report.unwrap();
    assert_eq!(report["error"], INVOICES_EXPIRED);
    assert!(report["procurement"]["payment"].is_null());
    let purchase = local.store().unwrap().procurement.as_ref().unwrap();
    assert_eq!(purchase.invoice_history_at_ms, Some(watermark));
    assert_eq!(
        purchase.invoice_history_ids,
        BTreeSet::from([fixtures::FIXTURE_PAYMENT_ID.into()])
    );
}

#[test]
fn jb6_purchase_recovery_publishes_state_status_and_actionable_error() {
    let (store, mut api) = b947_intent(false);
    let mut local = recovery_local(&store);
    api.inner.read_errors.insert(
        INVENTORY.into(),
        protocol::ReadError::Refused("Reopen and unlock before checking again.".into()),
    );
    let (report, outcome) = recovery_report(&mut local, &mut api);
    let report = report.unwrap();
    assert_eq!(report["procurement"], store.procurement_report());
    assert_eq!(report["error"], outcome.unwrap_err());
    assert_ne!(
        report["error"],
        report["procurement"]["confirmation_message"]
    );

    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    let (report, _) = recovery_report(&mut local, &mut api);
    assert_eq!(report.unwrap()["procurement"]["phase"], "initial_invoice");

    let (store, mut api) = b947_invoice_intent(false);
    let mut local = recovery_local(&store);
    api.inner.payments.push(fixtures::payment(11));
    api.inner.payments[0]["is_paid"] = true.into();
    let (report, outcome) = recovery_report(&mut local, &mut api);
    let report = report.unwrap();
    assert_eq!(report["procurement"]["phase"], "invoice_uncertain");
    assert_eq!(outcome, Err(INVOICE_ALREADY_PAID.into()));
    assert_eq!(
        report["procurement"]["confirmation_message"],
        INVOICE_ALREADY_PAID
    );
    assert_ne!(
        report["procurement"]["confirmation_message"],
        store.procurement_view()["confirmation_message"]
    );
}

#[test]
fn jb6_purchase_recovery_refuses_stale_generation_before_building() {
    let (store, mut api) = b947_intent(false);
    let mut local = recovery_local(&store);
    let store = local.store().unwrap();
    let authority = store.authority.clone();
    let continuation = authority.continuation().unwrap();
    let before = store.procurement_recovery_publication();
    api.inner.clock = stop_after(store.procurement.as_ref().unwrap()).unwrap();
    let outcome = block_on(store.procurement_recovery_check(&mut api));
    assert!(store.procurement_recovery.stop.is_some());
    authority.suspend();
    authority.revalidated().unwrap();
    let builds = crate::poc::run::report_builds();
    assert!(
        local
            .report_after_purchase_recovery(before, outcome, &continuation)
            .is_empty()
    );
    assert_eq!(crate::poc::run::report_builds(), builds);
}

fn b947_stop(stage: StopStage, now: u64) -> Stopped {
    let mut row = fixtures::payment(11);
    row["is_upgrade"] = json!(true);
    Stopped {
        stage,
        checked_at: now,
        read_status: 200,
        failing_ids: if stage == StopStage::PaymentConflict {
            vec![json!(fixtures::FIXTURE_PAYMENT_ID)]
        } else {
            Vec::new()
        },
        history: if stage == StopStage::PaymentConflict {
            vec![row]
        } else {
            Vec::new()
        },
    }
}

#[test]
fn b947_candidate_key_filter_window_checks_and_cap() {
    let (mut s, mut api) = b947_intent(false);
    for id in 20..40 {
        let mut vm = b947_vm(&api.inner.current_selection, id);
        vm["ssh_key"]["id"] = json!(8);
        vm["template"] = json!(null);
        api.inner.machines.push(vm);
    }
    let before = b947_vm(&api.inner.current_selection, 9);
    s.procurement
        .as_mut()
        .unwrap()
        .create
        .as_mut()
        .unwrap()
        .before
        .push(before.clone());
    api.inner.machines.push(before);
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    let result = block_on(s.reconcile_create(&mut api)).unwrap();
    assert_eq!(result.candidates.len(), 1);
    assert!(result.failing.is_empty());
    assert_eq!(api.inner.count("GET /api/v1/vm/9"), 0);
    assert_eq!(api.inner.count("GET /api/v1/vm/20"), 0);
    for (pointer, bad) in [
        ("/created", json!("2026-11-06T13:58:59Z")),
        ("/created", json!("2026-11-06T14:02:01Z")),
        ("/template/cpu", json!(99)),
        ("/expires", json!("2026-12-01T14:00:00Z")),
        ("/deleting_on", json!("2026-11-06T15:00:00Z")),
    ] {
        let mut vm = b947_vm(&api.inner.current_selection, 11);
        vm["deleting_on"] = Value::Null;
        *vm.pointer_mut(pointer).unwrap() = bad;
        api.inner.machines = vec![vm];
        let result = block_on(s.reconcile_create(&mut api)).unwrap();
        assert_eq!(result.failing, vec![11], "{pointer}");
        assert!(result.candidates.is_empty());
    }
    for field in ["expires", "deleting_on", "template"] {
        api.inner.machines = vec![b947_vm(&api.inner.current_selection, 11)];
        let mut detail = api.inner.machines[0].clone();
        detail[field] = json!("conflict");
        api.inner.read_values.insert("/api/v1/vm/11".into(), detail);
        assert_eq!(
            block_on(s.reconcile_create(&mut api)).unwrap().failing,
            vec![11]
        );
    }
    api.inner.machines = vec![b947_vm(&api.inner.current_selection, 11)];
    api.inner.payments.push(fixtures::payment(11));
    assert_eq!(
        block_on(s.reconcile_create(&mut api)).unwrap().failing,
        vec![11]
    );
    api.inner.payments.clear();
    api.inner.machines = (11..20)
        .map(|id| b947_vm(&api.inner.current_selection, id))
        .collect();
    assert_eq!(
        block_on(s.reconcile_create(&mut api))
            .unwrap()
            .failing
            .len(),
        8
    );
    assert!(s.procurement.as_ref().unwrap().vm.is_none());
}

#[test]
fn b947_lowest_id_duplicates_replay_and_immutable_association() {
    let (mut s, mut api) = b947_intent(false);
    api.inner.machines = vec![
        b947_vm(&api.inner.current_selection, 12),
        b947_vm(&api.inner.current_selection, 11),
    ];
    // No reply named a machine and two pass: neither is adopted and no spare is recorded.
    assert_eq!(
        block_on(s.associate_create(&mut api, None)).unwrap_err(),
        "Create evidence incomplete or conflicting; no order is retried."
    );
    assert!(s.procurement.as_ref().unwrap().vm.is_none());
    assert!(s.procurement.as_ref().unwrap().duplicate_orders.is_empty());
    // A reply named 11: it is adopted and the other machine is a spare.
    block_on(s.procurement_commit(Record::CreateAnswered { vm_id: 11.into() })).unwrap();
    block_on(s.associate_create(&mut api, None)).unwrap();
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.vm.as_ref().unwrap()["id"], 11);
    assert_eq!(p.duplicate_orders, vec![12]);
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert!(
        s.procurement_projection(&Record::Associated(api.inner.machines[0].clone()))
            .is_err()
    );
    api.inner.calls.clear();
    assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
    assert_eq!(
        api.inner
            .count("GET /api/v1/vm/12/payments?limit=100&offset=0"),
        1
    );
    assert_eq!(
        api.inner
            .count("GET /api/v1/vm/12/renew?method=lightning&intervals=1"),
        0
    );
    let (mut s, mut api) = b947_intent(false);
    block_on(s.procurement_commit(Record::DuplicateOrders {
        vm_ids: vec![12.into()],
    }))
    .unwrap();
    let mut s = reopen(&s);
    api.inner.machines = vec![b947_vm(&api.inner.current_selection, 12)];
    assert!(block_on(s.associate_create(&mut api, None)).is_err());
    assert!(s.procurement.as_ref().unwrap().vm.is_none());
    // A journal saved before the sole-candidate rule keeps its lowest-id association with a
    // spare, which still replays.
    let (s, mut api) = b947_approved(false);
    let mut s = approved_before_sole_rule(&s);
    b947_send(&mut s, &mut api);
    let vm = b947_vm(&api.inner.current_selection, 11);
    block_on(s.procurement_commit(Record::AssociatedWithSpares {
        vm,
        spare_ids: vec![12.into()],
    }))
    .unwrap();
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement, s.procurement);
    assert_eq!(loaded.procurement.as_ref().unwrap().duplicate_orders, [12]);
}

#[test]
fn b947_successful_create_reconciles_before_adoption() {
    for (lost, skew) in [(false, 0), (true, -60), (true, 60)] {
        let mut s = ready();
        let mut api = B947Api::new();
        api.inner.clock = api.inner.clock.checked_add_signed(skew).unwrap();
        approve(&mut s, &mut api.inner);
        api.inner.lose_create = lost;
        api.duplicate_create = true;
        api.inner.read_values.insert(
            "/api/v1/vm/10/renew/quote?method=lightning&intervals=1".into(),
            json!(api.inner.billing_terms),
        );
        let result = block_on(s.procurement_resume(&mut api, false));
        if lost {
            assert_eq!(result.unwrap_err(), ORDER_CONFIRMATION_MISSING);
            assert!(s.procurement_view()["vm_id"].is_null());
            s = reopen(&s);
            // Without a reply naming one, two passing machines leave the purchase uncertain:
            // neither is adopted or recorded as a spare, and Stop is offered after its window.
            let result = block_on(s.procurement_resume(&mut api, false));
            assert_uncertain_with_stop(&mut s, &mut api, result, &skew.to_string());
        } else {
            assert!(result.unwrap_err().contains("initial Lightning"));
            // The create reply names machine 11, which alone may be adopted; the other machine
            // is a spare.
            let p = s.procurement.as_ref().unwrap();
            assert_eq!(p.vm.as_ref().unwrap()["id"], 11, "{skew}");
            assert_eq!(p.duplicate_orders, vec![10], "{skew}");
            assert_eq!(api.inner.count("GET /api/v1/vm"), 3);
        }
        assert_eq!(api.inner.count("POST /api/v1/vm"), 1);
        assert_eq!(reopen(&s).procurement, s.procurement);
    }
}

#[test]
fn b947_entered_single_and_multiple_require_one_choice() {
    // Two passing machines and no reply naming one: the operator is not asked to pick one.
    let (mut s, mut api) = b947_intent(true);
    api.inner.machines = (11..13)
        .map(|id| b947_vm(&api.inner.current_selection, id))
        .collect();
    let result = block_on(s.associate_create(&mut api, None));
    assert_uncertain_with_stop(&mut s, &mut api, result, "entered, unnamed");
    assert_eq!(s.procurement_view()["candidates"], json!([]));
    for choice in [11, 12] {
        assert!(block_on(s.procurement_choose(&mut api, choice.into())).is_err());
        assert!(s.procurement.as_ref().unwrap().vm.is_none());
    }
    assert_eq!(api.inner.count("POST /api/v1/vm"), 0);
    // One passing machine, or a reply naming 11 beside a second one: the operator confirms 11.
    for count in [1, 2] {
        let (mut s, mut api) = b947_intent(true);
        api.inner.machines = (11..11 + count)
            .map(|id| b947_vm(&api.inner.current_selection, id))
            .collect();
        if count == 2 {
            block_on(s.procurement_commit(Record::CreateAnswered { vm_id: 11.into() })).unwrap();
        }
        assert_eq!(
            block_on(s.associate_create(&mut api, None)).unwrap_err(),
            "Confirm the machine this purchase uses."
        );
        assert!(s.procurement.as_ref().unwrap().vm.is_none());
        assert_eq!(s.procurement_view()["candidates"][0]["id"], 11);
        assert_eq!(
            s.procurement_view()["candidates"].as_array().unwrap().len(),
            1
        );
        let spares: Vec<_> = (12..11 + count).collect();
        assert_eq!(s.procurement.as_ref().unwrap().duplicate_orders, spares);
        let mut s = reopen(&s);
        if count == 2 {
            assert!(block_on(s.procurement_choose(&mut api, 12.into())).is_err());
            assert!(s.procurement.as_ref().unwrap().vm.is_none());
        }
        block_on(s.procurement_choose(&mut api, 11.into())).unwrap();
        assert_eq!(s.procurement_view()["vm_id"], 11);
        assert_eq!(s.procurement.as_ref().unwrap().duplicate_orders, spares);
        assert!(block_on(s.procurement_choose(&mut api, 11.into())).is_err());
        assert_eq!(reopen(&s).procurement, s.procurement);
    }
}

#[test]
fn b947_before_machine_stop_fresh_read_cleanup_and_replay() {
    for failing in [false, true] {
        let (mut s, mut api) = b947_intent(false);
        let started = api.now();
        api.inner.clock = started + 299;
        assert!(block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).is_err());
        assert_eq!(api.inner.count("GET /api/v1/vm"), 0);
        api.inner.clock += 1;
        if failing {
            let mut vm = b947_vm(&api.inner.current_selection, 11);
            vm["created"] = json!("2026-11-06T13:58:00Z");
            api.inner.machines.push(vm);
        }
        assert!(block_on(s.associate_create(&mut api, None)).is_err());
        let prompt = s.procurement_view()["stop"]["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(prompt.starts_with(if failing {
            "Machine 11 matches this order but can't be used here; it is left as it is."
        } else {
            "No machine has appeared for this order."
        }));
        let count = api.inner.count("GET /api/v1/vm");
        block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).unwrap();
        assert_eq!(api.inner.count("GET /api/v1/vm"), count + 1);
        assert!(s.procurement_can_start());
        assert!(s.dispatch.approved_entries.is_empty());
        assert!(s.procurement.is_none());
        assert!(s.closed_purchases[0].vm.is_none());
        assert_eq!(
            s.procurement_view()["closed"],
            "Stopped: order abandoned; no machine adopted. Any late order will be ignored."
        );
        let mut loaded = reopen(&s);
        assert_eq!(loaded.closed_purchases, s.closed_purchases);
        assert!(loaded.procurement_can_start());
        assert!(block_on(loaded.procurement_resume(&mut api, false)).is_err());
        assert!(
            block_on(loaded.procurement_commit(Record::Associated(b947_vm(
                &api.inner.current_selection,
                11
            ))))
            .is_err()
        );
        assert!(api.inner.calls.iter().all(|call| call.starts_with("GET ")));
    }
}

#[test]
fn b947_before_machine_stop_refuses_invalid_records_and_changed_list() {
    let (mut s, mut api) = b947_intent(false);
    api.inner.clock += 300;
    let stop = b947_stop(StopStage::BeforeMachine, api.now());
    assert!(
        s.procurement_projection(&Record::PurchaseStopped(stop.clone()))
            .is_ok()
    );
    for status in [0, 404, 500] {
        let mut bad = stop.clone();
        bad.read_status = status;
        assert!(
            s.replay_procurement(s.next, &Record::PurchaseStopped(bad))
                .is_err()
        );
    }
    let mut bad = stop.clone();
    bad.checked_at -= 1;
    assert!(
        s.procurement_projection(&Record::PurchaseStopped(bad))
            .is_err()
    );
    let original = s.procurement.clone().unwrap();
    for mutation in 0..4 {
        let p = s.procurement.as_mut().unwrap();
        *p = original.clone();
        match mutation {
            0 => p.create = None,
            1 => p.vm = Some(b947_vm(&api.inner.current_selection, 11)),
            2 => {
                p.invoice = Some(Invoice {
                    before: Vec::new(),
                    started: api.now(),
                })
            }
            _ => {
                p.target = Some(TargetRecord {
                    machine: p.machine.clone(),
                    relay: p.relay.clone(),
                    profile: "v1".into(),
                    host: "192.0.2.10".into(),
                    port: 22,
                    user: "arch".into(),
                    elevation: crate::jobs::Elevation::SudoNoninteractive,
                    pin: "unused".into(),
                })
            }
        }
        assert!(
            s.replay_procurement(s.next, &Record::PurchaseStopped(stop.clone()))
                .is_err()
        );
    }
    s.procurement = Some(original);
    assert!(block_on(s.associate_create(&mut api, None)).is_err());
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    assert!(block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).is_err());
    assert!(s.procurement.is_some());
    api.list_status = 500;
    api.inner.machines.clear();
    assert!(block_on(s.procurement_stop(&mut api, StopStage::BeforeMachine)).is_err());
}

#[test]
fn b947_payment_conflict_stop_rechecks_history_and_replays_for_both_sources() {
    for entered in [false, true] {
        let (mut s, mut api) = b947_invoice_intent(entered);
        let mut conflict = fixtures::payment(11);
        conflict["is_upgrade"] = json!(true);
        api.inner.payments.push(conflict);
        assert!(block_on(s.associate_payment(&mut api, false)).is_err());
        assert_eq!(
            s.procurement_view()["stop"]["failing_ids"],
            json!([fixtures::FIXTURE_PAYMENT_ID])
        );
        assert!(s.procurement_view()["stop"].get("history").is_none());
        let stop = s.procurement_recovery.stop.clone().unwrap();
        assert!(
            s.procurement_projection(&Record::PurchaseStopped(stop.clone()))
                .is_ok()
        );
        let original = s.procurement.clone().unwrap();
        for mutation in 0..4 {
            let p = s.procurement.as_mut().unwrap();
            *p = original.clone();
            match mutation {
                0 => p.payment = Some(fixtures::payment(11)),
                1 => p.invoice = None,
                2 => p.vm = None,
                _ => p.billing = None,
            }
            assert!(
                s.replay_procurement(s.next, &Record::PurchaseStopped(stop.clone()))
                    .is_err()
            );
        }
        s.procurement = Some(original);
        for mutation in 0..4 {
            let mut bad = stop.clone();
            match mutation {
                0 => bad.read_status = 500,
                1 => bad.failing_ids.clear(),
                2 => bad.history[0]["is_upgrade"] = json!(false),
                _ => bad.checked_at = 0,
            }
            assert!(
                s.replay_procurement(s.next, &Record::PurchaseStopped(bad))
                    .is_err()
            );
        }
        let count = api
            .inner
            .count("GET /api/v1/vm/11/payments?limit=100&offset=0");
        block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).unwrap();
        assert_eq!(
            api.inner
                .count("GET /api/v1/vm/11/payments?limit=100&offset=0"),
            count + 1
        );
        assert_eq!(
            s.closed_purchases[0].stopped.as_ref().unwrap().history,
            api.inner.payments
        );
        assert!(s.procurement_can_start());
        assert!(s.procurement_view()["closed"].as_str().unwrap().contains(if entered { "manage it there." } else { "This purchase will never use, invoice or pay for it; if it is unpaid, the provider deletes it within about an hour." }));
        assert_eq!(reopen(&s).closed_purchases, s.closed_purchases);
        assert!(block_on(s.procurement_resume(&mut api, true)).is_err());
        assert_eq!(
            api.inner
                .count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
            0
        );
    }
}

#[test]
fn b947_payment_conflict_stop_refuses_saved_payment_or_resolved_history() {
    let (mut s, mut api) = b947_invoice_intent(false);
    let mut bad = fixtures::payment(11);
    bad["is_upgrade"] = json!(true);
    api.inner.payments.push(bad);
    assert!(block_on(s.associate_payment(&mut api, false)).is_err());
    api.inner.payments[0]["is_upgrade"] = json!(false);
    assert!(block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).is_err());
    api.history_status = 500;
    api.inner.payments[0]["is_upgrade"] = json!(true);
    assert!(block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).is_err());
    api.history_status = 200;
    for (vm, paid) in [(11, Value::Null), (99, json!(true))] {
        let payment = &mut api.inner.payments[0];
        payment["vm_id"] = json!(vm);
        payment["is_paid"] = paid;
        assert!(block_on(s.associate_payment(&mut api, false)).is_err());
        assert!(s.procurement_view()["stop"].is_null());
        assert!(block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).is_err());
    }
    block_on(s.procurement_commit(s.payment_record(fixtures::payment(11), api.now()))).unwrap();
    let count = api.inner.calls.len();
    assert!(block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).is_err());
    assert_eq!(api.inner.calls.len(), count);
}

#[test]
fn b947_lost_invoice_reply_selects_once_before_display() {
    let notice = "The provider issued a second unpaid invoice for the same price and period. This page uses only the invoice shown here and leaves the other unpaid.";
    for (first, second, winner) in [("00", "00", 0xab), ("00.900", "00.100", 0xcd)] {
        for reverse in [false, true] {
            let (mut s, mut api) = b947_invoice_intent(false);
            for (hash, seconds) in [(0xab, first), (0xcd, second)] {
                let mut row = fixtures::recovered_invoice(hash, "8000n", None);
                row["created"] = json!(format!("2026-11-06T14:00:{seconds}Z"));
                if hash == 0xcd {
                    row["id"] = json!(row["id"].as_str().unwrap().to_ascii_uppercase());
                }
                api.inner.payments.push(row);
            }
            if reverse {
                api.inner.payments.reverse();
            }
            assert!(block_on(s.associate_payment(&mut api, true)).unwrap());
            let payment = s.procurement_view()["payment"].clone();
            assert_eq!(
                payment["id"].as_str().unwrap().to_ascii_lowercase(),
                hex::encode([winner; 32])
            );
            assert_eq!(s.procurement_view()["payment_notice"], notice);
            let mut loaded = reopen(&s);
            assert_eq!(loaded.procurement, s.procurement);
            assert_eq!(loaded.procurement_view(), s.procurement_view());
            api.inner.calls.clear();
            block_on(loaded.procurement_payment_check(&mut api)).unwrap();
            assert_eq!(
                api.inner.calls,
                [format!(
                    "GET /api/v1/payment/{}",
                    payment["id"].as_str().unwrap()
                )]
            );
            assert_eq!(loaded.procurement_view()["payment"], payment);
            let replacement = fixtures::recovered_invoice(0xef, "8000n", None);
            assert!(
                loaded
                    .procurement_projection(&loaded.payment_record(replacement, api.now()))
                    .is_err()
            );
        }
    }
    // These three valid histories formerly selected a paid invoice after a lost
    // reply. A paid observation now pauses before either singleton or duplicate adoption.
    for statuses in [vec![true], vec![false, true], vec![true, true]] {
        let (mut s, mut api) = b947_approved(false);
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        api.inner.lose_invoice = true;
        assert_eq!(
            block_on(s.procurement_resume(&mut api, true)).unwrap_err(),
            INVOICE_CONFIRMATION_MISSING
        );
        api.inner.payments = statuses
            .into_iter()
            .enumerate()
            .map(|(index, paid)| {
                let mut row = fixtures::recovered_invoice(0xab + index as u8, "8000n", None);
                row["is_paid"] = json!(paid);
                row
            })
            .collect();
        assert_eq!(
            block_on(s.procurement_resume(&mut api, true)).unwrap_err(),
            INVOICE_ALREADY_PAID
        );
        let mut loaded = reopen(&s);
        api.inner.payments.clear();
        let calls = api.inner.calls.len();
        assert_eq!(
            block_on(loaded.procurement_resume(&mut api, true)).unwrap_err(),
            INVOICE_ALREADY_PAID
        );
        assert_eq!(api.inner.calls.len(), calls);
        assert_eq!(loaded.procurement_view()["phase"], "invoice_uncertain");
        assert!(loaded.procurement_view()["payment"].is_null());
        assert!(loaded.procurement_view()["payment_notice"].is_null());
        assert_eq!(api.inner.count(ISSUE), 1);
    }
    let (mut s, mut api) = b947_invoice_intent(false);
    api.inner.payments.push(fixtures::payment(11));
    assert!(!block_on(s.associate_payment(&mut api, true)).unwrap());
    assert_eq!(
        s.procurement_view()["payment"]["id"],
        fixtures::FIXTURE_PAYMENT_ID
    );
    assert!(s.procurement_view()["payment_notice"].is_null());
    assert_eq!(reopen(&s).procurement, s.procurement);
    assert_eq!(
        api.inner
            .count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    let (mut s, mut api) = b947_invoice_intent(false);
    api.inner.payments = vec![fixtures::payment(11), fixtures::payment(11)];
    api.inner.payments[1]["id"] = json!("ccdd");
    api.inner.payments[1]["amount"] = json!(999);
    assert!(block_on(s.associate_payment(&mut api, false)).is_err());
    assert!(s.procurement_view()["payment"].is_null());
    assert_eq!(s.procurement_view()["stop"]["stage"], "payment_conflict");
    api.inner.payments[1] = fixtures::payment(99);
    api.inner.payments[1]["id"] = json!("ccdd");
    api.inner.history_response = Some(json!(api.inner.payments));
    assert!(block_on(s.associate_payment(&mut api, false)).is_err());
    assert_eq!(s.procurement_view()["stop"]["failing_ids"], json!(["ccdd"]));
    block_on(s.procurement_stop(&mut api, StopStage::PaymentConflict)).unwrap();
    assert!(s.procurement_can_start());
    assert_eq!(reopen(&s).closed_purchases, s.closed_purchases);
}

#[test]
fn b947_entered_account_core_refusals_and_existing_recovery() {
    let mut s = ready();
    let secret = hex::encode([7; 32]);
    let account = protocol::Account::parse(secret.as_bytes()).unwrap();
    assert_eq!(
        block_on(s.procurement_configure(&account, secret.as_bytes(), "https://fixture.invalid"))
            .unwrap_err(),
        ENTERED_REFUSED
    );
    assert!(s.provider_account().is_none());
    block_on(s.provider_install(
        &account,
        secret.as_bytes(),
        "https://fixture.invalid",
        protocol::AccountSource::Entered,
    ))
    .unwrap();
    let mut fresh_api = Fixture::new(false);
    fresh_api.account = account.public();
    let new_approval = Approval {
        origin: s.procurement_origin().into(),
        ..approval()
    };
    assert_eq!(
        block_on(s.procurement_approve(&mut fresh_api, new_approval)).unwrap_err(),
        ENTERED_REFUSED
    );
    assert!(s.procurement.is_none());
    assert!(fresh_api.calls.is_empty());
    let (mut s, mut api) = b947_intent(true);
    assert!(block_on(s.procurement_approve(&mut api, approval())).is_err());
    api.inner
        .machines
        .push(b947_vm(&api.inner.current_selection, 11));
    block_on(s.procurement_choose(&mut api, 11.into())).unwrap();
    assert_eq!(
        block_on(s.associate_payment(&mut api, true)).unwrap_err(),
        "This page can't pay for this purchase, because it no longer issues invoices on a provider account you entered yourself. Leave it with Stop this purchase or Close purchase below. Your existing machines keep working here."
    );
    assert_eq!(
        api.inner
            .count("GET /api/v1/vm/11/renew?method=lightning&intervals=1"),
        0
    );
    let (mut s, mut api) = b947_invoice_intent(true);
    api.inner.payments.push(fixtures::payment(11));
    block_on(s.associate_payment(&mut api, true)).unwrap();
    let mut loaded = reopen(&s);
    api.inner.payments[0]["is_paid"] = json!(true);
    block_on(loaded.procurement_payment_check(&mut api)).unwrap();
    assert_eq!(loaded.procurement_view()["payment"]["is_paid"], true);
}

#[test]
fn b947_account_source_is_retained_across_replay() {
    for entered in [false, true] {
        let (s, _) = b947_intent(entered);
        assert_eq!(s.provider_account_entered(), entered);
        assert_eq!(reopen(&s).provider_account_entered(), entered);
    }
}

#[test]
fn b947_missing_unpaid_fields_are_failing_rows_in_list_and_detail() {
    for field in ["expires"] {
        for missing_in_detail in [false, true] {
            let (mut s, mut api) = b947_intent(false);
            let vm = b947_vm(&api.inner.current_selection, 11);
            let mut incomplete = vm.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            if missing_in_detail {
                api.inner.machines = vec![vm];
                api.inner
                    .read_values
                    .insert("/api/v1/vm/11".into(), incomplete);
            } else {
                api.inner.machines = vec![incomplete];
            }
            let result = block_on(s.reconcile_create(&mut api)).unwrap();
            assert_eq!(
                result.failing,
                vec![11],
                "{field}, detail: {missing_in_detail}"
            );
            assert!(result.candidates.is_empty());
        }
    }
}

#[test]
fn b947_absent_deleting_on_is_unpaid_for_older_providers() {
    for missing_in_detail in [false, true] {
        let (mut s, mut api) = b947_intent(false);
        let vm = b947_vm(&api.inner.current_selection, 11);
        let mut older = vm.clone();
        older.as_object_mut().unwrap().remove("deleting_on");
        if missing_in_detail {
            api.inner.machines = vec![vm];
            api.inner.read_values.insert("/api/v1/vm/11".into(), older);
        } else {
            api.inner.machines = vec![older];
        }
        let result = block_on(s.reconcile_create(&mut api)).unwrap();
        assert!(result.failing.is_empty(), "detail: {missing_in_detail}");
        assert_eq!(result.candidates.len(), 1, "detail: {missing_in_detail}");
    }
}

#[test]
fn b947_lowest_id_is_enforced_on_append_and_replay_in_both_orders() {
    // A purchase approved under the sole-candidate rule: a spare recorded before an association
    // that no reply named is refused on append and on replay.
    let (mut s, api) = b947_intent(false);
    block_on(s.procurement_commit(Record::DuplicateOrders {
        vm_ids: vec![13.into()],
    }))
    .unwrap();
    let associated = Record::Associated(b947_vm(&api.inner.current_selection, 12));
    let before = s.storage.files();
    assert!(block_on(s.procurement_commit(associated.clone())).is_err());
    assert_eq!(s.storage.files(), before);
    block_on(s.commit(&Event::Procurement(associated))).unwrap();
    assert!(
        block_on(unlock(
            MemoryStorage::with_files(s.storage.files()),
            &Fixed,
            pass(),
        ))
        .is_err()
    );
    // The legacy lowest-id rule, on journals saved before the sole-candidate rule.
    for duplicates_first in [false, true] {
        for duplicate_id in [11, 12, 13] {
            let (s, mut api) = b947_approved(false);
            let mut s = approved_before_sole_rule(&s);
            b947_send(&mut s, &mut api);
            let associated = Record::Associated(b947_vm(&api.inner.current_selection, 12));
            let duplicates = Record::DuplicateOrders {
                vm_ids: vec![duplicate_id.into()],
            };
            let (first, second) = if duplicates_first {
                (duplicates, associated)
            } else {
                (associated, duplicates)
            };
            block_on(s.procurement_commit(first)).unwrap();
            let valid = duplicate_id > 12;
            if valid {
                block_on(s.procurement_commit(second)).unwrap();
                assert_eq!(reopen(&s).procurement, s.procurement);
            } else {
                let before = s.storage.files();
                assert!(block_on(s.procurement_commit(second.clone())).is_err());
                assert_eq!(s.storage.files(), before);
                // Write an authenticated record directly so unlock exercises replay validation.
                block_on(s.commit(&Event::Procurement(second))).unwrap();
                assert!(
                    block_on(unlock(
                        MemoryStorage::with_files(s.storage.files()),
                        &Fixed,
                        pass(),
                    ))
                    .is_err()
                );
            }
        }
    }
}

#[test]
fn b947_legacy_associated_machine_with_expiry_replays() {
    let (mut s, api) = b947_intent(true);
    let mut vm = fixtures::vm(&api.inner.current_selection, 11);
    vm["expires"] = json!("2026-12-06T14:00:00Z");
    // Older journals could associate an operator-paid machine before recovery.
    block_on(s.commit(&Event::Procurement(Record::Associated(vm.clone())))).unwrap();
    let loaded = reopen(&s);
    assert_eq!(loaded.procurement.as_ref().unwrap().vm.as_ref(), Some(&vm));
    assert!(loaded.provider_account_entered());
}

#[test]
fn b947_entered_account_reapproves_changed_terms_on_existing_purchase() {
    let (mut s, mut api) = b947_approved(true);
    let original = s.procurement.clone().unwrap();
    api.inner.current_selection.charge.amount *= 2;
    api.inner.current_selection.offer["cost_plan"]["amount"] =
        json!(api.inner.current_selection.charge.amount);
    block_on(s.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    let selected = s
        .procurement
        .as_ref()
        .unwrap()
        .pending_selection
        .clone()
        .unwrap();
    let mut s = reopen(&s);
    assert!(s.provider_account_entered());
    assert_eq!(s.procurement_view()["phase"], "terms_changed");
    let approval = Approval {
        origin: s.procurement_origin().into(),
        ..approval()
    };
    block_on(s.procurement_approve(&mut api, approval)).unwrap();
    let p = s.procurement.as_ref().unwrap();
    assert_eq!(p.identity, original.identity);
    assert_eq!(p.relay_identity, original.relay_identity);
    assert_eq!(p.account, original.account);
    assert_eq!(p.selected, selected);
    assert!(p.pending_selection.is_none());
    assert!(p.create.is_none());
    assert_eq!(api.inner.count("POST /api/v1/vm"), 0);
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn b947_machine_observation_lands_before_any_detail_or_history_read() {
    let (mut s, mut api) = b947_intent(false);
    api.inner.machines = [12, 11]
        .map(|id| b947_vm(&api.inner.current_selection, id))
        .to_vec();
    api.inner.fault_after = Some((
        "GET /api/v1/vm".into(),
        s.storage.clone(),
        Fault::LandThenFail(3),
    ));
    assert!(block_on(s.associate_create(&mut api, None)).is_err());
    assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
    let mut s = reopen(&s);
    assert_eq!(
        s.procurement.as_ref().unwrap().unverified_machines,
        [11, 12]
    );
    assert!(matches!(
        purchase_events(&s).last().unwrap(),
        Event::Procurement(Record::MachineEvidenceObserved { vm_ids }) if vm_ids == &[11, 12]
    ));

    api.inner.machines.remove(0);
    api.inner.calls.clear();
    assert!(block_on(s.procurement_resume(&mut api, true)).is_err());
    assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
    assert!(s.procurement_view()["vm_id"].is_null());
    assert_eq!(reopen(&s).procurement, s.procurement);
}

#[test]
fn b947_machine_disappearing_or_first_seen_on_closing_inventory_stays_pending() {
    for (opening, closing, observed) in [
        (vec![11], vec![], vec![11]),
        (vec![11, 12], vec![11], vec![11, 12]),
        (vec![11], vec![11, 12], vec![11, 12]),
    ] {
        let (mut s, mut api) = b947_intent(false);
        api.inner.machines = opening
            .iter()
            .map(|id| b947_vm(&api.inner.current_selection, *id))
            .collect();
        let after: Vec<_> = closing
            .iter()
            .map(|id| b947_vm(&api.inner.current_selection, *id))
            .collect();
        api.queue_read(INVENTORY, json!(api.inner.machines));
        // Detail and history use the original list. The next inventory sees the
        // purge (including a history read that returned 200 []) or the new spare.
        api.queue_read(INVENTORY, json!(after));
        assert!(block_on(s.associate_create(&mut api, None)).is_err());
        assert!(api.scripted_reads.is_empty());
        assert_eq!(api.inner.count("GET /api/v1/vm"), 2);
        assert_eq!(api.inner.count(&format!("GET {HISTORY}")), 1);
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            observed
        );
        assert!(s.procurement_view()["vm_id"].is_null());

        let mut s = reopen(&s);
        api.inner.machines = after.into_iter().filter(|row| row["id"] != 12).collect();
        api.inner.calls.clear();
        assert!(block_on(s.procurement_resume(&mut api, true)).is_err());
        assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            observed
        );
        assert!(s.procurement_view()["vm_id"].is_null());
    }
}

#[test]
fn b947_machine_inventory_bound_survives_opening_and_closing_reads_and_reload() {
    for bound_on_closing in [false, true] {
        let (mut s, mut api) = b947_intent(false);
        api.inner.machines = vec![b947_vm(&api.inner.current_selection, 11)];
        let oversized: Vec<_> = (11..=139)
            .map(|id| b947_vm(&api.inner.current_selection, id))
            .collect();
        if bound_on_closing {
            api.queue_read(INVENTORY, json!(api.inner.machines));
        }
        api.queue_read(INVENTORY, json!(oversized));
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        assert!(api.scripted_reads.is_empty());
        assert_eq!(api.inner.calls.len(), if bound_on_closing { 4 } else { 1 });
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            (11..=18).collect::<Vec<_>>()
        );
        let mut loaded = reopen(&s);
        api.inner.calls.clear();
        assert!(block_on(loaded.procurement_resume(&mut api, true)).is_err());
        assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
        assert!(loaded.procurement_view()["vm_id"].is_null());
        assert_eq!(loaded.procurement, s.procurement);
    }
}

#[test]
fn b947_six_verified_spares_fit_the_read_budget_and_only_the_lowest_is_invoiced() {
    let (mut s, mut api) = b947_intent(false);
    api.inner.machines = (11..=17)
        .rev()
        .map(|id| b947_vm(&api.inner.current_selection, id))
        .collect();
    // The create reply named 11; without it none of the seven would be adopted.
    block_on(s.procurement_commit(Record::CreateAnswered { vm_id: 11.into() })).unwrap();
    block_on(s.associate_create(&mut api, None)).unwrap();
    assert_eq!(api.inner.calls.len(), 16);
    let events = purchase_events(&s);
    assert!(matches!(
        &events[events.len() - 2..],
        [
            Event::Procurement(Record::MachineEvidenceObserved { vm_ids }),
            Event::Procurement(Record::AssociatedWithSpares { vm, spare_ids }),
        ] if vm_ids == &[11, 12, 13, 14, 15, 16, 17] && vm["id"] == 11
            && spare_ids == &[12, 13, 14, 15, 16, 17]
    ));
    let mut loaded = reopen(&s);
    assert_eq!(
        loaded.procurement_view()["duplicate_orders"],
        json!([12, 13, 14, 15, 16, 17])
    );
    for approve_invoice in [false, true] {
        api.inner.calls.clear();
        assert!(block_on(loaded.procurement_resume(&mut api, approve_invoice)).is_err());
        assert!(api.inner.calls.len() <= 16);
        assert_eq!(api.inner.count(ISSUE), usize::from(approve_invoice));
        assert_eq!(
            api.inner
                .calls
                .iter()
                .filter(|call| call.contains("/renew?"))
                .count(),
            usize::from(approve_invoice)
        );
        for spare in 12..=17 {
            assert_eq!(api.inner.count(&format!("GET /api/v1/vm/{spare}")), 0);
            assert_eq!(
                api.inner.count(&format!(
                    "GET /api/v1/vm/{spare}/payments?limit=100&offset=0"
                )),
                1
            );
        }
    }
    assert_eq!(loaded.procurement_view()["payment"]["vm_id"], 11);
}

#[test]
fn b947_late_spare_is_saved_before_billing_and_billed_or_missing_spares_pause() {
    for mode in [
        "billed",
        "expired",
        "purged",
        "retained_history",
        "purged_during_history",
    ] {
        let (mut s, mut api) = b947_intent(false);
        api.inner.machines = vec![b947_vm(&api.inner.current_selection, 11)];
        block_on(s.associate_create(&mut api, None)).unwrap();
        assert!(block_on(s.procurement_resume(&mut api, false)).is_err());
        api.inner
            .machines
            .push(b947_vm(&api.inner.current_selection, 12));
        assert!(
            block_on(s.procurement_resume(&mut api, true))
                .unwrap_err()
                .contains("Review the notice")
        );
        assert_eq!(
            api.inner
                .calls
                .iter()
                .filter(|call| call.contains("/renew?"))
                .count(),
            0
        );
        assert_eq!(s.procurement_view()["duplicate_orders"], json!([12]));
        assert!(matches!(
            purchase_events(&s).last().unwrap(),
            Event::Procurement(Record::SpareOrdersObserved { vm_ids }) if vm_ids == &[12]
        ));
        match mode {
            "billed" => api.inner.payments.push(fixtures::payment(12)),
            "expired" => api.inner.machines[1]["expires"] = json!("2026-12-06T14:00:00Z"),
            "purged" => {
                api.inner.machines.pop();
            }
            _ => {
                api.queue_read(INVENTORY, json!(api.inner.machines));
                api.inner.machines.pop();
                if mode == "retained_history" {
                    api.inner.payments.push(fixtures::payment(12));
                }
            }
        }
        let mut loaded = reopen(&s);
        api.inner.calls.clear();
        assert!(
            block_on(loaded.procurement_resume(&mut api, true))
                .unwrap_err()
                .contains("Invoice issuance is paused"),
            "{mode}"
        );
        assert!(api.scripted_reads.is_empty(), "{mode}");
        assert_eq!(
            api.inner
                .count("GET /api/v1/vm/12/payments?limit=100&offset=0"),
            usize::from(matches!(
                mode,
                "billed" | "retained_history" | "purged_during_history"
            )),
            "{mode}"
        );
        assert_eq!(
            api.inner.count("GET /api/v1/vm"),
            if mode == "purged_during_history" {
                2
            } else {
                1
            },
            "{mode}"
        );
        assert!(loaded.procurement_view()["payment"].is_null());
        assert_eq!(loaded.procurement_view()["duplicate_orders"], json!([12]));
        assert_eq!(
            api.inner
                .calls
                .iter()
                .filter(|call| call.contains("/renew?"))
                .count(),
            0
        );
    }
}

#[test]
fn b947_close_keeps_late_machine_evidence_through_a_smaller_inventory() {
    for (chosen_present, count, reads) in [(true, 1, 1), (false, 1, 3), (false, 8, 1)] {
        let (mut s, mut api) = b947_intent(false);
        api.inner.machines = vec![b947_vm(&api.inner.current_selection, 11)];
        block_on(s.associate_create(&mut api, None)).unwrap();
        let first_id = if chosen_present { 11 } else { 12 };
        api.inner.machines = (first_id..12 + count)
            .map(|id| b947_vm(&api.inner.current_selection, id))
            .collect();
        api.inner.calls.clear();
        assert!(block_on(s.procurement_close(&mut api)).is_err());
        assert_eq!(
            s.procurement.as_ref().unwrap().unverified_machines,
            (12..12 + count).collect::<Vec<_>>()
        );
        assert_eq!(api.inner.calls.len(), reads);
        let mut loaded = reopen(&s);
        api.inner.machines.retain(|row| row["id"] == 11);
        api.inner.calls.clear();
        assert!(block_on(loaded.procurement_resume(&mut api, true)).is_err());
        assert_eq!(api.inner.calls, ["GET /api/v1/vm"]);
        assert_eq!(loaded.procurement, s.procurement);
        assert!(loaded.closed_purchases.is_empty());
    }
}

mod invoice_recovery;
