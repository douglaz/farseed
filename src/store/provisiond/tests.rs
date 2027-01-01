use super::*;
use crate::poc::provisioning::provisiond::{Transport, WireReply};
use std::collections::VecDeque;

pub(in crate::store) const ORIGIN: &str = "https://provider.example.invalid";
const TENANT: &str = "00000000-0000-4000-8000-000000000001";

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}

fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"provisiond test vault".to_vec())
}

fn ready() -> Store<MemoryStorage> {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    store
}

fn reopen(store: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        pass(),
    ))
    .unwrap()
}

#[derive(Default)]
pub(in crate::store) struct Script {
    pub(in crate::store) replies: VecDeque<Option<WireReply>>,
    pub(in crate::store) requests: Vec<(String, Option<String>, Option<String>)>,
    inspect: Option<MemoryStorage>,
    pub(in crate::store) operation_status: Option<&'static str>,
    operation_tenant: Option<&'static str>,
}

impl Script {
    pub(in crate::store) fn reply(&mut self, status: u16, value: Value) {
        self.replies.push_back(Some(WireReply {
            status,
            retry_after: None,
            received_at_ms: 0,
            body: Zeroizing::new(value.to_string().into_bytes()),
        }));
    }
}

impl Transport for Script {
    async fn exchange(
        &mut self,
        origin: &str,
        path: &str,
        body: Option<&str>,
        _: Option<&str>,
        key: Option<&str>,
    ) -> Option<WireReply> {
        assert_eq!(origin, ORIGIN);
        if let Some(storage) = &self.inspect
            && let Some(key) = key
        {
            let opened = unlock(MemoryStorage::with_files(storage.files()), &Fixed, pass())
                .await
                .unwrap();
            if path == "/v1/recovery/revoke" {
                assert_eq!(opened.provisiond_mints[origin].key, key);
                assert_eq!(body, Some("{}"));
            } else {
                let attempt = opened
                    .provisiond_attempts
                    .get(key)
                    .expect("send must have a durable intent");
                let expected = ProvisiondIntent::new(
                    key,
                    ORIGIN,
                    TENANT,
                    attempt.intent.mutation,
                    path,
                    body.unwrap().as_bytes(),
                )
                .unwrap();
                assert!(
                    attempt.intent == expected,
                    "send must match the durable request digest"
                );
            }
        }
        self.requests
            .push((path.into(), body.map(str::to_owned), key.map(str::to_owned)));
        if path == "/v1/machines"
            && let Some(status) = self.operation_status.take()
        {
            let mut accepted = operation(key.unwrap(), status);
            if let Some(tenant) = self.operation_tenant.take() {
                accepted["tenant"] = json!(tenant);
            }
            self.reply(202, accepted);
        }
        self.replies.pop_front().expect("unexpected provider call")
    }
}

#[test]
fn provisiond_enrollment_keeps_only_confirmed_spending_custody() {
    let mut store = ready();
    let files = store.storage.files();
    let mut api = Script::default();
    let spending = format!("pvd_s_{}", "a".repeat(64));
    let recovery = format!("pvd_r_{}", "b".repeat(64));
    api.reply(200, json!({"admission_token":"pvd_a_fixture"}));
    api.reply(
        200,
        json!({"tenant_id":TENANT,"spending_token":spending,"recovery_credential":recovery}),
    );
    let mut pending =
        block_on(store.provisiond_enrol(&mut api, ORIGIN, "invitation", false)).unwrap();
    assert_eq!(store.storage.files(), files);
    assert!(reopen(&store).balance_account(ORIGIN).is_none());
    assert_eq!(
        api.requests
            .iter()
            .map(|r| r.0.as_str())
            .collect::<Vec<_>>(),
        ["/v1/enrol/token", "/v1/enrol"]
    );
    let mut sized = offer();
    sized["size"] = json!({"cpus":2,"cpus_shared":true,"memory_gb":4,"disk_gb":null});
    api.reply(200, json!({"offers":[sized]}));
    let offers =
        block_on(store.provisiond_pending_offers(&mut api, &pending, "lab".into(), 900)).unwrap();
    assert_eq!(offers["offers"][0]["size"], sized["size"]);
    assert!(block_on(store.provisiond_activate(&mut api, ORIGIN, 0, false, 901)).is_err());
    assert_eq!(
        api.requests.last().unwrap().0,
        "/v1/providers/lab/offers?include_kinds=bare_metal"
    );
    assert!(
        pending
            .show_recovery()
            .is_some_and(|value| value.as_str() == recovery)
    );
    assert!(pending.show_recovery().is_none());

    let stale = pending.id().to_owned();
    api.reply(200, json!({"admission_token":"pvd_a_fixture"}));
    api.reply(
        200,
        json!({"tenant_id":TENANT,"spending_token":spending,"recovery_credential":recovery}),
    );
    let mut successor =
        block_on(store.provisiond_enrol(&mut api, ORIGIN, "invitation", false)).unwrap();
    successor.show_recovery().unwrap();
    let mut pending_slot = Some(std::rc::Rc::new(successor));
    assert!(Enrollment::take_confirmed(&mut pending_slot, ORIGIN, &stale).is_err());
    assert!(pending_slot.is_some());
    let current_id = pending_slot.as_ref().unwrap().id().to_owned();
    let pending = Enrollment::take_confirmed(&mut pending_slot, ORIGIN, &current_id).unwrap();
    let before_confirmation = reopen(&store);
    block_on(store.provisiond_confirm(pending)).unwrap();
    let opened = reopen(&store);
    assert!(
        opened
            .balance_account(ORIGIN)
            .is_some_and(|a| a.spending_token.text() == spending)
    );
    let (_, plaintext) = before_confirmation
        .open_record(
            before_confirmation.next,
            &opened.storage.files()[&before_confirmation.next.to_string()],
        )
        .unwrap();
    assert!(
        !plaintext
            .windows(recovery.len())
            .any(|bytes| bytes == recovery.as_bytes())
    );
    assert_ne!(
        opened.protect_output(&json!(spending)).unwrap(),
        json!(spending)
    );
}

use super::journey::{Approval, Introduction};
const MACHINE: &str = "00000000-0000-4000-8000-000000000002";
const OP: &str = "00000000-0000-4000-8000-000000000003";
const DEPOSIT: &str = "00000000-0000-4000-8000-000000000004";

struct IntroductionStub;
impl Introduction<MemoryStorage> for IntroductionStub {
    async fn boot_data(
        &mut self,
        _: &mut Store<MemoryStorage>,
        _: &str,
        _: bool,
    ) -> Result<Zeroizing<String>, String> {
        Ok(Zeroizing::new("#cloud-config\n{}".into()))
    }
}

/// The start data of a later version of the app.
struct UpdatedIntroduction;
impl Introduction<MemoryStorage> for UpdatedIntroduction {
    async fn boot_data(
        &mut self,
        _: &mut Store<MemoryStorage>,
        _: &str,
        _: bool,
    ) -> Result<Zeroizing<String>, String> {
        Ok(Zeroizing::new("#cloud-config\n{\"runcmd\":[]}".into()))
    }
}

pub(in crate::store) fn offer() -> Value {
    json!({"provider_account":"lab","id":"fixture","name":"Fixture",
        "image":"fixture-system","architecture":"x86_64","regions":["reg"],"currency":null,
        "recurring_price":{"amount_sats":310,"period":"hour"},"setup_fee_sats":0,
        "first_unit_sats":310,"min_runway_seconds":60,"billing_unit_seconds":3600,
        "traffic_bound":{"limit_bytes":1000},"sold_out":false})
}

pub(in crate::store) fn approve(store: &mut Store<MemoryStorage>, api: &mut Script, machine: &str) {
    approve_up_to(store, api, machine, 800);
}

fn approve_up_to(store: &mut Store<MemoryStorage>, api: &mut Script, machine: &str, cap: u64) {
    api.reply(200, json!({"offers":[offer()]}));
    balance(api, 0);
    block_on(store.provisiond_approve(api, ORIGIN, approval(machine, cap))).unwrap();
}

fn approval(machine: &str, cap: u64) -> Approval {
    Approval {
        offer: offer(),
        machine: machine.into(),
        relay: "wss://relay.example.invalid/".into(),
        user: "root".into(),
        region: "reg".into(),
        runway_seconds: 120,
        max_commitment_sats: cap,
        acknowledge_purchase: true,
        approve_maintained_access: true,
    }
}

pub(in crate::store) fn account(store: &mut Store<MemoryStorage>) {
    let token = format!("pvd_s_{}", "a".repeat(64));
    block_on(store.save_balance_account(BalanceAccount {
        origin: ORIGIN.into(),
        scope: TENANT.into(),
        tenant: Some(TENANT.into()),
        generation: 0,
        recovery_binding: recovery_binding(&format!("pvd_r_{}", "b".repeat(64))),
        recovery_saved: true,
        spending_token: provisiond::SpendingToken::parse(&token).unwrap(),
    }))
    .unwrap();
}

pub(in crate::store) fn balance(api: &mut Script, amount: u64) {
    api.reply(
        200,
        json!({"available_sats":amount,"balance_sats":amount,"committed_sats":0}),
    );
}

fn deposit() -> Value {
    deposit_amount(800)
}

fn deposit_amount(amount: u64) -> Value {
    let invoice = crate::poc::provisioning::tests::synthetic_invoice_on(
        "lnbcrt",
        1,
        &format!("{}n", amount * 10),
        Some(3600),
    );
    json!({"id":DEPOSIT,"requested_sats":amount,"activation_minimum_sats":100,
        "expires_at":"2027-01-01T00:00:00Z","onchain":null,
        "disclosures":[{"code":"test_only","text":"Regtest invoice."}],
        "lightning":{"invoice":invoice,"floor_sats":100,"enforced":true}})
}

pub(in crate::store) fn operation(key: &str, status: &str) -> Value {
    json!({"id":OP,"kind":"create_machine","tenant":TENANT,"idempotency_key":key,"status":status,
        "terminal":matches!(status,"succeeded"|"failed"),"committed_sats":700,"provider_account":"lab",
        "machine_id":(status == "succeeded").then_some(MACHINE),
        "result":(status == "succeeded").then(|| json!({"machine_id":MACHINE})),
        "error":if status == "failed" { json!({"kind":"invalid_request","details":{"sold_out":true}}) } else { Value::Null }})
}

#[test]
fn provisiond_purchase_replaces_a_lost_deposit_after_reload_and_keeps_its_late_answer() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let clock = std::cell::Cell::new(1000);
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, another| {
        api.inspect = Some(store.storage.clone());
        block_on(store.provisiond_advance(
            api,
            &mut IntroductionStub,
            ORIGIN,
            false,
            another,
            clock.get(),
        ))
        .unwrap()
    };
    balance(&mut api, 0);
    api.replies.push_back(None);
    assert_eq!(advance(&mut store, &mut api, false)["unknown"], true);
    let first_deposit = api.requests.last().unwrap().clone();
    assert!(
        reopen(&store)
            .provisiond_attempts
            .contains_key(first_deposit.2.as_ref().unwrap())
    );

    let mut store = reopen(&store);
    balance(&mut api, 200);
    let mut replacement = deposit_amount(600);
    replacement["id"] = json!("00000000-0000-4000-8000-000000000008");
    api.reply(200, replacement.clone());
    let second = advance(&mut store, &mut api, true);
    assert_eq!(second["phase"], "funding");
    assert!(second["deposit"]["lightning"]["invoice"].is_string());
    assert_ne!(api.requests.last().unwrap().2, first_deposit.2);

    let earlier_key = first_deposit.2.unwrap();
    api.reply(200, deposit());
    let late = api.replies.pop_front().unwrap().unwrap();
    assert_eq!(
        block_on(store.provisiond_deposit_answer(ORIGIN, &earlier_key, late, 1001)).unwrap(),
        json!({"superseded":true})
    );
    let reopened = reopen(&store);
    let recorded = reopened.provisiond_attempts[&earlier_key]
        .accepted
        .as_ref()
        .unwrap();
    assert_eq!(recorded["id"], DEPOSIT);
    assert!(recorded["lightning"]["invoice"].is_null());

    let mut open = replacement.clone();
    open["expired"] = json!(false);
    open["credited_sats"] = json!(0);
    balance(&mut api, 200);
    api.reply(200, open);
    let before = api.requests.len();
    assert_eq!(advance(&mut store, &mut api, true)["phase"], "funding");
    assert!(
        api.requests[before..]
            .iter()
            .all(|request| request.2.is_none())
    );

    let mut expired = replacement;
    expired["expired"] = json!(true);
    expired["credited_sats"] = json!(0);
    balance(&mut api, 0);
    api.reply(200, expired.clone());
    assert_eq!(
        advance(&mut store, &mut api, false)["deposit"]["expired"],
        true
    );
    expired["credited_sats"] = json!(600);
    balance(&mut api, 800);
    api.reply(200, expired);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    assert_eq!(advance(&mut store, &mut api, false)["unknown"], true);
    let first_create = api.requests.last().unwrap().clone();
    let key = first_create.2.as_deref().unwrap();
    let mut store = reopen(&store);
    assert!(store.provisiond_attempts.contains_key(key));
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, json!({"machines":[],"next_cursor":null}));
    clock.set(121_000);
    assert_eq!(
        advance(&mut store, &mut api, false)["phase"],
        "order_not_found"
    );
    assert_eq!(api.requests.last().unwrap().0, "/v1/machines");
    assert!(api.requests.last().unwrap().1.is_none());
    api.reply(
        200,
        json!({"operations":[operation(key, "queued")],"next_cursor":null}),
    );
    api.reply(200, operation(key, "succeeded"));
    api.reply(
        200,
        json!({"id":MACHINE,"state":"running","public_ips":["192.0.2.8"],
        "provider_account":"lab","region":"reg","committed_sats":700,"runway_until":null,
        "grace":null,"traffic":null,"end_reason":null}),
    );
    let endpoint = advance(&mut store, &mut api, false)["endpoint"].clone();
    assert_eq!(endpoint["host"], "192.0.2.8");
    assert_eq!(endpoint["pin"], "");
    assert_eq!(
        advance(&mut reopen(&store), &mut api, false)["endpoint"],
        endpoint
    );
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.2.as_deref() == Some(key))
            .count(),
        1
    );

    let mut store = reopen(&store);
    block_on(store.prepare_host_certificate("machine-a", false)).unwrap();
    let target: crate::poc::targets::TargetRecord = serde_json::from_value(endpoint).unwrap();
    let mut sibling = target.clone();
    sibling.host = "192.0.2.9".into();
    assert!(block_on(store.bind_first_contact(&sibling)).is_err());
    assert!(block_on(store.bind_first_contact(&target)).is_ok());
}

#[test]
fn provisiond_lifecycle_reads_the_vendor_grace_and_balance() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.operation_status = Some("queued");
    let view = block_on(store.provisiond_advance(
        &mut api,
        &mut IntroductionStub,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap();
    assert!(view["accepted"]["machine_id"].is_null());
    let key = api.requests.last().unwrap().2.clone().unwrap();
    let machine = json!({"id":MACHINE, "provider_account":"lab", "region":"reg",
        "state":"stopped","grace":{"ends_at":"2027-01-02T13:22:53Z"},
        "traffic":{"used_bytes":688,"limit_bytes":1267}});
    api.reply(200, operation(&key, "succeeded"));
    api.reply(200, machine.clone());
    assert_eq!(
        block_on(store.provisiond_advance(
            &mut api,
            &mut IntroductionStub,
            ORIGIN,
            false,
            false,
            1001,
        ))
        .unwrap()["phase"],
        "machine"
    );

    let mut store = reopen(&store);
    api.reply(200, machine);
    balance(&mut api, 525);
    let view =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    assert_eq!(view["phase"], "stopped");
    assert_eq!(view["machine"]["grace"]["ends_at"], "2027-01-02T13:22:53Z");
    assert_eq!(view["machine"]["traffic"]["used_bytes"], 688);
    assert_eq!(view["balance"]["available_sats"], 525);
    assert_eq!(view["machine_read_at_ms"], 2000);
    assert_eq!(view["balance_read_at_ms"], 2000);
    assert!(
        api.requests
            .iter()
            .rev()
            .take(2)
            .all(|request| request.1.is_none())
    );
}

#[test]
fn provisiond_sold_out_retries_a_refusal_and_reapproves_an_accepted_failure() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, retry| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, retry, false, 1000))
            .unwrap()
    };
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.reply(400,json!({"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"sold_out":true}}}));
    assert_eq!(
        advance(&mut store, &mut api, false)["refused"]["reason"],
        "sold_out"
    );
    let first = api.requests.last().unwrap().clone();
    let key = first.2.as_deref().unwrap();
    let count = api.requests.len();
    assert_eq!(
        advance(&mut store, &mut api, false)["refused"]["reason"],
        "sold_out"
    );
    assert_eq!(api.requests.len(), count);
    let mut changed = offer();
    changed["currency"] = json!("USD");
    api.reply(200, json!({"offers":[changed]}));
    assert_eq!(
        advance(&mut store, &mut api, true)["phase"],
        "terms_changed"
    );
    assert_eq!(api.requests.len(), count + 1);
    api.reply(200, json!({"offers":[offer()]}));
    api.reply(202, operation(key, "queued"));
    assert_eq!(advance(&mut store, &mut api, true)["accepted"]["id"], OP);
    assert_eq!(api.requests.last(), Some(&first));

    api.reply(200, operation(key, "failed"));
    assert_eq!(
        advance(&mut store, &mut api, true)["operation"]["failure"],
        "sold_out"
    );
    let status = reopen(&store).provisiond_status(ORIGIN);
    assert_eq!(status["without_server"], "machine-a");
    approve(&mut store, &mut api, "machine-b");
    assert!(store.provisiond_status(ORIGIN)["without_server"].is_null());
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    advance(&mut store, &mut api, false);
    assert_ne!(api.requests.last().unwrap().2.as_deref(), Some(key));
}

/// An update changed the start data. The refused order keeps its wait, is not sent in its new text, and a
/// new approval sends one with its own key.
#[test]
fn provisiond_refused_order_is_approved_again_after_an_update() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.reply(429, json!({"error":{"kind":"rate_limited","message":"","retryable":true,"details":{"retry_after_ms":5000}}}));
    let first = block_on(store.provisiond_advance(
        &mut api,
        &mut IntroductionStub,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap();
    assert!(
        first["refused"]["reason"]["rate_limited"].is_object(),
        "{first}"
    );
    let refused = api.requests.last().unwrap().clone();
    let mut store = reopen(&store);
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, now| {
        api.reply(200, json!({"offers":[offer()]}));
        block_on(store.provisiond_advance(api, &mut UpdatedIntroduction, ORIGIN, false, false, now))
            .unwrap()
    };
    let count = api.requests.len();
    assert!(advance(&mut store, &mut api, 2000)["retry_at_ms"].is_number());
    let later = 1000 + 3_600_000 + first["refused"]["observed_at_ms"].as_u64().unwrap();
    assert_eq!(
        advance(&mut store, &mut api, later)["phase"],
        "order_changed"
    );
    assert_eq!(api.requests.len(), count + 2, "only the offers were read");
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.operation_status = Some("queued");
    assert!(advance(&mut store, &mut api, later)["accepted"].is_object());
    let sent = api.requests.last().unwrap();
    assert!(sent.1.as_ref().unwrap().contains("runcmd"));
    assert_ne!(sent.2, refused.2);
}

#[test]
fn provisiond_failed_order_that_names_a_machine_stays_until_the_machine_is_gone() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, 1000))
            .unwrap()
    };
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    advance(&mut store, &mut api);
    let mut failed = operation(api.requests.last().unwrap().2.as_deref().unwrap(), "failed");
    failed["error"] = json!({"kind":"internal","details":{}});
    failed["machine_id"] = json!(MACHINE);
    api.reply(200, json!({"operations":[failed],"next_cursor":null}));
    api.reply(200, failed);
    assert_eq!(advance(&mut store, &mut api)["phase"], "failed");
    let kept = json!([{"machine":"machine-a","vendor_id":MACHINE,"failed_order":OP}]);
    let mut store = reopen(&store);
    let status = store.provisiond_status(ORIGIN);
    assert_eq!(
        (&status["machines"], &status["without_server"]),
        (&kept, &Value::Null)
    );
    // The next order leaves it as it is.
    approve(&mut store, &mut api, "machine-b");
    let mut store = reopen(&store);
    assert_eq!(store.provisiond_status(ORIGIN)["machines"], kept);
    let mut gone = runway_view("2027-01-01T00:00:00Z");
    gone["state"] = json!("deleted");
    api.reply(200, gone);
    balance(&mut api, 800);
    let view =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    assert_eq!(view["phase"], "gone");
    let status = reopen(&store).provisiond_status(ORIGIN);
    assert_eq!(
        (&status["machines"], &status["gone"]),
        (&json!([]), &json!(["machine-a"]))
    );
}

#[test]
fn provisiond_restore_refuses_a_different_recovery_credential_before_sending() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let wrong = format!("pvd_r_{}", "c".repeat(64));
    assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &wrong)).is_err());
    assert!(api.requests.is_empty());
    let correct = format!("pvd_r_{}", "b".repeat(64));
    let replacement = format!("pvd_s_{}", "c".repeat(64));
    api.reply(
        200,
        json!({"spending_token":replacement,"credential_generation":1}),
    );
    block_on(store.provisiond_restore(&mut api, ORIGIN, &correct)).unwrap();
    assert!(
        reopen(&store)
            .balance_account(ORIGIN)
            .is_some_and(|a| a.spending_token.text() == replacement)
    );
}

#[test]
fn provisiond_refusal_is_tied_to_the_transmission() {
    let mut store = ready();
    let key = "00000000-0000-4000-8000-000000000005";
    let intent = ProvisiondIntent::new(
        key,
        ORIGIN,
        TENANT,
        provisiond::Mutation::Create,
        "/v1/machines",
        b"{}",
    )
    .unwrap();
    let reply = br#"{"error":{"kind":"invalid_request","message":"","retryable":true,"details":{"sold_out":true}}}"#;
    let first = block_on(store.journal_provisiond_send(intent.clone())).unwrap();
    let second = block_on(store.journal_provisiond_send(intent.clone())).unwrap();
    assert_eq!((first, second), (1, 2));
    let files = store.storage.files();
    assert!(
        block_on(store.journal_provisiond_refusal(&intent, first, 400, None, reply, 1))
            .unwrap()
            .is_none()
    );
    assert_eq!(store.storage.files(), files);
    block_on(store.journal_provisiond_refusal(&intent, second, 400, None, reply, 2)).unwrap();
    assert_eq!(
        store.provisiond_attempts[key]
            .refusal
            .unwrap()
            .observed_at_ms,
        2
    );
    assert!(store.provisiond_refusal(&intent).is_none());
}

#[test]
fn provisiond_credential_mint_repeats_after_reload_and_waits_for_a_new_press() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let recovery = format!("pvd_r_{}", "b".repeat(64));
    let restore = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        api.inspect = Some(store.storage.clone());
        block_on(store.provisiond_restore(api, ORIGIN, &recovery))
    };
    api.replies.push_back(None);
    assert_eq!(
        restore(&mut store, &mut api),
        Err(RECOVERY_UNANSWERED.into())
    );
    let mut store = reopen(&store);
    let read = block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance));
    assert_eq!(read, Err(RECOVERY_UNANSWERED.into()));
    api.reply(
        409,
        json!({"error":{"kind":"conflict","details":{"reason":"credential_already_replaced"}}}),
    );
    assert!(restore(&mut store, &mut api).is_err());
    assert!(!store.provisiond_mints[ORIGIN].already_replaced);
    api.reply(
        409,
        json!({"error":{"kind":"conflict","message":"already replaced",
        "retryable":false,"details":{"reason":"credential_already_replaced"}}}),
    );
    assert_eq!(restore(&mut store, &mut api), Err(RECOVERY_REPLACED.into()));
    assert_eq!(api.requests.len(), 3);
    assert_eq!(api.requests[0], api.requests[1]);
    assert_eq!(api.requests[1], api.requests[2]);

    let mut store = reopen(&store);
    let read = block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance));
    assert_eq!(read, Err(RECOVERY_REPLACED.into()));
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "c".repeat(64)),"credential_generation":1}),
    );
    restore(&mut store, &mut api).unwrap();
    assert_ne!(api.requests[2].2, api.requests[3].2);
    assert!(reopen(&store).spending_account(ORIGIN).is_ok());
}

#[test]
fn provisiond_deposit_mint_waits_before_another_press() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, now_ms| {
        block_on(store.provisiond_activate(api, ORIGIN, 800, true, now_ms)).unwrap()
    };
    api.reply(
        403,
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":100}}}),
    );
    api.reply(
        429,
        json!({"error":{"kind":"rate_limited","message":"","retryable":true,
        "details":{"reason":"deposit_mint_in_progress","retry_after_ms":1000}}}),
    );
    api.replies
        .back_mut()
        .unwrap()
        .as_mut()
        .unwrap()
        .received_at_ms = 1250;
    assert_eq!(
        advance(&mut store, &mut api, 1000),
        json!({"unknown":true,"retry_at_ms":2250})
    );
    let first = api.requests.last().unwrap().2.clone().unwrap();
    let mut store = reopen(&store);
    assert!(store.provisiond_attempts[&first].refusal.is_none());
    assert_eq!(advance(&mut store, &mut api, 2249)["retry_at_ms"], 2250);
    assert_eq!(api.requests.len(), 2);
    api.reply(
        403,
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":100}}}),
    );
    api.reply(200, deposit());
    assert_eq!(
        advance(&mut store, &mut api, 2250)["deposit"]["id"],
        DEPOSIT
    );
    assert_ne!(
        api.requests.last().unwrap().2.as_deref(),
        Some(first.as_str())
    );

    let mut expired = deposit();
    expired["expired"] = json!(true);
    expired["credited_sats"] = json!(0);
    api.reply(200, expired.clone());
    assert_eq!(
        block_on(store.provisiond_activate(&mut api, ORIGIN, 600, false, 2251)).unwrap()["deposit"]
            ["expired"],
        true
    );
    api.reply(200, expired);
    api.reply(
        403,
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":100}}}),
    );
    api.reply(200, deposit_amount(600));
    assert_eq!(
        block_on(store.provisiond_activate(&mut api, ORIGIN, 600, true, 2252)).unwrap()["deposit"]
            ["requested_sats"],
        600
    );
}

#[test]
fn provisiond_reopened_balance_needs_saved_recovery_confirmation_before_deposit() {
    let mut store = ready();
    let mut api = Script::default();
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "c".repeat(64)),"credential_generation":1}),
    );
    block_on(store.provisiond_restore(&mut api, ORIGIN, &format!("pvd_r_{}", "b".repeat(64))))
        .unwrap();
    let mut store = reopen(&store);
    let write = Write {
        origin: ORIGIN,
        key: DEPOSIT,
        path: "/v1/deposits",
        mutation: provisiond::Mutation::Deposit,
        body: r#"{"amount_sats":800}"#,
        machine: None,
        cap: Some(800),
        now_ms: 1000,
        extension_funding: None,
    };
    assert!(block_on(store.provisiond_write(&mut api, write)).is_err());
    assert_eq!(api.requests.len(), 1);
    block_on(store.provisiond_confirm_restored(ORIGIN)).unwrap();
    assert!(
        reopen(&store)
            .spending_account(ORIGIN)
            .unwrap()
            .recovery_saved
    );
}

#[test]
fn provisiond_recovery_binding_refuses_cross_origin_use() {
    let mut store = ready();
    account(&mut store);
    let files = store.storage.files();
    let mut api = Script::default();
    let recovery = format!("pvd_r_{}", "b".repeat(64));
    assert!(
        block_on(store.provisiond_restore(&mut api, "https://other.example.invalid", &recovery,))
            .is_err()
    );
    assert!(api.requests.is_empty());
    assert_eq!(store.storage.files(), files);

    let mut store = ready();
    api.replies.push_back(None);
    assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &recovery)).is_err());
    let mut store = reopen(&store);
    let files = store.storage.files();
    assert!(
        block_on(store.provisiond_restore(&mut api, "https://other.example.invalid", &recovery,))
            .is_err()
    );
    assert_eq!(api.requests.len(), 1);
    assert_eq!(store.storage.files(), files);
}

#[test]
fn provisiond_lost_deposit_needs_a_new_explicit_press() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, 1000))
            .unwrap()
    };
    balance(&mut api, 0);
    api.replies.push_back(None);
    assert_eq!(advance(&mut store, &mut api)["unknown"], true);
    let mut store = reopen(&store);
    balance(&mut api, 200);
    api.reply(200, deposit());
    let requests = api.requests.len();
    assert_eq!(advance(&mut store, &mut api)["unknown"], true);
    assert_eq!(api.requests.len(), requests + 1);
    assert_eq!(api.requests.last().unwrap().0, "/v1/balance");
}

#[test]
fn provisiond_an_unsent_plan_can_be_reapproved_with_the_same_name() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let original = block_on(store.prepare_host_certificate("machine-a", false)).unwrap();
    approve(&mut store, &mut api, "machine-a");
    let mut store = reopen(&store);
    assert!(store.resume_host_certificate("machine-a").is_err());
    assert!(*block_on(store.prepare_host_certificate("machine-a", false)).unwrap() != *original);
    approve(&mut store, &mut api, "machine-b");
    approve(&mut store, &mut api, "machine-a");
    let names = |store: &Store<MemoryStorage>| {
        let entries = &store.dispatch.approved_entries;
        (
            entries.contains_key("machine-a"),
            entries.contains_key("machine-b"),
        )
    };
    assert_eq!(names(&store), (true, false));
    assert_eq!(names(&reopen(&store)), (true, false));
}

#[test]
fn provisiond_a_smaller_plan_does_not_offer_the_earlier_larger_invoice() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, another| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, another, 1000))
            .unwrap()
    };
    balance(&mut api, 0);
    api.reply(200, deposit());
    assert!(advance(&mut store, &mut api, false)["deposit"]["lightning"]["invoice"].is_string());
    approve_up_to(&mut store, &mut api, "machine-a", 300);
    let mut open = deposit();
    open["expired"] = json!(false);
    open["credited_sats"] = json!(0);
    balance(&mut api, 0);
    api.reply(200, open.clone());
    let view = advance(&mut store, &mut api, false);
    assert_eq!(view["above_approval"], true);
    assert!(view["deposit"]["lightning"]["invoice"].is_null());
    balance(&mut api, 0);
    api.reply(200, open);
    balance(&mut api, 50);
    api.reply(200, deposit_amount(250));
    let view = advance(&mut store, &mut api, true);
    assert_eq!(view["deposit"]["requested_sats"], 250);
    assert!(view["deposit"]["lightning"]["invoice"].is_string());
}

#[test]
fn provisiond_price_drift_and_stock_do_not_invalidate_purchase_approval() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");

    balance(&mut api, 800);
    api.reply(200, json!({"offers":[]}));
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, 1000))
            .unwrap()
    };
    assert_eq!(advance(&mut store, &mut api)["phase"], "not_on_sale");
    assert_eq!(
        reopen(&store).provisiond_status(ORIGIN)["phase"],
        "not_on_sale"
    );

    let mut repriced = offer();
    repriced["recurring_price"]["amount_sats"] = json!(500);
    repriced["first_unit_sats"] = json!(500);
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[repriced]}));
    api.operation_status = Some("queued");
    assert!(advance(&mut store, &mut api).get("accepted").is_some());
    let body: Value =
        serde_json::from_str(api.requests.last().unwrap().1.as_deref().unwrap()).unwrap();
    assert_eq!(body["max_commitment_sats"], 800);
}

#[test]
fn provisiond_first_purchase_deposit_covers_activation() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let pending =
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":1000}}});
    api.reply(200, json!({"offers":[offer()]}));
    api.reply(403, pending.clone());
    let view =
        block_on(store.provisiond_approve(&mut api, ORIGIN, approval("machine-a", 800))).unwrap();
    assert_eq!(view["deposit_sats"], 1000);
    api.reply(403, pending);
    api.reply(200, deposit_amount(1000));
    let view = block_on(store.provisiond_advance(
        &mut api,
        &mut IntroductionStub,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap();
    assert_eq!(view["deposit"]["requested_sats"], 1000);
    assert_eq!(api.requests.last().unwrap().0, "/v1/deposits");
}

#[test]
fn provisiond_checks_offer_terms_before_first_create() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let mut changed = offer();
    changed["currency"] = json!("USD");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[changed]}));
    let view = block_on(store.provisiond_advance(
        &mut api,
        &mut IntroductionStub,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap();
    assert_eq!(view["phase"], "terms_changed");
    assert_eq!(view["offer"], changed);
    assert!(
        !api.requests
            .iter()
            .any(|request| request.0 == "/v1/machines")
    );
}

#[test]
fn provisiond_payment_view_accepts_only_the_disclosed_invoice_network() {
    for (test_only, network, payable) in [
        (true, "lnbcrt", true),
        (true, "lntbs", true),
        (false, "lnbc", true),
        (false, "lntbs", false),
        (false, "lnbcrt", false),
        (true, "lnbc", false),
    ] {
        let invoice =
            crate::poc::provisioning::tests::synthetic_invoice_on(network, 1, "8u", Some(3600));
        let mut deposit = deposit();
        deposit["lightning"]["invoice"] = json!(invoice);
        deposit["test_only"] = json!(test_only);
        assert_eq!(
            super::journey::payment_view(deposit)["deposit"]["lightning"]["invoice"].is_string(),
            payable
        );
    }
}

#[test]
fn provisiond_cancelled_lightning_invoice_is_not_payable() {
    let mut deposit = deposit();
    deposit["credited_sats"] = json!(0);
    deposit["expired"] = json!(false);
    deposit["lightning"]["cancelled"] = json!(true);
    let view = provisiond::deposit_view(&deposit, Some(DEPOSIT)).unwrap();
    assert_eq!(view["lightning"]["cancelled"], true);
    assert!(journey::payment_view(view)["deposit"]["lightning"]["invoice"].is_null());
}

#[test]
fn provisiond_recovers_a_create_by_unique_mark_after_operation_expiry() {
    for (accepted, status, kind) in [
        (false, 0, ""),
        (true, 410, "gone"),
        (true, 404, "not_found"),
    ] {
        let mut store = ready();
        account(&mut store);
        let mut api = Script::default();
        approve(&mut store, &mut api, "machine_with_underscore");
        let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
            block_on(store.provisiond_advance(
                api,
                &mut IntroductionStub,
                ORIGIN,
                false,
                false,
                1000,
            ))
            .unwrap()
        };
        balance(&mut api, 800);
        api.reply(200, json!({"offers":[offer()]}));
        if accepted {
            // Script the accepted reply once the generated key is known.
            api.operation_status = Some("queued");
        } else {
            api.replies.push_back(None);
        }
        advance(&mut store, &mut api);
        let (_, body, key) = api.requests.last().unwrap().clone();
        let body: Value = serde_json::from_str(body.as_deref().unwrap()).unwrap();
        let host = body["hostname"].as_str().unwrap();
        let suffix = &key.unwrap().replace('-', "")[..12];
        assert_eq!(host, format!("machine-with-underscore-{suffix}"));
        let mark = if accepted { &OP[..8] } else { "aabbccdd" };
        let machine = json!({"id":MACHINE,"name":format!("{host}-{mark}"),"state":"running",
            "public_ips":["192.0.2.8"],"provider_account":"lab","region":"reg","committed_sats":700});
        let mut store = reopen(&store);
        if accepted {
            api.reply(status, json!({"error":{"kind":kind}}));
        } else {
            api.reply(200, json!({"operations":[], "next_cursor":"page.two"}));
            api.reply(200, json!({"operations":[], "next_cursor":null}));
        }
        api.reply(200, json!({"machines":[], "next_cursor":"page.two"}));
        api.reply(200, json!({"machines":[machine], "next_cursor":null}));
        assert_eq!(
            advance(&mut store, &mut api)["endpoint"]["host"],
            "192.0.2.8"
        );
        assert_eq!(api.requests.iter().filter(|r| r.1.is_some()).count(), 1);
        assert_eq!(
            api.requests.last().unwrap().0,
            "/v1/machines?cursor=page.two"
        );
    }
}

#[test]
fn provisiond_late_deposit_rejection_keeps_the_replaced_credential_open() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.replies.push_back(None);
    assert_eq!(
        block_on(store.submit_deposit(&mut api, ORIGIN, 800, 1000)).unwrap()["unknown"],
        true
    );
    let key = api.requests.last().unwrap().2.clone().unwrap();
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "c".repeat(64)),
        "credential_generation":1}),
    );
    block_on(store.provisiond_restore(&mut api, ORIGIN, &format!("pvd_r_{}", "b".repeat(64))))
        .unwrap();

    let mut store = reopen(&store);
    api.reply(401, json!({}));
    let late = api.replies.pop_front().unwrap().unwrap();
    let view = block_on(store.provisiond_deposit_answer(ORIGIN, &key, late, 1001)).unwrap();
    assert_eq!(view["phase"], "credential_rejected");
    assert_eq!(reopen(&store).provisiond_status(ORIGIN)["closed"], false);
}

#[test]
fn provisiond_closed_balance_keeps_invoice_history_and_restores() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(200, deposit());
    block_on(store.submit_deposit(&mut api, ORIGIN, 800, 1000)).unwrap();
    api.reply(401, json!({}));
    let view = block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance)).unwrap();
    assert_eq!(view["phase"], "closed");
    assert_eq!(view["invoice_issued"], true);

    let mut store = reopen(&store);
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "c".repeat(64)),
        "credential_generation":1}),
    );
    block_on(store.provisiond_restore(&mut api, ORIGIN, &format!("pvd_r_{}", "b".repeat(64))))
        .unwrap();
    balance(&mut api, 800);
    assert_eq!(
        block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance)).unwrap()["available_sats"],
        800
    );
    api.reply(401, json!({}));
    assert_eq!(
        block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance)).unwrap()["phase"],
        "credential_rejected"
    );
}

fn restore_balance(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
    code: char,
    generation: u64,
) {
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "e".repeat(64)),
            "credential_generation":generation}),
    );
    let recovery = format!("pvd_r_{}", code.to_string().repeat(64));
    block_on(store.provisiond_restore(api, ORIGIN, &recovery)).unwrap();
}

fn retained_balances() -> (Store<MemoryStorage>, Script) {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(401, json!({}));
    block_on(store.provisiond_read(&mut api, ORIGIN, Read::Balance)).unwrap();
    let other = "00000000-0000-4000-8000-000000000009";
    block_on(store.save_balance_account(BalanceAccount {
        origin: ORIGIN.into(),
        scope: other.into(),
        tenant: Some(other.into()),
        generation: 0,
        recovery_binding: recovery_binding(&format!("pvd_r_{}", "d".repeat(64))),
        recovery_saved: true,
        spending_token:
            provisiond::SpendingToken::parse(&format!("pvd_s_{}", "c".repeat(64))).unwrap(),
    }))
    .unwrap();
    restore_balance(&mut store, &mut api, 'b', 1);
    (store, api)
}

#[test]
fn provisiond_late_deposit_is_payable_after_restoring_its_balance() {
    let (mut store, mut api) = retained_balances();
    api.replies.push_back(None);
    assert_eq!(
        block_on(store.submit_deposit(&mut api, ORIGIN, 800, 1000)).unwrap()["unknown"],
        true
    );
    let original = api.requests.last().unwrap().2.clone().unwrap();
    restore_balance(&mut store, &mut api, 'd', 1);

    api.reply(200, deposit());
    let reply = api.replies.pop_front().unwrap().unwrap();
    assert_eq!(
        block_on(store.provisiond_deposit_answer(ORIGIN, &original, reply, 1001)).unwrap(),
        json!({"superseded":true})
    );
    assert!(store.provisiond_status(ORIGIN)["last_invoice"].is_null());

    let mut store = reopen(&store);
    assert!(store.provisiond_status(ORIGIN)["last_invoice"].is_null());
    restore_balance(&mut store, &mut api, 'b', 2);
    let mut invoice = deposit();
    invoice["expired"] = json!(false);
    invoice["credited_sats"] = json!(0);
    api.reply(200, invoice.clone());
    let activate = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_activate(api, ORIGIN, 800, false, 1002)).unwrap()
    };
    let restored = activate(&mut store, &mut api);
    assert_eq!(restored["deposit"]["id"], DEPOSIT);
    assert!(restored["deposit"]["lightning"]["invoice"].is_string());

    invoice["credited_sats"] = json!(800);
    api.reply(200, invoice);
    balance(&mut api, 800);
    assert_eq!(activate(&mut store, &mut api)["available_sats"], 800);
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0 == "/v1/deposits" && r.1.is_some())
            .count(),
        1
    );
}

#[test]
fn provisiond_late_disposed_order_prevents_a_second_create() {
    let (mut store, mut api) = retained_balances();
    let other = "00000000-0000-4000-8000-000000000009";
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, now| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, now))
            .unwrap()
    };
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    assert_eq!(advance(&mut store, &mut api, 1000)["unknown"], true);
    let original = api.requests.last().unwrap().2.clone().unwrap();

    api.reply(200, json!({"operations":[],"next_cursor":"cut"}));
    api.replies.push_back(None);
    assert_eq!(advance(&mut store, &mut api, 1100)["unknown"], true);
    assert!(block_on(store.provisiond_dispose_order(ORIGIN, &original)).is_err());

    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, json!({"machines":[{}],"next_cursor":null}));
    assert_eq!(advance(&mut store, &mut api, 1150)["unknown"], true);

    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, json!({"machines":[],"next_cursor":null}));
    assert_eq!(advance(&mut store, &mut api, 120_999)["unknown"], true);
    assert!(block_on(store.provisiond_dispose_order(ORIGIN, &original)).is_err());
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, json!({"machines":[],"next_cursor":null}));
    assert_eq!(
        advance(&mut store, &mut api, 121_000)["observed_at_ms"],
        121_000
    );
    let mut store = reopen(&store);
    let status = store.provisiond_status(ORIGIN);
    assert_eq!(
        (&status["phase"], &status["without_server"]),
        (&json!("order_not_found"), &Value::Null)
    );
    restore_balance(&mut store, &mut api, 'd', 1);
    assert!(block_on(store.provisiond_dispose_order(ORIGIN, &original)).is_err());
    restore_balance(&mut store, &mut api, 'b', 2);
    block_on(store.provisiond_dispose_order(ORIGIN, &original)).unwrap();

    restore_balance(&mut store, &mut api, 'd', 2);
    approve(&mut store, &mut api, "machine-b");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.operation_status = Some("queued");
    api.operation_tenant = Some(other);
    assert_eq!(
        advance(&mut store, &mut api, 121_001)["accepted"]["status"],
        "queued"
    );

    restore_balance(&mut store, &mut api, 'b', 3);
    approve(&mut store, &mut api, "machine-a");

    let mut store = reopen(&store);
    api.reply(
        200,
        json!({"operations":[operation(&original, "running")],"next_cursor":null}),
    );
    api.reply(200, operation(&original, "running"));
    assert_eq!(advance(&mut store, &mut api, 121_001)["phase"], "operation");
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0 == "/v1/machines" && r.1.is_some())
            .count(),
        2
    );
    assert_eq!(
        reopen(&store).provisiond_status(ORIGIN)["phase"],
        "operation"
    );
}

#[test]
fn provisiond_lost_delete_stops_contact_only_after_exact_deletion_evidence() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.operation_status = Some("queued");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(
            api,
            &mut super::journey::CertificateIntroduction,
            ORIGIN,
            false,
            false,
            1000,
        ))
        .unwrap()
    };
    advance(&mut store, &mut api);
    let order = api.requests.last().unwrap().2.clone().unwrap();
    let machine = |state| {
        json!({"id":MACHINE,"state":state,"public_ips":["192.0.2.8"],
        "provider_account":"lab","region":"reg","committed_sats":0,"end_reason":"customer"})
    };
    api.reply(200, operation(&order, "succeeded"));
    api.reply(200, machine("running"));
    let view = advance(&mut store, &mut api);
    let endpoint = serde_json::from_value(view["endpoint"].clone()).unwrap();
    let contact = block_on(store.bind_first_contact(&endpoint)).unwrap();
    match block_on(store.first_contact_status(&contact)).unwrap() {
        crate::store::host_certificate::ContactStatus::Open => {}
        crate::store::host_certificate::ContactStatus::Pinned {
            fingerprint,
            removed,
        } => {
            panic!("unexpected pin {fingerprint} (removed: {removed})")
        }
    }

    let live = Session::new(
        "collection".into(),
        "machine-a".into(),
        crate::credential::SshClientKey([8; 32]),
    );
    assert!(store.check_bound_contact(&live, "machine-a").is_ok());
    // What was ordered stays known, so that the same server can take its place.
    let status = reopen(&store).provisiond_status(ORIGIN);
    assert_eq!(status["approval"], Value::Null);
    assert_eq!(status["bought"], json!(approval("machine-a", 800)));
    let approve_delete = |id: &str| DeleteApproval {
        machine: "machine-a".into(),
        vendor_id: id.into(),
        acknowledge_destruction: true,
        abandon_unfinished: true,
        modes: vec![],
    };
    let before = api.requests.len();
    assert!(block_on(store.provisiond_delete(&mut api, ORIGIN, approve_delete(OP), 2000)).is_err());
    assert_eq!(api.requests.len(), before);
    api.replies.push_back(None);
    let view =
        block_on(store.provisiond_delete(&mut api, ORIGIN, approve_delete(MACHINE), 2000)).unwrap();
    assert_eq!(view["unknown"], true);
    assert!(block_on(store.first_contact_status(&contact)).is_err());

    let mut store = reopen(&store);
    api.reply(200, json!({"operations":[],"next_cursor":"cut"}));
    api.replies.push_back(None);
    api.reply(200, machine("stopped"));
    balance(&mut api, 800);
    let view =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2100)).unwrap();
    assert_eq!(view["deletion"]["phase"], "deletion_unknown");
    assert_eq!(view["phase"], "stopped");
    assert_eq!(store.provisiond_status(ORIGIN)["gone"], json!([]));

    // The exact read ends the server's duties only once it is recorded.
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, machine("deleted"));
    store.storage.fault(Fault::Fail(4));
    assert!(
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2150)).is_err()
    );
    let mut store = reopen(&store);
    assert_ne!(
        store
            .dispatch
            .check_contact(&crate::dispatch::Target::Entry("machine-a".into())),
        Err(crate::dispatch::RequestRefusal::Deleted)
    );
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(200, machine("deleted"));
    balance(&mut api, 800);
    let view =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2200)).unwrap();
    assert_eq!(view["phase"], "gone");
    let mut store = reopen(&store);
    assert_eq!(
        store.provisiond_status(ORIGIN)["gone"],
        json!(["machine-a"])
    );
    assert_eq!(store.provisiond_status(ORIGIN)["bought"], Value::Null);
    let read =
        block_on(store.provisiond_read(&mut api, ORIGIN, Read::Machine { id: MACHINE.into() }))
            .unwrap();
    assert_eq!(read["machine"]["end_reason"], "customer");
    assert!(store.check_bound_contact(&live, "machine-a").is_err());
    assert_eq!(
        store
            .dispatch
            .check_contact(&crate::dispatch::Target::Entry("machine-a".into())),
        Err(crate::dispatch::RequestRefusal::Deleted)
    );
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0.ends_with("/actions/delete"))
            .count(),
        1
    );
    let result = block_on(store.provisiond_approve(&mut api, ORIGIN, approval("machine-a", 800)));
    assert!(matches!(result, Ok(view) if view["phase"] == "name_already_used"));
    assert!(store.check_bound_contact(&live, "machine-a").is_err());
}

#[test]
fn provisiond_keeps_two_purchased_machines_at_one_origin_after_reload() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, 1000))
            .unwrap()
    };
    let second = "00000000-0000-4000-8000-000000000008";
    for (name, id) in [("machine-a", MACHINE), ("machine-b", second)] {
        approve(&mut store, &mut api, name);
        balance(&mut api, 800);
        api.reply(200, json!({"offers":[offer()]}));
        api.replies.push_back(None);
        assert_eq!(advance(&mut store, &mut api)["unknown"], true);
        let key = api.requests.last().unwrap().2.as_deref().unwrap();
        let mut terminal = operation(key, "succeeded");
        terminal["machine_id"] = json!(id);
        terminal["result"]["machine_id"] = json!(id);
        api.reply(
            200,
            json!({"operations":[terminal.clone()],"next_cursor":null}),
        );
        api.reply(200, terminal);
        api.reply(
            200,
            json!({"id":id,"state":"running","public_ips":["192.0.2.8"],
            "provider_account":"lab","region":"reg","committed_sats":700}),
        );
        assert_eq!(advance(&mut store, &mut api)["endpoint"]["machine"], name);
    }
    let mut store = reopen(&store);
    assert_eq!(
        store.provisiond_status(ORIGIN)["machines"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    api.reply(
        200,
        json!({"id":MACHINE,"state":"stopped","provider_account":"lab","region":"reg"}),
    );
    balance(&mut api, 500);
    let status =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    assert_eq!(status["machine"]["id"], MACHINE);
    assert_eq!(status["phase"], "stopped");
}

#[test]
fn provisiond_rejected_restore_allows_explicit_reenrolment_of_a_closed_balance() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(
        401,
        json!({"error":{"kind":"authentication","message":"invalid recovery credential",
            "retryable":false,"details":{"reason":"token"}}}),
    );
    let view =
        block_on(store.provisiond_restore(&mut api, ORIGIN, &format!("pvd_r_{}", "b".repeat(64))))
            .unwrap();
    assert_eq!(view, json!({"phase":"closed","invoice_issued":false}));
    let mut store = reopen(&store);
    assert!(block_on(store.provisiond_enrol(&mut api, ORIGIN, "invitation", false)).is_err());
    let new = "00000000-0000-4000-8000-000000000009";
    api.reply(200, json!({"admission_token":"pvd_a_fixture"}));
    api.reply(
        200,
        json!({"tenant_id":new,"spending_token":format!("pvd_s_{}", "c".repeat(64)),
        "recovery_credential":format!("pvd_r_{}", "d".repeat(64))}),
    );
    let mut pending =
        block_on(store.provisiond_enrol(&mut api, ORIGIN, "invitation", true)).unwrap();
    pending.show_recovery().unwrap();
    block_on(store.provisiond_confirm(pending)).unwrap();
    let mut store = reopen(&store);
    assert_eq!(store.balance_account(ORIGIN).unwrap().scope, new);
    assert_eq!(store.balance_accounts.len(), 2);
    assert_eq!(store.provisiond_status(ORIGIN)["closed"], false);
    for (recovery, scope, generation) in [('b', TENANT, 1), ('d', new, 1), ('b', TENANT, 2)] {
        api.reply(
            200,
            json!({"spending_token":format!("pvd_s_{}", "e".repeat(64)),
            "credential_generation":generation}),
        );
        let code = format!("pvd_r_{}", recovery.to_string().repeat(64));
        assert_eq!(
            block_on(store.provisiond_restore(&mut api, ORIGIN, &code)).unwrap()["restored"],
            true
        );
        store = reopen(&store);
        let account = store.balance_account(ORIGIN).unwrap();
        assert_eq!(account.scope, scope);
        assert_eq!(account.generation, generation);
        assert!(account.recovery_saved);
    }
}

#[test]
fn provisiond_mint_requires_a_definitive_refusal() {
    let recovery = format!("pvd_r_{}", "b".repeat(64));
    let other = format!("pvd_r_{}", "c".repeat(64));
    let authentication = json!({"error":{"kind":"authentication","message":"invalid recovery credential",
        "retryable":false,"details":{"reason":"token"}}});
    let incomplete = json!({"error":{"kind":"authentication","details":{"reason":"token"}}});
    for (status, answer) in [
        (401, json!({})),
        (401, incomplete),
        (503, authentication.clone()),
        (401, authentication.clone()),
    ] {
        let mut store = ready();
        let mut api = Script::default();
        api.reply(status, answer.clone());
        assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &recovery)).is_err());
        let mut store = reopen(&store);
        if status == 401 && answer == authentication {
            api.reply(401, authentication.clone());
            assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &other)).is_err());
            assert_eq!(api.requests.len(), 2);
            assert!(!store.provisiond_mints.contains_key(ORIGIN));
            api.reply(200, json!({"admission_token":"pvd_a_fixture"}));
            api.reply(400, json!({"error":{"kind":"invalid_request","details":{"reason":"invitation_not_valid"}}}));
            let store = reopen(&store);
            assert!(matches!(
                block_on(store.provisiond_enrol(&mut api, ORIGIN, "invitation", false)),
                Err(error) if error == INVITATION_REFUSED
            ));
        } else {
            assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &other)).is_err());
            api.reply(
                401,
                json!({"error":{"kind":"authentication","details":{"reason":"unknown"}}}),
            );
            assert!(block_on(store.provisiond_restore(&mut api, ORIGIN, &recovery)).is_err());
            assert!(reopen(&store).provisiond_mints.contains_key(ORIGIN));
            api.reply(401, authentication.clone());
            assert_eq!(
                block_on(store.provisiond_restore(&mut api, ORIGIN, &recovery)).unwrap_err(),
                RECOVERY_REJECTED,
            );
            assert_eq!(api.requests.len(), 3);
            assert_eq!(api.requests[0].2, api.requests[2].2);
            let mut store = reopen(&store);
            assert!(!store.provisiond_mints.contains_key(ORIGIN));
            api.reply(401, authentication.clone());
            assert_eq!(
                block_on(store.provisiond_restore(&mut api, ORIGIN, &other)).unwrap_err(),
                RECOVERY_REJECTED,
            );
            assert_ne!(api.requests[2].2, api.requests[3].2);
        }
    }
}

#[test]
fn provisiond_followup_credited_purchase_reads_balance_before_funding_again() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, true, 1000))
            .unwrap()
    };
    balance(&mut api, 0);
    api.reply(200, deposit());
    assert_eq!(advance(&mut store, &mut api)["deposit"]["id"], DEPOSIT);
    let mut store = reopen(&store);
    balance(&mut api, 0);
    let mut credited = deposit();
    credited["credited_sats"] = json!(800);
    credited["expired"] = json!(false);
    api.reply(200, credited);
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[]}));
    assert_eq!(advance(&mut store, &mut api)["phase"], "not_on_sale");
    assert!(api.replies.is_empty());
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0 == "/v1/deposits")
            .count(),
        1
    );
}

#[test]
fn provisiond_followup_credited_activation_reads_balance_and_requires_a_new_press() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let pending =
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":100}}});
    let activate = |store: &mut Store<MemoryStorage>, api: &mut Script, press| {
        block_on(store.provisiond_activate(api, ORIGIN, 0, press, 1000)).unwrap()
    };
    api.reply(403, pending.clone());
    api.reply(200, deposit_amount(100));
    assert_eq!(
        activate(&mut store, &mut api, false)["deposit"]["id"],
        DEPOSIT
    );

    let mut credited = deposit_amount(100);
    credited["credited_sats"] = json!(100);
    credited["expired"] = json!(false);
    api.reply(200, credited.clone());
    balance(&mut api, 100);
    assert_eq!(activate(&mut store, &mut api, true)["available_sats"], 100);
    let saved = reopen(&store);
    let invoice = &saved.provisiond_status(ORIGIN)["last_invoice"];
    assert_eq!(invoice["credited_sats"], 100);
    assert!(invoice.get("payment_request").is_none());

    api.reply(200, credited.clone());
    api.reply(403, pending.clone());
    assert_eq!(
        activate(&mut store, &mut api, false)["phase"],
        "not_activated"
    );
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0 == "/v1/deposits")
            .count(),
        1
    );

    api.reply(200, credited);
    api.reply(403, pending);
    api.reply(200, deposit_amount(100));
    assert_eq!(
        activate(&mut store, &mut api, true)["deposit"]["id"],
        DEPOSIT
    );
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0 == "/v1/deposits")
            .count(),
        2
    );
}

#[test]
fn provisiond_offer_marks_only_a_dedicated_server() {
    let marked = |kind: Value, dedicated: Value| {
        let mut offer = offer();
        offer["kind"] = kind;
        offer["dedicated"] = dedicated;
        offer["min_ready_seconds"] = json!(3600);
        let view = provisiond::offers_view(&json!({"offers":[offer]}), "lab").unwrap();
        view["offers"][0].get("dedicated").cloned()
    };
    assert_eq!(marked(json!("bare_metal"), Value::Null), Some(json!(true)));
    assert_eq!(marked(json!("virtual"), json!(true)), None);
    assert_eq!(marked(Value::Null, Value::Null), None);
    // One that names no time, or a longer one than the first connection allows, is not shown.
    for (ready, shown) in [(json!(5700), 1), (json!(5701), 0), (Value::Null, 0)] {
        let mut offer = offer();
        offer["kind"] = json!("bare_metal");
        offer["min_ready_seconds"] = ready;
        let view = provisiond::offers_view(&json!({"offers":[offer]}), "lab").unwrap();
        assert_eq!(view["offers"].as_array().unwrap().len(), shown);
    }
}

#[test]
fn provisiond_order_is_not_approved_with_a_wrong_clock() {
    for (now, phase) in [
        (json!("2026-01-01T00:00:00Z"), "clock_wrong"),
        (json!("2199-01-01T00:00:00Z"), "clock_wrong"),
        (Value::Null, "approved"),
    ] {
        let mut store = ready();
        account(&mut store);
        let mut api = Script::default();
        api.reply(200, json!({"offers":[offer()],"now":now}));
        if phase == "approved" {
            balance(&mut api, 0);
        }
        let view = block_on(store.provisiond_approve(&mut api, ORIGIN, approval("machine-a", 800)))
            .unwrap();
        assert_eq!(view["phase"], phase);
        assert!(api.requests.iter().all(|request| request.1.is_none()));
        assert_eq!(
            store.provisiond_status(ORIGIN)["approval"].is_null(),
            phase != "approved"
        );
    }
}

#[test]
fn provisiond_order_waits_while_the_clock_is_wrong() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(200, json!({"offers":[offer()]}));
    balance(&mut api, 800);
    block_on(store.provisiond_approve(&mut api, ORIGIN, approval("machine-a", 800))).unwrap();
    for (now, sent) in [("2026-01-01T00:00:00Z", false), ("", true)] {
        balance(&mut api, 800);
        let now = if sent { Value::Null } else { json!(now) };
        api.reply(200, json!({"offers":[offer()],"now":now}));
        api.operation_status = Some("queued");
        let view = block_on(store.provisiond_advance(
            &mut api,
            &mut IntroductionStub,
            ORIGIN,
            true,
            false,
            1000,
        ))
        .unwrap();
        assert_eq!(view["phase"] == "clock_wrong", !sent, "{view}");
        assert_eq!(api.requests.iter().any(|r| r.1.is_some()), sent);
    }
    // A time that cannot be read is not taken for a provider without one.
    let list = json!({"offers":[offer()],"now":"2027-01-01 18:00"});
    assert!(provisiond::offers_view(&list, "lab").is_none());
}

#[test]
fn provisiond_deletion_for_a_later_date_keeps_the_date() {
    let date = "2027-01-31T22:59:59Z";
    for (state, shown) in [
        ("cancellation_scheduled", Some(json!(date))),
        ("running", None),
    ] {
        let machine = json!({"id":MACHINE,"name":"a","state":state,"public_ips":[],"provider_account":"lab",
            "region":"reg","committed_sats":0,"effective_cancellation_date":date});
        let view = provisiond::machine_view(&machine, MACHINE, true).unwrap();
        assert_eq!(view.get("ends_at").cloned(), shown);
    }
}

/// The body with its time and first-boot data is the same when a refused order is sent again.
#[test]
fn provisiond_dedicated_order_is_repeated_unchanged() {
    let mut raw = offer();
    raw["kind"] = json!("bare_metal");
    raw["min_ready_seconds"] = json!(3600);
    let list = json!({"offers":[raw]});
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(200, list.clone());
    balance(&mut api, 0);
    let plan = Approval {
        offer: provisiond::offers_view(&list, "lab").unwrap()["offers"][0].clone(),
        ..approval("machine-a", 800)
    };
    block_on(store.provisiond_approve(&mut api, ORIGIN, plan)).unwrap();
    balance(&mut api, 800);
    api.reply(200, list.clone());
    api.reply(400, json!({"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"sold_out":true}}}));
    assert_eq!(
        advance_machine(&mut store, &mut api)["refused"]["reason"],
        "sold_out"
    );
    let first = api.requests.last().unwrap().clone();
    assert!(first.1.as_ref().unwrap().contains("ready_by"));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut store = reopen(&store);
    api.reply(200, list);
    api.operation_status = Some("queued");
    let view = block_on(store.provisiond_advance(
        &mut api,
        &mut super::journey::CertificateIntroduction,
        ORIGIN,
        true,
        false,
        2000,
    ))
    .unwrap();
    assert!(view["accepted"].is_object(), "{view}");
    assert_eq!(api.requests.last(), Some(&first));
}

#[test]
fn provisiond_order_not_ready_in_time_bought_nothing() {
    let mut late = operation(TENANT, "running");
    late["error"] = json!({"kind":"provider","details":{"reason":"not_ready_in_time"}});
    let read = |value: &Value| provisiond::operation_view(value, Some(OP), true).unwrap();
    let view = read(&late);
    assert_eq!(
        (&view["status"], &view["failure"]),
        (&json!("failed"), &json!("not_ready_in_time"))
    );
    // A named server may be billed, whatever the reason says.
    late["machine_id"] = json!(MACHINE);
    assert_eq!(read(&late)["status"], "running");
}

/// From the provider's own answer to the sent order: the mark survives the approval and a reload.
#[test]
fn provisiond_order_carries_its_deadline() {
    for (kind, seconds) in [("virtual", 7200), ("bare_metal", 7200)] {
        let mut raw = offer();
        raw["kind"] = json!(kind);
        raw["min_ready_seconds"] = json!((kind == "bare_metal").then_some(3600));
        let list = json!({"offers":[raw]});
        let mut store = ready();
        account(&mut store);
        let mut api = Script::default();
        api.reply(200, list.clone());
        balance(&mut api, 0);
        let shown = provisiond::offers_view(&list, "lab").unwrap()["offers"][0].clone();
        let plan = Approval {
            offer: shown,
            ..approval("machine-a", 800)
        };
        let approved = block_on(store.provisiond_approve(&mut api, ORIGIN, plan)).unwrap();
        assert_eq!(approved["phase"], "approved");
        assert_eq!(
            store.provisiond_status(ORIGIN)["contact_until_ms"],
            Value::Null
        );

        let mut store = reopen(&store);
        balance(&mut api, 800);
        api.reply(200, list);
        api.operation_status = Some("queued");
        let before = crate::store::host_certificate::now().unwrap();
        advance_machine(&mut store, &mut api);
        let (path, body, _) = api.requests.last().unwrap();
        assert_eq!(path, "/v1/machines");
        let body: Value = serde_json::from_str(body.as_ref().unwrap()).unwrap();
        let boot = body["user_data"].as_str().unwrap();
        let boot: Value =
            serde_json::from_str(boot.strip_prefix("#cloud-config\n").unwrap()).unwrap();
        let deadline: u64 = boot["runcmd"][0][5].as_str().unwrap().parse().unwrap();
        let after = crate::store::host_certificate::now().unwrap();
        assert!((before + seconds..=after + seconds).contains(&deadline));
        // Only a dedicated server must be ready by a time, 15 minutes before the deadline.
        assert_eq!(
            body.get("ready_by").map(|time| {
                crate::poc::provisioning::timestamp(time.as_str().unwrap()).unwrap()
            }),
            (kind == "bare_metal").then(|| deadline - 900)
        );
        assert_eq!(
            reopen(&store).provisiond_status(ORIGIN)["contact_until_ms"],
            deadline * 1000
        );
    }
}

/// An order keeps its first deadline. Sent too late, it would buy a server nobody can use.
#[test]
fn provisiond_order_is_not_sent_without_time_for_its_server() {
    for (kind, needed, refused) in [
        ("virtual", 600, true),
        ("virtual", 600, false),
        ("bare_metal", 4500, false),
    ] {
        for (left, sent) in [(needed + 60, true), (needed - 1, false)] {
            let mut raw = offer();
            raw["kind"] = json!(kind);
            raw["min_ready_seconds"] = json!((kind == "bare_metal").then_some(3600));
            let list = json!({"offers":[raw]});
            let mut store = ready();
            account(&mut store);
            let mut api = Script::default();
            api.reply(200, list.clone());
            balance(&mut api, 0);
            let plan = Approval {
                offer: provisiond::offers_view(&list, "lab").unwrap()["offers"][0].clone(),
                ..approval("machine-a", 800)
            };
            block_on(store.provisiond_approve(&mut api, ORIGIN, plan.clone())).unwrap();
            let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
                block_on(store.provisiond_advance(
                    api,
                    &mut IntroductionStub,
                    ORIGIN,
                    true,
                    false,
                    1000,
                ))
                .unwrap()
            };
            if refused {
                balance(&mut api, 800);
                api.reply(200, list.clone());
                api.reply(400, json!({"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"sold_out":true}}}));
                let view = advance(&mut store, &mut api);
                assert_eq!(view["refused"]["reason"], "sold_out");
            }
            let now = crate::store::host_certificate::now().unwrap();
            crate::store::host_certificate::tests::open_until(&mut store, "machine-a", now + left);

            let mut store = reopen(&store);
            let count = api.requests.len();
            if sent {
                if !refused {
                    balance(&mut api, 800);
                }
                api.reply(200, list);
                api.operation_status = Some("queued");
                let view = advance(&mut store, &mut api);
                assert!(view["accepted"].is_object(), "{kind}: {view}");
                continue;
            }
            assert_eq!(advance(&mut store, &mut api)["phase"], "out_of_time");
            assert_eq!(api.requests.len(), count, "nothing is asked or sent");
            // A fresh approval is a new order, with its own time.
            api.reply(200, list);
            balance(&mut api, 800);
            let plan = Approval {
                machine: "machine-b".into(),
                ..plan
            };
            let view = block_on(store.provisiond_approve(&mut api, ORIGIN, plan)).unwrap();
            assert_eq!(view["phase"], "approved");
        }
    }
}

#[test]
fn provisiond_followup_offer_traffic_bounds_are_independent() {
    let forms = [
        json!({"limit_bytes":1000}),
        json!({"throttled_no_overage_gb":25}),
        json!("unlimited"),
        json!({"future_limit":3}),
    ];
    let offers: Vec<_> = forms
        .iter()
        .enumerate()
        .map(|(index, bound)| {
            let mut offer = offer();
            offer["id"] = json!(format!("size-{index}"));
            offer["traffic_bound"] = bound.clone();
            offer
        })
        .collect();
    let view = provisiond::offers_view(&json!({"offers":offers}), "lab").unwrap();
    for (index, expected) in forms[..3].iter().chain([&json!("unknown")]).enumerate() {
        assert_eq!(&view["offers"][index]["traffic_bound"], expected);
    }
}

#[test]
fn provisiond_cancelled_invoice_stays_unpayable_after_reload() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    let pending =
        json!({"error":{"kind":"not_activated","details":{"activation_minimum_sats":100}}});
    let activate = |store: &mut Store<MemoryStorage>, api: &mut Script, press| {
        block_on(store.provisiond_activate(api, ORIGIN, 0, press, 1000)).unwrap()
    };
    api.reply(403, pending.clone());
    api.reply(200, deposit_amount(100));
    assert!(activate(&mut store, &mut api, false)["deposit"]["lightning"]["invoice"].is_string());
    assert!(
        store.provisiond_status(ORIGIN)["last_invoice"]
            .get("payment_request")
            .is_none()
    );

    let mut read = deposit_amount(100);
    read["credited_sats"] = json!(0);
    read["expired"] = json!(false);
    read["lightning"]["cancelled"] = json!(true);
    api.reply(200, read.clone());
    assert!(activate(&mut store, &mut api, false)["deposit"]["lightning"]["invoice"].is_null());
    let mut store = reopen(&store);
    let invoice = &store.provisiond_status(ORIGIN)["last_invoice"];
    assert_eq!(invoice["id"], DEPOSIT);
    assert!(invoice.get("payment_request").is_none());

    read["lightning"]["cancelled"] = json!(false);
    api.reply(200, read);
    api.reply(403, pending);
    let mut replacement = deposit_amount(100);
    replacement["id"] = json!("00000000-0000-4000-8000-000000000008");
    api.reply(200, replacement.clone());
    let view = activate(&mut store, &mut api, true);
    assert_eq!(view["deposit"]["id"], replacement["id"]);
    assert!(view["deposit"]["lightning"]["invoice"].is_string());
}

pub(in crate::store) fn advance_machine(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
) -> Value {
    block_on(store.provisiond_advance(
        api,
        &mut super::journey::CertificateIntroduction,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap()
}

fn review_pending_handover() -> (Store<MemoryStorage>, Script, Value) {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    let endpoint = order_to_endpoint(&mut store, &mut api);
    (store, api, endpoint)
}

pub(in crate::store) fn order_to_endpoint(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
) -> Value {
    balance(api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.operation_status = Some("queued");
    advance_machine(store, api);
    let order = api.requests.last().unwrap().2.clone().unwrap();
    api.reply(200, operation(&order, "succeeded"));
    api.reply(
        200,
        json!({"id":MACHINE,"state":"running","public_ips":["192.0.2.8"],
        "provider_account":"lab","region":"reg","committed_sats":0}),
    );
    let view = advance_machine(store, api);
    assert!(view["endpoint"].is_object());
    view["endpoint"].clone()
}

/// Reads twice, far enough apart, that the provider has no trace of the order, and gives it up.
pub(in crate::store) fn lose_for_good(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
    order: &str,
) {
    for now in [1_100, 200_000] {
        api.reply(200, json!({"operations":[],"next_cursor":null}));
        api.reply(200, json!({"machines":[],"next_cursor":null}));
        block_on(store.provisiond_advance(api, &mut IntroductionStub, ORIGIN, false, false, now))
            .unwrap();
    }
    block_on(store.provisiond_dispose_order(ORIGIN, order)).unwrap();
}

fn unfinished_delete() -> DeleteApproval {
    DeleteApproval {
        machine: "machine-a".into(),
        vendor_id: MACHINE.into(),
        acknowledge_destruction: true,
        abandon_unfinished: true,
        modes: vec![],
    }
}

#[test]
fn provisiond_unanswered_delete_needs_a_complete_late_read() {
    let (mut store, mut api, _) = review_pending_handover();
    api.reply(503, json!({}));
    api.replies
        .back_mut()
        .unwrap()
        .as_mut()
        .unwrap()
        .received_at_ms = 2_500;
    let send = |store: &mut Store<MemoryStorage>, api: &mut Script, at| {
        block_on(store.provisiond_delete(api, ORIGIN, unfinished_delete(), at)).unwrap()
    };
    assert_eq!(send(&mut store, &mut api, 2_000)["unknown"], true);
    let mut store = reopen(&store);
    let key = api.requests.last().unwrap().2.clone().unwrap();
    assert!(block_on(store.provisiond_dispose_delete(ORIGIN, "machine-a", &key)).is_err());
    for (at, phase) in [
        (122_499, "deletion_unknown"),
        (122_500, "deletion_not_found"),
    ] {
        api.reply(200, json!({"operations":[],"next_cursor":null}));
        api.reply(200, runway_view("2027-01-01T00:00:00Z"));
        balance(&mut api, 800);
        assert_eq!(send(&mut store, &mut api, at)["deletion"]["phase"], phase);
    }
    let mut store = reopen(&store);
    let disposed = block_on(store.provisiond_dispose_delete(ORIGIN, "machine-a", &key)).unwrap();
    assert_eq!(disposed["outcome"], "unknown");
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0.ends_with("/actions/delete"))
            .count(),
        1
    );

    let mut late = reopen(&store);
    let found = delete_operation(&key, "running");
    api.reply(200, json!({"operations":[found],"next_cursor":null}));
    api.reply(200, found);
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    balance(&mut api, 800);
    let before = api.requests.len();
    assert_eq!(
        send(&mut late, &mut api, 122_501)["deletion"]["phase"],
        "deletion_accepted"
    );
    assert!(api.requests[before..].iter().all(|r| r.1.is_none()));

    let mut store = reopen(&store);
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.reply(
        409,
        json!({"error":{"kind":"conflict","message":"gone","retryable":false,
        "details":{"reason":"state"}}}),
    );
    let mut gone = runway_view("2027-01-01T00:00:00Z");
    gone["state"] = json!("deleted");
    api.reply(200, gone);
    balance(&mut api, 800);
    assert_eq!(send(&mut store, &mut api, 122_501)["phase"], "gone");
    assert!(
        api.requests[before..]
            .iter()
            .any(|r| r.0.ends_with("/actions/delete")
                && r.2.as_deref().is_some_and(|new| new != key))
    );
}

fn delete_operation(key: &str, status: &str) -> Value {
    json!({"id":OP,"kind":"delete_machine","tenant":TENANT,"idempotency_key":key,
        "status":status,"terminal":matches!(status,"succeeded"|"failed"),
        "machine_id":MACHINE,"provider_account":"lab"})
}

#[test]
fn provisiond_provider_failed_delete_allows_a_new_approval() {
    let (mut store, mut api, _) = review_pending_handover();
    api.replies.push_back(None);
    let send = |store: &mut Store<MemoryStorage>, api: &mut Script, at| {
        block_on(store.provisiond_delete(api, ORIGIN, unfinished_delete(), at)).unwrap()
    };
    assert_eq!(send(&mut store, &mut api, 2_000)["unknown"], true);
    let key = api.requests.last().unwrap().2.clone().unwrap();
    let call = *store.dispatch.call_ids().last().unwrap();
    let operation = delete_operation(&key, "needs_reconciliation");
    api.reply(200, json!({"operations":[operation],"next_cursor":null}));
    api.reply(200, operation);
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    balance(&mut api, 800);
    assert_eq!(
        send(&mut store, &mut api, 2_001)["deletion"]["phase"],
        "deletion_accepted"
    );
    assert_eq!(
        store.dispatch.typed_calls[&call].state,
        crate::dispatch::CallState::Unresolved
    );
    api.reply(200, delete_operation(&key, "failed"));
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    balance(&mut api, 800);
    assert_eq!(
        send(&mut store, &mut api, 2_002)["deletion"]["phase"],
        "deletion_failed"
    );
    let mut store = reopen(&store);
    assert_eq!(
        store.dispatch.typed_calls[&call].state,
        crate::dispatch::CallState::NoEffect
    );
    api.replies.push_back(None);
    assert_eq!(send(&mut store, &mut api, 2_003)["unknown"], true);
    assert_ne!(
        api.requests.last().unwrap().2.as_deref(),
        Some(key.as_str())
    );
}

#[test]
fn provisiond_review_disposed_unsent_delete_uses_a_new_intent() {
    let (mut store, mut api, _) = review_pending_handover();
    let approve_delete = || DeleteApproval {
        machine: "machine-a".into(),
        vendor_id: MACHINE.into(),
        acknowledge_destruction: true,
        abandon_unfinished: true,
        modes: vec![],
    };
    let before = api.requests.len();
    store.storage.fault(Fault::Fail(4));
    assert!(block_on(store.provisiond_delete(&mut api, ORIGIN, approve_delete(), 2000)).is_err());
    assert_eq!(api.requests.len(), before);
    let mut store = reopen(&store);
    let call = store.dispatch.call_ids().last().copied().unwrap();
    assert_eq!(
        store.dispatch.call_operation(call),
        Some(crate::dispatch::Operation::Destroy)
    );
    let report = block_on(store.dispose(crate::dispatch::Disposition {
        machine: "machine-a".into(),
        calls: vec![call],
        continuation: crate::dispatch::Continuation::AsIfNotDone,
        uncertainty: "No remote answer.".into(),
    }))
    .unwrap();
    assert!(matches!(
        report,
        crate::dispatch::DispositionReport::Accepted { .. }
    ));
    let mut store = reopen(&store);
    api.replies.push_back(None);
    assert_eq!(
        block_on(store.provisiond_delete(&mut api, ORIGIN, approve_delete(), 2001)).unwrap()["unknown"],
        true
    );
    assert_eq!(store.dispatch.call_ids().len(), 2);
    assert_ne!(store.dispatch.call_ids()[1], call);
}

#[test]
fn provisiond_review_retained_endpoint_is_still_admitted() {
    let (mut store, mut api, endpoint) = review_pending_handover();
    approve(&mut store, &mut api, "machine-b");
    let mut store = reopen(&store);
    let result = block_on(store.provisiond_advance_named(
        &mut api,
        &mut IntroductionStub,
        (ORIGIN, Some("machine-a"), None),
        false,
        false,
        4000,
    ))
    .unwrap();
    assert_eq!(result["endpoint"], endpoint);
    let mut wrong = endpoint.clone();
    wrong["host"] = json!("192.0.2.9");
    assert!(block_on(store.bind_first_contact(&serde_json::from_value(wrong).unwrap())).is_err());
    let endpoint = serde_json::from_value(endpoint).unwrap();
    assert!(block_on(store.bind_first_contact(&endpoint)).is_ok());
}

#[test]
fn provisiond_review_funding_shows_the_increase_from_approval() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    api.reply(200, json!({"offers":[offer()]}));
    balance(&mut api, 200);
    let approved =
        block_on(store.provisiond_approve(&mut api, ORIGIN, approval("machine-a", 800))).unwrap();
    assert_eq!(approved["deposit_sats"], 600);
    let mut store = reopen(&store);
    assert_eq!(
        store.provisiond_status(ORIGIN)["approval"]["deposit_sats"],
        600
    );
    balance(&mut api, 0);
    api.reply(200, deposit());
    let funding = block_on(store.provisiond_advance(
        &mut api,
        &mut IntroductionStub,
        ORIGIN,
        false,
        false,
        1000,
    ))
    .unwrap();
    assert_eq!(funding["deposit"]["requested_sats"], 800);
    assert_eq!(funding["approved_deposit_sats"], 600);
}

fn runway_view(end: &str) -> Value {
    json!({"id":MACHINE,"state":"running","provider_account":"lab","region":"reg",
        "committed_sats":700,"runway_until":end,"grace":null})
}

fn extension_approval() -> super::journey::extension::ExtendApproval {
    use super::journey::extension::ExtendApproval;
    ExtendApproval {
        machine: "machine-a".into(),
        vendor_id: MACHINE.into(),
        additional_seconds: 120,
        max_commitment_sats: 100,
        acknowledge_extension: true,
        modes: vec![],
    }
}

fn approve_extension(store: &mut Store<MemoryStorage>, api: &mut Script) -> String {
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    let view =
        block_on(store.provisiond_approve_extension(api, ORIGIN, extension_approval(), 1000))
            .unwrap();
    view["extension_key"].as_str().unwrap().into()
}

fn send_extension(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
    answer: Option<(u16, Value)>,
) -> Value {
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    balance(api, 100);
    if let Some((status, value)) = answer {
        api.reply(status, value);
    } else {
        api.replies.push_back(None);
    }
    block_on(store.provisiond_advance_extension(api, ORIGIN, "machine-a", false, 1001)).unwrap()
}

#[test]
fn provisiond_extension_late_answer_leaves_the_next_call_open() {
    let (mut store, mut api, _) = review_pending_handover();
    let a = approve_extension(&mut store, &mut api);
    assert_eq!(
        send_extension(&mut store, &mut api, None)["phase"],
        "extension_open"
    );
    let mut store = reopen(&store);
    block_on(store.provisiond_dispose_extension(
        ORIGIN,
        "machine-a",
        &a,
        crate::dispatch::Continuation::AsIfNotDone,
    ))
    .unwrap();
    api.replies.push_back(None);
    let view =
        block_on(store.provisiond_approve_extension(&mut api, ORIGIN, extension_approval(), 2000))
            .unwrap();
    assert!(view["observed"].is_null());
    assert_eq!(view["before"]["observed_at_ms"], 1001);
    let b = view["extension_key"].as_str().unwrap().to_owned();
    assert_ne!(a, b);
    api.replies.push_back(None);
    balance(&mut api, 90);
    let before_funding = api.requests.len();
    let view =
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", true, 2001))
            .unwrap();
    assert_eq!(view["phase"], "extension_needs_fresh_read");
    assert_eq!(api.requests.len(), before_funding + 2);
    api.replies.push_back(None);
    balance(&mut api, 100);
    api.replies.push_back(None);
    let view =
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", false, 2002))
            .unwrap();
    assert_eq!(view["phase"], "extension_open");
    assert_eq!(view["before"]["observed_at_ms"], 1001);
    api.reply(200, runway_view("2027-01-01T00:25:00Z"));
    let reply = api.replies.pop_front().unwrap().unwrap();
    let late = block_on(store.provisiond_extension_answer(ORIGIN, &a, reply)).unwrap();
    assert_eq!(late["answer"]["accepted"]["machine_id"], MACHINE);
    let mut unrelated = runway_view("2027-01-01T00:25:00Z");
    unrelated["id"] = json!(OP);
    api.reply(200, unrelated);
    let wrong = api.replies.pop_front().unwrap().unwrap();
    assert_eq!(
        block_on(store.provisiond_extension_answer(ORIGIN, &b, wrong)).unwrap()["phase"],
        "extension_open"
    );
    let mut still_in_grace = runway_view("2027-01-01T00:25:00Z");
    still_in_grace["grace"] = json!({"ends_at":"2027-01-01T00:30:00Z"});
    api.reply(200, still_in_grace);
    let malformed = api.replies.pop_front().unwrap().unwrap();
    assert_eq!(
        block_on(store.provisiond_extension_answer(ORIGIN, &b, malformed)).unwrap()["phase"],
        "extension_open"
    );
    api.reply(200, runway_view("2027-01-01T00:25:00Z"));
    let right = api.replies.pop_front().unwrap().unwrap();
    store.storage.fault(Fault::Fail(1));
    assert!(block_on(store.provisiond_extension_answer(ORIGIN, &b, right)).is_err());
    let mut store = reopen(&store);
    api.reply(200, runway_view("2027-01-01T00:25:00Z"));
    let view =
        block_on(store.provisiond_extension_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    assert_eq!(view["phase"], "extension_open");
    assert_eq!(view["extension_key"], b);
    assert_eq!(view["before"]["runway_until"], "2027-01-01T00:00:00Z");
    assert_eq!(view["observed"]["runway_until"], "2027-01-01T00:25:00Z");
    let before = api.requests.len();
    api.replies.push_back(None);
    assert_eq!(
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", true, 2001))
            .unwrap()["phase"],
        "extension_open"
    );
    assert_eq!(api.requests.len(), before + 1);
    assert!(api.requests.last().unwrap().1.is_none());
    assert!(
        block_on(store.provisiond_delete(
            &mut api,
            ORIGIN,
            DeleteApproval {
                machine: "machine-a".into(),
                vendor_id: MACHINE.into(),
                acknowledge_destruction: true,
                abandon_unfinished: true,
                modes: vec![],
            },
            2001
        ))
        .is_err()
    );
    assert_eq!(api.requests.len(), before + 1);
}

#[test]
fn provisiond_extension_settles_only_guaranteed_refusals() {
    let (mut store, mut api, _) = review_pending_handover();
    let first = approve_extension(&mut store, &mut api);
    let refusal = json!({"error":{"kind":"invalid_request","message":"cap","retryable":false,
        "details":{"field":"/max_commitment_sats","required_sats":101,"max_commitment_sats":100}}});
    assert_eq!(
        send_extension(&mut store, &mut api, Some((400, refusal)))["phase"],
        "extension_refused"
    );
    let second = approve_extension(&mut store, &mut api);
    assert_ne!(first, second);
    let gone = json!({"error":{"kind":"gone","message":"receipt retention ended","retryable":false,"details":{}}});
    assert_eq!(
        send_extension(&mut store, &mut api, Some((410, gone)))["phase"],
        "extension_open"
    );
    api.replies.push_back(None);
    let view =
        block_on(reopen(&store).provisiond_extension_status(&mut api, ORIGIN, "machine-a", 3000))
            .unwrap();
    assert_eq!(view["extension_key"], second);
    assert_eq!(view["phase"], "extension_open");
    assert!(view["observed"].is_null());
}

#[test]
fn provisiond_rate_limited_extension_needs_a_new_approval() {
    let (mut store, mut api, _) = review_pending_handover();
    let first = approve_extension(&mut store, &mut api);
    let limited = send_extension(
        &mut store,
        &mut api,
        Some((
            429,
            json!({"error":{"kind":"rate_limited","message":"pacing","retryable":true,
            "details":{"retry_after_ms":1000}}}),
        )),
    );
    assert_eq!(limited["phase"], "extension_refused");
    let at = limited["retry_at_ms"].as_u64().unwrap();
    let mut store = reopen(&store);
    let before = api.requests.len();
    let early = block_on(store.provisiond_approve_extension(
        &mut api,
        ORIGIN,
        extension_approval(),
        at - 1,
    ))
    .unwrap();
    assert_eq!(early["retry_at_ms"], at);
    assert_eq!(api.requests.len(), before);
    // The settled approval sends nothing more, however late it is pressed.
    let runway = runway_view("2027-01-01T00:00:00Z");
    api.reply(200, runway.clone());
    let spent =
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", false, at))
            .unwrap();
    assert_eq!(spent["phase"], "extension_refused");
    assert!(api.requests[before..].iter().all(|r| r.1.is_none()));

    api.reply(200, runway.clone());
    let next =
        block_on(store.provisiond_approve_extension(&mut api, ORIGIN, extension_approval(), at))
            .unwrap();
    assert_ne!(next["extension_key"], first);
    let accepted = send_extension(&mut store, &mut api, Some((200, runway)));
    assert_eq!(accepted["phase"], "extension_accepted");
    assert_eq!(accepted["approval"], limited["approval"]);
}

#[test]
fn provisiond_extension_respects_cloud_holds_and_destructive_continuations() {
    use crate::dispatch::{Continuation, Disposition, DispositionReport};
    for continuation in [
        Continuation::AsIfDone,
        Continuation::AsIfNotDone,
        Continuation::Abandonment,
        Continuation::DestructiveReinstall,
    ] {
        let (mut store, mut api, _) = review_pending_handover();
        let key = approve_extension(&mut store, &mut api);
        let running = runway_view("2027-01-01T00:00:00Z");
        api.reply(200, running.clone());
        balance(&mut api, 0);
        api.reply(200, deposit_amount(100));
        let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
            block_on(store.provisiond_advance_extension(api, ORIGIN, "machine-a", false, 1_001))
        };
        assert!(
            advance(&mut store, &mut api).unwrap()["deposit"]["lightning"]["invoice"].is_string()
        );

        let call = open_command(&mut store);

        let blocked = json!({"phase":"extension_waiting_for_command",
            "waiting_for_commands":[{"call":call,"kind":"exec"}],"standing_calls":null});
        let approve = |store: &mut Store<MemoryStorage>, api: &mut Script| {
            block_on(store.provisiond_approve_extension(api, ORIGIN, extension_approval(), 1_001))
                .unwrap()
        };
        let mut approval_api = Script::default();
        assert_eq!(approve(&mut store, &mut approval_api), blocked);
        assert!(approval_api.requests.is_empty());
        let mut store = reopen(&store);
        let before = api.requests.len();
        assert_eq!(advance(&mut store, &mut api).unwrap(), blocked);
        assert_eq!(api.requests.len(), before);

        api.reply(200, running.clone());
        let status =
            block_on(store.provisiond_extension_status(&mut api, ORIGIN, "machine-a", 1_001))
                .unwrap();
        assert_eq!(
            status["waiting_for_commands"],
            blocked["waiting_for_commands"]
        );
        assert_eq!(status["observed"]["state"], "running");
        assert_eq!(status["extension_key"], key);

        let before = api.requests.len();
        assert!(matches!(
            block_on(store.dispose(Disposition {
                machine: "machine-a".into(),
                calls: vec![call],
                continuation,
                uncertainty: "The result was not received.".into(),
            }))
            .unwrap(),
            DispositionReport::Accepted { .. }
        ));
        let mut store = reopen(&store);
        assert_eq!(api.requests.len(), before);
        if continuation.destructive() {
            assert!(advance(&mut store, &mut api).is_err());
            assert_eq!(api.requests.len(), before);
        } else {
            let sent = send_extension(&mut store, &mut api, None);
            assert_eq!(sent["phase"], "extension_open");
            assert_eq!(sent["extension_key"], key);
            api.reply(200, running);
            assert_eq!(
                advance(&mut store, &mut api).unwrap()["phase"],
                "extension_open"
            );
            assert_eq!(
                api.requests[before..]
                    .iter()
                    .filter(|r| r.1.is_some())
                    .count(),
                1
            );
        }
    }

    let (mut store, mut api, _) = review_pending_handover();
    approve_extension(&mut store, &mut api);
    api.replies.push_back(None);
    block_on(store.provisiond_delete(&mut api, ORIGIN, unfinished_delete(), 1_001)).unwrap();
    assert!(
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", false, 1_002))
            .is_err()
    );
}

#[test]
fn provisiond_extension_invoice_is_hidden_after_machine_deletion() {
    let (mut store, mut api, _) = review_pending_handover();
    approve_extension(&mut store, &mut api);
    let running = runway_view("2027-01-01T00:00:00Z");
    api.reply(200, running.clone());
    balance(&mut api, 0);
    let invoice = deposit_amount(100);
    api.reply(200, invoice.clone());
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance_extension(api, ORIGIN, "machine-a", false, 1_001))
            .unwrap()
    };
    assert!(advance(&mut store, &mut api)["deposit"]["lightning"]["invoice"].is_string());

    let mut store = reopen(&store);
    let mut invoice = invoice;
    invoice["credited_sats"] = json!(0);
    invoice["expired"] = json!(false);
    api.reply(200, running.clone());
    balance(&mut api, 0);
    api.reply(200, invoice.clone());
    assert!(advance(&mut store, &mut api)["deposit"]["lightning"]["invoice"].is_string());

    let mut unclear = running.clone();
    unclear["grace"] = json!({"ends_at":null});
    api.reply(200, unclear);
    balance(&mut api, 0);
    assert_eq!(
        advance(&mut store, &mut api)["phase"],
        "extension_unavailable"
    );

    let mut gone = running;
    gone["state"] = json!("deleted");
    api.reply(200, gone);
    balance(&mut api, 0);
    let status =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 1_002)).unwrap();
    assert_eq!(status["phase"], "gone");
    api.reply(200, invoice);
    let view = block_on(store.provisiond_read_at(
        &mut api,
        ORIGIN,
        Read::Deposit { id: DEPOSIT.into() },
        1_003,
    ))
    .unwrap();
    assert!(view["lightning"]["invoice"].is_null());
}

#[test]
fn provisiond_extension_funding_keeps_grace_and_the_approved_send_separate() {
    use super::journey::extension::ExtendApproval;
    let (mut store, mut api, _) = review_pending_handover();
    let mut grace = runway_view("1970-01-01T00:00:00Z");
    grace["state"] = json!("stopped");
    grace["grace"] = json!({"ends_at":"1970-01-01T00:00:05Z"});
    grace["committed_sats"] = json!(0);
    api.reply(200, grace.clone());
    let approval = ExtendApproval {
        machine: "machine-a".into(),
        vendor_id: MACHINE.into(),
        additional_seconds: 120,
        max_commitment_sats: 100,
        acknowledge_extension: true,
        modes: vec![],
    };
    block_on(store.provisiond_approve_extension(&mut api, ORIGIN, approval, 1000)).unwrap();
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script, now| {
        block_on(store.provisiond_advance_extension(api, ORIGIN, "machine-a", false, now)).unwrap()
    };
    api.reply(200, grace.clone());
    balance(&mut api, 0);
    api.reply(200, deposit_amount(100));
    assert!(advance(&mut store, &mut api, 1001)["deposit"]["lightning"]["invoice"].is_string());

    let mut credited = deposit_amount(100);
    credited["credited_sats"] = json!(100);
    credited["expired"] = json!(false);
    let mut expired_store = reopen(&store);
    let mut unpaid = credited.clone();
    unpaid["credited_sats"] = json!(0);
    api.reply(200, unpaid);
    let read = Read::Deposit { id: DEPOSIT.into() };
    let view = block_on(expired_store.provisiond_read_at(&mut api, ORIGIN, read, 5000)).unwrap();
    assert!(view["lightning"]["invoice"].is_null());
    api.reply(200, grace.clone());
    balance(&mut api, 0);
    assert_eq!(
        advance(&mut expired_store, &mut api, 5000)["phase"],
        "extension_unavailable"
    );

    let mut store = reopen(&store);
    api.reply(200, grace.clone());
    balance(&mut api, 0);
    api.reply(200, credited);
    balance(&mut api, 100);
    grace["grace"] = Value::Null;
    api.reply(200, grace);
    assert_eq!(
        advance(&mut store, &mut api, 2000)["phase"],
        "extension_reviving"
    );
    let mut store = reopen(&store);
    let mut grace_again = runway_view("1970-01-01T00:02:20Z");
    grace_again["state"] = json!("stopped");
    grace_again["grace"] = json!({"ends_at":"1970-01-01T00:03:00Z"});
    api.reply(200, grace_again.clone());
    let status = advance(&mut store, &mut api, 150_000);
    assert_eq!(status["phase"], "extension_accepted");
    assert_eq!(status["revival"]["grace_ends_at"], "1970-01-01T00:03:00Z");
    assert_eq!(
        api.requests
            .iter()
            .filter(|r| r.0.ends_with("/extend-runway"))
            .count(),
        1
    );
    let mut store = reopen(&store);
    api.replies.push_back(None);
    let offline = advance(&mut store, &mut api, 150_001);
    assert_eq!(offline["phase"], "extension_accepted");
    assert!(offline["observed"].is_null());
    api.reply(200, grace_again);
    let next = block_on(store.provisiond_approve_extension(
        &mut api,
        ORIGIN,
        extension_approval(),
        150_002,
    ))
    .unwrap();
    assert_ne!(next["extension_key"], offline["extension_key"]);
}

/// The first contact as the connection records it: the certificate's key, then its removal.
pub(in crate::store) fn accept_certificate(store: &mut Store<MemoryStorage>, endpoint: &Value) {
    let endpoint: crate::poc::targets::TargetRecord =
        serde_json::from_value(endpoint.clone()).unwrap();
    let contact = block_on(store.bind_first_contact(&endpoint)).unwrap();
    assert_eq!(contact.endpoint, endpoint);
    let binding = store.certificate_binding(&endpoint.machine).unwrap();
    block_on(
        store.write_host_certificate(crate::store::host_certificate::Record::Consumed {
            binding,
            route: crate::store::host_certificate::Route::AttestCertificate,
            installation: 0,
            fingerprint: format!("SHA256:{}", "A".repeat(43)),
        }),
    )
    .unwrap();
}

#[test]
fn provisiond_server_is_saved_once_its_certificate_is_removed() {
    let (mut store, _, endpoint) = review_pending_handover();
    accept_certificate(&mut store, &endpoint);
    let mut store = reopen(&store);
    assert!(
        store.poc_target("machine-a").is_none(),
        "not before the removal"
    );
    block_on(store.host_certificate_removed("machine-a", 0)).unwrap();
    let mut wanted: crate::poc::targets::TargetRecord = serde_json::from_value(endpoint).unwrap();
    wanted.pin = format!("SHA256:{}", "A".repeat(43));
    let mut loaded = reopen(&store);
    for store in [&mut store, &mut loaded] {
        assert_eq!(store.poc_target("machine-a"), Some(&wanted));
        block_on(store.poc_bind("machine-a")).unwrap();
    }
}

fn saved_server() -> (Store<MemoryStorage>, Script) {
    let (mut store, api, endpoint) = review_pending_handover();
    accept_certificate(&mut store, &endpoint);
    block_on(store.host_certificate_removed("machine-a", 0)).unwrap();
    (store, api)
}

/// `store` restored from its own words and server list.
fn from_list(store: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let list = store.server_list().unwrap();
    let storage = MemoryStorage::default();
    let code = list["code"].as_str().unwrap();
    let made = restore::restore(storage.clone(), &Fixed, pass(), words, code);
    assert!(block_on(made).is_ok());
    block_on(unlock(storage, &Fixed, pass())).unwrap()
}

#[test]
fn provisiond_server_list_keeps_the_machine_id_through_restores() {
    let (store, _) = saved_server();
    assert!(store.poc_targets_view()[0].get("rental").is_none());
    let wanted = json!({"provider":"provisiond","origin":ORIGIN,"vendor_id":MACHINE});
    // The second time from a restored vault, which has no order of its own.
    let mut store = from_list(&store);
    for _ in 0..2 {
        let view = &store.poc_targets_view()[0];
        assert_eq!(view["rental"], wanted);
        assert_ne!(view["host_key_check"], true);
        assert!(store.rented_from("machine-a").is_none());
        store = from_list(&store);
    }
}

fn price_refusal() -> Value {
    let refusal = |kind: &str, details: Value| json!({"kind":kind,"message":"","retryable":false,"details":details});
    let mut first = refusal("halted", json!({"gate":"solvency_check_stale"}));
    first["details"]["refusals"] = json!([
        refusal("halted", json!({"gate":"solvency_check_stale"})),
        refusal(
            "invalid_request",
            json!({"field":"/max_commitment_sats","max_commitment_sats":0,"required_sats":77})
        ),
        refusal(
            "insufficient_balance",
            json!({"available_sats":1,"required_sats":77})
        ),
    ]);
    json!({"error":first})
}

fn ask_price(store: &mut Store<MemoryStorage>, api: &mut Script) -> Result<Value, String> {
    block_on(store.provisiond_extension_price(api, ORIGIN, "machine-a", 120, 1000))
}

/// `CNF-120` (i).
#[test]
fn provisiond_extension_price_leaves_no_trace() {
    let (mut store, mut api, _) = review_pending_handover();
    let saved = store.storage.files();
    let runway = || runway_view("2027-01-01T00:00:00Z");
    let unavailable = json!({"error":{"kind":"halted","message":"","retryable":true,
        "details":{"gate":"rate_unavailable","refusals":[]}}});
    let before = api.requests.len();
    for (reply, wanted) in [
        (
            Some((503, price_refusal())),
            json!({"phase":"extension_price","price_sats":77}),
        ),
        (
            Some((503, unavailable)),
            json!({"refused":{"reason":{"halted":"rate_unavailable"},"observed_at_ms":0}}),
        ),
        (
            Some((200, runway())),
            json!({"phase":"extension_price_accepted"}),
        ),
        (None, json!({"phase":"no_network"})),
    ] {
        api.reply(200, runway());
        match reply {
            Some((status, value)) => api.reply(status, value),
            None => api.replies.push_back(None),
        }
        assert_eq!(ask_price(&mut store, &mut api).unwrap(), wanted);
        assert!(store.storage.files() == saved);
    }
    let asked: Vec<_> = api.requests[before..]
        .iter()
        .filter(|r| r.1.is_some())
        .cloned()
        .collect();
    assert_eq!(asked.len(), 4);
    for (path, body, _) in &asked {
        assert!(path.ends_with(&format!("/{MACHINE}/actions/extend-runway")));
        let body: Value = serde_json::from_str(body.as_deref().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"additional_seconds":120,"max_commitment_sats":0})
        );
    }
    let mut other = runway();
    other["region"] = json!("elsewhere");
    api.reply(200, other);
    assert!(ask_price(&mut store, &mut api).is_err());
    // The lost question holds nothing back, and the approved request has a key of its own.
    let key = approve_extension(&mut store, &mut api);
    let keys: std::collections::BTreeSet<_> = asked.iter().map(|r| r.2.clone().unwrap()).collect();
    assert!(keys.len() == 4 && !keys.contains(&key));
    assert_eq!(
        send_extension(&mut store, &mut api, None)["phase"],
        "extension_open"
    );
    let before = api.requests.len();
    assert!(ask_price(&mut store, &mut api).is_err());
    assert_eq!(api.requests.len(), before);
}

#[test]
fn provisiond_extension_price_waits_for_the_creation() {
    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    advance_machine(&mut store, &mut api);
    let before = api.requests.len();
    assert!(ask_price(&mut store, &mut api).is_err());
    assert_eq!(api.requests.len(), before);
}

/// `CNF-120` (h).
#[test]
fn provisiond_restored_machine_is_extended_only_under_its_own_opened_balance() {
    let (store, _) = saved_server();
    let mut api = Script::default();
    let runway = runway_view("2027-01-01T00:00:00Z");
    let changed = |name: &str, value: Value| {
        let mut row = runway.clone();
        row[name] = value;
        row
    };
    let no_target = [
        Some((404, json!({}))),
        Some((200, changed("id", json!(OP)))),
        Some((200, changed("state", json!("deleted")))),
        None,
    ];
    let answer = |api: &mut Script, reply: &Option<(u16, Value)>| match reply {
        Some((status, value)) => api.reply(*status, value.clone()),
        None => api.replies.push_back(None),
    };
    let approve = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_approve_extension(api, ORIGIN, extension_approval(), 1000))
    };
    let advance = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        block_on(store.provisiond_advance_extension(api, ORIGIN, "machine-a", false, 1000))
    };
    let delete = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        let approval = DeleteApproval {
            abandon_unfinished: false,
            ..unfinished_delete()
        };
        block_on(store.provisiond_delete(api, ORIGIN, approval, 1000))
    };

    // The balance is not open, or one was enrolled here instead.
    let mut closed = from_list(&store);
    assert!(approve(&mut closed, &mut api).is_err());
    assert!(ask_price(&mut closed, &mut api).is_err());
    account(&mut closed);
    assert!(approve(&mut closed, &mut api).is_err());
    assert!(ask_price(&mut closed, &mut api).is_err());
    assert!(api.requests.is_empty());

    let mut store = from_list(&store);
    api.reply(
        200,
        json!({"spending_token":format!("pvd_s_{}", "c".repeat(64)),"credential_generation":1}),
    );
    let recovery = format!("pvd_r_{}", "b".repeat(64));
    block_on(store.provisiond_restore(&mut api, ORIGIN, &recovery)).unwrap();
    let opened = api.requests.len();
    let sent = |api: &Script| {
        let requests = api.requests[opened..].iter();
        requests.filter(|r| r.1.is_some()).count()
    };
    // A scheduled deletion is not over yet, and a read without an answer has no time.
    for (reply, phase, at) in [
        (
            Some("cancellation_scheduled"),
            "deletion_accepted",
            json!(1000),
        ),
        (Some("deleted"), "gone", json!(1000)),
        (None, "no_network", Value::Null),
    ] {
        let reply = reply.map(|state| (200, changed("state", json!(state))));
        answer(&mut api, &reply);
        balance(&mut api, 100);
        let view = store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 1000);
        let view = block_on(view).unwrap();
        assert_eq!(
            (&view["phase"], &view["machine_read_at_ms"]),
            (&json!(phase), &at)
        );
    }
    // Another balance of this origin, or a machine that is gone: no approval.
    for reply in &no_target {
        answer(&mut api, reply);
        assert!(approve(&mut store, &mut api).is_err());
        answer(&mut api, reply);
        let price = ask_price(&mut store, &mut api).unwrap_or_default();
        assert_ne!(price["phase"], "extension_price");
    }
    assert_eq!(sent(&api), 0);
    api.reply(200, runway.clone());
    api.reply(400, price_refusal());
    assert_eq!(ask_price(&mut store, &mut api).unwrap()["price_sats"], 77);
    let mut wrong = extension_approval();
    wrong.vendor_id = OP.into();
    api.reply(200, runway.clone());
    let wrong = store.provisiond_approve_extension(&mut api, ORIGIN, wrong, 1000);
    assert!(block_on(wrong).is_err());
    assert!(delete(&mut store, &mut api).is_err());

    api.reply(200, runway.clone());
    let view = approve(&mut store, &mut api).unwrap();
    assert_eq!(view["phase"], "extension_approved");
    assert_eq!(view["observed"]["runway_until"], runway["runway_until"]);
    let mut store = reopen(&store);
    // The same read right before the request.
    for reply in &no_target {
        api.replies.clear();
        answer(&mut api, reply);
        balance(&mut api, 100);
        assert_ne!(
            advance(&mut store, &mut api).unwrap_or_default()["phase"],
            "extension_open"
        );
    }
    api.replies.clear();
    assert_eq!(sent(&api), 1);
    let accepted = send_extension(&mut store, &mut api, Some((200, runway.clone())));
    assert_eq!(accepted["phase"], "extension_accepted");
    let (path, body, _) = api.requests.last().unwrap();
    assert_eq!(
        path,
        &format!("/v1/machines/{MACHINE}/actions/extend-runway")
    );
    assert!(body.is_some());
    // The approval is spent, and the id gives a deletion no target.
    let mut store = reopen(&store);
    api.reply(200, runway.clone());
    advance(&mut store, &mut api).unwrap();
    assert!(delete(&mut store, &mut api).is_err());
    assert_eq!(sent(&api), 2);
}

#[test]
fn provisiond_saved_server_is_deleted_outside_a_session_by_its_own_approval() {
    use crate::modes::Mode::NoArtifactPin;
    let approval = || DeleteApproval {
        abandon_unfinished: false,
        ..unfinished_delete()
    };
    let refused = |store: &mut Store<MemoryStorage>, api: &mut Script, approval| {
        let before = api.requests.len();
        assert!(block_on(store.provisiond_delete(api, ORIGIN, approval, 2000)).is_err());
        assert_eq!(api.requests.len(), before);
    };
    let (mut store, mut api) = saved_server();
    refused(&mut store, &mut api, unfinished_delete());
    let named = |vendor_id: &str, modes| DeleteApproval {
        vendor_id: vendor_id.into(),
        modes,
        ..approval()
    };
    refused(&mut store, &mut api, named(OP, vec![]));
    refused(&mut store, &mut api, named(MACHINE, vec![NoArtifactPin]));
    store.unpinned_machines.insert("machine-a".into());
    refused(&mut store, &mut api, approval());
    store.unpinned_machines.clear();
    // The same balance and a list that names the server do not make it this vault's order.
    let list = store.server_list().unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut other = ready();
    account(&mut other);
    assert_eq!(block_on(other.adopt_servers(&list)).unwrap(), ["machine-a"]);
    refused(&mut other, &mut api, approval());

    // Approved, but the send was not recorded: a session bound in between still refuses it.
    store.storage.fault(Fault::Fail(4));
    refused(&mut store, &mut api, approval());
    let mut store = reopen(&store);
    assert_eq!(store.dispatch.call_ids().len(), 1);
    let session = block_on(store.poc_bind("machine-a")).unwrap();
    refused(&mut store, &mut api, approval());
    let mut store = reopen(&store);
    refused(&mut store, &mut api, approval());
    block_on(store.end_session(&session)).unwrap();

    api.replies.push_back(None);
    let view = block_on(store.provisiond_delete(&mut api, ORIGIN, approval(), 2000)).unwrap();
    assert_eq!(view["unknown"], true);
    // The recorded send spends the approval. Another press only reads.
    let mut store = reopen(&store);
    api.reply(200, json!({"operations":[],"next_cursor":null}));
    api.replies.push_back(None);
    api.replies.push_back(None);
    let view = block_on(store.provisiond_delete(&mut api, ORIGIN, approval(), 2001)).unwrap();
    assert_eq!(view["deletion"]["phase"], "deletion_unknown");
    assert_eq!(view["offer"]["id"], offer()["id"]);
    let sent = api.requests.iter();
    let sent = sent.filter(|r| r.0.ends_with("/actions/delete")).count();
    assert_eq!(sent, 1);
}

/// A command that was sent to the server and has no result.
fn open_command(store: &mut Store<MemoryStorage>) -> u64 {
    use crate::dispatch::{Approval, Intent};
    let call = store.next;
    let command = Intent {
        call,
        machine: "machine-a".into(),
        command: hex::encode("hostname"),
        approval: Some(Approval::HarnessPin {
            machine: "machine-a".into(),
            fingerprint: "fixture".into(),
        }),
        job: Some(format!("{call:048}")),
        provenance: None,
    };
    block_on(store.commit(&Event::Intent(command.clone()))).unwrap();
    store.apply_intent(call, command).unwrap();
    call
}

#[test]
fn provisiond_open_commands_are_settled_by_name_outside_a_session() {
    use crate::dispatch::{CallState, Continuation, Disposition, Resource};
    let settle = |store: &mut Store<MemoryStorage>, calls: &[u64]| {
        let at = store.next;
        let done = block_on(store.provisiond_settle_commands(ORIGIN, "machine-a", calls.to_vec()));
        assert_eq!(
            store.next,
            at + u64::from(done.is_ok()),
            "one record or none"
        );
        done
    };
    let delete = |store: &mut Store<MemoryStorage>, api: &mut Script| {
        let approval = DeleteApproval {
            abandon_unfinished: false,
            ..unfinished_delete()
        };
        block_on(store.provisiond_delete(api, ORIGIN, approval, 2000))
    };
    let open = |store: &Store<MemoryStorage>| {
        store
            .dispatch
            .unresolved(&Resource::Entry("machine-a".into()))
    };

    let (mut store, mut api) = saved_server();
    assert!(settle(&mut store, &[]).is_err());
    let session = block_on(store.poc_bind("machine-a")).unwrap();
    let calls = [open_command(&mut store), open_command(&mut store)];
    assert!(settle(&mut store, &calls).is_err(), "a session holds it");
    block_on(store.end_session(&session)).unwrap();
    let mut store = reopen(&store);
    let sent = api.requests.len();
    assert!(delete(&mut store, &mut api).is_err());
    for other in [&calls[..1], &[calls[1], calls[0]], &[calls[0], calls[1], 1]] {
        assert!(settle(&mut store, other).is_err(), "not what is open");
    }
    let other = store.provisiond_settle_commands(ORIGIN, "machine-b", calls.to_vec());
    assert!(block_on(other).is_err());
    assert_eq!(settle(&mut store, &calls).unwrap()["outcome"], "unknown");
    assert_eq!(api.requests.len(), sent, "nothing is asked of the provider");
    assert!(settle(&mut store, &calls).is_err(), "once");
    let later = open_command(&mut store);
    api.reply(200, runway_view("2027-01-01T00:00:00Z"));
    balance(&mut api, 800);
    let view = block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000));
    let named = |calls: &[u64]| -> Value {
        let row = |call: &u64| json!({"call":call,"kind":"exec"});
        calls.iter().map(row).collect()
    };
    let wait = &view.unwrap()["extension"];
    assert_eq!(wait["waiting_for_commands"], named(&[later]));
    assert_eq!(wait["standing_calls"], named(&calls), "what it replaces");
    settle(&mut store, &[later]).unwrap();
    let replayed = reopen(&store);
    for mut store in [store, replayed] {
        for call in calls {
            let state = &store.dispatch.calls[&call].state;
            assert!(matches!(state, CallState::Disposed { .. }), "{state:?}");
        }
        api.replies.push_back(None);
        assert_eq!(delete(&mut store, &mut api).unwrap()["unknown"], true);
        let deletion = open(&store);
        assert_eq!(deletion.len(), 1);
        assert!(settle(&mut store, &deletion).is_err(), "a deletion");
    }

    let (mut store, _) = saved_server();
    let rebuilt = open_command(&mut store);
    block_on(store.dispose(Disposition {
        machine: "machine-a".into(),
        calls: vec![rebuilt],
        continuation: Continuation::DestructiveReinstall,
        uncertainty: "fixture".into(),
    }))
    .unwrap();
    let command = open_command(&mut store);
    assert_eq!(open(&store), [command]);
    assert!(settle(&mut store, &[command]).is_err(), "a rebuild stands");

    let (mut store, mut api) = saved_server();
    approve_extension(&mut store, &mut api);
    send_extension(&mut store, &mut api, None);
    let command = open_command(&mut store);
    assert_eq!(open(&store), [command]);
    assert!(settle(&mut store, &[command]).is_err(), "more time");

    let mut store = ready();
    account(&mut store);
    let mut api = Script::default();
    approve(&mut store, &mut api, "machine-a");
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    assert_eq!(advance_machine(&mut store, &mut api)["unknown"], true);
    let command = open_command(&mut store);
    assert_eq!(open(&store), [command]);
    assert!(settle(&mut store, &[command]).is_err(), "an order");
}

#[test]
fn provisiond_extension_goes_while_a_session_holds_the_server() {
    use crate::modes::Mode::NoArtifactPin;
    let (mut store, mut api) = saved_server();
    let session = block_on(store.poc_bind("machine-a")).unwrap();
    for (vendor_id, modes) in [(OP, vec![]), (MACHINE, vec![NoArtifactPin])] {
        let mut wrong = extension_approval();
        wrong.vendor_id = vendor_id.into();
        wrong.modes = modes;
        api.reply(200, runway_view("2027-01-01T00:00:00Z"));
        assert!(
            block_on(store.provisiond_approve_extension(&mut api, ORIGIN, wrong, 1000)).is_err()
        );
        api.replies.clear();
    }
    approve_extension(&mut store, &mut api);
    // A mode that stands since the approval was not restated in it.
    store.unpinned_machines.insert("machine-a".into());
    let before = api.requests.len();
    assert!(
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", false, 1001))
            .is_err()
    );
    assert_eq!(api.requests.len(), before);
    store.unpinned_machines.clear();
    let sent = send_extension(&mut store, &mut api, None);
    assert_eq!(sent["phase"], "extension_open");
    let mut store = reopen(&store);
    let before = api.requests.len();
    api.reply(200, runway_view("2027-01-01T00:02:00Z"));
    let again =
        block_on(store.provisiond_advance_extension(&mut api, ORIGIN, "machine-a", false, 1002))
            .unwrap();
    assert_eq!(again["phase"], "extension_open");
    assert!(api.requests[before..].iter().all(|r| r.1.is_none()));
    assert!(!store.stored_session(&session).unwrap().ended.get());
}

#[test]
fn provisiond_deleted_server_is_not_saved() {
    let (mut store, mut api, endpoint) = review_pending_handover();
    accept_certificate(&mut store, &endpoint);
    api.reply(
        200,
        json!({"id":MACHINE,"state":"deleted","public_ips":[],"provider_account":"lab",
            "region":"reg","committed_sats":0,"end_reason":"customer"}),
    );
    balance(&mut api, 800);
    let view =
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    assert_eq!(view["phase"], "gone");
    let _ = block_on(store.host_certificate_removed("machine-a", 0));
    for store in [&store, &reopen(&store)] {
        assert!(store.poc_target("machine-a").is_none());
    }
}

const RELAYS: [&str; 2] = ["wss://old-relay.example/", "wss://new-relay.example/"];

fn relay_terms() -> crate::allocation::PaidTerms {
    crate::allocation::PaidTerms {
        operator: "Example relay".into(),
        price_sat: 100,
        length_secs: 86400,
        max_destinations: 4,
    }
}

fn stage_relay(store: &mut Store<MemoryStorage>, relay: &str) -> Result<(), String> {
    crate::store::paid_pass::tests::commit(store, |s| {
        let servers = s.paid_v2_machines();
        s.stage_paid_pass_renewal(
            relay,
            &relay_terms(),
            crate::store::paid_pass::Route::Publisher,
            servers,
        )
    })
}

fn switch_relay(store: &mut Store<MemoryStorage>, relay: &str) -> Result<(), String> {
    let now = 1_800_000_000;
    crate::store::paid_pass::tests::commit(store, |s| {
        s.activate_paid_pass_renewal(relay, now + 3600, now)
    })
}

fn approve_on(store: &mut Store<MemoryStorage>, api: &mut Script, machine: &str, relay: &str) {
    api.reply(200, json!({"offers":[offer()]}));
    balance(api, 0);
    let plan = Approval {
        relay: relay.into(),
        ..approval(machine, 800)
    };
    block_on(store.provisiond_approve(api, ORIGIN, plan)).unwrap();
}

fn paid_order() -> (Store<MemoryStorage>, Script) {
    let (mut store, mut api) = (ready(), Script::default());
    account(&mut store);
    block_on(store.reserve_paid_pass(RELAYS[0], &relay_terms())).unwrap();
    approve_on(&mut store, &mut api, "machine-a", RELAYS[0]);
    (store, api)
}

/// Advances with the relay's word for the present pass.
fn advance_with(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
    word: Option<fn(String) -> super::journey::RelayStep>,
) -> Value {
    let key = store.active_paid_pass().unwrap().public_key.clone();
    advance_word(store, api, word.map(|word| word(key)))
}

fn advance_word(
    store: &mut Store<MemoryStorage>,
    api: &mut Script,
    relay: Option<super::journey::RelayStep>,
) -> Value {
    block_on(store.provisiond_advance_named(
        api,
        &mut super::journey::CertificateIntroduction,
        (ORIGIN, None, relay.as_ref()),
        false,
        false,
        1000,
    ))
    .unwrap()
}

#[test]
fn provisiond_paid_relay_comes_before_the_order_and_the_first_contact() {
    use super::journey::RelayStep::{Checked, Registered};
    let [old, new] = RELAYS;
    let (mut store, mut api) = paid_order();
    assert!(store.paid_handover_target("machine-a").is_err());

    // Without a fresh word from the relay for this pass, or while the pass moves, nothing is paid
    // or ordered.
    let mut moved = reopen(&store);
    let before = api.requests.len();
    let first = store.active_paid_pass().unwrap().public_key.clone();
    assert_eq!(
        advance_with(&mut moved, &mut api, None),
        json!({"phase":"relay_check","pass":first})
    );
    stage_relay(&mut moved, old).unwrap();
    switch_relay(&mut moved, old).unwrap();
    assert_eq!(
        advance_word(&mut moved, &mut api, Some(Checked(first.clone())))["phase"],
        "relay_check"
    );
    stage_relay(&mut moved, new).unwrap();
    assert_eq!(
        advance_with(&mut moved, &mut api, Some(Checked))["phase"],
        "relay_replacement_open"
    );
    switch_relay(&mut moved, new).unwrap();
    assert_eq!(
        advance_with(&mut moved, &mut api, Some(Checked))["phase"],
        "relay_changed"
    );
    assert_eq!(api.requests.len(), before);

    let endpoint = order_to_endpoint(&mut store, &mut api);
    let mut renewed = reopen(&store);
    stage_relay(&mut renewed, old).unwrap();
    switch_relay(&mut renewed, old).unwrap();
    assert_eq!(
        advance_word(&mut renewed, &mut api, Some(Registered(first)))["phase"],
        "relay_registration"
    );
    type Word = Option<fn(String) -> super::journey::RelayStep>;
    let words: [(Word, &str); 3] = [
        (None, "relay_registration"),
        (Some(Checked), "relay_registration"),
        (Some(Registered), "first_contact"),
    ];
    for (relay, phase) in words {
        assert_eq!(advance_with(&mut store, &mut api, relay)["phase"], phase);
    }
    assert!(stage_relay(&mut store, new).is_err(), "before any invoice");
    stage_relay(&mut reopen(&store), old).unwrap();
    for store in [&store, &reopen(&store)] {
        let target = store.paid_handover_target("machine-a").unwrap();
        assert_eq!(
            (target.host.as_str(), target.relay.as_str()),
            ("192.0.2.8", old)
        );
    }

    accept_certificate(&mut store, &endpoint);
    block_on(store.host_certificate_removed("machine-a", 0)).unwrap();
    stage_relay(&mut store, new).unwrap();
    crate::store::paid_pass::tests::commit(&mut store, |s| {
        s.record_pending_pass_host(new, "machine-a", "192.0.2.8")
    })
    .unwrap();
    switch_relay(&mut store, new).unwrap();
    let mut loaded = reopen(&store);
    for store in [&mut store, &mut loaded] {
        assert_eq!(store.paid_handover_target("machine-a").unwrap().relay, new);
        let view = advance_with(store, &mut api, None);
        assert_eq!(view["phase"], "pinned");
        assert_eq!(view["target"], json!(store.poc_target("machine-a")));
    }
}

#[test]
fn provisiond_late_order_can_go_back_to_its_relay() {
    let [old, new] = RELAYS;
    let (mut store, mut api) = paid_order();
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    assert_eq!(advance_machine(&mut store, &mut api)["unknown"], true);
    let order = api.requests.last().unwrap().2.clone().unwrap();
    assert!(stage_relay(&mut store, new).is_err());
    lose_for_good(&mut store, &mut api, &order);
    stage_relay(&mut store, new).unwrap();
    switch_relay(&mut store, new).unwrap();
    approve_on(&mut store, &mut api, "machine-b", new);
    api.reply(
        200,
        json!({"operations":[operation(&order, "running")],"next_cursor":null}),
    );
    api.reply(200, operation(&order, "running"));
    // Looking for the first order needs no word from the relay.
    assert_eq!(
        advance_with(&mut store, &mut api, None)["phase"],
        "operation"
    );

    let mut store = reopen(&store);
    for relay in [new, "wss://third-relay.example/"] {
        assert!(stage_relay(&mut store, relay).is_err());
    }
    stage_relay(&mut store, old).unwrap();
    switch_relay(&mut store, old).unwrap();
}

#[test]
fn provisiond_late_order_holds_a_staged_change_of_the_relay() {
    let [old, new] = RELAYS;
    let (mut store, mut api) = paid_order();
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.replies.push_back(None);
    assert_eq!(advance_machine(&mut store, &mut api)["unknown"], true);
    let order = api.requests.last().unwrap().2.clone().unwrap();
    lose_for_good(&mut store, &mut api, &order);
    approve_on(&mut store, &mut api, "machine-b", old);
    stage_relay(&mut store, new).unwrap();
    switch_relay(&mut reopen(&store), new).unwrap();
    api.reply(
        200,
        json!({"operations":[operation(&order, "running")],"next_cursor":null}),
    );
    api.reply(200, operation(&order, "running"));
    assert_eq!(
        advance_with(&mut store, &mut api, None)["phase"],
        "operation"
    );
    assert!(switch_relay(&mut store, new).is_err());
    assert!(switch_relay(&mut reopen(&store), new).is_err());
}

#[test]
fn provisiond_order_over_a_relay_set_by_hand_and_a_new_pass_exclude_each_other() {
    let (mut store, mut api) = paid_order();
    let own = "wss://own.example/";
    approve_on(&mut store, &mut api, "machine-a", own);
    for relay in [RELAYS[0], own] {
        let mut staged = reopen(&store);
        stage_relay(&mut staged, relay).unwrap();
        let before = api.requests.len();
        assert_eq!(
            advance_machine(&mut staged, &mut api)["phase"],
            "relay_replacement_open"
        );
        assert_eq!(api.requests.len(), before);
    }
    order_to_endpoint(&mut store, &mut api);
    for relay in [RELAYS[0], own] {
        assert!(stage_relay(&mut store, relay).is_err());
    }
}

#[test]
fn provisiond_refused_order_asks_the_relay_again_before_it_is_repeated() {
    use super::journey::RelayStep::Checked;
    let (mut store, mut api) = paid_order();
    balance(&mut api, 800);
    api.reply(200, json!({"offers":[offer()]}));
    api.reply(400, json!({"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"sold_out":true}}}));
    let refused = advance_with(&mut store, &mut api, Some(Checked));
    assert_eq!(refused["refused"]["reason"], "sold_out");
    api.reply(200, json!({"offers":[offer()]}));
    let view = block_on(store.provisiond_advance_named(
        &mut api,
        &mut super::journey::CertificateIntroduction,
        (ORIGIN, None, None),
        true,
        false,
        2000,
    ))
    .unwrap();
    assert_eq!(view["phase"], "relay_check");
}

#[test]
fn provisiond_deleted_server_takes_no_place_on_a_new_pass() {
    let (mut store, mut api) = paid_order();
    let endpoint = order_to_endpoint(&mut store, &mut api);
    accept_certificate(&mut store, &endpoint);
    block_on(store.host_certificate_removed("machine-a", 0)).unwrap();
    assert_eq!(store.paid_v2_machines(), ["machine-a"]);
    api.reply(
        200,
        json!({"id":MACHINE,"state":"deleted","public_ips":[],"provider_account":"lab",
            "region":"reg","committed_sats":0,"end_reason":"customer"}),
    );
    balance(&mut api, 800);
    block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 2000)).unwrap();
    let mut store = reopen(&store);
    assert!(store.poc_target("machine-a").is_some());
    assert!(store.paid_v2_machines().is_empty());
    stage_relay(&mut store, RELAYS[1]).unwrap();
    switch_relay(&mut store, RELAYS[1]).unwrap();
    assert!(store.paid_pass_renewal_blockers().is_empty());
}

#[test]
fn provisiond_extension_of_a_deleted_server_is_over_unless_it_is_unanswered() {
    let mut gone = runway_view("2027-01-01T00:00:00Z");
    gone["state"] = json!("deleted");
    // Approved only, answered with success, and sent without an answer.
    let answers = [
        None,
        Some(Some((200, runway_view("2027-01-02T00:00:00Z")))),
        Some(None),
    ];
    for (answer, phase) in answers.into_iter().zip(["lost", "lost", "extension_open"]) {
        let (mut store, mut api, _) = review_pending_handover();
        approve_extension(&mut store, &mut api);
        if let Some(answer) = answer {
            send_extension(&mut store, &mut api, answer);
        }
        api.reply(200, gone.clone());
        balance(&mut api, 0);
        block_on(store.provisiond_machine_status(&mut api, ORIGIN, "machine-a", 1_002)).unwrap();
        let requests = api.requests.len();
        let mut loaded = reopen(&store);
        for store in [&mut store, &mut loaded] {
            let view =
                block_on(store.provisiond_extension_status(&mut api, ORIGIN, "machine-a", 1_003))
                    .unwrap();
            assert_eq!(view["phase"], phase);
        }
        assert_eq!(api.requests.len(), requests);
    }
}
