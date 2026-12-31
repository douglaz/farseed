//! An open order at the account-free provider and a purchase at the other one, in both orders.
use super::*;
use crate::store::provisiond::tests as prepaid;

const OTHER: &str = "machine-prepaid";

fn buy(store: &mut Store<MemoryStorage>, api: &mut Fixture) {
    block_on(store.procurement_select(
        api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    block_on(store.procurement_approve(api, approval())).unwrap();
}

fn hand_over(store: &mut Store<MemoryStorage>, api: &mut Fixture) {
    let _ = block_on(store.procurement_resume(api, false));
    let _ = block_on(store.procurement_resume(api, true));
    api.payments[0]["is_paid"] = json!(true);
    api.machines[0]["status"]["state"] = json!("running");
    block_on(store.procurement_payment_check(api)).unwrap();
    block_on(store.procurement_readiness_check(api)).unwrap();
}

/// Sends the prepaid order and loses its answer.
fn lose_order(store: &mut Store<MemoryStorage>, api: &mut prepaid::Script) {
    prepaid::account(store);
    prepaid::approve(store, api, OTHER);
    prepaid::balance(api, 800);
    api.reply(200, json!({"offers":[prepaid::offer()]}));
    api.replies.push_back(None);
    assert_eq!(prepaid::advance_machine(store, api)["unknown"], true);
}

fn find_order(store: &mut Store<MemoryStorage>, api: &mut prepaid::Script) {
    let key = api.requests.iter().rev().find_map(|r| r.2.clone()).unwrap();
    let order = prepaid::operation(&key, "succeeded");
    api.reply(200, json!({"operations":[order],"next_cursor":null}));
    api.reply(200, prepaid::operation(&key, "succeeded"));
    api.reply(
        200,
        json!({"id":order["machine_id"],"state":"running","public_ips":["192.0.2.8"],
            "provider_account":"lab","region":"reg","committed_sats":0}),
    );
    let view = prepaid::advance_machine(store, api);
    assert_eq!(view["phase"], "first_contact");
    prepaid::accept_certificate(store, &view["endpoint"]);
    block_on(store.host_certificate_removed(OTHER, 0)).unwrap();
}

fn both_saved(store: &Store<MemoryStorage>) {
    let machine = approval().machine;
    for store in [store, &reopen(store)] {
        for name in [machine.as_str(), OTHER] {
            assert!(store.poc_target(name).is_some(), "{name}");
            assert!(store.dispatch.poc_approvals.contains_key(name), "{name}");
        }
        assert_ne!(
            store.dispatch.entry_setup_approval(&machine),
            store.dispatch.entry_setup_approval(OTHER)
        );
        assert!(store.procurement_can_start());
    }
}

#[test]
fn a_lost_prepaid_order_leaves_the_other_provider_open_and_is_still_found() {
    let (mut store, mut api, mut other) =
        (ready(), Fixture::new(false), prepaid::Script::default());
    lose_order(&mut store, &mut other);
    buy(&mut store, &mut api);
    hand_over(&mut store, &mut api);
    let mut store = reopen(&store);
    find_order(&mut store, &mut other);
    both_saved(&store);
}

#[test]
fn an_unfinished_purchase_leaves_the_prepaid_provider_open() {
    let (mut store, mut api, mut other) =
        (ready(), Fixture::new(false), prepaid::Script::default());
    buy(&mut store, &mut api);
    lose_order(&mut store, &mut other);
    let mut store = reopen(&store);
    find_order(&mut store, &mut other);
    hand_over(&mut store, &mut api);
    both_saved(&store);
}

#[test]
fn a_lost_prepaid_order_keeps_its_server_name() {
    let (mut store, mut api, mut other) =
        (ready(), Fixture::new(false), prepaid::Script::default());
    lose_order(&mut store, &mut other);
    let order = other
        .requests
        .iter()
        .rev()
        .find_map(|r| r.2.clone())
        .unwrap();
    prepaid::lose_for_good(&mut store, &mut other, &order);
    prepaid::approve(&mut store, &mut other, "machine-second");
    block_on(store.procurement_select(
        &mut api,
        Choice {
            offer_id: 1.into(),
            image_id: 3.into(),
            resources: None,
        },
    ))
    .unwrap();
    let mut wanted = approval();
    wanted.machine = OTHER.into();
    let refused = block_on(store.procurement_approve(&mut api, wanted)).unwrap_err();
    assert!(refused.contains("Choose a new machine name"));
    block_on(store.procurement_approve(&mut api, approval())).unwrap();
}
