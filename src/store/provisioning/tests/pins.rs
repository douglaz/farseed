//! A rental's published host keys from the provider's first reading to a restored vault
//! (`CHN-R7`, `STA-16`): what is refused, what is remembered, and what a restore withholds.
use super::*;
use crate::pins::{Event as Seen, Halt, System};
use crate::poc::targets::resolve;

const MACHINE: &str = "machine-a";

pub(super) fn fingerprint(key: &Value) -> String {
    key["fingerprint_sha256"].as_str().unwrap().into()
}
/// The rented machine's published set with family `at` taken from another machine.
pub(super) fn changed(at: usize) -> Value {
    let mut keys = fixtures::publications(false);
    keys[at] = fixtures::publications(true)[at].clone();
    json!(keys)
}
fn with_keys(api: &Fixture, keys: Value) -> Record {
    let mut vm = api.machines[0].clone();
    vm["host_ssh_keys"] = keys;
    Record::Observation(vm)
}
fn held(store: &Store<MemoryStorage>) -> bool {
    resolve(store, MACHINE).is_err()
}
/// Whether any key of either machine is let through a handshake.
fn admits(store: &Store<MemoryStorage>) -> bool {
    let both = [false, true].map(fixtures::publications).concat();
    both.iter().any(|key| {
        let book = store.host_pins();
        let checked = book.check(MACHINE, System::Installed, &fingerprint(key));
        checked.is_ok()
    })
}
pub(super) fn rented() -> (Store<MemoryStorage>, Fixture) {
    let (mut store, mut api) = paid_wait();
    block_on(store.procurement_readiness_check(&mut api)).unwrap();
    assert!(!held(&store));
    (store, api)
}
/// `store` restored from its own words and server list, and the storage it went to.
pub(super) fn restored(store: &Store<MemoryStorage>) -> (Store<MemoryStorage>, MemoryStorage) {
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let list = store.server_list().unwrap();
    let code = list["code"].as_str().unwrap();
    let storage = MemoryStorage::default();
    let made = crate::store::restore::restore(storage.clone(), &Fixed, pass(), words, code);
    let Ok(mut store) = block_on(made) else {
        panic!("the restore was refused");
    };
    store.provider_origin = FIXTURE_ORIGIN.into();
    (store, storage)
}

#[test]
fn a_set_that_is_not_three_valid_keys_never_becomes_a_server() {
    let whole = fixtures::publications(false);
    let family = |at: usize| whole[at]["key_type"].as_str().unwrap();
    let blob = |at: usize| {
        let text = whole[at]["public_key"].as_str().unwrap();
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap()
    };
    let mut refused = vec![json!([]), json!(null)];
    for at in 0..3 {
        let mut partial = whole.to_vec();
        partial.remove(at);
        refused.push(json!(partial));
        let with = |bytes: &[u8]| {
            let mut keys = whole.clone();
            keys[at] = fixtures::published(family(at), bytes);
            json!(keys)
        };
        let named = 4 + family(at).len();
        let mut long = blob(at);
        long.push(0);
        // One byte after the name, a key cut short, one with a tail, and nothing but the name.
        for bytes in [
            [&blob(at)[..named], b"k"].concat(),
            blob(at)[..blob(at).len() - 1].to_vec(),
            long,
            blob(at)[..named].to_vec(),
        ] {
            refused.push(with(&bytes));
        }
        let mut two = whole.to_vec();
        two.push(fixtures::publications(true)[at].clone());
        refused.push(json!(two));
        let mut lying = whole.clone();
        lying[at]["fingerprint_sha256"] = lying[(at + 1) % 3]["fingerprint_sha256"].clone();
        refused.push(json!(lying));
    }
    for keys in refused {
        let (mut store, mut api) = paid_wait();
        api.machines[0]["host_ssh_keys"] = keys.clone();
        let read = block_on(store.procurement_readiness_check(&mut api));
        assert!(read.is_err(), "{keys}");
        for store in [&store, &reopen(&store)] {
            assert!(store.poc_target(MACHINE).is_none(), "{keys}");
            assert!(held(store), "{keys}");
        }
    }
}

/// A rental as an earlier build handed it off, on what these statuses published.
pub(super) fn earlier_rental(statuses: &[Value]) -> (Store<MemoryStorage>, Fixture) {
    let (mut store, api) = paid_wait_unpublished();
    for keys in statuses {
        saved_by_earlier_build(&mut store, with_keys(&api, keys.clone()));
        store = reopen(&store);
    }
    let target = handoff(store.procurement.as_ref().unwrap());
    saved_by_earlier_build(&mut store, target);
    (reopen(&store), api)
}

#[test]
fn an_earlier_builds_handoff_on_an_incomplete_set_opens_and_is_not_contacted() {
    let whole = fixtures::publications(false);
    let (mut store, api) = earlier_rental(&[json!([whole[0]]), json!([whole[0], whole[1]])]);
    assert!(store.poc_target(MACHINE).is_some());
    assert!(held(&store));
    assert!(!admits(&store));
    // The provider's whole set, whenever it comes, is what lets it be contacted.
    block_on(store.procurement_commit(with_keys(&api, json!(whole)))).unwrap();
    for store in [&store, &reopen(&store)] {
        assert!(!held(store));
        assert!(admits(store));
    }
}

/// The pin an earlier reading made does not stand in for the last one: an earlier build handed off
/// on that one's Ed25519 key alone, whatever else it lacked or changed.
#[test]
fn an_earlier_builds_handoff_after_a_key_of_the_whole_set_went_is_not_contacted() {
    let whole = json!(fixtures::publications(false));
    for at in 1..3 {
        let mut gone = fixtures::publications(false).to_vec();
        gone.remove(at);
        let (mut store, api) = earlier_rental(&[whole.clone(), json!(gone)]);
        for store in [&store, &restored(&store).0] {
            assert!(held(store) && !admits(store), "family {at}");
            assert_eq!(store.poc_targets_view()[0]["host_key_check"], true);
        }
        // The same reading again changes nothing; the whole set does.
        block_on(store.procurement_commit(with_keys(&api, json!(gone)))).unwrap();
        assert!(held(&store));
        block_on(store.procurement_commit(with_keys(&api, whole.clone()))).unwrap();
        for store in [&store, &reopen(&store)] {
            assert!(!held(store) && admits(store), "family {at}");
        }
    }
}

/// The same handoff on a last reading that changed a key: no later reading takes that back.
#[test]
fn an_earlier_builds_handoff_after_a_key_of_the_whole_set_changed_is_never_contacted() {
    let whole = json!(fixtures::publications(false));
    for at in 0..3 {
        let mut two = fixtures::publications(false).to_vec();
        two.push(fixtures::publications(true)[at].clone());
        // Two Ed25519 keys were no handoff for an earlier build either.
        let later = [Some(changed(at)), (at > 0).then(|| json!(two))];
        for later in later.into_iter().flatten() {
            let (mut store, api) = earlier_rental(&[whole.clone(), later]);
            let again = with_keys(&api, whole.clone());
            let read = block_on(store.procurement_commit(again));
            assert_eq!(read.is_err(), at == 0, "its target names the other key");
            for store in [&store, &reopen(&store), &restored(&store).0] {
                assert!(held(store) && !admits(store), "family {at}");
                assert_eq!(store.poc_targets_view()[0]["host_key_check"], false);
            }
        }
    }
}

/// Selects and approves the next server, beside the one already handed over.
pub(super) fn buys_another(store: &mut Store<MemoryStorage>, api: &mut Fixture) {
    let choice = Choice {
        offer_id: 1.into(),
        image_id: 3.into(),
        resources: None,
    };
    block_on(store.procurement_select(api, choice)).unwrap();
    let approval = Approval {
        vendor: api.vendor,
        origin: store.procurement_origin().into(),
        machine: "machine-b".into(),
        relay: "wss://relay.invalid/".into(),
        class_answer: Some(ClassAnswer::No),
        approve_charge: true,
        approve_maintained_access: true,
    };
    block_on(store.procurement_approve(api, approval)).unwrap();
}

/// An earlier build went on to buy another server after such a handoff. The vault opens with both,
/// goes on buying, and never contacts the first, whichever of its keys changed.
#[test]
fn a_later_purchase_opens_beside_a_rental_that_is_never_contacted() {
    let whole = json!(fixtures::publications(false));
    for at in 0..3 {
        let (store, mut api) = earlier_rental(&[whole.clone(), changed(at)]);
        // What the earlier build recorded when the next server was approved.
        let mut earlier = reopen(&store);
        let mut approved = purchase_events(&earlier)
            .into_iter()
            .find_map(|event| match &event {
                Event::Procurement(Record::Approved(approved)) => Some(approved.clone()),
                _ => None,
            })
            .unwrap();
        approved.machine = "machine-b".into();
        approved.identity = earlier.allocation().issue(Family::Machines).unwrap();
        saved_by_earlier_build(&mut earlier, Record::Approved(approved));
        assert!(unlocks(&earlier), "family {at}");
        let first = store.poc_target(MACHINE).unwrap().clone();
        let bought = store.procurement.as_ref().unwrap().target.clone();
        assert_eq!(bought.as_ref(), Some(&first), "as it was handed over");
        // And one approved now.
        let mut now = reopen(&store);
        buys_another(&mut now, &mut api);
        for vault in [reopen(&earlier), reopen(&now), now] {
            assert_eq!(vault.procurement.as_ref().unwrap().machine, "machine-b");
            assert_eq!(vault.poc_target(MACHINE), Some(&first));
            assert!(held(&vault) && !admits(&vault), "family {at}");
            let (mut again, _) = restored(&vault);
            assert!(held(&again) && !admits(&again), "family {at}");
            assert!(block_on(again.poc_bind(MACHINE)).is_err());
        }
    }
}

/// `CHN-R7`: one status is one record. Wherever the worker stops, a reopened vault knows all that
/// a refused status showed, or nothing of it and asks again.
#[test]
fn a_status_is_recorded_whole_or_not_at_all() {
    let whole = fixtures::publications(false);
    let mut two = whole.to_vec();
    two.push(fixtures::publications(true)[2].clone());
    let shown = |store: &Store<MemoryStorage>| {
        let history = store.host_pins().history(MACHINE, None).unwrap();
        let shown = history.observations.concat().concat();
        shown.into_iter().collect::<BTreeSet<_>>()
    };
    let all: BTreeSet<_> = two.iter().map(fingerprint).collect();
    let (mut stopped, mut partly) = (0, 0);
    for at in 1.. {
        let (mut store, mut api) = paid_wait_unpublished();
        let clean = api.machines[0].clone();
        api.machines[0]["host_ssh_keys"] = json!(two);
        api.machines[0]["template"]["cpu"] = 77.into();
        let records = store.next;
        store.storage.fault(crate::store::Fault::Die(at));
        assert!(block_on(store.procurement_readiness_check(&mut api)).is_err());
        let ended = store.storage.memory().log.len() < at;
        let mut store = reopen(&store);
        let (known, written) = (shown(&store), store.next - records);
        partly += usize::from(!known.is_empty() && known != all);
        // The machine is itself again, and publishes one clean set.
        api.machines[0] = clean;
        api.machines[0]["host_ssh_keys"] = json!(whole);
        let read = block_on(store.procurement_readiness_check(&mut api));
        assert_eq!(read.is_ok(), known.is_empty(), "operation {at}");
        if ended {
            assert_eq!(known, all);
            assert_eq!(written, 1, "one record");
            break;
        }
        stopped += 1;
    }
    assert!(stopped > 1, "{stopped}");
    assert_eq!(partly, 0);
}

#[test]
fn a_key_that_changed_or_went_before_the_handoff_stops_it() {
    let whole = json!(fixtures::publications(false));
    for at in 0..3 {
        let mut gone = fixtures::publications(false).to_vec();
        gone.remove(at);
        for later in [changed(at), json!(gone)] {
            let (mut store, mut api) = paid_wait();
            // The provider lists the whole set while the machine still boots.
            api.machines[0]["status"]["state"] = "starting".into();
            assert!(block_on(store.procurement_readiness_check(&mut api)).is_err());
            api.machines[0]["status"]["state"] = "running".into();
            api.machines[0]["host_ssh_keys"] = later.clone();
            let mut store = reopen(&store);
            assert!(block_on(store.procurement_readiness_check(&mut api)).is_err());
            assert!(store.poc_target(MACHINE).is_none(), "{later}");
            // A key that only went may come back; one that changed was seen, and stays seen.
            api.machines[0]["host_ssh_keys"] = whole.clone();
            let mut store = reopen(&store);
            let again = block_on(store.procurement_readiness_check(&mut api));
            assert_eq!(again.is_ok(), later != changed(at), "{later}");
            assert_eq!(store.poc_target(MACHINE).is_some(), again.is_ok());
        }
    }
}

/// `CHN-R7`: two different keys of one family are both seen, so no later single one is the only
/// key the machine ever showed. A repeated copy of one key is no second key.
#[test]
fn two_keys_of_one_family_are_remembered_and_a_later_clean_set_is_refused() {
    let whole = fixtures::publications(false);
    for at in 0..3 {
        let other = fixtures::publications(true)[at].clone();
        let mut two = whole.to_vec();
        two.push(other.clone());
        let (mut store, mut api) = paid_wait_unpublished();
        api.machines[0]["host_ssh_keys"] = json!(two);
        let conflicting = block_on(store.procurement_readiness_check(&mut api));
        assert!(conflicting.is_err());
        // Neither of the two is taken for the machine's one key of that family.
        for later in [json!(whole), changed(at)] {
            let mut store = reopen(&store);
            api.machines[0]["host_ssh_keys"] = later;
            for _ in 0..2 {
                let why = block_on(store.procurement_readiness_check(&mut api)).unwrap_err();
                assert_eq!(why, KEYS_CHANGED, "family {at}");
                store = reopen(&store);
            }
            assert!(store.poc_target(MACHINE).is_none());
            assert!(!admits(&store));
        }
        assert_eq!(conflicting.unwrap_err(), KEYS_CHANGED);
        let (mut store, mut api) = paid_wait_unpublished();
        let mut copies = whole.to_vec();
        copies.push(whole[at].clone());
        // Whatever else the provider says of the copy.
        copies[3]["comment"] = "root@rescue".into();
        copies[3]["id"] = 7.into();
        api.machines[0]["host_ssh_keys"] = json!(copies);
        block_on(store.procurement_readiness_check(&mut api)).unwrap();
        assert!(!held(&store));
    }
}

/// `CHN-R7`: a reading the order's own checks refuse still showed this machine's keys. They are
/// recorded before the refusal, so a later clean reading of other keys is caught.
#[test]
fn a_refused_readiness_reading_still_remembers_the_machines_keys() {
    let whole = json!(fixtures::publications(false));
    for at in 0..3 {
        let (mut store, mut api) = paid_wait_unpublished();
        let clean = api.machines[0].clone();
        api.machines[0]["host_ssh_keys"] = changed(at);
        api.machines[0]["template"]["cpu"] = 77.into();
        let before = store.procurement.clone();
        let why = block_on(store.procurement_readiness_check(&mut api)).unwrap_err();
        assert_ne!(why, KEYS_CHANGED, "refused for its order");
        assert_eq!(
            store.procurement, before,
            "the refused reading is no observation"
        );
        assert!(!admits(&store), "and pins nothing");
        for mut store in [reopen(&store), store] {
            // The same keys on a machine that fits its order are the machine's.
            let mut same = reopen(&store);
            api.machines[0] = clean.clone();
            api.machines[0]["host_ssh_keys"] = changed(at);
            block_on(same.procurement_readiness_check(&mut api)).unwrap();
            assert!(!held(&same));
            api.machines[0]["host_ssh_keys"] = whole.clone();
            let why = block_on(store.procurement_readiness_check(&mut api)).unwrap_err();
            assert_eq!(why, KEYS_CHANGED, "family {at}");
            assert!(store.poc_target(MACHINE).is_none());
        }
        // Another machine under the same number says nothing of this one.
        let (mut store, mut api) = paid_wait_unpublished();
        api.machines[0]["host_ssh_keys"] = changed(at);
        api.machines[0]["created"] = "2026-01-01T00:00:00Z".into();
        assert!(block_on(store.procurement_readiness_check(&mut api)).is_err());
        api.machines[0] = clean;
        api.machines[0]["host_ssh_keys"] = whole.clone();
        block_on(store.procurement_readiness_check(&mut api)).unwrap();
        assert!(!held(&store));
    }
}

#[test]
fn a_key_that_changed_after_the_handoff_is_remembered() {
    for at in 0..3 {
        let (mut store, api) = rented();
        let before = store.host_pins().clone();
        let same = with_keys(&api, json!(fixtures::publications(false)));
        block_on(store.procurement_commit(same)).unwrap();
        assert!(!before.durably_differs(store.host_pins()));
        let read = block_on(store.procurement_commit(with_keys(&api, changed(at))));
        // The saved target names the Ed25519 key, so the purchase refuses that reading.
        assert_eq!(read.is_err(), at == 0);
        for store in [&store, &reopen(&store)] {
            assert!(before.durably_differs(store.host_pins()), "family {at}");
            let new = fingerprint(&changed(at)[at]);
            let checked = store.host_pins().check(MACHINE, System::Installed, &new);
            assert_eq!(checked, Err(Halt::Mismatch), "remembered, never pinned");
        }
    }
}

#[test]
fn a_restored_rental_is_held_until_its_provider_confirms_it() {
    let (store, _) = rented();
    let (mut vault, storage) = restored(&store);
    let unlocked = |storage: &MemoryStorage| {
        let files = MemoryStorage::with_files(storage.files());
        block_on(unlock(files, &Fixed, pass())).unwrap()
    };
    let (again, _) = restored(&unlocked(&storage));
    for vault in [&vault, &unlocked(&storage), &again] {
        assert_eq!(vault.poc_target(MACHINE), store.poc_target(MACHINE));
        assert!(held(vault));
        assert!(!admits(vault));
    }
    assert!(block_on(vault.poc_bind(MACHINE)).is_err());
    // The machine answering with its own key is not the provider's word for it.
    let own = fingerprint(&fixtures::publications(false)[0]);
    let shown = vault.check_host_key(MACHINE, System::Installed, &own);
    assert!(block_on(shown).is_err());
    // Nor is a reading of the same keys that is not the authorized check.
    let read = Seen::Published {
        machine: MACHINE.into(),
        per: crate::pins::Per::Machine,
        keys: fixtures::publications(false)
            .iter()
            .map(fingerprint)
            .collect(),
    };
    block_on(vault.observe_host_pin(read)).unwrap();
    assert!(held(&vault));
}
