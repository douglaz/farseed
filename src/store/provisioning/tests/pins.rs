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

#[test]
fn an_earlier_builds_handoff_on_an_incomplete_set_opens_and_is_not_contacted() {
    let (mut store, api) = paid_wait();
    let whole = fixtures::publications(false);
    for keys in [json!([whole[0]]), json!([whole[0], whole[1]])] {
        saved_by_earlier_build(&mut store, with_keys(&api, keys));
        store = reopen(&store);
    }
    let target = handoff(store.procurement.as_ref().unwrap());
    saved_by_earlier_build(&mut store, target);
    let mut store = reopen(&store);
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
