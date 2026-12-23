//! The provider's reading that lets a restored rental be contacted again (`STA-16`).
use super::pins::{changed, earlier_rental, rented, restored};
use super::*;
use crate::pins::Hold;

const MACHINE: &str = "machine-a";

fn hold(store: &Store<MemoryStorage>) -> Option<Hold> {
    let pin = &store.poc_target(MACHINE).unwrap().pin;
    store.host_pins().hold(MACHINE, pin)
}
fn check(store: &mut Store<MemoryStorage>, api: &mut Fixture) -> Result<(), String> {
    api.calls.clear();
    let read = block_on(store.procurement_verify_host_keys(api, MACHINE.into()));
    assert!(api.calls.len() <= 1 && api.calls.iter().all(|call| call == "GET /api/v1/vm/11"));
    read
}

#[test]
fn the_same_complete_set_ends_the_hold() {
    let (store, mut api) = rented();
    let (mut vault, storage) = restored(&store);
    assert_eq!(hold(&vault), Some(Hold::Unverified));
    let view = vault.poc_targets_view();
    assert_eq!(view[0]["host_key_check"], true);
    check(&mut vault, &mut api).unwrap();
    assert_eq!(hold(&vault), None);
    crate::poc::targets::resolve(&vault, MACHINE).unwrap();
    assert!(vault.poc_targets_view()[0].get("host_key_hold").is_none());
    let files = MemoryStorage::with_files(storage.files());
    let reopened = block_on(unlock(files, &Fixed, pass())).unwrap();
    assert_eq!(hold(&reopened), None, "the confirmation is recorded");
    // A list from the confirmed vault still restores to a held rental.
    assert_eq!(hold(&restored(&reopened).0), Some(Hold::Unverified));
}

#[test]
fn a_failed_or_incomplete_reading_may_be_repeated_and_another_set_may_not() {
    let (store, mut api) = rented();
    let whole = api.machines[0]["host_ssh_keys"].clone();
    let (mut vault, _) = restored(&store);
    let records = vault.next;
    api.no_answer.push("/api/v1/vm/11".into());
    check(&mut vault, &mut api).unwrap_err();
    let missing = protocol::ReadError::NotFound;
    api.read_errors.insert("/api/v1/vm/11".into(), missing);
    assert_eq!(check(&mut vault, &mut api).unwrap_err(), OTHER_ACCOUNT);
    api.machines[0]["host_ssh_keys"] = json!([whole[0], whole[2]]);
    assert_eq!(check(&mut vault, &mut api).unwrap_err(), protocol::KEY_WAIT);
    assert_eq!(hold(&vault), Some(Hold::Unverified));
    assert_eq!(vault.next, records, "none of these showed another key");
    for at in 0..3 {
        let (mut vault, storage) = restored(&store);
        api.machines[0]["host_ssh_keys"] = changed(at);
        let why = check(&mut vault, &mut api).unwrap_err();
        assert_eq!(why, crate::poc::targets::held(Hold::Contradicted));
        // The saved set coming back does not undo what was seen.
        api.machines[0]["host_ssh_keys"] = whole.clone();
        let files = MemoryStorage::with_files(storage.files());
        let reopened = block_on(unlock(files, &Fixed, pass())).unwrap();
        for mut vault in [vault, reopened] {
            vault.provider_origin = FIXTURE_ORIGIN.into();
            assert!(check(&mut vault, &mut api).is_err());
            assert_eq!(hold(&vault), Some(Hold::Contradicted));
            assert_eq!(vault.poc_targets_view()[0]["host_key_check"], false);
            assert_eq!(hold(&restored(&vault).0), Some(Hold::Contradicted));
        }
    }
}

#[test]
fn another_provider_machine_or_server_confirms_nothing() {
    let (store, mut api) = rented();
    let (mut vault, _) = restored(&store);
    vault.provider_origin = "https://elsewhere.invalid".into();
    assert_eq!(check(&mut vault, &mut api).unwrap_err(), OTHER_ACCOUNT);
    assert!(api.calls.is_empty());
    vault.provider_origin = FIXTURE_ORIGIN.into();
    let mut other = api.machines[0].clone();
    other["id"] = 12.into();
    api.read_values.insert("/api/v1/vm/11".into(), other);
    assert_eq!(check(&mut vault, &mut api).unwrap_err(), REFUSED);
    let unknown = vault.procurement_verify_host_keys(&mut api, "unknown".into());
    assert!(block_on(unknown).is_err());
    assert_eq!(hold(&vault), Some(Hold::Unverified));
}

#[test]
fn a_rental_is_not_paired_again_to_a_key_its_provider_did_not_publish() {
    let (store, _) = rented();
    for mut vault in [restored(&store).0, store] {
        let saved = vault.poc_target(MACHINE).unwrap().clone();
        let mut target = saved.clone();
        target.pin = super::pins::fingerprint(&fixtures::publications(true)[0]);
        let why = block_on(vault.repair(target)).unwrap_err();
        assert!(why.contains("its provider published"), "{why}");
        assert_eq!(vault.poc_target(MACHINE), Some(&saved));
        // Another address for the same machine is only a new address, and ends no hold.
        let before = hold(&vault);
        let moved = TargetRecord {
            host: "192.0.2.77".into(),
            ..saved
        };
        block_on(vault.repair(moved)).unwrap();
        assert_eq!(hold(&vault), before);
    }
}

/// What an earlier build handed off without a complete set, here and restored elsewhere.
fn unpublished(statuses: &[Value]) -> ([Store<MemoryStorage>; 2], Fixture) {
    let (store, api) = earlier_rental(statuses);
    let vault = restored(&store).0;
    ([store, vault], api)
}

/// `CHN-R7`: a rental whose keys its provider never published whole is contacted once it does,
/// through the same reading that confirms a restored one.
#[test]
fn an_unpublished_rental_is_released_by_its_providers_complete_set() {
    let whole = fixtures::publications(false);
    let (vaults, mut api) = unpublished(&[json!([whole[0]])]);
    for mut vault in vaults {
        api.machines[0]["host_ssh_keys"] = json!([whole[0], whole[1]]);
        assert_eq!(hold(&vault), Some(Hold::Unpublished));
        assert_eq!(vault.poc_targets_view()[0]["host_key_check"], true);
        assert_eq!(check(&mut vault, &mut api).unwrap_err(), protocol::KEY_WAIT);
        assert_eq!(hold(&vault), Some(Hold::Unpublished));
        // Another machine under the same number is not this one.
        let mut other = api.machines[0].clone();
        other["id"] = 12.into();
        other["host_ssh_keys"] = json!(whole);
        api.read_values.insert("/api/v1/vm/11".into(), other);
        assert_eq!(check(&mut vault, &mut api).unwrap_err(), REFUSED);
        api.read_values.clear();
        api.machines[0]["host_ssh_keys"] = json!(whole);
        check(&mut vault, &mut api).unwrap();
        for vault in [&vault, &reopen(&vault)] {
            assert_eq!(hold(vault), None);
            crate::poc::targets::resolve(vault, MACHINE).unwrap();
        }
        // It is a rental like any other from here: a restored vault asks again.
        assert_eq!(hold(&restored(&vault).0), Some(Hold::Unverified));
    }
}

/// What the check itself sees counts too: neither two keys of one family nor a machine that is not
/// a whole one releases anything, and what they showed is kept.
#[test]
fn a_contradicted_reading_never_releases_an_unpublished_or_restored_rental() {
    let whole = fixtures::publications(false);
    for at in 0..3 {
        let mut two = whole.to_vec();
        two.push(fixtures::publications(true)[at].clone());
        let (vaults, mut api) = unpublished(&[json!([whole[0]])]);
        let confirmed = restored(&rented().0).0;
        for mut vault in vaults.into_iter().chain([confirmed]) {
            api.machines[0]["host_ssh_keys"] = json!(two);
            assert!(check(&mut vault, &mut api).is_err());
            api.machines[0]["host_ssh_keys"] = json!(whole);
            let again = restored(&vault).0;
            for mut vault in [reopen(&vault), again, vault] {
                vault.provider_origin = FIXTURE_ORIGIN.into();
                assert!(check(&mut vault, &mut api).is_err(), "family {at}");
                assert_eq!(hold(&vault), Some(Hold::Contradicted));
                assert_eq!(vault.poc_targets_view()[0]["host_key_check"], false);
                // Nor does another vault take it from this one's list on its operator's word.
                let list = vault.server_list().unwrap();
                let code = list["code"].as_str().unwrap();
                assert!(crate::store::restore::listed_servers(code).is_err());
            }
        }
    }
    let (vaults, mut api) = unpublished(&[json!([whole[0]])]);
    for mut vault in vaults {
        let good = api.machines[0].clone();
        api.machines[0]["host_ssh_keys"] = changed(2);
        api.machines[0]["status"] = json!(null);
        assert!(check(&mut vault, &mut api).is_err());
        assert_eq!(hold(&vault), Some(Hold::Unpublished));
        api.machines[0] = good;
        api.machines[0]["host_ssh_keys"] = json!(whole);
        assert!(check(&mut vault, &mut api).is_err());
        assert!(hold(&vault).is_some());
    }
}

/// `CHN-R7`: no pairing code speaks for a rental's provider, whether or not it published a set:
/// neither another key nor another address with the saved one.
#[test]
fn an_unpublished_rental_is_not_paired_again() {
    let whole = fixtures::publications(false);
    let (vaults, _) = unpublished(&[json!([whole[0]]), json!([whole[0], whole[1]])]);
    for mut vault in vaults {
        let saved = vault.poc_target(MACHINE).unwrap().clone();
        let other = super::pins::fingerprint(&fixtures::publications(true)[0]);
        for (host, pin) in [
            (&saved.host, &other),
            (&"192.0.2.77".to_string(), &other),
            (&"192.0.2.77".to_string(), &saved.pin),
        ] {
            let target = TargetRecord {
                host: host.clone(),
                pin: pin.clone(),
                ..saved.clone()
            };
            let why = block_on(vault.repair(target.clone())).unwrap_err();
            assert!(why.contains("its provider published"), "{why}");
            assert_eq!(vault.poc_target(MACHINE), Some(&saved));
            // As an earlier build recorded one: it opens, and the server stays held.
            let mut earlier = reopen(&vault);
            let record = crate::store::devices::Record::Repair {
                machine: MACHINE.into(),
                previous: saved.pin.clone(),
                target,
            };
            block_on(earlier.commit(&Event::Devices(record))).unwrap();
            let earlier = reopen(&earlier);
            assert_eq!(hold(&earlier), Some(Hold::Unpublished));
            assert_eq!(hold(&restored(&earlier).0), Some(Hold::Unpublished));
        }
    }
}

/// An earlier build let a rental be paired again to a key its provider never published. Such a
/// vault opens, and the rental is held to the provider's set.
#[test]
fn a_rental_an_earlier_build_paired_again_is_held_to_its_published_set() {
    let (mut store, _) = rented();
    let saved = store.poc_target(MACHINE).unwrap().clone();
    let mut previous = saved.pin.clone();
    for other in fixtures::publications(true) {
        let target = TargetRecord {
            pin: super::pins::fingerprint(&other),
            ..saved.clone()
        };
        let record = crate::store::devices::Record::Repair {
            machine: MACHINE.into(),
            previous: std::mem::replace(&mut previous, target.pin.clone()),
            target,
        };
        block_on(store.commit(&Event::Devices(record))).unwrap();
    }
    let store = reopen(&store);
    assert_eq!(store.poc_target(MACHINE), Some(&saved));
    assert_eq!(hold(&store), None);
    assert_eq!(hold(&restored(&store).0), Some(Hold::Unverified));
}
