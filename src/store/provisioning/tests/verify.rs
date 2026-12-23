//! The provider's reading that lets a restored rental be contacted again (`STA-16`).
use super::pins::{buys_another, changed, earlier_rental, fingerprint, rented, restored};
use super::*;
use crate::pins::{Event as Seen, Hold};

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

/// Once the hold is over there is nothing to ask: a page that still offers the check makes no read,
/// so none can answer with keys nobody would remember.
#[test]
fn a_check_after_the_hold_ended_reads_nothing() {
    let (store, mut api) = rented();
    for mut vault in [restored(&store).0, store] {
        if hold(&vault).is_some() {
            check(&mut vault, &mut api).unwrap();
        }
        let (records, before) = (vault.next, vault.host_pins().clone());
        for at in 0..3 {
            let good = api.machines[0].clone();
            api.machines[0]["host_ssh_keys"] = changed(at);
            assert_eq!(check(&mut vault, &mut api).unwrap_err(), KEYS_CONFIRMED);
            assert!(api.calls.is_empty(), "family {at}");
            api.machines[0] = good;
        }
        assert!(!before.durably_differs(vault.host_pins()));
        assert_eq!((vault.next, hold(&vault)), (records, None));
    }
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
            assert!(api.calls.is_empty(), "no reading could end it");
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
        refuses_every_pairing_code(&mut vault);
    }
}

/// No pairing code changes this rental: not its key, and not where it is reached.
fn refuses_every_pairing_code(vault: &mut Store<MemoryStorage>) {
    let saved = vault.poc_target(MACHINE).unwrap().clone();
    let (records, before) = (vault.next, hold(vault));
    for target in pairing_codes(&saved) {
        let why = block_on(vault.repair(target)).unwrap_err();
        assert!(why.contains("its provider published"), "{why}");
    }
    assert_eq!(vault.poc_target(MACHINE), Some(&saved));
    assert_eq!((vault.next, hold(vault)), (records, before));
}

/// Another key at the saved address, and either key at another address, port or relay.
fn pairing_codes(saved: &TargetRecord) -> [TargetRecord; 5] {
    let other = super::pins::fingerprint(&fixtures::publications(true)[0]);
    let moved = |host: &str, port: u16, pin: &String| TargetRecord {
        host: host.into(),
        port,
        pin: pin.clone(),
        ..saved.clone()
    };
    [
        moved(&saved.host, 22, &other),
        moved("192.0.2.77", 22, &other),
        moved("192.0.2.77", 22, &saved.pin),
        moved(&saved.host, 2222, &saved.pin),
        TargetRecord {
            relay: "wss://elsewhere.invalid/".into(),
            ..saved.clone()
        },
    ]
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

/// The check compares the machine with what was ordered, where that is known, and with the address
/// the saved server is reached at: one that no longer fits releases nothing, and what it showed is
/// kept.
#[test]
fn a_machine_that_no_longer_fits_its_order_or_address_is_not_released() {
    let whole = json!(fixtures::publications(false));
    let edits: [(&str, Value); 3] = [
        ("/template/cpu", json!(77)),
        ("/image/id", json!(4242)),
        ("/ip_assignments/0/ip", json!("192.0.2.77/24")),
    ];
    for (at, (path, value)) in edits.iter().enumerate() {
        let (vaults, mut api) = unpublished(&[json!([whole[0]])]);
        let good = api.machines[0].clone();
        let moved = path.contains("ip_assignments");
        // A restored vault has no order to compare with, and knows the address as well.
        let vaults = &vaults[..if moved { 2 } else { 1 }];
        let shown = [whole.clone(), changed(at)];
        for (store, shown) in vaults
            .iter()
            .flat_map(|store| shown.each_ref().map(|shown| (store, shown)))
        {
            let mut vault = reopen(store);
            vault.provider_origin = FIXTURE_ORIGIN.into();
            api.machines[0] = good.clone();
            api.machines[0]["host_ssh_keys"] = shown.clone();
            *api.machines[0].pointer_mut(path).unwrap() = value.clone();
            let records = vault.next;
            assert_eq!(check(&mut vault, &mut api).unwrap_err(), REFUSED, "{path}");
            assert_eq!(vault.next, records + 1, "one record of what it showed");
            assert!(hold(&vault).is_some(), "{path}");
            // The machine as it was ordered, with one clean set, is released unless those differ.
            api.machines[0] = good.clone();
            api.machines[0]["host_ssh_keys"] = whole.clone();
            let mut vault = reopen(&vault);
            vault.provider_origin = FIXTURE_ORIGIN.into();
            let released = check(&mut vault, &mut api).is_ok();
            assert_eq!(released, *shown == whole, "{path}");
            assert_eq!(hold(&vault).is_none(), released);
        }
    }
}

/// `STA-16`: the exact saved set at another address does not confirm a restored rental, whose saved
/// address is where it would be contacted.
#[test]
fn a_restored_rental_at_another_address_is_not_confirmed() {
    let (store, mut api) = rented();
    let good = api.machines[0].clone();
    for addresses in [
        json!([{"ip": "192.0.2.77/24"}]),
        json!([{"ip": "192.0.2.10/24"}, {"ip": "192.0.2.77/24"}]),
        json!([]),
    ] {
        let mut vault = restored(&store).0;
        let records = vault.next;
        api.machines[0]["ip_assignments"] = addresses;
        assert_eq!(check(&mut vault, &mut api).unwrap_err(), REFUSED);
        assert_eq!(hold(&vault), Some(Hold::Unverified));
        assert_eq!(vault.next, records, "it showed no other key");
        api.machines[0]["host_ssh_keys"] = changed(2);
        assert_eq!(check(&mut vault, &mut api).unwrap_err(), REFUSED);
        assert_eq!(vault.next, records + 1);
        for vault in [&vault, &reopen(&vault)] {
            assert_eq!(hold(vault), Some(Hold::Contradicted));
        }
        let mut vault = restored(&store).0;
        api.machines[0] = good.clone();
        check(&mut vault, &mut api).unwrap();
        assert_eq!(hold(&vault), None);
    }
}

/// `CHN-R7`: no pairing code speaks for a rental's provider, whether or not it published a set:
/// neither another key nor another address with the saved one.
#[test]
fn an_unpublished_rental_is_not_paired_again() {
    let whole = fixtures::publications(false);
    let (vaults, mut api) = unpublished(&[json!([whole[0]]), json!([whole[0], whole[1]])]);
    api.machines[0]["host_ssh_keys"] = json!(whole);
    for mut vault in vaults {
        refuses_every_pairing_code(&mut vault);
        let saved = vault.poc_target(MACHINE).unwrap().clone();
        for target in pairing_codes(&saved) {
            // As an earlier build recorded one: it opens, the server stays held, and once its
            // provider releases it, it is reached where it was rented.
            let earlier = with_repairs(&vault, &saved, [target]);
            assert_eq!(hold(&earlier), Some(Hold::Unpublished));
            assert_eq!(hold(&restored(&earlier).0), Some(Hold::Unpublished));
            assert_eq!(earlier.poc_target(MACHINE), Some(&saved));
            let mut released = reopen(&earlier);
            released.provider_origin = FIXTURE_ORIGIN.into();
            check(&mut released, &mut api).unwrap();
            for vault in [&released, &reopen(&released), &restored(&released).0] {
                assert_eq!(vault.poc_target(MACHINE), Some(&saved));
            }
            let (target, _) = crate::poc::targets::resolve(&released, MACHINE).unwrap();
            assert_eq!((target.host, target.port), (saved.host.clone(), saved.port));
        }
    }
}

/// The vault as an earlier build left it after pairing the server again to each of `targets`.
fn with_repairs(
    vault: &Store<MemoryStorage>,
    saved: &TargetRecord,
    targets: impl IntoIterator<Item = TargetRecord>,
) -> Store<MemoryStorage> {
    let mut earlier = reopen(vault);
    let mut previous = saved.pin.clone();
    for target in targets {
        let record = crate::store::devices::Record::Repair {
            machine: MACHINE.into(),
            previous: std::mem::replace(&mut previous, target.pin.clone()),
            target,
        };
        block_on(earlier.commit(&Event::Devices(record))).unwrap();
    }
    reopen(&earlier)
}

/// An earlier build let a rental be paired again to a key its provider never published, or to
/// another address. Such a vault opens, and the rental is held to what its provider said of it.
#[test]
fn a_rental_an_earlier_build_paired_again_is_held_to_its_published_set() {
    let (store, _) = rented();
    let saved = store.poc_target(MACHINE).unwrap().clone();
    for vault in [restored(&store).0, store] {
        let before = hold(&vault);
        let vault = with_repairs(&vault, &saved, pairing_codes(&saved));
        assert_eq!(vault.poc_target(MACHINE), Some(&saved));
        assert_eq!(hold(&vault), before);
        assert_eq!(hold(&restored(&vault).0), Some(Hold::Unverified));
    }
}

/// A completed rental never blocks the next purchase, wherever its connection went since the
/// handover: after pairing codes this build refuses, after the pairings an earlier build recorded,
/// and after a reinstall, whose own keys replace the saved pin.
#[test]
fn a_rental_whose_connection_changed_does_not_block_the_next_purchase() {
    let handed_over = |vault: &Store<MemoryStorage>| {
        let purchase = vault.procurement.as_ref().unwrap();
        purchase.target.clone().unwrap()
    };
    let unchanged = rented();
    let saved = handed_over(&unchanged.0);

    let mut refused = rented();
    refuses_every_pairing_code(&mut refused.0);

    let mut paired_again = rented();
    paired_again.0 = with_repairs(&paired_again.0, &saved, pairing_codes(&saved));

    let mut reinstalled = rented();
    let keys: Vec<_> = fixtures::publications(true)
        .iter()
        .map(fingerprint)
        .collect();
    for event in [
        Seen::Reinstall {
            machine: MACHINE.into(),
        },
        Seen::ReadyToReset {
            machine: MACHINE.into(),
            keys: keys.clone(),
        },
    ] {
        block_on(reinstalled.0.observe_host_pin(event)).unwrap();
    }

    for ((vault, mut api), pin) in [
        (unchanged, &saved.pin),
        (refused, &saved.pin),
        (paired_again, &saved.pin),
        (reinstalled, &keys[0]),
    ] {
        for mut vault in [reopen(&vault), vault] {
            assert_eq!(&vault.poc_target(MACHINE).unwrap().pin, pin);
            assert_eq!(handed_over(&vault), saved, "the purchase keeps its record");
            assert!(vault.procurement_can_start());
            vault.provider_origin = FIXTURE_ORIGIN.into();
            buys_another(&mut vault, &mut api);
            for vault in [&vault, &reopen(&vault)] {
                assert_eq!(vault.procurement.as_ref().unwrap().machine, "machine-b");
                assert_eq!(&vault.poc_target(MACHINE).unwrap().pin, pin);
            }
        }
    }
}
