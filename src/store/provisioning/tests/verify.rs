//! The provider's reading that lets a restored rental be contacted again (`STA-16`).
use super::pins::{changed, rented, restored};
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
