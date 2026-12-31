use super::*;
use crate::dispatch::ClassAnswer;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"restore test passphrase".to_vec())
}
fn enrollment(machine: &str, host: &str) -> poc_targets::Enrollment {
    poc_targets::Enrollment {
        target: TargetRecord {
            machine: machine.into(),
            relay: "wss://relay.invalid/".into(),
            profile: "v1".into(),
            host: host.into(),
            port: 22,
            user: "farseed".into(),
            elevation: Elevation::SudoNoninteractive,
            pin: format!(
                "SHA256:{}",
                base64::engine::general_purpose::STANDARD_NO_PAD.encode([5; 32])
            ),
        },
        approve_existing: true,
        class_answer: Some(ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }
}
/// A vault with two saved servers, its twelve words and its exported list.
fn original() -> (Store<MemoryStorage>, Zeroizing<Vec<u8>>, String) {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    for (machine, host) in [("home-lab", "192.0.2.1"), ("office", "office.example")] {
        block_on(store.poc_enroll(enrollment(machine, host))).unwrap();
    }
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let code = store.server_list().unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    (store, words, code)
}
fn body(code: &str) -> Body {
    decode(code).unwrap().body
}
fn input(result: Result<Store<MemoryStorage>, Failure>) -> String {
    match result {
        Err(Failure::Input(why)) => why,
        Err(Failure::Refused(why)) => panic!("refused, not an input problem: {why}"),
        Ok(_) => panic!("restored"),
    }
}

#[test]
fn a_restored_vault_reaches_every_listed_server_on_its_original_keys_and_allocates_nothing() {
    let (store, words, code) = original();
    assert!(code.starts_with(PREFIX));
    let fresh = MemoryStorage::default();
    let restored = block_on(restore(fresh.clone(), &Fixed, pass(), words, &code)).unwrap();
    // The same after the next unlock: the journal alone carries the restore.
    let reopened = block_on(unlock(
        MemoryStorage::with_files(fresh.files()),
        &Fixed,
        pass(),
    ))
    .unwrap();
    for mut vault in [restored, reopened] {
        assert_eq!(vault.seed().unwrap().id(), store.seed().unwrap().id());
        assert!(vault.allocation().restored_from_import());
        assert_eq!(vault.allocation().entries(), store.allocation().entries());
        assert_eq!(
            vault.allocation().seed_backup(),
            Some(allocation::Completion::FullReentry),
            "the typed words are the re-entry, so no ceremony is owed"
        );
        assert!(!vault.allocation().seed_backup_owed());
        for machine in ["home-lab", "office"] {
            assert_eq!(vault.poc_target(machine), store.poc_target(machine));
            assert_eq!(
                vault.poc_public_keys(machine).unwrap(),
                store.poc_public_keys(machine).unwrap(),
                "{machine}: the same SSH client key and relay key"
            );
            let (_, pins) = crate::poc::targets::resolve(&vault, machine).unwrap();
            assert_eq!(
                crate::harness::PinSource::pin(&pins, machine).unwrap().0,
                store.poc_target(machine).unwrap().pin
            );
        }
        let view = vault.poc_targets_view();
        assert!(
            view.as_array()
                .unwrap()
                .iter()
                .all(|t| t["restored"] == true)
        );
        // `STA-22b`: a restored seed reaches what is listed and allocates nothing new.
        let before = vault.storage.files();
        let refused = block_on(vault.poc_enroll(enrollment("new-server", "192.0.2.9")));
        assert!(refused.unwrap_err().contains("restored"));
        assert_eq!(vault.storage.files(), before);
        // Work on a restored server needs no allocation: a session binds to it.
        block_on(vault.poc_bind("home-lab")).unwrap();
        // The exporter never writes a list its own import refuses, and the list round-trips.
        let again = vault.server_list().unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(body(&again).servers, body(&code).servers);
        assert!(checked(vault.seed().unwrap(), decode(&again).unwrap()).is_ok());
    }
}

#[test]
fn the_list_holds_no_secret_and_names_only_what_reconnecting_needs() {
    let (store, words, code) = original();
    let signed = URL_SAFE_NO_PAD
        .decode(code.strip_prefix(PREFIX).unwrap())
        .unwrap();
    let text = String::from_utf8(signed).unwrap();
    let seed = store.seed().unwrap();
    for secret in [
        String::from_utf8(words.to_vec()).unwrap(),
        hex::encode(seed.bytes()),
        hex::encode(seed.ssh_client_key(1, 0).unwrap().0),
        hex::encode(seed.relay_key(1, 0).unwrap().0),
    ] {
        assert!(!text.contains(&secret));
    }
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["body"]["version"], 1);
    assert_eq!(value["body"]["seed_id"], seed.id());
    let server = value["body"]["servers"][0].as_object().unwrap();
    let mut names: Vec<_> = server.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "allocation_index",
            "audience",
            "elevation",
            "host",
            "host_pins",
            "machine",
            "pin",
            "port",
            "profile",
            "relay",
            "state",
            "user"
        ]
    );
    // A connection field that later matches a held credential keeps the list in the vault.
    let (mut store, _, _) = original();
    store.hold_test_credential(b"office.example");
    assert!(store.server_list().is_err());
}

#[test]
fn wrong_words_and_foreign_or_edited_lists_are_refused_before_anything_is_written() {
    let (store, words, code) = original();
    let (other, other_words, other_code) = original();
    let seed = store.seed().unwrap();
    let phrase = String::from_utf8(words.to_vec()).unwrap();
    let edit = |change: &dyn Fn(&mut Body)| {
        let mut changed = body(&code);
        change(&mut changed);
        changed
    };
    // A list whose text was edited keeps its old check; one rebuilt with the right seed is
    // checked for what it says.
    let stale = |changed: Body| {
        let check = decode(&code).unwrap().check;
        let bytes = serde_json::to_vec(&Signed {
            body: changed,
            check,
        })
        .unwrap();
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    };
    let eleven = phrase.rsplit_once(' ').unwrap().0.to_string();
    let misspelt = phrase.replacen(' ', "x ", 1);
    let reordered = {
        let mut list: Vec<&str> = phrase.split(' ').collect();
        list.swap(0, 11);
        // A swap of two different words fails the checksum 15 times in 16; equal words or a
        // lucky checksum would make this case a different phrase, which is refused as one.
        list.join(" ")
    };
    let tombstoned = {
        let mut changed = body(&code);
        changed.servers[0].state = ServerState::Retired;
        encode(seed, changed)
    };
    let cases: Vec<(String, String, &str)> = vec![
        (eleven, code.clone(), "twelve words. You entered 11"),
        (misspelt, code.clone(), "Word 1 is not a recovery word"),
        (
            phrase.to_uppercase(),
            code.clone(),
            "Word 1 is not a recovery word",
        ),
        (phrase.clone(), String::new(), NO_LIST),
        (phrase.clone(), "farseed-pair-v1:abc".into(), NOT_A_LIST),
        (phrase.clone(), format!("{PREFIX}not base64!"), NOT_A_LIST),
        (phrase.clone(), format!("{code}="), NOT_A_LIST),
        (phrase.clone(), other_code.clone(), OTHER_PHRASE),
        (
            String::from_utf8(other_words.to_vec()).unwrap(),
            code.clone(),
            OTHER_PHRASE,
        ),
        (
            phrase.clone(),
            stale(edit(&|b| b.servers[0].host = "attacker.example".into())),
            CHANGED,
        ),
        (
            phrase.clone(),
            stale(edit(&|b| {
                b.servers[1].pin = b.servers[0].pin.replace('B', "C")
            })),
            CHANGED,
        ),
        (
            phrase.clone(),
            stale(edit(&|b| b.servers.truncate(1))),
            CHANGED,
        ),
        (
            phrase.clone(),
            encode(other.seed().unwrap(), body(&code)),
            CHANGED,
        ),
        (
            phrase.clone(),
            encode(seed, edit(&|b| b.servers[1].machine = "home-lab".into())),
            INCONSISTENT,
        ),
        (
            phrase.clone(),
            encode(seed, edit(&|b| b.servers[1].allocation_index = 0)),
            INCONSISTENT,
        ),
        (
            phrase.clone(),
            encode(seed, edit(&|b| b.servers[1].allocation_index = 7)),
            INCONSISTENT,
        ),
        (
            phrase.clone(),
            encode(seed, edit(&|b| b.servers[0].host = "not a host".into())),
            INCONSISTENT,
        ),
        (phrase.clone(), tombstoned, INCONSISTENT),
    ];
    for (typed, list, expected) in cases {
        let storage = MemoryStorage::default();
        let mut local = Local::new(storage.clone(), Fixed);
        assert_eq!(block_on(local.open())["state"], "none");
        let typed = Zeroizing::new(typed.into_bytes());
        let report = block_on(local.restore(pass(), typed, &list));
        assert_eq!(report["state"], "none", "{expected}: still no store");
        assert!(
            report["error"].as_str().unwrap().contains(expected),
            "{expected}: {report}"
        );
        assert!(storage.files().is_empty(), "{expected}: nothing written");
        assert_eq!(
            storage.memory().log,
            ["list"],
            "{expected}: only the first look"
        );
    }
    if Seed::import(&reordered).is_err() {
        let typed = Zeroizing::new(reordered.into_bytes());
        let why = input(block_on(restore(
            MemoryStorage::default(),
            &Fixed,
            pass(),
            typed,
            &code,
        )));
        assert!(why.contains("wrong or out of order"), "{why}");
    }
    // After every refusal the same place still takes a fresh vault or the right restore.
    let storage = MemoryStorage::default();
    let mut local = Local::new(storage, Fixed);
    block_on(local.open());
    let report = block_on(local.restore(pass(), Zeroizing::new(b"one two".to_vec()), &code));
    assert_eq!(report["state"], "none");
    let report = block_on(local.restore(pass(), words, &code));
    assert_eq!(report["state"], "unlocked", "{report}");
    assert_eq!(report["restored"], true);
    assert_eq!(report["seed_backup_stage"], "inactive");
    assert_eq!(report["seed_backup_owed"], false);
    assert_eq!(report["poc_targets"].as_array().unwrap().len(), 2);
    assert!(local.seed_backup_display().is_null());
    // A vault that exists is never restored over.
    let report = block_on(local.restore(pass(), Zeroizing::new(Vec::new()), &code));
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("only where there is none")
    );
}

#[test]
fn only_a_certificate_route_or_a_rental_needs_the_later_list_version() {
    let (_, _, code) = original();
    assert_eq!(body(&code).version, 1);
    let plain: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&code[PREFIX.len()..]).unwrap()).unwrap();
    assert!(!plain.to_string().contains("rental"));
    let (mut certificate, mut rental) = (plain.clone(), plain);
    certificate["body"]["servers"][0]["host_pins"]["pins"][0]["route"] =
        json!("attest_certificate");
    rental["body"]["servers"][0]["rental"] = json!({"provider":"provisiond",
        "origin":"https://provider.example.invalid","vendor_id":"id"});
    for half in ["provider", "origin", "vendor_id"] {
        let mut value = rental.clone();
        value["body"]["version"] = json!(10);
        let row = &mut value["body"]["servers"][0]["rental"];
        row.as_object_mut().unwrap().remove(half);
        let code = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(value.to_string()));
        assert!(decode(&code).is_err(), "without {half}");
    }
    for mut value in [certificate, rental] {
        for (number, accepted) in [(1, false), (10, true)] {
            value["body"]["version"] = json!(number);
            let code = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(value.to_string()));
            assert_eq!(decode(&code).is_ok(), accepted, "version {number}");
        }
    }
}

#[test]
fn a_listed_rental_names_a_canonical_origin_and_a_machine_id() {
    let (store, words, code) = original();
    let restored = |origin: &str, vendor_id: &str| {
        let mut body = body(&code);
        body.version = CERTIFICATE_VERSION;
        body.servers[0].rental = Some(Rental {
            provider: RentalProvider::Provisiond,
            origin: origin.into(),
            vendor_id: vendor_id.into(),
        });
        let code = encode(store.seed().unwrap(), body);
        let made = restore(
            MemoryStorage::default(),
            &Fixed,
            pass(),
            words.clone(),
            &code,
        );
        block_on(made).is_ok()
    };
    let (origin, id) = (
        "https://provider.example.invalid",
        "00000000-0000-4000-8000-000000000002",
    );
    assert!(restored(origin, id));
    assert!(!restored("https://provider.example.invalid/", id));
    assert!(!restored("http://provider.example.invalid", id));
    assert!(!restored(origin, "../machines"));
}

#[test]
fn a_retired_server_is_listed_and_not_restored() {
    let (mut store, words, _) = original();
    let retired = store.poc_targets["office"].listed().1.clone();
    block_on(store.fail_unsent(retired)).unwrap();
    let list = store.server_list().unwrap();
    assert_eq!(list["servers"][1]["state"], "retired");
    let restored = block_on(restore(
        MemoryStorage::default(),
        &Fixed,
        pass(),
        words,
        list["code"].as_str().unwrap(),
    ))
    .unwrap();
    assert!(restored.poc_target("home-lab").is_some());
    assert!(restored.poc_target("office").is_none());
    assert_eq!(
        restored.allocation().entries(),
        store.allocation().entries()
    );
    // A list whose every server is retired would restore a vault that reaches nothing.
    let last = store.poc_targets["home-lab"].listed().1.clone();
    block_on(store.fail_unsent(last)).unwrap();
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let storage = MemoryStorage::default();
    let code = store.server_list().unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let why = input(block_on(restore(
        storage.clone(),
        &Fixed,
        pass(),
        words,
        &code,
    )));
    assert!(why.contains("no server left to restore"));
    assert!(storage.files().is_empty());
}

fn fingerprint(byte: u8) -> String {
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode([byte; 32]);
    format!("SHA256:{encoded}")
}
/// A dispatched reset of a dedicated server into its rescue system, which ends its installation.
fn reinstall(store: &mut Store<MemoryStorage>, machine: &str) {
    use crate::pins::{Event as Seen, System};
    let machine = machine.to_string();
    for event in [
        Seen::Reset {
            machine: machine.clone(),
            into: System::Rescue,
        },
        Seen::Reinstall { machine },
    ] {
        block_on(store.observe_host_pin(event)).unwrap();
    }
}
fn again(store: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let list = store.server_list().unwrap();
    let code = list["code"].as_str().unwrap();
    let storage = MemoryStorage::default();
    block_on(restore(storage.clone(), &Fixed, pass(), words, code)).unwrap();
    // As the next unlock finds it: the journal alone carries what the restore read.
    block_on(unlock(
        MemoryStorage::with_files(storage.files()),
        &Fixed,
        pass(),
    ))
    .unwrap()
}

#[test]
fn a_restore_never_brings_back_a_key_a_reinstall_retired() {
    let (mut store, _, _) = original();
    reinstall(&mut store, "home-lab");
    let retired = store.poc_target("home-lab").unwrap().pin.clone();
    let first = again(&store);
    let second = again(&first);
    for mut vault in [store, first, second] {
        let resolves = |vault: &Store<MemoryStorage>, name: &str| {
            crate::poc::targets::resolve(vault, name).is_ok()
        };
        assert!(!resolves(&vault, "home-lab"));
        assert!(resolves(&vault, "office"));
        let admitted = |vault: &mut Store<MemoryStorage>, key: &str| {
            let system = crate::pins::System::Installed;
            block_on(vault.check_host_key("home-lab", system, key)).is_ok()
        };
        assert!(!admitted(&mut vault, &retired));
        // No pairing code does: not with the retired key, a new address or a new key.
        for pin in [retired.clone(), fingerprint(6)] {
            let mut target = vault.poc_target("home-lab").unwrap().clone();
            (target.host, target.pin) = ("192.0.2.50".into(), pin);
            let _ = block_on(vault.repair(target));
            assert!(!resolves(&vault, "home-lab"));
        }
        // The keys the reinstall itself read do, and never the retired one among them.
        block_on(vault.observe_host_pin(read_at_reinstall(std::slice::from_ref(&retired))))
            .unwrap();
        assert!(!resolves(&vault, "home-lab"));
        block_on(vault.observe_host_pin(read_at_reinstall(&[fingerprint(6)]))).unwrap();
        let next = again(&vault);
        for mut vault in [vault, next] {
            assert!(resolves(&vault, "home-lab"));
            assert!(admitted(&mut vault, &fingerprint(6)));
            assert!(!admitted(&mut vault, &retired));
        }
    }
}

/// The new installed keys as the reinstall's own job read them.
fn read_at_reinstall(keys: &[String]) -> crate::pins::Event {
    crate::pins::Event::ReadyToReset {
        machine: "home-lab".into(),
        keys: keys.to_vec(),
    }
}

/// The saved server names a key it is held to: after a reinstall's new keys are recorded, its
/// next contact, its server list and a vault restored from it all use them.
#[test]
fn a_reinstalls_new_keys_are_the_saved_ones_here_and_in_a_restored_vault() {
    let introduction = |store: &Store<MemoryStorage>, keys: &[String]| {
        let identity = store.poc_targets["home-lab"].machine_identity();
        crate::pins::Event::Attest {
            machine: "home-lab".into(),
            per: crate::pins::Per::Machine,
            keys: keys.to_vec(),
            author: store.planted_sender(identity).unwrap(),
        }
    };
    let new = [fingerprint(6), fingerprint(7), fingerprint(8)];
    for introduced in [false, true] {
        let (mut store, _, _) = original();
        let before = store.poc_target("home-lab").unwrap().clone();
        reinstall(&mut store, "home-lab");
        let event = if introduced {
            introduction(&store, &new)
        } else {
            read_at_reinstall(&new)
        };
        block_on(store.observe_host_pin(event)).unwrap();
        let reopened = block_on(unlock(
            MemoryStorage::with_files(store.storage.files()),
            &Fixed,
            pass(),
        ));
        let (first, second) = (again(&store), again(&again(&store)));
        for mut vault in [store, reopened.unwrap(), first, second] {
            crate::poc::targets::resolve(&vault, "home-lab").unwrap();
            let expected = TargetRecord {
                pin: new[0].clone(),
                ..before.clone()
            };
            assert_eq!(vault.poc_target("home-lab"), Some(&expected));
            let system = crate::pins::System::Installed;
            for key in &new {
                block_on(vault.check_host_key("home-lab", system, key)).unwrap();
            }
            let old = vault.check_host_key("home-lab", system, &before.pin);
            assert!(block_on(old).is_err());
        }
    }
}

#[test]
fn a_new_pairing_is_the_operators_word_and_no_reinstall() {
    let (mut store, _, _) = original();
    let first = store.poc_target("home-lab").unwrap().clone();
    // The server's key changed twice with no dispatched reinstall, and back: nothing is retired.
    for pin in [fingerprint(6), first.pin.clone(), fingerprint(6)] {
        let target = TargetRecord {
            pin,
            ..first.clone()
        };
        block_on(store.repair(target.clone())).unwrap();
        for vault in [&store, &again(&store)] {
            crate::poc::targets::resolve(vault, "home-lab").unwrap();
            assert_eq!(vault.poc_target("home-lab"), Some(&target));
        }
    }
    // A dispatched reinstall ends every key this installation was paired with.
    reinstall(&mut store, "home-lab");
    for pin in [fingerprint(6), first.pin.clone()] {
        block_on(store.observe_host_pin(read_at_reinstall(&[pin]))).unwrap();
        assert!(crate::poc::targets::resolve(&store, "home-lab").is_err());
    }
}

/// `STA-22b`: an import killed at any storage operation reopens as no store or refused, never
/// as a store that allocates and never as one holding a freshly generated seed.
#[test]
fn a_restore_killed_at_any_storage_operation_never_opens_as_another_vault() {
    let (store, words, code) = original();
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    for at in 1.. {
        let storage = MemoryStorage::default();
        storage.fault(Fault::Die(at));
        let result = block_on(restore(
            storage.clone(),
            &Fixed,
            pass(),
            words.clone(),
            &code,
        ));
        let files = storage.files();
        let mut local = Local::new(MemoryStorage::with_files(files.clone()), Fixed);
        let state = block_on(local.open())["state"]
            .as_str()
            .unwrap()
            .to_string();
        *outcomes.entry(state.clone()).or_default() += 1;
        match state.as_str() {
            "none" => assert!(files.keys().all(|name| name == STAGING), "op {at}"),
            "refused" => assert!(!files.contains_key(ENVELOPE), "op {at}"),
            _ => {
                // An envelope exists only once every record does.
                assert_eq!(state, "locked", "op {at}");
                let report = block_on(local.unlock(pass()));
                assert_eq!(report["restored"], true, "op {at}: {report}");
                let vault = local.store().unwrap();
                assert_eq!(vault.seed().unwrap().id(), store.seed().unwrap().id());
                assert_eq!(vault.poc_targets.len(), 2, "op {at}");
                assert!(block_on(vault.allocate(Family::Machines)).is_err());
            }
        }
        if result.is_ok() {
            break;
        }
    }
    assert!(
        outcomes["none"] >= 1 && outcomes["refused"] >= 1,
        "{outcomes:?}"
    );
    // Only the restore that was not killed leaves an envelope.
    assert_eq!(outcomes["locked"], 1, "{outcomes:?}");

    // A live worker can explain the same failure immediately after the first record lands.
    let storage = MemoryStorage::default();
    storage.fault(Fault::Fail(5));
    assert!(matches!(
        block_on(restore(storage.clone(), &Fixed, pass(), words, &code)),
        Err(Failure::Refused(why)) if why == MISSING_ENVELOPE
    ));
    assert_eq!(block_on(probe(&storage)), Err(MISSING_ENVELOPE.into()));
}
