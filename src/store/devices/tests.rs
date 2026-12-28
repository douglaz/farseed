use super::*;
use crate::jobs::Elevation;
use crate::poc::completion::Read;
use crate::store::Fault;
use crate::store::poc_targets::Enrollment;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"device keys test passphrase".to_vec())
}
fn pin(byte: u8) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode([byte; 32])
    )
}
fn target(host: &str, byte: u8) -> TargetRecord {
    TargetRecord {
        machine: "machine-a".into(),
        relay: "wss://relay.invalid/".into(),
        profile: "v1".into(),
        host: host.into(),
        port: 22,
        user: "farseed".into(),
        elevation: Elevation::SudoNoninteractive,
        pin: pin(byte),
    }
}
fn paired() -> Store<MemoryStorage> {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    block_on(store.poc_enroll(Enrollment {
        target: target("192.0.2.1", 3),
        approve_existing: true,
        class_answer: Some(crate::dispatch::ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }))
    .unwrap();
    store
}
fn reopen(store: &Store<MemoryStorage>) -> Result<Store<MemoryStorage>, String> {
    block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        pass(),
    ))
}
/// A key list read just now with no tagged line.
fn clean() -> Listing {
    crate::poc::devices::parse(
        b"farseed-access untagged 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nfarseed-access end 0\n",
    )
    .unwrap()
}
/// The public key a live utility session signs in with.
fn signs_with(store: &Store<MemoryStorage>, session: &str) -> PublicKey {
    let session = store.live_probe_session(session).unwrap();
    let key = session.client_key("machine-a").unwrap().public_key();
    PublicKey::from_bytes(&key)
}

#[test]
fn a_repair_replaces_only_the_connection_and_survives_a_reload() {
    let mut store = paired();
    let keys = store.poc_public_keys("machine-a").unwrap();
    block_on(store.repair(target("192.0.2.7", 4))).unwrap();
    for vault in [&store, &reopen(&store).unwrap()] {
        assert_eq!(vault.poc_target("machine-a"), Some(&target("192.0.2.7", 4)));
        assert_eq!(
            vault.poc_public_keys("machine-a").unwrap(),
            keys,
            "the same keys"
        );
        let check = |byte| {
            let system = crate::pins::System::Installed;
            vault.host_pins().check("machine-a", system, &pin(byte))
        };
        assert_eq!(check(3), Err(crate::pins::Halt::Mismatch));
        assert_eq!(check(4), Ok(()));
        crate::poc::targets::resolve(vault, "machine-a").unwrap();
    }
    // The same code again changes nothing, and another login is a new server.
    assert!(block_on(store.repair(target("192.0.2.7", 4))).is_err());
    let mut other = target("192.0.2.7", 5);
    other.user = "root".into();
    assert!(block_on(store.repair(other)).is_err());
    let mut unknown = target("192.0.2.7", 5);
    unknown.machine = "machine-z".into();
    assert!(block_on(store.repair(unknown)).is_err());
}

/// Everything the pin model can be told of a server's own keys.
fn managing(store: &Store<MemoryStorage>) -> Vec<crate::pins::Event> {
    use crate::pins::{Event as Seen, Per, System};
    let machine = || "machine-a".to_string();
    let keys = vec![pin(5), pin(6), pin(7)];
    let author = store
        .planted_sender(store.poc_targets["machine-a"].machine_identity())
        .unwrap();
    vec![
        Seen::Published {
            machine: machine(),
            per: Per::Machine,
            keys: keys.clone(),
        },
        Seen::Attest {
            machine: machine(),
            per: Per::Machine,
            keys: keys.clone(),
            author,
        },
        Seen::ReadyToReset {
            machine: machine(),
            keys: keys.clone(),
        },
        Seen::RescueLast {
            machine: machine(),
            keys: Some(keys),
        },
        Seen::Reset {
            machine: machine(),
            into: System::Rescue,
        },
        Seen::Reset {
            machine: machine(),
            into: System::Installed,
        },
        Seen::Reinstall { machine: machine() },
    ]
}

/// `CHN-R7`, `ARC-43`: once anything but its operator's pairing has spoken for a server's keys, a
/// pairing code changes none of them, now, after a reload, or in a restored vault.
#[test]
fn a_repair_never_replaces_the_keys_of_a_server_the_pin_model_manages() {
    use crate::pins::System;
    for at in 0..managing(&paired()).len() {
        let mut store = paired();
        let event = managing(&store).swap_remove(at);
        block_on(store.observe_host_pin(event.clone())).unwrap();
        for mut vault in [reopen(&store).unwrap(), store] {
            let before = vault.host_pins().clone();
            let saved = vault.poc_target("machine-a").unwrap().clone();
            // Another key, or the saved one at another address.
            for byte in [4, 5, 3] {
                let why = block_on(vault.repair(target("192.0.2.7", byte))).unwrap_err();
                assert_eq!(why, MANAGED_KEYS, "{event:?}");
            }
            // As an earlier build journaled one: it opens, and the keys are the same.
            block_on(vault.commit(&Event::Devices(Record::Repair {
                machine: "machine-a".into(),
                previous: pin(3),
                target: target("192.0.2.7", 4),
            })))
            .unwrap();
            let reopened = reopen(&vault).unwrap();
            assert!(!before.durably_differs(reopened.host_pins()), "{event:?}");
            assert_eq!(reopened.poc_target("machine-a"), Some(&saved), "{event:?}");
            for byte in 3..=7 {
                let check = |book: &crate::pins::Book| {
                    book.check("machine-a", System::Installed, &pin(byte))
                };
                assert_eq!(check(reopened.host_pins()), check(&before), "{event:?}");
            }
        }
    }
    // One that only its operator ever paired is paired again side by side, again and again.
    let mut store = paired();
    for byte in [4, 3, 5] {
        block_on(store.repair(target("192.0.2.7", byte))).unwrap();
        store = reopen(&store).unwrap();
        crate::poc::targets::resolve(&store, "machine-a").unwrap();
    }
}

#[test]
fn a_repair_waits_for_open_work_on_the_server() {
    let mut store = paired();
    let session = block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap();
    assert_eq!(
        block_on(store.repair(target("192.0.2.7", 4))).unwrap_err(),
        BUSY
    );
    store.probe_close(&session);
    block_on(store.repair(target("192.0.2.7", 4))).unwrap();
}

#[test]
fn a_repair_that_does_not_follow_the_saved_pin_does_not_open() {
    let mut store = paired();
    block_on(store.commit(&Event::Devices(Record::Repair {
        machine: "machine-a".into(),
        previous: pin(9),
        target: target("192.0.2.7", 4),
    })))
    .unwrap();
    assert!(
        reopen(&store)
            .err()
            .unwrap()
            .contains("a re-pair does not follow the saved pin")
    );
}

#[test]
fn a_rotation_proves_the_new_key_before_it_switches_and_lists_it_for_a_restore() {
    let mut store = paired();
    let old = store
        .client_public_key(&store.active_identity("machine-a").unwrap())
        .unwrap();
    let (label, new) = block_on(store.rotate_begin("machine-a", &clean())).unwrap();
    assert_eq!(label, store.device_label().unwrap());
    assert_ne!(new, old);
    assert_eq!(
        store.rotation("machine-a"),
        Some((old.clone(), new.clone(), false))
    );
    // The new line is added with the old key; the proof signs in with the new one.
    let add = Access::Add {
        label: label.clone(),
        key: new.clone(),
    };
    let session = block_on(store.access_open("machine-a", add, false)).unwrap();
    assert_eq!(signs_with(&store, &session), old);
    store.probe_close(&session);
    let session = block_on(store.access_open("machine-a", Access::Read, true)).unwrap();
    assert_eq!(signs_with(&store, &session), new);
    store.probe_close(&session);
    // Nothing else changes how the server is reached while a rotation is under way.
    assert!(block_on(store.rotate_begin("machine-a", &clean())).is_err());
    assert!(block_on(store.repair(target("192.0.2.7", 4))).is_err());

    block_on(store.rotate_settle(
        "machine-a",
        Record::RotateSwitch {
            machine: "machine-a".into(),
        },
    ))
    .unwrap();
    // Switched: every session signs in with the new key, before and after a reload.
    let mut store = reopen(&store).unwrap();
    let session = block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap();
    assert_eq!(signs_with(&store, &session), new);
    store.probe_close(&session);
    // The old key stays at hand until its lines are gone, in case the server lost the new one's.
    let back = Access::Add {
        label: label.clone(),
        key: new.clone(),
    };
    let records = store.next;
    let session = block_on(store.access_open("machine-a", back.clone(), true)).unwrap();
    assert_eq!(store.next, records + 1, "recorded before it is sent");
    assert_eq!(signs_with(&store, &session), old);
    let live = store.live_probe_session(&session).unwrap();
    assert_eq!(
        store.probe_command(&live, 0).unwrap(),
        crate::jobs::fixed_read(&back.put_back_command().unwrap(), Elevation::None)
    );
    store.probe_close(&session);
    // The old key's lines go in a step that guards the key the session signs in with.
    let remove = Access::Remove {
        label: label.clone(),
        fingerprint: Some(old.fingerprint()),
    };
    let records = store.next;
    let session = block_on(store.access_open("machine-a", remove.clone(), false)).unwrap();
    assert_eq!(store.next, records + 1, "recorded before it is sent");
    let live = store.live_probe_session(&session).unwrap();
    assert_eq!(
        store.probe_command(&live, 0).unwrap(),
        crate::jobs::fixed_read(&remove.command_as(&new).unwrap(), Elevation::None)
    );
    store.probe_close(&session);
    assert!(
        block_on(store.rotate_settle(
            "machine-a",
            Record::RotateAbandon {
                machine: "machine-a".into()
            },
        ))
        .is_err(),
        "a switched rotation is finished, never given up"
    );
    block_on(store.rotate_settle(
        "machine-a",
        Record::RotateEnd {
            machine: "machine-a".into(),
        },
    ))
    .unwrap();
    assert_eq!(store.rotation("machine-a"), None);
    let keys = store.poc_public_keys("machine-a").unwrap();
    assert_eq!(keys["authorized_keys"], new.as_str());
    assert_eq!(
        keys["tagged"],
        format!("{} # farseed:{label}:{}", new.as_str(), new.fingerprint())
    );

    // The exported list names the new key, so a restore signs in with what the server holds.
    let words = Zeroizing::new(store.seed().unwrap().phrase().as_bytes().to_vec());
    let code = store.server_list().unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let mut restored = block_on(super::super::restore::restore(
        MemoryStorage::default(),
        &Fixed,
        pass(),
        words,
        &code,
    ))
    .unwrap();
    assert_eq!(restored.poc_public_keys("machine-a").unwrap(), keys);
    let session = block_on(restored.probe_open("machine-a", vec![Read::Vitals])).unwrap();
    assert_eq!(signs_with(&restored, &session), new);
    // A restored vault reaches what is listed and makes no new key.
    restored.probe_close(&session);
    assert_eq!(
        block_on(restored.rotate_begin("machine-a", &clean())).unwrap_err(),
        RESTORED
    );
}

#[test]
fn a_rotation_given_up_before_its_switch_keeps_the_old_key() {
    let mut store = paired();
    let old = store
        .client_public_key(&store.active_identity("machine-a").unwrap())
        .unwrap();
    block_on(store.rotate_begin("machine-a", &clean())).unwrap();
    assert!(
        block_on(store.rotate_settle(
            "machine-a",
            Record::RotateEnd {
                machine: "machine-a".into()
            },
        ))
        .is_err(),
        "a rotation ends only after its switch"
    );
    block_on(store.rotate_settle(
        "machine-a",
        Record::RotateAbandon {
            machine: "machine-a".into(),
        },
    ))
    .unwrap();
    let mut store = reopen(&store).unwrap();
    assert_eq!(store.rotation("machine-a"), None);
    let session = block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap();
    assert_eq!(signs_with(&store, &session), old);
    store.probe_close(&session);
    assert!(block_on(store.access_open("machine-a", Access::Read, true)).is_err());
    // A later rotation reserves another key again.
    block_on(store.rotate_begin("machine-a", &clean())).unwrap();
}

#[test]
fn a_rotation_whose_key_line_names_another_key_reserves_nothing() {
    let mut store = paired();
    let old = store
        .client_public_key(&store.active_identity("machine-a").unwrap())
        .unwrap();
    // The real read step on a real file where the old key's line carries another key's tag.
    let home = std::env::temp_dir().join(format!("farseed-preflight-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    let other = PublicKey::from_bytes(&[9; 32]);
    std::fs::write(
        home.join(".ssh/authorized_keys"),
        format!(
            "{} # farseed:laptop:{}\n",
            old.as_str(),
            other.fingerprint()
        ),
    )
    .unwrap();
    let output = std::process::Command::new("sh")
        .args(["-c", &Access::Read.command().unwrap()])
        .env("HOME", &home)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&home);
    let listing = crate::poc::devices::parse(&output.stdout).unwrap();
    let records = store.next;
    assert_eq!(
        block_on(store.rotate_begin("machine-a", &listing)).unwrap_err(),
        crate::poc::devices::MISTAGGED
    );
    // Nothing was reserved or written, so re-pairing is not blocked.
    assert_eq!(store.next, records);
    assert_eq!(store.rotation("machine-a"), None);
    block_on(store.repair(target("192.0.2.7", 4))).unwrap();
}

#[test]
fn a_revocation_never_waits_and_one_from_1_0_only_settles() {
    let mut store = paired();
    let record = |kind: &str, label: &str| -> Record {
        serde_json::from_value(
            serde_json::json!({"kind": kind, "machine": "machine-a", "label": label}),
        )
        .unwrap()
    };
    let (pending, done) = (
        record("revoke_pending", "laptop"),
        record("revoke_done", "laptop"),
    );
    // Nothing is queued: 1.0.0 would remove every line under the label on its own.
    let records = store.next;
    assert!(block_on(store.revocation(pending.clone())).is_err());
    // Removed at once: nothing waited, so nothing is written.
    block_on(store.revocation(done.clone())).unwrap();
    assert_eq!(store.next, records);
    // One saved by 1.0.0 is read and shown, and a removal read back settles it.
    block_on(store.commit(&Event::Devices(pending))).unwrap();
    let mut store = reopen(&store).unwrap();
    assert_eq!(store.revocations_view()["machine-a"], ["laptop"]);
    block_on(store.revocation(done.clone())).unwrap();
    let store = reopen(&store).unwrap();
    assert!(store.revocations_view().is_empty());
    let mut bad = paired();
    block_on(bad.commit(&Event::Devices(done))).unwrap();
    assert!(
        reopen(&bad)
            .err()
            .unwrap()
            .contains("a revocation was recorded out of order")
    );
}

#[test]
fn a_read_that_shows_no_line_under_a_label_settles_its_removal_from_1_0() {
    let mut store = paired();
    for label in ["laptop", "phone"] {
        let pending = serde_json::from_value(
            serde_json::json!({"kind": "revoke_pending", "machine": "machine-a", "label": label}),
        )
        .unwrap();
        block_on(store.commit(&Event::Devices(pending))).unwrap();
    }
    let mut store = reopen(&store).unwrap();
    // The server lists a line under `phone` only: `laptop` is settled, `phone` still shows.
    let phone = PublicKey::from_bytes(&[5; 32]);
    let listing = crate::poc::devices::parse(
        format!(
            "farseed-access untagged 0 {}\nfarseed-access tagged {} # farseed:phone:{}\nfarseed-access end 1\n",
            clean().untagged_sha256,
            phone.as_str(),
            phone.fingerprint()
        )
        .as_bytes(),
    )
    .unwrap();
    let none: [String; 0] = [];
    assert_eq!(
        block_on(store.revocations_settle("machine-a", &listing)),
        (true, none.to_vec())
    );
    assert_eq!(
        block_on(store.revocations_settle("machine-a", &listing)),
        (false, none.to_vec())
    );
    let mut store = reopen(&store).unwrap();
    assert_eq!(store.revocations_view()["machine-a"], ["phone"]);
    assert!(block_on(store.revocations_settle("machine-a", &clean())).0);
    assert!(reopen(&store).unwrap().revocations_view().is_empty());
}

#[test]
fn a_removal_that_cannot_be_recorded_leaves_the_others_settled_and_is_named() {
    let mut seeded = paired();
    for label in ["laptop", "phone"] {
        let pending = serde_json::from_value(
            serde_json::json!({"kind": "revoke_pending", "machine": "machine-a", "label": label}),
        )
        .unwrap();
        block_on(seeded.commit(&Event::Devices(pending))).unwrap();
    }
    // The storage operations one recorded settlement takes, counted on a copy whose read still
    // shows a line under `phone`.
    let phone = PublicKey::from_bytes(&[5; 32]);
    let listing = crate::poc::devices::parse(
        format!(
            "farseed-access untagged 0 {}\nfarseed-access tagged {} # farseed:phone:{}\nfarseed-access end 1\n",
            clean().untagged_sha256,
            phone.as_str(),
            phone.fingerprint()
        )
        .as_bytes(),
    )
    .unwrap();
    let mut measured = reopen(&seeded).unwrap();
    measured.storage.fault(Fault::Fail(usize::MAX));
    assert!(block_on(measured.revocations_settle("machine-a", &listing)).0);
    let one = measured.storage.memory().log.len();
    // The first append lands and the second fails at its first operation.
    let mut store = reopen(&seeded).unwrap();
    store.storage.fault(Fault::Fail(one + 1));
    let failed = vec!["phone".to_string()];
    assert_eq!(
        block_on(store.revocations_settle("machine-a", &clean())),
        (true, failed.clone())
    );
    assert_eq!(store.revocations_view()["machine-a"], ["phone"]);
    // The failed write stops every later append in this worker, a read's included: the note
    // says to reopen the vault first, unlike one for a vault that can still write.
    assert_eq!(
        store.unsettled_note(&failed).unwrap(),
        "This read found no line under phone, but the vault could not record that, so it is still listed. Lock the vault and unlock it again, then show devices to clear it."
    );
    assert!(
        reopen(&seeded)
            .unwrap()
            .unsettled_note(&failed)
            .unwrap()
            .ends_with("so it is still listed. Show devices again to clear it.")
    );
    assert_eq!(store.unsettled_note(&[]), None);
    assert_eq!(
        reopen(&store).unwrap().revocations_view()["machine-a"],
        ["phone"]
    );
}

#[test]
fn a_second_vault_saves_another_list_under_its_own_keys_and_asks_for_access() {
    let first = paired();
    let list = first.server_list().unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let mut second = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(second.seed_backup(allocation::Completion::Skipped)).unwrap();
    assert_eq!(
        block_on(second.adopt_servers(&list)).unwrap(),
        ["machine-a"]
    );
    assert!(
        block_on(second.adopt_servers(&list)).unwrap().is_empty(),
        "saved once"
    );
    assert_eq!(
        second.poc_target("machine-a"),
        first.poc_target("machine-a")
    );
    let theirs = first.poc_public_keys("machine-a").unwrap();
    let ours = second.poc_public_keys("machine-a").unwrap();
    assert_ne!(
        ours["authorized_keys"], theirs["authorized_keys"],
        "a key of its own"
    );
    assert_ne!(ours["relay_pubkey"], theirs["relay_pubkey"]);
    assert_ne!(
        second.device_label().unwrap(),
        first.device_label().unwrap(),
        "each vault has a name of its own"
    );

    let code = second.access_request("laptop").unwrap();
    let request = crate::poc::devices::request::parse(&code).unwrap();
    assert_eq!(request.label, "laptop");
    assert_eq!(request.relay_pubkey, ours["relay_pubkey"]);
    assert_eq!(request.servers[0].key.as_str(), ours["authorized_keys"]);
    // The first vault matches the request to the server it saved under the same address.
    let keys = request.matching(&first).unwrap();
    assert_eq!(
        keys,
        [("machine-a".to_string(), request.servers[0].key.clone())]
    );
    assert!(second.access_request("Laptop!").is_err());
    assert!(block_on(second.adopt_servers("farseed-servers-v1:edited")).is_err());
}

#[test]
fn a_read_through_a_linked_key_file_settles_a_removal_from_1_0() {
    use crate::poc::devices::Access;
    let mut store = paired();
    for label in ["laptop", "phone"] {
        let pending = serde_json::from_value(
            serde_json::json!({"kind": "revoke_pending", "machine": "machine-a", "label": label}),
        )
        .unwrap();
        block_on(store.commit(&Event::Devices(pending))).unwrap();
    }
    let mut store = reopen(&store).unwrap();
    // The server's `authorized_keys` is a link to a regular file elsewhere, which holds a line
    // under `phone` and none under `laptop`.
    let dir = std::env::temp_dir().join(format!("farseed-linked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".ssh")).unwrap();
    let (signer, phone) = (
        PublicKey::from_bytes(&[1; 32]),
        PublicKey::from_bytes(&[5; 32]),
    );
    let target = dir.join("keys");
    let held = format!(
        "{}\n{} # farseed:phone:{}\n",
        signer.as_str(),
        phone.as_str(),
        phone.fingerprint()
    );
    std::fs::write(&target, &held).unwrap();
    std::os::unix::fs::symlink(&target, dir.join(".ssh/authorized_keys")).unwrap();
    let step = |access: &Access| {
        std::process::Command::new("sh")
            .args(["-c", &access.command_as(&signer).unwrap()])
            .env("HOME", &dir)
            .output()
            .unwrap()
    };
    let read = step(&Access::Read);
    assert!(read.status.success(), "{read:?}");
    let listing = crate::poc::devices::parse(&read.stdout).unwrap();
    assert_eq!(
        block_on(store.revocations_settle("machine-a", &listing)),
        (true, Vec::new())
    );
    assert_eq!(
        reopen(&store).unwrap().revocations_view()["machine-a"],
        ["phone"]
    );
    // An edit still refuses the link and leaves its target as it was.
    let revoke = Access::Revoke {
        label: "phone".into(),
        keep: signer.clone(),
    };
    assert_eq!(step(&revoke).status.code(), Some(3));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), held);
    let _ = std::fs::remove_dir_all(&dir);
}
