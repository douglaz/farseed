//! The host-pin journal: what is written, what an unlock rebuilds, and what a failed write leaves.
use super::*;
use crate::dispatch::typed_tests::{FixedKdf, fresh, reopen};
use crate::pins::{Event as Seen, Per};
use base64::Engine;

const MACHINE: &str = "fixture";

fn pin(byte: u8) -> String {
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode([byte; 32]);
    format!("SHA256:{encoded}")
}

fn keys(first: u8) -> Vec<String> {
    (first..first + 3).map(pin).collect()
}

fn installed(store: &Store<MemoryStorage>, key: u8) -> Result<(), Halt> {
    store
        .host_pins()
        .check(MACHINE, System::Installed, &pin(key))
}

fn shown(store: &mut Store<MemoryStorage>, system: System, key: u8) -> Result<(), Refused> {
    block_on(store.check_host_key(MACHINE, system, &pin(key)))
}

/// The author a seal from `machine` carries: its planted sender, derived from the seed.
fn author(store: &Store<MemoryStorage>, machine: &str) -> String {
    let identity = &store.dispatch.approved_entries[machine].approved.identity;
    let seed = store.seed().unwrap();
    let key = seed
        .attest_sender_key(identity.derivation_version, identity.index)
        .unwrap();
    hex::encode(key.public_key())
}

fn introduction(first: u8, author: String) -> Seen {
    Seen::Attest {
        machine: MACHINE.into(),
        per: Per::Machine,
        keys: keys(first),
        author,
    }
}

fn ready(first: u8) -> Seen {
    Seen::ReadyToReset {
        machine: MACHINE.into(),
        keys: keys(first),
    }
}

/// The last record as stored: its journal version and its event.
fn last_record(store: &Store<MemoryStorage>) -> Value {
    let number = store.next - 1;
    let mut reader = Store::new(
        store.storage.clone(),
        DataKey(store.key.0),
        store.id.clone(),
    );
    let files = store.storage.files();
    reader.previous = Address(Sha256::digest(&files[&(number - 1).to_string()]).into());
    let (_, plaintext) = reader
        .open_record(number, &files[&number.to_string()])
        .unwrap();
    serde_json::from_slice(&plaintext).unwrap()
}

#[test]
fn an_introduction_counts_once_and_only_from_the_machines_own_planted_sender() {
    let (storage, mut store, extra) = fresh();
    let records = store.next;
    // Another machine's sender, and nobody's: refused, and nothing is written.
    for wrong in [author(&store, "other"), "ab".repeat(32)] {
        block_on(store.observe_host_pin(introduction(1, wrong))).unwrap();
        assert_eq!(installed(&store, 1), Err(Halt::NoPin));
        assert_eq!(store.next, records);
    }
    let own = author(&store, MACHINE);
    block_on(store.observe_host_pin(introduction(1, own.clone()))).unwrap();
    assert_eq!(store.next, records + 1);
    assert_eq!(
        last_record(&store),
        json!({"journal_version": 6, "event": {"host_pin": {
            "seen": "attest", "machine": MACHINE, "keys": keys(1), "author": own,
        }}})
    );
    // Used: neither again now, nor in a new installation, nor after a reload.
    let mut store = reopen(&storage, extra);
    assert_eq!(installed(&store, 2), Ok(()));
    block_on(store.observe_host_pin(introduction(4, own.clone()))).unwrap();
    assert_eq!(store.next, records + 1);
    let reinstall = Seen::Reinstall {
        machine: MACHINE.into(),
    };
    block_on(store.observe_host_pin(reinstall)).unwrap();
    let mut store = reopen(store.storage(), extra);
    block_on(store.observe_host_pin(introduction(4, own))).unwrap();
    assert_eq!(store.next, records + 2);
    for key in [1, 4] {
        assert_eq!(installed(&store, key), Err(Halt::NoPin));
    }
}

#[test]
fn a_failed_append_admits_nothing_and_uses_nothing_up() {
    for at in 1..=3 {
        let (storage, mut store, extra) = fresh();
        let event = introduction(1, author(&store, MACHINE));
        storage.fault(Fault::Fail(at));
        assert!(block_on(store.observe_host_pin(event.clone())).is_err());
        assert_eq!(installed(&store, 1), Err(Halt::NoPin));
        let mut store = reopen(&storage, extra);
        assert_eq!(installed(&store, 1), Err(Halt::NoPin));
        block_on(store.observe_host_pin(event)).unwrap();
        assert_eq!(installed(&store, 1), Ok(()));
    }
}

#[test]
fn a_presented_key_is_never_learned() {
    let (_, mut store, _) = fresh();
    let records = store.next;
    for _ in 0..2 {
        assert_eq!(
            shown(&mut store, System::Installed, 9),
            Err(Refused::Halted(Halt::NoPin))
        );
    }
    assert_eq!(store.next, records);
    block_on(store.observe_host_pin(ready(1))).unwrap();
    for _ in 0..2 {
        assert_eq!(
            shown(&mut store, System::Installed, 9),
            Err(Refused::Halted(Halt::Mismatch))
        );
        assert_eq!(shown(&mut store, System::Installed, 2), Ok(()));
    }
    assert_eq!(store.next, records + 1, "a handshake writes no record");
    let unknown = block_on(store.check_host_key("unknown", System::Installed, &pin(1)));
    assert_eq!(unknown, Err(Refused::Halted(Halt::NoPin)));
}

/// Leaves the machine in its rescue system, with the reset into the installed one dispatched.
fn resetting(store: &mut Store<MemoryStorage>) {
    let machine = || MACHINE.to_string();
    let last = |keys| Seen::RescueLast {
        machine: machine(),
        keys,
    };
    let reset = |into| Seen::Reset {
        machine: machine(),
        into,
    };
    for event in [
        last(None),
        reset(System::Rescue),
        last(Some(keys(11))),
        ready(1),
        reset(System::Installed),
    ] {
        block_on(store.observe_host_pin(event)).unwrap();
    }
}

#[test]
fn the_expected_key_confirms_the_reset_once_and_ends_the_probe() {
    let (storage, mut store, extra) = fresh();
    resetting(&mut store);
    let mut store = reopen(&storage, extra);
    let records = store.next;
    assert_eq!(shown(&mut store, System::Rescue, 11), Ok(()));
    assert_eq!(store.next, records);
    assert_eq!(
        shown(&mut store, System::Rescue, 1),
        Err(Refused::Halted(Halt::ConfirmsReset))
    );
    assert_eq!(store.next, records + 1, "the confirmation is recorded");
    assert_eq!(
        last_record(&store)["event"]["host_pin"],
        json!({"seen": "connect_rescue", "machine": MACHINE, "keys": [pin(1)]})
    );
    // Confirmed already, here and after a reload: the same answer is now the error.
    for mut store in [reopen(store.storage(), extra), store] {
        assert_eq!(
            shown(&mut store, System::Rescue, 1),
            Err(Refused::Halted(Halt::Mismatch))
        );
        assert_eq!(installed(&store, 1), Ok(()));
    }
}

#[test]
fn a_confirmation_that_was_not_recorded_is_not_assumed() {
    let (storage, mut store, extra) = fresh();
    resetting(&mut store);
    storage.fault(Fault::Fail(3));
    assert!(matches!(
        shown(&mut store, System::Rescue, 1),
        Err(Refused::Journal(_))
    ));
    let mut store = reopen(&storage, extra);
    assert_eq!(
        shown(&mut store, System::Rescue, 1),
        Err(Refused::Halted(Halt::ConfirmsReset)),
        "the reset is still awaited"
    );
}

#[test]
fn an_older_reader_and_a_foreign_record_are_refused_unchanged() {
    let (storage, mut store, _) = fresh();
    let open = |files| {
        let pass = LocalPassphrase::new(b"fixture passphrase only".to_vec());
        block_on(unlock(MemoryStorage::with_files(files), &FixedKdf, pass)).map(|s| s.next)
    };
    block_on(store.observe_host_pin(ready(1))).unwrap();
    let files = storage.files();
    assert_eq!(open(files.clone()), Ok(store.next));
    let refusal = journal::as_reader_of(5, || open(files)).unwrap_err();
    assert!(refusal.contains(journal::NEWER), "{refusal}");

    // Format 6 brought the record, so no earlier wrapper is read as holding one.
    let mut record = last_record(&store);
    let decoded = |record: &Value| journal::decode(record.to_string().as_bytes());
    assert!(decoded(&record).is_ok());
    for version in [2, 4, 5] {
        record["journal_version"] = version.into();
        assert!(decoded(&record).is_err(), "{version}");
    }

    for (event, why) in [
        (
            Seen::Reinstall {
                machine: "nobody".into(),
            },
            "no approved machine",
        ),
        (
            Seen::ReadyToReset {
                machine: MACHINE.into(),
                keys: vec!["SHA256:short".into()],
            },
            "canonical SHA256",
        ),
    ] {
        let (storage, mut store, _) = fresh();
        block_on(store.commit(&Event::HostPin(event))).unwrap();
        let refusal = open(storage.files()).unwrap_err();
        assert!(refusal.contains(why), "{refusal}");
    }
}
