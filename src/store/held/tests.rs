use super::*;
use crate::jobs::Elevation;
use crate::poc::restore_points::point_name;
use crate::poc::targets::TargetRecord;
use crate::store::poc_targets::Enrollment;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"held tap test passphrase".to_vec())
}
fn paired() -> Store<MemoryStorage> {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    block_on(store.poc_enroll(Enrollment {
        target: TargetRecord {
            machine: "machine-a".into(),
            relay: "wss://relay.invalid/".into(),
            profile: "v1".into(),
            host: "192.0.2.1".into(),
            port: 22,
            user: "arch".into(),
            elevation: Elevation::SudoNoninteractive,
            pin: format!(
                "SHA256:{}",
                base64::engine::general_purpose::STANDARD_NO_PAD.encode([3; 32])
            ),
        },
        approve_existing: true,
        class_answer: Some(crate::dispatch::ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }))
    .unwrap();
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
fn save(number: u8) -> Tap {
    Tap::Step {
        machine: "machine-a".into(),
        step: Box::new(Step::Snapshot {
            name: point_name(1_800_000_000 + u64::from(number), [number; 4]),
            tools: vec![crate::poc::restore_points::shipped().remove(0)],
        }),
    }
}

#[test]
fn a_held_tap_survives_a_reload_and_is_released_once() {
    let mut store = paired();
    let id = block_on(store.hold(save(1))).unwrap();
    let mut store = reopen(&store);
    assert_eq!(store.held_view().len(), 1);
    assert_eq!(store.held_view()[0]["id"], id.as_str());
    assert_eq!(block_on(store.hold_release(&id)).unwrap(), save(1));
    assert_eq!(
        block_on(store.hold_release(&id)).unwrap_err(),
        NOT_HELD,
        "a released tap is never released again"
    );
    // The release was written before the tap was handed back: a reload holds nothing.
    let mut store = reopen(&store);
    assert!(store.held_view().is_empty());
    assert_eq!(block_on(store.hold_release(&id)).unwrap_err(), NOT_HELD);
}

#[test]
fn a_cancelled_tap_is_never_sent() {
    let mut store = paired();
    let id = block_on(store.hold(save(1))).unwrap();
    block_on(store.hold_cancel(&id)).unwrap();
    assert!(store.held_view().is_empty());
    let mut store = reopen(&store);
    assert_eq!(block_on(store.hold_release(&id)).unwrap_err(), NOT_HELD);
    assert_eq!(block_on(store.hold_cancel(&id)).unwrap_err(), NOT_HELD);
}

#[test]
fn only_a_changing_step_on_a_saved_machine_is_held_and_never_twice() {
    let mut store = paired();
    let list = Tap::Step {
        machine: "machine-a".into(),
        step: Box::new(Step::List),
    };
    assert!(block_on(store.hold(list)).is_err());
    let elsewhere = Tap::Step {
        machine: "machine-z".into(),
        step: Box::new(Step::Prune { keep: 5 }),
    };
    assert!(block_on(store.hold(elsewhere)).is_err());
    block_on(store.hold(save(1))).unwrap();
    assert!(block_on(store.hold(save(1))).is_err());
    // No requirements card is open, so there is nothing to answer.
    let answer = Tap::Requirements {
        session: "session-1".into(),
        machine: "machine-a".into(),
        candidate: 0,
        approve: true,
    };
    assert_eq!(
        block_on(store.hold(answer)).unwrap_err(),
        "stale proposal approval"
    );
    for number in 2..=u8::try_from(LIMIT).unwrap() {
        block_on(store.hold(save(number))).unwrap();
    }
    assert!(block_on(store.hold(save(99))).is_err());
    assert_eq!(store.held_view().len(), LIMIT);
}

#[test]
fn a_journal_that_settles_a_tap_twice_does_not_open() {
    let mut store = paired();
    let id = block_on(store.hold(save(1))).unwrap();
    block_on(store.hold_cancel(&id)).unwrap();
    block_on(store.commit(&Event::Held(Record::Release { id }))).unwrap();
    assert!(
        block_on(unlock(
            MemoryStorage::with_files(store.storage.files()),
            &Fixed,
            pass(),
        ))
        .err()
        .unwrap()
        .contains("a held tap was settled twice")
    );
}
