use super::*;
use crate::jobs::Elevation;
use crate::poc::targets::TargetRecord;
use crate::store::poc_targets::Enrollment;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([9; 32]))
    }
}
fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"utility session test passphrase".to_vec())
}
fn target(machine: &str) -> TargetRecord {
    TargetRecord {
        machine: machine.into(),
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
    }
}
fn paired(machines: &[&str]) -> Store<MemoryStorage> {
    let mut store = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
    for machine in machines {
        block_on(store.poc_enroll(Enrollment {
            target: target(machine),
            approve_existing: true,
            class_answer: crate::dispatch::ClassAnswer::No,
            approve_maintained_access: true,
        }))
        .unwrap();
    }
    store
}
fn reopen(store: &Store<MemoryStorage>) -> Result<Store<MemoryStorage>, String> {
    block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        pass(),
    ))
}
fn open(store: &mut Store<MemoryStorage>, machine: &str) -> Rc<Session> {
    let session = block_on(store.probe_open(machine, vec![Read::Vitals])).unwrap();
    store.live_probe_session(&session).unwrap()
}

#[test]
fn a_health_session_needs_no_inference_approval_and_allocates_nothing() {
    let mut store = paired(&["machine-a"]);
    let allocation = store.allocation().export();
    let records = store.next;
    let session = open(&mut store, "machine-a");

    // One record, written before anything is sent, and it names no endpoint or approval.
    assert_eq!(store.next, records + 1);
    let record = serde_json::to_string(&Record::Open {
        session: session.identity.clone(),
        bound: BoundMachine {
            machine: "machine-a".into(),
            identity: store.dispatch.approved_entries["machine-a"]
                .approved
                .identity
                .clone(),
        },
        plan: Plan::Reads {
            reads: vec![Read::Vitals],
        },
    })
    .unwrap();
    assert!(!record.contains("inference"), "{record}");
    assert_eq!(store.allocation().export(), allocation);
    assert!(store.exposure_ledger.is_empty());
    assert!(store.sessions.is_empty());
    assert!(store.credit.sessions.is_empty());
    assert!(store.ai_keys.is_empty());

    // Nothing that starts or pays for model work accepts it.
    assert!(store.live_goal_session(&session.identity).is_err());
    assert!(store.session_configuration(&session.identity).is_err());
    assert!(block_on(store.enter_goal(&session.identity, "install a tool".into(), None)).is_err());
    assert!(store.goals.is_empty());
    assert!(store.inference.limits.borrow().is_empty());
}

#[test]
fn a_health_session_sends_only_the_reads_recorded_for_it() {
    let mut store = paired(&["machine-a"]);
    for refused in [
        vec![],
        vec![Read::Listeners],
        vec![
            Read::Vitals,
            Read::SignIn {
                url: "https://example.invalid/".into(),
            },
        ],
        vec![Read::Vitals, Read::Vitals, Read::Vitals],
    ] {
        assert!(block_on(store.probe_open("machine-a", refused)).is_err());
    }
    assert_eq!(store.utility_sessions_opened(), 0);

    let name = block_on(store.probe_open(
        "machine-a",
        vec![
            Read::Vitals,
            Read::UnitLog {
                service: crate::poc::completion::Unit::Hermes,
            },
        ],
    ))
    .unwrap();
    let session = store.live_probe_session(&name).unwrap();
    assert_eq!(
        store.probe_command(&session, 0).unwrap(),
        crate::jobs::fixed_read(&Read::Vitals.command(), Elevation::None)
    );
    assert_eq!(
        store.probe_command(&session, 1).unwrap(),
        "sudo -n sh -c 'journalctl -u hermes.service -n 200 --no-pager -o short-iso'"
    );
    assert!(store.probe_command(&session, 2).is_err());

    // The ordinary command path has no session for it, so no free text can be journaled.
    assert!(store.check_current_session(&session).is_err());
    assert!(
        store
            .check_connection_session_for("machine-a", None)
            .is_err()
    );
    assert!(store.commands.is_empty());
    assert!(store.dispatch.calls.is_empty());
}

#[test]
fn one_open_session_per_machine_and_the_goal_comes_first() {
    let mut store = paired(&["machine-a", "machine-b"]);
    let first = open(&mut store, "machine-a");
    assert_eq!(
        block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap_err(),
        "already bound"
    );
    // Another machine is another session.
    let other = open(&mut store, "machine-b");
    assert_ne!(first.identity, other.identity);

    // Starting a goal ends the read in flight and takes its key holding.
    let goal = block_on(store.poc_bind("machine-a")).unwrap();
    assert!(store.live_goal_session(&goal).is_ok());
    assert!(store.live_probe_session(&first.identity).is_err());
    assert!(store.check_probe_session(&first).is_err());
    assert!(store.probe_command(&first, 0).is_err());
    assert!(first.client_key("machine-a").is_none());
    assert_eq!(
        block_on(store.probe_open("machine-a", vec![Read::Vitals])).unwrap_err(),
        "already bound"
    );
    assert!(store.live_probe_session(&other.identity).is_ok());

    block_on(store.end_session(&goal)).unwrap();
    open(&mut store, "machine-a");
}

#[test]
fn a_closed_session_is_gone_and_only_the_latest_reading_is_kept() {
    let mut store = paired(&["machine-a"]);
    assert!(block_on(store.probe_open("machine-x", vec![Read::Vitals])).is_err());
    for (at, available) in [(100, 6_000_000), (160, 5_000_000)] {
        let session = open(&mut store, "machine-a");
        let observation = Read::Vitals.observe(
            0,
            &format!(
                "load 0.10\ncores 2\nmem_total 8000000\nmem_available {available}\nuptime 5\nboot 0123abcd-0123-4abc-8def-0123456789ab\ndisk 100 50\nunit hermes active enabled\nunit openclaw inactive disabled\nunit demo-harness inactive disabled\nend\n"
            ),
        );
        store.probe_close(
            &session.identity,
            Some(Reading::from_observation(at, &observation)),
        );
        assert!(store.live_probe_session(&session.identity).is_err());
        assert!(session.client_key("machine-a").is_none());
    }
    let view = store.health_view();
    assert_eq!(view.as_object().unwrap().len(), 1);
    assert_eq!(view["machine-a"]["checked_utc"], 160);
    assert_eq!(view["machine-a"]["state"], "read");
    assert_eq!(view["machine-a"]["mem_available"], 5_000_000);

    let session = open(&mut store, "machine-a");
    store.probe_close(
        &session.identity,
        Some(Reading::unreachable(200, Unreachable::HostKey)),
    );
    assert_eq!(
        store.health_view()["machine-a"],
        json!({"checked_utc":200,"state":"unreachable","reason":"host_key"})
    );
}

#[test]
fn a_reopened_store_has_no_open_health_session() {
    let mut store = paired(&["machine-a"]);
    let session = open(&mut store, "machine-a");
    let mut reopened = reopen(&store).unwrap();
    assert_eq!(reopened.utility_sessions_opened(), 1);
    assert!(reopened.live_probe_session(&session.identity).is_err());
    assert!(reopened.health_view().as_object().unwrap().is_empty());
    assert!(reopened.sessions.is_empty());
    open(&mut reopened, "machine-a");

    // A record for a machine this store never approved stops replay.
    let identity = store.dispatch.approved_entries["machine-a"]
        .approved
        .identity
        .clone();
    block_on(store.commit(&Event::Utility(Record::Open {
        session: "probe-forged".into(),
        bound: BoundMachine {
            machine: "machine-z".into(),
            identity,
        },
        plan: Plan::Reads {
            reads: vec![Read::Vitals],
        },
    })))
    .unwrap();
    assert!(
        reopen(&store)
            .err()
            .unwrap()
            .contains("utility session names no approved machine")
    );
}
