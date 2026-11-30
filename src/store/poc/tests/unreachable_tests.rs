use super::*;
use crate::poc::wait::UNREACHABLE;

/// The text an older build recorded when its five read attempts failed on the connection.
const OLD_PAUSE: &str = "The machine or connection could not be reached. Resume will check again without running the command twice.";

fn eligible(store: &Store<MemoryStorage>, id: &str) -> bool {
    store.eligible_tasks().iter().any(|task| task.id == id)
}

/// A task with a recorded command whose job the machine has, sent once.
fn pending_command() -> (Fixture, Task, String, String) {
    let (f, task, session) = Fixture::new();
    let proposed = proposal(&mut f.store.borrow_mut(), &task);
    append(&mut f.store.borrow_mut(), &proposed, &session);
    let pending = f.task(&task.id);
    let job = pending.pending.as_ref().unwrap().job.clone();
    f.remote.borrow_mut().sends.insert(job.clone(), 1);
    (f, task, session, job)
}

#[test]
fn poc_unreachable_read_waits_with_two_records_and_no_request() {
    let (mut f, task, session, job) = pending_command();
    f.unreachable = true;
    let pending = f.task(&task.id).pending;
    let mut model = Script::default();
    for _ in 0..3 {
        let before = f.task(&task.id).revision;
        let waited = block_on(run::resume(&mut f, &mut model, &task.id, &session)).unwrap();
        // One Inspect and one Wait per attempt, nothing else.
        assert_eq!(waited.revision, before + 2);
        assert_eq!(waited.status, Status::Waiting);
        assert_eq!(waited.pause_reason.as_deref(), Some(UNREACHABLE));
        assert_eq!(waited.pending, pending);
        assert!(waited.completed.is_empty());
        assert_eq!(f.store.borrow().poc_task(&task.id).unwrap(), waited);
        // The automatic wake reads it again; nothing was asked of the model or run again.
        assert!(eligible(&f.store.borrow(), &task.id));
        assert!(model.seen.is_empty());
        assert_eq!(model.readied, 0);
        assert_eq!(f.remote.borrow().sends[&job], 1);
        assert!(f.remote.borrow().reads.is_empty());
    }
    // A reopened store (a new worker) still waits, and its first wake reads again.
    let session = f.reload();
    assert_eq!(f.task(&task.id).pause_reason.as_deref(), Some(UNREACHABLE));
    assert!(eligible(&f.store.borrow(), &task.id));

    // The machine answers: the result settles and only then is the next request sent.
    f.unreachable = false;
    let proposed = f.task(&task.id);
    let finished = record(&proposed, Some(0), "service active");
    f.remote.borrow_mut().records.insert(job.clone(), finished);
    let settled = block_on(run::drive(&mut f, &mut model, &task.id, &session)).unwrap();
    assert!(settled.pending.is_none());
    assert_eq!(settled.completed.len(), 1);
    // The scripted model has no further call, so the task pauses after that one request.
    assert_eq!(settled.status, Status::Paused);
    assert_eq!(model.seen.len(), 1);
    assert_eq!(model.seen[0].len(), 1);
    assert_eq!(f.remote.borrow().sends[&job], 1);
}

#[test]
fn poc_only_the_exact_unreachable_reason_waits_for_the_automatic_wake() {
    let (f, task, _, _) = pending_command();
    let current = f.task(&task.id);
    let mut store = f.store.borrow_mut();
    let waiting = change(
        &mut store,
        &current,
        Change::Wait {
            why: UNREACHABLE.into(),
            running: true,
        },
    );
    assert_eq!(waiting.status, Status::Waiting);
    assert!(eligible(&store, &task.id));
    // Any other text marked running waits too, but no automatic wake reads it.
    let other = change(
        &mut store,
        &waiting,
        Change::Wait {
            why: "Can't reach the machine.".into(),
            running: true,
        },
    );
    assert_eq!(other.status, Status::Waiting);
    assert!(!eligible(&store, &task.id));
    // The reason alone, without running, is an ordinary pause.
    let paused = change(
        &mut store,
        &other,
        Change::Wait {
            why: UNREACHABLE.into(),
            running: false,
        },
    );
    assert_eq!(paused.status, Status::Paused);
    assert!(!eligible(&store, &task.id));
}

#[test]
fn poc_old_unreachable_pause_replays_as_a_pause_and_the_new_wait_as_a_wait() {
    // An older build paused after its five failed attempts: replayed, it stays a pause until Resume.
    let (f, task, _, _) = pending_command();
    let current = f.task(&task.id);
    let old = {
        let mut store = f.store.borrow_mut();
        change(
            &mut store,
            &current,
            Change::Wait {
                why: OLD_PAUSE.into(),
                running: false,
            },
        )
    };
    let replayed = reopen(&f.store.borrow());
    assert_eq!(replayed.poc_task(&task.id).unwrap(), old);
    assert_eq!(old.status, Status::Paused);
    assert_eq!(old.pause_reason.as_deref(), Some(OLD_PAUSE));
    assert!(!eligible(&replayed, &task.id));

    // The candidate's wait replays to the same waiting task, which the wake reads again.
    let (f, task, _, _) = pending_command();
    let current = f.task(&task.id);
    let waiting = {
        let mut store = f.store.borrow_mut();
        change(
            &mut store,
            &current,
            Change::Wait {
                why: UNREACHABLE.into(),
                running: true,
            },
        )
    };
    let replayed = reopen(&f.store.borrow());
    assert_eq!(replayed.poc_task(&task.id).unwrap(), waiting);
    assert!(eligible(&replayed, &task.id));
}
