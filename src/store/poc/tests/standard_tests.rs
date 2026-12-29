use super::*;
use crate::poc::standard_setup::{HELP_REPLIES, ID};

/// A session whose goal is the standard setup of Codex and Antigravity, with nothing approved yet.
fn standard() -> (Fixture, Task, String) {
    setup_of(&["codex", "antigravity"])
}
fn setup_of(tools: &[&str]) -> (Fixture, Task, String) {
    setup_on(enrolled(), tools)
}
fn setup_on(mut store: Store<MemoryStorage>, tools: &[&str]) -> (Fixture, Task, String) {
    let session = store.sessions[0].identity.clone();
    let options = tools.iter().map(|id| ((*id).to_owned(), true)).collect();
    let goal = "Install Codex, Antigravity.".to_owned();
    for wrong in [vec![], vec![("bash".to_owned(), true)]] {
        let wrong = Some(wrong.into_iter().collect());
        assert!(
            block_on(store.enter_template_goal(
                &session,
                goal.clone(),
                None,
                Some(ID.into()),
                wrong,
                None
            ))
            .is_err(),
            "only shipped tools can be named"
        );
    }
    block_on(store.enter_template_goal(&session, goal, None, Some(ID.into()), Some(options), None))
        .unwrap();
    block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
    Fixture::with_store(store, Limits::default())
}
fn approve(fixture: &Fixture, session: &str) {
    let mut store = fixture.store.borrow_mut();
    let candidate = store.pending_requirements_view(session)["candidate"]
        .as_u64()
        .expect("the requirements are shown once");
    block_on(store.approve_requirements(session, "fixture", candidate)).unwrap();
}
fn drive(fixture: &mut Fixture, model: &mut Script, task: &Task, session: &str) -> Task {
    block_on(run::drive(fixture, model, &task.id, session)).unwrap()
}

#[test]
fn standard_setup_delivers_without_the_ai_and_names_an_unsupported_tool() {
    let (mut fixture, task, session) = standard();
    let mut model = Script::default();
    let _ = block_on(run::drive(&mut fixture, &mut model, &task.id, &session));
    let waiting = fixture.task(&task.id);
    assert_eq!(
        waiting.pause_reason.as_deref(),
        Some(crate::poc::wait::APPROVAL_PENDING)
    );
    approve(&fixture, &session);
    fixture.fixed.borrow_mut().extend([
        (0, "fixed ok"),
        (0, "fixed same"),
        (0, "codex-cli 1.2.3"),
        (0, "fixed unsupported pclmulqdq"),
    ]);
    let finished = drive(&mut fixture, &mut model, &task, &session);
    assert_eq!(
        finished.status,
        Status::Complete,
        "{:?}",
        finished.pause_reason
    );
    assert!(
        finished
            .verdict
            .as_deref()
            .unwrap()
            .starts_with("Delivered (")
    );
    assert_eq!((finished.requests, model.readied), (0, 0));
    let view = finished.view();
    let unsupported = &view["standard_setup"]["unsupported"][0];
    assert_eq!(unsupported["name"], "Antigravity");
    assert!(unsupported["reason"].as_str().unwrap().contains("PCLMUL"));
    assert!(fixture.fixed.borrow().is_empty());
    // The check of a tool that cannot run here is never sent.
    assert!(!finished.completed.iter().any(|(_, tool, _)| matches!(tool,
        Tool::Exec { command, .. } if command.ends_with("/agy --version"))));
    assert_eq!(
        reopen(&fixture.store.borrow()).poc_task(&task.id).unwrap(),
        finished
    );
    // 1.0.0 has no standard setup. It must say that the vault is a newer one.
    let files = fixture.store.borrow().storage.files();
    let refusal = journal::as_reader_of(journal::JOURNAL_VERSION, || {
        block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass())).err()
    });
    assert!(refusal.unwrap().contains(journal::NEWER));
}

#[test]
fn a_delivered_setup_with_a_gateway_counts_every_step_as_done() {
    let (mut fixture, task, session) = setup_of(&["hermes"]);
    let mut model = Script::default();
    let _ = block_on(run::drive(&mut fixture, &mut model, &task.id, &session));
    approve(&fixture, &session);
    fixture.fixed.borrow_mut().extend([(0, "fixed ok"); 8]);
    let finished = drive(&mut fixture, &mut model, &task, &session);
    let shown = |task: &Task| {
        let view = crate::poc::standard_setup::view(task);
        (view["done"] == view["total"], view["step"].is_null())
    };
    assert_eq!(
        finished.status,
        Status::Complete,
        "{:?}",
        finished.pause_reason
    );
    assert_eq!(shown(&finished), (true, true), "delivered");
    let mut checking = finished;
    (checking.status, checking.verifying) = (Status::Verifying, true);
    assert_eq!(shown(&checking), (true, true), "during the final checks");
}

#[test]
fn a_failed_step_waits_for_the_person_and_bounds_the_ai_to_it() {
    let (mut fixture, task, session) = standard();
    let mut model = Script::default();
    let _ = block_on(run::drive(&mut fixture, &mut model, &task.id, &session));
    approve(&fixture, &session);
    fixture
        .fixed
        .borrow_mut()
        .extend([(0, "fixed ok"), (7, ""), (7, "")]);
    for tries in 1..=2 {
        // Each press tries the same step once.
        let stopped = drive(&mut fixture, &mut model, &task, &session);
        assert_eq!(stopped.view()["standard_setup"]["tries"], tries);
        assert_eq!(stopped.status, Status::Paused);
        assert!(stopped.pause_reason.unwrap().starts_with("Codex: install"));
    }
    assert!(fixture.fixed.borrow().is_empty());
    assert_eq!(model.readied, 0);
    let help = |fixture: &Fixture| {
        let stopped = fixture.task(&task.id);
        change(
            &mut fixture.store.borrow_mut(),
            &stopped,
            Change::FixedHelp(true),
        )
    };
    help(&fixture);
    // The AI may run commands for this step; it can do nothing else, and `done` hands it back.
    model.calls.extend(
        [
            ("one", exec("mkdir -p ~/.local")),
            (
                "two",
                Tool::OfferFile {
                    machine: "fixture".into(),
                    path: "/etc/passwd".into(),
                    label: "x".into(),
                    why: "x".into(),
                },
            ),
            ("three", done()),
        ]
        .map(|(id, tool)| Ok((id.to_owned(), tool))),
    );
    fixture
        .fixed
        .borrow_mut()
        .extend([(0, "fixed ok"), (9, "")]);
    let stopped = drive(&mut fixture, &mut model, &task, &session);
    assert_eq!((stopped.requests, stopped.help.is_none()), (3, true));
    assert!(
        stopped
            .pause_reason
            .as_deref()
            .unwrap()
            .starts_with("Codex: check")
    );
    assert!(
        stopped
            .completed
            .iter()
            .any(|(id, _, outcome)| id == "two" && outcome["content"]["refused"].is_string())
    );
    // Without an end from the AI, its replies for one step run out and the person decides again.
    help(&fixture);
    model
        .calls
        .extend((0..HELP_REPLIES + 5).map(|n| Ok((format!("loop-{n}"), exec("true")))));
    let stopped = drive(&mut fixture, &mut model, &task, &session);
    assert_eq!(stopped.requests, 3 + HELP_REPLIES);
    assert_eq!((stopped.status, stopped.help), (Status::Paused, None));
}

#[test]
fn a_session_begun_without_an_ai_connection_never_gets_one() {
    let mut store = enrolled();
    let approval = |configuration| crate::binding::InferenceApproval {
        approved: true,
        configuration,
    };
    let none = crate::poc::inference::Configuration::none();
    let real = store
        .session_configuration(&store.sessions[0].identity)
        .unwrap();
    for (configuration, refused) in [(none, true), (real, false)] {
        let live = store.sessions.last().unwrap().identity.clone();
        block_on(store.end_session(&live)).unwrap();
        let session =
            block_on(store.admit_unfunded("fixture", &[], approval(configuration), true)).unwrap();
        // Both the AI's help and a key paid from credit ask this first.
        assert_eq!(store.check_ai_connection(&session).is_err(), refused);
        let view = store.sessions();
        let view = view
            .iter()
            .find(|view| view["identity"] == session.as_str());
        assert_eq!(view.unwrap()["no_ai"] == true, refused);
    }
}

/// A server whose requirements were approved before T3 Code was a tool: only what it adds is asked,
/// nothing approved is lost, and a build that reads format 6 refuses the vault unchanged.
#[test]
fn t3_code_joins_a_server_that_was_set_up_before() {
    let mut store = enrolled();
    store.fixture_requirements("fixture");
    let approved = |store: &Store<MemoryStorage>| {
        let entry = &store.dispatch.approved_entries["fixture"];
        serde_json::to_value(entry.declaration.as_ref().unwrap()).unwrap()
    };
    let before = approved(&store);
    let (mut fixture, task, session) = setup_on(store, &["t3code"]);
    let mut model = Script::default();
    let _ = block_on(run::drive(&mut fixture, &mut model, &task.id, &session));
    assert_eq!(
        approved(&fixture.store.borrow()),
        before,
        "not before the approval"
    );
    approve(&fixture, &session);
    let after = approved(&fixture.store.borrow());
    for part in ["/listeners/inbound", "/services"] {
        let list = |value: &serde_json::Value| value.pointer(part).unwrap().as_array().cloned();
        let (Some(old), Some(new)) = (list(&before), list(&after)) else {
            continue;
        };
        assert!(old.iter().all(|entry| new.contains(entry)), "{part}");
    }
    let text = after.to_string();
    assert!(
        text.contains(r#"{"from":"none","port":3773,"proto":"tcp"}"#),
        "{text}"
    );
    fixture.fixed.borrow_mut().extend([
        (0, "fixed ok"),
        (0, "fixed ok"),
        (0, "fixed ok"),
        (0, "fixed ok"),
        (0, "t3 v0.1.18"),
        (0, "active"),
        (0, "fixed ok"),
    ]);
    let finished = drive(&mut fixture, &mut model, &task, &session);
    assert_eq!(
        finished.status,
        Status::Complete,
        "{:?}",
        finished.pause_reason
    );
    let store = fixture.store.borrow();
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), finished);
    let refusal = journal::as_reader_of(6, || {
        let storage = MemoryStorage::with_files(store.storage.files());
        block_on(unlock(storage, &Fixed, pass())).map(|_| ())
    });
    assert!(refusal.unwrap_err().contains(journal::NEWER));
}

#[test]
fn hermes_gets_a_key_by_one_card_and_a_declined_one_ends_the_task() {
    let mut store = enrolled();
    store.fixture_requirements("fixture");
    let (mut fixture, task, session) = setup_on(store, &["hermes-ai-key"]);
    let mut model = Script::default();
    let _ = block_on(run::drive(&mut fixture, &mut model, &task.id, &session));
    let waiting = fixture.task(&task.id);
    assert!(waiting.awaiting_ai_key(), "{:?}", waiting.pause_reason);
    // With the key on the server, the next step names its file and never its value.
    let proposal = waiting.proposal.clone().unwrap();
    let mut created = waiting.clone();
    created.completed.push((
        proposal.call_id,
        proposal.tool,
        json!({"content":{"status":"created","path":"/var/lib/tau-web/secrets/ai-key-x-1",
            "base_url":"https://ai.example/v1","model":"maker/model-1"}}),
    ));
    let next = |task: &Task| {
        let store = fixture.store.borrow();
        let approved = store.dispatch.approved_entries["fixture"]
            .declaration
            .clone();
        crate::poc::standard_setup::next(task, "arch", false, approved.as_ref())
    };
    let Ok((_, Tool::Exec { command, .. })) = next(&created) else {
        panic!("the key is used next");
    };
    assert!(command.contains("K=/var/lib/tau-web/secrets/ai-key-x-1\n"));
    assert!(command.contains("'https://ai.example/v1/chat/completions'"));
    created.completed.last_mut().unwrap().2["content"]["model"] = "a'b".into();
    assert!(
        next(&created).is_err(),
        "a name that would leave its quotes"
    );
    let declined = change(
        &mut fixture.store.borrow_mut(),
        &waiting,
        Change::AiKeyDecision {
            create: false,
            approved_cap: None,
            approved_policy: None,
        },
    );
    assert_eq!(declined.status, Status::Abandoned);
}

/// The code that gives control of the server is no part of any record: the plan names the step only.
#[test]
fn connecting_t3_code_records_the_step_and_needs_the_newer_format() {
    let mut store = ready();
    let live = store.sessions[0].identity.clone();
    let step = crate::poc::connect::Step::Link;
    assert_eq!(
        block_on(store.connect_open("fixture", step)).unwrap_err(),
        "already bound"
    );
    block_on(store.end_session(&live)).unwrap();
    let opened = block_on(store.connect_open("fixture", step)).unwrap();
    let session = store.live_probe_session(&opened).unwrap();
    assert!(
        store
            .probe_command(&session, 0)
            .unwrap()
            .contains("connect link --headless")
    );
    let plan = crate::store::utility::Plan::Connect { step };
    assert_eq!(
        serde_json::to_value(plan).unwrap(),
        json!({"kind":"connect","step":"link"})
    );
    store.probe_close(&opened);
    assert!(
        journal::as_reader_of(6, || block_on(unlock(
            MemoryStorage::with_files(store.storage.files()),
            &Fixed,
            pass()
        ))
        .map(|_| ()))
        .unwrap_err()
        .contains(journal::NEWER)
    );
    reopen(&store);
}
