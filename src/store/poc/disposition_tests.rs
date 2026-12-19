use super::*;
use crate::dispatch::{CallState, Continuation};
use crate::store::poc::disposition::{CRASH, Confirmation};

fn pending() -> (Store<MemoryStorage>, Task, Confirmation) {
    let mut store = ready();
    let task = create_task(&mut store);
    let task = proposal(&mut store, &task);
    append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    let task = change(
        &mut store,
        &task,
        Change::Pause("record is missing; outcome unresolved".into()),
    );
    let offer = store
        .poc_disposition_offer(&task.id, &task.start_session)
        .unwrap();
    (store, task, offer)
}

const STEP_LIMIT_REFUSAL: &str = "Cannot run it again: step limit reached; raise limits first.";

#[test]
fn report_rerun_admission_preserves_exact_matching() {
    const COMMAND: &str = "install-example-service";
    const CLIPPED: &str = "example-service before continuing";
    let prefix = "x".repeat(PAGE_STREAM_CHARS - "example-service".len());
    // Every journal record carries this wrapper text, so holding it collides with the journal.
    let wrapper = format!(
        "\"journal_version\":{}",
        crate::store::journal::JOURNAL_VERSION
    );
    for (holding, refusal, command, excerpt) in [
        (
            "unrelated-fixture-holding",
            None,
            COMMAND,
            format!("{prefix}example-service"),
        ),
        (
            COMMAND,
            Some(crate::poc::wait::TASK_BOUNDARY),
            "<redacted>",
            format!("{prefix}example-service"),
        ),
        (
            CLIPPED,
            None,
            "install-<redacted>",
            format!("{prefix}<redacted>"),
        ),
        (
            "track_command",
            Some(crate::poc::wait::TASK_BOUNDARY),
            COMMAND,
            format!("{prefix}example-service"),
        ),
        (
            wrapper.as_str(),
            Some(crate::poc::wait::TASK_BOUNDARY),
            COMMAND,
            format!("{prefix}example-service"),
        ),
        (
            "$rerun:",
            Some(crate::poc::wait::TASK_BOUNDARY),
            COMMAND,
            format!("{prefix}example-service"),
        ),
    ] {
        let (mut store, task, offer) = pending();
        store.poc.get_mut(&task.id).unwrap().completed.push((
            "fixture-excerpt".into(),
            exec("previous-command"),
            json!({"content":{"stdout":format!("{prefix}{CLIPPED}")}}),
        ));
        store.hold_test_credential(holding.as_bytes());
        let mut local = Local::new(store.storage.clone(), Fixed);
        local.state = crate::store::State::Unlocked(Box::new(store));

        let report = local.try_build_report(None).unwrap();
        let store = local.store().unwrap();
        let published = store.protect_page_publication(&report).unwrap();
        let card = &published["tasks"][0];
        let preview = json!([
            card["disposition_offer"],
            card["rerun_refusal"],
            card["proposal"]["tool"]["arguments"]["command"],
            card["completed"][0][2]["content"]["stdout"]
        ]);
        assert_eq!(
            preview.to_string(),
            json!([offer, refusal, command, excerpt]).to_string(),
            "holding {holding:?}"
        );

        let result = block_on(store.poc_dispose(&offer, Continuation::AsIfNotDone));
        if let Some(refusal) = refusal {
            assert_eq!(result.unwrap_err().as_bytes(), refusal.as_bytes());
            assert_eq!(store.poc_task(&task.id).unwrap().pending, task.pending);
        } else {
            let rerun = result.unwrap();
            assert!(rerun.pending.is_none());
            assert_eq!(
                serde_json::to_vec(&rerun.proposal.unwrap().tool).unwrap(),
                serde_json::to_vec(&exec(COMMAND)).unwrap()
            );
        }
    }
}

#[cfg(feature = "history-bench")]
#[test]
fn report_rerun_admission_shares_credential_setups() {
    use crate::store::unlock_marks;
    use std::time::Instant;

    let (mut store, task, offer) = pending();
    let intent = store.dispatch.calls[&offer.pending.call].intent.clone();
    let exposure = store.session_exposure(&task.start_session).unwrap().clone();
    for index in 1..4 {
        let mut card = task.clone();
        card.id = format!("fixture-rerun-task-{index}");
        card.start_session = format!("fixture-rerun-session-{index}");
        let mut exposure = exposure.clone();
        exposure.session.clone_from(&card.start_session);
        store.push_exposure(exposure);
        store.push_session(crate::binding::Session::new(
            card.start_session.clone(),
            card.machine.clone(),
            crate::credential::SshClientKey([index; 32]),
        ));
        store.push_acceptance(crate::modes::Acceptance {
            session: card.start_session.clone(),
            mode: Mode::NoBrief,
        });
        let call = store.next;
        let job = format!("{call:048x}");
        let mut intent = intent.clone();
        intent.call = call;
        intent.job = Some(job.clone());
        intent.provenance.as_mut().unwrap().session = Some(card.start_session.clone());
        store.dispatch.intent(call, intent).unwrap();
        store
            .dispatch
            .job_evidence(
                call + 1,
                crate::jobs::Evidence {
                    call,
                    job: job.clone(),
                    record: crate::jobs::Record::Missing,
                },
                false,
            )
            .unwrap();
        store.next += 2;
        card.pending = Some(Pending { call, job });
        store
            .poc_by_session
            .insert(card.start_session.clone(), card.id.clone());
        store.poc_creation_order.push(card.id.clone());
        store.poc.insert(card.id.clone(), card);
    }
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));

    let measure = |local: &Local<_, _>, history, offered| {
        let mut samples = Vec::new();
        for _ in 0..11 {
            let _marks = unlock_marks::begin();
            crate::redaction::take_matcher_builds();
            let start = Instant::now();
            let report = local.try_build_report(None).unwrap();
            let elapsed = start.elapsed();
            let setups = unlock_marks::snapshot()["held_credentials"];
            let matchers = crate::redaction::take_matcher_builds();
            let cards = report["tasks"].as_array().unwrap();
            assert_eq!(cards.len(), offered);
            for card in cards {
                assert_eq!(card["status"], "paused");
                assert_eq!(card["disposition_offer"]["read"], "missing");
                assert_eq!(card.get("rerun_refusal"), Some(&Value::Null));
            }
            samples.push((elapsed, (setups, matchers)));
        }
        samples.sort_by_key(|(elapsed, _)| *elapsed);
        let (median, (setups, matchers)) = samples[5];
        assert!(
            samples
                .iter()
                .all(|(_, counts)| *counts == (setups, matchers))
        );
        eprintln!(
            "{history} ended sessions, {offered} rerun offers: {setups} credential sets, {matchers} matchers, {:.3} ms median ({:.3}–{:.3} ms)",
            median.as_secs_f64() * 1000.0,
            samples[0].0.as_secs_f64() * 1000.0,
            samples[10].0.as_secs_f64() * 1000.0,
        );
        (setups, matchers)
    };
    let mut counts = Vec::new();
    for (history, range) in [(256, 0..256), (2048, 256..2048)] {
        let store = local.store().unwrap();
        for index in range {
            let session = crate::binding::Session::new(
                format!("fixture-history-{index}"),
                "fixture".into(),
                crate::credential::SshClientKey([0; 32]),
            );
            session.ended.set(true);
            session.given.borrow_mut().clear();
            store.push_session(session);
        }
        let all_tasks = std::mem::take(&mut store.poc);
        store.poc.insert(task.id.clone(), task.clone());
        let one = measure(&local, history, 1);
        let several = all_tasks.len();
        local.store().unwrap().poc = all_tasks;
        counts.push((one, measure(&local, history, several)));
    }
    for (one, several) in counts {
        assert_eq!(several, one);
        // The enrollment's independent connection-target check builds two sets.
        // The third is shared by delivery entries, task excerpts and rerun admission.
        assert_eq!(one, (3.0, 3));
        assert_eq!(several, (3.0, 3));
    }
}

#[test]
fn report_operator_question_preserves_exact_and_page_matching() {
    let purpose = "Confirm that the service requires review";
    let display = json!({
        "purpose": purpose,
        "choices": ["Done", "Can't"],
        "link": null,
        "href": null,
        "domain": null,
    });
    for (holding, shown) in [
        ("unrelated-fixture-holding", Some(purpose)),
        ("requires review", None),
        (
            "requires review before continuing",
            Some("Confirm that the service <redacted>"),
        ),
    ] {
        let mut store = ready();
        store.hold_test_credential(holding.as_bytes());
        let base_admits = store.poc_safe(&display).is_ok();
        let held = store.held_credentials().unwrap();
        let mut card = json!({"status":"running","proposal":{"call_id":"question"}});
        Store::<MemoryStorage>::add_operator_question(
            &mut card,
            Some(display.clone()),
            |display| store.protect_value_with(display, &held, false, false),
        );
        assert_eq!(card.get("operator_question") == Some(&display), base_admits);
        if shown.is_none() {
            assert!(card["proposal"].is_null());
            assert_eq!(card["status"], "paused");
            assert_eq!(
                card["pause_reason"],
                "The operator question was withheld because its display could not be protected."
            );
        }
        let page = store
            .protect_page_publication(&json!({"tasks":[card]}))
            .unwrap();
        assert_eq!(
            page["tasks"][0]["operator_question"]["purpose"].as_str(),
            shown
        );
    }
}

#[test]
fn report_rerun_refusal_preserves_publication_matching() {
    let (mut store, task, _) = pending();
    store.poc.get_mut(&task.id).unwrap().steps = task.limits.steps;
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));

    for (holding, expected) in [
        ("unrelated-fixture-holding", STEP_LIMIT_REFUSAL),
        (
            "step limit reached",
            "Cannot run it again: <redacted>; raise limits first.",
        ),
        (
            "raise limits first. and confirm",
            "Cannot run it again: <redacted>; <redacted>",
        ),
        (
            "<redacted>; <redacted>",
            "Cannot run it again: the reason could not be safely displayed.",
        ),
    ] {
        local
            .store()
            .unwrap()
            .hold_test_credential(holding.as_bytes());
        let report = local.try_build_report(None).unwrap();
        let card = &report["tasks"][0];
        assert_eq!(card["disposition_offer"]["read"], "missing");
        assert_eq!(card["rerun_refusal"], expected);
    }
}

#[test]
fn report_keeps_delivery_withholding_when_authority_retires_holdings() {
    let (mut store, task, _) = pending();
    let held = "earlier-fixture-delivery";
    let mut entry = store.dispatch.approved_entries[&task.machine].clone();
    entry.approved.entry.machine = held.into();
    store.dispatch.approved_entries.insert(held.into(), entry);
    let session = store.stored_session(&task.start_session).unwrap().clone();
    let verdict = "delivery evidence not yet supplied";
    for value in [held, verdict] {
        session.given.borrow_mut().push(crate::binding::Holding {
            machine: task.machine.clone(),
            credential: Box::new(crate::credential::SessionInferenceKey(
                value.as_bytes().to_vec(),
            )),
        });
    }
    store
        .inference
        .limits
        .borrow_mut()
        .get_mut(&task.start_session)
        .unwrap()
        .expires = Some(100);

    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let report = local.try_build_report(None).unwrap();
    assert!(session.ended.get());
    assert!(session.given.borrow().is_empty());
    assert_eq!(report["delivery"][0]["machine"], "<redacted>");
    assert_eq!(report["delivery"][0]["verdict"], "<redacted>");
    assert_eq!(report["delivery"][1]["verdict"], verdict);
    assert_eq!(report["sessions"], json!([]));
    let setup = report["setup"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["entry"]["machine"] == task.machine)
        .unwrap();
    assert_eq!(setup["earlier_session_count"], 1);
}

#[test]
fn report_task_details_keep_excerpt_withholding_when_authority_retires_holdings() {
    let (store, task) = retiring_excerpt(100);
    let session = store.stored_session(&task.start_session).unwrap().clone();
    let card = store.poc_task_view(&task);
    assert!(session.ended.get());
    assert!(session.given.borrow().is_empty());
    assert_retired_excerpt(&card);
}

#[test]
fn report_keeps_excerpt_withholding_when_later_authority_retires_holdings() {
    use crate::clock::{Pair, TICKS};
    use crate::store::authority::REPORT_CLOCK_SAMPLES;

    let (mut store, task) = retiring_excerpt(101);
    let session = store.stored_session(&task.start_session).unwrap().clone();
    store.poc.insert(task.id.clone(), task);
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));
    let pair = |second| Pair {
        monotonic: second * TICKS,
        wall: second * TICKS,
    };
    // Delivery, sessions, and target availability still see the live binding.
    // The full card's disposition is the next authority check.
    REPORT_CLOCK_SAMPLES.with(|samples| {
        *samples.borrow_mut() = [pair(100), pair(100), pair(100), pair(101)].into();
    });
    let report = local.try_build_report(None);
    let remaining = REPORT_CLOCK_SAMPLES.with(|samples| samples.take());
    assert!(remaining.is_empty());
    let report = report.unwrap();
    assert_eq!(report["sessions"][0]["session_state"], "running");
    assert!(session.ended.get());
    assert!(session.given.borrow().is_empty());
    assert_retired_excerpt(&report["tasks"][0]);
}

#[test]
fn report_excerpt_error_precedes_disposition_retirement() {
    use crate::clock::{Pair, TICKS};
    use crate::store::authority::REPORT_CLOCK_SAMPLES;

    let (mut store, task) = retiring_excerpt(101);
    store.hold_test_credential(crate::redaction::MARKER.as_bytes());
    let session = store.stored_session(&task.start_session).unwrap().clone();
    store.poc.insert(task.id.clone(), task);
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));

    let pair = |second| Pair {
        monotonic: second * TICKS,
        wall: second * TICKS,
    };
    REPORT_CLOCK_SAMPLES.with(|samples| {
        *samples.borrow_mut() = [pair(100), pair(100), pair(100), pair(101)].into();
    });
    let report = local.try_build_report(None);
    let remaining = REPORT_CLOCK_SAMPLES.with(|samples| samples.take());
    assert_eq!(report.unwrap_err(), crate::poc::wait::REDACTION_MARKER);
    assert_eq!(remaining, [pair(101)]);
    assert!(!session.ended.get());
    assert!(!session.given.borrow().is_empty());
}

#[test]
fn report_matcher_is_discarded_when_session_retires() {
    use crate::clock::{Pair, TICKS};
    use crate::store::ReportProtection;

    let (store, task) = retiring_excerpt(101);
    let mut protection = ReportProtection::new(&store);
    let value = json!("fixture-retiring-session-key");
    let protect =
        |held: &crate::redaction::Held<'_>| store.protect_value_with(&value, held, true, false);
    let matcher_cached = |protection: &ReportProtection<'_, MemoryStorage>| {
        protection
            .held
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .has_cached_matcher()
    };

    assert_eq!(protection.check(protect).unwrap(), "<redacted>");
    assert!(matcher_cached(&protection));
    let expired = Pair {
        monotonic: 101 * TICKS,
        wall: 101 * TICKS,
    };
    assert_eq!(
        store.check_session_authority(&task.start_session, expired),
        Err(crate::poc::wait::SESSION_EXPIRED.into()),
    );
    assert!(!matcher_cached(&protection));
    assert_eq!(protection.check(protect).unwrap(), value);
}

fn retiring_excerpt(expires: u64) -> (Store<MemoryStorage>, Task) {
    let (store, mut task, _) = pending();
    let secret = "fixture-retiring-session-key";
    let session = store.stored_session(&task.start_session).unwrap().clone();
    session.given.borrow_mut().push(crate::binding::Holding {
        machine: task.machine.clone(),
        credential: Box::new(crate::credential::SessionInferenceKey(
            secret.as_bytes().to_vec(),
        )),
    });
    store
        .inference
        .limits
        .borrow_mut()
        .get_mut(&task.start_session)
        .unwrap()
        .expires = Some(expires);

    let command = task.proposal.as_ref().unwrap().tool.clone();
    let prefix = "x".repeat(PAGE_STREAM_CHARS - 10);
    task.completed.push((
        "fixture-excerpt".into(),
        command,
        json!({"content":{"stdout":format!("{prefix}{secret}")}}),
    ));
    (store, task)
}

fn assert_retired_excerpt(card: &Value) {
    let excerpt = card["completed"].as_array().unwrap().last().unwrap()[2]["content"]["stdout"]
        .as_str()
        .unwrap();
    assert!(excerpt.contains("<redacted>"));
    assert!(!excerpt.contains("fixture-re"));
    assert_eq!(
        card["disposition_refusal"],
        crate::poc::wait::SESSION_EXPIRED
    );
}

#[cfg(feature = "history-bench")]
#[test]
fn report_shares_credentials_across_full_card_displays() {
    use crate::store::unlock_marks;
    use std::time::Instant;

    let (mut store, task, _) = pending();
    store.poc.get_mut(&task.id).unwrap().steps = task.limits.steps;
    let mut local = Local::new(store.storage.clone(), Fixed);
    local.state = crate::store::State::Unlocked(Box::new(store));

    let measure = |local: &Local<_, _>, history, expected_refusals| {
        let mut samples = Vec::new();
        for _ in 0..11 {
            let _marks = unlock_marks::begin();
            crate::redaction::take_matcher_builds();
            let start = Instant::now();
            let report = local.try_build_report(None).unwrap();
            let elapsed = start.elapsed();
            let setups = unlock_marks::snapshot()["held_credentials"];
            let matchers = crate::redaction::take_matcher_builds();
            assert_eq!(
                report["tasks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|card| card["operator_question"]["purpose"]
                        == "Confirm the service is visible")
                    .count(),
                1
            );
            assert_eq!(
                report["tasks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|card| card["rerun_refusal"] == STEP_LIMIT_REFUSAL)
                    .count(),
                expected_refusals
            );
            samples.push((elapsed, (setups, matchers)));
        }
        samples.sort_by_key(|(elapsed, _)| *elapsed);
        let (median, (setups, matchers)) = samples[5];
        assert!(
            samples
                .iter()
                .all(|(_, counts)| *counts == (setups, matchers))
        );
        eprintln!(
            "{history} ended sessions, {expected_refusals} rerun refusals: {setups} credential sets, {matchers} matchers, {:.3} ms median ({:.3}–{:.3} ms)",
            median.as_secs_f64() * 1000.0,
            samples[0].0.as_secs_f64() * 1000.0,
            samples[10].0.as_secs_f64() * 1000.0,
        );
        (setups, matchers)
    };

    let store = local.store().unwrap();
    for index in 1..=4 {
        let mut card = task.clone();
        card.id = format!("fixture-task-{index}");
        card.machine = format!("fixture-machine-{index}");
        card.start_session = format!("fixture-session-{index}");
        let mut exposure = store.session_exposure(&task.start_session).unwrap().clone();
        exposure.session = card.start_session.clone();
        exposure.bound_set[0].machine = card.machine.clone();
        store.push_exposure(exposure);
        store.push_session(crate::binding::Session::new(
            card.start_session.clone(),
            card.machine.clone(),
            crate::credential::SshClientKey([index; 32]),
        ));
        store.push_acceptance(crate::modes::Acceptance {
            session: card.start_session.clone(),
            mode: Mode::NoBrief,
        });
        let proposal = card.proposal.as_mut().unwrap();
        if index == 1 {
            card.pending = None;
            card.status = Status::Running;
            card.pause_reason = None;
            proposal.tool = Tool::AskOperator {
                purpose: "Confirm the service is visible".into(),
                choices: crate::poc::question::default_choices(),
                link: None,
            };
            assert!(card.awaiting_operator());
        } else {
            card.steps = task.limits.steps;
            let command = "install-example-service";
            proposal.tool = Tool::Exec {
                machine: card.machine.clone(),
                command: command.into(),
            };
            let call = store.next;
            let job = format!("{call:048x}");
            store
                .dispatch
                .intent(
                    call,
                    Intent {
                        call,
                        machine: card.machine.clone(),
                        command: hex::encode(command),
                        approval: Some(Approval::HarnessPin {
                            machine: card.machine.clone(),
                            fingerprint: "SHA256:fixture".into(),
                        }),
                        job: Some(job.clone()),
                        provenance: None,
                    },
                )
                .unwrap();
            store
                .dispatch
                .job_evidence(
                    call + 1,
                    crate::jobs::Evidence {
                        call,
                        job: job.clone(),
                        record: crate::jobs::Record::Missing,
                    },
                    false,
                )
                .unwrap();
            store.next += 2;
            card.pending = Some(Pending { call, job });
        }
        store
            .poc_by_session
            .insert(card.start_session.clone(), card.id.clone());
        store.poc_creation_order.push(card.id.clone());
        store.poc.insert(card.id.clone(), card);
    }

    let mut setups = Vec::new();
    for (history, range) in [(256, 0..256), (2048, 256..2048)] {
        let store = local.store().unwrap();
        for index in range {
            let session = crate::binding::Session::new(
                format!("fixture-history-{index}"),
                "fixture".into(),
                crate::credential::SshClientKey([0; 32]),
            );
            session.ended.set(true);
            session.given.borrow_mut().clear();
            store.push_session(session);
        }
        let all_tasks = std::mem::take(&mut store.poc);
        let question = &all_tasks["fixture-task-1"];
        store.poc.insert(question.id.clone(), question.clone());
        let one = measure(&local, history, 0);
        local.store().unwrap().poc = all_tasks;
        let several = measure(&local, history, 4);
        setups.push((one, several));
    }
    for (one, several) in setups {
        assert!(one.0 > 0.0 && one.1 > 0);
        assert_eq!(several, one);
    }
}

#[cfg(feature = "history-bench")]
#[test]
fn report_shares_credentials_across_delivery_entries() {
    use crate::store::unlock_marks;
    use std::time::Instant;

    let mut store = ready();
    let session = &store.sessions[0];
    {
        let mut limits = store.inference.limits.borrow_mut();
        let limits = limits.get_mut(&session.identity).unwrap();
        let (_, expires) = limits.authorize_mint(limits.clock.last_pair()).unwrap();
        assert!(expires > 100);
    }
    session.given.borrow_mut().push(crate::binding::Holding {
        machine: "fixture".into(),
        credential: Box::new(crate::credential::SessionInferenceKey(
            b"fixture-live-session-key".to_vec(),
        )),
    });
    let mut local = Local::new(store.storage.clone(), Fixed);
    let (machine, entry) = store.dispatch.approved_entries.pop_first().unwrap();
    let entries = std::iter::once((machine.clone(), entry.clone()))
        .chain((1..4).map(|index| {
            let name = format!("fixture-delivery-{index}");
            let mut entry = entry.clone();
            entry.approved.entry.machine.clone_from(&name);
            (name, entry)
        }))
        .collect::<std::collections::BTreeMap<_, _>>();
    store.dispatch.approved_entries.clone_from(&entries);
    local.state = crate::store::State::Unlocked(Box::new(store));

    let mut setups = Vec::new();
    for (history, range) in [(256, 0..256), (2048, 256..2048)] {
        let store = local.store().unwrap();
        for index in range {
            let session = crate::binding::Session::new(
                format!("fixture-history-{index}"),
                "fixture".into(),
                crate::credential::SshClientKey([0; 32]),
            );
            session.ended.set(true);
            session.given.borrow_mut().clear();
            store.push_session(session);
        }
        for deliveries in [1, entries.len()] {
            local.store().unwrap().dispatch.approved_entries = if deliveries == 1 {
                [(machine.clone(), entry.clone())].into()
            } else {
                entries.clone()
            };
            let mut samples = Vec::new();
            for _ in 0..11 {
                let _marks = unlock_marks::begin();
                crate::redaction::take_matcher_builds();
                let start = Instant::now();
                let report = local.try_build_report(None).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(report["delivery"].as_array().unwrap().len(), deliveries);
                let count = unlock_marks::snapshot()["held_credentials"];
                let matchers = crate::redaction::take_matcher_builds();
                samples.push((elapsed, (count, matchers)));
            }
            samples.sort_by_key(|(elapsed, _)| *elapsed);
            let (median, (count, matchers)) = samples[5];
            assert!(
                samples
                    .iter()
                    .all(|(_, counts)| *counts == (count, matchers))
            );
            eprintln!(
                "{history} ended sessions, {deliveries} delivery entries: {count} credential sets, {matchers} matchers, {:.3} ms median ({:.3}–{:.3} ms)",
                median.as_secs_f64() * 1000.0,
                samples[0].0.as_secs_f64() * 1000.0,
                samples[10].0.as_secs_f64() * 1000.0,
            );
            setups.push((count, matchers));
        }
    }
    for pair in setups.chunks_exact(2) {
        assert!(pair[0].0 > 0.0 && pair[0].1 > 0);
        assert_eq!(pair[1], pair[0]);
    }
}

fn accept(
    store: &mut Store<MemoryStorage>,
    offer: &Confirmation,
    continuation: Continuation,
) -> Task {
    block_on(store.poc_dispose(offer, continuation)).unwrap()
}
/// Decrypt one committed record with a separate reader chained to its stored predecessor,
/// as replay does; the live store's own chain position is the journal's end.
fn decrypt_record(store: &Store<MemoryStorage>, number: u64) -> Event {
    let files = store.storage.files();
    let mut reader = Store::new(
        store.storage.clone(),
        DataKey(store.key.0),
        store.id.clone(),
    );
    if let Some(prior) = number
        .checked_sub(1)
        .and_then(|prior| files.get(&prior.to_string()))
    {
        reader.previous = Address(Sha256::digest(prior).into());
    }
    reader
        .open_record(number, &files[&number.to_string()])
        .unwrap()
        .0
}
fn assert_result(task: &Task, offer: &Confirmation, number: u64, continuation: Continuation) {
    assert!(task.pending.is_none());
    if continuation == Continuation::AsIfNotDone {
        let proposal = task.proposal.as_ref().unwrap();
        assert_eq!(
            proposal.call_id,
            format!("$rerun:{number}:{}", offer.pending.call)
        );
        assert_eq!(proposal.tool, task.completed[0].1);
        assert_eq!(proposal.check, None);
        assert_eq!(proposal.report, None);
        assert_eq!(task.unmet_commands.len(), 1);
        let command = &task.unmet_commands[0];
        assert_eq!(command.created, number);
        assert_eq!(command.call, offer.pending.call);
        assert_eq!(command.machine, offer.machine);
        assert_eq!(command.command, "install-example-service");
    } else {
        assert!(task.proposal.is_none());
        assert!(task.unmet_commands.is_empty());
    }
    assert!(task.commands_recorded_as_run.is_empty());
    assert_eq!(task.revision, offer.revision + 1);
    assert_eq!(task.completed.len(), 1);
    let result = &task.completed[0].2;
    assert_eq!(result["source"], "tool_output");
    assert_eq!(result["type"], "untrusted");
    let out = &result["content"];
    assert_eq!(out["call"], offer.pending.call);
    assert_eq!(out["job"], offer.pending.job);
    assert_eq!(out["machine"], offer.machine);
    assert_eq!(out["outcome"], "unknown");
    assert_eq!(out["disposition"], number);
    assert_eq!(
        out["continuation"],
        serde_json::to_value(continuation).unwrap()
    );
    assert_eq!(out["collection_read"]["record"], offer.observation);
    assert_eq!(out["collection_read"]["state"], "missing");
    assert!(!result.to_string().contains("exit_status"));
}

fn pending_obligation() -> (Store<MemoryStorage>, Task) {
    let (mut store, _, offer) = pending();
    let task = accept(&mut store, &offer, Continuation::AsIfNotDone);
    append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    assert_eq!(task.unmet_commands.len(), 1);
    (store, task)
}

#[test]
fn poc_command_obligation_projection_cost_is_independent_of_terminal_history() {
    use crate::dispatch::Terminal;
    use crate::dispatch::fixture::TERMINAL_RECORD_VISITS;

    let (mut store, task) = pending_obligation();
    let first = store.next;
    let mut visits = |range: std::ops::Range<u64>| {
        let mut projection_number = first + 2 * range.end;
        for index in range {
            let call = first + 2 * index;
            store
                .dispatch
                .intent(
                    call,
                    Intent {
                        call,
                        machine: "unrelated".into(),
                        command: hex::encode("unrelated-command"),
                        approval: Some(Approval::LegacyCommand),
                        job: None,
                        provenance: None,
                    },
                )
                .unwrap();
            store
                .dispatch
                .terminal(
                    call + 1,
                    Terminal {
                        call,
                        exit_status: 0,
                    },
                )
                .unwrap();
        }
        let mut projected = task.clone();
        [
            Change::Inspect,
            Change::Wait {
                why: crate::poc::wait::UNREACHABLE.into(),
                running: true,
            },
        ]
        .map(|change| {
            TERMINAL_RECORD_VISITS.set(0);
            projected = store
                .project_poc_task(
                    projection_number,
                    &Record::Change {
                        id: task.id.clone(),
                        expected: projected.revision,
                        change,
                    },
                    projected.clone(),
                )
                .unwrap();
            assert_eq!(projected.unmet_commands, task.unmet_commands);
            projection_number += 1;
            TERMINAL_RECORD_VISITS.get()
        })
    };

    let short_history = visits(0..1);
    let long_history = visits(1..1_024);
    assert_eq!(
        long_history, short_history,
        "Inspect and Wait terminal record visits"
    );
    assert_eq!(short_history, [0, 0]);
}

#[test]
fn poc_command_obligation_requires_later_matching_evidence_after_replay_too() {
    use crate::dispatch::Terminal;

    enum Evidence {
        JobTerminal,
        LateTerminal,
        Background,
    }

    for kind in [
        Evidence::JobTerminal,
        Evidence::LateTerminal,
        Evidence::Background,
    ] {
        let (mut store, task) = pending_obligation();
        let command = &task.unmet_commands[0];
        let call = task.pending.as_ref().unwrap().call;
        assert!(!store.command_obligation_met(&task, command));
        if matches!(kind, Evidence::LateTerminal) {
            let disposition = Disposition {
                machine: task.machine.clone(),
                calls: vec![call],
                continuation: Continuation::Abandonment,
                uncertainty: "The command may have run.".into(),
            };
            assert!(matches!(
                block_on(store.dispose(disposition)).unwrap(),
                DispositionReport::Accepted { .. }
            ));
            assert!(!store.command_obligation_met(&task, command));
        }

        let number = store.next;
        match kind {
            Evidence::JobTerminal => evidence(&mut store, &task, record(&task, Some(0), "")),
            Evidence::LateTerminal => {
                assert_eq!(
                    block_on(store.terminal(&Terminal {
                        call,
                        exit_status: 7
                    })),
                    Ok(number)
                );
                assert!(matches!(
                    store.dispatch.calls[&call].state,
                    CallState::Disposed { .. }
                ));
            }
            Evidence::Background => evidence(
                &mut store,
                &task,
                crate::jobs::Record::Background {
                    machine: hex::encode(&command.machine),
                    command: hex::encode(&command.command),
                    boot: "boot-one".into(),
                    current_boot: "boot-one".into(),
                    pid: 123,
                    alive: true,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            ),
        }

        for store in [&store, &reopen(&store)] {
            let task = store.poc_task(&task.id).unwrap();
            assert!(store.command_obligation_met(&task, command));
            for unmatched in [
                UnmetCommand {
                    created: number + 1,
                    ..command.clone()
                },
                UnmetCommand {
                    machine: "other-machine".into(),
                    ..command.clone()
                },
                UnmetCommand {
                    command: format!("{} ", command.command),
                    ..command.clone()
                },
            ] {
                assert!(
                    !store.command_obligation_met(&task, &unmatched),
                    "{unmatched:?}"
                );
            }
        }
    }
}

#[test]
fn poc_disposition_both_assumptions_live_equal_replay_and_late_evidence() {
    for continuation in [Continuation::AsIfDone, Continuation::AsIfNotDone] {
        let (mut store, before, offer) = pending();
        let number = store.next;
        let task = accept(&mut store, &offer, continuation);
        assert_result(&task, &offer, number, continuation);
        assert_eq!(
            serde_json::to_vec(&task).unwrap(),
            serde_json::to_vec(&reopen(&store).poc_task(&task.id).unwrap()).unwrap()
        );
        assert_eq!(store.dispatch.dispositions.len(), 1);
        assert!(store.dispatch.collectable(&task.machine).is_empty());
        let files = store.storage.files();
        assert!(block_on(store.poc_dispose(&offer, continuation)).is_err());
        assert_eq!(files, store.storage.files());
        evidence(
            &mut store,
            &before,
            record(&before, Some(0), "late command"),
        );
        assert_eq!(store.poc_task(&task.id).unwrap(), task);
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
        assert!(store.poc_configuration_ready().is_ok());
        assert!(matches!(
            store.dispatch.calls[&offer.pending.call].state,
            CallState::Disposed { .. }
        ));
        assert!(block_on(store.poc_change(&task.id, task.revision, Change::Settle)).is_err());
        let next = if continuation == Continuation::AsIfNotDone {
            assert_eq!(task.steps, before.steps + 1);
            assert_eq!(task.requests, before.requests);
            let files = store.storage.files();
            assert!(block_on(store.poc_change(&task.id, task.revision, Change::Request)).is_err());
            assert_eq!(store.storage.files(), files);
            assert_eq!(store.poc_task(&task.id).unwrap(), task);
            task
        } else {
            assert_eq!(task.steps, before.steps);
            let next = change(&mut store, &task, Change::Request);
            assert!(next.requesting && next.pending.is_none() && next.proposal.is_none());
            next
        };
        assert_eq!(reopen(&store).poc_task(&next.id).unwrap(), next);
        assert_eq!(
            store.commands.len(),
            1,
            "disposition queues at most a proposal; it does not transmit"
        );
    }
}

#[test]
fn poc_disposition_exact_crash_points_complete_without_another_record() {
    // These suspension points belong to the continuing disposition path.
    for point in [1, 2] {
        let (mut store, _, offer) = pending();
        let number = store.next;
        CRASH.set(point);
        {
            let mut future = std::pin::pin!(store.poc_dispose(&offer, Continuation::AsIfDone));
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        CRASH.set(0);
        assert!(
            store.poc_task(&offer.task).unwrap().pending.is_some(),
            "projection not applied at cut"
        );
        assert_eq!(store.dispatch.dispositions.len(), usize::from(point == 2));
        let replay = reopen(&store);
        let task = replay.poc_task(&offer.task).unwrap();
        assert_result(&task, &offer, number, Continuation::AsIfDone);
        assert_eq!(replay.dispatch.dispositions.len(), 1);
        assert_eq!(replay.commands.len(), 1);
        assert_eq!(replay.next, number + 1, "recovery appends nothing");
        assert_eq!(reopen(&replay).poc_task(&offer.task).unwrap(), task);
    }
    // Rerun applies synchronously after commit. Reconstruct both prefixes of that
    // projection: before dispatch application and before task installation.
    for point in [1, 2] {
        let (mut store, before, offer) = pending();
        let number = store.next;
        let disposition = Disposition {
            machine: offer.machine.clone(),
            calls: vec![offer.pending.call],
            continuation: Continuation::AsIfNotDone,
            uncertainty: "The owner accepted an unknown outcome; the earlier command may arrive or run late, overlap later commands, and the page will never show it.".into(),
        };
        let expected = store
            .project_rerun(number, &offer, &disposition, true)
            .unwrap();
        let record = Record::Rerun {
            confirmation: offer.clone(),
            disposition: disposition.clone(),
            track_command: true,
        };
        block_on(store.commit(&Event::Poc(record.clone()))).unwrap();
        if point == 2 {
            assert!(matches!(
                store.dispatch.disposition(number, disposition),
                DispositionReport::Accepted { .. }
            ));
        }
        assert_eq!(store.poc_task(&offer.task).unwrap(), before);
        assert_eq!(store.dispatch.dispositions.len(), usize::from(point == 2));
        let mut replay = reopen(&store);
        let task = replay.poc_task(&offer.task).unwrap();
        assert_result(&task, &offer, number, Continuation::AsIfNotDone);
        assert_eq!(task, expected);
        assert_eq!(replay.dispatch.dispositions.len(), 1);
        assert_eq!(replay.commands.len(), 1);
        assert_eq!(replay.next, number + 1, "recovery appends nothing");
        assert_eq!(reopen(&replay).poc_task(&offer.task).unwrap(), task);
        fresh(&mut replay);
        let files = replay.storage.files();
        assert!(block_on(replay.poc_dispose(&offer, Continuation::AsIfNotDone)).is_err());
        assert_eq!(replay.storage.files(), files);
        assert_eq!(replay.poc_task(&offer.task).unwrap(), task);
        let mut duplicate = reopen(&replay);
        block_on(duplicate.commit(&Event::Poc(record))).unwrap();
        let why = block_on(unlock(
            MemoryStorage::with_files(duplicate.storage.files()),
            &Fixed,
            pass(),
        ))
        .err()
        .expect("a duplicate rerun record must refuse replay");
        assert!(why.contains("replay stopped"), "{why}");
    }
    // Exercise the actual rerun writer too, including a commit whose reply is lost.
    for fault in [
        Fault::Fail(1),
        Fault::Fail(2),
        Fault::Fail(3),
        Fault::LandThenFail(3),
    ] {
        let (mut store, before, offer) = pending();
        let number = store.next;
        store.storage.fault(fault);
        assert!(block_on(store.poc_dispose(&offer, Continuation::AsIfNotDone)).is_err());
        assert_eq!(store.poc_task(&offer.task).unwrap(), before);
        assert!(store.failed.is_some());
        let replay = reopen(&store);
        if matches!(fault, Fault::LandThenFail(_)) {
            assert_result(
                &replay.poc_task(&offer.task).unwrap(),
                &offer,
                number,
                Continuation::AsIfNotDone,
            );
            assert_eq!(replay.next, number + 1);
        } else {
            assert_eq!(replay.poc_task(&offer.task).unwrap(), before);
            assert_eq!(replay.next, number);
            assert!(replay.dispatch.dispositions.is_empty());
        }
        assert_eq!(replay.commands.len(), 1);
    }
}

#[test]
fn poc_disposition_unlanded_and_landed_append_failures() {
    for fault in [
        Fault::Fail(1),
        Fault::Fail(2),
        Fault::Fail(3),
        Fault::LandThenFail(3),
    ] {
        let (mut store, before, offer) = pending();
        let number = store.next;
        store.storage.fault(fault);
        assert!(block_on(store.poc_dispose(&offer, Continuation::AsIfDone)).is_err());
        assert_eq!(store.poc_task(&before.id).unwrap(), before);
        assert!(store.failed.is_some());
        assert!(
            store
                .poc_disposition_offer(&before.id, &before.start_session)
                .is_err()
        );
        let mut replay = reopen(&store);
        fresh(&mut replay);
        if matches!(fault, Fault::LandThenFail(_)) {
            assert_result(
                &replay.poc_task(&before.id).unwrap(),
                &offer,
                number,
                Continuation::AsIfDone,
            );
        } else {
            assert_eq!(replay.poc_task(&before.id).unwrap(), before);
            assert!(
                replay
                    .poc_disposition_offer(&before.id, &before.start_session)
                    .is_ok()
            );
            assert!(replay.dispatch.dispositions.is_empty());
        }
    }
}

#[test]
fn poc_disposition_stale_confirmation_and_writer_refusals_append_nothing() {
    for case in 0..18 {
        let (mut store, before, mut offer) = pending();
        match case {
            0 => offer.revision += 1,
            1 => offer.pending.call += 1,
            2 => offer.pending.job = "f".repeat(48),
            3 => offer.machine = "another".into(),
            4 => offer.session = "another".into(),
            5 => {
                evidence(&mut store, &before, crate::jobs::Record::Missing);
            }
            6 => {
                change(&mut store, &before, Change::Inspect);
            }
            7 => {
                change(&mut store, &before, Change::Abandon);
            }
            8 => {
                evidence(&mut store, &before, record(&before, Some(0), "done"));
            }
            9 => {
                store.sessions[0].ended.set(true);
            }
            10 => {
                store.dispatch.jobs.clear();
            }
            11 => {
                store.dispatch.jobs.last_mut().unwrap().state = crate::jobs::State::Running;
            }
            12 => {
                store.dispatch.jobs.last_mut().unwrap().number = None;
            }
            13 => {
                evidence(
                    &mut store,
                    &before,
                    crate::jobs::Record::Incomplete {
                        machine: Some(hex::encode("foreign")),
                        command: None,
                    },
                );
            }
            14 => {
                evidence(
                    &mut store,
                    &before,
                    crate::jobs::Record::Incomplete {
                        machine: None,
                        command: Some(hex::encode("wrong")),
                    },
                );
            }
            15 => {
                store.dispatch.jobs.last_mut().unwrap().state = crate::jobs::State::OtherMachine;
            }
            16 => {
                let t = change(&mut store, &before, Change::Inspect);
                change(
                    &mut store,
                    &t,
                    Change::Wait {
                        why: "failed read".into(),
                        running: false,
                    },
                );
            }
            17 => {
                store
                    .dispatch
                    .calls
                    .get_mut(&offer.pending.call)
                    .unwrap()
                    .state = CallState::Cancelled;
            }
            _ => unreachable!(),
        }
        let files = store.storage.files();
        let task = store.poc_task(&before.id).unwrap();
        // Check current admission separately: rejecting the old confirmation below
        // can otherwise mask a missing evidence guard with snapshot inequality.
        let refusal = match case {
            11 | 15 => Some("latest committed read is not missing, incomplete or ended"),
            13 | 14 => Some("committed read names a foreign machine or mismatched command"),
            16 => {
                assert_eq!(task.revision, before.revision + 2);
                assert!(
                    store
                        .poc_committed(task.pending.as_ref().unwrap())
                        .unwrap()
                        .number
                        .unwrap()
                        <= task.inspection_record.unwrap()
                );
                Some("latest inspection has no eligible committed read")
            }
            _ => None,
        };
        if let Some(reason) = refusal {
            assert_eq!(
                store
                    .poc_disposition_offer(&task.id, &task.start_session)
                    .unwrap_err(),
                reason,
                "fresh offer in case {case}"
            );
        }
        assert!(
            block_on(store.poc_dispose(&offer, Continuation::AsIfDone)).is_err(),
            "case {case}"
        );
        assert_eq!(store.storage.files(), files, "case {case}");
        assert_eq!(store.poc_task(&before.id).unwrap(), task, "case {case}");
        assert_eq!(store.commands.len(), 1);
    }
}

#[test]
fn poc_disposition_verification_unknown_requires_explicit_retry() {
    for continuation in [Continuation::AsIfDone, Continuation::AsIfNotDone] {
        let mut store = ready();
        let task = create_task(&mut store);
        let task = change(&mut store, &task, Change::Request);
        let task = change(
            &mut store,
            &task,
            Change::Propose {
                call_id: "done".into(),
                tool: done(),
            },
        );
        let task = change(&mut store, &task, Change::PrepareCheck);
        append(&mut store, &task, &task.start_session);
        let pending = store.poc_task(&task.id).unwrap();
        assert!(
            block_on(store.poc_change(&task.id, pending.revision, Change::RetryChecks)).is_err()
        );
        evidence(&mut store, &pending, crate::jobs::Record::Missing);
        let task = change(&mut store, &pending, Change::Pause("missing check".into()));
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        let disposed = accept(&mut store, &offer, continuation);
        let job = offer.pending.job.clone();
        assert_eq!(disposed.verification[0].exit_status, None);
        assert!(disposed.disposed_check(&disposed.verification[0]));
        let paused = change(&mut store, &disposed, Change::PrepareCheck);
        assert_eq!(paused.status, Status::Paused);
        assert_eq!(store.commands.len(), 1);
        evidence(
            &mut store,
            &pending,
            record(&pending, Some(0), "late check"),
        );
        assert_eq!(store.poc_task(&task.id).unwrap(), paused);
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), paused);
        let retry = change(&mut store, &paused, Change::RetryChecks);
        assert_eq!(retry.completed, paused.completed);
        let retry = change(&mut store, &retry, Change::PrepareCheck);
        append(&mut store, &retry, &retry.start_session);
        let next = store.poc_task(&task.id).unwrap();
        assert_ne!(next.pending.as_ref().unwrap().job, job);
        assert_ne!(next.pending.as_ref().unwrap().call, offer.pending.call);
        assert_eq!(next.completed, disposed.completed);
    }
}

fn historical_call(store: &mut Store<MemoryStorage>, job: char) -> u64 {
    let number = store.next;
    let intent = Intent {
        call: number,
        machine: "fixture".into(),
        command: hex::encode("earlier-command"),
        approval: Some(approval()),
        job: Some(job.to_string().repeat(48)),
        provenance: None,
    };
    block_on(store.commit(&Event::Intent(intent.clone()))).unwrap();
    store.apply_intent(number, intent).unwrap();
    number
}

#[test]
fn poc_disposition_missing_ai_key_placement_releases_only_its_hold_without_resending() {
    for (continuation, lost_worker) in [
        (Continuation::AsIfDone, false),
        (Continuation::AsIfNotDone, true),
    ] {
        let (mut fixture, task, session) =
            recorded_ai_key_placement("synthetic-disposed-application-key");
        let pending = task.pending.as_ref().unwrap();
        if lost_worker {
            assert_eq!(fixture.reload(), session);
        } else {
            run::start_placement(&task.id, pending.call, &pending.job).unwrap();
        }
        fixture.decide_unknown = true;
        let mut model = Script::one("fresh-decision", done());
        let paused = block_on(run::resume(&mut fixture, &mut model, &task.id, &session)).unwrap();
        assert_eq!(paused.status, Status::Paused);
        assert_eq!(paused.pending, task.pending);
        assert!(model.seen.is_empty());
        assert!(fixture.remote.borrow().placement_input.is_none());

        let disposed = {
            let mut store = fixture.store.borrow_mut();
            let remaining = historical_call(&mut store, 'b');
            let offer = store.poc_disposition_offer(&task.id, &session).unwrap();
            assert_eq!(offer.read, crate::jobs::State::Missing);
            assert_eq!(offer.remaining, [remaining]);
            let number = store.next;
            let disposed = accept(&mut store, &offer, continuation);
            assert!(disposed.pending.is_none() && disposed.proposal.is_none());
            assert!(disposed.unmet_commands.is_empty());
            let [(id, tool, result)] = disposed.completed.as_slice() else {
                panic!("expected one settled placement");
            };
            assert_eq!(id, "application-key");
            assert!(matches!(tool, Tool::RequestAiKey { .. }));
            let outcome = &result["content"];
            assert_eq!(outcome["outcome"], "unknown");
            assert_eq!(outcome["disposition"], number);
            assert_eq!(outcome["collection_read"]["state"], "missing");
            assert_eq!(outcome["remaining_unresolved"], json!([remaining]));
            assert_eq!(outcome["machine_held"], true);
            let key = &store.poc_targets[&task.machine].application_inference_keys[0];
            assert!(!store.hermes_key_installed(key));
            assert!(matches!(
                store.dispatch.calls[&pending.call].state,
                CallState::Disposed { disposition, .. } if disposition == number
            ));
            assert_eq!(
                store.dispatch.collectable(&task.machine),
                [store.dispatch.calls[&remaining].intent.clone()]
            );
            assert!(matches!(
                decrypt_record(&store, number),
                Event::PocCommandDisposition(ref record)
                    if record.calls == [pending.call] && record.continuation == continuation
            ));
            disposed
        };
        if lost_worker {
            assert_eq!(fixture.reload(), session);
            assert_eq!(fixture.task(&task.id), disposed);
        }
        assert!(fixture.store.borrow().eligible_task(&task.id).is_some());
        let resumed = block_on(run::resume(&mut fixture, &mut model, &task.id, &session)).unwrap();
        assert!(resumed.pending.is_none());
        assert_eq!(model.seen, [disposed.completed]);
        let remote = fixture.remote.borrow();
        assert!(remote.sends.is_empty());
        assert!(remote.placement_input.is_none());
        assert_eq!(remote.reads, std::slice::from_ref(&pending.job));
    }
}

#[test]
fn poc_disposition_remaining_hold_and_standing_replacement_are_snapshot_bound() {
    for continuation in [Continuation::AsIfDone, Continuation::AsIfNotDone] {
        let (mut store, task, old_offer) = pending();
        // Historical records can contain multiple unresolved commands. Admission stays unchanged.
        let dropped = historical_call(&mut store, 'a');
        let remaining = historical_call(&mut store, 'b');
        let standing_number = store.next;
        block_on(store.dispose(Disposition {
            machine: "fixture".into(),
            calls: vec![dropped],
            continuation: Continuation::AsIfNotDone,
            uncertainty: "owner accepted unknown outcome".into(),
        }))
        .unwrap();
        let before = store.storage.files();
        assert!(block_on(store.poc_dispose(&old_offer, continuation)).is_err());
        assert_eq!(before, store.storage.files());
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        assert_eq!(offer.remaining, [remaining]);
        assert_eq!(offer.standing.as_ref().unwrap().calls, [dropped]);
        assert_eq!(offer.standing.as_ref().unwrap().number, standing_number);
        let accepted = accept(&mut store, &offer, continuation);
        let result = &accepted.completed[0].2["content"];
        assert_eq!(result["remaining_unresolved"], json!([remaining]));
        assert_eq!(result["machine_held"], true);
        assert!(matches!(
            store.dispatch.calls[&remaining].state,
            CallState::Unresolved
        ));
        assert!(
            matches!(store.dispatch.calls[&dropped].state, CallState::Disposed {disposition, ..} if disposition == standing_number)
        );
        assert_eq!(
            store.dispatch.standing["fixture"].disposition.calls,
            [offer.pending.call]
        );
        assert!(matches!(
            block_on(store.check("fixture")),
            Err(AppendRefusal::Policy(
                crate::dispatch::DispatchRefusal::Held(_)
            ))
        ));
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), accepted);
    }
}

#[test]
fn poc_disposition_destructive_standing_and_ended_tasks_never_continue() {
    for continuation in [
        Continuation::Abandonment,
        Continuation::DestructiveReinstall,
    ] {
        let (mut store, task, offer) = pending();
        let other = historical_call(&mut store, 'a');
        let n = store.next;
        block_on(store.dispose(Disposition {
            machine: "fixture".into(),
            calls: vec![other],
            continuation,
            uncertainty: "unknown".into(),
        }))
        .unwrap();
        let before = store.storage.files();
        let why = block_on(store.poc_dispose(&offer, Continuation::AsIfDone)).unwrap_err();
        assert!(why.contains(&n.to_string()) && why.contains(&format!("{continuation:?}")));
        assert_eq!(store.storage.files(), before);
        assert_eq!(store.poc_task(&task.id).unwrap(), task);
    }
    let (mut store, task, offer) = pending();
    let ended = change(&mut store, &task, Change::Abandon);
    block_on(store.dispose(Disposition {
        machine: task.machine.clone(),
        calls: vec![offer.pending.call],
        continuation: Continuation::AsIfDone,
        uncertainty: "unknown".into(),
    }))
    .unwrap();
    assert_eq!(store.poc_task(&task.id).unwrap(), ended);
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), ended);
}

#[test]
fn poc_disposition_preflight_revision_proposal_and_output_protection() {
    for case in 0..4 {
        let (mut store, task, _) = pending();
        match case {
            0 => store.poc.get_mut(&task.id).unwrap().revision = u64::MAX,
            1 => store.poc.get_mut(&task.id).unwrap().proposal = None,
            2 => {
                store
                    .poc
                    .get_mut(&task.id)
                    .unwrap()
                    .proposal
                    .as_mut()
                    .unwrap()
                    .tool = exec("different")
            }
            3 => store.hold_test_credential(b"The owner accepted an unknown outcome"),
            _ => unreachable!(),
        }
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        let before = store.storage.files();
        let task = store.poc_task(&task.id).unwrap();
        assert!(
            block_on(store.poc_dispose(&offer, Continuation::AsIfDone)).is_err(),
            "case {case}"
        );
        assert_eq!(store.storage.files(), before);
        assert_eq!(store.poc_task(&task.id).unwrap(), task);
        assert!(store.failed.is_none());
    }
}

#[test]
fn poc_disposition_active_inspection_refuses_even_with_eligible_history() {
    let (store, task, offer) = pending();
    let (mut fixture, _, _) = Fixture::new();
    *fixture.store.borrow_mut() = store;
    fixture.hold_observe = true;
    let control = fixture.store.clone();
    let mut model = Script::default();
    {
        let mut future = std::pin::pin!(run::drive(
            &mut fixture,
            &mut model,
            &task.id,
            &task.start_session
        ));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut store = control.borrow_mut();
        let files = store.storage.files();
        assert!(
            block_on(store.poc_dispose(&offer, Continuation::AsIfDone))
                .unwrap_err()
                .contains("active")
        );
        assert_eq!(store.storage.files(), files);
    }
    assert!(fixture.remote.borrow().sends.is_empty());
}

#[test]
fn poc_disposition_next_resume_requests_a_fresh_decision_without_resending() {
    for reload in [false, true] {
        for (read, continuation) in [
            (crate::jobs::State::Missing, Continuation::AsIfDone),
            (crate::jobs::State::Incomplete, Continuation::AsIfDone),
            (crate::jobs::State::Incomplete, Continuation::AsIfNotDone),
            (crate::jobs::State::Ended, Continuation::AsIfDone),
            (crate::jobs::State::Ended, Continuation::AsIfNotDone),
        ] {
            let (mut store, task, _) = pending();
            match read {
                crate::jobs::State::Missing => {}
                crate::jobs::State::Incomplete => {
                    evidence(
                        &mut store,
                        &task,
                        crate::jobs::Record::Incomplete {
                            machine: Some(hex::encode(&task.machine)),
                            command: Some(hex::encode("install-example-service")),
                        },
                    );
                }
                crate::jobs::State::Ended => {
                    let mut ended = record(&task, None, "partial");
                    if let crate::jobs::Record::Present { alive, .. } = &mut ended {
                        *alive = false;
                    }
                    evidence(&mut store, &task, ended);
                }
                _ => unreachable!(),
            }
            let offer = store
                .poc_disposition_offer(&task.id, &task.start_session)
                .unwrap();
            assert_eq!(offer.read, read);
            let disposed = accept(&mut store, &offer, continuation);
            assert!(disposed.pending.is_none() && disposed.proposal.is_none());
            assert!(disposed.unmet_commands.is_empty());
            assert_eq!(disposed.completed[0].2["content"]["outcome"], "unknown");
            assert_eq!(
                disposed.completed[0].2["content"]["continuation"],
                serde_json::to_value(continuation).unwrap()
            );
            let (mut fixture, _, _) = Fixture::new();
            *fixture.store.borrow_mut() = store;
            if reload {
                fixture.reload();
                assert_eq!(fixture.task(&task.id), disposed);
            }
            let mut model = Script::one("fresh-decision", done());
            let result = block_on(run::resume(
                &mut fixture,
                &mut model,
                &task.id,
                &task.start_session,
            ))
            .unwrap();
            assert_eq!(model.seen, [disposed.completed]);
            assert!(fixture.remote.borrow().sends.is_empty());
            assert_eq!(fixture.store.borrow().commands.len(), 1);
            assert_eq!(result.requests, task.requests + 1);
            assert!(result.verifying && result.pending.is_none());
        }
    }
    for reload in [false, true] {
        for (window, lost_record) in [
            (Window::Normal, false),
            (Window::BeforeSend, false),
            (Window::AfterSend, false),
            (Window::AfterSend, true),
            (Window::AfterEvidence, false),
        ] {
            let (mut store, task, offer) = pending();
            let number = store.next;
            let disposed = accept(&mut store, &offer, Continuation::AsIfNotDone);
            assert_result(&disposed, &offer, number, Continuation::AsIfNotDone);
            let (mut fixture, _, _) = Fixture::new();
            *fixture.store.borrow_mut() = store;
            if reload {
                fixture.reload();
            }
            fixture.window = window;
            let release = Rc::new(Cell::new(false));
            fixture.publish_release = Some(release.clone());
            let control = fixture.store.clone();
            let remote = fixture.remote.clone();
            let mut model = Script::default();
            let replacement;
            {
                let mut future = std::pin::pin!(run::resume(
                    &mut fixture,
                    &mut model,
                    &task.id,
                    &task.start_session,
                ));
                assert!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                // Publication waits after the real command append, before any send.
                assert!(remote.borrow().sends.is_empty());
                let mut store = control.borrow_mut();
                let pending = store.poc_task(&task.id).unwrap();
                replacement = pending.pending.clone().unwrap();
                assert_ne!(replacement.call, offer.pending.call);
                assert_ne!(replacement.job, offer.pending.job);
                assert_eq!(pending.proposal, disposed.proposal);
                assert_eq!(pending.requests, task.requests);
                assert_eq!(store.commands.len(), 2);
                assert_eq!(store.commands[0].1.command, store.commands[1].1.command);
                assert_eq!(store.commands[1].1.command, b"install-example-service");
                let event = decrypt_record(&store, number);
                assert!(
                    matches!(&event, Event::Poc(Record::Rerun { confirmation, track_command: true, .. }) if confirmation == &offer)
                );
                let event = decrypt_record(&store, replacement.call);
                assert!(
                    matches!(&event, Event::Poc(Record::Command { intent, launch: Some(_), .. }) if intent.call == replacement.call && intent.job.as_ref() == Some(&replacement.job))
                );
                assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), pending);
                // Mirror the page's reservation using the real event and admission;
                // the native transport fixture does not call the browser adapter.
                let attempt = crate::dispatch::LaunchAttempt {
                    call: replacement.call,
                    job: replacement.job.clone(),
                };
                let mut dispatch = store.dispatch.clone();
                dispatch.launch_attempt(&attempt, false).unwrap();
                block_on(store.commit(&Event::LaunchTransmission(attempt.clone()))).unwrap();
                store.dispatch = dispatch;
                assert!(reopen(&store).dispatch.launches[&replacement.call].attempted);
                assert!(store.dispatch.launch_attempt(&attempt, false).is_err());
                drop(store);
                release.set(true);
                let result = future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()));
                if matches!(window, Window::Normal) {
                    let Poll::Ready(result) = result else {
                        panic!("normal send must settle")
                    };
                    let result = result.unwrap();
                    assert!(result.pending.is_none() && result.proposal.is_none());
                    assert_eq!(result.completed.len(), 2);
                    assert_eq!(
                        result.completed[1].0,
                        disposed.proposal.as_ref().unwrap().call_id
                    );
                    assert_eq!(result.completed[1].2["content"]["exit_status"], 0);
                    assert!(result.unmet_commands.is_empty());
                } else {
                    assert!(result.is_pending());
                }
            }
            assert!(
                model.seen.is_empty(),
                "the queued command precedes a fresh decision"
            );
            let sent = u32::from(!matches!(window, Window::BeforeSend));
            assert_eq!(remote.borrow().sends.values().sum::<u32>(), sent);
            assert_eq!(
                remote
                    .borrow()
                    .sends
                    .get(&replacement.job)
                    .copied()
                    .unwrap_or(0),
                sent
            );
            assert!(!remote.borrow().sends.contains_key(&offer.pending.job));
            if lost_record {
                assert!(
                    remote
                        .borrow_mut()
                        .records
                        .remove(&replacement.job)
                        .is_some()
                );
            }
            fixture.publish_release = None;
            for _ in 0..3 {
                let before_reload = fixture.task(&task.id);
                let session = fixture.reload();
                assert_eq!(fixture.task(&task.id), before_reload);
                let current =
                    block_on(run::resume(&mut fixture, &mut model, &task.id, &session)).unwrap();
                assert_eq!(fixture.store.borrow().commands.len(), 2);
                assert_eq!(fixture.store.borrow().dispatch.calls.len(), 2);
                assert_eq!(remote.borrow().sends.values().sum::<u32>(), sent);
                assert!(!remote.borrow().sends.contains_key(&offer.pending.job));
                if matches!(window, Window::BeforeSend) || lost_record {
                    assert_eq!(current.pending, Some(replacement.clone()));
                    assert_eq!(current.status, Status::Paused);
                    assert!(
                        current
                            .pause_reason
                            .as_ref()
                            .is_some_and(|why| !why.is_empty())
                    );
                    assert!(model.seen.is_empty());
                } else {
                    assert!(current.pending.is_none());
                    assert_eq!(current.completed.len(), 2);
                    assert_eq!(current.completed[1].2["content"]["exit_status"], 0);
                    assert!(current.unmet_commands.is_empty());
                }
            }
            if matches!(window, Window::BeforeSend) || lost_record {
                // A reserved transmission with no result stays unknown. Neither
                // continuing choice may queue a second product re-issue.
                let saved = fixture.store.borrow().storage.files();
                for continuation in [Continuation::AsIfDone, Continuation::AsIfNotDone] {
                    let mut store = block_on(unlock(
                        MemoryStorage::with_files(saved.clone()),
                        &Fixed,
                        pass(),
                    ))
                    .unwrap();
                    fresh(&mut store);
                    let offer = store
                        .poc_disposition_offer(&task.id, &task.start_session)
                        .unwrap();
                    let continued = accept(&mut store, &offer, continuation);
                    assert!(continued.pending.is_none() && continued.proposal.is_none());
                    assert_eq!(continued.completed.len(), 2);
                    assert_eq!(continued.completed[1].2["content"]["outcome"], "unknown");
                    assert_eq!(
                        continued.unmet_commands.len(),
                        usize::from(continuation == Continuation::AsIfNotDone)
                    );
                    assert_eq!(
                        continued.commands_recorded_as_run.len(),
                        usize::from(continuation == Continuation::AsIfDone)
                    );
                    assert_eq!(store.commands.len(), 2);
                    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), continued);
                    *fixture.store.borrow_mut() = store;
                    block_on(run::resume(
                        &mut fixture,
                        &mut Script::default(),
                        &task.id,
                        &task.start_session,
                    ))
                    .unwrap();
                    assert_eq!(remote.borrow().sends.values().sum::<u32>(), sent);
                    assert_eq!(fixture.store.borrow().commands.len(), 2);
                }
            } else {
                let before = fixture.task(&task.id);
                let mut model = Script::one("fresh-decision", done());
                let result = block_on(run::resume(
                    &mut fixture,
                    &mut model,
                    &task.id,
                    &task.start_session,
                ))
                .unwrap();
                assert_eq!(model.seen, [before.completed]);
                assert_eq!(result.requests, before.requests + 1);
                assert!(result.verifying && result.pending.is_none());
                assert_eq!(fixture.store.borrow().commands.len(), 2);
                assert_eq!(remote.borrow().sends.values().sum::<u32>(), 1);
            }
        }
    }
}

#[test]
fn poc_disposition_incomplete_and_ended_reads_preserve_unknown_outcomes() {
    for ended in [true, false] {
        let (mut store, task, _) = pending();
        let record = if ended {
            let mut r = record(&task, None, "partial");
            if let crate::jobs::Record::Present { alive, .. } = &mut r {
                *alive = false;
            }
            r
        } else {
            crate::jobs::Record::Incomplete {
                machine: Some(hex::encode(&task.machine)),
                command: Some(hex::encode("install-example-service")),
            }
        };
        evidence(&mut store, &task, record);
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        let result = accept(&mut store, &offer, Continuation::AsIfDone);
        assert_eq!(
            result.completed[0].2["content"]["collection_read"]["state"],
            if ended { "ended" } else { "incomplete" }
        );
        assert!(!result.completed[0].2.to_string().contains("exit_status"));
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), result);
    }
}

#[test]
fn poc_disposition_as_if_not_done_incomplete_blocks_delivery() {
    assert_as_if_not_done_blocks_delivery(crate::jobs::State::Incomplete);
}

#[test]
fn poc_disposition_as_if_not_done_ended_blocks_delivery() {
    assert_as_if_not_done_blocks_delivery(crate::jobs::State::Ended);
}

fn assert_as_if_not_done_blocks_delivery(read: crate::jobs::State) {
    let (mut fixture, offer) = recovery_offer(read);
    let disposed = accept(
        &mut fixture.store.borrow_mut(),
        &offer,
        Continuation::AsIfNotDone,
    );
    assert_eq!(fixture.reload(), offer.session);
    assert_eq!(fixture.task(&offer.task), disposed);

    let mut model = Script::one("done", done());
    let result = block_on(run::drive(
        &mut fixture,
        &mut model,
        &offer.task,
        &offer.session,
    ))
    .unwrap();
    assert_eq!(model.seen, [disposed.completed]);
    assert_eq!(result.checks, ["ss -H -n -l -t -u"]);
    assert_eq!(result.verification[0].exit_status, Some(0));
    assert_eq!(
        fixture.remote.borrow().sends,
        [(result.verification[0].job.clone(), 1)].into()
    );
    assert_recovery_finding(&result);
}

const RECOVERY_COMMAND: &str = "touch /etc/example-configured";

fn recovery_offer(read: crate::jobs::State) -> (Fixture, Confirmation) {
    let (fixture, task, session) = Fixture::new();
    let offer = {
        let mut store = fixture.store.borrow_mut();
        assert!(task.template.is_none());
        // This file is outside the declaration. The only harness read checks listeners.
        let task = completion_tests::finish_request(&mut store, &task, exec(RECOVERY_COMMAND));
        // Commit only the intent. The command never executes in the fixture.
        append(&mut store, &task, &session);
        let task = store.poc_task(&task.id).unwrap();
        let unknown = match read {
            crate::jobs::State::Incomplete => crate::jobs::Record::Incomplete {
                machine: Some(hex::encode(&task.machine)),
                command: Some(hex::encode(RECOVERY_COMMAND)),
            },
            crate::jobs::State::Ended => {
                let mut ended = record(&task, None, "");
                if let crate::jobs::Record::Present { alive, .. } = &mut ended {
                    *alive = false;
                }
                ended
            }
            _ => unreachable!(),
        };
        evidence(&mut store, &task, unknown);
        let task = change(
            &mut store,
            &task,
            Change::Pause("outcome unresolved".into()),
        );
        let offer = store.poc_disposition_offer(&task.id, &session).unwrap();
        assert_eq!(offer.read, read);
        offer
    };
    (fixture, offer)
}

fn assert_recovery_finding(task: &Task) {
    assert_eq!(
        task.verdict.as_deref(),
        Some(crate::poc::completion::FINDINGS)
    );
    assert_eq!(task.status, Status::Paused);
    let [finding] = task.findings.as_slice() else {
        panic!("expected one recovery finding, got {:?}", task.findings);
    };
    assert_eq!(finding.field, crate::delivery::FieldId::UnmetCommand);
    assert!(finding.detail.contains(RECOVERY_COMMAND));
    assert!(finding.detail.contains("unknown"));
}

fn recovery_handover(fixture: &mut Fixture, offer: &Confirmation, call_id: &str) -> Task {
    block_on(run::drive(
        fixture,
        &mut Script::one(call_id, done()),
        &offer.task,
        &offer.session,
    ))
    .unwrap()
}

#[test]
fn poc_disposition_as_if_not_done_matching_exit_zero_clears_finding() {
    assert_recovery_rerun(0);
}

#[test]
fn poc_disposition_as_if_not_done_matching_nonzero_exit_keeps_finding() {
    assert_recovery_rerun(7);
}

fn assert_recovery_rerun(exit: u32) {
    let (mut fixture, offer) = recovery_offer(crate::jobs::State::Incomplete);
    accept(
        &mut fixture.store.borrow_mut(),
        &offer,
        Continuation::AsIfNotDone,
    );
    let handed_over = recovery_handover(&mut fixture, &offer, "first-done");
    assert_recovery_finding(&handed_over);

    fixture.exit = exit;
    let ran = block_on(run::resume(
        &mut fixture,
        &mut Script::one("rerun", exec(RECOVERY_COMMAND)),
        &offer.task,
        &offer.session,
    ))
    .unwrap();
    assert_eq!(
        ran.completed.last().unwrap().2["content"]["exit_status"],
        exit
    );
    fixture.exit = 0;
    let result = recovery_handover(&mut fixture, &offer, "second-done");
    if exit == 0 {
        assert_eq!(
            result.verdict.as_deref(),
            Some(crate::poc::completion::DELIVERED)
        );
        assert_eq!(result.status, Status::Complete);
        assert!(result.findings.is_empty());
    } else {
        assert_recovery_finding(&result);
    }
    fixture.reload();
    assert_eq!(fixture.task(&offer.task), result);
}

#[test]
fn poc_disposition_as_if_not_done_legacy_record_replays_delivered() {
    let (mut fixture, offer) = recovery_offer(crate::jobs::State::Ended);
    {
        let mut store = fixture.store.borrow_mut();
        let old_record = Event::PocCommandDisposition(Disposition {
            machine: offer.machine.clone(),
            calls: vec![offer.pending.call],
            continuation: Continuation::AsIfNotDone,
            uncertainty: "Owner accepted an unknown outcome.".into(),
        });
        block_on(store.commit(&old_record)).unwrap();
    }
    assert_eq!(fixture.reload(), offer.session);
    let result = recovery_handover(&mut fixture, &offer, "done");
    assert_eq!(
        result.verdict.as_deref(),
        Some(crate::poc::completion::DELIVERED)
    );
    assert_eq!(result.status, Status::Complete);
    assert!(result.findings.is_empty());
    fixture.reload();
    assert_eq!(fixture.task(&offer.task), result);
}

#[test]
fn poc_disposition_refused_historical_record_does_not_complete_pending_task() {
    let (mut store, task, offer) = pending();
    let disposition = Disposition {
        machine: task.machine.clone(),
        calls: vec![offer.pending.call, u64::MAX],
        continuation: Continuation::AsIfDone,
        uncertainty: "unknown".into(),
    };
    assert!(matches!(
        store.dispatch.check_disposition(store.next, &disposition),
        DispositionReport::Refused { .. }
    ));
    block_on(store.commit(&Event::Disposition(disposition))).unwrap();
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
}
