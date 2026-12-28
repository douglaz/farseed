use super::*;
use crate::declaration::{Declaration, Field, Lifecycle, Scope, Service};
use crate::poc::completion::{self, Observation as ReadObservation, Read};

fn declaration(enabled: bool) -> Declaration {
    let mut d = crate::declaration::ad_hoc_minimum();
    d.services = Field::Value(vec![Service {
        name: "example".into(),
        scope: Scope::System,
        lifecycle: if enabled {
            Lifecycle::EnabledSurvivesReboot
        } else {
            Lifecycle::RunningAtDelivery
        },
    }]);
    d
}
fn declared(d: Declaration) -> Store<MemoryStorage> {
    let mut store = ready_without_requirements();
    let session = store.sessions[0].identity.clone();
    store
        .propose_requirements(
            &session,
            42,
            crate::declaration::Proposal::Declaration {
                machine: "fixture".into(),
                declaration: d,
            },
            &done(),
        )
        .unwrap();
    block_on(store.approve_requirements(&session, "fixture", 42)).unwrap();
    store
}
pub(super) fn finish_request(store: &mut Store<MemoryStorage>, task: &Task, tool: Tool) -> Task {
    let task = change(store, task, Change::Request);
    change(
        store,
        &task,
        Change::Propose {
            call_id: format!("request-{}", task.requests),
            tool,
        },
    )
}
fn begin(store: &mut Store<MemoryStorage>, checks: Vec<String>) -> Task {
    let task = create_task(store);
    finish_request(
        store,
        &task,
        Tool::Done {
            machine: "fixture".into(),
            urls: vec![],
            checks,
        },
    )
}
fn settle(store: &mut Store<MemoryStorage>, task: &Task, exit: u32, output: &str) -> Task {
    let session = &task.start_session;
    let pin = Approval::HarnessPin {
        machine: task.machine.clone(),
        fingerprint: store.poc_target(&task.machine).unwrap().pin.clone(),
    };
    block_on(store.poc_append(&binding(task, session), &entry(task, session), &pin)).unwrap();
    let task = store.poc_task(&task.id).unwrap();
    evidence(store, &task, record(&task, Some(exit), output));
    change(store, &task, Change::Settle)
}
fn measure(
    store: &mut Store<MemoryStorage>,
    mut task: Task,
    running: &str,
    enabled: &str,
    sockets: &str,
) -> Task {
    for _ in 0..16 {
        if task.status == Status::Complete || task.status == Status::Paused {
            return task;
        }
        task = change(store, &task, Change::PrepareCheck);
        if let Some(proposal) = &task.proposal {
            let (exit, output) = if let Some(index) = proposal.check {
                match task.read_plan[index] {
                    Read::Running { .. } => (3, running),
                    Read::Enabled { .. } => (1, enabled),
                    Read::SignIn { .. }
                    | Read::ControlCenter { .. }
                    | Read::Vitals
                    | Read::UnitLog { .. } => {
                        unreachable!("service-only declaration")
                    }
                    Read::Listeners => (0, sockets),
                }
            } else {
                (1, "functional report")
            };
            task = settle(store, &task, exit, output);
        }
    }
    panic!("bounded read plan did not finish")
}

pub(in crate::store) fn finish_work(store: &mut Store<MemoryStorage>, mut task: Task) -> Task {
    let machine = task.machine.clone();
    for command in [
        "hermes --version",
        "hermes config check",
        "systemctl is-active hermes.service",
    ] {
        task = finish_request(
            store,
            &task,
            Tool::Exec {
                machine: machine.clone(),
                command: command.into(),
            },
        );
        task = settle(store, &task, 0, "");
    }
    task = finish_request(
        store,
        &task,
        Tool::Done {
            machine,
            urls: vec![],
            checks: vec![],
        },
    );
    measure(store, task, "active", "enabled", "")
}

#[test]
fn completion_proposal_admission_returns_each_refusal_without_commands() {
    let good = serde_json::to_value(declaration(true)).unwrap();
    let mut variants = vec![];
    for (pointer, value, reason) in [
        (
            "/required",
            json!([{"check":"true"}]),
            "expected empty array",
        ),
        (
            "/drift_checks",
            json!([{"command":"true"}]),
            "expected empty array",
        ),
        ("/listeners/inbound", json!([]), "preserve"),
        (
            "/services/0/scope",
            json!({"kind":"user","account":"worker"}),
            "user-scope",
        ),
        ("/services", json!("unspecified"), "services: not stated"),
        (
            "/listeners/outbound",
            json!("unspecified"),
            "listeners.outbound: not stated",
        ),
        ("/version", json!(1), "declaration version"),
        (
            "/services/0/name",
            json!("sh -c 'touch /tmp/marker'"),
            "declaration.services[0].name",
        ),
        (
            "/listeners/inbound/0/port",
            json!(0),
            "declaration.listeners.inbound[0].port",
        ),
    ] {
        let mut candidate = good.clone();
        *candidate.pointer_mut(pointer).unwrap() = value;
        variants.push((candidate, reason));
    }
    variants.push((
        json!({"version":2}),
        "declaration.listeners: missing required field",
    ));
    for (candidate, reason) in variants {
        let mut store = ready_without_requirements();
        let task = create_task(&mut store);
        let task = finish_request(
            &mut store,
            &task,
            Tool::ProposeDeclaration {
                machine: "fixture".into(),
                declaration: candidate,
            },
        );
        assert!(
            task.completed[0].2["content"]["refused"]
                .as_str()
                .unwrap()
                .contains(reason)
        );
        assert_eq!(task.steps, 1);
        assert!(task.proposal.is_none());
        assert!(store.dispatch.calls.is_empty());
    }
    let mut store = ready_without_requirements();
    let task = create_task(&mut store);
    let task = finish_request(
        &mut store,
        &task,
        Tool::ProposeDeclaration {
            machine: "fixture".into(),
            declaration: good,
        },
    );
    // Fixture target is not enrolled; the existing proposal path still validates authority.
    assert!(task.proposal.is_some());
    assert!(store.dispatch.calls.is_empty());
    let mut other = ready_without_requirements();
    let fresh = create_task(&mut other);
    let refused = finish_request(&mut other, &fresh, exec("true"));
    assert!(refused.proposal.is_none());
}

#[test]
fn completion_pinned_reads_and_lifecycle_statuses() {
    for enabled in [false, true] {
        let d = declaration(enabled);
        let plan = completion::reads(&d).unwrap();
        assert_eq!(
            plan[0].command(),
            "systemctl is-active -- 'example'.service"
        );
        if enabled {
            assert_eq!(
                plan[1].command(),
                "systemctl is-enabled -- 'example'.service"
            );
        }
        assert_eq!(plan.last().unwrap().command(), "ss -H -n -l -t -u");
        for (running, enablement, delivered) in [
            ("active", "enabled", true),
            ("reloading", "enabled", true),
            ("inactive", "enabled", false),
            ("active", "disabled", !enabled),
        ] {
            let mut store = declared(d.clone());
            let task = begin(&mut store, vec![]);
            let task = measure(&mut store, task, running, enablement, "");
            assert_eq!(
                task.status == Status::Complete,
                delivered,
                "{running}/{enablement}/{enabled}"
            );
            assert_eq!(
                task.verdict.as_deref(),
                Some(if delivered {
                    completion::DELIVERED
                } else {
                    completion::FINDINGS
                })
            );
            if delivered && enabled {
                assert_eq!(task.notes[0].text, "enabled, restart not demonstrated");
            }
            assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
        }
    }
    assert_eq!(
        completion::reads(&crate::declaration::ad_hoc_minimum()).unwrap(),
        [Read::Listeners]
    );
}

fn duplicate_services_complete_with_every_read_recorded(enabled: bool) {
    let mut d = declaration(enabled);
    if let Field::Value(services) = &mut d.services {
        services.push(services[0].clone());
    }
    assert_eq!(completion::proposal(&json!(d)).unwrap(), d);
    let plan = completion::reads(&d).unwrap();
    assert_eq!(plan.len(), if enabled { 5 } else { 3 });
    let mut store = declared(d.clone());
    let task = begin(&mut store, vec![]);
    assert_eq!(task.read_plan, plan);
    let steps = task.steps;
    let task = measure(&mut store, task, "active", "enabled", "");
    assert_eq!(task.status, Status::Complete);
    assert_eq!(task.verdict.as_deref(), Some(completion::DELIVERED));
    assert!(task.findings.is_empty());
    assert_eq!(task.steps, steps + plan.len() as u32);
    assert_eq!(task.verification.len(), plan.len());
    for (index, read) in plan.iter().enumerate() {
        assert_eq!(task.verification[index].command, read.command());
        assert!(!task.verification[index].job.is_empty());
        assert!(task.verification[index].observation.is_some());
        assert!(task.completed.iter().any(|step| {
            step.0 == format!("$verify:{index}:{}", steps + index as u32 + 1)
                && step.1 == exec(&read.command())
        }));
    }
    if enabled {
        assert_eq!(task.notes.len(), 2);
        assert!(
            task.notes
                .iter()
                .all(|note| { note.text == "enabled, restart not demonstrated" })
        );
    } else {
        assert!(task.notes.is_empty());
    }
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
}

#[test]
fn completion_duplicate_services_running_complete_with_every_read_recorded() {
    duplicate_services_complete_with_every_read_recorded(false);
}

#[test]
fn completion_duplicate_services_enabled_complete_with_every_read_recorded() {
    duplicate_services_complete_with_every_read_recorded(true);
}

#[test]
fn completion_duplicate_services_require_every_lifecycle_read_to_settle_good() {
    for enabled in [false, true] {
        let mut d = declaration(enabled);
        if let Field::Value(services) = &mut d.services {
            services.push(services[0].clone());
        }
        let plan = completion::reads(&d).unwrap();
        let good: Vec<_> = plan
            .iter()
            .map(|read| {
                Some(read.observe(
                    0,
                    match read {
                        Read::Running { .. } => "active",
                        Read::Enabled { .. } => "enabled",
                        Read::SignIn { .. }
                        | Read::ControlCenter { .. }
                        | Read::Vitals
                        | Read::UnitLog { .. } => {
                            unreachable!("service-only declaration")
                        }
                        Read::Listeners => "",
                    },
                ))
            })
            .collect();
        assert!(completion::judge(&d, &plan, &good, &[]).delivered);
        for index in 0..plan.len() - 1 {
            for (exit, output) in [(0, "inactive"), (1, "disabled"), (127, ""), (5, "active")] {
                let mut changed = good.clone();
                changed[index] = Some(plan[index].observe(exit, output));
                let result = completion::judge(&d, &plan, &changed, &[]);
                assert!(
                    result.complete && !result.delivered && !result.findings.is_empty(),
                    "{enabled}/{index}/{exit}/{output}"
                );
                // An earlier good duplicate must not replace a missing or refused later read.
                changed[index] = None;
                let unknown = completion::judge(&d, &plan, &changed, &result.findings);
                assert!(!unknown.complete && !unknown.delivered && unknown.findings_unknown);
                assert_eq!(unknown.findings, result.findings);
            }
        }
        let missing = completion::judge(&d, &plan, &good[..good.len() - 1], &[]);
        assert!(!missing.complete && !missing.delivered && missing.findings_unknown);

        // The second duplicate's refusal also stays unknown through the ordinary task path.
        let mut store = declared(d);
        let mut task = begin(&mut store, vec![]);
        for read in plan.iter().take(if enabled { 2 } else { 1 }) {
            task = change(&mut store, &task, Change::PrepareCheck);
            task = settle(
                &mut store,
                &task,
                0,
                match read {
                    Read::Running { .. } => "active",
                    Read::Enabled { .. } => "enabled",
                    Read::SignIn { .. }
                    | Read::ControlCenter { .. }
                    | Read::Vitals
                    | Read::UnitLog { .. } => {
                        unreachable!("service-only declaration")
                    }
                    Read::Listeners => unreachable!(),
                },
            );
        }
        task = change(&mut store, &task, Change::PrepareCheck);
        let task = change(
            &mut store,
            &task,
            Change::Pause("read refused before dispatch".into()),
        );
        assert_eq!(task.status, Status::Paused);
        assert!(task.verdict.is_none());
        assert!(
            task.pause_reason
                .as_deref()
                .unwrap()
                .starts_with(completion::UNKNOWN)
        );
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
        let task = change(&mut store, &task, Change::RetryChecks);
        let task = measure(&mut store, task, "active", "enabled", "");
        assert_eq!(task.status, Status::Complete);
        assert_eq!(task.verdict.as_deref(), Some(completion::DELIVERED));
    }
}

#[test]
fn completion_duplicate_services_preserve_failures_while_other_reads_unsettled() {
    for enabled in [false, true] {
        let mut d = declaration(enabled);
        if let Field::Value(services) = &mut d.services {
            services.push(services[0].clone());
        }
        let plan = completion::reads(&d).unwrap();
        let good: Vec<_> = plan
            .iter()
            .map(|read| {
                Some(read.observe(
                    0,
                    match read {
                        Read::Running { .. } => "active",
                        Read::Enabled { .. } => "enabled",
                        Read::SignIn { .. }
                        | Read::ControlCenter { .. }
                        | Read::Vitals
                        | Read::UnitLog { .. } => {
                            unreachable!("service-only declaration")
                        }
                        Read::Listeners => "",
                    },
                ))
            })
            .collect();
        for failed in 0..plan.len() - 1 {
            for missing in 0..plan.len() {
                if failed == missing {
                    continue;
                }
                for exit in [0, 127] {
                    let mut observations = good.clone();
                    observations[failed] = Some(plan[failed].observe(exit, "inactive"));
                    observations[missing] = None;
                    let result = completion::judge(&d, &plan, &observations, &[]);
                    assert!(!result.complete && !result.delivered && result.findings_unknown);
                    assert!(result.findings.iter().any(|finding| {
                        finding.field == crate::delivery::FieldId::Services
                            && finding.detail == "Service example (System) differs from its declared lifecycle"
                    }), "{enabled}/{failed}/{missing}/{exit}");
                }
            }
        }
        let mut store = declared(d);
        let mut task = begin(&mut store, vec![]);
        task = change(&mut store, &task, Change::PrepareCheck);
        task = settle(&mut store, &task, 127, "");
        if enabled {
            task = change(&mut store, &task, Change::PrepareCheck);
            task = settle(&mut store, &task, 0, "enabled");
        }
        task = change(&mut store, &task, Change::PrepareCheck);
        append(&mut store, &task, &task.start_session);
        let task = store.poc_task(&task.id).unwrap();
        evidence(&mut store, &task, crate::jobs::Record::Missing);
        let task = change(
            &mut store,
            &task,
            Change::Wait {
                why: "read outcome not established".into(),
                running: false,
            },
        );
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        let task = block_on(store.poc_dispose(&offer, crate::dispatch::Continuation::AsIfNotDone))
            .unwrap();
        let task = measure(&mut store, task, "active", "enabled", "");
        assert_eq!(task.status, Status::Paused);
        assert!(task.verdict.is_none());
        assert!(!task.findings.is_empty());
        assert!(
            task.pause_reason
                .as_deref()
                .unwrap()
                .starts_with(completion::UNKNOWN)
        );
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
    }
}

#[test]
fn completion_tcp_permissions_judge_loopback_and_record_udp() {
    let mut d = crate::declaration::ad_hoc_minimum();
    let plan = completion::reads(&d).unwrap();
    let judge = |d: &Declaration, text: &str| {
        completion::judge(d, &plan, &[Some(plan[0].observe(0, text))], &[])
    };
    for address in ["0.0.0.0", "127.0.0.1", "[::1]"] {
        let result = judge(&d, &format!("tcp LISTEN 0 128 {address}:8888 *:*\n"));
        assert_eq!(
            result.findings[0].detail,
            "Something answers on tcp port 8888 that the declaration does not list"
        );
    }
    assert!(judge(&d, "tcp LISTEN 0 128 0.0.0.0:22 *:*\n").delivered);
    assert!(judge(&d, "udp UNCONN 0 0 0.0.0.0:9999 *:*\n").delivered);
    assert!(judge(&d, "").delivered);
    // A program's own port of the moment, such as T3 Code's tunnel program opens at each start.
    assert!(judge(&d, "tcp LISTEN 0 128 127.0.0.1:42639 *:*\n").delivered);
    assert_eq!(
        judge(&d, "tcp LISTEN 0 128 0.0.0.0:42639 *:*\n").findings[0].detail,
        "Something answers on tcp port 42639 that the declaration does not list"
    );
    if let Field::Value(allowed) = &mut d.listeners.inbound {
        allowed.push(crate::declaration::Inbound {
            proto: crate::declaration::Protocol::Tcp,
            port: 8888,
            from: crate::declaration::From::None,
        });
    }
    assert!(judge(&d, "tcp LISTEN 0 128 127.2.3.4:8888 *:*\n").delivered);
    assert!(judge(&d, "tcp LISTEN 0 128 [::1%lo]:8888 *:*\n").delivered);
    assert_eq!(
        judge(&d, "tcp LISTEN 0 128 0.0.0.0:8888 *:*\n").findings[0].detail,
        "tcp port 8888 is declared local-only but listens on 0.0.0.0"
    );
}

#[test]
fn completion_later_free_text_task_uses_the_machine_declaration() {
    use crate::declaration::{From, Inbound, Protocol};

    let mut d = crate::declaration::ad_hoc_minimum();
    let Field::Value(allowed) = &mut d.listeners.inbound else {
        panic!("ad-hoc minimum must declare inbound listeners");
    };
    allowed.push(Inbound {
        proto: Protocol::Tcp,
        port: 9119,
        from: From::Peers,
    });
    let mut store = declared(d);
    let approved_socket = "tcp LISTEN 0 128 192.0.2.1:9119 *:*\n";
    let setup = begin(&mut store, vec![]);
    let setup = measure(&mut store, setup, "active", "enabled", approved_socket);
    assert_eq!(setup.status, Status::Complete);
    assert!(setup.findings.is_empty());
    block_on(store.end_session(&setup.start_session)).unwrap();

    let mut store = reopen(&store);
    let session = fresh(&mut store);
    block_on(store.enter_goal(&session, "Check free disk space".into(), None)).unwrap();
    let task = block_on(store.poc_page_start(&session)).unwrap();
    assert_eq!(task.machine, setup.machine);
    assert_ne!(task.id, setup.id);
    assert!(task.template.is_none());
    let task = block_on(store.poc_prepare_next(&task, &session)).unwrap();
    let config = store.session_configuration(&session).unwrap();
    let request = crate::poc::inference::request_for_task(&store, &config, &task, &[]).unwrap();
    let request: Value = serde_json::from_slice(&request).unwrap();
    // A removal instruction can appear in a message or in an offered tool's schema.
    let guidance = serde_json::to_string_pretty(&json!({
        "messages": request["messages"],
        "tools": request["tools"],
    }))
    .unwrap()
    .replace(&session, "<session>")
    .replace(&task.id, "<task>");
    assert_eq!(
        guidance,
        include_str!("later-free-text-guidance.json")
            .strip_suffix('\n')
            .unwrap(),
    );

    let task = finish_request(&mut store, &task, done());
    let sockets = format!("{approved_socket}tcp LISTEN 0 128 192.0.2.1:8080 *:*\n");
    let task = measure(&mut store, task, "active", "enabled", &sockets);
    assert_eq!(task.verdict.as_deref(), Some(completion::FINDINGS));
    assert_eq!(task.findings.len(), 1, "{:?}", task.findings);
    assert_eq!(task.findings[0].field, crate::delivery::FieldId::Inbound);
    assert_eq!(
        task.findings[0].detail,
        "Something answers on tcp port 8080 that the declaration does not list"
    );
}

#[test]
fn completion_recheck_retires_queued_and_proposed_reports_without_dispatch() {
    for proposed in [false, true] {
        let mut store = declared(declaration(true));
        let task = begin(
            &mut store,
            vec!["printf first".into(), "printf second".into()],
        );
        let task = if proposed {
            change(&mut store, &task, Change::PrepareCheck)
        } else {
            task
        };
        let mut store = reopen(&store);
        let task = change(&mut store, &task, Change::Pause("seed_backup".into()));
        let task = change(&mut store, &task, Change::RetryChecks);
        assert!(task.proposal.is_none());
        for report in &task.reports {
            assert_eq!(report.status, "not run");
            assert_eq!(
                report.excerpt,
                "Complete re-check schedules only harness reads"
            );
            assert!(report.job.is_none() && report.exit_status.is_none());
        }
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
        let task = change(&mut store, &task, Change::PrepareCheck);
        let proposal = task.proposal.as_ref().unwrap();
        assert_eq!(proposal.check, Some(0));
        assert_eq!(proposal.report, None);
        assert_eq!(
            proposal.tool,
            exec("systemctl is-active -- 'example'.service")
        );
        let task = settle(&mut store, &task, 0, "active");
        let task = measure(&mut store, task, "active", "enabled", "");
        assert_eq!(task.status, Status::Complete);
        assert!(
            !task
                .completed
                .iter()
                .any(|step| step.0.starts_with("$report:"))
        );
    }

    // A re-check cannot discard a report's pending job or its later unknown outcome.
    let mut store = declared(declaration(true));
    let task = begin(
        &mut store,
        vec!["printf first".into(), "printf second".into()],
    );
    let task = change(&mut store, &task, Change::PrepareCheck);
    append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    let task = change(
        &mut store,
        &task,
        Change::Pause("collection interrupted".into()),
    );
    assert!(block_on(store.poc_change(&task.id, task.revision, Change::RetryChecks)).is_err());
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    let offer = store
        .poc_disposition_offer(&task.id, &task.start_session)
        .unwrap();
    let task =
        block_on(store.poc_dispose(&offer, crate::dispatch::Continuation::AsIfNotDone)).unwrap();
    let task = change(
        &mut store,
        &task,
        Change::Pause("complete re-check requested".into()),
    );
    let history = task.reports[0].clone();
    let completed = task.completed.clone();
    let task = change(&mut store, &task, Change::RetryChecks);
    assert_eq!(task.reports[0], history);
    assert_eq!(task.reports[0].status, "outcome unknown");
    assert_eq!(task.reports[1].status, "not run");
    assert_eq!(task.completed, completed);
    assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
}

#[test]
fn completion_scoped_ipv6_records_udp_and_matches_local_tcp() {
    use crate::declaration::{Inbound, Protocol};
    let mut d = crate::declaration::ad_hoc_minimum();
    let read = Read::Listeners;
    for address in [
        "[fe80::5054:ff:fe12:3456]%eth0",
        "[fe80::5054:ff:fe12:3456%eth0]",
    ] {
        let observation = read.observe(0, &format!("udp UNCONN 0 0 {address}:546 *:*\n"));
        let ReadObservation::Sockets(sockets) = &observation else {
            panic!("scoped UDP must be recorded: {observation:?}")
        };
        assert_eq!(sockets.len(), 1);
        assert_eq!(
            sockets[0],
            completion::Socket {
                proto: Protocol::Udp,
                port: 546,
                address: "fe80::5054:ff:fe12:3456".into()
            }
        );
        assert!(
            completion::judge(&d, std::slice::from_ref(&read), &[Some(observation)], &[]).delivered
        );
    }
    if let Field::Value(allowed) = &mut d.listeners.inbound {
        allowed.push(Inbound {
            proto: Protocol::Tcp,
            port: 8888,
            from: crate::declaration::From::None,
        });
    }
    for address in ["[::1]%lo", "[::1%lo]"] {
        let observation = read.observe(0, &format!("tcp LISTEN 0 128 {address}:8888 *:*\n"));
        let ReadObservation::Sockets(sockets) = &observation else {
            panic!("scoped TCP must be recorded: {observation:?}")
        };
        assert_eq!(sockets[0].address, "::1");
        assert!(
            completion::judge(&d, std::slice::from_ref(&read), &[Some(observation)], &[]).delivered
        );
    }
    for row in [
        "tcp LISTEN 0 128 [invalid]%lo:8888 *:*",
        "udp UNCONN 0 0 [fe80::1]%eth0:bad *:*",
        "tcp LISTEN 0 128 [fe80::1]%eth0:8888 *:*",
    ] {
        let observation = read.observe(0, row);
        assert!(
            !completion::judge(&d, std::slice::from_ref(&read), &[Some(observation)], &[])
                .delivered
        );
    }
}

#[test]
fn completion_optional_reports_never_judge_and_recheck_never_repeats_them() {
    for running in ["active", "inactive"] {
        let mut store = declared(declaration(true));
        let task = begin(&mut store, vec!["printf success; exit 0".into()]);
        let task = change(&mut store, &task, Change::PrepareCheck);
        assert!(task.proposal.as_ref().unwrap().report.is_some());
        let task = settle(
            &mut store,
            &task,
            if running == "active" { 1 } else { 0 },
            "success",
        );
        let task = measure(&mut store, task, running, "enabled", "");
        assert_eq!(task.status == Status::Complete, running == "active");
        assert_eq!(task.reports[0].status, "recorded");
        if running != "active" {
            let task = change(&mut store, &task, Change::RetryChecks);
            let task = measure(&mut store, task, "active", "enabled", "");
            assert_eq!(task.status, Status::Complete);
            assert_eq!(
                task.completed
                    .iter()
                    .filter(|s| s.0.starts_with("$report:"))
                    .count(),
                1
            );
        }
    }
    let mut store = declared(declaration(false));
    let mut task = begin(&mut store, vec!["systemctl stop example".into()]);
    // Reserve exactly the remaining read steps: the optional command must never dispatch.
    let limit = task.steps + task.read_plan.len() as u32;
    store.poc.get_mut(&task.id).unwrap().limits.steps = limit;
    task.limits.steps = limit;
    let task = measure(&mut store, task, "active", "", "");
    assert_eq!(task.status, Status::Complete);
    assert_eq!(task.reports[0].status, "not run");
    assert!(!task.completed.iter().any(|s| s.0.starts_with("$report:")));
}

#[test]
fn completion_unknown_reads_never_clear_findings_and_full_retry_can() {
    let d = declaration(true);
    let plan = completion::reads(&d).unwrap();
    let negative = vec![
        Some(ReadObservation::Running(false)),
        Some(ReadObservation::Enabled(true)),
        Some(ReadObservation::Sockets(vec![])),
    ];
    let old = completion::judge(&d, &plan, &negative, &[]).findings;
    let partial = completion::judge(
        &d,
        &plan,
        &[
            Some(ReadObservation::Running(true)),
            None,
            Some(ReadObservation::Sockets(vec![])),
        ],
        &old,
    );
    assert!(!partial.complete && !partial.delivered && partial.findings_unknown);
    assert_eq!(partial.findings, old);
    let mut store = declared(d);
    let task = begin(&mut store, vec![]);
    let task = change(&mut store, &task, Change::PrepareCheck);
    append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    evidence(&mut store, &task, record(&task, Some(0), "active"));
    assert_ne!(
        reopen(&store).poc_task(&task.id).unwrap().status,
        Status::Complete
    );
    let task = change(&mut store, &task, Change::Settle);
    let task = change(&mut store, &task, Change::PrepareCheck);
    let task = change(
        &mut store,
        &task,
        Change::Pause("read refused before dispatch".into()),
    );
    assert_ne!(task.status, Status::Complete);
    assert!(task.verdict.is_none());
    assert!(
        task.pause_reason
            .as_ref()
            .unwrap()
            .starts_with(completion::UNKNOWN)
    );
    let task = change(&mut store, &task, Change::RetryChecks);
    let task = measure(&mut store, task, "active", "enabled", "");
    assert_eq!(task.status, Status::Complete);
    for pointer in ["/services", "/listeners/outbound"] {
        let mut value = serde_json::to_value(declaration(true)).unwrap();
        *value.pointer_mut(pointer).unwrap() = json!("unspecified");
        let unstated = Declaration::parse(&value).unwrap();
        let plan = completion::reads(&unstated).unwrap();
        let good: Vec<_> = plan
            .iter()
            .map(|read| {
                Some(match read {
                    Read::Running { .. } => ReadObservation::Running(true),
                    Read::Enabled { .. } => ReadObservation::Enabled(true),
                    Read::SignIn { .. }
                    | Read::ControlCenter { .. }
                    | Read::Vitals
                    | Read::UnitLog { .. } => {
                        unreachable!("service-only declaration")
                    }
                    Read::Listeners => ReadObservation::Sockets(vec![]),
                })
            })
            .collect();
        let result = completion::judge(&unstated, &plan, &good, &[]);
        assert!(!result.complete && !result.delivered && result.findings_unknown);
        assert_eq!(
            completion::unstated(&unstated),
            Some(&pointer[1..].replace('/', ".")[..])
        );
        let mut store = declared(unstated);
        let task = begin(&mut store, vec![]);
        let task = change(&mut store, &task, Change::PrepareCheck);
        assert!(task.verdict.is_none());
        assert_eq!(task.status, Status::Paused);
        assert!(task.pause_reason.unwrap().contains("not stated"));
    }
    for exit in [127, 5] {
        let plan = completion::reads(&crate::declaration::ad_hoc_minimum()).unwrap();
        let result = completion::judge(
            &crate::declaration::ad_hoc_minimum(),
            &plan,
            &[Some(plan[0].observe(exit, ""))],
            &[],
        );
        assert!(result.complete && !result.delivered && !result.findings.is_empty());
    }
}

#[test]
fn completion_pending_disposed_read_stays_unknown_until_full_recheck() {
    for state in [
        crate::jobs::Record::Missing,
        crate::jobs::Record::Incomplete {
            machine: None,
            command: None,
        },
    ] {
        let mut store = declared(declaration(false));
        let task = begin(&mut store, vec![]);
        let task = change(&mut store, &task, Change::PrepareCheck);
        append(&mut store, &task, &task.start_session);
        let task = store.poc_task(&task.id).unwrap();
        assert!(block_on(store.poc_change(&task.id, task.revision, Change::Settle)).is_err());
        assert_ne!(
            reopen(&store).poc_task(&task.id).unwrap().status,
            Status::Complete
        );
        evidence(&mut store, &task, state);
        let task = change(
            &mut store,
            &task,
            Change::Wait {
                why: "read outcome not established".into(),
                running: false,
            },
        );
        let offer = store
            .poc_disposition_offer(&task.id, &task.start_session)
            .unwrap();
        let task = block_on(store.poc_dispose(&offer, crate::dispatch::Continuation::AsIfNotDone))
            .unwrap();
        let task = change(&mut store, &task, Change::PrepareCheck);
        assert_eq!(task.status, Status::Paused);
        assert_eq!(task.pause_reason.as_deref(), Some(completion::UNKNOWN));
        assert!(task.verdict.is_none());
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task);
        let task = change(&mut store, &task, Change::RetryChecks);
        let task = measure(&mut store, task, "active", "", "");
        assert_eq!(task.status, Status::Complete);
    }
}

#[test]
fn poc_confirmed_running_verification_keeps_waiting_after_reload() {
    let (mut fixture, task, session) = Fixture::new();
    let mut store = fixture.store.borrow_mut();
    let task = finish_request(&mut store, &task, done());
    let task = change(&mut store, &task, Change::PrepareCheck);
    assert!(task.proposal.as_ref().unwrap().check.is_some());
    append(&mut store, &task, &session);
    let pending = store.poc_task(&task.id).unwrap();
    let identity = pending.pending.as_ref().unwrap();
    let job = identity.job.clone();
    super::interruption_tests::reserve(
        &mut store,
        &crate::dispatch::LaunchAttempt {
            call: identity.call,
            job: job.clone(),
        },
        false,
    );
    drop(store);
    fixture.remote.borrow_mut().sends.insert(job.clone(), 1);
    fixture
        .remote
        .borrow_mut()
        .records
        .insert(job.clone(), record(&pending, None, ""));

    let session = fixture.reload();
    let waiting = block_on(run::drive(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();

    assert_eq!(waiting.status, Status::Waiting);
    assert_eq!(
        waiting.pause_reason.as_deref(),
        Some(crate::poc::wait::VERIFICATION_RUNNING)
    );
    assert_eq!(waiting.pending, pending.pending);
    assert!(waiting.verdict.is_none());
    assert_eq!(waiting.verification, pending.verification);
    assert_eq!(waiting.requests, pending.requests);
    assert!(fixture.store.borrow().eligible_tasks().contains(&waiting));
    assert!(fixture.store.borrow().dispatch.jobs.is_empty());
    assert_eq!(
        fixture.remote.borrow().reads.as_slice(),
        std::slice::from_ref(&job)
    );

    let waiting_revision = waiting.revision;
    let waiting_next = fixture.store.borrow().next;

    // The runner's five-minute marker still describes a live check. A fresh read
    // can later pick up its exit without settling or launching any other call here.
    let crate::jobs::Record::Present {
        machine,
        command,
        boot,
        current_boot,
        pid,
        ..
    } = record(&pending, None, "")
    else {
        unreachable!()
    };
    fixture.remote.borrow_mut().records.insert(
        job.clone(),
        crate::jobs::Record::Background {
            machine,
            command,
            boot,
            current_boot,
            pid,
            alive: true,
            stdout: String::new(),
            stderr: String::new(),
        },
    );
    let waiting = block_on(run::drive(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(waiting.status, Status::Waiting);
    assert_eq!(waiting.pending, pending.pending);
    assert_eq!(waiting.revision, waiting_revision);
    assert_eq!(fixture.store.borrow().next, waiting_next);
    assert!(fixture.store.borrow().dispatch.jobs.is_empty());
    assert!(fixture.store.borrow().eligible_tasks().contains(&waiting));

    fixture
        .remote
        .borrow_mut()
        .records
        .insert(job.clone(), record(&pending, Some(0), ""));
    let complete = block_on(run::drive(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(complete.status, Status::Complete);
    assert!(complete.pending.is_none());
    assert_eq!(complete.verification[0].job, job);
    assert_eq!(complete.verification[0].exit_status, Some(0));
    assert_eq!(complete.requests, pending.requests);
    let remote = fixture.remote.borrow();
    assert_eq!(remote.reads, [job.clone(), job.clone(), job.clone()]);
    assert_eq!(remote.sends, [(job, 1)].into());
}

#[test]
fn poc_running_verification_pauses_on_the_first_missing_read() {
    assert_running_verification_pauses_on_missing(false);
}

#[test]
fn poc_running_verification_pauses_on_missing_after_an_unreachable_read() {
    assert_running_verification_pauses_on_missing(true);
}

fn assert_running_verification_pauses_on_missing(unreachable_before_missing: bool) {
    let (mut fixture, task, session) = Fixture::new();
    let mut store = fixture.store.borrow_mut();
    let task = finish_request(&mut store, &task, done());
    let task = change(&mut store, &task, Change::PrepareCheck);
    append(&mut store, &task, &session);
    let task = store.poc_task(&task.id).unwrap();
    let pending = task.pending.as_ref().unwrap();
    super::interruption_tests::reserve(
        &mut store,
        &crate::dispatch::LaunchAttempt {
            call: pending.call,
            job: pending.job.clone(),
        },
        false,
    );
    drop(store);
    fixture
        .remote
        .borrow_mut()
        .sends
        .insert(pending.job.clone(), 1);
    fixture
        .remote
        .borrow_mut()
        .records
        .insert(pending.job.clone(), record(&task, None, ""));

    let waiting = block_on(run::resume(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(waiting.status, Status::Waiting);
    if unreachable_before_missing {
        fixture.unreachable = true;
        let unreachable = block_on(run::resume(
            &mut fixture,
            &mut Script::default(),
            &task.id,
            &session,
        ))
        .unwrap();
        assert_eq!(unreachable.status, Status::Waiting);
        assert_eq!(
            unreachable.pause_reason.as_deref(),
            Some(crate::poc::wait::UNREACHABLE)
        );
        fixture.unreachable = false;
    }
    fixture.drop_after_missing = true;
    fixture.remote.borrow_mut().records.remove(&pending.job);

    let paused = block_on(run::resume(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(paused.status, Status::Paused);
    assert_eq!(paused.pending, task.pending);
    if unreachable_before_missing {
        assert!(paused.inspection_record > waiting.inspection_record);
    } else {
        assert_eq!(paused.inspection_record, waiting.inspection_record);
    }
    let store = fixture.store.borrow();
    assert_eq!(store.dispatch.jobs.len(), 1);
    let offer = store.poc_disposition_offer(&task.id, &session).unwrap();
    assert_eq!(offer.pending, *pending);
    assert_eq!(offer.read, crate::jobs::State::Missing);
    let remote = fixture.remote.borrow();
    assert_eq!(remote.reads, [pending.job.clone(), pending.job.clone()]);
    assert_eq!(remote.sends, [(pending.job.clone(), 1)].into());
}

#[test]
fn poc_verification_pauses_on_missing_after_recovery_consumes_the_reservation() {
    let (mut fixture, task, session) = Fixture::new();
    let mut store = fixture.store.borrow_mut();
    let task = finish_request(&mut store, &task, done());
    let task = change(&mut store, &task, Change::PrepareCheck);
    append(&mut store, &task, &session);
    let task = store.poc_task(&task.id).unwrap();
    let pending = task.pending.as_ref().unwrap();
    evidence(&mut store, &task, crate::jobs::Record::Missing);
    assert!(store.poc_may_recover_missing_launch(&task));
    super::interruption_tests::reserve(
        &mut store,
        &crate::dispatch::LaunchAttempt {
            call: pending.call,
            job: pending.job.clone(),
        },
        true,
    );
    assert!(!store.poc_may_recover_missing_launch(&task));
    drop(store);

    fixture
        .remote
        .borrow_mut()
        .sends
        .insert(pending.job.clone(), 1);
    fixture.drop_after_missing = true;
    let paused = block_on(run::resume(
        &mut fixture,
        &mut Script::default(),
        &task.id,
        &session,
    ))
    .unwrap();
    assert_eq!(paused.status, Status::Paused);
    assert_eq!(paused.pending, task.pending);
    let offer = fixture
        .store
        .borrow()
        .poc_disposition_offer(&task.id, &session)
        .unwrap();
    assert_eq!(offer.pending, *pending);
    assert_eq!(offer.read, crate::jobs::State::Missing);
    let remote = fixture.remote.borrow();
    assert_eq!(remote.reads.as_slice(), std::slice::from_ref(&pending.job));
    assert_eq!(remote.sends, [(pending.job.clone(), 1)].into());
}

#[test]
fn poc_verification_liveness_requires_a_fresh_matching_observation() {
    let mut store = declared(declaration(false));
    let task = begin(&mut store, vec![]);
    let task = change(&mut store, &task, Change::PrepareCheck);
    append(&mut store, &task, &task.start_session);
    let task = store.poc_task(&task.id).unwrap();
    let pending = task.pending.as_ref().unwrap();
    let mut evidence = crate::jobs::Evidence {
        call: pending.call,
        job: pending.job.clone(),
        record: record(&task, None, ""),
    };
    assert!(block_on(store.job_evidence(&evidence)).is_err());
    super::interruption_tests::reserve(
        &mut store,
        &crate::dispatch::LaunchAttempt {
            call: pending.call,
            job: pending.job.clone(),
        },
        false,
    );
    let report = block_on(store.job_evidence(&evidence)).unwrap();
    assert!(report.number.is_none());
    assert_eq!(
        store.dispatch.calls[&pending.call].state,
        crate::dispatch::CallState::Unresolved
    );
    let value = serde_json::to_value(report).unwrap();
    assert!(run::verification_running(
        &task,
        std::slice::from_ref(&value)
    ));
    for (field, replacement) in [
        ("call", json!(pending.call + 1)),
        ("job", json!("another-job")),
        ("historical", json!(true)),
        ("failed", json!(true)),
        ("actionable", json!(false)),
        ("number", json!(1)),
    ] {
        let mut altered = value.clone();
        altered[field] = replacement;
        assert!(!run::verification_running(&task, &[altered]), "{field}");
    }
    if let crate::jobs::Record::Present { command, .. } = &mut evidence.record {
        *command = hex::encode("different-command");
    }
    let report = block_on(store.job_evidence(&evidence)).unwrap();
    assert!(!run::verification_running(
        &task,
        &[serde_json::to_value(report).unwrap()]
    ));
    if let crate::jobs::Record::Present { current_boot, .. } = &mut evidence.record {
        *current_boot = "different-boot".into();
    }
    let report = block_on(store.job_evidence(&evidence)).unwrap();
    assert_eq!(report.state, crate::jobs::State::Ended);
    assert!(!run::verification_running(
        &task,
        &[serde_json::to_value(report).unwrap()]
    ));
}

#[test]
fn poc_unreachable_check_waits_unprefixed_and_other_reasons_still_pause() {
    for unreachable in [true, false] {
        let mut store = declared(declaration(true));
        let task = begin(&mut store, vec![]);
        let task = change(&mut store, &task, Change::PrepareCheck);
        assert!(task.proposal.as_ref().unwrap().check.is_some());
        append(&mut store, &task, &task.start_session);
        let task = store.poc_task(&task.id).unwrap();
        let why = if unreachable {
            crate::poc::wait::UNREACHABLE
        } else {
            crate::poc::wait::RUNNING
        };
        let waited = change(
            &mut store,
            &task,
            Change::Wait {
                why: why.into(),
                running: true,
            },
        );
        assert!(waited.verdict.is_none());
        assert_eq!(waited.pending, task.pending);
        if unreachable {
            // Nothing was read: the check waits for the next read, with no verdict prefix.
            assert_eq!(waited.status, Status::Waiting);
            assert_eq!(waited.pause_reason.as_deref(), Some(why));
            assert!(store.eligible_tasks().iter().any(|t| t.id == task.id));
        } else {
            // Any other reason keeps the check pause with its prefix, as before.
            assert_eq!(waited.status, Status::Paused);
            assert!(
                waited
                    .pause_reason
                    .as_ref()
                    .unwrap()
                    .starts_with(completion::UNKNOWN)
            );
            assert!(!store.eligible_tasks().iter().any(|t| t.id == task.id));
        }
        assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), waited);
    }
}

/// Vaults that 1.0.0 wrote, each with one task that went through its checks. The checks of
/// `own-port-*` found only a port from the temporary range on the server's own address, which 1.0.0
/// reported and later builds do not (`Task::read_as_1_0`). In `own-port-stopped` it listens on
/// both loopback addresses, which 1.0.0 reported once.
#[test]
fn completion_1_0_task_vaults_open_and_keep_appending() {
    let vaults: BTreeMap<String, BTreeMap<String, String>> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/task-vaults-1.0.json"
    ))
    .unwrap();
    let open = |files| block_on(unlock(MemoryStorage::with_files(files), &Fixed, pass()));
    for (name, status, verdict) in [
        ("delivered", Status::Complete, Some(completion::DELIVERED)),
        ("listed-port-checked-again", Status::Verifying, None),
        (
            "own-port-open",
            Status::Complete,
            Some(completion::DELIVERED),
        ),
        ("own-port-checked-again", Status::Verifying, None),
        ("own-port-found-twice", Status::Verifying, None),
        (
            "own-port-stopped",
            Status::Abandoned,
            Some(completion::FINDINGS),
        ),
    ] {
        let files: BTreeMap<_, _> = vaults[name]
            .iter()
            .map(|(name, text)| (name.clone(), text.clone().into_bytes()))
            .collect();
        let mut store = open(files.clone()).unwrap_or_else(|why| panic!("{name}: {why}"));
        let task = store.poc.values().next().unwrap().clone();
        assert_eq!(
            (task.status, task.verdict.as_deref()),
            (status, verdict),
            "{name}"
        );
        if name == "own-port-stopped" {
            assert_eq!(
                task.findings
                    .iter()
                    .map(|finding| finding.detail.as_str())
                    .collect::<Vec<_>>(),
                ["Something answers on tcp port 42639 that the declaration does not list"]
            );
        }
        if status == Status::Verifying {
            let task = measure(&mut store, task, "active", "enabled", "");
            assert_eq!(task.status, Status::Complete, "{name}");
            assert_eq!(reopen(&store).poc_task(&task.id).unwrap(), task, "{name}");
        } else {
            let again = Change::RetryChecks;
            assert!(
                block_on(store.poc_change(&task.id, task.revision, again)).is_err(),
                "{name}: an ended task takes no change"
            );
            assert_eq!(store.storage.files(), files, "{name} unchanged");
        }
    }
    assert_eq!(vaults.len(), 6);
}

/// Replay compares a recorded command with the text this build makes (`task command association
/// differs`), so an edit here refuses every vault that holds one. The hashes are those of 1.0.0.
#[test]
fn completion_command_texts_are_those_of_1_0() {
    let service = Service {
        name: "example".into(),
        scope: Scope::System,
        lifecycle: Lifecycle::EnabledSurvivesReboot,
    };
    let sign_in = |url: &str| Read::SignIn { url: url.into() }.command();
    let running = Read::Running {
        service: service.clone(),
    }
    .command();
    let key = crate::store::ai_keys::MachineKey {
        name: "name".into(),
        record_id: "record".into(),
        application: "Hermes Agent".into(),
        path: "/path".into(),
        expires: None,
    };
    let texts = [
        crate::poc::check_batch::command(&[running.clone(), "it's".into()], 0),
        running,
        Read::Enabled { service }.command(),
        Read::Listeners.command(),
        Read::ControlCenter {
            hashes: ["a".repeat(64), "b".repeat(64)],
        }
        .command(),
        sign_in("https://example.test/a'b"),
        sign_in("http://example.onion/"),
        crate::store::ai_keys::command("/path", 73),
        crate::poc::key_renewal::remove_command(&key),
    ];
    use sha2::Digest;
    let hashes = texts.map(|text| hex::encode(&sha2::Sha256::digest(text.as_bytes())[..8]));
    assert_eq!(
        hashes,
        [
            "78e30d5ac5c37487",
            "2ab98944ea86dc71",
            "a8a53b728a6198a1",
            "1f31276b5fff6554",
            "157a74ed27068bd4",
            "5ba4038b3a64fee4",
            "ef8d71cdb11e5670",
            "0e83ed53c957df50",
            "9bc91014c59333a4",
        ]
    );
}
