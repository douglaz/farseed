//! Deterministic races at the actual worker consumers and release boundaries.
use super::*;

async fn fresh(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
) -> Result<String, String> {
    fresh_impl(None, run, tab, worker, saved).await
}
async fn fresh_session(
    site: &'static str,
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
) -> Result<session_operands::Session, String> {
    let raw = fresh_impl(Some(site), run, tab, worker, saved).await?;
    Ok(session_operands::selected(site, raw))
}
async fn fresh_impl(
    input_site: Option<&'static str>,
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
) -> Result<String, String> {
    reset(run, tab, worker, saved).await?;
    let result = infer(run, worker).await?;
    if completion::rejects(
        "lifecycle-repairs.initial_completion.finished_with_body",
        result["finished"] != true || result.get("body").is_none(),
    ) {
        return Err(format!(
            "lifecycle race prerequisite did not reach completion: {result}"
        ));
    }
    let original = if let Some(site) = input_site {
        session_operands::state(site, run, worker).await?
    } else {
        run.inspect(worker).await?
    };
    let session = original["sessions"]
        .as_array()
        .and_then(|ss| ss.iter().find(|s| s["bound_set"] == json!(["fixture"])))
        .and_then(|s| s["identity"].as_str())
        .map(str::to_owned);
    completion::prerequisite(
        "lifecycle-repairs.original_session.present",
        session.is_some(),
    );
    session.ok_or("fixture session".into())
}
async fn hold(run: &Run<'_>, worker: &Worker, point: &str) -> Result<(), String> {
    module(run,worker,&format!("self.raceReady=new Promise(ready=>m.test_hold_session_point({},new Promise(release=>self.raceRelease=release),ready));return true;",json!(point))).await?;
    Ok(())
}
async fn transition(
    run: &Run<'_>,
    worker: &Worker,
    session: &str,
    kind: &str,
) -> Result<(), String> {
    if kind == "expired" {
        let state = run.inspect(worker).await?;
        let mint = state["inference_calls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "mint" && c["intent"]["mint"]["session"] == session)
            .ok_or("mint")
            .checked("repairs.transition.mint")?;
        let intent = &mint["intent"]["mint"];
        let clock = &intent["evidence"]["clock"];
        let delta = intent["expires"]
            .as_u64()
            .ok_or("expiry")
            .checked("repairs.transition.expiry")?
            - clock["latest"]
                .as_u64()
                .ok_or("anchor")
                .checked("repairs.transition.anchor")?;
        module(
            run,
            worker,
            &format!(
                "return m.test_clock_sample({},{});",
                json!(
                    (clock["sent"]["monotonic"].as_u64().unwrap() + delta * 1_000_000).to_string()
                ),
                json!((clock["sent"]["wall"].as_u64().unwrap() + delta * 1_000_000).to_string())
            ),
        )
        .await?;
    } else if kind != "eligible" {
        module(
            run,
            worker,
            &format!(
                "await m.test_session_transition({},{});return true;",
                json!(session),
                json!(kind)
            ),
        )
        .await?;
    }
    Ok(())
}
async fn status(run: &Run<'_>, worker: &Worker) -> Result<(), String> {
    module(
        run,
        worker,
        "await m.publish_report(m.publication_generation(),'',await m.open());return true;",
    )
    .await?;
    Ok(())
}

pub(super) async fn run(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    let _scenario_span = completion::scenario("lifecycle_repairs.run");
    mint_custody(run, tab, worker, saved, cases).await?;
    clock_terminal(run, tab, worker, saved, cases).await?;
    command_writer(run, tab, worker, saved, cases).await?;
    command_release(run, tab, worker, saved, cases).await?;
    source_append(run, tab, worker, saved, cases).await?;
    documents(run, tab, worker, saved, cases).await?;
    publications(run, tab, worker, saved, cases).await?;
    prepared_publication(run, tab, worker, saved, cases).await?;
    status_carriers(run, tab, worker, saved, cases).await?;
    reset(run, tab, worker, saved).await
}

async fn clock_terminal(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for begun in [false, true] {
        let session = fresh(run, tab, worker, saved).await?;
        let before = run.inspect(worker).await?;
        let original = before["sessions"][0]["inference_limits"].clone();
        hold(run, worker, "finish_writer").await?;
        module(
            run,
            worker,
            &format!(
                "self.raceWork=m.verify_inference_clock({});await self.raceReady;return true;",
                json!(session)
            ),
        )
        .await?;
        if begun {
            module(run,worker,"self.raceMoveReady=new Promise(ready=>m.test_hold_move(new Promise(release=>self.raceMoveRelease=release),ready));self.raceRelease();await self.raceMoveReady;return true;").await?;
        }
        event(run, tab, "freeze").await?;
        module(
            run,
            worker,
            if begun {
                "self.raceMoveRelease();return true;"
            } else {
                "self.raceRelease();return true;"
            },
        )
        .await?;
        let result = module(run, worker, "return JSON.parse(await self.raceWork);").await?;
        event(run, tab, "resume").await?;
        let mut case = Case::new(
            "lifecycle_repairs.c001",
            &format!(
                "clock response {} terminal append cannot repair after processed freeze",
                if begun { "during begun" } else { "queued for" }
            ),
        );
        case.check(
            "lifecycle_repairs.a001",
            "late authenticated clock terminal retains original call and refusal",
            result["finished"] == true
                && result["call"].is_u64()
                && result.get("refused").is_some(),
        );
        let state = run.inspect(worker).await?;
        case.check(
            "lifecycle_repairs.a002",
            "old observation does not establish ordinary clock validity",
            state["sessions"][0]["inference_limits"]["state"] == "clock-withheld",
        );
        let sends = run.aggregator.count("/completion");
        case.check(
            "lifecycle_repairs.a003",
            "no completion can use the invalidated observation",
            infer(run, worker).await?.get("refused").is_some()
                && run.aggregator.count("/completion") == sends,
        );
        let opened = reader::read_at(
            "reader.call.lifecycle_repairs.clock_terminal",
            &store_files(&run.dump_at("file.lifecycle_repairs.dump.001", tab).await?),
            PASSPHRASE,
        )?;
        case.check(
            "lifecycle_repairs.a004",
            "independent reader retains late measured time terminal",
            opened.records.iter().any(|(_, b)| {
                crate::journal::event(b).is_ok_and(|v| {
                    v["inference_terminal"]["call"] == result["call"]
                        && v["inference_terminal"]["issuer_time"].is_u64()
                        && v["inference_terminal"]["clock_received"].is_object()
                })
            }),
        );
        let repaired = module(
            run,
            worker,
            &format!(
                "return JSON.parse(await m.verify_inference_clock({}));",
                json!(session)
            ),
        )
        .await?;
        case.check(
            "lifecycle_repairs.a005",
            "fresh current verification repairs same session",
            repaired["finished"] == true && repaired.get("refused").is_none(),
        );
        let current = run.inspect(worker).await?["sessions"][0]["inference_limits"].clone();
        for field in [
            "confirmed",
            "original_origin",
            "original_expiry",
            "observed_spend",
        ] {
            case.check(
                "lifecycle_repairs.a006",
                &format!("repair preserves original {field}"),
                current[field] == original[field],
            );
        }
        case.check(
            "lifecycle_repairs.a007",
            "same-generation eligible completion still sends",
            infer(run, worker).await?["finished"] == true
                && run.aggregator.count("/completion") == sends + 1,
        );
        case.finish(cases);
    }
    Ok(())
}

async fn command_writer(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for kind in ["eligible", "expired", "exhausted", "uncertain", "ended"] {
        let session = fresh(run, tab, worker, saved).await?;
        hold(run, worker, "command_writer").await?;
        let request = json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER,"command":"printf current-writer"});
        fresh_pace(run.relay);
        module(
            run,
            worker,
            &format!(
                "self.raceWork=m.run_command({});await self.raceReady;return true;",
                json!(request.to_string())
            ),
        )
        .await?;
        let before = run.inspect(worker).await?;
        let execs = run.seen.lock().unwrap().ssh_exec.len();
        let generation = module(run, worker, "return String(m.publication_generation());").await?;
        if kind == "expired" {
            transition(run, worker, &session, kind).await?;
        }
        module(run,worker,&format!("self.queueReady=new Promise(ready=>self.queueWork=m.test_writer_transition({},{},new Promise(release=>self.queueRelease=release),ready));await self.queueReady;self.raceRelease();await new Promise(r=>setTimeout(r,20));self.queueRelease();await self.queueWork;return true;",json!(session),json!(kind))).await?;
        module(run, worker, "self.raceRelease();return true;").await?;
        let result = module(run, worker, "return JSON.parse(await self.raceWork);").await?;
        let after = run.inspect(worker).await?;
        let admitted = kind == "eligible";
        if kind == "expired"
            && completion::rejects(
                "lifecycle-repairs.writer.expiry_established",
                after["sessions"][0]["inference_limits"]["state"] != "session expired",
            )
        {
            return Err(format!(
                "writer expiry prerequisite did not establish expiry: {}",
                after["sessions"]
            ));
        }
        let mut case = Case::new(
            "lifecycle_repairs.c002",
            &format!("command acquired writer validates affected session {kind} before intent"),
        );
        case.check(
            "lifecycle_repairs.a008",
            "transition does not rely on global end or generation",
            module(run, worker, "return String(m.publication_generation());").await? == generation,
        );
        case.check(
            "lifecycle_repairs.a009",
            "only eligible original caller records intent and job",
            after["commands"].as_array().unwrap().len()
                == before["commands"].as_array().unwrap().len() + usize::from(admitted),
        );
        case.check(
            "lifecycle_repairs.a010",
            "refused writer creates no barrier",
            admitted || after["calls"] == before["calls"],
        );
        case.check(
            "lifecycle_repairs.a011",
            "actual SSH send follows current eligibility",
            if admitted {
                result["outcome"]["done"] == true && run.seen.lock().unwrap().ssh_exec.len() > execs
            } else {
                result["outcome"].get("done").is_none()
                    && run.seen.lock().unwrap().ssh_exec.len() == execs
            },
        );
        case.finish(cases);
    }
    Ok(())
}

async fn documents(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for point in ["document_send", "document_release"] {
        for kind in ["eligible", "expired", "uncertain", "ended"] {
            let session = fresh_session(
                "lifecycle_repairs.document.pending_cleared",
                run,
                tab,
                worker,
                saved,
            )
            .await?;
            hold(run, worker, point).await?;
            status(run, worker).await?;
            run.aggregator.state.lock().unwrap().document = "scheduled hidden document".into();
            let count = run.aggregator.count_method("GET", "/document");
            let source = format!("{}/document", run.aggregator.origin);
            session_operands::entry("lifecycle_repairs.document.pending_cleared",run,tab,&format!("(()=>{{const card=document.querySelector('[data-machine=fixture]');card.querySelector('[data-goal-text]').value='Read the scheduled document';card.querySelector('[data-document-source]').value={};card.querySelector('[data-goal-enter]').click();return true;}})()",json!(source))).await?;
            module(run, worker, "await self.raceReady;return true;").await?;
            let generation =
                module(run, worker, "return String(m.publication_generation());").await?;
            transition(run, worker, &session, kind).await?;
            visibility(run, tab, "hidden").await?;
            module(run, worker, "self.raceRelease();return true;").await?;
            let mut state = Value::Null;
            {
                let observation = observer::Call::begin(
                    "lifecycle_repairs.document.pending_cleared",
                    "serial.observation",
                    Some(&tab.session),
                    json!({"bound":200,"false_sleep_ms":20,"requires_ready":false,"point":point,"transition":kind}),
                );
                for poll in 0..200 {
                    observation.attempt(poll + 1);
                    state = observation.session_document(run, worker, &session).await?;
                    if observation.poll(
                        poll + 1,
                        observation.session_predicate(&session, &state, None),
                    ) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            let mut case = Case::new(
                "lifecycle_repairs.c003",
                &format!("page goal document {point} checks affected session {kind}"),
            );
            case.check(
                "lifecycle_repairs.a012",
                "no global generation change masks individual transition",
                module(run, worker, "return String(m.publication_generation());").await?
                    == generation,
            );
            case.check(
                "lifecycle_repairs.a013",
                "document GET reaches only eligible send boundary",
                run.aggregator.count_method("GET", "/document")
                    == count + usize::from(point == "document_release" || kind == "eligible"),
            );
            case.check(
                "lifecycle_repairs.a014",
                "only current eligible document is retained",
                state["pending"] == false && state["retained"] == (kind == "eligible"),
            );
            case.check(
                "lifecycle_repairs.a015",
                "safe source history remains durable",
                run.inspect(worker).await?["goals"]
                    .as_array()
                    .is_some_and(|gs| {
                        gs.iter()
                            .any(|g| g["session"] == session && g["document_source"] == source)
                    }),
            );
            visibility(run, tab, "visible").await?;
            case.finish(cases);
        }
    }
    Ok(())
}

async fn publications(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for kind in ["eligible", "expired", "uncertain", "ended"] {
        let session = fresh(run, tab, worker, saved).await?;
        hold(run, worker, "publication_writer").await?;
        module(run,worker,"self.racePosted=[];const post=self.postMessage.bind(self);self.postMessage=value=>{self.racePosted.push(value);post(value);};return true;").await?;
        module(run,worker,&format!("const v=JSON.parse(await m.open());v.goal_outcome={{session:{},outcome:{{done:true}}}};self.raceWork=m.publish_report(m.publication_generation(),{},JSON.stringify(v));await self.raceReady;return true;",json!(session),json!(session))).await?;
        transition(run, worker, &session, kind).await?;
        module(
            run,
            worker,
            "self.raceRelease();await self.raceWork;return true;",
        )
        .await?;
        let dom=run.browser.evaluate(&tab.session,"({state:document.getElementById('tau-store').dataset.state,lock:!document.getElementById('tau-lock').hidden,text:document.getElementById('tau-task-setup').textContent,verify:!!document.querySelector('[data-verify-clock]'),other:!!document.querySelector('[data-machine=fixture-other] [data-goal-card]')})").await?;
        let mut case = Case::new(
            "lifecycle_repairs.c004",
            &format!("actual final postMessage and DOM keep current state after session {kind}"),
        );
        case.check(
            "lifecycle_repairs.a016",
            "unlocked app always retains explicit Lock",
            dom["state"] == "unlocked" && dom["lock"] == true,
        );
        case.check(
            "lifecycle_repairs.a017",
            "only eligible final result is actionable",
            dom["text"]
                .as_str()
                .is_some_and(|t| t.contains("Goal loop ended: done."))
                == (kind == "eligible"),
        );
        if kind == "uncertain" {
            case.check(
                "lifecycle_repairs.a018",
                "clock-withheld state retains verification control",
                dom["verify"] == true,
            );
        }
        if kind == "ended" {
            case.check(
                "lifecycle_repairs.a019",
                "other eligible session keeps its controls",
                dom["other"] == true,
            );
        }
        let posted = module(run, worker, "return self.racePosted;").await?;
        case.check(
            "lifecycle_repairs.a020",
            "actual posted payload contains no stale actionable outcome",
            posted.as_array().is_some_and(|messages| {
                // The worker also answers the page's own checks, which carry no store.
                let reports: Vec<_> = messages.iter().filter_map(|m| m.get("store")).collect();
                reports.iter().any(|s| s["store_state"] == "unlocked")
                    && reports
                        .iter()
                        .all(|s| s.get("goal_outcome").is_some() == (kind == "eligible"))
                    && messages
                        .iter()
                        .filter(|m| m.get("store").is_none())
                        .all(|m| !m.to_string().contains("goal_outcome"))
            }),
        );
        case.finish(cases);
    }
    Ok(())
}

async fn source_append(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for kind in ["eligible", "expired", "uncertain"] {
        let session = fresh_session(
            "lifecycle_repairs.source_append.completed",
            run,
            tab,
            worker,
            saved,
        )
        .await?;
        let state = run.inspect(worker).await?;
        let mint = state["inference_calls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "mint" && c["intent"]["mint"]["session"] == session)
            .ok_or("mint prerequisite")
            .checked("repairs.source_append.mint")?;
        let intent = &mint["intent"]["mint"];
        let clock = &intent["evidence"]["clock"];
        let delta = intent["expires"]
            .as_u64()
            .ok_or("expiry")
            .checked("repairs.source_append.expiry")?
            - clock["latest"]
                .as_u64()
                .ok_or("anchor")
                .checked("repairs.source_append.anchor")?;
        let sample = match kind {
            "expired" => Some((
                clock["sent"]["monotonic"].as_u64().unwrap() + delta * 1_000_000,
                clock["sent"]["wall"].as_u64().unwrap() + delta * 1_000_000,
            )),
            "uncertain" => Some((
                clock["sent"]["monotonic"].as_u64().unwrap() + 1_000_000,
                clock["sent"]["wall"].as_u64().unwrap() + 7_000_001,
            )),
            _ => None,
        };
        status(run, worker).await?;
        module(run,worker,"self.sourceReady=new Promise(ready=>m.test_hold_move(new Promise(release=>self.sourceRelease=release),ready));return true;").await?;
        let before = run.aggregator.count_method("GET", "/document");
        let source = format!("{}/document", run.aggregator.origin);
        session_operands::entry("lifecycle_repairs.source_append.completed",run,tab,&format!("(()=>{{const card=document.querySelector('[data-machine=fixture]');card.querySelector('[data-goal-text]').value='Read after source append';card.querySelector('[data-document-source]').value={};card.querySelector('[data-goal-enter]').click();return true;}})()",json!(source))).await?;
        module(run, worker, "await self.sourceReady;return true;").await?;
        if let Some((monotonic, wall)) = sample {
            module(
                run,
                worker,
                &format!(
                    "return m.test_clock_sample({},{});",
                    json!(monotonic.to_string()),
                    json!(wall.to_string())
                ),
            )
            .await?;
        }
        module(run, worker, "self.sourceRelease();return true;").await?;
        let mut complete = false;
        {
            let observation = observer::Call::begin(
                "lifecycle_repairs.source_append.completed",
                "serial.observation",
                Some(&tab.session),
                json!({"bound":200,"false_sleep_ms":20,"requires_ready":false,"transition":kind}),
            );
            for poll in 0..200 {
                observation.attempt(poll + 1);
                let state = observation.inspect(run, worker).await?;
                let document = observation.session_document(run, worker, &session).await?;
                complete = observation.session_predicate(&session, &document, Some(&state));
                if observation.poll(poll + 1, complete) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let mut case = Case::new(
            "lifecycle_repairs.c005",
            &format!(
                "individual session {kind} during begun goal source append fences document GET"
            ),
        );
        case.check(
            "lifecycle_repairs.a021",
            "source append completes whole as durable history",
            complete,
        );
        case.check(
            "lifecycle_repairs.a022",
            "current original limits govern actual GET after append",
            run.aggregator.count_method("GET", "/document")
                == before + usize::from(kind == "eligible"),
        );
        case.finish(cases);
    }
    Ok(())
}

async fn command_release(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for kind in ["eligible", "expired", "ended", "uncertain"] {
        let session = fresh(run, tab, worker, saved).await?;
        hold(run, worker, "command_release_writer").await?;
        let request = json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER,"command":"printf final-release-evidence"});
        fresh_pace(run.relay);
        module(
            run,
            worker,
            &format!(
                "self.raceWork=m.run_command({});await self.raceReady;return true;",
                json!(request.to_string())
            ),
        )
        .await?;
        transition(run, worker, &session, kind).await?;
        module(run, worker, "self.raceRelease();return true;").await?;
        let report = module(run, worker, "return JSON.parse(await self.raceWork);").await?;
        let outcome = &report["outcome"];
        let mut case = Case::new(
            "lifecycle_repairs.c006",
            &format!("final command release retains committed evidence after session {kind}"),
        );
        case.check(
            "lifecycle_repairs.a023",
            "only eligible final release carries done",
            (outcome["done"] == true) == (kind == "eligible"),
        );
        case.check(
            "lifecycle_repairs.a024",
            "committed call job terminal and exact output survive release",
            outcome["call"].is_u64()
                && outcome["terminal"].is_u64()
                && outcome["job_record"]["state"] == "finished"
                && outcome["job_record"]["stdout"] == "final-release-evidence",
        );
        if kind != "eligible" {
            case.check(
                "lifecycle_repairs.a025",
                "stale release is explicitly non-actionable history",
                outcome["historical"] == true && outcome["actionable"] == false,
            );
        }
        let opened = reader::read_at(
            "reader.call.lifecycle_repairs.command_release",
            &store_files(&run.dump_at("file.lifecycle_repairs.dump.002", tab).await?),
            PASSPHRASE,
        )?;
        case.check(
            "lifecycle_repairs.a026",
            "independent reader retains original final job evidence",
            opened.records.iter().any(|(n, b)| {
                Some(*n) == outcome["terminal"].as_u64()
                    && crate::journal::event(b).is_ok_and(|v| {
                        v["job_terminal"]["call"] == outcome["call"]
                            && v["job_terminal"]["record"] == outcome["job_record"]["record"]
                    })
            }),
        );
        case.finish(cases);
    }
    Ok(())
}

async fn prepared_publication(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for kind in ["eligible", "expired", "freeze"] {
        let session = fresh(run, tab, worker, saved).await?;
        let state = run.inspect(worker).await?;
        let mint = state["inference_calls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "mint" && c["intent"]["mint"]["session"] == session)
            .ok_or("affected mint")
            .checked("repairs.prepared_publication.mint")?;
        let intent = &mint["intent"]["mint"];
        let clock = &intent["evidence"]["clock"];
        let delta = intent["expires"].as_u64().unwrap() - clock["latest"].as_u64().unwrap();
        let monotonic = clock["sent"]["monotonic"].as_u64().unwrap() + delta * 1_000_000;
        let wall = clock["sent"]["wall"].as_u64().unwrap() + delta * 1_000_000;
        hold(run, worker, "publication_prepared").await?;
        module(run,worker,&format!("self.finalPosts=[];const post=self.postMessage.bind(self);self.postMessage=v=>{{self.finalPosts.push(v);post(v);}};const value=JSON.parse(await m.open());value.goal_outcome={{session:{},outcome:{{done:true}}}};self.finalPublication=m.publish_report(m.publication_generation(),{},JSON.stringify(value));await self.raceReady;return true;",json!(session),json!(session))).await?;
        if kind == "expired" {
            module(
                run,
                worker,
                &format!(
                    "return m.test_clock_sample({},{});",
                    json!(monotonic.to_string()),
                    json!(wall.to_string())
                ),
            )
            .await?;
        } else if kind == "freeze" {
            event(run, tab, "freeze").await?;
        }
        module(
            run,
            worker,
            "self.raceRelease();await self.finalPublication;return true;",
        )
        .await?;
        let posts = module(run, worker, "return self.finalPosts;").await?;
        let mut case = Case::new(
            "lifecycle_repairs.c007",
            &format!("prepared scanned publication validates final authority after {kind}"),
        );
        case.check(
            "lifecycle_repairs.a027",
            "only eligible prepared result reaches actual postMessage",
            posts.as_array().is_some_and(|ps| {
                !ps.is_empty()
                    && ps
                        .iter()
                        .all(|p| p["store"].get("goal_outcome").is_some() == (kind == "eligible"))
            }),
        );
        case.check("lifecycle_repairs.a028", "withheld prepared result keeps truthful unlocked state and Lock",run.browser.evaluate(&tab.session,"document.getElementById('tau-store').dataset.state==='unlocked'&&!document.getElementById('tau-lock').hidden").await?==true);
        if kind == "expired" {
            case.check(
                "lifecycle_repairs.a029",
                "expiry after protection is actually established",
                run.inspect(worker).await?["sessions"][0]["inference_limits"]["state"]
                    == "session expired",
            );
        }
        case.finish(cases);
    }
    Ok(())
}

async fn mint_custody(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for begun in [false, true] {
        reset(run, tab, worker, saved).await?;
        let initial = run.inspect(worker).await?;
        let session = initial["sessions"][0]["identity"]
            .as_str()
            .ok_or("mint session")
            .checked("repairs.mint_custody.session")?
            .to_owned();
        let confirmed = initial["sessions"][0]["inference_limits"]["confirmed"].clone();
        let mints = run.aggregator.count("/keys");
        let completions = run.aggregator.count("/completion");
        hold(run, worker, "mint_finish_writer").await?;
        module(run,worker,"self.mintWork=m.inference_request(JSON.stringify({machine:'fixture',messages:[{role:'user',content:'one original key'}]}));await self.raceReady;return true;").await?;
        if begun {
            module(run,worker,"self.mintMoveReady=new Promise(ready=>m.test_hold_move(new Promise(release=>self.mintMoveRelease=release),ready));self.raceRelease();await self.mintMoveReady;return true;").await?;
        }
        event(run, tab, "freeze").await?;
        module(
            run,
            worker,
            if begun {
                "self.mintMoveRelease();return true;"
            } else {
                "self.raceRelease();return true;"
            },
        )
        .await?;
        let result = module(run, worker, "return JSON.parse(await self.mintWork);").await?;
        let mut case = Case::new(
            "lifecycle_repairs.c008",
            &format!(
                "original mint key custody survives freeze {} terminal append with use withheld",
                if begun { "during begun" } else { "queued for" }
            ),
        );
        case.check(
            "lifecycle_repairs.a030",
            "old mint workflow publishes no ordinary body or completion",
            result.get("refused").is_some()
                && result.get("body").is_none()
                && run.aggregator.count("/completion") == completions,
        );
        let repaired = module(
            run,
            worker,
            &format!(
                "return JSON.parse(await m.verify_inference_clock({}));",
                json!(session)
            ),
        )
        .await?;
        case.check(
            "lifecycle_repairs.a031",
            "narrow fresh verification repairs same original key before ordinary resume",
            repaired["finished"] == true && repaired.get("refused").is_none(),
        );
        let withheld = infer(run, worker).await?;
        case.check(
            "lifecycle_repairs.a032",
            "clock repair alone grants no ordinary authority during suspension",
            withheld.get("refused").is_some() && run.aggregator.count("/completion") == completions,
        );
        event(run, tab, "resume").await?;
        let state = run.inspect(worker).await?;
        let mint = state["inference_calls"]
            .as_array()
            .ok_or_else(|| format!("missing mint history after resume: {state}"))
            .checked("repairs.mint_custody.history")?
            .iter()
            .find(|c| c["kind"] == "mint" && c["intent"]["mint"]["session"] == session)
            .ok_or("original mint terminal")
            .checked("repairs.mint_custody.terminal")?;
        case.check(
            "lifecycle_repairs.a033",
            "exact original lower-tier key remains held by the same non-ended session",
            mint["state"] == "finished"
                && mint["terminal"]["key_id"].is_string()
                && state["sessions"][0]["given"]
                    .as_array()
                    .is_some_and(|given| given.iter().any(|h| h["row"] == 2))
                && state["sessions"][0]["session_state"] == "running",
        );
        let limits = &state["sessions"][0]["inference_limits"];
        case.check(
            "lifecycle_repairs.a034",
            "custody and repair preserve original confirmed tuple origin expiry and consumption",
            limits["confirmed"] == confirmed
                && limits["original_origin"] == mint["intent"]["mint"]["evidence"]["origin"]
                && limits["original_expiry"] == mint["intent"]["mint"]["expires"]
                && limits["observed_spend"] == "0",
        );
        let next = infer(run, worker).await?;
        case.check(
            "lifecycle_repairs.a035",
            "fresh eligible request uses original key without replacement mint",
            next["finished"] == true
                && next.get("body").is_some()
                && run.aggregator.count("/completion") == completions + 1
                && run.aggregator.count("/keys") == mints + 1,
        );
        case.finish(cases);
    }
    Ok(())
}

async fn status_carriers(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    for carrier in ["ordinary", "delivery"] {
        for kind in ["eligible", "ended", "uncertain"] {
            let session = fresh(run, tab, worker, saved).await?;
            status(run, worker).await?;
            if carrier == "delivery" {
                module(
                    run,
                    worker,
                    &format!(
                        "await m.test_delivery_fixture({},'fixture',{});return true;",
                        json!(session),
                        json!(crate::delivery_cases::clean().to_string())
                    ),
                )
                .await?;
            }
            hold(run, worker, "publication_writer").await?;
            module(run,worker,"self.carrierPosts=[];const post=self.postMessage.bind(self);self.postMessage=v=>{self.carrierPosts.push(v);post(v);};return true;").await?;
            if carrier == "delivery" {
                setup_cases::click(run, tab, "[data-delivery-check=fixture]").await?;
                module(run, worker, "await self.raceReady;return true;").await?;
                let state = run.inspect(worker).await?;
                if completion::rejects(
                    "lifecycle-repairs.delivery.committed",
                    state["delivery"][0]["verdict"] != "Delivered",
                ) {
                    return Err(format!(
                        "delivery publication prerequisite never reached committed Delivered: {}",
                        state["delivery"]
                    ));
                }
            } else {
                module(run,worker,"self.carrierWork=m.publish_report(m.publication_generation(),'',await m.open());await self.raceReady;return true;").await?;
            }
            let generation =
                module(run, worker, "return String(m.publication_generation());").await?;
            if kind == "ended" {
                // Since f48035f, retiring the session also spawns its own status refresh
                // (src/store/authority.rs). Park it at the same writer point, so the first status
                // post captured below can only be the queued carrier publication's.
                module(run,worker,"self.retireReady=new Promise(ready=>m.test_hold_session_point('publication_writer',new Promise(release=>self.retireRelease=release),ready));return true;").await?;
            }
            transition(run, worker, &session, kind).await?;
            // A hold nothing visited is replaced by an open one, so no later publication parks.
            let retirement_parked = kind == "ended"
                && module(run,worker,"const parked=await Promise.race([self.retireReady.then(()=>true),new Promise(done=>setTimeout(()=>done(false),10000))]);if(!parked)m.test_hold_session_point('publication_writer',Promise.resolve(),()=>{});return parked;").await?
                    == true;
            module(run, worker, "self.raceRelease();return true;").await?;
            let mut posted = Value::Null;
            {
                let observation = observer::Call::begin(
                    "lifecycle_repairs.carrier.posted",
                    "serial.observation",
                    Some(&tab.session),
                    json!({"bound":200,"false_sleep_ms":20,"requires_ready":false,"carrier":carrier,"transition":kind}),
                );
                for poll in 0..200 {
                    observation.attempt(poll + 1);
                    posted = observation
                        .module(
                            run,
                            worker,
                            "return self.carrierPosts.find(p=>p.store)?.store??null;",
                        )
                        .await?;
                    if observation.poll(poll + 1, posted.is_object()) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            let mut case = Case::new(
                "lifecycle_repairs.c009",
                &format!(
                    "queued actual {carrier} publication refreshes current controls after individual session {kind}"
                ),
            );
            let current_generation =
                module(run, worker, "return String(m.publication_generation());").await?;
            let dom=run.browser.evaluate(&tab.session,"({lock:!document.getElementById('tau-lock').hidden,target:!!document.querySelector('[data-machine=fixture] [data-goal-card]'),other:!!document.querySelector('[data-machine=fixture-other] [data-goal-card]'),verify:!!document.querySelector('[data-machine=fixture] [data-verify-clock]'),delivery:!!document.querySelector('[data-delivery-check=fixture]')})").await?;
            let listed = posted["sessions"]
                .as_array()
                .and_then(|ss| ss.iter().find(|s| s["identity"] == session));
            let final_status = if kind == "ended" {
                // Since f48035f the routine publication lists only sessions that are not
                // ended. The ended session must leave `sessions` and be counted in its
                // machine's `earlier_session_count`, and its final status is read through the
                // protected session history page. That page answers only at the generation of
                // a routine report built after the session index last changed, and the newest
                // ended session is the last row of the last page.
                const PAGE_SIZE: u64 = 20; // SESSION_HISTORY_PAGE_SIZE in src/store.rs
                let count = posted["setup"]
                    .as_array()
                    .and_then(|rows| rows.iter().find(|row| row["entry"]["machine"] == "fixture"))
                    .and_then(|row| row["earlier_session_count"].as_u64())
                    .filter(|count| *count > 0);
                let page = count.map_or(0, |count| (count - 1) / PAGE_SIZE);
                let reply = if let (None, Some(_)) = (listed, count) {
                    module(
                        run,
                        worker,
                        &format!(
                            "self.carrierPosts=[];await m.publish_task_details(m.publication_generation(),undefined,{page},'fixture',undefined,'tracer-a036');return self.carrierPosts.find(p=>p.task_details?.request==='tracer-a036')?.task_details??null;"
                        ),
                    )
                    .await?
                } else {
                    Value::Null
                };
                let rows = reply["sessions"].as_array();
                println!(
                    "   retirement refresh parked: {retirement_parked}; ended session in routine sessions: {}; earlier_session_count: {count:?}; history page {page}: generation {}, count {}, rows {:?}",
                    listed.is_some(),
                    reply["generation"],
                    reply["count"],
                    rows.map(|rows| rows
                        .iter()
                        .map(|s| format!("{}={}", s["identity"], s["session_state"]))
                        .collect::<Vec<_>>())
                );
                retirement_parked
                    && listed.is_none()
                    && count.is_some_and(|count| {
                        reply["generation"] == generation
                            && reply["machine"] == "fixture"
                            && reply["page"] == page
                            && reply["count"] == count
                            && rows.is_some_and(|rows| {
                                rows.len() as u64 == count - page * PAGE_SIZE
                                    && rows.last().is_some_and(|s| {
                                        s["identity"] == session
                                            && s["session_state"] == "ended"
                                            && s["bound_set"] == json!(["fixture"])
                                    })
                            })
                    })
            } else {
                listed.is_some_and(|s| {
                    s["session_state"]
                        == if kind == "uncertain" {
                            "waiting"
                        } else {
                            "running"
                        }
                        && (kind != "uncertain"
                            || (s["readiness_reason"] == "clock uncertain; verification required"
                                && s["inference_limits"]["state"] == "clock-withheld"))
                })
            };
            case.check(
                "lifecycle_repairs.a036",
                "final status uses current affected session without a global generation change",
                current_generation == generation
                    && posted["store_state"] == "unlocked"
                    && final_status,
            );
            case.check(
                "lifecycle_repairs.a037",
                "Lock and another eligible session remain operable",
                dom["lock"] == true && dom["other"] == true,
            );
            case.check(
                "lifecycle_repairs.a038",
                "only eligible current target retains ordinary controls",
                dom["target"] == (kind == "eligible") && dom["delivery"] == (kind == "eligible"),
            );
            if kind == "uncertain" {
                case.check(
                    "lifecycle_repairs.a039",
                    "clock-withheld target retains narrow verification control",
                    dom["verify"] == true,
                );
            }
            if carrier == "delivery" && kind == "ended" {
                // Since 6e4f52f a machine no longer in use is published as a summary entry, and its
                // full entry opens on demand through publish_delivery_details. Check the summary
                // the update carries, then the full entry, which must still be the completed
                // verdict as history with placement disabled.
                let summary = &posted["delivery"][0];
                let full = module(
                    run,
                    worker,
                    "self.carrierPosts=[];await m.publish_delivery_details(m.publication_generation(),'fixture','tracer-a040',false);return self.carrierPosts.find(p=>p.delivery_details?.request==='tracer-a040')?.delivery_details??null;",
                )
                .await?;
                println!("   ended delivery summary: {summary}; full entry: {full}");
                case.check(
                    "lifecycle_repairs.a040",
                    "completed delivery remains safe history with placement disabled",
                    summary["machine"] == "fixture"
                        && summary["summary"] == true
                        && summary["verdict"] == "Delivered"
                        && summary.get("placement_eligible").is_none()
                        && full["kind"] == "entry"
                        && full["value"]["machine"] == "fixture"
                        && full["value"]["verdict"] == "Delivered"
                        && full["value"]["verdict_is_historical"] == true
                        && full["value"]["placement_eligible"] == false,
                );
            }
            if retirement_parked {
                let refreshed = module(run,worker,"self.carrierPosts=[];self.retireRelease();for(let i=0;i<200&&!self.carrierPosts.some(p=>p.store);i++)await new Promise(done=>setTimeout(done,20));return self.carrierPosts.some(p=>p.store);").await?;
                println!("   retirement refresh posted after its release: {refreshed}");
            }
            case.finish(cases);
        }
    }
    Ok(())
}
