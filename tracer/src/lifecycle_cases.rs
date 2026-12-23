//! Deterministic lifecycle consumers through the production page and worker.
use super::*;
#[path = "lifecycle_repairs.rs"]
mod repairs;

async fn event(run: &Run<'_>, tab: &Tab, name: &str) -> Result<(), String> {
    run.browser
        .evaluate(
            &tab.session,
            &format!("document.dispatchEvent(new Event({}));true", json!(name)),
        )
        .await?;
    // A worker round trip orders the processed transition before the next operation.
    module(
        run,
        &run.live_workers(tab)[0],
        "await new Promise(r=>setTimeout(r,20));return true;",
    )
    .await?;
    Ok(())
}

/// Every regular file under the fixture machine's root that holds `value` in any of the encodings
/// the leakage checks look for. Read only.
fn machine_files_holding(
    root: &std::path::Path,
    value: &[u8],
) -> Result<Vec<std::path::PathBuf>, String> {
    fn walk(
        path: &std::path::Path,
        needles: &[(String, Vec<u8>)],
        out: &mut Vec<std::path::PathBuf>,
    ) -> Result<(), String> {
        for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let kind = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if kind.is_dir() {
                walk(&path, needles, out)?;
            } else if kind.is_file()
                && !reader::found(needles, &std::fs::read(&path).map_err(|e| e.to_string())?)
                    .is_empty()
            {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, &reader::encodings("lifecycle input", value), &mut out)?;
    Ok(out)
}

/// The files a job's command writes its own output to: src/jobs/command.sh runs
/// `sh "$d/command" > "$d/stdout" 2> "$d/stderr"`, and src/jobs/read.sh returns exactly these two
/// as the record's stdout and stderr.
const COMMAND_OUTPUT_FILES: [&str; 2] = ["stdout", "stderr"];

/// The job identities of every call the page has recorded, from its replayed state.
fn call_jobs(state: &Value) -> std::collections::BTreeSet<String> {
    state["calls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|call| call["job"].as_str().map(str::to_owned))
        .collect()
}

async fn reset(run: &Run<'_>, tab: &Tab, worker: &mut Worker, saved: &Files) -> Result<(), String> {
    run.aggregator.state.lock().unwrap().hold_completion = false;
    run.aggregator.state.lock().unwrap().hold_revoke = false;
    *worker = run
        .reload("lifecycle_cases.rs::reload#1", tab, worker)
        .await?;
    run.put(tab, saved).await?;
    *worker = run
        .reload("lifecycle_cases.rs::reload#2", tab, worker)
        .await?;
    resume(run, tab, worker).await?;
    module(run, worker, "return await m.test_confirm_inference();").await?;
    Ok(())
}

pub(super) async fn run(
    run: &Run<'_>,
    tab: &mut Tab,
    worker: &mut Worker,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    let _scenario_span = completion::scenario("lifecycle_cases.run");
    // Each phase owns an isolated truthful fixture journal. Predecessor phases deliberately
    // leave possibly-sent calls unresolved; those holds must not bar this phase's positives.
    let previous = store_files(&run.dump_at("file.lifecycle_cases.dump.001", tab).await?);
    let mnemonic = reader::read_at("reader.call.lifecycle.original", &previous, PASSPHRASE)?
        .mnemonic_at("reader.aux.call.lifecycle.original.mnemonic")?;
    let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
    events.extend(reader::setup_events_at(
        "reader.aux.call.lifecycle.setup",
        &mnemonic,
        &["fixture", "fixture-other", "unpinned"],
    ));
    for machine in ["fixture", "fixture-other", "unpinned"] {
        events.push(
            json!({"setup":{"class":{"machine":machine,"answer":"no","class":"single_purpose"}}}),
        );
    }
    let account = run.aggregator.state.lock().unwrap().account.clone();
    events.push(json!({"inference_account":{"credential":account}}));
    let saved = reader::build_at("file.lifecycle_cases.build.001", PASSPHRASE, &events);
    locked_freeze(run, tab, worker, cases).await?;
    dedicated_approvals(run, tab, worker, &saved, cases).await?;
    aggregate_cap(run, tab, worker, &saved, cases).await?;
    unsent_mint(run, tab, worker, &saved, cases).await?;
    reset(run, tab, worker, &saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c001",
        "hidden scheduled work retains original session limits and held-credential output protection (CNF-7/69/82/95/102)",
    );
    // 4b2bd48 removed the placed-secret scan (`test_scan_fixture`, its encrypted scan-reference file,
    // its working copies and their reload) on purpose; docs/output-protection.md, "Row 23 is
    // removed from this PoC". Output protection now looks for exact copies of the credentials the
    // store holds, and replaces each with `tau_web::redaction::MARKER`. So the machine's file holds
    // one of those: the inference account credential this phase's store was built with. Every
    // check that read the placed secret back now reads this held credential back.
    let secret = account.as_str();
    let marker = tau_web::redaction::MARKER;
    let prior_state = run.inspect(worker).await?;
    let session = prior_state["sessions"][0]["identity"]
        .as_str()
        .ok_or("missing session")
        .checked("lifecycle.initial.session")?
        .to_string();
    // Calls already recorded before this case; only this case's own dispatches are removed later.
    let c001_prior = call_jobs(&prior_state);
    // Every SSH command the fixture receives from here through c002 is checked (a061) for the
    // held credential. Nothing in c001, expiry_case or c002 takes the fixture observations, and
    // the check refuses if the list ever shrinks below this count.
    let ssh_from = run.seen.lock().unwrap().ssh_exec.len();
    // A copy of the credential on the machine before it is put there is an earlier leak: report
    // it and stop, so that nothing below can remove it before goal_cases a005 reads the machine.
    let earlier = machine_files_holding(&run.sshd.machine.root, secret.as_bytes())?;
    if !earlier.is_empty() {
        return Err(format!(
            "the fixture machine already holds the store's inference account credential before c001 puts it there: {earlier:?}"
        ));
    }
    // The isolated machine owns these fixture bytes; the ordinary exec only reads them.
    let secret_path = run.sshd.machine.root.join("lifecycle-value");
    std::fs::write(&secret_path, secret).map_err(|e| e.to_string())?;
    module(run,worker,&format!("return m.test_model_target({});",json!(json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER}).to_string()))).await?;
    module(
        run,
        worker,
        &format!(
            "await m.goal_request({});await m.goal_accept({});return true;",
            json!(
                json!({"session":session,"text":"Read the fixture output","document_source":null})
                    .to_string()
            ),
            json!(json!({"session":session}).to_string())
        ),
    )
    .await?;
    let initial = infer(run, worker).await?;
    case.check(
        "lifecycle_cases.a001",
        "eligible initial inference establishes one original key",
        initial["finished"] == true,
    );
    let before = run.inspect(worker).await?;
    let mints = run.aggregator.count("/keys");
    let revokes = run.aggregator.count("/revoke");
    for iteration in 0..2 {
        let other = run
            .browser
            .call(None, "Target.createTarget", json!({"url":"about:blank"}))
            .await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        case.check(
            "lifecycle_cases.a002",
            "actual page is hidden",
            run.browser
                .evaluate(&tab.session, "document.visibilityState")
                .await?
                == "hidden",
        );
        let reply = module(run,worker,&format!("return await new Promise(resolve=>setTimeout(async()=>resolve(JSON.parse(await m.inference_request({}))),30));", json!(json!({"machine":"fixture","messages":[{"role":"user","content":"scheduled fixture turn"}]}).to_string()))).await?;
        case.check(
            "lifecycle_cases.a003",
            "scheduled model work completes hidden",
            reply["finished"] == true && reply.get("body").is_some(),
        );
        fresh_pace(run.relay);
        let output = module(run,worker,&format!("return JSON.parse(await m.test_model_tool({},{}));",json!(session),json!(json!({"name":"exec","arguments":{"machine":"fixture","command":format!("head -c 7 '{}'; tail -c +8 '{}'; cat '{}' >&2",secret_path.display(),secret_path.display(),secret_path.display())}}).to_string()))).await?;
        println!(
            "   actual tool stdout contains raw fixture secret: {}",
            output["stdout"]
                .as_str()
                .is_some_and(|s| s.contains(secret))
        );
        case.check(
            "lifecycle_cases.a004",
            "real tool output protection replaces the held credential in both stdout and stderr",
            output["stdout"] == marker
                && output["stderr"] == marker
                && !output.to_string().contains(secret),
        );
        let after = run.inspect(worker).await?;
        case.check(
            "lifecycle_cases.a005",
            "same session, binding, context and original expiry",
            after["sessions"][0]["identity"] == before["sessions"][0]["identity"]
                && after["sessions"][0]["bound_set"] == before["sessions"][0]["bound_set"]
                && after["sessions"][0]["goal"] == before["sessions"][0]["goal"]
                && after["sessions"][0]["inference_limits"]["original_expiry"]
                    == before["sessions"][0]["inference_limits"]["original_expiry"],
        );
        // Retired with the scan reference (4b2bd48): the third part compared the encrypted
        // scan-reference file before and after hiding. That file no longer exists; the mint and
        // revoke halves are unchanged.
        case.check(
            "lifecycle_cases.a006",
            "no replacement mint or revoke on hide",
            run.aggregator.count("/keys") == mints && run.aggregator.count("/revoke") == revokes,
        );
        let original_limits = after["sessions"][0]["inference_limits"].clone();
        run.aggregator.state.lock().unwrap().credit_hundredths += 100;
        case.check("lifecycle_cases.a007", "synthetic account credit neither changes the original tuple nor replenishes observed consumption",run.inspect(worker).await?["sessions"][0]["inference_limits"]==original_limits);
        if iteration == 0 {
            // The notice belongs to the running work's own screen, which the server's card opens.
            let opened = run
                .browser
                .evaluate(
                    &tab.session,
                    "(() => { document.querySelector('#m2-home-machines [data-machine-name=fixture]').click(); return document.body.dataset.screen; })()",
                )
                .await?;
            event(run, tab, "freeze").await?;
            let shown = run
                .browser
                .evaluate(
                    &tab.session,
                    "(() => ({
                        lifecycle: document.getElementById('tau-store-state').dataset.lifecycle,
                        lock: !document.getElementById('tau-lock').hidden,
                        screen: document.body.dataset.screen,
                        notice: document.getElementById('m2-plan-approvals').textContent,
                        visible: document.getElementById('m2-plan-approvals').checkVisibility(),
                    }))()",
                )
                .await?;
            case.check(
                "lifecycle_cases.a008",
                "actual page shows a visible reconciliation notice while retaining Lock",
                opened == "installing"
                    && shown["lifecycle"] == "reconciling"
                    && shown["lock"] == true
                    && shown["visible"] == true
                    && shown["notice"] == "Checking saved work after an interruption…",
            );
            let withheld = infer(run, worker).await?;
            case.check(
                "lifecycle_cases.a009",
                "processed freeze withholds ordinary work while retaining writer",
                withheld.get("refused").is_some() && run.live_workers(tab) == vec![worker.clone()],
            );
            let verified = module(
                run,
                worker,
                &format!(
                    "return JSON.parse(await m.verify_inference_clock({}));",
                    json!(session)
                ),
            )
            .await?;
            case.check("lifecycle_cases.a010", "narrow authenticated time read succeeds hidden while ordinary authority is withheld",verified["finished"]==true && run.aggregator.count_method("GET","/time")>0);
            event(run, tab, "resume").await?;
            case.check(
                "lifecycle_cases.a011",
                "hidden freeze return retains eligible key",
                infer(run, worker).await?["finished"] == true,
            );
            fresh_pace(run.relay);
            let output=run.harness_run("lifecycle_cases.rs#1", worker,json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER,"command":format!("cat '{}'",secret_path.display())})).await?;
            case.check(
                "lifecycle_cases.a012",
                "same held credential is replaced in actual normal dispatch after authenticated reload",
                output["outcome"]["stdout"] == marker
                    && output["outcome"]["job_record"]["record"]["stdout"] == hex::encode(marker),
            );
        }
        run.browser
            .call(
                None,
                "Target.activateTarget",
                json!({"targetId":tab.target}),
            )
            .await?;
        run.browser
            .call(
                None,
                "Target.closeTarget",
                json!({"targetId":other["targetId"]}),
            )
            .await?;
    }
    let (second_tab, second_worker) = run.open(&tab.origin, true).await?;
    case.check(
        "lifecycle_cases.a013",
        "second page waits in-use without taking over hidden writer",
        run.inspect(&second_worker).await?["state"] == "unopened"
            && run.live_workers(tab) == vec![worker.clone()],
    );
    let second_locked = observer::second_worker_locked(run, &second_worker).await?;
    case.branch(
        "second-worker",
        if second_locked { "locked" } else { "unopened" },
    );
    if second_locked {
        let result = module(
            run,
            &second_worker,
            &format!(
                "return JSON.parse(await m.unlock(new TextEncoder().encode({})));",
                json!(PASSPHRASE)
            ),
        )
        .await?;
        case.check(
            "lifecycle_cases.a014",
            "a second instance cannot unwrap the store while the original writer can act",
            result["state"] != "unlocked",
        );
    }
    run.browser
        .call(
            None,
            "Target.closeTarget",
            json!({"targetId":second_tab.target}),
        )
        .await?;
    run.browser
        .call(
            None,
            "Target.activateTarget",
            json!({"targetId":tab.target}),
        )
        .await?;
    // a015 ("working copy loss withholds output rather than arming empty set") and a016
    // ("read-only reload restores the original reference") are retired with the scan reference
    // (4b2bd48): there are no scan-reference working copies to lose and no reference to reload
    // (`test_scan_reload` is gone with them). Held credentials come from the unlocked store itself.
    let other = run
        .browser
        .call(None, "Target.createTarget", json!({"url":"about:blank"}))
        .await?;
    let (command_input, command) = fixture_inputs::command(run, worker, &case.id, &secret_path);
    fresh_pace(run.relay);
    let request = json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER,"command":command});
    fixture_inputs::command_module(
        &command_input,
        run,
        worker,
        &format!(
            "self.interruptedJob=m.run_command({});return true;",
            json!(request.to_string())
        ),
    )
    .await?;
    case.check(
        "lifecycle_cases.a017",
        "independent machine observes the original detached job before processed freeze",
        settle_for(
            "lifecycle.hidden.job_launched",
            run.seen,
            5,
            json!({"command":"source hidden lifecycle detached command"}),
            |_, observation| {
                fixture_predicates::launched(run, &command_input, &command, observation)
            },
        )
        .await,
    );
    event(run, tab, "freeze").await?;
    let interrupted = module(run, worker, "return JSON.parse(await self.interruptedJob);").await?;
    case.check(
        "lifecycle_cases.a018",
        "possibly sent job remains unresolved without a replacement launch",
        interrupted["outcome"]["unresolved"] == true,
    );
    let original_call = interrupted["outcome"]["call"].clone();
    module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.verify_inference_clock({}));",
            json!(session)
        ),
    )
    .await?;
    run.browser
        .call(
            None,
            "Target.activateTarget",
            json!({"targetId":tab.target}),
        )
        .await?;
    run.browser
        .call(
            None,
            "Target.closeTarget",
            json!({"targetId":other["targetId"]}),
        )
        .await?;
    event(run, tab, "resume").await?;
    fresh_pace(run.relay);
    let collected = module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.collect_jobs({}));",
            json!(request.to_string())
        ),
    )
    .await?;
    let records = collected["outcome"]["collected"]
        .as_array()
        .ok_or("missing collection")
        .checked("lifecycle.collection.array")?;
    let record = records
        .iter()
        .find(|r| r["call"] == original_call)
        .ok_or_else(|| format!("original lifecycle job {original_call} not collected: interrupted={interrupted}; collection={collected}")).checked("lifecycle.collection.original")?;
    println!("   collected original lifecycle job: {record}");
    case.check(
        "lifecycle_cases.a019",
        "hidden freeze to visible return collects original job and protects both nested copies",
        record["stdout"] == marker
            && record["record"]["stdout"] == hex::encode(marker)
            && record["state"] == "finished",
    );
    case.check(
        "lifecycle_cases.a020",
        "collection does not replay the mutation",
        run.sshd
            .machine
            .launches()
            .iter()
            .filter(|(_, j)| j.command == command.as_bytes())
            .count()
            == 1,
    );
    let original_job = record["job"]
        .as_str()
        .ok_or("job identity")
        .checked("lifecycle.collection.job")?;
    case.check(
        "lifecycle_cases.a021",
        "machine output artifact retains original bytes outside browser scanning",
        std::fs::read(run.sshd.machine.path(original_job, "stdout")).map_err(|e| e.to_string())?
            == secret.as_bytes(),
    );
    drop(command_input);
    case.finish(cases);
    // This case's own dispatches, by the job identities in the page's own call records, read
    // before the next reset replaces the store.
    let mut input_jobs: std::collections::BTreeSet<String> = call_jobs(&run.inspect(worker).await?)
        .difference(&c001_prior)
        .cloned()
        .collect();

    expiry_case(run, tab, worker, &saved, cases).await?;

    reset(run, tab, worker, &saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c002",
        "page-started goal keeps scheduled hidden context and scans actual model input (CNF-82/95/102)",
    );
    let c002_state = session_operands::state("lifecycle.hidden_goal.done", run, worker).await?;
    let c002_prior = call_jobs(&c002_state);
    let session = c002_state["sessions"][0]["identity"]
        .as_str()
        .ok_or("session")?
        .to_string();
    let session = session_operands::selected("lifecycle.hidden_goal.done", session);
    // The store holds `secret` (the inference account credential) from `saved`; no placed secret
    // is registered any more (4b2bd48).
    module(run,worker,&format!("return m.test_model_target({});",json!(json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER}).to_string()))).await?;
    session_operands::entry("lifecycle.hidden_goal.done",run,tab,&format!("(()=>{{const card=document.querySelector('[data-goal-card=\"{}\"]');card.querySelector('[data-goal-text]').value='Read the fixture service output';card.querySelector('[data-goal-enter]').click();return true;}})()",session)).await?;
    {
        let observation = observer::Call::begin(
            "lifecycle.hidden_goal.recorded",
            "serial.observation",
            Some(&tab.session),
            json!({"bound":100,"false_sleep_ms":10,"requires_ready":false,"machine":"first"}),
        );
        for poll in 0..100 {
            observation.attempt(poll + 1);
            if observation.poll(
                poll + 1,
                observation.inspect(run, worker).await?["goals"]
                    .as_array()
                    .is_some_and(|g| !g.is_empty()),
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let command = format!("cat '{}'", secret_path.display());
    run.aggregator.state.lock().unwrap().script = vec![
        json!({"name":"exec","arguments":{"machine":"fixture","command":command}}),
        json!({"name":"done","arguments":{"machine":"fixture"}}),
    ]
    .into();
    module(run,worker,"self.hiddenGoalReady=new Promise(ready=>m.test_hold_session_point('goal_turn',new Promise(release=>self.releaseHiddenGoal=release),ready));return true;").await?;
    setup_cases::click(run, tab, &format!("[data-start-accepted-goal='{session}']")).await?;
    module(run, worker, "await self.hiddenGoalReady;return true;").await?;
    let from = run.aggregator.requests.lock().unwrap().len();
    let other = run
        .browser
        .call(None, "Target.createTarget", json!({"url":"about:blank"}))
        .await?;
    event(run, tab, "freeze").await?;
    event(run, tab, "resume").await?;
    module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.verify_inference_clock({}));",
            json!(session)
        ),
    )
    .await?;
    fresh_pace(run.relay);
    module(run, worker, "self.releaseHiddenGoal();return true;").await?;
    let mut done = false;
    {
        let observation = observer::Call::begin(
            "lifecycle.hidden_goal.done",
            "serial.observation",
            Some(&tab.session),
            json!({"bound":300,"false_sleep_ms":20,"requires_ready":false,"machine":"first"}),
        );
        for poll in 0..300 {
            observation.attempt(poll + 1);
            done = observation
                .session_hidden_done(run, &tab.session, &session)
                .await?;
            if observation.poll(poll + 1, done) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    case.check(
        "lifecycle_cases.a022",
        "real page-to-worker goal loop reaches done while hidden without new consent",
        done && run
            .browser
            .evaluate(&tab.session, "document.visibilityState")
            .await?
            == "hidden",
    );
    let bodies: Vec<Value> = run
        .aggregator
        .requests
        .lock()
        .unwrap()
        .iter()
        .skip(from)
        .filter(|r| r.starts_with(b"POST /completion "))
        .filter_map(|r| request_body(r))
        .collect();
    println!(
        "   actual next request contains raw fixture secret: {}",
        bodies
            .get(1)
            .is_some_and(|b| b.to_string().contains(secret))
    );
    case.check(
        "lifecycle_cases.a023",
        "actual next model input contains the marker and no exact held credential",
        bodies.len() == 2
            && bodies[1].to_string().contains(marker)
            && !bodies[1].to_string().contains(secret),
    );
    let posted = run
        .browser
        .evaluate(
            &tab.session,
            "document.getElementById('tau-task-setup').textContent",
        )
        .await?;
    case.check(
        "lifecycle_cases.a024",
        "page publication retains the safe final outcome",
        posted
            .as_str()
            .is_some_and(|s| s.contains("Goal loop ended: done.") && !s.contains(secret)),
    );
    run.browser
        .call(
            None,
            "Target.activateTarget",
            json!({"targetId":tab.target}),
        )
        .await?;
    run.browser
        .call(
            None,
            "Target.closeTarget",
            json!({"targetId":other["targetId"]}),
        )
        .await?;
    // The page's launch script writes the job files itself, and the cleanup below removes the
    // command output files before goal_cases a005 reads the machine. So every SSH command sent
    // since c001 began must exclude the held credential, in every encoding a004 checks.
    let commands = {
        let seen = run.seen.lock().unwrap();
        if seen.ssh_exec.len() < ssh_from {
            return Err(format!(
                "fixture SSH observations were taken during c001/c002: {} < {ssh_from}",
                seen.ssh_exec.len()
            ));
        }
        seen.ssh_exec[ssh_from..].to_vec()
    };
    let wire_needles = crate::goal_cases::command_needles(&reader::encodings(
        "lifecycle input",
        secret.as_bytes(),
    ));
    println!(
        "   lifecycle SSH commands checked for the held credential: {}",
        commands.len()
    );
    case.check(
        "lifecycle_cases.a061",
        "lifecycle SSH commands exclude the held credential",
        !commands.is_empty()
            && commands
                .iter()
                .all(|c| reader::found(&wire_needles, c).is_empty()),
    );
    case.finish(cases);
    // The held credential went onto the shared fixture machine only as input for c001 and c002.
    // Later cases (goal_cases a005) require the machine's job files to hold no held credential, so
    // remove exactly the input file and, in the job directories of c001's and c002's own
    // dispatches (named by the page's call records), only the command's own captured output.
    // Any other copy, in those directories or elsewhere, stays on the machine for a005 to report.
    input_jobs.extend(
        call_jobs(&run.inspect(worker).await?)
            .difference(&c002_prior)
            .cloned(),
    );
    std::fs::remove_file(&secret_path).map_err(|e| e.to_string())?;
    for job in &input_jobs {
        if !tau_web::jobs::valid_id(job) {
            return Err(format!(
                "lifecycle input job identity is not a job id: {job:?}"
            ));
        }
        for name in COMMAND_OUTPUT_FILES {
            let path = run.sshd.machine.path(job, name);
            // Only the command's own captured output may go; never another file of the job.
            if !COMMAND_OUTPUT_FILES
                .contains(&path.file_name().and_then(|n| n.to_str()).unwrap_or(""))
                || path.parent() != Some(run.sshd.machine.root.join("jobs").join(job).as_path())
            {
                return Err(format!("not a command output file of job {job}: {path:?}"));
            }
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            }
        }
    }
    println!(
        "   removed the lifecycle input file and the command output of {} input jobs",
        input_jobs.len()
    );

    for begun in [false, true] {
        reset(run, tab, worker, &saved).await?;
        infer(run, worker).await?;
        let mut case = Case::new(
            "lifecycle_cases.c003",
            if begun {
                "freeze finishes a begun command append whole and fences its send (CNF-29/40/82)"
            } else {
                "freeze refuses a queued command append before it begins (CNF-29/40/82)"
            },
        );
        let before = run.inspect(worker).await?;
        let request = json!({"machine":"fixture","relay":run.relay.url,"host":"127.0.0.1","port":run.sshd.port,"user":SSH_USER,"command":"printf lifecycle-append"});
        if begun {
            module(run,worker,"self.appendReady=new Promise(ready=>m.test_hold_move(new Promise(release=>self.releaseAppend=release),ready));return true;").await?;
        } else {
            module(run,worker,"self.appendReady=new Promise(ready=>m.test_hold_session_point('command_writer',new Promise(release=>self.releaseAppend=release),ready));return true;").await?;
        }
        fresh_pace(run.relay);
        let execs = run.seen.lock().unwrap().ssh_exec.len();
        module(
            run,
            worker,
            &format!(
                "self.appendOperation=m.run_command({});return true;",
                json!(request.to_string())
            ),
        )
        .await?;
        module(run, worker, "await self.appendReady;return true;").await?;
        if !begun {
            module(run,worker,"self.writerReady=new Promise(ready=>self.queuedWriter=m.test_writer(new Promise(release=>self.releaseQueuedWriter=release),ready));await self.writerReady;self.releaseAppend();await new Promise(r=>setTimeout(r,0));return true;").await?;
        }
        event(run, tab, "freeze").await?;
        if begun {
            module(run, worker, "self.releaseAppend();return true;").await?;
        } else {
            module(
                run,
                worker,
                "self.releaseQueuedWriter();await self.queuedWriter;return true;",
            )
            .await?;
        }
        let result = module(
            run,
            worker,
            "return JSON.parse(await self.appendOperation);",
        )
        .await?;
        case.check(
            "lifecycle_cases.a025",
            "no command exec crosses the processed freeze",
            run.seen.lock().unwrap().ssh_exec.len() == execs
                && result["outcome"].get("done").is_none(),
        );
        event(run, tab, "resume").await?;
        let after = run.inspect(worker).await?;
        case.check(
            "lifecycle_cases.a026",
            "only an already begun durable append can add its original intent",
            after["commands"].as_array().unwrap().len()
                == before["commands"].as_array().unwrap().len() + usize::from(begun),
        );
        if begun {
            case.check(
                "lifecycle_cases.a027",
                "committed original command remains unresolved",
                after["calls"].as_array().unwrap().last().is_some_and(|c| {
                    c["state"] == "unresolved" && c["call"] == result["outcome"]["call"]
                }),
            );
        }
        case.finish(cases);
    }

    boundaries(run, tab, worker, &saved, cases).await?;
    if selection::value("TAU_TRACER_INFERENCE_PHASE").as_deref() != Ok("lifecycle-core") {
        repairs::run(run, tab, worker, &saved, cases).await?;
    }
    Ok(())
}

async fn boundaries(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    reset(run, tab, worker, saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c004",
        "freeze fences stale model and publication results without replacing their intent (CNF-29/69/82/102)",
    );
    infer(run, worker).await?;
    run.aggregator.state.lock().unwrap().hold_completion = true;
    let completions =
        counter_inputs::baseline("lifecycle.boundaries.wait_completion", run, "/completion");
    observer::counter_input(
        "lifecycle.boundaries.wait_completion",
        "/completion",
        completions + 1,
    );
    counter_inputs::module("lifecycle.boundaries.wait_completion", run,worker,"self.pendingLifecycle=m.inference_request(JSON.stringify({machine:'fixture',messages:[{role:'user',content:'late fixture turn'}]}));self.oldGeneration=m.publication_generation();return true;").await?;
    wait_count(
        "lifecycle.boundaries.wait_completion",
        run,
        "/completion",
        completions + 1,
    )
    .await?;
    event(run, tab, "freeze").await?;
    let result = module(
        run,
        worker,
        "return JSON.parse(await self.pendingLifecycle);",
    )
    .await?;
    case.check(
        "lifecycle_cases.a028",
        "possibly sent completion remains unresolved and supplies no actionable body",
        result["unresolved"] == true && result.get("body").is_none(),
    );
    run.aggregator.state.lock().unwrap().hold_completion = false;
    event(run, tab, "resume").await?;
    let session = run.inspect(worker).await?["sessions"][0]["identity"]
        .as_str()
        .ok_or("session")
        .checked("lifecycle.boundaries.session")?
        .to_string();
    println!(
        "   actual completion count before clock repair: {} (expected {})",
        run.aggregator.count("/completion"),
        completions + 1
    );
    let uncertain = infer(run, worker).await?;
    println!(
        "   actual uncertain-clock completion count after attempted ordinary send: {} (expected {})",
        run.aggregator.count("/completion"),
        completions + 1
    );
    case.check(
        "lifecycle_cases.a029",
        "clock remains withheld until justified observation",
        uncertain.get("refused").is_some()
            && run.aggregator.count("/completion") == completions + 1,
    );
    module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.verify_inference_clock({}));",
            json!(session)
        ),
    )
    .await?;
    let stale=module(run,worker,&format!("return JSON.parse(await m.protect_publication(self.oldGeneration,{},JSON.stringify({{state:'unlocked',goal_outcome:{{done:true}}}})));",json!(session))).await?;
    case.check(
        "lifecycle_cases.a030",
        "an old scanned publication cannot become actionable after repair",
        stale["state"] == "unlocked"
            && stale.get("goal_outcome").is_none()
            && stale.get("error").is_some(),
    );
    module(run,worker,&format!("const current=JSON.parse(await m.open());current.goal_outcome={{session:{},outcome:{{done:true}}}};await m.publish_report(self.oldGeneration,{},JSON.stringify(current));return true;",json!(session),json!(session))).await?;
    case.check("lifecycle_cases.a031", "actual posted store message cannot render a stale done result",!run.browser.evaluate(&tab.session,"document.getElementById('tau-task-setup').textContent.includes('Goal loop ended: done.')").await?.as_bool().unwrap_or(true));
    case.check(
        "lifecycle_cases.a032",
        "next eligible inference uses the original key without retrying lost request",
        infer(run, worker).await?["finished"] == true
            && run.aggregator.count("/completion") == completions + 2,
    );
    case.finish(cases);
    for frozen in [false, true] {
        reset(run, tab, worker, saved).await?;
        infer(run, worker).await?;
        let mut case = Case::new(
            "lifecycle_cases.c005",
            if frozen {
                "actual transport rechecks authority after a queued send boundary (CNF-69/82)"
            } else {
                "actual transport allows the nearest eligible queued send (CNF-69/82)"
            },
        );
        module(run,worker,"self.sendReady=new Promise(ready=>m.test_hold_session_point('transport_send',new Promise(release=>self.releaseSend=release),ready));self.sendResult=m.inference_request(JSON.stringify({machine:'fixture',messages:[{role:'user',content:'original queued operation'}]}));await self.sendReady;return true;").await?;
        let before = run.aggregator.count("/completion");
        if frozen {
            event(run, tab, "freeze").await?;
        }
        module(run, worker, "self.releaseSend();return true;").await?;
        let result = module(run, worker, "return JSON.parse(await self.sendResult);").await?;
        if frozen {
            println!(
                "   actual processed-freeze completion counts: {before} -> {}",
                run.aggregator.count("/completion")
            );
            case.check(
                "lifecycle_cases.a033",
                "processed suspension sends no completion at the actual fetch boundary",
                run.aggregator.count("/completion") == before
                    && result["unresolved"] == true
                    && result.get("body").is_none(),
            );
        } else {
            case.check(
                "lifecycle_cases.a034",
                "eligible original request actually reaches the fixture and returns its body",
                run.aggregator.count("/completion") == before + 1
                    && result["finished"] == true
                    && result.get("body").is_some(),
            );
        }
        case.finish(cases);
    }
    reset(run, tab, worker, saved).await?;
    infer(run, worker).await?;
    let mut case = Case::new(
        "lifecycle_cases.c006",
        "actual transport refuses carried bytes introduced after request protection (CNF-69/95)",
    );
    let before = run.aggregator.count("/completion");
    module(
        run,
        worker,
        "m.test_transport_append('post-scan-carried-fixture-bytes');return true;",
    )
    .await?;
    let result = infer(run, worker).await?;
    println!(
        "   actual changed-body completion counts: {before} -> {}; carried marker at endpoint: {}",
        run.aggregator.count("/completion"),
        run.aggregator.requests.lock().unwrap().iter().any(|r| r
            .windows(b"post-scan-carried-fixture-bytes".len())
            .any(|w| w == b"post-scan-carried-fixture-bytes"))
    );
    case.check(
        "lifecycle_cases.a035",
        "changed actual request bytes reach no completion endpoint",
        result["unresolved"] == true
            && run.aggregator.count("/completion") == before
            && !run.aggregator.requests.lock().unwrap().iter().any(|r| {
                r.windows(b"post-scan-carried-fixture-bytes".len())
                    .any(|w| w == b"post-scan-carried-fixture-bytes")
            }),
    );
    case.finish(cases);
    reset(run, tab, worker, saved).await?;
    // c011 ("actual send rejects a reference revision changed after earlier request protection")
    // is retired: 4b2bd48 removed the scan-reference revision and the final-send comparison with
    // it on purpose (README, "The final inference send rechecks the current session after
    // acquiring the Store owner"). Held-credential protection of the actual model input is still
    // checked by c002 (a023).
    Ok(())
}

async fn dedicated(
    run: &Run<'_>,
    worker: &Worker,
    action: &str,
    value: Value,
) -> Result<Value, String> {
    module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.test_reinstall({},{}));",
            json!(action),
            json!(value.to_string())
        ),
    )
    .await
}
async fn dedicated_approvals(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    reset(run, tab, worker, saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c007",
        "dedicated standing approvals survive hide with original prerequisites and independent withdrawal (CNF-86)",
    );
    let a = dedicated(run, worker, "approve", json!({"reset":"synthetic-reset-a"})).await?;
    let b = dedicated(run, worker, "approve", json!({"reset":"synthetic-reset-b"})).await?;
    let mut aa = json!({"approval":a["approval"],"reset":"synthetic-reset-a","read":0});
    case.check(
        "lifecycle_cases.a036",
        "no activation/read is supplied by hide",
        dedicated(run, worker, "dispatch", aa.clone())
            .await?
            .get("refused")
            .is_some(),
    );
    visibility(run, tab, "hidden").await?;
    let before = run.inspect(worker).await?["reinstall_approvals"].clone();
    case.check(
        "lifecycle_cases.a037",
        "independent original approvals remain standing hidden",
        before
            .as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(|a| a["state"] == "standing")),
    );
    let activation = dedicated(run, worker, "activate", json!({})).await?;
    let no = dedicated(
        run,
        worker,
        "read",
        json!({"activation":activation["activation"],"confirmed":false}),
    )
    .await?;
    aa["read"] = no["read"].clone();
    case.check(
        "lifecycle_cases.a038",
        "non-confirming durable read refuses unseen reset",
        dedicated(run, worker, "dispatch", aa.clone())
            .await?
            .get("refused")
            .is_some(),
    );
    module(run,worker,"const v=await m.open();await m.publish_report(m.publication_generation(),'',v);return true;").await?;
    visibility(run, tab, "visible").await?;
    let selector = format!("[data-withdraw-reinstall='{}']", b["approval"]);
    setup_cases::click(run, tab, &selector).await?;
    module(
        run,
        worker,
        "await new Promise(r=>setTimeout(r,50));return true;",
    )
    .await?;
    let view = run.inspect(worker).await?["reinstall_approvals"].clone();
    case.check(
        "lifecycle_cases.a039",
        "actual page withdrawal names only its approval",
        view[0]["state"] == "standing" && view[1]["state"] == "withdrawn",
    );
    visibility(run, tab, "hidden").await?;
    let yes = dedicated(
        run,
        worker,
        "read",
        json!({"activation":activation["activation"],"confirmed":true}),
    )
    .await?;
    aa["read"] = yes["read"].clone();
    let dispatched = dedicated(run, worker, "dispatch", aa).await?;
    case.check(
        "lifecycle_cases.a040",
        "eligible original separately approved reset dispatches hidden",
        dispatched["dispatched"] == true
            && run.inspect(worker).await?["reinstall_approvals"][0]["state"] == "dispatched",
    );
    let history = reader::read_at(
        "reader.call.lifecycle.dedicated_original",
        &store_files(&run.dump_at("file.lifecycle_cases.dump.005", tab).await?),
        PASSPHRASE,
    )?;
    case.check(
        "lifecycle_cases.a041",
        "independent journal reader sees original approval and actual reset boundary",
        history.records.iter().any(|(_, bytes)| {
            crate::journal::event(bytes).ok().is_some_and(|e| {
                e.pointer("/dedicated_reinstall/dispatch/reset")
                    == Some(&json!("synthetic-reset-a"))
            })
        }),
    );
    case.finish(cases);

    for how in ["Lock", "worker restart"] {
        reset(run, tab, worker, saved).await?;
        let mut case = Case::new(
            "lifecycle_cases.c008",
            &format!(
                "dedicated {how} preserves approval until explicit End; only a new session can reset (CNF-86)"
            ),
        );
        let a = dedicated(run, worker, "approve", json!({"reset":"ended-reset"})).await?;
        if how == "Lock" {
            setup_cases::click(run, tab, "#tau-lock").await?;
            *worker = run.worker(tab, Some(worker), false).await?;
        } else {
            *worker = run
                .reload("lifecycle_cases.rs::reload#3", tab, worker)
                .await?;
        }
        resume(run, tab, worker).await?;
        let restored = run.inspect(worker).await?;
        let view = &restored["reinstall_approvals"];
        let original_session = view[0]["session"]
            .as_str()
            .ok_or("missing original approval session")?;
        case.check(
            "lifecycle_cases.a042",
            "replacement restores the original standing approval and its withdrawal offer",
            view[0]["approval"] == a["approval"]
                && view[0]["state"] == "standing"
                && view[0]["withdrawal_offer"] == true
                && restored["sessions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["identity"] == original_session && s["session_state"] != "ended")
                && run
                    .browser
                    .evaluate(
                        &tab.session,
                        &format!(
                            "document.querySelector('[data-withdraw-reinstall=\"{}\"]')!==null",
                            a["approval"]
                        ),
                    )
                    .await?
                    == true,
        );
        module(run, worker, &format!(
            "const report=await m.task_request({});if(JSON.parse(report).error)throw new Error('fixture End refused');await m.publish_report(m.publication_generation(),'',report);return true;",
            json!(json!({"action":"end-session","session":original_session}).to_string())
        )).await?;
        binding_cases::prepare(run, tab, worker, PASSPHRASE).await?;
        let view = run.inspect(worker).await?["reinstall_approvals"].clone();
        case.check(
            "lifecycle_cases.a042",
            "explicit End makes the original approval unusable with no withdrawal offer",
            view[0]["state"] == "no longer usable"
                && view[0]["withdrawal_offer"] == false
                && run
                    .browser
                    .evaluate(
                        &tab.session,
                        &format!(
                            "document.querySelector('[data-withdraw-reinstall=\"{}\"]')===null",
                            a["approval"]
                        ),
                    )
                    .await?
                    == true,
        );
        // Explicitly admit a different approval. This prevents absent adapter admission or a
        // missing activation/read from masking failure of the original rendering-session fence.
        let new_reset = format!("successor-reset-{how}");
        let new = dedicated(run, worker, "approve", json!({"reset":new_reset})).await?;
        let activation = dedicated(run, worker, "activate", json!({})).await?;
        let read = dedicated(
            run,
            worker,
            "read",
            json!({"activation":activation["activation"],"confirmed":true}),
        )
        .await?;
        let old = dedicated(
            run,
            worker,
            "dispatch",
            json!({"approval":a["approval"],"reset":"ended-reset","read":read["read"]}),
        )
        .await?;
        case.check("lifecycle_cases.a043", "old rendering-session approval cannot dispatch despite otherwise valid current prerequisites",old.get("refused").is_some());
        let new = dedicated(
            run,
            worker,
            "dispatch",
            json!({"approval":new["approval"],"reset":new_reset,"read":read["read"]}),
        )
        .await?;
        case.check(
            "lifecycle_cases.a044",
            "only new separately admitted approval dispatches under its newer confirmed activation",
            new["dispatched"] == true
                && run.inspect(worker).await?["reinstall_approvals"][0]["state"]
                    == "no longer usable",
        );
        reader::read_at(
            "reader.call.lifecycle.dedicated_successor",
            &store_files(&run.dump_at("file.lifecycle_cases.dump.006", tab).await?),
            PASSPHRASE,
        )?;
        case.finish(cases);
    }
    Ok(())
}

async fn visibility(run: &Run<'_>, tab: &Tab, state: &str) -> Result<(), String> {
    if state == "hidden" {
        run.browser
            .call(None, "Target.createTarget", json!({"url":"about:blank"}))
            .await?;
    } else {
        run.browser
            .call(
                None,
                "Target.activateTarget",
                json!({"targetId":tab.target}),
            )
            .await?;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    if completion::rejects(
        "lifecycle.page.visibility_matches",
        run.browser
            .evaluate(&tab.session, "document.visibilityState")
            .await?
            != state,
    ) {
        return Err("fixture page visibility did not change".into());
    }
    Ok(())
}

async fn aggregate_cap(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    reset(run, tab, worker, saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c009",
        "original fixture aggregate cap includes an in-flight lost reply and never renews (CNF-69/82)",
    );
    infer(run, worker).await?;
    let mints = run.aggregator.count("/keys");
    let before = counter_inputs::baseline(
        "lifecycle.aggregate_cap.wait_completion",
        run,
        "/completion",
    );
    observer::counter_input(
        "lifecycle.aggregate_cap.wait_completion",
        "/completion",
        before + 1,
    );
    // The first settled charge was 0.01; admit a second charge and hold its reply in flight.
    run.aggregator.state.lock().unwrap().hold_completion = true;
    counter_inputs::module("lifecycle.aggregate_cap.wait_completion", run,worker,"self.capInFlight=m.inference_request(JSON.stringify({machine:'fixture',messages:[{role:'user',content:'in flight charge'}]}));return true;").await?;
    wait_count(
        "lifecycle.aggregate_cap.wait_completion",
        run,
        "/completion",
        before + 1,
    )
    .await?;
    for _ in 0..8 {
        case.check(
            "lifecycle_cases.a045",
            "remaining eligible charge uses the same original key",
            infer(run, worker).await?["finished"] == true,
        );
    }
    let before_refusal = run.aggregator.count("/completion");
    let refusal = infer(run, worker).await?;
    let view = run.inspect(worker).await?;
    let session = view["sessions"][0]["identity"]
        .as_str()
        .ok_or("session")
        .checked("lifecycle.aggregate_cap.session")?
        .to_owned();
    let (key_id, cap, spent) = {
        let state = run.aggregator.state.lock().unwrap();
        let key = state.keys.last().unwrap();
        (key.id.clone(), key.cap, key.spent)
    };
    case.check(
        "lifecycle_cases.a046",
        "issuer total includes the in-flight charge at the hard original aggregate cap",
        cap == Some(10)
            && spent == 10
            && before_refusal == before + 9
            && run.aggregator.count("/completion") == before_refusal + 1
            && refusal.get("body").is_none(),
    );
    case.check(
        "lifecycle_cases.a047",
        "lost reply remains unaccounted and evidenced key exhaustion ends only its session",
        view["sessions"][0]["unaccounted_spend"]["count"]
            .as_u64()
            .is_some_and(|n| n >= 1)
            && view["sessions"][0]["session_state"] == "ended"
            && view["sessions"][1]["session_state"] == "running",
    );
    run.aggregator.state.lock().unwrap().credit_hundredths += 100;
    let _ = module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.verify_inference_clock({}));",
            json!(session)
        ),
    )
    .await?;
    let _ = infer(run, worker).await?;
    case.check(
        "lifecycle_cases.a048",
        "credit or clock repair supplies no replacement attempt or refunded cap",
        run.aggregator.count("/keys") == mints
            && run.aggregator.count("/completion") == before_refusal + 1
            && run
                .aggregator
                .state
                .lock()
                .unwrap()
                .keys
                .iter()
                .find(|k| k.id == key_id)
                .is_some_and(|k| k.spent == 10),
    );
    case.finish(cases);
    Ok(())
}

async fn expiry_case(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    reset(run, tab, worker, saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c010",
        "original expiry equality fences actual hidden sends and cannot be renewed by credit (CNF-69/82)",
    );
    infer(run, worker).await?;
    let state = run.inspect(worker).await?;
    let mint = state["inference_calls"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|c| c["kind"] == "mint")
        .ok_or("mint")
        .checked("lifecycle.expiry.mint")?;
    let bounds = &mint["intent"]["mint"];
    let clock = &bounds["evidence"]["clock"];
    let expires = bounds["expires"]
        .as_u64()
        .ok_or("expiry")
        .checked("lifecycle.expiry.expires")?;
    let delta = expires
        .checked_sub(
            clock["latest"]
                .as_u64()
                .ok_or("issuer anchor")
                .checked("lifecycle.expiry.issuer_anchor")?,
        )
        .ok_or("expiry before anchor")
        .checked("lifecycle.expiry.interval")?;
    let base_m = clock["sent"]["monotonic"]
        .as_u64()
        .ok_or("monotonic anchor")
        .checked("lifecycle.expiry.monotonic")?;
    let base_w = clock["sent"]["wall"]
        .as_u64()
        .ok_or("wall anchor")
        .checked("lifecycle.expiry.wall")?;
    let other = run
        .browser
        .call(None, "Target.createTarget", json!({"url":"about:blank"}))
        .await?;
    module(
        run,
        worker,
        &format!(
            "return m.test_clock_sample({},{});",
            json!((base_m + (delta - 1) * 1_000_000).to_string()),
            json!((base_w + (delta - 1) * 1_000_000).to_string())
        ),
    )
    .await?;
    case.check(
        "lifecycle_cases.a049",
        "nearest current upper bound below expiry still sends hidden",
        infer(run, worker).await?["finished"] == true,
    );
    let completions = run.aggregator.count("/completion");
    let mints = run.aggregator.count("/keys");
    module(
        run,
        worker,
        &format!(
            "return m.test_clock_sample({},{});",
            json!((base_m + delta * 1_000_000).to_string()),
            json!((base_w + delta * 1_000_000).to_string())
        ),
    )
    .await?;
    let expired = infer(run, worker).await?;
    println!(
        "   actual expiry-equality completion counts: {completions} -> {}",
        run.aggregator.count("/completion")
    );
    case.check(
        "lifecycle_cases.a050",
        "expiry equality refuses before actual next completion or replacement mint",
        expired.get("refused").is_some()
            && run.aggregator.count("/completion") == completions
            && run.aggregator.count("/keys") == mints,
    );
    run.aggregator.state.lock().unwrap().credit_hundredths += 100;
    module(run, worker, "m.test_clock_sample('','');return true;").await?;
    case.check(
        "lifecycle_cases.a051",
        "clock refresh and synthetic credit cannot revive the ended session",
        infer(run, worker).await?.get("refused").is_some()
            && run.aggregator.count("/keys") == mints,
    );
    run.browser
        .call(
            None,
            "Target.activateTarget",
            json!({"targetId":tab.target}),
        )
        .await?;
    run.browser
        .call(
            None,
            "Target.closeTarget",
            json!({"targetId":other["targetId"]}),
        )
        .await?;
    case.finish(cases);

    Ok(())
}

pub(super) async fn selected(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    cases: &mut Vec<Case>,
    expiry: bool,
) -> Result<(), String> {
    let _scenario_span = completion::scenario("lifecycle_cases.selected");
    let saved = store_files(&run.dump_at("file.lifecycle_cases.dump.007", tab).await?);
    if expiry {
        expiry_case(run, tab, worker, &saved, cases).await
    } else {
        boundaries(run, tab, worker, &saved, cases).await
    }
}

async fn unsent_mint(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    saved: &Files,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    reset(run, tab, worker, saved).await?;
    let mut case = Case::new(
        "lifecycle_cases.c012",
        "never-transmitted original mint continues unchanged once after real clock repair (CNF-69/82)",
    );
    let mints = run.aggregator.count("/keys");
    module(run,worker,"self.mintReady=new Promise(ready=>m.test_hold_session_point('mint_intent',new Promise(release=>self.releaseMintIntent=release),ready));self.unsentMint=m.inference_request(JSON.stringify({machine:'fixture',messages:[{role:'user',content:'original mint attempt'}]}));return true;").await?;
    module(run, worker, "await self.mintReady;return true;").await?;
    event(run, tab, "freeze").await?;
    module(
        run,
        worker,
        "self.releaseMintIntent();await self.unsentMint;return true;",
    )
    .await?;
    event(run, tab, "resume").await?;
    let state = run.inspect(worker).await?;
    let original = state["inference_calls"]
        .as_array()
        .ok_or("calls")
        .checked("lifecycle.unsent.initial_calls")?
        .iter()
        .rev()
        .find(|c| c["kind"] == "mint")
        .ok_or("original mint")
        .checked("lifecycle.unsent.original_mint")?
        .clone();
    let call = original["call"]
        .as_u64()
        .ok_or("call")
        .checked("lifecycle.unsent.call")?;
    let session = original["intent"]["mint"]["session"]
        .as_str()
        .ok_or("session")
        .checked("lifecycle.unsent.session")?
        .to_owned();
    let refused = module(
        run,
        worker,
        &format!("return JSON.parse(await m.continue_inference(BigInt({call})));"),
    )
    .await?;
    case.check("lifecycle_cases.a054", "processed freeze retained one durable never-sent mint and uncertain clock refuses its send",original["state"]=="unresolved"&&run.aggregator.count("/keys")==mints&&refused.get("refused").is_some());
    let verified = module(
        run,
        worker,
        &format!(
            "return JSON.parse(await m.verify_inference_clock({}));",
            json!(session)
        ),
    )
    .await?;
    case.check(
        "lifecycle_cases.a055",
        "actual narrow time exchange repairs the same non-ended session",
        verified["finished"] == true,
    );
    let continued = module(
        run,
        worker,
        &format!("return JSON.parse(await m.continue_inference(BigInt({call})));"),
    )
    .await?;
    let state = run.inspect(worker).await?;
    let calls = state["inference_calls"]
        .as_array()
        .ok_or("calls")
        .checked("lifecycle.unsent.final_calls")?;
    case.check(
        "lifecycle_cases.a056",
        "actual original mint is sent once without another intent or changed origin/expiry/cap",
        continued["finished"] == true
            && continued.get("refused").is_none()
            && run.aggregator.count("/keys") == mints + 1
            && calls
                .iter()
                .filter(|c| c["kind"] == "mint" && c["intent"]["mint"]["session"] == session)
                .count()
                == 1
            && calls
                .iter()
                .find(|c| c["call"] == call)
                .is_some_and(|c| c["intent"] == original["intent"]),
    );
    let again = module(
        run,
        worker,
        &format!("return JSON.parse(await m.continue_inference(BigInt({call})));"),
    )
    .await?;
    case.check(
        "lifecycle_cases.a057",
        "transmitted original cannot be retried and next ordinary completion keeps its key",
        again.get("refused").is_some()
            && infer(run, worker).await?["finished"] == true
            && run.aggregator.count("/keys") == mints + 1,
    );
    reader::read_at(
        "reader.call.lifecycle.original_mint",
        &store_files(&run.dump_at("file.lifecycle_cases.dump.008", tab).await?),
        PASSPHRASE,
    )?;
    case.finish(cases);
    Ok(())
}

pub(super) async fn locked_freeze(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    let _scenario_span = completion::scenario("lifecycle_cases.locked_freeze");
    *worker = run
        .reload("lifecycle_cases.rs::reload#4", tab, worker)
        .await?;
    let mut case = Case::new(
        "lifecycle_cases.c013",
        "processed freeze and return preserve a locked store and allow later explicit unlock (CNF-7/82)",
    );
    event(run, tab, "freeze").await?;
    case.check("lifecycle_cases.a058", "actual frozen page still says locked and offers only explicit unlock",run.inspect(worker).await?["state"]=="locked"&&run.browser.evaluate(&tab.session,"document.getElementById('tau-store').dataset.state==='locked' && !document.getElementById('tau-unlock').hidden && document.getElementById('tau-lock').hidden").await?==true);
    event(run, tab, "resume").await?;
    case.check(
        "lifecycle_cases.a059",
        "actual return does not unwrap or invent unlocked authority",
        run.inspect(worker).await?["state"] == "locked",
    );
    resume(run, tab, worker).await?;
    let view = run.inspect(worker).await?;
    case.check(
        "lifecycle_cases.a060",
        "subsequent explicit unlock and admission use the retained worker normally",
        view["state"] == "unlocked"
            && view["lifecycle_state"] != "reconciling"
            && view["sessions"].as_array().is_some_and(|s| !s.is_empty()),
    );
    case.finish(cases);
    Ok(())
}

pub(super) async fn repair_cases(
    run: &Run<'_>,
    tab: &Tab,
    worker: &mut Worker,
    cases: &mut Vec<Case>,
) -> Result<(), String> {
    let _scenario_span = completion::scenario("lifecycle_cases.repair_cases");
    let saved = store_files(&run.dump_at("file.lifecycle_cases.dump.009", tab).await?);
    repairs::run(run, tab, worker, &saved, cases).await
}
