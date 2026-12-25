//! Restore points for the page: the four fixed steps, each in a closed session on one pinned
//! connection. The page names a server and typed parameters; this module shows what a step will
//! do before it runs, and no step makes a model request or spends credit.
use super::health::{FixedJournal, now};
use super::restore_points::{KEEP, Step, Tool, point_name};
use crate::harness::Refusal;
use crate::jobs::{ReadDelivery, State};
use crate::store::utility::Settled;
use crate::worker::local;
use serde::Deserialize;
use serde_json::{Value, json};

/// A listing of twelve manifests, twice over as a job record's hex.
const OUTPUT_LIMIT: usize = 1024 * 1024;
/// A step that changes the server may take as long as the job wrapper waits for it.
const STEP_DEADLINE_MS: i32 = 330_000;
const READ_DEADLINE_MS: i32 = 60_000;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Ask {
    /// What the vault already knows. Nothing is sent.
    View,
    List,
    /// The exact step a later `Run` carries back, with the lines its approval card shows.
    Preview {
        want: Want,
    },
    Run {
        step: Step,
    },
    /// Reads back the record of a step whose outcome never arrived.
    Recover,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Want {
    Snapshot { tools: Vec<Tool> },
    Restore { name: String, tools: Vec<Tool> },
    Prune,
}

const LOCKED: &str = "Unlock before using restore points.";
const NO_ANSWER: &str = "The server did not answer. Check that it is on, then try again.";
const HOST_KEY: &str = "The server answered with a different host key than the saved one, so nothing was sent. If you reinstalled it, pair it again with a fresh pairing code.";
const HOST_KEY_LATER: &str = "The server answered with a different host key than the saved one, so the result of this step could not be read. If you reinstalled it, pair it again with a fresh pairing code.";

/// What one session established, before it is recorded.
enum Read {
    Settled(Settled),
    /// A changing step that was refused before anything was sent, and why.
    NotSent(&'static str),
    /// The job is still running on the server.
    Running,
    /// Nothing can be said yet: the step stays unsettled and is collected later.
    Waiting(&'static str),
}

fn interpret(
    store: &crate::store::Store<impl crate::store::Storage>,
    step: &Step,
    job: bool,
    machine: &str,
    outcome: Result<crate::harness::ProbeOutput, Refusal>,
    launching: bool,
) -> Read {
    let (bytes, status) = match outcome {
        Ok((bytes, status, false)) => (bytes, status),
        // The key exchange failed before any channel: a launch that was never sent ran nothing.
        Err(Refusal::HostKey { .. }) if launching && job => return Read::NotSent(HOST_KEY),
        Err(Refusal::HostKey { .. }) => return Read::Waiting(HOST_KEY_LATER),
        _ => return Read::Waiting(NO_ANSWER),
    };
    let (exit, output) = if job {
        let mut delivery = ReadDelivery::default();
        delivery.stdout = bytes;
        delivery.status = status;
        delivery.closed = true;
        let Ok(record) = delivery.record() else {
            return Read::Waiting(NO_ANSWER);
        };
        match record.classify(machine) {
            State::Finished => {}
            State::Missing => return Read::Settled(Settled::NotRun),
            State::Background | State::Running => return Read::Running,
            State::Ended | State::Incomplete | State::OtherMachine => {
                return Read::Settled(Settled::Unknown);
            }
        }
        let crate::jobs::Record::Present {
            exit_status: Some(exit),
            stdout,
            ..
        } = record
        else {
            return Read::Settled(Settled::Unknown);
        };
        match hex::decode(stdout) {
            Ok(output) => (exit, output),
            Err(_) => return Read::Settled(Settled::Unknown),
        }
    } else {
        match status {
            Some(exit) => (exit, bytes),
            None => return Read::Waiting(NO_ANSWER),
        }
    };
    // Held secrets are replaced before the output is read as anything.
    let Ok(safe) = crate::redaction::Redacted::for_store(store, &output, &[]) else {
        return Read::Settled(Settled::Unknown);
    };
    match std::str::from_utf8(safe.as_bytes()) {
        Ok(text) => Read::Settled(Settled::Done {
            outcome: Box::new(step.outcome(exit, text)),
        }),
        Err(_) => Read::Settled(Settled::Unknown),
    }
}

/// Opens the session, runs its one command and records what it established.
async fn session(machine: &str, step: Option<Step>) -> Result<Value, String> {
    let continuation = crate::lifecycle::owner().continuation()?;
    let launching = step.is_some();
    let (session, target, pins, step, job) = {
        let local = local();
        let mut writer = local.lock().await;
        continuation.check()?;
        let store = writer.store().ok_or(LOCKED)?;
        let opened = match step {
            Some(step) => store.step_open(machine, step).await,
            None => store.step_collect_open(machine).await,
        }
        .map_err(|why| {
            if why != "already bound" {
                why
            } else if store.machine_bound(machine) {
                "A work session is open on this server. Restore points wait until it ends.".into()
            } else {
                "This server is being read right now. Try again in a moment.".into()
            }
        })?;
        let session = store.live_probe_session(&opened)?;
        let step = store.step_of(&opened).ok_or("the step is not recorded")?;
        let job = step.mutating();
        match crate::poc::targets::resolve(store, machine) {
            Ok((target, pins)) => (session, target, pins, step, job),
            Err(why) => {
                store.probe_close(&opened);
                return Err(why);
            }
        }
    };
    let outcome = crate::harness::probe_read(
        &pins,
        &mut FixedJournal,
        &target,
        &session,
        OUTPUT_LIMIT,
        false,
        if job {
            STEP_DEADLINE_MS
        } else {
            READ_DEADLINE_MS
        },
    )
    .await;
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or(LOCKED)?;
    if store.check_probe_session(&session).is_err() || continuation.check().is_err() {
        store.probe_close(&session.identity);
        return Ok(json!({"settled": "waiting", "error": NO_ANSWER}));
    }
    match interpret(store, &step, job, machine, outcome, launching) {
        Read::Settled(result) => {
            let reply = match &result {
                Settled::Done { outcome } => {
                    let mut shown = json!(outcome);
                    // The page reads the list from the vault's view, never from one reply.
                    if let Some(fields) = shown.as_object_mut() {
                        fields.remove("listing");
                    }
                    json!({"settled": "done", "outcome": shown})
                }
                Settled::NotRun => json!({"settled": "not_run"}),
                Settled::Unknown => json!({"settled": "unknown"}),
            };
            if let Err(why) = store.step_close(&session.identity, result).await {
                store.probe_close(&session.identity);
                return Err(why);
            }
            Ok(reply)
        }
        Read::NotSent(why) => {
            if let Err(refused) = store.step_close(&session.identity, Settled::NotRun).await {
                store.probe_close(&session.identity);
                return Err(refused);
            }
            Ok(json!({"settled": "not_run", "error": why}))
        }
        Read::Running => {
            store.probe_close(&session.identity);
            Ok(json!({"settled": "running"}))
        }
        Read::Waiting(why) => {
            store.probe_close(&session.identity);
            Ok(json!({"settled": "waiting", "error": why, "host_key": why == HOST_KEY_LATER}))
        }
    }
}

async fn preview(machine: &str, want: Want) -> Result<Value, String> {
    let mut random = [0; 4];
    getrandom::fill(&mut random).map_err(|_| "no randomness for the restore point name")?;
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or(LOCKED)?;
    crate::poc::targets::resolve(store, machine)?;
    let step = match want {
        Want::Snapshot { tools } => Step::Snapshot {
            name: point_name(now(), random),
            tools,
        },
        Want::Restore { name, tools } => {
            store.rollback_step(machine, &name, tools, now(), random)?
        }
        Want::Prune => Step::Prune { keep: KEEP },
    };
    step.command()?;
    step.shipped_only()?;
    Ok(json!({"step": step, "approval": step.approval()}))
}

/// One restore-point request from the page. `ask` is a closed, typed request: no field of it
/// is command text, and a step it carries is validated again before anything is sent.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_points(machine: String, ask: String) -> Result<String, wasm_bindgen::JsValue> {
    let result = async {
        let ask: Ask =
            serde_json::from_str(&ask).map_err(|_| "This is not a restore point request.")?;
        let mut reply = match ask {
            Ask::View => json!({}),
            Ask::Preview { want } => preview(&machine, want).await?,
            Ask::List => session(&machine, Some(Step::List)).await?,
            Ask::Run { step } => {
                if !step.mutating() {
                    return Err("A listing needs no approval.".to_string());
                }
                session(&machine, Some(step)).await?
            }
            Ask::Recover => session(&machine, None).await?,
        };
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        reply["machine"] = machine.as_str().into();
        reply["view"] = store.points_view(&machine);
        store
            .protect_publication(&reply, &[])
            .map(|safe| safe.to_string())
            .map_err(|_| "The restore points could not be shown safely.".to_string())
    }
    .await;
    result.map_err(Into::into)
}
