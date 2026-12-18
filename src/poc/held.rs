//! Held taps for the page: hold one while offline, cancel it, or release it once the network
//! returns. A release is written to the vault first and then sent exactly as the tap would have
//! been, so it is a first send and never a second one.
use crate::store::held::Tap;
use crate::worker::local;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Ask {
    Hold { tap: Tap },
    Cancel { id: String },
    Release { id: String },
}

/// One held-tap request from the page; the answer is the store report. A released approval also
/// names its session and machine, so the worker resumes that task as after a tap.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_held(ask: String) -> String {
    let result: Result<Option<serde_json::Value>, String> = async {
        let ask: Ask = serde_json::from_str(&ask).map_err(|_| "This is not a held tap.")?;
        let tap = {
            let local = local();
            let mut writer = local.lock().await;
            let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
            match ask {
                Ask::Hold { tap } => return store.hold(tap).await.map(|_| None),
                Ask::Cancel { id } => return store.hold_cancel(&id).await.map(|()| None),
                Ask::Release { id } => store.hold_release(&id).await?,
            }
        };
        match tap {
            Tap::Step { machine, step } => {
                let ask = json!({"kind": "run", "step": step}).to_string();
                let reply = crate::poc::rollback::poc_points(machine, ask)
                    .await
                    .map_err(|why| why.as_string().unwrap_or_default())?;
                let reply: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
                match reply["error"].as_str() {
                    Some(why) => Err(why.to_string()),
                    None => Ok(None),
                }
            }
            Tap::Requirements {
                session,
                machine,
                candidate,
                approve,
            } => {
                let answer = json!({
                    "session": session, "machine": machine, "candidate": candidate,
                    "decision": if approve { "approve" } else { "reject" },
                });
                let report = crate::harness::goals::requirements_answer(answer.to_string()).await;
                let report: serde_json::Value = serde_json::from_str(&report).unwrap_or_default();
                match report["error"].as_str() {
                    Some(why) => Err(why.to_string()),
                    None => Ok(approve.then(|| json!({"session": session, "machine": machine}))),
                }
            }
        }
    }
    .await;
    let mut report = local()
        .lock()
        .await
        .report(result.as_ref().err().map(String::as_str));
    if let Ok(Some(approved)) = result {
        report["held_approved"] = approved;
    }
    report.to_string()
}
