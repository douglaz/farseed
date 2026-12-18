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

/// One held-tap request from the page; the answer is the store report.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_held(ask: String) -> String {
    let result = async {
        let ask: Ask = serde_json::from_str(&ask).map_err(|_| "This is not a held tap.")?;
        let tap = {
            let local = local();
            let mut writer = local.lock().await;
            let store = writer.store().ok_or(crate::poc::wait::LOCKED)?;
            match ask {
                Ask::Hold { tap } => return store.hold(tap).await.map(drop),
                Ask::Cancel { id } => return store.hold_cancel(&id).await,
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
                    None => Ok(()),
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
                    None => Ok(()),
                }
            }
        }
    }
    .await;
    local()
        .lock()
        .await
        .report(result.err().as_deref())
        .to_string()
}
