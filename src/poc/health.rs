//! Server health for the page: a closed read session on one pinned connection. No goal, no
//! model request and no credit; the page names a machine and at most a bundle unit, never text.
use super::completion::{Observation, Read, Unit};
use crate::binding::{AdmissionRefusal, Session};
use crate::dispatch::{Approval, Intent, Terminal};
use crate::harness::{AppendRefusal, BoundJournal, Entry, Journal, Refusal};
use crate::store::utility::{Reading, Unreachable};
use crate::worker::local;
use std::rc::Rc;

const NO_COMMANDS: &str = "a health session records no command";
const OUTPUT_LIMIT: usize = 192 * 1024;

/// The journal of a health session. It cannot record a command, so the command path of the
/// harness is closed to it; it only answers whether its session is still the live one.
struct FixedJournal;
impl Journal for FixedJournal {
    async fn check_signature(&mut self, _: &str, _: &[u8]) -> Result<(), AppendRefusal> {
        Err(AppendRefusal::Storage(NO_COMMANDS.into()))
    }
    async fn check(&self, _: &str) -> Result<(), AppendRefusal> {
        Err(AppendRefusal::Storage(NO_COMMANDS.into()))
    }
    async fn append(&mut self, _: &Entry, _: &Approval) -> Result<u64, AppendRefusal> {
        Err(AppendRefusal::Storage(NO_COMMANDS.into()))
    }
    async fn terminal(&mut self, _: &Terminal) -> Result<u64, String> {
        Err(NO_COMMANDS.into())
    }
    async fn read(&self, _: u64) -> Option<Entry> {
        None
    }
    async fn intent(&self, _: u64) -> Option<Intent> {
        None
    }
    async fn collectable(&self, _: &str) -> Result<Vec<Intent>, String> {
        Err(NO_COMMANDS.into())
    }
    async fn job_evidence(
        &mut self,
        _: &crate::jobs::Evidence,
    ) -> Result<crate::jobs::Report, String> {
        Err(NO_COMMANDS.into())
    }
}
impl BoundJournal for FixedJournal {
    async fn current(&self, session: &Session) -> Result<(), String> {
        local()
            .lock()
            .await
            .store()
            .ok_or("locked")?
            .check_probe_session(session)
    }
    async fn release(&self, _: serde_json::Value) -> Result<serde_json::Value, String> {
        Err(NO_COMMANDS.into())
    }
    async fn uncommitted(
        &self,
        _: &crate::jobs::Evidence,
        _: &str,
        _: &str,
    ) -> Result<crate::jobs::Report, String> {
        Err(NO_COMMANDS.into())
    }
    async fn connection_session(
        &mut self,
        _: &str,
        _: Option<&Rc<Session>>,
    ) -> Result<Rc<Session>, AdmissionRefusal> {
        Err(AdmissionRefusal::Unbound)
    }
    async fn relay_key(&self) -> Option<crate::credential::RelayKey> {
        local().lock().await.store()?.relay_key()
    }
}

fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Reads one saved machine's health, or the log of one of its bundle units, and returns it to
/// the asking page only. A machine with a goal session open answers `busy`: its card already
/// shows that session.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_probe(
    machine: String,
    unit: Option<String>,
) -> Result<String, wasm_bindgen::JsValue> {
    let result = async {
        let read = match unit.as_deref() {
            None => Read::Vitals,
            Some(name) => Read::UnitLog {
                service: Unit::parse(name).ok_or("This is not one of the bundle's services.")?,
            },
        };
        let continuation = crate::lifecycle::owner().continuation()?;
        let (session, target, pins) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer.store().ok_or("Unlock before checking a server.")?;
            let name = store
                .probe_open(&machine, vec![read.clone()])
                .await
                .map_err(|why| if why == "already bound" { "busy".into() } else { why })?;
            let session = store.live_probe_session(&name)?;
            match crate::poc::targets::resolve(store, &machine) {
                Ok((target, pins)) => (session, target, pins),
                Err(why) => {
                    store.probe_close(&name, None);
                    return Err(why);
                }
            }
        };
        let outcome = crate::harness::probe_read(
            &pins,
            &mut FixedJournal,
            &target,
            &session,
            1,
            OUTPUT_LIMIT,
        )
        .await;
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or("Unlock before checking a server.")?;
        // A session that was ended meanwhile gave way to a goal: it has no result to keep.
        let live = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
        let unreachable = match &outcome {
            Ok(_) => None,
            Err(Refusal::HostKey { .. }) => Some(Unreachable::HostKey),
            Err(Refusal::Journal(_)) => {
                store.probe_close(&session.identity, None);
                return Err("busy".into());
            }
            Err(_) => Some(Unreachable::Connection),
        };
        if !live {
            store.probe_close(&session.identity, None);
            return Err("busy".into());
        }
        let observation = match &outcome {
            Ok(outputs) => {
                let (bytes, status) = &outputs[0];
                // Held secrets are replaced before the output is read as anything.
                let safe = crate::redaction::Redacted::for_store(store, bytes, &[])
                    .map_err(|_| "The reading could not be shown safely.")?;
                let cut = bytes.len() >= OUTPUT_LIMIT;
                match (status, std::str::from_utf8(safe.as_bytes())) {
                    (Some(exit), Ok(text)) => match read.observe(*exit, text) {
                        Observation::UnitLog { lines, truncated } => Observation::UnitLog {
                            lines,
                            truncated: truncated || cut,
                        },
                        other => other,
                    },
                    _ => Observation::Failed("the read returned no status".into()),
                }
            }
            Err(_) => Observation::Failed(String::new()),
        };
        if let Read::UnitLog { service } = &read {
            store.probe_close(&session.identity, None);
            let log = match (unreachable, observation) {
                (None, Observation::UnitLog { lines, truncated }) => {
                    serde_json::json!({"lines":lines,"truncated":truncated})
                }
                (Some(Unreachable::HostKey), _) => {
                    return Err("The server answered with a different host key than the saved one, so nothing was read.".into());
                }
                (Some(_), _) => {
                    return Err("The server did not answer. Check that it is on and try again.".into());
                }
                (None, _) => {
                    return Err("The log could not be read on this server.".into());
                }
            };
            let value = serde_json::json!({"machine":machine,"unit":service.name(),"log":log});
            return store
                .protect_publication(&value, &[])
                .map(|safe| safe.to_string())
                .map_err(|_| "The log could not be shown safely.".into());
        }
        let mut reading = match unreachable {
            Some(reason) => Reading::unreachable(now(), reason),
            None => Reading::from_observation(now(), &observation),
        };
        let shown = serde_json::json!(reading);
        if store.protect_publication(&shown, &[]).ok().as_ref() != Some(&shown) {
            reading = Reading::unreachable(now(), Unreachable::Reading);
        }
        let value = serde_json::json!({"machine":machine,"health":reading});
        store.probe_close(&session.identity, Some(reading));
        Ok::<_, String>(value.to_string())
    }
    .await;
    result.map_err(Into::into)
}

/// Every saved machine's latest reading, for a page that has just loaded.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_health() -> Result<String, wasm_bindgen::JsValue> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or("Unlock before checking a server.")?;
    Ok(store.health_view().to_string())
}
