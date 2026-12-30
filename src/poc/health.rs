//! Server health for the page: a closed read session on one pinned connection. No goal, no
//! model request and no credit; the page names a machine and at most a bundle unit, never text.
use super::completion::{Observation, Read, Unit};
use crate::binding::{AdmissionRefusal, Session};
use crate::dispatch::{Approval, Intent, Terminal};
use crate::harness::{AppendRefusal, BoundJournal, Entry, Journal, Refusal};
use crate::store::utility::{Reading, Unreachable};
use crate::worker::local;
use std::rc::Rc;

const NO_COMMANDS: &str = "a fixed session records no command";
const OUTPUT_LIMIT: usize = 192 * 1024;

/// The journal of a fixed session: a health read or a restore-point step. It cannot record a
/// command, so the command path of the harness is closed to it; it only answers whether its
/// session is still the live one.
pub(crate) struct FixedJournal;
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
    async fn machine_contact(&self, session: &Session, machine: &str) -> Result<(), String> {
        local()
            .lock()
            .await
            .store()
            .ok_or("locked")?
            .check_bound_contact(session, machine)
    }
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
        // Equal to the vault's relay key once a server is saved; before that, the one the first
        // save will reserve, which a connection test signs with.
        local().lock().await.store()?.pairing_relay_key()
    }
}

pub(super) fn now() -> u64 {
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
                    store.probe_close(&name);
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
            matches!(read, Read::UnitLog { .. }),
            60_000,
        )
        .await;
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or("Unlock before checking a server.")?;
        // A session that was ended meanwhile gave way to a goal: it has no result to keep.
        let live = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
        store.probe_close(&session.identity);
        let unreachable = match &outcome {
            Ok(_) => None,
            Err(Refusal::HostKey { .. }) => Some(Unreachable::HostKey),
            Err(Refusal::Journal(_)) => return Err("busy".into()),
            Err(_) => Some(Unreachable::Connection),
        };
        if !live {
            return Err("busy".into());
        }
        let observation = match outcome {
            Ok((bytes, status, cut)) => {
                let bytes = if cut && matches!(read, Read::UnitLog { .. }) {
                    // Drop the first partial line before redaction and UTF-8 decoding.
                    let next_line = bytes.iter().position(|byte| *byte == b'\n');
                    &bytes[next_line.map_or(bytes.len(), |index| index + 1)..]
                } else {
                    bytes.as_slice()
                };
                // Held secrets are replaced before the output is read as anything.
                let safe = crate::redaction::Redacted::for_store(store, bytes, &[])
                    .map_err(|_| "The reading could not be shown safely.")?;
                match (status, std::str::from_utf8(safe.as_bytes())) {
                    (Some(exit), Ok(text)) => match read.observe(exit, text) {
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
        Ok::<_, String>(value.to_string())
    }
    .await;
    result.map_err(Into::into)
}

/// What stopped a connection test, as a fixed word the page explains: never the raw reason.
/// The relay's own refusal word and close code are kept, since the page explains each one.
pub(crate) fn trial_cause(refusal: &Refusal) -> serde_json::Value {
    const RELAY_REASONS: [&str; 6] = ["auth", "pass", "destination", "address", "pace", "dial"];
    match refusal {
        Refusal::Relay { reason, close_code } => serde_json::json!({
            "cause": "relay",
            "reason": if RELAY_REASONS.contains(&reason.as_str()) { reason.as_str() } else { "other" },
            "close_code": close_code,
        }),
        Refusal::HostKey { .. } => serde_json::json!({"cause": "host_key"}),
        Refusal::NoPin | Refusal::NoCredentials => serde_json::json!({"cause": "keys"}),
        Refusal::Failed(why) if why.starts_with("authentication refused") => {
            serde_json::json!({"cause": "key_refused"})
        }
        Refusal::Failed(why) | Refusal::Transport(why) => {
            let cause = if why == crate::poc::wait::STALLED {
                "stalled"
            } else if [
                "relay websocket",
                "relay events",
                "relay verdict",
                "challenge",
                "AUTH",
            ]
            .iter()
            .any(|stage| why.starts_with(stage))
            {
                "relay_unreachable"
            } else {
                "connection"
            };
            serde_json::json!({"cause": cause})
        }
        _ => serde_json::json!({"cause": "connection"}),
    }
}

/// The keys a new server's pairing command authorizes, before anything is saved.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_pairing_keys() -> Result<String, wasm_bindgen::JsValue> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or("Unlock before pairing a server.")?;
    let keys = store.poc_pairing_keys()?;
    store
        .protect_publication(&keys, &[])
        .map(|safe| safe.to_string())
        .map_err(|_| "The pairing keys could not be shown safely.".into())
}

/// Signs in to a server that is not saved yet with the pasted pin and the key its pairing
/// command authorized, and reads its health once. Nothing is journalled: the page saves the
/// server only after this returns a reading. On failure it names the cause as a fixed word.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_trial(request: String) -> Result<String, wasm_bindgen::JsValue> {
    let result = async {
        let record: crate::poc::targets::TargetRecord =
            serde_json::from_str(&request).map_err(|_| "invalid server details")?;
        let continuation = crate::lifecycle::owner().continuation()?;
        let elevated = record.elevation != crate::jobs::Elevation::None;
        let pins = crate::poc::targets::StoredPins::from_record(&record)?;
        let target = crate::harness::Target {
            machine: record.machine.clone(),
            relay: record.relay.clone(),
            profile: record.profile.clone(),
            host: record.host.clone(),
            port: record.port,
            user: record.user.clone(),
            stored: false,
        };
        let (name, session, key_index) = {
            let local = local();
            let mut writer = local.lock().await;
            continuation.check()?;
            let store = writer.store().ok_or("Unlock before connecting a server.")?;
            store.trial_open(record)?
        };
        let outcome = crate::harness::probe_read(
            &pins,
            &mut FixedJournal,
            &target,
            &session,
            OUTPUT_LIMIT,
            false,
            60_000,
        )
        .await;
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or("Unlock before connecting a server.")?;
        let live = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
        store.probe_close(&name);
        if !live {
            return Err::<String, String>("busy".into());
        }
        let value = match outcome {
            Err(refusal) => serde_json::json!({"refused": trial_cause(&refusal)}),
            Ok((bytes, status, _)) => {
                let safe = crate::redaction::Redacted::for_store(store, &bytes, &[])
                    .map_err(|_| "The reading could not be shown safely.")?;
                let observation = match (status, std::str::from_utf8(safe.as_bytes())) {
                    (Some(exit), Ok(text)) => Read::Vitals.observe(exit, text),
                    _ => Observation::Failed("the read returned no status".into()),
                };
                match observation {
                    // Signed in, but the read failed: with administrator access asked for, the
                    // likeliest cause is a sudo that wants a password.
                    Observation::Failed(_) if elevated => {
                        serde_json::json!({"refused": {"cause": "sudo"}})
                    }
                    Observation::Failed(_) => serde_json::json!({"refused": {"cause": "reading"}}),
                    observation => {
                        serde_json::json!({"health": Reading::from_observation(now(), &observation), "key_index": key_index})
                    }
                }
            }
        };
        store
            .protect_publication(&value, &[])
            .map(|safe| safe.to_string())
            .map_err(|_| "The reading could not be shown safely.".into())
    }
    .await;
    result.map_err(Into::into)
}
