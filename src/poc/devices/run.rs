//! The device-key steps for the page, each in a closed session on one pinned connection: list a
//! server's keys, re-pair it, rotate this device's key on it, and add or revoke another device.
use super::{Access, Listing, Problem, PublicKey};
use crate::harness::Refusal;
use crate::poc::health::FixedJournal;
use crate::poc::targets::TargetRecord;
use crate::store::devices::Record;
use crate::worker::local;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const OUTPUT_LIMIT: usize = 64 * 1024;
const DEADLINE_MS: i32 = 60_000;
const LOCKED: &str = "Unlock before changing device keys.";

const UNREACHABLE: &str = "The server did not answer, so nothing was removed there and nothing waits for it. When it answers, show devices and revoke the keys shown there again.";
const REFUSED: &str = "The server refused this device's key.";
const KEPT: &str = "The server refused this device's key. The last key rotation here did not finish, so this device still has the key from before it. Rotate this device's key again: it signs in with that key and finishes.";
const NOT_SHOWN: &str = "Show this server's devices, then revoke a key shown there.";

/// Why a rotation stopped, and the key list read once after an edit whose outcome is uncertain.
struct Stop(String, Option<Listing>);

impl From<Problem> for Stop {
    fn from(problem: Problem) -> Stop {
        let text = problem.text();
        match problem {
            Problem::Uncertain(observed) => Stop(text, observed),
            _ => Stop(text, None),
        }
    }
}
impl From<String> for Stop {
    fn from(why: String) -> Stop {
        Stop(why, None)
    }
}
impl From<&str> for Stop {
    fn from(why: &str) -> Stop {
        Stop(why.into(), None)
    }
}

/// Runs one key step on `machine` and reads back what the file holds afterwards. An edit whose
/// outcome is uncertain is never sent again: see [`super::once`].
async fn access(machine: &str, step: Access, rotating: bool) -> Result<Listing, Problem> {
    super::once(step, |step| send(machine, step, rotating)).await
}

/// Runs one key step on `machine`.
async fn send(machine: &str, step: Access, rotating: bool) -> Result<Listing, Problem> {
    let sent = step.clone();
    let continuation = crate::lifecycle::owner()
        .continuation()
        .map_err(Problem::Refused)?;
    let (session, target, pins) = {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(Problem::Refused(LOCKED.into()))?;
        let opened = store
            .access_open(machine, step, rotating)
            .await
            .map_err(|why| {
                Problem::Refused(if why == "already bound" {
                    crate::store::devices::BUSY.into()
                } else {
                    why
                })
            })?;
        let session = store
            .live_probe_session(&opened)
            .map_err(Problem::Refused)?;
        match crate::poc::targets::resolve(store, machine) {
            Ok((target, pins)) => (session, target, pins),
            Err(why) => {
                store.probe_close(&opened);
                return Err(Problem::Refused(why));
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
        DEADLINE_MS,
    )
    .await;
    let local = local();
    let mut writer = local.lock().await;
    // An edit may have landed whatever happened after it was sent.
    let lost = || {
        if sent.changes() {
            Problem::Uncertain(None)
        } else {
            Problem::Unreachable
        }
    };
    let Some(store) = writer.store() else {
        return Err(if sent.changes() {
            Problem::Uncertain(None)
        } else {
            Problem::Refused(LOCKED.into())
        });
    };
    let current = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
    store.probe_close(&session.identity);
    if !current {
        return Err(lost());
    }
    match outcome {
        Ok((bytes, status, truncated)) => sent.ending(status, truncated, &bytes),
        Err(Refusal::HostKey { presented, .. }) => Err(Problem::HostKey { presented }),
        Err(Refusal::Failed(why)) if why.starts_with("authentication") => {
            let kept = !rotating && matches!(store.rotation(machine), Some((_, _, true)));
            Err(Problem::Refused(if kept { KEPT } else { REFUSED }.into()))
        }
        // Refused before the command could be sent.
        Err(
            Refusal::SignatureLowering(_)
            | Refusal::NoPin
            | Refusal::NoEntry(_)
            | Refusal::Unbound(_)
            | Refusal::Provenance
            | Refusal::NoCredentials
            | Refusal::Relay { .. }
            | Refusal::Disposition(_)
            | Refusal::Barrier(_)
            | Refusal::Held(_)
            | Refusal::LaunchTooLong { .. },
        ) => Err(Problem::Unreachable),
        Err(_) => Err(lost()),
    }
}

/// A server's Farseed keys as the Devices screen shows them. `key` is the fingerprint of the key
/// the line holds, which a revocation is approved and confirmed by; `fingerprint` is its tag's.
fn keys_view(machine: &str, listing: &Listing, this: &PublicKey, label: &str) -> Value {
    json!({
        "machine": machine,
        "tagged": listing.tagged.iter().map(|line| json!({
            "label": line.label,
            "fingerprint": line.fingerprint,
            "key": held(line),
            "matches": line.matches,
            "this_device": line.matches && line.fingerprint == this.fingerprint(),
            // The server's log names the key that signed in, so never the one a wrong tag claims.
            "last_signin": held(line).and_then(|key| listing.signins.get(&key)),
        })).collect::<Vec<_>>(),
        "untagged": listing.untagged,
        "untagged_sha256": listing.untagged_sha256,
        "this_label": label,
        "this_fingerprint": this.fingerprint(),
    })
}

/// The fingerprint of the key `line` holds, whatever its tag says.
fn held(line: &super::Tagged) -> Option<String> {
    line.key.as_ref().map(PublicKey::fingerprint)
}

/// This vault's label and its active key on `machine`.
async fn ours(machine: &str) -> Result<(String, PublicKey), String> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or(LOCKED)?;
    let identity = store
        .active_identity(machine)
        .ok_or("machine has no stored target or pin")?;
    Ok((store.device_label()?, store.client_public_key(&identity)?))
}

async fn settle(record: Record) -> Result<(), String> {
    let local = local();
    let mut writer = local.lock().await;
    let store = writer.store().ok_or(LOCKED)?;
    match &record {
        Record::RotateSwitch { machine }
        | Record::RotateEnd { machine }
        | Record::RotateAbandon { machine } => {
            let machine = machine.clone();
            store.rotate_settle(&machine, record).await
        }
        _ => Err("not a device step".into()),
    }
}

/// Settles each removal that 1.0.0 left waiting on `machine` and whose label has no tagged line
/// in `listing`, read from that server just now. Nothing is sent. Returns whether any was settled,
/// and a note naming those the vault could not record. A vault locked since the read shows no
/// list to correct, and the next read settles them.
async fn settle_read(machine: &str, listing: &Listing) -> (bool, Option<String>) {
    let local = local();
    let mut writer = local.lock().await;
    let Some(store) = writer.store() else {
        return (false, None);
    };
    let (settled, failed) = store.revocations_settle(machine, listing).await;
    (settled, store.unsettled_note(&failed))
}

/// Rotates this device's key on `machine`, or carries on with a rotation already under way.
/// The old key's lines go only after the new key has signed in and the switch is recorded.
async fn rotate(machine: &str) -> Result<Value, Stop> {
    // Read with the key in use. A new key is reserved only once this list shows no line holding
    // that key under a tag naming another key.
    let before = match access(machine, Access::Read, false).await {
        Err(Problem::Refused(why)) if why == KEPT => put_back(machine).await?,
        read => read?,
    };
    let (own_label, (old, new, switched)) = {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        if store.rotation(machine).is_none() {
            store.rotate_begin(machine, &before).await?;
        }
        let rotation = store
            .rotation(machine)
            .ok_or("no key rotation is under way on this server")?;
        (store.device_label()?, rotation)
    };
    let new_fingerprint = new.fingerprint();
    // Another device can install this key under the name used in its access request.
    // Keep that name so the other device's approval to revoke it still applies.
    let label = before.rotation_label(&old, &new, &own_label)?;
    let mut removed = before;
    if !switched {
        // The new line is sent with the key that works today, and read back.
        let added = access(
            machine,
            Access::Add {
                label: label.clone(),
                key: new.clone(),
            },
            false,
        )
        .await?;
        if !added.has(&new_fingerprint) {
            return Err(
                "The new key's line could not be verified. This device signed in with the old key."
                    .into(),
            );
        }
        // The proof: the new key signs in on its own.
        match access(machine, Access::Read, true).await {
            Ok(listing) if listing.has(&new_fingerprint) => removed = listing,
            Ok(_) | Err(Problem::Refused(_)) => {
                // The new key was not verified: its lines go, signed in with the old key.
                let unverified = "The new key could not be verified, and this device signed in with the old key.";
                let cleanup = retire(machine, &new, added)
                    .await
                    .map_err(|problem| context(unverified, problem))?;
                if cleanup.holds(&new) {
                    return Err(format!("{unverified} The new key's line is still on the server. Rotate again to finish.").into());
                }
                settle(Record::RotateAbandon {
                    machine: machine.into(),
                })
                .await?;
                return Err(format!("{unverified} It still uses the old key.").into());
            }
            Err(problem) => return Err(problem.into()),
        }
        settle(Record::RotateSwitch {
            machine: machine.into(),
        })
        .await?;
    }
    // Switched: every tagged line holding the old key goes, signed in with the new key.
    let removed = retire(machine, &old, removed).await.map_err(|problem| {
        let switched = "The new key signed in, and this device now uses it.";
        match problem {
            // The removal may have landed: only the listing read afterwards is known.
            Problem::Uncertain(_) => context(switched, problem),
            problem => context(
                &format!("{switched} The old key's lines were not all removed."),
                problem,
            ),
        }
    })?;
    // Checked by the keys on the lines, not their tags.
    if removed.holds(&old) || !removed.has(&new_fingerprint) {
        return Err("The key list could not be verified. Rotate again to finish.".into());
    }
    settle(Record::RotateEnd {
        machine: machine.into(),
    })
    .await?;
    // An old line without a Farseed tag is never edited: the page names it for removal by hand.
    let untagged = removed.untagged > 0;
    Ok(
        json!({"rotated": machine, "old_fingerprint": old.fingerprint(), "fingerprint": new.fingerprint(),
        "untagged_left": untagged, "keys": keys_view(machine, &removed, &new, &own_label)}),
    )
}

/// After the switch the server refuses the new key: its line was lost before the old key's went.
/// The old key, kept until then, signs in on the pinned connection and puts that line back, unless
/// some line there still names the new key; the new key must then sign in on its own before the
/// rotation goes on. The vault's record stays.
async fn put_back(machine: &str) -> Result<Listing, Stop> {
    let kept = access(machine, Access::Read, true)
        .await
        .map_err(|problem| match problem {
            Problem::Refused(why) if why == REFUSED => "The server refused this device's key, and the key it had before the last rotation too. Add this device's key line to the server again by hand.".into(),
            problem => Stop::from(problem),
        })?;
    let (label, key) = {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        let (old, new, _) = store
            .rotation(machine)
            .ok_or("no key rotation is under way on this server")?;
        let label = kept.rotation_label(&old, &new, &store.device_label()?)?;
        (label, new)
    };
    access(machine, Access::Add { label, key }, true).await?;
    access(machine, Access::Read, false).await.map_err(|problem| match problem {
        Problem::Refused(why) if why == KEPT => "This device signed in with the key from before the last rotation and added its new key again, but the server still refuses the new key. The old key was kept.".into(),
        problem => Stop::from(problem),
    })
}

/// Removes every tagged line that `listing` shows holding `key`, label by label, selected by the
/// key on the line, and returns the last listing.
async fn retire(machine: &str, key: &PublicKey, mut listing: Listing) -> Result<Listing, Problem> {
    for label in listing.removal_order(key) {
        let step = Access::Remove {
            label,
            fingerprint: Some(key.fingerprint()),
        };
        listing = access(machine, step, false).await?;
    }
    Ok(listing)
}

/// `problem`, said after what is known: which key this device signs in with.
fn context(known: &str, problem: Problem) -> Stop {
    let Stop(why, observed) = problem.into();
    Stop(format!("{known} {why}"), observed)
}

/// Removes, on `machine` only, `label`'s lines holding the keys the page showed there, named by
/// their own fingerprints, in one edit that changes all of them or none. It selects by the key on the line under
/// the edit lock, so a key the page never showed under that label, and every other server, stay
/// untouched; such keys are named in the result. Refused for this device's own label, and where
/// it would remove the key this device uses. Nothing waits for a server that does not answer.
async fn revoke(label: &str, machine: &str, shown: &[String]) -> Result<Value, String> {
    if !super::valid_label(label) {
        return Err("This is not a device label.".into());
    }
    let shown: BTreeSet<&str> = shown.iter().map(String::as_str).collect();
    if shown.is_empty() || !shown.iter().all(|fp| super::valid_fingerprint(fp)) {
        return Err(NOT_SHOWN.into());
    }
    {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        if store.device_label()? == label {
            return Err("This is this device's own key. Revoke it from another device.".into());
        }
        if !store.saved_machines().iter().any(|saved| saved == machine) {
            return Err(NOT_SHOWN.into());
        }
    }
    let (own, this) = ours(machine).await?;
    let step = Access::Remove {
        label: label.into(),
        fingerprint: Some(shown.iter().copied().collect::<Vec<_>>().join(",")),
    };
    let result = match access(machine, step, false).await {
        Ok(listing) => {
            // Confirmed by the key each line holds, as the page approved and the edit selected: a
            // line left under the label, such as a key added since, can carry a tag naming a
            // removed key. Such lines are named in the result.
            let left: Vec<_> = listing.labelled(label).collect();
            let mut result = if left
                .iter()
                .any(|line| held(line).is_some_and(|fp| shown.contains(fp.as_str())))
            {
                json!({"machine": machine, "refused": "The lines did not read back as removed."})
            } else {
                let left: Vec<_> = left.iter().map(|line| json!({"fingerprint": line.fingerprint, "key": held(line), "matches": line.matches})).collect();
                json!({"machine": machine, "removed": true, "left": left})
            };
            // Settling never changes this result: only the listing says what the server holds.
            result["keys"] = keys_view(machine, &listing, &this, &own);
            result["keys"]["unsettled"] = settle_read(machine, &listing).await.1.into();
            result
        }
        Err(Problem::Unreachable) => json!({"machine": machine, "refused": UNREACHABLE}),
        Err(problem) => refused(machine, problem).await?,
    };
    Ok(json!({"revoked": label, "servers": [result]}))
}

/// A server's result for an edit that did not establish its change. An uncertain one comes with
/// the key list read afterwards, when there is one.
async fn refused(machine: &str, problem: Problem) -> Result<Value, String> {
    Ok(match problem {
        Problem::Uncertain(Some(listing)) => {
            let (own, this) = ours(machine).await?;
            json!({"machine": machine, "uncertain": true, "keys": keys_view(machine, &listing, &this, &own)})
        }
        Problem::Uncertain(None) => json!({"machine": machine, "uncertain": true}),
        problem => json!({"machine": machine, "refused": problem.text()}),
    })
}

/// Adds another device's keys, one per named server, each read back.
async fn authorize(label: &str, keys: Vec<(String, PublicKey)>) -> Result<Value, String> {
    let mut results = Vec::new();
    for (machine, key) in keys {
        let result = match access(
            &machine,
            Access::Add {
                label: label.into(),
                key: key.clone(),
            },
            false,
        )
        .await
        {
            Ok(listing)
                if listing
                    .labelled(label)
                    .any(|line| line.matches && line.fingerprint == key.fingerprint()) =>
            {
                let mut result = json!({"machine": machine, "added": true, "untagged": listing.untagged, "untagged_sha256": listing.untagged_sha256});
                // The line is there whatever follows: a vault locked since shows no list.
                if let Ok((own, this)) = ours(&machine).await {
                    result["keys"] = keys_view(&machine, &listing, &this, &own);
                }
                result
            }
            Ok(_) => json!({"machine": machine, "refused": "The new line did not read back."}),
            Err(problem) => refused(&machine, problem).await?,
        };
        results.push(result);
    }
    Ok(json!({"authorized": label, "servers": results}))
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Ask {
    Keys {
        machine: String,
    },
    Repair {
        target: TargetRecord,
    },
    Rotate {
        machine: String,
    },
    Authorize {
        code: String,
    },
    /// One server's lines under `label` holding the keys the page showed there, by their fingerprints.
    Revoke {
        label: String,
        machine: String,
        fingerprints: Vec<String>,
    },
    /// The servers in another vault's list, before saving them.
    Preview {
        list: String,
    },
    Adopt {
        list: String,
    },
    /// This vault's access request, named `label`.
    Request {
        label: String,
    },
    /// An access request's device and the saved servers it would reach, before approval.
    Inspect {
        code: String,
    },
}

/// One device-key request from the page: a typed request, never command text.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn poc_devices(ask: String) -> String {
    let result = async {
        let ask: Ask = serde_json::from_str(&ask).map_err(|_| "This is not a device request.")?;
        match ask {
            Ask::Keys { machine } => {
                let (label, this) = ours(&machine).await?;
                match access(&machine, Access::Read, false).await {
                    Ok(listing) => {
                        // A removal that cannot be recorded now stays shown with a note, and the
                        // next read tries again: the list itself is still what the server holds.
                        let (settled, unsettled) = settle_read(&machine, &listing).await;
                        let mut keys = keys_view(&machine, &listing, &this, &label);
                        keys["unsettled"] = unsettled.into();
                        // The page reads the vault again to drop each settled removal.
                        Ok(json!({"keys": keys, "settled": settled}))
                    }
                    Err(Problem::HostKey { presented }) => {
                        Ok(json!({"machine": machine, "host_key": presented, "error": Problem::HostKey { presented: String::new() }.text()}))
                    }
                    Err(problem) => Ok(json!({"machine": machine, "error": problem.text()})),
                }
            }
            Ask::Repair { target } => {
                let machine = target.machine.clone();
                let local = local();
                let mut writer = local.lock().await;
                writer.store().ok_or(LOCKED)?.repair(target).await?;
                Ok(json!({"repaired": machine}))
            }
            Ask::Rotate { machine } => match rotate(&machine).await {
                Ok(reply) => Ok(reply),
                Err(Stop(why, None)) => Err(why),
                Err(Stop(why, Some(listing))) => {
                    let (label, this) = ours(&machine).await?;
                    Ok(json!({"error": why, "uncertain": true, "keys": keys_view(&machine, &listing, &this, &label)}))
                }
            },
            Ask::Authorize { code } => {
                let request = super::request::parse(&code)?;
                let (keys, shared_relay) = {
                    let local = local();
                    let mut writer = local.lock().await;
                    let store = writer.store().ok_or(LOCKED)?;
                    if request.label == store.device_label()? {
                        return Err("This request uses this device's own name. Ask for another name.".into());
                    }
                    let relay = store.relay_key().ok_or("relay public key unavailable")?;
                    let shared = hex::encode(relay.public_key()) == request.relay_pubkey;
                    (request.matching(store)?, shared)
                };
                let mut reply = authorize(&request.label, keys).await?;
                if shared_relay {
                    // The same relay key as this device: the relay already lets it in.
                    reply["relay_note"] = "This device uses the same relay key as this one, so the relay needs no change.".into();
                    return Ok(reply);
                }
                let added: Vec<String> = reply["servers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|server| server["added"] == true)
                    .filter_map(|server| server["machine"].as_str().map(str::to_owned))
                    .collect();
                reply["relay"] = request.relay_block(added.iter().map(String::as_str)).into();
                reply["relay_check"] =
                    "farseed-relay check-config --config /etc/farseed-relay/relay.toml".into();
                Ok(reply)
            }
            Ask::Revoke {
                label,
                machine,
                fingerprints,
            } => revoke(&label, &machine, &fingerprints).await,
            Ask::Preview { list } => {
                let local = local();
                let mut writer = local.lock().await;
                let servers = writer.store().ok_or(LOCKED)?.list_preview(&list)?;
                Ok(json!({"preview": servers}))
            }
            Ask::Adopt { list } => {
                let local = local();
                let mut writer = local.lock().await;
                let saved = writer.store().ok_or(LOCKED)?.adopt_servers(&list).await?;
                Ok(json!({"adopted": saved}))
            }
            Ask::Request { label } => {
                let local = local();
                let mut writer = local.lock().await;
                let code = writer.store().ok_or(LOCKED)?.access_request(&label)?;
                Ok(json!({"code": code, "label": label}))
            }
            Ask::Inspect { code } => {
                let request = super::request::parse(&code)?;
                let local = local();
                let mut writer = local.lock().await;
                let store = writer.store().ok_or(LOCKED)?;
                let keys = request.matching(store)?;
                if request.label == store.device_label()? {
                    return Err("This request uses this device's own name. Ask for another name.".into());
                }
                Ok(json!({"inspect": {
                    "label": request.label,
                    "servers": keys.iter().map(|(machine, key)| json!({"machine": machine, "fingerprint": key.fingerprint()})).collect::<Vec<_>>(),
                }}))
            }
        }
    }
    .await;
    let local = local();
    let mut writer = local.lock().await;
    let reply = match result {
        Ok(reply) => json!({"devices": reply}),
        Err(why) => json!({"devices": {"error": why}}),
    };
    match writer.store() {
        Some(store) => store
            .protect_publication(&reply, &[])
            .map(|safe| safe.to_string())
            .unwrap_or_else(|_| {
                json!({"devices": {"error": "The keys could not be shown safely."}}).to_string()
            }),
        None => json!({"devices": {"error": LOCKED}}).to_string(),
    }
}
