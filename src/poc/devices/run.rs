//! The device-key steps for the page, each in a closed session on one pinned connection: list a
//! server's keys, re-pair it, rotate this device's key on it, and add or revoke another device.
use super::{Access, Ending, Listing, PublicKey};
use crate::harness::Refusal;
use crate::poc::health::FixedJournal;
use crate::poc::targets::TargetRecord;
use crate::store::devices::Record;
use crate::worker::local;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const OUTPUT_LIMIT: usize = 64 * 1024;
const DEADLINE_MS: i32 = 60_000;
const LOCKED: &str = "Unlock before changing device keys.";

/// Why a step established nothing.
pub(crate) enum Problem {
    /// The server answered with another host key; `presented` is its fingerprint.
    HostKey { presented: String },
    /// The relay or the server did not answer: a revocation can wait for it.
    Unreachable,
    /// The edit would remove the actual SSH key used by this step. Nothing was changed.
    ActiveKey,
    /// A line the edit selected names another key in its tag. Nothing was changed.
    Mismatched,
    /// The edit would leave no line with the key this step signed in with. Nothing was changed.
    SignerMissing,
    /// An edit may have changed the file, and running it again could not say what it holds.
    Uncertain,
    /// Anything else, said plainly.
    Refused(String),
}

impl Problem {
    fn text(&self) -> String {
        match self {
            Problem::HostKey { .. } => "This server answered with a different host key than the saved one, so nothing was sent. If you reinstalled it, re-pair it.".into(),
            Problem::Unreachable => "The server did not answer. Check that it is on, then try again.".into(),
            Problem::ActiveKey => "This device signs in with that key. It was kept.".into(),
            Problem::Mismatched => "A key line on this server has a Farseed tag that names another key, so nothing was removed. Fix or remove that line by hand.".into(),
            Problem::SignerMissing => "The key this device signs in with is no longer in this server's key list, so nothing was removed.".into(),
            Problem::Uncertain => "The server may have changed its key list, but did not confirm it and could not be read back. Check its keys before trying again.".into(),
            Problem::Refused(why) => why.clone(),
        }
    }
}

/// Runs one key step on `machine` and reads back what the file holds afterwards. An edit whose
/// outcome is uncertain runs once more: under the server's lock it waits for any earlier run,
/// changes nothing if the first one landed, and lists the file only once it and its directory are
/// synced. Only that listing, complete, settles it; anything less keeps it uncertain.
async fn access(machine: &str, step: Access, rotating: bool) -> Result<Listing, Problem> {
    match run(machine, step.clone(), rotating).await {
        Err(Problem::Uncertain) => match run(machine, step, rotating).await {
            Err(Problem::Refused(_) | Problem::Unreachable | Problem::HostKey { .. }) => {
                Err(Problem::Uncertain)
            }
            again => again,
        },
        done => done,
    }
}

/// Runs one key step on `machine` once.
async fn run(machine: &str, step: Access, rotating: bool) -> Result<Listing, Problem> {
    let sent = step.clone();
    let changes = sent.changes();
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
    // Locked while the step ran: an edit may have landed all the same.
    let Some(store) = writer.store() else {
        return Err(if changes {
            Problem::Uncertain
        } else {
            Problem::Refused(LOCKED.into())
        });
    };
    let current = store.check_probe_session(&session).is_ok() && continuation.check().is_ok();
    store.probe_close(&session.identity);
    if !current {
        return Err(if changes {
            Problem::Uncertain
        } else {
            Problem::Unreachable
        });
    }
    match outcome {
        Ok((bytes, status, truncated)) => match sent.ending(status, truncated, &bytes) {
            Ending::Listed(listing) => Ok(listing),
            Ending::Refused(why) => Err(Problem::Refused(why)),
            Ending::ActiveKey => Err(Problem::ActiveKey),
            Ending::Mismatched => Err(Problem::Mismatched),
            Ending::SignerMissing => Err(Problem::SignerMissing),
            Ending::Uncertain => Err(Problem::Uncertain),
        },
        Err(Refusal::HostKey { presented, .. }) => Err(Problem::HostKey { presented }),
        Err(Refusal::Failed(why)) if why.starts_with("authentication") => Err(Problem::Refused(
            "The server refused this device's key.".into(),
        )),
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
        // The command may have been sent.
        Err(_) if changes => Err(Problem::Uncertain),
        Err(_) => Err(Problem::Unreachable),
    }
}

/// A server's Farseed keys as the Devices screen shows them.
fn keys_view(machine: &str, listing: &Listing, this: &PublicKey, label: &str) -> Value {
    json!({
        "machine": machine,
        "tagged": listing.tagged.iter().map(|line| json!({
            "label": line.label,
            "fingerprint": line.fingerprint,
            "matches": line.matches,
            "this_device": line.matches && line.fingerprint == this.fingerprint(),
            "last_signin": listing.signins.get(&line.fingerprint),
        })).collect::<Vec<_>>(),
        "untagged": listing.untagged,
        "untagged_sha256": listing.untagged_sha256,
        "this_label": label,
        "this_fingerprint": this.fingerprint(),
    })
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
        Record::RevokePending { .. } | Record::RevokeDone { .. } => store.revocation(record).await,
        Record::RotateSwitch { machine }
        | Record::RotateEnd { machine }
        | Record::RotateAbandon { machine } => {
            let machine = machine.clone();
            store.rotate_settle(&machine, record).await
        }
        _ => Err("not a device step".into()),
    }
}

/// Rotates this device's key on `machine`, or carries on with a rotation already under way.
/// The old key's line goes only after the new key has signed in and the switch is recorded.
async fn rotate(machine: &str) -> Result<Value, String> {
    let begun = {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        match store.rotation(machine) {
            Some(rotation) => (store.device_label()?, rotation),
            None => {
                let old = store.client_public_key(
                    &store
                        .active_identity(machine)
                        .ok_or("machine has no stored target or pin")?,
                )?;
                let (label, new) = store.rotate_begin(machine).await?;
                (label, (old, new, false))
            }
        }
    };
    let (own_label, (old, new, switched)) = begun;
    let new_fingerprint = new.fingerprint();
    // Another device can install this key under the name used in its access request.
    // Keep that name so the other device's approval to revoke it still applies. A line holding
    // either key under a tag naming another key stops the rotation before anything is written.
    let before = access(machine, Access::Read, false)
        .await
        .map_err(|problem| problem.text())?;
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
        .await
        .map_err(|problem| problem.text())?;
        if !added.has(&new_fingerprint) {
            return Err(
                "The new key's line could not be verified. This device signed in with the old key."
                    .into(),
            );
        }
        // The proof: the new key signs in on its own. The switch is recorded only while no line
        // holding either key has a tag that names another key.
        match access(machine, Access::Read, true).await {
            Ok(listing) if listing.has(&new_fingerprint) => {
                if listing.rotation_label(&old, &new, &own_label).is_err() {
                    return Err("The new key signed in, but a key line holding this device's key now has a Farseed tag that names another key, so the switch was not recorded and this device still signs in with the old key. Fix or remove that line by hand, then rotate again.".into());
                }
                removed = listing;
            }
            Ok(_) | Err(Problem::Refused(_)) => {
                // The new key was not verified. Clean up its lines while signed in with the old key.
                let cleanup = access(machine, Access::Retire { key: new.clone() }, false)
                    .await
                    .map_err(|problem| match problem {
                        Problem::ActiveKey => {
                            "The old key signed in. Cleanup stopped because it would remove that key."
                                .into()
                        }
                        Problem::Mismatched => "The new key could not be verified, and the old key signed in. A line holding the new key has a tag that names another key, so nothing was removed. Fix or remove that line by hand, then rotate again.".into(),
                        Problem::SignerMissing => "The new key could not be verified. The old key signed in, but its line is no longer on the server, so the new key's line was kept.".into(),
                        _ => problem.text(),
                    })?;
                if cleanup.holds(&new) {
                    return Err(
                        "The old key signed in, and the new key's entry is still on the server. Rotate again to finish.".into(),
                    );
                }
                settle(Record::RotateAbandon {
                    machine: machine.into(),
                })
                .await?;
                return Err(
                    "The new key could not be verified. This device signed in with the old key during cleanup.".into(),
                );
            }
            Err(problem) => return Err(problem.text()),
        }
        settle(Record::RotateSwitch {
            machine: machine.into(),
        })
        .await?;
    }
    // Switched: every tagged line holding the old key is removed, signed in with the new key.
    if removed.holds(&old) {
        removed = access(machine, Access::Retire { key: old.clone() }, false)
            .await
            .map_err(|problem| match problem {
                Problem::ActiveKey => {
                    "The new key signed in. Cleanup stopped because it would remove that key."
                        .into()
                }
                Problem::Mismatched => "The new key signed in, but the old key is still on the server: a line holding it has a tag that names another key, so nothing was removed. Fix or remove that line by hand, then rotate again.".into(),
                // The new key's line went after it signed in: the old key stays the way back in.
                Problem::SignerMissing => "The new key signed in, but its line is no longer on the server, so the old key's line was kept as the way back in. Nothing was removed.".into(),
                _ => problem.text(),
            })?;
    }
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

/// Removes `label`'s lines from every saved server it can reach and records the rest. `seen`
/// holds, for each server the page listed, the fingerprints it showed under the label: the
/// removal is bound to those. Refused for this device's own label, and on any server where it
/// would remove the key this device uses.
async fn revoke(label: &str, seen: BTreeMap<String, Vec<String>>) -> Result<Value, String> {
    if !super::valid_label(label) {
        return Err("This is not a device label.".into());
    }
    let machines: Vec<String> = {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or(LOCKED)?;
        if store.device_label()? == label {
            return Err("This is this device's own key. Revoke it from another device.".into());
        }
        store.saved_machines()
    };
    let mut results = Vec::new();
    for machine in machines {
        let keys = seen.get(&machine).cloned();
        let result = async {
            // Recorded first, so a lost answer or a locked vault leaves it waiting.
            {
                let local = local();
                let mut writer = local.lock().await;
                let store = writer.store().ok_or(LOCKED)?;
                store
                    .revocation_queue(&machine, label, keys.clone())
                    .await?;
            }
            Ok::<_, String>(revoke_on(&machine, label, keys, true).await)
        }
        .await;
        results.push(result.unwrap_or_else(|why| json!({"machine": machine, "refused": why})));
    }
    Ok(json!({"revoked": label, "servers": results}))
}

/// Runs one waiting revocation of `label` on `machine` and settles it once no line under the
/// label is left. Bound to `keys`, it removes only those; unbound, it removes every line under
/// the label only for an approval given just now (`fresh`), and otherwise only reads.
async fn revoke_on(machine: &str, label: &str, keys: Option<Vec<String>>, fresh: bool) -> Value {
    let mut result = json!({"machine": machine, "label": label});
    let (own, this) = match ours(machine).await {
        Ok(ours) => ours,
        Err(why) => {
            result["refused"] = why.into();
            return result;
        }
    };
    let step = if keys.is_some() || fresh {
        Access::Revoke {
            label: label.into(),
            keep: this.clone(),
            keys,
        }
    } else {
        Access::Read
    };
    match access(machine, step, false).await {
        Ok(listing) => {
            if listing.labelled(label).next().is_some() {
                // Lines under the label that no approval named: a fresh one decides.
                result["unapproved"] = true.into();
            } else if let Err(why) = settle(Record::RevokeDone {
                machine: machine.into(),
                label: label.into(),
            })
            .await
            {
                result["refused"] = why.into();
            } else {
                result["removed"] = true.into();
            }
            result["keys"] = keys_view(machine, &listing, &this, &own);
        }
        Err(Problem::Unreachable) => result["pending"] = true.into(),
        // The lines may be gone: the revocation waits, and its next run settles it.
        Err(Problem::Uncertain) => {
            result["pending"] = true.into();
            result["uncertain"] = true.into();
        }
        Err(problem) => result["refused"] = problem.text().into(),
    }
    result
}

/// Applies the revocations waiting for `machine`, now that it answers: each on its own, so one
/// that is refused or needs a fresh approval never holds up the others.
async fn apply_pending(machine: &str) -> Result<Value, String> {
    let waiting = {
        let local = local();
        let mut writer = local.lock().await;
        writer.store().ok_or(LOCKED)?.pending_revocations(machine)
    };
    let mut labels = Vec::new();
    for (label, keys) in waiting {
        labels.push(revoke_on(machine, &label, keys, false).await);
    }
    Ok(json!({"machine": machine, "labels": labels}))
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
                json!({"machine": machine, "added": true, "untagged": listing.untagged, "untagged_sha256": listing.untagged_sha256})
            }
            Ok(_) => json!({"machine": machine, "refused": "The new line did not read back."}),
            Err(Problem::Uncertain) => json!({"machine": machine, "uncertain": true}),
            Err(problem) => json!({"machine": machine, "refused": problem.text()}),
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
    Revoke {
        label: String,
        /// The fingerprints the page showed under the label, by server.
        #[serde(default)]
        seen: BTreeMap<String, Vec<String>>,
    },
    ApplyPending {
        machine: String,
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
                    Ok(listing) => Ok(json!({"keys": keys_view(&machine, &listing, &this, &label)})),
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
            Ask::Rotate { machine } => rotate(&machine).await,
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
            Ask::Revoke { label, seen } => revoke(&label, seen).await,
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
            Ask::ApplyPending { machine } => apply_pending(&machine).await,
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
