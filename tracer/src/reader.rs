//! An independent reader and writer of the v1 local store (twr-ggw.5), written from credential
//! format v1's "Local encryption envelope" and the record serialization README states, and never
//! calling the harness's store code: reproducing bytes through the same implementation would
//! only show it agrees with itself. Its primitives are `ring`'s (PBKDF2-HMAC-SHA-256,
//! AES-256-GCM, SHA-256), not the RustCrypto crates the harness runs, and the seed's keys are
//! derived with the `bip39` and `bip32` crates.
//!
//! From the passphrase alone it derives the wrapping key, unwraps the data key, decrypts every
//! record and checks each one's AAD and its link to its predecessor. The tracer runs it on the
//! bytes the browser wrote, and builds a store with it for the browser to unlock.

use super::reader_checks as root_checks;
use crate::semantic;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

// Read the README's authority grammar independently of the harness predicate.
fn document_url(source: &str) -> bool {
    semantic::entered("reader.url");

    if semantic::rejects(
        "reader.url.g001",
        !source.starts_with("https://")
            || source
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\'),
    ) {
        return false;
    }
    let end = source[8..]
        .bytes()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .map_or(source.len(), |offset| offset + 8);
    let mut parts = source[8..end].split(':');
    let host = parts.next().unwrap_or_default();
    if let Some(port) = parts.next() {
        let mut number = 0u32;
        if semantic::rejects("reader.url.g002", port.is_empty()) {
            return false;
        }
        for (source_index, digit) in port.bytes().enumerate() {
            let _source_slot = semantic::Slot::new("reader.url.port_digit", source_index);
            if semantic::rejects("reader.url.g003", !digit.is_ascii_digit()) {
                return false;
            }
            number = number * 10 + u32::from(digit - b'0');
            if semantic::rejects("reader.url.g004", number > 65535) {
                return false;
            }
        }
        if semantic::rejects("reader.url.g005", number == 0 || parts.next().is_some()) {
            return false;
        }
    }
    if semantic::rejects(
        "reader.url.g006",
        host.is_empty() || host.len() > 253 || !host.is_ascii(),
    ) {
        return false;
    }
    let mut count = 0;
    let mut ipv4 = true;
    let mut last_starts_with_letter = false;
    for (source_index, label) in host.as_bytes().split(|b| *b == b'.').enumerate() {
        let _source_slot = semantic::Slot::new("reader.url.label", source_index);
        count += 1;
        if semantic::rejects("reader.url.g007", label.is_empty() || label.len() > 63) {
            return false;
        }
        if semantic::rejects(
            "reader.url.g008",
            !label[0].is_ascii_alphanumeric()
                || !label[label.len() - 1].is_ascii_alphanumeric()
                || label
                    .iter()
                    .any(|b| !b.is_ascii_alphanumeric() && *b != b'-')
                || label
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--")),
        ) {
            return false;
        }
        last_starts_with_letter = label[0].is_ascii_alphabetic();
        ipv4 &= label.len() <= 3
            && (label.len() == 1 || label[0] != b'0')
            && label.iter().all(u8::is_ascii_digit)
            && label.iter().fold(0u32, |n, b| n * 10 + u32::from(b - b'0')) <= 255;
    }
    semantic::holds(
        "reader.url.g009",
        last_starts_with_letter || (count == 4 && ipv4),
    )
}

pub use super::file_inputs::Files;

const ITERATIONS: u32 = 600_000;

/// What the reader learned from a store and its passphrase.
pub struct Opened {
    origin: usize,
    pub wrapping_key: [u8; 32],
    pub data_key: [u8; 32],
    /// Each record's number and plaintext, in order.
    pub records: Vec<(u64, Vec<u8>)>,
}

pub struct Mnemonic {
    value: String,
    origin: usize,
    caller: &'static str,
}
impl Mnemonic {
    pub fn value(&self) -> &str {
        &self.value
    }
    pub fn operand(&self) -> Value {
        json!({"kind":"reader","source":self.origin,"site":self.caller,"ok":crate::auxiliary::original_phrase_matches(self.origin,&self.value)})
    }
}
impl Opened {
    pub fn origin(&self) -> usize {
        self.origin
    }
    /// The mnemonic the seed record, record 0, carries.
    #[cfg(test)]
    pub fn mnemonic(&self) -> Result<String, String> {
        self.mnemonic_at("reader.aux.call.unregistered")
    }

    pub fn mnemonic_operand_at(&self, caller: &'static str) -> Result<Mnemonic, String> {
        Ok(Mnemonic {
            value: self.mnemonic_at(caller)?,
            origin: self.origin,
            caller,
        })
    }
    pub fn mnemonic_at(&self, caller: &'static str) -> Result<String, String> {
        let _helper_call =
            crate::auxiliary::Call::begin(caller, "reader.aux.mnemonic", self.origin);
        crate::auxiliary::opened_input(self.origin, &self.records);

        let (_, first) = semantic::result(
            "reader.mnemonic.first_record",
            self.records.first().ok_or("no record"),
        )?;
        let event: Value = semantic::result("reader.mnemonic.json", crate::journal::event(first))?;
        semantic::result(
            "reader.mnemonic.seed_text",
            event["seed"]["mnemonic"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "record 0 is not the seed".to_string()),
        )
    }

    #[cfg(test)]
    pub fn seed_id(&self) -> Result<String, String> {
        self.seed_id_at("reader.aux.call.unregistered")
    }

    pub fn seed_id_at(&self, caller: &'static str) -> Result<String, String> {
        let _helper_call =
            crate::auxiliary::Call::begin(caller, "reader.aux.opened_seed_id", self.origin);

        seed_id_at(
            "reader.aux.call.opened_seed_id.seed_id",
            0,
            &self.mnemonic_at("reader.aux.call.opened_seed_id.mnemonic")?,
        )
    }

    /// Read the encrypted completion independently; require this reader's own seed identifier.
    pub fn seed_backups_at(&self, caller: &'static str) -> Result<Vec<String>, String> {
        let _helper_call =
            crate::auxiliary::Call::begin(caller, "reader.aux.seed_backups", self.origin);

        let id = self.seed_id_at("reader.aux.call.seed_backups.seed_id")?;
        let mut completions = Vec::new();
        for (source_index, (_, bytes)) in self.records.iter().enumerate() {
            let _source_slot = semantic::Slot::new("reader.aux.backup_record", source_index);
            let event: Value =
                semantic::result("reader.backup.record_json", crate::journal::event(bytes))?;
            if let Some(record) = event.pointer("/allocation/seed_backup") {
                if semantic::rejects("reader.backup.own_seed", record["seed"] != id) {
                    return Err("completion names another seed".into());
                }
                if semantic::rejects(
                    "reader.backup.exact_two_fields",
                    record.as_object().is_none_or(|o| o.len() != 2),
                ) {
                    return Err("completion has extra fields".into());
                }
                completions.push(
                    semantic::result(
                        "reader.backup.completion_text",
                        record["completion"]
                            .as_str()
                            .ok_or("completion is not text"),
                    )?
                    .to_string(),
                );
            }
        }
        Ok(completions)
    }

    /// Every recorded command, `(number, machine, command bytes)`.
    #[cfg(test)]
    pub fn commands(&self) -> Vec<(u64, String, Vec<u8>)> {
        self.records
            .iter()
            .filter_map(|(number, plaintext)| {
                let event: Value = crate::journal::event(plaintext).ok()?;
                let command = if event.get("intent").is_some() {
                    &event["intent"]
                } else {
                    &event["command"]
                };
                Some((
                    *number,
                    command["machine"].as_str()?.to_string(),
                    hex::decode(command["command"].as_str()?).ok()?,
                ))
            })
            .collect()
    }
}

/// Reads the documented plaintext shapes independently of the harness's event types.
fn check_inference_approval(value: &Value) -> Result<(), String> {
    exact(value, &["approved", "configuration"])?;
    let config = &value["configuration"];
    exact(config, &["endpoint", "model"])?;
    let endpoint = config["endpoint"].as_str().ok_or("approval endpoint")?;
    let model = config["model"].as_str().ok_or("approval model")?;
    let path = endpoint
        .strip_prefix("https://")
        .unwrap_or_default()
        .split_once('/')
        .map_or("", |(_, path)| path);
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:".contains(&b))
        || value["approved"] != true
        || !document_url(endpoint)
        || endpoint.len() > 2048
        || endpoint.contains(['?', '#', '@', '%'])
        || endpoint.bytes().any(|b| !b.is_ascii() || b < 0x21)
        || model.is_empty()
        || model.len() > 128
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/:".contains(&b))
    {
        return Err("invalid inference approval".into());
    }
    Ok(())
}

fn check_event(number: u64, event: &Value) -> Result<(), String> {
    semantic::entered("reader.semantic.event");

    let object = semantic::result(
        "reader.semantic.g001",
        event.as_object().ok_or("event is not an object"),
    )?;
    if semantic::rejects("reader.semantic.g002", object.len() != 1) {
        return Err("event does not name exactly one kind".into());
    }
    let (kind, body) = object.iter().next().expect("one kind");
    let text = |name: &str| {
        semantic::result(
            semantic::field_site("reader.semantic.text", name),
            body[name]
                .as_str()
                .ok_or_else(|| format!("{kind}: {name} is not text")),
        )
    };
    if kind.starts_with("inference_") {
        return crate::inference_reader::shape(number, event);
    }
    match kind.as_str() {
        "dedicated_reinstall" => {
            let record = semantic::result(
                "reader.semantic.g003",
                body.as_object()
                    .filter(|o| o.len() == 1)
                    .ok_or("dedicated record kind"),
            )?;
            let (kind, b) = record.iter().next().unwrap();
            match kind.as_str() {
                "approve" => {
                    exact(b, &["reset", "entry", "session", "facts", "modes"])?;
                    for name in ["reset", "entry", "session"] {
                        if semantic::rejects(
                            semantic::field_site("reader.semantic.g004", name),
                            b[name].as_str().is_none_or(str::is_empty),
                        ) {
                            return Err("dedicated approval text".into());
                        }
                    }
                    mode_list(&b["modes"])?;
                    exact(&b["facts"], &["arguments", "cost_bound", "bundle_commit"])?;
                }
                "activation" => exact(b, &["entry"])?,
                "read" => {
                    exact(b, &["entry", "activation", "confirmed"])?;
                    if semantic::rejects(
                        "reader.semantic.g005",
                        b["activation"].as_u64().is_none() || b["confirmed"].as_bool().is_none(),
                    ) {
                        return Err("dedicated read".into());
                    }
                }
                "withdraw" => {
                    exact(b, &["approval", "reset", "entry"])?;
                    if semantic::rejects("reader.semantic.g006", b["approval"].as_u64().is_none()) {
                        return Err("dedicated withdrawal".into());
                    }
                }
                "dispatch" => {
                    exact(b, &["approval", "reset", "read", "intent"])?;
                    if semantic::rejects(
                        "reader.semantic.g007",
                        b["approval"].as_u64().is_none()
                            || b["read"].as_u64().and_then(|n| n.checked_add(1)) != Some(number),
                    ) {
                        return Err("dedicated immediate read".into());
                    }
                    check_event(number, &json!({"operation_intent":b["intent"]}))?;
                }
                _ => return Err("unknown dedicated record".into()),
            }
            semantic::entered("reader.semantic.g008");
        }
        "end" => {
            exact(body, &["session", "reason"])?;
            if text("session")?.is_empty() || text("reason")? != "explicit" {
                return Err("invalid End".into());
            }
        }
        "exposure" => {
            exact_optional(
                body,
                &["session", "bound_set", "inference_approval"],
                "accepted_modes",
            )?;
            check_inference_approval(&body["inference_approval"])?;
            if semantic::rejects(
                "reader.semantic.g009",
                body.get("accepted_modes").is_some()
                    && body["accepted_modes"] != json!([])
                    && body["accepted_modes"] != json!(["no_artifact_pin"]),
            ) {
                return Err("invalid binding acceptance".into());
            }
            if semantic::rejects(
                "reader.semantic.g010",
                text("session")? != format!("session-{number}"),
            ) {
                return Err("exposure identity differs from record number".into());
            }
            let set = semantic::result(
                "reader.semantic.g011",
                body["bound_set"]
                    .as_array()
                    .filter(|s| s.len() == 1)
                    .ok_or("invalid bound set"),
            )?;
            for (source_index, bound) in set.iter().enumerate() {
                let _source_slot = semantic::Slot::new("reader.bound_set", source_index);
                exact(bound, &["machine", "identity"])?;
                if semantic::rejects(
                    "reader.semantic.g012",
                    bound["machine"].as_str().is_none_or(str::is_empty),
                ) {
                    return Err("invalid bound machine".into());
                }
                let id = &bound["identity"];
                exact(id, &["seed", "derivation_version", "family", "index"])?;
                if semantic::rejects(
                    "reader.semantic.g013",
                    id["seed"].as_str().is_none_or(|s| {
                        s.len() != 64 || hex::decode(s).is_err() || s != s.to_lowercase()
                    }) || id["derivation_version"] != 1
                        || id["family"] != "machines"
                        || !id["index"].as_u64().is_some_and(|i| i <= 0x7fff_ffff),
                ) {
                    return Err("invalid bound identity".into());
                }
            }
        }
        "goal" => {
            exact(body, &["session", "text", "source", "document_source"])?;
            if semantic::rejects(
                "reader.semantic.g014",
                text("session")?.is_empty()
                    || text("text")?.trim().is_empty()
                    || text("source")? != "operator_session_goal_card"
                    || !(body["document_source"].is_null()
                        || body["document_source"].as_str().is_some_and(document_url)),
            ) {
                return Err("invalid session goal".into());
            }
        }
        "mode_acceptance" => {
            exact(body, &["session", "mode"])?;
            if semantic::rejects(
                "reader.semantic.g015",
                text("session")?.is_empty() || text("mode")? != "no_brief",
            ) {
                return Err("invalid conduct acceptance".into());
            }
        }
        "signature_refusal" => {
            exact(body, &["machine", "form"])?;
            if semantic::rejects(
                "reader.semantic.g016",
                text("machine")?.is_empty()
                    || !["signature_level_never", "untrusted_repository"].contains(&text("form")?),
            ) {
                return Err("invalid signature refusal".into());
            }
        }
        "connection_refusal" => {
            exact(body, &["machine", "reason"])?;
            if semantic::rejects(
                "reader.semantic.g017",
                text("machine")?.is_empty() || text("reason")? != "unbound",
            ) {
                return Err("invalid connection refusal".into());
            }
        }
        "seed" => {
            text("mnemonic")?;
        }
        "command" | "intent" => {
            text("machine")?;
            semantic::result(
                "reader.semantic.g018",
                hex::decode(text("command")?).map_err(|_| "command is not hex"),
            )?;
            if kind == "intent" {
                if let Some(provenance) = body.get("provenance") {
                    exact(provenance, &["target", "session", "requester"])?;
                    target(&provenance["target"])?;
                    if semantic::rejects(
                        "reader.semantic.g019",
                        !(provenance["session"].is_null()
                            || provenance["session"].as_str().is_some())
                            || !["session", "operator", "harness_flow"]
                                .contains(&provenance["requester"].as_str().unwrap_or("")),
                    ) {
                        return Err("invalid command provenance".into());
                    }
                }
                if semantic::rejects("reader.semantic.g020", body.get("request").is_some()) {
                    return Err("unknown command request member".into());
                }
                if let Some(job) = body.get("job")
                    && semantic::rejects(
                        "reader.semantic.g021",
                        !job.as_str().is_some_and(|id| {
                            id.len() == 48
                                && id
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        }),
                    )
                {
                    return Err("intent has invalid job identity".into());
                }
                if semantic::rejects(
                    "reader.semantic.g022",
                    body["call"].as_u64() != Some(number),
                ) {
                    return Err("intent identity differs from record number".into());
                }
                let approval = &body["approval"];
                if !approval.is_null() {
                    let pin = &approval["harness_pin"];
                    if semantic::rejects(
                        "reader.semantic.g023",
                        !approval.as_object().is_some_and(|fields| fields.len() == 1)
                            || !pin.as_object().is_some_and(|fields| fields.len() == 2)
                            || pin["machine"].as_str().is_none()
                            || pin["fingerprint"].as_str().is_none(),
                    ) {
                        return Err("intent admission has no machine or fingerprint".into());
                    }
                }
            }
        }
        "terminal" => {
            if semantic::rejects(
                "reader.semantic.g024",
                body["call"].as_u64().is_none()
                    || body["exit_status"]
                        .as_u64()
                        .and_then(|status| u32::try_from(status).ok())
                        .is_none(),
            ) {
                return Err("terminal has no call identity or exit status".into());
            }
        }
        "operation_intent" => {
            exact_optionals(
                body,
                &[
                    "call",
                    "resource",
                    "target",
                    "operation",
                    "session",
                    "requester",
                    "facts",
                    "approved",
                ],
                &["restated_modes", "receipt_binding"],
            )?;
            if semantic::rejects(
                "reader.semantic.g025",
                body["call"].as_u64() != Some(number),
            ) {
                return Err("typed identity differs from record number".into());
            }
            resource(&body["resource"])?;
            target(&body["target"])?;
            if semantic::rejects(
                "reader.semantic.g026",
                body["resource"] == "inference" || body["target"] == "inference",
            ) {
                return Err("typed operation_intent cannot name inference".into());
            }
            if semantic::rejects(
                "reader.semantic.g027",
                !["create", "reset", "reinstall", "destroy", "read"].contains(&text("operation")?)
                    || !["session", "operator", "harness_flow"].contains(&text("requester")?),
            ) {
                return Err("unknown typed operation or requester".into());
            }
            text("session")?;
            facts(&body["facts"])?;
            exact_optionals(
                &body["approved"],
                &[
                    "resource",
                    "target",
                    "operation",
                    "session",
                    "requester",
                    "facts",
                ],
                &["restated_modes", "receipt_binding"],
            )?;
            let list = body.get("restated_modes").cloned().unwrap_or(json!([]));
            mode_list(&list)?;
            if semantic::rejects(
                "reader.semantic.g028",
                list != body["approved"]
                    .get("restated_modes")
                    .cloned()
                    .unwrap_or(json!([]))
                    || (!["destroy", "reinstall"].contains(&text("operation")?)
                        && list != json!([])),
            ) {
                return Err("invalid restated modes".into());
            }
            if let Some(binding) = body.get("receipt_binding").filter(|v| !v.is_null()) {
                receipt_binding(binding)?;
            }
            for key in [
                "receipt_binding",
                "resource",
                "target",
                "operation",
                "session",
                "requester",
                "facts",
            ] {
                if semantic::rejects(
                    semantic::field_site("reader.semantic.g029", key),
                    body[key] != body["approved"][key],
                ) {
                    return Err("typed intent differs from its approval".into());
                }
            }
        }
        "association" => {
            exact(body, &["target", "entry"])?;
            target(&body["target"])?;
            text("entry")?;
            if semantic::rejects(
                "reader.semantic.g030",
                body["target"].get("allocation_index").is_none()
                    && body["target"].get("vendor_machine").is_none(),
            ) {
                return Err("association target is not an allocation index or vendor id".into());
            }
        }
        "operation_receipt" => {
            exact(
                body,
                &[
                    "source",
                    "call",
                    "resource",
                    "target",
                    "binding",
                    "validated",
                    "returned_vendor",
                ],
            )?;
            resource(&body["resource"])?;
            target(&body["target"])?;
            receipt_binding(&body["binding"])?;
            if semantic::rejects(
                "reader.semantic.g031",
                ![
                    "browser_vendor_tls",
                    "arbitrary_response",
                    "job_output",
                    "notify_event",
                    "proposed_text",
                ]
                .contains(&text("source")?)
                    || body["call"].as_u64().is_none()
                    || !body["validated"].is_boolean()
                    || !(body["returned_vendor"].is_null() || body["returned_vendor"].is_string()),
            ) {
                return Err("invalid receipt evidence".into());
            }
        }
        "operation_response" => {
            exact(body, &["call", "body"])?;
            let bytes = text("body")?;
            if semantic::rejects(
                "reader.semantic.g032",
                body["call"].as_u64().is_none()
                    || hex::decode(bytes).is_err()
                    || bytes.to_ascii_lowercase() != bytes,
            ) {
                return Err("invalid operation response".into());
            }
        }
        "operation_observation" => {
            exact(body, &["resource", "operation", "reports", "calls"])?;
            resource(&body["resource"])?;
            if semantic::rejects(
                "reader.semantic.g033",
                ![
                    "create",
                    "reset",
                    "reinstall",
                    "destroy",
                    "read",
                    "exec",
                    "inference",
                ]
                .contains(&text("operation")?)
                    || !["confirmed", "ended", "unknown"].contains(&text("reports")?)
                    || !body["calls"]
                        .as_array()
                        .is_some_and(|calls| calls.iter().all(|call| call.as_u64().is_some())),
            ) {
                return Err("invalid typed observation".into());
            }
        }
        "job_terminal" | "job_observation" => {
            if semantic::rejects("reader.semantic.g034", body["call"].as_u64().is_none()) {
                return Err("job evidence has no call".into());
            }
            let id = text("job")?;
            if semantic::rejects(
                "reader.semantic.g035",
                id.len() != 48
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            ) {
                return Err("job evidence has invalid identity".into());
            }
            let record = &body["record"];
            match record["kind"].as_str() {
                Some("missing") if kind == "job_observation" => {}
                Some("incomplete") if kind == "job_observation" => {
                    for field in ["machine", "command"] {
                        if semantic::rejects(
                            semantic::field_site("reader.semantic.g036", field),
                            !record[field].is_null()
                                && !record[field].as_str().is_some_and(|s| {
                                    hex::decode(s).is_ok() && s.to_ascii_lowercase() == s
                                }),
                        ) {
                            return Err("incomplete job bytes are not lowercase hex".into());
                        }
                    }
                }
                Some("present") => {
                    for field in ["machine", "command", "stdout", "stderr"] {
                        let value = semantic::result(
                            semantic::field_site("reader.semantic.g037", field),
                            record[field].as_str().ok_or("job bytes are not text"),
                        )?;
                        if semantic::rejects(
                            semantic::field_site("reader.semantic.g038", field),
                            hex::decode(value).is_err() || value.to_ascii_lowercase() != value,
                        ) {
                            return Err("job bytes are not lowercase hex".into());
                        }
                    }
                    for field in ["boot", "current_boot"] {
                        if semantic::rejects(
                            semantic::field_site("reader.semantic.g039", field),
                            !record[field].as_str().is_some_and(|s| !s.is_empty()),
                        ) {
                            return Err("job has no boot identity".into());
                        }
                    }
                    if semantic::rejects(
                        "reader.semantic.g040",
                        record["pid"]
                            .as_u64()
                            .and_then(|p| u32::try_from(p).ok())
                            .is_none()
                            || record["alive"].as_bool().is_none()
                            || (!record["exit_status"].is_null()
                                && !record["exit_status"].as_u64().is_some_and(|s| s <= 128))
                            || (kind == "job_terminal" && record["exit_status"].is_null()),
                    ) {
                        return Err("job has invalid liveness or exit code".into());
                    }
                }
                _ => return Err("unknown job record kind".into()),
            }
            semantic::entered("reader.semantic.g041");
        }
        "disposition" | "poc_command_disposition" => {
            if kind == "poc_command_disposition"
                && body.as_object().is_none_or(|fields| {
                    fields.len() != 4
                        || !["machine", "calls", "continuation", "uncertainty"]
                            .iter()
                            .all(|name| fields.contains_key(*name))
                })
            {
                return Err("unknown or missing command disposition member".into());
            }
            text("machine")?;
            text("uncertainty")?;
            if semantic::rejects(
                "reader.semantic.g042",
                ![
                    "destructive_reinstall",
                    "abandonment",
                    "as_if_done",
                    "as_if_not_done",
                ]
                .contains(&text("continuation")?),
            ) {
                return Err("unknown continuation".into());
            }
            if semantic::rejects(
                "reader.semantic.g043",
                !body["calls"]
                    .as_array()
                    .is_some_and(|calls| calls.iter().all(|call| call.as_u64().is_some())),
            ) {
                return Err("disposition has no call identities".into());
            }
        }
        "setup" => check_setup(body)?,
        "delivery" => crate::delivery_reader::shape(body)?,
        "allocation" => {
            if let Some(record) = body.get("seed_backup")
                && semantic::rejects(
                    "reader.semantic.g044",
                    record.as_object().is_none_or(|o| o.len() != 2)
                        || record["seed"].as_str().is_none_or(|id| {
                            id.len() != 64
                                || !id
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        })
                        || ![json!("full_reentry"), json!("skipped")]
                            .contains(&record["completion"]),
                )
            {
                return Err("invalid seed-backup record".into());
            }
        }
        _ => return Err(format!("unknown event kind {kind}")),
    }
    semantic::entered("reader.semantic.g045");
    Ok(())
}

fn access(value: &Value) -> Result<(), String> {
    exact(value, &["model", "profile", "revision"])?;
    if semantic::rejects(
        "reader.semantic.g046",
        value["model"] != "maintained"
            || value["profile"] != "ad-hoc"
            || value["revision"]
                .as_u64()
                .is_none_or(|n| u32::try_from(n).is_err()),
    ) {
        return Err("invalid ad-hoc access".into());
    }
    Ok(())
}
fn check_setup(value: &Value) -> Result<(), String> {
    let object = semantic::result(
        "reader.semantic.g047",
        value.as_object().ok_or("setup is not an object"),
    )?;
    if semantic::rejects("reader.semantic.g048", object.len() != 1) {
        return Err("setup must name one act".into());
    }
    let (kind, body) = object.iter().next().unwrap();
    match kind.as_str() {
        "approval" => {
            // `ARC-36a`: the optional conservative-default marker is present only as `true`.
            let mut core = body.clone();
            if let (Some(Value::Bool(true)), Some(map)) =
                (body.get("class_default"), core.as_object_mut())
            {
                map.remove("class_default");
            }
            exact(&core, &["entries", "monthly_sat", "annual_sat"])?;
            let entries = semantic::result(
                "reader.semantic.g049",
                body["entries"]
                    .as_array()
                    .filter(|e| !e.is_empty())
                    .ok_or("empty setup"),
            )?;
            let mut names = std::collections::BTreeSet::new();
            let mut total = 0u64;
            for (source_index, approved) in entries.iter().enumerate() {
                let _source_slot = semantic::Slot::new("reader.setup_entry", source_index);
                exact(approved, &["entry", "identity", "access"])?;
                let entry = &approved["entry"];
                exact(entry, &["machine", "vendor", "product", "region", "cost"])?;
                for key in ["machine", "vendor", "product", "region"] {
                    if semantic::rejects(
                        semantic::field_site("reader.semantic.g050", key),
                        entry[key].as_str().is_none_or(str::is_empty),
                    ) {
                        return Err("invalid machine fact".into());
                    }
                }
                if semantic::rejects(
                    "reader.semantic.g051",
                    !names.insert(entry["machine"].as_str().unwrap()),
                ) {
                    return Err("duplicate approved entry".into());
                }
                exact(&entry["cost"], &["amount", "unit", "period"])?;
                if semantic::rejects(
                    "reader.semantic.g052",
                    entry["cost"]["unit"] != "sat" || entry["cost"]["period"] != "month",
                ) {
                    return Err("invalid recurring cost".into());
                }
                total = semantic::result(
                    "reader.semantic.g054",
                    total
                        .checked_add(semantic::result(
                            "reader.semantic.g053",
                            entry["cost"]["amount"]
                                .as_u64()
                                .ok_or("cost is not integer"),
                        )?)
                        .ok_or("cost overflow"),
                )?;
                let id = &approved["identity"];
                exact(id, &["seed", "derivation_version", "family", "index"])?;
                if semantic::rejects(
                    "reader.semantic.g055",
                    id["seed"].as_str().is_none_or(|s| {
                        s.len() != 64
                            || !s
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    }) || id["derivation_version"] != 1
                        || id["family"] != "machines"
                        || !id["index"].as_u64().is_some_and(|n| n < (1 << 31)),
                ) {
                    return Err("invalid approved allocation identity".into());
                }
                if !approved["access"].is_null() {
                    access(&approved["access"])?;
                }
            }
            let monthly = semantic::result(
                "reader.semantic.g056",
                body["monthly_sat"]
                    .as_u64()
                    .ok_or("monthly total is not integer"),
            )?;
            let annual = semantic::result(
                "reader.semantic.g057",
                body["annual_sat"]
                    .as_u64()
                    .ok_or("annual total is not integer"),
            )?;
            let expected_annual = semantic::result(
                "reader.semantic.g058",
                total.checked_mul(12).ok_or("annual cost overflow"),
            )?;
            if semantic::rejects(
                "reader.semantic.g059",
                monthly != total || annual != expected_annual,
            ) {
                return Err("incorrect setup totals".into());
            }
        }
        "class" => {
            exact(body, &["machine", "answer", "class"])?;
            if semantic::rejects("reader.semantic.g060", !body["machine"].is_string()) {
                return Err("class needs a machine".into());
            }
            let class = {
                let source_class = match body["answer"].as_str() {
                    Some("yes" | "not_sure") => "multi_tenant",
                    Some("no") => "single_purpose",
                    _ => return Err("unknown class answer".into()),
                };
                semantic::entered("reader.semantic.g061");
                source_class
            };
            if semantic::rejects("reader.semantic.g062", body["class"] != class) {
                return Err("class differs from answer".into());
            }
        }
        "requirements" => {
            crate::declaration_reader::shape(body)?;
            access(&body["access"])?;
        }
        "access" => {
            exact(body, &["machine", "access"])?;
            if semantic::rejects("reader.semantic.g063", !body["machine"].is_string()) {
                return Err("access needs a machine".into());
            }
            access(&body["access"])?;
        }
        _ => return Err("unknown setup act".into()),
    }
    semantic::entered("reader.semantic.g064");
    Ok(())
}

/// Independent fixture records, preceding every reader-built store's new dispatches.
#[cfg(test)]
pub fn setup_events(mnemonic: &str, machines: &[&str]) -> Vec<Value> {
    setup_events_at("reader.aux.call.unregistered", mnemonic, machines)
}

pub fn setup_events_at(caller: &'static str, mnemonic: &str, machines: &[&str]) -> Vec<Value> {
    let roster = match machines {
        ["fixture"] => "one",
        ["fixture", "fixture-other"] => "two",
        ["fixture", "fixture-other", "unpinned"] => "three",
        _ => "unknown",
    };
    let _standalone = crate::auxiliary::standalone(
        "reader.aux.constructor",
        json!({"caller":caller,"roster":roster}),
    );
    let _call = crate::auxiliary::Call::begin(caller, "reader.aux.setup_events", 0);
    semantic::entered(match roster {
        "one" => "reader.setup_events.roster.one",
        "two" => "reader.setup_events.roster.two",
        "three" => "reader.setup_events.roster.three",
        _ => "reader.setup_events.roster.unknown",
    });
    let seed =
        seed_id_at("reader.aux.call.setup_events.seed_id", 0, mnemonic).expect("fixture mnemonic");
    let entries: Vec<_> = machines.iter().enumerate().map(|(index, machine)| json!({
        "entry":{"machine":machine,"vendor":"Fixture vendor","product":"Fixture machine","region":"Fixture region","cost":{"amount":1000,"unit":"sat","period":"month"}},
        "identity":{"seed":seed,"derivation_version":1,"family":"machines","index":index},
        "access":{"model":"maintained","profile":"ad-hoc","revision":4}
    })).collect();
    vec![
        json!({"allocation":{"seed_backup":{"seed":seed,"completion":"skipped"}}}),
        json!({"setup":{"approval":{"entries":entries,"monthly_sat":1000*machines.len(),"annual_sat":12000*machines.len()}}}),
    ]
}

fn exact(value: &Value, fields: &[&str]) -> Result<(), String> {
    let object = semantic::result(
        semantic::catalogue("reader.semantic.g065", fields),
        value.as_object().ok_or("record body is not an object"),
    )?;
    if semantic::rejects(
        semantic::catalogue("reader.semantic.g066", fields),
        object.len() != fields.len() || fields.iter().any(|k| !object.contains_key(*k)),
    ) {
        return Err("unknown or missing typed member".into());
    }
    Ok(())
}

fn resource(value: &Value) -> Result<(), String> {
    semantic::entered("reader.semantic.resource");

    if value == "inference" {
        return Ok(());
    }
    exact(value, &["entry"])?;
    if semantic::rejects("reader.semantic.g067", value["entry"].as_str().is_none()) {
        return Err("resource entry is not text".into());
    }
    Ok(())
}

fn target(value: &Value) -> Result<(), String> {
    semantic::entered("reader.semantic.target");

    if value == "inference" {
        return Ok(());
    }
    let object = semantic::result(
        "reader.semantic.g068",
        value.as_object().ok_or("typed target is not an object"),
    )?;
    if semantic::holds(
        "reader.semantic.g069",
        object.len() == 1
            && (value["entry"].is_string()
                || value["vendor_machine"].is_string()
                || value["allocation_index"]
                    .as_u64()
                    .is_some_and(|n| n <= u64::from(u32::MAX))),
    ) {
        return Ok(());
    }
    Err("unknown typed target".into())
}

fn facts(value: &Value) -> Result<(), String> {
    exact(value, &["arguments", "cost_bound", "bundle_commit"])?;
    if semantic::rejects(
        "reader.semantic.g070",
        value["arguments"]
            .as_object()
            .is_none_or(|a| a.values().any(|v| !v.is_string()))
            || value["cost_bound"].as_u64().is_none()
            || !value["bundle_commit"].is_string(),
    ) {
        return Err("invalid typed facts".into());
    }
    Ok(())
}

fn receipt_binding(value: &Value) -> Result<(), String> {
    exact(value, &["operation", "account", "signed_request"])?;
    if semantic::rejects(
        "reader.semantic.g071",
        ![json!("order"), json!("stop"), json!("restart")].contains(&value["operation"])
            || value["account"].as_u64().is_none()
            || value["signed_request"].as_u64().is_none(),
    ) {
        return Err("invalid receipt binding".into());
    }
    Ok(())
}

fn exact_optionals(value: &Value, required: &[&str], optional: &[&str]) -> Result<(), String> {
    let mut fields = required.to_vec();
    fields.extend(
        optional
            .iter()
            .copied()
            .filter(|key| value.get(*key).is_some()),
    );
    exact(value, &fields)
}

fn exact_optional(value: &Value, required: &[&str], optional: &str) -> Result<(), String> {
    let mut fields = required.to_vec();
    if value.get(optional).is_some() {
        fields.push(optional);
    }
    exact(value, &fields)
}

fn mode_list(value: &Value) -> Result<(), String> {
    let modes = semantic::result(
        "reader.semantic.g072",
        value.as_array().ok_or("modes are not a list"),
    )?;
    let mut seen = Vec::new();
    for (source_index, mode) in modes.iter().enumerate() {
        let _source_slot = semantic::Slot::new("reader.mode", source_index);
        if semantic::rejects(
            "reader.semantic.g073",
            ![json!("no_artifact_pin"), json!("no_brief")].contains(mode) || seen.contains(mode),
        ) {
            return Err("unknown or repeated mode".into());
        }
        seen.push(mode.clone());
    }
    Ok(())
}

/// Facts from earlier checked records, parsed once and independent of production's projections.
#[derive(Default)]
struct ModeHistory {
    bindings: BTreeMap<String, String>,
    ended: BTreeSet<String>,
    exposed_machines: BTreeSet<String>,
    exposed_sessions: BTreeSet<String>,
    goals: BTreeSet<String>,
    closed_conduct_windows: BTreeSet<String>,
    unpinned_installations: BTreeSet<String>,
}

impl ModeHistory {
    fn check_and_apply(&mut self, event: &Value) -> Result<(), String> {
        semantic::entered("reader.semantic.mode_history");

        if let Some(end) = event.get("end") {
            let session = end["session"].as_str().ok_or("End session")?;
            if !self.exposed_sessions.contains(session) {
                return Err("End names no session".into());
            }
            self.ended.insert(session.into());
            self.closed_conduct_windows.insert(session.into());
            self.bindings.retain(|_, owner| owner != session);
        }
        if let Some(exposure) = event.get("exposure") {
            let machine = exposure["bound_set"][0]["machine"]
                .as_str()
                .expect("checked exposure");
            let session = exposure["session"].as_str().ok_or("session")?;
            if self.bindings.contains_key(machine) || self.exposed_sessions.contains(session) {
                return Err("session binding or identity already owned".into());
            }
            self.bindings.insert(machine.into(), session.into());
            let accepted = exposure
                .get("accepted_modes")
                .is_some_and(|m| m != &json!([]));
            if semantic::rejects(
                "reader.semantic.g074",
                accepted && self.exposed_machines.contains(machine),
            ) {
                return Err("binding acceptance follows an earlier exposure".into());
            }
            self.exposed_machines.insert(machine.into());
            self.exposed_sessions.insert(
                exposure["session"]
                    .as_str()
                    .expect("checked session")
                    .into(),
            );
            if accepted {
                self.unpinned_installations.insert(machine.into());
            }
        }
        if let Some(goal) = event.get("goal") {
            let session = goal["session"].as_str().expect("checked goal");
            if semantic::rejects(
                "reader.semantic.g075",
                !self.exposed_sessions.contains(session)
                    || self.ended.contains(session)
                    || !self.goals.insert(session.into()),
            ) {
                return Err("goal names no exposure or repeats a session".into());
            }
        }
        if let Some(acceptance) = event.get("mode_acceptance") {
            let session = acceptance["session"].as_str().expect("checked acceptance");
            if semantic::rejects(
                "reader.semantic.g076",
                !self.exposed_sessions.contains(session)
                    || self.closed_conduct_windows.contains(session),
            ) {
                return Err("conduct acceptance outside its window".into());
            }
            self.closed_conduct_windows.insert(session.into());
        }
        if let Some(session) = event
            .pointer("/intent/provenance/session")
            .and_then(Value::as_str)
        {
            self.closed_conduct_windows.insert(session.into());
        }
        if let Some(refusal) = event.get("signature_refusal")
            && semantic::rejects(
                "reader.semantic.g077",
                !self
                    .unpinned_installations
                    .contains(refusal["machine"].as_str().expect("checked refusal")),
            )
        {
            return Err("signature refusal has no installation mode".into());
        }
        Ok(())
    }
}

fn b64(field: &Value, name: &str) -> Result<Vec<u8>, String> {
    let (text_site, decode_site) = match name {
        "salt" => ("reader.b64.text.salt", "reader.b64.decode.salt"),
        "nonce" => ("reader.b64.text.nonce", "reader.b64.decode.nonce"),
        "wrapped_key" => (
            "reader.b64.text.wrapped_key",
            "reader.b64.decode.wrapped_key",
        ),
        "ciphertext" => ("reader.b64.text.ciphertext", "reader.b64.decode.ciphertext"),
        _ => ("reader.b64.text.unknown", "reader.b64.decode.unknown"),
    };
    let text = root_checks::result(
        text_site,
        field[name]
            .as_str()
            .ok_or_else(|| format!("{name}: not a string")),
    )?;
    root_checks::result(
        decode_site,
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|e| format!("{name}: {e}")),
    )
}

fn wrapping_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITERATIONS).expect("non-zero"),
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    key
}

fn aes(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("a 32-byte key"))
}

fn nonce(bytes: &[u8]) -> Result<Nonce, String> {
    root_checks::result(
        "reader.nonce.length",
        Nonce::try_assume_unique_for_key(bytes)
            .map_err(|_| format!("a {}-byte nonce", bytes.len())),
    )
}

fn open_sealed(
    key: &[u8; 32],
    nonce_bytes: &[u8],
    aad: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, String> {
    let mut in_out = sealed.to_vec();
    let plain = root_checks::result(
        "reader.aead.open",
        aes(key)
            .open_in_place(nonce(nonce_bytes)?, Aad::from(aad.as_bytes()), &mut in_out)
            .map_err(|_| format!("the tag fails under the AAD {aad:?}")),
    )?;
    Ok(plain.to_vec())
}

fn seal(key: &[u8; 32], nonce_bytes: &[u8; 12], aad: &str, plain: &[u8]) -> Vec<u8> {
    let mut in_out = plain.to_vec();
    aes(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad.as_bytes()),
            &mut in_out,
        )
        .expect("AES-GCM seals");
    in_out
}

fn address(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes))
}

/// Reads a store's files with its passphrase. Every record must decrypt under the AAD its
/// header and its predecessor's content address give, in order from 0 with no gap.
#[cfg(test)]
pub fn read(files: &BTreeMap<String, Vec<u8>>, passphrase: &str) -> Result<Opened, String> {
    read_at(
        "reader.call.host_fixture",
        &files.clone().into(),
        passphrase,
    )
}

pub fn read_at(site: &'static str, files: &Files, passphrase: &str) -> Result<Opened, String> {
    let root = root_checks::Read::begin(site, files);
    let envelope: Value = root_checks::result(
        "reader.envelope.json",
        serde_json::from_slice(root_checks::result(
            "reader.envelope.lookup",
            files.get("envelope.json").ok_or("no envelope"),
        )?)
        .map_err(|e| format!("envelope: {e}")),
    )?;
    let expected = json!({
        "version": 1, "purpose": "local", "kdf": "PBKDF2-SHA256", "iterations": ITERATIONS,
    });
    for (field, value) in expected.as_object().expect("an object") {
        let site = match field.as_str() {
            "iterations" => "reader.envelope.constant.iterations",
            "kdf" => "reader.envelope.constant.kdf",
            "purpose" => "reader.envelope.constant.purpose",
            "version" => "reader.envelope.constant.version",
            _ => "reader.envelope.constant.unknown",
        };
        if root_checks::rejects(site, envelope[field] != *value) {
            return Err(format!("envelope {field}: {}", envelope[field]));
        }
    }
    let id = root_checks::result(
        "reader.envelope.id",
        envelope["id"].as_str().ok_or("envelope id"),
    )?
    .to_string();
    let salt = b64(&envelope, "salt")?;
    let wrapping_key = wrapping_key(passphrase, &salt);
    let unwrapped = open_sealed(
        &wrapping_key,
        &b64(&envelope, "nonce")?,
        &format!("tau-web/local/v1/{id}"),
        &b64(&envelope, "wrapped_key")?,
    )?;
    let data_key: [u8; 32] = root_checks::result(
        "reader.data_key.length",
        unwrapped.try_into().map_err(|_| "a data key not 32 bytes"),
    )?;
    let mut numbers: Vec<u64> = files
        .keys()
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        .map(|name| {
            root_checks::result(
                "reader.file.number",
                name.parse().map_err(|_| format!("record {name}")),
            )
        })
        .collect::<Result<_, _>>()?;
    numbers.sort_unstable();
    let mut previous = "0".repeat(64);
    let mut records = Vec::new();
    let mut original_events = Vec::new();
    let mut mode_history = ModeHistory::default();
    let mut delivery_history = crate::delivery_reader::History::default();
    let mut requirements_history = crate::declaration_reader::History::default();
    let mut inference_history = crate::inference_reader::History::default();
    let mut inference_inputs = crate::semantic_domains::inference::InferenceInputs::default();
    let mut mode_inputs = crate::semantic_domains::reader::ReaderModeInputs::default();
    let mut declaration_inputs =
        crate::semantic_domains::declaration_delivery::DeclarationInputs::default();
    for (expected, number) in (0..).zip(numbers) {
        if root_checks::rejects("reader.record.contiguous", number != expected) {
            return Err(format!("record {expected} missing"));
        }
        let bytes = &files[&number.to_string()];
        let record: Value = root_checks::result(
            "reader.record.json",
            serde_json::from_slice(bytes).map_err(|e| format!("record {number}: {e}")),
        )?;
        if root_checks::rejects(
            "reader.record.header",
            record["id"] != id.as_str()
                || record["number"] != number
                || record["previous"] != previous.as_str(),
        ) {
            return Err(format!("record {number}: header {record}"));
        }
        let kind =
            root_checks::result("reader.record.type", record["type"].as_str().ok_or("type"))?;
        let aad = format!("tau-web/local/v1/{id}/{kind}/{number}/{previous}");
        let plaintext = open_sealed(
            &data_key,
            &b64(&record, "nonce")?,
            &aad,
            &b64(&record, "ciphertext")?,
        )
        .map_err(|e| format!("record {number}: {e}"))?;
        let event: Value = root_checks::result(
            "reader.record.plaintext_json",
            crate::journal::event(&plaintext).map_err(|e| format!("record {number}: {e}")),
        )?;
        let _record_slot = semantic::Slot::new("reader.record", number as usize);
        root_checks::input_domain(json!({
            "event":crate::semantic_domains::reader::reader_event(&event),
            "inference":inference_inputs.event(number, &event),
            "modes":mode_inputs.event(&event),
            "declaration":declaration_inputs.event(&event),
            "delivery":crate::semantic_domains::declaration_delivery::delivery_history(&event)
        }));
        {
            let _phase = semantic::Slot::new("reader.event", 0);
            check_event(number, &event).map_err(|e| format!("record {number}: {e}"))?;
        }
        {
            let _phase = semantic::Slot::new("inference.history", 0);
            inference_history
                .apply(number, &event)
                .map_err(|e| format!("record {number}: {e}"))?;
        }
        {
            let _phase = semantic::Slot::new("reader.mode_history", 0);
            mode_history
                .check_and_apply(&event)
                .map_err(|e| format!("record {number}: {e}"))?;
        }
        {
            let _phase = semantic::Slot::new("declaration.history", 0);
            requirements_history
                .apply(&event)
                .map_err(|e| format!("record {number}: {e}"))?;
        }
        {
            let _phase = semantic::Slot::new("delivery.history", 0);
            delivery_history
                .apply(&event)
                .map_err(|e| format!("record {number}: {e}"))?;
        }
        original_events.push(event);
        records.push((number, plaintext));
        previous = address(bytes);
    }
    let origin = root.finish()?;
    crate::auxiliary::register(
        origin,
        &records,
        passphrase,
        wrapping_key,
        data_key,
        original_events,
    );
    Ok(Opened {
        origin,
        wrapping_key,
        data_key,
        records,
    })
}

/// Builds a store with `passphrase` holding `events`, record 0 first: the envelope and one file
/// per record, each record in the serialization README states.
#[cfg(test)]
pub fn build(passphrase: &str, events: &[Value]) -> Files {
    build_at("", passphrase, events)
}

pub fn build_at(site: &'static str, passphrase: &str, events: &[Value]) -> Files {
    super::settle_inputs::construction(site, events);
    let input_ok = super::file_inputs::constructor_input(site, passphrase, events);
    let random = |n| {
        ring::rand::generate::<[u8; 32]>(&ring::rand::SystemRandom::new())
            .expect("randomness")
            .expose()[..n]
            .to_vec()
    };
    let id = URL_SAFE_NO_PAD.encode(random(16));
    let salt = random(16);
    let data_key: [u8; 32] = random(32).try_into().expect("32 bytes");
    let wrap_nonce: [u8; 12] = random(12).try_into().expect("12 bytes");
    let wrapped = seal(
        &wrapping_key(passphrase, &salt),
        &wrap_nonce,
        &format!("tau-web/local/v1/{id}"),
        &data_key,
    );
    let mut files = Files::new();
    let envelope = json!({
        "version": 1,
        "purpose": "local",
        "id": id,
        "kdf": "PBKDF2-SHA256",
        "iterations": ITERATIONS,
        "salt": URL_SAFE_NO_PAD.encode(&salt),
        "nonce": URL_SAFE_NO_PAD.encode(wrap_nonce),
        "wrapped_key": URL_SAFE_NO_PAD.encode(wrapped),
    });
    files.insert("envelope.json".into(), envelope.to_string().into_bytes());
    let mut previous = "0".repeat(64);
    for (number, event) in events.iter().enumerate() {
        let record_nonce: [u8; 12] = random(12).try_into().expect("12 bytes");
        let aad = format!("tau-web/local/v1/{id}/event/{number}/{previous}");
        let sealed = seal(
            &data_key,
            &record_nonce,
            &aad,
            crate::journal::wrap(event).to_string().as_bytes(),
        );
        let bytes = record_bytes(&json!({
            "id": id,
            "type": "event",
            "number": number,
            "previous": previous,
            "nonce": URL_SAFE_NO_PAD.encode(record_nonce),
            "ciphertext": URL_SAFE_NO_PAD.encode(sealed),
        }));
        previous = address(&bytes);
        files.insert(number.to_string(), bytes);
    }
    let valid = input_ok && crate::file_recipes::output_matches(&files, passphrase, events);
    super::file_inputs::constructed_with_input(files, site, valid)
}

/// A record's stored bytes: its members in the stored order (`id`, `type`, `number`,
/// `previous`, `nonce`, `ciphertext`), with no whitespace.
pub fn record_bytes(record: &Value) -> Vec<u8> {
    let members: Vec<String> = ["id", "type", "number", "previous", "nonce", "ciphertext"]
        .iter()
        .map(|name| format!("\"{name}\":{}", record[*name]))
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

/// Every way a secret could sit in a file or a message: raw, hex in either case, base64 and
/// base64url, and the last two inside a longer encoded value too. There the secret starts at a
/// byte offset `k` modulo 3, so for each `k` it is the characters of `k` filler bytes and the
/// secret that depend on the secret's bits alone.
pub fn encodings(what: &str, bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![
        (format!("{what}, raw"), bytes.to_vec()),
        (format!("{what}, hex"), hex::encode(bytes).into_bytes()),
        (
            format!("{what}, HEX"),
            hex::encode_upper(bytes).into_bytes(),
        ),
    ];
    for (name, engine) in [("base64", STANDARD_NO_PAD), ("base64url", URL_SAFE_NO_PAD)] {
        out.push((format!("{what}, {name}"), engine.encode(bytes).into_bytes()));
        for k in 0..3 {
            let mut value = vec![0; k];
            value.extend_from_slice(bytes);
            let encoded = engine.encode(&value).into_bytes();
            out.push((
                format!("{what}, {name} at offset {k} mod 3"),
                encoded[(8 * k).div_ceil(6)..8 * value.len() / 6].to_vec(),
            ));
        }
    }
    out
}

#[cfg(test)]
pub fn seed_id(mnemonic: &str) -> Result<String, String> {
    seed_id_at("reader.aux.call.unregistered", 0, mnemonic)
}

pub fn seed_id_from_latest_at(caller: &'static str, mnemonic: &str) -> Result<String, String> {
    seed_id_at(caller, root_checks::last_origin(), mnemonic)
}

pub fn seed_id_at(caller: &'static str, origin: usize, mnemonic: &str) -> Result<String, String> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.seed_id", origin);
    crate::auxiliary::mnemonic_input(mnemonic);

    let seed = semantic::result(
        "reader.seed_id.mnemonic_parse",
        bip39::Mnemonic::parse_normalized(mnemonic).map_err(|e| e.to_string()),
    )?
    .to_seed_normalized("");
    let mut bytes = b"tau-web seed id v1\0".to_vec();
    bytes.extend_from_slice(&seed);
    Ok(hex::encode(digest(&SHA256, &bytes)))
}

/// The seed's forbidden plaintext, from its mnemonic: the mnemonic, the entropy, the 64-byte
/// seed and the seed identifier, and roles 0–4's private and public keys at indices 0 and 1
/// (credential format v1: `m/707285'/1'/role'/index'`, every step hardened; roles 0 and 4 are
/// Ed25519 seeds, roles 1–3 secp256k1 secrets with x-only public keys).
#[cfg(test)]
pub fn seed_secrets(mnemonic: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    seed_secrets_at("reader.aux.call.unregistered", 0, mnemonic)
}

pub fn seed_secrets_at(
    caller: &'static str,
    origin: usize,
    mnemonic: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.seed_secrets", origin);
    crate::auxiliary::mnemonic_input(mnemonic);

    use bip32::{ChildNumber, XPrv};
    let parsed = semantic::result(
        "reader.seed_secrets.mnemonic_parse",
        bip39::Mnemonic::parse_normalized(mnemonic).map_err(|e| e.to_string()),
    )?;
    let (entropy, length) = parsed.to_entropy_array();
    let seed = parsed.to_seed_normalized("");
    let mut id = b"tau-web seed id v1\0".to_vec();
    id.extend_from_slice(&seed);
    let id = hex::encode(digest(&SHA256, &id));
    let mut secrets = vec![
        ("the mnemonic".to_string(), mnemonic.as_bytes().to_vec()),
        ("the entropy".to_string(), entropy[..length].to_vec()),
        ("the 64-byte seed".to_string(), seed.to_vec()),
        ("the seed identifier".to_string(), id.clone().into_bytes()),
        (
            "the seed identifier's bytes".to_string(),
            hex::decode(&id).expect("hex"),
        ),
    ];
    let step = |key: &XPrv, i| key.derive_child(ChildNumber::new(i, true).expect("hardened"));
    let top = semantic::result(
        "reader.seed_secrets.root_key",
        XPrv::new(seed).map_err(|e| e.to_string()),
    )?;
    let purpose = semantic::result(
        "reader.seed_secrets.purpose_child",
        step(&top, 707_285).map_err(|e| e.to_string()),
    )?;
    let version = semantic::result(
        "reader.seed_secrets.version_child",
        step(&purpose, 1).map_err(|e| e.to_string()),
    )?;
    for role in 0..5 {
        let _source_role = semantic::Slot::new("reader.aux.seed_secrets.role", role as usize);
        let branch = semantic::result(
            "reader.seed_secrets.role_child",
            step(&version, role).map_err(|e| e.to_string()),
        )?;
        for index in 0..2 {
            let _source_index =
                semantic::Slot::new("reader.aux.seed_secrets.index", index as usize);
            let child = semantic::result(
                "reader.seed_secrets.index_child",
                step(&branch, index).map_err(|e| e.to_string()),
            )?;
            let private: [u8; 32] = child.private_key().to_bytes().into();
            let public = if role == 0 || role == 4 {
                russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&private)
                    .public
                    .0
                    .to_vec()
            } else {
                child.public_key().to_bytes()[1..].to_vec()
            };
            secrets.push((
                format!("role {role} index {index}, private"),
                private.to_vec(),
            ));
            secrets.push((format!("role {role} index {index}, public"), public));
            semantic::entered("reader.seed_secrets.key_pair");
        }
    }
    Ok(secrets)
}

/// Each secret the store and its passphrase hold, in every encoding: the passphrase, the
/// wrapping and data keys, and the seed's.
#[cfg(test)]
pub fn needles(passphrase: &str, opened: &Opened) -> Result<Vec<(String, Vec<u8>)>, String> {
    needles_at("reader.aux.call.unregistered", passphrase, opened)
}

pub fn needles_at(
    caller: &'static str,
    passphrase: &str,
    opened: &Opened,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.needles", opened.origin);
    crate::auxiliary::needles_input(opened, passphrase);

    let mut secrets = vec![
        ("the passphrase".to_string(), passphrase.as_bytes().to_vec()),
        ("the wrapping key".to_string(), opened.wrapping_key.to_vec()),
        ("the data key".to_string(), opened.data_key.to_vec()),
    ];
    let mut needles: Vec<_> = secrets
        .drain(..)
        .flat_map(|(what, bytes)| encodings(&what, &bytes))
        .collect();
    needles.extend(seed_needles_at(
        "reader.aux.call.needles.seed_needles",
        0,
        &opened.mnemonic_at("reader.aux.call.needles.mnemonic")?,
    )?);
    Ok(needles)
}

/// Independent BIP-32 derivation for fixture enrolment and each machine's authorized_keys.
#[cfg(test)]
pub fn role_key(mnemonic: &str, role: u32, index: u32) -> Result<[u8; 32], String> {
    role_key_at("reader.aux.call.unregistered", 0, mnemonic, role, index)
}

pub fn role_key_from_latest_at(
    caller: &'static str,
    mnemonic: &str,
    role: u32,
    index: u32,
) -> Result<[u8; 32], String> {
    role_key_at(caller, root_checks::last_origin(), mnemonic, role, index)
}

pub fn role_key_at(
    caller: &'static str,
    origin: usize,
    mnemonic: &str,
    role: u32,
    index: u32,
) -> Result<[u8; 32], String> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.role_key", origin);
    crate::auxiliary::mnemonic_input(mnemonic);

    use bip32::{ChildNumber, XPrv};
    semantic::entered(match (role, index) {
        (0, 0) => "reader.role_key.machine.first",
        (0, 1) => "reader.role_key.machine.second",
        (3, 0) => "reader.role_key.pass.first",
        (3, 1) => "reader.role_key.pass.second",
        _ => "reader.role_key.unknown",
    });
    let seed = semantic::result(
        "reader.role_key.mnemonic_parse",
        bip39::Mnemonic::parse_normalized(mnemonic).map_err(|e| e.to_string()),
    )?
    .to_seed_normalized("");
    let mut key = semantic::result(
        "reader.role_key.root_key",
        XPrv::new(seed).map_err(|e| e.to_string()),
    )?;
    for (source_index, component) in [707_285, 1, role, index].into_iter().enumerate() {
        let _source_component = semantic::Slot::new("reader.aux.role_key.path", source_index);
        key = semantic::result(
            "reader.role_key.child_key",
            key.derive_child(semantic::result(
                "reader.role_key.path_component",
                ChildNumber::new(component, true).map_err(|e| e.to_string()),
            )?)
            .map_err(|e| e.to_string()),
        )?;
        semantic::entered("reader.role_key.component");
    }
    Ok(key.private_key().to_bytes().into())
}

/// Phrase encodings and structural array detection, independent of public JSON field names.
#[cfg(test)]
pub fn mnemonic_needles(mnemonic: &str) -> Vec<(String, Vec<u8>)> {
    mnemonic_needles_at("reader.aux.call.unregistered", 0, mnemonic)
}

pub fn mnemonic_needles_at(
    caller: &'static str,
    origin: usize,
    mnemonic: &str,
) -> Vec<(String, Vec<u8>)> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.mnemonic_needles", origin);
    crate::auxiliary::mnemonic_input(mnemonic);

    let mut needles = encodings("the mnemonic", mnemonic.as_bytes());
    needles.push((
        "the mnemonic word array".into(),
        serde_json::to_vec(&mnemonic.split_ascii_whitespace().collect::<Vec<_>>()).expect("words"),
    ));
    needles
}

#[cfg(test)]
pub fn seed_needles(mnemonic: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    seed_needles_at("reader.aux.call.unregistered", 0, mnemonic)
}

pub fn seed_needles_at(
    caller: &'static str,
    origin: usize,
    mnemonic: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let _helper_call = crate::auxiliary::Call::begin(caller, "reader.aux.seed_needles", origin);
    crate::auxiliary::mnemonic_input(mnemonic);

    let mut needles: Vec<_> =
        seed_secrets_at("reader.aux.call.seed_needles.seed_secrets", 0, mnemonic)?
            .into_iter()
            .filter(|(what, _)| what != "the mnemonic")
            .flat_map(|(what, bytes)| encodings(&what, &bytes))
            .collect();
    needles.extend(mnemonic_needles_at(
        "reader.aux.call.seed_needles.mnemonic_needles",
        0,
        mnemonic,
    ));
    Ok(needles)
}

// Only consecutive string elements of an actual array can be consecutive mnemonic words.
// An object value followed by a field name is never such a pair.
fn word_array(value: &Value, words: &[Value]) -> bool {
    match value {
        Value::Array(items) => {
            items
                .windows(2)
                .any(|pair| words.windows(2).any(|w| w == pair))
                || items.iter().any(|v| word_array(v, words))
        }
        Value::Object(fields) => fields.values().any(|v| word_array(v, words)),
        _ => false,
    }
}

/// Which needles occur in `bytes`, including consecutive mnemonic elements in parsed arrays.
pub fn found<'a>(needles: &'a [(String, Vec<u8>)], bytes: &[u8]) -> Vec<&'a str> {
    NeedleIndex::new(needles).found(bytes)
}

/// Bytes of a needle that key the index: a needle this long or longer is found where its
/// first `GRAM` bytes are, and is then compared whole there.
const GRAM: usize = 8;

/// A fast hash for the 8-byte keys of [`NeedleIndex`].
#[derive(Default)]
struct GramHasher(u64);

impl std::hash::Hasher for GramHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }
    fn write_u64(&mut self, value: u64) {
        let product = u128::from(self.0 ^ value) * 0x9e37_79b9_7f4a_7c15;
        self.0 = (product as u64) ^ ((product >> 64) as u64);
    }
}

type Grams = std::collections::HashMap<u64, Vec<usize>, std::hash::BuildHasherDefault<GramHasher>>;

/// `needles` prepared once for many searches, with the result of [`found`]: the same needles,
/// in the same order. A needle of at least `GRAM` bytes occurs in the bytes exactly when, at
/// some offset, its first `GRAM` bytes and then all of it are there; one pass over the bytes
/// finds every such needle. Shorter needles and mnemonic word arrays are searched as before.
pub struct NeedleIndex<'a> {
    needles: &'a [(String, Vec<u8>)],
    grams: Grams,
    short: Vec<usize>,
    word_arrays: Vec<(usize, Vec<Value>)>,
}

impl<'a> NeedleIndex<'a> {
    pub fn new(needles: &'a [(String, Vec<u8>)]) -> Self {
        let mut grams = Grams::default();
        let mut short = Vec::new();
        let mut word_arrays = Vec::new();
        for (index, (what, needle)) in needles.iter().enumerate() {
            if what == "the mnemonic word array" {
                let words: Vec<Value> = serde_json::from_slice(needle).expect("mnemonic array");
                word_arrays.push((index, words));
            } else if needle.len() >= GRAM {
                grams.entry(gram(needle, 0)).or_default().push(index);
            } else {
                short.push(index);
            }
        }
        Self {
            needles,
            grams,
            short,
            word_arrays,
        }
    }

    pub fn needles(&self) -> &'a [(String, Vec<u8>)] {
        self.needles
    }

    pub fn found(&self, bytes: &[u8]) -> Vec<&'a str> {
        let mut hit = vec![false; self.needles.len()];
        if bytes.len() >= GRAM && !self.grams.is_empty() {
            for offset in 0..=bytes.len() - GRAM {
                if let Some(candidates) = self.grams.get(&gram(bytes, offset)) {
                    for &index in candidates {
                        if !hit[index] && bytes[offset..].starts_with(&self.needles[index].1) {
                            hit[index] = true;
                        }
                    }
                }
            }
        }
        if !self.short.is_empty() {
            let text = std::str::from_utf8(bytes).ok();
            for &index in &self.short {
                let needle = &self.needles[index].1;
                hit[index] = if let (Some(text), Ok(needle)) = (text, std::str::from_utf8(needle)) {
                    text.contains(needle)
                } else {
                    bytes.windows(needle.len()).any(|w| w == needle.as_slice())
                };
            }
        }
        if !self.word_arrays.is_empty()
            && let Ok(parsed) = serde_json::from_slice::<Value>(bytes)
        {
            let mut pairs = BTreeSet::new();
            string_pairs(&parsed, &mut pairs);
            for (index, words) in &self.word_arrays {
                hit[*index] = if words.iter().all(Value::is_string) {
                    words.windows(2).any(|w| {
                        pairs.contains(&(w[0].as_str().unwrap_or(""), w[1].as_str().unwrap_or("")))
                    })
                } else {
                    word_array(&parsed, words)
                };
            }
        }
        self.needles
            .iter()
            .zip(hit)
            .filter(|(_, hit)| *hit)
            .map(|((what, _), _)| what.as_str())
            .collect()
    }
}

fn gram(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + GRAM]
            .try_into()
            .expect("an 8-byte window"),
    )
}

/// Every pair of consecutive string elements of an actual array anywhere in `value`.
fn string_pairs<'v>(value: &'v Value, pairs: &mut BTreeSet<(&'v str, &'v str)>) {
    match value {
        Value::Array(items) => {
            for pair in items.windows(2) {
                if let (Value::String(first), Value::String(second)) = (&pair[0], &pair[1]) {
                    pairs.insert((first.as_str(), second.as_str()));
                }
            }
            for item in items {
                string_pairs(item, pairs);
            }
        }
        Value::Object(fields) => {
            for item in fields.values() {
                string_pairs(item, pairs);
            }
        }
        _ => {}
    }
}

/// Allocation records carry their own seed association inside encryption. Search all other
/// fields with every needle, including seed identifiers outside those exact positions.
pub fn record_findings<'a>(
    needles: &'a [(String, Vec<u8>)],
    bytes: &[u8],
    seed_id: &str,
) -> Vec<&'a str> {
    record_findings_indexed(&NeedleIndex::new(needles), bytes, seed_id)
}

/// [`record_findings`] with its needles prepared once for many records.
pub fn record_findings_indexed<'a>(
    needles: &NeedleIndex<'a>,
    bytes: &[u8],
    seed_id: &str,
) -> Vec<&'a str> {
    let mut event: Value = crate::journal::event(bytes).expect("reader checked JSON");
    let mut credential_findings = Vec::new();
    if event.as_object().is_some_and(|o| o.len() == 1)
        && let Some(account) = event.get_mut("inference_account")
        && account
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.contains_key("credential"))
    {
        if let Some(value) = account["credential"].as_str() {
            credential_findings.extend(
                needles
                    .found(value.as_bytes())
                    .into_iter()
                    .filter(|name| !name.starts_with("inference account credential, ")),
            );
        }
        account["credential"] = Value::Null;
    }
    for path in [
        "/allocation/seed_backup/seed",
        "/allocation/reserve/seed",
        "/allocation/created/seed",
        "/allocation/failed/seed",
        "/allocation/destroyed/seed",
        "/allocation/restore/seed",
        "/allocation/replace/seed",
    ] {
        if let Some(value) = event.pointer_mut(path)
            && value == seed_id
        {
            *value = Value::Null;
        }
    }
    if let Some(entries) = event
        .pointer_mut("/allocation/restore/entries")
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(value) = entry.pointer_mut("/identity/seed")
                && value == seed_id
            {
                *value = Value::Null;
            }
        }
    }
    if let Some(entries) = event
        .pointer_mut("/setup/approval/entries")
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(value) = entry.pointer_mut("/identity/seed")
                && value == seed_id
            {
                *value = Value::Null;
            }
        }
    }
    if let Some(entries) = event
        .pointer_mut("/exposure/bound_set")
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(value) = entry.pointer_mut("/identity/seed")
                && value == seed_id
            {
                *value = Value::Null;
            }
        }
    }
    credential_findings.extend(needles.found(crate::journal::wrap(&event).to_string().as_bytes()));
    credential_findings.sort_unstable();
    credential_findings.dedup();
    credential_findings
}

/// Later-boundary host fixtures explicitly approve their contract through public store acts.
#[cfg(test)]
pub(crate) async fn approve_fixture_contract<S: tau_web::store::Storage>(
    store: &mut tau_web::store::Store<S>,
    machine: &str,
) {
    use tau_web::{declaration::Proposal, dispatch::ClassAnswer, goals::Tool, modes::Mode};
    let entry = &store.dispatch().approved_entries[machine];
    if entry.class.is_none() || entry.harness_default() {
        store
            .answer_class(machine.into(), ClassAnswer::No)
            .await
            .unwrap();
    }
    let session = store.admit_fixture(machine).await.unwrap();
    store
        .enter_goal(&session, "fixture contract".into(), None)
        .await
        .unwrap();
    store.accept_mode(&session, Mode::NoBrief).await.unwrap();
    store
        .propose_requirements(
            &session,
            0,
            Proposal::Declaration {
                machine: machine.into(),
                declaration: tau_web::declaration::ad_hoc_minimum(),
            },
            &Tool::Done {
                machine: machine.into(),
                checks: vec![],
                urls: vec![],
            },
        )
        .unwrap();
    store
        .approve_requirements(&session, machine, 0)
        .await
        .unwrap();
}

/// `CNF-82` and `CNF-15`'s host half, against the harness's store on its in-memory storage.
#[cfg(test)]
mod tests {
    use super::*;
    use tau_web::harness::{Entry, Journal};
    use tau_web::store::{MemoryStorage, Pbkdf2, block_on, create, unlock};

    /// The search before the index: each needle on its own over the whole input.
    fn found_one_by_one<'a>(needles: &'a [(String, Vec<u8>)], bytes: &[u8]) -> Vec<&'a str> {
        let parsed = serde_json::from_slice::<Value>(bytes).ok();
        let text = std::str::from_utf8(bytes).ok();
        needles
            .iter()
            .filter(|(what, needle)| {
                if what == "the mnemonic word array" {
                    let words: Vec<Value> = serde_json::from_slice(needle).expect("mnemonic array");
                    parsed.as_ref().is_some_and(|v| word_array(v, &words))
                } else if let (Some(text), Ok(needle)) = (text, std::str::from_utf8(needle)) {
                    text.contains(needle)
                } else {
                    bytes.windows(needle.len()).any(|w| w == needle.as_slice())
                }
            })
            .map(|(what, _)| what.as_str())
            .collect()
    }

    #[test]
    fn needle_index_finds_what_the_one_by_one_search_finds() {
        let mnemonic =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let mut needles = encodings("the secret", b"\x00\x01secret bytes\xff\xfe");
        needles.extend(encodings("short", b"ab"));
        needles.extend(encodings("the key", &[7; 32]));
        needles.push(("duplicate".into(), b"secret bytes".to_vec()));
        needles.push(("duplicate".into(), b"secret bytes".to_vec()));
        needles.push(("prefix twin".into(), b"secret bytes and more".to_vec()));
        needles.extend(mnemonic_needles(mnemonic));
        needles.extend(mnemonic_needles("zoo zone"));
        let index = NeedleIndex::new(&needles);
        let words: Vec<&str> = mnemonic.split(' ').collect();
        let mut inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"ab".to_vec(),
            b"secret byte".to_vec(),
            b"xxsecret bytesxx".to_vec(),
            b"secret bytes and more".to_vec(),
            b"\x00\x01secret bytes\xff\xfe".to_vec(),
            [b"\xff".as_slice(), &hex::encode([7; 32]).into_bytes()].concat(),
            hex::encode_upper([7; 32]).into_bytes(),
            mnemonic.as_bytes().to_vec(),
            json!({"a": [words[3], words[4]]}).to_string().into_bytes(),
            json!({"a": [words[3], 1, words[4]]})
                .to_string()
                .into_bytes(),
            json!([[["zoo", "zone"]]]).to_string().into_bytes(),
            json!({"zoo": "zone"}).to_string().into_bytes(),
            json!(["zone", "zoo"]).to_string().into_bytes(),
        ];
        for (_, needle) in needles.clone() {
            inputs.push(needle.clone());
            inputs.push([b"[\"".as_slice(), &needle, b"\"]"].concat());
            if needle.len() > 1 {
                inputs.push(needle[1..].to_vec());
                inputs.push(needle[..needle.len() - 1].to_vec());
            }
        }
        for input in &inputs {
            assert_eq!(
                index.found(input),
                found_one_by_one(&needles, input),
                "{input:?}"
            );
            assert_eq!(found(&needles, input), found_one_by_one(&needles, input));
        }
    }

    #[test]
    fn empty_completion_text_commits_as_absent_and_independent_reader_accepts() {
        use tau_web::credential::{InferenceAccountCredential, LocalPassphrase};
        use tau_web::inference::{self, Candidate, Request, Response, Transport};
        struct Replies(&'static str);
        impl Transport for Replies {
            async fn exchange(&mut self, r: &Request) -> Option<Response> {
                let body = match r.path {
                    "/account" => r#"{"automatic_top_up":false}"#,
                    "/keys" => {
                        r#"{"key_id":"fixture-key","key":"fixture-private-key","cap":"0.10","expires":1000,"unit":"account units"}"#
                    }
                    "/completion" => self.0,
                    _ => "{}",
                };
                Some(Response {
                    status: 200,
                    body: body.as_bytes().to_vec().into(),
                })
            }
        }
        let storage = MemoryStorage::default();
        let mut store = block_on(create(
            storage.clone(),
            &Pbkdf2,
            LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        block_on(store.seed_backup(tau_web::allocation::Completion::Skipped)).unwrap();
        block_on(store.approve_setup(tau_web::dispatch::fixture_setup())).unwrap();
        block_on(store.answer_class("fixture".into(), tau_web::dispatch::ClassAnswer::No)).unwrap();
        block_on(store.admit_fixture("fixture")).unwrap();
        block_on(
            store.set_inference_account(InferenceAccountCredential::new(
                b"fixture-account".to_vec(),
            )),
        )
        .unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        for (body, absent, present, expected) in [
            (
                r#"{"provider":"","id":"valid-id"}"#,
                "reported_provider",
                "request_id",
                "valid-id",
            ),
            (
                r#"{"provider":"valid-provider","id":""}"#,
                "request_id",
                "reported_provider",
                "valid-provider",
            ),
        ] {
            let result = block_on(inference::infer(
                &mut store,
                &mut Replies(body),
                "https://127.0.0.1:1",
                Some(&Candidate {
                    slug: "fixture-model".into(),
                    maker: "fixture-maker".into(),
                    provider: "fixture-provider".into(),
                }),
                &json!({"machine":"fixture","messages":[{"role":"user","content":"fixture prompt"}]}),
                || 100,
            ));
            assert_eq!(result["finished"], true, "{result}");
            let opened = read(&storage.files(), PASS).unwrap();
            let terminal: Value = crate::journal::event(&opened.records.last().unwrap().1).unwrap();
            assert!(
                terminal["inference_terminal"].get(absent).is_none(),
                "{terminal}"
            );
            assert_eq!(terminal["inference_terminal"][present], expected);
        }
    }

    #[test]
    fn weaker_mode_records_and_windows_are_independently_checked() {
        use tau_web::credential::LocalPassphrase;
        use tau_web::dispatch::{
            ClassAnswer, Facts, Operation, OperationApproval, Request, Requester, Resource, Target,
            fixture_setup,
        };
        use tau_web::modes::Mode;
        let storage = MemoryStorage::default();
        let mut store = block_on(create(
            storage.clone(),
            &Pbkdf2,
            LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        block_on(store.seed_backup(tau_web::allocation::Completion::Skipped)).unwrap();
        block_on(store.approve_setup(fixture_setup())).unwrap();
        block_on(store.answer_class("fixture".into(), ClassAnswer::No)).unwrap();
        let session =
            block_on(store.admit_fixture_with_modes("fixture", &[Mode::NoArtifactPin])).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
        assert!(
            block_on(store.append(
                &Entry {
                    machine: "fixture".into(),
                    command: b"SigLevel=Never".to_vec(),
                    provenance: None
                },
                &tau_web::dispatch::Approval::LegacyCommand
            ))
            .is_err()
        );
        let facts = Facts {
            arguments: Default::default(),
            cost_bound: 0,
            bundle_commit: tau_web::SPEC_COMMIT.into(),
        };
        let approved = OperationApproval {
            receipt_binding: None,
            resource: Resource::Entry("fixture".into()),
            target: Target::Entry("fixture".into()),
            operation: Operation::Destroy,
            session: session.clone(),
            requester: Requester::Session,
            facts: facts.clone(),
            restated_modes: vec![Mode::NoArtifactPin, Mode::NoBrief],
        };
        block_on(store.operation(&Request {
            receipt_binding: None,
            target: approved.target.clone(),
            operation: approved.operation,
            session: session.clone(),
            requester: approved.requester,
            read_route: None,
            facts,
            approved: Some(approved),
        }))
        .unwrap();
        let opened = read(&storage.files(), PASS).unwrap();
        let events: Vec<Value> = opened
            .records
            .iter()
            .map(|(_, p)| crate::journal::event(p).unwrap())
            .collect();
        assert_eq!(
            events[4]["exposure"]["accepted_modes"],
            json!(["no_artifact_pin"])
        );
        assert_eq!(
            events[5],
            json!({"mode_acceptance":{"session":session,"mode":"no_brief"}})
        );
        assert_eq!(
            events[6],
            json!({"signature_refusal":{"machine":"fixture","form":"signature_level_never"}})
        );
        assert_eq!(
            events[7]["operation_intent"]["restated_modes"],
            json!(["no_artifact_pin", "no_brief"])
        );
        let mut bad_records = Vec::new();
        for (number, path, replacement) in [
            (4, "/exposure/accepted_modes", json!(["unpinned"])),
            (4, "/exposure/accepted_modes", json!(["no_brief"])),
            (5, "/mode_acceptance/mode", json!("untyped_scope")),
            (5, "/mode_acceptance/mode", json!("no_artifact_pin")),
            (5, "/mode_acceptance/session", json!("plaintext-marker")),
            (
                7,
                "/operation_intent/restated_modes",
                json!(["no_artifact_pin", "no_brief", "no_brief"]),
            ),
        ] {
            let mut bad = events.clone();
            *bad[number].pointer_mut(path).unwrap() = replacement;
            bad_records.push((bad, number));
        }
        for (number, kind) in [
            (4, "exposure"),
            (5, "mode_acceptance"),
            (6, "signature_refusal"),
            (7, "operation_intent"),
        ] {
            let mut bad = events.clone();
            bad[number][kind]["plaintext-marker"] = true.into();
            bad_records.push((bad, number));
        }
        let mut late = events.clone();
        let mut exposure = events[4].clone();
        exposure["exposure"]["session"] = "session-8".into();
        late.push(exposure);
        bad_records.push((late, 8));
        let mut duplicate = events.clone();
        duplicate.push(events[5].clone());
        bad_records.push((duplicate, 8));
        let mut late = events[..5].to_vec();
        late.push(json!({"intent":{"call":5,"machine":"fixture","command":"74727565","approval":{"harness_pin":{"machine":"fixture","fingerprint":"SHA256:fixture"}},"provenance":{"target":{"entry":"fixture"},"session":session,"requester":"session"}}}));
        late.push(events[5].clone());
        bad_records.push((late, 6));
        for (bad, number) in bad_records {
            let files = build(PASS, &bad);
            let independent = read(&files, PASS)
                .err()
                .expect("independent reader must refuse");
            let production = block_on(unlock(
                MemoryStorage::with_files(files.into()),
                &Pbkdf2,
                LocalPassphrase::new(PASS.as_bytes().to_vec()),
            ))
            .err()
            .expect("production must refuse");
            for error in [independent, production] {
                assert!(error.contains(&format!("record {number}")), "{error}");
                assert!(!error.contains("plaintext-marker"), "plaintext in error");
            }
        }
        // Older exposure and typed intent shapes retain their meanings with no new members.
        let mut old = events[..5].to_vec();
        old[4]["exposure"]
            .as_object_mut()
            .unwrap()
            .remove("accepted_modes");
        let mut intent = events[7].clone();
        intent["operation_intent"]["call"] = 5.into();
        intent["operation_intent"]
            .as_object_mut()
            .unwrap()
            .remove("restated_modes");
        intent["operation_intent"]["approved"]
            .as_object_mut()
            .unwrap()
            .remove("restated_modes");
        old.push(intent);
        let files = build(PASS, &old);
        assert!(read(&files, PASS).is_ok());
        assert!(
            block_on(unlock(
                MemoryStorage::with_files(files.into()),
                &Pbkdf2,
                LocalPassphrase::new(PASS.as_bytes().to_vec())
            ))
            .is_ok()
        );
    }

    #[test]
    fn poc_reader_end_releases_only_its_binding_and_refuses_old_approvals() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
        events.extend(setup_events(mnemonic, &["fixture", "fixture-other"]));
        for machine in ["fixture", "fixture-other"] {
            events.push(json!({"setup":{"class":{"machine":machine,"answer":"no","class":"single_purpose"}}}));
        }
        let mut sessions = Vec::new();
        for (index, machine) in ["fixture", "fixture-other"].iter().enumerate() {
            let session = format!("session-{}", events.len());
            sessions.push(session.clone());
            events.push(json!({"exposure":{"session":session,"inference_approval":crate::file_recipes::synthetic_approval(),"bound_set":[{"machine":machine,"identity":events[2]["setup"]["approval"]["entries"][index]["identity"]}]}}));
        }
        events.push(json!({"end":{"session":sessions[0],"reason":"explicit"}}));
        let mut history = ModeHistory::default();
        for (number, event) in events.iter().enumerate() {
            check_event(number as u64, event).unwrap();
            history.check_and_apply(event).unwrap();
        }
        assert!(!history.bindings.contains_key("fixture"));
        assert_eq!(history.bindings["fixture-other"], sessions[1]);
        assert!(
            history
                .check_and_apply(
                    &json!({"mode_acceptance":{"session":sessions[0],"mode":"no_brief"}})
                )
                .is_err()
        );
        let files = build(PASS, &events);
        read(&files, PASS).unwrap();
        let restored = block_on(unlock(
            MemoryStorage::with_files(files.into()),
            &Pbkdf2,
            tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        assert_eq!(restored.sessions()[0]["identity"], sessions[0]);
        assert_eq!(restored.sessions()[0]["session_state"], "ended");
        assert_eq!(restored.sessions()[1]["identity"], sessions[1]);
        assert_ne!(restored.sessions()[1]["session_state"], "ended");
    }

    #[test]
    fn poc_reader_approval_is_closed_and_configuration_remains_strict() {
        let valid = crate::file_recipes::synthetic_approval();
        check_inference_approval(&valid).unwrap();
        for path in [
            "/approved",
            "/configuration/endpoint",
            "/configuration/model",
        ] {
            let mut absent = valid.clone();
            let (parent, member) = path.rsplit_once('/').unwrap();
            absent
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(member);
            assert!(check_inference_approval(&absent).is_err());
        }
        for (path, value) in [
            ("/approved", json!(false)),
            (
                "/configuration/endpoint",
                json!("https://fixture.invalid/[bad]"),
            ),
            (
                "/configuration/endpoint",
                json!("https://fixture.invalid/path?key=value"),
            ),
            ("/configuration/model", json!("model with spaces")),
            (
                "/configuration",
                json!(["https://fixture.invalid/completions", "fixture"]),
            ),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(check_inference_approval(&bad).is_err());
        }
        let mut extra = valid;
        extra["configuration"]["unrecognized"] = true.into();
        assert!(check_inference_approval(&extra).is_err());
        let wrapper =
            crate::journal::wrap(&json!({"command":{"machine":"fixture","command":"74727565"}}));
        let needles = encodings("protected wrapper", b"journal_version");
        assert!(!record_findings(&needles, wrapper.to_string().as_bytes(), "").is_empty());
    }

    #[test]
    fn exposure_and_connection_refusal_shapes_are_exact_and_builder_readable() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
        events.extend(setup_events(mnemonic, &["fixture"]));
        let identity = events[2]["setup"]["approval"]["entries"][0]["identity"].clone();
        events.push(
            json!({"setup":{"class":{"machine":"fixture","answer":"no","class":"single_purpose"}}}),
        );
        let exposure = json!({"exposure":{"session":"session-4","inference_approval":crate::file_recipes::synthetic_approval(),"bound_set":[{"machine":"fixture","identity":identity}]}});
        let refusal = json!({"connection_refusal":{"machine":"fixture","reason":"unbound"}});
        events.extend([exposure.clone(), refusal.clone()]);
        let opened = read(&build(PASS, &events), PASS).unwrap();
        assert_eq!(
            crate::journal::event(&opened.records[4].1).unwrap(),
            exposure
        );
        assert_eq!(
            crate::journal::event(&opened.records[5].1).unwrap(),
            refusal
        );
        for (number, valid, field) in [
            (4, exposure, "exposure"),
            (5, refusal, "connection_refusal"),
        ] {
            for extra in [true, false] {
                let mut bad = valid.clone();
                if extra {
                    bad[field]["unexpected"] = true.into();
                } else {
                    bad[field]
                        .as_object_mut()
                        .unwrap()
                        .remove(if field == "exposure" {
                            "session"
                        } else {
                            "reason"
                        });
                }
                assert!(check_event(number, &bad).is_err());
            }
        }
    }

    #[test]
    fn recorded_access_revision_is_preserved_and_unsupported_shapes_are_refused() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        for revision in [3u32, u32::MAX] {
            let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
            events.extend(setup_events(&mnemonic, &["fixture", "fixture-other"]));
            events[2]["setup"]["approval"]["entries"][0]["access"]["revision"] = revision.into();
            events.push(
                json!({"setup":{"access":{"machine":"fixture-other","access":{
                    "model":"maintained","profile":"ad-hoc","revision":revision
                }}}}),
            );
            let opened = read(&build(PASS, &events), PASS).unwrap();
            for index in [2, 3] {
                let actual: Value = crate::journal::event(&opened.records[index].1).unwrap();
                assert_eq!(actual, events[index]);
            }
        }
        let valid = json!({"model":"maintained","profile":"ad-hoc","revision":4});
        assert!(access(&valid).is_ok());
        for (key, value) in [
            ("model", json!("sealed")),
            ("profile", json!("other")),
            ("revision", json!(u64::from(u32::MAX) + 1)),
            ("revision", json!(-1)),
            ("revision", json!(1.5)),
            ("revision", json!("4")),
            ("revision", json!(true)),
            ("revision", Value::Null),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert!(access(&bad).is_err(), "{bad}");
        }
        for key in ["model", "profile", "revision"] {
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(access(&bad).is_err(), "missing {key}");
        }
        let mut extra = valid;
        extra["extra"] = true.into();
        assert!(access(&extra).is_err());
        assert!(access(&json!(["maintained", "ad-hoc", 4])).is_err());
    }

    #[test]
    fn setup_totals_refuse_overflow_and_non_unsigned_integers() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        let mut approval = setup_events(&mnemonic, &["fixture"])[1]["setup"].clone();
        approval["approval"]["entries"][0]["entry"]["cost"]["amount"] = json!(u64::MAX);
        approval["approval"]["monthly_sat"] = json!(u64::MAX);
        approval["approval"]["annual_sat"] = Value::Null;
        assert!(
            check_setup(&approval).is_err(),
            "annual overflow with null total"
        );

        let valid = setup_events(&mnemonic, &["fixture"])[1]["setup"].clone();
        for key in ["monthly_sat", "annual_sat"] {
            for value in [
                Value::Null,
                json!(-1),
                json!(1.5),
                json!("12000"),
                json!(true),
            ] {
                let mut bad = valid.clone();
                bad["approval"][key] = value;
                assert!(check_setup(&bad).is_err(), "{key}: {bad}");
            }
        }
        let mut sum = setup_events(&mnemonic, &["fixture", "fixture-other"])[1]["setup"].clone();
        sum["approval"]["entries"][0]["entry"]["cost"]["amount"] = json!(u64::MAX);
        assert!(check_setup(&sum).is_err(), "monthly sum overflow");
        assert!(check_setup(&valid).is_ok());
    }

    #[test]
    fn setup_shapes_are_exact_and_seed_custody_is_position_specific() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        let seed = seed_id(&mnemonic).unwrap();
        let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
        events.extend(setup_events(&mnemonic, &["fixture", "fixture-other"]));
        events.push(json!({"setup":{"class":{"machine":"fixture","answer":"not_sure","class":"multi_tenant"}}}));
        events.push(json!({"setup":{"access":{"machine":"fixture-other","access":{"model":"maintained","profile":"ad-hoc","revision":3}}}}));
        let opened = read(&build(PASS, &events), PASS).unwrap();
        assert_eq!(opened.records.len(), 5);
        let needles = seed_needles(&mnemonic).unwrap();
        for (_, plain) in &opened.records[1..] {
            assert!(record_findings(&needles, plain, &seed).is_empty());
        }
        for (index, path, value) in [
            (2, "/setup/approval/entries/0/entry/vendor", json!(seed)),
            (2, "/setup/approval/entries/0/identity/seed", json!("wrong")),
            (2, "/setup/approval/monthly_sat", json!(0)),
            (2, "/setup/approval/entries/0/access/model", json!("sealed")),
            (3, "/setup/class/answer", json!("unknown")),
            (3, "/setup/class/class", json!("single_purpose")),
            (4, "/setup/access/access/model", json!("sealed")),
        ] {
            let mut bad = events[index].clone();
            *bad.pointer_mut(path).unwrap() = value;
            if path.ends_with("vendor") {
                assert!(
                    !record_findings(
                        &needles,
                        &serde_json::to_vec(&crate::journal::wrap(&bad)).unwrap(),
                        &seed
                    )
                    .is_empty()
                );
            } else {
                assert!(check_event(index as u64, &bad).is_err(), "{path}");
            }
        }
        for (index, event) in events.iter().enumerate().skip(2) {
            let mut bad = event.clone();
            bad["setup"]
                .as_object_mut()
                .unwrap()
                .values_mut()
                .next()
                .unwrap()["unknown"] = true.into();
            assert!(check_event(index as u64, &bad).is_err());
        }
    }

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn typed_records_are_read_independently_and_replayed_by_the_store() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        for operation in ["create", "reset", "reinstall", "destroy", "read"] {
            let intent = super::super::typed_cases::intent(1, operation);
            let observation = json!({"operation_observation":{"resource":{"entry":"fixture"},
                "operation":operation,"reports":"confirmed","calls":[1]}});
            let files = build(
                PASS,
                &[
                    json!({"seed":{"mnemonic":mnemonic}}),
                    intent.clone(),
                    observation.clone(),
                ],
            );
            let opened = read(&files, PASS).unwrap();
            assert_eq!(crate::journal::event(&opened.records[1].1).unwrap(), intent);
            assert_eq!(
                crate::journal::event(&opened.records[2].1).unwrap(),
                observation
            );
            let replayed = block_on(unlock(
                MemoryStorage::with_files(files.into()),
                &Pbkdf2,
                tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
            ))
            .unwrap();
            assert_eq!(
                replayed.dispatch().typed_calls[&1].state,
                if operation == "read" {
                    tau_web::dispatch::CallState::NoEffect
                } else {
                    tau_web::dispatch::CallState::Confirmed { observation: 2 }
                }
            );
            let mut bad = intent.clone();
            bad["operation_intent"]["facts"]["cost_bound"] = json!(99);
            assert!(check_event(1, &bad).is_err());
            let mut bad = observation;
            bad["operation_observation"]["extra"] = json!(true);
            assert!(check_event(2, &bad).is_err());
        }
    }

    #[test]
    fn operation_response_has_exact_members_and_lowercase_hex() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        let response = json!({"operation_response":{"call":1,"body":"ff00"}});
        let events = [
            json!({"seed":{"mnemonic":mnemonic}}),
            super::super::typed_cases::intent(1, "reset"),
            response.clone(),
        ];
        let files = build(PASS, &events);
        let opened = read(&files, PASS).unwrap();
        assert_eq!(
            crate::journal::event(&opened.records[2].1).unwrap(),
            response
        );
        for bad in [
            json!({"operation_response":{"call":1,"body":"FF00"}}),
            json!({"operation_response":{"call":1,"body":"f"}}),
            json!({"operation_response":{"call":1,"body":"zz"}}),
            json!({"operation_response":{"call":"1","body":""}}),
            json!({"operation_response":[1,"ff00"]}),
        ] {
            assert!(check_event(2, &bad).is_err());
        }
        let mut bad = response;
        bad["operation_response"]["extra"] = json!(true);
        assert!(check_event(2, &bad).is_err());
        let store = block_on(unlock(
            MemoryStorage::with_files(files.into()),
            &Pbkdf2,
            tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        assert_eq!(
            store.dispatch().typed_calls[&1].state,
            tau_web::dispatch::CallState::Unresolved
        );
    }

    #[test]
    fn production_command_provenance_keeps_the_job_evidence_path() {
        let storage = MemoryStorage::default();
        let pass = || tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec());
        let mut store = block_on(create(storage.clone(), &Pbkdf2, pass())).unwrap();
        block_on(store.seed_backup(tau_web::allocation::Completion::Skipped)).unwrap();
        let approval = block_on(store.approve_setup(tau_web::dispatch::fixture_setup())).unwrap();
        let index = approval.entries[0].identity.index;
        block_on(approve_fixture_contract(&mut store, "fixture"));
        let entry = Entry {
            machine: "fixture".into(),
            command: b"true".to_vec(),
            provenance: Some(tau_web::dispatch::CommandProvenance {
                target: tau_web::dispatch::Target::AllocationIndex(index),
                session: Some("later-session".into()),
                requester: tau_web::dispatch::Requester::Operator,
            }),
        };
        let admission = tau_web::dispatch::Approval::HarnessPin {
            machine: "fixture".into(),
            fingerprint: "SHA256:fixture".into(),
        };
        assert_eq!(block_on(store.check("fixture")), Ok(()));
        let call = block_on(store.append(&entry, &admission)).unwrap();
        let opened = read(&storage.files(), PASS).unwrap();
        let intent: Value = crate::journal::event(&opened.records[call as usize].1).unwrap();
        assert_eq!(
            intent["intent"]["provenance"],
            json!({"target":{"allocation_index":index},
            "session":"later-session","requester":"operator"})
        );
        assert_eq!(
            intent["intent"]["approval"]["harness_pin"]["fingerprint"],
            "SHA256:fixture"
        );
        assert!(intent["intent"].get("request").is_none());
        let job = store.dispatch().calls[&call].intent.job.clone().unwrap();
        drop(store);
        let mut store = block_on(unlock(
            MemoryStorage::with_files(storage.files()),
            &Pbkdf2,
            pass(),
        ))
        .unwrap();
        assert_eq!(
            store.dispatch().calls[&call].intent.provenance,
            entry.provenance
        );
        let evidence = tau_web::jobs::Evidence {
            call,
            job,
            record: tau_web::jobs::Record::Present {
                machine: hex::encode("fixture"),
                command: hex::encode("true"),
                boot: "fixture-boot".into(),
                current_boot: "fixture-boot".into(),
                pid: 7,
                alive: false,
                exit_status: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            },
        };
        block_on(store.job_evidence(&evidence)).unwrap();
        let opened = read(&store.storage().files(), PASS).unwrap();
        assert_eq!(
            crate::journal::event(&opened.records.last().unwrap().1).unwrap()["job_terminal"]["call"],
            call
        );
    }

    #[test]
    fn independent_reader_refuses_typed_exec_and_inference_naming_the_record() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        for (operation, inference_resource, inference_target) in [
            ("exec", false, false),
            ("inference", true, true),
            ("create", true, false),
            ("create", false, true),
            ("read", true, true),
        ] {
            let mut event = super::super::typed_cases::intent(1, operation);
            if inference_resource {
                for pointer in [
                    "/operation_intent/resource",
                    "/operation_intent/approved/resource",
                ] {
                    *event.pointer_mut(pointer).unwrap() = json!("inference");
                }
            }
            if inference_target {
                for pointer in [
                    "/operation_intent/target",
                    "/operation_intent/approved/target",
                ] {
                    *event.pointer_mut(pointer).unwrap() = json!("inference");
                }
            }
            let files = build(PASS, &[json!({"seed":{"mnemonic":mnemonic}}), event]);
            let why = read(&files, PASS).err().expect("unsupported typed record");
            assert!(
                why.contains("record 1") && why.contains("typed operation"),
                "{why}"
            );
        }
    }

    fn command(n: u8) -> Entry {
        Entry {
            provenance: None,
            machine: "fixture".into(),
            command: format!("echo {n}").into_bytes(),
        }
    }

    #[test]
    fn collision_controls_allow_public_fields_and_find_mnemonic_arrays_in_records() {
        for mnemonic in include_str!("../../tests/vectors/seed-backup-collisions.txt").lines() {
            let id = seed_id(mnemonic).unwrap();
            let events = vec![
                json!({"seed":{"mnemonic":mnemonic}}),
                json!({"intent":{"call":1,"machine":"other","command":"00",
                    "approval":{"harness_pin":{"machine":"other","fingerprint":"SHA256:test-pin"}},
                    "job":"00".repeat(24)}}),
                json!({"job_observation":{"call":1,"job":"00".repeat(24),"record":{"kind":"missing"}}}),
                json!({"terminal":{"call":1,"exit_status":0}}),
                json!({"allocation":{"seed_backup":{"seed":id,"completion":"skipped"}}}),
                json!({"allocation":{"reserve":{"seed":id,"derivation_version":1,"family":"machines","index":0}}}),
            ];
            let files = build(PASS, &events);
            let replayed = block_on(unlock(
                MemoryStorage::with_files(files.clone().into()),
                &Pbkdf2,
                tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
            ))
            .unwrap();
            assert_eq!(
                replayed
                    .allocation()
                    .issue(tau_web::allocation::Family::Machines)
                    .unwrap()
                    .index,
                1
            );
            let opened = read(&files, PASS).unwrap();
            let needles = needles(PASS, &opened).unwrap();
            for (number, bytes) in opened.records.iter().skip(1) {
                assert!(
                    record_findings(&needles, bytes, &id).is_empty(),
                    "record {number}"
                );
            }
            let mut id_leak = events[4].clone();
            id_leak["other"] = json!(id);
            assert!(
                record_findings(
                    &needles,
                    crate::journal::wrap(&id_leak).to_string().as_bytes(),
                    &id
                )
                .contains(&"the seed identifier, raw")
            );
            let mut leak = events[1].clone();
            leak["intent"]["words"] = json!(mnemonic.split(' ').collect::<Vec<_>>());
            let mut leaked_events = events.clone();
            leaked_events[1] = leak;
            let leaked = read(&build(PASS, &leaked_events), PASS).unwrap();
            assert!(
                record_findings(&needles, &leaked.records[1].1, &id)
                    .contains(&"the mnemonic word array")
            );
            for shape in [
                json!({"call":"machine","other":"family"}),
                json!({"match":"this","try":"again"}),
            ] {
                assert!(
                    record_findings(
                        &needles,
                        crate::journal::wrap(&shape).to_string().as_bytes(),
                        &id
                    )
                    .is_empty()
                );
            }
        }
    }

    #[test]
    fn allocation_seed_associations_are_exempt_only_at_the_event_fields() {
        for mnemonic in include_str!("../../tests/vectors/seed-backup-collisions.txt").lines() {
            let id = seed_id(mnemonic).unwrap();
            let identity = json!({"seed":id,"derivation_version":1,"family":"machines","index":0});
            let export = json!({"seed":id,"derivation_version":1,
                "next_unused":{"machines":2,"passes":0,"handoffs":0},
                "entries":[{"identity":identity,"status":"created"},
                           {"identity":identity,"status":"failed"}],
                "restored_from_import":false,"seed_backup":"skipped"});
            let events = vec![
                json!({"allocation":{"seed_backup":{"seed":id,"completion":"skipped"}}}),
                json!({"allocation":{"reserve":identity}}),
                json!({"allocation":{"created":identity}}),
                json!({"allocation":{"failed":identity}}),
                json!({"allocation":{"destroyed":identity}}),
                json!({"allocation":{"restore":export}}),
                json!({"allocation":{"replace":{"seed":id}}}),
            ];
            let mut records = vec![json!({"seed":{"mnemonic":mnemonic}})];
            records.extend(events.clone());
            let opened = read(&build(PASS, &records), PASS).unwrap();
            let needles = needles(PASS, &opened).unwrap();
            for ((_, bytes), event) in opened.records.iter().skip(1).zip(events) {
                assert!(record_findings(&needles, bytes, &id).is_empty(), "{event}");
                let mut leak = event.clone();
                leak["allocation"]["other"] = json!(id);
                assert!(
                    record_findings(
                        &needles,
                        crate::journal::wrap(&leak).to_string().as_bytes(),
                        &id
                    )
                    .contains(&"the seed identifier, raw"),
                    "{leak}"
                );
            }
            for path in ["/seed", "/identity/seed", "/allocation/other/seed"] {
                let mut leak = json!({"seed":null,"identity":{"seed":null},"allocation":{"other":{"seed":null}}});
                *leak.pointer_mut(path).unwrap() = json!(id);
                assert!(
                    record_findings(
                        &needles,
                        crate::journal::wrap(&leak).to_string().as_bytes(),
                        &id
                    )
                    .contains(&"the seed identifier, raw"),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn the_encodings_find_a_secret_inside_a_longer_encoded_value() {
        let secret: Vec<u8> = (0x80..0xa0).collect();
        let needles = encodings("the secret", &secret);
        for offset in 0..6 {
            let mut value = vec![0x55; offset];
            value.extend_from_slice(&secret);
            value.extend_from_slice(b"and more");
            for (name, encoded) in [
                ("base64", STANDARD_NO_PAD.encode(&value)),
                ("base64url", URL_SAFE_NO_PAD.encode(&value)),
            ] {
                assert!(
                    !found(&needles, encoded.as_bytes()).is_empty(),
                    "offset {offset}, {name}"
                );
            }
        }
    }

    #[test]
    fn the_reader_reads_a_store_the_harness_wrote() {
        let storage = MemoryStorage::default();
        let mut store = block_on(create(
            storage.clone(),
            &Pbkdf2,
            tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        block_on(store.seed_backup(tau_web::allocation::Completion::Skipped)).unwrap();
        let mut entries = tau_web::dispatch::fixture_setup();
        entries[1].machine = "other".into();
        block_on(store.approve_setup(entries)).unwrap();
        for machine in ["fixture", "other"] {
            block_on(approve_fixture_contract(&mut store, machine));
        }
        let mut calls = Vec::new();
        for n in 1..=2 {
            let mut entry = command(n);
            if n == 2 {
                entry.machine = "other".into();
            }
            let call = block_on(store.append(
                &entry,
                &tau_web::dispatch::Approval::HarnessPin {
                    machine: entry.machine.clone(),
                    fingerprint: "SHA256:test-pin".into(),
                },
            ))
            .unwrap();
            calls.push(call);
        }
        block_on(store.terminal(&tau_web::dispatch::Terminal {
            call: calls[0],
            exit_status: 7,
        }))
        .unwrap();
        block_on(store.dispose(tau_web::dispatch::Disposition {
            machine: "other".into(),
            calls: vec![calls[1]],
            continuation: tau_web::dispatch::Continuation::AsIfNotDone,
            uncertainty: "the command outcome is unknown".into(),
        }))
        .unwrap();
        let files = storage.files();
        let opened = read(&files, PASS).unwrap();
        assert_eq!(
            opened.records.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            (0..17).collect::<Vec<_>>()
        );
        assert_eq!(
            opened.commands(),
            [
                (calls[0], "fixture".to_string(), b"echo 1".to_vec()),
                (calls[1], "other".to_string(), b"echo 2".to_vec())
            ]
        );
        assert_eq!(
            crate::journal::event(&opened.records[15].1).unwrap(),
            json!({"terminal":{"call":calls[0],"exit_status":7}})
        );
        assert_eq!(
            crate::journal::event(&opened.records[16].1).unwrap()["poc_command_disposition"]["continuation"],
            "as_if_not_done"
        );
        let mnemonic = opened.mnemonic().unwrap();
        assert_eq!(
            seed_secrets(&mnemonic).unwrap()[3].1,
            store.seed().unwrap().id().into_bytes()
        );
        assert!(read(&files, "correct horse battery stapler").is_err());

        // CNF-15, STG-10: no persisted byte holds a secret, in any encoding.
        let needles = needles(PASS, &opened).unwrap();
        assert!(needles.len() > 100);
        for (name, bytes) in &files {
            assert_eq!(found(&needles, bytes), Vec::<&str>::new(), "{name}");
        }
        // Decrypted, the seed is in the seed record alone, as its mnemonic, and no other secret
        // is anywhere.
        for (number, plaintext) in &opened.records {
            let found = found(&needles, plaintext);
            if *number == 0 {
                assert!(found.contains(&"the mnemonic, raw"), "{found:?}");
                assert!(
                    found.iter().all(|what| what.starts_with("the mnemonic")),
                    "the seed record holds only the mnemonic: {found:?}"
                );
            } else {
                assert_eq!(
                    record_findings(&needles, plaintext, &opened.seed_id().unwrap()),
                    Vec::<&str>::new(),
                    "record {number}"
                );
            }
        }
    }

    #[test]
    fn poc_reader_command_disposition_preserves_legacy_validation_and_closes_current_shape() {
        let body = json!({"machine":"fixture","calls":[7],"continuation":"as_if_not_done","uncertainty":"outcome unknown"});
        for kind in ["disposition", "poc_command_disposition"] {
            assert!(check_event(8, &json!({kind:body})).is_ok());
            for (field, value) in [
                ("machine", json!(null)),
                ("calls", json!(["7"])),
                ("continuation", json!("unknown")),
                ("uncertainty", json!(false)),
            ] {
                let mut invalid = body.clone();
                invalid[field] = value;
                assert!(check_event(8, &json!({kind:invalid})).is_err());
            }
        }
        let mut extra = body.clone();
        extra["extra"] = json!(true);
        assert!(check_event(8, &json!({"poc_command_disposition":extra})).is_err());
        for field in ["machine", "calls", "continuation", "uncertainty"] {
            let mut missing = body.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(check_event(8, &json!({"poc_command_disposition":missing})).is_err());
        }
    }

    #[test]
    fn the_harness_unlocks_and_replays_a_store_the_reader_built() {
        let entropy = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new())
            .unwrap()
            .expose();
        let mnemonic = bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let files = build(
            PASS,
            &[
                json!({ "seed": { "mnemonic": mnemonic } }),
                json!({ "command": { "machine": "fixture", "command": hex::encode("echo 1") } }),
                json!({ "command": { "machine": "other", "command": hex::encode([0xff, 0]) } }),
            ],
        );
        let storage = MemoryStorage::with_files(files.clone().into());
        let store = block_on(unlock(
            storage.clone(),
            &Pbkdf2,
            tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .unwrap();
        assert_eq!(store.records(), 0..3);
        assert_eq!(
            store.commands(),
            [
                (1, command(1)),
                (
                    2,
                    Entry {
                        provenance: None,
                        machine: "other".into(),
                        command: vec![0xff, 0]
                    }
                )
            ]
        );
        assert_eq!(
            store.seed().unwrap().id().into_bytes(),
            seed_secrets(&mnemonic).unwrap()[3].1
        );
        assert_eq!(storage.files(), files, "an unlock writes nothing");
    }

    #[test]
    fn intent_approval_admits_only_a_pin_or_no_decision() {
        let intent = json!({"intent": {
            "call": 1, "machine": "private machine name", "command": "00"
        }});
        assert!(check_event(1, &intent).is_ok());
        for approval in [
            Value::Null,
            json!({"harness_pin": {"machine": "m", "fingerprint": "SHA256:pin"}}),
        ] {
            let mut event = intent.clone();
            event["intent"]["approval"] = approval;
            assert!(check_event(1, &event).is_ok());
        }
        for approval in [
            json!("legacy_command"),
            json!({"harness_pin": {"machine": "m", "fingerprint": "f", "extra": "private"}}),
            json!({"harness_pin": {"machine": "m", "fingerprint": "f"}, "extra": "private"}),
        ] {
            let mut event = intent.clone();
            event["intent"]["approval"] = approval;
            assert_eq!(
                check_event(1, &event),
                Err("intent admission has no machine or fingerprint".into())
            );
        }
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        let mut event = intent;
        event["intent"]["approval"] = json!("legacy_command");
        let files = build(PASS, &[json!({"seed": {"mnemonic": mnemonic}}), event]);
        assert_eq!(
            read(&files, PASS).err().unwrap(),
            "record 1: intent admission has no machine or fingerprint"
        );
    }

    /// The reader's exit-status ceiling is the job record's own (`src/jobs.rs`): a status above
    /// 128 is refused, as `Record::validate` refuses it.
    #[test]
    fn job_terminal_exit_status_ceiling_is_128() {
        let terminal = |status: u64| {
            json!({"job_terminal": {
                "call": 1,
                "job": "0".repeat(48),
                "record": {
                    "kind": "present", "machine": "6d", "command": "00", "stdout": "", "stderr": "",
                    "boot": "b", "current_boot": "b", "pid": 7, "alive": false,
                    "exit_status": status
                }
            }})
        };
        for status in [0, 1, 128] {
            assert!(check_event(1, &terminal(status)).is_ok(), "status {status}");
        }
        for status in [129, 137, 255] {
            assert_eq!(
                check_event(1, &terminal(status)),
                Err("job has invalid liveness or exit code".into()),
                "status {status}"
            );
        }
    }

    /// An authentic record the harness cannot read is refused with a reason that quotes none of
    /// its plaintext: the reason reaches the page.
    #[test]
    fn a_refusal_quotes_no_plaintext() {
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        let files = build(
            PASS,
            &[
                json!({ "seed": { "mnemonic": mnemonic } }),
                json!({ "command": mnemonic }),
            ],
        );
        let refused = block_on(unlock(
            MemoryStorage::with_files(files.into()),
            &Pbkdf2,
            tau_web::credential::LocalPassphrase::new(PASS.as_bytes().to_vec()),
        ))
        .err()
        .unwrap();
        assert_eq!(
            refused,
            "record 1: journal decoding failed. Data was left unchanged. Clearing site data permanently deletes the store, including its seed record.; replay stopped"
        );
    }
}

#[cfg(test)]
mod inference_secret_tests {
    use super::*;
    #[test]
    fn account_field_never_exempts_session_inference_key() {
        let mut needles = encodings("inference account credential", b"account-private");
        needles.extend(encodings("session inference key", b"session-private"));
        let account = json!({"inference_account":{"credential":"account-private"}});
        assert!(
            record_findings(
                &needles,
                crate::journal::wrap(&account).to_string().as_bytes(),
                ""
            )
            .is_empty()
        );
        let leak = json!({"inference_account":{"credential":"session-private"}});
        assert!(
            record_findings(
                &needles,
                crate::journal::wrap(&leak).to_string().as_bytes(),
                ""
            )
            .iter()
            .any(|name| name.starts_with("session inference key"))
        );
    }
    #[test]
    fn goal_document_url_requires_a_valid_host_and_port() {
        let mut examples = vec![
            ("https://127.0.0.1:443/document".to_string(), true),
            ("https://docs.example:65535/path?q=1#part".into(), true),
            ("https://localhost".into(), true),
            ("https://0.0.0.0:1".into(), true),
            ("https://255.255.255.255".into(), true),
            ("https://a-b.example:000443/é".into(), true),
        ];
        for source in [
            "http://docs.example/",
            "HTTPS://docs.example/",
            "https://127.0.0.1:invalid/document",
            "https://127.0.0.1:65536/document",
            "https://:443/document",
            "https://",
            "https:///path",
            "https://docs.example:/",
            "https://docs.example:0/",
            "https://docs.example:+443/",
            "https://docs.example:443:1/",
            "https://user:pass@docs.example/",
            "https://[::1]/",
            "https://xn--a/",
            "https://XN--a.example/",
            "https://docs.example./",
            "https://-a.example/",
            "https://a-.example/",
            "https://a..example/",
            "https://é.example/",
            "https://docs%2eexample/",
            "https://127.1/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://256.1.1.1/",
            "https://docs.123/",
            "https://docs.example/path with space",
            "https://docs.example/\n",
            "https://docs.example/\u{7f}",
            "https://docs.example/\u{a0}",
            "https://docs.example/\\path",
        ] {
            examples.push((source.into(), false));
        }
        examples.extend([
            (format!("https://{}.example/", "a".repeat(63)), true),
            (format!("https://{}.example/", "a".repeat(64)), false),
            (
                format!(
                    "https://{}.{}.{}.{}",
                    "a".repeat(63),
                    "b".repeat(63),
                    "c".repeat(63),
                    "d".repeat(61)
                ),
                true,
            ),
            (
                format!(
                    "https://{}.{}.{}.{}",
                    "a".repeat(63),
                    "b".repeat(63),
                    "c".repeat(63),
                    "d".repeat(62)
                ),
                false,
            ),
        ]);
        for (source, expected) in examples {
            let goal = json!({"goal":{"session":"session-4","text":"text","source":"operator_session_goal_card","document_source":source}});
            let read = check_event(5, &goal);
            assert_eq!(read.is_ok(), expected, "reader grammar: {source}: {read:?}");
            assert_eq!(
                document_url(&source),
                expected,
                "reader predicate: {source}"
            );
            if tau_web::goals::document_url(&source) {
                assert!(read.is_ok(), "reader rejects harness-admitted URL {source}");
            } else {
                assert!(!expected, "harness refused valid URL {source}");
            }
        }
    }

    #[test]
    fn session_goal_shape_is_exact_and_requires_its_own_exposure_once() {
        let goal = json!({"goal":{"session":"session-4","text":"one session","source":"operator_session_goal_card","document_source":null}});
        assert!(check_event(5, &goal).is_ok());
        for field in ["session", "text", "source", "document_source"] {
            let mut missing = goal.clone();
            missing["goal"].as_object_mut().unwrap().remove(field);
            assert!(check_event(5, &missing).is_err(), "{field}");
        }
        let mut extra = goal.clone();
        extra["goal"]["brief"] = json!("runtime");
        assert!(check_event(5, &extra).is_err());
        let mut history = ModeHistory::default();
        assert!(history.check_and_apply(&goal).is_err());
        history.exposed_sessions.insert("session-4".into());
        assert!(history.check_and_apply(&goal).is_ok());
        assert!(history.check_and_apply(&goal).is_err());
        let mut array = goal.clone();
        array["goal"] = json!([
            "session-4",
            "one session",
            "operator_session_goal_card",
            null
        ]);
        assert!(check_event(5, &array).is_err());
    }
}

/// Add independently approved declaration history to a dispatch fixture. Existing record
/// numbers and command history stay intact; tests of proposal entry use the original files.
pub fn with_contracts(mut files: Files, passphrase: &str) -> Result<Files, String> {
    let original = files.clone();
    let opened = read_at("reader.call.binding.contracts_source", &files, passphrase)?;
    let events: Vec<Value> = opened
        .records
        .iter()
        .map(|(_, bytes)| crate::journal::event(bytes).unwrap())
        .collect();
    let mut access = BTreeMap::new();
    let mut declared = BTreeSet::new();
    let mut classes = BTreeSet::new();
    for event in &events {
        if let Some(entries) = event
            .pointer("/setup/approval/entries")
            .and_then(Value::as_array)
        {
            for e in entries {
                access.insert(
                    e["entry"]["machine"].as_str().unwrap().to_owned(),
                    e["access"].clone(),
                );
            }
        }
        if let Some(c) = event
            .pointer("/setup/class/machine")
            .and_then(Value::as_str)
        {
            classes.insert(c.to_owned());
        }
        if let Some(p) = event.pointer("/setup/requirements/proposal")
            && p["kind"] == "declaration"
        {
            declared.insert(p["machine"].as_str().unwrap().to_owned());
        }
    }
    let envelope: Value = serde_json::from_slice(&files["envelope.json"]).unwrap();
    let id = envelope["id"].as_str().unwrap();
    let mut number = opened.records.len() as u64;
    let mut previous = address(&files[&(number - 1).to_string()]);
    for machine in classes.difference(&declared) {
        let Some(access) = access.get(machine).filter(|a| !a.is_null()) else {
            continue;
        };
        let declaration = json!({"version":2,"listeners":{"inbound":[{"proto":"tcp","port":22,"from":"any"}],"outbound":[]},"services":[],"key_material":{"spendable":false,"permitted":[]},"drift_checks":[],"required":[],"default_credentials":"none"});
        let event = json!({"setup":{"requirements":{"session":format!("fixture-contract-{machine}"),"candidate":0,"access":access,"proposal":{"kind":"declaration","machine":machine,"declaration":declaration}}}});
        let mut nonce = [0x6d; 12];
        nonce[4..].copy_from_slice(&number.to_be_bytes());
        let ciphertext = seal(
            &opened.data_key,
            &nonce,
            &format!("tau-web/local/v1/{id}/event/{number}/{previous}"),
            &serde_json::to_vec(&crate::journal::wrap(&event)).unwrap(),
        );
        let bytes = format!("{{\"id\":{},\"type\":\"event\",\"number\":{number},\"previous\":{},\"nonce\":{},\"ciphertext\":{}}}", json!(id), json!(previous), json!(URL_SAFE_NO_PAD.encode(nonce)), json!(URL_SAFE_NO_PAD.encode(ciphertext))).into_bytes();
        previous = address(&bytes);
        files.insert(number.to_string(), bytes);
        number += 1;
    }
    Ok(crate::file_inputs::contracts_output(
        &original,
        files,
        opened.origin(),
        passphrase,
    ))
}

#[cfg(test)]
mod receipt_tests {
    use super::*;
    use tau_web::credential::LocalPassphrase;
    use tau_web::store::{MemoryStorage, Pbkdf2, block_on, unlock};

    #[test]
    fn independent_encrypted_receipt_and_association_history_replays_in_either_order() {
        const PASS: &str = "independent receipt fixture passphrase";
        let mnemonic = bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().to_string();
        for receipt_first in [false, true] {
            let mut events = vec![json!({"seed":{"mnemonic":mnemonic}})];
            events.extend(setup_events(&mnemonic, &["fixture"]));
            let call = events.len() as u64;
            let binding = json!({"operation":"order","account":41,"signed_request":73});
            let mut intent = crate::typed_cases::intent(call, "create");
            intent["operation_intent"]["receipt_binding"] = binding.clone();
            intent["operation_intent"]["approved"]["receipt_binding"] = binding.clone();
            let receipt = json!({"operation_receipt":{
                "source":"browser_vendor_tls", "call":call,
                "resource":intent["operation_intent"]["resource"],
                "target":intent["operation_intent"]["target"],
                "binding":binding, "validated":true, "returned_vendor":"returned-id"
            }});
            let association = json!({"association":{"target":{"vendor_machine":"returned-id"},"entry":"fixture"}});
            events.push(intent.clone());
            events.push(if receipt_first {
                receipt.clone()
            } else {
                association.clone()
            });
            let prefix = build(PASS, &events);
            let reopened = block_on(unlock(
                MemoryStorage::with_files(prefix.clone().into()),
                &Pbkdf2,
                LocalPassphrase::new(PASS.as_bytes().to_vec()),
            ))
            .unwrap();
            assert_eq!(
                reopened.dispatch().typed_calls[&call].state,
                tau_web::dispatch::CallState::Unresolved
            );
            assert_eq!(
                reopened.storage().files(),
                prefix,
                "legacy framing is read without rewriting"
            );
            events.push(if receipt_first {
                association.clone()
            } else {
                receipt.clone()
            });
            let files = build(PASS, &events);
            let opened = read(&files, PASS).unwrap();
            for ((_, plaintext), expected) in opened.records.iter().zip(&events) {
                assert_eq!(crate::journal::event(plaintext).unwrap(), *expected);
            }
            let reopened = block_on(unlock(
                MemoryStorage::with_files(files.clone().into()),
                &Pbkdf2,
                LocalPassphrase::new(PASS.as_bytes().to_vec()),
            ))
            .unwrap();
            assert!(matches!(
                reopened.dispatch().typed_calls[&call].state,
                tau_web::dispatch::CallState::ReceiptConfirmed {
                    association: Some(_),
                    ..
                }
            ));
            assert_eq!(
                reopened.dispatch().receipts[0].settled,
                if receipt_first { vec![] } else { vec![call] }
            );
            assert!(reopened.sessions().is_empty());
            assert_eq!(reopened.storage().files(), files);
            for (number, event) in [(call, intent), (call + 1, receipt), (call + 1, association)] {
                let mut bad = event;
                bad.as_object_mut().unwrap().values_mut().next().unwrap()["unknown"] = json!(true);
                assert!(check_event(number, &bad).is_err());
            }
        }
    }

    #[test]
    fn independent_reader_refuses_malformed_receipt_context_and_evidence_shapes() {
        let binding = json!({"operation":"restart","account":41,"signed_request":73});
        let receipt = json!({"operation_receipt":{"source":"browser_vendor_tls","call":1,
            "resource":{"entry":"fixture"},"target":{"entry":"fixture"},
            "binding":binding,"validated":true,"returned_vendor":null}});
        for (key, value) in [
            ("source", json!("adapter_read")),
            ("validated", json!("true")),
            ("call", json!(-1)),
            ("binding", json!(["restart", 41, 73])),
            ("returned_vendor", json!(7)),
        ] {
            let mut bad = receipt.clone();
            bad["operation_receipt"][key] = value;
            assert!(check_event(2, &bad).is_err(), "{key}");
        }
        let mut missing = receipt.clone();
        missing["operation_receipt"]
            .as_object_mut()
            .unwrap()
            .remove("returned_vendor");
        assert!(check_event(2, &missing).is_err());
        let mut intent = crate::typed_cases::intent(1, "reset");
        intent["operation_intent"]["receipt_binding"] = binding.clone();
        intent["operation_intent"]["approved"]["receipt_binding"] = binding;
        assert!(check_event(1, &intent).is_ok());
        intent["operation_intent"]["approved"]["receipt_binding"]["account"] = json!(42);
        assert!(check_event(1, &intent).is_err());
    }
}
