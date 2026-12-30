//! The session journal version is independent of the local encryption envelope.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal<E> {
    pub journal_version: u64,
    pub event: E,
}

/// The journal version of every record a 1.0 build can read. 5 is the 1.0 format
/// (`docs/upgrade.md`): version 4 plus the operator key record.
pub(super) const JOURNAL_VERSION: u64 = 5;

/// The newest journal version this build writes and reads. 6 adds the records 1.0 cannot read
/// ([`version_of`]). Only those records are written as 6, so a vault that never uses them stays
/// readable by 1.0, and 1.0 refuses one that does, unchanged. 7 does the same for the records a
/// build that reads 6 cannot read: T3 Code as a tool, its connection, and approved requirements that
/// a new tool adds to.
/// 8 carries certificate pin provenance and provisiond mutation records.
pub(super) const NEWEST_JOURNAL_VERSION: u64 = 8;
const T3_JOURNAL_VERSION: u64 = 7;
const LATER_THAN_1_0: u64 = 6;

/// A vault from a later format is refused before anything is written (`docs/upgrade.md`).
pub(crate) const NEWER: &str = "This vault was saved by a newer version of Farseed, so this \
version did not open it. Open it with that version or a later one.";

/// The oldest journal version that can carry `event`. 1.0 has no record or member for a relay pass
/// purchase or renewal, an unpaid-order stop, a rental approval's profile revision, a class held by
/// the harness default, the allocation's create intent and failure proof, a contact mapping, a
/// deletion, a host-pin observation, or the standard setup; and it refuses a restored target
/// under a later profile revision than its own.
fn version_of(event: &Event) -> u64 {
    if matches!(
        event,
        Event::HostCertificate(_)
            | Event::Provisiond(_)
            | Event::ProvisiondAccount(_)
            | Event::ProvisiondBalanceObserved(_)
            | Event::ProvisiondMint(_)
            | Event::ProvisiondRecoverySaved(_)
            | Event::ProvisiondPurchase(_)
    ) || matches!(event, Event::PocRestoredTarget(target) if target.needs_certificate_journal())
    {
        return NEWEST_JOURNAL_VERSION;
    }
    if needs_7(event) {
        return T3_JOURNAL_VERSION;
    }
    let later = match event {
        Event::PaidPass(_)
        | Event::ContactMapping(_)
        | Event::MachineDeleted { .. }
        | Event::HostPin(_) => true,
        Event::Procurement(provisioning::Record::Approved(purchase)) => {
            purchase.needs_newer_journal()
        }
        Event::Procurement(provisioning::Record::PurchaseStopped(stopped)) => {
            stopped.stage == provisioning::StopStage::UnpaidOrder
        }
        Event::Allocation(event) => match event {
            allocation::Event::PurchasePass(_)
            | allocation::Event::CreateIntent(_)
            | allocation::Event::FailUnsent(_) => true,
            allocation::Event::Restore(metadata) => metadata.needs_newer_journal(),
            _ => false,
        },
        Event::Setup(crate::dispatch::SetupRecord::Approval(approval)) => approval.class_default,
        // Its fixed steps and the AI's help with one always follow this goal in the journal.
        Event::Goal(goal) => goal.template.as_deref() == Some(crate::poc::standard_setup::ID),
        Event::PocTarget(target) => target.needs_newer_journal(false),
        Event::PocRestoredTarget(target) => target.needs_newer_journal(true),
        _ => false,
    };
    if later {
        LATER_THAN_1_0
    } else {
        JOURNAL_VERSION
    }
}

fn needs_7(event: &Event) -> bool {
    match event {
        Event::Goal(goal) => crate::poc::standard_setup::newer_options(goal.options.as_ref()),
        Event::Poc(poc::Record::Change { change, .. }) => {
            matches!(change, poc::Change::ProposeAddition { .. })
        }
        // A restore point, a log read or a listing names T3 Code only by its id.
        Event::Utility(record) => {
            matches!(
                record,
                utility::Record::Open {
                    plan: utility::Plan::Connect { .. },
                    ..
                }
            ) || serde_json::to_string(record).is_ok_and(|text| {
                text.contains(&format!("\"{}\"", crate::poc::standard_setup::T3CODE))
            })
        }
        _ => false,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) fn journal<E>(event: E) -> Journal<E> {
    Journal {
        journal_version: JOURNAL_VERSION,
        event,
    }
}

/// The wrapper a record is written in: the oldest journal version that can carry its event.
pub(super) fn versioned(event: &Event) -> Journal<&Event> {
    Journal {
        journal_version: version_of(event),
        event,
    }
}

#[cfg(any(all(test, not(target_arch = "wasm32")), feature = "tracer"))]
thread_local! {
    static READER_NEWEST: std::cell::Cell<u64> = const { std::cell::Cell::new(NEWEST_JOURNAL_VERSION) };
}

/// Runs `f` as a build whose newest readable journal version is `newest`, such as 1.0's 5.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) fn as_reader_of<T>(newest: u64, f: impl FnOnce() -> T) -> T {
    READER_NEWEST.with(|cell| cell.set(newest));
    let result = f();
    READER_NEWEST.with(|cell| cell.set(NEWEST_JOURNAL_VERSION));
    result
}

/// Makes this worker of the tracer build a reader of journal versions up to `newest`, so a browser
/// check can open its real files as 1.0.0 does.
#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn test_journal_reader(newest: u32) {
    READER_NEWEST.with(|cell| cell.set(newest.into()));
}

fn newest_readable() -> u64 {
    #[cfg(any(all(test, not(target_arch = "wasm32")), feature = "tracer"))]
    {
        READER_NEWEST.with(std::cell::Cell::get)
    }
    #[cfg(not(any(all(test, not(target_arch = "wasm32")), feature = "tracer")))]
    {
        NEWEST_JOURNAL_VERSION
    }
}

type PublicBytes<'a> = (Zeroizing<Vec<u8>>, Vec<&'a [u8]>);

/// Keep the actual serializer's framing and public bytes; exempt only custody string contents.
/// This examines our own serialization, never decodes output or reconstructs its field order.
pub(super) fn public_bytes<'a>(event: &'a Event, bytes: &[u8]) -> Result<PublicBytes<'a>, String> {
    let fields: Vec<(&str, &str)> = match event {
        Event::Seed { mnemonic } => vec![("mnemonic", mnemonic)],
        Event::InferenceAccount { credential } | Event::OperatorKey { credential } => {
            vec![("credential", credential)]
        }
        Event::PocCreditAccount(account) => vec![
            ("credit_id", &account.credit_id.0),
            ("default_key", &account.default_key.0),
        ],
        Event::PocProviderAccount(account) => vec![("key", &account.key.0)],
        Event::ProvisiondAccount(account) => {
            vec![("spending_token", account.spending_token.text())]
        }
        Event::Procurement(provisioning::Record::EmailEntered { email }) => {
            vec![("email", email)]
        }
        Event::PocAiKey(ai_keys::Record::Held { key, .. }) => vec![("key", &key.0)],
        _ => Vec::new(),
    };
    let mut ranges = Vec::new();
    for (field, value) in &fields {
        let prefix = format!("\"{field}\":");
        let token = Zeroizing::new(serde_json::to_vec(value).expect("a custody string serializes"));
        let start = bytes
            .windows(prefix.len())
            .position(|w| w == prefix.as_bytes())
            .map(|start| start + prefix.len())
            .ok_or(crate::poc::wait::JOURNAL_REFUSED)?;
        if bytes.get(start..start + token.len()) != Some(token.as_slice()) {
            return Err(crate::poc::wait::JOURNAL_REFUSED.into());
        }
        // Preserve the value's quote delimiters, field name and all surrounding framing.
        ranges.push(start + 1..start + token.len() - 1);
    }
    let mut public = Zeroizing::new(bytes.to_vec());
    ranges.sort_unstable_by_key(|range| range.start);
    for range in ranges.into_iter().rev() {
        public.drain(range);
    }
    Ok((
        public,
        fields
            .into_iter()
            .map(|(_, value)| value.as_bytes())
            .collect(),
    ))
}

const UNCHANGED: &str = "Data was left unchanged. Clearing site data permanently deletes the store, including its seed record.";

pub(super) fn refusal(why: String) -> String {
    if why.contains(UNCHANGED) {
        why
    } else {
        format!("{why}. {UNCHANGED}")
    }
}

// Only inspect the version here. The typed closed wrapper and event decoder below establish
// validity; this probe supplies distinct diagnostics without retaining plaintext values.
struct Version(Option<u64>);
impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Probe;
        impl<'de> serde::de::Visitor<'de> for Probe {
            type Value = Version;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("journal object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Version, A::Error> {
                let mut event_seen = false;
                let mut version = None;
                while let Some(mut key) = map.next_key::<String>()? {
                    let is_version = key == "journal_version";
                    let is_event = key == "event";
                    key.zeroize();
                    if is_version {
                        if version.is_some() {
                            return Err(serde::de::Error::custom("duplicate journal member"));
                        }
                        version = Some(map.next_value::<u64>()?);
                    } else {
                        if is_event && std::mem::replace(&mut event_seen, true) {
                            return Err(serde::de::Error::custom("duplicate journal member"));
                        }
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(Version(version))
            }
        }
        d.deserialize_map(Probe)
    }
}

// Typed event fields may contain maps or arbitrary structured evidence. Check decoded member
// uniqueness there too, without creating a generic value that could discard duplicates.
struct Unique;
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("journal value")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_string<E: serde::de::Error>(self, mut text: String) -> Result<Unique, E> {
                text.zeroize();
                Ok(Unique)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Unique, A::Error> {
                while seq.next_element::<Unique>()?.is_some() {}
                Ok(Unique)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Unique, A::Error> {
                struct Keys(std::collections::BTreeSet<String>);
                impl Drop for Keys {
                    fn drop(&mut self) {
                        while let Some(mut key) = self.0.pop_first() {
                            key.zeroize();
                        }
                    }
                }
                let mut keys = Keys(Default::default());
                while let Some(mut key) = map.next_key::<String>()? {
                    if keys.0.contains(&key) {
                        key.zeroize();
                        return Err(serde::de::Error::custom("duplicate journal member"));
                    }
                    keys.0.insert(key);
                    map.next_value::<Unique>()?;
                }
                Ok(Unique)
            }
        }
        d.deserialize_any(Read)
    }
}

pub(super) fn check_unique_json(bytes: &[u8]) -> Option<()> {
    serde_json::from_slice::<Unique>(bytes).ok().map(drop)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Event, String> {
    let version: Version = serde_json::from_slice(bytes)
        .map_err(|_| format!("journal decoding failed. {UNCHANGED}"))?;
    match version.0 {
        None | Some(1 | 3) => {
            return Err(format!("unsupported earlier journal format. {UNCHANGED}"));
        }
        Some(version) if version > newest_readable() => {
            return Err(format!("{NEWER} {UNCHANGED}"));
        }
        Some(
            2 | 4 | JOURNAL_VERSION | LATER_THAN_1_0 | T3_JOURNAL_VERSION | NEWEST_JOURNAL_VERSION,
        ) => (),
        Some(_) => return Err(format!("unknown journal version. {UNCHANGED}")),
    }
    let _: Unique = serde_json::from_slice(bytes)
        .map_err(|_| format!("journal decoding failed. {UNCHANGED}"))?;
    let wrapper: Journal<Event> = serde_json::from_slice(bytes)
        .map_err(|_| format!("journal decoding failed. {UNCHANGED}"))?;
    // Format 6 brought this record, so an earlier wrapper never held one.
    if matches!(wrapper.event, Event::HostPin(_)) && version.0 < Some(LATER_THAN_1_0) {
        return Err(format!("journal decoding failed. {UNCHANGED}"));
    }
    if version_of(&wrapper.event) == NEWEST_JOURNAL_VERSION
        && version.0 != Some(NEWEST_JOURNAL_VERSION)
    {
        return Err(format!("journal decoding failed. {UNCHANGED}"));
    }
    Ok(wrapper.event)
}
