//! The non-secret server list (`farseed-servers-v1:`) and restoring a vault from the twelve words
//! and that list (`STA-17`'s Restore, `STA-22b`'s import checks).
//!
//! The list carries what re-deriving the keys and reconnecting needs, and nothing secret: the
//! seed identifier, the allocation metadata, and each saved server's connection, pin, allocation
//! index and class answer. Its `check` is an HMAC under a key only the seed gives
//! (`Seed::server_list_check`), so a list edited outside the vault is refused.
//!
//! Restore validates the words and the list before any file is written. It then writes every
//! record and the envelope last: until the envelope lands there is no store to unlock, so an
//! interrupted restore never opens as a store that allocates or as one holding another seed. A
//! restored store keeps `STA-22b`'s restriction: it reaches the listed servers and allocates
//! nothing new.

use super::*;
use crate::dispatch::ClassAnswer;
use crate::jobs::Elevation;
use crate::poc::targets::TargetRecord;
use std::collections::{BTreeMap, BTreeSet};

/// The stable prefix of an exported server-list code.
pub const PREFIX: &str = "farseed-servers-v1:";
/// The version of the signed payload. Only a list that names a certificate route or a rental needs the
/// later one, so a build that does not know them still reads every other list.
const VERSION: u32 = 1;
const CERTIFICATE_VERSION: u32 = 10;
/// The longest code read. A server is a few hundred bytes, so this is thousands of them.
const MAX_CODE: usize = 1 << 20;

/// Whether a listed server's identity is still usable. A retired one is a tombstone in the
/// allocation metadata; it is listed for the reader and never restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerState {
    Active,
    Retired,
}

/// One saved server: the non-secret fields of its target, its machine index and its class answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub machine: String,
    pub relay: String,
    pub profile: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub elevation: Elevation,
    pub pin: String,
    pub allocation_index: u32,
    pub audience: ClassAnswer,
    pub state: ServerState,
    /// Its pins' routes, installations and readings. Absent in a list from an earlier build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pins: Option<crate::pins::History>,
    /// The provider's id of a server paid from a prepaid balance (`STA-22b`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rental: Option<Rental>,
}

/// Which machine a listed server is at the provider that a prepaid balance paid for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rental {
    pub provider: RentalProvider,
    pub origin: String,
    pub vendor_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RentalProvider {
    Provisiond,
}

impl Rental {
    pub(super) fn valid(&self) -> bool {
        crate::poc::provisioning::provider_origin(&self.origin)
            .is_ok_and(|origin| origin == self.origin)
            && crate::poc::provisioning::provisiond::safe_id(&self.vendor_id)
    }
}

impl Server {
    pub(super) fn target(&self) -> TargetRecord {
        TargetRecord {
            machine: self.machine.clone(),
            relay: self.relay.clone(),
            profile: self.profile.clone(),
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            elevation: self.elevation,
            pin: self.pin.clone(),
        }
    }
}

/// The active servers another vault's list names, read strictly but without its check: only
/// that vault's words could verify it. A second device saves them under keys of its own.
pub(super) fn listed_servers(code: &str) -> Result<Vec<Server>, String> {
    let signed = decode(code.trim())?;
    let servers: Vec<Server> = signed
        .body
        .servers
        .into_iter()
        .filter(|server| {
            let history = server.host_pins.as_ref();
            server.state == ServerState::Active
                && history.is_none_or(|history| history.adoptable(&server.pin))
        })
        .collect();
    for server in &servers {
        server.target().validate().map_err(|_| INCONSISTENT)?;
    }
    if servers.is_empty() {
        return Err(NO_SERVERS.into());
    }
    Ok(servers)
}

/// What the check covers, serialized exactly as written here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u32,
    pub seed_id: String,
    pub allocation: Metadata,
    pub servers: Vec<Server>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    body: Body,
    check: String,
}

/// What a checked list restores: the metadata, and a target record per active server.
pub(super) struct Restorable {
    allocation: Metadata,
    targets: Vec<poc_targets::Record>,
}

pub const NO_LIST: &str = "A recovery phrase alone brings back no servers. Paste the server list you exported, or go back and create a new vault.";
pub const NOT_A_LIST: &str =
    "This is not a Farseed server list. Paste the whole code that starts with farseed-servers-v1:";
pub const OTHER_PHRASE: &str = "This server list belongs to a different recovery phrase. Use the words and the list from the same vault.";
pub const CHANGED: &str = "This server list was changed after it was exported, so it is not used. Paste an unedited copy, or export it again from the original phone.";
const NO_SERVERS: &str = "This server list has no server left to restore, so it would bring nothing back. Create a new vault instead.";
const INCONSISTENT: &str = "This server list does not agree with itself, so it is not used. Export it again from the original phone.";

/// The twelve words as a seed, or what is wrong with them in plain words. The strict import is
/// `Seed::import`'s (`STA-22a`); the page folds ASCII case and whitespace before it sends them.
fn import_words(words: &[u8]) -> Result<Seed, String> {
    let text = std::str::from_utf8(words).map_err(|_| "The words are not text.")?;
    Seed::import(text).map_err(|error| match error {
        crate::seed::ImportError::WordCount(found) => {
            format!("A recovery phrase has twelve words. You entered {found}.")
        }
        crate::seed::ImportError::UnknownWord { position } => {
            format!("Word {position} is not a recovery word. Check its spelling.")
        }
        crate::seed::ImportError::Checksum => "These are all recovery words, but at least one is wrong or out of order. Compare each word with your written copy.".into(),
    })
}

fn encode(seed: &Seed, body: Body) -> String {
    let check = seed.server_list_check(&serde_json::to_vec(&body).expect("a list serializes"));
    let signed = serde_json::to_vec(&Signed { body, check }).expect("a list serializes");
    format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(signed))
}

fn version(servers: &[Server]) -> u32 {
    let later = servers.iter().any(|server| {
        let pins = server.host_pins.as_ref();
        server.rental.is_some() || pins.is_some_and(crate::pins::History::has_certificate)
    });
    if later { CERTIFICATE_VERSION } else { VERSION }
}

/// Reads a code strictly: the prefix, unpadded base64url, and exactly the members written.
fn decode(code: &str) -> Result<Signed, String> {
    if code.is_empty() {
        return Err(NO_LIST.into());
    }
    let encoded = code.strip_prefix(PREFIX).ok_or(NOT_A_LIST)?;
    if code.len() > MAX_CODE {
        return Err(NOT_A_LIST.into());
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| NOT_A_LIST)?;
    let signed: Signed = serde_json::from_slice(&bytes).map_err(|_| NOT_A_LIST)?;
    if signed.body.version != version(&signed.body.servers) {
        return Err(NOT_A_LIST.into());
    }
    Ok(signed)
}

/// `STA-22b`'s import checks, before anything is written: the seed identifier, the check, the
/// metadata's own consistency, and every active server on a usable machine index of its own with
/// the vault's relay pass behind it.
fn checked(seed: &Seed, signed: Signed) -> Result<Restorable, String> {
    let Signed { body, check } = signed;
    let seed_id = seed.id();
    if body.seed_id != seed_id || body.allocation.seed() != seed_id {
        return Err(OTHER_PHRASE.into());
    }
    let expected = seed.server_list_check(&serde_json::to_vec(&body).expect("a list serializes"));
    // The tag is public and the list is not a secret: an ordinary comparison leaks nothing.
    if check != expected {
        return Err(CHANGED.into());
    }
    body.allocation
        .check_import(&seed_id)
        .map_err(|_| INCONSISTENT)?;
    let relay_identity = poc_targets::eligible_pass(&body.allocation).cloned();
    if let Some(pass) = &body.allocation.paid_pass {
        let id = &pass.identity;
        if Some(id) != relay_identity.as_ref()
            || !crate::poc::targets::paid_origin(&pass.relay_locator.url)
            || pass
                .approved_terms
                .as_ref()
                .is_some_and(|terms| !terms.valid())
            || hex::encode(
                seed.relay_key(id.derivation_version, id.index)
                    .map_err(|_| INCONSISTENT)?
                    .public_key(),
            ) != pass.public_key
        {
            return Err(INCONSISTENT.into());
        }
    }
    let machines: BTreeMap<_, _> = body
        .allocation
        .entries()
        .iter()
        .filter(|entry| entry.identity.seed == seed_id && entry.identity.family == Family::Machines)
        .map(|entry| (entry.identity.index, entry))
        .collect();
    let mut names = BTreeSet::new();
    let mut active_indices = BTreeSet::new();
    let mut targets = Vec::new();
    for server in &body.servers {
        let target = server.target();
        target.validate().map_err(|_| INCONSISTENT)?;
        if server.rental.as_ref().is_some_and(|rental| !rental.valid()) {
            return Err(INCONSISTENT.into());
        }
        if !names.insert(&server.machine) {
            return Err(INCONSISTENT.into());
        }
        let entry = machines.get(&server.allocation_index).ok_or(INCONSISTENT)?;
        let usable = matches!(
            entry.status,
            allocation::Status::Reserved | allocation::Status::Created
        );
        match server.state {
            ServerState::Retired if !usable => {}
            ServerState::Active if usable && active_indices.insert(server.allocation_index) => {
                if let Some(history) = &server.host_pins {
                    history.validate(&server.pin).map_err(|_| INCONSISTENT)?;
                }
                targets.push(poc_targets::Record::restored(
                    target,
                    entry.identity.clone(),
                    relay_identity.clone().ok_or(INCONSISTENT)?,
                    server.audience,
                    server.host_pins.clone(),
                    server.rental.clone(),
                ));
            }
            _ => return Err(INCONSISTENT.into()),
        }
    }
    if targets.is_empty() {
        return Err(NO_SERVERS.into());
    }
    Ok(Restorable {
        allocation: body.allocation,
        targets,
    })
}

impl<S: Storage> Store<S> {
    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(super) fn test_unpinned_restore(
        &self,
        endpoint: TargetRecord,
        index: u32,
    ) -> Result<bool, String> {
        let seed = self.seed().ok_or(INCONSISTENT)?;
        let server = Server {
            machine: endpoint.machine,
            relay: endpoint.relay,
            profile: endpoint.profile,
            host: endpoint.host,
            port: endpoint.port,
            user: endpoint.user,
            elevation: endpoint.elevation,
            pin: endpoint.pin,
            allocation_index: index,
            audience: ClassAnswer::NotSure,
            state: ServerState::Active,
            host_pins: None,
            rental: None,
        };
        let code = encode(
            seed,
            Body {
                version: VERSION,
                seed_id: seed.id(),
                allocation: self.allocation().export(),
                servers: vec![server],
            },
        );
        Ok(checked(seed, decode(&code)?).is_err() && listed_servers(&code).is_err())
    }

    /// The server list of this vault: its code, and the servers it lists by name. Nothing a held
    /// credential matches leaves in it.
    pub fn server_list(&self) -> Result<Value, String> {
        const UNAVAILABLE: &str = "The server list is unavailable right now. Try again.";
        let seed = self.seed().ok_or(UNAVAILABLE)?;
        let allocation = self.allocation();
        if seed.id() != allocation.seed() {
            return Err(UNAVAILABLE.into());
        }
        let servers: Vec<Server> = self
            .poc_targets
            .values()
            .map(|record| {
                let (target, enrolled, audience) = record.listed();
                // A rotated key is listed in place of the enrolled one, so a restore signs in
                // with the key the server holds.
                let active = self.active_identity(&target.machine);
                let identity = active.as_ref().unwrap_or(enrolled);
                let active = self
                    .check_bindable_identity(identity, "listed server")
                    .is_ok();
                // The list names a key of the set it carries. A withheld one may lack the saved key.
                let mut pin = &target.pin;
                let held_to = self.pins.model_pin(&target.machine).unwrap_or_default();
                if !held_to.contains(pin) {
                    pin = held_to.first().unwrap_or(pin);
                }
                Server {
                    machine: target.machine.clone(),
                    relay: target.relay.clone(),
                    profile: target.profile.clone(),
                    host: target.host.clone(),
                    port: target.port,
                    user: target.user.clone(),
                    elevation: target.elevation,
                    pin: pin.clone(),
                    allocation_index: identity.index,
                    audience,
                    state: if active {
                        ServerState::Active
                    } else {
                        ServerState::Retired
                    },
                    host_pins: self.pin_history(&target.machine),
                    rental: self.rental(&target.machine),
                }
            })
            .collect();
        let summary: Vec<Value> = servers
            .iter()
            .map(|server| {
                json!({"machine": server.machine, "host": server.host, "port": server.port,
                    "user": server.user, "state": server.state})
            })
            .collect();
        let body = Body {
            version: version(&servers),
            seed_id: seed.id(),
            allocation: allocation.export(),
            servers,
        };
        let value = serde_json::to_value(&body).map_err(|_| UNAVAILABLE)?;
        if !crate::poc::inference::safe(self, &value, &[])
            || self
                .check_output_bytes(value.to_string().as_bytes())
                .is_err()
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(json!({"code": encode(seed, body), "servers": summary}))
    }

    /// Writes a restored store's records: the imported seed, the restored metadata, the ceremony
    /// record the typed words earned, and each target. The caller writes the envelope afterwards.
    async fn write_restored(&mut self, seed: Seed, restorable: Restorable) -> Result<(), String> {
        assert_eq!(
            self.next, FIRST,
            "a restore only into a store with no record"
        );
        self.commit(&Event::Seed {
            mnemonic: seed.phrase().to_string(),
        })
        .await?;
        self.allocation = Some(Metadata::new(seed.id()));
        self.seed = Some(seed);
        self.record(allocation::Event::Restore(restorable.allocation))
            .await?;
        self.seed_backup(allocation::Completion::FullReentry)
            .await?;
        for record in restorable.targets {
            let number = self
                .commit(&Event::PocRestoredTarget(record.clone()))
                .await?;
            self.replay_restored_target(number, &record)?;
        }
        Ok(())
    }
}

/// Restores a store where there is none, from the twelve words and the exported server list.
/// A wrong word, a foreign or edited list or a seed with no list is `Failure::Input`, and nothing
/// was written. Storage that fails part-way is `Failure::Refused`, with no envelope written.
pub async fn restore<S: Storage>(
    storage: S,
    kdf: &impl Kdf,
    passphrase: LocalPassphrase,
    words: Zeroizing<Vec<u8>>,
    list: &str,
) -> Result<Store<S>, Failure> {
    std::str::from_utf8(&passphrase.0)
        .map_err(|_| Failure::Input("The passphrase is not UTF-8.".into()))?;
    let seed = import_words(&words).map_err(Failure::Input)?;
    let restorable = decode(list)
        .and_then(|signed| checked(&seed, signed))
        .map_err(Failure::Input)?;
    match probe(&storage).await {
        Ok(Found::NoStore) => {}
        Ok(Found::Envelope) => return Err(Failure::Refused("a store already exists".into())),
        Err(e) => return Err(Failure::Refused(e)),
    }
    let (key, id, envelope) = new_envelope(kdf, passphrase).await?;
    let mut store = Store::new(storage, key, id);
    let write = async {
        store.write_restored(seed, restorable).await?;
        store.storage.write(STAGING, &envelope).await?;
        store.storage.rename(STAGING, ENVELOPE).await
    };
    if let Err(error) = write.await {
        let why = match probe(&store.storage).await {
            Err(why) if why == MISSING_ENVELOPE => why,
            _ => error,
        };
        return Err(Failure::Refused(why));
    }
    Ok(store)
}

impl<S: Storage + Clone, K: Kdf> Local<S, K> {
    /// Restores a vault from its twelve words and server list, only where there is no store.
    pub async fn restore(
        &mut self,
        passphrase: LocalPassphrase,
        words: Zeroizing<Vec<u8>>,
        list: &str,
    ) -> Value {
        if !matches!(self.state, State::NoStore) {
            return self.report(Some("a store is restored only where there is none"));
        }
        match restore(self.storage.clone(), &self.kdf, passphrase, words, list).await {
            Ok(mut store) => {
                self.restore_deployment(&mut store);
                self.state = State::Unlocked(Box::new(store));
            }
            Err(Failure::Input(why)) => return self.report(Some(&why)),
            Err(Failure::Refused(why)) => self.state = State::Refused(why),
        }
        self.report(None)
    }

    /// The unlocked vault's server list, or why it is not given.
    pub fn server_list(&mut self) -> Value {
        if let Some(why) = self.dispatch_refusal() {
            return json!({"refused": why});
        }
        match self.store().expect("unlocked").server_list() {
            Ok(list) => list,
            Err(why) => json!({"refused": why}),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
