//! Which host keys each machine is held to, and what a handshake that presents one comes to.
//!
//! Every decision about a machine a provider or this app manages is `TauWeb.Pins`, extracted
//! (`tau_web_lean::pins`), and its knowledge changes only through its own `step`. This module gives
//! the model's symbolic ordinals their names: a machine is its approved identity, a fingerprint is
//! its `SHA256:` text, and a seal's author is the machine whose planted sender key (role 1 of the
//! seed) it is. The ordinals live in memory and are rebuilt with the journal, which holds names.
//!
//! The model has no operator source. A server its operator paired is held to the one fingerprint
//! they compared, in a record of its own beside the model, until the model first manages it.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tau_web_lean::pins as lean;
pub use tau_web_lean::pins::{Check, Halt, Params, Pin, Source, System};

use crate::allocation::Identity;

/// What a published or introduced set is held for: one rescue boot, or the installed system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Per {
    Boot(u64),
    Machine,
}

/// One observation about a machine's host keys. Fingerprint sets keep their published order:
/// Ed25519, RSA, ECDSA. The journal holds it as one flat record, whose optional members are exactly
/// those its kind has: a rescue boot is written as `boot`, and a set without one is the installed
/// system's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub enum Event {
    /// A dispatched reset into one of the machine's two systems.
    Reset { machine: String, into: System },
    /// A read of the vendor's rescue host keys; `None` while the field is empty.
    RescueLast {
        machine: String,
        keys: Option<Vec<String>>,
    },
    /// The installed keys the install job read before it unmounted the target.
    ReadyToReset { machine: String, keys: Vec<String> },
    /// A first-boot introduction, with its seal's authenticated author in lowercase hex.
    Attest {
        machine: String,
        per: Per,
        keys: Vec<String>,
        author: String,
    },
    /// The host keys a rental's status published.
    Published {
        machine: String,
        per: Per,
        keys: Vec<String>,
    },
    /// A dispatched destructive reinstall.
    Reinstall { machine: String },
    /// A restore of an already admitted published pin.
    Restore { machine: String },
    /// A verification read of a restored pin; `None` is a transport failure.
    Verify {
        machine: String,
        keys: Option<Vec<String>>,
        authorized: bool,
    },
    /// Host keys named in model text. Admits nothing.
    Claim {
        machine: String,
        per: Per,
        keys: Vec<String>,
    },
    /// A handshake that presented `key`.
    Connect {
        machine: String,
        system: System,
        key: String,
    },
}

impl Event {
    pub fn machine(&self) -> &str {
        match self {
            Event::Reset { machine, .. }
            | Event::RescueLast { machine, .. }
            | Event::ReadyToReset { machine, .. }
            | Event::Attest { machine, .. }
            | Event::Published { machine, .. }
            | Event::Reinstall { machine }
            | Event::Restore { machine }
            | Event::Verify { machine, .. }
            | Event::Claim { machine, .. }
            | Event::Connect { machine, .. } => machine,
        }
    }

    fn keys(&self) -> &[String] {
        match self {
            Event::RescueLast { keys, .. } | Event::Verify { keys, .. } => {
                keys.as_deref().unwrap_or_default()
            }
            Event::ReadyToReset { keys, .. }
            | Event::Attest { keys, .. }
            | Event::Published { keys, .. }
            | Event::Claim { keys, .. } => keys,
            Event::Connect { key, .. } => std::slice::from_ref(key),
            Event::Reset { .. } | Event::Reinstall { .. } | Event::Restore { .. } => &[],
        }
    }

    /// Every fingerprint is a canonical `SHA256:` text, and an author is a lowercase hex key.
    pub fn validate(&self) -> Result<(), String> {
        if !self
            .keys()
            .iter()
            .all(|key| crate::poc::devices::valid_fingerprint(key))
        {
            return Err("invalid host pin; use a canonical SHA256 fingerprint".into());
        }
        if let Event::Attest { author, .. } = self
            && (author.len() != 64
                || !author
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err("invalid introduction author".into());
        }
        Ok(())
    }
}

fn object(members: Vec<(&str, Value)>) -> Value {
    let mut object = serde_json::Map::new();
    for (name, value) in members {
        object.insert(name.into(), value);
    }
    object.into()
}

fn texts(value: &Value) -> Option<Vec<String>> {
    let mut texts = Vec::new();
    for text in value.as_array()? {
        texts.push(text.as_str()?.to_string());
    }
    Some(texts)
}

impl From<Event> for Value {
    fn from(event: Event) -> Value {
        let (mut per, mut by, mut allowed) = (Per::Machine, None, None);
        let (seen, machine, keys) = match event {
            Event::Reset { machine, into } => match into {
                System::Rescue => ("reset_rescue", machine, None),
                System::Installed => ("reset_installed", machine, None),
            },
            Event::RescueLast { machine, keys } => ("rescue_last", machine, keys),
            Event::ReadyToReset { machine, keys } => ("ready_to_reset", machine, Some(keys)),
            Event::Attest {
                machine,
                per: held,
                keys,
                author,
            } => {
                (per, by) = (held, Some(author));
                ("attest", machine, Some(keys))
            }
            Event::Published {
                machine,
                per: held,
                keys,
            } => {
                per = held;
                ("published", machine, Some(keys))
            }
            Event::Reinstall { machine } => ("reinstall", machine, None),
            Event::Restore { machine } => ("restore", machine, None),
            Event::Verify {
                machine,
                keys,
                authorized,
            } => {
                allowed = Some(authorized);
                ("verify", machine, keys)
            }
            Event::Claim {
                machine,
                per: held,
                keys,
            } => {
                per = held;
                ("claim", machine, Some(keys))
            }
            Event::Connect {
                machine,
                system,
                key,
            } => {
                let seen = match system {
                    System::Rescue => "connect_rescue",
                    System::Installed => "connect_installed",
                };
                (seen, machine, Some(vec![key]))
            }
        };
        let mut members = vec![("seen", seen.into()), ("machine", machine.into())];
        if let Some(keys) = keys {
            members.push(("keys", keys.into()));
        }
        if let Per::Boot(boot) = per {
            members.push(("boot", boot.into()));
        }
        if let Some(author) = by {
            members.push(("author", author.into()));
        }
        if let Some(authorized) = allowed {
            members.push(("authorized", authorized.into()));
        }
        object(members)
    }
}

impl TryFrom<Value> for Event {
    type Error = &'static str;

    fn try_from(record: Value) -> Result<Event, Self::Error> {
        let text = |name: &str| record[name].as_str().unwrap_or_default().to_string();
        let machine = text("machine");
        let per = record["boot"].as_u64().map_or(Per::Machine, Per::Boot);
        let named = texts(&record["keys"]);
        let keys = named.clone().unwrap_or_default();
        let into = |seen: &str| match seen.ends_with("rescue") {
            true => System::Rescue,
            false => System::Installed,
        };
        let event = match text("seen").as_str() {
            seen @ ("reset_rescue" | "reset_installed") => Event::Reset {
                machine,
                into: into(seen),
            },
            "rescue_last" => Event::RescueLast {
                machine,
                keys: named,
            },
            "ready_to_reset" => Event::ReadyToReset { machine, keys },
            "attest" => Event::Attest {
                machine,
                per,
                keys,
                author: text("author"),
            },
            "published" => Event::Published { machine, per, keys },
            "reinstall" => Event::Reinstall { machine },
            "restore" => Event::Restore { machine },
            "verify" => Event::Verify {
                machine,
                keys: named,
                authorized: record["authorized"] == true,
            },
            "claim" => Event::Claim { machine, per, keys },
            seen => Event::Connect {
                machine,
                system: into(seen),
                key: keys.first().cloned().unwrap_or_default(),
            },
        };
        // Written back, it is the same record: it has every member of its kind and no other.
        let same = Value::from(event.clone()) == record;
        same.then_some(event)
            .ok_or("a host-pin record does not fit its kind")
    }
}

/// How an installed-system pin was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// The operator read it on the server and confirmed it here.
    Operator,
    /// From a server list that did not say.
    Unrecorded,
    ReadyToReset,
    Attest,
    AttestCertificate,
    LnvpsRetrieve,
}

const ROUTES: [(Route, &str); 6] = [
    (Route::Operator, "operator"),
    (Route::Unrecorded, "unrecorded"),
    (Route::ReadyToReset, "ready_to_reset"),
    (Route::Attest, "attest"),
    (Route::AttestCertificate, "attest_certificate"),
    (Route::LnvpsRetrieve, "lnvps_retrieve"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPin {
    pub route: Route,
    pub keys: Vec<String>,
    /// The installation it was pinned in, zero for an operator's. Only the current one's newest is
    /// active.
    pub installation: u64,
}

/// The provider's own name for a rental, which a verification read asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vendor {
    #[serde(
        default = "crate::poc::provisioning::Vendor::legacy_lnvps",
        skip_serializing_if = "crate::poc::provisioning::Vendor::is_lnvps"
    )]
    pub provider: crate::poc::provisioning::Vendor,
    pub origin: String,
    pub vm_id: crate::poc::provisioning::ProviderId,
}

/// A machine's installed-system pins as a server list and a restored target carry them
/// (`STA-16`). Every list is newest first, and the operator's pins come after the model's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub struct History {
    pub installation: u64,
    pub pins: Vec<HeldPin>,
    /// The provider's recorded readings, grouped by installation.
    pub observations: Vec<Vec<Vec<String>>>,
    /// Whether the model or a provider ever managed the machine, which no pairing replaces.
    pub managed: bool,
    pub vendor: Option<Vendor>,
}

impl From<History> for Value {
    fn from(history: History) -> Value {
        let mut pins = Vec::new();
        for pin in history.pins {
            let route = ROUTES.iter().find(|(named, _)| *named == pin.route);
            pins.push(object(vec![
                ("route", route.expect("every route is named").1.into()),
                ("keys", pin.keys.into()),
                ("installation", pin.installation.into()),
            ]));
        }
        let mut observations = Vec::new();
        for group in history.observations {
            let mut readings = Vec::new();
            for keys in group {
                readings.push(keys.into());
            }
            observations.push(Value::Array(readings));
        }
        object(vec![
            ("installation", history.installation.into()),
            ("pins", Value::Array(pins)),
            ("observations", Value::Array(observations)),
            ("managed", history.managed.into()),
            (
                "vendor",
                serde_json::to_value(history.vendor).expect("serializable rental identity"),
            ),
        ])
    }
}

impl TryFrom<Value> for History {
    type Error = &'static str;

    fn try_from(mut value: Value) -> Result<History, Self::Error> {
        fn list<T>(value: &Value, read: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
            value.as_array()?.iter().map(read).collect()
        }
        let read = || {
            Some(History {
                installation: value["installation"].as_u64()?,
                pins: list(&value["pins"], |pin| {
                    let route = ROUTES.iter().find(|(_, name)| pin["route"] == *name)?;
                    Some(HeldPin {
                        route: route.0,
                        keys: texts(&pin["keys"])?,
                        installation: pin["installation"].as_u64()?,
                    })
                })?,
                observations: list(&value["observations"], |group| list(group, texts))?,
                managed: value["managed"].as_bool()?,
                vendor: match &value["vendor"] {
                    Value::Null => None,
                    vendor => {
                        vendor.as_object()?;
                        let rental: Vendor = serde_json::from_value(vendor.clone()).ok()?;
                        if rental.provider.is_lnvps()
                            && !matches!(
                                rental.vm_id,
                                crate::poc::provisioning::ProviderId::Number(_)
                            )
                        {
                            return None;
                        }
                        Some(rental)
                    }
                },
            })
        };
        // Written back, it is the same value: no member is missing, unknown or passed over.
        let history = read();
        if let Some(vendor) = history.as_ref().and_then(|entry| entry.vendor.as_ref()) {
            value["vendor"] = serde_json::to_value(vendor).expect("serializable rental identity");
        }
        history
            .filter(|history| Value::from(history.clone()) == value)
            .ok_or("a host-pin history is not one this build reads")
    }
}

impl History {
    pub(crate) fn has_certificate(&self) -> bool {
        self.pins
            .iter()
            .any(|pin| pin.route == Route::AttestCertificate)
    }

    fn active(&self) -> Option<&HeldPin> {
        self.pins
            .first()
            .filter(|pin| pin.installation == self.installation)
    }

    /// Whether another vault may take `pin` from this list on its operator's word: it is the
    /// server's active pin, and no reading of its provider contradicts it.
    pub fn adoptable(&self, pin: &str) -> bool {
        self.active().is_some_and(|active| {
            let known = |key: &String| active.keys.contains(key);
            let current = self.observations.first();
            active.keys.iter().any(|key| key == pin)
                && (active.route != Route::LnvpsRetrieve
                    || current.is_none_or(|group| group.iter().all(|keys| keys.iter().all(known))))
        })
    }

    /// Whether a book could have written this, for a server saved with `pin`.
    pub fn validate(&self, pin: &str) -> Result<(), String> {
        let restored = Book::default().restored("server", &nobody(), pin, Some(self));
        restored.map(drop)
    }
}

impl Route {
    /// Whether the pin is the operator's record, and none of the model's.
    fn paired(self) -> bool {
        matches!(self, Route::Operator | Route::Unrecorded)
    }
}

/// The identity of a machine outside any vault.
fn nobody() -> Identity {
    Identity {
        seed: String::new(),
        derivation_version: 0,
        family: crate::allocation::Family::Machines,
        index: 0,
    }
}

/// Why a saved server may not be contacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Restored, or handed over by an earlier build on less than its set, and its provider has not
    /// confirmed its keys since (`STA-16`).
    Unverified,
    /// Restored, and its provider published other keys since.
    Contradicted,
    /// Reinstalled since its pin was read.
    Retired,
    /// Its provider has not published a complete set yet.
    Unpublished,
}

/// What a callback that no longer holds may still say of a key: that it is not the pin. A reset's
/// confirmation is reported only once `Store::check_host_key` has recorded it.
pub fn while_stale(checked: Result<(), Halt>) -> Option<Halt> {
    checked.err().filter(|halt| *halt != Halt::ConfirmsReset)
}

/// The host-key algorithms a connection offers: the ones the browser build can verify. A rental's
/// published set still needs its RSA key, which no connection here negotiates (ADR-0024).
pub const HOST_KEY_ALGORITHMS: [&str; 2] = ["ssh-ed25519", "ecdsa-sha2-nistp256"];

/// A status is one reading. Of three key families one without a conflict has at most three keys, or
/// four where the last is repeated so that it is no complete set. From this length on it showed two
/// different keys of one family, which no later complete set can hold.
pub const CONFLICT: usize = 5;

/// The one fingerprint an operator compared on a server.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Paired {
    entry: u64,
    key: u64,
    route: Route,
}

/// Everything known about the machines' host keys.
#[derive(Clone)]
pub struct Book {
    /// A machine's ordinal is its position. A name approved again under another identity is
    /// another machine.
    machines: Vec<(String, Identity)>,
    /// A fingerprint's ordinal is its position.
    keys: Vec<String>,
    /// The operators' pins, newest first. A machine's newest is what it is held to, and only while
    /// nothing reinstalled it; the ones before are keys it once had.
    paired: Vec<Paired>,
    /// The machines an event of the model's ever changed. No pairing changes how one is held.
    managed: Vec<u64>,
    // CHN-R5a is outside the companion. These marks preserve the actual pin provenance.
    certified: Vec<(u64, u64)>,
    /// Only [`Book::step`] and [`Book::restarted`] change it, through the model's own `step`.
    knowledge: lean::Knowledge,
}

impl Default for Book {
    fn default() -> Self {
        Book {
            machines: Vec::new(),
            keys: Vec::new(),
            paired: Vec::new(),
            managed: Vec::new(),
            certified: Vec::new(),
            knowledge: lean::init(),
        }
    }
}

const UNKNOWN: &str = "a host pin names no approved machine";

impl Book {
    /// Gives `machine` its ordinal under `identity`.
    pub fn enroll(&mut self, machine: &str, identity: &Identity) -> u64 {
        let named = self.machines.iter().rposition(|(name, _)| name == machine);
        match named {
            Some(at) if self.machines[at].1 == *identity => at as u64,
            _ => {
                self.machines.push((machine.into(), identity.clone()));
                self.machines.len() as u64 - 1
            }
        }
    }

    /// A copy to change, in which `machine` has its ordinal.
    fn with(&self, machine: &str, identity: &Identity) -> (Book, u64) {
        let mut next = self.clone();
        let entry = next.enroll(machine, identity);
        (next, entry)
    }

    fn entry(&self, machine: &str) -> Result<u64, String> {
        self.machines
            .iter()
            .rposition(|(name, _)| name == machine)
            .map(|at| at as u64)
            .ok_or_else(|| UNKNOWN.into())
    }

    fn key(&mut self, fingerprint: &str) -> u64 {
        let known = self.keys.iter().position(|known| known == fingerprint);
        known.unwrap_or_else(|| {
            self.keys.push(fingerprint.into());
            self.keys.len() - 1
        }) as u64
    }

    fn set(&mut self, fingerprints: &[String]) -> Vec<u64> {
        let mut set = Vec::with_capacity(fingerprints.len());
        for fingerprint in fingerprints {
            set.push(self.key(fingerprint));
        }
        set
    }

    /// A seal's author as a sender: the machine it was planted for, or nobody's. Machine ordinals
    /// count up from zero, so the largest ordinal is never one of them.
    fn sender(&self, author: &str, planted: &dyn Fn(&Identity) -> Option<String>) -> u64 {
        self.machines
            .iter()
            .position(|(_, identity)| planted(identity).as_deref() == Some(author))
            .map_or(u64::MAX, |at| at as u64)
    }

    /// The operator's pin `entry` is held to: its newest, until a reinstall ends it.
    fn operator_key(&self, entry: u64) -> Option<u64> {
        let newest = self.paired.iter().find(|held| held.entry == entry)?;
        (self.installation(entry) == 0).then_some(newest.key)
    }

    /// The model's own step, and the only one its knowledge takes. The model holds nothing of an
    /// operator's pin, so its first-contact and freshness rules are kept for it here: no installed
    /// pin joins an active one or repeats an earlier one.
    fn apply(&mut self, p: Params, entry: u64, event: lean::Event) {
        let own = self.operator_key(entry);
        let barred = |keys: &[u64]| {
            let mut paired = self.paired.iter().filter(|held| held.entry == entry);
            own.is_some() || paired.any(|held| keys.contains(&held.key))
        };
        match &event {
            lean::Event::ReadyToReset { keys, .. } if barred(keys) => {
                return self.manage(entry);
            }
            lean::Event::Attest {
                per: lean::Per::Machine,
                keys,
                author,
                durable,
                ..
            } if barred(keys) => {
                if *durable && *author == entry {
                    self.manage(entry);
                }
                return;
            }
            // One key is never a complete set, so each is remembered and none is pinned.
            lean::Event::Published {
                per: per @ lean::Per::Machine,
                keys,
                ..
            } if keys.len() > 1 && barred(keys) => {
                for key in keys {
                    let (per, keys) = (*per, vec![*key]);
                    self.apply(p, entry, lean::Event::Published { entry, per, keys });
                }
                return;
            }
            // This handshake is checked against the operator's pin, which is not the model's.
            lean::Event::Connect {
                system: System::Installed,
                ..
            } if own.is_some() => return,
            _ => (),
        }
        let said = matches!(
            event,
            lean::Event::Connect { .. } | lean::Event::Claim { .. }
        );
        let next = lean::step(p, &self.knowledge, &event);
        if !said && next != self.knowledge {
            self.manage(entry);
        }
        self.knowledge = next;
    }

    /// The knowledge after `event` under `p`. `durable` is the outcome of the append that carries
    /// it, and `planted` gives a machine's planted sender key in lowercase hex.
    pub fn step(
        &self,
        p: Params,
        event: &Event,
        durable: bool,
        planted: &dyn Fn(&Identity) -> Option<String>,
    ) -> Result<Book, String> {
        event.validate()?;
        let entry = self.entry(event.machine())?;
        let mut next = self.clone();
        let held = |per: &Per| match per {
            Per::Boot(boot) => lean::Per::Boot(*boot),
            Per::Machine => lean::Per::Machine,
        };
        let event = match event {
            Event::Reset { into, .. } => lean::Event::Reset { entry, into: *into },
            Event::RescueLast { keys, .. } => lean::Event::RescueLast {
                entry,
                keys: keys.as_deref().map(|keys| next.set(keys)),
            },
            Event::ReadyToReset { keys, .. } => lean::Event::ReadyToReset {
                entry,
                keys: next.set(keys),
            },
            Event::Attest {
                per, keys, author, ..
            } => lean::Event::Attest {
                entry,
                per: held(per),
                keys: next.set(keys),
                author: self.sender(author, planted),
                durable,
            },
            Event::Published { per, keys, .. } => lean::Event::Published {
                entry,
                per: held(per),
                keys: next.set(keys),
            },
            Event::Reinstall { .. } => lean::Event::Reinstall { entry },
            Event::Restore { .. } => lean::Event::Restore { entry },
            Event::Verify {
                keys, authorized, ..
            } => lean::Event::Verify {
                entry,
                keys: keys.as_deref().map(|keys| next.set(keys)),
                authorized: *authorized,
                durable,
            },
            Event::Claim { per, keys, .. } => lean::Event::Claim {
                entry,
                per: held(per),
                keys: next.set(keys),
            },
            Event::Connect { system, key, .. } => lean::Event::Connect {
                entry,
                system: *system,
                key: next.key(key),
            },
        };
        next.apply(p, entry, event);
        Ok(next)
    }

    fn manage(&mut self, entry: u64) {
        if !self.managed.contains(&entry) {
            self.managed.push(entry);
        }
    }

    /// The worker reopened: durable knowledge stays, and this worker's handshakes are dropped.
    pub fn restarted(&self) -> Book {
        Book {
            knowledge: lean::step(
                lean::current_params(),
                &self.knowledge,
                &lean::Event::Restart,
            ),
            ..self.clone()
        }
    }

    /// Whether `next` knows anything a restart would keep that this does not.
    pub fn durably_differs(&self, next: &Book) -> bool {
        self.paired != next.paired
            || self.managed != next.managed
            || self.certified != next.certified
            || self.restarted().knowledge != next.restarted().knowledge
    }

    /// The whole handshake decision for one presented fingerprint (`SEC-11`).
    pub fn check(&self, machine: &str, system: System, presented: &str) -> Result<(), Halt> {
        let Ok(entry) = self.entry(machine) else {
            return Err(Halt::NoPin);
        };
        // A key nobody ever named is no known ordinal, and no list grows to the largest one.
        let known = self.keys.iter().position(|key| key == presented);
        let key = known.map_or(u64::MAX, |at| at as u64);
        if system == System::Installed
            && let Some(held) = self.operator_key(entry)
        {
            return if held == key {
                Ok(())
            } else {
                Err(Halt::Mismatch)
            };
        }
        match lean::check(&self.knowledge, entry, system, key) {
            Check::Admitted(_) => Ok(()),
            Check::Halted(halt) => Err(halt),
        }
    }

    /// Whether another verification read could still release `machine`'s restored pin.
    pub fn retry_available(&self, machine: &str) -> bool {
        self.entry(machine).is_ok_and(|entry| {
            lean::retry_available(lean::current_params(), &self.knowledge, entry)
        })
    }

    pub(crate) fn current_installation(&self, machine: &str, identity: &Identity) -> u64 {
        self.entry(machine)
            .ok()
            .filter(|entry| self.machines[*entry as usize].1 == *identity)
            .map_or(0, |entry| self.installation(entry))
    }

    pub(crate) fn can_introduce(&self, machine: &str, identity: &Identity) -> bool {
        let Ok(entry) = self.entry(machine) else {
            return true;
        };
        self.machines[entry as usize].1 != *identity
            || (self.operator_key(entry).is_none()
                && self.active(machine).is_none()
                && !self.knowledge.consumed.contains(&entry))
    }

    pub(crate) fn has_active_certificate(&self, machine: &str, identity: &Identity) -> bool {
        self.active(machine).is_some_and(|pin| {
            self.machines[pin.entry as usize].1 == *identity
                && self.certified.contains(&(pin.entry, pin.installation))
        })
    }

    pub(crate) fn certified(
        &self,
        machine: &str,
        identity: &Identity,
        installation: u64,
        fingerprint: &str,
    ) -> Result<Self, String> {
        if !crate::poc::devices::valid_fingerprint(fingerprint)
            || !self.can_introduce(machine, identity)
            || installation != self.current_installation(machine, identity)
        {
            return Err("the host certificate cannot establish an installed pin".into());
        }
        let (mut next, entry) = self.with(machine, identity);
        next.project_certificate(entry, fingerprint);
        if !next.certified.contains(&(entry, installation)) {
            return Err("the host certificate cannot establish an installed pin".into());
        }
        Ok(next)
    }

    // Admission already checked the certificate. Use the shared installed-pin and consumed
    // projection for subsequent checks and reinstall, with the true provenance kept alongside.
    fn project_certificate(&mut self, entry: u64, fingerprint: &str) {
        let key = self.key(fingerprint);
        let installation = self.installation(entry);
        let consumed = self.knowledge.consumed.contains(&entry);
        self.apply(
            lean::current_params(),
            entry,
            lean::Event::Attest {
                entry,
                per: lean::Per::Machine,
                keys: vec![key],
                author: entry,
                durable: true,
            },
        );
        if !consumed && self.knowledge.consumed.contains(&entry) {
            self.certified.push((entry, installation));
        }
    }

    fn active(&self, machine: &str) -> Option<Pin> {
        let entry = self.entry(machine).ok()?;
        lean::pin_at(&self.knowledge, entry, lean::Per::Machine)
    }

    fn names(&self, keys: &[u64]) -> Vec<String> {
        let mut names = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(name) = self.keys.get(*key as usize) {
                names.push(name.clone());
            }
        }
        names
    }

    /// `machine` is held to `pin`, a fingerprint its operator compared on the server itself: at
    /// pairing, in an adopted server list, or at a re-pair. It is exactly that one, never one the
    /// server presented. A machine the model or a provider manages keeps what holds it: no pairing
    /// replaces its pin, ends its hold or brings back a retired key.
    pub fn operator(&self, machine: &str, identity: &Identity, pin: &str, route: Route) -> Book {
        let (mut next, entry) = self.with(machine, identity);
        if !next.managed.contains(&entry) {
            next.pair(entry, pin, route);
        }
        next
    }

    fn pair(&mut self, entry: u64, pin: &str, route: Route) {
        let key = self.key(pin);
        if self.operator_key(entry) != Some(key) {
            self.paired
                .retain(|old| (old.entry, old.key) != (entry, key));
            self.paired.insert(0, Paired { entry, key, route });
        }
    }

    /// Whether the model or a provider ever managed `machine`.
    pub fn managed(&self, machine: &str) -> bool {
        let entry = self.entry(machine);
        entry.is_ok_and(|entry| self.managed.contains(&entry))
    }

    /// The set the model holds `machine`'s installed system to.
    pub fn model_pin(&self, machine: &str) -> Option<Vec<String>> {
        self.active(machine).map(|pin| self.names(&pin.keys))
    }

    /// A machine outside the store, held to the one pin it was given.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn given(machine: &str, pin: &str) -> Book {
        Book::default().operator(machine, &nobody(), pin, Route::Operator)
    }

    /// A status of a rental that fits its order, and the host keys it published (`CHN-R7`). The model
    /// pins a complete set nothing contradicts, and remembers every other reading. While it withholds
    /// a pin, the same status is the provider's word that can end that (`STA-16`).
    pub fn published(&self, machine: &str, identity: &Identity, keys: &[String]) -> Book {
        let (mut next, entry) = self.with(machine, identity);
        let keys = next.set(keys);
        if next.awaits(entry) {
            let event = lean::Event::Verify {
                entry,
                keys: Some(keys),
                authorized: true,
                durable: true,
            };
            next.apply(lean::current_params(), entry, event);
        } else {
            next.published_keys(entry, keys);
        }
        next
    }

    fn published_keys(&mut self, entry: u64, keys: Vec<u64>) {
        let per = lean::Per::Machine;
        let event = lean::Event::Published { entry, per, keys };
        self.apply(lean::current_params(), entry, event);
    }

    fn awaits(&self, entry: u64) -> bool {
        self.knowledge.pending_verification.contains(&entry)
    }

    /// Whether `machine`'s published pin is withheld until its provider confirms it.
    pub fn unverified(&self, machine: &str) -> bool {
        self.entry(machine).is_ok_and(|entry| self.awaits(entry))
    }

    /// Withholds contact under `machine`'s published pin until its provider confirms it, by the
    /// model's own `restore`. Without such a pin nothing changes: nothing is admitted either.
    pub fn withheld(&self, machine: &str, identity: &Identity) -> Book {
        let (mut next, entry) = self.with(machine, identity);
        next.apply(
            lean::current_params(),
            entry,
            lean::Event::Restore { entry },
        );
        next
    }

    /// Whether `machine` is held to exactly the set `keys`, by its provider's publication, and no
    /// reading of this installation showed another key.
    pub fn retrieved(&self, machine: &str, keys: &[String]) -> bool {
        self.active(machine).is_some_and(|pin| {
            let mut groups = self.knowledge.publication_groups.iter();
            let current = groups.find(|group| group.entry == pin.entry);
            pin.source == Source::Published
                && self.names(&pin.keys) == keys
                && current.is_none_or(|group| {
                    let mut seen = group.observations.iter();
                    seen.all(|keys| keys.iter().all(|key| pin.keys.contains(key)))
                })
        })
    }

    /// Why `machine` may not be contacted on `pin`, its saved fingerprint, if it may not.
    pub fn hold(&self, machine: &str, pin: &str) -> Option<Hold> {
        if self.check(machine, System::Installed, pin).is_ok() {
            return None;
        }
        let Ok(entry) = self.entry(machine) else {
            return Some(Hold::Unpublished);
        };
        Some(if self.awaits(entry) {
            if self.retry_available(machine) {
                Hold::Unverified
            } else {
                Hold::Contradicted
            }
        } else if self.active(machine).is_none() && self.installation(entry) == 0 {
            // A complete set has three keys, so none can hold every one of more than three.
            let mut groups = self.knowledge.publication_groups.iter();
            let (mut shown, mut conflict) = (Vec::new(), false);
            if let Some(group) = groups.find(|group| group.entry == entry) {
                for keys in &group.observations {
                    conflict |= keys.len() >= CONFLICT;
                    for key in keys {
                        if !shown.contains(key) {
                            shown.push(*key);
                        }
                    }
                }
            }
            if conflict || shown.len() > 3 {
                Hold::Contradicted
            } else {
                Hold::Unpublished
            }
        } else {
            Hold::Retired
        })
    }

    fn installation(&self, entry: u64) -> u64 {
        let generations = &self.knowledge.installed_generation;
        let current = generations.iter().find(|(named, _)| *named == entry);
        current.map_or(0, |(_, installation)| *installation)
    }

    /// A dedicated server's destructive reset into rescue, which ends its installation.
    pub fn reinstalling(&self, machine: &str, identity: &Identity) -> Book {
        let (mut next, entry) = self.with(machine, identity);
        let (p, into) = (lean::current_params(), System::Rescue);
        next.apply(p, entry, lean::Event::Reset { entry, into });
        next.apply(p, entry, lean::Event::Reinstall { entry });
        next
    }

    /// What a server list says of `machine`'s installed-system pins (`STA-16`).
    pub fn history(&self, machine: &str, vendor: Option<Vendor>) -> Option<History> {
        let entry = self.entry(machine).ok()?;
        let k = &self.knowledge;
        let mut pins = Vec::new();
        for pin in &k.pins {
            if pin.entry == entry && pin.per == lean::Per::Machine {
                pins.push(HeldPin {
                    route: match pin.source {
                        Source::Published => Route::LnvpsRetrieve,
                        Source::Attest(_)
                            if self.certified.contains(&(entry, pin.installation)) =>
                        {
                            Route::AttestCertificate
                        }
                        Source::Attest(_) => Route::Attest,
                        _ => Route::ReadyToReset,
                    },
                    keys: self.names(&pin.keys),
                    installation: pin.installation,
                });
            }
        }
        for held in &self.paired {
            if held.entry == entry {
                pins.push(HeldPin {
                    route: held.route,
                    keys: self.names(&[held.key]),
                    installation: 0,
                });
            }
        }
        let mut observations = Vec::new();
        for group in &k.publication_groups {
            if group.entry == entry {
                let mut readings = Vec::new();
                for keys in &group.observations {
                    readings.push(self.names(keys));
                }
                observations.push(readings);
            }
        }
        Some(History {
            installation: self.installation(entry),
            pins,
            observations,
            managed: vendor.is_some() || self.managed.contains(&entry),
            vendor,
        })
    }

    /// `machine` as a restore brings it back. Its history is run again as the events that made it,
    /// oldest first, and it is refused unless they come to the same history; then the model's own
    /// `restore` withholds contact under a published pin until the provider confirms it. An older
    /// list records no history; its pin is the operator's, with an unrecorded route
    /// (`docs/upgrade.md`).
    pub fn restored(
        &self,
        machine: &str,
        identity: &Identity,
        pin: &str,
        history: Option<&History>,
    ) -> Result<Book, String> {
        let Some(history) = history else {
            return Ok(self.operator(machine, identity, pin, Route::Unrecorded));
        };
        let p = lean::current_params();
        let groups = history.observations.len();
        let (mut next, entry) = self.with(machine, identity);
        for held in history.pins.iter().rev() {
            if held.route.paired() {
                for key in &held.keys {
                    next.pair(entry, key, held.route);
                }
            }
        }
        // A group for each installation, so no list names more of them than it carries.
        for at in 0..groups.max(1) {
            if at > 0 {
                next.apply(p, entry, lean::Event::Reinstall { entry });
            }
            let group = history.observations.get(groups.wrapping_sub(at + 1));
            let group = group.map_or(&[][..], Vec::as_slice);
            let mut pins = history.pins.iter();
            let mut held = pins.find(|pin| pin.installation == at as u64 && !pin.route.paired());
            for left in (0..=group.len()).rev() {
                let reading = left.checked_sub(1).map(|at| next.set(&group[at]));
                if let Some(pin) = held {
                    let (per, keys) = (lean::Per::Machine, next.set(&pin.keys));
                    // A published set was pinned while every reading so far was part of it. Before
                    // any other pin comes only a first reading that showed nothing, which is kept
                    // nowhere else.
                    let published = pin.route == Route::LnvpsRetrieve;
                    let part = |key: &u64| published && keys.contains(key);
                    if !reading.as_ref().is_some_and(|keys| keys.iter().all(part)) {
                        held = None;
                        if pin.route == Route::AttestCertificate {
                            let [fingerprint] = pin.keys.as_slice() else {
                                return Err("a certificate pin must hold one fingerprint".into());
                            };
                            next.project_certificate(entry, fingerprint);
                        } else {
                            let event = match pin.route {
                                Route::LnvpsRetrieve => lean::Event::Published { entry, per, keys },
                                // Its seal was checked when it was recorded.
                                Route::Attest => lean::Event::Attest {
                                    entry,
                                    per,
                                    keys,
                                    author: entry,
                                    durable: true,
                                },
                                _ => lean::Event::ReadyToReset { entry, keys },
                            };
                            next.apply(p, entry, event);
                        }
                    }
                }
                if let Some(keys) = reading {
                    next.published_keys(entry, keys);
                }
            }
        }
        if history.managed {
            next.manage(entry);
        }
        let new = &next.keys[self.keys.len()..];
        let rented = history.vendor.is_some();
        let held = match history.active() {
            Some(active) => {
                active.keys.iter().any(|key| key == pin)
                    && (active.route != Route::LnvpsRetrieve || rented)
            }
            // Nobody could be asked for the keys of a server that never had a pin.
            None => history.installation > 0 || rented,
        };
        let paired = next.paired.iter().any(|held| held.entry == entry);
        if !held
            || (rented && paired)
            || !new
                .iter()
                .all(|key| crate::poc::devices::valid_fingerprint(key))
            || next.history(machine, history.vendor.clone()).as_ref() != Some(history)
        {
            return Err("a server's host-pin history does not agree with itself".into());
        }
        next.apply(p, entry, lean::Event::Restore { entry });
        Ok(next)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod comparison;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
