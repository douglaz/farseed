//! Which host keys each machine is held to, and what a handshake that presents one comes to.
//!
//! Every decision is `TauWeb.Pins`, extracted (`tau_web_lean::pins`). This module only gives its
//! symbolic ordinals their names: a machine is its approved identity, a fingerprint is its
//! `SHA256:` text, and a seal's author is the machine whose planted sender key (role 1 of the
//! seed) it is. The ordinals live in memory and are rebuilt with the journal, which holds names.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tau_web_lean::pins as lean;
pub use tau_web_lean::pins::{Check, Halt, Params, Pin, Source, System};

use crate::allocation::Identity;

/// What a published or introduced set is held for: one rescue boot, or the installed system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Per {
    Boot(u64),
    Machine,
}

/// One observation about a machine's host keys, as it is journaled. Fingerprint sets keep their
/// published order: Ed25519, RSA, ECDSA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Observation", into = "Observation")]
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

/// An [`Event`] as the journal holds it: one flat record, whose optional members are exactly those
/// its kind has. A rescue boot is written as `boot`; a set without one is the installed system's.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    seen: String,
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized: Option<bool>,
}

impl From<Event> for Observation {
    fn from(event: Event) -> Observation {
        let (mut boot, mut author, mut authorized) = (None, None, None);
        let mut held = |per| {
            if let Per::Boot(number) = per {
                boot = Some(number);
            }
        };
        let (seen, machine, keys) = match event {
            Event::Reset { machine, into } => match into {
                System::Rescue => ("reset_rescue", machine, None),
                System::Installed => ("reset_installed", machine, None),
            },
            Event::RescueLast { machine, keys } => ("rescue_last", machine, keys),
            Event::ReadyToReset { machine, keys } => ("ready_to_reset", machine, Some(keys)),
            Event::Attest {
                machine,
                per,
                keys,
                author: by,
            } => {
                held(per);
                author = Some(by);
                ("attest", machine, Some(keys))
            }
            Event::Published { machine, per, keys } => {
                held(per);
                ("published", machine, Some(keys))
            }
            Event::Reinstall { machine } => ("reinstall", machine, None),
            Event::Restore { machine } => ("restore", machine, None),
            Event::Verify {
                machine,
                keys,
                authorized: by,
            } => {
                authorized = Some(by);
                ("verify", machine, keys)
            }
            Event::Claim { machine, per, keys } => {
                held(per);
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
        Observation {
            seen: seen.into(),
            machine,
            keys,
            boot,
            author,
            authorized,
        }
    }
}

impl TryFrom<Observation> for Event {
    type Error = &'static str;

    /// Reads exactly the members a kind has: one missing or one too many fits no arm.
    fn try_from(record: Observation) -> Result<Event, Self::Error> {
        let machine = record.machine;
        let per = record.boot.map_or(Per::Machine, Per::Boot);
        let members = (record.keys, record.boot, record.author, record.authorized);
        Ok(match (record.seen.as_str(), members) {
            ("reset_rescue", (None, None, None, None)) => Event::Reset {
                machine,
                into: System::Rescue,
            },
            ("reset_installed", (None, None, None, None)) => Event::Reset {
                machine,
                into: System::Installed,
            },
            ("rescue_last", (keys, None, None, None)) => Event::RescueLast { machine, keys },
            ("ready_to_reset", (Some(keys), None, None, None)) => {
                Event::ReadyToReset { machine, keys }
            }
            ("attest", (Some(keys), _, Some(author), None)) => Event::Attest {
                machine,
                per,
                keys,
                author,
            },
            ("published", (Some(keys), _, None, None)) => Event::Published { machine, per, keys },
            ("reinstall", (None, None, None, None)) => Event::Reinstall { machine },
            ("restore", (None, None, None, None)) => Event::Restore { machine },
            ("verify", (keys, None, None, Some(authorized))) => Event::Verify {
                machine,
                keys,
                authorized,
            },
            ("claim", (Some(keys), _, None, None)) => Event::Claim { machine, per, keys },
            (seen @ ("connect_rescue" | "connect_installed"), (Some(keys), None, None, None)) => {
                let [key] = <[String; 1]>::try_from(keys).map_err(|_| "not one presented key")?;
                let system = match seen {
                    "connect_rescue" => System::Rescue,
                    _ => System::Installed,
                };
                Event::Connect {
                    machine,
                    system,
                    key,
                }
            }
            _ => return Err("a host-pin record does not fit its kind"),
        })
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
    LnvpsRetrieve,
}

const ROUTES: [(Route, &str); 5] = [
    (Route::Operator, "operator"),
    (Route::Unrecorded, "unrecorded"),
    (Route::ReadyToReset, "ready_to_reset"),
    (Route::Attest, "attest"),
    (Route::LnvpsRetrieve, "lnvps_retrieve"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPin {
    pub route: Route,
    pub keys: Vec<String>,
    /// The installation it was pinned in. Only the current one's pin is active.
    pub installation: u64,
}

/// The provider's own name for a rental, which a verification read asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vendor {
    pub origin: String,
    pub vm_id: u64,
}

/// A machine's installed-system pins as a server list and a restored target carry them
/// (`STA-16`). Every list is newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub struct History {
    pub installation: u64,
    pub pins: Vec<HeldPin>,
    /// The provider's recorded readings, grouped by installation.
    pub observations: Vec<Vec<Vec<String>>>,
    /// Whether the machine's one introduction was used.
    pub introduced: bool,
    pub vendor: Option<Vendor>,
}

impl From<History> for Value {
    fn from(history: History) -> Value {
        let route = |route| ROUTES.iter().find(|(named, _)| *named == route);
        let pins = history.pins.iter().map(|pin| {
            let route = route(pin.route).expect("every route is named").1;
            json!({"route": route, "keys": pin.keys, "installation": pin.installation})
        });
        let vendor = history.vendor.as_ref();
        json!({
            "installation": history.installation,
            "pins": pins.collect::<Vec<_>>(),
            "observations": history.observations,
            "introduced": history.introduced,
            "vendor": vendor.map(|v| json!({"origin": v.origin, "vm_id": v.vm_id})),
        })
    }
}

impl TryFrom<Value> for History {
    type Error = &'static str;

    fn try_from(value: Value) -> Result<History, Self::Error> {
        fn list<T>(value: &Value, read: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
            value.as_array()?.iter().map(read).collect()
        }
        let text = |value: &Value| value.as_str().map(String::from);
        let read = || {
            Some(History {
                installation: value["installation"].as_u64()?,
                pins: list(&value["pins"], |pin| {
                    let route = ROUTES.iter().find(|(_, name)| pin["route"] == *name)?;
                    Some(HeldPin {
                        route: route.0,
                        keys: list(&pin["keys"], text)?,
                        installation: pin["installation"].as_u64()?,
                    })
                })?,
                observations: list(&value["observations"], |group| {
                    list(group, |keys| list(keys, text))
                })?,
                introduced: value["introduced"].as_bool()?,
                vendor: match &value["vendor"] {
                    Value::Null => None,
                    vendor => Some(Vendor {
                        origin: text(&vendor["origin"])?,
                        vm_id: vendor["vm_id"].as_u64()?,
                    }),
                },
            })
        };
        // Written back, it is the same value: no member is missing, unknown or passed over.
        read()
            .filter(|history| Value::from(history.clone()) == value)
            .ok_or("a host-pin history is not one this build reads")
    }
}

impl History {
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
                    || current.is_none_or(|group| group.iter().flatten().all(known)))
        })
    }

    /// Whether a book could have written this, for a server saved with `pin`.
    pub fn validate(&self, pin: &str) -> Result<(), String> {
        let keys = |keys: &[String]| {
            keys.iter()
                .all(|key| crate::poc::devices::valid_fingerprint(key))
        };
        let mut newest = self.installation.checked_add(1);
        let pins = self.pins.iter().all(|held| {
            let older = newest.is_some_and(|newer| held.installation < newer);
            newest = Some(held.installation);
            let set = match held.route {
                Route::LnvpsRetrieve => 3,
                _ => held.keys.len().max(1),
            };
            older && held.keys.len() == set && keys(&held.keys)
        });
        let groups = self.observations.len() as u64;
        let active = self.active();
        if pins
            && self.observations.iter().flatten().all(|set| keys(set))
            && (Some(groups) == self.installation.checked_add(1)
                || (self.installation, groups, self.pins.len()) == (0, 0, 0))
            && active.is_none_or(|active| {
                active.keys.iter().any(|key| key == pin)
                    && (active.route != Route::LnvpsRetrieve || self.vendor.is_some())
            })
        {
            Ok(())
        } else {
            Err("a server's host-pin history does not agree with itself".into())
        }
    }
}

/// Why a saved server may not be contacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Restored, and its provider has not confirmed its keys since (`STA-16`).
    Unverified,
    /// Restored, and its provider published other keys since.
    Contradicted,
    /// Reinstalled since its pin was read.
    Retired,
    /// Its provider never published a complete set.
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

/// Everything known about the machines' host keys.
#[derive(Clone)]
pub struct Book {
    /// A machine's ordinal is its position. A name approved again under another identity is
    /// another machine.
    machines: Vec<(String, Identity)>,
    /// A fingerprint's ordinal is its position.
    keys: Vec<String>,
    /// How each pin the model calls `ready_to_reset` was read, by entry and installation.
    routes: Vec<(u64, u64, Route)>,
    knowledge: lean::Knowledge,
}

impl Default for Book {
    fn default() -> Self {
        Book {
            machines: Vec::new(),
            keys: Vec::new(),
            routes: Vec::new(),
            knowledge: lean::init(),
        }
    }
}

const UNKNOWN: &str = "a host pin names no approved machine";

impl Book {
    /// Gives `machine` its ordinal under `identity`.
    pub fn enroll(&mut self, machine: &str, identity: &Identity) {
        let named = self.machines.iter().rfind(|(name, _)| name == machine);
        if named.is_none_or(|(_, held)| held != identity) {
            self.machines.push((machine.into(), identity.clone()));
        }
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
        fingerprints.iter().map(|key| self.key(key)).collect()
    }

    /// A seal's author as a sender: the machine it was planted for, or nobody's. Machine ordinals
    /// count up from zero, so the largest ordinal is never one of them.
    fn sender(&self, author: &str, planted: &dyn Fn(&Identity) -> Option<String>) -> u64 {
        self.machines
            .iter()
            .position(|(_, identity)| planted(identity).as_deref() == Some(author))
            .map_or(u64::MAX, |at| at as u64)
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
        next.knowledge = lean::step(p, &next.knowledge, &event);
        Ok(next)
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
        self.restarted().knowledge != next.restarted().knowledge
    }

    /// The whole handshake decision for one presented fingerprint (`SEC-11`).
    pub fn check(&self, machine: &str, system: System, presented: &str) -> Result<(), Halt> {
        let Ok(entry) = self.entry(machine) else {
            return Err(Halt::NoPin);
        };
        // A key nobody ever named is no known ordinal, and no list grows to the largest one.
        let known = self.keys.iter().position(|key| key == presented);
        let key = known.map_or(u64::MAX, |at| at as u64);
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

    fn active(&self, machine: &str) -> Option<Pin> {
        let entry = self.entry(machine).ok()?;
        lean::pin_at(&self.knowledge, entry, lean::Per::Machine)
    }

    fn names(&self, keys: &[u64]) -> Vec<String> {
        keys.iter()
            .filter_map(|key| self.keys.get(*key as usize).cloned())
            .collect()
    }

    /// `machine` is held to `pin`, a key the operator read on the server itself: at pairing, in an
    /// adopted server list, or at a re-pair. The model has no operator source, so this is its read
    /// on the machine (`ready_to_reset`), under every guard. A re-pair is a new record for the
    /// server and no reinstall: the old record is withdrawn, its key stays among the installation's
    /// observations, and no installation opens. A key a dispatched reinstall retired is refused,
    /// which leaves the book as it was.
    pub fn paired(
        &self,
        machine: &str,
        identity: &Identity,
        pin: &str,
        route: Route,
    ) -> Result<Book, String> {
        let mut kept = self.clone();
        kept.enroll(machine, identity);
        let mut next = kept.clone();
        let (entry, key) = (next.entry(machine)?, next.key(pin));
        let held = next.active(machine);
        if held.as_ref().is_some_and(|held| held.keys.contains(&key)) {
            return Ok(kept);
        }
        if let Some(held) = held {
            next.observe(lean::Event::Published {
                entry,
                per: lean::Per::Machine,
                keys: held.keys.clone(),
            });
            next.withdraw(machine);
        }
        next.observe(lean::Event::ReadyToReset {
            entry,
            keys: vec![key],
        });
        let Some(pin) = next.active(machine) else {
            return Ok(kept);
        };
        next.routes.push((entry, pin.installation, route));
        Ok(next)
    }

    fn observe(&mut self, event: lean::Event) {
        self.knowledge = lean::step(lean::current_params(), &self.knowledge, &event);
    }

    /// A machine outside the store, held to the one pin it was given.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn given(machine: &str, pin: &str) -> Book {
        let nobody = Identity {
            seed: String::new(),
            derivation_version: 0,
            family: crate::allocation::Family::Machines,
            index: 0,
        };
        Book::default()
            .paired(machine, &nobody, pin, Route::Operator)
            .expect("a machine just enrolled")
    }

    /// One reading of a rental's published host keys (`CHN-R7`), complete or not. The model pins a
    /// complete set nothing contradicts, and remembers every other reading.
    pub fn published(
        &self,
        machine: &str,
        identity: &Identity,
        keys: Vec<String>,
    ) -> Result<Book, String> {
        let mut next = self.clone();
        next.enroll(machine, identity);
        let event = Event::Published {
            machine: machine.into(),
            per: Per::Machine,
            keys,
        };
        next.step(lean::current_params(), &event, true, &|_| None)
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
                    let mut seen = group.observations.iter().flatten();
                    seen.all(|key| pin.keys.contains(key))
                })
        })
    }

    /// Ends `machine`'s active pin without another, which leaves nothing to contact it on.
    pub fn withdraw(&mut self, machine: &str) {
        if let (Ok(entry), Some(held)) = (self.entry(machine), self.active(machine)) {
            self.knowledge.pins.retain(|pin| *pin != held);
            self.knowledge.sessions.retain(|s| s.entry != entry);
            let place = (entry, held.installation);
            self.routes.retain(|(e, i, _)| (*e, *i) != place);
        }
    }

    /// Whether `machine`'s provider published its pin.
    pub fn rental(&self, machine: &str) -> bool {
        self.active(machine)
            .is_some_and(|pin| pin.source == Source::Published)
    }

    /// Why `machine` may not be contacted on `pin`, its saved fingerprint, if it may not.
    pub fn hold(&self, machine: &str, pin: &str) -> Option<Hold> {
        if self.check(machine, System::Installed, pin).is_ok() {
            return None;
        }
        let Ok(entry) = self.entry(machine) else {
            return Some(Hold::Unpublished);
        };
        Some(if self.knowledge.pending_verification.contains(&entry) {
            if self.retry_available(machine) {
                Hold::Unverified
            } else {
                Hold::Contradicted
            }
        } else if self.active(machine).is_none() && self.installation(entry) == 0 {
            Hold::Unpublished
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
    pub fn reinstalling(&self, machine: &str, identity: &Identity) -> Result<Book, String> {
        let mut next = self.clone();
        next.enroll(machine, identity);
        let machine = machine.to_string();
        let reset = Event::Reset {
            machine: machine.clone(),
            into: System::Rescue,
        };
        for event in [reset, Event::Reinstall { machine }] {
            next = next.step(lean::current_params(), &event, true, &|_| None)?;
        }
        Ok(next)
    }

    /// What a server list says of `machine`'s installed-system pins (`STA-16`).
    pub fn history(&self, machine: &str, vendor: Option<Vendor>) -> Option<History> {
        let entry = self.entry(machine).ok()?;
        let k = &self.knowledge;
        let pins = k.pins.iter();
        Some(History {
            installation: self.installation(entry),
            pins: pins
                .filter(|pin| pin.entry == entry && pin.per == lean::Per::Machine)
                .map(|pin| HeldPin {
                    route: self.route(pin),
                    keys: self.names(&pin.keys),
                    installation: pin.installation,
                })
                .collect(),
            observations: k
                .publication_groups
                .iter()
                .filter(|group| group.entry == entry)
                .map(|group| group.observations.iter().map(|o| self.names(o)).collect())
                .collect(),
            introduced: k.consumed.contains(&entry),
            vendor,
        })
    }

    fn route(&self, pin: &Pin) -> Route {
        let place = (pin.entry, pin.installation);
        match pin.source {
            Source::Published => Route::LnvpsRetrieve,
            Source::Attest(_) => Route::Attest,
            _ => self
                .routes
                .iter()
                .find(|(entry, installation, _)| (*entry, *installation) == place)
                .map_or(Route::ReadyToReset, |(_, _, route)| *route),
        }
    }

    /// `machine` as a restore brings it back: its recorded pins, active and retired, and every
    /// recorded observation, then the model's own `restore`, which withholds contact under a
    /// published pin until the provider confirms it. An older list records none of that; its pin
    /// is the operator's record with an unrecorded route (`docs/upgrade.md`).
    pub fn restored(
        &self,
        machine: &str,
        identity: &Identity,
        pin: &str,
        history: Option<&History>,
    ) -> Result<Book, String> {
        let Some(history) = history else {
            return self.paired(machine, identity, pin, Route::Unrecorded);
        };
        history.validate(pin)?;
        let mut next = self.clone();
        next.enroll(machine, identity);
        let entry = next.entry(machine)?;
        for held in history.pins.iter().rev() {
            let pin = Pin {
                entry,
                per: lean::Per::Machine,
                keys: next.set(&held.keys),
                source: match held.route {
                    Route::LnvpsRetrieve => Source::Published,
                    Route::Attest => Source::Attest(entry),
                    Route::Operator | Route::Unrecorded | Route::ReadyToReset => {
                        Source::ReadyToReset
                    }
                },
                installation: held.installation,
            };
            next.knowledge.pins.insert(0, pin);
            next.routes.push((entry, held.installation, held.route));
        }
        for group in history.observations.iter().rev() {
            let observations = group.iter().map(|keys| next.set(keys)).collect();
            let group = lean::PublicationGroup {
                entry,
                observations,
            };
            next.knowledge.publication_groups.insert(0, group);
        }
        if history.installation > 0 {
            let generation = (entry, history.installation);
            next.knowledge.installed_generation.insert(0, generation);
            if history.active().is_none() {
                next.knowledge.pending_reinstall.insert(0, entry);
            }
        }
        if history.introduced {
            next.knowledge.consumed.insert(0, entry);
        }
        next.observe(lean::Event::Restore { entry });
        Ok(next)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod comparison;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
