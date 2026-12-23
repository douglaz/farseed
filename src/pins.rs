//! Which host keys each machine is held to, and what a handshake that presents one comes to.
//!
//! Every decision is `TauWeb.Pins`, extracted (`tau_web_lean::pins`). This module only gives its
//! symbolic ordinals their names: a machine is its approved identity, a fingerprint is its
//! `SHA256:` text, and a seal's author is the machine whose planted sender key (role 1 of the
//! seed) it is. The ordinals live in memory and are rebuilt with the journal, which holds names.

use serde::{Deserialize, Serialize};
use tau_web_lean::pins as lean;
pub use tau_web_lean::pins::{Check, Halt, Params, Pin, Source, System};

use crate::allocation::Identity;

/// What a published or introduced set is held for: one rescue boot, or the installed system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Per {
    Boot(u64),
    Machine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", remote = "lean::System")]
enum SystemName {
    Rescue,
    Installed,
}

/// One observation about a machine's host keys, as it is journaled. Fingerprint sets keep their
/// published order: Ed25519, RSA, ECDSA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// A dispatched reset into one of the machine's two systems.
    Reset {
        machine: String,
        #[serde(with = "SystemName")]
        into: System,
    },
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
        #[serde(with = "SystemName")]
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

/// Everything known about the machines' host keys.
#[derive(Clone)]
pub struct Book {
    /// A machine's ordinal is its position. A name approved again under another identity is
    /// another machine.
    machines: Vec<(String, Identity)>,
    /// A fingerprint's ordinal is its position.
    keys: Vec<String>,
    knowledge: lean::Knowledge,
}

impl Default for Book {
    fn default() -> Self {
        Book {
            machines: Vec::new(),
            keys: Vec::new(),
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
    fn sender(&self, author: &str, planted: impl Fn(&Identity) -> Option<String>) -> u64 {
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
        planted: impl Fn(&Identity) -> Option<String>,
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

    /// `machine` is held to `pin`, a key the operator read on the server itself: at pairing, in an
    /// adopted server list, or at a re-pair. The model has no operator source, so this is its read
    /// on the machine (`ready_to_reset`). A pin already held stays as it is. Another one replaces
    /// it only by the operator's word that the server was reinstalled, and that word may name a
    /// key an earlier installation used, so the freshness of a job's read is not asked of it.
    pub fn paired(&self, machine: &str, identity: &Identity, pin: &str) -> Result<Book, String> {
        let mut next = self.clone();
        next.enroll(machine, identity);
        let (entry, key) = (next.entry(machine)?, next.key(pin));
        let held = lean::pin_at(&next.knowledge, entry, lean::Per::Machine);
        if held.as_ref().is_some_and(|held| held.keys.contains(&key)) {
            return Ok(next);
        }
        let p = Params {
            ready_after_reinstall_fresh: false,
            ..lean::current_params()
        };
        let mut events = vec![lean::Event::ReadyToReset {
            entry,
            keys: vec![key],
        }];
        if held.is_some() {
            events.insert(0, lean::Event::Reinstall { entry });
        }
        for event in &events {
            next.knowledge = lean::step(p, &next.knowledge, event);
        }
        next.holding(machine, pin)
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
            .paired(machine, &nobody, pin)
            .expect("the first pin of an empty book is admitted")
    }

    /// `machine` is held to the set its rental published (`CHN-R7`). A status without all three
    /// families still hands off on its Ed25519 key, `pin`: a departure `docs/provisioning.md` names.
    pub fn handed_off(
        &self,
        machine: &str,
        identity: &Identity,
        published: Vec<String>,
        pin: &str,
    ) -> Result<Book, String> {
        let mut next = self.clone();
        next.enroll(machine, identity);
        let current = lean::current_params();
        let whole = published.len() == 3 && published.iter().any(|key| key == pin);
        let p = Params {
            published_complete: whole,
            ..current
        };
        let event = Event::Published {
            machine: machine.into(),
            per: Per::Machine,
            keys: if whole { published } else { vec![pin.into()] },
        };
        next.step(p, &event, true, |_| None)?.holding(machine, pin)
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
            next = next.step(lean::current_params(), &event, true, |_| None)?;
        }
        Ok(next)
    }

    fn holding(self, machine: &str, pin: &str) -> Result<Book, String> {
        match self.check(machine, System::Installed, pin) {
            Ok(()) => Ok(self),
            Err(_) => Err("the host pin was not admitted for this machine".into()),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod comparison;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
