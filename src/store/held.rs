//! Taps made while the phone is offline that would send something to a server: each is written
//! to the vault, shown as held with Cancel, and sent once when the network returns. The release
//! is recorded before anything is sent, so a held tap is never sent twice, even across a reload.
use super::*;
use crate::poc::restore_points::Step;
use std::collections::BTreeMap;

/// What a held tap does once released. Closed types only: no field holds command text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Tap {
    /// A restore-point step the operator approved on its card.
    Step { machine: String, step: Box<Step> },
    /// The answer on a requirements card.
    Requirements {
        session: String,
        machine: String,
        candidate: u64,
        approve: bool,
    },
}

impl Tap {
    pub fn machine(&self) -> &str {
        match self {
            Tap::Step { machine, .. } | Tap::Requirements { machine, .. } => machine,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    Hold {
        id: String,
        tap: Tap,
    },
    /// Written before the tap is sent: from here on it is an ordinary first send.
    Release {
        id: String,
    },
    Cancel {
        id: String,
    },
}

/// At most this many taps wait at once; a phone that stays offline asks for no more.
pub const LIMIT: usize = 8;
pub const NOT_HELD: &str = "This tap is no longer held.";

#[derive(Default)]
pub(super) struct State {
    held: BTreeMap<String, Tap>,
}

impl<S: Storage> Store<S> {
    /// Holds one tap. A step is checked as it would be on a send; a machine that is not saved,
    /// or a tap already held for the same thing, is refused.
    pub async fn hold(&mut self, tap: Tap) -> Result<String, String> {
        self.authority.ordinary()?;
        crate::poc::targets::resolve(self, tap.machine())?;
        match &tap {
            Tap::Step { step, .. } => {
                if !step.mutating() {
                    return Err("only a step that changes the server is held".into());
                }
                step.command()?;
                step.shipped_only()?;
            }
            Tap::Requirements {
                session,
                machine,
                candidate,
                ..
            } => {
                if !self.pending_requirements_matches(session, machine, *candidate) {
                    return Err("stale proposal approval".into());
                }
            }
        }
        if self.held.held.len() >= LIMIT {
            return Err("Too many taps are held. Wait until you are back online.".into());
        }
        if self.held.held.values().any(|held| held == &tap) {
            return Err("This tap is already held.".into());
        }
        let mut random = [0; 12];
        getrandom::fill(&mut random).map_err(|_| "no randomness for the held tap")?;
        let id = hex::encode(random);
        self.commit(&Event::Held(Record::Hold {
            id: id.clone(),
            tap: tap.clone(),
        }))
        .await?;
        self.held.held.insert(id.clone(), tap);
        Ok(id)
    }

    pub async fn hold_cancel(&mut self, id: &str) -> Result<(), String> {
        self.authority.ordinary()?;
        if !self.held.held.contains_key(id) {
            return Err(NOT_HELD.into());
        }
        self.commit(&Event::Held(Record::Cancel { id: id.into() }))
            .await?;
        self.held.held.remove(id);
        Ok(())
    }

    /// Takes a held tap for its one send. The release is in the vault before this returns.
    pub async fn hold_release(&mut self, id: &str) -> Result<Tap, String> {
        self.authority.ordinary()?;
        if !self.held.held.contains_key(id) {
            return Err(NOT_HELD.into());
        }
        self.commit(&Event::Held(Record::Release { id: id.into() }))
            .await?;
        self.held.held.remove(id).ok_or_else(|| NOT_HELD.into())
    }

    pub(super) fn replay_held(&mut self, record: &Record) -> Result<(), String> {
        match record {
            Record::Hold { id, tap } => {
                if !self.dispatch.approved_entries.contains_key(tap.machine()) {
                    return Err("a held tap names no saved machine".into());
                }
                if self.held.held.insert(id.clone(), tap.clone()).is_some() {
                    return Err("a held tap was written twice".into());
                }
            }
            Record::Release { id } | Record::Cancel { id } => {
                if self.held.held.remove(id).is_none() {
                    return Err("a held tap was settled twice".into());
                }
            }
        }
        Ok(())
    }

    /// The held taps as the page shows them: what each does, never a command.
    pub fn held_view(&self) -> Vec<Value> {
        self.held
            .held
            .iter()
            .map(|(id, tap)| match tap {
                Tap::Step { machine, step } => json!({
                    "id": id, "kind": "step", "machine": machine,
                    "lines": step.approval(),
                    "rollback": match step.as_ref() { Step::Restore { name, .. } => Some(name), _ => None },
                }),
                Tap::Requirements {
                    session,
                    machine,
                    approve,
                    ..
                } => json!({
                    "id": id, "kind": "requirements", "machine": machine, "session": session,
                    "lines": [if *approve { "Approve these requirements" } else { "Reject these requirements" }],
                }),
            })
            .collect()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
