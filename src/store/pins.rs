//! The journal behind the host pins: one record for each observation that changes what a restart
//! must keep, appended before it is used. Pairing, re-pairing, rental and reinstall records carry
//! their own pin effect, so they need no second record and older vaults replay to the same pins.
use super::*;
use crate::pins::{self, Book, Halt, System};
use tau_web_lean::pins::current_params;

/// Why a handshake may not go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// `SEC-11`'s halt. `ConfirmsReset` is not an error: the machine answered with the pin its
    /// dispatched reset expected, and that is recorded.
    Halted(Halt),
    Introduction(super::host_certificate::Refusal),
    /// The confirmation could not be recorded, so nothing is assumed from it.
    Journal(String),
}

impl<S: Storage> Store<S> {
    pub fn host_pins(&self) -> &Book {
        &self.pins
    }

    /// The sender key planted on a machine: role 1 of the seed, at the machine's own index.
    pub(crate) fn planted_sender(&self, identity: &Identity) -> Option<String> {
        let seed = self.seed().filter(|seed| seed.id() == identity.seed)?;
        let key = seed.attest_sender_key(identity.derivation_version, identity.index);
        key.ok().map(|key| hex::encode(key.public_key()))
    }

    fn pins_after(&self, event: &pins::Event, durable: bool) -> Result<Book, String> {
        let machine = event.machine();
        let approved = self.dispatch.approved_entries.get(machine);
        let approved = approved.ok_or("a host pin names no approved machine")?;
        let mut book = self.pins.clone();
        book.enroll(machine, &approved.approved.identity);
        book.step(current_params(), event, durable, &|identity| {
            self.planted_sender(identity)
        })
    }

    /// Records one observation. It is appended before it takes effect and only when it changes
    /// durable knowledge; a failed append leaves the knowledge as it was. An attest introduction
    /// arrives here already unwrapped and authenticated.
    pub async fn observe_host_pin(&mut self, event: pins::Event) -> Result<(), String> {
        self.authority.ordinary()?;
        let next = self.pins_after(&event, true)?;
        if self.pins.durably_differs(&next) {
            self.commit(&Event::HostPin(event.clone())).await?;
        }
        self.hold_to(event.machine(), next);
        Ok(())
    }

    /// Takes `book`, whose last change was `machine`'s. A saved server names one fingerprint of the
    /// set the model holds it to: where the model came to hold another set, its first key, Ed25519,
    /// becomes the saved one, for the next contact and the next server list alike. A pin that is
    /// withheld is nobody's next contact: the server keeps the name its purchase handed over, which
    /// later purchase and relay records are checked against.
    pub(super) fn hold_to(&mut self, machine: &str, book: Book) {
        if !book.unverified(machine)
            && let Some(keys) = book.model_pin(machine)
            && let Some(saved) = self.poc_targets.get_mut(machine)
        {
            saved.hold_to(&keys);
        }
        self.pins = book;
    }

    pub(super) fn replay_host_pin(&mut self, event: &pins::Event) -> Result<(), String> {
        let next = self.pins_after(event, true)?;
        self.hold_to(event.machine(), next);
        Ok(())
    }

    /// The one gate a presented host key passes, inside the key exchange. Nothing here can pin the
    /// key it was shown (`CHN-R4`).
    pub async fn check_host_key(
        &mut self,
        machine: &str,
        system: System,
        presented: &str,
    ) -> Result<(), Refused> {
        let verdict = self.pins.check(machine, system, presented);
        if self.dispatch.approved_entries.contains_key(machine) {
            let event = pins::Event::Connect {
                machine: machine.into(),
                system,
                key: presented.into(),
            };
            self.observe_host_pin(event)
                .await
                .map_err(Refused::Journal)?;
        } else if verdict == Err(Halt::ConfirmsReset) {
            return Err(Refused::Halted(Halt::NoPin));
        }
        verdict.map_err(Refused::Halted)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
