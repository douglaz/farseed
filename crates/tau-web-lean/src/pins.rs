//! Safe facade over the offline-extracted `TauWeb.Pins` formal module: which host keys a machine
//! is held to, and what a handshake that presents one comes to.
//!
//! Uses `core` + `alloc` only. Every ordinal crosses as a checked `Nat` over the full `u64` range,
//! so entries, fingerprints and senders at and above `2^31` behave identically on 64-bit targets
//! and 32-bit `wasm32`. Every owned Lean object sits in an [`OwnedObj`] guard, so a fail-closed
//! decode panic still releases it while unwinding.

use alloc::vec::Vec;
use leanfran_runtime::{self as rt, Obj};

use crate::generated::pins as raw;
use crate::object::{
    OwnedObj, byte, ctor, dec_list, dec_nat, dec_nats, dec_option, enc_list, enc_nat, enc_nats,
    enc_option, field, flag, lean_enum,
};

lean_enum! {
    /// Which of a machine's two systems a connection is made to.
    System { Rescue, Installed }
    /// Why a handshake was halted. `ConfirmsReset` is not the error: the far side presented the
    /// pin the dispatched reset named as its expected next one.
    Halt { NoPin, Mismatch, ConfirmsReset }
}

/// What a pin is held for: one rescue boot, or the installed system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Per {
    Boot(u64),
    Machine,
}

/// Where a pin came from, including the seal author observed on an attest introduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    RescueLast,
    ReadyToReset,
    Attest(u64),
    Published,
    ModelText,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub entry: u64,
    pub per: Per,
    pub keys: Vec<u64>,
    pub source: Source,
    pub installation: u64,
}

macro_rules! params {
    ($($(#[$doc:meta])* $name:ident),+ $(,)?) => {
        /// The guards a pin decision turns on; [`current_params`] is the rules as they stand.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Params { $($(#[$doc])* pub $name: bool),+ }

        unsafe fn enc_params(p: Params) -> OwnedObj {
            unsafe { ctor(0, [], &[$(u8::from(p.$name)),+]) }
        }

        unsafe fn dec_params(o: Obj) -> Params {
            let mut at = 0..;
            // Fields are evaluated as written, which is Lean's declaration order.
            Params { $($name: unsafe { flag(o, 0, at.next().expect("unbounded")) }),+ }
        }
    };
}

params! {
    source_admits_pin,
    attest_author_matches,
    attest_single_use,
    attest_durable,
    attest_first_contact,
    published_complete,
    published_fresh,
    published_within,
    reinstall_retires_pin,
    installed_first_contact,
    ready_after_reinstall_fresh,
    restore_before_contact,
    restore_read_authorized,
    restore_saved_pin,
    restore_evidence_durable,
}

/// An admitted connection and the pin it was admitted against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub entry: u64,
    pub system: System,
    pub boot: u64,
    pub key: u64,
    pub pin: Pin,
    pub installation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Halted {
    pub entry: u64,
    pub system: System,
    pub key: u64,
    pub reason: Halt,
}

/// A dispatched reset not confirmed yet, and the installed set it named as its expected next pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Awaited {
    pub entry: u64,
    pub into: System,
    pub expect: Option<Vec<u64>>,
}

/// One installation's recorded publications, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationGroup {
    pub entry: u64,
    pub observations: Vec<Vec<u64>>,
}

/// Everything the harness knows about pins. Every list is newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Knowledge {
    pub consumed: Vec<u64>,
    pub pins: Vec<Pin>,
    pub snapshot: Vec<(u64, Option<Vec<u64>>)>,
    pub boot: Vec<(u64, u64)>,
    pub awaiting: Vec<Awaited>,
    pub confirmed: Vec<(u64, System)>,
    pub sessions: Vec<Session>,
    pub halts: Vec<Halted>,
    pub publication_groups: Vec<PublicationGroup>,
    pub installed_generation: Vec<(u64, u64)>,
    pub pending_reinstall: Vec<u64>,
    pub pending_verification: Vec<u64>,
}

/// What a handshake comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Admitted(Pin),
    Halted(Halt),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Reset {
        entry: u64,
        into: System,
    },
    RescueLast {
        entry: u64,
        keys: Option<Vec<u64>>,
    },
    ReadyToReset {
        entry: u64,
        keys: Vec<u64>,
    },
    Attest {
        entry: u64,
        per: Per,
        keys: Vec<u64>,
        author: u64,
        durable: bool,
    },
    Published {
        entry: u64,
        per: Per,
        keys: Vec<u64>,
    },
    Reinstall {
        entry: u64,
    },
    Restore {
        entry: u64,
    },
    Verify {
        entry: u64,
        keys: Option<Vec<u64>>,
        authorized: bool,
        durable: bool,
    },
    Restart,
    Claim {
        entry: u64,
        per: Per,
        keys: Vec<u64>,
    },
    Connect {
        entry: u64,
        system: System,
        key: u64,
    },
}

unsafe fn enc_keys(keys: &Option<Vec<u64>>) -> OwnedObj {
    unsafe { enc_option(keys.as_deref().map(|k| enc_nats(k))) }
}

unsafe fn dec_keys(o: Obj) -> Option<Vec<u64>> {
    unsafe { dec_option(o).map(|k| dec_nats(k)) }
}

unsafe fn enc_per(per: Per) -> OwnedObj {
    unsafe {
        match per {
            Per::Boot(n) => ctor(0, [enc_nat(n)], &[]),
            Per::Machine => OwnedObj::new(rt::lean_box(1)),
        }
    }
}

unsafe fn dec_per(o: Obj) -> Per {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => Per::Boot(dec_nat(field(o, 0))),
            1 => Per::Machine,
            t => panic!("invalid Lean Per tag: {t}"),
        }
    }
}

unsafe fn enc_source(source: Source) -> OwnedObj {
    unsafe {
        match source {
            Source::RescueLast => OwnedObj::new(rt::lean_box(0)),
            Source::ReadyToReset => OwnedObj::new(rt::lean_box(1)),
            Source::Attest(author) => ctor(2, [enc_nat(author)], &[]),
            Source::Published => OwnedObj::new(rt::lean_box(3)),
            Source::ModelText => OwnedObj::new(rt::lean_box(4)),
        }
    }
}

unsafe fn dec_source(o: Obj) -> Source {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => Source::RescueLast,
            1 => Source::ReadyToReset,
            2 => Source::Attest(dec_nat(field(o, 0))),
            3 => Source::Published,
            4 => Source::ModelText,
            t => panic!("invalid Lean Source tag: {t}"),
        }
    }
}

unsafe fn enc_pin(v: &Pin) -> OwnedObj {
    unsafe {
        let fields = [
            enc_nat(v.entry),
            enc_per(v.per),
            enc_nats(&v.keys),
            enc_source(v.source),
            enc_nat(v.installation),
        ];
        ctor(0, fields, &[])
    }
}

unsafe fn dec_pin(o: Obj) -> Pin {
    unsafe {
        Pin {
            entry: dec_nat(field(o, 0)),
            per: dec_per(field(o, 1)),
            keys: dec_nats(field(o, 2)),
            source: dec_source(field(o, 3)),
            installation: dec_nat(field(o, 4)),
        }
    }
}

unsafe fn enc_pair(a: OwnedObj, b: OwnedObj) -> OwnedObj {
    unsafe { ctor(0, [a, b], &[]) }
}

unsafe fn enc_nat_pairs(v: &[(u64, u64)]) -> OwnedObj {
    unsafe { enc_list(v, |(a, b)| enc_pair(enc_nat(*a), enc_nat(*b))) }
}

unsafe fn dec_nat_pairs(o: Obj) -> Vec<(u64, u64)> {
    unsafe { dec_list(o, |v| (dec_nat(field(v, 0)), dec_nat(field(v, 1)))) }
}

unsafe fn enc_session(v: &Session) -> OwnedObj {
    unsafe {
        let fields = [
            enc_nat(v.entry),
            enc_nat(v.boot),
            enc_nat(v.key),
            enc_pin(&v.pin),
            enc_nat(v.installation),
        ];
        ctor(0, fields, &[v.system as u8])
    }
}

unsafe fn dec_session(o: Obj) -> Session {
    unsafe {
        Session {
            entry: dec_nat(field(o, 0)),
            system: System::dec(byte(o, 5, 0).into()),
            boot: dec_nat(field(o, 1)),
            key: dec_nat(field(o, 2)),
            pin: dec_pin(field(o, 3)),
            installation: dec_nat(field(o, 4)),
        }
    }
}

unsafe fn enc_halted(v: &Halted) -> OwnedObj {
    unsafe {
        let fields = [enc_nat(v.entry), enc_nat(v.key)];
        ctor(0, fields, &[v.system as u8, v.reason as u8])
    }
}

unsafe fn dec_halted(o: Obj) -> Halted {
    unsafe {
        Halted {
            entry: dec_nat(field(o, 0)),
            system: System::dec(byte(o, 2, 0).into()),
            key: dec_nat(field(o, 1)),
            reason: Halt::dec(byte(o, 2, 1).into()),
        }
    }
}

unsafe fn enc_awaited(v: &Awaited) -> OwnedObj {
    unsafe {
        let fields = [enc_nat(v.entry), enc_keys(&v.expect)];
        ctor(0, fields, &[v.into as u8])
    }
}

unsafe fn dec_awaited(o: Obj) -> Awaited {
    unsafe {
        Awaited {
            entry: dec_nat(field(o, 0)),
            into: System::dec(byte(o, 2, 0).into()),
            expect: dec_keys(field(o, 1)),
        }
    }
}

unsafe fn enc_group(v: &PublicationGroup) -> OwnedObj {
    unsafe {
        let observations = enc_list(&v.observations, |keys| enc_nats(keys));
        ctor(0, [enc_nat(v.entry), observations], &[])
    }
}

unsafe fn dec_group(o: Obj) -> PublicationGroup {
    unsafe {
        PublicationGroup {
            entry: dec_nat(field(o, 0)),
            observations: dec_list(field(o, 1), |keys| dec_nats(keys)),
        }
    }
}

unsafe fn enc_knowledge(k: &Knowledge) -> OwnedObj {
    unsafe {
        let fields = [
            enc_nats(&k.consumed),
            enc_list(&k.pins, |v| enc_pin(v)),
            enc_list(&k.snapshot, |(entry, keys)| {
                enc_pair(enc_nat(*entry), enc_keys(keys))
            }),
            enc_nat_pairs(&k.boot),
            enc_list(&k.awaiting, |v| enc_awaited(v)),
            enc_list(&k.confirmed, |(entry, system)| {
                let system = OwnedObj::new(rt::lean_box(*system as usize));
                enc_pair(enc_nat(*entry), system)
            }),
            enc_list(&k.sessions, |v| enc_session(v)),
            enc_list(&k.halts, |v| enc_halted(v)),
            enc_list(&k.publication_groups, |v| enc_group(v)),
            enc_nat_pairs(&k.installed_generation),
            enc_nats(&k.pending_reinstall),
            enc_nats(&k.pending_verification),
        ];
        ctor(0, fields, &[])
    }
}

unsafe fn dec_knowledge(o: Obj) -> Knowledge {
    unsafe {
        Knowledge {
            consumed: dec_nats(field(o, 0)),
            pins: dec_list(field(o, 1), |v| dec_pin(v)),
            snapshot: dec_list(field(o, 2), |v| {
                (dec_nat(field(v, 0)), dec_keys(field(v, 1)))
            }),
            boot: dec_nat_pairs(field(o, 3)),
            awaiting: dec_list(field(o, 4), |v| dec_awaited(v)),
            confirmed: dec_list(field(o, 5), |v| {
                let system = System::dec(rt::lean_unbox(field(v, 1)));
                (dec_nat(field(v, 0)), system)
            }),
            sessions: dec_list(field(o, 6), |v| dec_session(v)),
            halts: dec_list(field(o, 7), |v| dec_halted(v)),
            publication_groups: dec_list(field(o, 8), |v| dec_group(v)),
            installed_generation: dec_nat_pairs(field(o, 9)),
            pending_reinstall: dec_nats(field(o, 10)),
            pending_verification: dec_nats(field(o, 11)),
        }
    }
}

unsafe fn enc_event(event: &Event) -> OwnedObj {
    unsafe {
        match event {
            Event::Reset { entry, into } => ctor(0, [enc_nat(*entry)], &[*into as u8]),
            Event::RescueLast { entry, keys } => ctor(1, [enc_nat(*entry), enc_keys(keys)], &[]),
            Event::ReadyToReset { entry, keys } => ctor(2, [enc_nat(*entry), enc_nats(keys)], &[]),
            Event::Attest {
                entry,
                per,
                keys,
                author,
                durable,
            } => {
                let fields = [
                    enc_nat(*entry),
                    enc_per(*per),
                    enc_nats(keys),
                    enc_nat(*author),
                ];
                ctor(3, fields, &[u8::from(*durable)])
            }
            Event::Published { entry, per, keys } => {
                ctor(4, [enc_nat(*entry), enc_per(*per), enc_nats(keys)], &[])
            }
            Event::Reinstall { entry } => ctor(5, [enc_nat(*entry)], &[]),
            Event::Restore { entry } => ctor(6, [enc_nat(*entry)], &[]),
            Event::Verify {
                entry,
                keys,
                authorized,
                durable,
            } => {
                let flags = [u8::from(*authorized), u8::from(*durable)];
                ctor(7, [enc_nat(*entry), enc_keys(keys)], &flags)
            }
            Event::Restart => OwnedObj::new(rt::lean_box(8)),
            Event::Claim { entry, per, keys } => {
                ctor(9, [enc_nat(*entry), enc_per(*per), enc_nats(keys)], &[])
            }
            Event::Connect { entry, system, key } => {
                ctor(10, [enc_nat(*entry), enc_nat(*key)], &[*system as u8])
            }
        }
    }
}

/// `TauWeb.Pins.current`: the rules as they stand.
pub fn current_params() -> Params {
    // SAFETY: returns an owned (persistent) Lean `Params`.
    unsafe { dec_params(OwnedObj::new(raw::l_TauWeb_Pins_current()).get()) }
}

/// `TauWeb.Pins.init`: nothing known.
pub fn init() -> Knowledge {
    // SAFETY: returns an owned (persistent) Lean `Knowledge`.
    unsafe { dec_knowledge(OwnedObj::new(raw::l_TauWeb_Pins_init()).get()) }
}

/// Whether a source may pin what it names for a machine.
pub fn admits(p: Params, source: Source, per: Per, entry: u64) -> bool {
    // SAFETY: borrows every argument.
    unsafe {
        let (p, s) = (enc_params(p), enc_source(source));
        let (pr, m) = (enc_per(per), enc_nat(entry));
        raw::l_TauWeb_Pins_admits(p.get(), s.get(), pr.get(), m.get()) != 0
    }
}

/// The pin held for a machine, per what is asked, whether or not it may be used yet.
pub fn pin_at(k: &Knowledge, entry: u64, per: Per) -> Option<Pin> {
    // SAFETY: borrows every argument and returns an owned `Option Pin`.
    unsafe {
        let (k, m, pr) = (enc_knowledge(k), enc_nat(entry), enc_per(per));
        let r = OwnedObj::new(raw::l_TauWeb_Pins_pinAt(k.get(), m.get(), pr.get()));
        dec_option(r.get()).map(|pin| dec_pin(pin))
    }
}

/// The pin a connection to that system is checked against, if there is one to check against.
pub fn pin_for(k: &Knowledge, entry: u64, system: System) -> Option<Pin> {
    // SAFETY: borrows every argument and returns an owned `Option Pin`.
    unsafe {
        let (k, m) = (enc_knowledge(k), enc_nat(entry));
        let r = OwnedObj::new(raw::l_TauWeb_Pins_pinFor(k.get(), m.get(), system as u8));
        dec_option(r.get()).map(|pin| dec_pin(pin))
    }
}

/// The whole handshake decision for one presented key.
pub fn check(k: &Knowledge, entry: u64, system: System, key: u64) -> Check {
    // SAFETY: borrows every argument and returns an owned `Check`.
    unsafe {
        let (k, m, key) = (enc_knowledge(k), enc_nat(entry), enc_nat(key));
        let r = OwnedObj::new(raw::l_TauWeb_Pins_check(
            k.get(),
            m.get(),
            system as u8,
            key.get(),
        ));
        match rt::lean_obj_tag(r.get()) {
            0 => Check::Admitted(dec_pin(field(r.get(), 0))),
            1 => Check::Halted(Halt::dec(byte(r.get(), 0, 0).into())),
            t => panic!("invalid Lean Check tag: {t}"),
        }
    }
}

/// Whether a verification read is processed for a restored published pin.
pub fn offers_verification(k: &Knowledge, entry: u64) -> bool {
    // SAFETY: borrows both arguments.
    unsafe {
        let (k, m) = (enc_knowledge(k), enc_nat(entry));
        raw::l_TauWeb_Pins_offersVerification(k.get(), m.get()) != 0
    }
}

/// Whether another verification read could still release a restored pin.
pub fn retry_available(p: Params, k: &Knowledge, entry: u64) -> bool {
    // SAFETY: borrows every argument.
    unsafe {
        let (p, k, m) = (enc_params(p), enc_knowledge(k), enc_nat(entry));
        raw::l_TauWeb_Pins_retryAvailable(p.get(), k.get(), m.get()) != 0
    }
}

/// One event of the pin lifecycle.
pub fn step(p: Params, k: &Knowledge, event: &Event) -> Knowledge {
    // SAFETY: borrows `p`, consumes `k` and the event, and returns an owned `Knowledge`.
    unsafe {
        let (p, k, e) = (enc_params(p), enc_knowledge(k), enc_event(event));
        let r = OwnedObj::new(raw::l_TauWeb_Pins_step(p.get(), k.into_raw(), e.into_raw()));
        dec_knowledge(r.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::guards::released;

    #[test]
    fn a_decode_panic_still_releases_every_owned_object() {
        // `Nat`s past `u64::MAX` in the deepest list of a pin are refused mid-decode while the
        // whole knowledge around them is still owned.
        let refused = released(|| unsafe {
            let max = enc_nat(u64::MAX);
            let past = OwnedObj::new(rt::nat::lean_nat_succ(max.get()));
            let keys = ctor(1, [past, enc_nats(&[7])], &[]);
            let source = OwnedObj::new(rt::lean_box(3));
            let pin = ctor(
                0,
                [enc_nat(1), enc_per(Per::Machine), keys, source, enc_nat(0)],
                &[],
            );
            let pins = enc_option(Some(pin));
            dec_pin(field(pins.get(), 0));
        });
        // The bound the refused ordinal was compared with, the largest ordinal, and the option.
        assert_eq!(refused, (true, 3));
        // An unknown tag is refused the same way rather than read as some other source.
        let refused = released(|| unsafe {
            let unknown = OwnedObj::new(rt::lean_box(5));
            dec_source(unknown.get());
        });
        assert_eq!(refused, (true, 1));
    }

    #[test]
    fn a_completed_step_releases_every_guard() {
        let k = Knowledge {
            pins: [Pin {
                entry: u64::MAX,
                per: Per::Boot(1 << 31),
                keys: [1 << 32, u64::MAX].into(),
                source: Source::Attest(1 << 63),
                installation: 0,
            }]
            .into(),
            ..init()
        };
        let (panicked, _) = released(|| {
            assert_eq!(step(current_params(), &k, &Event::Restart), k);
        });
        assert!(!panicked);
    }
}
