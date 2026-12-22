//! Safe facade over the offline-extracted `TauWeb.Allocation` formal module.
//!
//! Uses `core` + `alloc` only and encodes/decodes all `Nat` fields through `leanfran_runtime::nat`
//! so values at and above `2^31` behave identically on 64-bit targets and 32-bit `wasm32`.
//! Every owned Lean object sits in an [`OwnedObj`] guard, so a fail-closed decode panic still
//! releases it while unwinding.

use alloc::vec::Vec;
use core::mem::size_of;
use leanfran_runtime::{self as rt, Obj};

use crate::generated::allocation as raw;

const USIZE_BYTES: u32 = size_of::<usize>() as u32;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Machine = 0,
    Pass = 1,
    Handoff = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    SshClient = 0,
    AttestSender = 1,
    AttestRecipient = 2,
    Relay = 3,
    PostHarness = 4,
    AttestAuthority = 5,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    Ed25519Seed = 0,
    Secp256k1 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleRow {
    pub family: Family,
    pub credential: Credential,
    pub secret: Secret,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Reserved = 0,
    Created = 1,
    Failed = 2,
    Destroyed = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    FullReentry = 0,
    Skipped = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub restored_allocates_none: bool,
    pub backup_recorded: bool,
    pub unsent_failure: bool,
    pub failure_durable: bool,
    pub sender_fence: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub epoch: u32,
    pub version: u32,
    pub family: Family,
    pub index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Identity,
    pub status: Status,
}

/// An admitted entry, predecessor and machine association; every transition retains it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub allocation: Identity,
    pub entry: u32,
    pub predecessor: Option<Identity>,
    pub machine: Option<u32>,
}

/// An admitted failure proof: the allocation and the sequence the writer checked it against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub id: Identity,
    pub checked_sequence: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Next {
    pub machine: u32,
    pub pass: u32,
    pub handoff: u32,
}

/// Allocation journal (`STA-22b`); every list is newest-first, matching `Allocation.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub epoch: u32,
    pub version: u32,
    pub next: Next,
    pub entries: Vec<Entry>,
    pub restored: bool,
    pub ceremony: Option<Completion>,
    pub create_intents: Vec<Identity>,
    pub mappings: Vec<Mapping>,
    pub sequence: u32,
    pub failures: Vec<Failure>,
}

/// Full formal allocator world; every list is newest-first, matching `Allocation.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct World {
    pub journal: Journal,
    pub sheet: Option<Journal>,
    pub next_seed: u32,
    pub issued: Vec<Identity>,
    pub pending: Vec<Identity>,
    pub sent: Vec<Identity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Ceremony {
        completion: Completion,
        appended: bool,
    },
    Allocate(Family),
    Created(Identity),
    Failed {
        id: Identity,
        checked_sequence: u32,
        appended: bool,
    },
    BeginCreate(Identity),
    CreateIntent {
        id: Identity,
        appended: bool,
    },
    SendCreate {
        id: Identity,
        appended: bool,
    },
    Inconclusive(u32),
    Replay,
    Destroy(Identity),
    ExportSheet,
    Restore,
    Replace,
}

fn dec_family(t: u8) -> Family {
    match t {
        0 => Family::Machine,
        1 => Family::Pass,
        2 => Family::Handoff,
        _ => panic!("invalid Lean Family tag: {t}"),
    }
}

fn dec_cred(t: u8) -> Credential {
    match t {
        0 => Credential::SshClient,
        1 => Credential::AttestSender,
        2 => Credential::AttestRecipient,
        3 => Credential::Relay,
        4 => Credential::PostHarness,
        5 => Credential::AttestAuthority,
        _ => panic!("invalid Lean Credential tag: {t}"),
    }
}

fn dec_secret(t: u8) -> Secret {
    match t {
        0 => Secret::Ed25519Seed,
        1 => Secret::Secp256k1,
        _ => panic!("invalid Lean Secret tag: {t}"),
    }
}

fn dec_status(t: u8) -> Status {
    match t {
        0 => Status::Reserved,
        1 => Status::Created,
        2 => Status::Failed,
        3 => Status::Destroyed,
        _ => panic!("invalid Lean Status tag: {t}"),
    }
}

fn dec_completion(t: usize) -> Completion {
    match t {
        0 => Completion::FullReentry,
        1 => Completion::Skipped,
        _ => panic!("invalid Lean Completion tag: {t}"),
    }
}

/// One owned Lean reference, released on drop — including while a decode panic unwinds.
struct OwnedObj(Obj);

impl OwnedObj {
    fn new(o: Obj) -> Self {
        #[cfg(test)]
        tests::count(1, 0);
        Self(o)
    }

    fn get(&self) -> Obj {
        self.0
    }

    /// Hands the reference to a callee that consumes it.
    fn into_raw(self) -> Obj {
        #[cfg(test)]
        tests::count(-1, 0);
        let o = self.0;
        core::mem::forget(self);
        o
    }
}

impl Drop for OwnedObj {
    fn drop(&mut self) {
        #[cfg(test)]
        tests::count(-1, 1);
        // SAFETY: the guard holds exactly one reference.
        unsafe { rt::lean_dec(self.0) }
    }
}

unsafe fn ctor<const N: usize>(tag: u32, objs: [OwnedObj; N], bytes: &[u8]) -> OwnedObj {
    unsafe {
        let o = rt::lean_alloc_ctor(tag, N as u32, bytes.len() as u32);
        for (i, field) in objs.into_iter().enumerate() {
            rt::lean_ctor_set(o, i as u32, field.into_raw());
        }
        let base = N as u32 * USIZE_BYTES;
        for (i, &b) in bytes.iter().enumerate() {
            rt::lean_ctor_set_uint8(o, base + i as u32, b);
        }
        OwnedObj::new(o)
    }
}

/// Encodes `u32` via `lean_usize_to_nat` so values `>= 2^31` allocate an `MpzObject` on `wasm32`.
unsafe fn enc_nat(v: u32) -> OwnedObj {
    unsafe { OwnedObj::new(rt::nat::lean_usize_to_nat(v as usize)) }
}

/// Decodes a borrowed Lean `Nat` into `u32`, panicking fail-closed if it exceeds `u32::MAX`.
unsafe fn dec_nat(o: Obj) -> u32 {
    unsafe {
        if rt::lean_is_scalar(o) {
            return u32::try_from(rt::lean_unbox(o)).expect("Lean Nat exceeds u32::MAX");
        }
        let fits = rt::lean_nat_dec_le(o, enc_nat(u32::MAX).get());
        assert_eq!(fits, 1, "Lean Nat exceeds u32::MAX");
        rt::lean_uint32_of_nat(o)
    }
}

unsafe fn enc_id(id: Identity) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [enc_nat(id.epoch), enc_nat(id.version), enc_nat(id.index)],
            &[id.family as u8],
        )
    }
}

unsafe fn dec_id(o: Obj) -> Identity {
    unsafe {
        Identity {
            epoch: dec_nat(rt::lean_ctor_get(o, 0)),
            version: dec_nat(rt::lean_ctor_get(o, 1)),
            index: dec_nat(rt::lean_ctor_get(o, 2)),
            family: dec_family(rt::lean_ctor_get_uint8(o, 3 * USIZE_BYTES)),
        }
    }
}

unsafe fn enc_list<T>(items: &[T], mut f: impl FnMut(&T) -> OwnedObj) -> OwnedObj {
    unsafe {
        let mut list = OwnedObj::new(rt::lean_box(0));
        for item in items.iter().rev() {
            list = ctor(1, [f(item), list], &[]);
        }
        list
    }
}

unsafe fn dec_list<T>(mut list: Obj, mut f: impl FnMut(Obj) -> T) -> Vec<T> {
    unsafe {
        let mut out = Vec::new();
        while rt::lean_obj_tag(list) == 1 {
            out.push(f(rt::lean_ctor_get(list, 0)));
            list = rt::lean_ctor_get(list, 1);
        }
        assert_eq!(rt::lean_obj_tag(list), 0, "invalid Lean List tag");
        out
    }
}

unsafe fn enc_ids(ids: &[Identity]) -> OwnedObj {
    unsafe { enc_list(ids, |id| enc_id(*id)) }
}

unsafe fn dec_ids(list: Obj) -> Vec<Identity> {
    unsafe { dec_list(list, |id| dec_id(id)) }
}

unsafe fn enc_option(value: Option<OwnedObj>) -> OwnedObj {
    unsafe {
        match value {
            None => OwnedObj::new(rt::lean_box(0)),
            Some(o) => ctor(1, [o], &[]),
        }
    }
}

/// The borrowed payload of a Lean `Option`.
unsafe fn dec_option(o: Obj) -> Option<Obj> {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => None,
            1 => Some(rt::lean_ctor_get(o, 0)),
            t => panic!("invalid Lean Option tag: {t}"),
        }
    }
}

unsafe fn enc_mapping(m: &Mapping) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_id(m.allocation),
                enc_nat(m.entry),
                enc_option(m.predecessor.map(|id| enc_id(id))),
                enc_option(m.machine.map(|n| enc_nat(n))),
            ],
            &[],
        )
    }
}

unsafe fn dec_mapping(o: Obj) -> Mapping {
    unsafe {
        Mapping {
            allocation: dec_id(rt::lean_ctor_get(o, 0)),
            entry: dec_nat(rt::lean_ctor_get(o, 1)),
            predecessor: dec_option(rt::lean_ctor_get(o, 2)).map(|id| dec_id(id)),
            machine: dec_option(rt::lean_ctor_get(o, 3)).map(|n| dec_nat(n)),
        }
    }
}

unsafe fn enc_params(p: Params) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [],
            &[
                u8::from(p.restored_allocates_none),
                u8::from(p.backup_recorded),
                u8::from(p.unsent_failure),
                u8::from(p.failure_durable),
                u8::from(p.sender_fence),
            ],
        )
    }
}

unsafe fn enc_journal(j: &Journal) -> OwnedObj {
    unsafe {
        let next = ctor(
            0,
            [
                enc_nat(j.next.machine),
                enc_nat(j.next.pass),
                enc_nat(j.next.handoff),
            ],
            &[],
        );
        let entries = enc_list(&j.entries, |e| ctor(0, [enc_id(e.id)], &[e.status as u8]));
        let cer = enc_option(j.ceremony.map(|c| OwnedObj::new(rt::lean_box(c as usize))));
        let failures = enc_list(&j.failures, |f| {
            ctor(0, [enc_id(f.id), enc_nat(f.checked_sequence)], &[])
        });
        ctor(
            0,
            [
                enc_nat(j.epoch),
                enc_nat(j.version),
                next,
                entries,
                cer,
                enc_ids(&j.create_intents),
                enc_list(&j.mappings, |m| enc_mapping(m)),
                enc_nat(j.sequence),
                failures,
            ],
            &[u8::from(j.restored)],
        )
    }
}

unsafe fn dec_journal(o: Obj) -> Journal {
    unsafe {
        let n = rt::lean_ctor_get(o, 2);
        Journal {
            epoch: dec_nat(rt::lean_ctor_get(o, 0)),
            version: dec_nat(rt::lean_ctor_get(o, 1)),
            next: Next {
                machine: dec_nat(rt::lean_ctor_get(n, 0)),
                pass: dec_nat(rt::lean_ctor_get(n, 1)),
                handoff: dec_nat(rt::lean_ctor_get(n, 2)),
            },
            entries: dec_list(rt::lean_ctor_get(o, 3), |e| Entry {
                id: dec_id(rt::lean_ctor_get(e, 0)),
                status: dec_status(rt::lean_ctor_get_uint8(e, USIZE_BYTES)),
            }),
            ceremony: dec_option(rt::lean_ctor_get(o, 4))
                .map(|c| dec_completion(rt::lean_unbox(c))),
            create_intents: dec_ids(rt::lean_ctor_get(o, 5)),
            mappings: dec_list(rt::lean_ctor_get(o, 6), |m| dec_mapping(m)),
            sequence: dec_nat(rt::lean_ctor_get(o, 7)),
            failures: dec_list(rt::lean_ctor_get(o, 8), |f| Failure {
                id: dec_id(rt::lean_ctor_get(f, 0)),
                checked_sequence: dec_nat(rt::lean_ctor_get(f, 1)),
            }),
            restored: rt::lean_ctor_get_uint8(o, 9 * USIZE_BYTES) != 0,
        }
    }
}

unsafe fn enc_world(w: &World) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_journal(&w.journal),
                enc_option(w.sheet.as_ref().map(|s| enc_journal(s))),
                enc_nat(w.next_seed),
                enc_ids(&w.issued),
                enc_ids(&w.pending),
                enc_ids(&w.sent),
            ],
            &[],
        )
    }
}

unsafe fn dec_world(o: Obj) -> World {
    unsafe {
        World {
            journal: dec_journal(rt::lean_ctor_get(o, 0)),
            sheet: dec_option(rt::lean_ctor_get(o, 1)).map(|s| dec_journal(s)),
            next_seed: dec_nat(rt::lean_ctor_get(o, 2)),
            issued: dec_ids(rt::lean_ctor_get(o, 3)),
            pending: dec_ids(rt::lean_ctor_get(o, 4)),
            sent: dec_ids(rt::lean_ctor_get(o, 5)),
        }
    }
}

unsafe fn enc_event(ev: &Event) -> OwnedObj {
    unsafe {
        match *ev {
            Event::Ceremony {
                completion,
                appended,
            } => ctor(0, [], &[completion as u8, u8::from(appended)]),
            Event::Allocate(f) => ctor(1, [], &[f as u8]),
            Event::Created(id) => ctor(2, [enc_id(id)], &[]),
            Event::Failed {
                id,
                checked_sequence,
                appended,
            } => ctor(
                3,
                [enc_id(id), enc_nat(checked_sequence)],
                &[u8::from(appended)],
            ),
            Event::BeginCreate(id) => ctor(4, [enc_id(id)], &[]),
            Event::CreateIntent { id, appended } => ctor(5, [enc_id(id)], &[u8::from(appended)]),
            Event::SendCreate { id, appended } => ctor(6, [enc_id(id)], &[u8::from(appended)]),
            Event::Inconclusive(reason) => ctor(7, [enc_nat(reason)], &[]),
            Event::Replay => OwnedObj::new(rt::lean_box(8)),
            Event::Destroy(id) => ctor(9, [enc_id(id)], &[]),
            Event::ExportSheet => OwnedObj::new(rt::lean_box(10)),
            Event::Restore => OwnedObj::new(rt::lean_box(11)),
            Event::Replace => OwnedObj::new(rt::lean_box(12)),
        }
    }
}

pub fn role_count() -> u32 {
    // SAFETY: returns an owned (persistent) Lean `Nat`.
    unsafe {
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_count());
        dec_nat(r.get())
    }
}

pub fn role_row(role: u32) -> Option<RoleRow> {
    // SAFETY: borrows `role` and returns an owned (persistent) `Option Row`.
    unsafe {
        let role = enc_nat(role);
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_row(role.get()));
        dec_option(r.get()).map(|row| RoleRow {
            family: dec_family(rt::lean_ctor_get_uint8(row, 0)),
            credential: dec_cred(rt::lean_ctor_get_uint8(row, 1)),
            secret: dec_secret(rt::lean_ctor_get_uint8(row, 2)),
        })
    }
}

pub fn index_limit() -> u32 {
    // SAFETY: returns an owned (persistent) Lean `Nat` (`2^31`).
    let out = unsafe {
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_indexLimit());
        dec_nat(r.get())
    };
    assert_eq!(out, 1u32 << 31, "TauWeb.Allocation.indexLimit must be 2^31");
    out
}

pub fn current_params() -> Params {
    // SAFETY: returns an owned (persistent) Lean `Params`.
    unsafe {
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_current());
        let guard = |at| rt::lean_ctor_get_uint8(r.get(), at) != 0;
        Params {
            restored_allocates_none: guard(0),
            backup_recorded: guard(1),
            unsent_failure: guard(2),
            failure_durable: guard(3),
            sender_fence: guard(4),
        }
    }
}

pub fn init_world() -> World {
    // SAFETY: returns an owned (persistent) Lean `World`.
    unsafe {
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_init());
        dec_world(r.get())
    }
}

pub fn admits(params: Params, journal: &Journal, family: Family) -> bool {
    // SAFETY: `l_TauWeb_Allocation_admits` borrows both `p` and `j`.
    unsafe {
        let (p, j) = (enc_params(params), enc_journal(journal));
        raw::l_TauWeb_Allocation_admits(p.get(), j.get(), family as u8) != 0
    }
}

pub fn fresh(journal: &Journal, family: Family) -> Identity {
    // SAFETY: borrows `j` and returns an owned `Identity`.
    unsafe {
        let j = enc_journal(journal);
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_Journal_fresh(
            j.get(),
            family as u8,
        ));
        dec_id(r.get())
    }
}

pub fn step(params: Params, world: &World, event: &Event) -> World {
    // SAFETY: borrows `p`, consumes `w` and `e` (transferred out of their guards at the call), and
    // returns an owned `World`.
    unsafe {
        let (p, e, w) = (enc_params(params), enc_event(event), enc_world(world));
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_step(
            p.get(),
            w.into_raw(),
            e.into_raw(),
        ));
        dec_world(r.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    std::thread_local! {
        /// Guards alive on this thread, and guards that released their reference.
        static GUARDS: Cell<(isize, usize)> = const { Cell::new((0, 0)) };
    }

    pub(super) fn count(live: isize, released: usize) {
        GUARDS.with(|g| {
            let (l, r) = g.get();
            g.set((l + live, r + released));
        });
    }

    /// Runs `f` on a fresh count; returns whether it panicked and how many guards released.
    fn released(f: impl FnOnce() + std::panic::UnwindSafe) -> (bool, usize) {
        GUARDS.with(|g| g.set((0, 0)));
        let panicked = std::panic::catch_unwind(f).is_err();
        let (live, released) = GUARDS.with(Cell::get);
        assert_eq!(live, 0, "an owned Lean object outlived its call");
        (panicked, released)
    }

    #[test]
    fn a_decode_panic_still_releases_the_owned_result() {
        let params = current_params();
        let mut world = init_world();
        let normal = released(|| drop(step(params, &world, &Event::Replace)));
        // Params and result; `step` consumes the world and the event.
        assert_eq!(normal, (false, 2));
        world.next_seed = u32::MAX;
        // Lean returns `nextSeed = 2^32`, which `dec_nat` refuses mid-decode.
        assert_eq!(
            released(|| drop(step(params, &world, &Event::Replace))),
            (true, 2)
        );
    }
}
