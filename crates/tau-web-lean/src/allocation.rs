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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Next {
    pub machine: u32,
    pub pass: u32,
    pub handoff: u32,
}

/// Allocation journal (`STA-22b`); `entries` is newest-first, matching `Allocation.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub epoch: u32,
    pub version: u32,
    pub next: Next,
    pub entries: Vec<Entry>,
    pub restored: bool,
    pub ceremony: Option<Completion>,
}

/// Full formal allocator world; `issued` is newest-first, matching `Allocation.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct World {
    pub journal: Journal,
    pub sheet: Option<Journal>,
    pub next_seed: u32,
    pub issued: Vec<Identity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Ceremony {
        completion: Completion,
        appended: bool,
    },
    Allocate(Family),
    Created(Identity),
    Failed(Identity),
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

unsafe fn enc_params(p: Params) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [],
            &[
                u8::from(p.restored_allocates_none),
                u8::from(p.backup_recorded),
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
        let cer = match j.ceremony {
            None => OwnedObj::new(rt::lean_box(0)),
            Some(c) => ctor(1, [OwnedObj::new(rt::lean_box(c as usize))], &[]),
        };
        ctor(
            0,
            [enc_nat(j.epoch), enc_nat(j.version), next, entries, cer],
            &[u8::from(j.restored)],
        )
    }
}

unsafe fn dec_journal(o: Obj) -> Journal {
    unsafe {
        let n = rt::lean_ctor_get(o, 2);
        let cer = rt::lean_ctor_get(o, 4);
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
            ceremony: match rt::lean_obj_tag(cer) {
                0 => None,
                1 => Some(dec_completion(rt::lean_unbox(rt::lean_ctor_get(cer, 0)))),
                t => panic!("invalid Lean Option Completion tag: {t}"),
            },
            restored: rt::lean_ctor_get_uint8(o, 5 * USIZE_BYTES) != 0,
        }
    }
}

unsafe fn enc_world(w: &World) -> OwnedObj {
    unsafe {
        let sheet = match &w.sheet {
            None => OwnedObj::new(rt::lean_box(0)),
            Some(s) => ctor(1, [enc_journal(s)], &[]),
        };
        ctor(
            0,
            [
                enc_journal(&w.journal),
                sheet,
                enc_nat(w.next_seed),
                enc_list(&w.issued, |id| enc_id(*id)),
            ],
            &[],
        )
    }
}

unsafe fn dec_world(o: Obj) -> World {
    unsafe {
        let sh = rt::lean_ctor_get(o, 1);
        World {
            journal: dec_journal(rt::lean_ctor_get(o, 0)),
            sheet: match rt::lean_obj_tag(sh) {
                0 => None,
                1 => Some(dec_journal(rt::lean_ctor_get(sh, 0))),
                t => panic!("invalid Lean Option Journal tag: {t}"),
            },
            next_seed: dec_nat(rt::lean_ctor_get(o, 2)),
            issued: dec_list(rt::lean_ctor_get(o, 3), |id| dec_id(id)),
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
            Event::Failed(id) => ctor(3, [enc_id(id)], &[]),
            Event::Destroy(id) => ctor(4, [enc_id(id)], &[]),
            Event::ExportSheet => OwnedObj::new(rt::lean_box(5)),
            Event::Restore => OwnedObj::new(rt::lean_box(6)),
            Event::Replace => OwnedObj::new(rt::lean_box(7)),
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
        match rt::lean_obj_tag(r.get()) {
            0 => None,
            1 => {
                let row = rt::lean_ctor_get(r.get(), 0);
                Some(RoleRow {
                    family: dec_family(rt::lean_ctor_get_uint8(row, 0)),
                    credential: dec_cred(rt::lean_ctor_get_uint8(row, 1)),
                    secret: dec_secret(rt::lean_ctor_get_uint8(row, 2)),
                })
            }
            t => panic!("invalid Lean Option Row tag: {t}"),
        }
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
        Params {
            restored_allocates_none: rt::lean_ctor_get_uint8(r.get(), 0) != 0,
            backup_recorded: rt::lean_ctor_get_uint8(r.get(), 1) != 0,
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
    // SAFETY: borrows `p` and `e`, consumes `w` (transferred out of its guard at the call), and
    // returns an owned `World`.
    unsafe {
        let (p, e, w) = (enc_params(params), enc_event(event), enc_world(world));
        let r = OwnedObj::new(raw::l_TauWeb_Allocation_step(
            p.get(),
            w.into_raw(),
            e.get(),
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
        // Params, event and result; `step` consumes the world.
        assert_eq!(normal, (false, 3));
        world.next_seed = u32::MAX;
        // Lean returns `nextSeed = 2^32`, which `dec_nat` refuses mid-decode.
        assert_eq!(
            released(|| drop(step(params, &world, &Event::Replace))),
            (true, 3)
        );
    }
}
