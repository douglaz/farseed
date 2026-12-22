//! Safe facade over the offline-extracted `TauWeb.Allocation` formal module.
//!
//! Uses `core` + `alloc` only and encodes/decodes all `Nat` fields through `leanfran_runtime::nat`
//! so values at and above `2^31` behave identically on 64-bit hosts and 32-bit `wasm32`.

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

unsafe fn ctor(tag: u32, objs: &[Obj], bytes: &[u8]) -> Obj {
    unsafe {
        let o = rt::lean_alloc_ctor(tag, objs.len() as u32, bytes.len() as u32);
        for (i, &field) in objs.iter().enumerate() {
            rt::lean_ctor_set(o, i as u32, field);
        }
        let base = objs.len() as u32 * USIZE_BYTES;
        for (i, &b) in bytes.iter().enumerate() {
            rt::lean_ctor_set_uint8(o, base + i as u32, b);
        }
        o
    }
}

/// Encodes `u32` via `lean_usize_to_nat` so values `>= 2^31` allocate an `MpzObject` on `wasm32`.
unsafe fn enc_nat(v: u32) -> Obj {
    unsafe { rt::nat::lean_usize_to_nat(v as usize) }
}

/// Decodes a borrowed Lean `Nat` into `u32`, panicking fail-closed if it exceeds `u32::MAX`.
unsafe fn dec_nat(o: Obj) -> u32 {
    unsafe {
        if rt::lean_is_scalar(o) {
            return u32::try_from(rt::lean_unbox(o)).expect("Lean Nat exceeds u32::MAX");
        }
        let max = rt::nat::lean_usize_to_nat(u32::MAX as usize);
        let fits = rt::lean_nat_dec_le(o, max);
        rt::lean_dec(max);
        assert_eq!(fits, 1, "Lean Nat exceeds u32::MAX");
        rt::lean_uint32_of_nat(o)
    }
}

unsafe fn enc_id(id: Identity) -> Obj {
    unsafe {
        ctor(
            0,
            &[enc_nat(id.epoch), enc_nat(id.version), enc_nat(id.index)],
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

unsafe fn enc_list<T>(items: &[T], mut f: impl FnMut(&T) -> Obj) -> Obj {
    unsafe {
        let mut list = rt::lean_box(0);
        for item in items.iter().rev() {
            list = ctor(1, &[f(item), list], &[]);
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

unsafe fn enc_journal(j: &Journal) -> Obj {
    unsafe {
        let next = ctor(
            0,
            &[
                enc_nat(j.next.machine),
                enc_nat(j.next.pass),
                enc_nat(j.next.handoff),
            ],
            &[],
        );
        let entries = enc_list(&j.entries, |e| ctor(0, &[enc_id(e.id)], &[e.status as u8]));
        let cer = match j.ceremony {
            None => rt::lean_box(0),
            Some(c) => ctor(1, &[rt::lean_box(c as usize)], &[]),
        };
        ctor(
            0,
            &[enc_nat(j.epoch), enc_nat(j.version), next, entries, cer],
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

unsafe fn enc_world(w: &World) -> Obj {
    unsafe {
        let sheet = match &w.sheet {
            None => rt::lean_box(0),
            Some(s) => ctor(1, &[enc_journal(s)], &[]),
        };
        ctor(
            0,
            &[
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

unsafe fn enc_event(ev: &Event) -> Obj {
    unsafe {
        match *ev {
            Event::Ceremony {
                completion,
                appended,
            } => ctor(0, &[], &[completion as u8, u8::from(appended)]),
            Event::Allocate(f) => ctor(1, &[], &[f as u8]),
            Event::Created(id) => ctor(2, &[enc_id(id)], &[]),
            Event::Failed(id) => ctor(3, &[enc_id(id)], &[]),
            Event::Destroy(id) => ctor(4, &[enc_id(id)], &[]),
            Event::ExportSheet => rt::lean_box(5),
            Event::Restore => rt::lean_box(6),
            Event::Replace => rt::lean_box(7),
        }
    }
}

pub fn role_count() -> u32 {
    // SAFETY: returns a persistent Lean `Nat`.
    unsafe {
        let r = raw::l_TauWeb_Allocation_count();
        let out = dec_nat(r);
        rt::lean_dec(r);
        out
    }
}

pub fn role_row(role: u32) -> Option<RoleRow> {
    // SAFETY: borrows `role_obj` and returns a persistent `Option Row`.
    unsafe {
        let role_obj = enc_nat(role);
        let r = raw::l_TauWeb_Allocation_row(role_obj);
        rt::lean_dec(role_obj);
        let out = match rt::lean_obj_tag(r) {
            0 => None,
            1 => {
                let row = rt::lean_ctor_get(r, 0);
                Some(RoleRow {
                    family: dec_family(rt::lean_ctor_get_uint8(row, 0)),
                    credential: dec_cred(rt::lean_ctor_get_uint8(row, 1)),
                    secret: dec_secret(rt::lean_ctor_get_uint8(row, 2)),
                })
            }
            t => panic!("invalid Lean Option Row tag: {t}"),
        };
        rt::lean_dec(r);
        out
    }
}

pub fn index_limit() -> u32 {
    // SAFETY: returns a persistent Lean `Nat` (`2^31`).
    unsafe {
        let r = raw::l_TauWeb_Allocation_indexLimit();
        let out = dec_nat(r);
        rt::lean_dec(r);
        assert_eq!(out, 1u32 << 31, "TauWeb.Allocation.indexLimit must be 2^31");
        out
    }
}

pub fn current_params() -> Params {
    // SAFETY: returns a persistent Lean `Params`.
    unsafe {
        let r = raw::l_TauWeb_Allocation_current();
        let out = Params {
            restored_allocates_none: rt::lean_ctor_get_uint8(r, 0) != 0,
            backup_recorded: rt::lean_ctor_get_uint8(r, 1) != 0,
        };
        rt::lean_dec(r);
        out
    }
}

pub fn init_world() -> World {
    // SAFETY: returns a persistent Lean `World`.
    unsafe {
        let r = raw::l_TauWeb_Allocation_init();
        let out = dec_world(r);
        rt::lean_dec(r);
        out
    }
}

pub fn admits(params: Params, journal: &Journal, family: Family) -> bool {
    // SAFETY: `l_TauWeb_Allocation_admits` borrows both `p` and `j`.
    unsafe {
        let p = ctor(
            0,
            &[],
            &[
                u8::from(params.restored_allocates_none),
                u8::from(params.backup_recorded),
            ],
        );
        let j = enc_journal(journal);
        let ok = raw::l_TauWeb_Allocation_admits(p, j, family as u8);
        rt::lean_dec(p);
        rt::lean_dec(j);
        ok != 0
    }
}

pub fn fresh(journal: &Journal, family: Family) -> Identity {
    // SAFETY: borrows `j` and returns an owned `Identity`.
    unsafe {
        let j = enc_journal(journal);
        let r = raw::l_TauWeb_Allocation_Journal_fresh(j, family as u8);
        rt::lean_dec(j);
        let out = dec_id(r);
        rt::lean_dec(r);
        out
    }
}

pub fn step(params: Params, world: &World, event: &Event) -> World {
    // SAFETY: borrows `p` and `e`, consumes `w`, and returns an owned `World`.
    unsafe {
        let p = ctor(
            0,
            &[],
            &[
                u8::from(params.restored_allocates_none),
                u8::from(params.backup_recorded),
            ],
        );
        let w = enc_world(world);
        let e = enc_event(event);
        let r = raw::l_TauWeb_Allocation_step(p, w, e);
        rt::lean_dec(p);
        rt::lean_dec(e);
        let out = dec_world(r);
        rt::lean_dec(r);
        out
    }
}
