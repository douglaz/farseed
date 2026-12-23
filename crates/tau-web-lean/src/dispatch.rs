//! Safe facade over the offline-extracted `TauWeb.Dispatch` formal module.
//!
//! Uses `core` + `alloc` only. Every ordinal crosses as a checked `Nat` over the full `u64` range,
//! so record numbers at and above `2^31` behave identically on 64-bit targets and 32-bit `wasm32`.
//! Every owned Lean object sits in an [`OwnedObj`] guard, so a fail-closed decode panic still
//! releases it while unwinding.

use alloc::vec::Vec;
use leanfran_runtime::{self as rt, Obj};

use crate::generated::dispatch as raw;
use crate::object::{OwnedObj, USIZE_BYTES, ctor, dec_list, dec_option, enc_list, enc_option};

macro_rules! lean_enum {
    ($($(#[$doc:meta])* $name:ident { $($variant:ident),+ $(,)? })+) => {$(
        $(#[$doc])*
        #[repr(u8)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            /// Every value, in Lean constructor order.
            pub const ALL: &[Self] = &[$(Self::$variant),+];

            fn dec(tag: usize) -> Self {
                match Self::ALL.get(tag) {
                    Some(value) => *value,
                    None => panic!(concat!("invalid Lean ", stringify!($name), " tag: {}"), tag),
                }
            }
        }
    )+};
}

lean_enum! {
    Kind { Create, Reset, Reinstall, Destroy, Activate, RegisterKey, Exec, DeliveryReboot, Read, Inference }
    Standing { Unknown, Ended, Succeeded }
    Provenance { AdapterRead, PinCheckedHandshake, JobRecord, NotifyEvent, ModelText }
    ReceiptOperation { Order, Stop, Restart }
    ReceiptSource { BrowserVendorTls, ArbitraryResponse, JobOutput, NotifyEvent, ProposedText }
    Continuation { Reinstall, Abandon, AsIfDone, AsIfNotDone }
    ReadRoute { VendorEvidence, Machine }
    /// What the unresolved barrier is keyed on.
    Key { Entry, Index, Call }
    /// Where a standing disposition's reach is taken from.
    Reach { Disposed, Resource, EveryDispatch, StillUnresolved }
    /// Where a standing disposition's restriction ends.
    Lapse { Continuation, AnyIntent, FirstOperation }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Entry(u64),
    Index(u64),
    Vendor(u64),
    InferenceCap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Machine(u64),
    Inference,
}

/// The guards a dispatch decision turns on; [`current_params`] is the rules as they stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub resource_key: Key,
    pub durable_before_apply: bool,
    pub ended_below_succeeded: bool,
    pub disposition_binds_continuation: bool,
    pub reach: Reach,
    pub destructive_stops: bool,
    pub lapse: Lapse,
    pub reset_into_rescue_only: bool,
    pub newest_activation_read: bool,
    pub disposition_own_resource: bool,
    pub session_destroy_refused: bool,
    pub reset_offer_current_installation: bool,
    pub approved_reinstall_boundary: bool,
    pub failed_prerequisite_withdraws: bool,
    pub approval_reset_requires_rescue: bool,
    pub reset_offer_fresh_keys: bool,
    pub reinstall_withdrawal_effective: bool,
    pub command_hold: bool,
    pub reboot_boot_change: bool,
    pub order_association: bool,
    pub identity_exclusion: bool,
    pub deletion_contact: bool,
    pub pending_cleared: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub provenance: Provenance,
    pub resource: Resource,
    pub kind: Kind,
    pub standing: Standing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptBinding {
    pub operation: ReceiptOperation,
    pub account: u64,
    pub signed_request: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub source: ReceiptSource,
    pub call: u64,
    pub resource: Resource,
    pub target: Target,
    pub binding: ReceiptBinding,
    pub validated: bool,
    pub returned_vendor: Option<u64>,
    pub returned_withheld: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub session: u64,
    pub facts: u64,
    pub receipt_binding: Option<ReceiptBinding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    pub call: u64,
    pub target: Target,
    pub resource: Resource,
    pub kind: Kind,
    pub session: u64,
    pub approval: Approval,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disposition {
    pub resource: Resource,
    pub calls: Vec<u64>,
    pub continuation: Continuation,
}

/// One journal record. Every journal here is newest-first, matching `Dispatch.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rec {
    SessionEnd(u64),
    Deleted(u64),
    ContactMapping {
        target: Target,
        vendor: u64,
    },
    Intent(Intent),
    Observation(Observation),
    Receipt(Receipt),
    DeliveryRebootResult {
        call: u64,
        resource: Resource,
        record_boot: Option<u64>,
        observed_boot: u64,
    },
    Disposition(Disposition),
    Association {
        target: Target,
        entry: u64,
    },
    Quarantined {
        vendor: Option<u64>,
        entry: u64,
    },
    ResetPrereqs {
        entry: u64,
        installation: u64,
        keys: u64,
    },
    ReinstallApproval {
        entry: u64,
        call: u64,
        approval: Approval,
    },
    ResetCollection {
        entry: u64,
        installation: u64,
    },
    ReinstallWithdrawal {
        entry: u64,
        call: u64,
        approval: Approval,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub call: u64,
    pub target: Target,
    pub kind: Kind,
    pub session: u64,
    pub facts: u64,
    pub read_route: ReadRoute,
    pub connection: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unmapped,
    Deleted,
    Binding,
    Facts,
    Append,
    /// The unresolved calls the barrier stands on, newest first.
    Barrier(Vec<u64>),
    Continuation(Continuation),
    ApprovalActivation,
    WithdrawnApproval {
        resource: Resource,
        call: u64,
        approval: Approval,
    },
    /// The risk records' positions in the journal, oldest record first from 0.
    IdentityExclusion(Vec<u64>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Dispatched(Intent),
    Refused(Refusal),
}

/// The worker as a trace runs it: durable journal, running memory, and what it dispatched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct World {
    pub journal: Vec<Rec>,
    pub memory: Vec<Rec>,
    pub dispatched: Vec<Intent>,
    pub verdict: Option<Verdict>,
    pub waiting: Vec<(Request, Approval)>,
}

/// One trace event. `Observe` and `CollectReboot` carry what external state reported, which
/// `Dispatch.lean` reads through its `External` functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Deletion {
        vendor: u64,
        appended: bool,
    },
    AwaitConnection(Request, Approval),
    ConnectionReady {
        call: u64,
        appended: bool,
    },
    CloseConnection(u64),
    Request {
        request: Request,
        approval: Approval,
        appended: bool,
    },
    Observe {
        observation: Observation,
        appended: bool,
    },
    Receive {
        receipt: Receipt,
        appended: bool,
    },
    CollectReboot {
        call: u64,
        resource: Resource,
        record_boot: Option<u64>,
        observed_boot: u64,
        appended: bool,
    },
    Dispose {
        disposition: Disposition,
        appended: bool,
    },
    Associate {
        target: Target,
        entry: u64,
    },
    AssociateEvidence {
        vendor: u64,
        entry: u64,
        withheld: bool,
        appended: bool,
    },
    ResetPrereqs {
        entry: u64,
        keys: u64,
        appended: bool,
    },
    ApproveReinstall {
        entry: u64,
        call: u64,
        approval: Approval,
        appended: bool,
    },
    WithdrawReinstall {
        entry: u64,
        call: u64,
        approval: Approval,
        appended: bool,
    },
    EndSession {
        session: u64,
        appended: bool,
    },
    Replay,
}

/// Encodes every `u64` exactly. `lean_uint64_to_nat` narrows through `usize`, which would drop
/// the high half on `wasm32`, so a value past `usize` takes the big-number constructor.
unsafe fn enc_nat(v: u64) -> OwnedObj {
    unsafe {
        OwnedObj::new(match usize::try_from(v) {
            Ok(small) => rt::nat::lean_usize_to_nat(small),
            Err(_) => rt::nat::lean_big_uint64_to_nat(v),
        })
    }
}

/// Decodes a borrowed Lean `Nat` into `u64`, panicking fail-closed if it exceeds `u64::MAX`.
unsafe fn dec_nat(o: Obj) -> u64 {
    unsafe {
        if rt::lean_is_scalar(o) {
            return rt::lean_unbox(o) as u64;
        }
        let fits = rt::lean_nat_dec_le(o, enc_nat(u64::MAX).get());
        assert_eq!(fits, 1, "Lean Nat exceeds u64::MAX");
        rt::lean_uint64_of_nat(o)
    }
}

unsafe fn enc_opt_nat(v: Option<u64>) -> OwnedObj {
    unsafe { enc_option(v.map(|n| enc_nat(n))) }
}

unsafe fn dec_opt_nat(o: Obj) -> Option<u64> {
    unsafe { dec_option(o).map(|n| dec_nat(n)) }
}

unsafe fn enc_nats(v: &[u64]) -> OwnedObj {
    unsafe { enc_list(v, |n| enc_nat(*n)) }
}

unsafe fn dec_nats(o: Obj) -> Vec<u64> {
    unsafe { dec_list(o, |n| dec_nat(n)) }
}

/// The borrowed object field `i`.
unsafe fn field(o: Obj, i: u32) -> Obj {
    unsafe { rt::lean_ctor_get(o, i) }
}

/// The scalar field at byte `at` after `objs` object fields.
unsafe fn byte(o: Obj, objs: u32, at: u32) -> u8 {
    unsafe { rt::lean_ctor_get_uint8(o, objs * USIZE_BYTES + at) }
}

unsafe fn flag(o: Obj, objs: u32, at: u32) -> bool {
    unsafe { byte(o, objs, at) != 0 }
}

unsafe fn enc_target(t: Target) -> OwnedObj {
    unsafe {
        match t {
            Target::Entry(n) => ctor(0, [enc_nat(n)], &[]),
            Target::Index(n) => ctor(1, [enc_nat(n)], &[]),
            Target::Vendor(n) => ctor(2, [enc_nat(n)], &[]),
            Target::InferenceCap => OwnedObj::new(rt::lean_box(3)),
        }
    }
}

unsafe fn dec_target(o: Obj) -> Target {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => Target::Entry(dec_nat(field(o, 0))),
            1 => Target::Index(dec_nat(field(o, 0))),
            2 => Target::Vendor(dec_nat(field(o, 0))),
            3 => Target::InferenceCap,
            t => panic!("invalid Lean Target tag: {t}"),
        }
    }
}

unsafe fn enc_resource(r: Resource) -> OwnedObj {
    unsafe {
        match r {
            Resource::Machine(e) => ctor(0, [enc_nat(e)], &[]),
            Resource::Inference => OwnedObj::new(rt::lean_box(1)),
        }
    }
}

unsafe fn dec_resource(o: Obj) -> Resource {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => Resource::Machine(dec_nat(field(o, 0))),
            1 => Resource::Inference,
            t => panic!("invalid Lean Resource tag: {t}"),
        }
    }
}

unsafe fn enc_params(p: Params) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [],
            &[
                p.resource_key as u8,
                u8::from(p.durable_before_apply),
                u8::from(p.ended_below_succeeded),
                u8::from(p.disposition_binds_continuation),
                p.reach as u8,
                u8::from(p.destructive_stops),
                p.lapse as u8,
                u8::from(p.reset_into_rescue_only),
                u8::from(p.newest_activation_read),
                u8::from(p.disposition_own_resource),
                u8::from(p.session_destroy_refused),
                u8::from(p.reset_offer_current_installation),
                u8::from(p.approved_reinstall_boundary),
                u8::from(p.failed_prerequisite_withdraws),
                u8::from(p.approval_reset_requires_rescue),
                u8::from(p.reset_offer_fresh_keys),
                u8::from(p.reinstall_withdrawal_effective),
                u8::from(p.command_hold),
                u8::from(p.reboot_boot_change),
                u8::from(p.order_association),
                u8::from(p.identity_exclusion),
                u8::from(p.deletion_contact),
                u8::from(p.pending_cleared),
            ],
        )
    }
}

unsafe fn enc_observation(v: &Observation) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [enc_resource(v.resource)],
            &[v.provenance as u8, v.kind as u8, v.standing as u8],
        )
    }
}

unsafe fn dec_observation(o: Obj) -> Observation {
    unsafe {
        Observation {
            provenance: Provenance::dec(byte(o, 1, 0).into()),
            resource: dec_resource(field(o, 0)),
            kind: Kind::dec(byte(o, 1, 1).into()),
            standing: Standing::dec(byte(o, 1, 2).into()),
        }
    }
}

unsafe fn enc_binding(v: &ReceiptBinding) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [enc_nat(v.account), enc_nat(v.signed_request)],
            &[v.operation as u8],
        )
    }
}

unsafe fn dec_binding(o: Obj) -> ReceiptBinding {
    unsafe {
        ReceiptBinding {
            operation: ReceiptOperation::dec(byte(o, 2, 0).into()),
            account: dec_nat(field(o, 0)),
            signed_request: dec_nat(field(o, 1)),
        }
    }
}

unsafe fn enc_receipt(v: &Receipt) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_nat(v.call),
                enc_resource(v.resource),
                enc_target(v.target),
                enc_binding(&v.binding),
                enc_opt_nat(v.returned_vendor),
            ],
            &[
                v.source as u8,
                u8::from(v.validated),
                u8::from(v.returned_withheld),
            ],
        )
    }
}

unsafe fn dec_receipt(o: Obj) -> Receipt {
    unsafe {
        Receipt {
            source: ReceiptSource::dec(byte(o, 5, 0).into()),
            call: dec_nat(field(o, 0)),
            resource: dec_resource(field(o, 1)),
            target: dec_target(field(o, 2)),
            binding: dec_binding(field(o, 3)),
            validated: flag(o, 5, 1),
            returned_vendor: dec_opt_nat(field(o, 4)),
            returned_withheld: flag(o, 5, 2),
        }
    }
}

unsafe fn enc_approval(v: &Approval) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_nat(v.session),
                enc_nat(v.facts),
                enc_option(v.receipt_binding.as_ref().map(|b| enc_binding(b))),
            ],
            &[],
        )
    }
}

unsafe fn dec_approval(o: Obj) -> Approval {
    unsafe {
        Approval {
            session: dec_nat(field(o, 0)),
            facts: dec_nat(field(o, 1)),
            receipt_binding: dec_option(field(o, 2)).map(|b| dec_binding(b)),
        }
    }
}

unsafe fn enc_intent(v: &Intent) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_nat(v.call),
                enc_target(v.target),
                enc_resource(v.resource),
                enc_nat(v.session),
                enc_approval(&v.approval),
            ],
            &[v.kind as u8],
        )
    }
}

unsafe fn dec_intent(o: Obj) -> Intent {
    unsafe {
        Intent {
            call: dec_nat(field(o, 0)),
            target: dec_target(field(o, 1)),
            resource: dec_resource(field(o, 2)),
            kind: Kind::dec(byte(o, 5, 0).into()),
            session: dec_nat(field(o, 3)),
            approval: dec_approval(field(o, 4)),
        }
    }
}

unsafe fn dec_intents(o: Obj) -> Vec<Intent> {
    unsafe { dec_list(o, |i| dec_intent(i)) }
}

unsafe fn enc_disposition(v: &Disposition) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [enc_resource(v.resource), enc_nats(&v.calls)],
            &[v.continuation as u8],
        )
    }
}

unsafe fn dec_disposition(o: Obj) -> Disposition {
    unsafe {
        Disposition {
            resource: dec_resource(field(o, 0)),
            calls: dec_nats(field(o, 1)),
            continuation: Continuation::dec(byte(o, 2, 0).into()),
        }
    }
}

unsafe fn enc_rec(rec: &Rec) -> OwnedObj {
    unsafe {
        match rec {
            Rec::SessionEnd(s) => ctor(0, [enc_nat(*s)], &[]),
            Rec::Deleted(v) => ctor(1, [enc_nat(*v)], &[]),
            Rec::ContactMapping { target, vendor } => {
                ctor(2, [enc_target(*target), enc_nat(*vendor)], &[])
            }
            Rec::Intent(i) => ctor(3, [enc_intent(i)], &[]),
            Rec::Observation(v) => ctor(4, [enc_observation(v)], &[]),
            Rec::Receipt(r) => ctor(5, [enc_receipt(r)], &[]),
            Rec::DeliveryRebootResult {
                call,
                resource,
                record_boot,
                observed_boot,
            } => ctor(
                6,
                [
                    enc_nat(*call),
                    enc_resource(*resource),
                    enc_opt_nat(*record_boot),
                    enc_nat(*observed_boot),
                ],
                &[],
            ),
            Rec::Disposition(d) => ctor(7, [enc_disposition(d)], &[]),
            Rec::Association { target, entry } => {
                ctor(8, [enc_target(*target), enc_nat(*entry)], &[])
            }
            Rec::Quarantined { vendor, entry } => {
                ctor(9, [enc_opt_nat(*vendor), enc_nat(*entry)], &[])
            }
            Rec::ResetPrereqs {
                entry,
                installation,
                keys,
            } => ctor(
                10,
                [enc_nat(*entry), enc_nat(*installation), enc_nat(*keys)],
                &[],
            ),
            Rec::ReinstallApproval {
                entry,
                call,
                approval,
            } => ctor(
                11,
                [enc_nat(*entry), enc_nat(*call), enc_approval(approval)],
                &[],
            ),
            Rec::ResetCollection {
                entry,
                installation,
            } => ctor(12, [enc_nat(*entry), enc_nat(*installation)], &[]),
            Rec::ReinstallWithdrawal {
                entry,
                call,
                approval,
            } => ctor(
                13,
                [enc_nat(*entry), enc_nat(*call), enc_approval(approval)],
                &[],
            ),
        }
    }
}

unsafe fn dec_rec(o: Obj) -> Rec {
    unsafe {
        let nat = |i| dec_nat(field(o, i));
        match rt::lean_obj_tag(o) {
            0 => Rec::SessionEnd(nat(0)),
            1 => Rec::Deleted(nat(0)),
            2 => Rec::ContactMapping {
                target: dec_target(field(o, 0)),
                vendor: nat(1),
            },
            3 => Rec::Intent(dec_intent(field(o, 0))),
            4 => Rec::Observation(dec_observation(field(o, 0))),
            5 => Rec::Receipt(dec_receipt(field(o, 0))),
            6 => Rec::DeliveryRebootResult {
                call: nat(0),
                resource: dec_resource(field(o, 1)),
                record_boot: dec_opt_nat(field(o, 2)),
                observed_boot: nat(3),
            },
            7 => Rec::Disposition(dec_disposition(field(o, 0))),
            8 => Rec::Association {
                target: dec_target(field(o, 0)),
                entry: nat(1),
            },
            9 => Rec::Quarantined {
                vendor: dec_opt_nat(field(o, 0)),
                entry: nat(1),
            },
            10 => Rec::ResetPrereqs {
                entry: nat(0),
                installation: nat(1),
                keys: nat(2),
            },
            11 => Rec::ReinstallApproval {
                entry: nat(0),
                call: nat(1),
                approval: dec_approval(field(o, 2)),
            },
            12 => Rec::ResetCollection {
                entry: nat(0),
                installation: nat(1),
            },
            13 => Rec::ReinstallWithdrawal {
                entry: nat(0),
                call: nat(1),
                approval: dec_approval(field(o, 2)),
            },
            t => panic!("invalid Lean Rec tag: {t}"),
        }
    }
}

unsafe fn enc_journal(j: &[Rec]) -> OwnedObj {
    unsafe { enc_list(j, |rec| enc_rec(rec)) }
}

unsafe fn dec_journal(o: Obj) -> Vec<Rec> {
    unsafe { dec_list(o, |rec| dec_rec(rec)) }
}

unsafe fn enc_request(v: &Request) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_nat(v.call),
                enc_target(v.target),
                enc_nat(v.session),
                enc_nat(v.facts),
                enc_opt_nat(v.connection),
            ],
            &[v.kind as u8, v.read_route as u8],
        )
    }
}

unsafe fn dec_request(o: Obj) -> Request {
    unsafe {
        Request {
            call: dec_nat(field(o, 0)),
            target: dec_target(field(o, 1)),
            kind: Kind::dec(byte(o, 5, 0).into()),
            session: dec_nat(field(o, 2)),
            facts: dec_nat(field(o, 3)),
            read_route: ReadRoute::dec(byte(o, 5, 1).into()),
            connection: dec_opt_nat(field(o, 4)),
        }
    }
}

unsafe fn enc_verdict(v: &Verdict) -> OwnedObj {
    unsafe {
        let reason = match v {
            Verdict::Dispatched(i) => return ctor(0, [enc_intent(i)], &[]),
            Verdict::Refused(reason) => reason,
        };
        let reason = match reason {
            Refusal::Unmapped => OwnedObj::new(rt::lean_box(0)),
            Refusal::Deleted => OwnedObj::new(rt::lean_box(1)),
            Refusal::Binding => OwnedObj::new(rt::lean_box(2)),
            Refusal::Facts => OwnedObj::new(rt::lean_box(3)),
            Refusal::Append => OwnedObj::new(rt::lean_box(4)),
            Refusal::Barrier(calls) => ctor(5, [enc_nats(calls)], &[]),
            Refusal::Continuation(c) => ctor(6, [], &[*c as u8]),
            Refusal::ApprovalActivation => OwnedObj::new(rt::lean_box(7)),
            Refusal::WithdrawnApproval {
                resource,
                call,
                approval,
            } => ctor(
                8,
                [
                    enc_resource(*resource),
                    enc_nat(*call),
                    enc_approval(approval),
                ],
                &[],
            ),
            Refusal::IdentityExclusion(records) => ctor(9, [enc_nats(records)], &[]),
        };
        ctor(1, [reason], &[])
    }
}

unsafe fn dec_verdict(o: Obj) -> Verdict {
    unsafe {
        let payload = field(o, 0);
        match rt::lean_obj_tag(o) {
            0 => return Verdict::Dispatched(dec_intent(payload)),
            1 => {}
            t => panic!("invalid Lean Verdict tag: {t}"),
        }
        Verdict::Refused(match rt::lean_obj_tag(payload) {
            0 => Refusal::Unmapped,
            1 => Refusal::Deleted,
            2 => Refusal::Binding,
            3 => Refusal::Facts,
            4 => Refusal::Append,
            5 => Refusal::Barrier(dec_nats(field(payload, 0))),
            6 => Refusal::Continuation(Continuation::dec(byte(payload, 0, 0).into())),
            7 => Refusal::ApprovalActivation,
            8 => Refusal::WithdrawnApproval {
                resource: dec_resource(field(payload, 0)),
                call: dec_nat(field(payload, 1)),
                approval: dec_approval(field(payload, 2)),
            },
            9 => Refusal::IdentityExclusion(dec_nats(field(payload, 0))),
            t => panic!("invalid Lean Refusal tag: {t}"),
        })
    }
}

unsafe fn enc_world(w: &World) -> OwnedObj {
    unsafe {
        ctor(
            0,
            [
                enc_journal(&w.journal),
                enc_journal(&w.memory),
                enc_list(&w.dispatched, |i| enc_intent(i)),
                enc_option(w.verdict.as_ref().map(|v| enc_verdict(v))),
                enc_list(&w.waiting, |(rq, ap)| {
                    ctor(0, [enc_request(rq), enc_approval(ap)], &[])
                }),
            ],
            &[],
        )
    }
}

unsafe fn dec_world(o: Obj) -> World {
    unsafe {
        World {
            journal: dec_journal(field(o, 0)),
            memory: dec_journal(field(o, 1)),
            dispatched: dec_intents(field(o, 2)),
            verdict: dec_option(field(o, 3)).map(|v| dec_verdict(v)),
            waiting: dec_list(field(o, 4), |pair| {
                (dec_request(field(pair, 0)), dec_approval(field(pair, 1)))
            }),
        }
    }
}

unsafe fn enc_event(event: &Event) -> OwnedObj {
    unsafe {
        match event {
            Event::Deletion { vendor, appended } => {
                ctor(0, [enc_nat(*vendor)], &[u8::from(*appended)])
            }
            Event::AwaitConnection(rq, ap) => ctor(1, [enc_request(rq), enc_approval(ap)], &[]),
            Event::ConnectionReady { call, appended } => {
                ctor(2, [enc_nat(*call)], &[u8::from(*appended)])
            }
            Event::CloseConnection(c) => ctor(3, [enc_nat(*c)], &[]),
            Event::Request {
                request,
                approval,
                appended,
            } => ctor(
                4,
                [enc_request(request), enc_approval(approval)],
                &[u8::from(*appended)],
            ),
            Event::Observe {
                observation: o,
                appended,
            } => ctor(
                5,
                [enc_resource(o.resource)],
                &[o.provenance as u8, o.kind as u8, u8::from(*appended)],
            ),
            Event::Receive { receipt, appended } => {
                ctor(6, [enc_receipt(receipt)], &[u8::from(*appended)])
            }
            Event::CollectReboot {
                call,
                resource,
                record_boot,
                observed_boot: _,
                appended,
            } => ctor(
                7,
                [
                    enc_nat(*call),
                    enc_resource(*resource),
                    enc_opt_nat(*record_boot),
                ],
                &[u8::from(*appended)],
            ),
            Event::Dispose {
                disposition,
                appended,
            } => ctor(8, [enc_disposition(disposition)], &[u8::from(*appended)]),
            Event::Associate { target, entry } => {
                ctor(9, [enc_target(*target), enc_nat(*entry)], &[])
            }
            Event::AssociateEvidence {
                vendor,
                entry,
                withheld,
                appended,
            } => ctor(
                10,
                [enc_nat(*vendor), enc_nat(*entry)],
                &[u8::from(*withheld), u8::from(*appended)],
            ),
            Event::ResetPrereqs {
                entry,
                keys,
                appended,
            } => ctor(
                11,
                [enc_nat(*entry), enc_nat(*keys)],
                &[u8::from(*appended)],
            ),
            Event::ApproveReinstall {
                entry,
                call,
                approval,
                appended,
            } => ctor(
                12,
                [enc_nat(*entry), enc_nat(*call), enc_approval(approval)],
                &[u8::from(*appended)],
            ),
            Event::WithdrawReinstall {
                entry,
                call,
                approval,
                appended,
            } => ctor(
                13,
                [enc_nat(*entry), enc_nat(*call), enc_approval(approval)],
                &[u8::from(*appended)],
            ),
            Event::EndSession { session, appended } => {
                ctor(14, [enc_nat(*session)], &[u8::from(*appended)])
            }
            Event::Replay => OwnedObj::new(rt::lean_box(15)),
        }
    }
}

/// `External.reports`: the event's own reading, whatever resource and kind it is asked for.
/// A Lean closure's callee owns every argument, its captured one included.
unsafe fn reports(standing: Obj, resource: Obj, _kind: Obj) -> Obj {
    unsafe { rt::lean_dec(resource) };
    standing
}

/// `External.boot`, likewise.
unsafe fn boot(observed: Obj, resource: Obj) -> Obj {
    unsafe { rt::lean_dec(resource) };
    observed
}

unsafe fn enc_closure(callee: *const (), arity: u32, captured: OwnedObj) -> OwnedObj {
    unsafe {
        let closure = rt::lean_alloc_closure(callee, arity, 1);
        rt::lean_closure_set(closure, 0, captured.into_raw());
        OwnedObj::new(closure)
    }
}

unsafe fn enc_external(event: &Event) -> OwnedObj {
    let (standing, observed) = match event {
        Event::Observe { observation, .. } => (observation.standing, 0),
        Event::CollectReboot { observed_boot, .. } => (Standing::Unknown, *observed_boot),
        _ => (Standing::Unknown, 0),
    };
    unsafe {
        ctor(
            0,
            [
                enc_closure(
                    reports as *const (),
                    3,
                    OwnedObj::new(rt::lean_box(standing as usize)),
                ),
                enc_closure(boot as *const (), 2, enc_nat(observed)),
            ],
            &[],
        )
    }
}

/// `TauWeb.Dispatch.current`: the rules as they stand.
pub fn current_params() -> Params {
    // SAFETY: returns an owned (persistent) Lean `Params`.
    unsafe {
        let r = OwnedObj::new(raw::l_TauWeb_Dispatch_current());
        let guard = |at| flag(r.get(), 0, at);
        Params {
            resource_key: Key::dec(byte(r.get(), 0, 0).into()),
            durable_before_apply: guard(1),
            ended_below_succeeded: guard(2),
            disposition_binds_continuation: guard(3),
            reach: Reach::dec(byte(r.get(), 0, 4).into()),
            destructive_stops: guard(5),
            lapse: Lapse::dec(byte(r.get(), 0, 6).into()),
            reset_into_rescue_only: guard(7),
            newest_activation_read: guard(8),
            disposition_own_resource: guard(9),
            session_destroy_refused: guard(10),
            reset_offer_current_installation: guard(11),
            approved_reinstall_boundary: guard(12),
            failed_prerequisite_withdraws: guard(13),
            approval_reset_requires_rescue: guard(14),
            reset_offer_fresh_keys: guard(15),
            reinstall_withdrawal_effective: guard(16),
            command_hold: guard(17),
            reboot_boot_change: guard(18),
            order_association: guard(19),
            identity_exclusion: guard(20),
            deletion_contact: guard(21),
            pending_cleared: guard(22),
        }
    }
}

// Every call below hands a consumed argument over with `into_raw` inside the call itself, after
// all encoding is done, and keeps a borrowed one in its guard until the call returns.

/// The whole ordered dispatch decision for one request.
pub fn admit(p: Params, journal: &[Rec], request: &Request, approval: &Approval) -> Verdict {
    // SAFETY: borrows `p`, consumes `j`, `rq` and `ap`, and returns an owned `Verdict`.
    unsafe {
        let (p, j) = (enc_params(p), enc_journal(journal));
        let (rq, ap) = (enc_request(request), enc_approval(approval));
        let r = OwnedObj::new(raw::l_TauWeb_Dispatch_admit(
            p.get(),
            j.into_raw(),
            rq.into_raw(),
            ap.into_raw(),
        ));
        dec_verdict(r.get())
    }
}

/// Whether the harness records this disposition; the one test for recording and replay.
pub fn accepts(p: Params, journal: &[Rec], disposition: &Disposition) -> bool {
    // SAFETY: borrows `p` and `d`, consumes `j`.
    unsafe {
        let (p, j, d) = (
            enc_params(p),
            enc_journal(journal),
            enc_disposition(disposition),
        );
        raw::l_TauWeb_Dispatch_accepts(p.get(), j.into_raw(), d.get()) != 0
    }
}

/// The journal as it is read: refused dispositions dropped.
pub fn in_effect(p: Params, journal: &[Rec]) -> Vec<Rec> {
    // SAFETY: borrows `p`, consumes `j`, and returns an owned `Journal`.
    unsafe {
        let (p, j) = (enc_params(p), enc_journal(journal));
        let r = OwnedObj::new(raw::l_TauWeb_Dispatch_inEffect(p.get(), j.into_raw()));
        dec_journal(r.get())
    }
}

/// The unresolved intents naming a resource, newest first.
pub fn open_intents(p: Params, journal: &[Rec], resource: Resource) -> Vec<Intent> {
    // SAFETY: borrows `p` and `r`, consumes `j`, and returns an owned `List Intent`.
    unsafe {
        let (p, j, r) = (enc_params(p), enc_journal(journal), enc_resource(resource));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_openIntents(
            p.get(),
            j.into_raw(),
            r.get(),
        ));
        dec_intents(out.get())
    }
}

/// The unresolved call ids naming a resource, newest first.
pub fn unresolved(p: Params, journal: &[Rec], resource: Resource) -> Vec<u64> {
    // SAFETY: borrows `p` and `r`, consumes `j`, and returns an owned `List Nat`.
    unsafe {
        let (p, j, r) = (enc_params(p), enc_journal(journal), enc_resource(resource));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_unresolved(
            p.get(),
            j.into_raw(),
            r.get(),
        ));
        dec_nats(out.get())
    }
}

/// The disposition standing over a resource, with the journal as it stood before it.
pub fn standing(p: Params, journal: &[Rec], resource: Resource) -> Option<(Disposition, Vec<Rec>)> {
    // SAFETY: borrows `p` and `r`, consumes `j`, and returns an owned `Option (_ × _)`.
    unsafe {
        let (p, j, r) = (enc_params(p), enc_journal(journal), enc_resource(resource));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_standing(
            p.get(),
            j.into_raw(),
            r.get(),
        ));
        dec_option(out.get())
            .map(|pair| (dec_disposition(field(pair, 0)), dec_journal(field(pair, 1))))
    }
}

/// The boxed `Option Continuation` both restriction queries return.
unsafe fn dec_opt_continuation(o: Obj) -> Option<Continuation> {
    unsafe { dec_option(o).map(|c| Continuation::dec(rt::lean_unbox(c))) }
}

/// The continuation under which a standing disposition refuses `kind` on the resource.
pub fn restricted(
    p: Params,
    journal: &[Rec],
    resource: Resource,
    kind: Kind,
) -> Option<Continuation> {
    // SAFETY: borrows `p` and `r`, consumes `j`, and returns an owned `Option Continuation`.
    unsafe {
        let (p, j, r) = (enc_params(p), enc_journal(journal), enc_resource(resource));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_restricted(
            p.get(),
            j.into_raw(),
            r.get(),
            kind as u8,
        ));
        dec_opt_continuation(out.get())
    }
}

/// The continuation in force over a resource.
pub fn restriction(p: Params, journal: &[Rec], resource: Resource) -> Option<Continuation> {
    // SAFETY: borrows `p` and `r`, consumes `j`, and returns an owned `Option Continuation`.
    unsafe {
        let (p, j, r) = (enc_params(p), enc_journal(journal), enc_resource(resource));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_restriction(
            p.get(),
            j.into_raw(),
            r.get(),
        ));
        dec_opt_continuation(out.get())
    }
}

/// What a received association records: a mapping, a quarantine, or nothing at all.
pub fn association_record(
    journal: &[Rec],
    target: Target,
    entry: u64,
    withheld: bool,
) -> Option<Rec> {
    // SAFETY: consumes `j`, `target` and `entry`, and returns an owned `Option Rec`.
    unsafe {
        let (j, t, e) = (enc_journal(journal), enc_target(target), enc_nat(entry));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_associationRecord(
            j.into_raw(),
            t.into_raw(),
            e.into_raw(),
            u8::from(withheld),
        ));
        dec_option(out.get()).map(|rec| dec_rec(rec))
    }
}

/// The records that exclude this entry's new order, by position from the oldest record.
pub fn identity_risks(journal: &[Rec], entry: u64) -> Vec<u64> {
    // SAFETY: consumes `j`, borrows `entry`, and returns an owned `List Nat`.
    unsafe {
        let (j, e) = (enc_journal(journal), enc_nat(entry));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_identityRisks(j.into_raw(), e.get()));
        dec_nats(out.get())
    }
}

/// Whether a receipt correlates exactly to a dispatched intent.
pub fn receipt_matches(intent: &Intent, receipt: &Receipt) -> bool {
    // SAFETY: borrows both arguments.
    unsafe {
        let (i, r) = (enc_intent(intent), enc_receipt(receipt));
        raw::l_TauWeb_Dispatch_receiptMatches(i.get(), r.get()) != 0
    }
}

/// Whether a request's bytes go to the machine itself.
pub fn machine_traffic(request: &Request) -> bool {
    // SAFETY: borrows `rq`.
    unsafe { raw::l_TauWeb_Dispatch_machineTraffic(enc_request(request).get()) != 0 }
}

/// Whether the newest matching reinstall approval was withdrawn.
pub fn approval_withdrawn(p: Params, journal: &[Rec], intent: &Intent) -> bool {
    // SAFETY: borrows `p`, consumes `j` and `i`.
    unsafe {
        let (p, j, i) = (enc_params(p), enc_journal(journal), enc_intent(intent));
        raw::l_TauWeb_Dispatch_approvalWithdrawn(p.get(), j.into_raw(), i.into_raw()) != 0
    }
}

/// Whether an approval-bound reset may leave: unspent, not withdrawn, and preceded by a rescue
/// activation since the approval that its newest read confirms.
pub fn approved_rescue_reset(p: Params, journal: &[Rec], intent: &Intent) -> bool {
    // SAFETY: borrows `p`, consumes `j` and `i`.
    unsafe {
        let (p, j, i) = (enc_params(p), enc_journal(journal), enc_intent(intent));
        raw::l_TauWeb_Dispatch_approvedRescueReset(p.get(), j.into_raw(), i.into_raw()) != 0
    }
}

/// Whether a reinstall approval can still be withdrawn: its reset was not dispatched.
pub fn accepts_withdrawal(journal: &[Rec], entry: u64, call: u64, approval: &Approval) -> bool {
    // SAFETY: consumes every argument.
    unsafe {
        let (j, ap) = (enc_journal(journal), enc_approval(approval));
        let (e, c) = (enc_nat(entry), enc_nat(call));
        raw::l_TauWeb_Dispatch_acceptsWithdrawal(
            j.into_raw(),
            e.into_raw(),
            c.into_raw(),
            ap.into_raw(),
        ) != 0
    }
}

/// How many installation boundaries the journal's dispatched intents crossed for an entry.
pub fn installation_of(p: Params, journal: &[Rec], entry: u64) -> u64 {
    // SAFETY: borrows `p`, consumes `j` and `e`, and returns an owned `Nat`.
    unsafe {
        let (p, j, e) = (enc_params(p), enc_journal(journal), enc_nat(entry));
        let out = OwnedObj::new(raw::l_TauWeb_Dispatch_installationOf(
            p.get(),
            j.into_raw(),
            e.into_raw(),
        ));
        dec_nat(out.get())
    }
}

/// Whether the planned reset into the installed system is offered for an entry.
pub fn offers_reset(p: Params, journal: &[Rec], entry: u64) -> bool {
    // SAFETY: borrows `p`, consumes `j` and `e`.
    unsafe {
        let (p, j, e) = (enc_params(p), enc_journal(journal), enc_nat(entry));
        raw::l_TauWeb_Dispatch_offersReset(p.get(), j.into_raw(), e.into_raw()) != 0
    }
}

/// One trace event over the whole modelled worker.
pub fn step(p: Params, world: &World, event: &Event) -> World {
    // SAFETY: borrows `p`, consumes `x`, `w` and `e`, and returns an owned `World`.
    unsafe {
        let (p, x) = (enc_params(p), enc_external(event));
        let (w, e) = (enc_world(world), enc_event(event));
        let r = OwnedObj::new(raw::l_TauWeb_Dispatch_step(
            p.get(),
            x.into_raw(),
            w.into_raw(),
            e.into_raw(),
        ));
        dec_world(r.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::guards::released;

    #[test]
    fn nats_cross_exactly_at_every_width() {
        for n in [
            0,
            (1 << 31) - 1,
            1 << 31,
            (1 << 32) - 1,
            1 << 32,
            (1 << 63) - 1,
            1 << 63,
            u64::MAX,
        ] {
            // SAFETY: the guard owns the encoded value while it is decoded.
            assert_eq!(unsafe { dec_nat(enc_nat(n).get()) }, n);
        }
    }

    #[test]
    fn a_decode_panic_still_releases_every_owned_object() {
        let journal = [Rec::SessionEnd(u64::MAX), Rec::Deleted(1 << 31)];
        // The decoded `current`, the encoded `Params`, the result, and the bound that the one
        // big-number ordinal is compared with; the consumed journal is the callee's to release.
        assert_eq!(
            released(|| drop(in_effect(current_params(), &journal))),
            (false, 4)
        );
        // A `Nat` past `u64::MAX`, as an ordinal the model could compute, is refused mid-decode
        // while the list, its record and the bound it is compared with are all still owned.
        let refused = released(|| unsafe {
            let max = enc_nat(u64::MAX);
            let past = OwnedObj::new(rt::nat::lean_nat_succ(max.get()));
            let list = enc_list(&[()], |()| ctor(1, [enc_nat(7)], &[]));
            let broken = ctor(1, [past, list], &[]);
            dec_nats(broken.get());
        });
        assert_eq!(refused, (true, 3));
        // The same unwinding through an encoder that already owns earlier fields.
        let refused = released(|| unsafe {
            let mut left = 2;
            enc_list(&[(), (), ()], |()| {
                assert!(left > 0, "stop while two encoded items are owned");
                left -= 1;
                enc_nat(u64::MAX)
            });
        });
        assert_eq!(refused, (true, 1));
    }
}
