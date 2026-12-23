//! Protected browser evidence v1 §3a, *Originating input lifetime*: conversion that withholds a
//! received identity makes no heap copy of it. The identity is longer than anything else a
//! conversion allocates, so a copy shows as an allocation at least that long. The allocator
//! counts requested sizes and reads no memory. `AssociationInput`'s drop clears the original in
//! place; that is outside what is observed here.
use super::typed_tests::{fresh, request};
use super::*;
use crate::store::block_on;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The received identity's length, and the smallest allocation counted as a copy of it.
const LEN: usize = 1 << 16;
/// A record number after every record the fixtures make.
const NEXT: u64 = 1_000;

struct Counting;

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static COPIES: Cell<usize> = const { Cell::new(0) };
}

fn requested(size: usize) {
    if WATCHING.get() && size >= LEN {
        COPIES.set(COPIES.get() + 1);
    }
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        requested(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        requested(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        requested(size);
        unsafe { System.realloc(block, layout, size) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What the work returned, and how many copies of the received identity it could have made.
fn watched<T>(received: Association, work: impl FnOnce(Association) -> T) -> (T, usize) {
    COPIES.set(0);
    WATCHING.set(true);
    let made = work(received);
    WATCHING.set(false);
    (made, COPIES.get())
}

fn received(entry: &str) -> Association {
    Association {
        target: Target::VendorMachine("r".repeat(LEN)),
        entry: entry.into(),
    }
}

fn withholding() -> EvidenceProtection {
    EvidenceProtection::transient("received input".into(), &["target"]).unwrap()
}

#[test]
fn a_withheld_association_leaves_no_copy_of_the_received_identity() {
    let (_, copies) = watched(received("fixture"), |received| drop(received.clone()));
    assert_eq!(copies, 1, "the allocator sees a copy");

    // Nothing retained it: the genuine checks still run before the identity is omitted.
    let (_, mut s, _) = fresh();
    let (made, copies) = watched(received("fixture"), |received| {
        s.dispatch()
            .protect_association(NEXT, received, withholding())
            .unwrap()
            .unwrap()
    });
    assert_eq!((made.target(), copies), (None, 0));
    let (made, copies) = watched(received("fixture"), |received| {
        block_on(s.association_evidence(received, withholding()))
    });
    assert_eq!((made, copies), (Ok(()), 0));

    // A quarantined record of the other entry retained it.
    block_on(s.associate(received("other"))).unwrap();
    for (entry, conflicts) in [("other", false), ("fixture", true)] {
        let (made, copies) = watched(received(entry), |received| {
            s.dispatch()
                .protect_association(NEXT, received, withholding())
        });
        assert_eq!((made.is_err(), copies), (conflicts, 0), "{entry}: {made:?}");
    }

    // An order's receipt retained it, and then the entry's own mapping.
    let (_, mut s, _) = fresh();
    let mut order = request(Operation::Create);
    order.receipt_binding = Some(ReceiptBinding {
        operation: ReceiptOperation::Order,
        account: 41,
        signed_request: 73,
    });
    order.approved.as_mut().unwrap().receipt_binding = order.receipt_binding.clone();
    let intent = block_on(s.operation(&order)).unwrap();
    block_on(s.operation_receipt(Receipt {
        source: ReceiptSource::BrowserVendorTls,
        call: intent.call,
        resource: intent.resource,
        target: intent.target,
        binding: intent.receipt_binding.unwrap(),
        validated: true,
        returned_vendor: Some("r".repeat(LEN)),
    }))
    .unwrap();
    for mapped in [false, true] {
        if mapped {
            block_on(s.associate(received("fixture"))).unwrap();
        }
        for (entry, conflicts) in [("fixture", false), ("other", true)] {
            let (made, copies) = watched(received(entry), |received| {
                s.dispatch()
                    .protect_association(NEXT, received, withholding())
            });
            assert_eq!((made.is_err(), copies), (conflicts, 0), "{entry}: {made:?}");
            let duplicate = matches!(made, Ok(None));
            assert_eq!(duplicate, mapped && !conflicts, "duplicate before omission");
        }
    }
}
