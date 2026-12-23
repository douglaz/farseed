//! Every facade call hands back exactly the memory it took: an argument wrongly treated as
//! borrowed would grow the live count here, and one wrongly treated as consumed would be freed
//! twice.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

#[path = "support/dispatch_oracle.rs"]
#[allow(dead_code)]
mod oracle;

use tau_web_lean::dispatch as lean;

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    // A thread being torn down no longer has a counter, and is not measured.
    let _ = LIVE.try_with(|live| live.set(live.get() + bytes));
}

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn every_facade_call_returns_the_memory_it_took() {
    let variants = oracle::variants();
    let run = |id: usize| {
        let p = variants[id % variants.len()].1;
        black_box(oracle::trace(id as u64, p, |_, _| Ok(())).unwrap());
        black_box(lean::in_effect(p, &oracle::deep(1 << 31, 48)));
    };
    // Lean's own constants are built once and kept.
    (0..variants.len() * 4).for_each(run);
    let before = LIVE.with(Cell::get);
    (0..variants.len() * 4).for_each(run);
    assert_eq!(LIVE.with(Cell::get) - before, 0, "bytes still live");

    // The measurement itself sees a reference that is never given back.
    let kept = black_box(Box::new([0u8; 64]));
    assert_eq!(LIVE.with(Cell::get) - before, 64);
    drop(kept);
}
