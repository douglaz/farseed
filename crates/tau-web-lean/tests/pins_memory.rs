//! Every facade call hands back exactly the memory it took: an argument wrongly treated as
//! borrowed would grow the live count here, and one wrongly treated as consumed would be freed
//! twice.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

#[path = "support/pins_oracle.rs"]
#[allow(dead_code)]
mod oracle;

use tau_web_lean::pins as lean;

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    // A thread being torn down no longer has a counter, and is not measured.
    let _ = LIVE.try_with(|live| live.set(live.get().wrapping_add(bytes)));
}

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            count(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
        count((layout.size() as isize).wrapping_neg());
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Runs `work` once, then returns what a repeat leaves live. The first run builds Lean's own kept
/// constants and, in a debug build, fills the queue in which the runtime holds its last 16,384
/// freed objects to detect a use after free; so one run must free more objects than that.
fn leaked(work: impl Fn()) -> isize {
    work();
    let before = LIVE.with(Cell::get);
    work();
    LIVE.with(Cell::get).wrapping_sub(before)
}

#[test]
fn every_facade_call_returns_the_memory_it_took() {
    let variants = oracle::variants();
    let traces = || {
        for id in 0..variants.len() * 4 {
            let p = variants[id % variants.len()].1;
            black_box(oracle::trace(id, p, |_, _, _| Ok(())).unwrap());
        }
        black_box(oracle::deep(1 << 31, 48));
    };
    assert_eq!(leaked(traces), 0, "bytes still live");

    // The measurement itself sees a reference that is never given back.
    let before = LIVE.with(Cell::get);
    let extra = black_box(Box::new([0u8; 64]));
    assert_eq!(LIVE.with(Cell::get).wrapping_sub(before), 64);
    drop(extra);
}

/// A fail-closed decode panic unwinds through every guard it passes: the ordinal one past
/// `u64::MAX`, reached by a boot counter that is already the largest, is refused and frees all.
#[test]
fn a_refused_decode_returns_the_memory_it_took() {
    let full = lean::Knowledge {
        boot: vec![(1 << 31, u64::MAX)],
        pins: oracle::deep(1 << 31, 8).pins,
        ..lean::init()
    };
    let event = lean::Event::Reset {
        entry: 1 << 31,
        into: lean::System::Rescue,
    };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let refused = leaked(|| {
        // Each step frees the 8 pins, their keys and their list cells: over 40 objects.
        for _ in 0..500 {
            let step = || lean::step(lean::current_params(), &full, &event);
            let why = std::panic::catch_unwind(step).expect_err("an ordinal past u64::MAX");
            let why = why.downcast_ref::<String>().expect("a formatted panic");
            assert!(why.contains("Lean Nat exceeds u64::MAX"), "{why}");
        }
    });
    std::panic::set_hook(hook);
    assert_eq!(refused, 0, "bytes still live after a refused decode");
}
