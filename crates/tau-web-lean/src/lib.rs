//! Safe Rust facades over offline-extracted formal specification modules.
//!
//! All generated code and `unsafe` calls to `leanfran-runtime` stay inside this crate so
//! downstream crates remain free of `unsafe` code and require neither Lean nor Lake to build.

#![no_std]

extern crate alloc;
// `leanfran` 0.27.0 emits `thread_local!` for closed constant caches in generated modules.
// Keep `std` confined to the private `generated` module; the facades use `core` + `alloc` only.
extern crate std;

#[allow(warnings, clippy::all)]
#[rustfmt::skip]
mod generated {
    pub(crate) mod allocation {
        use std::thread_local;
        include!("generated/allocation.rs");
    }
    pub(crate) mod dispatch {
        use std::thread_local;
        include!("generated/dispatch.rs");
    }
    pub(crate) mod pins {
        use std::thread_local;
        include!("generated/pins.rs");
    }
}

/// SHA-256 hex digest of `spec/tools/formal/TauWeb/Allocation.lean` at extraction time.
pub const ALLOCATION_SOURCE_SHA256: &str = generated::allocation::ALLOCATION_SOURCE_SHA256;
/// SHA-256 hex digest of `spec/tools/formal/TauWeb/Dispatch.lean` at extraction time.
pub const DISPATCH_SOURCE_SHA256: &str = generated::dispatch::DISPATCH_SOURCE_SHA256;
/// SHA-256 hex digest of `spec/tools/formal/TauWeb/Pins.lean` at extraction time.
pub const PINS_SOURCE_SHA256: &str = generated::pins::PINS_SOURCE_SHA256;

pub mod allocation;
pub mod dispatch;
mod object;
pub mod pins;
