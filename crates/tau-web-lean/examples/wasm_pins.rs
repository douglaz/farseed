//! Zero-import `wasm32` probe replaying the recorded native Lean pins oracle inside compiled
//! `wasm32-unknown-unknown`: every rule variant, with machine and fingerprint ordinals on
//! both sides of `2^31` and `2^32` up to `u64::MAX`, and 48 installations of one machine.

#[path = "../tests/support/pins_oracle.rs"]
#[allow(dead_code)]
mod oracle;

use std::sync::OnceLock;

static FAILURE: OnceLock<String> = OnceLock::new();

/// Compares every `stride`-th trace and every boundary row; returns how many traces matched, or
/// 0 with [`failure`] naming the first divergence.
#[unsafe(no_mangle)]
pub extern "C" fn check_pins_oracle(stride: u32) -> u32 {
    match oracle::check(oracle::GOLDEN, None, stride as usize) {
        Ok(compared) => compared as u32,
        Err(why) => {
            let _ = FAILURE.set(why);
            0
        }
    }
}

/// The same comparison against an oracle with one boundary row changed, which must fail.
#[unsafe(no_mangle)]
pub extern "C" fn mutated_oracle_is_refused() -> u32 {
    let mutated = oracle::GOLDEN.replacen("DEEP|2147483648|48|48|", "DEEP|2147483648|48|47|", 1);
    let refused = oracle::check(&mutated, None, usize::MAX);
    u32::from(refused.is_err_and(|why| why.starts_with("DEEP/2147483648/48:")))
}

#[unsafe(no_mangle)]
pub extern "C" fn failure() -> *const u8 {
    FAILURE.get().map_or(std::ptr::null(), |why| why.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn failure_length() -> usize {
    FAILURE.get().map_or(0, String::len)
}
