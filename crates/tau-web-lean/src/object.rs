//! Owned Lean objects and the container shapes every facade module encodes and decodes.
//!
//! Every owned object sits in an [`OwnedObj`] guard, so a fail-closed decode panic still releases
//! it while unwinding.

use alloc::vec::Vec;
use core::mem::size_of;
use leanfran_runtime::{self as rt, Obj};

pub(crate) const USIZE_BYTES: u32 = size_of::<usize>() as u32;

/// One owned Lean reference, released on drop — including while a decode panic unwinds.
pub(crate) struct OwnedObj(Obj);

impl OwnedObj {
    pub(crate) fn new(o: Obj) -> Self {
        #[cfg(test)]
        guards::count(1, 0);
        Self(o)
    }

    pub(crate) fn get(&self) -> Obj {
        self.0
    }

    /// Hands the reference to a callee that consumes it.
    pub(crate) fn into_raw(self) -> Obj {
        #[cfg(test)]
        guards::count(-1, 0);
        let o = self.0;
        core::mem::forget(self);
        o
    }
}

impl Drop for OwnedObj {
    fn drop(&mut self) {
        #[cfg(test)]
        guards::count(-1, 1);
        // SAFETY: the guard holds exactly one reference.
        unsafe { rt::lean_dec(self.0) }
    }
}

pub(crate) unsafe fn ctor<const N: usize>(tag: u32, objs: [OwnedObj; N], bytes: &[u8]) -> OwnedObj {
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

pub(crate) unsafe fn enc_list<T>(items: &[T], mut f: impl FnMut(&T) -> OwnedObj) -> OwnedObj {
    unsafe {
        let mut list = OwnedObj::new(rt::lean_box(0));
        for item in items.iter().rev() {
            list = ctor(1, [f(item), list], &[]);
        }
        list
    }
}

pub(crate) unsafe fn dec_list<T>(mut list: Obj, mut f: impl FnMut(Obj) -> T) -> Vec<T> {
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

pub(crate) unsafe fn enc_option(value: Option<OwnedObj>) -> OwnedObj {
    unsafe {
        match value {
            None => OwnedObj::new(rt::lean_box(0)),
            Some(o) => ctor(1, [o], &[]),
        }
    }
}

/// The borrowed payload of a Lean `Option`.
pub(crate) unsafe fn dec_option(o: Obj) -> Option<Obj> {
    unsafe {
        match rt::lean_obj_tag(o) {
            0 => None,
            1 => Some(rt::lean_ctor_get(o, 0)),
            t => panic!("invalid Lean Option tag: {t}"),
        }
    }
}

/// Counts live and released guards, so tests can show an unwinding call leaks nothing.
#[cfg(test)]
pub(crate) mod guards {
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
    pub(crate) fn released(f: impl FnOnce() + std::panic::UnwindSafe) -> (bool, usize) {
        GUARDS.with(|g| g.set((0, 0)));
        let panicked = std::panic::catch_unwind(f).is_err();
        let (live, released) = GUARDS.with(Cell::get);
        assert_eq!(live, 0, "an owned Lean object outlived its call");
        (panicked, released)
    }
}
