//! A counting global allocator, and the window that reads it.
//!
//! Ported from smear's `smear/tests/support/counting.rs` (commit `2e5535b9`), unchanged in how it
//! counts bytes. smear shares the file between two allocation tests and its peak-bytes bench
//! through `#[path]`, and the tests also read its count of allocation events; here `peak_alloc` is
//! its only reader, so it is a plain module of that target, and the event count is gone.
//!
//! # What it measures, and the one thing it does not
//!
//! [`LIVE`] and [`PEAK`] are **thread-local**, so nothing on another thread can perturb a reading.
//! The cost is the matching bound: a subject that allocates on one thread and frees on another is
//! not measured correctly by this, and every workload in `workloads/` is single-threaded inside
//! its window.

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
};

thread_local! {
  /// Bytes this thread holds from the allocator right now.
  pub static LIVE: Cell<usize> = const { Cell::new(0) };
  /// The high-water mark of [`LIVE`] since it was last armed.
  pub static PEAK: Cell<usize> = const { Cell::new(0) };
}

pub struct Counting;

// SAFETY: every method forwards to `System` with the arguments it was given, so each upholds
// `GlobalAlloc`'s contract exactly as `System` does. The bookkeeping around the calls touches only
// thread-local counters, through `try_with`, so it neither allocates nor re-enters the allocator,
// and an allocation made while the thread's storage is set up or torn down is simply not counted.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    grew(layout.size());
    // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract for `layout`, which is
    // `System::alloc`'s.
    unsafe { System.alloc(layout) }
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    grew(layout.size());
    // SAFETY: as for `alloc`.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    if new_size >= layout.size() {
      grew(new_size - layout.size());
    } else {
      shrank(layout.size() - new_size);
    }
    // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract: `ptr` came from this
    // allocator, which is `System` underneath, with `layout`.
    unsafe { System.realloc(ptr, layout, new_size) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    shrank(layout.size());
    // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract: `ptr` came from this
    // allocator, which is `System` underneath, with `layout`.
    unsafe { System.dealloc(ptr, layout) }
  }
}

fn grew(bytes: usize) {
  let _ = LIVE.try_with(|live| {
    let now = live.get() + bytes;
    live.set(now);
    let _ = PEAK.try_with(|peak| {
      if now > peak.get() {
        peak.set(now);
      }
    });
  });
}

fn shrank(bytes: usize) {
  let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(bytes)));
}

/// Runs `body` and returns the highest live-byte figure this thread reached inside it, measured
/// from what was already live when it started.
///
/// The subject's own inputs are therefore *below* the window, live before it opens, and what comes
/// back is what the body itself added at its worst moment.
pub fn peak_bytes(body: impl FnOnce()) -> usize {
  let before = LIVE.with(Cell::get);
  PEAK.with(|peak| peak.set(before));
  body();
  PEAK.with(Cell::get) - before
}

/// Installed by the one target that declares this module.
#[global_allocator]
static ALLOCATOR: Counting = Counting;
