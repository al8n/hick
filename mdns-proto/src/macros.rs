//! Internal `cfg` macros that bundle a feature gate with its matching docs.rs
//! `doc(cfg(...))` badge, so each storage-tier predicate lives in exactly one
//! place. Wrapping items in one of these is equivalent to writing both
//! `#[cfg(PRED)]` and `#[cfg_attr(docsrs, doc(cfg(PRED)))]` on each — but the
//! predicate cannot drift between the two (the source of past tier bugs), and a
//! new item can never silently omit its docs.rs badge.
//!
//! They wrap *items* (`use` / `fn` / `struct` / `enum` / `impl` / `const` /
//! `type`) and methods. Keep `mod` declarations outside these macros (with
//! explicit `#[cfg(...)]` attributes) so `cargo fmt` discovers and formats
//! every submodule file. Struct fields, function parameters, `match` arms and
//! statements are not items, so a handful of those keep an explicit `#[cfg(...)]`.

// Which helpers are invoked depends on the active feature tier — e.g. `cfg_stats`
// is only used inside the heap-gated `endpoint` module, so it is dead in a bare
// build (none of `alloc` / `std` / `no-atomic`) where that module is absent.
#![allow(unused_macros)]

// Items that need a heap allocator — the dynamic-storage (Endpoint) tier:
// `alloc`, `std`, or the `no-atomic` (portable-atomic) tier. Mirrors the
// `NameInner` heap arms.
macro_rules! cfg_heap {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
      )]
      $item
    )*
  };
}

// Items gated on the `stats` counter feature (requires the native-atomic heap
// tier `alloc` or `std`, since shared counter handles use `alloc::sync::Arc`).
macro_rules! cfg_stats {
  ($($item:item)*) => {
    $(
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      #[cfg_attr(
        docsrs,
        doc(cfg(all(feature = "stats", any(feature = "alloc", feature = "std"))))
      )]
      $item
    )*
  };
}
