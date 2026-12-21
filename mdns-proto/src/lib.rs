#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]
#![deny(missing_docs)]
#![allow(unexpected_cfgs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
// Panic-freedom restriction lints are a PRODUCTION concern (this is a no_std /
// no-panic-capable core); test code legitimately uses unwrap/expect/panic/etc.,
// so gate the denies on `not(test)` (mirrors the `unsafe_code` split above).
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// `no-atomic` swaps refcounted storage onto `portable-atomic` for cores without
// native atomic CAS, which `alloc`'s `smol_str`/`bytes` backends require.
// Combining `no-atomic` with `alloc` without `std` would silently pull native
// CAS dependencies onto a CAS-less target, so reject it at compile time.
// (`std` is exempt: `--all-features` and `docs.rs` run on hosts, where the
// atomic backend wins by documented precedence and `no-atomic` is inert.)
#[cfg(all(feature = "no-atomic", feature = "alloc", not(feature = "std")))]
compile_error!(
  "mdns-proto: feature `no-atomic` is incompatible with `alloc` without `std`; \
   disable default features and enable only `no-atomic` on cores without native atomic CAS"
);

// `cfg_heap!` / `cfg_stats!` — declared first so they are in textual scope for
// every module below.
#[macro_use]
mod macros;

/// Protocol-level constants (RFC 1035 + RFC 6762 limits).
pub mod constants;

mod trace;

// Refcounted byte / `Arc` storage-backend aliases (atomic vs portable-atomic).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
mod backend;

/// Pluggable backing storage for protocol state machines.
pub mod pool;

pub use pool::{ArrayPool, ArrayPoolFull, Pool};

cfg_heap! {
  pub use pool::{EndpointPools, StaticPools};
}
#[cfg(all(
  feature = "slab",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
#[cfg_attr(docsrs, doc(cfg(feature = "slab")))]
pub use pool::SlabPools;

/// Monotonic time abstraction.
pub mod time;

pub use time::Instant;

#[cfg(feature = "slab")]
#[cfg_attr(docsrs, doc(cfg(feature = "slab")))]
pub use slab;

/// Opaque handles for services and queries.
pub mod handle;

pub use handle::{QueryHandle, ServiceHandle};

/// Owned, canonical DNS name.
pub mod name;

pub use name::{LabelTooLongDetail, NameError, NameTooLongDetail};

cfg_heap! {
  /// Owned, canonical DNS name root re-export.
  pub use name::Name;
}

/// Cross-cutting error types.
pub mod error;

pub use error::{
  BufferTooShortDetail, BufferTooSmallDetail, CanonicalRdataError, EncodeError, HandleError,
  HandleTimeoutError, ParseError, PointerCycleDetail, PointerForwardDetail, RdlengthOverrunDetail,
  Section, SectionOrderDetail, StartQueryError, StorageFullError, TrailingRdataDetail,
  TransmitError, TypeBitmapErrorReason,
};

cfg_heap! {
  pub use error::{CancelQueryError, RegisterServiceError, ServiceTypeNotParentDetail};
}

/// mDNS wire format — panic-free parser and encoder.
pub mod wire;

/// Event types between Endpoint, Service, and Query.
pub mod event;
/// Outgoing-datagram descriptor and the I/O-world vocabulary its confirm speaks.
pub mod transmit;

pub use event::{
  ConflictHistory, ConflictOrigin, ConflictRole, DatagramId, EndpointEvent, HostConflict,
  KnownAnswer, ProbeConflict, ProbeProposal, QueryEvent, QueryUpdate, RouteEvent, ServiceEvent,
  ServiceQuestion, ToQuery,
};
pub use transmit::{FamilyAttempt, Transmit, TransmitConfirm, TransmitObligation};

cfg_heap! {
  pub use event::{ServiceRenamed, ServiceUpdate};
}

/// Configuration types.
pub mod config;

/// Records published by a registered Service.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod records;

pub use config::EndpointConfig;

cfg_heap! {
  pub use records::ServiceRecords;
  pub use config::ServiceSpec;
}

cfg_heap! {
  pub use config::QuerySpec;
}

/// Passive record cache.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod cache;

cfg_heap! {
  pub use cache::{Cache, CacheEntry};
}

/// Service state machine.
pub mod service;

pub use service::ServiceState;

cfg_heap! {
  pub use service::{FullyAnnounced, Service};
}

/// Query state machine.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod query;

cfg_heap! {
  pub use query::{CollectedAnswer, Query};
}

/// Endpoint orchestrator.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod endpoint;

cfg_heap! {
  pub use endpoint::{
    Endpoint, EndpointEventEntry, FamilyDebt, Provenance, PublicationDelta, Received, RouteEvents,
    ServiceRoute, WithdrawalToken, WithdrawalTransmit,
  };
}

/// Internal wire canonicalization forwarders for fuzz targets.
///
/// Hidden from the documented surface and exempt from semver.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
#[doc(hidden)]
pub mod __fuzz_internals {
  use crate::{
    error::ParseError,
    wire::{CanonicalRdataForm, Ref, write_canonical_rdata},
  };

  /// Appends RFC 6762 §8.2 `MDNS_AS_SENT` decompressed RDATA for `rec` to `out`.
  pub fn write_canonical_rdata_as_sent(
    rec: &Ref<'_>,
    out: &mut std::vec::Vec<u8>,
  ) -> Result<(), ParseError> {
    write_canonical_rdata(rec, CanonicalRdataForm::MDNS_AS_SENT, out)
  }

  /// Appends RFC 6762 §16 `MDNS_FOLDED` case-folded canonical RDATA for `rec` to `out`.
  pub fn write_canonical_rdata_folded(
    rec: &Ref<'_>,
    out: &mut std::vec::Vec<u8>,
  ) -> Result<(), ParseError> {
    write_canonical_rdata(rec, CanonicalRdataForm::MDNS_FOLDED, out)
  }
}
