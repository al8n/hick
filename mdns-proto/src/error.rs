//! Cross-cutting error types and their shared detail-struct payloads.
//!
//! Wire parsing and encoding errors (`ParseError`, `EncodeError`, and their
//! `*Detail` payloads) are re-exported directly from [`dns_proto`].
//! Protocol-layer error enums (`HandleError`, `HandleTimeoutError`,
//! `TransmitError`, `RegisterServiceError`, `StartQueryError`,
//! `CancelQueryError`) live here.

use derive_more::{IsVariant, TryUnwrap, Unwrap};

pub use dns_proto::{
  BufferTooShortDetail, BufferTooSmallDetail, CanonicalRdataError, EncodeError, ParseError,
  PointerCycleDetail, PointerForwardDetail, RdlengthOverrunDetail, Section, SectionOrderDetail,
  TrailingRdataDetail, TypeBitmapErrorReason,
};

use crate::wire::{Opcode, ResponseCode};
// `Name`/`QueryHandle` are only carried by the alloc/std-gated error enums
// below, so gate the import to match (bare `--no-default-features` has no
// `Name`).
cfg_heap! {
  use crate::{Name, QueryHandle};
  use derive_more::Display;
}

/// Errors raised by [`Endpoint::handle_service_timeout`](crate::Endpoint::handle_service_timeout).
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
#[unwrap(ref)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum HandleTimeoutError {
  /// A deadline arithmetic operation overflowed.
  #[error("deadline arithmetic overflow")]
  Overflow,
}

/// Errors raised by [`Endpoint::poll_service_transmit`](crate::Endpoint::poll_service_transmit).
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
#[unwrap(ref)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum TransmitError {
  /// The caller-supplied buffer is too small to hold the encoded message.
  #[error("output buffer too small: needed {} bytes, have {}", .0.needed(), .0.have())]
  BufferTooSmall(BufferTooSmallDetail),
}

/// Returned when an internal pool is at capacity.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
#[error("pool capacity exceeded")]
pub struct StorageFullError;

/// Errors raised by [`Endpoint::handle`](crate::endpoint::Endpoint::handle).
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
#[unwrap(ref)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum HandleError {
  /// The datagram could not be parsed.
  #[error(transparent)]
  Parse(#[from] ParseError),

  /// The incoming opcode is not `Query` (mDNS only supports Query).
  #[error("incoming opcode `{0}` is not Query")]
  InvalidOpcode(Opcode),

  /// The incoming response code is not `NoError` (mDNS requires NoError).
  #[error("incoming response code `{0}` is not NoError")]
  InvalidResponseCode(ResponseCode),
}

cfg_heap! {
  /// Detail payload for [`RegisterServiceError::ServiceTypeNotParent`].
  #[derive(Debug, Clone, Eq, PartialEq, Hash, Display, thiserror::Error)]
  #[display("service type `{service_type}` is not the parent label sequence of instance `{instance}`")]
  pub struct ServiceTypeNotParentDetail {
    service_type: Name,
    instance: Name,
  }

  impl ServiceTypeNotParentDetail {
    /// Creates a new detail payload.
    #[inline]
    pub const fn new(service_type: Name, instance: Name) -> Self {
      Self { service_type, instance }
    }

    /// The registration's declared service type.
    #[inline]
    pub fn service_type(&self) -> &Name {
      &self.service_type
    }

    /// The registration's instance name.
    #[inline]
    pub fn instance(&self) -> &Name {
      &self.instance
    }
  }

  /// Errors raised by `Endpoint::try_register_service`.
  #[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
  #[unwrap(ref)]
  #[try_unwrap(ref)]
  #[non_exhaustive]
  pub enum RegisterServiceError {
    /// A service with this name is already registered.
    #[error("service `{0}` already registered")]
    NameAlreadyRegistered(crate::Name),

    /// Another live service publishes this HOST name with a DIFFERENT A/AAAA
    /// set. Carries the host name.
    ///
    /// Sharing a host name across services is supported and normal — it is how
    /// several services on one machine advertise one set of addresses. Sharing
    /// it while DISAGREEING about the addresses is not: the two publish
    /// contradictory A/AAAA for one name, and each reads the other's
    /// announcement as a host claiming its own host name with rdata it does not
    /// hold. RFC 6762 §9 makes that a conflict, and there is no auto-rename for
    /// a host name, so it surfaces as a TERMINAL
    /// [`ServiceUpdate::HostConflict`](crate::event::ServiceUpdate::HostConflict)
    /// raised by a sibling on this same machine.
    ///
    /// Register the services with one address set, or give them different host
    /// names.
    #[error("host `{0}` is already published with a different address set")]
    HostAddressesDiffer(crate::Name),

    /// The record TTL is below [`MIN_SERVICE_TTL_SECS`](crate::constants::MIN_SERVICE_TTL_SECS).
    ///
    /// A TTL of 0 is the RFC 6762 §10.1 goodbye encoding — it deletes the record
    /// from peer caches rather than publishing it — and a TTL of 1 refreshes at
    /// 0.8 s, inside §8.3's one-second floor on unsolicited responses, so the
    /// record cannot be kept alive at a legal rate. Carries the rejected TTL.
    #[error("record TTL {0} s is below the {min} s minimum a service can be advertised at", min = crate::constants::MIN_SERVICE_TTL_SECS)]
    TtlTooSmall(u32),

    /// `service_type` is the DNS root (the empty [`Name`]). Carries the
    /// instance name that was to be registered under it.
    ///
    /// RFC 6763 §4.1.2 defines `<Service>` as exactly two labels, e.g.
    /// `_ipp._tcp` — never zero — so the root can never be a valid service
    /// type. This is checked BEFORE, and independently of,
    /// [`Self::InvalidServiceType`] and [`Self::ServiceTypeNotParent`]:
    /// the root is genuinely the immediate parent of any single-label
    /// `instance` (`Name::is_parent_of`), so that test alone would ACCEPT
    /// this registration.
    #[error(
      "service type is the DNS root; RFC 6763 §4.1.2 requires a `<Service>` of two labels, so instance `{0}` has no valid service type to register under"
    )]
    ServiceTypeIsRoot(Name),

    /// `service_type` is non-root but does not follow RFC 6763 §4.1.2 / §7.2
    /// `<Service>.<Domain>` structure (`_<app>._tcp.<domain>` or
    /// `_<app>._udp.<domain>` with a 1-to-15-character underscore-prefixed
    /// ASCII service label and at least one `<Domain>` label). Carries the
    /// rejected service type.
    ///
    /// Checked after [`Self::ServiceTypeIsRoot`] and before
    /// [`Self::ServiceTypeNotParent`].
    #[error("service type `{0}` is not a valid RFC 6763 <Service>.<Domain> name")]
    InvalidServiceType(Name),

    /// `service_type` is not the parent label sequence of `instance`.
    ///
    /// RFC 6763 §4.1: a Service Instance Name is
    /// `<Instance> . <Service> . <Domain>`, and §4.1.1 stores `<Instance>` as
    /// a single DNS label — so a valid `instance` always has EXACTLY one
    /// label more than its `service_type`. The comparison is
    /// case-insensitive and blind to the optional trailing root dot on either
    /// name, the same rule [`Name::same_owner`] applies to whole-name
    /// equality (see `Name::is_parent_of`).
    ///
    /// Not returned for a root or structurally invalid `service_type` — see
    /// [`Self::ServiceTypeIsRoot`] and [`Self::InvalidServiceType`], which are
    /// checked first.
    #[error(transparent)]
    ServiceTypeNotParent(ServiceTypeNotParentDetail),

    /// The internal routing pool is full.
    #[error(transparent)]
    StorageFull(#[from] StorageFullError),
  }
}

/// Errors raised by `Endpoint::try_start_query`.
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
#[unwrap(ref)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum StartQueryError {
  /// The internal routing pool is full.
  #[error(transparent)]
  StorageFull(#[from] StorageFullError),
}

cfg_heap! {
  /// Errors raised by query-handle lookups on `Endpoint` (`poll_query_*`,
  /// `handle_query_timeout`, `cancel_query`, …) when the handle no longer
  /// corresponds to an active query.  A query disappears from the endpoint
  /// when its terminal update has been drained via `Endpoint::poll_query`
  /// (auto-prune) or after an explicit `Endpoint::cancel_query` call.
  #[derive(Debug, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
  #[unwrap(ref)]
  #[try_unwrap(ref)]
  #[non_exhaustive]
  pub enum CancelQueryError {
    /// The handle does not refer to a currently registered query.
    #[error("query handle {0} not found")]
    QueryNotFound(QueryHandle),
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
