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

  /// The ROLE a name is published in by an
  /// [`Endpoint`](crate::endpoint::Endpoint) — the three kinds of owner name
  /// this crate can put a record at.
  ///
  /// One name may carry ONE role across the whole endpoint (see
  /// [`RegisterServiceError::NameRoleTaken`]), which is what makes the RFC 6762
  /// §6.1 type bitmap a service emits at its instance name exact: nothing else
  /// this endpoint publishes can land a record there.
  #[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Display, IsVariant)]
  #[non_exhaustive]
  pub enum NameRole {
    /// A service INSTANCE name — owner of SRV, TXT and the §6.1 NSEC, and the
    /// name RFC 6762 §8.1 probes for as unique.
    #[display("a service instance name")]
    Instance,
    /// A HOST name — owner of the A and AAAA records a service's SRV targets.
    #[display("a host name")]
    Host,
    /// A PTR owner — a DNS-SD service type, an RFC 6763 §7.1 subtype browse
    /// name, or the §9 service-type enumeration (meta-query) name
    /// `_services._dns-sd._udp.local.`, which this endpoint answers for
    /// whether or not any service is registered.
    #[display("a PTR owner name")]
    PtrOwner,
  }

  /// Detail payload for [`RegisterServiceError::NameRoleTaken`].
  #[derive(Debug, Clone, Eq, PartialEq, Hash, Display, thiserror::Error)]
  #[display("name `{name}` is already published by this endpoint as {held_as}")]
  pub struct NameRoleTakenDetail {
    name: Name,
    held_as: NameRole,
  }

  impl NameRoleTakenDetail {
    /// Creates a new detail payload.
    #[inline(always)]
    pub const fn new(name: Name, held_as: NameRole) -> Self {
      Self { name, held_as }
    }

    /// The registration's name that collided.
    #[inline(always)]
    pub fn name(&self) -> &Name {
      &self.name
    }

    /// The role this endpoint ALREADY publishes that name in.
    #[inline(always)]
    pub const fn held_as(&self) -> NameRole {
      self.held_as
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
    /// [`Self::ServiceTypeNotParent`]'s parent-label-sequence test below:
    /// the root is genuinely the immediate parent of any single-label
    /// `instance` (`Name::is_parent_of`), so that test alone would ACCEPT
    /// this registration. Only the root is rejected here — the full
    /// two-label `<Service>` rule is not otherwise enforced.
    #[error(
      "service type is the DNS root; RFC 6763 §4.1.2 requires a `<Service>` of two labels, so instance `{0}` has no valid service type to register under"
    )]
    ServiceTypeIsRoot(Name),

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
    /// Not returned for a root `service_type` — see
    /// [`Self::ServiceTypeIsRoot`], which is checked first.
    #[error(transparent)]
    ServiceTypeNotParent(ServiceTypeNotParentDetail),

    /// One of this registration's names is ALREADY PUBLISHED BY THIS ENDPOINT IN
    /// A DIFFERENT ROLE. Carries the offending name and the [`NameRole`] it is
    /// already held in.
    ///
    /// # One owner name, one role
    ///
    /// An endpoint publishes at four kinds of owner name — a service instance
    /// name ([`NameRole::Instance`]), a host name ([`NameRole::Host`]), a
    /// service type and each RFC 6763 §7.1 subtype browse name
    /// ([`NameRole::PtrOwner`]) — plus the §9 meta-query name
    /// `_services._dns-sd._udp.local.`, which is a `PtrOwner` reserved
    /// unconditionally because the endpoint answers the service-type
    /// enumeration there for every registered service.
    ///
    /// A name may carry only ONE of those roles across the whole endpoint. That
    /// is what makes the RFC 6762 §6.1 type bitmap emitted at an instance name
    /// EXACT: the bitmap is built from one service's own records, and it can
    /// only "legitimately assert that no record with that name, rrtype, and
    /// rrclass exists" if no OTHER route can put a record there. A sibling whose
    /// host name is our instance name would land A/AAAA under it; a sibling
    /// whose service type or subtype browse name is our instance name would land
    /// a PTR under it; so would the meta PTR. Each of those is a §6.1 negative
    /// answer denying a record the same responder is publishing — for the NSEC's
    /// whole negative-cache lifetime, since the record carries the cache-flush
    /// bit.
    ///
    /// # The two exceptions
    ///
    /// 1. WITHIN ONE registration, the instance name may BE the host name. That
    ///    is one proposal with one owner, RFC 6762 §8.1 probes it as a single
    ///    unique name, and the emitted bitmap widens to name the address
    ///    families that record set publishes there.
    /// 2. Several services may SHARE a host name — that is how services on one
    ///    machine advertise one address set — and where that shared host name is
    ///    also some service's instance name, every host-only sibling sharing it
    ///    must publish a SUBSET of the instance owner's address FAMILIES. An
    ///    IPv4-only and an IPv6-only sibling are refused there (they are
    ///    admitted at a host name that is nobody's instance name, see
    ///    [`Self::HostAddressesDiffer`]), because the instance NSEC at that name
    ///    can vouch only for its own families.
    ///
    /// Give the registration a name of its own, or make it share the existing
    /// owner's role — a second service under the same service type, or the same
    /// host name within the instance owner's address families.
    #[error(transparent)]
    NameRoleTaken(NameRoleTakenDetail),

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
