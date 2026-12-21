//! RFC 6762 §11 on-link ingress: the EVIDENCE this crate collects, and the rule
//! it hands the evidence to.
//!
//! The rule itself is [`hick_onlink`] — `no_std`, no dependencies, pure over
//! [`core::net`] — and is re-exported here in full, so `hick_udp::onlink` stays
//! the one import a driver on this crate's receive path needs. What lives HERE
//! is everything the rule deliberately does not do:
//!
//! * [`collect_local_subnets`] and [`is_loopback_interface`] read the bound
//!   interface through `getifs`, which is what fills a [`BoundLink`] in;
//! * [`refresh_subnets_if_stale`] and [`SUBNET_REFRESH_INTERVAL`] are the
//!   freshness policy the three hosted drivers share, and it needs a monotonic
//!   clock;
//! * [`reports_rx_interface`] answers the capability question for THIS crate's
//!   own [`recv_with_meta`](crate::recv_with_meta) — and for nothing else.
//!
//! The split is not cosmetic. A rule that read a clock or an interface table
//! could not run on the bare-metal drivers, which have neither; and a driver
//! that hand-copied the rule to get around that is exactly how `hick-smoltcp`
//! came to carry a §11 gate two hardening rounds behind this one. See
//! [`hick_onlink`] for the rule, its per-platform capability table, and what
//! each of its residuals costs.

use std::{
  io::{self, ErrorKind},
  net::{IpAddr, SocketAddr},
  time::{Duration, Instant},
};

pub use hick_onlink::{
  Admit, BoundLink, DestinationWitness, IfaceWitness, LinkDelivery, LocalAddrs, Refuse, Verdict,
  admits_ingress,
};

use crate::multicast::{InterfaceLookup, lookup_interface};

/// Whether **this crate's own** [`recv_with_meta`](crate::recv_with_meta)
/// reports the interface a datagram from `src`'s address family arrived on. The
/// family is the peer's because the sockets are `IPV6_V6ONLY`, so a peer's
/// family is always the receiving socket's.
///
/// Only a driver that reads its datagrams through this crate may pass the result
/// straight to [`admits_ingress`]. A driver with its own receive path must
/// answer for that path instead — see this module's header.
pub const fn reports_rx_interface(src: SocketAddr) -> bool {
  match src {
    SocketAddr::V4(_) => crate::reports_rx_interface_v4(),
    SocketAddr::V6(_) => crate::reports_rx_interface_v6(),
  }
}

/// Addresses + prefix lengths configured on the bound interface. Scoped to the
/// BOUND interface only — not every local NIC — so the §11 fallback cannot be
/// widened by an unrelated interface's subnet. An `iface_index` of `0` names no
/// interface and so enumerates nothing; it must never stand in for "every NIC".
///
/// # `addr()`, not a network address, and both §11 arms depend on that
///
/// Each entry pairs the interface's **assigned** address with its prefix length.
/// The source arm reads it as an address *and mask*, which is §11's own unicast
/// comparison. `is_bound_address` reads the address alone, which is how a
/// recovered destination is recognised as one addressed to this host. So this
/// one enumeration answers both of §11's arms and there is nothing to derive.
///
/// # A failed enumeration is deliberately read as "no evidence"
///
/// Every fallible read below collapses to *nothing collected*, which is the
/// opposite direction from a driver's bind, where the same collapse is a defect:
/// there a failed family read masquerades as a family with no address and
/// silently binds the wrong thing, so it propagates. Here the caller is the
/// §11 trust boundary and the answer it needs is a yes or a no, and
/// `src_on_local_link` admits a source **only** on positive on-link evidence —
/// so an empty list is a refusal there, and a refusal is what an interface
/// nobody could read must produce. Returning a `Result` here would only move the
/// same decision one frame up.
///
/// The cost is the fail-closed one and it is bounded: while the read fails, a
/// global-address on-link peer is treated as off-link and dropped. Group
/// destinations and a loopback-bound endpoint's own traffic short-circuit
/// before this list decides anything.
///
/// An EMPTY list is read as "could not enumerate" at the destination test and as
/// "no prefix matches" at the source test, which are not in tension: [the arm
/// that takes it](admits_ingress) hands such a destination to the source arm,
/// and the source arm then refuses everything but a loopback-bound endpoint's
/// own traffic. A PARTIAL list — one family read succeeded and the other did not
/// — is not distinguished from an interface that genuinely holds no address of
/// that family, and both fail closed for that family at both arms.
///
/// # What this does NOT enumerate, named rather than implied
///
/// **Anycast addresses.** `ipv4_addrs`/`ipv6_addrs` are the only accessors
/// `getifs` 0.6.1 offers, and on Linux its netlink reader consumes `IFA_LOCAL`
/// and `IFA_ADDRESS` only (`src/linux/netlink.rs`) while Linux carries anycast
/// under a separate `IFA_ANYCAST` attribute; on Windows its
/// `FirstAnycastAddress` walk is present but commented out behind a TODO
/// (`src/windows.rs`). So an address the host will accept locally-delivered
/// traffic for is missing from this list, `is_bound_address` refuses it, and a
/// datagram unicast to it takes no §11 arm. This is a **dependency gap at the
/// pinned version**, not a decision here: nothing in this crate can reach the
/// attribute, and both consumers work unchanged once `getifs` reports it. A
/// loopback-BOUND endpoint is unaffected — `is_bound_address` holds the whole
/// `127.0.0.0/8` block for it regardless of what was enumerated.
/// Enumerate the addresses + prefix lengths configured on `iface_index`,
/// propagating OS enumeration failures honestly via [`InterfaceLookup`].
///
/// * `iface_index == 0` returns [`ErrorKind::InvalidInput`] (index `0` names
///   no interface and must never stand in for every NIC).
/// * A missing interface returns [`ErrorKind::NotFound`].
/// * An interface that exists and currently reports no IPv4/IPv6 addresses
///   returns `Ok(Vec::new())` — distinct from an enumeration error (`Err`).
/// * Any failure reading the interface or either address family propagates
///   with the OS [`ErrorKind`] preserved.
pub fn try_collect_local_subnets(iface_index: u32) -> io::Result<Vec<(IpAddr, u8)>> {
  #[cfg(feature = "test-support")]
  if let Some(forced) = forced_enumeration(iface_index) {
    return forced;
  }
  if iface_index == 0 {
    return Err(io::Error::new(
      ErrorKind::InvalidInput,
      "interface index 0 names no interface",
    ));
  }
  resolve_local_subnets(
    iface_index,
    lookup_interface(iface_index, |iface| {
      let mut out = Vec::new();
      for n in iface.ipv4_addrs()? {
        out.push((IpAddr::V4(n.addr()), n.prefix_len()));
      }
      for n in iface.ipv6_addrs()? {
        out.push((IpAddr::V6(n.addr()), n.prefix_len()));
      }
      Ok((!out.is_empty()).then_some(out))
    }),
  )
}

/// Map an [`InterfaceLookup`] of an interface's local subnets into an explicit
/// `io::Result`, preserving confirmed-empty (`Ok(Vec::new())`) separately from
/// lookup errors (`Err`).
pub(crate) fn resolve_local_subnets(
  iface_index: u32,
  observed: InterfaceLookup<Vec<(IpAddr, u8)>>,
) -> io::Result<Vec<(IpAddr, u8)>> {
  match observed {
    InterfaceLookup::Found(addrs) => Ok(addrs),
    InterfaceLookup::Addressless => Ok(Vec::new()),
    InterfaceLookup::NoSuchInterface => Err(io::Error::new(
      ErrorKind::NotFound,
      format!("interface index {iface_index} not found"),
    )),
    InterfaceLookup::LookupFailed(e) => Err(io::Error::new(
      e.kind(),
      format!("looking up local subnets of interface {iface_index}: {e}"),
    )),
  }
}

/// Enumerate `iface_index`'s configured subnets together with whether
/// enumeration succeeded (`true` = confirmed addresses, possibly empty;
/// `false` = enumeration failed or `iface_index == 0`, so [`LocalAddrs::Unenumerated`]).
///
/// Logs a warning when a non-zero interface lookup fails so transient `EINTR`
/// or OS errors are never silently collapsed into absence.
pub fn collect_local_subnets_checked(iface_index: u32) -> (Vec<(IpAddr, u8)>, bool) {
  match try_collect_local_subnets(iface_index) {
    Ok(addrs) => (addrs, true),
    Err(_e) => {
      if iface_index != 0 {
        hick_trace::warn!(
          interface_index = iface_index,
          error = %_e,
          error_kind = ?_e.kind(),
          "failed to enumerate local subnets for RFC 6762 §11 snapshot; \
           marking interface addresses as unenumerated"
        );
      }
      (Vec::new(), false)
    }
  }
}

/// Build a [`BoundLink`] from a driver's `(local_subnets, enumerated)`
/// snapshot pair so a confirmed-empty interface (`LocalAddrs::Known(&[])`) and
/// a failed enumeration (`LocalAddrs::Unenumerated`) reach [`admits_ingress`]
/// as distinct inputs.
#[inline]
pub const fn bound_link_from_snapshot<'a>(
  iface: u32,
  is_loopback: bool,
  local_subnets: &'a [(IpAddr, u8)],
  enumerated: bool,
) -> BoundLink<'a> {
  let local_addrs = if !local_subnets.is_empty() || enumerated {
    LocalAddrs::Known(local_subnets)
  } else {
    LocalAddrs::Unenumerated
  };
  BoundLink::from_parts(iface, is_loopback, local_addrs, local_subnets)
}

/// Backward-compatible wrapper returning only the enumerated subnet vector
/// (collapsing errors to an empty vector after logging via
/// [`collect_local_subnets_checked`]). Prefer [`try_collect_local_subnets`] or
/// [`collect_local_subnets_checked`] whenever the caller feeds
/// [`admits_ingress`].
pub fn collect_local_subnets(iface_index: u32) -> Vec<(IpAddr, u8)> {
  collect_local_subnets_checked(iface_index).0
}

/// How long a snapshot of the bound interface's prefixes may be trusted before
/// it is read again.
///
/// §11's unicast arm compares a source against the receiving interface's
/// configuration **as it is**, not as it was when the socket bound. An address
/// can change under a live endpoint — DHCP lease loss into APIPA, a renumbered
/// subnet, a second address added — and a snapshot taken once at construction
/// then gets it wrong in both directions at once: current-prefix traffic is
/// refused, and the obsolete prefix stays admissible.
///
/// One second is chosen because the cost of being wrong is bounded by it and the
/// cost of being right is a single interface enumeration per interval. mDNS
/// answers are not latency-critical at this granularity, and a peer whose
/// address just changed re-announces for far longer than that.
pub const SUBNET_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Re-read `iface_index`'s prefixes into `subnets` if `refreshed_at` has aged
/// past [`SUBNET_REFRESH_INTERVAL`]. Returns whether a read happened.
///
/// The drivers own the storage — this crate owns the §11 rule and its
/// freshness policy, so all three share one interval and one decision instead of
/// three that drift. Call it before consulting [`admits_ingress`]; the clock is
/// read here, at the liveness decision, rather than taken from a caller.
///
/// # Cost
///
/// One monotonic clock read and a comparison per call. An enumeration — one
/// netlink or routing-socket round trip — at most once per interval, whatever
/// the datagram rate. `getifs` offers no change notification on any supported
/// platform, so polling is the only mechanism available without writing a
/// per-platform address-event listener.
pub fn refresh_subnets_if_stale(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  refreshed_at: &mut Instant,
) -> bool {
  refresh_subnets_if_stale_at(iface_index, subnets, refreshed_at, Instant::now())
}

/// [`refresh_subnets_if_stale`] with the clock supplied, so a test can age a
/// snapshot without sleeping to it. Production reaches the decision through
/// [`refresh_subnets_if_stale`], which reads the clock itself.
#[cfg(feature = "test-support")]
pub fn refresh_subnets_if_stale_at(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  refreshed_at: &mut Instant,
  now: Instant,
) -> bool {
  refresh_at_inner(iface_index, subnets, refreshed_at, now)
}

#[cfg(not(feature = "test-support"))]
fn refresh_subnets_if_stale_at(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  refreshed_at: &mut Instant,
  now: Instant,
) -> bool {
  refresh_at_inner(iface_index, subnets, refreshed_at, now)
}

/// Re-read `iface_index`'s prefixes and enumeration-success flag if
/// `refreshed_at` has aged past [`SUBNET_REFRESH_INTERVAL`]. Returns whether a
/// read happened.
///
/// Updates both `subnets` and `enumerated` together via
/// [`collect_local_subnets_checked`] so a confirmed-empty interface
/// (`enumerated = true`) and a failed enumeration (`enumerated = false`) reach
/// [`admits_ingress`] as distinct inputs via [`bound_link_from_snapshot`].
pub fn refresh_subnet_snapshot_if_stale(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  enumerated: &mut bool,
  refreshed_at: &mut Instant,
) -> bool {
  refresh_subnet_snapshot_at_inner(
    iface_index,
    subnets,
    enumerated,
    refreshed_at,
    Instant::now(),
  )
}

/// [`refresh_subnet_snapshot_if_stale`] with the clock supplied for tests.
#[cfg(feature = "test-support")]
pub fn refresh_subnet_snapshot_if_stale_at(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  enumerated: &mut bool,
  refreshed_at: &mut Instant,
  now: Instant,
) -> bool {
  refresh_subnet_snapshot_at_inner(iface_index, subnets, enumerated, refreshed_at, now)
}

fn refresh_subnet_snapshot_at_inner(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  enumerated: &mut bool,
  refreshed_at: &mut Instant,
  now: Instant,
) -> bool {
  if now.saturating_duration_since(*refreshed_at) < SUBNET_REFRESH_INTERVAL {
    return false;
  }
  let (next, ok) = collect_local_subnets_checked(iface_index);
  *subnets = next;
  *enumerated = ok;
  *refreshed_at = now;
  true
}

fn refresh_at_inner(
  iface_index: u32,
  subnets: &mut Vec<(IpAddr, u8)>,
  refreshed_at: &mut Instant,
  now: Instant,
) -> bool {
  let mut enumerated = false;
  refresh_subnet_snapshot_at_inner(iface_index, subnets, &mut enumerated, refreshed_at, now)
}

/// Determine whether `iface_index` names a loopback interface, propagating OS
/// enumeration errors honestly via [`InterfaceLookup`].
///
/// * `iface_index == 0` returns [`ErrorKind::InvalidInput`].
/// * A missing interface returns [`ErrorKind::NotFound`].
/// * A lookup error propagates with its original [`ErrorKind`].
pub fn try_is_loopback_interface(iface_index: u32) -> io::Result<bool> {
  if iface_index == 0 {
    return Err(io::Error::new(
      ErrorKind::InvalidInput,
      "interface index 0 names no interface",
    ));
  }
  resolve_is_loopback(
    iface_index,
    lookup_interface(iface_index, |iface| {
      Ok(Some(iface.flags().contains(getifs::Flags::LOOPBACK)))
    }),
  )
}

/// Map an [`InterfaceLookup<bool>`] for loopback detection into an explicit
/// `io::Result`.
pub(crate) fn resolve_is_loopback(
  iface_index: u32,
  observed: InterfaceLookup<bool>,
) -> io::Result<bool> {
  match observed {
    InterfaceLookup::Found(is_loopback) => Ok(is_loopback),
    InterfaceLookup::Addressless => Ok(false),
    InterfaceLookup::NoSuchInterface => Err(io::Error::new(
      ErrorKind::NotFound,
      format!("interface index {iface_index} not found"),
    )),
    InterfaceLookup::LookupFailed(e) => Err(io::Error::new(
      e.kind(),
      format!("looking up loopback flag of interface {iface_index}: {e}"),
    )),
  }
}

/// Whether `iface_index` names the loopback interface, which is what opens the
/// §11 loopback exception ([`BoundLink::is_loopback`]).
///
/// Resolved once at bind time by the driver, never inside the rule. An index of
/// `0`, an interface that could not be read, or one without the loopback flag
/// all answer `false` — the exception is a widening, so anything unproven must
/// not open it. Non-zero lookup errors emit a `warn!` rather than collapsing
/// silently; callers needing the exact error should use
/// [`try_is_loopback_interface`].
pub fn is_loopback_interface(iface_index: u32) -> bool {
  match try_is_loopback_interface(iface_index) {
    Ok(flag) => flag,
    Err(_e) => {
      if iface_index != 0 {
        hick_trace::warn!(
          interface_index = iface_index,
          error = %_e,
          error_kind = ?_e.kind(),
          "failed to read loopback flag for interface; defaulting to non-loopback"
        );
      }
      false
    }
  }
}

#[cfg(test)]
mod tests;

#[cfg(feature = "test-support")]
mod forced {
  use super::{ErrorKind, IpAddr, io};
  use std::cell::RefCell;

  /// The forced answer: either a list of prefixes for `iface_index` or a
  /// simulated enumeration error kind (e.g. `ErrorKind::Interrupted`).
  enum ForcedAnswer {
    Subnets(Vec<(IpAddr, u8)>),
    Error(ErrorKind),
  }

  /// The forced answer: which interface it applies to, and its outcome.
  type Forced = Option<(u32, ForcedAnswer)>;

  thread_local! {
    static FORCED: RefCell<Forced> = const { RefCell::new(None) };
    static LAST: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
  }

  /// Make [`try_collect_local_subnets`] / [`collect_local_subnets`] on this
  /// thread answer `Ok(subnets)` for `iface_index`, and an EMPTY `Ok(vec![])`
  /// for any other index, instead of reading the host.
  ///
  /// [`try_collect_local_subnets`]: super::try_collect_local_subnets
  /// [`collect_local_subnets`]: super::collect_local_subnets
  pub fn force_enumeration_for_test(forced: Option<(u32, Vec<(IpAddr, u8)>)>) {
    FORCED.with(|f| {
      *f.borrow_mut() = forced.map(|(idx, subnets)| (idx, ForcedAnswer::Subnets(subnets)));
    });
    LAST.with(|l| l.set(None));
  }

  /// Make [`try_collect_local_subnets`] on this thread return `Err(kind)` for
  /// `iface_index`, so tests can drive genuine enumeration failures (e.g.
  /// `ErrorKind::Interrupted`) through the real refresh and §11 gate path.
  ///
  /// [`try_collect_local_subnets`]: super::try_collect_local_subnets
  pub fn force_enumeration_error_for_test(forced: Option<(u32, ErrorKind)>) {
    FORCED.with(|f| {
      *f.borrow_mut() = forced.map(|(idx, kind)| (idx, ForcedAnswer::Error(kind)));
    });
    LAST.with(|l| l.set(None));
  }

  /// The interface index most recently passed to [`try_collect_local_subnets`]
  /// on this thread, or `None` if it has not been called since the last forced
  /// setup.
  ///
  /// [`try_collect_local_subnets`]: super::try_collect_local_subnets
  pub fn last_enumerated_interface_for_test() -> Option<u32> {
    LAST.with(std::cell::Cell::get)
  }

  pub(super) fn forced_enumeration(iface_index: u32) -> Option<io::Result<Vec<(IpAddr, u8)>>> {
    LAST.with(|l| l.set(Some(iface_index)));
    FORCED.with(|f| {
      f.borrow().as_ref().map(|(want, answer)| {
        if *want == iface_index {
          match answer {
            ForcedAnswer::Subnets(subnets) => Ok(subnets.clone()),
            ForcedAnswer::Error(kind) => Err(io::Error::new(*kind, "forced enumeration failure")),
          }
        } else {
          // A different interface genuinely has different addresses. Answering
          // the caller's own snapshot here is what would hide a refresh aimed at
          // the wrong one.
          Ok(Vec::new())
        }
      })
    })
  }
}

#[cfg(feature = "test-support")]
use forced::forced_enumeration;
#[cfg(feature = "test-support")]
pub use forced::{
  force_enumeration_error_for_test, force_enumeration_for_test, last_enumerated_interface_for_test,
};
