//! Multicast socket configuration helpers + RecvMeta + cmsg parsing (stubbed).
// Module-level allowlist entry (`xtask/unsafe-allowlist.txt`): raw `recvmsg`
// and `CmsgIter` ancillary decoding live here.
#![allow(unsafe_code)]

use std::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
  time::SystemTime,
};

use crate::{
  constants::{MDNS_IPV4_GROUP, MDNS_IPV6_GROUP, MDNS_PORT},
  error::{BindError, JoinError},
  onlink::{DestinationWitness, IfaceWitness},
};
// ParseRecvMetaError is produced only by the Unix cmsg parsers; on Windows the
// receive path returns Options, so gate the import to avoid an unused warning.
#[cfg(unix)]
use crate::error::ParseRecvMetaError;
use crate::platform;

/// What a look-up of one interface's addresses actually observed: the three
/// states `getifs` can report, where a single `Option` used to stand for all of
/// them.
///
/// They are not interchangeable, and the three resolution sites below do not
/// treat them alike:
///
/// * [`NoSuchInterface`](InterfaceLookup::NoSuchInterface) is the one
///   deterministic negative. The index names nothing and no later moment
///   changes that;
/// * [`LookupFailed`](InterfaceLookup::LookupFailed) is not evidence about the
///   interface at all. `getifs` returns `EINTR` by design when an address dump
///   is interrupted, which DHCP, a VPN coming up or any interface churn can do
///   at any time;
/// * [`Addressless`](InterfaceLookup::Addressless) is ambiguous. An IPv4-only
///   NIC reports exactly what a NIC whose RA/SLAAC address has not arrived yet
///   reports, and only one of those two is permanent.
///
/// Collapsing them into one `None` — what this replaced — made a failed
/// enumeration and an addressless interface arrive at every caller as "that
/// interface does not exist", which is a claim neither one supports.
#[derive(Debug)]
pub(crate) enum InterfaceLookup<T> {
  /// The interface exists and reports at least one address of the family asked
  /// for; the payload is whatever the caller needed out of that list.
  Found(T),
  /// The interface exists and currently reports no address of that family.
  Addressless,
  /// The index names no interface.
  NoSuchInterface,
  /// The look-up itself failed, so it establishes nothing about the interface.
  LookupFailed(std::io::Error),
}

/// Resolve `idx` and hand the interface to `select`, keeping the three states
/// of [`InterfaceLookup`] distinct across both fallible `getifs` calls.
///
/// `select` returns `None` for a family with no addresses, which becomes
/// [`InterfaceLookup::Addressless`]: every caller here wants an empty list read
/// as an absence rather than as a payload it then has to re-check.
pub(crate) fn lookup_interface<T>(
  idx: u32,
  select: impl FnOnce(&getifs::Interface) -> std::io::Result<Option<T>>,
) -> InterfaceLookup<T> {
  match getifs::interface_by_index(idx) {
    Ok(Some(iface)) => match select(&iface) {
      Ok(Some(found)) => InterfaceLookup::Found(found),
      Ok(None) => InterfaceLookup::Addressless,
      Err(e) => InterfaceLookup::LookupFailed(e),
    },
    Ok(None) => InterfaceLookup::NoSuchInterface,
    Err(e) => InterfaceLookup::LookupFailed(e),
  }
}

/// Name the interface and the family a failed look-up could not read, on top of
/// the kind the platform reported, because "interrupted system call" alone
/// names neither. The same shape `hick-mio`'s `has_addr_in` gives its own
/// enumeration failures.
///
/// "Looking up" rather than "reading" because either `getifs` call can land
/// here: the one that resolves the index, and the one that reads the addresses.
fn interface_lookup_error(index: u32, family: &str, e: std::io::Error) -> std::io::Error {
  std::io::Error::new(
    e.kind(),
    format!("looking up the {family} addresses of interface {index}: {e}"),
  )
}

/// Look up the first IPv4 address assigned to the interface with the given OS
/// index, for `try_bind_v4`'s `IP_MULTICAST_IF`.
///
/// For the join path, which needs every IPv4 address of the interface, see
/// [`ipv4_addrs_for_index`]; for the IPv6 sibling, [`ipv6_addr_for_index`].
fn ipv4_addr_for_index(idx: u32) -> InterfaceLookup<Ipv4Addr> {
  lookup_interface(idx, |iface| {
    iface
      .ipv4_addrs()
      .map(|addrs| addrs.first().map(|net| net.addr()))
  })
}

/// Look up every IPv4 address assigned to the interface with the given OS
/// index, for `try_join_v4`, which joins the group on each of them.
fn ipv4_addrs_for_index(idx: u32) -> InterfaceLookup<Vec<Ipv4Addr>> {
  lookup_interface(idx, |iface| {
    iface.ipv4_addrs().map(|addrs| {
      let addrs: Vec<Ipv4Addr> = addrs.iter().map(|net| net.addr()).collect();
      (!addrs.is_empty()).then_some(addrs)
    })
  })
}

/// Look up the first IPv6 address assigned to the interface with the given OS
/// index.
///
/// Unlike [`ipv4_addr_for_index`] the address is never handed to the kernel —
/// `IPV6_MULTICAST_IF` takes the index — so this is evidence about the
/// interface and nothing else. See [`check_egress_interface_v6`] for what
/// `try_bind_v6` does with it.
fn ipv6_addr_for_index(idx: u32) -> InterfaceLookup<Ipv6Addr> {
  lookup_interface(idx, |iface| {
    iface
      .ipv6_addrs()
      .map(|addrs| addrs.first().map(|net| net.addr()))
  })
}

/// Decide what `try_bind_v4` does with the interface it was asked to egress on:
/// every state that yields no address stops the bind.
///
/// That is a mechanical limit and not a judgement about the three states. The
/// resolved address is the `IP_MULTICAST_IF` payload —
/// `crate::platform::unix::bind_v4` calls
/// `sockopt::set_ip_multicast_if(&fd, &ip)`, which cannot be issued at all
/// without one — so with no address there is nothing to proceed to. The v6 twin
/// observes the same three states and proceeds on two of them, because there
/// the address is never sent; see [`check_egress_interface_v6`].
///
/// Which error each state becomes still follows the evidence:
///
/// * [`InterfaceLookup::NoSuchInterface`] and [`InterfaceLookup::Addressless`]
///   both give [`BindError::InterfaceNotFound`], this crate's long-standing
///   answer for an index that names no usable IPv4 address;
/// * [`InterfaceLookup::LookupFailed`] gives [`BindError::Io`] carrying the
///   platform's own kind plus the index and family. A failed enumeration is not
///   a statement about the interface, and reporting it as `InterfaceNotFound`
///   would send a caller auditing an interface nobody managed to read.
fn require_multicast_if_v4(
  index: u32,
  observed: InterfaceLookup<Ipv4Addr>,
) -> Result<Ipv4Addr, BindError> {
  match observed {
    InterfaceLookup::Found(addr) => Ok(addr),
    InterfaceLookup::Addressless | InterfaceLookup::NoSuchInterface => Err(
      BindError::InterfaceNotFound(crate::error::InterfaceNotFoundDetail::new(index)),
    ),
    InterfaceLookup::LookupFailed(e) => {
      Err(BindError::Io(interface_lookup_error(index, "IPv4", e)))
    }
  }
}

/// Decide what `try_join_v4` does with the interface it was asked to join on.
///
/// The same split as [`require_multicast_if_v4`], for the same mechanical
/// reason: every address in the list is its own `IP_ADD_MEMBERSHIP` call, so
/// with none there is no join to perform. Only the error type differs.
fn require_join_addrs_v4(
  index: u32,
  observed: InterfaceLookup<Vec<Ipv4Addr>>,
) -> Result<Vec<Ipv4Addr>, JoinError> {
  match observed {
    InterfaceLookup::Found(addrs) => Ok(addrs),
    InterfaceLookup::Addressless | InterfaceLookup::NoSuchInterface => Err(
      JoinError::InterfaceNotFound(crate::error::InterfaceNotFoundDetail::new(index)),
    ),
    InterfaceLookup::LookupFailed(e) => {
      Err(JoinError::Io(interface_lookup_error(index, "IPv4", e)))
    }
  }
}

/// What the pre-bind look-up of `try_bind_v6`'s egress interface established.
#[derive(Debug)]
enum EgressInterfaceV6 {
  /// The interface reports an IPv6 address. Nothing to report.
  Confirmed,
  /// The look-up failed, so nothing was established either way. Warned.
  Unconfirmed,
  /// The interface exists and reports no IPv6 address. Warned.
  Addressless,
}

/// Decide what `try_bind_v6` does with the interface it was asked to egress on:
/// fail on the one deterministic negative, report the other two.
///
/// Where [`require_multicast_if_v4`] fails on all three, the difference is
/// mechanical rather than a ranking of how bad each state is. For v6 the
/// address is EVIDENCE and never a payload — `crate::platform::unix::bind_v6`
/// sets `IPV6_MULTICAST_IF` from the index, `set_ipv6_multicast_if(&fd, index)`
/// — so its absence prevents nothing, and a bind refused on it would be a
/// refusal bought with no decision.
///
/// * [`InterfaceLookup::NoSuchInterface`] gives
///   [`BindError::InterfaceNotFound`]. The index names nothing, no later moment
///   changes that, and the kernel's own rejection arrives as a bare `EINVAL` a
///   caller cannot tell from any other I/O error;
/// * [`InterfaceLookup::LookupFailed`] warns and the bind proceeds. `getifs`
///   returns `EINTR` by design when an address dump is interrupted by DHCP, a
///   VPN coming up or interface churn, so it is a fact about the enumeration
///   rather than about the interface;
/// * [`InterfaceLookup::Addressless`] warns and the bind proceeds. The two
///   readings need opposite responses and nothing here can separate them:
///   permanent on an IPv4-only NIC, where IPv6 traffic can never leave, and
///   transient at boot or after a carrier bounce, where failing would refuse a
///   bind that works seconds later.
///
/// Reported through [`hick_trace::warn`] rather than a new `BindError` variant.
/// `BindError` is `#[non_exhaustive]`, so a variant would be legal, but no
/// caller today makes a decision that needs one. This is the category
/// `warn_if_multicast_if_v4_drifted` established: fail where the crate cannot
/// proceed or the negative is deterministic, report where the evidence is
/// ambiguous or advisory.
fn check_egress_interface_v6(
  index: u32,
  observed: InterfaceLookup<Ipv6Addr>,
) -> Result<EgressInterfaceV6, BindError> {
  match observed {
    InterfaceLookup::Found(_) => Ok(EgressInterfaceV6::Confirmed),
    InterfaceLookup::NoSuchInterface => Err(BindError::InterfaceNotFound(
      crate::error::InterfaceNotFoundDetail::new(index),
    )),
    InterfaceLookup::LookupFailed(_e) => {
      hick_trace::warn!(
        interface_index = index,
        family = "IPv6",
        error = %_e,
        error_kind = ?_e.kind(),
        "could not read the requested egress interface's IPv6 addresses; the bind proceeds \
         unconfirmed, because IPV6_MULTICAST_IF takes the index and an interrupted enumeration \
         says nothing about the interface"
      );
      Ok(EgressInterfaceV6::Unconfirmed)
    }
    InterfaceLookup::Addressless => {
      hick_trace::warn!(
        interface_index = index,
        family = "IPv6",
        "the requested egress interface currently reports no IPv6 address; the bind proceeds. \
         Transient at boot or after a carrier bounce, but permanent on an IPv4-only NIC, where \
         IPv6 traffic can never leave this interface"
      );
      Ok(EgressInterfaceV6::Addressless)
    }
  }
}

// The decisions above are tested over VALUES rather than over a live socket —
// see the module for why, and note that it is not `#[cfg(unix)]` the way
// `multicast::tests` is: nothing in the classifier is Unix-only.
#[cfg(test)]
mod interface_lookup_decision_tests;

/// Options for binding an IPv4 mDNS multicast socket.
#[derive(Debug, Clone)]
pub struct MulticastOptionsV4 {
  interface_index: u32,
  multicast_loop: bool,
  ttl: u8,
  require_recv_timestamp: bool,
}
impl MulticastOptionsV4 {
  /// Build options targeting the interface with the given index.
  pub const fn new(interface_index: u32) -> Self {
    Self {
      interface_index,
      multicast_loop: true,
      ttl: 255,
      require_recv_timestamp: false,
    }
  }
  /// The interface index.
  #[inline(always)]
  pub const fn interface_index(&self) -> u32 {
    self.interface_index
  }
  /// Whether to receive our own multicast sends.
  #[inline(always)]
  pub const fn multicast_loop(&self) -> bool {
    self.multicast_loop
  }
  /// Multicast TTL.
  #[inline(always)]
  pub const fn ttl(&self) -> u8 {
    self.ttl
  }
  /// Whether enabling and verifying kernel receive timestamps is required for
  /// binding to succeed.
  #[inline(always)]
  pub const fn require_recv_timestamp(&self) -> bool {
    self.require_recv_timestamp
  }
  /// Override the multicast-loop flag.
  #[must_use]
  pub const fn with_multicast_loop(mut self, on: bool) -> Self {
    self.multicast_loop = on;
    self
  }
  /// Override the multicast TTL.
  #[must_use]
  pub const fn with_ttl(mut self, ttl: u8) -> Self {
    self.ttl = ttl;
    self
  }
  /// Require kernel receive timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMP`) to
  /// be supported, enabled, and verified on read-back.
  ///
  /// When `false` (the default), a missing or unverified timestamp degrades the
  /// socket cleanly (`BoundUdpSocket::recv_timestamp_enabled() == false`) and
  /// logs a warning when a supported platform fails to enable or verify it.
  /// When `true`, bind fails with [`BindError::RecvTimestampNotEnabled`] or
  /// [`BindError::Io`].
  #[must_use]
  pub const fn with_require_recv_timestamp(mut self, require: bool) -> Self {
    self.require_recv_timestamp = require;
    self
  }
}

/// Options for binding an IPv6 mDNS multicast socket.
#[derive(Debug, Clone)]
pub struct MulticastOptionsV6 {
  interface_index: u32,
  multicast_loop: bool,
  hops: u8,
  require_recv_timestamp: bool,
}
impl MulticastOptionsV6 {
  /// Build options targeting the interface with the given index.
  pub const fn new(interface_index: u32) -> Self {
    Self {
      interface_index,
      multicast_loop: true,
      hops: 255,
      require_recv_timestamp: false,
    }
  }
  /// The interface index.
  #[inline(always)]
  pub const fn interface_index(&self) -> u32 {
    self.interface_index
  }
  /// Whether to receive our own multicast sends.
  #[inline(always)]
  pub const fn multicast_loop(&self) -> bool {
    self.multicast_loop
  }
  /// IPv6 hop limit for multicast.
  #[inline(always)]
  pub const fn hops(&self) -> u8 {
    self.hops
  }
  /// Whether enabling and verifying kernel receive timestamps is required for
  /// binding to succeed.
  #[inline(always)]
  pub const fn require_recv_timestamp(&self) -> bool {
    self.require_recv_timestamp
  }
  /// Override the multicast-loop flag.
  #[must_use]
  pub const fn with_multicast_loop(mut self, on: bool) -> Self {
    self.multicast_loop = on;
    self
  }
  /// Override the multicast hop limit.
  #[must_use]
  pub const fn with_hops(mut self, hops: u8) -> Self {
    self.hops = hops;
    self
  }
  /// Require kernel receive timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMP`) to
  /// be supported, enabled, and verified on read-back.
  ///
  /// When `false` (the default), a missing or unverified timestamp degrades the
  /// socket cleanly (`BoundUdpSocket::recv_timestamp_enabled() == false`) and
  /// logs a warning when a supported platform fails to enable or verify it.
  /// When `true`, bind fails with [`BindError::RecvTimestampNotEnabled`] or
  /// [`BindError::Io`].
  #[must_use]
  pub const fn with_require_recv_timestamp(mut self, require: bool) -> Self {
    self.require_recv_timestamp = require;
    self
  }
}

/// A bound mDNS multicast UDP socket together with best-effort socket-option
/// outcome metadata.
#[derive(Debug)]
pub struct BoundUdpSocket {
  socket: UdpSocket,
  recv_timestamp_enabled: bool,
}

impl BoundUdpSocket {
  /// Borrow the underlying bound [`UdpSocket`].
  #[inline(always)]
  pub const fn socket(&self) -> &UdpSocket {
    &self.socket
  }

  /// Whether kernel receive timestamps (`SO_TIMESTAMPNS` / `SO_TIMESTAMP`)
  /// were enabled and verified on this socket.
  ///
  /// `false` means the target does not support kernel receive timestamps or
  /// enabling/verifying them failed in best-effort mode; self-send matching
  /// degrades to content-only for the life of this socket.
  #[inline(always)]
  pub const fn recv_timestamp_enabled(&self) -> bool {
    self.recv_timestamp_enabled
  }

  /// Consume this wrapper and return the underlying [`UdpSocket`].
  #[inline(always)]
  pub fn into_socket(self) -> UdpSocket {
    self.socket
  }
}

/// Whether this target can report the interface an **IPv4** datagram arrived
/// on, i.e. whether [`RecvMeta::interface_index`] carries evidence rather than
/// a placeholder.
///
/// `false` means every IPv4 [`RecvMeta`] reports index `0` whichever NIC
/// actually delivered the datagram. A caller that scopes a wildcard-bound
/// socket to one link — as RFC 6762 §11 requires — needs this to tell "this
/// arrived somewhere else" apart from "this platform never says": treating the
/// second as the first takes IPv4 off the air, and the reverse admits an
/// adjacent network. The capability is fixed at compile time, so the choice can
/// be made once per target rather than per datagram.
///
// The two IPv4 ancillary shapes are ALTERNATIVES, never both. `recv_with_meta`
// selects between them with two `#[cfg]` blocks in one expression tail, which
// would fail to type-check if both were set — but as a type error naming
// neither cfg, which is not what a reader needs to see. Say it here instead.
#[cfg(all(has_ip_pktinfo, has_ip_dstaddr_recvif))]
compile_error!(
  "has_ip_pktinfo and has_ip_dstaddr_recvif are alternative IPv4 ancillary \
   shapes and must not both be set: try_bind_v4 would enable both sockopts and \
   recv_with_meta would have two parsers for one datagram. Fix the emit \
   conditions in build.rs."
);

/// True on every supported target, by one of three routes: `IP_PKTINFO` on
/// Linux/Android and Apple (`has_ip_pktinfo`), the `IP_RECVDSTADDR` +
/// `IP_RECVIF` pair on FreeBSD, DragonFly, OpenBSD and NetBSD
/// (`has_ip_dstaddr_recvif`), and `WSARecvMsg` on Windows. See `build.rs` for
/// the capability matrix these track and for the evidence behind the BSD one.
///
/// **This answers for `recv_with_meta` and for nothing else.** A driver with its
/// own receive path — `hick-compio` decodes its own cmsgs — must answer for that
/// path from its own cfgs, because the capability belongs to the path rather
/// than to the platform.
#[inline(always)]
pub const fn reports_rx_interface_v4() -> bool {
  cfg!(any(has_ip_pktinfo, has_ip_dstaddr_recvif, windows))
}

/// Whether this target can report the interface an **IPv6** datagram arrived
/// on. The IPv6 twin of [`reports_rx_interface_v4`], and `true` on every
/// supported target.
///
/// Every supported Unix defines `IPV6_RECVPKTINFO`/`IPV6_PKTINFO`, and
/// `try_bind_v6` fails the bind rather than continuing if enabling it fails.
/// Windows sets `IPV6_PKTINFO` the same way, and its receive path reports an
/// error rather than degrading when the `WSARecvMsg` extension is unavailable.
#[inline(always)]
pub const fn reports_rx_interface_v6() -> bool {
  cfg!(any(has_ipv6_pktinfo, windows))
}

/// How the link layer delivered a datagram, where the receive path can tell.
///
/// Re-exported from [`hick_onlink`], which is where RFC 6762 §11 reads it: it is
/// an INPUT to the rule, so the decoder below and the gate must name the same
/// three classes. See its own documentation for what each is worth to §11.
pub use hick_onlink::LinkDelivery;

/// Metadata about a received datagram.
#[derive(Debug, Clone, Copy)]
pub struct RecvMeta {
  len: usize,
  peer: SocketAddr,
  local_ip: IpAddr,
  destination: DestinationWitness,
  iface: IfaceWitness,
  rx_time: Option<SystemTime>,
  hop_limit: Option<u8>,
  delivery: Option<LinkDelivery>,
}
impl RecvMeta {
  /// `destination` is a [`DestinationWitness`] rather than a second `IpAddr` so no call
  /// site can pass it positionally in place of `local_ip`: the two carry
  /// different addresses on Unix IPv4 and the compiler, not review, is what
  /// keeps them apart. See [`RecvMeta::destination_witness`].
  ///
  /// Both witnesses are TYPED because a receive path is the only thing that
  /// knows what an absence means: whether the platform never reports the fact,
  /// whether the kernel declined to emit it for this datagram, or whether our own
  /// control buffer was too small. See [`crate::onlink`] for what each one
  /// decides.
  pub(crate) const fn new(
    len: usize,
    peer: SocketAddr,
    local_ip: IpAddr,
    destination: DestinationWitness,
    iface: IfaceWitness,
    rx_time: Option<SystemTime>,
  ) -> Self {
    Self {
      len,
      peer,
      local_ip,
      destination,
      iface,
      rx_time,
      hop_limit: None,
      delivery: None,
    }
  }
  /// Datagram length in bytes.
  #[inline(always)]
  pub const fn len(&self) -> usize {
    self.len
  }
  /// Whether the datagram was empty (defensive).
  #[inline(always)]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
  /// Peer socket address.
  #[inline(always)]
  pub const fn peer(&self) -> SocketAddr {
    self.peer
  }
  /// Local IP the datagram was received on.
  ///
  /// Where `IP_PKTINFO` is the IPv4 shape (Linux/Android/Apple) this is
  /// `in_pktinfo.ipi_spec_dst`, the receiving interface's own unicast address —
  /// deliberately, because self-send detection on a multi-homed host needs to
  /// know which of this host's addresses the datagram landed on. It is therefore
  /// NOT the address the sender wrote in the IP header; for that, and only for
  /// that, use [`RecvMeta::destination_witness`].
  ///
  /// On the four BSDs it is UNSPECIFIED, and that is the honest answer rather
  /// than a placeholder: `IP_RECVDSTADDR` is a bare `struct in_addr` with no
  /// `ipi_spec_dst` twin, so the interface's own address is simply not in the
  /// ancillary data there. Callers already read an unspecified local address as
  /// "fall back to content-hash self-detection".
  #[inline(always)]
  pub const fn local_ip(&self) -> IpAddr {
    self.local_ip
  }

  /// What this receive WITNESSED about the datagram's IP header **destination**.
  ///
  /// Distinct from [`RecvMeta::local_ip`] on Unix IPv4, and for two different
  /// reasons. Under `IP_PKTINFO` the cmsg carries both `ipi_spec_dst` (the
  /// interface address, returned by `local_ip`) and `ipi_addr` (the header
  /// destination, carried here). Under the BSDs' `IP_RECVDSTADDR` there is only
  /// the header destination, so `local_ip` is UNSPECIFIED and this is the whole
  /// of what the kernel said. For IPv6, and on Windows, PKTINFO carries only the
  /// header destination and the two accessors agree.
  ///
  /// A [`DestinationWitness`] and not an `Option<IpAddr>`, because absence is three
  /// different facts that RFC 6762 §11 decides differently: a path that never
  /// reports one ([`DestinationWitness::Blind`] — not `recv_with_meta` on any
  /// supported target any more, but still every driver reading with `recvfrom`),
  /// a kernel that declined to emit the cmsg for THIS datagram
  /// ([`DestinationWitness::Declined`]), and a control buffer of ours that was
  /// too small ([`DestinationWitness::Lost`]). Where none is witnessed the coarser
  /// [`RecvMeta::delivery`] is what is left to decide on.
  #[inline(always)]
  pub const fn destination_witness(&self) -> DestinationWitness {
    self.destination
  }

  /// What this receive WITNESSED about the interface the datagram arrived on.
  ///
  /// Hand this to [`admits_ingress`](crate::onlink::admits_ingress) rather than
  /// an index: [`IfaceWitness`] carries what a MISSING index means, which is the
  /// receive path's fact and not the platform's.
  #[inline(always)]
  pub const fn iface_witness(&self) -> IfaceWitness {
    self.iface
  }

  /// The receiving interface index, or `0` where none was witnessed.
  ///
  /// **A DIAGNOSTIC.** It flattens the three absences [`IfaceWitness`] keeps
  /// apart, so it is for traces, logs and test fixtures — never for an admission
  /// decision. [`RecvMeta::iface_witness`] is what the trust boundary reads, and
  /// [`admits_ingress`](crate::onlink::admits_ingress) will not accept this
  /// value in its place.
  #[inline(always)]
  pub const fn interface_index(&self) -> u32 {
    match self.iface.witnessed_index() {
      Some(idx) => idx.get(),
      None => 0,
    }
  }
  /// Kernel receive timestamp for the datagram, if the OS delivered one via
  /// the `SCM_TIMESTAMPNS`/`SCM_TIMESTAMP` ancillary cmsg. `None` when the
  /// platform did not provide a timestamp (sockopt unavailable, cmsg absent or
  /// truncated, or a non-Unix target).
  ///
  /// **A DIAGNOSTIC, not a self-send input.** This value orders a
  /// datagram against a send only while it is still attached to the datagram it
  /// was stamped for, and a `SystemTime` read out of here is attached to nothing:
  /// [`RecvMeta`] is [`Copy`], so a stamp lifted from one receive can be laid
  /// beside another receive's bytes and no type notices. Self-send claims take a
  /// [`RxDatagram`](crate::selfsend::RxDatagram), which carries the stamp and the
  /// body together and hands the stamp to nobody. Read this for traces, logs and
  /// latency measurements.
  #[inline(always)]
  pub const fn rx_time(&self) -> Option<SystemTime> {
    self.rx_time
  }
  /// Overwrite the kernel receive timestamp. Used by `recv_with_meta` to thread
  /// the timestamp parsed from the control buffer onto a meta produced by the
  /// PKTINFO parsers (which have no access to the timestamp cmsg).
  #[cfg(unix)]
  #[inline(always)]
  pub(crate) fn set_rx_time(&mut self, rx_time: Option<SystemTime>) {
    self.rx_time = rx_time;
  }

  /// IPv4 TTL / IPv6 Hop Limit of the received datagram, if the OS delivered
  /// it via the `IP_RECVTTL` / `IPV6_RECVHOPLIMIT` ancillary cmsg. `None` when
  /// the platform did not provide it (sockopt unavailable, cmsg absent or
  /// truncated, or a non-Unix target).
  ///
  /// This is a DIAGNOSTIC, not a test. RFC 6762 §11 states its receive test
  /// exhaustively and both ways are about the destination address; the RFC's one
  /// receive-side TTL sentence explains why responses SHOULD be SENT at 255, for
  /// the benefit of 2004-draft queriers, and describes those implementations in
  /// the past tense. Nothing in this workspace refuses or admits a datagram on
  /// this value — see [`crate::onlink`]. Outbound TTL 255 is unaffected.
  #[inline(always)]
  pub const fn hop_limit(&self) -> Option<u8> {
    self.hop_limit
  }

  /// Overwrite the TTL/Hop-Limit, threaded in by `recv_with_meta` from the
  /// `IP_TTL` / `IPV6_HOPLIMIT` cmsg.
  #[cfg(unix)]
  #[inline(always)]
  pub(crate) fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
    self.hop_limit = hop_limit;
  }

  /// How the kernel says the link delivered this datagram — decoded from
  /// `MSG_MCAST`/`MSG_BCAST` in the `msg_flags` `recvmsg` returns, on targets
  /// that bind them.
  ///
  /// `None` means neither flag exists here — **not**
  /// [`LinkDelivery::Unicast`]. Of the targets this crate supports, only OpenBSD
  /// and NetBSD bind them (`libc`'s `src/unix/bsd/netbsdlike/mod.rs:576-577`).
  ///
  /// It is coarse on purpose. It used to be the ONLY destination evidence on the
  /// OpenBSD/NetBSD IPv4 square, where [`RecvMeta::destination_witness`] was
  /// [`DestinationWitness::Blind`] on every datagram; `IP_RECVDSTADDR` now
  /// witnesses the address itself there. What is left to it is the datagram
  /// whose cmsg the kernel DECLINED to emit — every BSD skips an ancillary mbuf
  /// it cannot allocate, silently — and RFC 6762 §11 picks its local-link test by
  /// destination, so a coarse answer for that datagram beats none.
  ///
  /// The three values are worth very different amounts to that test.
  /// [`LinkDelivery::Multicast`] over-approximates §11's group arm: it admits
  /// LLMNR's group as readily as ours, which is a real residual and one no flag
  /// can close, since "which group" is not a bit.
  /// [`LinkDelivery::Broadcast`] is the opposite — definitive NEGATIVE evidence,
  /// exact rather than approximate, because §11 offers a broadcast no arm at
  /// all. [`LinkDelivery::Unicast`] says only "neither of those", so the source
  /// arm still decides.
  #[inline(always)]
  pub const fn delivery(&self) -> Option<LinkDelivery> {
    self.delivery
  }

  /// Overwrite the multicast-delivery flag, threaded in by `recv_with_meta`
  /// from `msghdr::msg_flags`. Unlike the cmsg-derived fields this one survives
  /// `MSG_CTRUNC`: it rides on the header, not on the control buffer.
  #[cfg(unix)]
  #[inline(always)]
  pub(crate) fn set_delivery(&mut self, delivery: Option<LinkDelivery>) {
    self.delivery = delivery;
  }
}

/// Bind an IPv4 mDNS multicast UDP socket with reuse options set BEFORE bind.
///
/// On Unix, `SO_REUSEADDR` and `SO_REUSEPORT` MUST be set before `bind` for
/// port-sharing to work when another mDNS responder already owns port 5353.
///
/// When `opts.interface_index()` is non-zero the socket's outbound multicast
/// interface is set via `IP_MULTICAST_IF` so that sends leave on the caller's
/// chosen interface rather than the OS default.
pub fn try_bind_v4(opts: MulticastOptionsV4) -> Result<UdpSocket, BindError> {
  try_bind_v4_with_info(opts).map(BoundUdpSocket::into_socket)
}

/// Bind an IPv4 mDNS multicast UDP socket and return [`BoundUdpSocket`] so
/// callers can observe whether kernel receive timestamps were enabled and
/// verified without changing best-effort bind semantics.
pub fn try_bind_v4_with_info(opts: MulticastOptionsV4) -> Result<BoundUdpSocket, BindError> {
  try_bind_v4_inner(opts).inspect_err(|_e| {
    hick_trace::warn!(error = %_e, "try_bind_v4 failed");
  })
}

fn try_bind_v4_inner(opts: MulticastOptionsV4) -> Result<BoundUdpSocket, BindError> {
  // Resolve the requested egress interface (if any) to an IPv4 address for
  // IP_MULTICAST_IF. Every state that yields no address is a hard error here,
  // and the reason is mechanical: the address IS the `setsockopt` payload —
  // `sockopt::set_ip_multicast_if(&fd, &ip)` in `platform::unix::bind_v4` — so
  // there is nothing to proceed to without it. `try_bind_v6_inner` observes the
  // same three states and proceeds on two, because `IPV6_MULTICAST_IF` takes
  // the interface index and never needs this address. See
  // `require_multicast_if_v4` for which error each state becomes, and
  // `check_egress_interface_v6` for the other half of the split.
  let multicast_if = if opts.interface_index() != 0 {
    Some(require_multicast_if_v4(
      opts.interface_index(),
      ipv4_addr_for_index(opts.interface_index()),
    )?)
  } else {
    None
  };

  // Create + bind the socket: SO_REUSEADDR/REUSEPORT before bind, IP_MULTICAST_IF
  // for the egress interface, and IP_TTL=255 for the legacy §6.7 unicast replies
  // (the multicast TTL option does not cover them — RFC 6762 §11). All applied
  // inside `platform::bind_v4`.
  let std_sock = platform::bind_v4(
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT),
    multicast_if,
    255,
  )?;
  // Read `IP_MULTICAST_IF` back and WARN — a different policy from the two
  // scalars below, for the reasons on `warn_if_multicast_if_v4_drifted`. Only
  // where an egress address was actually requested: with no interface index
  // there is no `IP_MULTICAST_IF` call to check, and the kernel's `INADDR_ANY`
  // is then the correct answer rather than a drift.
  #[cfg(unix)]
  if let Some(requested) = multicast_if {
    let _ = warn_if_multicast_if_v4_drifted(requested, platform::get_multicast_if_v4(&std_sock));
  }
  // `loop_to_apply` and `ttl_to_apply` are `opts.multicast_loop()` and
  // `opts.ttl()` in every real build. See `FORCE_APPLIED_MULTICAST_LOOP_V4` and
  // `FORCE_APPLIED_MULTICAST_TTL_V4` for why the `#[cfg(test)]` overrides exist.
  let loop_to_apply = opts.multicast_loop();
  #[cfg(test)]
  let loop_to_apply = FORCE_APPLIED_MULTICAST_LOOP_V4
    .with(|cell| cell.get())
    .unwrap_or(loop_to_apply);
  platform::set_multicast_loop_v4(&std_sock, loop_to_apply)?;
  // Read both scalars back. See `verify_multicast_loop_v4` for the two failures
  // this guards — one of them on no target in today's matrix, the other on every
  // target — and for why deleting it would be silent.
  #[cfg(unix)]
  verify_multicast_loop_v4(&std_sock, opts.multicast_loop())?;

  let ttl_to_apply = opts.ttl();
  #[cfg(test)]
  let ttl_to_apply = FORCE_APPLIED_MULTICAST_TTL_V4
    .with(|cell| cell.get())
    .unwrap_or(ttl_to_apply);
  platform::set_multicast_ttl_v4(&std_sock, ttl_to_apply)?;
  #[cfg(unix)]
  verify_multicast_ttl_v4(&std_sock, opts.ttl())?;
  // NOT best-effort where the option exists: losing the destination/interface
  // metadata leaves the corresponding witness `Declined` for the life of the
  // socket instead of refusing foreign traffic. See `hick_onlink::admits_ingress`
  // for the authoritative admission rules under `Declined` witnesses and
  // `LinkDelivery`.
  //
  // Exactly one of the two enables below does anything on any given target —
  // `IP_PKTINFO` on Linux/Android/Apple/Windows, the `IP_RECVDSTADDR` +
  // `IP_RECVIF` pair on the four BSDs — and the other is a no-op returning
  // `Ok(())`.
  platform::set_recv_pktinfo_v4(&std_sock)?;
  platform::set_recv_dstaddr_recvif_v4(&std_sock)?;
  // Read the BSD pair back. Unlike `verify_multicast_hops_v6` this is not
  // chasing a known defect — see the function's own doc for why three targets
  // with no CI runner are the reason.
  #[cfg(has_ip_dstaddr_recvif)]
  verify_rx_dstaddr_recvif_v4(&std_sock)?;
  // Enable and read back kernel receive timestamps. Best-effort by default
  // (warns and reports `recv_timestamp_enabled == false` so callers can count
  // degraded sockets); strict when `opts.require_recv_timestamp()` is set.
  let recv_timestamp_enabled = configure_recv_timestamp(
    &std_sock,
    opts.interface_index(),
    "IPv4",
    opts.require_recv_timestamp(),
  )?;
  // Best-effort: enabling IP_RECVTTL surfaces the inbound TTL as a diagnostic on
  // `RecvMeta::hop_limit`. No admission decision reads it — §11's receive test
  // is about the destination address — so a missing value costs nothing.
  let _ = platform::set_recv_ttl_v4(&std_sock);
  Ok(BoundUdpSocket {
    socket: std_sock,
    recv_timestamp_enabled,
  })
}

/// Bind an IPv6 mDNS multicast UDP socket with reuse options set BEFORE bind.
///
/// On Unix, `SO_REUSEADDR` and `SO_REUSEPORT` MUST be set before `bind` for
/// port-sharing to work when another mDNS responder already owns port 5353.
///
/// When `opts.interface_index()` is non-zero the socket's outbound multicast
/// interface is set via `IPV6_MULTICAST_IF` so that sends leave on the caller's
/// chosen interface rather than the OS default.
pub fn try_bind_v6(opts: MulticastOptionsV6) -> Result<UdpSocket, BindError> {
  try_bind_v6_with_info(opts).map(BoundUdpSocket::into_socket)
}

/// Bind an IPv6 mDNS multicast UDP socket and return [`BoundUdpSocket`] so
/// callers can observe whether kernel receive timestamps were enabled and
/// verified without changing best-effort bind semantics.
pub fn try_bind_v6_with_info(opts: MulticastOptionsV6) -> Result<BoundUdpSocket, BindError> {
  try_bind_v6_inner(opts).inspect_err(|_e| {
    hick_trace::warn!(error = %_e, "try_bind_v6 failed");
  })
}

/// Report an `IP_MULTICAST_IF` read-back that disagrees with the address
/// `try_bind_v4` asked `platform::bind_v4` to set, and **never fail the bind on
/// it**. Returns whether it warned.
///
/// # Why this one warns where the two scalars fail
///
/// It is not in their class, on either half of their argument. Its payload is a
/// 4-byte `struct in_addr` in both directions with no per-target narrowing, so
/// there is no width to get wrong and no big-endian case to guard; and the
/// silent-unset defect — a bind that quietly egresses the OS default
/// interface — is already closed upstream of here by
/// [`BindError::InterfaceNotFound`], which fires when the requested index
/// resolves to no IPv4 address at all.
///
/// What is left is worth reporting and NOT worth failing on: the GET direction's
/// round-trip semantics could not be established from source for FreeBSD,
/// DragonFly, OpenBSD or NetBSD. A kernel that answers with the interface's
/// primary address, or with `INADDR_ANY`, would look exactly like a drift here —
/// and three of those four targets have no runner anywhere in this workspace, so
/// a hard failure would brick the IPv4 bind on them with no way to find out
/// first. The scalars can afford `?` because their read-back's meaning is
/// established in both directions; this one cannot.
///
/// **The bind cannot fail on this, structurally rather than by convention**: the
/// return type is `bool`, so there is no error for `?` to propagate, and a later
/// pass that wants a hard failure has to change the signature to get one.
///
/// A read-back that itself errors warns too, and is deliberately not silent: a
/// `getsockopt` refused by a jail or a seccomp filter is a fact about the host
/// worth a line, and it costs nothing here because nothing is decided on it.
#[cfg(unix)]
fn warn_if_multicast_if_v4_drifted(
  requested: Ipv4Addr,
  observed: std::io::Result<Ipv4Addr>,
) -> bool {
  match observed {
    Ok(observed) if observed == requested => false,
    Ok(_observed) => {
      hick_trace::warn!(
        requested = %requested,
        observed = %_observed,
        "IP_MULTICAST_IF read-back disagrees with the requested egress address; sends may leave \
         on another interface. Some kernels report this option differently than they take it, so \
         this is a report and not a verdict"
      );
      true
    }
    Err(_e) => {
      hick_trace::warn!(
        requested = %requested,
        error = %_e,
        "IP_MULTICAST_IF read-back failed; the egress interface this bind requested is unconfirmed"
      );
      true
    }
  }
}

/// Read `IP_MULTICAST_LOOP` back immediately after
/// `platform::set_multicast_loop_v4` and fail the bind unless the kernel holds
/// what was asked for.
///
/// # It guards TWO failures, and only one of them is exotic
///
/// Reading only the first of these invites a later pass to delete this as dead
/// weight, because the first is unreachable on every target in today's matrix.
///
/// **One — the wrong-width `setsockopt` on a big-endian host.** These two IPv4
/// scalars are a one-byte `u_char` on the 4.4BSD lineage and a four-byte
/// `c_int` elsewhere; `std` is the only implementation that sizes them per
/// target (see `crate::platform::unix::set_multicast_loop_v4` for the alias and
/// the rustix defect it routes around). Work the wrong alias through: a `c_int`
/// payload sent to a `u_char` kernel on a LITTLE-endian host puts the value in
/// byte 0, so the kernel reads 255 and stores 255 — correct by accident, and
/// there is nothing to detect. On a BIG-endian host the same payload is
/// `00 00 00 FF`, the kernel reads byte 0 and stores 0, and a multicast TTL of 0
/// means nothing this endpoint sends ever leaves the host. No return code says
/// so. **Every target this workspace builds for today is little-endian**, which
/// is exactly why this half of the check cannot be justified by any test that
/// runs anywhere in this project — it guards a target not yet in the matrix.
///
/// The opposite width error — a one-byte payload to a kernel that accepts only
/// an `int` — is believed to fail loudly at set time with `EINVAL` rather than
/// silently, so it needs no read-back. That is **reasoned from the option's
/// documented `optlen` handling, not verified against kernel sources**, and it
/// is the weaker leg of the argument; the read-back below costs one syscall and
/// does not depend on it.
///
/// **Two — a future re-route of these setters onto a wrong level or a wrong
/// constant, on EVERY target.** This is not hypothetical in this crate: it is
/// the exact shape `verify_multicast_hops_v6` exists for, where rustix passed
/// `IPPROTO_IP` for an `IPV6_*` option and landed on Linux's unrelated
/// `IP_PASSSEC` boolean — `setsockopt` returned success while the real value
/// stayed at the kernel default. Both scalars here reach the kernel through
/// `std` today, and a later change that moves either onto `set_int_sockopt`, a
/// hand-rolled `setsockopt`, or a rustix call that has been "fixed" upstream
/// re-opens precisely that failure. The read-back catches it on the host that
/// runs the code, whatever target that is.
///
/// # Per option, not bundled
///
/// Two error variants, matching the per-option v6 twin
/// [`BindError::MulticastHopsNotApplied`]: a report says which scalar the kernel
/// did not take, and the two are set by two separate `setsockopt` calls that can
/// fail independently.
///
/// # Unix only
///
/// Winsock defines both options as `DWORD` with no per-target narrowing, so
/// there is no width ambiguity to detect on Windows; the crate sets them there
/// through `socket2` at that one width.
///
/// **A disagreement is the failure, not an error return.** A `getsockopt` that
/// itself errors — a jail or a seccomp filter that refuses it — propagates as
/// [`BindError::Io`], the same as every other syscall in this bind. A successful
/// read of the wrong value is the false success no return code could show.
#[cfg(unix)]
fn verify_multicast_loop_v4(sock: &UdpSocket, requested: bool) -> Result<(), BindError> {
  let observed = platform::get_multicast_loop_v4(sock)?;
  if observed != requested {
    return Err(BindError::MulticastLoopNotApplied(
      crate::error::MulticastLoopNotAppliedDetail::new(requested, observed),
    ));
  }
  Ok(())
}

/// Read `IP_MULTICAST_TTL` back immediately after
/// `platform::set_multicast_ttl_v4`, and fail the bind on a disagreement. The
/// twin of [`verify_multicast_loop_v4`] above, which carries the whole argument
/// for both.
///
/// RFC 6762 §11 requires multicast responses at TTL 255, so what this failure
/// leaves behind when it is not caught is a socket sending at the kernel default
/// of 1 — one hop, never past the first router — or at 0, which never reaches
/// the wire at all.
#[cfg(unix)]
fn verify_multicast_ttl_v4(sock: &UdpSocket, requested: u8) -> Result<(), BindError> {
  let observed = platform::get_multicast_ttl_v4(sock)?;
  if observed != u32::from(requested) {
    return Err(BindError::MulticastTtlNotApplied(
      crate::error::MulticastTtlNotAppliedDetail::new(requested, observed),
    ));
  }
  Ok(())
}

// Test-only seams for `try_bind_v4_inner`, above: when set with `.set(Some(v))`
// from inside a test (on that test's own thread), each makes the bind apply `v`
// to the kernel while still telling the matching verifier that `opts` asked for
// its own value — forcing a genuine requested/observed disagreement through the
// REAL production call sequence, and through a real `getsockopt` that reports
// what the kernel really holds.
//
// A seam is unavoidable here, and that is the whole reason these exist. On a
// correct kernel every value reachable through `MulticastOptionsV4` round-trips
// faithfully, so no input to the public API can make a setter and its verifier
// disagree — which means that without these, deleting the
// `verify_multicast_loop_v4` / `verify_multicast_ttl_v4` lines from
// `try_bind_v4_inner` would leave every test green. Those lines are the whole of
// what a big-endian target has in place of a runner, and no such runner exists
// anywhere in this project.
//
// Two cells rather than one pair, because the two options are set by two
// independent `setsockopt` calls and each verifier must be pinnable on its own;
// a single bundled override would let a test that forces one prove the other's
// call site by accident.
//
// `None` (the default) means "apply what `opts` says", identical to production;
// it is the ONLY possible value outside `#[cfg(test)]` builds, since the items
// do not exist at all there. Thread-local rather than a plain `static` so
// concurrent tests cannot interfere through them — and every setter resets
// before asserting, because `--test-threads=1` (which the FreeBSD CI job uses)
// runs every test on one thread, where a leaked override would reach the next
// test. Same pattern as `FORCE_APPLIED_HOPS_V6` and
// `FORCE_RX_DSTADDR_READBACK_V4`.
#[cfg(test)]
thread_local! {
  static FORCE_APPLIED_MULTICAST_LOOP_V4: std::cell::Cell<Option<bool>> =
    const { std::cell::Cell::new(None) };
  static FORCE_APPLIED_MULTICAST_TTL_V4: std::cell::Cell<Option<u8>> =
    const { std::cell::Cell::new(None) };
}

/// Read `IP_RECVDSTADDR` and `IP_RECVIF` back immediately after
/// `platform::set_recv_dstaddr_recvif_v4` and fail the bind unless the kernel
/// reports BOTH enabled.
///
/// # Why this one gets a read-back, when the `IP_PKTINFO` enabler does not
///
/// Not a known defect — that is `verify_multicast_hops_v6`'s reason, and the two
/// are deliberately different. This pair is what `has_ip_dstaddr_recvif` rests
/// on, and three of the four targets that reach it (DragonFly, OpenBSD, NetBSD)
/// have no runner anywhere in this workspace, so `build.rs`'s evidence item 1
/// has no execution to point at on them. Checking on every bind is what stands
/// in: two syscalls once per socket, turning "libc binds the constant" into
/// "this kernel accepted and holds it". `IP_PKTINFO` needs no equivalent — it
/// runs on Linux, Apple and Windows, all three of which this workspace tests
/// natively.
///
/// A packet probe would have proved more and was rejected for it: loopback
/// filtering, a caller's `with_multicast_loop(false)`, a jail, seccomp or plain
/// scheduler delay would each turn into a hard bind failure on precisely the
/// three targets nobody can test. This cannot — all four kernels handle both
/// options under the GET direction as well as the SET one, cited per kernel at
/// `build.rs`'s evidence item 1 — so the only way it fails is the way it means
/// to.
///
/// **Zero is the failure, not an error return.** A `getsockopt` that itself
/// errors propagates as [`BindError::Io`]; a successful read of `0` means the
/// kernel took the call and did not set the flag, which is the false success no
/// return code could show.
#[cfg(has_ip_dstaddr_recvif)]
fn verify_rx_dstaddr_recvif_v4(sock: &UdpSocket) -> Result<(), BindError> {
  let (dstaddr, recvif) = platform::get_recv_dstaddr_recvif_v4(sock)?;
  // `(dstaddr, recvif)` is what the kernel reported in every real build. See
  // `FORCE_RX_DSTADDR_READBACK_V4` for why the `#[cfg(test)]` override exists.
  #[cfg(test)]
  let (dstaddr, recvif) = FORCE_RX_DSTADDR_READBACK_V4
    .with(|cell| cell.get())
    .unwrap_or((dstaddr, recvif));
  if dstaddr == 0 || recvif == 0 {
    return Err(BindError::RxDestinationNotEnabled(
      crate::error::RxDestinationNotEnabledDetail::new(dstaddr, recvif),
    ));
  }
  Ok(())
}

// Test-only seam for `verify_rx_dstaddr_recvif_v4`, above: when set with
// `.set(Some((d, r)))` from inside a test, makes the verifier read `(d, r)` as
// though `getsockopt` had returned it, while leaving the REAL production call
// sequence — `try_bind_v4` → `set_recv_dstaddr_recvif_v4` →
// `verify_rx_dstaddr_recvif_v4` — completely intact.
//
// This is the only way to pin the CALL SITE. On a correctly functioning kernel
// the enable always takes, so no input reachable through `MulticastOptionsV4`
// or `try_bind_v4` can make the read-back return zero — which means that
// without this, deleting the `verify_rx_dstaddr_recvif_v4(&std_sock)?` line
// from `try_bind_v4_inner` would leave every test green. That line is what
// DragonFly, OpenBSD and NetBSD rely on in place of a CI runner, so it is
// exactly the line that must not be deletable in silence. See
// `crate::multicast::tests::try_bind_v4_rejects_a_half_enabled_socket_forced_through_production_wiring`,
// and `FORCE_APPLIED_HOPS_V6` for the same pattern applied to the other
// read-back.
//
// `None` (the default) means "report what the kernel said", identical to
// production; it is the ONLY possible value outside `#[cfg(test)]` builds,
// since the item does not exist at all there. Thread-local rather than a plain
// `static` so concurrent tests cannot interfere through it — and every setter
// resets it before asserting, because `--test-threads=1` (which the FreeBSD CI
// job uses) runs every test on one thread, where a leaked override would reach
// the next test.
#[cfg(all(test, has_ip_dstaddr_recvif))]
thread_local! {
  static FORCE_RX_DSTADDR_READBACK_V4: std::cell::Cell<Option<(i32, i32)>> =
    const { std::cell::Cell::new(None) };
}

/// Read `IPV6_MULTICAST_HOPS` back immediately after
/// `platform::set_multicast_hops_v6` and turn a mismatch into a distinct,
/// diagnosable [`BindError`] instead of letting the bind silently return a
/// socket configured differently than the caller asked for.
///
/// One of the sockopt read-backs in this crate, and they exist for different
/// reasons — see `verify_rx_dstaddr_recvif_v4` above and
/// `configure_recv_timestamp` below. This one chases a KNOWN DEFECT: see
/// `crate::platform::unix::set_multicast_hops_v6` for the rustix
/// wrong-protocol-level bug, which landed on Linux's unrelated `IP_PASSSEC`
/// boolean and reported success while the real hop limit stayed at its default
/// of 1, violating the 255 RFC 6762 §11 requires. The `IP_PKTINFO` enabler
/// fails the bind on a plain error return, and the TTL enabler is diagnostic
/// best-effort.
///
/// Unix-only: the read-back chokepoint (`get_int_sockopt`) only exists on
/// this platform. Windows sets this option through `socket2`, which passes
/// the correct protocol level — there is no known defect to detect there, so
/// no equivalent verification is added.
#[cfg(unix)]
fn verify_multicast_hops_v6(sock: &UdpSocket, requested: u8) -> Result<(), BindError> {
  let observed = platform::get_multicast_hops_v6(sock)?;
  if observed != i32::from(requested) {
    return Err(BindError::MulticastHopsNotApplied(
      crate::error::MulticastHopsNotAppliedDetail::new(requested, observed),
    ));
  }
  Ok(())
}

// Test-only seam for `try_bind_v6_inner`, below: when set with `.set(Some(v))`
// from inside a test (on that test's own thread), makes the function apply
// `v` to the kernel via `set_multicast_hops_v6` while still telling
// `verify_multicast_hops_v6` that `opts.hops()` was requested — forcing a
// genuine requested/observed disagreement through the REAL production call
// sequence. This is the only way to do that: on a correctly functioning
// kernel every value `MulticastOptionsV6::hops()` can hold (0..=255)
// round-trips faithfully, so no input reachable through the public API alone
// can ever make the setter and the verifier disagree — which is exactly why
// `crate::multicast::tests::try_bind_v6_rejects_a_mismatch_forced_through_production_wiring`
// needs this to exist at all, rather than only exercising
// `verify_multicast_hops_v6` directly (see that test's doc: calling the
// verifier directly proves the comparison works, but not that
// `try_bind_v6_inner` still calls it).
//
// `None` (the default) means "apply `opts.hops()` faithfully," identical to
// production behavior; this is the ONLY possible value outside `#[cfg(test)]`
// builds, since the item does not exist at all there. Thread-local, not a
// plain global `static`, so tests running concurrently on separate threads
// (the default `libtest` behavior) can never interfere with each other
// through it.
#[cfg(test)]
thread_local! {
  static FORCE_APPLIED_HOPS_V6: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

/// Observation from enabling and reading back kernel receive timestamps.
enum RecvTimestampProbe {
  /// Target does not support kernel receive timestamps.
  Unsupported,
  /// `setsockopt` failed.
  SetFailed(std::io::Error),
  /// `getsockopt` read-back failed.
  ReadBackFailed(std::io::Error),
  /// `getsockopt` read-back returned a raw value (`0` = disabled, non-zero =
  /// enabled; Linux returns `1`, BSD/macOS may return the `SO_TIMESTAMP`
  /// bitmask).
  ReadBack(i32),
}

// Test-only seam for `configure_recv_timestamp`: overrides the raw `getsockopt`
// read-back value so tests can exercise zero (disabled) and non-zero bitmask
// read-backs through the real `try_bind_v4_with_info` / `try_bind_v6_with_info`
// call sequence. Reset before asserting so `--test-threads=1` runs stay isolated.
#[cfg(test)]
thread_local! {
  static FORCE_RECV_TIMESTAMP_READBACK: std::cell::Cell<Option<i32>> =
    const { std::cell::Cell::new(None) };
}

/// Decide the bind outcome from a receive-timestamp probe result.
fn decide_recv_timestamp(
  probe: RecvTimestampProbe,
  interface_index: u32,
  family: &'static str,
  require: bool,
) -> Result<bool, BindError> {
  match probe {
    RecvTimestampProbe::Unsupported => {
      if require {
        Err(BindError::RecvTimestampNotEnabled(
          crate::error::RecvTimestampNotEnabledDetail::new(0),
        ))
      } else {
        Ok(false)
      }
    }
    RecvTimestampProbe::SetFailed(e) => {
      if require {
        return Err(BindError::Io(e));
      }
      hick_trace::warn!(
        interface_index,
        family,
        error = %e,
        error_kind = ?e.kind(),
        "failed to enable kernel receive timestamps; self-send matching degrades \
         to content-only for the life of this socket"
      );
      Ok(false)
    }
    RecvTimestampProbe::ReadBackFailed(e) => {
      if require {
        return Err(BindError::Io(e));
      }
      hick_trace::warn!(
        interface_index,
        family,
        error = %e,
        error_kind = ?e.kind(),
        "failed to read back kernel receive timestamp option; treating receive \
         timestamps as degraded for the life of this socket"
      );
      Ok(false)
    }
    RecvTimestampProbe::ReadBack(0) => {
      if require {
        return Err(BindError::RecvTimestampNotEnabled(
          crate::error::RecvTimestampNotEnabledDetail::new(0),
        ));
      }
      hick_trace::warn!(
        interface_index,
        family,
        observed = 0_i32,
        "kernel receive timestamp read-back reported disabled (0); self-send \
         matching degrades to content-only for the life of this socket"
      );
      Ok(false)
    }
    RecvTimestampProbe::ReadBack(_) => Ok(true),
  }
}

/// Enable and read back kernel receive timestamps on `sock`.
fn configure_recv_timestamp(
  sock: &UdpSocket,
  interface_index: u32,
  family: &'static str,
  require: bool,
) -> Result<bool, BindError> {
  let probe = if !platform::supports_recv_timestamp() {
    RecvTimestampProbe::Unsupported
  } else if let Err(e) = platform::set_recv_timestamp(sock) {
    RecvTimestampProbe::SetFailed(e)
  } else {
    match platform::get_recv_timestamp(sock) {
      Ok(val) => {
        #[cfg(test)]
        let val = FORCE_RECV_TIMESTAMP_READBACK
          .with(|cell| cell.get())
          .unwrap_or(val);
        RecvTimestampProbe::ReadBack(val)
      }
      Err(e) => RecvTimestampProbe::ReadBackFailed(e),
    }
  };
  decide_recv_timestamp(probe, interface_index, family, require)
}

fn try_bind_v6_inner(opts: MulticastOptionsV6) -> Result<BoundUdpSocket, BindError> {
  // Resolve the requested egress interface (if any) before committing to it.
  // Only ONE of the three things that look-up can report fails the bind: an
  // index that names no interface, which is the deterministic negative and
  // which `platform::bind_v6` would otherwise surface as a bare `BindError::Io`
  // no caller can tell from any other I/O error. A failed enumeration and an
  // interface that reports no IPv6 address are warned and the bind proceeds.
  //
  // That is narrower than the check `try_bind_v4_inner` runs above, and the
  // difference is mechanical rather than a claim that these states matter less
  // here. `platform::bind_v6` sets `IPV6_MULTICAST_IF` from the INDEX —
  // `sockopt::set_ipv6_multicast_if(&fd, index)` — so the address resolved here
  // is evidence and never a payload: nothing downstream reads it, nothing is
  // prevented by its absence, and a bind refused on it would be a refusal
  // bought with no decision. `try_bind_v4_inner` hands the resolved address
  // itself to `IP_MULTICAST_IF` and genuinely cannot proceed without one.
  //
  // See `check_egress_interface_v6` for what each state is worth as evidence,
  // and for why reporting is the right category for the two ambiguous ones —
  // the same category `warn_if_multicast_if_v4_drifted` sits in.
  if opts.interface_index() != 0 {
    check_egress_interface_v6(
      opts.interface_index(),
      ipv6_addr_for_index(opts.interface_index()),
    )?;
  }
  // Create + bind the socket. IPV6_V6ONLY is set before bind so a `[::]:5353`
  // socket doesn't also accept IPv4 (as v4-mapped) and collide with the separate
  // IPv4 socket bound to `0.0.0.0:5353` on dual-stack-default systems (e.g. Linux
  // `bindv6only=0`); SO_REUSEADDR/REUSEPORT likewise precede bind. The egress
  // interface (IPV6_MULTICAST_IF) and the legacy-reply hop limit 255
  // (IPV6_UNICAST_HOPS, RFC 6762 §11) are applied inside `platform::bind_v6`.
  let std_sock = platform::bind_v6(
    SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0),
    opts.interface_index(),
    255,
  )?;
  // honor with_multicast_loop(false) for IPv6 too (the IPv4 path
  // applies the analogous IP_MULTICAST_LOOP). Without this the option was
  // silently ignored and self-loopback could not be disabled on v6.
  platform::set_multicast_loop_v6(&std_sock, opts.multicast_loop())?;

  // `hops_to_apply` is `opts.hops()` in every real build. See
  // `FORCE_APPLIED_HOPS_V6` for why the `#[cfg(test)]` override exists.
  let hops_to_apply = opts.hops();
  #[cfg(test)]
  let hops_to_apply = FORCE_APPLIED_HOPS_V6
    .with(|cell| cell.get())
    .unwrap_or(hops_to_apply);

  platform::set_multicast_hops_v6(&std_sock, hops_to_apply)?;
  // See `verify_multicast_hops_v6`'s doc for why this ONE option, and only
  // this one, gets a read-back: it already failed silently in production
  // despite `setsockopt` reporting success.
  #[cfg(unix)]
  verify_multicast_hops_v6(&std_sock, opts.hops())?;
  // NOT best-effort: `reports_rx_interface_v6` promises every supported target
  // reports the receiving interface, and a receiver that scopes itself to one
  // link refuses what a witness places elsewhere. `IPV6_PKTINFO` is a single
  // cmsg carrying both the destination and the interface, so unlike the BSD IPv4
  // pair a silent failure here costs BOTH at once. See the IPv4 twin in
  // `try_bind_v4_inner` for why that is a lost refusal rather than deafness, and
  // why the quiet direction is the one that has to fail the bind. An IPv6 peer's
  // scope id survives it as a second interface witness for link-local sources;
  // nothing survives it for the destination.
  platform::set_recv_pktinfo_v6(&std_sock)?;
  // Enable and read back kernel receive timestamps. Best-effort by default
  // (warns and reports `recv_timestamp_enabled == false` so callers can count
  // degraded sockets); strict when `opts.require_recv_timestamp()` is set.
  let recv_timestamp_enabled = configure_recv_timestamp(
    &std_sock,
    opts.interface_index(),
    "IPv6",
    opts.require_recv_timestamp(),
  )?;
  // Best-effort: enabling IPV6_RECVHOPLIMIT surfaces the inbound hop limit as a
  // diagnostic on `RecvMeta::hop_limit`. No admission decision reads it — §11's
  // receive test is about the destination address — so a missing value costs
  // nothing.
  let _ = platform::set_recv_hoplimit_v6(&std_sock);
  Ok(BoundUdpSocket {
    socket: std_sock,
    recv_timestamp_enabled,
  })
}

/// Join the IPv4 mDNS multicast group on a specific interface.
///
/// Looks up the interface's IPv4 addresses via `getifs::interface_by_index`
/// and joins the multicast group on every one of them.  Returns
/// `JoinError::InterfaceNotFound` if the index does not resolve to an
/// interface or the interface carries no IPv4 addresses, and `JoinError::Io`
/// if the look-up itself failed — a failed enumeration is not a statement that
/// the interface is missing. See `require_join_addrs_v4`.
pub fn try_join_v4(sock: &UdpSocket, interface_index: u32) -> Result<(), JoinError> {
  try_join_v4_inner(sock, interface_index).inspect_err(|_e| {
    hick_trace::warn!(error = %_e, interface_index, "try_join_v4 failed");
  })
}

fn try_join_v4_inner(sock: &UdpSocket, interface_index: u32) -> Result<(), JoinError> {
  // A missing interface and an addressless one are both `InterfaceNotFound`
  // here, unchanged: with no address there is no `IP_ADD_MEMBERSHIP` to issue.
  // A look-up that FAILED is neither of those and is now `JoinError::Io` — this
  // runs at endpoint construction in all three drivers, where it reaches the
  // caller as `ServerError::BindV4`, so an interrupted address dump used to
  // report a missing interface to whoever had to act on it.
  let v4_addrs = require_join_addrs_v4(interface_index, ipv4_addrs_for_index(interface_index))?;
  for addr in v4_addrs.iter() {
    sock.join_multicast_v4(&MDNS_IPV4_GROUP, addr)?;
  }
  Ok(())
}

/// Join the IPv6 mDNS multicast group on a specific interface.
pub fn try_join_v6(sock: &UdpSocket, interface_index: u32) -> Result<(), JoinError> {
  try_join_v6_inner(sock, interface_index).inspect_err(|_e| {
    hick_trace::warn!(error = %_e, interface_index, "try_join_v6 failed");
  })
}

fn try_join_v6_inner(sock: &UdpSocket, interface_index: u32) -> Result<(), JoinError> {
  sock.join_multicast_v6(&MDNS_IPV6_GROUP, interface_index)?;
  Ok(())
}

/// Parse IP_PKTINFO cmsg ancillary data (Unix) to recover the local IP + interface
/// index for an incoming IPv4 datagram.
///
/// only compiled on targets that define `libc::IP_PKTINFO`. FreeBSD,
/// OpenBSD and DragonFly use `IP_RECVDSTADDR`/`IP_RECVIF` instead and are not
/// supported by this parser (the driver degrades to UNSPECIFIED local there).
#[cfg(has_ip_pktinfo)]
pub fn parse_pktinfo_v4(
  cmsgs: &[u8],
  len: usize,
  peer: SocketAddr,
) -> Result<RecvMeta, ParseRecvMetaError> {
  use crate::error::BufferTooShortDetail;
  use std::net::{IpAddr, Ipv4Addr};

  // Walk the cmsg buffer looking for an IP_PKTINFO message.
  for cmsg in CmsgIter::new(cmsgs) {
    let cmsg = cmsg?;
    if cmsg.level == libc::IPPROTO_IP && cmsg.ty == libc::IP_PKTINFO {
      // in_pktinfo: ipi_ifindex (i32) + ipi_spec_dst (4 bytes) + ipi_addr (4 bytes) = 12 bytes
      if cmsg.data.len() < 12 {
        return Err(ParseRecvMetaError::BufferTooShort(
          BufferTooShortDetail::new(12, cmsg.data.len()),
        ));
      }
      let idx_bytes: &[u8; 4] = cmsg.data.first_chunk::<4>().ok_or_else(|| {
        ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(4, cmsg.data.len()))
      })?;
      // ipi_ifindex is platform-endian; use from_ne_bytes for portability. It
      // is read SIGNED because that is what the C field is — `int` in the Linux
      // uapi header and `c_int` in `libc` on Linux and Android — so a negative
      // lands in `IfaceWitness`'s absence instead of becoming an index near
      // `u32::MAX` that no host has. Apple, the third target this parser
      // serves, types it `c_uint`; reading it signed is exact for every index
      // that kernel assigns.
      let iface = i32::from_ne_bytes(*idx_bytes);
      // `local_ip` is ipi_spec_dst (bytes 4..8) — the local interface address
      // the packet was received on, which is what self-packet detection on a
      // multi-homed host needs and which for a multicast receive is NOT the
      // address the sender addressed.
      let addr_bytes: &[u8; 4] = cmsg
        .data
        .get(4..8)
        .and_then(|s| s.first_chunk::<4>())
        .ok_or_else(|| {
          ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(4, cmsg.data.len()))
        })?;
      let local_ip = IpAddr::V4(Ipv4Addr::from(*addr_bytes));
      // `destination` is ipi_addr (bytes 8..12) — the IP header destination,
      // the group (224.0.0.251) for a multicast receive. Both are kept: RFC 6762
      // §11 selects its local-link test by the header destination, and reading
      // ipi_spec_dst for that made every multicast arrival look unicast. The
      // 12-byte length check above already covers this slice.
      let dst_bytes: &[u8; 4] = cmsg
        .data
        .get(8..12)
        .and_then(|s| s.first_chunk::<4>())
        .ok_or_else(|| {
          ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(4, cmsg.data.len()))
        })?;
      let destination = IpAddr::V4(Ipv4Addr::from(*dst_bytes));
      // No timestamp available here; recv_with_meta overwrites rx_time after
      // parsing the SCM_TIMESTAMP* cmsg from the same control buffer.
      //
      // `control_truncated: false` is not an assumption about the caller's
      // buffer — it is what this function can honestly say. `MSG_CTRUNC` rides
      // on the message header and never on the bytes handed here, so a parser
      // defined over a byte slice cannot observe it; `recv_with_meta` reads the
      // flag and returns BEFORE calling this. An `ipi_ifindex` of `0` inside a
      // present cmsg is therefore a kernel that named no interface, which is
      // `Declined` and not `Lost`.
      return Ok(RecvMeta::new(
        len,
        peer,
        local_ip,
        DestinationWitness::Witnessed(destination),
        IfaceWitness::from_reporting_path_signed(iface, false),
        None,
      ));
    }
  }
  Err(ParseRecvMetaError::MissingPktinfo)
}

// ============================================================================
// BSD IPv4 receive metadata.
//
// The two shapes below recover for FreeBSD/DragonFly/OpenBSD/NetBSD what
// `parse_pktinfo_v4` recovers for Linux/Apple. They are NOT interchangeable and
// only ONE of them is wired:
//
//   * `parse_dstaddr_recvif_v4` — `IP_RECVDSTADDR` + `IP_RECVIF`, the pair all
//     four kernels emit. `try_bind_v4` enables it, `recv_with_meta` calls it,
//     and `reports_rx_interface_v4()` answers `true` on its account. Gated on
//     the `has_ip_dstaddr_recvif` CAPABILITY, whose four evidence items are
//     written at its emit site in `build.rs`;
//   * `parse_netbsd_pktinfo_v4` — NetBSD's own 8-byte `in_pktinfo`. Compiled,
//     exported, and deliberately not wired: NetBSD's `ip_savecontrol` emits
//     `IP_RECVDSTADDR` BEFORE its `m_get_rcvif_psref() == NULL` early return and
//     `IP_PKTINFO` after it, so a detached receive interface loses the
//     destination through this cmsg and keeps it through the pair. Gated on
//     `ipv4_rx_netbsd_pktinfo`, which stays a parser selector and not a
//     capability for exactly that reason.
//
// What the assertions and unit tests below establish is the byte layouts —
// against `libc`'s own structs (`const _`, checked by any cross-compile) and
// against synthesized cmsg buffers (unit tests, on every host). What they cannot
// establish is that a kernel delivers these cmsgs at all; that is the FreeBSD
// runner's job (ci.yml's `freebsd`) and, on the three targets with no runner,
// the on-bind `getsockopt` read-back in `verify_rx_dstaddr_recvif_v4`.
// ============================================================================

/// `offsetof(struct sockaddr_dl, sdl_index)`. Pinned against `libc` by the
/// assertion beside `parse_dstaddr_recvif_v4`.
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
const SDL_INDEX_OFFSET: usize = 2;

/// `offsetof(struct sockaddr_dl, sdl_data[0])` — the fixed prefix every
/// `sockaddr_dl` carries, and the shortest `IP_RECVIF` payload the BSD kernels
/// emit (their "no receive interface" dummy is exactly this long).
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
const SOCKADDR_DL_FIXED_LEN: usize = 8;

/// Decode an `IP_RECVDSTADDR` payload: a bare `struct in_addr`, which the
/// FreeBSD, DragonFly, OpenBSD and NetBSD kernels all fill with `ip->ip_dst` —
/// the IP header destination, i.e. the group for a multicast arrival. There is
/// no `ipi_spec_dst` twin in this cmsg, so it cannot report the receiving
/// interface's own address.
///
/// `s_addr` is in network byte order and `Ipv4Addr::from([u8; 4])` reads
/// big-endian octets, so the four bytes transfer verbatim. `None` for a payload
/// shorter than an `in_addr`.
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
fn decode_recvdstaddr(data: &[u8]) -> Option<Ipv4Addr> {
  data.first_chunk::<4>().map(|b| Ipv4Addr::from(*b))
}

/// Decode the receiving interface index out of an `IP_RECVIF` payload: a
/// `struct sockaddr_dl`, of which only `sdl_index` — a HOST-order `u_short` at
/// `SDL_INDEX_OFFSET` — is read.
///
/// The payload is variable-length. The kernels send `sdl_len` bytes, which is
/// the interface's own link-layer `sockaddr_dl` copied verbatim (FreeBSD's
/// `ip_savecontrol` does `bcopy(sdp, sdl2, sdp->sdl_len)`), so it runs from
/// `SOCKADDR_DL_FIXED_LEN` up to the full struct depending on how long that
/// interface's name and hardware address are. Requiring the full
/// `size_of::<sockaddr_dl>()` would therefore reject legitimate payloads, and
/// the three targets do not even agree on that size; only the fixed prefix may
/// be relied on. Anything shorter than the prefix is not a `sockaddr_dl` at
/// all: `None`.
///
/// `Some(0)` is a real answer, not an error — it is the kernels' own dummy for
/// "this datagram has no receive interface" (`sdl_index = 0` on the `makedummy`
/// path) and carries the same meaning as the zero index a target without this
/// cmsg reports. `sdl_family` is not checked: the cmsg level and type already
/// identify the producer as the kernel's `IP_RECVIF` writer, and `AF_LINK` is
/// the only family it ever sets.
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
fn decode_recvif_index(data: &[u8]) -> Option<u32> {
  if data.len() < SOCKADDR_DL_FIXED_LEN {
    return None;
  }
  let index_bytes = data
    .get(SDL_INDEX_OFFSET..)
    .and_then(|rest| rest.first_chunk::<2>())?;
  Some(u32::from(u16::from_ne_bytes(*index_bytes)))
}

/// Walk an ancillary buffer for the `IPPROTO_IP` destination-address and
/// receive-interface cmsgs, returning whichever of the two it recovers.
///
/// The two cmsg types are parameters rather than direct `libc::IP_RECVDSTADDR`
/// / `libc::IP_RECVIF` reads so that this walk — including the requirement to
/// skip unrelated cmsgs and to keep looking after one of the pair — is covered
/// by unit tests on every host, not only on a BSD nobody can run here. The one
/// thing the parameters hide is which numbers the target uses, and that is the
/// part `libc` answers: `IP_RECVIF` is 20 on FreeBSD/DragonFly/NetBSD but 30 on
/// OpenBSD.
///
/// A malformed cmsg header ends the walk with whatever was recovered before it,
/// mirroring the other parsers: the datagram has already been consumed, so a
/// bad control buffer must not cost the caller its data.
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
fn scan_dstaddr_recvif(
  cmsgs: &[u8],
  dstaddr_ty: libc::c_int,
  recvif_ty: libc::c_int,
) -> (Option<Ipv4Addr>, Option<u32>) {
  let mut destination = None;
  let mut iface = None;
  for cmsg in CmsgIter::new(cmsgs) {
    let Ok(cmsg) = cmsg else { break };
    if cmsg.level != libc::IPPROTO_IP {
      continue;
    }
    if cmsg.ty == dstaddr_ty && destination.is_none() {
      destination = decode_recvdstaddr(cmsg.data);
    } else if cmsg.ty == recvif_ty && iface.is_none() {
      iface = decode_recvif_index(cmsg.data);
    }
  }
  (destination, iface)
}

/// Parse the FreeBSD/DragonFly/OpenBSD IPv4 receive metadata — the
/// `IP_RECVDSTADDR`/`IP_RECVIF` cmsg pair — into a [`RecvMeta`].
///
/// The IPv4 counterpart of `parse_pktinfo_v4` on the four BSDs, and what
/// [`recv_with_meta`] calls there. [`reports_rx_interface_v4`] answers `true` on
/// its account; see the comment block above this function, and `build.rs` at
/// the `has_ip_dstaddr_recvif` emit site for the four evidence items that
/// carries.
///
/// [`RecvMeta::local_ip`] is UNSPECIFIED, and that is the honest answer rather
/// than a placeholder: neither cmsg carries an `ipi_spec_dst` equivalent, so the
/// receiving interface's own unicast address is simply absent from the ancillary
/// data on these platforms. Callers already read an unspecified local address as
/// "fall back to content-hash self-detection".
///
/// Returns [`ParseRecvMetaError::MissingPktinfo`] only when NEITHER cmsg was
/// present. Recovering one without the other is reported, not discarded: the
/// destination and the interface answer different RFC 6762 §11 questions, and a
/// caller that got one of them is better off than a caller that got neither.
///
/// # A lone destination is reported, and it buys less than a paired one
///
/// The square where this cmsg arrives and `IP_RECVIF` does not is real, and what
/// it costs is decided at the GATE rather than here. `hick_onlink::admits_ingress`
/// withholds §11 arm one's *"regardless of source IP address"* exemption from any
/// datagram nothing scoped to the bound link — the exemption is the one admission
/// in that rule which weighs nothing about the datagram's origin, so it is the
/// one that needs the link to have been named — and hands it §11's source arm
/// instead. Every NEGATIVE class still reads this address: a foreign group, a
/// broadcast or a martian is refused by name whether or not the interface half
/// arrived.
///
/// So no receive path has to encode that rule, and none may pre-empt it by
/// rewriting the witness: the rule is over the PAIR, both halves reach the gate,
/// and a path that erased the address to withhold the privilege would take the
/// classification with it. Report what the kernel produced.
#[cfg(has_ip_dstaddr_recvif)]
pub fn parse_dstaddr_recvif_v4(
  cmsgs: &[u8],
  len: usize,
  peer: SocketAddr,
) -> Result<RecvMeta, ParseRecvMetaError> {
  dstaddr_recvif_meta(cmsgs, libc::IP_RECVDSTADDR, libc::IP_RECVIF, len, peer)
}

/// [`parse_dstaddr_recvif_v4`] with the two cmsg type numbers as parameters,
/// for the same reason [`scan_dstaddr_recvif`] takes them: the numbers are the
/// one thing `libc` answers per target, and everything built on top of them —
/// here, the mapping from a recovered half onto a typed witness — is then
/// testable on every host rather than only on a BSD nobody can run.
///
/// A test that reassembled this mapping itself would be testing its own copy;
/// the square this exists to pin lives in what a CONSUMER does with the pair, so
/// the pair has to be minted by the production path.
#[cfg(all(unix, any(has_ip_dstaddr_recvif, test)))]
fn dstaddr_recvif_meta(
  cmsgs: &[u8],
  dstaddr_ty: libc::c_int,
  recvif_ty: libc::c_int,
  len: usize,
  peer: SocketAddr,
) -> Result<RecvMeta, ParseRecvMetaError> {
  let (destination, iface) = scan_dstaddr_recvif(cmsgs, dstaddr_ty, recvif_ty);
  if destination.is_none() && iface.is_none() {
    return Err(ParseRecvMetaError::MissingPktinfo);
  }
  // No timestamp available here; `recv_with_meta` overwrites rx_time after
  // parsing the SCM_TIMESTAMP* cmsg from the same control buffer.
  Ok(RecvMeta::new(
    len,
    peer,
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    // The two cmsgs are allocated separately by `ip_savecontrol`, so one can be
    // present while the other is not — which is the whole reason the two
    // witnesses are separate values rather than one. See `parse_pktinfo_v4` for
    // why `control_truncated` is `false` here.
    DestinationWitness::from_reporting_path(destination.map(IpAddr::V4), false),
    IfaceWitness::from_reporting_path(iface.unwrap_or(0), false),
    None,
  ))
}

// The `sockaddr_dl` prefix `decode_recvif_index` reads, pinned against `libc`'s
// own struct for whichever BSD is being compiled. The three targets disagree on
// `size_of::<sockaddr_dl>()` — FreeBSD's trailing `sdl_data` is 46 bytes,
// OpenBSD's 24, and DragonFly follows a 12-byte `sdl_data` with `sdl_rcf` and
// `sdl_route` — so the OFFSET of the index, not the size of the struct, is what
// this parse may rely on. A cross-compile for any of the three checks it.
#[cfg(has_ip_dstaddr_recvif)]
const _: () = assert!(core::mem::offset_of!(libc::sockaddr_dl, sdl_index) == SDL_INDEX_OFFSET);
#[cfg(has_ip_dstaddr_recvif)]
const _: () = assert!(core::mem::offset_of!(libc::sockaddr_dl, sdl_data) == SOCKADDR_DL_FIXED_LEN);
#[cfg(has_ip_dstaddr_recvif)]
const _: () = assert!(core::mem::size_of::<libc::in_addr>() == 4);

/// `sizeof(struct in_pktinfo)` on NetBSD, whose layout is `ipi_addr` (4) then
/// `ipi_ifindex` (4) — eight bytes, against the twelve of the Linux/Apple
/// struct. Pinned against `libc` by the assertion beside
/// `parse_netbsd_pktinfo_v4`.
#[cfg(all(unix, any(ipv4_rx_netbsd_pktinfo, test)))]
const NETBSD_IN_PKTINFO_LEN: usize = 8;

/// `offsetof(struct in_pktinfo, ipi_ifindex)` on NetBSD.
#[cfg(all(unix, any(ipv4_rx_netbsd_pktinfo, test)))]
const NETBSD_IPI_IFINDEX_OFFSET: usize = 4;

/// Decode NetBSD's `struct in_pktinfo`: `ipi_addr` (a network-order
/// `struct in_addr`, which `ip_savecontrol` fills with `ip->ip_dst` — the IP
/// header destination) followed by a host-order `unsigned int ipi_ifindex`.
///
/// The length test is EXACT, not a minimum, and that is the whole point of this
/// function existing separately from `parse_pktinfo_v4`. The Linux/Apple
/// `in_pktinfo` is twelve bytes in a different order (`ipi_ifindex`,
/// `ipi_spec_dst`, `ipi_addr`); accepting `>= 8` would decode ITS interface
/// index as this layout's destination address and its `ipi_spec_dst` as this
/// layout's index, silently, with no length or value out of range to give it
/// away. A cmsg payload is exactly `sizeof(struct in_pktinfo)` long — the
/// kernel passes that size to `sbcreatecontrol` and `CmsgIter` hands back
/// `cmsg_len` minus the aligned header — so nothing legitimate is rejected.
#[cfg(all(unix, any(ipv4_rx_netbsd_pktinfo, test)))]
fn decode_netbsd_pktinfo(data: &[u8]) -> Option<(Ipv4Addr, u32)> {
  if data.len() != NETBSD_IN_PKTINFO_LEN {
    return None;
  }
  let addr_bytes = data.first_chunk::<4>()?;
  let index_bytes = data
    .get(NETBSD_IPI_IFINDEX_OFFSET..)
    .and_then(|rest| rest.first_chunk::<4>())?;
  Some((
    Ipv4Addr::from(*addr_bytes),
    u32::from_ne_bytes(*index_bytes),
  ))
}

/// Walk an ancillary buffer for NetBSD's `IP_PKTINFO` cmsg.
///
/// The cmsg type is a parameter for the same reason as in
/// `scan_dstaddr_recvif`: it keeps the walk testable on every host. Note that
/// the type delivered is `IP_PKTINFO` (25) while the sockopt that ENABLES it is
/// `IP_RECVPKTINFO` (26) — two different numbers on NetBSD, unlike the single
/// `IP_PKTINFO` Linux uses for both.
#[cfg(all(unix, any(ipv4_rx_netbsd_pktinfo, test)))]
fn scan_netbsd_pktinfo(cmsgs: &[u8], pktinfo_ty: libc::c_int) -> Option<(Ipv4Addr, u32)> {
  for cmsg in CmsgIter::new(cmsgs) {
    let Ok(cmsg) = cmsg else { break };
    if cmsg.level == libc::IPPROTO_IP && cmsg.ty == pktinfo_ty {
      return decode_netbsd_pktinfo(cmsg.data);
    }
  }
  None
}

// gate-exempt: ifp = m_get_rcvif_psref(m, &psref); if (ifp == NULL) return; — NetBSD C kernel snippet from sys/netinet/ip_input.c, not an RFC ABNF production

/// Parse NetBSD's IPv4 `IP_PKTINFO` cmsg into a [`RecvMeta`].
///
/// NetBSD is the one BSD here that does define `IP_PKTINFO`, but its
/// `in_pktinfo` is an 8-byte `ipi_addr`/`ipi_ifindex` pair rather than the
/// 12-byte Linux/Apple struct, so `parse_pktinfo_v4` cannot serve it — it
/// would reject the payload as truncated.
///
/// **Not wired into [`recv_with_meta`], and NetBSD is not missing anything by
/// it.** NetBSD takes [`parse_dstaddr_recvif_v4`] instead, because
/// `ip_savecontrol` (`sys/netinet/ip_input.c`) emits `IP_RECVDSTADDR` at :1366,
/// BEFORE its `ifp = m_get_rcvif_psref(m, &psref); if (ifp == NULL) return;` at
/// :1381-1387, and `IP_PKTINFO` at :1389 after it. A datagram whose receive
/// interface has detached therefore arrives with NO cmsg at all through this
/// one and with its destination intact through the other — and the destination
/// is the fact RFC 6762 §11 partitions on, while the interface only scopes the
/// link. The pair strictly dominates, so this is the weaker shape rather than a
/// second option, and promoting it would be a regression.
///
/// It stays compiled for what its `const _` layout assertions pin, and exported
/// so a caller on a real NetBSD can drive it against live ancillary data. See
/// the comment block above `parse_dstaddr_recvif_v4` and `build.rs`.
///
/// [`RecvMeta::local_ip`] is UNSPECIFIED for the same reason as in the
/// `IP_RECVDSTADDR` parser: NetBSD's `in_pktinfo` has no `ipi_spec_dst` field,
/// so the receiving interface's own address is not in the ancillary data.
#[cfg(ipv4_rx_netbsd_pktinfo)]
pub fn parse_netbsd_pktinfo_v4(
  cmsgs: &[u8],
  len: usize,
  peer: SocketAddr,
) -> Result<RecvMeta, ParseRecvMetaError> {
  let (destination, iface) =
    scan_netbsd_pktinfo(cmsgs, libc::IP_PKTINFO).ok_or(ParseRecvMetaError::MissingPktinfo)?;
  // No timestamp available here; `recv_with_meta` overwrites rx_time after
  // parsing the SCM_TIMESTAMP* cmsg from the same control buffer.
  Ok(RecvMeta::new(
    len,
    peer,
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    DestinationWitness::Witnessed(IpAddr::V4(destination)),
    IfaceWitness::from_reporting_path(iface, false),
    None,
  ))
}

// NetBSD's `in_pktinfo`, pinned against `libc`. If NetBSD ever grew the struct
// to match Linux's, the exact-length test in `decode_netbsd_pktinfo` would
// start rejecting every payload — these assertions turn that into a compile
// failure on the next cross-compile instead.
#[cfg(ipv4_rx_netbsd_pktinfo)]
const _: () = assert!(core::mem::size_of::<libc::in_pktinfo>() == NETBSD_IN_PKTINFO_LEN);
#[cfg(ipv4_rx_netbsd_pktinfo)]
const _: () = assert!(core::mem::offset_of!(libc::in_pktinfo, ipi_addr) == 0);
#[cfg(ipv4_rx_netbsd_pktinfo)]
const _: () =
  assert!(core::mem::offset_of!(libc::in_pktinfo, ipi_ifindex) == NETBSD_IPI_IFINDEX_OFFSET);

/// Parse IPV6_PKTINFO cmsg ancillary data (Unix) to recover the local IP +
/// interface index for an incoming IPv6 datagram.
///
/// Gated on the `has_ipv6_pktinfo` capability cfg (see `build.rs`): every
/// supported Unix target defines `IPV6_PKTINFO`.
#[cfg(has_ipv6_pktinfo)]
pub fn parse_pktinfo_v6(
  cmsgs: &[u8],
  len: usize,
  peer: SocketAddr,
) -> Result<RecvMeta, ParseRecvMetaError> {
  use crate::error::BufferTooShortDetail;
  use std::net::{IpAddr, Ipv6Addr};

  for cmsg in CmsgIter::new(cmsgs) {
    let cmsg = cmsg?;
    if cmsg.level == libc::IPPROTO_IPV6 && cmsg.ty == libc::IPV6_PKTINFO {
      // in6_pktinfo: ipi6_addr (16 bytes) + ipi6_ifindex (i32) = 20 bytes
      if cmsg.data.len() < 20 {
        return Err(ParseRecvMetaError::BufferTooShort(
          BufferTooShortDetail::new(20, cmsg.data.len()),
        ));
      }
      let addr_bytes: &[u8; 16] = cmsg.data.first_chunk::<16>().ok_or_else(|| {
        ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(16, cmsg.data.len()))
      })?;
      let idx_bytes: &[u8; 4] = cmsg
        .data
        .get(16..20)
        .and_then(|s| s.first_chunk::<4>())
        .ok_or_else(|| {
          ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(4, cmsg.data.len()))
        })?;
      let local_ip = IpAddr::V6(Ipv6Addr::from(*addr_bytes));
      // Read SIGNED, as the length comment above already names the field: the
      // Linux uapi declares `int ipi6_ifindex`, and `libc` types it `c_int` on
      // Android. A negative is an absence in `IfaceWitness`, not an index near
      // `u32::MAX`.
      let iface = i32::from_ne_bytes(*idx_bytes);
      // in6_pktinfo has no `ipi_spec_dst` twin: ipi6_addr IS the IP header
      // destination, so `local_ip` and `destination` are the same address here
      // and the v4 asymmetry does not reach IPv6.
      // No timestamp available here; recv_with_meta overwrites rx_time after
      // parsing the SCM_TIMESTAMP* cmsg from the same control buffer.
      return Ok(RecvMeta::new(
        len,
        peer,
        local_ip,
        DestinationWitness::Witnessed(local_ip),
        IfaceWitness::from_reporting_path_signed(iface, false),
        None,
      ));
    }
  }
  Err(ParseRecvMetaError::MissingPktinfo)
}

/// Control buffer for `recvmsg`: 512 bytes forced to 8-byte alignment via
/// `#[repr(align(8))]` so its base satisfies the kernel's `cmsghdr` alignment
/// requirement.
///
/// # Why 512 and not 256
///
/// `MSG_CTRUNC` means the kernel had ancillary data this buffer could not hold,
/// which is a defect on THIS side of the boundary — and
/// [`DestinationWitness::Lost`](crate::onlink::DestinationWitness::Lost) refuses the datagram on it.
/// A refusal that our own sizing can provoke would be a self-inflicted outage,
/// so the buffer is sized to make the flag unreachable rather than merely
/// unlikely.
///
/// Every cmsg this crate enables, at the widest layout any supported target
/// uses, with `CMSG_SPACE`'s per-message header and padding: `IPV6_PKTINFO`
/// (20-byte payload), `IP_RECVDSTADDR`/`IP_RECVIF` (4 bytes and a padded
/// `sockaddr_dl`), `SCM_TIMESTAMPNS` (16), `IP_TTL`/`IPV6_HOPLIMIT` (4). The
/// worst case is 152 bytes, on FreeBSD/amd64, of which `IP_RECVIF`'s padded
/// 54-byte `sockaddr_dl` is 72. 512 leaves better than three times that for a
/// kernel that attaches something this crate did not ask for.
///
/// **That figure is a test, not a claim.**
/// `tests::control_buffer_holds_every_cmsg_this_target_enables` re-derives it
/// from `libc::CMSG_SPACE` for whichever target it is compiled on, and fails if
/// the total does not fit here twice over — so enabling one more cmsg cannot
/// quietly outgrow this buffer and start refusing datagrams.
#[cfg(unix)]
#[repr(align(8))]
struct CmsgBuf([u8; 512]);

/// Reconstruct a [`SocketAddr`] from a `sockaddr_storage` filled by `recvmsg`.
///
/// Returns `None` for a truncated address or a family other than `AF_INET` /
/// `AF_INET6` (mDNS handles only IPv4/IPv6 peers). Mirrors the prior
/// `socket2::SockAddr::as_socket` behavior: the v6 `flowinfo` / `scope_id` are
/// passed through verbatim (the latter carries the link-local zone the RFC 6762
/// §11 fallback relies on).
#[cfg(unix)]
fn sockaddr_storage_to_socketaddr(
  storage: &libc::sockaddr_storage,
  len: libc::socklen_t,
) -> Option<SocketAddr> {
  let len = len as usize;
  match storage.ss_family as libc::c_int {
    libc::AF_INET if len >= core::mem::size_of::<libc::sockaddr_in>() => {
      // SAFETY: ss_family is AF_INET and recvmsg wrote at least
      // size_of::<sockaddr_in>() bytes, so the sin_addr/sin_port reads stay
      // within the initialized storage; sockaddr_storage is suitably aligned.
      let sin = unsafe { &*core::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
      Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
        u16::from_be(sin.sin_port),
      )))
    }
    libc::AF_INET6 if len >= core::mem::size_of::<libc::sockaddr_in6>() => {
      // SAFETY: ss_family is AF_INET6 and recvmsg wrote at least
      // size_of::<sockaddr_in6>() bytes.
      let sin6 = unsafe { &*core::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
      Some(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(sin6.sin6_addr.s6_addr),
        u16::from_be(sin6.sin6_port),
        sin6.sin6_flowinfo,
        sin6.sin6_scope_id,
      )))
    }
    _ => None,
  }
}

/// Receive one datagram from `fd` (must be non-blocking) together with its
/// PKTINFO ancillary metadata. `is_v4` selects the parser. Returns the
/// datagram bytes written into `buf` plus the recovered [`RecvMeta`].
///
/// Returns [`std::io::ErrorKind::WouldBlock`] if no datagram is ready.
/// Returns [`std::io::ErrorKind::Other`] if PKTINFO was missing (e.g. the
/// platform did not deliver it, or the control buffer was truncated), so the
/// caller can fall back to its own self-detection.
#[cfg(unix)]
pub fn recv_with_meta(
  fd: std::os::fd::RawFd,
  buf: &mut [u8],
  is_v4: bool,
) -> std::io::Result<RecvMeta> {
  // Why raw `libc::recvmsg` + manual `cmsghdr` parsing instead of rustix's
  // `recvmsg`: rustix's `RecvAncillaryMessage` only models `ScmRights` /
  // `ScmCredentials` and gives no access to the raw cmsg bytes, so the
  // IP_PKTINFO / IPV6_PKTINFO / SCM_TIMESTAMP(NS) / IP_TTL / IPV6_HOPLIMIT
  // control messages this function extracts cannot be read through it. See the
  // `crate::platform::unix` module docs for the full list of what rustix is
  // missing on the matching send/sockopt side.
  // Peer address storage, filled by recvmsg.
  // SAFETY: `libc::sockaddr_storage` is plain-old-data; an all-zero bit pattern
  // is a valid (empty) storage that recvmsg overwrites before we read it.
  let mut storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
  let mut iov = libc::iovec {
    iov_base: buf.as_mut_ptr().cast(),
    iov_len: buf.len(),
  };
  // 8-aligned control buffer, sized so `MSG_CTRUNC` cannot be reached from the
  // wire — see `CmsgBuf`.
  let mut control = CmsgBuf([0u8; 512]);

  // Zero-initialize the msghdr, then fill the fields we own. We build it from
  // a zeroed value rather than a struct literal because msghdr has private
  // padding fields on some platforms.
  // SAFETY: `libc::msghdr` is a plain-old-data C struct whose all-zero bit
  // pattern is a valid (empty) header; we immediately overwrite every
  // meaningful field below.
  let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
  // `storage` is already a `sockaddr_storage`; hand recvmsg a pointer to it to
  // fill (it writes a valid sockaddr within `msg_namelen` before we read back).
  msg.msg_name = core::ptr::addr_of_mut!(storage).cast();
  msg.msg_namelen = core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
  msg.msg_iov = core::ptr::addr_of_mut!(iov);
  msg.msg_iovlen = 1;
  msg.msg_control = control.0.as_mut_ptr().cast();
  msg.msg_controllen = control.0.len() as _;

  // SAFETY: `fd` is a valid socket fd (caller contract). `msg` points to live,
  // correctly-sized stack buffers (`storage`, `iov`, `control`) that outlive
  // the call. recvmsg only writes within the lengths we supplied and updates
  // `msg_namelen`/`msg_controllen`/`msg_flags` in place.
  let rc = unsafe { libc::recvmsg(fd, core::ptr::addr_of_mut!(msg), 0) };
  if rc < 0 {
    // Surfaces WouldBlock automatically when the socket is non-blocking.
    return Err(std::io::Error::last_os_error());
  }
  // MSG_TRUNC means the datagram was larger than our buffer — it is
  // oversized / non-conformant (RFC 6762 §17 caps mDNS at 9000 bytes, our
  // default buffer). recvmsg already consumed it, but only a truncated prefix
  // landed in `buf`; feeding that prefix to the parser could trigger side
  // effects from an incomplete message, so signal it for the caller to DROP
  // (parallels the Windows WSAEMSGSIZE path). InvalidData is the driver's
  // "unusable datagram — drop and keep serving" signal.
  if msg.msg_flags & libc::MSG_TRUNC != 0 {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "oversized datagram truncated (MSG_TRUNC)",
    ));
  }
  // Clamp the reported length to the buffer we provided (defensive against a
  // hostile/oversized return value).
  let n = core::cmp::min(rc as usize, buf.len());

  // Reconstruct the peer SocketAddr from the filled sockaddr_storage. This is
  // REQUIRED: it identifies the datagram source.
  let peer = sockaddr_storage_to_socketaddr(&storage, msg.msg_namelen).ok_or_else(|| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "recvmsg returned an unrecognized peer address family",
    )
  })?;

  // The kernel's own multicast-delivery flag, read from the header rather than
  // from a cmsg — so it survives MSG_CTRUNC, and it is available on the targets
  // that parse no IPv4 PKTINFO at all. `None` where libc binds no MSG_MCAST.
  let delivery = msg_link_delivery(msg.msg_flags);

  // Whether THIS path witnesses a destination and a receive interface for this
  // family at all — a compile-time capability, read once here rather than
  // inferred per datagram from a missing cmsg. ONE answer covers both facts
  // because every target this function parses for supplies both or neither:
  // `IP_PKTINFO` / `IPV6_PKTINFO` carry them in a single cmsg, and while the BSD
  // `IP_RECVDSTADDR` + `IP_RECVIF` pair is two cmsgs that CAN arrive singly,
  // `try_bind_v4` enables and verifies the two together, so the capability is
  // joint there too. What varies per datagram is not this value's business:
  // `parse_dstaddr_recvif_v4` reports each witness separately, and this is only
  // reached when neither cmsg came back at all.
  //
  // Read through the same two functions the crate publishes as its capability
  // answer, so a target can never be blind to a driver and witnessing to the
  // parser, or the reverse. (`cfg!(windows)` inside them is false here: this
  // whole function is `#[cfg(unix)]`.)
  let witnesses_pktinfo = if is_v4 {
    reports_rx_interface_v4()
  } else {
    reports_rx_interface_v6()
  };

  // Helper: a RecvMeta carrying the real peer + length but an UNSPECIFIED local
  // address and NO witnessed destination, used when PKTINFO is absent. The
  // datagram itself was already consumed by `recvmsg`, so we MUST NOT drop it
  // just because the ancillary metadata is missing — the caller falls back to
  // its own self-loopback detection (content-hash ring) when local_ip is
  // unspecified. This keeps a missing/failed PKTINFO sockopt from silently
  // black-holing all inbound traffic.
  //
  // `witness_absent` is what the two absences are spelled with, and the caller
  // supplies which one: `control_truncated` for `MSG_CTRUNC` — our buffer was
  // too small, which is this side's bug and REFUSES — and `false` for a kernel
  // that simply emitted nothing, which DEGRADES. A path that witnesses nothing
  // by construction reports `Blind` and never either of them, because a
  // capability is not a per-datagram failure.
  let witness_absent = |control_truncated: bool| {
    let local_ip = if is_v4 {
      std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
      std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    let (destination, iface) = if witnesses_pktinfo {
      (
        DestinationWitness::from_reporting_path(None, control_truncated),
        IfaceWitness::from_reporting_path(0, control_truncated),
      )
    } else {
      (DestinationWitness::blind(), IfaceWitness::blind())
    };
    RecvMeta::new(n, peer, local_ip, destination, iface, None)
  };

  // MSG_CTRUNC means our control buffer was too small to hold all ancillary
  // data. The datagram is preserved — it was already consumed — but the witness
  // is reported as LOST rather than absent, and the trust boundary refuses on
  // it. That is safe to do only because this side controls the buffer: see
  // `CmsgBuf`, which is sized so the flag cannot be provoked from the wire.
  if msg.msg_flags & libc::MSG_CTRUNC != 0 {
    let mut meta = witness_absent(true);
    meta.set_delivery(delivery);
    return Ok(meta);
  }

  // Parse the PKTINFO cmsg out of the (possibly shortened) control buffer.
  // A MissingPktinfo result degrades to an unspecified-local meta rather
  // than an error so the datagram is never lost.
  let controllen = msg.msg_controllen as usize;
  let control_slice = control.0.get(..controllen).unwrap_or(&control.0);
  let parsed = if is_v4 {
    // Two spellings of the same two facts, one per target, and the cfgs are
    // mutually exclusive by construction (see `build.rs`): `IP_PKTINFO` on
    // Linux/Android/Apple, the `IP_RECVDSTADDR` + `IP_RECVIF` pair on the four
    // BSDs. `try_bind_v4` enables whichever one this target parses and fails the
    // bind when the enable does not take, so a socket that reaches here has the
    // matching option on. On a target with neither the v4 path degrades to
    // unspecified-local.
    #[cfg(has_ip_pktinfo)]
    {
      parse_pktinfo_v4(control_slice, n, peer)
    }
    #[cfg(has_ip_dstaddr_recvif)]
    {
      // Both halves are reported exactly as the kernel produced them, including
      // a destination with no interface beside it: the BSD pair is TWO
      // separately-allocated cmsgs and that square is real. What such a pair may
      // BUY is not decided here — `hick_onlink::admits_ingress` withholds §11
      // arm one's source exemption from any datagram nothing scoped to the bound
      // link, over the witness pair rather than over any cmsg shape, and it
      // still reads the destination for every negative class. A receive path
      // that pre-empted that by rewriting the witness would erase the address
      // along with the privilege.
      parse_dstaddr_recvif_v4(control_slice, n, peer)
    }
    #[cfg(not(any(has_ip_pktinfo, has_ip_dstaddr_recvif)))]
    {
      let _ = control_slice;
      Err(ParseRecvMetaError::MissingPktinfo)
    }
  } else {
    // parse_pktinfo_v6 only exists where libc defines IPV6_PKTINFO
    // (`has_ipv6_pktinfo`); elsewhere the v6 path degrades to unspecified-local.
    #[cfg(has_ipv6_pktinfo)]
    {
      parse_pktinfo_v6(control_slice, n, peer)
    }
    #[cfg(not(has_ipv6_pktinfo))]
    {
      let _ = control_slice;
      Err(ParseRecvMetaError::MissingPktinfo)
    }
  };
  // A parse that recovered nothing degrades rather than refusing: with
  // `MSG_CTRUNC` clear the kernel emitted no usable cmsg of its own accord, and
  // every BSD does exactly that under mbuf pressure — `sbcreatecontrol` is
  // called with `M_NOWAIT` and its `NULL` return is skipped with no error, no
  // counter and no flag. Refusing there would make a responder go deaf during
  // the flood that caused the shortage.
  let mut meta = parsed.unwrap_or_else(|_| witness_absent(false));
  // Walk the same control buffer for a kernel receive-timestamp cmsg and thread
  // it onto the meta. A missing/short timestamp leaves rx_time as None — never
  // an error, since the datagram has already been consumed.
  meta.set_rx_time(parse_rx_time(control_slice));
  // Thread the IPv4 TTL / IPv6 Hop Limit onto the meta as a DIAGNOSTIC. RFC 6762
  // §11's receive test is stated exhaustively and both ways are about the
  // destination address, so nothing weighs this value; an absent or short cmsg
  // leaves it `None` and changes no admission decision.
  meta.set_hop_limit(parse_hop_limit(control_slice, is_v4));
  meta.set_delivery(delivery);
  Ok(meta)
}

/// Decode the link-layer delivery class out of the `msg_flags` a `recvmsg`
/// returned: whether the kernel delivered this datagram to a multicast group, as
/// a link-layer broadcast, or to this host alone.
///
/// `None` means "this target binds neither flag" — every supported target but
/// OpenBSD and NetBSD — and never [`LinkDelivery::Unicast`]. RFC 6762 §11 treats
/// the three completely differently, so the distinction has to survive into
/// [`RecvMeta::delivery`].
///
/// Exposed because a driver with its own receive path still has to decode the
/// same flags from the same field: `msg_flags` is the kernel's, this crate owns
/// what its bits mean, and a second hand-rolled reading of them is how a
/// capability gets quietly lost. Takes a plain `i32` so no caller has to name
/// `libc` to use it.
#[cfg(unix)]
#[inline]
pub fn link_delivery_from_msg_flags(msg_flags: i32) -> Option<LinkDelivery> {
  msg_link_delivery(msg_flags as libc::c_int)
}

/// Whether the kernel flagged the control buffer as TRUNCATED (`MSG_CTRUNC`) in
/// the `msg_flags` a `recvmsg` returned.
///
/// The one bit that separates the two ways a cmsg can be missing, and therefore
/// the one bit that separates [`DestinationWitness::Lost`] — our buffer was too small,
/// which refuses — from [`DestinationWitness::Declined`] — the kernel emitted nothing,
/// which degrades. Hand it straight to
/// [`DestinationWitness::from_reporting_path`] and
/// [`IfaceWitness::from_reporting_path`].
///
/// Exposed for the same reason [`link_delivery_from_msg_flags`] is: a driver
/// with its own receive path reads the same field, and what its bits mean is
/// this crate's business rather than each driver's. Takes a plain `i32` so no
/// caller has to name `libc` to use it.
#[cfg(unix)]
#[inline]
#[must_use]
pub fn control_truncated_from_msg_flags(msg_flags: i32) -> bool {
  msg_flags & libc::MSG_CTRUNC != 0
}

/// Read `MSG_MCAST`/`MSG_BCAST` out of the `msg_flags` `recvmsg` returned.
///
/// `None` where `libc` binds neither — every supported target but OpenBSD and
/// NetBSD, which bind both on adjacent lines
/// (`src/unix/bsd/netbsdlike/mod.rs:576-577`). See [`RecvMeta::delivery`] for
/// why a coarse answer is worth carrying at all.
///
/// # `MSG_MCAST` wins a contradiction, deliberately
///
/// The two bits are mutually exclusive in every stack that sets them: a datagram
/// is delivered to a group or as a broadcast, never both. If a kernel set both
/// anyway, reading it as a broadcast would REFUSE it, and the datagram most
/// likely to carry a multicast bit here is mDNS group traffic, which §11 calls
/// *essential* to admit. So the contradiction resolves toward the reading that
/// cannot make an endpoint silently deaf. Nothing an attacker chooses reaches
/// this: which bits the kernel sets follows from the destination they sent to,
/// and a sender cannot make one datagram both.
#[cfg(all(unix, any(has_msg_mcast, has_msg_bcast)))]
fn msg_link_delivery(msg_flags: libc::c_int) -> Option<LinkDelivery> {
  #[cfg(has_msg_mcast)]
  if msg_flags & libc::MSG_MCAST != 0 {
    return Some(LinkDelivery::Multicast);
  }
  #[cfg(has_msg_bcast)]
  if msg_flags & libc::MSG_BCAST != 0 {
    return Some(LinkDelivery::Broadcast);
  }
  let _ = msg_flags;
  Some(LinkDelivery::Unicast)
}

/// Fallback for targets where `libc` binds neither flag: always `None`, meaning
/// "this target cannot say", never [`LinkDelivery::Unicast`].
#[cfg(all(unix, not(any(has_msg_mcast, has_msg_bcast))))]
fn msg_link_delivery(_msg_flags: libc::c_int) -> Option<LinkDelivery> {
  None
}

/// Walk an ancillary buffer for the inbound IPv4 TTL (`IP_TTL`) or IPv6 Hop
/// Limit (`IPV6_HOPLIMIT`) cmsg and return it as a `u8`.
///
/// Returns `None` when the cmsg is absent or its data is empty. The value is
/// delivered as a host-order `int` on Linux (and as a single byte on some
/// BSDs); reading the low byte of a native-endian `u32` handles both, and a
/// 1-byte payload is read directly.
#[cfg(all(unix, has_recv_hoplimit))]
fn parse_hop_limit(cmsgs: &[u8], is_v4: bool) -> Option<u8> {
  for cmsg in CmsgIter::new(cmsgs) {
    let cmsg = cmsg.ok()?;
    let matches = if is_v4 {
      cmsg.level == libc::IPPROTO_IP && (cmsg.ty == libc::IP_TTL || cmsg.ty == libc::IP_RECVTTL)
    } else {
      cmsg.level == libc::IPPROTO_IPV6 && cmsg.ty == libc::IPV6_HOPLIMIT
    };
    if matches {
      // Prefer a 4-byte host-order int (Linux/IPv6); fall back to a single
      // byte (some BSD IPv4 deliveries). `as u8` of the native-endian u32
      // yields the TTL byte on both endiannesses.
      if let Some(four) = cmsg.data.get(..4) {
        let mut b = [0u8; 4];
        b.copy_from_slice(four);
        return Some(u32::from_ne_bytes(b) as u8);
      }
      return cmsg.data.first().copied();
    }
  }
  None
}

/// Fallback for targets without the TTL/Hop-Limit cmsg (OpenBSD/NetBSD):
/// always `None`. Costs nothing — the value is a diagnostic and no §11
/// admission decision reads it.
#[cfg(all(unix, not(has_recv_hoplimit)))]
fn parse_hop_limit(_cmsgs: &[u8], _is_v4: bool) -> Option<u8> {
  None
}

/// Worst-case truncation of this target's kernel receive timestamp, i.e. the
/// largest amount by which [`RecvMeta::rx_time`] may report a value EARLIER
/// than the true receive instant.
///
/// - Linux/Android deliver `SCM_TIMESTAMPNS` (a nanosecond `timespec`), so the
///   reported time is exact: the grain is [`core::time::Duration::ZERO`].
/// - Apple and the BSDs deliver `SCM_TIMESTAMP` (a microsecond `timeval`),
///   which truncates sub-microsecond precision: the grain is one microsecond.
/// - Targets with no receive-timestamp cmsg never produce an `rx_time`, so the
///   value is unused (the value here is an irrelevant default).
///
/// A consumer ordering an inbound datagram against a locally-recorded send
/// time should accept the datagram as "at-or-after" the send when its receive
/// timestamp is no more than this grain earlier, so a truncated loopback is
/// not misjudged as having arrived before the send.
#[cfg(recv_timestamp_ns)]
pub const RX_TIMESTAMP_GRAIN: core::time::Duration = core::time::Duration::ZERO;
/// See the nanosecond variant above; microsecond `timeval` sources (Apple/BSD)
/// and targets without a timestamp cmsg use a one-microsecond grain.
#[cfg(not(recv_timestamp_ns))]
pub const RX_TIMESTAMP_GRAIN: core::time::Duration = core::time::Duration::from_micros(1);

/// Walk an ancillary buffer for a kernel receive-timestamp cmsg and convert it
/// to a [`SystemTime`].
///
/// Linux/Android deliver `SCM_TIMESTAMPNS` (a `libc::timespec`); Apple and the
/// BSDs deliver `SCM_TIMESTAMP` (a `libc::timeval`), both at level
/// `SOL_SOCKET`. Returns `None` when no such cmsg is present, the data slice is
/// too short, the seconds field is negative (pre-epoch / malformed), or the
/// sub-second field is outside its own modulus. Other Unix targets have no
/// timestamp cmsg and always return `None`.
///
/// **The sub-second gate is a half-open range, not a sign test.** `tv_nsec`
/// must be in `0..1_000_000_000` and `tv_usec` in `0..1_000_000`, because
/// `Duration::new` would otherwise *normalize* an out-of-range field into the
/// next second instead of rejecting it — a malformed stamp would come back as
/// `Some`, one second later than it reads, and run the self-send match at
/// [`crate::selfsend::MatchMode::Ordered`] strength on it. Declining is the
/// documented answer for malformed input and it costs only the ordering arm.
///
/// **The workspace's only reading of that wire format.** It is reached two ways
/// and both land here: [`recv_with_meta`] threads the result onto a
/// [`RecvMeta`], which [`crate::selfsend::recv_datagram`] then binds to the body
/// that receive produced, and
/// [`crate::selfsend::RxDatagram::from_recv_parts`] is the door for a driver
/// that owns its own `recvmsg` and holds only the control buffer. A driver
/// decoding these cmsgs a second time for itself is how the two readings
/// drift.
// Targets that deliver a `libc::timespec` via `SCM_TIMESTAMPNS` (Linux/Android).
#[cfg(recv_timestamp_ns)]
pub(crate) fn parse_rx_time(cmsgs: &[u8]) -> Option<SystemTime> {
  use std::time::Duration;

  for cmsg in CmsgIter::new(cmsgs) {
    // A malformed cmsg header aborts the walk; a missing timestamp is not an
    // error so we simply stop looking.
    let cmsg = cmsg.ok()?;
    if cmsg.level == libc::SOL_SOCKET && cmsg.ty == libc::SCM_TIMESTAMPNS {
      if cmsg.data.len() < core::mem::size_of::<libc::timespec>() {
        return None;
      }
      // SAFETY: the bounds check above guarantees `cmsg.data` holds at least a
      // full `timespec`; `read_unaligned` tolerates the slice's arbitrary
      // alignment and copies the POD struct out without retaining the pointer.
      let ts: libc::timespec =
        unsafe { core::ptr::read_unaligned(cmsg.data.as_ptr().cast::<libc::timespec>()) };
      // Half-open range, not `< 0`: `tv_nsec == 1_000_000_000` is malformed,
      // and `Duration::new` would carry it into the next second rather than
      // reject it. See this function's docs.
      if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return None;
      }
      // `checked_add` (not `+`) keeps the denied `arithmetic_side_effects` lint
      // satisfied and degrades a pathological overflow to None. The gate above
      // leaves `tv_nsec` inside `u32` and below its modulus, so `Duration::new`
      // has no carry to make and cannot overflow on the sub-second field.
      return SystemTime::UNIX_EPOCH
        .checked_add(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32));
    }
  }
  None
}

// Apple + BSD targets that deliver a `libc::timeval` via `SCM_TIMESTAMP` (every
// supported timestamp target that is NOT the nanosecond Linux/Android variant).
#[cfg(all(has_recv_timestamp, not(recv_timestamp_ns)))]
pub(crate) fn parse_rx_time(cmsgs: &[u8]) -> Option<SystemTime> {
  use std::time::Duration;

  for cmsg in CmsgIter::new(cmsgs) {
    // A malformed cmsg header aborts the walk; a missing timestamp is not an
    // error so we simply stop looking.
    let cmsg = cmsg.ok()?;
    if cmsg.level == libc::SOL_SOCKET && cmsg.ty == libc::SCM_TIMESTAMP {
      if cmsg.data.len() < core::mem::size_of::<libc::timeval>() {
        return None;
      }
      // SAFETY: the bounds check above guarantees `cmsg.data` holds at least a
      // full `timeval`; `read_unaligned` tolerates the slice's arbitrary
      // alignment and copies the POD struct out without retaining the pointer.
      let tv: libc::timeval =
        unsafe { core::ptr::read_unaligned(cmsg.data.as_ptr().cast::<libc::timeval>()) };
      // Half-open range, not `< 0`: `tv_usec == 1_000_000` is malformed, and
      // `Duration::new` would carry the resulting 1e9 nanoseconds into the next
      // second rather than reject it. See this function's docs.
      if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
        return None;
      }
      // microseconds -> nanoseconds; saturating_mul + checked_add keep the
      // denied `arithmetic_side_effects` lint satisfied (the gate above pins
      // tv_usec below 1e6, so neither actually saturates/overflows).
      let nanos = (tv.tv_usec as u32).saturating_mul(1000);
      return SystemTime::UNIX_EPOCH.checked_add(Duration::new(tv.tv_sec as u64, nanos));
    }
  }
  None
}

// Unix targets with no receive-timestamp cmsg wired up; the sockopt is a no-op,
// so always report None.
#[cfg(all(unix, not(has_recv_timestamp)))]
pub(crate) fn parse_rx_time(_cmsgs: &[u8]) -> Option<SystemTime> {
  None
}

/// One parsed cmsg header + data slice.
#[cfg(unix)]
struct ParsedCmsg<'a> {
  level: libc::c_int,
  ty: libc::c_int,
  data: &'a [u8],
}

/// Iterator over cmsg entries in an ancillary buffer.
///
/// Sound on ARBITRARY input: the public `parse_pktinfo_v4`/`parse_pktinfo_v6`
/// accept any `&[u8]`, so the header is read with `read_unaligned` and every
/// offset is slice-bounds-checked. The payload offset and the inter-cmsg stride
/// come from libc's own `CMSG_LEN(0)` / `CMSG_SPACE(datalen)` — pointer-free
/// length macros that encode each target/arch's exact `CMSG_ALIGN`. We do NOT
/// use `CMSG_DATA`/`CMSG_NXTHDR` (they dereference pointers off the caller's
/// slice — UB on a crafted/short buffer) nor a hand-rolled alignment
/// constant (the `apple?4:size_of::<usize>()` was wrong on BSD arches whose
/// `_ALIGNBYTES` differs from the pointer width, e.g. NetBSD/aarch64).
///
/// Terminates on malformed input: `cmsg_len` is the only way to locate the
/// next header, so once one is unusable — too short to cover even the header,
/// claiming more than the buffer holds, or (see `cmsg_advance`) producing a
/// computed stride that would not actually advance past it — the walk cannot
/// recover a position past it. Every error arm consumes the remainder before
/// returning, so a malformed header yields exactly one `Err` and every
/// following `next()` returns `None` — a caller that keeps polling past the
/// first `Err` (e.g. `.collect()`, `.count()`, an unconditional `for` loop)
/// still terminates instead of re-reading the same header forever.
#[cfg(unix)]
struct CmsgIter<'a> {
  rest: &'a [u8],
}

#[cfg(unix)]
impl<'a> CmsgIter<'a> {
  fn new(buf: &'a [u8]) -> Self {
    Self { rest: buf }
  }
}

#[cfg(unix)]
impl<'a> Iterator for CmsgIter<'a> {
  type Item = Result<ParsedCmsg<'a>, ParseRecvMetaError>;

  fn next(&mut self) -> Option<Self::Item> {
    use crate::error::BufferTooShortDetail;

    let hdr_size = core::mem::size_of::<libc::cmsghdr>();
    if self.rest.len() < hdr_size {
      // Not even a full header remains — trailing pad or exhausted buffer.
      return None;
    }
    // Read the header UNALIGNED: the buffer may be any `&[u8]` (the public
    // parsers accept arbitrary input), so `cmsghdr` alignment is not assumed.
    // SAFETY: `rest.len() >= hdr_size` (checked) makes reading
    // `size_of::<cmsghdr>()` bytes from the start in-bounds; `read_unaligned`
    // imposes no alignment requirement and copies out a value.
    let hdr: libc::cmsghdr =
      unsafe { core::ptr::read_unaligned(self.rest.as_ptr().cast::<libc::cmsghdr>()) };
    let cmsg_len = hdr.cmsg_len as usize;
    if cmsg_len < hdr_size {
      // cmsg_len must at least cover the header. cmsg_len is the only way to
      // locate the next header, so once it is unusable nothing past it is
      // parseable: fuse by dropping the rest of the buffer before returning,
      // rather than re-reading this same header forever.
      self.rest = &[];
      return Some(Err(ParseRecvMetaError::BufferTooShort(
        BufferTooShortDetail::new(hdr_size, cmsg_len),
      )));
    }
    if cmsg_len > self.rest.len() {
      // Same reasoning as above: an unusable cmsg_len ends the walk for good.
      // Build the error (which reports the pre-fuse remaining length) before
      // clearing `rest`.
      let err =
        ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(cmsg_len, self.rest.len()));
      self.rest = &[];
      return Some(Err(err));
    }
    // `CMSG_LEN(0)` is the platform-exact CMSG_ALIGN'd header size = the payload
    // offset; payload runs from there to `cmsg_len`. Pure length arithmetic (no
    // pointer), so it is sound on any slice and correct on every target/arch. A
    // header-only cmsg (cmsg_len below the aligned header) yields empty data.
    // SAFETY: CMSG_LEN/CMSG_SPACE are pure length arithmetic — they take an
    // integer and dereference no memory, so calling them is sound (libc marks
    // them `unsafe` only by convention).
    let data_start = unsafe { libc::CMSG_LEN(0) } as usize;
    let data: &'a [u8] = self.rest.get(data_start..cmsg_len).unwrap_or(&[]);
    // The next header is `cmsg_advance(cmsg_len, data_start)` bytes on. That
    // helper is the only thing standing between this cmsg and the next, so an
    // `Err` from it gets the same fuse-then-yield-one-Err treatment as the two
    // length checks above rather than a silent zero-length advance.
    match cmsg_advance(cmsg_len, data_start) {
      Some(advance) => {
        // Clamp to what remains: `advance` is validated to be >= cmsg_len,
        // not to be <= self.rest.len().
        self.rest = self.rest.get(advance.min(self.rest.len())..).unwrap_or(&[]);
        Some(Ok(ParsedCmsg {
          level: hdr.cmsg_level,
          ty: hdr.cmsg_type,
          data,
        }))
      }
      None => {
        // No advance value can be trusted: fuse rather than loop on a stride
        // that cannot move past the header just read.
        let err = ParseRecvMetaError::BufferTooShort(BufferTooShortDetail::new(cmsg_len, 0));
        self.rest = &[];
        Some(Err(err))
      }
    }
  }
}

/// How far `CmsgIter::next` should advance past one cmsg entry (header at
/// offset 0, `cmsg_len` bytes long, payload starting at `data_start`), or
/// `None` if the platform's own stride arithmetic cannot be trusted to move
/// forward at all.
///
/// The one invariant `next()` needs from this: the result must be `>=
/// cmsg_len`, so the entry just read is fully behind the new `rest` and the
/// next call cannot read the same header again. `libc::CMSG_SPACE` takes and
/// returns `c_uint` (32 bits), but its `CMSG_ALIGN(len) +
/// CMSG_ALIGN(sizeof(cmsghdr))` body computes in `usize` — 64 bits on a
/// 64-bit host — and only truncates that sum back to `c_uint` on return. A
/// `datalen` near `u32::MAX` therefore overflows at the final truncation, not
/// the alignment itself: the returned stride wraps to something smaller than
/// the header it was meant to skip, including zero. A `cmsg_len` that large
/// needs a buffer of the same order (`cmsg_len <= rest.len()` is already
/// enforced by the caller), so on a 64-bit host this is reachable only
/// against a multi-gigabyte ancillary buffer; on a narrower host no real
/// slice can carry a `cmsg_len` that large in the first place (see the
/// pointer-width-specific tests). Either way, `parse_pktinfo_v4`/
/// `parse_pktinfo_v6` are public and documented as sound on arbitrary input,
/// so this is checked rather than assumed unreachable.
#[cfg(unix)]
fn cmsg_advance(cmsg_len: usize, data_start: usize) -> Option<usize> {
  let datalen = cmsg_len.saturating_sub(data_start);
  let dl = u32::try_from(datalen).ok()?;
  // SAFETY: CMSG_SPACE is pure length arithmetic — it takes an integer and
  // dereferences no memory, so calling it is sound (libc marks it `unsafe`
  // only by convention).
  let advance = unsafe { libc::CMSG_SPACE(dl) } as usize;
  (advance >= cmsg_len).then_some(advance)
}

// ============================================================================
// PAIRED CLASSIFIER — this function has a sibling copy, `is_environment_refusal`,
// in `hick-udp/tests/loopback.rs`. The two must classify identically. If you
// change the allowlist here (add/remove an `ErrorKind` or a raw-errno arm),
// make the SAME change there, and vice versa. This pairing previously caught
// a gap that existed in BOTH copies at once: neither recognized Windows'
// `WSAEAFNOSUPPORT`, because the omission was copied along with everything
// else. See the "why two copies, not one" note below before
// "solving" this by deleting one of them.
// ============================================================================
/// Whether `e` represents a legitimate environment refusal to bind (not a
/// hick-udp bug). Kept intentionally narrow: `PermissionDenied` /
/// `AddrInUse` / `AddrNotAvailable`, plus an errno-matched
/// "address family not supported" on the two platform families this crate
/// compiles for (`EAFNOSUPPORT` on Unix, `WSAEAFNOSUPPORT` on Windows). A
/// skip arm that accepts anything wider than this can absorb the exact
/// regressions these tests exist to catch — see `expect_bind_or_skip`'s doc.
/// `ErrorKind::Uncategorized` /
/// `InvalidInput` are deliberately NOT in this allowlist: broadening to
/// either would re-admit `EINVAL`, the exact errno the whole branch this
/// file belongs to exists to stop silently skipping.
///
/// Why two copies instead of one shared definition: the library's own unit
/// tests and `hick-udp/tests/loopback.rs` are separate compilation units — an
/// integration-test binary links against the COMPILED library as an external
/// crate, so it cannot see anything gated `#[cfg(test)]` inside the library
/// (that cfg only applies when the library itself is being tested). Sharing
/// for real would require either growing the library's real, public,
/// always-compiled API purely to expose test-classification logic (this
/// crate is otherwise disciplined about a tight public surface — see
/// `#![deny(missing_docs)]` and the `pub(crate)` sockopt chokepoints in
/// `platform/unix.rs`), or a new workspace member crate for ~20 lines of
/// logic. Both costs seemed to outweigh removing one small duplication, so
/// this stays two copies — kept honest by the pairing marker above, the
/// identical structure, and a matching set of classifier regression tests in
/// both files (see `is_environment_refusal_classifier_tests` below).
#[cfg(test)]
fn is_environment_refusal(e: &std::io::Error) -> bool {
  use std::io::ErrorKind;
  if matches!(
    e.kind(),
    ErrorKind::PermissionDenied | ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable
  ) {
    return true;
  }
  #[cfg(unix)]
  if e.raw_os_error() == Some(libc::EAFNOSUPPORT) {
    return true;
  }
  #[cfg(windows)]
  if e.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT) {
    return true;
  }
  false
}

/// Bind-or-skip helper for this crate's own unit tests, mirroring
/// `hick-udp/tests/loopback.rs`'s `expect_bind_or_skip` exactly (same shape,
/// same allowlist via `is_environment_refusal`).
///
/// Exists because an earlier version of the
/// `verify_multicast_hops_v6` regression test matched `Err(e) => skip`
/// on the INITIAL bind — every `BindError` variant, not just `Io` ones. Had
/// the verifier's comparison been inverted, `try_bind_v6` would have
/// returned `Err(BindError::MulticastHopsNotApplied(_))` right there, and
/// that bare `Err(e) => skip` would have absorbed it as if the environment
/// had merely refused the bind — the test would report a skip, not a
/// failure, for the exact regression it exists to catch. The same
/// overly-broad shape was already present, independently, in every test
/// below that pre-dates this file's `MulticastHopsNotApplied` variant: none
/// of them could have swallowed THAT specific error before it existed, but
/// all of them could swallow any other non-environmental `BindError` a
/// future regression might introduce, which is the general class this
/// helper exists to close in one pass, not just the one instance.
#[cfg(test)]
#[allow(clippy::panic)]
fn expect_bind_or_skip<T>(label: &str, result: Result<T, BindError>) -> Option<T> {
  match result {
    Ok(v) => Some(v),
    Err(BindError::Io(e)) if is_environment_refusal(&e) => {
      eprintln!("{label}: environment refused ({e}); skipping");
      None
    }
    Err(e) => panic!(
      "{label}: bind failed with an error that is not a recognized environment refusal — this \
       indicates a bug in our own binding/verification code, not an environment limitation: \
       {e:?}"
    ),
  }
}

// PAIRED CLASSIFIER TESTS — `hick-udp/tests/loopback.rs` has an identical
// `is_environment_refusal_classifier_tests` module for its own copy of
// `is_environment_refusal`. Extend both whenever a new platform/errno is
// added to either classifier.
#[cfg(test)]
mod is_environment_refusal_classifier_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod r4_f5_tests {
  use socket2::Socket;

  use super::*;

  #[test]
  fn try_join_v4_errors_on_nonexistent_interface_index() {
    // Build a socket to pass to try_join_v4.  Use index=0 so that
    // try_bind_v4 does not attempt IP_MULTICAST_IF (which would require a
    // real indexed interface).
    let opts = MulticastOptionsV4::new(0);
    let Some(sock) = expect_bind_or_skip(
      "try_join_v4_errors_on_nonexistent_interface_index",
      try_bind_v4(opts),
    ) else {
      return;
    };

    // u32::MAX is reserved / unassignable — getifs::interface_by_index
    // returns Ok(None), which try_join_v4 maps to InterfaceNotFound.
    let result = try_join_v4(&sock, u32::MAX);
    assert!(
      result.is_err(),
      "expected error for nonexistent interface index"
    );
    assert!(
      result.unwrap_err().is_interface_not_found(),
      "expected InterfaceNotFound variant"
    );
  }

  #[test]
  fn try_bind_v4_errors_on_nonzero_index_with_no_ipv4_interface() {
    // Use a fabricated index that cannot exist (u32::MAX).  ipv4_addr_for_index
    // will return None for it, triggering the new error path.
    let opts = MulticastOptionsV4::new(u32::MAX);
    let result = try_bind_v4(opts);
    assert!(result.is_err(), "expected error when interface has no IPv4");
    assert!(
      result.unwrap_err().is_interface_not_found(),
      "expected InterfaceNotFound variant"
    );
  }

  #[test]
  fn try_bind_v4_sets_unicast_and_multicast_ttl_255() {
    // a bound v4 socket must egress unicast (legacy §6.7) AND
    // multicast sends with TTL 255 (RFC 6762 §11). These are distinct socket
    // options; both must be 255. Best-effort: skip if the env can't bind.
    let Some(sock) = expect_bind_or_skip(
      "try_bind_v4_sets_unicast_and_multicast_ttl_255",
      try_bind_v4(MulticastOptionsV4::new(0)),
    ) else {
      return;
    };
    assert_eq!(sock.ttl().unwrap(), 255, "unicast IP_TTL must be 255");
    assert_eq!(
      sock.multicast_ttl_v4().unwrap(),
      255,
      "multicast IP_MULTICAST_TTL must be 255"
    );
  }

  #[test]
  fn try_bind_v6_applies_multicast_loop_option() {
    // with_multicast_loop(false) must actually disable IPv6
    // multicast loopback (it was previously ignored on v6). Best-effort: skip
    // if the env can't bind a v6 multicast socket.
    let Some(off) = expect_bind_or_skip(
      "try_bind_v6_applies_multicast_loop_option (loop=false)",
      try_bind_v6(MulticastOptionsV6::new(0).with_multicast_loop(false)),
    ) else {
      return;
    };
    assert!(
      !off.multicast_loop_v6().unwrap(),
      "with_multicast_loop(false) must disable IPV6_MULTICAST_LOOP"
    );

    let Some(on) = expect_bind_or_skip(
      "try_bind_v6_applies_multicast_loop_option (loop=true)",
      try_bind_v6(MulticastOptionsV6::new(0)),
    ) else {
      return;
    };
    assert!(
      on.multicast_loop_v6().unwrap(),
      "default multicast_loop must leave IPV6_MULTICAST_LOOP enabled"
    );
  }

  #[test]
  fn try_bind_v6_is_ipv6_only() {
    // the v6 mDNS socket must be IPV6_V6ONLY so it does not also
    // receive IPv4 (v4-mapped) and collide with the separate IPv4 socket on
    // dual-stack-default systems. Best-effort: skip if the env can't bind v6.
    let Some(sock) = expect_bind_or_skip(
      "try_bind_v6_is_ipv6_only",
      try_bind_v6(MulticastOptionsV6::new(0)),
    ) else {
      return;
    };
    let s2 = Socket::from(sock);
    assert!(
      s2.only_v6().unwrap(),
      "the IPv6 mDNS socket must be bound IPV6_V6ONLY"
    );
  }

  #[test]
  fn decide_recv_timestamp_covers_all_probe_outcomes() {
    use std::io;

    assert!(
      !decide_recv_timestamp(RecvTimestampProbe::Unsupported, 0, "IPv4", false).unwrap(),
      "unsupported target degrades under best-effort mode"
    );
    let err = decide_recv_timestamp(RecvTimestampProbe::Unsupported, 0, "IPv4", true).unwrap_err();
    assert!(err.is_recv_timestamp_not_enabled());
    assert_eq!(
      err
        .try_unwrap_recv_timestamp_not_enabled()
        .unwrap()
        .observed(),
      0
    );

    assert!(
      !decide_recv_timestamp(
        RecvTimestampProbe::SetFailed(io::Error::from(io::ErrorKind::PermissionDenied)),
        1,
        "IPv4",
        false,
      )
      .unwrap(),
      "setsockopt error degrades under best-effort mode"
    );
    let err = decide_recv_timestamp(
      RecvTimestampProbe::SetFailed(io::Error::from(io::ErrorKind::PermissionDenied)),
      1,
      "IPv4",
      true,
    )
    .unwrap_err();
    assert!(matches!(err, BindError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied));

    assert!(
      !decide_recv_timestamp(
        RecvTimestampProbe::ReadBackFailed(io::Error::from(io::ErrorKind::PermissionDenied)),
        1,
        "IPv6",
        false,
      )
      .unwrap(),
      "getsockopt read-back error degrades under best-effort mode"
    );
    let err = decide_recv_timestamp(
      RecvTimestampProbe::ReadBackFailed(io::Error::from(io::ErrorKind::PermissionDenied)),
      1,
      "IPv6",
      true,
    )
    .unwrap_err();
    assert!(matches!(err, BindError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied));

    assert!(
      !decide_recv_timestamp(RecvTimestampProbe::ReadBack(0), 2, "IPv4", false).unwrap(),
      "zero read-back degrades under best-effort mode"
    );
    let err = decide_recv_timestamp(RecvTimestampProbe::ReadBack(0), 2, "IPv4", true).unwrap_err();
    assert!(err.is_recv_timestamp_not_enabled());
    assert_eq!(
      err
        .try_unwrap_recv_timestamp_not_enabled()
        .unwrap()
        .observed(),
      0
    );

    assert!(
      decide_recv_timestamp(RecvTimestampProbe::ReadBack(1), 2, "IPv4", true).unwrap(),
      "Linux-style read-back 1 verifies enabled"
    );
    assert!(
      decide_recv_timestamp(RecvTimestampProbe::ReadBack(0x0400), 2, "IPv6", true).unwrap(),
      "BSD/macOS-style non-zero bitmask read-back verifies enabled"
    );
  }

  #[cfg(windows)]
  #[test]
  fn windows_recv_timestamp_options_degrade_or_fail_strict() {
    let strict =
      try_bind_v4_with_info(MulticastOptionsV4::new(0).with_require_recv_timestamp(true));
    if let Err(BindError::Io(ref e)) = strict
      && is_environment_refusal(e)
    {
      return;
    }
    let err = strict.unwrap_err();
    assert!(err.is_recv_timestamp_not_enabled());

    let Some(bound) = expect_bind_or_skip(
      "windows_recv_timestamp_options_degrade_or_fail_strict",
      try_bind_v4_with_info(MulticastOptionsV4::new(0)),
    ) else {
      return;
    };
    assert!(
      !bound.recv_timestamp_enabled(),
      "Windows does not support kernel receive timestamps"
    );
  }
}

#[cfg(test)]
#[cfg(unix)]
#[allow(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::arithmetic_side_effects,
  clippy::indexing_slicing
)]
mod tests;
