//! Shared corroborated-skip policy and independent loopback controls for the
//! workspace's socket integration tests.
//!
//! # Every skip is corroborated
//!
//! No socket integration test in this workspace may skip on its own say-so. A
//! skip requires an **independent control** — a socket that shares none of the
//! driver's own bind/join code — to fail the exact same way, and a control that
//! succeeds turns any failure back into a hard test failure:
//!
//! * [`control_prerequisites`] attempts what an endpoint attempts — a UDP
//!   socket, `SO_REUSEADDR` (`SO_REUSEPORT` on Unix), a bind on `0.0.0.0:5353`,
//!   and joining `224.0.0.251` on loopback — and reports the `io::ErrorKind` if
//!   the kernel refuses. That corroborates a FAILED operation via
//!   [`only_a_corroborated_environment_may_skip`].
//! * [`control_loopback_present`] asks directly whether an independent UDP
//!   socket can bind `127.0.0.1:0`, corroborating an empty loopback enumeration
//!   via [`only_an_absent_loopback_may_skip`].
//! * [`control_delivery`] sends a throwaway datagram to the mDNS group over
//!   loopback on an ephemeral port and requires that same socket to receive its
//!   own copy back, corroborating a silent exchange via
//!   [`only_an_unproven_link_may_skip`].
//!
//! # Option width on BSD targets
//!
//! `socket2` passes `c_int` to `IP_MULTICAST_LOOP` on every target, which
//! FreeBSD, DragonFly, OpenBSD and NetBSD reject with `EINVAL` because they
//! require a one-byte `u_char`. [`control_delivery`] therefore configures
//! `SO_REUSEADDR`/`SO_REUSEPORT`, `IP_MULTICAST_IF`, bind and group join via
//! `socket2`, converts to [`std::net::UdpSocket`], and delegates the remaining
//! two options exclusively to [`apply_control_multicast_options`] so `std`
//! picks the target-correct width.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::{
  io::{self, ErrorKind},
  net::{Ipv4Addr, SocketAddr, UdpSocket},
  time::{Duration, Instant},
};

/// The mDNS IPv4 multicast group, restated independently of `hick-udp` so the
/// control cannot inherit a defect in the library's own constant.
pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The mDNS port, restated independently of `hick-udp` for the same reason as
/// [`MDNS_GROUP`].
pub const MDNS_PORT: u16 = 5353;

/// Per-receive read timeout used by [`apply_control_multicast_options`] and
/// [`control_delivery`].
pub const CONTROL_RECV_TIMEOUT: Duration = Duration::from_millis(200);

/// Every [`io::ErrorKind`] the workspace's integration tests treat as a host
/// environment refusal rather than a product or test bug.
///
/// Closed, short, and deliberately not a catch-all:
///
/// * `PermissionDenied` — sandbox, MAC policy, or privilege refusal;
/// * `AddrInUse` — a port owner refusing to share even under reuse options;
/// * `AddrNotAvailable` — the requested address or interface does not exist;
/// * `Unsupported` — `EAFNOSUPPORT` and friends (e.g. an IPv6-less container);
/// * `NetworkDown` / `NetworkUnreachable` / `HostUnreachable` — the kernel
///   refusing the link itself.
///
/// `ErrorKind::Interrupted` is deliberately excluded: a signal interrupting a
/// syscall is transient, not an unavailable host environment, and must never
/// authorize a skip.
#[must_use]
pub fn is_environmental(kind: ErrorKind) -> bool {
  matches!(
    kind,
    ErrorKind::PermissionDenied
      | ErrorKind::AddrInUse
      | ErrorKind::AddrNotAvailable
      | ErrorKind::Unsupported
      | ErrorKind::NetworkDown
      | ErrorKind::NetworkUnreachable
      | ErrorKind::HostUnreachable
  )
}

/// The [`io::ErrorKind`] behind a [`hick_udp::BindError`], where one exists and
/// the environment could have produced it.
///
/// Returns `None` for all kernel read-back failures (`MulticastHopsNotApplied`,
/// `MulticastLoopNotApplied`, `MulticastTtlNotApplied`,
/// `RxDestinationNotEnabled`, `RecvTimestampNotEnabled`) and any future
/// `#[non_exhaustive]` variants: silent option degradation is never an
/// environmental skip.
#[must_use]
pub fn bind_error_kind(e: &hick_udp::BindError) -> Option<ErrorKind> {
  match e {
    hick_udp::BindError::Io(io) => Some(io.kind()),
    hick_udp::BindError::InterfaceNotFound(_) => Some(ErrorKind::AddrNotAvailable),
    _ => None,
  }
}

/// The [`io::ErrorKind`] behind a [`hick_udp::JoinError`], where one exists and
/// the environment could have produced it.
#[must_use]
pub fn join_error_kind(e: &hick_udp::JoinError) -> Option<ErrorKind> {
  match e {
    hick_udp::JoinError::Io(io) => Some(io.kind()),
    hick_udp::JoinError::InterfaceNotFound(_) => Some(ErrorKind::AddrNotAvailable),
    _ => None,
  }
}

/// The index of a loopback interface, preserving enumeration errors rather than
/// flattening them into `None`.
pub fn loopback_index() -> io::Result<Option<u32>> {
  for i in getifs::interfaces()?.iter() {
    if i.flags().contains(getifs::Flags::LOOPBACK) {
      return Ok(Some(i.index()));
    }
  }
  Ok(None)
}

/// The index of a loopback interface that is also `UP`, preserving enumeration
/// errors rather than flattening them into `None`.
pub fn loopback_index_up() -> io::Result<Option<u32>> {
  for i in getifs::interfaces()?.iter() {
    let f = i.flags();
    if f.contains(getifs::Flags::LOOPBACK) && f.contains(getifs::Flags::UP) {
      return Ok(Some(i.index()));
    }
  }
  Ok(None)
}

/// The index of an `UP` loopback interface that carries at least one IPv4
/// address, preserving enumeration errors rather than flattening them into
/// `None`.
pub fn loopback_index_with_ipv4() -> io::Result<Option<u32>> {
  for i in getifs::interfaces()?.iter() {
    let f = i.flags();
    if !(f.contains(getifs::Flags::LOOPBACK) && f.contains(getifs::Flags::UP)) {
      continue;
    }
    if !i.ipv4_addrs()?.is_empty() {
      return Ok(Some(i.index()));
    }
  }
  Ok(None)
}

/// What a loopback interface lookup outcome obliges of the caller.
///
/// Split out as a pure function over the `io::Result<Option<u32>>` outcome so
/// the decision logic is unit-tested without mocking `getifs`.
#[derive(Debug, PartialEq, Eq)]
pub enum LoopbackVerdict {
  /// Pin endpoints to this interface index.
  Use(u32),
  /// Enumeration succeeded and found no matching interface; corroborate absence
  /// directly via [`only_an_absent_loopback_may_skip`].
  CorroborateAbsence,
  /// Enumeration failed with an environmental kind; corroborate by that exact
  /// kind via [`only_a_corroborated_environment_may_skip`].
  CorroborateKind(ErrorKind),
  /// Enumeration failed with a non-environmental kind; fail the test.
  Fail(ErrorKind),
}

/// Classify a loopback interface enumeration outcome into a
/// [`LoopbackVerdict`].
#[must_use]
pub fn loopback_verdict(outcome: &io::Result<Option<u32>>) -> LoopbackVerdict {
  match outcome {
    Ok(Some(idx)) => LoopbackVerdict::Use(*idx),
    Ok(None) => LoopbackVerdict::CorroborateAbsence,
    Err(e) if is_environmental(e.kind()) => LoopbackVerdict::CorroborateKind(e.kind()),
    Err(e) => LoopbackVerdict::Fail(e.kind()),
  }
}

/// What [`control_prerequisites`] established about the host's willingness to
/// permit an mDNS multicast socket.
#[derive(Debug)]
pub enum Prerequisites {
  /// Every prerequisite call succeeded on an independent socket.
  Available,
  /// The kernel refused the independent control with an environmental kind.
  Refused(ErrorKind, String),
}

/// Attempt an endpoint's own prerequisites on an independent socket: a UDP
/// socket, `SO_REUSEADDR` (+ `SO_REUSEPORT` on Unix), a bind on `0.0.0.0:5353`,
/// and joining [`MDNS_GROUP`] on loopback.
///
/// A refusal whose kind is not in [`is_environmental`] panics immediately so a
/// broken control can never be read as host evidence.
#[must_use]
pub fn control_prerequisites() -> Prerequisites {
  use socket2::{Domain, Protocol, Socket, Type};

  let refused = |stage: &str, e: &io::Error| -> Prerequisites {
    let kind = e.kind();
    assert!(
      is_environmental(kind),
      "the independent control could not {stage} ({e}), and {kind:?} is not a kind this host \
       could have produced on its own — that is a bug in this test support crate, which must \
       never be readable as evidence about the environment"
    );
    Prerequisites::Refused(kind, format!("{stage}: {e}"))
  };

  let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
    Ok(s) => s,
    Err(e) => return refused("open a UDP socket", &e),
  };
  if let Err(e) = sock.set_reuse_address(true) {
    return refused("set SO_REUSEADDR", &e);
  }
  #[cfg(unix)]
  if let Err(e) = sock.set_reuse_port(true) {
    return refused("set SO_REUSEPORT", &e);
  }
  let bind_addr: SocketAddr = (Ipv4Addr::UNSPECIFIED, MDNS_PORT).into();
  if let Err(e) = sock.bind(&bind_addr.into()) {
    return refused("bind 0.0.0.0:5353", &e);
  }
  if let Err(e) = sock.join_multicast_v4(&MDNS_GROUP, &Ipv4Addr::LOCALHOST) {
    return refused("join the mDNS group on loopback", &e);
  }
  Prerequisites::Available
}

/// Apply the two `std::net::UdpSocket` options [`control_delivery`] needs
/// (`IP_MULTICAST_LOOP` at the target-correct width via `std`, plus
/// [`CONTROL_RECV_TIMEOUT`]).
///
/// Exposed so native FreeBSD ABI tests execute the exact function
/// [`control_delivery`] calls rather than a duplicate call next to it.
pub fn apply_control_multicast_options(sock: &UdpSocket) -> Result<(), (&'static str, io::Error)> {
  sock
    .set_multicast_loop_v4(true)
    .map_err(|e| ("enable multicast loopback", e))?;
  sock
    .set_read_timeout(Some(CONTROL_RECV_TIMEOUT))
    .map_err(|e| ("take a receive timeout", e))
}

/// Whether an independent ephemeral-port socket can send a datagram to
/// [`MDNS_GROUP`] over loopback and receive its own copy back.
///
/// Panics if the kernel refuses any control call with a non-environmental
/// [`io::ErrorKind`].
#[must_use]
pub fn control_delivery() -> bool {
  use socket2::{Domain, Protocol, Socket, Type};

  let fatal = |stage: &str, e: &io::Error| -> bool {
    let kind = e.kind();
    assert!(
      is_environmental(kind),
      "the independent control could not {stage} ({e}), and {kind:?} is not a kind this host \
       could have produced on its own — that is a bug in this test support crate, which must \
       never be readable as evidence about the environment"
    );
    eprintln!("note: the independent control was refused the loopback link ({stage}: {e})");
    false
  };

  let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
    Ok(s) => s,
    Err(e) => return fatal("open a UDP socket", &e),
  };
  let bind_addr: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
  if let Err(e) = sock.bind(&bind_addr.into()) {
    return fatal("bind an ephemeral port", &e);
  }
  if let Err(e) = sock.join_multicast_v4(&MDNS_GROUP, &Ipv4Addr::LOCALHOST) {
    return fatal("join the mDNS group on loopback", &e);
  }
  if let Err(e) = sock.set_multicast_if_v4(&Ipv4Addr::LOCALHOST) {
    return fatal("select loopback for multicast egress", &e);
  }
  let sock: UdpSocket = sock.into();
  if let Err((stage, e)) = apply_control_multicast_options(&sock) {
    return fatal(stage, &e);
  }
  let port = match sock.local_addr() {
    Ok(a) => a.port(),
    Err(e) => return fatal("read its own bound address", &e),
  };
  let payload = format!("hick-loopback-control-{:x}", std::process::id()).into_bytes();
  if let Err(e) = sock.send_to(&payload, (MDNS_GROUP, port)) {
    return fatal("send to the mDNS group", &e);
  }

  let deadline = Instant::now() + Duration::from_secs(2);
  let mut buf = [0u8; 128];
  while Instant::now() < deadline {
    match sock.recv(&mut buf) {
      Ok(n) if buf.get(..n) == Some(&payload[..]) => return true,
      Ok(_) => continue,
      Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
        continue;
      }
      Err(e) => return fatal("receive its own datagram", &e),
    }
  }
  eprintln!(
    "note: the independent control sent a datagram to the mDNS group and did not receive it \
     back within budget; treating multicast loopback as unavailable on this host"
  );
  false
}

/// Whether an independent UDP socket can bind `127.0.0.1:0`.
#[must_use]
pub fn control_loopback_present() -> bool {
  match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
    Ok(_) => true,
    Err(e) if is_environmental(e.kind()) => {
      eprintln!("note: an independent control could not bind 127.0.0.1 either ({e})");
      false
    }
    Err(e) => panic!(
      "the independent control could not bind 127.0.0.1 ({e}), and {:?} is not a kind this \
       host could have produced on its own — that is a bug in this test support crate, which \
       must never be readable as evidence about the environment",
      e.kind()
    ),
  }
}

/// Allow a failed operation to skip only when `kind` is an environmental error
/// AND [`control_prerequisites`] was refused with the exact same
/// [`io::ErrorKind`]; panic otherwise.
#[track_caller]
pub fn only_a_corroborated_environment_may_skip(what: &str, kind: Option<ErrorKind>) {
  let Some(kind) = kind else {
    panic!(
      "{what} — and that is not a failure any environment produces, so there is nothing about \
       this host to blame for it"
    );
  };
  match control_prerequisites() {
    Prerequisites::Available => panic!(
      "{what} — but an independent control socket opened, took the reuse options, bound \
       0.0.0.0:{MDNS_PORT} and joined the mDNS group on loopback without complaint. This host \
       permits exactly what the operation above failed at, so that failure is a regression, not \
       an environment."
    ),
    Prerequisites::Refused(control_kind, reason) if control_kind != kind => panic!(
      "{what} — the independent control was refused too, but with {control_kind:?} ({reason}) \
       rather than {kind:?}. A skip has to be corroborated by a control that failed the SAME \
       way; two different refusals are two different facts."
    ),
    Prerequisites::Refused(_, reason) => eprintln!(
      "skipping: {what}; an independent control socket was refused the same way ({reason})"
    ),
  }
}

/// Allow a genuine empty loopback enumeration to skip only when
/// [`control_loopback_present`] also reports `false`; panic otherwise.
#[track_caller]
pub fn only_an_absent_loopback_may_skip(what: &str) {
  assert!(
    !control_loopback_present(),
    "{what} — but an independent control socket bound 127.0.0.1 without complaint, so this \
     host does have a loopback interface with an IPv4 address. Enumeration missing it is a \
     regression, not an environment."
  );
  eprintln!("skipping: {what}; an independent control could not bind 127.0.0.1 either");
}

/// Allow an operation that succeeded yet produced no multicast traffic to skip
/// only when [`control_delivery`] also fails to deliver a datagram across
/// loopback; panic otherwise.
#[track_caller]
pub fn only_an_unproven_link_may_skip(what: &str) {
  assert!(
    !control_delivery(),
    "{what} — on a host where an independent control socket sent a datagram to the mDNS group \
     over loopback and received its own copy back. The link carries; this is a regression in \
     what this file tests, not an environment it may skip on."
  );
  eprintln!(
    "skipping: {what}; an independent control socket could not get a datagram across this \
     host's own loopback either"
  );
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn environmental_allowlist_is_exact_and_excludes_interrupted() {
    for kind in [
      ErrorKind::PermissionDenied,
      ErrorKind::AddrInUse,
      ErrorKind::AddrNotAvailable,
      ErrorKind::Unsupported,
      ErrorKind::NetworkDown,
      ErrorKind::NetworkUnreachable,
      ErrorKind::HostUnreachable,
    ] {
      assert!(
        is_environmental(kind),
        "{kind:?} must be classified as environmental"
      );
    }

    for kind in [
      ErrorKind::Interrupted,
      ErrorKind::InvalidInput,
      ErrorKind::InvalidData,
      ErrorKind::WouldBlock,
      ErrorKind::TimedOut,
      ErrorKind::BrokenPipe,
      ErrorKind::Other,
    ] {
      assert!(
        !is_environmental(kind),
        "{kind:?} must NOT be classified as environmental"
      );
    }
  }

  #[test]
  fn bind_and_join_error_kind_preserve_io_kinds() {
    let bind_err = hick_udp::BindError::Io(io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(
      bind_error_kind(&bind_err),
      Some(ErrorKind::PermissionDenied)
    );

    let join_err = hick_udp::JoinError::Io(io::Error::from(ErrorKind::AddrNotAvailable));
    assert_eq!(
      join_error_kind(&join_err),
      Some(ErrorKind::AddrNotAvailable)
    );
  }

  #[test]
  fn an_enumeration_refused_with_permission_denied_corroborates_by_that_kind() {
    let outcome = Err(io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(
      loopback_verdict(&outcome),
      LoopbackVerdict::CorroborateKind(ErrorKind::PermissionDenied)
    );
  }

  #[test]
  fn a_true_no_match_corroborates_absence_rather_than_a_kind() {
    let outcome: io::Result<Option<u32>> = Ok(None);
    assert_eq!(
      loopback_verdict(&outcome),
      LoopbackVerdict::CorroborateAbsence
    );
  }

  #[test]
  fn an_enumeration_failure_no_environment_produces_is_not_skippable() {
    let outcome: io::Result<Option<u32>> = Err(io::Error::from(ErrorKind::InvalidInput));
    assert_eq!(
      loopback_verdict(&outcome),
      LoopbackVerdict::Fail(ErrorKind::InvalidInput)
    );
  }

  #[test]
  fn interrupted_enumeration_failure_is_not_skippable() {
    let outcome: io::Result<Option<u32>> = Err(io::Error::from(ErrorKind::Interrupted));
    assert_eq!(
      loopback_verdict(&outcome),
      LoopbackVerdict::Fail(ErrorKind::Interrupted)
    );
  }

  #[test]
  fn a_found_loopback_index_is_used() {
    assert_eq!(loopback_verdict(&Ok(Some(7))), LoopbackVerdict::Use(7));
  }

  #[test]
  #[should_panic(expected = "not a failure any environment produces")]
  fn non_environmental_error_panics_without_skipping() {
    only_a_corroborated_environment_may_skip("synthetic product defect", None);
  }
}
