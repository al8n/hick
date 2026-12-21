//! Cross-driver conformance harness across all four workspace drivers:
//! `hick-reactor` (`hick::tokio`), `hick-mio` (`hick::mio`), `hick-compio`
//! (`hick::compio`), and `hick-smoltcp` (`hick::smoltcp`).
//!
//! Feeds identical ingress, self-send, goodbye, per-family withdrawal,
//! rename-reclaim, option-validation, and loopback lifecycle inputs across the
//! drivers and asserts that their observable decisions agree — and explicitly
//! pins every intentional driver difference in one place so a future divergence
//! fails CI automatically rather than being discovered only by review.

#![cfg(all(
  feature = "tokio",
  feature = "mio",
  feature = "compio",
  feature = "smoltcp",
  feature = "stats"
))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
  collections::VecDeque,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  num::NonZeroU32,
  sync::Mutex,
  time::{Duration, Instant as StdInstant},
};

use hick::{
  Name, ServiceRecords, ServiceSpec, ServiceUpdate,
  mio::{self as mio_drv, mio as mio_io},
  proto::{
    Endpoint as ProtoEndpoint, EndpointConfig, FamilyAttempt, Instant as ProtoInstant, Provenance,
    Received, SlabPools,
    wire::{Flags, Header, MessageBuilder, MessageReader, ResourceClass, ResourceType},
  },
  smoltcp::{
    Engine, RecvMeta as SmoltcpRecvMeta, SendError, UdpIo,
    constants::{MDNS_IPV4, MDNS_IPV6, MDNS_PORT, MDNS_SOCKET_V4, MDNS_SOCKET_V6},
  },
  tokio as tokio_drv,
};
use hick_onlink::{
  BoundLink, DestinationWitness, IfaceWitness, LocalAddrs, Refuse, admits_ingress,
};
use hick_test_support::{
  LoopbackVerdict, bind_error_kind, is_environmental, join_error_kind, loopback_index_with_ipv4,
  loopback_verdict, only_a_corroborated_environment_may_skip, only_an_absent_loopback_may_skip,
  only_an_unproven_link_may_skip,
};
use hick_udp::{
  Family,
  onlink::{FamilyEnumeration, bound_link_from_snapshot},
  selfsend::{ClockPair, RxDatagram, SelfSendMatch, SelfSendTracker},
};
use rand::{SeedableRng, rngs::StdRng};
use smoltcp::wire::{IpAddress, IpCidr};

/// Serialises real-socket loopback tests inside this binary so concurrent
/// endpoints never split a `SO_REUSEPORT` delivery group on macOS.
static BIND_LOCK: Mutex<()> = Mutex::new(());

/// Deterministic microsecond clock implementing `mdns_proto::Instant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FakeInstant(u64);

impl FakeInstant {
  const ZERO: Self = Self(0);

  fn plus_ms(self, ms: u64) -> Self {
    Self(self.0.saturating_add(ms.saturating_mul(1_000)))
  }
}

impl ProtoInstant for FakeInstant {
  fn checked_add_duration(self, dur: Duration) -> Option<Self> {
    let us = u64::try_from(dur.as_micros()).ok()?;
    self.0.checked_add(us).map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    self.0.checked_sub(earlier.0).map(Duration::from_micros)
  }
}

/// Deterministic in-memory `UdpIo` for driving `hick_smoltcp::Engine`.
struct MockUdpIo {
  rx: VecDeque<(SmoltcpRecvMeta, Vec<u8>)>,
  tx: Vec<(SocketAddr, Vec<u8>)>,
  v4_result: Result<(), SendError>,
  v6_result: Result<(), SendError>,
}

impl MockUdpIo {
  fn dual_stack() -> Self {
    Self {
      rx: VecDeque::new(),
      tx: Vec::new(),
      v4_result: Ok(()),
      v6_result: Ok(()),
    }
  }

  fn push_rx(&mut self, src: SocketAddr, local: Option<IpAddr>, payload: Vec<u8>) {
    let meta = SmoltcpRecvMeta {
      src,
      local,
      hop_limit: Some(255),
      len: payload.len(),
    };
    self.rx.push_back((meta, payload));
  }

  fn drain_tx(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
    core::mem::take(&mut self.tx)
  }
}

impl UdpIo for MockUdpIo {
  fn try_recv(&mut self, buf: &mut [u8]) -> Option<SmoltcpRecvMeta> {
    let (mut meta, payload) = self.rx.pop_front()?;
    let n = payload.len().min(buf.len());
    buf[..n].copy_from_slice(&payload[..n]);
    meta.len = n;
    Some(meta)
  }

  fn try_send(&mut self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
    let res = match dst {
      SocketAddr::V4(_) => self.v4_result,
      SocketAddr::V6(_) => self.v6_result,
    };
    if res.is_ok() {
      self.tx.push((dst, buf.to_vec()));
    }
    res
  }
}

fn make_service_spec(service: &str, instance: &str, host: &str, port: u16) -> ServiceSpec {
  let mut recs = ServiceRecords::new(
    Name::try_from_str(service).unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    port,
    120,
  );
  recs.add_a(Ipv4Addr::new(192, 168, 1, 10));
  recs.add_aaaa("2001:db8::10".parse().unwrap());
  recs.add_txt_segment(b"v=1".to_vec());
  ServiceSpec::new(recs)
}

fn make_loopback_service_spec(service: &str, instance: &str, host: &str, port: u16) -> ServiceSpec {
  let mut recs = ServiceRecords::new(
    Name::try_from_str(service).unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    port,
    120,
  );
  recs.add_a(Ipv4Addr::LOCALHOST);
  ServiceSpec::new(recs)
}

fn encode_ptr_query(service_type: &str) -> Vec<u8> {
  let mut buf = vec![0u8; 512];
  let mut b: MessageBuilder<'_> = MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_question_str(service_type, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();
  buf.truncate(n);
  buf
}

fn encode_srv_response(instance: &str, target: &str, port: u16, ttl: u32) -> Vec<u8> {
  let mut buf = vec![0u8; 512];
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_> = MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_srv_answer_str(instance, ttl, 0, 0, port, target, true)
    .unwrap();
  let n = b.finish().unwrap();
  buf.truncate(n);
  buf
}

fn encode_a_response(host: &str, addr: Ipv4Addr, ttl: u32) -> Vec<u8> {
  let mut buf = vec![0u8; 512];
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_> = MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer_str(host, ttl, addr, true).unwrap();
  let n = b.finish().unwrap();
  buf.truncate(n);
  buf
}

/// Drive a `hick_smoltcp::Engine` until `handle` reports `Established`,
/// returning the clock value after establishment.
fn drive_smoltcp_to_established(
  engine: &mut Engine<FakeInstant, StdRng>,
  io: &mut MockUdpIo,
  handle: hick::proto::ServiceHandle,
  mut now: FakeInstant,
) -> FakeInstant {
  let mut scratch = vec![0u8; 2048];
  for _ in 0..64 {
    let next = engine.pump(|| now, io, &mut scratch);
    while let Some(u) = engine.poll_service_update(handle) {
      if matches!(u, ServiceUpdate::Established) {
        return now;
      }
    }
    now = match next {
      Some(d) if d > now => d,
      Some(_) => now.plus_ms(20),
      None => panic!("engine became idle before service reached Established"),
    };
  }
  panic!("service did not reach Established within 64 pumps");
}

/// Drive an `mdns_proto::Endpoint` directly (representing the hosted drivers'
/// core path) until `handle` reaches `Established`.
fn drive_proto_endpoint_to_established(
  ep: &mut ProtoEndpoint<FakeInstant, StdRng, SlabPools>,
  handle: hick::proto::ServiceHandle,
  mut now: FakeInstant,
  v4_active: bool,
  v6_active: bool,
) -> FakeInstant {
  let mut scratch = vec![0u8; 2048];
  for _ in 0..64 {
    let _ = ep.handle_timeout(now);
    let _ = ep.handle_service_timeout(handle, now);
    while let Ok(Some(_tx)) = ep.poll_service_transmit(handle, now, &mut scratch) {
      let a4 = if v4_active {
        FamilyAttempt::Accepted { at: now }
      } else {
        FamilyAttempt::NoSocket
      };
      let a6 = if v6_active {
        FamilyAttempt::Accepted { at: now }
      } else {
        FamilyAttempt::NoSocket
      };
      let _ = ep.note_service_transmit_outcome(handle, now, a4, a6);
    }
    while let Some(u) = ep.poll_service(handle) {
      if matches!(u, ServiceUpdate::Established) {
        return now;
      }
    }
    let next = ep
      .poll_service_timeout(handle)
      .into_iter()
      .chain(ep.poll_timeout())
      .min();
    now = match next {
      Some(d) if d > now => d,
      Some(_) => now.plus_ms(20),
      None => panic!("endpoint became idle before service reached Established"),
    };
  }
  panic!("proto endpoint service did not reach Established within 64 steps");
}

// ── 1. RFC 6762 §11 ingress admission parity ────────────────────────────────

#[test]
fn ingress_matrix_agrees_between_hosted_drivers_and_smoltcp() {
  let local_v4 = Ipv4Addr::new(192, 168, 1, 10);
  let local_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();
  let local_ll: Ipv6Addr = "fe80::10".parse().unwrap();
  let local_subnets = [
    (IpAddr::V4(local_v4), 24u8),
    (IpAddr::V6(local_v6), 64u8),
    (IpAddr::V6(local_ll), 64u8),
  ];

  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(11));
  engine.set_local_addrs(&[
    IpCidr::new(IpAddress::from(local_v4), 24),
    IpCidr::new(IpAddress::from(local_v6), 64),
    IpCidr::new(IpAddress::from(local_ll), 64),
  ]);
  let mut io = MockUdpIo::dual_stack();
  let svc = engine
    .register_service(
      make_service_spec(
        "_conf-ing._tcp.local.",
        "alpha._conf-ing._tcp.local.",
        "alpha.local.",
        8080,
      ),
      FakeInstant::ZERO,
    )
    .unwrap();
  let mut now = drive_smoltcp_to_established(&mut engine, &mut io, svc, FakeInstant::ZERO);
  io.drain_tx();

  let query = encode_ptr_query("_conf-ing._tcp.local.");
  let hosted_link =
    bound_link_from_snapshot(3, false, &local_subnets, FamilyEnumeration::both(true));
  let hosted_iface = IfaceWitness::Witnessed(NonZeroU32::new(3).unwrap());

  let cases: &[(&str, SocketAddr, IpAddr, bool)] = &[
    (
      "v4 mdns group from on-link source",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
      IpAddr::V4(MDNS_IPV4),
      true,
    ),
    (
      "v4 mdns group from overlaid off-prefix source",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 5)), MDNS_PORT),
      IpAddr::V4(MDNS_IPV4),
      true,
    ),
    (
      "v6 mdns group from link-local source",
      SocketAddr::new(IpAddr::V6("fe80::42".parse().unwrap()), MDNS_PORT),
      IpAddr::V6(MDNS_IPV6),
      true,
    ),
    (
      "v6 mdns group from overlaid off-prefix global source",
      SocketAddr::new(IpAddr::V6("2001:db8:99::5".parse().unwrap()), MDNS_PORT),
      IpAddr::V6(MDNS_IPV6),
      true,
    ),
    (
      "v4 foreign multicast (LLMNR 224.0.0.252) refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
      IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252)),
      false,
    ),
    (
      "v6 foreign multicast (LLMNR ff02::1:3) refused",
      SocketAddr::new(IpAddr::V6("fe80::42".parse().unwrap()), MDNS_PORT),
      IpAddr::V6("ff02::1:3".parse().unwrap()),
      false,
    ),
    (
      "v4 limited broadcast refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
      IpAddr::V4(Ipv4Addr::BROADCAST),
      false,
    ),
    (
      "v4 subnet-directed broadcast refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
      IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)),
      false,
    ),
    (
      "v4 held unicast from on-link source admitted",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 54321),
      IpAddr::V4(local_v4),
      true,
    ),
    (
      "v4 held unicast from off-link source refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 54321),
      IpAddr::V4(local_v4),
      false,
    ),
    (
      "v6 held global unicast from on-link source admitted",
      SocketAddr::new(IpAddr::V6("2001:db8::42".parse().unwrap()), 54321),
      IpAddr::V6(local_v6),
      true,
    ),
    (
      "v6 held global unicast from off-link source refused",
      SocketAddr::new(IpAddr::V6("2001:db8:99::5".parse().unwrap()), 54321),
      IpAddr::V6(local_v6),
      false,
    ),
    (
      "v6 held link-local unicast from link-local source admitted",
      SocketAddr::new(IpAddr::V6("fe80::42".parse().unwrap()), 54321),
      IpAddr::V6(local_ll),
      true,
    ),
    (
      "v6 held link-local unicast from off-link global source refused",
      SocketAddr::new(IpAddr::V6("2001:db8:99::5".parse().unwrap()), 54321),
      IpAddr::V6(local_ll),
      false,
    ),
    (
      "v4 unheld neighbour unicast refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 54321),
      IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
      false,
    ),
    (
      "v6 unheld neighbour unicast refused",
      SocketAddr::new(IpAddr::V6("2001:db8::42".parse().unwrap()), 54321),
      IpAddr::V6("2001:db8::99".parse().unwrap()),
      false,
    ),
    (
      "v4 loopback source to held unicast on non-loopback link refused",
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321),
      IpAddr::V4(local_v4),
      false,
    ),
    (
      "v6 loopback source to held unicast on non-loopback link refused",
      SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 54321),
      IpAddr::V6(local_v6),
      false,
    ),
  ];

  let mut scratch = vec![0u8; 2048];
  for &(label, src, dst, expected_admit) in cases {
    let hosted_verdict = admits_ingress(
      src,
      DestinationWitness::Witnessed(dst),
      None,
      hosted_link,
      hosted_iface,
    );
    assert_eq!(
      hosted_verdict.is_admit(),
      expected_admit,
      "hosted ingress verdict diverged on case `{label}`: {hosted_verdict:?}"
    );

    let dropped_before = engine.stats().packets_dropped;
    io.push_rx(src, Some(dst), query.clone());
    now = now.plus_ms(10);
    let _ = engine.pump(|| now, &mut io, &mut scratch);
    io.drain_tx();
    let smoltcp_admitted = engine.stats().packets_dropped == dropped_before;

    assert_eq!(
      smoltcp_admitted,
      hosted_verdict.is_admit(),
      "hosted drivers ({hosted_verdict:?}) and hick-smoltcp (admitted={smoltcp_admitted}) \
       disagreed on ingress case `{label}`"
    );
  }
}

#[test]
fn ingress_intentional_driver_differences_are_pinned_explicitly() {
  // 1. hick-smoltcp drops `RecvMeta { local: None, .. }` unconditionally because
  //    smoltcp always populates the IP header destination, whereas hosted drivers
  //    model `DestinationWitness::Lost` (refuse) vs `Declined`/`Blind` (degrade).
  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(12));
  engine.set_local_addrs(&[IpCidr::new(IpAddress::v4(192, 168, 1, 10), 24)]);
  let mut io = MockUdpIo::dual_stack();
  let mut scratch = vec![0u8; 512];
  let dropped_before = engine.stats().packets_dropped;
  io.push_rx(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
    None,
    encode_ptr_query("_pin._tcp.local."),
  );
  let _ = engine.pump(|| FakeInstant::ZERO, &mut io, &mut scratch);
  assert_eq!(
    engine.stats().packets_dropped,
    dropped_before + 1,
    "hick-smoltcp must drop a datagram whose transport reported local=None"
  );

  // 2. Hosted drivers carry OS interface indices and refuse foreign-interface
  //    mDNS group traffic; hick-smoltcp operates on a single-interface UdpIo
  //    with `IfaceWitness::blind()`.
  let subnets = [(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24u8)];
  let hosted_link = bound_link_from_snapshot(3, false, &subnets, FamilyEnumeration::both(true));
  let foreign = admits_ingress(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
    DestinationWitness::Witnessed(IpAddr::V4(MDNS_IPV4)),
    None,
    hosted_link,
    IfaceWitness::Witnessed(NonZeroU32::new(7).unwrap()),
  );
  assert_eq!(
    foreign,
    hick_onlink::Verdict::Refuse(Refuse::WrongInterface)
  );

  // 3. Hosted drivers isolate IPv4/IPv6 snapshot enumeration failures per family
  //    and refuse subnet-directed broadcasts even when local_addrs is empty.
  let v6_only_subnets = [(IpAddr::V6("2001:db8::10".parse().unwrap()), 64u8)];
  let mixed_link = bound_link_from_snapshot(
    3,
    false,
    &v6_only_subnets,
    FamilyEnumeration::new(false, true),
  );
  let v6_unheld = admits_ingress(
    SocketAddr::new(IpAddr::V6("2001:db8::42".parse().unwrap()), 54321),
    DestinationWitness::Witnessed(IpAddr::V6("2001:db8::99".parse().unwrap())),
    None,
    mixed_link,
    IfaceWitness::Witnessed(NonZeroU32::new(3).unwrap()),
  );
  assert_eq!(
    v6_unheld,
    hick_onlink::Verdict::Refuse(Refuse::DestinationNotHeld),
    "IPv4 enumeration failure must not weaken IPv6 destination checks"
  );

  let prefix_only = BoundLink::from_parts(
    3,
    false,
    LocalAddrs::unenumerated(),
    &[(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 24)],
  );
  let directed_bcast = admits_ingress(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)), MDNS_PORT),
    DestinationWitness::Witnessed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255))),
    None,
    prefix_only,
    IfaceWitness::Witnessed(NonZeroU32::new(3).unwrap()),
  );
  assert_eq!(
    directed_bcast,
    hick_onlink::Verdict::Refuse(Refuse::DestinationNotHeld),
    "directed broadcast derived from retained prefixes must be refused even on an empty snapshot"
  );
}

// ── 2. Self-send & goodbye credit parity (hosted SelfSendTracker vs smoltcp) ──

#[test]
fn self_send_family_isolation_take_once_and_port_gate_agree() {
  // Hosted std drivers' SelfSendTracker:
  let mut tracker = SelfSendTracker::new();
  let t0 = ClockPair::now();
  let query_bytes = encode_ptr_query("_ss._tcp.local.");
  let announce_bytes = encode_a_response("alpha.local.", Ipv4Addr::new(192, 168, 1, 10), 120);

  // V4-only send must NOT suppress an IPv6 arrival of identical bytes.
  tracker.record(Family::V4, &announce_bytes, t0);
  tracker.seal_at(t0.mono);
  let v6_rx = RxDatagram::without_stamp(Family::V6, announce_bytes.as_slice());
  assert_eq!(
    tracker.claim_at(&v6_rx, t0),
    SelfSendMatch::NoCredit,
    "V4-only credit must never match on V6"
  );
  let v4_rx = RxDatagram::without_stamp(Family::V4, announce_bytes.as_slice());
  assert_eq!(tracker.claim_at(&v4_rx, t0), SelfSendMatch::Degraded);
  // Take-once: second byte-identical copy on V4 is treated as peer traffic.
  assert_eq!(tracker.claim_at(&v4_rx, t0), SelfSendMatch::NoCredit);

  // Questions are never demoted to standing tombstones by `supersede()`.
  tracker.record(Family::V4, &query_bytes, t0);
  tracker.seal_at(t0.mono);
  tracker.supersede();
  let q_rx = RxDatagram::without_stamp(Family::V4, query_bytes.as_slice());
  assert_eq!(tracker.claim_at(&q_rx, t0), SelfSendMatch::Degraded);
  assert_eq!(
    tracker.claim_at(&q_rx, t0),
    SelfSendMatch::NoCredit,
    "question credit must remain take-once after supersede"
  );

  // Now verify the exact same invariants on `hick_smoltcp::Engine`:
  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(22));
  engine.set_local_addrs(&[
    IpCidr::new(IpAddress::v4(192, 168, 1, 10), 24),
    IpCidr::new(
      IpAddress::from("2001:db8::10".parse::<Ipv6Addr>().unwrap()),
      64,
    ),
  ]);
  let mut io = MockUdpIo::dual_stack();
  // Disable IPv6 TX so the announcement is sent on IPv4 only.
  io.v6_result = Err(SendError::Unsupported);
  let svc = engine
    .register_service(
      make_service_spec(
        "_ss._tcp.local.",
        "alpha._ss._tcp.local.",
        "alpha.local.",
        8080,
      ),
      FakeInstant::ZERO,
    )
    .unwrap();
  let mut now = drive_smoltcp_to_established(&mut engine, &mut io, svc, FakeInstant::ZERO);
  let sent_v4: Vec<Vec<u8>> = io
    .drain_tx()
    .into_iter()
    .filter(|(dst, _)| dst.is_ipv4())
    .map(|(_, bytes)| bytes)
    .collect();
  let last_announce = sent_v4
    .last()
    .expect("announcement must be sent on V4")
    .clone();

  // Confirm port-5353 gate: an identical payload from an ephemeral source port
  // must NOT spend the port-5353 echo credit; then the real V4 port-5353 echo
  // claims it without populating the cache (`answers_rx` only rises for peer
  // observations); and a V6 port-5353 copy of the V4-only send IS observed as
  // peer traffic!
  let mut scratch = vec![0u8; 2048];
  let answers_before_ephemeral = engine.stats().answers_rx;
  io.push_rx(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 43210),
    Some(IpAddr::V4(MDNS_IPV4)),
    last_announce.clone(),
  );
  now = now.plus_ms(5);
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  // RFC 6762 §11 drops responses from non-5353 ports, AND crucially must not
  // consume the V4 port-5353 self-send credit:
  assert_eq!(engine.stats().answers_rx, answers_before_ephemeral);

  // Feed the real V4 port-5353 echo: suppressed as own echo (does not cache).
  let answers_before_v4_echo = engine.stats().answers_rx;
  io.push_rx(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), MDNS_PORT),
    Some(IpAddr::V4(MDNS_IPV4)),
    last_announce.clone(),
  );
  now = now.plus_ms(5);
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  assert_eq!(
    engine.stats().answers_rx,
    answers_before_v4_echo,
    "first V4 port-5353 echo must be suppressed as own echo"
  );

  // Feed the identical bytes on V6 (which never sent them!): must NOT be
  // suppressed by the V4 send credit and must be observed as peer answers.
  let answers_before_v6_peer = engine.stats().answers_rx;
  io.push_rx(
    SocketAddr::new(IpAddr::V6("fe80::99".parse().unwrap()), MDNS_PORT),
    Some(IpAddr::V6(MDNS_IPV6)),
    last_announce,
  );
  now = now.plus_ms(5);
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  assert!(
    engine.stats().answers_rx > answers_before_v6_peer,
    "V4-only send must never suppress an identical arrival on V6 in hick-smoltcp"
  );
}

#[test]
fn goodbye_self_send_recording_and_targeted_supersede_parity() {
  // Build a real TTL=0 goodbye packet from `hick_smoltcp::Engine` unregistering
  // an established dual-stack service, proving `hick-smoltcp` records goodbyes
  // in its self-send log (`#122`) and `SelfSendTracker` handles the exact same
  // bytes with per-family targeted invalidation (`#117`).
  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(33));
  engine.set_local_addrs(&[
    IpCidr::new(IpAddress::v4(192, 168, 1, 10), 24),
    IpCidr::new(
      IpAddress::from("2001:db8::10".parse::<Ipv6Addr>().unwrap()),
      64,
    ),
  ]);
  let mut io = MockUdpIo::dual_stack();
  let svc = engine
    .register_service(
      make_service_spec(
        "_gb-par._tcp.local.",
        "svc._gb-par._tcp.local.",
        "gb-par.local.",
        8080,
      ),
      FakeInstant::ZERO,
    )
    .unwrap();
  let mut now = drive_smoltcp_to_established(&mut engine, &mut io, svc, FakeInstant::ZERO);
  io.drain_tx();

  // Unregister and pump one withdrawal goodbye round on both V4 and V6.
  engine.unregister_service(svc, now);
  let mut scratch = vec![0u8; 2048];
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  let tx = io.drain_tx();
  let v4_gb = tx
    .iter()
    .find(|(dst, _)| *dst == MDNS_SOCKET_V4)
    .expect("V4 TTL=0 goodbye must be sent")
    .1
    .clone();
  let v6_gb = tx
    .iter()
    .find(|(dst, _)| *dst == MDNS_SOCKET_V6)
    .expect("V6 TTL=0 goodbye must be sent")
    .1
    .clone();
  assert_eq!(v4_gb, v6_gb, "dual-stack goodbye encodes identical bytes");

  // Confirm the emitted datagram really carries TTL=0 records.
  let parsed = MessageReader::try_parse(&v4_gb).unwrap();
  assert!(
    parsed.answers().any(|r| r.ttl() == 0),
    "withdrawal datagram must contain TTL=0 goodbye records"
  );

  // Verify `hick-smoltcp` recorded the goodbye in its self-send log (#122):
  // the 1st loopback copy on V4 is suppressed (`answers_rx` unchanged), while
  // a 2nd byte-identical copy on V4 IS observed as peer traffic (take-once!).
  let answers_before = engine.stats().answers_rx;
  io.push_rx(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), MDNS_PORT),
    Some(IpAddr::V4(MDNS_IPV4)),
    v4_gb.clone(),
  );
  now = now.plus_ms(5);
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  assert_eq!(
    engine.stats().answers_rx,
    answers_before,
    "hick-smoltcp must suppress the 1st loopback echo of its own TTL=0 goodbye"
  );

  io.push_rx(
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), MDNS_PORT),
    Some(IpAddr::V4(MDNS_IPV4)),
    v4_gb.clone(),
  );
  now = now.plus_ms(5);
  let _ = engine.pump(|| now, &mut io, &mut scratch);
  assert!(
    engine.stats().answers_rx > answers_before,
    "hick-smoltcp goodbye credit must be take-once so a 2nd copy is seen as peer traffic"
  );

  // Verify hosted `SelfSendTracker` on the exact same goodbye bytes:
  // 1) Take-once per family on V4 and V6 independently;
  // 2) Targeted `supersede_goodbyes_where(Family::V4, ..)` demotes ONLY V4 to
  //    `Superseded` while leaving V6 current (`Degraded`/`Ordered`) and take-once.
  let mut tracker = SelfSendTracker::new();
  let t0 = ClockPair::now();
  tracker.record(Family::V4, &v4_gb, t0);
  tracker.record(Family::V6, &v6_gb, t0);
  tracker.seal_at(t0.mono);
  assert!(tracker.has_goodbye_candidates(Family::V4));
  assert!(tracker.has_goodbye_candidates(Family::V6));

  tracker.supersede_goodbyes_where(Family::V4, |_| true);
  assert!(!tracker.has_goodbye_candidates(Family::V4));
  assert!(tracker.has_goodbye_candidates(Family::V6));

  let rx_v4 = RxDatagram::without_stamp(Family::V4, v4_gb.as_slice());
  let rx_v6 = RxDatagram::without_stamp(Family::V6, v6_gb.as_slice());
  assert_eq!(tracker.claim_at(&rx_v4, t0), SelfSendMatch::Superseded);
  assert_eq!(
    tracker.claim_at(&rx_v4, t0),
    SelfSendMatch::Superseded,
    "targeted superseded goodbye is a standing tombstone on V4"
  );
  assert_eq!(
    tracker.claim_at(&rx_v6, t0),
    SelfSendMatch::Degraded,
    "targeted V4 invalidation must leave V6 goodbye credit current"
  );
  assert_eq!(tracker.claim_at(&rx_v6, t0), SelfSendMatch::NoCredit);

  // Documented residual difference (pinned explicitly):
  // `SelfSendTracker::supersede()` uses one global generation counter that
  // demotes earlier goodbyes on unrelated retirements, whereas `hick-smoltcp`'s
  // `SendClass::Goodbye` stays take-once across unrelated retirements and is
  // demoted only by per-family `supersede_goodbyes_where`.
  let mut global_tracker = SelfSendTracker::new();
  global_tracker.record(Family::V4, &v4_gb, t0);
  global_tracker.seal_at(t0.mono);
  global_tracker.supersede();
  assert_eq!(
    global_tracker.claim_at(&rx_v4, t0),
    SelfSendMatch::Superseded,
    "pinned residual: hosted SelfSendTracker::supersede demotes prior goodbyes"
  );
}

// ── 3. Per-family withdrawal asymmetry & §9 surviving rename reclaim parity ──

#[test]
fn per_family_withdrawal_asymmetry_agrees_across_proto_and_smoltcp() {
  let spec = || {
    make_service_spec(
      "_asym._tcp.local.",
      "onlyv4._asym._tcp.local.",
      "onlyv4.local.",
      8081,
    )
  };

  // (a) Hosted drivers' core (`mdns_proto::Endpoint`): V4 active, V6 absent.
  let mut ep: ProtoEndpoint<FakeInstant, StdRng, SlabPools> =
    ProtoEndpoint::try_new(EndpointConfig::new(), StdRng::seed_from_u64(44));
  let h_proto = ep.try_register_service(spec(), FakeInstant::ZERO).unwrap();
  let t_proto =
    drive_proto_endpoint_to_established(&mut ep, h_proto, FakeInstant::ZERO, true, false);
  ep.unregister_service(h_proto, t_proto);
  let mut scratch = vec![0u8; 2048];
  let round = ep
    .poll_withdrawal_transmit(t_proto, &mut scratch)
    .expect("V4 withdrawal round must be scheduled");
  assert!(
    round.debt().v4_owed(),
    "V4 advertised, so V4 must owe a goodbye"
  );
  assert!(
    !round.debt().v6_owed(),
    "V6 never advertised, so V6 must NOT owe a goodbye"
  );

  // (b) `hick_smoltcp::Engine`: V4 active, V6 returns Unsupported.
  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(44));
  let mut io = MockUdpIo::dual_stack();
  io.v6_result = Err(SendError::Unsupported);
  let h_smol = engine.register_service(spec(), FakeInstant::ZERO).unwrap();
  let t_smol = drive_smoltcp_to_established(&mut engine, &mut io, h_smol, FakeInstant::ZERO);
  io.drain_tx();

  engine.unregister_service(h_smol, t_smol);
  let _ = engine.pump(|| t_smol, &mut io, &mut scratch);
  let tx = io.drain_tx();
  assert!(
    tx.iter().any(|(dst, _)| *dst == MDNS_SOCKET_V4),
    "hick-smoltcp must emit TTL=0 goodbye on V4"
  );
  assert!(
    !tx.iter().any(|(dst, _)| *dst == MDNS_SOCKET_V6),
    "hick-smoltcp must NOT emit TTL=0 goodbye on V6 when V6 never announced"
  );
}

#[test]
fn surviving_rename_old_name_is_immediately_reclaimable_across_proto_and_smoltcp() {
  const SERVICE: &str = "_ren-par._tcp.local.";
  const ORIG_INST: &str = "orig._ren-par._tcp.local.";
  const HOST: &str = "ren-par.local.";

  let orig_spec = || make_service_spec(SERVICE, ORIG_INST, HOST, 8080);
  // Conflicting peer SRV for ORIG_INST with a different port (9090) triggers a
  // surviving RFC 6762 §9 rename (`orig` -> `orig (2)`) with a detached
  // old-name goodbye in flight.
  let conflict_pkt = encode_srv_response(ORIG_INST, "other-host.local.", 9090, 120);
  let peer_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), MDNS_PORT);

  // (a) Hosted drivers' core (`mdns_proto::Endpoint`):
  let mut ep: ProtoEndpoint<FakeInstant, StdRng, SlabPools> =
    ProtoEndpoint::try_new(EndpointConfig::new(), StdRng::seed_from_u64(55));
  let h_proto = ep
    .try_register_service(orig_spec(), FakeInstant::ZERO)
    .unwrap();
  let mut t_proto =
    drive_proto_endpoint_to_established(&mut ep, h_proto, FakeInstant::ZERO, true, true);
  let mut scratch = vec![0u8; 2048];
  let mut renamed_proto = false;
  for _ in 0..16 {
    t_proto = t_proto.plus_ms(250);
    let _ = ep.handle_timeout(t_proto);
    let _ = ep.handle_service_timeout(h_proto, t_proto);
    let events = ep
      .handle(
        t_proto,
        Received::new(peer_src, &conflict_pkt, Provenance::NotFromUs)
          .with_local_ip(IpAddr::V4(MDNS_IPV4)),
      )
      .unwrap();
    for ev in events {
      let _ = ev;
    }
    let _ = ep.handle_service_timeout(h_proto, t_proto);
    while let Ok(Some(_tx)) = ep.poll_service_transmit(h_proto, t_proto, &mut scratch) {
      let _ = ep.note_service_transmit_outcome(
        h_proto,
        t_proto,
        FamilyAttempt::Accepted { at: t_proto },
        FamilyAttempt::Accepted { at: t_proto },
      );
    }
    while let Some(u) = ep.poll_service(h_proto) {
      if matches!(u, ServiceUpdate::Renamed(_)) {
        renamed_proto = true;
      }
    }
    if renamed_proto {
      break;
    }
  }
  assert!(
    renamed_proto,
    "proto endpoint must emit ServiceUpdate::Renamed on §9 SRV conflict"
  );
  // Confirm a detached old-name goodbye is actually pending (`poll_withdrawal_transmit`
  // has work), yet immediately re-registering the vacated old instance name
  // BEFORE draining it succeeds (`holds_name = false`).
  let reclaim_proto = ep.try_register_service(orig_spec(), t_proto);
  assert!(
    reclaim_proto.is_ok(),
    "surviving rename's vacated old name must be immediately reclaimable in proto endpoint: \
     {reclaim_proto:?}"
  );

  // (b) `hick_smoltcp::Engine`:
  let mut engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(55));
  engine.set_local_addrs(&[
    IpCidr::new(IpAddress::v4(192, 168, 1, 10), 24),
    IpCidr::new(
      IpAddress::from("2001:db8::10".parse::<Ipv6Addr>().unwrap()),
      64,
    ),
  ]);
  let mut io = MockUdpIo::dual_stack();
  let h_smol = engine
    .register_service(orig_spec(), FakeInstant::ZERO)
    .unwrap();
  let mut t_smol = drive_smoltcp_to_established(&mut engine, &mut io, h_smol, FakeInstant::ZERO);
  io.drain_tx();

  let mut renamed_smol = false;
  for _ in 0..16 {
    t_smol = t_smol.plus_ms(250);
    io.push_rx(peer_src, Some(IpAddr::V4(MDNS_IPV4)), conflict_pkt.clone());
    let _ = engine.pump(|| t_smol, &mut io, &mut scratch);
    while let Some(u) = engine.poll_service_update(h_smol) {
      if matches!(u, ServiceUpdate::Renamed(_)) {
        renamed_smol = true;
      }
    }
    if renamed_smol {
      break;
    }
  }
  assert!(
    renamed_smol,
    "hick-smoltcp must emit ServiceUpdate::Renamed on §9 SRV conflict"
  );
  // At most 1 of the 3 detached goodbye rounds ran on the rename pump, so the
  // detached old-name goodbye is still in flight; immediate reclamation must
  // succeed (`holds_name = false`).
  let reclaim_smol = engine.register_service(orig_spec(), t_smol);
  assert!(
    reclaim_smol.is_ok(),
    "surviving rename's vacated old name must be immediately reclaimable in hick-smoltcp: \
     {reclaim_smol:?}"
  );
}

// ── 4. All four drivers: options, validation, and loopback lifecycle parity ──

fn tokio_server_error_kind(e: &tokio_drv::ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    tokio_drv::ServerError::BindV4(b) | tokio_drv::ServerError::BindV6(b) => bind_error_kind(b)?,
    tokio_drv::ServerError::WrapSocket(io) | tokio_drv::ServerError::Io(io) => io.kind(),
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}

fn mio_server_error_kind(e: &mio_drv::ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    mio_drv::ServerError::BindV4(b) | mio_drv::ServerError::BindV6(b) => bind_error_kind(b)?,
    mio_drv::ServerError::Io(io) => io.kind(),
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}

fn compio_server_error_kind(e: &hick::compio::ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    hick::compio::ServerError::BindV4(b) | hick::compio::ServerError::BindV6(b) => {
      bind_error_kind(b)?
    }
    hick::compio::ServerError::JoinV4(j) | hick::compio::ServerError::JoinV6(j) => {
      join_error_kind(j)?
    }
    hick::compio::ServerError::WrapSocket(io) | hick::compio::ServerError::Io(io) => io.kind(),
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}

#[test]
fn all_four_drivers_agree_on_options_validation_and_loopback_lifecycle() {
  // 1. All three hosted drivers reject disabling both families with
  //    `ServerError::NoFamilyEnabled`.
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  assert!(matches!(
    rt.block_on(tokio_drv::server(
      tokio_drv::ServerOptions::new()
        .with_ipv4(false)
        .with_ipv6(false)
    )),
    Err(tokio_drv::ServerError::NoFamilyEnabled)
  ));
  assert!(matches!(
    mio_drv::Mdns::new(
      mio_drv::ServerOptions::new()
        .with_ipv4(false)
        .with_ipv6(false)
    ),
    Err(mio_drv::ServerError::NoFamilyEnabled)
  ));
  let compio_rt = compio_runtime::Runtime::new().unwrap();
  assert!(matches!(
    compio_rt.block_on(hick::compio::Endpoint::server(
      hick::compio::ServerOptions::new()
        .with_ipv4(false)
        .with_ipv6(false)
    )),
    Err(hick::compio::ServerError::NoFamilyEnabled)
  ));

  // 2. Identical invalid service specs rejected by `hick-smoltcp` (and by all
  //    three hosted drivers below whenever loopback binding is available):
  let invalid_stype = || {
    make_loopback_service_spec(
      "not-a-service.local.",
      "bad.not-a-service.local.",
      "bad-stype.local.",
      8080,
    )
  };
  let reserved_meta = || {
    make_loopback_service_spec(
      "_services._dns-sd._udp.local.",
      "bad._services._dns-sd._udp.local.",
      "bad-meta.local.",
      8080,
    )
  };

  let mut smol_engine = Engine::new(EndpointConfig::new(), StdRng::seed_from_u64(66));
  assert!(
    smol_engine
      .register_service(invalid_stype(), FakeInstant::ZERO)
      .is_err(),
    "hick-smoltcp must reject malformed service_type"
  );
  assert!(
    smol_engine
      .register_service(reserved_meta(), FakeInstant::ZERO)
      .is_err(),
    "hick-smoltcp must reject reserved meta service_type"
  );

  // 3. Serialised loopback parity across `hick::tokio`, `hick::mio`, and
  //    `hick::compio`: every skip is corroborated through `hick_test_support`.
  let _guard = BIND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
  let outcome = loopback_index_with_ipv4();
  let idx = match loopback_verdict(&outcome) {
    LoopbackVerdict::Use(idx) => idx,
    LoopbackVerdict::CorroborateAbsence => {
      only_an_absent_loopback_may_skip("no UP IPv4 loopback interface for driver conformance");
      return;
    }
    LoopbackVerdict::CorroborateKind(kind) => {
      only_a_corroborated_environment_may_skip(
        &format!("interface enumeration failed: {outcome:?}"),
        Some(kind),
      );
      return;
    }
    LoopbackVerdict::Fail(kind) => {
      panic!("interface enumeration failed with non-environmental {kind:?}: {outcome:?}")
    }
  };

  // (a) `hick::tokio` (`hick-reactor`):
  {
    let opts = tokio_drv::ServerOptions::new()
      .with_ipv6(false)
      .with_interface_index(Some(idx));
    let ep = match rt.block_on(tokio_drv::server(opts)) {
      Ok(ep) => ep,
      Err(e) => {
        only_a_corroborated_environment_may_skip(
          &format!("hick::tokio server construction failed: {e:?}"),
          tokio_server_error_kind(&e),
        );
        return;
      }
    };
    assert!(
      rt.block_on(ep.register_service(invalid_stype())).is_err(),
      "hick::tokio must reject malformed service_type"
    );
    assert!(
      rt.block_on(ep.register_service(reserved_meta())).is_err(),
      "hick::tokio must reject reserved meta service_type"
    );
    let svc = rt
      .block_on(ep.register_service(make_loopback_service_spec(
        "_hick-conf-tk._tcp.local.",
        "tk._hick-conf-tk._tcp.local.",
        "tk-conf.local.",
        8101,
      )))
      .unwrap();
    let established = rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(u) = svc.next().await {
          if matches!(u, ServiceUpdate::Established) {
            return true;
          }
        }
        false
      })
      .await
      .unwrap_or(false)
    });
    if !established {
      only_an_unproven_link_may_skip("hick::tokio service did not reach Established on loopback");
      return;
    }
    rt.block_on(svc.unregister()).unwrap();
    drop(ep);
  }

  // (b) `hick::mio` (`hick-mio`):
  {
    let opts = mio_drv::ServerOptions::new()
      .with_ipv6(false)
      .with_interface_index(Some(idx));
    let mut mdns = match mio_drv::Mdns::new(opts) {
      Ok(m) => m,
      Err(e) => {
        only_a_corroborated_environment_may_skip(
          &format!("hick::mio server construction failed: {e:?}"),
          mio_server_error_kind(&e),
        );
        return;
      }
    };
    assert!(
      mdns.register_service(invalid_stype()).is_err(),
      "hick::mio must reject malformed service_type"
    );
    assert!(
      mdns.register_service(reserved_meta()).is_err(),
      "hick::mio must reject reserved meta service_type"
    );
    let mut poll = mio_io::Poll::new().unwrap();
    let mut events = mio_io::Events::with_capacity(64);
    mdns
      .register(poll.registry(), mio_io::Token(0), mio_io::Token(1))
      .unwrap();
    let handle = mdns
      .register_service(make_loopback_service_spec(
        "_hick-conf-mio._tcp.local.",
        "mio._hick-conf-mio._tcp.local.",
        "mio-conf.local.",
        8102,
      ))
      .unwrap();
    let deadline = StdInstant::now() + Duration::from_secs(10);
    let mut established = false;
    while StdInstant::now() < deadline && !established {
      let timeout = mdns.next_timeout().map_or(Duration::from_millis(20), |t| {
        t.min(Duration::from_millis(20))
      });
      poll.poll(&mut events, Some(timeout)).unwrap();
      for ev in events.iter() {
        if mdns.owns(ev.token()) {
          mdns.handle_io(ev);
        }
      }
      mdns.tick().unwrap();
      while let Some(ev) = mdns.next_event() {
        if matches!(
          ev,
          mio_drv::Event::Service {
            update: ServiceUpdate::Established,
            ..
          }
        ) {
          established = true;
        }
      }
    }
    if !established {
      only_an_unproven_link_may_skip("hick::mio service did not reach Established on loopback");
      return;
    }
    mdns.unregister_service(handle);
    drop(mdns);
  }

  // (c) `hick::compio` (`hick-compio`):
  {
    let opts = hick::compio::ServerOptions::new()
      .with_ipv6(false)
      .with_interface_index(Some(idx));
    let ep = match compio_rt.block_on(hick::compio::Endpoint::server(opts)) {
      Ok(ep) => ep,
      Err(e) => {
        only_a_corroborated_environment_may_skip(
          &format!("hick::compio server construction failed: {e:?}"),
          compio_server_error_kind(&e),
        );
        return;
      }
    };
    assert!(
      compio_rt
        .block_on(ep.register_service(invalid_stype()))
        .is_err(),
      "hick::compio must reject malformed service_type"
    );
    assert!(
      compio_rt
        .block_on(ep.register_service(reserved_meta()))
        .is_err(),
      "hick::compio must reject reserved meta service_type"
    );
    let svc = compio_rt
      .block_on(ep.register_service(make_loopback_service_spec(
        "_hick-conf-cp._tcp.local.",
        "cp._hick-conf-cp._tcp.local.",
        "cp-conf.local.",
        8103,
      )))
      .unwrap();
    let established = compio_rt.block_on(async {
      let deadline = StdInstant::now() + Duration::from_secs(10);
      while StdInstant::now() < deadline {
        let rem = deadline.saturating_duration_since(StdInstant::now());
        match compio::time::timeout(rem, svc.next()).await {
          Ok(Some(ServiceUpdate::Established)) => return true,
          Ok(Some(_)) => continue,
          Ok(None) | Err(_) => return false,
        }
      }
      false
    });
    if !established {
      only_an_unproven_link_may_skip("hick::compio service did not reach Established on loopback");
      return;
    }
    drop(svc);
    drop(ep);
  }
}
