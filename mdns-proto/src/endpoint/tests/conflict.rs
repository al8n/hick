use super::*;

/// An RFC 6762 §8.1 rename is COMPLETE when `handle_service_timeout` returns:
/// the service holds the new name and so does its route.
///
/// The two used to be updated by different parties — the `Service` renamed
/// itself, emitted `Renamed`, and a driver then offered the name to the route
/// table — so between those two calls the router was matching datagrams against
/// a name nothing was probing for. Now the name is chosen and mirrored in one
/// borrow, and `ServiceUpdate::Renamed` is a notification of a fact that is
/// already true everywhere.
#[test]
fn a_conflict_rename_updates_the_route_in_the_same_borrow() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("WebServer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("server.local.").unwrap();
  let handle = register_probing_successor(
    &mut e,
    &instance,
    &target,
    80,
    Ipv4Addr::new(10, 0, 0, 1),
    now,
  );

  // §8.1's window opens only once a probe has actually reached a link.
  let probed_at = probe_once_confirmed(&mut e, handle, now);
  let mut buf = std::vec![0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 9999, &target);
  assert_eq!(
    deliver_to_service(&mut e, handle, &buf[..n], probed_at),
    1,
    "precondition: an existing owner's authoritative SRV reaches the service"
  );

  // The timeout that spends the defeat is the rename.
  e.handle_service_timeout(handle, probed_at).unwrap();
  let renamed = e.service(handle).unwrap().name().clone();
  assert_ne!(
    renamed.as_str(),
    instance.as_str(),
    "a §8.1 defeat must give the name up"
  );
  let routed = e
    .services
    .iter()
    .find(|(_, route)| route.handle() == handle)
    .map(|(_, route)| route.name().clone())
    .expect("the route outlives the rename");
  assert_eq!(
    routed.as_str(),
    renamed.as_str(),
    "the route table carries the new name already — there is no second call to \
     make and no window in which the two disagree"
  );
  assert!(
    drain_updates(&mut e, handle)
      .iter()
      .any(|u| matches!(u, ServiceUpdate::Renamed(r) if r.new_name().as_str() == renamed.as_str())),
    "and the caller is TOLD, with the name that was actually taken"
  );
}

/// A rename never lands on a name this endpoint already holds.
///
/// It used to choose blind and let the route table refuse, and every driver
/// carried the same reconciliation for that refusal. The names in use are read
/// in the same call that picks the name now, so the collision has no state that
/// can reach it: the rename simply steps over the taken suffix.
#[test]
fn a_rename_steps_over_a_name_the_endpoint_already_holds() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("WebServer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("server.local.").unwrap();
  let handle = register_probing_successor(
    &mut e,
    &instance,
    &target,
    80,
    Ipv4Addr::new(10, 0, 0, 1),
    now,
  );
  // The suffix a first rename would reach for is already taken by a sibling.
  let taken = Name::try_from_str("WebServer-1._ipp._tcp.local.").unwrap();
  // Same host name means the same address set — two live routes may share a
  // host but may not disagree about what it publishes.
  let sibling =
    register_probing_successor(&mut e, &taken, &target, 81, Ipv4Addr::new(10, 0, 0, 1), now);

  let probed_at = probe_once_confirmed(&mut e, handle, now);
  let mut buf = std::vec![0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 9999, &target);
  assert_eq!(
    deliver_to_service(&mut e, handle, &buf[..n], probed_at),
    1,
    "precondition: the defence reaches the service being renamed"
  );
  e.handle_service_timeout(handle, probed_at).unwrap();

  let renamed = e.service(handle).unwrap().name().clone();
  assert_ne!(
    renamed.as_str(),
    taken.as_str(),
    "the rename must not claim a name another live route holds"
  );
  assert_ne!(
    renamed.as_str(),
    instance.as_str(),
    "…and it must still give up the contested one"
  );
  assert_eq!(
    e.service(sibling).unwrap().name().as_str(),
    taken.as_str(),
    "the sibling keeps the name it registered"
  );
  // One name per route, still, and both routes name what their service does.
  for (_, route) in e.services.iter() {
    assert_eq!(
      route.name().as_str(),
      route.proto.name().as_str(),
      "every route must name what its own service is probing for"
    );
  }
}

// ── authority-section HostConflict vs ProbeConflict routing ────

/// A probe authority record matching the instance name must route as
/// ProbeProposal — the peer is PROBING, so RFC 6762 §8.2's tiebreak is what
/// governs it, and its input is that query's whole Authority Section.
/// `ProbeConflict` is now responses only.
#[test]
fn authority_instance_name_routes_as_probe_proposal() {
  use core::net::SocketAddr;

  let (mut e, expected_handle) = build_endpoint_with_printer();
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  let mut buf = [0u8; 512];
  let n = build_probe_srv_authority(&mut buf, "Printer._ipp._tcp.local.");
  let data = &buf[..n];

  // A probe routes TWO things to the owner of the name, and both are §8.1's:
  // the QUESTION it must defend the name by answering, and the §8.2 PROPOSAL
  // its Authority Section makes. The question is routed first (Question Section
  // precedes Authority), so this scans rather than taking the head.
  let proposal_handle = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .filter_map(|ev| match ev.expect("expected Ok") {
    TestRoute::ToService(ts) if ts.event().is_probe_proposal() => Some(ts.handle()),
    _ => None,
  })
  .next();
  assert_eq!(
    proposal_handle,
    Some(expected_handle),
    "an instance-name authority record on a probe must route as a ProbeProposal to that service"
  );
}

/// the SAME probe-shaped authority record that triggers a
/// ProbeConflict from port 5353 (see
/// `authority_instance_name_routes_as_probe_proposal`) must NOT route as any
/// conflict when it arrives from an EPHEMERAL source port. Authority records
/// are tentative-probe claims trusted only from a real mDNS peer (port 5353);
/// an off-path / forged ephemeral-port packet must not force our rename.
#[test]
fn ephemeral_port_authority_record_does_not_trigger_conflict() {
  use core::net::SocketAddr;

  let (mut e, _handle) = build_endpoint_with_printer();
  // Only the source PORT differs from the positive-control test.
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 40000));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  let mut buf = [0u8; 512];
  let n = build_probe_srv_authority(&mut buf, "Printer._ipp._tcp.local.");
  let data = &buf[..n];

  let events = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter();
  for ev in events {
    let ev = ev.expect("expected Ok");
    if let TestRoute::ToService(ts) = ev {
      assert!(
        !ts.event().is_probe_conflict() && !ts.event().is_host_conflict(),
        "ephemeral-port authority record must not route as a conflict, got {:?}",
        ts.event()
      );
    }
  }
}

/// A probe authority record matching only the host name must route as
/// HostConflict — NOT as ProbeConflict. Service must NOT auto-rename.
#[test]
fn authority_host_name_routes_as_host_conflict() {
  use core::net::SocketAddr;

  let (mut e, expected_handle) = build_endpoint_with_printer();
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  let mut buf = [0u8; 512];
  let n = build_probe_authority_for_host(&mut buf, "printer-host.local.");
  let data = &buf[..n];

  let mut events = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter();
  let ev = events
    .next()
    .expect("expected at least one routing event")
    .expect("expected Ok");

  match ev {
    TestRoute::ToService(ts) => {
      assert_eq!(ts.handle(), expected_handle);
      assert!(
        ts.event().is_host_conflict(),
        "expected HostConflict for a host-name authority record, got {:?}",
        ts.event()
      );
    }
    other => panic!(
      "expected TestRoute::ToService(HostConflict), got {:?}",
      other
    ),
  }
}

/// a non-address record (TXT) owned by the HOST name must NOT
/// surface HostConflict — a host claims A/AAAA, so only those rtypes are a
/// host-name conflict. (The A-record positive control is
/// `authority_host_name_routes_as_host_conflict`.)
#[test]
fn txt_owned_by_host_name_does_not_route_host_conflict() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, _handle) = build_endpoint_with_printer();
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  // Probe-shaped packet: a TXT record (not A/AAAA) owned by the host name.
  let mut buf = [0u8; 512];
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let hdr = Header::new(); // opcode 0 == Query (QR=0 probe)
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_txt_authority(&host, 120, [b"k=v".as_slice()])
    .unwrap();
  let n = b.finish().unwrap();

  let events = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter();
  for ev in events {
    if let Ok(TestRoute::ToService(ts)) = ev {
      assert!(
        !ts.event().is_host_conflict() && !ts.event().is_probe_conflict(),
        "a TXT owned by the host name must not route a conflict, got {:?}",
        ts.event()
      );
    }
  }
}

/// a conflicting SRV for our instance name carried ONLY in the
/// ADDITIONAL section of a QR=1 response must still route a ProbeConflict —
/// DNS-SD responders place SRV/TXT there, so missing it would let a duplicate
/// name survive.
#[test]
fn additional_section_srv_for_instance_routes_probe_conflict() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  // Build the SRV as an ANSWER, then relocate it to the ADDITIONAL section by
  // rewriting the header counts (ANCOUNT 1->0, ARCOUNT 0->1) — identical
  // record bytes, different section (the builder has no push_*_additional).
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  let target = Name::try_from_str("other-host.local.").unwrap();
  b.push_srv_answer(&inst, 120, 0, 0, 8080, &target, false)
    .unwrap();
  let n = b.finish().unwrap();
  buf[7] = 0; // ANCOUNT = 0
  buf[11] = 1; // ARCOUNT = 1

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw_conflict = route_events(&mut e, StdInstant::now(),
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
      .filter_map(Result::ok)
      .any(|ev| {
        matches!(ev, TestRoute::ToService(ts) if ts.handle() == expected && ts.event().is_probe_conflict())
      });
  assert!(
    saw_conflict,
    "an SRV for our instance name in the ADDITIONAL section must route a ProbeConflict"
  );
}

/// an additional SRV that matches BOTH our service (conflict) and
/// multiple active queries must emit EXACTLY ONE ProbeConflict plus a ToQuery
/// per query — not replay the conflict after each query event (the cursor
/// phase-ambiguity bug).
#[test]
fn additional_conflict_not_replayed_across_query_events() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let (mut e, _h) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let now = StdInstant::now();
  // Two active queries for the instance name (ANY accepts the SRV).
  let _q1 = e
    .try_start_query(QuerySpec::new(inst.clone(), ResourceType::Any), now)
    .unwrap();
  let _q2 = e
    .try_start_query(QuerySpec::new(inst.clone(), ResourceType::Any), now)
    .unwrap();

  // QR=1 SRV for the instance, relocated from ANSWER to ADDITIONAL.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  let target = Name::try_from_str("other-host.local.").unwrap();
  b.push_srv_answer(&inst, 120, 0, 0, 8080, &target, false)
    .unwrap();
  let n = b.finish().unwrap();
  buf[7] = 0; // ANCOUNT = 0
  buf[11] = 1; // ARCOUNT = 1

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let mut conflicts = 0usize;
  let mut to_query = 0usize;
  for ev in route_events(
    &mut e,
    now,
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  {
    match ev.unwrap() {
      TestRoute::ToService(ts) if ts.event().is_probe_conflict() => conflicts += 1,
      TestRoute::ToQuery(_) => to_query += 1,
      _ => {}
    }
  }
  assert_eq!(
    conflicts, 1,
    "the conflict must fire exactly once, not replay per query"
  );
  assert_eq!(
    to_query, 2,
    "both active queries must receive the additional SRV"
  );
}

/// a conflict is only routed for the same-class (IN) RRset. An SRV
/// for our instance name with class ANY (or any non-IN class) must NOT route
/// a ProbeConflict — exercised through the shared next_service_conflict gate.
#[test]
fn non_in_class_record_does_not_route_conflict() {
  use core::net::SocketAddr;

  let (mut e, _h) = build_endpoint_with_printer();

  // Hand-crafted QR=1 SRV answer for "Printer._ipp._tcp.local." with CLASS
  // ANY (0x00FF) instead of IN — same name/rtype, wrong class.
  let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
  msg.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]); // QR=1, an=1
  msg.extend_from_slice(&[
    7, b'P', b'r', b'i', b'n', b't', b'e', b'r', 4, b'_', b'i', b'p', b'p', 4, b'_', b't', b'c',
    b'p', 5, b'l', b'o', b'c', b'a', b'l', 0,
  ]);
  msg.extend_from_slice(&33u16.to_be_bytes()); // TYPE SRV
  msg.extend_from_slice(&255u16.to_be_bytes()); // CLASS ANY (not IN)
  msg.extend_from_slice(&120u32.to_be_bytes()); // TTL
  msg.extend_from_slice(&15u16.to_be_bytes()); // RDLENGTH
  msg.extend_from_slice(&[0, 0, 0, 0, 0x1F, 0x90]); // priority/weight/port
  msg.extend_from_slice(&[1, b'x', 5, b'l', b'o', b'c', b'a', b'l', 0]); // target x.local.

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  for ev in route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &msg, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  {
    if let Ok(TestRoute::ToService(ts)) = ev {
      assert!(
        !ts.event().is_probe_conflict() && !ts.event().is_host_conflict(),
        "a non-IN-class record must not route a conflict, got {:?}",
        ts.event()
      );
    }
  }
}

// ── self-packet guard suppresses loopback routing ────────────

/// Multicast loopback returns our own probes/announcements to us with
/// `src.ip() == local_ip` (the interface we sent from).  `Endpoint::handle`
/// must drop these datagrams entirely: no ProbeConflict, no HostConflict,
/// no Question, no KnownAnswer, no cache writes.  Without this guard a
/// service can rename itself because of its own probe.
///
/// Control half of the test: a probe with the same payload but a foreign
/// source IP must still produce a ProbeConflict, proving the test is
/// asserting against the source-equality guard and not some unrelated
/// suppression.
#[test]
fn self_packet_does_not_route_as_probe_conflict() {
  use core::net::SocketAddr;

  let (mut e, _expected_handle) = build_endpoint_with_printer();
  let local_ip: core::net::IpAddr = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  // Build a probe-shaped packet (authority section carries an A record for
  // the instance host) that would normally trigger ProbeConflict.
  let mut buf = [0u8; 512];
  let n = build_probe_srv_authority(&mut buf, "Printer._ipp._tcp.local.");
  let data = &buf[..n];
  let now = StdInstant::now();

  // (1) Self-packet: the caller (driver) flags self-loopback via
  // `caller_is_self = true`; handle() must then yield zero routing events.
  let self_src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 10), 5353));
  let mut self_events = route_events(
    &mut e,
    now,
    Received::new(self_src, data, Provenance::OwnEcho).with_local_ip(local_ip),
  )
  .into_iter();
  assert!(
    self_events.next().is_none(),
    "self-packet (caller_is_self = true) must yield zero routing events"
  );

  // (2) Control: the same payload from a peer with `caller_is_self = false`
  // MUST still emit ProbeConflict — proves suppression is driven by the
  // flag, not a broken routing path.
  let peer_src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  // The probe's own §8.1 question routes ahead of its §8.2 proposal, so scan.
  let saw_proposal = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(peer_src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| match ev.expect("control: routing event must be Ok") {
    TestRoute::ToService(ts) => ts.event().is_probe_proposal(),
    _ => false,
  });
  assert!(
    saw_proposal,
    "control: foreign-source probe must still emit ProbeProposal"
  );
}

/// A TTL=0 authority-section record must NOT emit ProbeConflict /
/// HostConflict — same goodbye semantics as in the answer
/// section.
#[test]
fn authority_ttl_zero_does_not_emit_conflict_events() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let recs = ServiceRecords::new(st, inst.clone(), host.clone(), 631, 120);
  let now = StdInstant::now();
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Build a probe-shaped QR=0 packet with a TTL=0 A authority
  // record for the registered HOST name.  Under normal TTL this
  // would route as HostConflict.
  let mut buf = [0u8; 512];
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, hdr).unwrap();
  b.push_a_authority(&host, 0, Ipv4Addr::new(192, 168, 1, 99))
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = e
    .handle(
      now,
      Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .map(Result::unwrap)
    .collect();
  assert!(
    events.is_empty(),
    "TTL=0 authority record (host) must not emit HostConflict; got {events:?}"
  );

  // Same packet but the authority targets the INSTANCE name (would
  // normally route as ProbeConflict).
  let mut buf2 = [0u8; 512];
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf2, hdr).unwrap();
  b.push_a_authority(&inst, 0, Ipv4Addr::new(192, 168, 1, 99))
    .unwrap();
  let n = b.finish().unwrap();
  let events: std::vec::Vec<_> = e
    .handle(
      now,
      Received::new(src, &buf2[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .map(Result::unwrap)
    .collect();
  assert!(
    events.is_empty(),
    "TTL=0 authority record (instance) must not emit ProbeConflict; got {events:?}"
  );
}

// ── QR=1 answer-section records trigger probe-time conflict ─

/// RFC 6762 §8.1 — a probing host MUST treat any RESPONSE message
/// claiming one of its tentative names as a conflict event.  Test
/// that a QR=1 packet with an A answer record owned by our
/// instance/host fires ProbeConflict / HostConflict respectively.
#[test]
fn qr1_answer_for_instance_name_emits_probe_conflict() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("Alpha._http._tcp.local.").unwrap();
  let host = Name::try_from_str("alpha.local.").unwrap();
  let recs = ServiceRecords::new(st, inst.clone(), host.clone(), 80, 120);
  let now = StdInstant::now();
  let _handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // RESPONSE (QR=1) with an SRV answer for our instance name (the instance's
  // unique RRset; ProbeConflict is gated to SRV/TXT).
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  let srv_target = Name::try_from_str("other-host.local.").unwrap();
  b.push_srv_answer(&inst, 120, 0, 0, 8080, &srv_target, false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  let has_probe_conflict = events
    .iter()
    .any(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_probe_conflict()));
  assert!(
    has_probe_conflict,
    "QR=1 answer claiming our instance name must emit ProbeConflict; got {events:?}"
  );
}

/// Parallel test for host-name match → HostConflict.
#[test]
fn qr1_answer_for_host_name_emits_host_conflict() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("Alpha._http._tcp.local.").unwrap();
  let host = Name::try_from_str("alpha.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host.clone(), 80, 120);
  // The host must OWN an A RRset for a peer's A at that name to conflict with
  // it — §9 compares the same name AND rrtype.
  recs.add_a(Ipv4Addr::new(10, 0, 0, 1));
  let now = StdInstant::now();
  let _handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  let has_host_conflict = events
    .iter()
    .any(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_host_conflict()));
  assert!(
    has_host_conflict,
    "QR=1 answer claiming our host name must emit HostConflict; got {events:?}"
  );
}

// ── authority-section host fan-out ───────────────────────────

/// Multiple services can legitimately share a host name.  An authority
/// record (peer probe) claiming that host MUST surface HostConflict
/// to every service sharing it — not just the first by slab order.
/// Previously the authority loop returned on the first match and
/// advanced authority_idx, so additional services kept advertising the
/// conflicted host with no signal.
#[test]
fn authority_host_conflict_fans_out_to_all_same_host_services() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let now = StdInstant::now();

  // Three services with DIFFERENT instance names but the SAME host.
  let mut handles = std::vec::Vec::new();
  for inst_label in ["A", "B", "C"] {
    let inst_str = std::format!("{inst_label}._ipp._tcp.local.");
    let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str(&inst_str).unwrap();
    let mut recs = ServiceRecords::new(st, inst, host.clone(), 631, 120);
    // All three share the host AND its address set — the only way the
    // registration invariant lets them share a host name, and what makes each
    // of them an owner of the A RRset a peer's probe contends for.
    recs.add_a(Ipv4Addr::new(192, 168, 1, 5));
    let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
    handles.push(h);
  }

  // Probe-shaped authority record claiming the shared host.
  let mut buf = [0u8; 512];
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, hdr).unwrap();
  b.push_a_authority(&host, 120, Ipv4Addr::new(192, 168, 1, 99))
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  // Every registered service must receive HostConflict.
  let conflict_handles: std::vec::Vec<_> = events
    .iter()
    .filter_map(|ev| match ev {
      TestRoute::ToService(ts) if ts.event().is_host_conflict() => Some(ts.handle()),
      _ => None,
    })
    .collect();

  for h in &handles {
    assert!(
      conflict_handles.contains(h),
      "service {h:?} must receive HostConflict for shared host; \
         got handles {conflict_handles:?}"
    );
  }
  assert_eq!(
    conflict_handles.len(),
    3,
    "exactly three HostConflict events expected (one per service); \
       got {conflict_handles:?}"
  );
}

/// Regression: with INDEPENDENT items, an UNENCODABLE current-name
/// goodbye (too large for the driver scratch) cannot starve the renamed-away
/// old-name goodbye. The detached old-name item is scheduled on its own, so the
/// pump emits it despite the route item being unencodable, and the route is
/// still force-freed at its own ceiling. The old dual-part design (shared
/// schedule + single final-attempt) dropped the old name in exactly this case.
#[test]
fn independent_items_unencodable_current_does_not_starve_rename() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let cur_name = Name::try_from_str("Cur._ipp._tcp.local.").unwrap();

  // CURRENT name with a big TXT → its goodbye will NOT fit a small scratch.
  let mut cur_recs = ServiceRecords::new(stype.clone(), cur_name.clone(), host.clone(), 631, 120);
  for _ in 0..4 {
    cur_recs.add_txt_segment(std::vec![b'x'; 240]);
  }
  let h = ep
    .try_register_service(ServiceSpec::new(cur_recs.clone()), now)
    .unwrap();

  // OLD (renamed-away) name, instance-only and small → fits a small scratch.
  let old_records = ServiceRecords::new(stype, old_name.clone(), host, 631, 120);
  let old_owned = crate::service::EmittedRecords::new(
    true,
    true,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  // The rename happened first → its old-name goodbye is its own detached item;
  // the teardown then begins the route-attached (huge current) withdrawal.
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
    ),
    now,
    false,
  );
  let snap = crate::service::WithdrawalSnapshot::announced(
    cur_recs,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      std::vec::Vec::new(),
      std::vec::Vec::new(),
    ),
  );
  ep.begin_withdrawal(h, snap, now);

  // Two independent items: a route-attached (huge current) + a detached (old).
  assert!(
    ep.route_withdrawal_owed(h).is_some(),
    "the current name is a route-attached item"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
    "the renamed-away old name is a detached item owing a full budget"
  );

  // A scratch too small for the current goodbye but big enough for the old one.
  let mut small = std::vec![0u8; 300];
  let round = ep
    .poll_withdrawal_transmit(now, &mut small)
    .expect("the small old-name goodbye is emitted even though the current is unencodable");
  let (len, tok) = (round.len(), round.token());
  let reader = crate::wire::MessageReader::try_parse(small.get(..len).unwrap()).unwrap();
  let saw_old = reader
    .answers()
    .any(|r| r.rtype() == crate::wire::ResourceType::Srv && names_match(&old_name, &r.name()));
  assert!(
    saw_old,
    "the renamed-away old name is withdrawn — NOT starved by the unencodable current"
  );
  assert_ne!(
    Some(tok),
    ep.route_withdrawal_token(h),
    "the emitted item is the detached old-name item, not the unencodable route item"
  );

  // The route is held while its withdrawal is in flight (not freed yet).
  let mut done = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    !done.contains(&h),
    "the route is held while its withdrawal item is still in flight"
  );

  // Past the ceiling: the route item's goodbye stays unencodable, so its final
  // ceiling attempt cannot encode but still force-completes the item; the
  // detached item reaches its own ceiling too. Both terminate; the route frees.
  let past = now
    .checked_add_duration(super::super::WITHDRAWAL_CEILING + core::time::Duration::from_millis(1))
    .unwrap();
  let mut guard = 0;
  while ep.poll_withdrawal_transmit(past, &mut small).is_some() {
    guard += 1;
    assert!(
      guard < 16,
      "the past-ceiling pump must terminate (each item's final attempt fires once)"
    );
  }
  let mut done2 = std::vec::Vec::new();
  ep.drain_completed_withdrawals(past, &mut done2);
  assert!(
    done2.contains(&h),
    "the route is force-freed at its ceiling even though the current goodbye never encoded"
  );
}

/// Regression: an auto-rename onto a name held only by an in-flight
/// DETACHED withdrawal must NOT be rejected — the drivers treat a rename error
/// as fatal and would move the service into withdrawal (kill it). The reclaim
/// cancels the detached goodbye and the rename succeeds.
#[test]
fn rename_onto_a_detached_name_cancels_it_not_kills_the_service() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let target = Name::try_from_str("Target._ipp._tcp.local.").unwrap();

  // A live service that will auto-rename onto `target`.
  let s_recs = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("S._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  let s = ep
    .try_register_service(ServiceSpec::new(s_recs), now)
    .unwrap();

  // A second service whose teardown-during-rename leaves a DETACHED item owning
  // `target` — the name S is about to rename onto.
  let c2_recs = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("C2._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  let h2 = ep
    .try_register_service(ServiceSpec::new(c2_recs.clone()), now)
    .unwrap();
  let target_records = ServiceRecords::new(stype, target.clone(), host, 633, 120);
  let target_owned = crate::service::EmittedRecords::new(
    true,
    true,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  // C2's rename enqueued a DETACHED item owning `target`; its teardown then
  // began a current-only withdrawal (owns nothing here).
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      target_records,
      on_both(target_owned, std::vec::Vec::new(), std::vec::Vec::new()),
    ),
    now,
    false,
  );
  let snap2 = crate::service::WithdrawalSnapshot::announced(
    c2_recs,
    on_both(
      crate::service::EmittedRecords::new(
        false,
        false,
        false,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      std::vec::Vec::new(),
      std::vec::Vec::new(),
    ),
  );
  ep.begin_withdrawal(h2, snap2, now);
  assert!(
    ep.detached_withdrawal_owed_for(&target).is_some(),
    "a detached item owns `target`"
  );

  // S auto-renames onto `target`: the endpoint must NOT reject (the driver would
  // treat that as fatal —). The rename succeeds + applies.
  assert!(
    ep.rename_service_for_test(s, target.clone()),
    "an auto-rename onto a detached-reserved name succeeds (not rejected)"
  );
  // The rename only RESERVES `target`; it does NOT cancel the detached goodbye —
  // S still probes before advertising and may rename/conflict away again before
  // announcing, in which case the old records must still be retracted.
  assert!(
    ep.detached_withdrawal_owed_for(&target).is_some(),
    "the rename must NOT cancel the goodbye — it survives until S advertises `target`"
  );
  // When S CONFIRMS advertising its instance records under `target`,
  // cancel-on-announce drops the goodbye so no late TTL=0 send can flush S.
  ep.note_service_announced_for_test(s, true, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&target).is_none(),
    "the detached goodbye is cancelled once S advertises the reclaimed name"
  );
}

/// R10 finding 1: an existing owner's RESPONSE at our instance name routes a
/// `ProbeConflict` whatever its type.
///
/// RFC 6762 §8.1 makes a probing host defer to "any conflicting Multicast DNS
/// response" for a name it is probing, and the name is asked about as type ANY.
/// Screening the route down to SRV/TXT dropped an existing owner's A, AAAA or
/// NSEC on the floor and let this service announce over it.
///
/// The narrow SRV/TXT rule is §9's, and `Service` applies it there itself — this
/// is only about what the ROUTER, which cannot see lifecycle state, delivers.
#[test]
fn a_response_of_any_type_at_our_instance_name_routes_a_conflict() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&inst, 120, Ipv4Addr::new(10, 0, 0, 7), true)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw = route_events(&mut e, StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .filter_map(Result::ok)
    .any(|ev| {
      matches!(ev, TestRoute::ToService(ts) if ts.handle() == expected && ts.event().is_probe_conflict())
    });
  assert!(
    saw,
    "an A record at our INSTANCE name on a response is a peer claiming a name \
     we are probing — §8.1 must see it"
  );
}

/// R10 finding 1: widening the instance route must not steal the HOST route.
///
/// The instance test no longer screens by rtype, so if a service's instance and
/// host names were ever the same name, testing it first would swallow an A/AAAA
/// the host rule owns and turn a `HostConflict` into a `ProbeConflict`. The host
/// rule is therefore tested FIRST, and this pins that ordering for the ordinary
/// case where the two names differ.
#[test]
fn a_host_address_response_still_routes_a_host_conflict() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, expected) = build_endpoint_with_printer();
  let host = Name::try_from_str("printer-host.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 8), true)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw = route_events(&mut e, StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .filter_map(Result::ok)
    .any(|ev| {
      matches!(ev, TestRoute::ToService(ts) if ts.handle() == expected && ts.event().is_host_conflict())
    });
  assert!(
    saw,
    "an A at the HOST name is still a HostConflict — widening the instance rule \
     must not take it"
  );
}

/// R10 finding 5: an Authority Section with no matching QUESTION is not a
/// proposal, so no `ProbeProposal` is routed.
///
/// §8.2 reads the proposal off "the Authority Section of *that query*". A
/// QDCOUNT=0 packet asks nothing, so its authority records answer nothing —
/// admitting them let any peer impose a one-second §8.2 deferral on demand.
#[test]
fn an_authority_section_with_no_question_routes_no_proposal() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, _expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let target = Name::try_from_str("other-host.local.").unwrap();
  b.push_srv_authority(&inst, 120, 0, 0, 8080, &target)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .filter_map(Result::ok)
  .any(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_probe_proposal()));
  assert!(
    !saw,
    "a QR=0 packet that asks no question proposes nothing, however its \
     Authority Section is filled"
  );
}

/// The same rule at the rename enforcement point: an auto-rename may not land on
/// a name a different live route already owns, whichever way that name is spelled.
#[test]
fn the_rename_duplicate_guard_sees_through_a_trailing_root_dot() {
  let mut e = build_endpoint();
  register_with_addrs(&mut e, "A._ipp._tcp.local.", "h.local.", &[]).unwrap();
  let b = register_with_addrs(&mut e, "B._ipp._tcp.local.", "h.local.", &[]).unwrap();
  assert!(
    !e.rename_service_for_test(b, Name::try_from_str("A._ipp._tcp.local").unwrap()),
    "renaming onto the same owner under a different spelling must be rejected"
  );
}

/// The fan-out half of the same rule, which must land with the registration
/// half: a route that publishes no record of the record's RRtype at its host
/// name is not a party to that RRset, so no `HostConflict` is routed to it.
///
/// Relaxing registration alone would admit the mixed-family pair above and then
/// let the fan-out — which read an ABSENT RRtype as differing — raise a terminal
/// `HostConflict` on the IPv4-only sibling the moment the IPv6-only one
/// announced, over an address it never published.
#[test]
fn a_host_conflict_is_routed_only_to_routes_publishing_that_rrtype() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let v4 = Ipv4Addr::new(192, 168, 1, 5);
  let v6 = core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
  let v4_only =
    register_with_addr_sets(&mut e, "A._ipp._tcp.local.", "h.local.", &[v4], &[]).unwrap();
  let v6_only =
    register_with_addr_sets(&mut e, "B._ipp._tcp.local.", "h.local.", &[], &[v6]).unwrap();

  // The IPv6-only sibling's own announcement: a QR=1 AAAA at the shared host.
  let host = Name::try_from_str("h.local.").unwrap();
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_aaaa_answer(&host, 120, v6, true).unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let conflicted: std::vec::Vec<_> = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::NotFromUs),
  )
  .into_iter()
  .filter_map(Result::ok)
  .filter_map(|ev| match ev {
    TestRoute::ToService(ts) if ts.event().is_host_conflict() => Some(ts.handle()),
    _ => None,
  })
  .collect();
  assert!(
    !conflicted.contains(&v4_only),
    "the IPv4-only route publishes no AAAA at this host name, so this record is \
     not its RRset; got {conflicted:?}"
  );
  assert!(
    conflicted.contains(&v6_only),
    "the route that DOES own the AAAA RRset still receives it — the gate is \
     ownership, not family; got {conflicted:?}"
  );
}

/// The same gate on the QR=0 authority path (`next_host_conflict`), which a
/// peer's probe for the shared host name takes.
#[test]
fn a_probe_host_conflict_is_routed_only_to_routes_publishing_that_rrtype() {
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let v6 = core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
  let v4_only = register_with_addr_sets(
    &mut e,
    "A._ipp._tcp.local.",
    "h.local.",
    &[Ipv4Addr::new(192, 168, 1, 5)],
    &[],
  )
  .unwrap();
  let v6_only =
    register_with_addr_sets(&mut e, "B._ipp._tcp.local.", "h.local.", &[], &[v6]).unwrap();

  // A peer probing for the shared host with an A record it proposes to use.
  let mut buf = [0u8; 512];
  let n = build_probe_authority_for_host(&mut buf, "h.local.");
  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let conflicted: std::vec::Vec<_> = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::NotFromUs),
  )
  .into_iter()
  .filter_map(Result::ok)
  .filter_map(|ev| match ev {
    TestRoute::ToService(ts) if ts.event().is_host_conflict() => Some(ts.handle()),
    _ => None,
  })
  .collect();
  assert_eq!(
    conflicted,
    std::vec![v4_only],
    "only the route that owns an A RRset at this host name is a party to the \
     peer's A; the IPv6-only route ({v6_only:?}) is not"
  );
}

/// One datagram defending one name is ONE conflict, however many records carry
/// it — and a record the receiver reads as IDENTICAL is no conflict at all, so
/// it must not spend the datagram's one count and leave the differing record
/// behind it uncounted.
///
/// This is why the dedupe is spent AFTER classification rather than at the
/// router's emission point: there, the identical A and the differing A are
/// indistinguishable.
#[test]
fn an_identical_then_differing_address_at_one_host_counts_once() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let ours = Ipv4Addr::new(192, 168, 1, 5);
  let (_h, at) = flood_victim(&mut e, "Printer._ipp._tcp.local.", "h.local.", ours, now);
  assert_eq!(e.flood_for_test().counted(), 0, "nothing yet");

  let host = Name::try_from_str("h.local.").unwrap();
  let mut buf = std::vec![0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let n = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    // The address we publish ourselves — §9 says identical rdata is never a
    // conflict — followed by one that differs.
    b.push_a_answer(&host, 120, ours, true).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(192, 168, 1, 200), true)
      .unwrap();
    b.finish().unwrap()
  };
  deliver_to_service_any(&mut e, &buf[..n], at);
  assert_eq!(
    e.flood_for_test().counted(),
    1,
    "one datagram, one contested host name, one conflict"
  );
}

/// …and two DIFFERENT contested names in one datagram are two conflicts. The key
/// is `(datagram, owner name)`, not the datagram alone.
#[test]
fn two_contested_host_names_in_one_datagram_count_twice() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let (_a, at) = flood_victim(
    &mut e,
    "A._ipp._tcp.local.",
    "ha.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  let (_b, at_b) = flood_victim(
    &mut e,
    "B._ipp._tcp.local.",
    "hb.local.",
    Ipv4Addr::new(192, 168, 1, 6),
    at,
  );

  let ha = Name::try_from_str("ha.local.").unwrap();
  let hb = Name::try_from_str("hb.local.").unwrap();
  let mut buf = std::vec![0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let n = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&ha, 120, Ipv4Addr::new(10, 0, 0, 1), true)
      .unwrap();
    b.push_a_answer(&hb, 120, Ipv4Addr::new(10, 0, 0, 2), true)
      .unwrap();
    b.finish().unwrap()
  };
  deliver_to_service_any(&mut e, &buf[..n], at_b);
  assert_eq!(
    e.flood_for_test().counted(),
    2,
    "two contested host names are two conflicts, in one datagram or in fifty"
  );
}

/// Two services sharing ONE host name see one arriving address as two events,
/// and the endpoint counts it once. That is what makes the count the HOST's
/// rather than the fan-out's — and it is exactly the aggregation a per-record-set
/// counter could not do in either direction.
#[test]
fn one_address_at_a_shared_host_name_counts_once_however_many_services_hold_it() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let shared = Ipv4Addr::new(192, 168, 1, 5);
  let (_a, at) = flood_victim(&mut e, "A._ipp._tcp.local.", "shared.local.", shared, now);
  let (_b, at_b) = flood_victim(&mut e, "B._ipp._tcp.local.", "shared.local.", shared, at);

  let host = Name::try_from_str("shared.local.").unwrap();
  let mut buf = std::vec![0u8; 512];
  let mut hdr = crate::wire::Header::new();
  hdr.flags_mut().set_response(true);
  let n = {
    let mut b: crate::wire::MessageBuilder<'_, { crate::wire::DEFAULT_COMPRESSION_TABLE }> =
      crate::wire::MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 9), true)
      .unwrap();
    b.finish().unwrap()
  };
  let dispatched = deliver_to_service_any(&mut e, &buf[..n], at_b);
  assert_eq!(
    dispatched, 2,
    "precondition: both services publishing that host name are told"
  );
  assert_eq!(
    e.flood_for_test().counted(),
    1,
    "…and the HOST saw one conflict"
  );
}

/// The threshold, and the floor it puts under a FRESH registration's first probe.
///
/// Fourteen conflicts leave §8.1's ordinary 0-250 ms schedule alone — the limit
/// exists to stop a flood, not to slow ordinary conflict resolution down. The
/// fifteenth engages it, and it covers "each successive additional probe
/// attempt", which includes the first probe of a record set registered a moment
/// later. That is the bypass a per-record-set counter structurally could not
/// close: every fresh `Service` started with an empty history, so unregistering
/// and re-registering — the ordinary response to a terminal conflict — walked
/// straight past the limit.
#[test]
fn the_fifteenth_conflict_floors_even_a_fresh_registrations_first_probe() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );

  conflicts_at(&mut e, &instance, at, 14);
  assert_eq!(e.flood_for_test().counted(), 14);
  assert!(
    !registration_is_floored(&mut e, "Below._ipp._tcp.local.", at),
    "fourteen conflicts are below the threshold, and below it §8.1's ordinary \
     startup delay is exactly right"
  );

  assert!(one_conflict(&mut e, &instance, at) >= 1);
  assert_eq!(e.flood_for_test().counted(), 15);
  assert!(
    registration_is_floored(&mut e, "Above._ipp._tcp.local.", at),
    "the fifteenth conflict engages the limit for the whole endpoint, including \
     a record set that has not been registered yet"
  );
}

/// The window boundary, in both directions.
///
/// The release test and the span test used to disagree about exactly ten
/// seconds: fourteen conflicts at `T` and a fifteenth at `T + 10 s` took the
/// RELEASE path — clearing the ring the span test would then have called
/// qualifying — so fifteen conflicts genuinely inside ten seconds did not engage
/// the floor. Reachable in ordinary use, and especially on an embedded clock
/// with coarse integer ticks, where landing exactly on the boundary is common
/// rather than a measure-zero coincidence.
#[test]
fn fifteen_conflicts_spanning_exactly_ten_seconds_latch_and_one_millisecond_more_does_not() {
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  // 14 @ T, 1 @ T + 10 s — fifteen conflicts inside ten seconds, so the MUST
  // applies.
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  conflicts_at(&mut e, &instance, at, 14);
  let boundary = after(at, 10_000);
  assert!(one_conflict(&mut e, &instance, boundary) >= 1);
  assert_eq!(
    e.flood_for_test().counted(),
    15,
    "the boundary conflict must be INSERTED, not treated as the start of a \
     fresh burst"
  );
  assert!(
    registration_is_floored(&mut e, "X._ipp._tcp.local.", boundary),
    "fifteen conflicts occurred within ten seconds, so the floor is owed"
  );

  // 14 @ T, 1 @ T + 10.001 s — the fifteenth is OUTSIDE, so the burst is over
  // and the ring starts again from it.
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  conflicts_at(&mut e, &instance, at, 14);
  let past = after(at, 10_001);
  assert!(one_conflict(&mut e, &instance, past) >= 1);
  assert_eq!(
    e.flood_for_test().counted(),
    1,
    "a whole quiet window releases the history, so this conflict is the first \
     of a new burst"
  );
  assert!(
    !registration_is_floored(&mut e, "X._ipp._tcp.local.", past),
    "one millisecond past ten seconds is not fifteen conflicts within ten \
     seconds"
  );
}

/// An unreadable elapsed span fails CLOSED: a `now` the ring already sits ahead
/// of reports the floor IN FORCE.
///
/// The condition is reachable without any clock fault. `Instant` is monotonic,
/// but a driver may sample one instant for a pass and fold a conflict at a
/// later, per-datagram one — so a fifteenth conflict counted mid-pass leaves the
/// pass's own reading behind the ring's newest entry, and the very next
/// `poll_service_transmit` of that pass asks this question with it.
///
/// The two answers are not symmetric. Reporting NOT in force there publishes a
/// probe inside the five seconds RFC 6762 §8.1 says the host MUST wait; the
/// other way costs one probe a delay bounded by the sequence's own absolute
/// floor. Only one of them can violate the RFC.
#[test]
fn a_now_earlier_than_the_newest_conflict_keeps_the_floor_in_force() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );

  // The burst is counted a second AFTER the instant the stale reader carries,
  // which is what makes `at` earlier than the ring's newest entry.
  let latched_at = after(at, 1_000);
  conflicts_at(&mut e, &instance, latched_at, 15);
  assert_eq!(e.flood_for_test().counted(), 15);
  assert!(
    e.flood_for_test().in_force(latched_at),
    "premise: fifteen conflicts inside one ten-second window latch the limit"
  );

  assert!(
    e.flood_for_test().in_force(at),
    "a reader whose instant precedes the newest counted conflict cannot \
     compute the elapsed span, and a rate limit must answer that on the \
     restrictive side — reporting NOT in force here is what let a queued first \
     probe leave inside §8.1's five seconds"
  );

  // The other direction is a DIFFERENT question and must not move with it:
  // there is no entry for `now` to precede, so there is nothing to space out.
  let fresh = build_endpoint();
  assert!(
    !fresh.flood_for_test().in_force(now),
    "no conflict has been counted at all, so the floor is not in force"
  );
}

/// The verdict is folded at RECEIPT, inside `Endpoint::handle`, before the
/// iterator yields anything — so a service due at the same instant as the
/// fifteenth conflict reads the true verdict whichever way round the driver
/// ticks, and neither order puts a probe on the wire inside the five seconds
/// §8.1 mandates.
///
/// This is the property the split ownership could not have. While a caller stood
/// between routing and classification, "was the limit in force when this probe
/// was scheduled" was a question about the driver's loop order.
///
/// Both arms that could put the first probe out are covered: `Init`, where the
/// sequence is scheduled, and `Probing(0)`, where it is ENQUEUED. `ticked_first`
/// says how many of the service's own deadlines were spent before the fifteenth
/// conflict landed, which is what puts it in one arm or the other.
#[test]
fn a_service_due_at_the_fifteenth_conflict_is_floored_from_init_and_from_probing() {
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  for ticked_first in [0usize, 1] {
    let mut e = build_endpoint();
    let now = StdInstant::now();
    let (_h, at) = flood_victim(
      &mut e,
      "Printer._ipp._tcp.local.",
      "h.local.",
      Ipv4Addr::new(192, 168, 1, 5),
      now,
    );
    conflicts_at(&mut e, &instance, at, 14);

    // A fresh service, registered while the limit is NOT yet in force, so it
    // takes §8.1's ordinary 0-250 ms schedule and is due almost immediately.
    let recs = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      Name::try_from_str("Fresh._ipp._tcp.local.").unwrap(),
      Name::try_from_str("fresh-host.local.").unwrap(),
      631,
      120,
    );
    let fresh = e
      .try_register_service(ServiceSpec::new(recs), at)
      .expect("registration must succeed");
    let start = at;
    let floor = after(start, 5_000);
    let mut cur = e.poll_service_timeout(fresh).expect("Init is on a clock");
    assert!(
      cur < floor,
      "precondition: below the threshold a fresh service is scheduled at \
       §8.1's ordinary startup delay"
    );

    let mut buf = std::vec![0u8; 4096];
    // Spend `ticked_first` of its own deadlines before the burst completes, so
    // the fifteenth conflict lands on a service sitting in `Init` (0) or in
    // `Probing(0)` with no probe yet on the wire (1).
    for _ in 0..ticked_first {
      e.handle_service_timeout(fresh, cur).unwrap();
      assert!(
        matches!(e.poll_service_transmit(fresh, cur, &mut buf), Ok(None)),
        "ticked_first={ticked_first}: `Init → Probing(0)` is a free step that \
         emits nothing"
      );
      cur = e
        .poll_service_timeout(fresh)
        .expect("Probing(0) is on a clock")
        .max(cur);
    }
    assert!(
      cur < floor,
      "precondition: still scheduled inside the floor"
    );

    // The fifteenth conflict lands at the very instant this service is due.
    assert!(one_conflict(&mut e, &instance, cur) >= 1);

    // Now follow the service's own schedule. Nothing may reach a wire before the
    // floor, and the schedule must actually converge on it rather than sliding.
    let mut steps = 0usize;
    while cur < floor {
      e.handle_service_timeout(fresh, cur).unwrap();
      assert!(
        matches!(e.poll_service_transmit(fresh, cur, &mut buf), Ok(None)),
        "ticked_first={ticked_first}: no probe may leave inside the five \
         seconds §8.1 mandates"
      );
      cur = e
        .poll_service_timeout(fresh)
        .expect("a floored service is still on a clock")
        .max(cur);
      steps = steps.saturating_add(1);
      assert!(
        steps <= 4,
        "ticked_first={ticked_first}: the floor is ABSOLUTE — re-arming to \
         `now + 5 s` instead would push the probe out again on every tick"
      );
    }
    assert!(
      cur >= floor,
      "ticked_first={ticked_first}: the sequence must not begin before \
       start + 5 s"
    );

    // …and once the wait is served the sequence runs normally.
    let mut probed = false;
    for _ in 0..8 {
      e.handle_service_timeout(fresh, cur).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(fresh, cur, &mut buf) {
        probed = true;
        e.note_service_delivery(fresh, cur, TransmitDelivery::ALL);
      }
      if probed {
        break;
      }
      cur = e
        .poll_service_timeout(fresh)
        .expect("still on a clock")
        .max(cur);
    }
    assert!(
      probed,
      "ticked_first={ticked_first}: the floor is a wait, not a stall"
    );
    assert!(
      cur >= floor,
      "ticked_first={ticked_first}: and the probe went out at or after it"
    );
  }
}

/// A driver that folds the fifteenth conflict at a LATER instant than the one it
/// then hands the wire boundary still holds its queued first probe back.
///
/// This is the shape a bundled driver reached on ordinary traffic: one reading
/// taken for a pass, each received datagram anchored to its own later reading,
/// and the transmit stage handing the pass's — now stale — reading back to the
/// core. The fifteenth conflict of a burst arrives inside that pass, so the
/// endpoint is asked how long ago the burst was using an instant from before it
/// was counted. Answering "not in force" there is a violated MUST; answering "in
/// force" costs this probe at most the five seconds §8.1 already owes it.
///
/// The probe is QUEUED before the burst completes, which is what makes the wire
/// boundary the last point that can hold it: the enqueue check ran while the
/// limit was still off, and it was right to.
#[test]
fn a_first_probe_polled_on_an_instant_older_than_the_fifteenth_conflict_is_withheld() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  conflicts_at(&mut e, &instance, at, 14);

  // A second record set, registered while the limit is still off, so it takes
  // §8.1's ordinary 0-250 ms schedule.
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Fresh._ipp._tcp.local.").unwrap(),
    Name::try_from_str("fresh-host.local.").unwrap(),
    631,
    120,
  );
  let fresh = e
    .try_register_service(ServiceSpec::new(recs), at)
    .expect("registration must succeed");
  let floor = after(at, 5_000);

  // Two of its own deadlines: `Init → Probing(0)` emits nothing, and
  // `Probing(0)` ENQUEUES the first probe. Nothing is polled after the second,
  // so the datagram is sitting in the queue with the limit still off.
  let mut buf = std::vec![0u8; 4096];
  let mut cur = e.poll_service_timeout(fresh).expect("Init is on a clock");
  e.handle_service_timeout(fresh, cur).unwrap();
  assert!(
    matches!(e.poll_service_transmit(fresh, cur, &mut buf), Ok(None)),
    "`Init → Probing(0)` is a free step that emits nothing"
  );
  cur = e
    .poll_service_timeout(fresh)
    .expect("Probing(0) is on a clock")
    .max(cur);
  assert!(
    cur < floor,
    "precondition: the probe is queued inside the floor"
  );
  e.handle_service_timeout(fresh, cur).unwrap();

  // The burst completes AFTER the instant the stale pass carries.
  let stale = cur;
  let counted_at = after(stale, 1);
  assert!(one_conflict(&mut e, &instance, counted_at) >= 1);
  assert!(
    e.flood_for_test().in_force(counted_at),
    "premise: the fifteenth conflict engages the limit"
  );

  assert!(
    matches!(e.poll_service_transmit(fresh, stale, &mut buf), Ok(None)),
    "the wire boundary was handed an instant older than the conflict that \
     engaged the floor, and let the first probe out inside the five seconds \
     §8.1 mandates"
  );
  assert!(
    e.poll_service_timeout(fresh)
      .is_some_and(|due| due >= floor),
    "and the dropped probe is re-armed to the sequence's ABSOLUTE floor, so the \
     wait converges instead of sliding"
  );
}

/// An ESTABLISHED name's RFC 6762 §9 conflict is counted, and it is counted
/// BEFORE §9's own re-probe interval decides whether to act on it.
///
/// #139's counter counted regresses rather than conflicts, so a conflict the
/// interval dropped was invisible to the flood limit — and the two rules are
/// over different quantities: §9's bounds how often an established name may be
/// sent back to probing at all, while §8.1's counts what OCCURRED. Everything
/// §9 would drop for not being a conflict at all — identical rdata, undecodable
/// rdata, a type this service asserts nothing of at this name — has already
/// returned before the count is taken.
#[test]
fn an_established_section9_conflict_is_counted() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(Ipv4Addr::new(192, 168, 1, 5));
  let h = e
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("registration must succeed");

  // Drive it all the way to Established, where §9 governs.
  let mut buf = std::vec![0u8; 4096];
  let mut at = now;
  for _ in 0..40 {
    at = e.poll_service_timeout(h).filter(|d| *d > at).unwrap_or(at);
    e.handle_service_timeout(h, at).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, at, &mut buf) {
      e.note_service_delivery(h, at, TransmitDelivery::ALL);
    }
    if svc_state(&e, h) == crate::ServiceState::Established {
      break;
    }
  }
  assert_eq!(svc_state(&e, h), crate::ServiceState::Established);

  assert!(one_conflict(&mut e, &instance, at) >= 1);
  assert_eq!(
    e.flood_for_test().counted(),
    1,
    "a peer's authoritative SRV at an established name is §9's conflict, and \
     §8.1 counts it"
  );
  // The revert has put the name back under verification, so §8.1's own rule now
  // governs: a conflicting response arriving before the restarted sequence's
  // first probe reaches a link "MUST be silently ignored", and an ignored
  // conflict is not one the host may count either.
  assert!(one_conflict(&mut e, &instance, after(at, 10)) >= 1);
  assert_eq!(
    e.flood_for_test().counted(),
    1,
    "a response §8.1 requires be ignored is not counted"
  );
}

/// The limit comes off when the flood does, and only then: a whole ten-second
/// window with no conflict at all.
///
/// A rename does NOT release it — §8.1 counts what was received, and renaming is
/// the loop being throttled, so resetting on a rename is the one reset that
/// would defeat the limit.
#[test]
fn the_flood_limit_comes_off_once_the_flood_stops() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let (_h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  conflicts_at(&mut e, &instance, at, 15);
  assert!(registration_is_floored(
    &mut e,
    "During._ipp._tcp.local.",
    at
  ));

  // Still in force nine seconds later: the release is a whole quiet WINDOW, not
  // a decay.
  assert!(
    registration_is_floored(&mut e, "Nine._ipp._tcp.local.", after(at, 9_000)),
    "the floor holds for as long as the flood is inside its own window"
  );
  // And released once a whole window has gone by with nothing at all.
  assert!(
    !registration_is_floored(&mut e, "Later._ipp._tcp.local.", after(at, 10_001)),
    "a service must not be permanently slow to probe because of one bad ten \
     seconds it had at startup"
  );
}

/// `Endpoint` and the `Service`s it now owns stay `Send + Sync`.
///
/// The reactor spawns a `Send` future holding the endpoint, so this is
/// load-bearing rather than decorative — and moving the `Service` inside the
/// `Endpoint` is exactly the change that could have cost it. Nothing here is
/// shared, atomic, locked or `!Send`: RFC 6762 §8.1's conflict history is plain
/// fields on the endpoint, mutated under the `&mut self` that routing already
/// holds. A design that had shared the verdict instead would have had to pay for
/// it here.
#[test]
fn the_endpoint_and_its_services_are_send_and_sync() {
  const fn assert_send_sync<T: Send + Sync>() {}
  assert_send_sync::<TestEndp>();
  assert_send_sync::<TestSvcRoute>();
  assert_send_sync::<
    crate::service::Service<StdInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  >();
}

/// A first probe queued while RFC 6762 §8.1's limit was OFF must not reach the
/// wire because the latch engaged in between.
///
/// The obligation is the HOST's, so the fifteenth conflict of a burst can be
/// about a record set this service has never heard of. `handle_service_timeout`
/// reads the verdict where it ENQUEUES a probe, and `Endpoint::handle` can fold
/// that fifteenth conflict in afterwards — the queued datagram was never tested
/// against the latch that now holds. `poll_service_transmit` is the wire commit
/// boundary and there is nowhere later, so the verdict is read again there.
#[test]
fn a_queued_first_probe_is_held_by_a_latch_that_engaged_after_it_was_queued() {
  let mut buf = std::vec![0u8; 4096];

  // Control: at fourteen the limit is off and the queued probe goes out at
  // once — which is what makes the arm below a statement about the fifteenth
  // conflict rather than about the fixture.
  let (mut e, b, _at, due, _rival) = queued_first_probe_fixture();
  assert!(
    matches!(e.poll_service_transmit(b, due, &mut buf), Ok(Some(_))),
    "precondition: the first probe really is queued and otherwise due"
  );

  // The fifteenth conflict — for the OTHER service — lands between the enqueue
  // and the poll.
  let (mut e, b, _at, due, rival) = queued_first_probe_fixture();
  assert!(one_conflict(&mut e, &rival, due) >= 1);
  // The wait runs from the LATCH, which is later than this sequence's start:
  // §8.1 owes five seconds from the instant the limit engaged.
  let floor = after(due, 5_000);
  assert!(
    matches!(e.poll_service_transmit(b, due, &mut buf), Ok(None)),
    "a probe queued before the latch engaged must not go out after it"
  );

  // Held for the whole five seconds §8.1 owes from the latch, and re-armed to
  // that floor exactly: an absolute floor converges, where a relative one would
  // push the probe five seconds further out at every poll.
  let just_before = floor - core::time::Duration::from_millis(1);
  e.handle_service_timeout(b, just_before).unwrap();
  assert!(
    matches!(e.poll_service_transmit(b, just_before, &mut buf), Ok(None)),
    "nothing goes out before the latch plus five seconds"
  );
  assert_eq!(
    e.poll_service_timeout(b),
    Some(floor),
    "and the sequence is armed at that floor, not pushed past it"
  );

  // The floor is a wait, not a stall.
  e.handle_service_timeout(b, floor).unwrap();
  assert!(
    matches!(e.poll_service_transmit(b, floor, &mut buf), Ok(Some(_))),
    "once the wait is served the probe goes out"
  );
}

/// RFC 6762 §8.1's five seconds run from the instant the LIMIT ENGAGED, so a
/// probe sequence that began long before the latch is still held for the whole
/// wait.
///
/// The sequence: fourteen conflicts standing, a record set registered at `T`
/// whose first probe is queued at §8.1's ordinary 0-250 ms, and the fifteenth
/// conflict at `T + 6 s`. Anchoring the floor on that sequence's own start puts
/// it at `T + 5 s` — already in the PAST when the limit engaged — so the queued
/// probe walked out on the very poll the latch was read, and every service whose
/// sequence had begun more than five seconds earlier burst through together at
/// that instant. Nothing about that needs a misbehaving clock: it is one
/// ordinary monotonic timeline.
///
/// The rule "the host MUST wait at least five seconds before each successive additional
/// probe attempt" is owed from when the condition started holding, so the floor
/// is `T + 11 s` and the boundary is checked on both sides of it.
#[test]
fn a_probe_queued_before_the_latch_waits_five_seconds_from_the_latch() {
  let mut buf = std::vec![0u8; 4096];
  let (mut e, b, at, _due, rival) = queued_first_probe_fixture();

  // Six seconds of quiet: the sequence is older than the wait §8.1 mandates
  // before the limit is in force at all, which is the whole shape of the defect.
  let latched_at = after(at, 6_000);
  assert!(
    latched_at > after(at, 5_000),
    "premise: this sequence's own five seconds are already past when the \
     fifteenth conflict lands"
  );
  assert!(one_conflict(&mut e, &rival, latched_at) >= 1);

  let floor = after(latched_at, 5_000);
  assert!(
    matches!(e.poll_service_transmit(b, latched_at, &mut buf), Ok(None)),
    "the probe was queued before the latch engaged and may not go out on the \
     poll that reads it — a floor anchored on the sequence alone had already \
     expired and let it straight through"
  );
  assert_eq!(
    e.poll_service_timeout(b),
    Some(floor),
    "and it is re-armed to the latch plus five seconds"
  );

  // The near side of the boundary.
  let just_before = floor - core::time::Duration::from_millis(1);
  e.handle_service_timeout(b, just_before).unwrap();
  assert!(
    matches!(e.poll_service_transmit(b, just_before, &mut buf), Ok(None)),
    "nothing may reach a wire inside the five seconds"
  );
  assert_eq!(
    e.poll_service_timeout(b),
    Some(floor),
    "the floor is ABSOLUTE: re-reading it inside the wait must not push it out \
     again, or a service under a persistent flood would never probe at all"
  );

  // The far side: the floor is a wait, not a stall.
  e.handle_service_timeout(b, floor).unwrap();
  assert!(
    matches!(e.poll_service_transmit(b, floor, &mut buf), Ok(Some(_))),
    "once the wait is served the probe goes out"
  );
}

/// The same five seconds, at the other site that enforces them: the SCHEDULE.
///
/// `handle_service_timeout` is where a due sequence is advanced and a probe
/// enqueued, and it reads §8.1's verdict there for the same reason the wire
/// boundary does. A sequence that started at `T` and a latch at `T + 6 s` left
/// that check comparing `now` against `T + 5 s`, so it fell through, enqueued
/// the probe, and the wire boundary — reading the same expired floor — passed it
/// too. Both arms that can enqueue one are covered: `Init`, where the sequence
/// is scheduled, and `Probing(0)`, where the probe is queued.
#[test]
fn a_sequence_older_than_the_wait_is_rescheduled_five_seconds_from_the_latch() {
  let instance = Name::try_from_str("Rival._ipp._tcp.local.").unwrap();

  for ticked_first in [0usize, 1] {
    let mut e = build_endpoint();
    let now = StdInstant::now();
    let (_a, at) = flood_victim(
      &mut e,
      "Rival._ipp._tcp.local.",
      "rival-h.local.",
      Ipv4Addr::new(192, 168, 1, 5),
      now,
    );
    conflicts_at(&mut e, &instance, at, 14);

    let recs = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      Name::try_from_str("Fresh._ipp._tcp.local.").unwrap(),
      Name::try_from_str("fresh-host.local.").unwrap(),
      631,
      120,
    );
    let fresh = e
      .try_register_service(ServiceSpec::new(recs), at)
      .expect("registration must succeed");

    let mut buf = std::vec![0u8; 4096];
    let mut cur = e.poll_service_timeout(fresh).expect("Init is on a clock");
    for _ in 0..ticked_first {
      e.handle_service_timeout(fresh, cur).unwrap();
      assert!(
        matches!(e.poll_service_transmit(fresh, cur, &mut buf), Ok(None)),
        "ticked_first={ticked_first}: `Init → Probing(0)` is a free step that \
         emits nothing"
      );
      cur = e
        .poll_service_timeout(fresh)
        .expect("Probing(0) is on a clock")
        .max(cur);
    }
    assert!(
      cur < after(at, 5_000),
      "ticked_first={ticked_first}: precondition: the sequence is scheduled at \
       §8.1's ordinary startup delay, well inside its own five seconds"
    );

    // The limit engages six seconds after this sequence began, so its own floor
    // is spent and the latch's is not.
    let latched_at = after(at, 6_000);
    assert!(one_conflict(&mut e, &instance, latched_at) >= 1);
    let floor = after(latched_at, 5_000);

    e.handle_service_timeout(fresh, latched_at).unwrap();
    assert!(
      matches!(
        e.poll_service_transmit(fresh, latched_at, &mut buf),
        Ok(None)
      ),
      "ticked_first={ticked_first}: a due sequence must not enqueue a probe on \
       the tick the limit engaged"
    );
    assert_eq!(
      e.poll_service_timeout(fresh),
      Some(floor),
      "ticked_first={ticked_first}: it is re-armed to the latch plus five \
       seconds"
    );

    let just_before = floor - core::time::Duration::from_millis(1);
    e.handle_service_timeout(fresh, just_before).unwrap();
    assert!(
      matches!(
        e.poll_service_transmit(fresh, just_before, &mut buf),
        Ok(None)
      ),
      "ticked_first={ticked_first}: nothing may reach a wire inside the five \
       seconds"
    );
    assert_eq!(
      e.poll_service_timeout(fresh),
      Some(floor),
      "ticked_first={ticked_first}: and the floor does not slide while it is \
       being waited out"
    );

    let mut probed = false;
    let mut cur = floor;
    for _ in 0..8 {
      e.handle_service_timeout(fresh, cur).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(fresh, cur, &mut buf) {
        probed = true;
        e.note_service_delivery(fresh, cur, TransmitDelivery::ALL);
      }
      if probed {
        break;
      }
      cur = e
        .poll_service_timeout(fresh)
        .expect("still on a clock")
        .max(cur);
    }
    assert!(
      probed,
      "ticked_first={ticked_first}: the floor is a wait, not a stall"
    );
  }
}

/// One datagram's RFC 6762 §8.1 count must not depend on the ORDER of its
/// records.
///
/// The declared key is `(datagram, contested owner)`: two distinct owners in one
/// datagram are two conflicts. For an established service whose instance and
/// host names differ, a conflicting SRV at the instance name runs §9's revert,
/// which shuts §8.1's window — so a conflicting A at the host name behind it was
/// read as pre-authoritative and dropped, while the same two records in the
/// other order counted twice. Both arrived in one datagram, while the service
/// was established; eligibility is a fact about the datagram, captured once,
/// exactly as the router's `now` is.
#[test]
fn one_datagram_counts_two_owners_whatever_order_its_records_arrive_in() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  for srv_first in [true, false] {
    let mut e = build_endpoint();
    let now = StdInstant::now();
    let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("printer-host.local.").unwrap();
    let mut recs = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      instance.clone(),
      host.clone(),
      631,
      120,
    );
    recs.add_a(Ipv4Addr::new(192, 168, 1, 5));
    let h = e
      .try_register_service(ServiceSpec::new(recs), now)
      .expect("registration must succeed");
    let at = drive_to_established(&mut e, h, now);
    assert_eq!(svc_state(&e, h), crate::ServiceState::Established);
    assert_eq!(e.flood_for_test().counted(), 0, "nothing yet");

    let target = Name::try_from_str("rival-host.local.").unwrap();
    let theirs = Ipv4Addr::new(192, 168, 1, 200);
    let mut buf = std::vec![0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let n = {
      let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
        MessageBuilder::try_new(&mut buf, hdr).unwrap();
      if srv_first {
        b.push_srv_answer(&instance, 120, 0, 0, 9999, &target, true)
          .unwrap();
        b.push_a_answer(&host, 120, theirs, true).unwrap();
      } else {
        b.push_a_answer(&host, 120, theirs, true).unwrap();
        b.push_srv_answer(&instance, 120, 0, 0, 9999, &target, true)
          .unwrap();
      }
      b.finish().unwrap()
    };
    deliver_to_service_any(&mut e, &buf[..n], at);
    assert_eq!(
      e.flood_for_test().counted(),
      2,
      "srv_first={srv_first}: two distinct contested owners in one datagram are \
       two conflicts, and the §9 revert one of them runs must not un-count the \
       other"
    );
  }
}

#[test]
fn received_accessors_roundtrip_all_fields() {
  let src: core::net::SocketAddr = "192.0.2.10:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.0.2.1".parse().unwrap();
  let bytes = [1u8, 2, 3, 4];
  let rx = Received::new(src, &bytes, Provenance::NotFromUs)
    .with_interface(Some(7))
    .with_local_ip(local_ip);
  assert_eq!(rx.src(), src);
  assert_eq!(rx.data(), &bytes);
  assert_eq!(rx.provenance(), Provenance::NotFromUs);
  assert_eq!(rx.interface_index(), Some(7));
  assert_eq!(rx.local_ip(), Some(local_ip));
}

#[test]
fn static_pools_endpoint_enforces_fixed_capacity_and_routes() {
  use rand::SeedableRng;
  type BoundedPools = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 4>;
  type BoundedEndp = Endpoint<StdInstant, rand::rngs::StdRng, BoundedPools>;

  let rng = rand::rngs::StdRng::from_seed([7u8; 32]);
  let mut ep = BoundedEndp::try_new(EndpointConfig::new(), rng);
  let now = StdInstant::now();

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("One._ipp._tcp.local.").unwrap();
  let inst2 = Name::try_from_str("Two._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("bounded.local.").unwrap();

  let mut r1 = ServiceRecords::new(stype.clone(), inst1, host.clone(), 631, 120);
  r1.add_a(Ipv4Addr::new(192, 0, 2, 1));
  let h1 = ep.try_register_service(ServiceSpec::new(r1), now).unwrap();
  assert!(ep.service(h1).is_some());

  // Second registration exceeds SERVICES=1 and surfaces StorageFull cleanly.
  let mut r2 = ServiceRecords::new(stype, inst2, host, 632, 120);
  r2.add_a(Ipv4Addr::new(192, 0, 2, 1));
  assert!(matches!(
    ep.try_register_service(ServiceSpec::new(r2), now),
    Err(RegisterServiceError::StorageFull(_))
  ));

  // Query capacity QUERIES=1 also enforces its bound cleanly.
  let qn = Name::try_from_str("_http._tcp.local.").unwrap();
  let _q1 = ep
    .try_start_query(QuerySpec::new(qn.clone(), ResourceType::Ptr), now)
    .unwrap();
  assert!(matches!(
    ep.try_start_query(QuerySpec::new(qn, ResourceType::Ptr), now),
    Err(StartQueryError::StorageFull(_))
  ));
}

#[test]
fn static_pools_delivers_host_conflict_when_service_updates_full_or_zero() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};
  use rand::SeedableRng;

  // Verify unused transmit pool parameter adds zero bytes to ServiceRoute.
  assert_eq!(
    core::mem::size_of::<
      ServiceRoute<StdInstant, crate::ArrayPool<Transmit, 16>, crate::ArrayPool<ServiceUpdate, 1>>,
    >(),
    core::mem::size_of::<
      ServiceRoute<StdInstant, crate::ArrayPool<Transmit, 0>, crate::ArrayPool<ServiceUpdate, 1>>,
    >(),
    "Service must not reserve inline storage for unused TQ pool"
  );

  let host = Name::try_from_str("bounded-host.local.").unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut conflict_pkt = [0u8; 256];
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut conflict_pkt, hdr).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(192, 0, 2, 200), true)
    .unwrap();
  let pkt_len = b.finish().unwrap();
  let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();

  // Case 1: SERVICE_UPDATES=1 filled by Established; HostConflict must still
  // latch and deliver once after Established is drained.
  {
    type Pools1 = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 1>;
    type Endp1 = Endpoint<StdInstant, rand::rngs::StdRng, Pools1>;

    let mut ep = Endp1::try_new(
      EndpointConfig::new(),
      rand::rngs::StdRng::from_seed([11u8; 32]),
    );
    let mut t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    let mut buf = [0u8; 1500];
    for _ in 0..32 {
      ep.handle_service_timeout(h, t).unwrap();
      while let Ok(Some(_)) = ep.poll_service_transmit(h, t, &mut buf) {
        let _ = ep.note_service_transmit_outcome(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
      }
      if ep.service(h).unwrap().state() == crate::ServiceState::Established {
        break;
      }
      t = ep.poll_service_timeout(h).expect("scheduled").max(t);
    }
    assert_eq!(
      ep.service(h).unwrap().state(),
      crate::ServiceState::Established
    );

    // Do NOT poll Established yet so the 1-slot ServiceUpdates pool is full.
    for ev in ep
      .handle(
        t,
        Received::new(peer, &conflict_pkt[..pkt_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }

    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::Established)
    ));
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(ep.poll_service(h).is_none());
  }

  // Case 2: SERVICE_UPDATES=0; HostConflict must still latch and deliver once.
  {
    type Pools0 = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 0>;
    type Endp0 = Endpoint<StdInstant, rand::rngs::StdRng, Pools0>;

    let mut ep = Endp0::try_new(
      EndpointConfig::new(),
      rand::rngs::StdRng::from_seed([22u8; 32]),
    );
    let mut t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    let mut buf = [0u8; 1500];
    for _ in 0..32 {
      ep.handle_service_timeout(h, t).unwrap();
      while let Ok(Some(_)) = ep.poll_service_transmit(h, t, &mut buf) {
        let _ = ep.note_service_transmit_outcome(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
      }
      if ep.service(h).unwrap().state() == crate::ServiceState::Established {
        break;
      }
      t = ep.poll_service_timeout(h).expect("scheduled").max(t);
    }
    assert_eq!(
      ep.service(h).unwrap().state(),
      crate::ServiceState::Established
    );

    for ev in ep
      .handle(
        t,
        Received::new(peer, &conflict_pkt[..pkt_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }
    // Duplicate conflict while latched must still deliver exactly once.
    for ev in ep
      .handle(
        t,
        Received::new(peer, &conflict_pkt[..pkt_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }

    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(ep.poll_service(h).is_none());
  }
}

#[test]
fn terminal_conflicts_coalesce_duplicates_and_preserve_fifo_order() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};
  use rand::SeedableRng;

  let host = Name::try_from_str("order-host.local.").unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Order._ipp._tcp.local.").unwrap();
  let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));

  // Two conflicting A records for the same host in ONE authoritative response.
  let mut dup_pkt = [0u8; 256];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut dup_pkt, hdr).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(192, 0, 2, 200), true)
    .unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(192, 0, 2, 201), true)
    .unwrap();
  let dup_len = b.finish().unwrap();

  // (1) Empty SERVICE_UPDATES=1 pool: two conflicting A records coalesce to ONE HostConflict.
  {
    type Pools1 = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 1>;
    type Endp1 = Endpoint<StdInstant, rand::rngs::StdRng, Pools1>;
    let mut ep = Endp1::try_new(
      EndpointConfig::new(),
      rand::rngs::StdRng::from_seed([31u8; 32]),
    );
    let t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    for ev in ep
      .handle(
        t,
        Received::new(peer, &dup_pkt[..dup_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }
    assert_eq!(
      ep.service(h).unwrap().pending_update_order_capacity(),
      0,
      "StaticPools SERVICE_UPDATES=1 must not allocate pending_update_order"
    );
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(ep.poll_service(h).is_none());
  }

  // (2) SlabPools: two conflicting A records in one response also coalesce to ONE HostConflict.
  {
    let mut ep = build_endpoint();
    let t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype.clone(), inst, host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    for ev in ep
      .handle(
        t,
        Received::new(peer, &dup_pkt[..dup_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(ep.poll_service(h).is_none());
  }

  // (3) SERVICE_UPDATES=0: HostConflict arrives first, then rename exhaustion
  // produces Conflict; poll_service must preserve arrival order (HostConflict -> Conflict).
  {
    type Pools0 = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 0>;
    type Endp0 = Endpoint<StdInstant, rand::rngs::StdRng, Pools0>;
    let max_label = "p".repeat(63);
    let max_inst = Name::try_from_str(&std::format!("{max_label}._ipp._tcp.local.")).unwrap();
    let other_host = Name::try_from_str("peer-host.local.").unwrap();

    let mut ep = Endp0::try_new(
      EndpointConfig::new(),
      rand::rngs::StdRng::from_seed([33u8; 32]),
    );
    let mut t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype.clone(), max_inst.clone(), host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    // Advance past Init and confirm first probe so RFC 6762 §8.1 conflict window opens.
    let mut tx_buf = [0u8; 1500];
    let mut probed = false;
    for _ in 0..8 {
      t = ep.poll_service_timeout(h).expect("probe scheduled").max(t);
      ep.handle_service_timeout(h, t).unwrap();
      if ep
        .poll_service_transmit(h, t, &mut tx_buf)
        .unwrap()
        .is_some()
      {
        let _ = ep.note_service_transmit_outcome(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
        probed = true;
        break;
      }
    }
    assert!(probed, "service must emit its first probe");

    // Feed HostConflict first, then differing instance SRV to trigger rename failure.
    let mut mixed_pkt = [0u8; 512];
    let mut mb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut mixed_pkt, hdr).unwrap();
    mb.push_a_answer(&host, 120, Ipv4Addr::new(192, 0, 2, 200), true)
      .unwrap();
    mb.push_srv_answer(&max_inst, 120, 0, 0, 9999, &other_host, true)
      .unwrap();
    let mixed_len = mb.finish().unwrap();

    for ev in ep
      .handle(
        t,
        Received::new(peer, &mixed_pkt[..mixed_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }

    // Next service timeout attempts rename, fails 63-byte label limit, and queues Conflict.
    let next_t = ep
      .poll_service_timeout(h)
      .expect("conflict timeout due")
      .max(t);
    ep.handle_service_timeout(h, next_t).unwrap();
    assert_eq!(
      ep.service(h).unwrap().state(),
      crate::ServiceState::Conflicting
    );
    assert_eq!(
      ep.service(h).unwrap().pending_update_order_capacity(),
      0,
      "StaticPools SERVICE_UPDATES=0 must not allocate pending_update_order"
    );

    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(matches!(ep.poll_service(h), Some(ServiceUpdate::Conflict)));
    assert!(ep.poll_service(h).is_none());
  }

  // (4) SERVICE_UPDATES=2 slot reuse: enqueue Renamed (slot 0) and Established
  // (slot 1), poll Renamed (frees slot 0), enqueue HostConflict (reuses slot 0);
  // poll_service must still deliver Established BEFORE HostConflict.
  {
    type Pools2 = crate::StaticPools<8, 1, 1, 4, 4, 4, 4, 2>;
    type Endp2 = Endpoint<StdInstant, rand::rngs::StdRng, Pools2>;
    let orig_inst = Name::try_from_str("Reuse._ipp._tcp.local.").unwrap();
    let other_host = Name::try_from_str("peer-host.local.").unwrap();

    let mut ep = Endp2::try_new(
      EndpointConfig::new(),
      rand::rngs::StdRng::from_seed([37u8; 32]),
    );
    let mut t = StdInstant::now();
    let mut recs = ServiceRecords::new(stype, orig_inst.clone(), host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 1));
    let h = ep.try_register_service(ServiceSpec::new(recs), t).unwrap();

    // Emit and confirm first probe, then force one rename (slot 0 = Renamed).
    let mut tx_buf = [0u8; 1500];
    for _ in 0..8 {
      t = ep.poll_service_timeout(h).expect("probe scheduled").max(t);
      ep.handle_service_timeout(h, t).unwrap();
      if ep
        .poll_service_transmit(h, t, &mut tx_buf)
        .unwrap()
        .is_some()
      {
        let _ = ep.note_service_transmit_outcome(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
        break;
      }
    }
    let mut srv_pkt = [0u8; 256];
    let mut sb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut srv_pkt, hdr).unwrap();
    sb.push_srv_answer(&orig_inst, 120, 0, 0, 9999, &other_host, true)
      .unwrap();
    let srv_len = sb.finish().unwrap();
    for ev in ep
      .handle(
        t,
        Received::new(peer, &srv_pkt[..srv_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }

    // Drive renamed service all the way to Established (slot 1 = Established)
    // without polling Renamed yet.
    for _ in 0..32 {
      t = ep.poll_service_timeout(h).expect("scheduled").max(t);
      ep.handle_service_timeout(h, t).unwrap();
      while let Ok(Some(_)) = ep.poll_service_transmit(h, t, &mut tx_buf) {
        let _ = ep.note_service_transmit_outcome(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
      }
      if ep.service(h).unwrap().state() == crate::ServiceState::Established {
        break;
      }
    }
    assert_eq!(
      ep.service(h).unwrap().state(),
      crate::ServiceState::Established
    );

    // Drain slot 0 (Renamed), leaving Established in slot 1.
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::Renamed(_))
    ));

    // Enqueue HostConflict — ArrayPool reuses slot 0, yet FIFO order must
    // deliver the older Established (slot 1) before HostConflict (slot 0).
    for ev in ep
      .handle(
        t,
        Received::new(peer, &dup_pkt[..dup_len], Provenance::Unknown),
      )
      .unwrap()
    {
      let _ = ev;
    }
    assert_eq!(
      ep.service(h).unwrap().pending_update_order_capacity(),
      0,
      "StaticPools SERVICE_UPDATES=2 must not allocate pending_update_order across slot reuse"
    );
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::Established)
    ));
    assert!(matches!(
      ep.poll_service(h),
      Some(ServiceUpdate::HostConflict)
    ));
    assert!(ep.poll_service(h).is_none());
  }
}
