use super::*;

#[test]
fn service_route_exposes_advertised_addresses() {
  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("P._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 5));
  let handle = e
    .try_register_service(ServiceSpec::new(recs), StdInstant::now())
    .unwrap();
  let (_, route) = e
    .services
    .iter()
    .find(|(_, r)| r.handle() == handle)
    .unwrap();
  assert_eq!(route.a_addrs(), [Ipv4Addr::new(10, 0, 0, 5)].as_slice());
  assert!(route.aaaa_addrs().is_empty());
  assert!(route.aaaa_scopes().is_empty());
}

#[test]
fn endpoint_event_entry_borrows_inner_event() {
  let entry = EndpointEventEntry(crate::event::EndpointEvent::CacheExpired);
  assert!(matches!(
    entry.event(),
    crate::event::EndpointEvent::CacheExpired
  ));
}

#[test]
fn handle_rejects_a_malformed_packet_with_a_parse_error() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let src = "192.0.2.1:5353".parse().unwrap();
  let local = "192.0.2.20".parse().unwrap();
  // A single byte cannot hold a DNS header — parsing must fail and the
  // endpoint must surface it as `HandleError::Parse`.
  let res = e.handle(
    now,
    Received::new(src, &[0u8], Provenance::Unknown).with_local_ip(local),
  );
  assert!(matches!(res, Err(HandleError::Parse(_))));
}

#[test]
fn mirroring_a_confirmed_announce_is_a_noop_for_an_unknown_handle() {
  let mut e = build_endpoint();
  // No registered service → the route lookup misses and the call returns early.
  e.note_service_announced_for_test(ServiceHandle::from_raw(0xDEAD), false, &[], &[]);
}

#[test]
fn sibling_retained_addrs_is_empty_for_an_unknown_handle() {
  let e = build_endpoint();
  assert!(
    e.sibling_retained_addrs(ServiceHandle::from_raw(0xBEEF))
      .is_empty()
  );
}

#[test]
fn advance_after_encode_failure_is_a_noop_for_an_unknown_index() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  // No withdrawal item at this index → the lookup misses and it returns early.
  e.advance_after_encode_failure(9999, now, [true, true], [false, false]);
}

#[test]
fn endpoint_config_accessor_and_empty_poll_transmit() {
  let mut e = build_endpoint();
  let _ = e.config();
  // The endpoint itself emits nothing — all transmits come from services/queries.
  let mut buf = std::vec![0u8; 64];
  assert!(matches!(
    e.poll_transmit(StdInstant::now(), &mut buf),
    Ok(None)
  ));
}

#[test]
fn src_matches_advertised_checks_route_addresses() {
  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("P._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 5));
  e.try_register_service(ServiceSpec::new(recs), StdInstant::now())
    .unwrap();
  // A source IP matching an advertised A record is on-link; a non-advertised
  // one is not; a v6 source (no advertised AAAA) exercises the v6 branch.
  assert!(e.src_matches_advertised(core::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 0));
  assert!(!e.src_matches_advertised(core::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)), 0));
  assert!(!e.src_matches_advertised(core::net::IpAddr::V6(core::net::Ipv6Addr::LOCALHOST), 0));
}

#[test]
fn handle_rejects_invalid_opcode_and_response_code() {
  let mut e = build_endpoint();
  let src: std::net::SocketAddr = "192.168.1.5:5353".parse().unwrap();
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let now = StdInstant::now();
  // Header flags 0x1000 → opcode = Status (2), not Query → InvalidOpcode.
  let bad_opcode = [0u8, 0, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
  assert!(matches!(
    e.handle(
      now,
      Received::new(src, &bad_opcode, Provenance::Unknown).with_local_ip(local_ip)
    ),
    Err(HandleError::InvalidOpcode(_))
  ));
  // Header flags 0x0001 → opcode = Query but RCODE = FormatError (1) → rejected.
  let bad_rcode = [0u8, 0, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
  assert!(matches!(
    e.handle(
      now,
      Received::new(src, &bad_rcode, Provenance::Unknown).with_local_ip(local_ip)
    ),
    Err(HandleError::InvalidResponseCode(_))
  ));
}

#[test]
fn service_route_has_host_field() {
  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let recs = ServiceRecords::new(st, inst, host.clone(), 631, 120);
  let now = StdInstant::now();
  let _ = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
  let (_, route) = e
    .services
    .iter()
    .next()
    .expect("expected one registered route");
  assert_eq!(
    route.host().as_str(),
    host.as_str(),
    "ServiceRoute::host() must reflect the host name from ServiceRecords"
  );
}

/// A direct A query for the SRV target host name must be routed to
/// the matching service as ServiceEvent::Question.
#[test]
fn host_question_routes_to_service() {
  use core::net::SocketAddr;

  let (mut e, expected_handle) = build_endpoint_with_printer();
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  let mut buf = [0u8; 512];
  let n = build_query_for_host(&mut buf, "printer-host.local.");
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
      assert_eq!(
        ts.handle(),
        expected_handle,
        "event must be addressed to the registered service handle"
      );
      assert!(
        ts.event().is_question(),
        "event must be ServiceEvent::Question, got {:?}",
        ts.event()
      );
    }
    other => panic!("expected TestRoute::ToService(Question), got {:?}", other),
  }
}

/// a duplicate that arrives when our retransmit deadline is already
/// DUE — but `handle_query_timeout` has not yet armed it (a driver that pumps
/// received packets before firing query timeouts) — must still suppress the
/// retry. Proves §7.3 is independent of the driver's packet-vs-timeout order.
#[test]
fn duplicate_suppresses_due_retry_independent_of_driver_order() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  let qname = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Ptr), now)
    .unwrap();

  // Send the first query and confirm delivery → a retransmit is scheduled
  // (next_deadline ≈ now+1s) with transmit_pending cleared.
  let mut buf = [0u8; 512];
  assert!(
    e.poll_query_transmit(h, || now, &mut buf)
      .unwrap()
      .is_some()
  );
  e.note_query_delivery(h, now, TransmitDelivery::ALL);
  let t1 = e
    .poll_query_timeout(h)
    .expect("a retransmit must be scheduled");

  // Deliver a duplicate QM query exactly when the retry is DUE, WITHOUT first
  // calling handle_query_timeout (packet-before-timeout driver order).
  let mut qbuf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  b.push_question(&qname, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      t1,
      Received::new(src, &qbuf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();

  // The due slot was consumed: the next retry is deferred to a later instant.
  let t2 = e
    .poll_query_timeout(h)
    .expect("query still active, retry rescheduled");
  assert!(
    t2 > t1,
    "§7.3: a duplicate at a due retry must consume the slot and defer it"
  );

  // Arming the now-stale deadline must not transmit (slot already consumed).
  e.handle_query_timeout(h, t1).unwrap();
  assert!(
    e.poll_query_transmit(h, || t1, &mut buf).unwrap().is_none(),
    "§7.3: no redundant transmit after the due slot was suppressed"
  );
}

// ── IPv6 self-packet via advertised-AAAA membership ──────────

/// IPv6 `in6_pktinfo.ipi6_addr` carries the packet DESTINATION (e.g.
/// `ff02::fb` for received mDNS multicast), not the local interface
/// address.  Therefore `src.ip() == local_ip` cannot detect IPv6 self
/// loopback: the source is our link-local/global unicast, the destination
/// is the multicast group, and they never match.  This detects self via
/// membership in any registered service's advertised AAAA list.
///
/// Test: register a service publishing `fe80::1`, then feed back packets with
/// `src.ip() == fe80::1` and `local_ip == ff02::fb`. Without the membership
/// signal a DISCOVERY question from that source would route to the service as
/// one to answer.  Control half: a foreign IPv6 source must still produce a
/// ProbeProposal and must still have its discovery question answered.
///
/// What the heuristic does NOT suppress is the RFC 6762 §8.2 proposal, or the
/// §8.1 defence of a name we already hold. An address-based guess matches any
/// co-resident host publishing an address we publish — including a peer that has
/// taken it — and a deleted proposal or a skipped defence costs a name
/// permanently, so both survive the guess. See `Admits`.
#[test]
fn ipv6_self_packet_detected_via_advertised_aaaa() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::{Ipv6Addr, SocketAddr};

  // signal (b) is opt-in. This test validates the legacy
  // advertised-source fallback, so enable it explicitly.
  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([99u8; 32]);
  let mut e = TestEndp::try_new(
    EndpointConfig::new().with_trust_advertised_src_as_self(true),
    rng,
  );
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host, 631, 120);
  let our_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
  recs.add_aaaa(our_v6);
  let now = StdInstant::now();
  let _handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Build a probe-shaped packet (SRV authority record for the instance
  // name — the instance's unique RRset) — without the guard this triggers
  // ProbeConflict.
  let mut buf = [0u8; 512];
  let hdr = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  // §8.1's question, which is what makes this a probe (see
  // `build_probe_srv_authority`).
  b.push_question(
    &inst,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  b.push_srv_authority(
    &inst,
    120,
    0,
    0,
    8080,
    &Name::try_from_str("other-host.local.").unwrap(),
  )
  .unwrap();
  let n = b.finish().unwrap();
  let data = &buf[..n];

  // local_ip is what IPv6 PKTINFO actually returns: the multicast group.
  // This is *intentionally* not our source, because for IPv6 PKTINFO has
  // no `ipi_spec_dst` equivalent.
  let local_ip: core::net::IpAddr =
    core::net::IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb));

  // (1) Self-packet via membership: src matches our advertised AAAA.
  let self_src: SocketAddr = SocketAddr::from((our_v6, 5353));
  let self_events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(self_src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(|ev| ev.expect("routing event must be Ok"))
  .collect();
  assert_eq!(
    self_events
      .iter()
      .filter(|ev| matches!(
        ev,
        TestRoute::ToService(ts) if ts.event().is_probe_proposal()
      ))
      .count(),
    1,
    "the §8.2 proposal survives the advertised-source guess — an opt-in \
       convenience knob must not be able to delete one"
  );
  assert!(
    self_events.iter().any(|ev| matches!(
      ev,
      TestRoute::ToService(ts) if ts.event().is_question()
    )),
    "and so does the §8.1 defence: this datagram PROPOSES to take a unique name \
       we hold, and the guess matches every co-resident host publishing an \
       address we publish — so skipping the defence would let a real one take it"
  );

  // (2) Control: a foreign IPv6 source must still emit ProbeConflict on
  // the same payload.  Proves the guard is specific to src-set membership
  // and not some other suppression.
  let peer_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x0099);
  let peer_src: SocketAddr = SocketAddr::from((peer_v6, 5353));
  // The probe's §8.1 question routes ahead of its §8.2 proposal, so scan.
  let saw_proposal = route_events(
    &mut e,
    now,
    Received::new(peer_src, data, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| match ev.expect("control: routing event must be Ok") {
    TestRoute::ToService(ts) => ts.event().is_probe_proposal(),
    _ => false,
  });
  assert!(
    saw_proposal,
    "control: foreign IPv6 probe must still emit ProbeProposal"
  );

  // (3) What the membership branch DOES still withhold, and the discriminator
  // this test now turns on: an ordinary discovery question. It proposes nothing,
  // so §8.1 owes it no defence and `Answering::DefenceOnly` withholds it from a
  // matched source while `Answering::All` routes it from a foreign one.
  let mut qbuf = [0u8; 512];
  let qn = build_query_for_host(&mut qbuf, "Printer._ipp._tcp.local.");
  let mut routes_question = |src: SocketAddr| {
    route_events(
      &mut e,
      now,
      Received::new(src, &qbuf[..qn], Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    .any(|ev| {
      matches!(
        ev.expect("routing event must be Ok"),
        TestRoute::ToService(ts) if ts.event().is_question()
      )
    })
  };
  assert!(
    !routes_question(self_src),
    "IPv6 self-packet (src ∈ advertised AAAA) must not have its DISCOVERY \
       question answered as a peer's; local_ip == ff02::fb cannot detect this, \
       so the membership branch must catch it"
  );
  assert!(
    routes_question(peer_src),
    "control: the same question from a foreign IPv6 source is answered"
  );
}

/// The stretch between resolving a query handle and drawing its question is not
/// free: `poll_query_transmit` finds the handle by scanning a pool with no
/// capacity bound, and a preempted scan can take arbitrarily long whatever its
/// length. An instant the CALLER sampled — even one sampled on the statement
/// before the call — is therefore already history by the time the core weighs
/// it, so a question whose `QuerySpec::with_timeout` window shut during that
/// stretch would be admitted on the strength of a reading taken while the window
/// was still open, and the caller would be told a question was admitted inside a
/// window that had closed.
///
/// The clock is passed instead of a reading of it, so there is no parameter for
/// a stale reading to arrive through: the core samples at the comparison, after
/// the scan. This test burns real time in exactly that gap and then asks for the
/// question, with the window already shut.
///
/// The two halves differ only in how long resolution took, so what withholds the
/// question is the elapsed time and nothing else. And the withheld half stops at
/// withholding: the terminal stays with `handle_query_timeout`, whose wakeup
/// `poll_query_timeout` must still publish.
#[test]
fn a_window_that_shuts_during_handle_resolution_withholds_the_question() {
  use crate::{config::QuerySpec, wire::ResourceType};
  use core::time::Duration;

  /// The caller's window, wide enough that reaching the poll inside it is not a
  /// race and narrow enough that a scan can outlive it.
  const WINDOW: Duration = Duration::from_millis(300);
  /// What resolution costs when the window survives it — a small fraction of
  /// `WINDOW`, so the control half is not a race either.
  const SCAN_INSIDE: Duration = Duration::from_millis(20);
  /// What resolution costs when it outlives the window.
  const SCAN_PAST: Duration = Duration::from_millis(450);

  let mut e = build_endpoint();
  let mut buf = std::vec![0u8; 512];

  // Entries for the scan to walk, so the handle under test is genuinely found by
  // a linear pass over the pool rather than by a lookup that could not cost
  // anything.
  for i in 0..8u16 {
    let decoy = Name::try_from_str(&std::format!("decoy{i}.local.")).unwrap();
    e.try_start_query(QuerySpec::new(decoy, ResourceType::A), StdInstant::now())
      .unwrap();
  }

  // Control: resolution finishes well inside the window, and the question goes
  // out. Without this the assertion below would also pass on an endpoint that
  // never transmits for a query carrying a timeout at all.
  let inside = e
    .try_start_query(
      QuerySpec::new(
        Name::try_from_str("inside.local.").unwrap(),
        ResourceType::A,
      )
      .with_timeout(WINDOW),
      StdInstant::now(),
    )
    .unwrap();
  let inside_deadline = e
    .poll_query_timeout(inside)
    .expect("a query given a timeout must carry its absolute deadline");
  e.query_resolve_stall = Some(SCAN_INSIDE);
  assert!(
    StdInstant::now() < inside_deadline,
    "premise: the control's window must still be open when the poll begins"
  );
  assert!(
    e.poll_query_transmit(inside, StdInstant::now, &mut buf)
      .unwrap()
      .is_some(),
    "a question drawn while the caller's window is open must go out"
  );

  // The fault: resolution outlives the window.
  let past = e
    .try_start_query(
      QuerySpec::new(Name::try_from_str("past.local.").unwrap(), ResourceType::A)
        .with_timeout(WINDOW),
      StdInstant::now(),
    )
    .unwrap();
  let past_deadline = e
    .poll_query_timeout(past)
    .expect("a query given a timeout must carry its absolute deadline");
  e.query_resolve_stall = Some(SCAN_PAST);
  assert!(
    StdInstant::now() < past_deadline,
    "premise: the window must still be open when the poll begins, so the only \
     thing that can shut it is the resolution the endpoint is about to spend"
  );
  let drawn = e
    .poll_query_transmit(past, StdInstant::now, &mut buf)
    .unwrap();
  assert!(
    StdInstant::now() >= past_deadline,
    "premise: resolution must have outlived the window, or nothing was asked \
     past a deadline and the assertion below is vacuous"
  );
  assert!(
    drawn.is_none(),
    "the caller's window shut while the endpoint was still resolving the \
     handle, but the question was admitted anyway — the deadline was weighed \
     against an instant read before the scan instead of at the comparison"
  );

  // Withheld, not ended: the terminal belongs to `handle_query_timeout`, and the
  // wakeup that reaches it must still be published.
  assert!(
    e.poll_query(past).is_none(),
    "withholding a late question must not terminate the query"
  );
  assert_eq!(
    e.poll_query_timeout(past),
    Some(past_deadline),
    "the deadline the withheld question was weighed against must still be \
     scheduled, or no driver would ever wake to end the query"
  );
}

// ── pre-poll terminal freeze closes the race ────────────────

/// `handle_query_timeout` sets `done = true` BEFORE the caller has
/// had a chance to call `poll_query` and observe the terminal.  An
/// answer arriving in that window must NOT mutate `collected_answers`
/// or fire ToQuery events — the freeze must key off `is_done()`, not
/// only the deferred `terminal_emitted` latch.
#[test]
fn pre_poll_terminal_freeze_closes_race() {
  use crate::{
    config::QuerySpec,
    event::QueryUpdate,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let qn = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qn.clone(), ResourceType::A).with_timeout(Duration::from_millis(100));
  let h = e.try_start_query(spec, now).unwrap();

  // Drive `done = true` via handle_query_timeout, but do NOT call
  // poll_query yet — so terminal_emitted is still false.
  now = now.checked_add(Duration::from_millis(200)).unwrap();
  e.handle_query_timeout(h, now).unwrap();

  // Feed a matching response.  Without the fix the answer
  // would mutate collected_answers because terminal_emitted is still
  // false even though is_done is true.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&qn, 120, Ipv4Addr::new(10, 0, 0, 7), false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];
  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let to_query_events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .filter_map(|ev| match ev {
    TestRoute::ToQuery(tq) if matches!(tq.event(), QueryEvent::Answer(_)) => Some(tq.handle()),
    _ => None,
  })
  .collect();
  assert!(
    !to_query_events.contains(&h),
    "ToQuery events must NOT fire for is_done query (pre-poll); \
       got {to_query_events:?}"
  );

  // Now observe terminal — and assert no answer was collected.
  assert!(matches!(
    e.poll_query(h),
    Some(QueryUpdate::Timeout | QueryUpdate::Done)
  ));
  let answers: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert!(
    answers.is_empty(),
    "collected_answers must be empty — the post-done answer must NOT \
       have been applied to the Query; got {answers:?}"
  );
  e.cancel_query(h).unwrap();
}

// ── TTL=0 records bypass route-level fan-out ─────────────────

/// A QR=0 answer with TTL=0 (goodbye / withdrawal) must not trigger
/// any service-side event — no ProbeConflict for a matching instance
/// name, no HostConflict for a matching host, no KnownAnswer for a
/// matching service_type.  The peer is WITHDRAWING the record, not
/// claiming it.  Cache layer still observes the removal independently.
#[test]
fn qr0_ttl_zero_does_not_emit_service_events() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host.clone(), 631, 120);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 1));
  let now = StdInstant::now();
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // QR=0 packet with a TTL=0 A answer for our HOST name (would
  // normally trigger HostConflict + KnownAnswer).
  let mut buf = [0u8; 512];
  let header = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&host, 0, Ipv4Addr::new(10, 0, 0, 2), false)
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
    "QR=0 TTL=0 record must NOT yield any RouteEvent; got {events:?}"
  );

  // Also exercise instance-name (would have been ProbeConflict) and
  // service_type (would have been KnownAnswer).
  for record_name in [&inst, &Name::try_from_str("_ipp._tcp.local.").unwrap()] {
    let mut buf2 = [0u8; 512];
    let header = Header::new();
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf2, header).unwrap();
    b.push_a_answer(record_name, 0, Ipv4Addr::new(10, 0, 0, 3), false)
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
      "QR=0 TTL=0 for {} must NOT yield any RouteEvent; got {events:?}",
      record_name.as_str()
    );
  }
}

// ── iterator terminates after parse errors ───────────────────

/// A malformed answer/authority record must not pin the iterator
/// A malformed answer section must fail upfront in `handle` rather than
/// trapping any caller in an infinite iterator loop.
#[test]
fn malformed_record_does_not_loop_forever() {
  use crate::wire::Header;
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();

  // Build a packet with a malformed answer.  Hand-craft: header
  // claims 1 answer but the body is empty so parsing fails.
  let mut buf = [0u8; 32];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  hdr.set_answer_count(1);
  let header_len = hdr.write_into(&mut buf).unwrap();
  let pkt = &buf[..header_len]; // body absent -> malformed answer

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let res = e.handle(
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  );
  assert!(
    matches!(res, Err(HandleError::Parse(_))),
    "truncated answer section must return Err(HandleError::Parse) upfront"
  );
}

// ── answer_questions=false suppresses Question events ────────

/// When `EndpointConfig::answer_questions` is false, no
/// `ServiceEvent::Question` events fire — the registered service
/// stays passive even when peer queries match its names.
#[test]
fn answer_questions_false_suppresses_question_events() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([7u8; 32]);
  let cfg = EndpointConfig::new().with_answer_questions(false);
  let mut e = TestEndp::try_new(cfg, rng);
  let st = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("WebServer._http._tcp.local.").unwrap();
  let host = Name::try_from_str("web.local.").unwrap();
  let recs = ServiceRecords::new(st.clone(), inst.clone(), host, 80, 120);
  let now = StdInstant::now();
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // QR=0 packet with a question for the registered instance name.
  let mut buf = [0u8; 512];
  let header = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_question(
    &inst,
    ResourceType::Any,
    crate::wire::ResourceClass::In,
    false,
  )
  .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  let question_events: std::vec::Vec<_> = events
    .iter()
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_question()))
    .collect();
  assert!(
    question_events.is_empty(),
    "answer_questions=false must suppress ServiceEvent::Question; \
       got {question_events:?}"
  );
}

/// `answer_questions=false` suppresses DISCOVERY, not the RFC 6762 §8.1 defence
/// of a name this endpoint has already claimed.
///
/// §8.1 puts the defence on the responder as a duty: "it is important that when
/// a device receives a probe query for a name that it is currently using, it
/// SHOULD generate its response to defend that name immediately and send it as
/// quickly as possible." Suppressing it leaves the prober unanswered, and §8.1's
/// own next step is that an unanswered prober claims the name — so a passive
/// endpoint would keep advertising a name a conforming peer has just taken, with
/// nothing left to resolve it.
///
/// The exemption is drawn as narrowly as the duty. Each negative below is a way
/// the exemption could be over-wide, and is asserted separately.
#[test]
fn answer_questions_false_still_defends_a_probed_unique_name() {
  use core::net::SocketAddr;

  use rand::SeedableRng;

  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };

  const INSTANCE: &str = "WebServer._http._tcp.local.";
  const SERVICE_TYPE: &str = "_http._tcp.local.";
  const HOST: &str = "web.local.";

  /// A peer's §8.1 probe: QR=0, a question for `qname`, and the proposed record
  /// in the Authority Section (§8.2 requires it there). `with_authority` off
  /// makes it an ordinary query instead, which is the discovery case.
  fn probe_for(qname: &str, with_authority: bool, buf: &mut [u8; 512]) -> usize {
    let name = Name::try_from_str(qname).unwrap();
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(buf, Header::new()).unwrap();
    b.push_question(
      &name,
      ResourceType::Any,
      crate::wire::ResourceClass::In,
      false,
    )
    .unwrap();
    if with_authority {
      let target = Name::try_from_str("rival-host.local.").unwrap();
      b.push_srv_authority(&name, 120, 0, 0, 9999, &target)
        .unwrap();
    }
    b.finish().unwrap()
  }

  let mut e = {
    let rng = rand::rngs::StdRng::from_seed([9u8; 32]);
    let cfg = EndpointConfig::new().with_answer_questions(false);
    TestEndp::try_new(cfg, rng)
  };
  let now = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str(SERVICE_TYPE).unwrap(),
    Name::try_from_str(INSTANCE).unwrap(),
    Name::try_from_str(HOST).unwrap(),
    80,
    120,
  );
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let mdns_peer: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let mut questions_for = |qname: &str, with_authority: bool, src: SocketAddr| -> usize {
    let mut buf = [0u8; 512];
    let n = probe_for(qname, with_authority, &mut buf);
    route_events(
      &mut e,
      now,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    .map(Result::unwrap)
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_question()))
    .count()
  };

  assert_eq!(
    questions_for(INSTANCE, true, mdns_peer),
    1,
    "a probe for our INSTANCE name must reach the service even with \
     answer_questions=false: §8.1 requires defending a name we are using, and an \
     unanswered prober claims it"
  );
  assert_eq!(
    questions_for(HOST, true, mdns_peer),
    1,
    "and a probe for our HOST name likewise — it is the other unique name this \
     service owns"
  );
  assert_eq!(
    questions_for(SERVICE_TYPE, true, mdns_peer),
    0,
    "but NOT the shared service type: many responders own it, so a query naming \
     it is discovery and not a uniqueness probe, however it is shaped"
  );
  assert_eq!(
    questions_for(INSTANCE, false, mdns_peer),
    0,
    "and not an ordinary query for the same name: no Authority Section means the \
     peer is asking about the name, not proposing to take it"
  );
  assert_eq!(
    questions_for(INSTANCE, true, "192.168.1.77:40404".parse().unwrap()),
    0,
    "and not one from an ephemeral port: a real prober multicasts from 5353, and \
     admitting an off-path sender would make passive endpoints answer on demand"
  );
}

/// The §8.1 exemption is owed to a datagram that PROPOSES to take the questioned
/// name — not to every QR=0 datagram whose header declares an Authority Section.
///
/// RFC 6762 §8.2 defines the probe by what it carries: "each host populates the
/// query message's Authority Section with the record or records with the rdata
/// that it would be proposing to use". A query carrying no such record for the
/// name it asks about is an ordinary query however its NSCOUNT reads, and
/// `answer_questions(false)` suppresses ordinary queries — so admitting one
/// walks a discovery query out to the service response path and past the whole
/// point of the configuration. A nonzero NSCOUNT costs an attacker two bytes.
///
/// # …but an unreadable QUESTION SECTION still releases the defence
///
/// The last case is the one that reads backwards and must not be "corrected".
/// This gate OVER-approximates on an undecidable Question Section, unlike
/// `RouteEvents::authority_proposes_for`, which fails closed. The two are not
/// inconsistent: withholding a §8.2 proposal decides nothing, because the fold's
/// only terminal value for a datagram it cannot read is an abandonment, and an
/// abandonment changes nothing. Withholding a §8.1 DEFENCE is not symmetric —
/// §8.1 requires a host that is not probing to defend a name it has established,
/// and refusing here would let a prober whose questions will not read take an
/// advertised name from a passive endpoint. `QuestionsUnreadable` is reachable
/// only from a record already matched to the questioned name in class IN, so the
/// datagram is probe-shaped before the question is asked.
#[test]
fn answer_questions_false_defends_only_against_a_real_proposal() {
  use core::net::SocketAddr;

  use rand::SeedableRng;

  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };

  const INSTANCE: &str = "WebServer._http._tcp.local.";
  const SERVICE_TYPE: &str = "_http._tcp.local.";
  const HOST: &str = "web.local.";

  // A QR=0 query asking about `qname`, with `authority_owner`'s SRV proposed (or
  // nothing at all when it is `None`).
  let query = |qname: &str, authority_owner: Option<&str>| -> std::vec::Vec<u8> {
    let mut buf = [0u8; 512];
    let name = Name::try_from_str(qname).unwrap();
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(
      &name,
      ResourceType::Any,
      crate::wire::ResourceClass::In,
      false,
    )
    .unwrap();
    if let Some(owner) = authority_owner {
      let owner = Name::try_from_str(owner).unwrap();
      let target = Name::try_from_str("rival-host.local.").unwrap();
      b.push_srv_authority(&owner, 120, 0, 0, 9999, &target)
        .unwrap();
    }
    let n = b.finish().unwrap();
    buf[..n].to_vec()
  };

  // The same query, but its Authority Section is a claim in the header and five
  // bytes of rubbish on the wire.
  let mut declared_only = query(INSTANCE, None);
  declared_only[9] = 1; // NSCOUNT
  declared_only.extend_from_slice(&[0x05, b'h', b'e', b'l', b'l']);

  // A genuine probe for our instance name, with a SECOND question spliced in
  // whose QNAME is a compression pointer to its own offset. `try_parse` consumes
  // the two pointer bytes without following them, so the section still parses and
  // the authority record is still surfaced — but the QNAME will not decode, so
  // admission answers `QuestionsUnreadable` for the datagram.
  let unreadable_questions = {
    let good = query(INSTANCE, Some(INSTANCE));
    let qlen = {
      let mut k = 0usize;
      for label in INSTANCE.trim_end_matches('.').split('.') {
        k += 1 + label.len();
      }
      k + 1 + 4 // root terminator + QTYPE + QCLASS
    };
    let mut d: std::vec::Vec<u8> = std::vec::Vec::new();
    d.extend_from_slice(&good[..12]);
    d[5] = 2; // QDCOUNT 1 -> 2
    d.extend_from_slice(&good[12..12 + qlen]);
    let at = 12 + qlen;
    #[allow(clippy::cast_possible_truncation)]
    d.extend_from_slice(&[0xC0 | ((at >> 8) as u8), at as u8]);
    d.extend_from_slice(&ResourceType::Any.to_u16().to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    d.extend_from_slice(&good[12 + qlen..]);
    d
  };

  let mut e = {
    let rng = rand::rngs::StdRng::from_seed([11u8; 32]);
    let cfg = EndpointConfig::new().with_answer_questions(false);
    TestEndp::try_new(cfg, rng)
  };
  let now = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str(SERVICE_TYPE).unwrap(),
    Name::try_from_str(INSTANCE).unwrap(),
    Name::try_from_str(HOST).unwrap(),
    80,
    120,
  );
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let peer: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let mut questions_for = |datagram: &[u8]| -> usize {
    // `filter_map` and not `unwrap`: the truncated-authority case below yields a
    // parse error of its own, which is not what this fixture is measuring.
    route_events(
      &mut e,
      now,
      Received::new(peer, datagram, Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    .filter_map(Result::ok)
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_question()))
    .count()
  };

  assert_eq!(
    questions_for(&query(INSTANCE, Some(INSTANCE))),
    1,
    "CONTROL: a genuine probe for our instance name still gets its §8.1 defence, \
     so every negative below is the gate and not the fixture"
  );
  assert_eq!(
    questions_for(&query(INSTANCE, Some("printer._ipp._tcp.local."))),
    0,
    "an Authority record for somebody ELSE'S name proposes nothing about ours — \
     the datagram is a discovery query with a passenger, and passive mode \
     suppresses discovery"
  );
  assert_eq!(
    questions_for(&query(INSTANCE, Some(HOST))),
    0,
    "and a proposal for our HOST name is not a proposal for our INSTANCE name: \
     the gate is per questioned name, not per datagram"
  );
  assert_eq!(
    questions_for(&declared_only),
    0,
    "a nonzero NSCOUNT is a claim about the datagram, not a proposed record in \
     it — undecodable authority bytes must not buy a response out of an endpoint \
     configured not to answer"
  );
  // PRECONDITION: the section really is undecidable, so the assertion below is
  // about the gate's disposition and not about a datagram that reads fine.
  {
    let reader = crate::wire::MessageReader::try_parse(&unreadable_questions).unwrap();
    assert!(
      reader
        .questions()
        .any(|q| !crate::endpoint::name_fully_decodes(&q.qname())),
      "precondition: one QNAME really does fail to decode"
    );
    assert_eq!(
      reader.authority().count(),
      1,
      "precondition: the authority record is still surfaced, so the gate reaches \
       the question section at all"
    );
  }
  assert_eq!(
    questions_for(&unreadable_questions),
    1,
    "FAIL-OPEN, deliberately: this gate releases a §8.1 defence of a name already \
     established, against a datagram carrying a proposed record at that name in \
     class IN. Failing closed on a Question Section that will not read would let \
     a prober take an advertised name from a passive endpoint. The §8.2 proposal \
     route answers the same input the opposite way because withholding a proposal \
     decides nothing"
  );
}

// ── duplicate_questions_suppressed increments only on real suppression ──

/// `duplicate_questions_suppressed` must ONLY be incremented when
/// `note_duplicate_question` actually consumed a transmit slot.
///
/// Two sub-cases:
///   (a) When the query is `awaiting_send_confirm` (initial datagram sent but
///       not yet confirmed), `note_duplicate_question` returns false and the
///       counter must NOT advance.
///   (b) After confirmation + timeout arms the next retry,
///       `note_duplicate_question` returns true and the counter advances.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn duplicate_questions_suppressed_only_on_real_suppression() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
  };

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qname.clone(), ResourceType::A);
  let h = e.try_start_query(spec, now).unwrap();

  // Build a peer QM question packet matching our query (QR=0, source port 5353).
  let mut pkt_buf = [0u8; 512];
  let hdr = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pkt_buf, hdr).unwrap();
  b.push_question(&qname, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = pkt_buf[..n].to_vec();

  let multicast_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251));
  let peer_src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 2), 5353u16));

  // (a) Drain the initial transmit without confirming → awaiting_send_confirm=true.
  let mut tx_buf = std::vec![0u8; 512];
  let tx = e.poll_query_transmit(h, || now, &mut tx_buf).unwrap();
  assert!(
    tx.is_some(),
    "newly-started query must have an initial transmit pending"
  );
  // Do NOT call note_query_transmit_outcome — leave the query awaiting confirm.
  // Now feed the peer question: note_duplicate_question → returns false → no bump.
  {
    let mut events = e
      .handle(
        now,
        Received::new(peer_src, &pkt, Provenance::Unknown).with_local_ip(multicast_ip),
      )
      .unwrap();
    while events.next().is_some() {}
  }
  let snap_awaiting = e.stats();
  assert_eq!(
    snap_awaiting.duplicate_questions_suppressed, 0,
    "(a) no suppression while awaiting send confirm; got {snap_awaiting:?}"
  );

  // (b) Confirm the send, advance time to arm next retry, then feed the peer
  // question again → note_duplicate_question returns true → counter advances.
  e.note_query_delivery(h, now, TransmitDelivery::ALL); // confirm
  now += Duration::from_secs(10); // past the first retry deadline (~1s)
  e.handle_query_timeout(h, now).unwrap(); // arms transmit_pending = true

  {
    let mut events = e
      .handle(
        now,
        Received::new(peer_src, &pkt, Provenance::Unknown).with_local_ip(multicast_ip),
      )
      .unwrap();
    while events.next().is_some() {}
  }
  let snap_suppressed = e.stats();
  assert_eq!(
    snap_suppressed.duplicate_questions_suppressed, 1,
    "(b) one suppression expected after arming next retry; got {snap_suppressed:?}"
  );
}

// ── IPv6 link-local self-check is interface-scoped ──────────

/// IPv6 link-local addresses (`fe80::/10`) are scoped per interface.
/// Two unrelated hosts on different interfaces can both pick `fe80::1`
/// without conflict.  Previously the self-loopback membership check
/// compared bare addresses, so a peer using the same link-local on a
/// different interface would be wrongly classified as self and
/// suppressed.
///
/// Test: register a service publishing `fe80::1` scoped to interface
/// index 2, then feed back packets with `src = fe80::1`.  A DISCOVERY question
/// must:
///   * be suppressed when delivered with `interface_index == 2` (true
///     self-loopback), AND
///   * be routed normally when delivered with `interface_index == 3` (a remote
///     peer on another interface).
///
/// The §8.2 proposal and the §8.1 defence are routed in BOTH cases: an
/// address-based guess must not be able to delete either. See `Admits`.
#[test]
fn ipv6_link_local_self_check_is_interface_scoped() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::{Ipv6Addr, SocketAddr};

  // signal (b) is opt-in. This test validates the legacy
  // advertised-source fallback's interface-scoped behaviour.
  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([99u8; 32]);
  let mut e = TestEndp::try_new(
    EndpointConfig::new().with_trust_advertised_src_as_self(true),
    rng,
  );
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host, 631, 120);
  let our_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
  // Bound to interface index 2 — packets arriving on any other interface
  // with src = fe80::1 must be treated as peer, not self.
  recs.add_aaaa_scoped(our_v6, 2);
  let now = StdInstant::now();
  let _handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let mut buf = [0u8; 512];
  let hdr = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  // §8.1's question, which is what makes this a probe (see
  // `build_probe_srv_authority`).
  b.push_question(
    &inst,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  b.push_srv_authority(
    &inst,
    120,
    0,
    0,
    8080,
    &Name::try_from_str("other-host.local.").unwrap(),
  )
  .unwrap();
  let n = b.finish().unwrap();
  let data = &buf[..n];

  let local_ip: core::net::IpAddr =
    core::net::IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb));
  let self_src: SocketAddr = SocketAddr::from((our_v6, 5353));

  // (1) Self-loopback: same address, same interface (ifindex=2).
  let self_events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(self_src, data, Provenance::Unknown)
      .with_interface(Some(2))
      .with_local_ip(local_ip),
  )
  .into_iter()
  .map(|ev| ev.expect("event must be Ok"))
  .collect();
  assert!(
    self_events.iter().any(|ev| matches!(
      ev,
      TestRoute::ToService(ts) if ts.event().is_probe_proposal()
    )),
    "its §8.2 proposal is still adjudicated"
  );
  assert!(
    self_events.iter().any(|ev| matches!(
      ev,
      TestRoute::ToService(ts) if ts.event().is_question()
    )),
    "…and so is its §8.1 defence: this datagram proposes to take a unique name \
       we hold, and the guess cannot tell a co-resident responder from our own \
       echo"
  );

  // (2) Foreign peer on a different interface (ifindex=3) using the
  //     same numeric link-local.  This is the regression case — must
  //     route as ProbeConflict, not be silently dropped.
  // The probe's §8.1 question routes ahead of its §8.2 proposal, so scan.
  let saw_proposal = route_events(
    &mut e,
    now,
    Received::new(self_src, data, Provenance::Unknown)
      .with_interface(Some(3))
      .with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| match ev.expect("event must be Ok") {
    TestRoute::ToService(ts) => ts.event().is_probe_proposal(),
    _ => false,
  });
  assert!(
    saw_proposal,
    "link-local from ifindex=3 must emit ProbeProposal (not be misclassified \
       as self because of bare-address match)"
  );

  // (3) The interface scoping itself, read off what the guess still withholds:
  //     an ordinary discovery question, which proposes nothing and so is owed no
  //     §8.1 defence. Withheld on OUR interface, answered on any other.
  let mut qbuf = [0u8; 512];
  let qn = build_query_for_host(&mut qbuf, "Printer._ipp._tcp.local.");
  let mut routes_question = |ifindex: u32| {
    route_events(
      &mut e,
      now,
      Received::new(self_src, &qbuf[..qn], Provenance::Unknown)
        .with_interface(Some(ifindex))
        .with_local_ip(local_ip),
    )
    .into_iter()
    .any(|ev| {
      matches!(
        ev.expect("event must be Ok"),
        TestRoute::ToService(ts) if ts.event().is_question()
      )
    })
  };
  assert!(
    !routes_question(2),
    "link-local from OUR interface (ifindex=2) must not have its discovery \
       question answered as a peer's"
  );
  assert!(
    routes_question(3),
    "the same address on ifindex=3 is a peer, and its discovery question is \
       answered — the bare-address match must not decide this"
  );
}

/// Same as above but with two queries that BOTH should receive the
/// answer: one registered with `ResourceType::Any` and one with the
/// exact rtype.  Both routes are compatible, so the same answer record
/// must produce TWO `ToQuery(Answer)` events.
#[test]
fn response_answer_fans_out_to_any_and_specific_routes() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();

  let spec_a = QuerySpec::new(qname.clone(), ResourceType::A);
  let h_a = e.try_start_query(spec_a, now).unwrap();
  let spec_any = QuerySpec::new(qname.clone(), ResourceType::Any);
  let h_any = e.try_start_query(spec_any, now).unwrap();

  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&qname, 120, Ipv4Addr::new(10, 0, 0, 9), false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter();

  let mut answer_handles: std::vec::Vec<QueryHandle> = std::vec::Vec::new();
  for ev in events {
    let ev = ev.unwrap();
    if let TestRoute::ToQuery(tq) = ev
      && let QueryEvent::Answer(_) = tq.event()
    {
      answer_handles.push(tq.handle());
    }
  }

  assert!(
    answer_handles.contains(&h_a),
    "A-specific query must receive the A answer; handles={answer_handles:?}"
  );
  assert!(
    answer_handles.contains(&h_any),
    "Any-wildcard query must also receive the A answer; handles={answer_handles:?}"
  );
  assert_eq!(
    answer_handles.len(),
    2,
    "exactly two ToQuery(Answer) events expected (one per compatible route); \
       got {answer_handles:?}"
  );
}

/// corollary: `WriteOff` zeroes ONLY its own family's debt and leaves the
/// other family's owed untouched — a down family must not drag the live one's
/// budget down with it. (Complements `withdrawal_writeoff_family_completes`,
/// which checks the completion path.)
#[test]
fn writeoff_only_zeroes_its_own_family() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(ServiceSpec::new(recs.clone()), now)
    .unwrap();
  let snap = crate::service::WithdrawalSnapshot::announced(
    recs,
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

  // v4 written off (its debt → 0); v6 transiently busy (Retry, debt intact).
  ep.note_route_withdrawal_result(
    h,
    now,
    super::super::WithdrawalSend::WriteOff,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "WriteOff zeroes ONLY v4; v6's full budget is untouched"
  );
}

/// Regression: a rename-window teardown where the current
/// goodbye and the old-name goodbye EACH fit the driver scratch individually
/// but their COMBINED message would not. The old single-datagram encoder failed
/// to encode (combined > scratch) and the ceiling then freed the route having
/// sent NEITHER name. Emitting the two as SEPARATE single-name datagrams
/// withdraws both. The `len1 + len2 > scratch` assertion proves a combined
/// message would not have fit — i.e. the split was necessary.
#[test]
fn dual_name_each_fits_but_combined_would_not() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let new_name = Name::try_from_str("New._ipp._tcp.local.").unwrap();

  // A big TXT on BOTH names so each single-name goodbye is sizeable; sized so
  // each fits a modest scratch but the two combined do not.
  let big_seg = || std::vec![b'x'; 240];
  let mut recs_b = ServiceRecords::new(stype.clone(), new_name.clone(), host.clone(), 631, 120);
  for _ in 0..4 {
    recs_b.add_txt_segment(big_seg());
  }
  let h = ep
    .try_register_service(ServiceSpec::new(recs_b.clone()), now)
    .unwrap();

  let mut old_records = ServiceRecords::new(stype, old_name.clone(), host, 631, 120);
  for _ in 0..4 {
    old_records.add_txt_segment(big_seg());
  }
  let owned_full = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );

  // The rename happened first → its old-name goodbye is its own detached item;
  // the teardown then begins the route-attached current-name withdrawal. Two
  // independent items, each its own single-name datagram.
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        owned_full.clone(),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  let snap = crate::service::WithdrawalSnapshot::announced(
    recs_b,
    on_both(owned_full, std::vec::Vec::new(), std::vec::Vec::new()),
  );
  ep.begin_withdrawal(h, snap, now);

  // A scratch that fits each single-name goodbye but NOT their combined message.
  let mut buf = std::vec![0u8; 1600];

  // Both items are due at `now` and each emits its OWN single-name datagram.
  // Capture each name's length regardless of poll order, driving each by its
  // returned token.
  let mut len_new = 0usize;
  let mut len_old = 0usize;
  for _ in 0..2 {
    let round = ep
      .poll_withdrawal_transmit(now, &mut buf)
      .expect("each single-name goodbye fits its own datagram");
    let (len, token) = (round.len(), round.token());
    let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
    let mut saw_new = false;
    let mut saw_old = false;
    for r in reader.answers() {
      if r.rtype() == crate::wire::ResourceType::Srv {
        if names_match(&new_name, &r.name()) {
          saw_new = true;
        } else if names_match(&old_name, &r.name()) {
          saw_old = true;
        }
      }
    }
    if saw_new {
      assert!(!saw_old, "the current name rides its OWN datagram");
      len_new = len;
    } else {
      assert!(saw_old, "the other datagram carries the old name");
      len_old = len;
    }
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert!(
    len_new > 0 && len_old > 0,
    "BOTH names were withdrawn, each in its own datagram"
  );

  // Each single-name datagram fits the scratch, but their COMBINED size would
  // overflow it — proving the split into independent items was necessary (the
  // old combined encoder would have failed and dropped both names).
  assert!(len_new <= buf.len() && len_old <= buf.len());
  assert!(
    len_new + len_old > buf.len(),
    "combined message ({len_new} + {len_old} = {}) would exceed the {}-byte scratch",
    len_new + len_old,
    buf.len()
  );
}

// ── route iterator: ADDITIONAL-section parse error + TTL=0 withdrawal ──

/// A malformed record in the ADDITIONAL section of a QR=1 response must
/// surface upfront as `HandleError::Parse` from `Endpoint::handle`, not be
/// silently swallowed. The header overstates ARCOUNT, so whole-message section
/// validation rejects the truncated additional record before routing.
#[test]
fn additional_section_malformed_record_surfaces_parse_error() {
  use crate::{config::QuerySpec, wire::ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let _h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();

  // QR=1 response, ARCOUNT=2: record 0 is a well-formed A for the query name,
  // record 1 is a truncated name (label length 16 with a single trailing byte).
  let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
  msg.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 2]); // QR=1, ar=2
  msg.extend_from_slice(&[
    7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
  ]);
  msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  msg.extend_from_slice(&120u32.to_be_bytes()); // TTL
  msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  msg.extend_from_slice(&[10, 0, 0, 7]);
  msg.extend_from_slice(&[0x10, b'x']); // record 1: label len 16, only 1 byte → parse error

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let res = e.handle(
    now,
    Received::new(src, &msg, Provenance::Unknown).with_local_ip(local_ip),
  );
  assert!(
    matches!(res, Err(HandleError::Parse(_))),
    "a malformed additional record must surface HandleError::Parse upfront"
  );
}

/// A TTL-0 positive record is the RFC 6762 §10.1 goodbye encoding — it tells
/// every peer to DELETE the record — so publishing a service at it advertises
/// and retracts in the same datagram. TTL 1 refreshes at 0.8 s, inside §8.3's
/// one-second floor on unsolicited responses, so the record cannot be kept alive
/// at a legal rate; both also truncate the periodic refresh interval to zero,
/// which re-arms an `Established` service at `now`.
///
/// `Service::try_new` is crate-private, so registration is the only way to build
/// one and this guard is total.
#[test]
fn registration_rejects_a_ttl_below_the_advertisable_minimum() {
  for ttl in [0u32, 1] {
    let mut e = build_endpoint();
    let err =
      match e.try_register_service(spec_with_ttl("P._ipp._tcp.local.", ttl), StdInstant::now()) {
        Ok(_) => panic!("a TTL of {ttl} s must be rejected, not clamped or accepted"),
        Err(e) => e,
      };
    assert!(
      matches!(err, RegisterServiceError::TtlTooSmall(t) if t == ttl),
      "expected TtlTooSmall({ttl}), got {err:?}"
    );
    assert!(
      e.services.iter().next().is_none(),
      "a rejected registration must reserve no name"
    );
  }
}

/// The smallest TTL that IS advertisable, driven end-to-end: it registers, it
/// reaches `Established`, and its periodic refresh re-arms a full RFC 6762 §8.3
/// announce interval out rather than at `now`. A zero-length interval would make
/// the service re-announce on every tick forever.
#[test]
fn the_minimum_ttl_registers_and_refreshes_no_faster_than_the_announce_floor() {
  use core::time::Duration;

  let mut e = build_endpoint();
  let base = StdInstant::now();
  let h = e
    .try_register_service(
      spec_with_ttl("P._ipp._tcp.local.", crate::constants::MIN_SERVICE_TTL_SECS),
      base,
    )
    .expect("the minimum TTL is advertisable");

  let mut buf = std::vec![0u8; 4096];
  let mut now = base;
  for _ in 0..40 {
    now = e
      .poll_service_timeout(h)
      .filter(|d| *d > now)
      .unwrap_or(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      e.note_service_delivery(h, now, TransmitDelivery::ALL);
    }
    if svc_state(&e, h) == crate::ServiceState::Established {
      break;
    }
  }
  assert_eq!(
    svc_state(&e, h),
    crate::ServiceState::Established,
    "a minimum-TTL service must still complete the §8.1/§8.3 sequence"
  );

  // Two consecutive refresh rounds, each fired at its own deadline: both the
  // deadline the announce phase left and the one the refresh confirm installs
  // must clear the one-second floor.
  for round in 0..2 {
    let due = e
      .poll_service_timeout(h)
      .expect("an Established service re-announces periodically");
    assert!(
      due >= now + Duration::from_secs(1),
      "round {round}: the periodic refresh re-armed inside the §8.3 one-second \
       floor, so the service repumps"
    );
    now = due;
    e.handle_service_timeout(h, now).unwrap();
    let mut sent = 0usize;
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      sent += 1;
      e.note_service_delivery(h, now, TransmitDelivery::ALL);
    }
    assert_eq!(
      sent, 1,
      "round {round}: one fired refresh deadline is one unsolicited response"
    );
  }
}

/// A service type unrelated to the instance name would publish a PTR whose
/// owner the instance's SRV does not belong to — internally inconsistent on
/// the wire. `ServiceRecords::new` documents the parent-label-sequence
/// requirement but cannot enforce it (it is an infallible constructor), so
/// registration is where it is caught.
#[test]
fn registration_rejects_a_service_type_that_is_not_the_instance_parent() {
  let mut e = build_endpoint();
  let err = match e.try_register_service(
    spec_with_names("_http._tcp.local.", "MyPrinter._ipp._tcp.local."),
    StdInstant::now(),
  ) {
    Ok(_) => panic!("an unrelated service type must be rejected"),
    Err(e) => e,
  };
  assert!(
    matches!(
      &err,
      RegisterServiceError::ServiceTypeNotParent(d)
        if d.service_type().as_str() == "_http._tcp.local."
        && d.instance().as_str() == "myprinter._ipp._tcp.local."
    ),
    "expected ServiceTypeNotParent, got {err:?}"
  );
  assert!(
    e.services.iter().next().is_none(),
    "a rejected registration must reserve no name"
  );
}

/// RFC 6763 §4.1.1 stores `<Instance>` as a SINGLE DNS label, so a Service
/// Instance Name has EXACTLY one label more than its service type — never two
/// or more. Two extra labels is not a valid instance of that service type
/// even though `service_type` names a real suffix of it.
#[test]
fn registration_rejects_an_instance_with_more_than_one_extra_label() {
  let mut e = build_endpoint();
  let err = match e.try_register_service(
    spec_with_names("_ipp._tcp.local.", "a.b._ipp._tcp.local."),
    StdInstant::now(),
  ) {
    Ok(_) => panic!("two extra labels is not a single <Instance> label"),
    Err(e) => e,
  };
  assert!(
    matches!(err, RegisterServiceError::ServiceTypeNotParent(_)),
    "expected ServiceTypeNotParent, got {err:?}"
  );
}

/// The guard must not reject a spelling that differs only in CASE — RFC 6762
/// §16 makes DNS names case-insensitive, so a stricter-than-the-wire check
/// here would be a regression for a caller who spells their service type in
/// another case than their instance name's suffix.
#[test]
fn registration_accepts_a_case_differing_service_type() {
  let mut e = build_endpoint();
  e.try_register_service(
    spec_with_names("_IPP._TCP.LOCAL.", "MyPrinter._ipp._tcp.local."),
    StdInstant::now(),
  )
  .expect("a case-differing service type is the same owner on the wire");
}

/// Nor may it reject a spelling that differs only in the optional trailing
/// root dot — `device.local` and `device.local.` are one DNS owner (see
/// [`Name::same_owner`]), and this guard extends that same rule to the
/// parent/child relation.
#[test]
fn registration_accepts_a_trailing_dot_differing_service_type() {
  let mut e = build_endpoint();
  // service_type has no trailing dot; instance's parent portion does.
  e.try_register_service(
    spec_with_names("_ipp._tcp.local", "MyPrinter._ipp._tcp.local."),
    StdInstant::now(),
  )
  .expect("a trailing-dot-differing service type is the same owner on the wire");

  let mut e2 = build_endpoint();
  // The reverse: service_type has a trailing dot, the instance's does not.
  e2.try_register_service(
    spec_with_names("_ipp._tcp.local.", "MyPrinter._ipp._tcp.local"),
    StdInstant::now(),
  )
  .expect("a trailing-dot-differing service type is the same owner on the wire");
}

/// RFC 6763 §4.1.2 defines `<Service>` as exactly two labels, so the DNS
/// root can never be a valid service type — even though `Name::is_parent_of`
/// correctly treats the root as the immediate parent of any single-label
/// instance, which would otherwise let this registration through the
/// parent-label-sequence check `try_register_service` runs next. This is the
/// guard that must still catch it.
#[test]
fn registration_rejects_a_root_service_type() {
  let mut e = build_endpoint();
  let err = match e.try_register_service(spec_with_names("", "printer"), StdInstant::now()) {
    Ok(_) => panic!("a root service type must be rejected"),
    Err(e) => e,
  };
  assert!(
    matches!(
      &err,
      RegisterServiceError::ServiceTypeIsRoot(instance) if instance.as_str() == "printer."
    ),
    "expected ServiceTypeIsRoot, got {err:?}"
  );
  assert!(
    e.services.iter().next().is_none(),
    "a rejected registration must reserve no name"
  );
}

#[test]
fn registration_rejects_structurally_invalid_service_types() {
  let now = StdInstant::now();
  for (stype, inst) in [
    ("_ipp", "x._ipp"),
    ("_ipp._tcp.", "x._ipp._tcp."),
    ("a.b._ipp._tcp.local.", "x.a.b._ipp._tcp.local."),
    ("foo.local.", "x.foo.local."),
    ("_ipp._sctp.local.", "x._ipp._sctp.local."),
    ("_._tcp.local.", "x._._tcp.local."),
    ("_123._tcp.local.", "x._123._tcp.local."),
    ("_-ipp._tcp.local.", "x._-ipp._tcp.local."),
    ("_ipp--v2._tcp.local.", "x._ipp--v2._tcp.local."),
    (
      "_abcdefghijklmnop._tcp.local.",
      "x._abcdefghijklmnop._tcp.local.",
    ),
    (
      "_printer._sub._ipp._tcp.local.",
      "x._printer._sub._ipp._tcp.local.",
    ),
  ] {
    let mut e = build_endpoint();
    let err = e
      .try_register_service(spec_with_names(stype, inst), now)
      .expect_err("structurally invalid service_type must be rejected");
    assert!(
      matches!(&err, RegisterServiceError::InvalidServiceType(n) if n.same_owner(&Name::try_from_str(stype).unwrap())),
      "expected InvalidServiceType for ({stype}, {inst}), got {err:?}"
    );
    assert!(
      e.services.iter().next().is_none(),
      "a rejected registration must reserve no name"
    );
  }

  // Non-local unicast DNS-SD domains and 15-character service names remain valid
  // under RFC 6763 §4.1.3 and §7.2.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_with_names("_http._udp.example.com.", "web._http._udp.example.com."),
    now,
  )
  .expect("unicast DNS-SD domain must be accepted");
  e.try_register_service(
    spec_with_names(
      "_abcdefghijklmno._tcp.local.",
      "x._abcdefghijklmno._tcp.local.",
    ),
    now,
  )
  .expect("15-character RFC 6763 §7.2 service name must be accepted");
}

// ── R10 finding 1: §8 conflict routing is not scoped to SRV/TXT ────────

/// R10 finding 1: a peer PROBING our instance name with a type we do not
/// publish must still deliver a `ProbeProposal`.
///
/// The uniqueness question a probe asks is type ANY, so the peer's proposed
/// list — the one §8.2.1 sorts against ours — is everything it puts at that
/// name. Requiring SRV or TXT here made a peer proposing only an AAAA invisible:
/// that peer folds OUR SRV and TXT into its own comparison, finds its AAAA sorts
/// later, and continues as the winner, while this endpoint receives no proposal
/// at all and also continues. Two conforming peers, one name, and duplicate
/// ownership — the outcome the whole mechanism exists to prevent.
#[test]
fn a_probe_proposing_only_an_aaaa_still_delivers_a_proposal() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_question(
    &inst,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  b.push_aaaa_authority(&inst, 120, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw = route_events(&mut e, StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .filter_map(Result::ok)
    .any(|ev| {
      matches!(ev, TestRoute::ToService(ts) if ts.handle() == expected && ts.event().is_probe_proposal())
    });
  assert!(
    saw,
    "a probe proposing ONLY an AAAA at our instance name is still a §8.2 \
     proposal — the probe's question is type ANY"
  );
}

/// R10 finding 5: a query asking about ANOTHER name proposes nothing about
/// ours, even when its Authority Section names ours.
#[test]
fn a_question_for_another_name_routes_no_proposal_for_ours() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, _expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let other = Name::try_from_str("Scanner._ipp._tcp.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_question(
    &other,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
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
    "the query asks about Scanner, so its authority records are not a proposal \
     for Printer"
  );
}

/// A probe whose proposed records all carry TTL 0 is still a §8.2 proposal, so
/// it is still delivered.
///
/// §8.2.1 orders the compared lists by class, then type, then rdata — the TTL is
/// not among them, and §8.2 requires the Authority Section to hold "*all* the
/// records and proposed rdata being probed for uniqueness". §10.1's goodbye
/// encoding is a property of an unsolicited RESPONSE; a QR=0 probe's Authority
/// Section is a claim whatever TTL it carries.
///
/// Withholding it here does not merely skip a record: it is what lets the fold
/// compare a SHORTER peer list than the peer sent, while the peer compares our
/// complete one. §8.2.1 sorts both lists and walks them pairwise, so removing an
/// element changes WHICH elements meet — the two sides then answer differently,
/// and not always in our favour (see `crate::endpoint::Admission`).
///
/// The per-record §8.1/§9 conflict route keeps its own TTL=0 guard, which
/// `authority_ttl_zero_does_not_emit_conflict_events` pins: that path turns a
/// peer's record into a rename, and a withdrawal must not.
#[test]
fn a_probe_proposing_a_ttl_zero_record_still_delivers_a_proposal() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let (mut e, expected) = build_endpoint_with_printer();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_question(
    &inst,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  let target = Name::try_from_str("rival-host.local.").unwrap();
  b.push_srv_authority(&inst, 0, 0, 0, 9999, &target).unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let saw = route_events(&mut e, StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .filter_map(Result::ok)
    .any(|ev| {
      matches!(ev, TestRoute::ToService(ts) if ts.handle() == expected && ts.event().is_probe_proposal())
    });
  assert!(
    saw,
    "a TTL of 0 is not one of the fields §8.2.1 compares, so the record is in \
     the peer's proposal and the proposal must reach the fold"
  );
}

// ── the cross-layer invariant R10-1 broke ──────────────────────────────

/// ROUTING OVER-APPROXIMATES VERDICTS: whenever the fold would reach
/// `PeerWins` or `WeHold` for a service's name, the endpoint routed a
/// `ProbeProposal` for that datagram.
///
/// The invariant is stated over VERDICTS, not over admission, because a verdict
/// is the only thing delivery can change. §8.2.1's two outcomes move a
/// `Service`: `PeerWins` loses the round, `WeHold` keeps it. `Abandoned` moves
/// nothing — it traces and returns — so a datagram whose only terminal value is
/// an abandonment is one the router may withhold, and withholding it decides
/// exactly as much as abandoning it would (nothing). That equivalence is pinned
/// separately by `an_abandoned_proposal_behaves_exactly_like_we_hold`; if it ever
/// stops holding, `authority_proposes_for`'s fail-closed disposition has to be
/// revisited and this test's statement with it.
///
/// It is deliberately an implication and not an equivalence in the other
/// direction either: the router may deliver a proposal the fold then abandons.
///
/// The failure it exists for is mechanical drift. The two layers each spelled out
/// `ttl != 0 && class == IN && the name matches && a question admits it`; the
/// fold's copy was corrected to admit every RTYPE and the router's was left at
/// SRV/TXT. Nothing failed, because every fixture drove ONE layer. A peer
/// proposing only an AAAA then folded our records into its own comparison and
/// continued as the winner while this endpoint, never handed the proposal, also
/// continued — two conforming peers, one name.
///
/// So this drives `Endpoint::handle` and `service::proposal::adjudicate` over the
/// SAME constructed datagrams. Layer two calls the real fold rather than
/// re-deriving what it would admit, which is the part a shared predicate does not
/// prove on its own.
#[test]
fn routing_over_approximates_what_the_fold_adjudicates() {
  use crate::{
    records::ServiceRecords,
    wire::{Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  const INSTANCE: &str = "Printer._ipp._tcp.local.";

  fn srv_txt(b: &mut MessageBuilder<'_, 32>, n: &Name) {
    let t = Name::try_from_str("other-host.local.").unwrap();
    b.push_srv_authority(n, 120, 0, 0, 9999, &t).unwrap();
    let segs: [&[u8]; 0] = [];
    b.push_txt_authority(n, 120, segs).unwrap();
  }
  fn aaaa_only(b: &mut MessageBuilder<'_, 32>, n: &Name) {
    b.push_aaaa_authority(n, 120, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
      .unwrap();
  }
  fn a_only(b: &mut MessageBuilder<'_, 32>, n: &Name) {
    b.push_a_authority(n, 120, Ipv4Addr::new(10, 0, 0, 9))
      .unwrap();
  }
  fn srv_only(b: &mut MessageBuilder<'_, 32>, n: &Name) {
    let t = Name::try_from_str("other-host.local.").unwrap();
    b.push_srv_authority(n, 120, 0, 0, 9999, &t).unwrap();
  }
  fn goodbye_srv(b: &mut MessageBuilder<'_, 32>, n: &Name) {
    let t = Name::try_from_str("other-host.local.").unwrap();
    b.push_srv_authority(n, 0, 0, 0, 9999, &t).unwrap();
  }

  /// One case: description, whether the datagram is a §8.2 proposal for our
  /// instance name AT ALL, the question's name and QTYPE, and the authority
  /// records to push (all at the instance name).
  ///
  /// The second field is DECLARED GROUND TRUTH about the bytes, read off §8.1
  /// and §8.2 by hand — never computed from the admission rule, which is one of
  /// the two things this test is cross-checking. Because `adjudicate` keeps
  /// `Verdict::NothingProposed` distinct from `Verdict::WeHold`, any case where
  /// `proposes_for_us` is `false` is also verified never to reach a comparison
  /// verdict (`PeerWins` or `WeHold`).
  type Case = (
    &'static str,
    bool,
    &'static str,
    ResourceType,
    fn(&mut MessageBuilder<'_, 32>, &Name),
  );
  let cases: [Case; 7] = [
    (
      "the conforming probe: ANY question, SRV+TXT proposed",
      true,
      INSTANCE,
      ResourceType::Any,
      srv_txt,
    ),
    (
      "ANY question, only an AAAA — a type we do not publish",
      true,
      INSTANCE,
      ResourceType::Any,
      aaaa_only,
    ),
    (
      "ANY question, only an A",
      true,
      INSTANCE,
      ResourceType::Any,
      a_only,
    ),
    (
      // §8.2 reads the proposal off "the Authority Section of *that query*", and
      // this query asks about Scanner — so it proposes nothing about Printer,
      // however its Authority Section is filled.
      "a question for ANOTHER name, our name in the authority section",
      false,
      "Scanner._ipp._tcp.local.",
      ResourceType::Any,
      srv_txt,
    ),
    (
      "a SPECIFIC qtype naming the proposed record's own type",
      true,
      INSTANCE,
      ResourceType::Srv,
      srv_only,
    ),
    (
      "a SPECIFIC qtype naming NO proposed record's type — the Authority \
       Section is the peer's whole §8.2 proposal either way",
      true,
      INSTANCE,
      ResourceType::Txt,
      srv_only,
    ),
    (
      "a TTL=0 authority record — §8.2.1 compares class, type and rdata, so the \
       TTL cannot take a record out of the peer's proposal",
      true,
      INSTANCE,
      ResourceType::Any,
      goodbye_srv,
    ),
  ];

  let instance = Name::try_from_str(INSTANCE).unwrap();
  // The SAME records the endpoint registers in `build_endpoint_with_printer`, so
  // the two layers are asked about one service and not two.
  let records = || {
    ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      Name::try_from_str(INSTANCE).unwrap(),
      Name::try_from_str("printer-host.local.").unwrap(),
      631,
      120,
    )
  };

  // …plus the malformed datagrams, carrying the same declared ground truth. Two
  // of them still propose something readable at our name; the third proposes
  // nothing readable at all, and the fold's only terminal value for it is an
  // abandonment.
  let mut extra: std::vec::Vec<(&str, bool, std::vec::Vec<u8>)> = std::vec::Vec::new();
  {
    // A question whose QNAME is an unresolvable pointer, alongside a valid one.
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(&instance, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    srv_txt(&mut b, &instance);
    let n = b.finish().unwrap();
    let good = buf[..n].to_vec();
    // Rebuild with a second, pointer-named question spliced in after the first.
    let qlen = {
      let mut k = 12usize;
      for label in "Printer._ipp._tcp.local".split('.') {
        k += 1 + label.len();
      }
      k + 1 + 4 - 12
    };
    let mut d: std::vec::Vec<u8> = std::vec::Vec::new();
    d.extend_from_slice(&good[..12]);
    d[5] = 2;
    d.extend_from_slice(&good[12..12 + qlen]);
    let at = 12 + qlen;
    #[allow(clippy::cast_possible_truncation)]
    d.extend_from_slice(&[0xC0 | ((at >> 8) as u8), at as u8]);
    d.extend_from_slice(&ResourceType::Any.to_u16().to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(&good[12 + qlen..]);
    extra.push(("a pointer-named QNAME beside a valid question", true, d));
  }
  {
    // A KX whose rdata may hold a compression pointer.
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(&instance, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    srv_txt(&mut b, &instance);
    let n = b.finish().unwrap();
    let mut d = buf[..n].to_vec();
    for label in "Printer._ipp._tcp.local".split('.') {
      #[allow(clippy::cast_possible_truncation)]
      d.push(label.len() as u8);
      d.extend_from_slice(label.as_bytes());
    }
    d.push(0u8);
    d.extend_from_slice(&36u16.to_be_bytes()); // KX
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(&120u32.to_be_bytes());
    d.extend_from_slice(&4u16.to_be_bytes());
    d.extend_from_slice(&[0x00, 0x0A, 0xC0, 0x0C]);
    d[9] = 3; // NSCOUNT 2 -> 3
    extra.push(("a KX whose rdata may hold a compression pointer", true, d));
  }
  {
    // An authority section that stops PARSING at its first record, with no
    // readable record ahead of it. `Records` halts at its first error, so the
    // section carries nothing this query proposes for any name.
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(&instance, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    let n = b.finish().unwrap();
    let mut d = buf[..n].to_vec();
    d[9] = 1; // NSCOUNT claims one record …
    d.extend_from_slice(&[0x05, b'h', b'e', b'l', b'l']); // … which is truncated
    extra.push((
      "an authority section that stops parsing at its first record",
      false,
      d,
    ));
  }

  let built = cases
    .into_iter()
    .map(|(what, proposes_for_us, qname, qtype, push_recs)| {
      let mut buf = [0u8; 512];
      let q = Name::try_from_str(qname).unwrap();
      let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
      b.push_question(&q, qtype, ResourceClass::In, true).unwrap();
      push_recs(&mut b, &instance);
      let n = b.finish().unwrap();
      (what, proposes_for_us, buf[..n].to_vec())
    });

  for (what, proposes_for_us, datagram) in built.chain(extra) {
    // LAYER 1 — the endpoint: was a ProbeProposal routed?
    let (mut e, _h) = build_endpoint_with_printer();
    let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
    let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
    let routed = route_events(
      &mut e,
      StdInstant::now(),
      Received::new(src, &datagram, Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    .filter_map(Result::ok)
    .any(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_probe_proposal()));

    // LAYER 2 — the fold, called for real rather than re-derived. Its terminal
    // value is the whole question: `PeerWins` and `WeHold` are §8.2.1's two
    // verdicts, `Abandoned` (or an upfront framing rejection) is not a verdict.
    let verdict = crate::wire::MessageReader::try_parse(&datagram)
      .ok()
      .map(|reader| {
        let recs = records();
        let pp = crate::event::ProbeProposal::new(src, reader, crate::event::DatagramId::new(1));
        crate::service::proposal::adjudicate(&pp, &recs)
      });
    let reaches_a_verdict = matches!(
      verdict,
      Some(crate::service::proposal::Verdict::PeerWins | crate::service::proposal::Verdict::WeHold)
    );

    assert!(
      !reaches_a_verdict || routed,
      "{what}: the fold reached {verdict:?} over this datagram, so a \
       ProbeProposal MUST have been routed — routing must OVER-approximate \
       verdicts, never under-approximate them"
    );
    if !proposes_for_us {
      assert!(
        !reaches_a_verdict,
        "{what}: a datagram proposing nothing for us must not reach a comparison \
         verdict (got {verdict:?})"
      );
    }
  }
}

/// A QDCOUNT=0 datagram whose ONLY declared authority record is truncated
/// proposes nothing to anybody, and costs the endpoint work proportional to the
/// datagram rather than to the number of registered services.
///
/// It is the cheapest amplification input the §8.2 path admits: QR=0, source
/// port 5353, no questions, and roughly thirty bytes of which five are a
/// half-written record. §8.1 defines a probe as a query carrying "the record
/// name in question in the Question Section" and §8.2 reads the proposal off
/// "the Authority Section of *that query*", so a query that asks nothing
/// proposes nothing — and `Records` stops at its first error, so the section
/// carries no readable record either.
///
/// Routed anyway, it fans out to EVERY registered service: `AuthorityProposals`
/// restarts the service scan on each `next()`, so N deliveries cost Θ(N²) slab
/// visits, and every pre-authoritative service then builds and sorts its own
/// proposal before the fold dies on that same record. The fold's only terminal
/// value for it is `Verdict::Abandoned`, which
/// `an_abandoned_proposal_behaves_exactly_like_we_hold` shows changes nothing —
/// so all of that work buys no service any information at all.
///
/// Two assertions, neither of them timing-based: nothing is delivered, and the
/// number of routing events the datagram produces does not grow with the service
/// count. The control at the end registers the same services and sends a real
/// probe, so a fixture whose registrations silently failed cannot pass.
#[test]
fn a_questionless_truncated_authority_packet_is_routed_to_no_service() {
  use core::net::SocketAddr;

  /// An endpoint with `n` distinct services registered, and the instance name of
  /// the first one.
  fn endpoint_with(n: usize) -> (TestEndp, Name) {
    let mut e = build_endpoint();
    let mut first = None;
    for i in 0..n {
      let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
      let inst = Name::try_from_str(&std::format!("Printer{i}._ipp._tcp.local.")).unwrap();
      let host = Name::try_from_str(&std::format!("printer-host{i}.local.")).unwrap();
      if first.is_none() {
        first = Some(inst.clone());
      }
      #[allow(clippy::cast_possible_truncation)]
      let recs = ServiceRecords::new(st, inst, host, 631 + i as u16, 120);
      e.try_register_service(ServiceSpec::new(recs), StdInstant::now())
        .unwrap();
    }
    (e, first.unwrap())
  }

  // QR=0, QDCOUNT=0, NSCOUNT=1 — and the one declared record is five bytes of a
  // label that claims to be longer than what follows it.
  let mut datagram: std::vec::Vec<u8> = std::vec::Vec::new();
  datagram.extend_from_slice(&0u16.to_be_bytes()); // ID
  datagram.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0
  datagram.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT — asks nothing
  datagram.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
  datagram.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT — claims one record
  datagram.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
  datagram.extend_from_slice(&[0x05, b'h', b'e', b'l', b'l']); // …which is truncated

  // Port 5353: the §8.2 proposal path is gated on it, so this is the shape that
  // reaches the fan-out at all.
  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let mut counts = std::vec::Vec::new();
  for n in [4usize, 256] {
    let (mut e, _first) = endpoint_with(n);
    let mut proposals = 0usize;
    let mut events = 0usize;
    for ev in route_events(
      &mut e,
      StdInstant::now(),
      Received::new(src, &datagram, Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    {
      events = events.saturating_add(1);
      if matches!(&ev, Ok(TestRoute::ToService(ts)) if ts.event().is_probe_proposal()) {
        proposals = proposals.saturating_add(1);
      }
    }
    assert_eq!(
      proposals, 0,
      "{n} services: a query that asks nothing proposes nothing, and a section \
       that stops parsing at its first record carries no readable proposal \
       either — so no service may be handed a §8.2 proposal for it"
    );
    counts.push(events);
  }
  assert_eq!(
    counts.first(),
    counts.last(),
    "the routing work this datagram causes must be a function of the DATAGRAM, \
     not of how many services are registered — a per-service fan-out here is an \
     amplification primitive, since `AuthorityProposals` rescans the service \
     slab on every delivery"
  );

  // CONTROL: the same registrations really are live, and a real §8.2 probe for
  // one of those names still reaches exactly its own service.
  let (mut e, first) = endpoint_with(4);
  let mut buf = [0u8; 512];
  let mut b =
    crate::wire::MessageBuilder::<'_, 32>::try_new(&mut buf, crate::wire::Header::new()).unwrap();
  b.push_question(
    &first,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  let target = Name::try_from_str("rival-host.local.").unwrap();
  b.push_srv_authority(&first, 120, 0, 0, 9999, &target)
    .unwrap();
  let n = b.finish().unwrap();
  let probe = buf[..n].to_vec();
  let delivered = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &probe, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .filter_map(Result::ok)
  .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_probe_proposal()))
  .count();
  assert_eq!(
    delivered, 1,
    "control: a genuine probe for a registered name is still delivered, to \
     exactly the one service that owns it"
  );
}

/// The OTHER fail-closed input on the §8.2 proposal route, and the one nothing
/// covered: a question section that PARSES but cannot be decoded, behind an
/// authority record that is perfectly readable and sits at a registered name.
///
/// The two inputs reach the same `return false` by different doors, and only one
/// of them had a test. A record that will not parse is caught by
/// `a_questionless_truncated_authority_packet_is_routed_to_no_service`; this is
/// the `Err(QuestionsUnreadable)` arm, which needs the record to be GOOD so that
/// the owner-and-class gate passes and the question walk is actually taken.
/// `QuestionRef::try_parse` consumes a compression pointer without following it,
/// so a pointer-named question parses — the section is locatable and the
/// authority records ARE surfaced — and only `name_fully_decodes` rejects it.
///
/// Fail-closed is the right disposition here because this route releases a
/// VERDICT PATH: the fold's only terminal value for an undecidable section is
/// `Abandoned`, which `an_abandoned_proposal_behaves_exactly_like_we_hold` shows
/// changes nothing, so delivering it buys no service any information while
/// costing a fan-out to every registered one. The §8.1 DEFENCE route answers the
/// identical input the opposite way — see
/// `answer_questions_false_defends_only_against_a_real_proposal` — because what
/// it releases is a defence of a name already established, and §8.1 makes
/// mounting that defence a duty. The pair is the decision; either alone reads as
/// an accident.
#[test]
fn an_undecodable_question_section_routes_no_proposal_though_its_record_is_good() {
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  e.try_register_service(
    ServiceSpec::new(ServiceRecords::new(st, inst.clone(), host, 631, 120)),
    StdInstant::now(),
  )
  .unwrap();

  // A well-formed SRV authority record at the registered instance name, so the
  // owner-and-class gate passes and the question walk is genuinely reached.
  let mut record = std::vec::Vec::new();
  for label in "Printer._ipp._tcp.local.".trim_end_matches('.').split('.') {
    record.push(u8::try_from(label.len()).unwrap());
    record.extend_from_slice(label.as_bytes());
  }
  record.push(0);
  record.extend_from_slice(&33u16.to_be_bytes()); // SRV
  record.extend_from_slice(&1u16.to_be_bytes()); // class IN
  record.extend_from_slice(&120u32.to_be_bytes());
  let mut rdata = std::vec::Vec::new();
  rdata.extend_from_slice(&0u16.to_be_bytes());
  rdata.extend_from_slice(&0u16.to_be_bytes());
  rdata.extend_from_slice(&9999u16.to_be_bytes());
  for label in ["rival-host", "local"] {
    rdata.push(u8::try_from(label.len()).unwrap());
    rdata.extend_from_slice(label.as_bytes());
  }
  rdata.push(0);
  record.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
  record.extend_from_slice(&rdata);

  let datagram = |decodable: bool| -> std::vec::Vec<u8> {
    let mut d: std::vec::Vec<u8> = std::vec::Vec::new();
    d.extend_from_slice(&0u16.to_be_bytes()); // ID
    d.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 — a probe is a query
    d.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    d.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    d.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT
    d.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if decodable {
      for label in "Printer._ipp._tcp.local.".trim_end_matches('.').split('.') {
        d.push(u8::try_from(label.len()).unwrap());
        d.extend_from_slice(label.as_bytes());
      }
      d.push(0);
    } else {
      // A QNAME that is a pointer to its own offset: `try_parse` accepts it (both
      // bytes exist) so the section PARSES and the authority record is surfaced;
      // following it cycles, so `name_fully_decodes` says no.
      let at = u16::try_from(d.len()).unwrap();
      d.extend_from_slice(&(0xC000u16 | at).to_be_bytes());
    }
    d.extend_from_slice(&crate::wire::ResourceType::Any.to_u16().to_be_bytes());
    d.extend_from_slice(&(0x8000u16 | 1).to_be_bytes()); // QU | QCLASS IN
    d.extend_from_slice(&record);
    d
  };

  let src: SocketAddr = "192.168.1.55:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let proposals = |e: &mut TestEndp, bytes: &[u8]| -> usize {
    route_events(
      e,
      StdInstant::now(),
      Received::new(src, bytes, Provenance::Unknown).with_local_ip(local_ip),
    )
    .into_iter()
    .filter_map(Result::ok)
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_probe_proposal()))
    .count()
  };

  // CONTROL FIRST: the identical record behind a DECODABLE question really is
  // delivered, so the assertion below cannot pass because the fixture was inert.
  assert_eq!(
    proposals(&mut e, &datagram(true)),
    1,
    "control: the same authority record behind a readable question is a genuine \
     §8.2 proposal and reaches the service that owns the name"
  );

  assert_eq!(
    proposals(&mut e, &datagram(false)),
    0,
    "the question section cannot be decoded, so whether this datagram proposes \
     anything for that name is UNKNOWN — and the proposal route answers unknown \
     with no, because the fold's only terminal value for it is an abandonment \
     that changes nothing while the delivery costs a fan-out to every service"
  );
}

/// One §8.2 admission scope reads the Question Section AT MOST ONCE, however
/// many Authority records it is asked about — and does not read it at all when
/// none of them is at the scope's name.
///
/// Admission used to re-parse and fully decode every question for every
/// authority record. Scope is the owner name and class, which does not vary with
/// the record, so that product was pure repetition: a maximum-size datagram
/// carries roughly 5,400 minimal questions and 2,700 minimal records, and both
/// the router and the fold scan, so one link-local packet bought ~15 million
/// pair iterations twice over before any compression-chain work.
///
/// The second half is the part that keeps behaviour identical rather than merely
/// faster. `QuestionsUnreadable` — the answer whose two callers owe it OPPOSITE
/// dispositions, fail-open at the router and abandon at the fold — is produced
/// by that walk, so hoisting it above the owner-and-class gate would surface it
/// on datagrams that never reached it: ones whose authority records are all at
/// other names, and ones with no authority records at all. Memoising on first
/// use, rather than reading eagerly, is what leaves those datagrams alone.
#[test]
fn one_admission_scope_reads_the_question_section_at_most_once() {
  use crate::wire::{
    DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType,
  };

  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let other = Name::try_from_str("Scanner._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("rival-host.local.").unwrap();

  // `at_ours` authority records at the instance name, then `at_theirs` at
  // another name, behind a question that puts the instance in scope.
  let datagram = |at_ours: usize, at_theirs: usize| -> std::vec::Vec<u8> {
    let mut buf = [0u8; 2048];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(&instance, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    for i in 0..at_ours {
      #[allow(clippy::cast_possible_truncation)]
      b.push_srv_authority(&instance, 120, 0, 0, 9000 + i as u16, &target)
        .unwrap();
    }
    for i in 0..at_theirs {
      #[allow(clippy::cast_possible_truncation)]
      b.push_srv_authority(&other, 120, 0, 0, 9500 + i as u16, &target)
        .unwrap();
    }
    let n = b.finish().unwrap();
    buf[..n].to_vec()
  };

  // Eight records at our name and four at another: the answer is unchanged for
  // every one of them, so one walk of the questions covers all twelve.
  let bytes = datagram(8, 4);
  let reader = crate::wire::MessageReader::try_parse(&bytes).unwrap();
  let walks = core::cell::Cell::new(0usize);
  let mut scope = crate::endpoint::ProposalScope::new(
    || {
      walks.set(walks.get().saturating_add(1));
      reader.questions()
    },
    &instance,
  );
  let admitted = reader
    .authority()
    .filter(|r| scope.admits(r).unwrap() == crate::endpoint::Admission::Ours)
    .count();
  assert_eq!(
    admitted, 8,
    "every record at the scope's name is admitted, and none of the others"
  );
  assert_eq!(
    walks.get(),
    1,
    "the question section decides scope by owner name and class, which does not \
     vary with the record — so it is read once for the whole section, not once \
     per record"
  );

  // And a datagram proposing nothing at our name never reaches the questions at
  // all, which is what keeps `QuestionsUnreadable` reachable from exactly the
  // datagrams that reached it before.
  let bytes = datagram(0, 4);
  let reader = crate::wire::MessageReader::try_parse(&bytes).unwrap();
  let walks = core::cell::Cell::new(0usize);
  let mut scope = crate::endpoint::ProposalScope::new(
    || {
      walks.set(walks.get().saturating_add(1));
      reader.questions()
    },
    &instance,
  );
  // …and each is refused for the STRUCTURAL reason, not merely refused: these
  // records are at another owner name, so they are part of another name's
  // proposal and leaving them out cannot shorten the list §8.2.1 compares here.
  let answers: std::vec::Vec<_> = reader
    .authority()
    .map(|r| scope.admits(&r).unwrap())
    .collect();
  assert_eq!(
    answers,
    std::vec![
      crate::endpoint::Admission::NotOurs(crate::endpoint::NotOurs::DifferentOwner);
      4
    ],
    "none of these records is at the scope's name"
  );
  assert_eq!(
    walks.get(),
    0,
    "the owner-and-class gate comes first, so a datagram whose authority records \
     are all out of scope never causes the question section to be read"
  );
}

/// A content match with NO ordering evidence still ADJUDICATES. Suppressing an
/// RFC 6762 §8.2 proposal costs a name permanently and silently; routing our own
/// echo to the tiebreak costs, at worst, §8.2's one-second deferral — and a
/// byte-identical datagram from a conforming §9 twin is indistinguishable from
/// our own echo, so this tier cannot be trusted with the name.
#[test]
fn own_echo_likely_still_adjudicates_the_proposal() {
  let mut buf = [0u8; 512];
  let (mut e, handle, n) = probe_against_our_instance(&mut buf);
  let src: core::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::OwnEchoLikely),
  )
  .into_iter()
  .map(|ev| ev.expect("event must be Ok"))
  .collect();
  assert!(
    events.iter().any(|ev| matches!(
      ev,
      TestRoute::ToService(ts)
        if ts.handle() == handle && ts.event().is_probe_proposal()
    )),
    "an unordered content match must still deliver the §8.2 proposal"
  );
}

/// …and an ORDERED one does not. Nothing else could have put these bytes on the
/// wire between our `sendto` and the kernel's receive stamp, so the datagram is
/// dropped whole, exactly as before this tier existed.
#[test]
fn own_echo_admits_nothing_at_all() {
  let mut buf = [0u8; 512];
  let (mut e, _handle, n) = probe_against_our_instance(&mut buf);
  let src: core::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
  let mut events = e
    .handle(
      StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::OwnEcho),
    )
    .unwrap();
  assert!(
    events.next().is_none(),
    "an ordered self-echo yields no routing event of any kind"
  );
}

/// A content match with no ordering evidence answers a §8.1 DEFENCE but nothing
/// else: `Answering::DefenceOnly`. Here the question names our host, and the
/// datagram carries no proposal for it, so the defence exemption does not apply
/// and the question is withheld — the discovery half of answering is shut.
#[test]
fn own_echo_likely_withholds_an_ordinary_question() {
  let (mut e, _handle) = build_endpoint_with_printer();
  let mut buf = [0u8; 512];
  let n = build_query_for_host(&mut buf, "printer-host.local.");
  let src: core::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
  let mut events = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::OwnEchoLikely),
  )
  .into_iter();
  assert!(
    !events.any(|ev| matches!(
      ev.expect("event must be Ok"),
      TestRoute::ToService(ts) if ts.event().is_question()
    )),
    "a plain discovery question is not a §8.1 defence, so DefenceOnly withholds it"
  );
}

/// `NotFromUs` declines the advertised-source guess. A caller that logs every
/// datagram it sends and matched none of them has better evidence than a source
/// address does — `src_matches_advertised` matches ANY co-resident host
/// publishing an address we publish, including a peer that has taken it.
#[test]
fn not_from_us_declines_the_advertised_source_guess() {
  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([99u8; 32]);
  let mut e = TestEndp::try_new(
    EndpointConfig::new().with_trust_advertised_src_as_self(true),
    rng,
  );
  let our_v4 = Ipv4Addr::new(192, 168, 1, 7);
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Printer._ipp._tcp.local.").unwrap(),
    Name::try_from_str("printer-host.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(our_v4);
  let now = StdInstant::now();
  let handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let mut buf = [0u8; 512];
  let n = build_query_for_host(&mut buf, "printer-host.local.");
  // The source IS an address we advertise, so the heuristic fires.
  let src = core::net::SocketAddr::from((our_v4, 5353));

  let saw_question = |e: &mut TestEndp, prov| {
    route_events(e, now, Received::new(src, &buf[..n], prov))
      .into_iter()
      .any(|ev| {
        matches!(
          ev.expect("event must be Ok"),
          TestRoute::ToService(ts) if ts.handle() == handle && ts.event().is_question()
        )
      })
  };
  assert!(
    !saw_question(&mut e, Provenance::Unknown),
    "a caller with nothing to say leaves the guess in charge"
  );
  assert!(
    saw_question(&mut e, Provenance::NotFromUs),
    "a caller that checked its send log overrides the guess"
  );
}

/// The advertised-source guess denies observation and quieting, but it may not
/// deny the RFC 6762 §8.1 DEFENCE — the same rule the `OwnEchoLikely` row
/// already follows, against evidence that is WEAKER, not stronger.
///
/// `src_matches_advertised` matches any co-resident host publishing an address
/// we publish, so a second responder on this machine shares the source address
/// and its legitimate probe lands in this cell. Skipping that probe's question
/// left nothing to stop it: the QR=0 proposal riding with it is §8.2's
/// pre-authoritative input and has no effect on an established service, so the
/// peer finished probing onto a name we already hold — duplicate ownership.
#[test]
fn a_matched_advertised_source_still_defends_an_established_name() {
  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([99u8; 32]);
  let mut e = TestEndp::try_new(
    EndpointConfig::new().with_trust_advertised_src_as_self(true),
    rng,
  );
  let our_v4 = Ipv4Addr::new(192, 168, 1, 7);
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Printer._ipp._tcp.local.").unwrap(),
    Name::try_from_str("printer-host.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(our_v4);
  let now = StdInstant::now();
  let handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // A co-resident responder probing for the host name we already hold. Its
  // source IS an address we advertise, so the guess fires and the caller —
  // having no send log — says `Unknown`.
  let mut buf = [0u8; 512];
  let n = build_probe_for_host(&mut buf, "printer-host.local.", Ipv4Addr::new(10, 0, 0, 9));
  let src = core::net::SocketAddr::from((our_v4, 5353));
  assert!(
    route_events(
      &mut e,
      now,
      Received::new(src, &buf[..n], Provenance::Unknown)
    )
    .into_iter()
    .any(|ev| matches!(
      ev.expect("event must be Ok"),
      TestRoute::ToService(ts) if ts.handle() == handle && ts.event().is_question()
    )),
    "§8.1 requires the probe for a name we are using to be answered immediately; \
     an address guess must not be able to skip it"
  );
}

/// Two services may share a host name — that is how one machine advertises one
/// address set from several services — but they may not DISAGREE about the
/// addresses. Each would read the other's announcement as a host claiming its
/// own host name with rdata it does not hold, which RFC 6762 §9 makes a conflict
/// and which surfaces as a TERMINAL `ServiceUpdate::HostConflict` raised by a
/// sibling on the same machine.
#[test]
fn same_host_with_a_different_address_set_is_rejected() {
  let mut e = build_endpoint();
  let one = Ipv4Addr::new(192, 168, 1, 5);
  let two = Ipv4Addr::new(192, 168, 1, 6);
  register_with_addrs(&mut e, "A._ipp._tcp.local.", "h.local.", &[one]).unwrap();
  let err = register_with_addrs(&mut e, "B._ipp._tcp.local.", "h.local.", &[one, two])
    .expect_err("a disagreeing address set at a shared host name must be rejected");
  assert!(matches!(err, RegisterServiceError::HostAddressesDiffer(h) if h.as_str() == "h.local."));
}

/// The same set in a different order is the same set: the conflict classifier
/// asks `contains`, so mutual containment is what decides, not sequence.
#[test]
fn same_host_with_the_same_address_set_is_accepted() {
  let mut e = build_endpoint();
  let one = Ipv4Addr::new(192, 168, 1, 5);
  let two = Ipv4Addr::new(192, 168, 1, 6);
  register_with_addrs(&mut e, "A._ipp._tcp.local.", "h.local.", &[one, two]).unwrap();
  register_with_addrs(&mut e, "B._ipp._tcp.local.", "h.local.", &[two, one])
    .expect("the same set in another order is the same set");
  // A DIFFERENT host name is unconstrained by the other's addresses.
  register_with_addrs(&mut e, "C._ipp._tcp.local.", "other.local.", &[]).unwrap();
}

/// `Name` preserves the optional trailing root dot, but the wire encoder and
/// the routing path both strip it — so `h.local` and `h.local.` are ONE DNS
/// owner. A raw string comparison answers otherwise, and the spelling that
/// differs only by that dot registered past the guard and then collided on the
/// wire exactly as a matching spelling would have.
#[test]
fn the_host_address_guard_sees_through_a_trailing_root_dot() {
  let mut e = build_endpoint();
  register_with_addrs(
    &mut e,
    "A._ipp._tcp.local.",
    "h.local.",
    &[Ipv4Addr::new(192, 168, 1, 5)],
  )
  .unwrap();
  assert!(
    matches!(
      register_with_addrs(
        &mut e,
        "B._ipp._tcp.local.",
        "h.local", // same owner, no root dot
        &[Ipv4Addr::new(192, 168, 1, 6)],
      ),
      Err(RegisterServiceError::HostAddressesDiffer(_))
    ),
    "a root dot is not part of the name, so this is the same host with a \
     different address set"
  );
  // …and the same host WITHOUT the dot still shares addresses freely.
  register_with_addrs(
    &mut e,
    "C._ipp._tcp.local.",
    "h.local",
    &[Ipv4Addr::new(192, 168, 1, 5)],
  )
  .expect("the same address set under the same owner is not a disagreement");
}

/// Host names are matched case-insensitively, exactly as the routing path
/// matches a record against one — otherwise a second case spelling would
/// register past the guard and conflict on the wire anyway.
#[test]
fn the_host_address_guard_is_case_insensitive() {
  let mut e = build_endpoint();
  register_with_addrs(
    &mut e,
    "A._ipp._tcp.local.",
    "h.local.",
    &[Ipv4Addr::new(192, 168, 1, 5)],
  )
  .unwrap();
  assert!(matches!(
    register_with_addrs(
      &mut e,
      "B._ipp._tcp.local.",
      "H.LOCAL.",
      &[Ipv4Addr::new(192, 168, 1, 6)],
    ),
    Err(RegisterServiceError::HostAddressesDiffer(_))
  ));
}

// ── the trailing root dot in the INSTANCE-name and host-sibling guards ───────
//
// Same hole as the host address-set guard's, in guards that predate it: `Name`
// preserves the optional trailing root dot and these compared the stored
// strings, so one DNS owner spelled two ways passed every one of them.

/// Two live services may not hold one instance name. `A._ipp._tcp.local` and
/// `A._ipp._tcp.local.` ARE one instance name — they encode to the same wire
/// bytes and every peer sees one owner — so the second registration must be
/// rejected rather than left to probe for a name this endpoint already holds.
#[test]
fn the_duplicate_instance_name_guard_sees_through_a_trailing_root_dot() {
  let mut e = build_endpoint();
  register_with_addrs(&mut e, "A._ipp._tcp.local.", "h.local.", &[]).unwrap();
  assert!(
    matches!(
      register_with_addrs(&mut e, "A._ipp._tcp.local", "h.local.", &[]),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "a root dot is not part of the name, so this is the name already registered"
  );
}

/// RFC 6762 §9's conflict is over "the same name, **rrtype** and rrclass, but
/// inconsistent rdata", so the A RRset at a host name and the AAAA RRset at it
/// are two distinct unique RRsets, each singly owned. An IPv4-only service and
/// an IPv6-only service may therefore share one host name: their records are
/// disjoint and cannot be inconsistent with one another.
///
/// Requiring both complete sets to be independently equal banned that legitimate
/// mixed-family configuration outright.
#[test]
fn an_ipv4_only_and_an_ipv6_only_service_may_share_a_host() {
  let mut e = build_endpoint();
  let v4 = Ipv4Addr::new(192, 168, 1, 5);
  let v6 = core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
  register_with_addr_sets(&mut e, "A._ipp._tcp.local.", "h.local.", &[v4], &[]).unwrap();
  register_with_addr_sets(&mut e, "B._ipp._tcp.local.", "h.local.", &[], &[v6])
    .expect("disjoint A and AAAA RRsets at one host name are not a disagreement");
  // …and a third, publishing NEITHER family, disagrees with neither.
  register_with_addr_sets(&mut e, "C._ipp._tcp.local.", "h.local.", &[], &[]).unwrap();
  // The rule is still enforced WITHIN a type both routes publish.
  assert!(matches!(
    register_with_addr_sets(
      &mut e,
      "D._ipp._tcp.local.",
      "h.local.",
      &[Ipv4Addr::new(192, 168, 1, 6)],
      &[v6],
    ),
    Err(RegisterServiceError::HostAddressesDiffer(_))
  ));
}

#[test]
fn extended_rcode_badvers_and_malformed_opt_are_rejected() {
  let mut e = build_endpoint();
  let src: SocketAddr = "192.0.2.41:5353".parse().unwrap();
  let now = StdInstant::now();
  let host = Name::try_from_str("badvers.local.").unwrap();
  let h = e
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();

  // QR=1, header RCODE=0, ANCOUNT=1 (A record), ARCOUNT=1 (root OPT with
  // extended RCODE upper byte 1 => BADVERS = 16).
  let mut badvers = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
  badvers.extend_from_slice(b"\x07badvers\x05local\x00");
  badvers.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 9]);
  badvers.extend_from_slice(&[
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);

  #[cfg(feature = "stats")]
  let before_badvers = e.stats();
  let res = e.handle(now, Received::new(src, &badvers, Provenance::NotFromUs));
  assert!(
    matches!(
      res,
      Err(HandleError::InvalidResponseCode(ResponseCode::BadVers))
    ),
    "BADVERS response must be rejected with InvalidResponseCode(BadVers)"
  );
  assert_eq!(e.cache.len(), 0, "BADVERS response must not populate cache");
  assert_eq!(
    e.collected_answers(h).count(),
    0,
    "BADVERS response must not feed active queries"
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.packets_dropped, before_badvers.packets_dropped + 1);
    assert_eq!(after.parse_errors, before_badvers.parse_errors);
  }

  // Mixed-bit extended RCODE: header low4 = 1 (FormErr) + EDNS upper8 = 1 =>
  // BADKEY (17), not truncated FormErr (1).
  let mut badkey = std::vec![0, 0, 0x84, 0x01, 0, 0, 0, 0, 0, 0, 0, 1];
  badkey.extend_from_slice(&[
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
  #[cfg(feature = "stats")]
  let before_badkey = e.stats();
  let res = e.handle(now, Received::new(src, &badkey, Provenance::NotFromUs));
  assert!(
    matches!(
      res,
      Err(HandleError::InvalidResponseCode(ResponseCode::BadKey))
    ),
    "extended RCODE 17 must be reported as BadKey, not truncated FormErr"
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.packets_dropped, before_badkey.packets_dropped + 1);
    assert_eq!(after.parse_errors, before_badkey.parse_errors);
  }

  // Inert packet (OwnEcho) with nonzero header RCODE rejects without section parsing.
  let own_err = [0u8, 0, 0x84, 0x01, 0, 0, 0, 1, 0, 0, 0, 0];
  #[cfg(feature = "stats")]
  let before_own_err = e.stats();
  let res = e.handle(now, Received::new(src, &own_err, Provenance::OwnEcho));
  assert!(
    matches!(
      res,
      Err(HandleError::InvalidResponseCode(ResponseCode::FormErr))
    ),
    "inert packet with nonzero header RCODE must drop with InvalidResponseCode without parsing sections"
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.packets_dropped, before_own_err.packets_dropped + 1);
    assert_eq!(after.parse_errors, before_own_err.parse_errors);
  }

  // Malformed OPT: non-root owner name must fail with OptNonRootName and bump
  // parse_errors (not packets_dropped).
  let mut non_root_opt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 1];
  non_root_opt.extend_from_slice(b"\x03bad\x00");
  non_root_opt.extend_from_slice(&[0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

  #[cfg(feature = "stats")]
  let before_non_root = e.stats();
  let res = e.handle(
    now,
    Received::new(src, &non_root_opt, Provenance::NotFromUs),
  );
  assert!(
    matches!(
      res,
      Err(HandleError::Parse(crate::error::ParseError::OptNonRootName))
    ),
    "non-root OPT must be rejected with ParseError::OptNonRootName"
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.parse_errors, before_non_root.parse_errors + 1);
    assert_eq!(after.packets_dropped, before_non_root.packets_dropped);
  }

  // Malformed OPT: duplicate OPT in Additional must fail with DuplicateOpt.
  let mut dup_opt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 2];
  for _ in 0..2 {
    dup_opt.extend_from_slice(&[
      0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
  }
  #[cfg(feature = "stats")]
  let before_dup = e.stats();
  let res = e.handle(now, Received::new(src, &dup_opt, Provenance::NotFromUs));
  assert!(
    matches!(
      res,
      Err(HandleError::Parse(crate::error::ParseError::DuplicateOpt))
    ),
    "duplicate OPT must be rejected with ParseError::DuplicateOpt"
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.parse_errors, before_dup.parse_errors + 1);
    assert_eq!(after.packets_dropped, before_dup.packets_dropped);
  }

  // Malformed EDNS option TLV (truncated 1-byte RDATA [0]) alongside a valid A
  // answer must fail with ParseError::MalformedEdnsOption and leave cache clean.
  let mut bad_edns_opt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
  bad_edns_opt.extend_from_slice(b"\x07badvers\x05local\x00");
  bad_edns_opt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 19]);
  bad_edns_opt.extend_from_slice(&[
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
  ]);
  #[cfg(feature = "stats")]
  let before_bad_opt = e.stats();
  let res = e.handle(
    now,
    Received::new(src, &bad_edns_opt, Provenance::NotFromUs),
  );
  assert!(
    matches!(
      res,
      Err(HandleError::Parse(
        crate::error::ParseError::MalformedEdnsOption(_)
      ))
    ),
    "truncated EDNS option TLV must fail with MalformedEdnsOption"
  );
  assert_eq!(e.cache.len(), 0);
  assert_eq!(e.collected_answers(h).count(), 0);
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.parse_errors, before_bad_opt.parse_errors + 1);
    assert_eq!(after.packets_dropped, before_bad_opt.packets_dropped);
  }

  // Unsupported EDNS version (version = 1, TTL = 0x0001_0000) must be rejected
  // with InvalidResponseCode(BadVers) and bump packets_dropped (not parse_errors).
  let mut bad_edns_ver = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
  bad_edns_ver.extend_from_slice(b"\x07badvers\x05local\x00");
  bad_edns_ver.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 20]);
  bad_edns_ver.extend_from_slice(&[
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
  ]);
  #[cfg(feature = "stats")]
  let before_bad_ver = e.stats();
  let res = e.handle(
    now,
    Received::new(src, &bad_edns_ver, Provenance::NotFromUs),
  );
  assert!(
    matches!(
      res,
      Err(HandleError::InvalidResponseCode(ResponseCode::BadVers))
    ),
    "unsupported EDNS version must be rejected with BadVers"
  );
  assert_eq!(e.cache.len(), 0);
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(after.packets_dropped, before_bad_ver.packets_dropped + 1);
    assert_eq!(after.parse_errors, before_bad_ver.parse_errors);
  }
}

#[test]
fn valid_edns_opt_is_excluded_from_cache_answers_and_routing() {
  let mut e = build_endpoint();
  let src: SocketAddr = "192.0.2.42:5353".parse().unwrap();
  let now = StdInstant::now();

  let root = Name::try_from_str(".").unwrap();
  let root_q = e
    .try_start_query(
      QuerySpec::new(root.clone(), ResourceType::Any).with_qclass(ResourceClass::Any),
      now,
    )
    .unwrap();

  // QR=1, RCODE=0, ANCOUNT=1 (host.local. A), ARCOUNT=1 (valid root OPT with
  // UDP size 1232 and DO=1 so raw TTL is 0x0000_8000 = 32768).
  let mut pkt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
  pkt.extend_from_slice(b"\x04host\x05local\x00");
  pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 12]);
  pkt.extend_from_slice(&[
    0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
  ]);

  #[cfg(feature = "stats")]
  let before = e.stats();
  let evs: std::vec::Vec<_> = e
    .handle(now, Received::new(src, &pkt, Provenance::NotFromUs))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();

  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, RouteEvent::ToQuery(tq) if tq.handle() == root_q)),
    "EDNS OPT must never route as a ToQuery answer"
  );
  assert_eq!(
    e.collected_answers(root_q).count(),
    0,
    "EDNS OPT must never be collected by a root ANY/ANY query"
  );
  assert_eq!(
    e.cache.len(),
    1,
    "only the ordinary A record may enter the cache, never the EDNS OPT"
  );
  assert!(e.cache.contains(
    &Name::try_from_str("host.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
  assert!(
    !e.cache
      .contains(&root, ResourceType::Opt, ResourceClass::from_u16(1232))
  );
  #[cfg(feature = "stats")]
  {
    let after = e.stats();
    assert_eq!(
      after.answers_rx,
      before.answers_rx + 1,
      "answers_rx must count only ordinary records, excluding OPT"
    );
  }

  // Direct Query::handle_event also ignores OPT pseudo-RRs.
  let reader = MessageReader::try_parse(&pkt).unwrap();
  let opt_rr = reader.additional().next().unwrap();
  assert_eq!(opt_rr.rtype(), ResourceType::Opt);
  let mut direct_q = TestQuery::try_new(
    QueryHandle::from_raw(99),
    root,
    ResourceType::Any,
    ResourceClass::Any,
    1,
    false,
    None,
  );
  direct_q.handle_event(QueryEvent::Answer(opt_rr), now);
  assert_eq!(direct_q.collected_answers().count(), 0);
}

#[test]
fn qr1_response_questions_are_ignored_in_all_answering_mode() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, MessageBuilder};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();
  let mut recs = ServiceRecords::new(stype.clone(), inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 0, 2, 50));
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let other = Name::try_from_str("other.local.").unwrap();
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  b.push_a_answer(&other, 120, Ipv4Addr::new(192, 0, 2, 51), false)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.0.2.52:5353".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, &buf[..n], Provenance::NotFromUs),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();
  assert!(
    !events
      .iter()
      .any(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_question())),
    "RFC 6762 §6: questions in QR=1 responses must be ignored"
  );
  assert!(
    e.cache.contains(&other, ResourceType::A, ResourceClass::In),
    "answers in the same QR=1 response must still be observed"
  );
}

#[test]
fn non_ptr_meta_query_routes_only_to_overlapping_owner() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();

  let non_owner_recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Normal._ipp._tcp.local.").unwrap(),
    Name::try_from_str("normal.local.").unwrap(),
    631,
    120,
  );
  let _non_owner = e
    .try_register_service(ServiceSpec::new(non_owner_recs), now)
    .unwrap();

  let mut overlap_recs = ServiceRecords::new(
    Name::try_from_str("_http._tcp.local.").unwrap(),
    Name::try_from_str("Overlap._http._tcp.local.").unwrap(),
    meta.clone(),
    80,
    120,
  );
  overlap_recs.add_a(Ipv4Addr::new(192, 0, 2, 42));
  let overlap = e
    .try_register_service(ServiceSpec::new(overlap_recs), now)
    .unwrap();

  let mut pkt = [0u8; 256];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(
    &mut pkt,
    Header::new().with_id(0x42).with_flags(Flags::new()),
  )
  .unwrap();
  b.push_question(&meta, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let len = b.finish().unwrap();

  let src: SocketAddr = "192.0.2.5:40000".parse().unwrap();
  let events = route_events(
    &mut e,
    now,
    Received::new(src, &pkt[..len], Provenance::Unknown),
  );
  let dispatched: std::vec::Vec<_> = events
    .iter()
    .filter_map(|ev| match ev {
      Ok(TestRoute::ToService(d)) if d.kind == DispatchedKind::Question => Some(d.handle),
      _ => None,
    })
    .collect();
  assert_eq!(
    dispatched,
    std::vec![overlap],
    "A/IN query for _services._dns-sd._udp.local. must route only to the service owning that host"
  );
}

#[test]
fn static_pools_routing_visits_all_routes_after_lower_slot_reuse() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};
  use rand::SeedableRng;

  type ReusePools = crate::StaticPools<16, 2, 2, 4, 8, 4, 4, 4>;
  type ReuseEndp = Endpoint<StdInstant, rand::rngs::StdRng, ReusePools>;

  let mut ep = ReuseEndp::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::from_seed([51u8; 32]),
  );
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.88:5353".parse().unwrap();

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let make_recs = |label: &str| {
    let inst = Name::try_from_str(&std::format!("{label}._ipp._tcp.local.")).unwrap();
    let mut r = ServiceRecords::new(stype.clone(), inst, host.clone(), 631, 120);
    r.add_a(Ipv4Addr::new(192, 0, 2, 10));
    r
  };

  // Register two services in slots 0 and 1, remove slot 0, then register a
  // replacement so ArrayPool::iter() yields [slot 1 (h1), slot 0 (h2)].
  let h0 = ep
    .try_register_service(ServiceSpec::new(make_recs("SvcA")), now)
    .unwrap();
  let h1 = ep
    .try_register_service(ServiceSpec::new(make_recs("SvcB")), now)
    .unwrap();
  assert!(ep.force_remove_service(h0, now));
  let h2 = ep
    .try_register_service(ServiceSpec::new(make_recs("SvcC")), now)
    .unwrap();

  // (1) Shared PTR browse question + QR=0 known answer must dispatch to BOTH h1 and h2.
  let mut q_pkt = [0u8; 256];
  let q_hdr = Header::new().with_flags(Flags::new());
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut q_pkt, q_hdr).unwrap();
  qb.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  qb.push_ptr_answer(
    &stype,
    120,
    &Name::try_from_str("SvcC._ipp._tcp.local.").unwrap(),
  )
  .unwrap();
  let q_len = qb.finish().unwrap();

  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &q_pkt[..q_len], Provenance::Unknown),
    )
    .unwrap()
  {
    let _ = ev;
  }
  let q_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::Question)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(q_targets, std::vec![h1, h2]);
  let ka_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::KnownAnswer)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(ka_targets, std::vec![h1, h2]);

  // (2) QR=0 tentative authority host record + QR=1 authoritative answer AND
  // additional host conflicts must dispatch to BOTH h1 and h2.
  let mut auth_pkt = [0u8; 256];
  let mut ab: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut auth_pkt, q_hdr).unwrap();
  ab.push_a_authority(&host, 120, Ipv4Addr::new(192, 0, 2, 200))
    .unwrap();
  let auth_len = ab.finish().unwrap();
  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &auth_pkt[..auth_len], Provenance::Unknown),
    )
    .unwrap()
  {
    let _ = ev;
  }
  let auth_hc_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::HostConflict)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(auth_hc_targets, std::vec![h1, h2]);

  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut ans_hc_pkt = [0u8; 256];
  let mut hb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut ans_hc_pkt, resp_hdr).unwrap();
  hb.push_a_answer(&host, 120, Ipv4Addr::new(192, 0, 2, 201), true)
    .unwrap();
  let ans_hc_len = hb.finish().unwrap();
  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &ans_hc_pkt[..ans_hc_len], Provenance::Unknown),
    )
    .unwrap()
  {
    let _ = ev;
  }
  let ans_hc_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::HostConflict)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(ans_hc_targets, std::vec![h1, h2]);
  assert!(matches!(
    ep.poll_service(h1),
    Some(ServiceUpdate::HostConflict)
  ));
  assert!(matches!(
    ep.poll_service(h2),
    Some(ServiceUpdate::HostConflict)
  ));

  // (3) Query fan-out across Answer and Additional sections after multiple
  // successive lower-index removals and reuses.
  let q0 = ep
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();
  let q1 = ep
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();
  ep.cancel_query(q0).unwrap();
  let q2 = ep
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();
  ep.cancel_query(q1).unwrap();
  let q3 = ep
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();
  ep.cancel_query(q2).unwrap();
  let q4 = ep
    .try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
    .unwrap();
  // Live queries are now slot 1 (q3) followed by reused slot 0 (q4).

  // Answer-section record must yield ToQuery for BOTH q3 and q4.
  let ans_routed: std::vec::Vec<_> = ep
    .handle(
      now,
      Received::new(peer, &ans_hc_pkt[..ans_hc_len], Provenance::Unknown),
    )
    .unwrap()
    .filter_map(|ev| match ev.unwrap() {
      RouteEvent::ToQuery(tq) => Some(tq.handle()),
      RouteEvent::CacheUpdated => None,
    })
    .collect();
  assert_eq!(ans_routed, std::vec![q3, q4]);
  assert_eq!(ep.collected_answers(q3).count(), 1);
  assert_eq!(ep.collected_answers(q4).count(), 1);

  // Additional-section record (QR=1, ARCOUNT=1) must ALSO route both HostConflict
  // to [h1, h2] and ToQuery to [q3, q4].
  let mut add_pkt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 1];
  add_pkt.extend_from_slice(b"\x0bshared-host\x05local\x00");
  add_pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 202]);

  ep.dispatched.clear();
  let add_routed: std::vec::Vec<_> = ep
    .handle(now, Received::new(peer, &add_pkt, Provenance::Unknown))
    .unwrap()
    .filter_map(|ev| match ev.unwrap() {
      RouteEvent::ToQuery(tq) => Some(tq.handle()),
      RouteEvent::CacheUpdated => None,
    })
    .collect();
  let add_hc_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::HostConflict)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(add_hc_targets, std::vec![h1, h2]);
  assert_eq!(add_routed, std::vec![q3, q4]);
  assert_eq!(ep.collected_answers(q3).count(), 2);
  assert_eq!(ep.collected_answers(q4).count(), 2);
}

#[test]
fn many_questions_and_many_services_route_in_single_linear_pass() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  // Scale down under Miri to stay comfortably within the Miri CI budget while
  // exercising a large multi-thousand-question datagram and hundreds of routes
  // on native test runs.
  #[cfg(miri)]
  const QUESTIONS: usize = 64;
  #[cfg(not(miri))]
  const QUESTIONS: usize = 2048;

  #[cfg(miri)]
  const SERVICES: usize = 16;
  #[cfg(not(miri))]
  const SERVICES: usize = 256;

  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.90:5353".parse().unwrap();

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("fleet.local.").unwrap();
  let mut handles = std::vec::Vec::with_capacity(SERVICES);
  for i in 0..SERVICES {
    let inst = Name::try_from_str(&std::format!("Printer{i}._ipp._tcp.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype.clone(), inst, host.clone(), 631, 120);
    recs.add_a(Ipv4Addr::new(192, 0, 2, 10));
    handles.push(
      ep.try_register_service(ServiceSpec::new(recs), now)
        .unwrap(),
    );
  }

  // (1) Multi-thousand-question datagram (compressed pointer repeats): one
  // matching PTR question plus (QUESTIONS - 1) unrelated questions so the
  // question iterator must advance across all Q entries without O(Q^2) replay.
  let mut qbuf = std::vec![0u8; QUESTIONS * 8 + 128];
  let q_len = {
    let unrelated = Name::try_from_str("_other._udp.local.").unwrap();
    let hdr = Header::new().with_flags(Flags::new());
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, hdr).unwrap();
    for _ in 0..(QUESTIONS - 1) {
      b.push_question(&unrelated, ResourceType::Ptr, ResourceClass::In, false)
        .unwrap();
    }
    b.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
      .unwrap();
    b.finish().unwrap()
  };

  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &qbuf[..q_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  let q_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::Question)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(q_targets, handles);

  // (2) Multi-service AuthorityProposals + Authority host conflict fan-out
  // across all SERVICES routes without quadratic restarts.
  let mut pbuf = std::vec![0u8; 4096];
  let p_len = {
    let hdr = Header::new().with_flags(Flags::new());
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, hdr).unwrap();
    let probe_inst = Name::try_from_str("Printer0._ipp._tcp.local.").unwrap();
    let other_host = Name::try_from_str("rival.local.").unwrap();
    b.push_question(&probe_inst, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    b.push_srv_authority(&probe_inst, 120, 0, 0, 631, &other_host)
      .unwrap();
    b.push_a_authority(&host, 120, Ipv4Addr::new(192, 0, 2, 200))
      .unwrap();
    b.finish().unwrap()
  };

  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &pbuf[..p_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  let proposal_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::ProbeProposal)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(proposal_targets, std::vec![handles[0]]);
  let auth_hc_targets: std::vec::Vec<_> = ep
    .dispatched
    .iter()
    .filter(|d| d.event() == DispatchedKind::HostConflict)
    .map(Dispatched::handle)
    .collect();
  assert_eq!(auth_hc_targets, handles);
}

#[test]
fn many_queries_receive_all_answer_and_additional_events_via_pool_cursor() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  #[cfg(miri)]
  const QUERIES: usize = 16;
  #[cfg(not(miri))]
  const QUERIES: usize = 128;

  #[cfg(miri)]
  const ANSWERS: usize = 8;
  #[cfg(not(miri))]
  const ANSWERS: usize = 64;

  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.91:5353".parse().unwrap();
  let host = Name::try_from_str("many-q.local.").unwrap();

  let mut qhandles = std::vec::Vec::with_capacity(QUERIES);
  for _ in 0..QUERIES {
    qhandles.push(
      ep.try_start_query(QuerySpec::new(host.clone(), ResourceType::A), now)
        .unwrap(),
    );
  }
  // Remove a few middle queries to exercise sparse slab holes during fan-out.
  if qhandles.len() >= 4 {
    let removed = qhandles.remove(1);
    ep.cancel_query(removed).unwrap();
  }

  let mut rbuf = std::vec![0u8; ANSWERS * 32 + 128];
  let r_len = {
    let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut rbuf, hdr).unwrap();
    for i in 0..ANSWERS {
      let octet = u8::try_from(i + 1).unwrap();
      b.push_a_answer(&host, 120, Ipv4Addr::new(198, 51, 100, octet), false)
        .unwrap();
    }
    b.finish().unwrap()
  };

  let mut seen_per_record = 0usize;
  for ev in ep
    .handle(
      now,
      Received::new(peer, &rbuf[..r_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    match ev.unwrap() {
      RouteEvent::ToQuery(_) => seen_per_record += 1,
      RouteEvent::CacheUpdated => {}
    }
  }
  assert_eq!(seen_per_record, ANSWERS * qhandles.len());

  // Also fan out multiple Additional-section A records across all queries.
  const ADDITIONALS: usize = 4;
  let mut abuf = std::vec![
    0,
    0,
    0x84,
    0x00,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    u8::try_from(ADDITIONALS).unwrap()
  ];
  for i in 0..ADDITIONALS {
    let octet = u8::try_from(200 + i).unwrap();
    abuf.extend_from_slice(b"\x06many-q\x05local\x00");
    abuf.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 198, 51, 100, octet]);
  }
  let mut add_seen = 0usize;
  for ev in ep
    .handle(now, Received::new(peer, &abuf, Provenance::NotFromUs))
    .unwrap()
  {
    match ev.unwrap() {
      RouteEvent::ToQuery(_) => add_seen += 1,
      RouteEvent::CacheUpdated => {}
    }
  }
  assert_eq!(add_seen, ADDITIONALS * qhandles.len());
}

#[test]
fn external_counting_pools_route_services_and_queries_in_linear_passes() {
  use core::cell::Cell;

  use rand::SeedableRng;

  use crate::{
    ArrayPool, Pool,
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  /// Counting iterator wrapper that increments `next_calls` on every step so we
  /// can prove strictly `O(Q)` visits across all queries per matched record.
  struct CountingIter<'a, I> {
    inner: I,
    next_calls: &'a Cell<usize>,
  }

  impl<I: Iterator> Iterator for CountingIter<'_, I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
      self.next_calls.set(self.next_calls.get() + 1);
      self.inner.next()
    }
  }

  /// External `Pool` wrapper backed by `ArrayPool` (so `preserves_insertion_order`
  /// is `true` and removing slot 0 leaves `head = 1`), deliberately inheriting
  /// the default `Pool::for_each_mut` to prove live services are never skipped
  /// and queries never restart iteration quadratically.
  struct ExternalFifoPool<V, const N: usize> {
    inner: ArrayPool<V, N>,
    iter_calls: Cell<usize>,
    iter_next_calls: Cell<usize>,
    iter_mut_calls: Cell<usize>,
  }

  impl<V, const N: usize> Pool<V> for ExternalFifoPool<V, N> {
    type Error = crate::ArrayPoolFull;
    type Iter<'a>
      = CountingIter<'a, crate::pool::ArrayPoolIter<'a, V>>
    where
      Self: 'a,
      V: 'a;
    type IterMut<'a>
      = crate::pool::ArrayPoolIterMut<'a, V>
    where
      Self: 'a,
      V: 'a;

    fn new() -> Self {
      Self {
        inner: ArrayPool::new(),
        iter_calls: Cell::new(0),
        iter_next_calls: Cell::new(0),
        iter_mut_calls: Cell::new(0),
      }
    }

    fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
      Ok(Self {
        inner: ArrayPool::with_capacity(capacity)?,
        iter_calls: Cell::new(0),
        iter_next_calls: Cell::new(0),
        iter_mut_calls: Cell::new(0),
      })
    }

    fn vacant_key(&self) -> Result<usize, Self::Error> {
      self.inner.vacant_key()
    }

    fn is_empty(&self) -> bool {
      self.inner.is_empty()
    }

    fn len(&self) -> usize {
      self.inner.len()
    }

    fn get(&self, key: usize) -> Option<&V> {
      self.inner.get(key)
    }

    fn get_mut(&mut self, key: usize) -> Option<&mut V> {
      self.inner.get_mut(key)
    }

    fn insert(&mut self, value: V) -> Result<usize, Self::Error> {
      self.inner.insert(value)
    }

    fn try_remove(&mut self, key: usize) -> Option<V> {
      self.inner.try_remove(key)
    }

    fn iter(&self) -> Self::Iter<'_> {
      self.iter_calls.set(self.iter_calls.get() + 1);
      CountingIter {
        inner: self.inner.iter(),
        next_calls: &self.iter_next_calls,
      }
    }

    fn iter_mut(&mut self) -> Self::IterMut<'_> {
      self.iter_mut_calls.set(self.iter_mut_calls.get() + 1);
      self.inner.iter_mut()
    }

    fn preserves_insertion_order(&self) -> bool {
      self.inner.preserves_insertion_order()
    }
  }

  struct ExternalPools;

  impl EndpointPools<StdInstant> for ExternalPools {
    type Cache = slab::Slab<crate::cache::CacheEntry<StdInstant>>;
    type Answers = slab::Slab<crate::query::CollectedAnswer>;
    type QueryUpdates = slab::Slab<crate::event::QueryUpdate>;
    type Transmits = slab::Slab<crate::transmit::Transmit>;
    type ServiceUpdates = slab::Slab<crate::event::ServiceUpdate>;
    type Services =
      ExternalFifoPool<ServiceRoute<StdInstant, Self::Transmits, Self::ServiceUpdates>, 32>;
    type Queries =
      ExternalFifoPool<crate::query::Query<StdInstant, Self::Answers, Self::QueryUpdates>, 32>;
    type EndpointEvents = slab::Slab<EndpointEventEntry>;
  }

  let mut ep: Endpoint<StdInstant, rand::rngs::StdRng, ExternalPools> = Endpoint::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::seed_from_u64(606),
  );
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.92:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("ext-pool.local.").unwrap();

  // Register two services and force-remove slot 0 so `ArrayPool` has head=1, len=1:
  // the remaining live service MUST still receive questions and conflicts.
  let inst0 = Name::try_from_str("Ext0._ipp._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("Ext1._ipp._tcp.local.").unwrap();
  let mut recs0 = ServiceRecords::new(stype.clone(), inst0, host.clone(), 631, 120);
  recs0.add_a(Ipv4Addr::new(192, 0, 2, 50));
  let h0 = ep
    .try_register_service(ServiceSpec::new(recs0), now)
    .unwrap();
  let mut recs1 = ServiceRecords::new(stype.clone(), inst1.clone(), host.clone(), 632, 120);
  recs1.add_a(Ipv4Addr::new(192, 0, 2, 50));
  let h1 = ep
    .try_register_service(ServiceSpec::new(recs1), now)
    .unwrap();
  assert!(ep.force_remove_service(h0, now));

  // Register 20 queries: 18 unmatched + 2 matching `other-target.local.` A.
  let target_q = Name::try_from_str("other-target.local.").unwrap();
  for i in 0..18 {
    let qname = Name::try_from_str(&std::format!("unmatched-{i}.local.")).unwrap();
    ep.try_start_query(QuerySpec::new(qname, ResourceType::A), now)
      .unwrap();
  }
  let q_match_a = ep
    .try_start_query(QuerySpec::new(target_q.clone(), ResourceType::A), now)
    .unwrap();
  let q_match_b = ep
    .try_start_query(QuerySpec::new(target_q.clone(), ResourceType::A), now)
    .unwrap();

  // Query packet targeting surviving service h1 (`Ext1`).
  let mut qbuf = [0u8; 512];
  let q_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&inst1, ResourceType::Any, ResourceClass::In, true)
      .unwrap();
    b.push_srv_authority(&inst1, 120, 0, 0, 632, &host).unwrap();
    b.finish().unwrap()
  };

  // Response packet carrying:
  // - 1 Answer A for `other-target.local.` (matches 2 of 20 queries)
  // - 1 Additional A for `ext-pool.local.` (host conflict for h1, matches 0 of 20 queries)
  let mut rbuf = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
  rbuf.extend_from_slice(b"\x0cother-target\x05local\x00");
  rbuf.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 77]);
  rbuf.extend_from_slice(b"\x08ext-pool\x05local\x00");
  rbuf.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 100]);
  let r_len = rbuf.len();

  ep.dispatched.clear();
  ep.services.iter_calls.set(0);
  ep.services.iter_mut_calls.set(0);
  for ev in ep
    .handle(
      now,
      Received::new(peer, &qbuf[..q_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  assert!(
    ep.dispatched
      .iter()
      .any(|d| d.handle() == h1 && d.event() == DispatchedKind::Question),
    "surviving service at slot 1 after removing slot 0 must receive Question"
  );
  assert!(
    ep.dispatched
      .iter()
      .any(|d| d.handle() == h1 && d.event() == DispatchedKind::ProbeProposal),
    "surviving service at slot 1 after removing slot 0 must receive ProbeProposal"
  );

  ep.dispatched.clear();
  ep.services.iter_calls.set(0);
  ep.queries.iter_calls.set(0);
  ep.queries.iter_next_calls.set(0);
  let mut matched_handles = std::vec::Vec::new();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &rbuf[..r_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    if let RouteEvent::ToQuery(tq) = ev.unwrap() {
      matched_handles.push(tq.handle());
    }
  }
  assert_eq!(matched_handles, std::vec![q_match_a, q_match_b]);
  assert!(
    ep.dispatched
      .iter()
      .any(|d| d.handle() == h1 && d.event() == DispatchedKind::HostConflict),
    "surviving service at slot 1 must receive HostConflict"
  );
  assert_eq!(
    ep.services.iter_calls.get(),
    0,
    "external Pool inheriting default for_each_mut must walk services via iter_mut(), never iter()"
  );
  assert_eq!(
    ep.queries.iter_calls.get(),
    2,
    "RouteEvents must call queries.iter() exactly ONCE per Answer/Additional record (2 records)"
  );
  // 20 queries × 2 records = 40 items + 2 terminating `None` calls = 42 (vs 420+ if quadratic).
  assert_eq!(
    ep.queries.iter_next_calls.get(),
    42,
    "retained query iterator must perform strictly linear O(Q) visits per record"
  );
}

#[test]
fn defence_only_caches_probe_authority_scan_across_repeated_questions() {
  use rand::SeedableRng;

  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  #[cfg(miri)]
  const REPEATED_Q: usize = 32;
  #[cfg(not(miri))]
  const REPEATED_Q: usize = 512;

  #[cfg(miri)]
  const UNRELATED_AUTH: usize = 16;
  #[cfg(not(miri))]
  const UNRELATED_AUTH: usize = 256;

  let mut ep: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_answer_questions(false),
    rand::rngs::StdRng::seed_from_u64(707),
  );
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.93:5353".parse().unwrap();

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Passive._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("passive-host.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host.clone(), 631, 120);
  recs.add_a(Ipv4Addr::new(192, 0, 2, 10));
  let h = ep
    .try_register_service(ServiceSpec::new(recs), now)
    .unwrap();

  // (1) Many repeated questions for our host and instance names alongside many
  // unrelated authority records: none proposes for our names, so DefenceOnly
  // must dispatch zero questions (and cache the negative Authority scan across
  // all repeated questions in the datagram).
  let unrelated = Name::try_from_str("other.local.").unwrap();
  let mut non_probe = std::vec![0u8; REPEATED_Q * 16 + UNRELATED_AUTH * 32 + 256];
  let non_probe_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut non_probe, Header::new().with_flags(Flags::new())).unwrap();
    for _ in 0..REPEATED_Q {
      b.push_question(&host, ResourceType::A, ResourceClass::In, false)
        .unwrap();
      b.push_question(&inst, ResourceType::Srv, ResourceClass::In, false)
        .unwrap();
    }
    for i in 0..UNRELATED_AUTH {
      let octet = u8::try_from((i % 250) + 1).unwrap();
      b.push_a_authority(&unrelated, 120, Ipv4Addr::new(198, 51, 100, octet))
        .unwrap();
    }
    b.finish().unwrap()
  };

  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &non_probe[..non_probe_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  assert!(
    ep.dispatched
      .iter()
      .all(|d| d.event() != DispatchedKind::Question),
    "DefenceOnly must suppress repeated non-probe questions"
  );

  // (2) Real probe repeating questions for our instance name alongside
  // unrelated authority records AND one authority record proposing our instance:
  // DefenceOnly must route the questions for defence without stale negative cache.
  let mut real_probe = std::vec![0u8; 4096];
  let real_probe_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut real_probe, Header::new().with_flags(Flags::new())).unwrap();
    for _ in 0..4 {
      b.push_question(&inst, ResourceType::Any, ResourceClass::In, true)
        .unwrap();
    }
    for i in 0..8 {
      let octet = u8::try_from(i + 1).unwrap();
      b.push_a_authority(&unrelated, 120, Ipv4Addr::new(198, 51, 100, octet))
        .unwrap();
    }
    b.push_srv_authority(&inst, 120, 0, 0, 631, &unrelated)
      .unwrap();
    b.finish().unwrap()
  };

  ep.dispatched.clear();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &real_probe[..real_probe_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  let defence_q_count = ep
    .dispatched
    .iter()
    .filter(|d| d.handle() == h && d.event() == DispatchedKind::Question)
    .count();
  assert_eq!(
    defence_q_count, 4,
    "DefenceOnly must route every probe question on a fresh datagram"
  );
}

#[test]
fn route_events_preserves_generic_covariance_and_reborrow_after_mut_ref_drain() {
  use rand::SeedableRng;

  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  // Compile-time covariance check over `'e` for generic `P: EndpointPools<I>`.
  fn shorten<'a, 'long: 'short, 'short, I, R, P>(
    it: RouteEvents<'a, 'long, I, R, P>,
  ) -> RouteEvents<'a, 'short, I, R, P>
  where
    I: crate::Instant,
    R: rand_core::Rng,
    P: crate::EndpointPools<I>,
  {
    it
  }

  // Generic caller draining `RouteEvents` by `&mut` reference and immediately
  // reborrowing `ep` mutably before `events` leaves scope (E0499 regression).
  fn drain_then_reborrow<I, R, P>(
    ep: &mut Endpoint<I, R, P>,
    now: I,
    peer: SocketAddr,
    packet: &[u8],
  ) -> usize
  where
    I: crate::Instant,
    R: rand_core::Rng,
    P: crate::EndpointPools<I>,
  {
    let mut events = shorten(
      ep.handle(now, Received::new(peer, packet, Provenance::NotFromUs))
        .unwrap(),
    );
    let mut count = 0usize;
    for ev in &mut events {
      let _ = ev.unwrap();
      count += 1;
    }
    let _ = ep.poll_timeout();
    let _ = ep.sweep_terminated_queries();
    count
  }

  let mut ep: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::seed_from_u64(909),
  );
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.94:5353".parse().unwrap();
  let qname = Name::try_from_str("covariant.local.").unwrap();
  let _q = ep
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();

  let mut buf = [0u8; 256];
  let len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(
      &mut buf,
      Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true)),
    )
    .unwrap();
    b.push_a_answer(&qname, 120, Ipv4Addr::new(192, 0, 2, 44), true)
      .unwrap();
    b.finish().unwrap()
  };

  let yielded = drain_then_reborrow(&mut ep, now, peer, &buf[..len]);
  assert_eq!(yielded, 1);
}

#[test]
fn sparse_array_pool_queries_use_for_each_mut_on_eager_answer_and_duplicate_question() {
  use core::cell::Cell;

  use rand::SeedableRng;

  use crate::{
    pool::{ArrayPool, ArrayPoolIter, ArrayPoolIterMut, Pool},
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  struct ForEachTrackingPool<V, const N: usize> {
    inner: ArrayPool<V, N>,
    iter_mut_calls: Cell<usize>,
    for_each_mut_calls: Cell<usize>,
  }

  impl<V, const N: usize> Pool<V> for ForEachTrackingPool<V, N> {
    type Error = <ArrayPool<V, N> as Pool<V>>::Error;
    type Iter<'a>
      = ArrayPoolIter<'a, V>
    where
      Self: 'a,
      V: 'a;
    type IterMut<'a>
      = ArrayPoolIterMut<'a, V>
    where
      Self: 'a,
      V: 'a;

    fn new() -> Self {
      Self {
        inner: ArrayPool::new(),
        iter_mut_calls: Cell::new(0),
        for_each_mut_calls: Cell::new(0),
      }
    }

    fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
      Ok(Self {
        inner: ArrayPool::with_capacity(capacity)?,
        iter_mut_calls: Cell::new(0),
        for_each_mut_calls: Cell::new(0),
      })
    }

    fn vacant_key(&self) -> Result<usize, Self::Error> {
      self.inner.vacant_key()
    }

    fn is_empty(&self) -> bool {
      self.inner.is_empty()
    }

    fn len(&self) -> usize {
      self.inner.len()
    }

    fn get(&self, key: usize) -> Option<&V> {
      self.inner.get(key)
    }

    fn get_mut(&mut self, key: usize) -> Option<&mut V> {
      self.inner.get_mut(key)
    }

    fn insert(&mut self, value: V) -> Result<usize, Self::Error> {
      self.inner.insert(value)
    }

    fn try_remove(&mut self, key: usize) -> Option<V> {
      self.inner.try_remove(key)
    }

    fn iter(&self) -> Self::Iter<'_> {
      self.inner.iter()
    }

    fn iter_mut(&mut self) -> Self::IterMut<'_> {
      self.iter_mut_calls.set(self.iter_mut_calls.get() + 1);
      self.inner.iter_mut()
    }

    fn preserves_insertion_order(&self) -> bool {
      self.inner.preserves_insertion_order()
    }

    fn for_each_mut<F>(&mut self, visit: F)
    where
      F: FnMut(usize, &mut V),
    {
      self
        .for_each_mut_calls
        .set(self.for_each_mut_calls.get() + 1);
      self.inner.for_each_mut(visit);
    }
  }

  struct TrackingPools;

  impl EndpointPools<StdInstant> for TrackingPools {
    type Cache = slab::Slab<crate::cache::CacheEntry<StdInstant>>;
    type Answers = slab::Slab<crate::query::CollectedAnswer>;
    type QueryUpdates = slab::Slab<crate::event::QueryUpdate>;
    type Transmits = slab::Slab<crate::transmit::Transmit>;
    type ServiceUpdates = slab::Slab<crate::event::ServiceUpdate>;
    type Services =
      ForEachTrackingPool<ServiceRoute<StdInstant, Self::Transmits, Self::ServiceUpdates>, 16>;
    type Queries =
      ForEachTrackingPool<crate::query::Query<StdInstant, Self::Answers, Self::QueryUpdates>, 64>;
    type EndpointEvents = slab::Slab<EndpointEventEntry>;
  }

  let mut ep: Endpoint<StdInstant, rand::rngs::StdRng, TrackingPools> = Endpoint::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::seed_from_u64(910),
  );
  let now = StdInstant::now();
  let peer: SocketAddr = "192.0.2.95:5353".parse().unwrap();
  let qname = Name::try_from_str("sparse-q.local.").unwrap();

  let mut rbuf = [0u8; 256];
  let r_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(
      &mut rbuf,
      Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true)),
    )
    .unwrap();
    b.push_a_answer(&qname, 120, Ipv4Addr::new(192, 0, 2, 88), true)
      .unwrap();
    b.finish().unwrap()
  };
  let mut qbuf = [0u8; 256];
  let q_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&qname, ResourceType::A, ResourceClass::In, false)
      .unwrap();
    b.finish().unwrap()
  };

  // With 0 active queries in a 64-slot ArrayPool, neither path touches iter_mut or for_each_mut.
  for ev in ep
    .handle(
      now,
      Received::new(peer, &rbuf[..r_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  for ev in ep
    .handle(
      now,
      Received::new(peer, &qbuf[..q_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  assert_eq!(ep.queries.iter_mut_calls.get(), 0);
  assert_eq!(ep.queries.for_each_mut_calls.get(), 0);

  // With 1 active query, both eager response answer delivery and §7.3 duplicate
  // question suppression use `for_each_mut` (O(len) on ArrayPool), never `iter_mut`.
  let qh = ep
    .try_start_query(QuerySpec::new(qname, ResourceType::A), now)
    .unwrap();
  for ev in ep
    .handle(
      now,
      Received::new(peer, &rbuf[..r_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  for ev in ep
    .handle(
      now,
      Received::new(peer, &qbuf[..q_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  assert_eq!(
    ep.queries.iter_mut_calls.get(),
    0,
    "Endpoint::handle must never call iter_mut on queries"
  );
  assert_eq!(
    ep.queries.for_each_mut_calls.get(),
    2,
    "Endpoint::handle must use for_each_mut for both eager answers and duplicate questions"
  );
  assert_eq!(ep.collected_answers(qh).count(), 1);
}
