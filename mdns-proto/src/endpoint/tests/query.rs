use super::*;

#[test]
fn query_delegation_tolerates_unknown_handles() {
  let mut e = build_endpoint();
  let bogus = QueryHandle::from_raw(0xDEAD);
  let now = StdInstant::now();
  let mut buf = std::vec![0u8; 512];
  assert!(matches!(
    e.poll_query_transmit(bogus, || now, &mut buf),
    Ok(None)
  ));
  e.note_query_delivery(bogus, now, TransmitDelivery::ALL); // no-op on an unknown handle
  assert!(e.handle_query_timeout(bogus, now).is_ok());
}

// ── probe authority records + answer-section ProbeConflict routing

/// a QUERY packet whose ANSWER section contains a record for
/// one of our service's unique names is a KAS hint — not an
/// authoritative claim.  The iterator must emit KnownAnswer (for KAS
/// suppression), NEVER ProbeConflict.  Treating a QR=0 answer as a
/// conflict signal would let a hostile querier trigger our auto-rename
/// trivially.  Real probe-time conflicts arrive in the AUTHORITY
/// section (peer probes); see `authority_instance_name_routes_as_probe_proposal`.
#[test]
fn query_answer_for_instance_name_emits_known_answer_only() {
  use crate::wire::{
    DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType,
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("Alpha._http._tcp.local.").unwrap();
  let host = Name::try_from_str("alpha.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host.clone(), 80, 120);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 1));
  let now = StdInstant::now();
  let _handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let mut buf = [0u8; 512];
  let header = Header::new(); // QR=0
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_question(&inst, ResourceType::Any, ResourceClass::In, true)
    .unwrap();
  b.push_a_answer(&inst, 120, Ipv4Addr::new(10, 0, 0, 2), false)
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

  // No ProbeConflict events anywhere.
  for ev in &events {
    if let TestRoute::ToService(ts) = ev {
      assert!(
        !ts.event().is_probe_conflict(),
        "QR=0 answer-section MUST NOT emit ProbeConflict; got {events:?}"
      );
    }
  }
  // But the KAS hint must reach the service.
  let kas_count = events
    .iter()
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_known_answer()))
    .count();
  assert!(
    kas_count >= 1,
    "at least one KnownAnswer must fire for the instance-name match; got {events:?}"
  );
}

/// RFC 6762 §7.3 duplicate-question suppression: when another host multicasts
/// the SAME QM question (empty known-answer section) that we have an active
/// query for, our planned (re)transmit is suppressed — the peer's query
/// elicits the same answers. A control run (no duplicate) confirms the query
/// would otherwise transmit.
#[test]
fn duplicate_qm_question_suppresses_planned_query() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  let qname = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // Control: with no duplicate observed, the freshly-started query transmits.
  {
    let mut e = build_endpoint();
    let now = StdInstant::now();
    let h = e
      .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Ptr), now)
      .unwrap();
    let mut buf = [0u8; 512];
    assert!(
      e.poll_query_transmit(h, || now, &mut buf)
        .unwrap()
        .is_some(),
      "control: a started query transmits when no duplicate is seen"
    );
  }

  // §7.3: observe a foreign QM query for the same question (no known answers,
  // TC clear) — our planned transmit must be suppressed but the query deferred,
  // not retired.
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Ptr), now)
    .unwrap();

  let mut qbuf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap(); // QR=0 query
  b.push_question(&qname, ResourceType::Ptr, ResourceClass::In, false) // QM (no QU bit)
      .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(src, &qbuf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();

  let mut buf = [0u8; 512];
  assert!(
    e.poll_query_transmit(h, || now, &mut buf)
      .unwrap()
      .is_none(),
    "§7.3: observing a duplicate QM question must suppress our planned query"
  );
  assert!(
    e.poll_query_timeout(h).is_some(),
    "§7.3: the suppressed query is deferred (rescheduled), not retired"
  );
}

/// A QU (unicast-response) duplicate question must NOT suppress our query: a
/// QU query is answered unicast to the asker, so it would not elicit the
/// multicast answers our query needs (RFC 6762 §7.3 applies to QM only).
#[test]
fn qu_duplicate_question_does_not_suppress_query() {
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

  let mut qbuf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  b.push_question(&qname, ResourceType::Ptr, ResourceClass::In, true) // QU bit set
      .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(src, &qbuf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();

  let mut buf = [0u8; 512];
  assert!(
    e.poll_query_transmit(h, || now, &mut buf)
      .unwrap()
      .is_some(),
    "§7.3: a QU duplicate must NOT suppress our query (it elicits no multicast answer)"
  );
}

/// a duplicate QM query from a NON-5353 (legacy/ephemeral) source must
/// NOT suppress our query — a legacy resolver's request may be answered by
/// unicast straight to it (§6.7), answers we would never see.
#[test]
fn legacy_source_duplicate_does_not_suppress_query() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  let qname = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let legacy_src: SocketAddr = "192.168.1.77:40000".parse().unwrap(); // ephemeral port
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Ptr), now)
    .unwrap();

  let mut qbuf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  b.push_question(&qname, ResourceType::Ptr, ResourceClass::In, false) // QM
      .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(legacy_src, &qbuf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();

  let mut buf = [0u8; 512];
  assert!(
    e.poll_query_transmit(h, || now, &mut buf)
      .unwrap()
      .is_some(),
    "§7.3: a legacy-source (non-5353) duplicate must NOT suppress our query"
  );
}

/// a query with NO absolute timeout, suppressed every retry slot by a
/// flood of duplicate QM questions, must still progress to terminal via the
/// retry budget — §7.3 suppression is "treat as sent", not "defer forever".
#[test]
fn repeated_duplicate_questions_do_not_stall_query_forever() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  let qname = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Ptr), now)
    .unwrap();

  let mut qbuf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  b.push_question(&qname, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();

  // Each slot: a duplicate arrives while a transmit is pending → suppressed;
  // then we fire the next scheduled retry. The retry budget (MAX_RETRIES = 8)
  // must eventually retire the query even though it never transmitted itself.
  let mut buf = [0u8; 512];
  let mut retired = false;
  for _ in 0..32 {
    let _ = e
      .handle(
        now,
        Received::new(src, &qbuf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
      .unwrap();
    assert!(
      e.poll_query_transmit(h, || now, &mut buf)
        .unwrap()
        .is_none(),
      "each duplicate suppresses the planned transmit"
    );
    match e.poll_query_timeout(h) {
      Some(due) => {
        now = due;
        e.handle_query_timeout(h, now).unwrap();
      }
      None => {
        retired = true;
        break;
      }
    }
  }
  assert!(
    retired,
    "§7.3: a continuously-duplicated query must retire via the retry budget, not defer forever"
  );
}

// ── terminal-then-cancel cleanup, no leak ───────────

/// Repeatedly starting + draining queries must not leak entries in the
/// endpoint's owned-Query pool when callers follow the documented
/// terminal-then-cancel pattern.  This dropped the previous
/// auto-prune design (which silently lost `collected_answers` before
/// the caller could read them); the new contract is:
///
///   1. drive `poll_query` until it returns `Some(Done | Timeout)`,
///   2. read final results via `collected_answers` (still available),
///   3. call `cancel_query` to free the pool entry.
///
/// `poll_query` emits the terminal exactly once (latched via
/// `Query::terminal_emitted`); subsequent calls return `None`.  This
/// test exercises 1024 start/terminal/cancel cycles and asserts the
/// pool returns to zero.
#[test]
fn poll_query_terminal_then_cancel_no_leak() {
  use crate::{config::QuerySpec, event::QueryUpdate, wire::ResourceType};
  use core::time::Duration;

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();

  for i in 0..1024u32 {
    // 100ms timeout — small relative to test runtime.
    let spec =
      QuerySpec::new(qname.clone(), ResourceType::A).with_timeout(Duration::from_millis(100));
    let qhandle = e.try_start_query(spec, now).unwrap_or_else(|err| {
      panic!(
        "try_start_query #{i} must succeed when previous queries are cancelled; \
           got {err:?}"
      )
    });

    // Pool must contain exactly this one query between start and cancel.
    assert_eq!(
      e.queries.len(),
      1,
      "queries pool len must be 1 after start #{i}, before cancel"
    );

    // Drive to terminal: advance past the absolute timeout.
    now = now.checked_add(Duration::from_millis(200)).unwrap();
    e.handle_query_timeout(qhandle, now).unwrap();

    // Observe terminal via poll_query.  Does NOT auto-prune.
    let update = e.poll_query(qhandle);
    assert!(
      matches!(update, Some(QueryUpdate::Timeout | QueryUpdate::Done)),
      "poll_query must return Some(Timeout|Done) after deadline; got {update:?}"
    );

    // query is STILL in the pool after terminal; collected_answers
    // is readable.  (No collected answers here since no responses arrived,
    // but the iterator must work — exercised by the standalone test below.)
    assert_eq!(
      e.queries.len(),
      1,
      "queries pool len must remain 1 after terminal poll_query #{i} \
         (no auto-prune; caller must explicitly cancel)"
    );

    // Subsequent poll_query returns None (terminal already emitted).
    assert!(
      e.poll_query(qhandle).is_none(),
      "subsequent poll_query after terminal must return None (latched)"
    );

    // Explicit cleanup — the documented contract.
    e.cancel_query(qhandle).unwrap();
    assert_eq!(
      e.queries.len(),
      0,
      "queries pool len must be 0 after cancel #{i}"
    );
  }
}

/// `QuerySpec::with_timeout` becomes an absolute deadline through
/// `Instant::checked_add_duration`, and a duration that overflows the instant
/// leaves the query with no effective deadline at all. Every deadline
/// comparison must read that absence as "unbounded", never as "already
/// expired" — the query that asked for the widest possible window must not be
/// the one that ends first.
#[test]
fn a_query_whose_timeout_overflows_the_instant_still_transmits() {
  use crate::{config::QuerySpec, wire::ResourceType};
  use core::time::Duration;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  // `Duration::MAX` overflows `StdInstant`, so no absolute deadline is stored.
  let spec = QuerySpec::new(qname, ResourceType::A).with_timeout(Duration::MAX);
  let h = e.try_start_query(spec, now).unwrap();
  assert!(
    e.poll_query_timeout(h).is_none(),
    "an overflowing timeout must leave the query with no deadline at all"
  );

  // Poll far past any plausible window: with no deadline there is nothing to be
  // past, so the query's question must still go out.
  let much_later = now.checked_add(Duration::from_secs(86_400)).unwrap();
  let mut buf = [0u8; 512];
  assert!(
    e.poll_query_transmit(h, || much_later, &mut buf)
      .unwrap()
      .is_some(),
    "a query with no effective deadline must still transmit"
  );
  assert!(
    e.poll_query(h).is_none(),
    "a query with no effective deadline must not have reached a terminal"
  );
}

// ── collected_answers readable after terminal poll_query ─────

/// After `poll_query` returns `Some(Done | Timeout)`, the natural
/// caller flow is to read final results via `collected_answers`
/// before discarding the handle.  Auto-prune would have wiped the
/// answers in the same call.  Verify that:
///
///   * answers collected before the timeout are still readable AFTER
///     the terminal poll_query returns, AND
///   * the second poll_query on the same handle returns None
///     (terminal latched, exactly-once delivery), AND
///   * after cancel_query the handle is gone.
#[test]
fn collected_answers_survive_terminal_until_cancel() {
  use crate::{
    config::QuerySpec,
    event::QueryUpdate,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let spec =
    QuerySpec::new(qname.clone(), ResourceType::A).with_timeout(Duration::from_millis(100));
  let h = e.try_start_query(spec, now).unwrap();

  // Feed a RESPONSE answer to populate collected_answers.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  let addr = Ipv4Addr::new(10, 0, 0, 7);
  b.push_a_answer(&qname, 120, addr, false).unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];
  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();

  // Confirm the answer landed.
  let answers_before: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers_before.len(),
    1,
    "answer must land in collected_answers; got {answers_before:?}"
  );

  // Drive to terminal.
  now = now.checked_add(Duration::from_millis(200)).unwrap();
  e.handle_query_timeout(h, now).unwrap();
  let update = e.poll_query(h);
  assert!(
    matches!(update, Some(QueryUpdate::Timeout | QueryUpdate::Done)),
    "poll_query must return terminal; got {update:?}"
  );

  // collected_answers MUST still be readable AFTER terminal.
  let answers_after: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers_after.len(),
    1,
    "collected_answers must survive terminal poll_query; \
       caller had no chance to read them before they would have been \
       auto-pruned; got {answers_after:?}"
  );

  // Exactly-once: second poll_query returns None.
  assert!(
    e.poll_query(h).is_none(),
    "second poll_query after terminal must return None (latched)"
  );

  // Explicit cleanup leaves the pool empty.
  e.cancel_query(h).unwrap();
  assert!(e.collected_answers(h).next().is_none());
}

/// A response processed after the query's absolute deadline is not collected,
/// even though nothing has ended the query yet.
///
/// `handle` applies matching answers eagerly, and a driver whose receive side
/// runs ahead of its timer pump reaches it while the query is still live:
/// `hick-mio` drains receives before it fires timeouts, and `hick-reactor`
/// drains queued packets first and prefers a packet to a simultaneously-ready
/// timer. So `done` is still false at the moment a datagram from past the
/// boundary is handed to the query. That is the ordering this screens, and
/// screening it is what keeps the answer set from depending on which stage of a
/// loop happens to run first.
///
/// The cap is 1, because the late answer's real cost is not that it appears: it
/// is that the FIFO cap makes it EVICT the answer collected while the window was
/// open, turning a laxity into a lost result.
#[test]
fn an_answer_processed_past_the_query_deadline_is_not_collected() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::{net::SocketAddr, time::Duration};

  /// Long enough that the first datagram is unambiguously inside the window.
  const WINDOW: Duration = Duration::from_millis(100);

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qname.clone(), ResourceType::A)
    .with_timeout(WINDOW)
    .with_max_answers(1);
  let h = e.try_start_query(spec, now).unwrap();

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let response = |addr: Ipv4Addr, buf: &mut [u8]| -> usize {
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(buf, hdr).unwrap();
    b.push_a_answer(&qname, 120, addr, false).unwrap();
    b.finish().unwrap()
  };

  let mut buf = [0u8; 512];
  let n = response(Ipv4Addr::new(10, 0, 0, 7), &mut buf);
  let _ = e
    .handle(
      now,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();
  assert_eq!(
    e.collected_answers(h).count(),
    1,
    "an answer processed inside the window must be collected"
  );

  // Past the deadline, with no timer pump in between — the reachable ordering.
  let after = now.checked_add(Duration::from_millis(300)).unwrap();
  let n = response(Ipv4Addr::new(10, 0, 0, 8), &mut buf);
  let _ = e
    .handle(
      after,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();

  let answers: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers.len(),
    1,
    "a response processed past the deadline must not be collected; got {answers:?}"
  );
  assert_eq!(
    answers[0].rdata_slice(),
    &[10, 0, 0, 7],
    "and it must not have evicted the answer the caller collected inside its \
     window — that is the whole reason the boundary is enforced here rather \
     than left to whichever driver stage runs first"
  );
  assert!(
    e.poll_query(h).is_none(),
    "refusing the late answer must not produce a terminal: the terminal belongs \
     to handle_query_timeout"
  );
}

/// The routing fan-out must withhold a record refused for standing past the
/// CALLER's window — on the Answer section and on the Additional section alike.
///
/// The two sites observe one fact about one record. `handle` applies the answer
/// eagerly and refuses it, while the query deliberately stays LIVE until its own
/// timer fires — so `is_done` and `terminal_emitted`, the only other screens the
/// fan-out applies, are both false at exactly the moment the collection was
/// refused. A `ToQuery` emitted there points at nothing a caller can find in
/// `collected_answers`, and carries nothing to tell it apart from a record the
/// query kept.
///
/// This is the window and only the window: the fan-out screens none of
/// `handle_event`'s own grounds for declining, which
/// `an_uncollected_answer_is_still_routed_to_its_query` pins from the other
/// side.
///
/// Exactly ON the boundary, which is where `now >= deadline` differs from
/// `now > deadline`, and each section is weighed twice: once inside the window,
/// where the event MUST still be emitted, and once at the boundary. Without the
/// first half a fan-out that emitted nothing at all would pass.
#[test]
fn a_refused_answer_is_not_routed_to_its_query() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
  };
  use core::{net::SocketAddr, time::Duration};

  const WINDOW: Duration = Duration::from_millis(100);

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let deadline = now.checked_add(WINDOW).unwrap();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(
      QuerySpec::new(qname.clone(), ResourceType::A).with_timeout(WINDOW),
      now,
    )
    .unwrap();
  // A service publishing the SAME name as its host, so every datagram below also
  // has service-side work to do: the refusal must be scoped to the query that
  // asked for the window, not to the datagram.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("P._ipp._tcp.local.").unwrap(),
    qname.clone(),
    631,
    120,
  );
  recs.add_a(Ipv4Addr::new(10, 0, 0, 1));
  let _ = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();

  // The A record in the ANSWER section.
  let mut buf = [0u8; 512];
  let answer_section = |addr: Ipv4Addr, buf: &mut [u8]| -> usize {
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(buf, hdr).unwrap();
    b.push_a_answer(&qname, 120, addr, false).unwrap();
    b.finish().unwrap()
  };
  // The same record in the ADDITIONAL section (qd=0, an=0, ns=0, ar=1), where a
  // DNS-SD responder puts the SRV/TXT/A/AAAA accompanying a PTR. The builder has
  // no push_*_additional, so the bytes are laid out by hand.
  let additional_section = |addr: Ipv4Addr| -> std::vec::Vec<u8> {
    let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
    msg.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 1]);
    msg.extend_from_slice(&[
      7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
    ]);
    msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    msg.extend_from_slice(&120u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    msg.extend_from_slice(&addr.octets());
    msg
  };
  /// Routing decisions for one datagram, split by which side they address.
  fn routed(e: &mut TestEndp, at: StdInstant, src: SocketAddr, pkt: &[u8]) -> (usize, usize) {
    let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
    let mut to_query = 0usize;
    let mut to_service = 0usize;
    for ev in route_events(
      e,
      at,
      Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
    ) {
      match ev {
        Ok(TestRoute::ToQuery(_)) => to_query = to_query.saturating_add(1),
        Ok(TestRoute::ToService(_)) => to_service = to_service.saturating_add(1),
        _ => {}
      }
    }
    (to_query, to_service)
  }

  // Inside the window: both sections route the answer they collected.
  let n = answer_section(Ipv4Addr::new(10, 0, 0, 7), &mut buf);
  let answer_pkt = buf[..n].to_vec();
  assert_eq!(
    routed(&mut e, now, src, &answer_pkt).0,
    1,
    "an answer collected inside the window must still be routed to its query"
  );
  let additional_pkt = additional_section(Ipv4Addr::new(10, 0, 0, 8));
  assert_eq!(
    routed(&mut e, now, src, &additional_pkt).0,
    1,
    "an additional-section answer collected inside the window must still be routed"
  );
  assert_eq!(
    e.collected_answers(h).count(),
    2,
    "both in-window records must have been collected, or the boundary below is \
     not what the difference is"
  );

  // On the boundary: the collection is refused, so the routing must be too.
  let n = answer_section(Ipv4Addr::new(10, 0, 0, 9), &mut buf);
  let late_answer = buf[..n].to_vec();
  let (to_query, to_service) = routed(&mut e, deadline, src, &late_answer);
  assert_eq!(
    to_query, 0,
    "an answer the query refused on the deadline must not be routed to it: the \
     event is indistinguishable from one for an answer that was collected"
  );
  assert!(
    to_service >= 1,
    "and only the query fan-out is refused: a peer claiming our host name is \
     still a HostConflict, whatever any query's window is doing"
  );
  let late_additional = additional_section(Ipv4Addr::new(10, 0, 0, 10));
  assert_eq!(
    routed(&mut e, deadline, src, &late_additional).0,
    0,
    "and the Additional section is the same record on the same terms — DNS-SD \
     carries SRV/TXT/A/AAAA there"
  );

  assert_eq!(
    e.collected_answers(h).count(),
    2,
    "neither refused record may be collected"
  );
  // The datagram is still processed: only the query fan-out is refused.
  assert!(
    e.cache.contains(&qname, ResourceType::A, ResourceClass::In),
    "a datagram whose query fan-out is refused must still populate the cache — \
     the cache is not bounded by any query's window"
  );
  assert!(
    e.poll_query(h).is_none(),
    "withholding the routing must not produce a terminal either: the terminal \
     belongs to handle_query_timeout"
  );
}

/// `ToQuery` reports that a query was OFFERED a record, not that it kept one:
/// the fan-out's four per-query screens are exactly that offer, and nothing
/// about what the query then did with the record.
///
/// A `QuerySpec::with_max_answers` cap of zero is the cheapest witness: the
/// query has not ended, has taken no terminal, sits well inside its caller's
/// window, and the record matches its name, type and class — all four screens
/// the fan-out applies per query — while `Query::handle_event` collects nothing.
/// This says nothing about the earlier stages a record must clear to reach the
/// fan-out at all; those are not screens on a query, and no absent event can be
/// read back to them. The other grounds on which collection declines
/// (undecodable rdata, a duplicate, a full pool) differ only in which of
/// `handle_event`'s filters fires; each would re-exercise the same divergence
/// this one already pins.
///
/// BOTH halves are asserted, because a change that stopped the fan-out routing
/// altogether would satisfy the empty answer set on its own.
#[test]
fn an_uncollected_answer_is_still_routed_to_its_query() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::{net::SocketAddr, time::Duration};

  /// Long enough that the datagram lands unambiguously inside the window, so the
  /// caller-window screen is not what this test turns on.
  const WINDOW: Duration = Duration::from_millis(100);

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(
      QuerySpec::new(qname.clone(), ResourceType::A)
        .with_timeout(WINDOW)
        .with_max_answers(0),
      now,
    )
    .unwrap();

  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&qname, 120, Ipv4Addr::new(10, 0, 0, 7), false)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let to_query: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .filter_map(|ev| match ev {
    TestRoute::ToQuery(tq) if matches!(tq.event(), QueryEvent::Answer(_)) => Some(tq.handle()),
    _ => None,
  })
  .collect();
  assert_eq!(
    to_query,
    [h],
    "an in-window matching answer must still be routed to the query it matches, \
     whatever that query then does with it"
  );
  assert_eq!(
    e.collected_answers(h).count(),
    0,
    "and a zero max_answers cap keeps none of it: the routed event is an offer, \
     not a receipt"
  );
}

// ── query state applied eagerly during handle ────────────────

/// Dropping the `RouteEvents` iterator BEFORE iterating it must NOT
/// lose query-state updates.  Previously, query updates were
/// applied lazily inside the iterator's `next()`; a caller that
/// matched on the first event and broke out (or never iterated)
/// would leave some compatible queries un-updated.  Eager
/// application in `Endpoint::handle` (before the iterator is even
/// returned) eliminates that hazard.
#[test]
fn dropping_route_events_does_not_lose_query_state() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();

  // Two compatible queries for the same name (A and Any).
  let h_a = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();
  let h_any = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::Any), now)
    .unwrap();

  // RESPONSE packet with an A answer.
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

  // Construct the iterator and IMMEDIATELY drop it — no .next() calls.
  {
    let _events = e
      .handle(
        now,
        Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
      )
      .unwrap();
    // _events is dropped at end of scope WITHOUT iteration.
  }

  // both queries must already have the answer in their
  // collected_answers, because Endpoint::handle applied it eagerly
  // — not lazily on iterator advance.
  let a_answers: std::vec::Vec<_> = e.collected_answers(h_a).cloned().collect();
  let any_answers: std::vec::Vec<_> = e.collected_answers(h_any).cloned().collect();
  assert_eq!(
    a_answers.len(),
    1,
    "A-query must have the answer applied even with dropped iterator"
  );
  assert_eq!(
    any_answers.len(),
    1,
    "Any-query must ALSO have the answer applied even with dropped iterator \
       (fan-out is no longer dependent on draining the iterator)"
  );
}

// ── KAS fan-out across same-type services ────────────────────

/// A QR=0 known-answer PTR record for a shared `service_type` must
/// fan out to EVERY registered service of that type, not just the
/// first by slab order — otherwise the actual owning service never
/// gets the suppression hint.
#[test]
fn qr0_ptr_known_answer_fans_out_to_all_same_type_services() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();

  // Three services sharing the same service_type.
  let mut handles = std::vec::Vec::new();
  for inst_label in ["Alpha", "Beta", "Gamma"] {
    let inst_str = std::format!("{inst_label}._ipp._tcp.local.");
    let inst = Name::try_from_str(&inst_str).unwrap();
    let host_str = std::format!("{}-host.local.", inst_label.to_ascii_lowercase());
    let host = Name::try_from_str(&host_str).unwrap();
    let recs = ServiceRecords::new(stype.clone(), inst, host, 631, 120);
    let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
    handles.push(h);
  }

  // Build a QR=0 packet with an ANSWER section containing a PTR
  // record for the shared service_type — a KAS hint from another
  // querier mentioning the Beta service.
  let mut buf = [0u8; 512];
  let header = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  let beta_inst = Name::try_from_str("Beta._ipp._tcp.local.").unwrap();
  b.push_ptr_answer(&stype, 120, &beta_inst).unwrap();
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

  // Collect all KnownAnswer service handles.
  let kas_handles: std::vec::Vec<_> = events
    .iter()
    .filter_map(|ev| match ev {
      TestRoute::ToService(ts) if ts.event().is_known_answer() => Some(ts.handle()),
      _ => None,
    })
    .collect();

  // all three same-type services must receive the KAS hint.
  for h in &handles {
    assert!(
      kas_handles.contains(h),
      "service {h:?} must receive KnownAnswer for shared-PTR; \
         got handles {kas_handles:?}"
    );
  }
  assert_eq!(
    kas_handles.len(),
    3,
    "exactly three KnownAnswer events expected (one per same-type service); \
       got {kas_handles:?}"
  );
}

/// a QR=0 PTR owned by the DNS-SD service-type enumeration meta name
/// is a known-answer for the §9 meta reply. Its owner is none of any service's
/// RRset names, so the endpoint must fan it out as a KnownAnswer to EVERY
/// service (each then decides at the Service level whether the PTR target is
/// its own type and the §7.1 gates hold). Without this routing the meta-KAS
/// was unreachable end-to-end.
#[test]
fn meta_ptr_known_answer_fans_out_to_all_services() {
  use crate::{
    config::ServiceSpec,
    records::ServiceRecords,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();

  // Two services of DIFFERENT types.
  let mut handles = std::vec::Vec::new();
  for (inst_str, stype_str, host_str) in [
    ("p._ipp._tcp.local.", "_ipp._tcp.local.", "ph.local."),
    ("w._http._tcp.local.", "_http._tcp.local.", "wh.local."),
  ] {
    let recs = ServiceRecords::new(
      Name::try_from_str(stype_str).unwrap(),
      Name::try_from_str(inst_str).unwrap(),
      Name::try_from_str(host_str).unwrap(),
      631,
      120,
    );
    let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
    handles.push(h);
  }

  // QR=0 packet carrying a meta-PTR known-answer:
  //   _services._dns-sd._udp.local. -> _ipp._tcp.local.
  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
  let ipp = Name::try_from_str("_ipp._tcp.local.").unwrap();
  b.push_ptr_answer(&meta, 120, &ipp).unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  let kas_handles: std::vec::Vec<_> = events
    .iter()
    .filter_map(|ev| match ev {
      TestRoute::ToService(ts) if ts.event().is_known_answer() => Some(ts.handle()),
      _ => None,
    })
    .collect();

  for h in &handles {
    assert!(
      kas_handles.contains(h),
      "meta-PTR known-answer must fan out to service {h:?}; got {kas_handles:?}"
    );
  }
  assert_eq!(
    kas_handles.len(),
    2,
    "one meta KnownAnswer per registered service; got {kas_handles:?}"
  );
}

/// A QR=1 response answer with TTL=0 must not emit `ToQuery(Answer)`
/// events for active queries.  The query state is already protected
/// at the application step, but iterator-level events
/// should also be suppressed so the caller never sees a "withdrawal
/// disguised as answer."
#[test]
fn qr1_ttl_zero_does_not_emit_to_query_events() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();

  // QR=1 response packet with a TTL=0 answer for the query name.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&qname, 0, Ipv4Addr::new(10, 0, 0, 7), false)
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

  let to_query_count = events
    .iter()
    .filter(
      |ev| matches!(ev, TestRoute::ToQuery(tq) if matches!(tq.event(), QueryEvent::Answer(_))),
    )
    .count();
  assert_eq!(
    to_query_count, 0,
    "QR=1 TTL=0 must NOT emit ToQuery(Answer) events; got events {events:?}"
  );

  // And of course collected_answers must remain empty (this still applies).
  assert_eq!(
    e.collected_answers(h).count(),
    0,
    "TTL=0 must not land in collected_answers"
  );
  e.cancel_query(h).unwrap();
}

// ── terminal queries reject late answers ─────────────────────

/// After `poll_query` returns terminal, subsequent matching
/// responses arriving before `cancel_query` MUST NOT mutate the
/// query's `collected_answers` or evict pre-terminal results from
/// the FIFO under `max_answers` pressure.  This added the
/// `terminal_emitted()` skip to both eager application (in
/// `Endpoint::handle`) and `ToQuery` fan-out (in the iterator) so
/// terminated queries are effectively frozen.
#[test]
fn terminated_query_rejects_late_answers() {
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

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // First response: an A answer arrives BEFORE the timeout fires.
  let mut buf = [0u8; 512];
  let pre_terminal_addr = Ipv4Addr::new(10, 0, 0, 7);
  {
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&qn, 120, pre_terminal_addr, false).unwrap();
    let n = b.finish().unwrap();
    let pkt = &buf[..n];
    let _ = route_events(
      &mut e,
      now,
      Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
    );
  }
  assert_eq!(
    e.collected_answers(h).count(),
    1,
    "pre-terminal answer must land in collected_answers"
  );

  // Drive to terminal.
  now = now.checked_add(Duration::from_millis(200)).unwrap();
  e.handle_query_timeout(h, now).unwrap();
  assert!(matches!(
    e.poll_query(h),
    Some(QueryUpdate::Timeout | QueryUpdate::Done)
  ));

  let answers_at_terminal: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(answers_at_terminal.len(), 1);

  // Second response: a DIFFERENT A answer arrives AFTER terminal.  This
  // must NOT mutate collected_answers (frozen) AND must NOT yield a
  // ToQuery event for the terminated query.
  let mut buf2 = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf2, hdr).unwrap();
  b.push_a_answer(&qn, 120, Ipv4Addr::new(10, 0, 0, 99), false)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf2[..n];

  let events: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .map(Result::unwrap)
  .collect();

  // No ToQuery(Answer) for the terminated handle.
  let to_query_events: std::vec::Vec<_> = events
    .iter()
    .filter_map(|ev| match ev {
      TestRoute::ToQuery(tq) if matches!(tq.event(), QueryEvent::Answer(_)) => Some(tq.handle()),
      _ => None,
    })
    .collect();
  assert!(
    !to_query_events.contains(&h),
    "terminated query must NOT receive ToQuery(Answer) events; got handles {to_query_events:?}"
  );

  // collected_answers unchanged.
  let answers_after_terminal: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers_after_terminal.len(),
    1,
    "collected_answers must be frozen after terminal; \
       got {answers_after_terminal:?}"
  );
  assert_eq!(
    answers_after_terminal[0].rdata_slice(),
    &pre_terminal_addr.octets(),
    "pre-terminal answer must remain intact (no eviction)"
  );

  // Cleanup.
  e.cancel_query(h).unwrap();
}

/// `sweep_terminated_queries` prunes every query whose terminal has
/// been emitted; ongoing queries are untouched.
#[test]
fn sweep_terminated_queries_prunes_only_terminated() {
  use crate::{config::QuerySpec, event::QueryUpdate, wire::ResourceType};
  use core::time::Duration;

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let qn = Name::try_from_str("printer.local.").unwrap();

  // Two queries: one with a short timeout, one without.
  let h_short = e
    .try_start_query(
      QuerySpec::new(qn.clone(), ResourceType::A).with_timeout(Duration::from_millis(100)),
      now,
    )
    .unwrap();
  let h_long = e
    .try_start_query(QuerySpec::new(qn.clone(), ResourceType::Aaaa), now)
    .unwrap();
  assert_eq!(e.queries.len(), 2);

  // Sweep with no terminated queries — no-op.
  assert_eq!(e.sweep_terminated_queries(), 0);
  assert_eq!(e.queries.len(), 2);

  // Drive h_short to terminal and observe.
  now = now.checked_add(Duration::from_millis(200)).unwrap();
  e.handle_query_timeout(h_short, now).unwrap();
  assert!(matches!(
    e.poll_query(h_short),
    Some(QueryUpdate::Timeout | QueryUpdate::Done)
  ));
  assert_eq!(e.queries.len(), 2, "terminal does not auto-prune");

  // Sweep — h_short goes; h_long stays.
  assert_eq!(e.sweep_terminated_queries(), 1);
  assert_eq!(e.queries.len(), 1);
  assert!(e.collected_answers(h_short).next().is_none());
  // h_long is still active.
  e.cancel_query(h_long).unwrap();
}

/// `cancel_query` removes the route immediately; subsequent lookups
/// return `CancelQueryError::QueryNotFound` for the cancelled handle.
#[test]
fn cancel_query_removes_route() {
  use crate::{config::QuerySpec, error::CancelQueryError, wire::ResourceType};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qname, ResourceType::A);
  let h = e.try_start_query(spec, now).unwrap();
  assert_eq!(e.queries.len(), 1);

  e.cancel_query(h).unwrap();
  assert_eq!(e.queries.len(), 0);

  // Second cancel on the same handle returns QueryNotFound.
  let r = e.cancel_query(h);
  assert!(
    matches!(r, Err(CancelQueryError::QueryNotFound(_))),
    "cancel_query on absent handle must return QueryNotFound; got {r:?}"
  );
}

/// Query teardown is bound by the same confirm-before-anything contract as a
/// service's. Removing the query DISCARDS the commit token, so the confirm that
/// follows finds no handle and silently does nothing while the datagram it
/// described is still on its way out — a driver that cancels from another task
/// must flag the cancellation and sweep it after its transmit pump confirms.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "still awaiting Query::note_transmit_outcome")]
fn cancel_query_under_a_live_send_confirm_trips_the_contract_assertion() {
  use crate::{config::QuerySpec, wire::ResourceType};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(QuerySpec::new(qname, ResourceType::A), now)
    .unwrap();
  let mut buf = std::vec![0u8; 512];
  e.poll_query_transmit(h, || now, &mut buf)
    .unwrap()
    .expect("a newly-started query has its first question due");
  let _ = e.cancel_query(h);
}

/// The retirement half of the same contract: forcing the query to its TIMEOUT
/// terminal is a state mutation, so a driver that cannot send the question must
/// resolve the outstanding datagram as `NoneDelivered` before retiring the query
/// that produced it.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "still awaiting Query::note_transmit_outcome")]
fn retire_query_under_a_live_send_confirm_trips_the_contract_assertion() {
  use crate::{config::QuerySpec, wire::ResourceType};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(QuerySpec::new(qname, ResourceType::A), now)
    .unwrap();
  let mut buf = std::vec![0u8; 512];
  e.poll_query_transmit(h, || now, &mut buf)
    .unwrap()
    .expect("a newly-started query has its first question due");
  e.retire_query(h);
}

// ── Stats invariant: queries_started == queries_done + queries_active ──────

/// The invariant `queries_started == queries_done + queries_active` must
/// hold at all times.  (`queries_timeout` is a sub-counter of `queries_done`
/// — both are bumped by `terminate(Timeout)` — so it is NOT a third term.)
///
/// This test verifies two paths:
///   (i)  live cancel — `cancel_query` IS the terminal transition, so it
///        must bump `queries_done` AND decrement `queries_active`.
///   (ii) cancel-after-terminal — `Query::terminate` already performed both
///        adjustments; `cancel_query` must NOT repeat them.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn cancel_query_stats_invariant() {
  use crate::{config::QuerySpec, wire::ResourceType};
  use core::time::Duration;

  // Helper: assert the fundamental counter invariant.
  let check_invariant = |label: &str, snap: &hick_trace::stats::StatsSnapshot| {
    assert_eq!(
      snap.queries_started,
      snap.queries_done + snap.queries_active,
      "invariant queries_started == queries_done + queries_active \
         violated at '{label}': {snap:?}"
    );
  };

  // ── (i) live cancel ────────────────────────────────────────────────────
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qname.clone(), ResourceType::A);
  let h = e.try_start_query(spec, now).unwrap();

  let before = e.stats();
  assert_eq!(before.queries_started, 1);
  assert_eq!(before.queries_active, 1);
  assert_eq!(before.queries_done, 0);
  check_invariant("after-start", &before);

  // Cancel while still live (done=false).
  e.cancel_query(h).unwrap();
  let after_live_cancel = e.stats();
  assert_eq!(
    after_live_cancel.queries_done, 1,
    "live cancel must bump queries_done; got {after_live_cancel:?}"
  );
  assert_eq!(
    after_live_cancel.queries_active, 0,
    "live cancel must decrement queries_active; got {after_live_cancel:?}"
  );
  check_invariant("after-live-cancel", &after_live_cancel);

  // ── (ii) cancel after terminal ─────────────────────────────────────────
  let mut e2 = build_endpoint();
  let mut now2 = StdInstant::now();
  let spec2 = QuerySpec::new(qname, ResourceType::A).with_timeout(Duration::from_millis(50));
  let h2 = e2.try_start_query(spec2, now2).unwrap();

  // Drive past absolute timeout → query terminates inside handle_query_timeout.
  now2 += Duration::from_millis(100);
  e2.handle_query_timeout(h2, now2).unwrap();
  let _ = e2.poll_query(h2); // drain terminal update

  let snap_terminal = e2.stats();
  check_invariant("after-terminal", &snap_terminal);

  // cancel_query on an already-done query must be a no-op for stats.
  e2.cancel_query(h2).unwrap();
  let snap_after_cancel = e2.stats();
  assert_eq!(
    snap_after_cancel.queries_done, snap_terminal.queries_done,
    "cancel-after-terminal must not bump queries_done again; {snap_after_cancel:?}"
  );
  assert_eq!(
    snap_after_cancel.queries_active, snap_terminal.queries_active,
    "cancel-after-terminal must not decrement queries_active again; {snap_after_cancel:?}"
  );
  check_invariant("after-cancel-of-terminal", &snap_after_cancel);
}

// ── response answers fan out to all type-compatible routes ──

/// Two concurrent queries for the SAME name but DIFFERENT QTYPEs (e.g.
/// `printer.local. A` and `printer.local. AAAA`) must both receive
/// matching answers.  Previously the demux matched the first route
/// by name and broke; an AAAA answer would route to the A query, get
/// filtered out at `Query::handle_event` (rtype mismatch), and never
/// reach the AAAA query.
///
/// Test plan: register an A query and an AAAA query for the same name,
/// then feed a RESPONSE packet containing an AAAA answer.  Drain all
/// routing events and assert exactly one `ToQuery(Answer)` reaches the
/// AAAA handle; none reaches the A handle (the rtype filter at the
/// route level rejects the AAAA against the A route).
#[test]
fn response_answer_fans_out_to_type_compatible_queries() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::{Ipv6Addr, SocketAddr};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();

  // Register an A query AND an AAAA query for the same name.
  let spec_a = QuerySpec::new(qname.clone(), ResourceType::A);
  let h_a = e.try_start_query(spec_a, now).unwrap();
  let spec_aaaa = QuerySpec::new(qname.clone(), ResourceType::Aaaa);
  let h_aaaa = e.try_start_query(spec_aaaa, now).unwrap();

  // Build a RESPONSE packet (QR=1) with an AAAA answer for the name.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  let aaaa = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
  b.push_aaaa_answer(&qname, 120, aaaa, false).unwrap();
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

  // The AAAA query must receive the answer.  The A query must NOT —
  // rtype filtering at the route level rejects AAAA against the A
  // route.
  assert!(
    answer_handles.contains(&h_aaaa),
    "AAAA query must receive the AAAA answer; got handles {answer_handles:?}"
  );
  assert!(
    !answer_handles.contains(&h_a),
    "A query must NOT receive an AAAA answer (route-level rtype filter); \
       got handles {answer_handles:?}"
  );
}

// ── route iterator: known-answer fan-out across multiple services ──

/// a QR=0 ANSWER record (a known-answer hint) that matches ONLY a
/// later-registered service must still reach that service as
/// ServiceEvent::KnownAnswer. The service-side KAS scan walks every registered
/// service in slab order; an earlier non-matching service must not short-circuit
/// the fan-out before the actual owner is found. (Positive single-service
/// controls are `query_answer_for_instance_name_emits_known_answer_only` and
/// `qr0_answer_for_host_name_emits_host_conflict_not_probe_conflict`; this drives
/// the multi-service walk so the loop visits a non-matching service first.)
#[test]
fn qr0_known_answer_fans_out_to_a_later_matching_service() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();

  // Service 0 (lower slab key): Alpha / alpha.local. — must NOT match the hint.
  let st0 = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst0 = Name::try_from_str("Alpha._http._tcp.local.").unwrap();
  let host0 = Name::try_from_str("alpha.local.").unwrap();
  let recs0 = ServiceRecords::new(st0, inst0, host0, 80, 120);
  let _h0 = e
    .try_register_service(ServiceSpec::new(recs0), now)
    .unwrap();

  // Service 1 (higher slab key): Beta / beta.local. under a DISTINCT
  // service-type so service 0's names share nothing with the hint record.
  let st1 = Name::try_from_str("_other._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("Beta._other._tcp.local.").unwrap();
  let host1 = Name::try_from_str("beta.local.").unwrap();
  let recs1 = ServiceRecords::new(st1, inst1.clone(), host1, 81, 120);
  let h1 = e
    .try_register_service(ServiceSpec::new(recs1), now)
    .unwrap();

  // QR=0 query packet; ANSWER = A record owned by Beta's instance name only.
  let mut buf = [0u8; 512];
  let header = Header::new(); // QR=0 (known-answer hint, not a response)
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&inst1, 120, Ipv4Addr::new(10, 0, 0, 2), false)
    .unwrap();
  let n = b.finish().unwrap();

  let src: SocketAddr = "192.168.1.99:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let known_answers: std::vec::Vec<_> = route_events(
    &mut e,
    now,
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .filter_map(Result::ok)
  .filter_map(|ev| match ev {
    TestRoute::ToService(ts) if ts.event().is_known_answer() => Some(ts.handle()),
    _ => None,
  })
  .collect();

  // Exactly one KnownAnswer, addressed to the later-registered Beta service —
  // proving the scan fell through the non-matching service 0 to find the owner.
  assert_eq!(
    known_answers,
    std::vec![h1],
    "the KAS hint must fan out past the non-matching first service to Beta"
  );
}

#[test]
fn note_query_transmit_outcome_freezes_the_budget_on_a_partial_send() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = ep
    .try_start_query(crate::config::QuerySpec::new(qname, ResourceType::Any), now)
    .unwrap();
  let mut buf = std::vec![0u8; 512];
  assert!(
    ep.poll_query_transmit(h, || now, &mut buf)
      .unwrap()
      .is_some()
  );

  ep.note_query_delivery(h, now, TransmitDelivery::V4_ONLY);
  let after_partial = ep.poll_query_timeout(h);
  assert!(
    after_partial.is_some(),
    "a partially-delivered question must still re-arm"
  );

  // A round inside the core's patience spends NO §5.2 slot: the question has not
  // been asked everywhere, so counting it would time the query out having never
  // queried the missing link.
  for _ in 1..crate::service::MAX_PARTIAL_ROUNDS {
    let due = ep.poll_query_timeout(h).unwrap();
    ep.handle_query_timeout(h, due).unwrap();
    assert!(
      ep.poll_query_transmit(h, || due, &mut buf)
        .unwrap()
        .is_some()
    );
    ep.note_query_delivery(h, due, TransmitDelivery::V4_ONLY);
  }
  assert!(
    ep.poll_query(h).is_none(),
    "no round inside the bound may retire the query"
  );

  // …and the freeze is charged ONCE. Past the bound the missing family is written
  // off, so every later round spends its slot again and the half-reachable host
  // reaches the SAME §5.2 terminal exactly `MAX_PARTIAL_ROUNDS` questions later
  // than a fully-reachable one. Re-charging the freeze per slot instead put three
  // times as many questions on the served link's wire before the same terminal.
  //
  // (`Query::note_transmit_outcome` owns that walk; this pins that the endpoint
  // boundary ferries the per-family confirm rather than absorbing it into a
  // one-bit all-or-nothing answer, which would show up here as the two counts
  // being equal.)
  let healthy = questions_before_the_query_retires(TransmitDelivery::ALL);
  let half_reachable = questions_before_the_query_retires(TransmitDelivery::V4_ONLY);
  assert_eq!(
    half_reachable,
    healthy.saturating_add(usize::from(crate::service::MAX_PARTIAL_ROUNDS)),
    "a half-reachable host must pay the core's patience once — {healthy} healthy \
     questions, {half_reachable} half-reachable"
  );
}

#[test]
fn debug_and_to_query_into_event() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 0, 2, 10));
  let _h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  let (_, route) = e.services.iter().next().unwrap();
  let dbg_route = std::format!("{route:?}");
  assert!(dbg_route.contains("ServiceRoute"));
  assert!(dbg_route.contains("printer._ipp._tcp.local."));

  let dbg_flood = std::format!("{:?}", ConflictFlood::<StdInstant>::new());
  assert!(dbg_flood.contains("ConflictFlood"));

  let tq = crate::event::ToQuery::new(
    QueryHandle::from_raw(3),
    crate::event::QueryEvent::Truncated,
  );
  assert_eq!(tq.handle(), QueryHandle::from_raw(3));
  assert!(matches!(tq.event(), crate::event::QueryEvent::Truncated));
  assert!(matches!(
    tq.into_event(),
    crate::event::QueryEvent::Truncated
  ));
}

#[test]
fn query_class_and_type_normalization_roundtrips_answers() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, MessageBuilder};

  let src: SocketAddr = "192.0.2.40:5353".parse().unwrap();
  let now = StdInstant::now();
  let host = Name::try_from_str("norm.local.").unwrap();

  // Both QU=false and QU=true for raw 0x8001 (-> In) and 0x80ff (-> Any).
  for qu in [false, true] {
    for (raw_class, expected_class) in [
      (0x8001u16, ResourceClass::In),
      (0x80FFu16, ResourceClass::Any),
    ] {
      let mut e = build_endpoint();
      let spec = QuerySpec::new(host.clone(), ResourceType::A)
        .with_qclass(ResourceClass::from_u16(raw_class))
        .with_unicast_response(qu);
      assert_eq!(spec.qclass(), expected_class);

      let h = e.try_start_query(spec, now).unwrap();
      let mut tx_buf = [0u8; 512];
      let tx = e
        .poll_query_transmit(h, || now, &mut tx_buf)
        .unwrap()
        .expect("initial question must be emitted");
      let reader = MessageReader::try_parse(&tx_buf[..tx.size()]).unwrap();
      let q = reader.questions().next().unwrap();
      assert_eq!(q.mdns_class().class(), expected_class);
      assert_eq!(q.mdns_class().high_bit(), qu);
      e.note_query_delivery(h, now, TransmitDelivery::ALL);

      // Feed both a normal IN answer and a cache-flushed IN answer.
      for (ip, flush) in [
        (Ipv4Addr::new(192, 0, 2, 1), false),
        (Ipv4Addr::new(192, 0, 2, 2), true),
      ] {
        let mut rx_buf = [0u8; 512];
        let mut hdr = Header::new();
        hdr.flags_mut().set_response(true);
        let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
          MessageBuilder::try_new(&mut rx_buf, hdr).unwrap();
        b.push_a_answer(&host, 120, ip, flush).unwrap();
        let n = b.finish().unwrap();
        let evs: std::vec::Vec<_> = e
          .handle(now, Received::new(src, &rx_buf[..n], Provenance::NotFromUs))
          .unwrap()
          .collect::<Result<_, _>>()
          .unwrap();
        assert!(
          evs
            .iter()
            .any(|ev| matches!(ev, RouteEvent::ToQuery(tq) if tq.handle() == h)),
          "normalized query must emit ToQuery for matching IN answer (flush={flush})"
        );
      }
      assert_eq!(
        e.collected_answers(h).count(),
        2,
        "raw class {raw_class:#06x} with qu={qu} must collect both normal and cache-flushed IN answers"
      );
    }
  }

  // Raw Unknown(2) normalizes to ResourceType::Ns and matches NS wire answers.
  let mut e = build_endpoint();
  let spec = QuerySpec::new(host.clone(), ResourceType::Unknown(2));
  assert_eq!(spec.qtype(), ResourceType::Ns);
  let h = e.try_start_query(spec, now).unwrap();
  let mut tx_buf = [0u8; 512];
  let tx = e
    .poll_query_transmit(h, || now, &mut tx_buf)
    .unwrap()
    .unwrap();
  let q = MessageReader::try_parse(&tx_buf[..tx.size()])
    .unwrap()
    .questions()
    .next()
    .unwrap();
  assert_eq!(q.qtype(), ResourceType::Ns);
  e.note_query_delivery(h, now, TransmitDelivery::ALL);

  // Build QR=1 response carrying one NS answer for `norm.local.`.
  let mut pkt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
  pkt.extend_from_slice(b"\x04norm\x05local\x00");
  pkt.extend_from_slice(&2u16.to_be_bytes()); // NS
  pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
  pkt.extend_from_slice(&120u32.to_be_bytes());
  let rdata = b"\x03ns1\x05local\x00";
  pkt.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
  pkt.extend_from_slice(rdata);
  let evs: std::vec::Vec<_> = e
    .handle(now, Received::new(src, &pkt, Provenance::NotFromUs))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
  assert!(
    evs
      .iter()
      .any(|ev| matches!(ev, RouteEvent::ToQuery(tq) if tq.handle() == h))
  );
  assert_eq!(e.collected_answers(h).count(), 1);
  assert!(e.cache.contains(
    &host,
    ResourceType::Unknown(2),
    ResourceClass::from_u16(0x8001)
  ));
  assert_eq!(
    e.cache.count_matching(
      &host,
      ResourceType::Unknown(2),
      ResourceClass::from_u16(0x8001)
    ),
    1
  );
}

#[test]
fn root_name_query_matches_literal_and_compressed_root_answers() {
  let mut e = build_endpoint();
  let src: SocketAddr = "192.0.2.43:5353".parse().unwrap();
  let now = StdInstant::now();

  let root_dot = Name::try_from_str(".").unwrap();
  let root_empty = Name::try_from_str("").unwrap();
  assert_eq!(root_dot, root_empty);
  assert_eq!(root_dot.as_str(), "");

  let h = e
    .try_start_query(QuerySpec::new(root_dot, ResourceType::Ns), now)
    .unwrap();
  let mut tx_buf = [0u8; 512];
  let tx = e
    .poll_query_transmit(h, || now, &mut tx_buf)
    .unwrap()
    .unwrap();
  let tx_q = MessageReader::try_parse(&tx_buf[..tx.size()])
    .unwrap()
    .questions()
    .next()
    .unwrap();
  assert!(tx_q.qname().is_root());
  assert!(tx_q.qname().labels().next().is_none());
  e.note_query_delivery(h, now, TransmitDelivery::ALL);

  // (1) Literal root owner (0x00) NS answer.
  let mut literal_pkt = std::vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
  literal_pkt.push(0x00);
  literal_pkt.extend_from_slice(&2u16.to_be_bytes()); // NS
  literal_pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
  literal_pkt.extend_from_slice(&120u32.to_be_bytes());
  let ns1 = b"\x03ns1\x07example\x00";
  literal_pkt.extend_from_slice(&u16::try_from(ns1.len()).unwrap().to_be_bytes());
  literal_pkt.extend_from_slice(ns1);

  let evs1: std::vec::Vec<_> = e
    .handle(now, Received::new(src, &literal_pkt, Provenance::NotFromUs))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
  assert!(
    evs1
      .iter()
      .any(|ev| matches!(ev, RouteEvent::ToQuery(tq) if tq.handle() == h)),
    "literal root answer must route to root query"
  );

  // (2) Compressed root owner (pointer 0xC0 0x0C to root QNAME at offset 12) NS answer.
  let mut comp_pkt = std::vec![0, 0, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
  comp_pkt.extend_from_slice(&[0x00, 0x00, 0x02, 0x00, 0x01]); // Q: . NS IN at offset 12
  comp_pkt.extend_from_slice(&[0xC0, 0x0C]); // compressed pointer to root 0x00 at offset 12
  comp_pkt.extend_from_slice(&2u16.to_be_bytes()); // NS
  comp_pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
  comp_pkt.extend_from_slice(&120u32.to_be_bytes());
  let ns2 = b"\x03ns2\x07example\x00";
  comp_pkt.extend_from_slice(&u16::try_from(ns2.len()).unwrap().to_be_bytes());
  comp_pkt.extend_from_slice(ns2);

  let evs2: std::vec::Vec<_> = e
    .handle(now, Received::new(src, &comp_pkt, Provenance::NotFromUs))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
  assert!(
    evs2
      .iter()
      .any(|ev| matches!(ev, RouteEvent::ToQuery(tq) if tq.handle() == h)),
    "compressed root answer must route to root query"
  );
  assert_eq!(
    e.collected_answers(h).count(),
    2,
    "root query must collect both literal and compressed root NS answers"
  );

  // Non-root names and malformed pointer cycles must NOT match root.
  let non_root_pkt = [
    0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, // header QDCOUNT=1
    1, b'a', 0, 0, 1, 0, 1, // Q: a. A IN
  ];
  let non_root = MessageReader::try_parse(&non_root_pkt)
    .unwrap()
    .questions()
    .next()
    .unwrap()
    .qname();
  assert!(!names_match_str("", &non_root));
  assert!(!names_match_str(".", &non_root));

  let cyclic_pkt = [
    0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, // header QDCOUNT=1
    0xC0, 0x0C, 0, 1, 0, 1, // QNAME is self-referential pointer to offset 12
  ];
  let cyclic = MessageReader::try_parse(&cyclic_pkt)
    .unwrap()
    .questions()
    .next()
    .unwrap()
    .qname();
  assert!(!names_match_str("", &cyclic));
  assert!(!names_match_str(".", &cyclic));
}
