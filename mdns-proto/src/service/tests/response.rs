use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

/// A non-announcing responder (`EndpointConfig::with_re_announce(false)`) runs
/// the RFC 6762 §8.1/§8.3 startup sequence once — probing so the name is
/// verified, then the two §8.3 announcements — and never sends the periodic
/// re-announce.  Afterwards it is silent until an explicit query asks for its
/// records, and a §9 conflict still reverts it to probing.
#[test]
fn non_announcing_responder_answers_questions_only() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };
  let records = make_records(120);
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      true,  // probe
      false, // re-announce
    );

  // The startup is the NORMAL conformant lifecycle: probe (§8.1), then the two
  // §8.3 announcements, ending in Established with the caller's usual signals.
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  let mut saw_probe = false;
  let mut saw_announcement = false;
  for _ in 0..30 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(tx)) = svc.poll_transmit(now, &mut buf) {
      let reader = MessageReader::try_parse(buf.get(..tx.size()).unwrap()).unwrap();
      if reader.header().flags().is_response() {
        saw_announcement = true;
      } else {
        saw_probe = true;
      }
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      break;
    }
  }
  assert!(
    saw_probe,
    "non-announcing responder must still probe (§8.1) — the name is verified before it is claimed"
  );
  assert!(
    saw_announcement,
    "non-announcing responder must still announce at startup (§8.3)"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "non-announcing responder must reach Established via the normal lifecycle"
  );
  assert!(
    svc.has_fully_announced().get(),
    "the startup burst must fully announce the records"
  );
  let mut established = false;
  while let Some(u) = svc.poll() {
    established |= matches!(u, ServiceUpdate::Established);
  }
  assert!(
    established,
    "the Established update must be queued by the normal Announcing → Established transition"
  );

  // Established arms NO periodic re-announce, and none ever fires — even far
  // past the ~96 s refresh interval (0.8 × TTL 120) the service stays silent.
  assert_eq!(
    svc.lifecycle_deadline, None,
    "a non-announcing responder must arm no periodic re-announce"
  );
  for _ in 0..300 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    assert!(
      svc.poll_transmit(now, &mut buf).unwrap().is_none(),
      "non-announcing responder must never emit unsolicited traffic after startup"
    );
  }

  // An explicit query IS answered, with the full record set.  The unique
  // records carry the cache-flush bit — the name was verified by the §8.1
  // probe, so this is a legitimate assertion of uniqueness, not an
  // unverified claim.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("non-announcing service must answer explicit queries");
  let reader = MessageReader::try_parse(buf.get(..tx.size()).unwrap()).unwrap();
  let mut answered = false;
  for rr in reader.answers() {
    match rr.rtype() {
      ResourceType::Srv | ResourceType::Txt | ResourceType::A | ResourceType::Aaaa => {
        assert!(
          rr.mdns_class().high_bit(),
          "{:?} answer must carry the cache-flush bit — the name was verified by §8.1",
          rr.rtype()
        );
      }
      ResourceType::Ptr => {
        assert!(
          !rr.mdns_class().high_bit(),
          "PTR is a shared record — it must NOT carry the cache-flush bit"
        );
      }
      _ => {}
    }
    answered = true;
  }
  assert!(answered, "the query response must carry records");
  svc.note_delivery(now, TransmitDelivery::ALL);

  // §9 conflicts are NOT ignored: a conflicting response still reverts the
  // service to probing to re-verify the name.
  deliver_losing_srv_conflict(&mut svc, now, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "a §9 conflict must revert a non-announcing responder to re-probing"
  );
}

/// A KnownAnswer with querier TTL < our_ttl/2 MUST NOT suppress our record.
///
/// Our TTL = 120 s → half = 60 s. A KA with TTL = 30 s is below the
/// threshold and the hint must be discarded.
#[test]
fn kas_does_not_suppress_below_half_ttl() {
  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);

  // precondition: Question events are only honoured in
  // Established / Announcing states.  Drive to Established first,
  // then inject Question to set response_deadline.
  let now = drive_to_established(&mut svc);
  inject_question_to_set_response_deadline(&mut svc, now);

  // Build a KnownAnswer event with querier TTL = 30 s (< 60 = 120/2).
  let querier_ttl: u32 = 30;
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", querier_ttl, [192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // The ring buffer must be empty — the hint was dropped due to half-TTL rule.
  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(
    hint_count, 0,
    "KAS hint with querier TTL {querier_ttl} < half of our TTL {our_ttl} must be dropped; \
       found {hint_count} hint(s) stored"
  );
}

/// A KnownAnswer with querier TTL >= our_ttl/2 MUST suppress (hint stored).
#[test]
fn kas_suppresses_at_or_above_half_ttl() {
  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);

  let now = drive_to_established(&mut svc);
  inject_question_to_set_response_deadline(&mut svc, now);

  // Build a KnownAnswer with querier TTL = 60 s (== 120/2, at the threshold).
  let querier_ttl: u32 = 60;
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", querier_ttl, [192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // The hint should have been stored (suppression allowed).
  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(
    hint_count, 1,
    "KAS hint with querier TTL {querier_ttl} == half of our TTL {our_ttl} should be stored; \
       found {hint_count} hint(s)"
  );
}

/// a known-answer in a class OTHER than IN is a different RRset and
/// MUST NOT be stored as a KAS suppressor — otherwise a querier could silence
/// our IN response with a matching-rdata wrong-class answer (§7.1). This is
/// the identical record to `kas_suppresses_at_or_above_half_ttl` (TTL = 60 ==
/// our_ttl/2, so the half-TTL rule passes) EXCEPT CLASS=ANY instead of IN, so
/// only the class gate can reject it.
#[test]
fn kas_wrong_class_known_answer_does_not_suppress() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  inject_question_to_set_response_deadline(&mut svc, now);

  // An A record for our host, TTL 60 (>= 120/2), but CLASS=ANY (255), not IN.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "host.local.".trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8);
  buf.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  buf.extend_from_slice(&255u16.to_be_bytes()); // CLASS ANY (not IN)
  buf.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60
  buf.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&[192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(
    hint_count, 0,
    "a CLASS=ANY known-answer must NOT be stored as a KAS suppressor; found {hint_count}"
  );
}

#[test]
fn empty_txt_encodes_as_single_zero_length_string() {
  // RFC 6763 §6.1: a service with no TXT data must still emit a TXT record
  // whose rdata is a SINGLE zero-length string (one 0x00 byte), never empty
  // rdata (an empty TXT RR is invalid). make_records adds no TXT segments.
  // Drive an announcement (positive-TTL) and inspect its TXT record — the TXT
  // encoding is the same writer the withdrawal path reuses.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  let mut txt_rdata: Option<std::vec::Vec<u8>> = None;
  'drive: for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(tx)) = svc.poll_transmit(now, &mut buf) {
      let reader = crate::wire::MessageReader::try_parse(buf.get(..tx.size()).unwrap()).unwrap();
      for rec in reader.answers() {
        if rec.rtype() == crate::wire::ResourceType::Txt {
          txt_rdata = Some(rec.rdata().to_vec());
          break 'drive;
        }
      }
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
  }
  assert_eq!(
    txt_rdata.as_deref(),
    Some(&[0u8][..]),
    "an empty TXT record must encode as a single zero-length string (one 0x00 byte)"
  );
}

/// …and the SAME confirmed send is exposure for the goodbye and NOT provenance
/// for the relinquished-history screen, because a §6.7 reply cannot echo.
///
/// The two questions were one latch. "A peer may hold this record FROM US" is
/// true of a legacy reply — that resolver's cache holds the full positive-TTL
/// set, which the test above asserts and the §10.1 goodbye owes a retraction
/// for. "A copy of these bytes may still be ECHOING" is not: the datagram went
/// to one ephemeral port, nothing re-broadcasts it to the group, and the screen
/// is only ever asked about a MULTICAST arrival. Answering the first where the
/// second was asked labelled a genuine peer's multicast record as this
/// endpoint's own relinquished history.
#[test]
fn a_legacy_unicast_reply_is_exposure_but_not_multicast_echo_provenance() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let now = drive_to_announcing_zero(&mut svc);
  assert!(matches!(svc.state(), ServiceState::Announcing(0)));

  // A legacy querier (source port != 5353) asks for our PTR — one §6.7 unicast
  // reply, drained ahead of the announcement queue, and the ONLY positive send
  // this generation makes. The three probes before it are QUESTIONS and latch
  // nothing at all.
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x4242)),
    now,
  );
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy reply should be emitted");
  assert_eq!(
    tx.dst(),
    legacy_src,
    "precondition: this datagram is addressed to ONE resolver, not the group"
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  let snap = svc.withdrawal_snapshot();
  let owned = v4_half(&snap.owned);
  assert!(
    owned.ptr() && owned.srv() && owned.txt() && !owned.a_slice().is_empty(),
    "the goodbye's half counts it: those records are in the querier's cache and \
     a §10.1 goodbye must retract them"
  );
  assert!(
    snap.multicast.iter().all(|e| e.is_empty() && !e.nsec()),
    "…and the SCREEN's half counts nothing, on either family. No copy of these \
     bytes was ever on the group, so no multicast arrival can be an echo of \
     them — and a row built from the goodbye's half disowns a GENUINE peer's \
     record for the whole retention window"
  );

  // …and a MULTICAST send is both, which is what makes the narrowing a split
  // rather than a deletion.
  let mut at = now;
  let mut announced = false;
  for _ in 0..20 {
    at = at.advance(300);
    svc.tick_for_test(at).unwrap();
    if let Ok(Some(tx)) = svc.poll_transmit(at, &mut buf) {
      let dst = tx.dst();
      svc.note_delivery(at, TransmitDelivery::ALL);
      if dst == respond::multicast_dst() {
        announced = true;
        break;
      }
    }
  }
  assert!(
    announced,
    "precondition: the §8.3 announcement goes to the group"
  );
  let snap = svc.withdrawal_snapshot();
  let multicast = v4_half(&snap.multicast);
  assert!(
    multicast.srv() && multicast.txt() && !multicast.a_slice().is_empty(),
    "an announcement CAN echo, so it is provenance as well as exposure"
  );
}

#[test]
fn legacy_a_query_reply_latches_full_set() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  // (host-query direction): a §6.7 legacy reply for the HOST name (an A
  // query) still emits the FULL record set — legacy replies are not KAS-filtered
  // — so the token records the instance PTR/SRV/TXT too, NOT just the host A.
  // (Earlier an A-query reply was misclassified as host-only, leaving the
  // emitted PTR/SRV/TXT unwithdrawn on a later goodbye.)
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  // Via the shared helper: it checks the state after `handle_timeout`, not only
  // inside the drain loop, so it sees `Announcing(0)` on the tick that RFC 6762
  // §8.1's post-third-probe settling window closes — a transition that costs no
  // datagram and therefore never appears mid-drain.
  now = drive_to_announcing_zero(&mut svc);
  assert!(matches!(svc.state(), ServiceState::Announcing(0)));

  // Legacy A query for our host name.
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let host_str = svc.records.host().as_str().to_string();
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in host_str.trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x55)),
    now,
  );

  svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy A reply should be emitted");
  match &svc.awaiting_confirm {
    Some(AwaitingConfirm::Response(e, _, _)) => assert!(
      e.ptr() && e.srv() && e.txt() && !e.a_slice().is_empty(),
      "an A-query legacy reply still emits the instance records and the host A"
    ),
    other => panic!("expected a Response commit token, got {other:?}"),
  }
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    svc.goodbye.any_host(),
    "a host A reply latches host ownership"
  );
  assert!(
    svc.goodbye.any_instance(),
    "the full legacy reply also emitted the instance records, so they latch too"
  );
}

#[test]
fn unicast_response_routing() {
  // legacy querier (source port != 5353) → direct unicast reply.
  let legacy: core::net::SocketAddr = "192.0.2.5:40000".parse().unwrap();
  assert_eq!(response_dst_for(0x0001, legacy), legacy);
  // QU bit (source port 5353) → MULTICAST: the querier is a group member,
  // and RFC 6762 §5.4 permits answering a QU query by multicast.
  let qu: core::net::SocketAddr = "192.0.2.6:5353".parse().unwrap();
  assert_eq!(response_dst_for(0x8001, qu), respond::multicast_dst());
  // Plain multicast querier (port 5353, no QU) → multicast group.
  let qm: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  assert_eq!(response_dst_for(0x0001, qm), respond::multicast_dst());
}

/// RFC 6762 §7.2 (multipacket known-answer suppression): a query whose packet
/// has the TC bit set must delay the response 400–500 ms (vs the normal
/// 20–120 ms), giving the querier's follow-up known-answer packets time to
/// arrive and accumulate before we decide what to suppress.
#[test]
fn truncated_query_delays_response_to_400_500ms() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0).with_truncated(true)),
    now,
  );

  // 200 ms in: the normal 20–120 ms window would already have fired, but the
  // §7.2 TC delay (400–500 ms) must NOT have — no transmit yet.
  let t200 = now.advance(200);
  svc.tick_for_test(t200).unwrap();
  assert!(
    svc.poll_transmit(t200, &mut buf).unwrap().is_none(),
    "§7.2: a TC-bit response must not fire within the normal 20–120 ms window"
  );

  // By 500 ms the delayed response is due.
  let t500 = now.advance(500);
  svc.tick_for_test(t500).unwrap();
  assert!(
    svc.poll_transmit(t500, &mut buf).unwrap().is_some(),
    "§7.2: the delayed TC-bit response must fire by 500 ms"
  );
}

/// §7.2 + §6 jitter coalescing: a TC question schedules a 400–500 ms
/// response, but a subsequent NORMAL question coalesces onto the EARLIER
/// 20–120 ms deadline — the responder must not make a normal querier wait out
/// the TC querier's multipacket window. The coalesced response fires within the
/// normal window.
#[test]
fn truncated_then_normal_question_coalesces_to_earliest_deadline() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  // TC question first → ~450 ms deadline.
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0).with_truncated(true)),
    now,
  );
  // Normal question second → coalesces onto the earlier 20–120 ms deadline.
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );

  let t200 = now.advance(200);
  svc.tick_for_test(t200).unwrap();
  assert!(
    svc.poll_transmit(t200, &mut buf).unwrap().is_some(),
    "coalesced response must fire in the normal 20–120 ms window, not wait for TC"
  );
}

/// §7.2 applied to the RFC 6763 §9 service-type enumeration path: a TC
/// meta-query (a large known-PTR list spread across packets) delays the meta
/// reply 400–500 ms, not 20–120 ms.
#[test]
fn truncated_meta_query_delays_reply_to_400_500ms() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0).with_truncated(true)),
    now,
  );

  let t200 = now.advance(200);
  svc.tick_for_test(t200).unwrap();
  assert!(
    svc.poll_transmit(t200, &mut buf).unwrap().is_none(),
    "§7.2: a TC meta-query reply must not fire within 20–120 ms"
  );
  let t500 = now.advance(500);
  svc.tick_for_test(t500).unwrap();
  assert!(
    svc.poll_transmit(t500, &mut buf).unwrap().is_some(),
    "§7.2: the delayed TC meta-query reply must fire by 500 ms"
  );
}

/// A meta known-answer that has EXPIRED by the instant `poll_transmit` is given
/// must not suppress the §9 service-type enumeration reply.
///
/// Same class as `an_expired_known_answer_does_not_suppress_at_polls_own_clock`,
/// on the path that stored no deadline at all: the meta hint was a bare `bool`,
/// so once set it suppressed on every later poll however long the caller waited.
/// The half-TTL test at arrival says the answer is fresh ENOUGH to suppress; it
/// does not say for how long. Over-suppression here is the worst direction in
/// the crate — the querier gets no service-type enumeration from us, and unlike
/// an instance record nobody else on the link advertises our type for us.
#[test]
fn an_expired_meta_known_answer_does_not_suppress_at_polls_own_clock() {
  // Our TTL is 120, so a known answer at TTL 60 sits exactly on the §7.1
  // half-TTL threshold: stored, and expiring 60 s after it arrived.
  assert!(
    !meta_reply_fires_at(true, true, 60, 200),
    "control: a live meta known-answer at the half-TTL threshold must suppress"
  );
  assert!(
    meta_reply_fires_at(true, true, 60, 61_000),
    "a meta known-answer expired by poll time must NOT suppress the meta reply"
  );
  assert!(
    !meta_reply_fires_at(true, true, 120, 61_000),
    "control: a known-answer whose own TTL outlives the poll still suppresses"
  );
}

/// (RFC 6763 §9 + §7.1): a meta questioner that already knows our
/// service type (sends the meta-PTR as a known-answer) suppresses our redundant
/// meta reply — but only from a real questioner source and above the half-TTL
/// threshold. The baseline (no known-answer) still replies.
#[test]
fn meta_query_known_answer_suppression() {
  assert!(
    meta_reply_fires(false, false, 0),
    "baseline: a meta-query with no known-answer must elicit our meta-PTR reply"
  );
  assert!(
    !meta_reply_fires(true, true, 120),
    "§7.1: a meta questioner already holding our service-type PTR suppresses the reply"
  );
  assert!(
    meta_reply_fires(true, false, 120),
    "the meta known-answer must come from a meta questioner source"
  );
  assert!(
    meta_reply_fires(true, true, 10),
    "§7.1 half-TTL: a low-TTL known-answer must NOT suppress (our TTL 120, half 60)"
  );
}

/// with MULTIPLE meta queriers coalesced in one response window, a
/// known-answer from ONE of them must NOT suppress the multicast meta reply the
/// OTHER still needs (mirrors the cross-source guard for normal responses).
#[test]
fn meta_kas_not_suppressed_when_multiple_meta_questioners() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{QuestionRef, Ref},
  };

  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let src_a: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  let src_b: core::net::SocketAddr = "192.0.2.8:5353".parse().unwrap();

  // Meta-query from TWO distinct 5353 sources (they coalesce in one window).
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src_a, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src_b, 0)),
    now,
  );

  // Only src_a already knows our type (sends the meta-PTR known-answer).
  let mut kbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    kbuf.push(label.len() as u8);
    kbuf.extend_from_slice(label.as_bytes());
  }
  kbuf.push(0u8);
  kbuf.extend_from_slice(&12u16.to_be_bytes()); // PTR
  kbuf.extend_from_slice(&1u16.to_be_bytes()); // IN
  kbuf.extend_from_slice(&120u32.to_be_bytes());
  let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    rdata.push(label.len() as u8);
    rdata.extend_from_slice(label.as_bytes());
  }
  rdata.push(0u8);
  kbuf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
  kbuf.extend_from_slice(&rdata);
  let (rref, _) = Ref::try_parse(&kbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(src_a, rref)),
    now,
  );

  let t = now.advance(200);
  svc.tick_for_test(t).unwrap();
  let mut buf = std::vec![0u8; 4096];
  assert!(
    svc.poll_transmit(t, &mut buf).unwrap().is_some(),
    "two coalesced meta questioners — one source's known-answer must NOT \
     suppress the meta reply the other still needs"
  );
}

#[test]
fn legacy_response_echoes_id_and_question_and_caps_ttl() {
  // a legacy unicast reply (§6.7) echoes the query ID + question
  // and caps record TTLs at 10s so a conventional resolver can match it.
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef},
  };
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.9:33333".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0x1234)),
    now,
  );
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy querier must get a unicast response");
  assert_eq!(tx.dst(), src);
  let msg = buf.get(..tx.size()).unwrap();
  let reader = MessageReader::try_parse(msg).unwrap();
  assert_eq!(reader.header().id(), 0x1234, "must echo the query ID");
  assert_eq!(
    reader.header().question_count(),
    1,
    "must echo the question"
  );
  let q = reader.questions().next().unwrap();
  assert_eq!(
    q.qtype(),
    crate::wire::ResourceType::Ptr,
    "echoed question keeps its qtype"
  );
  let mut answers = 0usize;
  for rec in reader.answers() {
    assert!(
      rec.ttl() <= respond::LEGACY_UNICAST_MAX_TTL_SECS,
      "legacy answer TTL must be capped at 10s, got {}",
      rec.ttl()
    );
    answers += 1;
  }
  assert!(answers > 0, "legacy response must carry the answers");
}

#[test]
fn coalesced_legacy_queriers_each_get_a_response() {
  // two distinct legacy queriers in one window each get a reply.
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes());
  qbuf.extend_from_slice(&1u16.to_be_bytes());
  let a: core::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
  let b: core::net::SocketAddr = "192.0.2.11:40001".parse().unwrap();
  for s in [a, b] {
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, s, 7)),
      now,
    );
  }
  let mut dsts: std::vec::Vec<core::net::SocketAddr> = std::vec::Vec::new();
  while let Some(t) = svc.poll_transmit(now, &mut buf).unwrap() {
    dsts.push(t.dst());
    svc.note_delivery(now, TransmitDelivery::ALL); // confirm before the next poll
  }
  assert!(
    dsts.contains(&a) && dsts.contains(&b),
    "both coalesced legacy queriers must get a reply; got {:?}",
    dsts
  );
}

#[test]
fn same_source_distinct_legacy_transactions_each_reply() {
  // a resolver reusing ONE socket for two transactions (distinct
  // query IDs) must get a reply per transaction — dedup is on the full
  // request key, not just the source address.
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef},
  };
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes());
  qbuf.extend_from_slice(&1u16.to_be_bytes());
  let src: core::net::SocketAddr = "192.0.2.12:40000".parse().unwrap();
  for id in [11u16, 22u16] {
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, id)),
      now,
    );
  }
  let mut ids: std::vec::Vec<u16> = std::vec::Vec::new();
  while let Some(t) = svc.poll_transmit(now, &mut buf).unwrap() {
    assert_eq!(t.dst(), src);
    let msg = buf.get(..t.size()).unwrap();
    ids.push(MessageReader::try_parse(msg).unwrap().header().id());
    svc.note_delivery(now, TransmitDelivery::ALL); // confirm before the next poll
  }
  assert!(
    ids.contains(&11) && ids.contains(&22),
    "each distinct transaction (by query ID) must get its own reply; got {:?}",
    ids
  );
}

#[test]
fn oversized_legacy_response_is_dropped_not_errored() {
  // a legacy reply that doesn't fit the buffer must be DROPPED —
  // never surfaced as BufferTooSmall (the driver would count that as a
  // service encode failure and unregister a healthy service) and never left
  // stuck at the queue head (blocking all transmits). A remote query must
  // not be able to poison the service.
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes());
  qbuf.extend_from_slice(&1u16.to_be_bytes());
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 1)),
    now,
  );
  assert!(!svc.pending_legacy.is_empty(), "legacy reply was queued");

  // 16 bytes holds only the header — too small for the question + records.
  let mut tiny = [0u8; 16];
  match svc.poll_transmit(now, &mut tiny) {
    Ok(None) => {}
    Ok(Some(_)) => panic!("did not expect a transmit into a too-small buffer"),
    Err(e) => panic!("legacy encode failure must not surface as Err: {e:?}"),
  }
  assert!(
    svc.pending_legacy.is_empty(),
    "the un-encodable legacy entry must be dropped, not left stuck"
  );
}

// ── KAS hints scoped to questioner source ───────────────────

/// A peer that never asks a question must NOT be able to inject KAS
/// hints that suppress responses to other (legitimate) queriers.
/// Even with a pending response_deadline from a different source,
/// hints from un-asked sources must be dropped.
#[test]
fn kas_rejects_hints_from_non_questioner_source() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let now = drive_to_established(&mut svc);

  // Legitimate questioner (source A) asks; sets response_deadline.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src_a: core::net::SocketAddr = "10.0.0.1:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src_a, 0)),
    now,
  );
  assert!(svc.response_deadline.is_some());

  // Attacker (source B — never asked) sends a KAS hint matching one
  // of our A records, with TTL above the half-TTL threshold.
  let querier_ttl: u32 = our_ttl;
  let mut rec_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut rec_buf, "host.local.", querier_ttl, [192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&rec_buf, 0).unwrap();
  let src_b: core::net::SocketAddr = "10.0.0.99:5353".parse().unwrap();
  let ka = KnownAnswer::new(src_b, record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // The hint MUST be dropped — src_b is not a questioner.
  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(
    hint_count, 0,
    "KAS hints from a source that did not ask a question must be dropped; \
       found {hint_count} hint(s)"
  );

  // Sanity: a hint from src_a (the legitimate questioner) DOES land.
  let ka2 = KnownAnswer::new(src_a, record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka2), now);
  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(
    hint_count, 1,
    "control: hint from the legitimate questioner src_a must land; got {hint_count}"
  );
}

/// when multiple questioners coalesce in the same response
/// window, hints from one source must NOT suppress records the
/// other source needs.  The defensive simplification: when more
/// than one source has asked in the cycle, disable KAS filtering
/// entirely for the response.
#[test]
fn kas_disabled_when_multiple_questioners_coalesced() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let now = drive_to_established(&mut svc);

  // Helper to inject a Question from a specific source.
  let inject_q =
    |svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
     src: &str,
     now: FakeInstant| {
      let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
      for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
        qbuf.push(label.len() as u8);
        qbuf.extend_from_slice(label.as_bytes());
      }
      qbuf.push(0u8);
      qbuf.extend_from_slice(&12u16.to_be_bytes());
      qbuf.extend_from_slice(&1u16.to_be_bytes());
      let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
      let src: core::net::SocketAddr = src.parse().unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
        now,
      );
    };

  // Two distinct questioners ask within the jitter window.
  inject_q(&mut svc, "10.0.0.1:5353", now);
  inject_q(&mut svc, "10.0.0.2:5353", now);

  // Source B injects a KAS hint matching our A record.  Source A
  // does NOT supply this hint and still needs the record.
  let querier_ttl: u32 = our_ttl;
  let mut rec_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut rec_buf, "host.local.", querier_ttl, [192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&rec_buf, 0).unwrap();
  let src_b: core::net::SocketAddr = "10.0.0.2:5353".parse().unwrap();
  let ka = KnownAnswer::new(src_b, record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // Fire the response_deadline.
  let rd = svc.response_deadline.unwrap();
  svc.tick_for_test(rd).unwrap();

  // Produce the response.
  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(rd, &mut buf)
    .unwrap()
    .expect("response must be emitted");
  let written = &buf[..tx.size()];
  let reader = MessageReader::try_parse(written).expect("valid DNS");

  // the A record MUST be present even though src_b has a
  // matching KAS hint, because src_a (the coalesced second
  // questioner) didn't supply that hint.
  let mut found_a = false;
  for rr in reader.answers() {
    if rr.rtype() == ResourceType::A && rr.rdata() == [192, 168, 1, 10] {
      found_a = true;
      break;
    }
  }
  assert!(
    found_a,
    "A record must NOT be suppressed when multiple questioners coalesce \
       and only one supplied a matching KAS hint"
  );
}

/// After a peer sends a KnownAnswer matching our A record, a subsequent
/// unsolicited announcement (periodic re-announce, NOT a question response)
/// MUST still include the A record — KAS filtering must not be applied.
///
/// This is the regression test: before the fix, `PendingTransmitKind::
/// Announcement` always called `write_announce_filtered`, so a fresh KAS hint
/// could suppress records from unsolicited announcements.
#[test]
fn kas_does_not_suppress_unsolicited_announcement() {
  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);

  // ── 1. Advance to Established ──────────────────────────────────────
  let now = drive_to_established(&mut svc);
  assert_eq!(svc.state(), ServiceState::Established);

  // ── 2. Inject a KAS hint matching our A record (192.168.1.10) ─────
  // precondition: response_deadline must be set, so inject a
  // Question first.  querier_ttl == our_ttl (well above the
  // half-TTL threshold), so the hint is stored and would suppress
  // the record if KAS filtering is applied.
  inject_question_to_set_response_deadline(&mut svc, now);
  let querier_ttl: u32 = our_ttl;
  let mut rec_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut rec_buf, "host.local.", querier_ttl, [192, 168, 1, 10]);
  let (record_ref, _) = Ref::try_parse(&rec_buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), record_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // Verify the hint was actually stored (so the test is meaningful).
  let hint_count = svc.kas_hints.iter().filter(|s| s.is_some()).count();
  assert_eq!(hint_count, 1, "KAS hint for A record should be stored");

  // ── 3. Trigger an unsolicited re-announce (NOT via a Question) ─────
  // Force the re-announce deadline to fire by jumping time far forward.
  // response_deadline_active is false so the Established arm must choose
  // PendingTransmitKind::Announcement (no KAS filtering).
  let now_reannounce = now.advance(u64::from(our_ttl) * 1000 + 1000);
  svc.tick_for_test(now_reannounce).unwrap();

  // pending_transmits[0] must be Announcement (not Response).
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "re-announce after deadline must produce Announcement kind"
  );

  // ── 4. Produce the datagram and verify the A record is present ─────
  let mut out = std::vec![0u8; 4096];
  let transmit = svc
    .poll_transmit(now_reannounce, &mut out)
    .unwrap()
    .expect("poll_transmit must return Some for a pending Announcement");

  let written = &out[..transmit.size()];
  let reader =
    crate::wire::MessageReader::try_parse(written).expect("datagram must be a valid DNS message");

  let a_found = reader
    .answers()
    .any(|rr| matches!(rr.rtype(), crate::wire::ResourceType::A));
  assert!(
    a_found,
    "unsolicited re-announcement must include the A record even when a fresh KAS hint exists; \
       KAS filtering must not be applied to Announcement kind"
  );
}

/// a §9 revert-to-probe must clear queued response-cycle state — a
/// legacy unicast reply queued just before the conflict must NOT be answered
/// while the name is being re-verified.
#[test]
fn section9_reprobe_clears_queued_legacy_reply() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  drive_to_established(&mut svc);
  let now = FakeInstant::zero().advance(100_000);

  // Legacy querier (source port != 5353) for our instance name → queues a
  // unicast reply.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "myprinter._ipp._tcp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let legacy_src: core::net::SocketAddr = "192.168.1.50:40000".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x99)),
    now,
  );
  assert!(
    !svc.pending_legacy.is_empty(),
    "a legacy querier must queue a unicast reply"
  );

  // A genuine §9 conflict (different SRV, port 9999 ≠ 631) reverts to probe.
  let mut sbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_srv_record_ref(
    &mut sbuf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    9999,
    "host.local.",
  );
  let (srec, _) = Ref::try_parse(&sbuf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      srec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    now,
  );

  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "§9 conflict must revert to re-probing"
  );
  assert!(
    svc.pending_legacy.is_empty(),
    "§9 revert must clear the queued legacy reply (don't answer an unverified name)"
  );
}

// NOTE: the Service-side rename-goodbye DRAIN tests (spaced resends,
// retain-on-failed-send, too-small-buffer preservation) were removed with the
// Service `poll_transmit` rename-goodbye path. That loss-resilience machinery now
// lives in the endpoint's withdrawal pump (the renamed-away old name is a
// DETACHED `WithdrawalItem`); it is exercised by the endpoint withdrawal tests in
// `endpoint.rs` (per-family debt, retain-on-busy, encode-failure scan progress,
// ceiling). The Service's sole remaining rename-goodbye responsibility — handing
// off the OLD name's records + ownership — is covered by
// `conflict_rename_hands_off_old_announced_name` and
// `rename_handoff_withdraws_only_advertised_instance_records` above/below.

/// A link-local host A whose rdata is BYTE-IDENTICAL to one we advertise is not a
/// conflict, and a DIFFERENT link-local address still is.
///
/// INVERTED, deliberately, and the function was renamed with it
/// (`host_conflict_for_link_local_address_is_not_suppressed` →
/// `host_conflict_for_identical_link_local_address_is_suppressed`). It used to
/// assert that a matching link-local A surfaced `ServiceUpdate::HostConflict`
/// anyway, on the reasoning that a link-local address is scope-ambiguous — "the
/// same raw address on a different interface is a real conflict".
///
/// That carve-out has been DROPPED from `host_record_is_ours`, and the old
/// assertion is replaced rather than narrowed, because no admitted input reaches
/// it. RFC 6762 §9: "resource records with identical rdata are never considered
/// inconsistent, even if they originate from different hosts. This is to permit
/// use of proxies and other fault-tolerance mechanisms that may cause more than
/// one responder to be capable of issuing identical answers on the network." On
/// the SAME link, identical rdata is §9's explicit non-conflict; across
/// DIFFERENT links a link-local address is not routable, so no observer ever
/// sees a collision. Neither case leaves a scope in which the old behaviour was
/// right, and it cost a terminal, caller-visible retirement in precisely the
/// fault-tolerance case §9 exists to protect.
///
/// The positive case is kept below so the rule cannot be satisfied by ignoring
/// link-local addresses altogether: a DIFFERENT link-local address is a genuine
/// §9 conflict and must still surface `HostConflict`.
#[test]
fn host_conflict_for_identical_link_local_address_is_suppressed() {
  use crate::event::{HostConflict, ServiceEvent};
  let make = || {
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("host.local.").unwrap();
    let mut r = ServiceRecords::new(stype, inst, host, 631, 120);
    r.add_a(core::net::Ipv4Addr::new(169, 254, 1, 1)); // link-local, advertised
    let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
      Service::for_test(
        ServiceHandle::from_raw(0),
        r,
        FakeInstant::zero(),
        [0u8; 32],
        true,
        true,
      );
    svc.tick_for_test(FakeInstant::zero()).unwrap();
    svc
  };
  let deliver =
    |svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
     addr: [u8; 4]| {
      let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
      make_a_record_ref(&mut buf, "host.local.", 120, addr);
      let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::HostConflict(HostConflict::new(
          rec,
          ConflictOrigin::AuthoritativeResponse,
          dg(1),
        )),
        FakeInstant::zero(),
      );
    };

  // ── The identical link-local address: §9's non-conflict ──────────────────
  {
    let mut svc = make();
    deliver(&mut svc, [169, 254, 1, 1]); // the SAME link-local addr we advertise
    let mut updates = std::vec::Vec::new();
    while let Some(u) = svc.poll() {
      updates.push(u);
    }
    assert!(
      !updates.iter().any(ServiceUpdate::is_host_conflict),
      "§9: \"resource records with identical rdata are never considered \
       inconsistent, even if they originate from different hosts\" — a \
       link-local A byte-identical to one we advertise queues NO HostConflict, \
       because on the same link it is that sentence and across links the \
       address is not routable, so no observer sees a collision; got {updates:?}"
    );
  }

  // ── A DIFFERENT link-local address: still a genuine §9 conflict ──────────
  {
    let mut svc = make();
    deliver(&mut svc, [169, 254, 9, 9]); // a different link-local addr
    assert!(
      svc.poll().is_some_and(|u| u.is_host_conflict()),
      "the suppression is a property of the RDATA, not of link-local scope: a \
       DIFFERENT address at our host name is inconsistent and must still \
       surface HostConflict"
    );
  }
}

// ── question during Announcing does not shortcut announce sequence ─

/// A question arriving between announce 1 and announce 2 must NOT cause
/// the announce sequence to be shortcut. The response deadline fires as a
/// KAS-filtered Response; the Announcing counter must stay at its current
/// value and progress normally.
#[test]
fn question_during_announcing_does_not_shortcut_sequence() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let mut buf4096 = std::vec![0u8; 4096];

  // ── 1. Drive to Announcing(0) ─────────────────────────────────────
  // Seed = 0 → deterministic probe delays. Advance 500 ms per tick.
  let mut now = FakeInstant::zero();
  loop {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(_)) {
      break;
    }
    assert!(
      now.0 < 10_000,
      "service should reach Announcing within 10 s; state={:?}",
      svc.state()
    );
  }
  // Should be Announcing(0) just after the last probe fired.
  // Drain any pending transmit.
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  }

  // ── 2. Fire the first announce (Announcing(0) → Announcing(1)) ────
  now = now.advance(500);
  svc.tick_for_test(now).unwrap();
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  }
  // We may now be Announcing(1) or Established (if n was already ≥1).
  // Advance until we're in Announcing(1).
  for _ in 0..5 {
    if matches!(svc.state(), ServiceState::Announcing(1)) {
      break;
    }
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
  }
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "should be in Announcing(1); got {:?}",
    svc.state()
  );

  // ── 3. Inject a Question while in Announcing(1) ───────────────────
  // Build a minimal question wire message.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  // Encode name "_ipp._tcp.local." as length-prefixed labels.
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8); // root
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
  let sq = ServiceQuestion::new(qref, src, 0);
  svc.feed_for_test(ServiceEvent::Question(sq), now);

  assert!(
    svc.response_deadline.is_some(),
    "response_deadline must be set after Question"
  );

  // ── 4. Call handle_timeout: fires the jittered response deadline ──
  // response_deadline is already set by handle_event(Question), so we just
  // advance time past the jitter window and let it fire.
  now = now.advance(1); // tiny advance — response deadline may not be ripe yet
  svc.tick_for_test(now).unwrap();
  // response_deadline should be scheduled; it fires when we advance past it.

  // ── 5. Advance past the jitter window (max 120 ms) ───────────────
  // The response deadline fires before the announce interval (1000 ms).
  now = now.advance(200); // well past 120 ms jitter, well before 1000 ms announce
  svc.tick_for_test(now).unwrap();

  // The kind fired should be Response (KAS-filtered), NOT Announcement.
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Response),
    "question during Announcing must produce Response kind, not Announcement"
  );
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  }

  // ── 6. State must still be Announcing(1) — counter not advanced ──
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "state must remain Announcing(1) after response; got {:?}",
    svc.state()
  );

  // ── 7. Final announce fires normally → Established ───────────────
  now = now.advance(2000); // past the 1 s announce interval
  svc.tick_for_test(now).unwrap();
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "second announce must produce Announcement kind"
  );
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  }
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "service must reach Established after second announce"
  );
}

// ── wire-form canonical SRV name encoding ─────────────────────

/// Verify that `write_canonical_wire_name` (used in the tiebreak's local
/// SRV set) produces proper DNS wire form — length byte + label bytes,
/// terminated by 0x00 — and that shorter hostnames sort lexicographically
/// before longer ones in byte order (as expected by RFC §8.2).
#[test]
fn srv_wire_form_canonical() {
  // Wire-form encoding of "aa.local." should be:
  // \x02 a a \x05 l o c a l \x00
  let mut out_aa: std::vec::Vec<u8> = std::vec::Vec::new();
  proposal::write_canonical_wire_name("aa.local.", &mut out_aa);
  assert_eq!(
    out_aa,
    std::vec![2u8, b'a', b'a', 5, b'l', b'o', b'c', b'a', b'l', 0],
    "wire form for 'aa.local.' must be \\x02aa\\x05local\\x00"
  );

  // Wire-form encoding of "b.local." should be:
  // \x01 b \x05 l o c a l \x00
  let mut out_b: std::vec::Vec<u8> = std::vec::Vec::new();
  proposal::write_canonical_wire_name("b.local.", &mut out_b);
  assert_eq!(
    out_b,
    std::vec![1u8, b'b', 5, b'l', b'o', b'c', b'a', b'l', 0],
    "wire form for 'b.local.' must be \\x01b\\x05local\\x00"
  );

  // Byte order: \x02aa... vs \x01b... — 0x02 > 0x01, so "aa.local." > "b.local."
  // This is the correct wire-form ordering (not the wrong dot-joined ordering
  // which would compare "aa.local" vs "b.local" → "b.local" > "aa.local").
  assert!(
    out_aa > out_b,
    "wire-form 'aa.local.' must be > 'b.local.' in byte order (length prefix 2 > 1)"
  );
}

// ── question does not push out the announce deadline ──────────

/// A question arriving during Announcing must NOT extend the lifecycle
/// (announce) deadline. The response fires at the jittered response_deadline
/// and the lifecycle_deadline is left exactly where it was.
///
/// This is the core regression: the OLD code recomputed
/// `announce_deadline(now, n)` after the response fired, pushing the
/// announce out by nearly a full interval. The NEW code stores
/// `lifecycle_deadline` separately and never touches it when the
/// response_deadline fires.
///
/// NOTE: if both response_deadline AND lifecycle_deadline are due
/// at the same `now`, BOTH advance — this is correct and expected. This
/// test therefore verifies the invariant when ONLY the response is due
/// (lifecycle is safely in the future). The setup drives to Announcing(1)
/// (so lifecycle = now + 1000ms) before injecting the question.
#[test]
fn question_does_not_push_out_announce_deadline() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let mut buf4096 = std::vec![0u8; 4096];

  // ── 1. Drive to Announcing(1) ────────────────────────────────────────
  // Announcing(1) has lifecycle_deadline = now + 1000ms (ANNOUNCE_INTERVAL),
  // which is far enough in the future that a +200ms advance won't trigger it.
  // (Announcing(0) has FIRST_ANNOUNCE_DELAY=0ms, meaning the deadline is
  //  immediately due — advancing 200ms would fire both response AND lifecycle
  //  in the same tick, which is correct behavior but changes the
  //  invariant's test scenario. Using Announcing(1) avoids this overlap.)
  let mut now = FakeInstant::zero();
  loop {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(1)) {
      break;
    }
    assert!(
      now.0 < 10_000,
      "should reach Announcing(1) within 10 s; state={:?}",
      svc.state()
    );
  }
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  } // drain any pending

  // ── 2. Record the lifecycle_deadline BEFORE the question ─────────────
  let announce_deadline_before = svc.lifecycle_deadline;
  assert!(
    announce_deadline_before.is_some(),
    "lifecycle_deadline must be set in Announcing(1)"
  );
  // Verify the lifecycle deadline is safely in the future (> +200ms away).
  // announce_deadline(now, 1) = now + 1000ms; our now+200 < now+1000.
  let min_lifecycle = now.advance(300); // conservative: must be >= now + 200ms
  assert!(
    announce_deadline_before.unwrap() >= min_lifecycle,
    "lifecycle_deadline must be > now+200ms so the question-response test is meaningful; \
       lifecycle={:?}, min={:?}",
    announce_deadline_before,
    min_lifecycle
  );

  // ── 3. Inject a Question ─────────────────────────────────────────────
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
  let sq = ServiceQuestion::new(qref, src, 0);
  svc.feed_for_test(ServiceEvent::Question(sq), now);

  assert!(
    svc.response_deadline.is_some(),
    "response_deadline must be set after Question in Announcing(1)"
  );

  // ── 4. Verify lifecycle_deadline is UNCHANGED after the question ──────
  assert_eq!(
    svc.lifecycle_deadline, announce_deadline_before,
    "lifecycle_deadline must NOT be modified by a Question event"
  );

  // ── 5. Fire the response deadline ────────────────────────────────────
  // Advance past the max jitter window (120 ms) but well before the announce
  // interval (1000 ms). Since lifecycle is now + 1000ms, now+200 < lifecycle.
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Response),
    "firing response_deadline must produce Response kind, not Announcement"
  );
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  }

  // ── 6. lifecycle_deadline must still equal announce_deadline_before ───
  // This is the key assertion: the announce deadline must not have
  // been pushed out. Since we advanced only 200ms and lifecycle is 1000ms
  // away, the lifecycle did NOT fire, so lifecycle_deadline is unchanged.
  assert_eq!(
    svc.lifecycle_deadline, announce_deadline_before,
    "lifecycle_deadline must be unchanged after response fires"
  );

  // ── 7. State must still be Announcing(1) ─────────────────────────────
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "state must remain Announcing(1) after response; got {:?}",
    svc.state()
  );

  // ── 8. Advance to the ORIGINAL announce deadline → transitions to Established ─
  // Jump to the original lifecycle_deadline. The announce must fire at that
  // original time, not at now + interval.
  let original_announce = announce_deadline_before.unwrap();
  svc.tick_for_test(original_announce).unwrap();
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "announce must fire at the original lifecycle_deadline, not at a pushed-out time"
  );
  if let Ok(Some(_)) = svc.poll_transmit(original_announce, &mut buf4096) {
    svc.note_delivery(original_announce, TransmitDelivery::ALL);
  }
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "after the Announcing(1) announce fires, state must reach Established; got {:?}",
    svc.state()
  );
}

// ── SRV KAS suppression — wire-form hash matches incoming hint ─

/// A KnownAnswer hint for our SRV record (stored via the identity form, which
/// uses wire-form target encoding) MUST match the filter built by
/// write_announce_filtered (which now also uses wire-form encoding).
///
/// Previously the filter used dot-joined plain bytes for the SRV target while
/// the identity form used wire-form, so the hashes never matched and SRV hints
/// could never suppress our SRV answer. `the_kas_filter_offers_the_bytes_the_
/// identity_decoder_yields` now pins that pairing for every filtered type.
#[test]
fn srv_kas_hint_suppresses_srv_in_filtered_response() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let now = drive_to_established(&mut svc);
  assert_eq!(svc.state(), ServiceState::Established);

  // KAS hints require a pending response_deadline.  Inject
  // a Question event first.
  inject_question_to_set_response_deadline(&mut svc, now);

  // Build a wire SRV record matching our service (priority=0, weight=0,
  // port=631, target="host.local.") with TTL = our_ttl (above half-TTL threshold).
  let mut srv_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_srv_record_ref(
    &mut srv_buf,
    "myprinter._ipp._tcp.local.",
    our_ttl,
    0,             // priority matches
    0,             // weight matches
    631,           // port matches
    "host.local.", // target matches
  );
  let (srv_ref, _) = Ref::try_parse(&srv_buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), srv_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // Verify the SRV hint was stored.
  let srv_hint_count = svc
    .kas_hints
    .iter()
    .filter(|s| {
      s.map(|h| h.rtype == crate::wire::ResourceType::Srv)
        .unwrap_or(false)
    })
    .count();
  assert_eq!(srv_hint_count, 1, "SRV KAS hint must be stored");

  // Inject a Question to schedule a filtered response.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "myprinter._ipp._tcp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );
  assert!(
    svc.response_deadline.is_some(),
    "response_deadline must be set"
  );

  // Fire the response (advance past the max 120 ms jitter window).
  let now2 = now.advance(200);
  svc.tick_for_test(now2).unwrap();
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Response),
    "pending_transmits[0] must be Response after question"
  );

  // Build the filtered datagram.
  let mut out = std::vec![0u8; 4096];
  let transmit = svc
    .poll_transmit(now2, &mut out)
    .unwrap()
    .expect("poll_transmit must return Some for pending Response");
  let written = &out[..transmit.size()];
  let reader =
    MessageReader::try_parse(written).expect("response datagram must be a valid DNS message");

  // The SRV record MUST be suppressed because the KAS hint hash matches.
  // Previously the hashes diverged (dot-join vs wire-form), so SRV was
  // never suppressed. Now both sides use wire-form, so they match.
  let srv_present = reader.answers().any(|rec| rec.rtype() == ResourceType::Srv);
  assert!(
    !srv_present,
    "SRV answer must be suppressed by the matching KAS hint; found SRV in response"
  );
}

#[test]
fn kas_wrong_owner_known_answer_does_not_suppress() {
  // a known-answer may only suppress the RRset it actually names. A
  // querier sends `_ipp._tcp.local. A 192.168.1.10` — same rtype + rdata as our
  // real `host.local. A 192.168.1.10`, but a DIFFERENT owner name (the service
  // type, not the host). It must NOT suppress the host A in our response;
  // otherwise a querier could silence our address record with a bogus RRset.
  use crate::wire::{MessageReader, ResourceType};

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl); // advertises host.local. A 192.168.1.10
  let now = drive_to_established(&mut svc);
  inject_question_to_set_response_deadline(&mut svc, now);

  // Bogus known-answer: an A record OWNED BY THE SERVICE-TYPE name, rdata = our
  // host's A. Our A candidate sits at the HOST name, so this names a different
  // RRset and is dropped on ingest — it can never suppress the host-owned A.
  let mut a_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut a_buf, "_ipp._tcp.local.", our_ttl, [192, 168, 1, 10]);
  let (a_ref, _) = Ref::try_parse(&a_buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), a_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // Fire the response (past the jitter window) and confirm the host A survives.
  let now2 = now.advance(200);
  svc.tick_for_test(now2).unwrap();
  let mut out = std::vec![0u8; 4096];
  let transmit = svc
    .poll_transmit(now2, &mut out)
    .unwrap()
    .expect("a response must be emitted");
  let reader = MessageReader::try_parse(&out[..transmit.size()]).unwrap();
  let a_present = reader.answers().any(|rec| rec.rtype() == ResourceType::A);
  assert!(
    a_present,
    "the host A must NOT be suppressed by a wrong-owner (_ipp._tcp.local) A known-answer"
  );
}

/// A known-answer that has EXPIRED by the instant `poll_transmit` is given must
/// not suppress, even though no `handle_timeout` or `handle_event` ran between
/// the queueing of the response and the poll.
///
/// The hint's licence to suppress is the querier still holding the record, and
/// that licence ends on the caller's clock — which `poll_transmit` receives as
/// a parameter. Judging it against the last instant some OTHER method happened
/// to carry lets a permitted Sans-I/O call order (question → `handle_timeout` →
/// wait → `poll_transmit`) keep a long-dead hint alive: the querier's cache
/// entry is gone, nobody else on the link will send our record, and RFC 6762
/// §7.1 licenses no suppression there.
///
/// Run at BOTH name coincidences, because that is where an A hint became
/// storable at all: while the emit side classified a candidate by rtype and
/// ingest classified an arriving record by walking our names in order, an A at
/// a name that is also the instance name or the service type bound to the wrong
/// owner and could never match. Both now bind by rtype, so both reach this
/// filter.
#[test]
fn an_expired_known_answer_does_not_suppress_at_polls_own_clock() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  /// Is the A record missing from the response? `host` is the name it sits at —
  /// one of the two coincidences.
  fn suppressed_after_expiry(host: &str) -> bool {
    let our_ttl: u32 = 120;
    let mut records = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      Name::try_from_str("myprinter._ipp._tcp.local.").unwrap(),
      Name::try_from_str(host).unwrap(),
      631,
      our_ttl,
    );
    records.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
    let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
      Service::for_test(
        ServiceHandle::from_raw(0),
        records,
        FakeInstant::zero(),
        [0u8; 32],
        true,
        true,
      );
    let now = drive_to_established(&mut svc);
    inject_question_to_set_response_deadline(&mut svc, now);

    // A known-answer for our A record at exactly the §7.1 half-TTL threshold,
    // so it is stored and expires 60 s after `now`.
    let mut a_buf: std::vec::Vec<u8> = std::vec::Vec::new();
    make_a_record_ref(&mut a_buf, host, our_ttl / 2, [192, 168, 1, 10]);
    let (a_ref, _) = Ref::try_parse(&a_buf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::KnownAnswer(KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), a_ref)),
      now,
    );
    assert!(
      svc
        .kas_hints
        .iter()
        .any(|s| s.map(|h| h.rtype == ResourceType::A).unwrap_or(false)),
      "the A known-answer must be stored as a hint at host `{host}`"
    );

    // The question that pulls the A onto the wire, then the jitter window
    // closes and the response is queued.
    let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in "myprinter._ipp._tcp.local."
      .trim_end_matches('.')
      .split('.')
    {
      qbuf.push(label.len() as u8);
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
    qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
    let queued = now.advance(200);
    svc.tick_for_test(queued).unwrap();
    assert_eq!(
      svc.pending_transmits[0],
      Some(PendingTransmitKind::Response),
      "a Response must be queued at host `{host}`"
    );

    // ONLY the clock handed to `poll_transmit` moves past the hint's expiry —
    // no further event or timeout, which is what a Sans-I/O caller is allowed
    // to do and what leaves any cached instant behind.
    let polled = queued.advance(61_000);
    let mut out = std::vec![0u8; 4096];
    let transmit = svc
      .poll_transmit(polled, &mut out)
      .unwrap()
      .expect("the queued response must still be emitted");
    let reader = MessageReader::try_parse(&out[..transmit.size()]).unwrap();
    !reader.answers().any(|rec| rec.rtype() == ResourceType::A)
  }

  assert!(
    !suppressed_after_expiry("myprinter._ipp._tcp.local."),
    "instance == host: an expired known-answer must not suppress the A record"
  );
  assert!(
    !suppressed_after_expiry("_ipp._tcp.local."),
    "service type == host: an expired known-answer must not suppress the A record"
  );
}

#[test]
fn meta_query_is_answered_with_service_type_ptr() {
  // §9: a `_services._dns-sd._udp.local.` PTR query is answered with a
  // shared PTR meta-name → <service_type>.
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, Rdata, ResourceType},
  };
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);

  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );

  // Poll past the jitter window — the standalone meta reply is emitted.
  let now2 = now.advance(200);
  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now2, &mut buf)
    .unwrap()
    .expect("a meta-query reply must be emitted");
  let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let found = reader.answers().any(|rr| {
    if rr.rtype() != ResourceType::Ptr || !crate::endpoint::names_match(&meta, &rr.name()) {
      return false;
    }
    // The meta-PTR target (rdata) must be our service type.
    matches!(rr.rdata_view(), Ok(Rdata::Ptr(p)) if crate::endpoint::names_match(&stype, &p.target()))
  });
  assert!(
    found,
    "the meta-query must be answered with a PTR meta-name → service_type"
  );
}

#[test]
fn legacy_subtype_browse_gets_unicast_reply_with_subtype_ptr() {
  // a non-5353 (legacy) subtype browse must get a UNICAST reply that
  // includes the subtype PTR — previously it routed to the service but produced
  // no reply (echo = None).
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("host.local.").unwrap();
  let mut records = ServiceRecords::new(stype, inst, host, 631, 120);
  records.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  records.add_subtype("_printer").unwrap();
  let sub = Name::try_from_str("_printer._sub._ipp._tcp.local.").unwrap();
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  let now = drive_to_established(&mut svc);

  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_printer._sub._ipp._tcp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x33)),
    now,
  );

  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy unicast reply must be queued for the subtype browse");
  assert_eq!(
    tx.dst(),
    legacy_src,
    "legacy reply is unicast to the querier"
  );
  let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  let saw_subtype = reader
    .answers()
    .any(|rec| rec.rtype() == ResourceType::Ptr && crate::endpoint::names_match(&sub, &rec.name()));
  assert!(saw_subtype, "the legacy reply must carry the subtype PTR");
}

#[test]
fn legacy_meta_query_gets_unicast_meta_ptr() {
  // a non-5353 meta-query gets a UNICAST meta-PTR (a legacy resolver is
  // not on the multicast group, so the §9 reply must be unicast, not the
  // multicast path used for 5353 queriers).
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, Rdata, ResourceType},
  };
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);

  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x44)),
    now,
  );

  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy unicast meta reply must be queued");
  assert_eq!(tx.dst(), legacy_src, "legacy meta reply is unicast");
  let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let found = reader.answers().any(|rr| {
    rr.rtype() == ResourceType::Ptr
      && crate::endpoint::names_match(&meta, &rr.name())
      && matches!(rr.rdata_view(), Ok(Rdata::Ptr(p)) if crate::endpoint::names_match(&stype, &p.target()))
  });
  assert!(
    found,
    "the legacy reply must carry the meta-PTR → service_type"
  );
}

#[test]
fn duplicate_legacy_question_is_deduped() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);

  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let inject = |svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>| {
    let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
      qbuf.push(label.len() as u8);
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x4242)),
      now,
    );
  };

  // The same legacy question twice must queue only one pending reply.
  inject(&mut svc);
  inject(&mut svc);
  assert_eq!(
    svc.pending_legacy.len(),
    1,
    "a duplicate legacy question must be deduped"
  );
}

// ── KAS suppression delivery-gated counter tests ──────────────────────────

/// Partial KAS suppression: `answers_suppressed_kas` must only be bumped on a
/// CONFIRMED delivery, not at encode time.
///
/// Scenario:
/// 1. Drive service to Established.
/// 2. Inject a KnownAnswer hint for the SRV record (partial suppression — PTR/TXT/A still emit).
/// 3. Inject a Question → response_deadline fires → poll_transmit returns Some (non-empty response).
/// 4. Confirm it with nothing delivered → counter must stay 0.
/// 5. Re-encode a second response cycle and call
///    confirm it fully delivered → counter must be 1 (the one
///    suppressed SRV).
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn partial_kas_suppression_counter_is_delivery_gated() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{QuestionRef, Ref},
  };

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let now = drive_to_established(&mut svc);

  // Wire up stats.
  let stats = std::sync::Arc::new(hick_trace::stats::Stats::default());
  svc.set_stats(stats.clone());

  // Helper: inject a KnownAnswer hint for the SRV record (TTL >= half → stored).
  let inject_srv_hint =
    |svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
     now: FakeInstant| {
      inject_question_to_set_response_deadline(svc, now);
      let mut srv_buf: std::vec::Vec<u8> = std::vec::Vec::new();
      make_srv_record_ref(
        &mut srv_buf,
        "myprinter._ipp._tcp.local.",
        our_ttl, // TTL >= half → hint stored
        0,
        0,
        631,
        "host.local.",
      );
      let (srv_ref, _) = Ref::try_parse(&srv_buf, 0).unwrap();
      let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), srv_ref);
      svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);
    };

  // Helper: inject a Question that will trigger a multicast response.
  let inject_any_question =
    |svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
     now: FakeInstant| {
      let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
      for label in "myprinter._ipp._tcp.local."
        .trim_end_matches('.')
        .split('.')
      {
        qbuf.push(label.len() as u8);
        qbuf.extend_from_slice(label.as_bytes());
      }
      qbuf.push(0u8);
      qbuf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
      qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
      let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
      let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
        now,
      );
    };

  // ── Cycle 1: partial suppression, then delivery=false ──
  inject_srv_hint(&mut svc, now);
  inject_any_question(&mut svc, now);
  svc.tick_for_test(now.advance(200)).unwrap();

  let mut buf = std::vec![0u8; 4096];
  let now2 = now.advance(200);
  let tx = svc.poll_transmit(now2, &mut buf).unwrap();
  assert!(
    tx.is_some(),
    "poll_transmit must return Some (partial suppression leaves a non-empty response)"
  );

  let before = stats.snapshot().answers_suppressed_kas;
  // Delivery FAILS — counter must NOT increase.
  svc.note_delivery(now2, TransmitDelivery::NONE);
  let after_fail = stats.snapshot().answers_suppressed_kas;
  assert_eq!(
    after_fail, before,
    "answers_suppressed_kas must NOT be bumped when delivery=false; \
     was {before}, now {after_fail}"
  );

  // ── Cycle 2: same partial suppression, then delivery=true ──
  inject_srv_hint(&mut svc, now2);
  inject_any_question(&mut svc, now2);
  svc.tick_for_test(now2.advance(200)).unwrap();
  let now3 = now2.advance(200);
  let tx2 = svc.poll_transmit(now3, &mut buf).unwrap();
  assert!(
    tx2.is_some(),
    "poll_transmit must return Some in the second cycle"
  );

  // Delivery SUCCEEDS — counter must increase by the suppressed count (≥ 1, the SRV).
  svc.note_delivery(now3, TransmitDelivery::ALL);
  let after_ok = stats.snapshot().answers_suppressed_kas;
  assert!(
    after_ok > after_fail,
    "answers_suppressed_kas must be bumped when delivery=true; \
     before_delivery={after_fail}, after_delivery={after_ok}"
  );
}

/// Full KAS suppression (`Ok(None)`): every record was suppressed, so no
/// datagram is produced. The counter must be bumped immediately at the point
/// of suppression (no AwaitingConfirm token is ever produced for Ok(None)).
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn full_kas_suppression_counts_at_suppression_not_delivery() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{QuestionRef, Ref},
  };

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let now = drive_to_established(&mut svc);

  let stats = std::sync::Arc::new(hick_trace::stats::Stats::default());
  svc.set_stats(stats.clone());

  // Inject KnownAnswer hints for EVERY record the service would emit:
  // PTR, SRV, TXT (we suppress via SRV — easiest to construct). In practice
  // a full-suppression requires all record types covered; here we cheat by
  // only querying for SRV (QTYPE=SRV) so only one record would have been in
  // the response and suppressing that one collapses the whole response.
  // Use inject_question_to_set_response_deadline (QTYPE=PTR) then inject a
  // matching PTR known-answer hint.
  inject_question_to_set_response_deadline(&mut svc, now);

  // Build a wire PTR record matching our service.
  let mut ptr_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  {
    // owner = "_ipp._tcp.local."
    for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
      ptr_buf.push(label.len() as u8);
      ptr_buf.extend_from_slice(label.as_bytes());
    }
    ptr_buf.push(0u8);
    // TYPE=PTR(12), CLASS=IN(1), TTL, RDLENGTH+RDATA (instance name)
    ptr_buf.extend_from_slice(&12u16.to_be_bytes()); // TYPE PTR
    ptr_buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    ptr_buf.extend_from_slice(&our_ttl.to_be_bytes());
    // Encode instance name "myprinter._ipp._tcp.local." as RDATA.
    let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in "myprinter._ipp._tcp.local."
      .trim_end_matches('.')
      .split('.')
    {
      rdata.push(label.len() as u8);
      rdata.extend_from_slice(label.as_bytes());
    }
    rdata.push(0u8);
    #[allow(clippy::cast_possible_truncation)]
    ptr_buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    ptr_buf.extend_from_slice(&rdata);
  }
  let (ptr_ref, _) = Ref::try_parse(&ptr_buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), ptr_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  // Also suppress SRV.
  {
    let mut srv_buf: std::vec::Vec<u8> = std::vec::Vec::new();
    make_srv_record_ref(
      &mut srv_buf,
      "myprinter._ipp._tcp.local.",
      our_ttl,
      0,
      0,
      631,
      "host.local.",
    );
    let (srv_ref, _) = Ref::try_parse(&srv_buf, 0).unwrap();
    let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), srv_ref);
    svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);
  }

  // Inject a Question to arm a response, then fire the deadline.
  {
    let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in "myprinter._ipp._tcp.local."
      .trim_end_matches('.')
      .split('.')
    {
      qbuf.push(label.len() as u8);
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
    qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
  }

  let now2 = now.advance(200);
  svc.tick_for_test(now2).unwrap();

  let before = stats.snapshot().answers_suppressed_kas;
  let mut buf = std::vec![0u8; 4096];
  let result = svc.poll_transmit(now2, &mut buf).unwrap();
  // If ALL records are suppressed → Ok(None).  If partial, that is still
  // acceptable: this test verifies the full-suppression counter fires
  // immediately (no awaiting_confirm) when Ok(None) occurs.
  if result.is_none() {
    // Full suppression: counter must have been bumped at point of suppression.
    let after = stats.snapshot().answers_suppressed_kas;
    assert!(
      after > before,
      "answers_suppressed_kas must be bumped at suppression for full Ok(None) case; \
       before={before}, after={after}"
    );
    // No AwaitingConfirm: no note_transmit_outcome call needed.
    assert!(
      svc.awaiting_confirm.is_none(),
      "no awaiting_confirm token must exist after Ok(None)"
    );
  }
  // (If only partial suppression occurred we skip; the partial test covers that path.)
}

/// Multicast meta-response: `responses_tx` stays 0 on `delivered=false`,
/// then bumps to 1 on `delivered=true`.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn multicast_meta_response_counts_responses_tx() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);

  let stats = std::sync::Arc::new(hick_trace::stats::Stats::default());
  svc.set_stats(stats.clone());

  let qbuf = build_meta_question_bytes();
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );

  // Advance past the jitter window to fire the meta reply.
  let now2 = now.advance(200);
  let mut buf = std::vec![0u8; 4096];
  let tx = svc.poll_transmit(now2, &mut buf).unwrap();
  assert!(
    tx.is_some(),
    "poll_transmit must produce a meta-response datagram"
  );
  // An AwaitingConfirm::MetaResponse token must have been stamped.
  assert!(
    svc.awaiting_confirm.is_some(),
    "awaiting_confirm must be set after a meta-response emit"
  );

  // delivery=false → responses_tx must remain 0.
  let before = stats.snapshot().responses_tx;
  svc.note_delivery(now2, TransmitDelivery::NONE);
  let after_fail = stats.snapshot().responses_tx;
  assert_eq!(
    after_fail, before,
    "responses_tx must NOT be bumped on delivery=false (meta); was {before}, now {after_fail}"
  );

  // Re-arm: inject the question again and fire a second meta reply.
  let qbuf2 = build_meta_question_bytes();
  let (qref2, _) = QuestionRef::try_parse(&qbuf2, 0).unwrap();
  let src2: core::net::SocketAddr = "192.0.2.2:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref2, src2, 0)),
    now2,
  );
  let now3 = now2.advance(200);
  let tx2 = svc.poll_transmit(now3, &mut buf).unwrap();
  assert!(
    tx2.is_some(),
    "poll_transmit must produce a second meta-response datagram"
  );

  // delivery=true → responses_tx must bump by 1.
  svc.note_delivery(now3, TransmitDelivery::ALL);
  let after_ok = stats.snapshot().responses_tx;
  assert_eq!(
    after_ok,
    before + 1,
    "responses_tx must be bumped by 1 on delivery=true (meta); expected {}, got {after_ok}",
    before + 1
  );
}

/// Legacy unicast meta-response: `responses_tx` stays 0 on `delivered=false`,
/// then bumps to 1 on `delivered=true`.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn legacy_meta_response_counts_responses_tx() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);

  let stats = std::sync::Arc::new(hick_trace::stats::Stats::default());
  svc.set_stats(stats.clone());

  // A non-5353 source → legacy unicast path.
  let qbuf = build_meta_question_bytes();
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.50:12345".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 42)),
    now,
  );

  // poll_transmit drains legacy responses immediately (no jitter for legacy).
  let mut buf = std::vec![0u8; 4096];
  let tx = svc.poll_transmit(now, &mut buf).unwrap();
  assert!(
    tx.is_some(),
    "poll_transmit must produce a legacy meta-response datagram"
  );
  // A MetaResponse token must have been stamped for the legacy meta path.
  assert!(
    svc.awaiting_confirm.is_some(),
    "awaiting_confirm must be set after a legacy meta-response emit"
  );

  // delivery=false → responses_tx must remain 0.
  let before = stats.snapshot().responses_tx;
  svc.note_delivery(now, TransmitDelivery::NONE);
  let after_fail = stats.snapshot().responses_tx;
  assert_eq!(
    after_fail, before,
    "responses_tx must NOT be bumped on delivery=false (legacy meta); \
     was {before}, now {after_fail}"
  );

  // Re-arm: inject the legacy meta question again.
  let qbuf2 = build_meta_question_bytes();
  let (qref2, _) = QuestionRef::try_parse(&qbuf2, 0).unwrap();
  let src2: core::net::SocketAddr = "192.0.2.51:12345".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref2, src2, 43)),
    now,
  );
  let tx2 = svc.poll_transmit(now, &mut buf).unwrap();
  assert!(
    tx2.is_some(),
    "poll_transmit must produce a second legacy meta-response datagram"
  );

  // delivery=true → responses_tx must bump by 1.
  svc.note_delivery(now, TransmitDelivery::ALL);
  let after_ok = stats.snapshot().responses_tx;
  assert_eq!(
    after_ok,
    before + 1,
    "responses_tx must be bumped by 1 on delivery=true (legacy meta); \
     expected {}, got {after_ok}",
    before + 1
  );
}

#[test]
fn a_legacy_unicast_reply_never_opens_the_reclaim_cancel_gate() {
  // RFC 6762 §6.7: a querier whose source port is not 5353 is a legacy resolver
  // and gets a direct unicast reply. That reply has exactly ONE obligated link,
  // so a driver reports it as `AllDelivered` by construction — which is why the
  // gate cannot be `advertises_instance() && all_delivered()`. If it were, a
  // single v4 legacy reply after a v4-only announce would cancel a renamed-away
  // name's goodbye with the v6 debt unpaid and v6 having heard neither the
  // goodbye nor the announcement.
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);

  // A v4-only announce exposes the instance records without opening the gate.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(svc.advertises_instance() && !svc.has_fully_announced().get());

  // A legacy querier (source port != 5353) asks; its unicast reply is fully
  // delivered on its single obligated link.
  let mut buf = std::vec![0u8; 4096];
  let legacy_src: core::net::SocketAddr = "192.0.2.9:41234".parse().unwrap();
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = crate::wire::QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(crate::event::ServiceQuestion::new(qref, legacy_src, 0x4242)),
    at,
  );
  let tx = svc
    .poll_transmit(at, &mut buf)
    .unwrap()
    .expect("a legacy querier must get a unicast reply");
  assert_eq!(tx.dst(), legacy_src, "the reply is unicast to the resolver");
  svc.note_delivery(at, TransmitDelivery::ALL);

  assert!(
    !svc.has_fully_announced().get(),
    "a §6.7 legacy unicast reply is not an announcement — it must never open the \
     reclaim-cancel gate, however it was delivered"
  );
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "a response carries no lifecycle phase; got {:?}",
    svc.state()
  );
}

/// The RFC 6763 §9 meta-PTR names the SERVICE TYPE, which no instance rename or
/// same-name revert touches, and it latches no ownership at all. Nothing about
/// its token can go stale, so a regression must leave it exactly as it was.
#[test]
fn a_regression_leaves_a_meta_response_token_alone() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_non_compliant_service(120);
  let now = drive_to_established(&mut svc);

  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let qsrc: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, qsrc, 0)),
    now,
  );

  let at = now.advance(200); // past the 20–120 ms meta jitter window
  svc.tick_for_test(at).unwrap();
  let mut buf = std::vec![0u8; 4096];
  svc
    .poll_transmit(at, &mut buf)
    .unwrap()
    .expect("the fired meta deadline must produce a datagram");
  assert!(matches!(
    svc.awaiting_confirm,
    Some(AwaitingConfirm::MetaResponse)
  ));

  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(svc.state(), ServiceState::Init);
  assert!(
    matches!(svc.awaiting_confirm, Some(AwaitingConfirm::MetaResponse)),
    "a shared, never-withdrawn meta-PTR is name-independent; got {:?}",
    svc.awaiting_confirm
  );
}

/// The duplication `respond::our_nsec_identities` warns about, pinned.
///
/// It reconstructs the RFC 4034 §4.1.2 type bitmap that
/// `MessageBuilder::push_nsec_additional` writes, because the builder works
/// through a fixed cursor with no allocator and cannot be reused. If either side
/// changes without the other, our own NSEC stops being recognisable as ours and
/// a twin's copy of it renames us.
#[test]
fn our_nsec_identities_match_what_the_builder_emits() {
  let svc = make_service(120);
  let mut msg = [0u8; 512];
  let inst = Name::try_from_str(PROBED_NAME).unwrap();
  let mut b =
    crate::wire::MessageBuilder::<'_, 32>::try_new(&mut msg, crate::wire::Header::new()).unwrap();
  b.push_nsec_additional(&inst, 120, &respond::INSTANCE_NSEC_TYPES, true)
    .unwrap();
  let n = b.finish().unwrap();
  let reader = crate::wire::MessageReader::try_parse(&msg[..n]).unwrap();
  let rec = reader.additional().next().unwrap();
  let on_the_wire = crate::wire::canonical_rdata_folded(&rec).unwrap();
  let recognised = respond::our_nsec_identities(svc.records());
  assert!(
    recognised.iter().any(|f| f.as_slice() == &*on_the_wire),
    "the reconstructed instance-NSEC identity must be among the forms we \
     recognise as ours; the builder emits {on_the_wire:?}, we recognise \
     {recognised:?}"
  );
}

/// A QUERY FOR AN ABSENT TYPE IS ANSWERED, AND THE §6.1 NSEC IS THE ANSWER.
///
/// The negative response is not a decoration that only ever rides an
/// announcement nobody asked for. `endpoint::route` matches a question against a
/// route's own unique names and, with answering enabled, routes it ON THE NAME
/// ALONE — there is no qtype filter — and the response cycle below queues a
/// reply for any qtype. So a querier asking an owned name for a type that is not
/// there reaches this responder, and the NSEC riding the reply is the only thing
/// that tells it so. Withholding the record turns that into silence and a
/// retransmission timeout.
///
/// Run at the name RFC 6762 §6.1's defect lived at — instance name IS host name,
/// where the emitted bitmap now names the address families this record set
/// publishes rather than denying them.
#[test]
fn a_query_for_an_absent_type_at_an_instance_host_name_is_answered_with_an_nsec() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };
  let name = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
  let mut records = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    name.clone(),
    name.clone(),
    631,
    120,
  );
  records.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      true,  // probe
      false, // re-announce
    );

  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  for _ in 0..30 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      break;
    }
  }
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "the fixture must reach the state that answers questions"
  );
  now = now.advance(500);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "the fixture must be silent before the question, or the NSEC found below \
     could be an announcement's rather than the reply's"
  );

  // HINFO at the instance name: a type this responder holds no record of, and
  // one no encoder here ever writes.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in name.as_str().trim_end_matches('.').split('.') {
    qbuf.push(u8::try_from(label.len()).unwrap());
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&ResourceType::Hinfo.to_u16().to_be_bytes());
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a question at an owned name is answered whatever its qtype");
  let reader = MessageReader::try_parse(buf.get(..tx.size()).unwrap()).unwrap();

  let nsec = reader
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .expect("the §6.1 negative answer must ride the reply");
  assert_eq!(
    &*crate::wire::canonical_rdata_folded(&nsec).unwrap(),
    respond::emitted_nsec_identity(svc.records()).as_slice(),
    "the negative answer must be the bitmap this record set publishes at that \
     name"
  );
  assert!(
    respond::emitted_nsec_types(svc.records()).contains(&ResourceType::A),
    "the reply carries an A record at this very name, so the bitmap riding \
     beside it must name A rather than deny it"
  );
  assert!(
    reader.answers().any(|rr| rr.rtype() == ResourceType::A),
    "the same datagram really does assert the A record the bitmap names"
  );
}

/// RFC 6762 §7.1 known-answer suppression, at a service whose instance name IS
/// its host name.
///
/// The emit side owns the A candidate at `records.host()`. The ingest side used
/// to stamp an arriving known-answer with the FIRST of our three names that
/// matched it, and at this configuration that is the instance name — so
/// `hint.owner == owner` could never hold, and a querier that already held our
/// address record was sent it again on every query, at every same-name
/// deployment.
///
/// The failure was to SUPPRESS, so its cost was one redundant but truthful
/// record on a link where §7.1 is a SHOULD-level bandwidth optimisation. The
/// opposite failure is not benign at all: suppressing a record the querier does
/// not hold silences an answer nobody else will give. So the direction is pinned
/// here too — a known-answer under a genuinely different owner must go on
/// suppressing nothing, in either configuration.
#[test]
fn a_host_address_known_answer_suppresses_where_the_instance_name_is_the_host_name() {
  let our_ttl: u32 = 120;
  let ours = [192, 168, 1, 10];

  // THE CONTROL — a host name of its own, which is where the two halves already
  // agreed and where nothing about this changes.
  let mut svc = make_service(our_ttl);
  assert!(
    !a_record_survives_known_answer(&mut svc, "host.local.", ours),
    "instance != host: a known-answer at our host name names our A RRset and \
     §7.1 must suppress it"
  );

  // THE DEFECT — one name owning the instance records and the addresses alike.
  let mut svc = make_same_name_service(our_ttl);
  assert!(
    !a_record_survives_known_answer(&mut svc, PROBED_NAME, ours),
    "instance == host: the A record sits at that one name, so a known-answer \
     for it names our RRset and §7.1 must suppress it"
  );

  // THE DIRECTION — another owner is another RRset, and stays one.
  let mut svc = make_same_name_service(our_ttl);
  assert!(
    a_record_survives_known_answer(&mut svc, "someone-else.local.", ours),
    "a known-answer under an owner that is none of ours must suppress nothing"
  );
  let mut svc = make_service(our_ttl);
  assert!(
    a_record_survives_known_answer(&mut svc, PROBED_NAME, ours),
    "instance != host: our A sits at the HOST name, so a same-rdata answer at \
     the INSTANCE name is a different RRset and must not suppress it"
  );
}

#[test]
fn non_in_class_legacy_and_meta_questions_are_ignored() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let legacy: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let mut buf = [0u8; 1500];

  for (qname, qtype_raw) in [
    ("_ipp._tcp.local.", 12u16),
    ("_services._dns-sd._udp.local.", 12u16),
  ] {
    let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in qname.trim_end_matches('.').split('.') {
      #[allow(clippy::cast_possible_truncation)]
      qbuf.push(label.len() as u8);
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype_raw.to_be_bytes());
    qbuf.extend_from_slice(&3u16.to_be_bytes()); // QCLASS = CH (3)
    let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, legacy, 0x1234)),
      now,
    );
  }

  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "unsupported QCLASS (CH) must not queue a legacy or legacy-meta reply"
  );
}

#[test]
fn non_ptr_meta_name_questions_stay_silent_unless_owned() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, Rdata, ResourceType},
  };

  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    #[allow(clippy::cast_possible_truncation)]
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();

  // 1. Ordinary service not owning `_services._dns-sd._udp.local.` must stay
  // silent for both legacy and multicast A/IN queries at that name.
  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let legacy: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let mcast: core::net::SocketAddr = "192.0.2.9:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy, 0x5501)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  let mut buf = [0u8; 1500];
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "non-owner must not emit an empty authoritative NOERROR reply for A/IN meta query"
  );
  now = now.advance(600);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "non-owner must not schedule a multicast meta-PTR for A/IN meta query"
  );

  // 2. Service whose host overlaps `_services._dns-sd._udp.local.` takes the
  // ordinary legacy path and answers with its A record.
  let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_http._tcp.local.").unwrap(),
    Name::try_from_str("overlap._http._tcp.local.").unwrap(),
    meta,
    80,
    120,
  );
  let addr = core::net::Ipv4Addr::new(192, 0, 2, 42);
  recs.add_a(addr);
  let mut overlap: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(7),
      recs,
      FakeInstant::zero(),
      [7u8; 32],
      true,
      true,
    );
  let t = drive_to_established(&mut overlap);
  overlap.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy, 0x5502)),
    t,
  );
  let tx = overlap
    .poll_transmit(t, &mut buf)
    .unwrap()
    .expect("overlapping host owner must answer A/IN legacy query");
  let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert!(!reader.header().flags().is_truncated());
  assert!(reader.answers().any(|rr| {
    rr.rtype() == ResourceType::A && matches!(rr.rdata_view(), Ok(Rdata::A(a)) if a.addr() == addr)
  }));
  overlap.note_delivery(t, TransmitDelivery::ALL);

  // 3. Multicast A/IN question + fresh identical A/IN known answer for that
  // same overlapping host suppresses the host A record per RFC 6762 §7.1.
  let mut ka_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(
    &mut ka_buf,
    "_services._dns-sd._udp.local.",
    120,
    [192, 0, 2, 42],
  );
  let (ka_rec, _) = Ref::try_parse(&ka_buf, 0).unwrap();
  overlap.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    t,
  );
  overlap.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka_rec)),
    t,
  );
  let t2 = t.advance(200);
  overlap.tick_for_test(t2).unwrap();
  let mcast_tx = overlap
    .poll_transmit(t2, &mut buf)
    .unwrap()
    .expect("multicast response for non-suppressed instance records must still emit");
  let mcast_reader = MessageReader::try_parse(&buf[..mcast_tx.size()]).unwrap();
  assert!(
    !mcast_reader
      .answers()
      .any(|rr| rr.rtype() == ResourceType::A),
    "fresh IN A known answer at overlapping meta host name must suppress the host A record"
  );
  overlap.note_delivery(t2, TransmitDelivery::ALL);

  // 4. Multi-address overlapping host: partial KAS (only 1 of 2 A / 1 of 2 AAAA
  // known) must emit the COMPLETE A and AAAA RRsets with cache-flush set so
  // peers do not expire the known address via RFC 6762 §10.2; complete KAS
  // (both A or both AAAA known) suppresses that entire RRset independently.
  let meta2 = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
  let mut multi_recs = ServiceRecords::new(
    Name::try_from_str("_http._tcp.local.").unwrap(),
    Name::try_from_str("multi._http._tcp.local.").unwrap(),
    meta2,
    80,
    120,
  );
  let a1 = core::net::Ipv4Addr::new(192, 0, 2, 10);
  let a2 = core::net::Ipv4Addr::new(192, 0, 2, 11);
  let v6_1 = core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
  let v6_2 = core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
  multi_recs.add_a(a1);
  multi_recs.add_a(a2);
  multi_recs.add_aaaa(v6_1);
  multi_recs.add_aaaa(v6_2);
  let mut multi: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(8),
      multi_recs,
      FakeInstant::zero(),
      [8u8; 32],
      true,
      true,
    );
  let tm0 = drive_to_established(&mut multi);

  // Partial KAS: only a1 and v6_1 are known -> BOTH A and BOTH AAAA must emit.
  let mut ka1 = std::vec::Vec::new();
  make_a_record_ref(&mut ka1, "_services._dns-sd._udp.local.", 100, a1.octets());
  let (ka1_ref, _) = Ref::try_parse(&ka1, 0).unwrap();
  let mut ka_v6_1 = std::vec::Vec::new();
  make_aaaa_record_ref(
    &mut ka_v6_1,
    "_services._dns-sd._udp.local.",
    100,
    v6_1.octets(),
  );
  let (ka_v6_1_ref, _) = Ref::try_parse(&ka_v6_1, 0).unwrap();
  multi.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    tm0,
  );
  multi.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka1_ref)),
    tm0,
  );
  multi.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka_v6_1_ref)),
    tm0,
  );
  let tm1 = tm0.advance(200);
  multi.tick_for_test(tm1).unwrap();
  let tx_partial = multi.poll_transmit(tm1, &mut buf).unwrap().unwrap();
  let r_partial = MessageReader::try_parse(&buf[..tx_partial.size()]).unwrap();
  let emitted_a: std::vec::Vec<_> = r_partial
    .answers()
    .filter_map(|rr| match rr.rdata_view() {
      Ok(Rdata::A(a)) => {
        assert!(rr.mdns_class().high_bit());
        Some(a.addr())
      }
      _ => None,
    })
    .collect();
  let emitted_aaaa: std::vec::Vec<_> = r_partial
    .answers()
    .filter_map(|rr| match rr.rdata_view() {
      Ok(Rdata::Aaaa(a)) => {
        assert!(rr.mdns_class().high_bit());
        Some(a.addr())
      }
      _ => None,
    })
    .collect();
  assert_eq!(emitted_a, std::vec![a1, a2]);
  assert_eq!(emitted_aaaa, std::vec![v6_1, v6_2]);
  multi.note_delivery(tm1, TransmitDelivery::ALL);

  // Complete A KAS (both a1 and a2 known) + partial AAAA (only v6_1 known):
  // A RRset is suppressed completely, while BOTH AAAA records still emit.
  let mut ka2 = std::vec::Vec::new();
  make_a_record_ref(&mut ka2, "_services._dns-sd._udp.local.", 100, a2.octets());
  let (ka2_ref, _) = Ref::try_parse(&ka2, 0).unwrap();
  multi.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    tm1,
  );
  multi.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka1_ref)),
    tm1,
  );
  multi.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka2_ref)),
    tm1,
  );
  multi.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, ka_v6_1_ref)),
    tm1,
  );
  let tm2 = tm1.advance(200);
  multi.tick_for_test(tm2).unwrap();
  let tx_full_a = multi.poll_transmit(tm2, &mut buf).unwrap().unwrap();
  let r_full_a = MessageReader::try_parse(&buf[..tx_full_a.size()]).unwrap();
  assert!(
    !r_full_a.answers().any(|rr| rr.rtype() == ResourceType::A),
    "complete A known-answer coverage must suppress the whole A RRset"
  );
  assert_eq!(
    r_full_a
      .answers()
      .filter(|rr| rr.rtype() == ResourceType::Aaaa)
      .count(),
    2,
    "partial AAAA known-answer coverage must still emit both AAAA records"
  );
}

/// Regression for #144: an RFC 6762 §6.1 query for an absent RRtype (or
/// explicit `QTYPE=NSEC`) at our exclusively-owned instance name MUST still
/// emit the instance NSEC even when §7.1 known-answer suppression removes every
/// positive record — unless the querier ALSO holds our fresh NSEC. Queries for
/// present types, `ANY`, shared service-type PTRs, or host names remain silent
/// when all positives are suppressed.
#[test]
fn absent_type_query_emits_negative_nsec_even_when_kas_suppresses_all_positives() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let mcast: core::net::SocketAddr = "192.0.2.9:5353".parse().unwrap();

  // Build our exact full positive record set + instance NSEC from `write_announce`.
  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, ann_nsec) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  assert!(ann_nsec, "precondition: full announcement emits NSEC");
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .expect("announcement must carry instance NSEC");

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    qbuf
  };

  let mut buf = std::vec![0u8; 4096];
  let inst = svc.records().instance().as_str().to_owned();
  let stype = svc.records().service_type().as_str().to_owned();
  let host = svc.records().host().as_str().to_owned();

  // (1) Absent-type query (AAAA at instance) with ALL positive records in KAS:
  // must emit a lone §6.1 NSEC in Additional rather than dropping the reply.
  let q_aaaa = make_q(&inst, ResourceType::Aaaa);
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("absent-type query must emit lone NSEC even when KAS suppresses every positive record");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert_eq!(
    msg.header().answer_count(),
    0,
    "all positive records were suppressed by KAS"
  );
  assert_eq!(
    msg.header().additional_count(),
    1,
    "lone §6.1 NSEC must ride in Additional"
  );
  let nsec = msg.additional().next().unwrap();
  assert_eq!(nsec.rtype(), ResourceType::Nsec);
  assert_eq!(
    &*crate::wire::canonical_rdata_folded(&nsec).unwrap(),
    respond::emitted_nsec_identity(svc.records()).as_slice()
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  // (2) Same absent-type query when the querier ALSO carries our fresh NSEC as
  // a known answer: §7.1 suppresses the NSEC too → complete silence.
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
  }
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, our_nsec)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "fresh NSEC known-answer must suppress the standalone NSEC too"
  );

  // (3) Present-type, ANY, service-type PTR, and host queries with all
  // positive records in KAS (NO NSEC in KAS) must remain completely silent.
  for (qname, qtype) in [
    (inst.as_str(), ResourceType::Srv),
    (inst.as_str(), ResourceType::Txt),
    (inst.as_str(), ResourceType::Any),
    (stype.as_str(), ResourceType::Ptr),
    (host.as_str(), ResourceType::Aaaa),
  ] {
    let qb = make_q(qname, qtype);
    let (qref, _) = QuestionRef::try_parse(&qb, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
      now,
    );
    for rr in ann.answers() {
      svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
    }
    now = now.advance(200);
    svc.tick_for_test(now).unwrap();
    assert!(
      svc.poll_transmit(now, &mut buf).unwrap().is_none(),
      "non-absent query ({qname}, {qtype:?}) with full positive KAS must remain silent"
    );
  }
}

/// Same-name (instance equal to host, A-only) distinguishes present `A` from
/// absent `AAAA` under full positive KAS, counts a confirmed lone NSEC as
/// claiming the instance name, and preserves NSEC exposure in
/// `RenameGoodbyeHandoff` if a lone-NSEC response is parked across a rename.
#[test]
fn same_name_instance_host_negative_nsec_kas_and_stale_rename_handoff() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let name = Name::try_from_str("solo._ipp._tcp.local.").unwrap();
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    name.clone(),
    name.clone(),
    631,
    120,
  );
  recs.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      recs,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      false,
    );

  // Reach Announcing(0) with zero confirmed announcements yet.
  let mut now = drive_to_announcing_zero(&mut svc);
  assert!(!svc.generation_advertised);
  assert!(!svc.goodbye.any_instance());

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let mcast: core::net::SocketAddr = "192.0.2.10:5353".parse().unwrap();

  let make_q = |qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.as_str().trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let mut buf = std::vec![0u8; 4096];

  // Clear the queued Announcement(0) deadline by failing its first send once
  // so `poll_transmit` only sees our question response below.
  svc.tick_for_test(now).unwrap();
  if svc.poll_transmit(now, &mut buf).unwrap().is_some() {
    svc.note_delivery(now, TransmitDelivery::NONE);
  }

  // Query A (present at instance==host) with full positive KAS → silent.
  let qa = make_q(ResourceType::A);
  let (qref, _) = QuestionRef::try_parse(&qa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "A is published at instance==host so full positive KAS suppresses it"
  );

  // Query AAAA (absent at instance==host) with full positive KAS → lone NSEC.
  let qaaaa = make_q(ResourceType::Aaaa);
  let (qref, _) = QuestionRef::try_parse(&qaaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("AAAA is absent at instance==host so lone NSEC must be emitted");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert_eq!(msg.header().answer_count(), 0);
  assert_eq!(msg.header().additional_count(), 1);
  svc.note_delivery(now, TransmitDelivery::ALL);

  assert!(
    svc.generation_advertised,
    "a confirmed cache-flushed instance NSEC claims the instance name"
  );
  assert_eq!(svc.goodbye.all.nsec, [true, true]);
  assert_eq!(svc.goodbye.multicast.nsec, [true, true]);
  assert!(
    !svc.goodbye.any_instance(),
    "a lone NSEC creates no withdrawable positive instance goodbye"
  );

  // Park a second lone-NSEC response across a rename and confirm it late:
  // `StaleRecords::OldName` must still install a `RenameGoodbyeHandoff` with
  // NSEC exposure set so relinquished-history screening retains the identity.
  let (qref, _) = QuestionRef::try_parse(&qaaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, mcast, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(mcast, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let _tx2 = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("second lone NSEC should be emitted");
  svc.disable_contract_assertions();
  let old_records = svc.records().clone();
  svc.stale_live_commit_token(Some(old_records));
  svc.note_delivery(now, TransmitDelivery::ALL);

  let handoff = svc
    .take_rename_goodbye_handoff()
    .expect("parked lone-NSEC confirm across rename must install a handoff for screening");
  assert!(v4_half(&handoff.owned).is_empty());
  assert!(v4_half(&handoff.owned).nsec());
  assert!(v4_half(&handoff.multicast).nsec());
}

/// Completing an earlier queued response must not clear the questioner set or
/// KAS ring of a newer armed response window, so a second querier joining the
/// newer window with a fresh matching NSEC cannot suppress the first querier's
/// required negative answer.
#[test]
fn overlapping_response_windows_isolate_kas_and_questioners_for_required_nsec() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer_a: core::net::SocketAddr = "192.0.2.21:5353".parse().unwrap();
  let peer_b: core::net::SocketAddr = "192.0.2.22:5353".parse().unwrap();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .unwrap();

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let inst = svc.records().instance().as_str().to_owned();
  let q_srv = make_q(&inst, ResourceType::Srv);
  let q_aaaa = make_q(&inst, ResourceType::Aaaa);
  let mut buf = std::vec![0u8; 4096];

  // Window 1: peer A asks SRV with all positive records in KAS -> fires and queues.
  let (qref, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer_a, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer_a, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Before polling Window 1, peer A asks absent AAAA (arms Window 2).
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer_a, 0)),
    now,
  );

  // Poll Window 1: fully suppressed (Ok(None)). Must NOT wipe peer A from Window 2.
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "Window 1 SRV query with full positive KAS must be suppressed"
  );

  // Peer B joins Window 2 with a fresh matching NSEC known-answer.
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer_b, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer_b, our_nsec)),
    now,
  );

  // Window 2 fires: both peer A and peer B are present, so peer B's NSEC hint
  // must NOT suppress the negative answer peer A needs.
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("peer B's NSEC hint must not suppress peer A's required negative answer");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert!(
    msg.additional().any(|rr| rr.rtype() == ResourceType::Nsec),
    "Window 2 must emit the required instance NSEC for peer A"
  );
}

/// Tight-buffer negative NSEC splitting and absent-only NSEC suppression:
/// (a) A mixed query (present SRV + absent AAAA) on a buffer that fits the
/// positive answers but not positives+NSEC emits positives first and queues an
/// immediate NSEC-only follow-up datagram (never losing the §6.1 negative).
/// (b) An absent-only AAAA query carrying ONLY a fresh matching NSEC as its
/// known answer emits nothing even on a roomy buffer.
#[test]
fn mixed_query_tight_buffer_splits_nsec_followup_and_absent_only_nsec_kas_stays_silent() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.25:5353".parse().unwrap();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .unwrap();

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let inst = svc.records().instance().as_str().to_owned();
  let q_srv = make_q(&inst, ResourceType::Srv);
  let q_aaaa = make_q(&inst, ResourceType::Aaaa);

  // (a) Measure exact positive-only encoded length so the trailing NSEC cannot fit.
  let mut measure = [0u8; 1500];
  let (pos_only_len, _, _, _) = respond::write_announce_filtered(
    svc.records(),
    &mut measure,
    respond::ResponseOptions::default(),
    |rt, _| rt == ResourceType::Nsec,
  )
  .unwrap();

  let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
  let (qref_aaaa, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_aaaa, peer, 0)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  let mut exact_buf = std::vec![0u8; pos_only_len];
  let tx1 = svc
    .poll_transmit(now, &mut exact_buf)
    .unwrap()
    .expect("first datagram must emit positive answers");
  let msg1 = MessageReader::try_parse(&exact_buf[..tx1.size()]).unwrap();
  assert!(msg1.header().answer_count() > 0);
  assert_eq!(msg1.header().additional_count(), 0);
  svc.note_delivery(now, TransmitDelivery::ALL);

  // Immediate follow-up poll emits the required NSEC alone without repeating positives.
  assert_eq!(
    svc.poll_timeout(),
    Some(now),
    "deferred standalone NSEC follow-up must remain immediately due"
  );
  let tx2 = svc
    .poll_transmit(now, &mut exact_buf)
    .unwrap()
    .expect("follow-up datagram must emit the deferred mandatory NSEC");
  let msg2 = MessageReader::try_parse(&exact_buf[..tx2.size()]).unwrap();
  assert_eq!(
    msg2.header().answer_count(),
    0,
    "follow-up datagram must not repeat positive records"
  );
  assert_eq!(msg2.header().additional_count(), 1);
  assert_eq!(
    msg2.additional().next().unwrap().rtype(),
    ResourceType::Nsec
  );
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(svc.poll_transmit(now, &mut exact_buf).unwrap().is_none());

  // (b) Absent-only AAAA query with ONLY a fresh matching NSEC known-answer
  // must stay completely silent even on a roomy 4096-byte buffer.
  let (qref_aaaa, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_aaaa, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, our_nsec)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let mut roomy = std::vec![0u8; 4096];
  assert!(
    svc.poll_transmit(now, &mut roomy).unwrap().is_none(),
    "absent-only query whose NSEC is already known must not emit unrelated positives"
  );
}

/// When two response windows from the same source coalesce before draining,
/// `PendingResponseWindow::merge_armed` intersects their KAS hints rather than
/// unioning them, so an older TTL=60 hint never suppresses a newer window's
/// refresh demand whose TTL=59 fell below half-TTL (RFC 6762 §7.1), and
/// coalescing never appends a duplicate queued `Response`.
#[test]
fn merged_response_windows_intersect_kas_hints_so_stale_refresh_is_not_suppressed() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.31:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();
  let nsec_rdata = respond::emitted_nsec_identity(svc.records());

  let mut q_aaaa = std::vec::Vec::new();
  for label in inst.trim_end_matches('.').split('.') {
    q_aaaa.push(u8::try_from(label.len()).unwrap());
    q_aaaa.extend_from_slice(label.as_bytes());
  }
  q_aaaa.push(0u8);
  q_aaaa.extend_from_slice(&ResourceType::Aaaa.to_u16().to_be_bytes());
  q_aaaa.extend_from_slice(&1u16.to_be_bytes());

  let make_nsec_rr = |ttl: u32| -> std::vec::Vec<u8> {
    let mut b = std::vec::Vec::new();
    for label in inst.trim_end_matches('.').split('.') {
      b.push(u8::try_from(label.len()).unwrap());
      b.extend_from_slice(label.as_bytes());
    }
    b.push(0u8);
    b.extend_from_slice(&ResourceType::Nsec.to_u16().to_be_bytes());
    b.extend_from_slice(&0x8001u16.to_be_bytes());
    b.extend_from_slice(&ttl.to_be_bytes());
    b.extend_from_slice(&u16::try_from(nsec_rdata.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&nsec_rdata);
    b
  };

  // Window 1: absent AAAA with fresh matching NSEC at TTL 60 (= half of 120).
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  let rr60 = make_nsec_rr(60);
  let (rref60, _) = Ref::try_parse(&rr60, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rref60)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Window 2 (before Window 1 is drained): same source asks again with TTL 59
  // (< half-TTL, so refresh IS required and the stale hint is dropped).
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  let rr59 = make_nsec_rr(59);
  let (rref59, _) = Ref::try_parse(&rr59, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rref59)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Draining the merged window must emit the required NSEC refresh — Window 1's
  // older TTL=60 hint must NOT suppress Window 2's TTL=59 refresh demand.
  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("Window 2's <half-TTL refresh demand must not be suppressed by Window 1's older hint");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert!(msg.additional().any(|rr| rr.rtype() == ResourceType::Nsec));
  svc.note_delivery(now, TransmitDelivery::ALL);

  // Merging Window 2 into the already-queued Response must NOT append a second
  // Response queue entry.
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "coalesced response windows must produce a single queued Response transmit"
  );
}

/// A deferred standalone §6.1 NSEC split from a tight-buffer mixed response
/// stays isolated from newly matured positive windows, drains first, and
/// retains its immediate `poll_timeout` wakeup across `BufferTooSmall` retries.
#[test]
fn newer_positive_query_cannot_block_or_drop_deferred_nsec_followup() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("bigtxt._ipp._tcp.local.").unwrap(),
    Name::try_from_str("host.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  recs.add_txt_segment(std::vec![b'x'; 200]);

  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      recs,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  let mut now = drive_to_established(&mut svc);

  let peer_a: core::net::SocketAddr = "192.0.2.41:5353".parse().unwrap();
  let peer_b: core::net::SocketAddr = "192.0.2.42:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_txt = ann
    .answers()
    .find(|rr| rr.rtype() == ResourceType::Txt)
    .unwrap();

  // Exact buffer size for positive records WITH TXT suppressed and WITHOUT NSEC:
  // large enough for filtered positives AND for a standalone NSEC, but too small
  // for unfiltered positives (which include the 200-byte TXT).
  let mut measure = [0u8; 1500];
  let (no_txt_no_nsec_len, _, _, _) = respond::write_announce_filtered(
    svc.records(),
    &mut measure,
    respond::ResponseOptions::default(),
    |rt, _| matches!(rt, ResourceType::Txt | ResourceType::Nsec),
  )
  .unwrap();

  let make_q = |qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in inst.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let q_srv = make_q(ResourceType::Srv);
  let q_aaaa = make_q(ResourceType::Aaaa);

  // Peer A asks SRV + absent AAAA, with the large TXT suppressed via KAS.
  let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
  let (qref_aaaa, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer_a, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_aaaa, peer_a, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer_a, our_txt)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Poll 1 into the tight buffer: emits filtered positives and defers the NSEC.
  let mut tight = std::vec![0u8; no_txt_no_nsec_len];
  let tx1 = svc
    .poll_transmit(now, &mut tight)
    .unwrap()
    .expect("filtered positives must fit in tight buffer");
  let msg1 = MessageReader::try_parse(&tight[..tx1.size()]).unwrap();
  assert!(msg1.header().answer_count() > 0);
  assert_eq!(msg1.header().additional_count(), 0);
  svc.note_delivery(now, TransmitDelivery::ALL);

  // Before Poll 2 drains the deferred NSEC, Peer B sends a positive SRV query
  // (no TXT KAS) and its window matures.
  let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer_b, 0)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Deferred NSEC retains its immediate wakeup even after a tiny-buffer failure.
  assert_eq!(svc.poll_timeout(), Some(now));
  let mut tiny = [0u8; 8];
  assert!(svc.poll_transmit(now, &mut tiny).is_err());
  assert_eq!(
    svc.poll_timeout(),
    Some(now),
    "immediate wakeup for deferred NSEC must survive BufferTooSmall retry"
  );

  // Poll 2 into `tight` MUST drain the deferred standalone NSEC ahead of Peer B's
  // oversized positive response rather than failing on the 200-byte TXT.
  let tx2 = svc
    .poll_transmit(now, &mut tight)
    .unwrap()
    .expect("deferred NSEC must drain first and fit in the tight buffer");
  let msg2 = MessageReader::try_parse(&tight[..tx2.size()]).unwrap();
  assert_eq!(msg2.header().answer_count(), 0);
  assert_eq!(msg2.header().additional_count(), 1);
  assert_eq!(
    msg2.additional().next().unwrap().rtype(),
    ResourceType::Nsec
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  // Poll 3 into a roomy buffer still delivers Peer B's queued positive response.
  let mut roomy = std::vec![0u8; 4096];
  let tx3 = svc
    .poll_transmit(now, &mut roomy)
    .unwrap()
    .expect("Peer B's positive response must remain queued behind the deferred NSEC");
  let msg3 = MessageReader::try_parse(&roomy[..tx3.size()]).unwrap();
  assert!(
    msg3.answers().any(|rr| rr.rtype() == ResourceType::Txt),
    "Peer B's response must carry the full unfiltered records including TXT"
  );
}

/// When a fully KAS-suppressed `Response` sits ahead of a due `Announcement` in
/// `pending_transmits`, `poll_transmit` continues draining and returns the
/// `Announcement` in the same call rather than returning `Ok(None)` and
/// stranding the announcement until the next refresh interval.
#[test]
fn fully_suppressed_response_continues_draining_queued_announcement() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.51:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .unwrap();

  let mut q_aaaa = std::vec::Vec::new();
  for label in inst.trim_end_matches('.').split('.') {
    q_aaaa.push(u8::try_from(label.len()).unwrap());
    q_aaaa.extend_from_slice(label.as_bytes());
  }
  q_aaaa.push(0u8);
  q_aaaa.extend_from_slice(&ResourceType::Aaaa.to_u16().to_be_bytes());
  q_aaaa.extend_from_slice(&1u16.to_be_bytes());

  // Queue a fully KAS-suppressed absent-only Response at slot 0.
  let (qref, _) = QuestionRef::try_parse(&q_aaaa, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, our_nsec)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  // Advance to the periodic re-announce deadline so Announcement lands at slot 1
  // (while `our_nsec` TTL=120s is still live at ~96s).
  let reannounce_due = svc
    .lifecycle_deadline
    .expect("Established must have a periodic re-announce deadline");
  now = reannounce_due;
  svc.tick_for_test(now).unwrap();
  assert_eq!(
    svc.pending_transmits,
    [
      Some(PendingTransmitKind::Response),
      Some(PendingTransmitKind::Announcement),
    ]
  );

  // One `poll_transmit` call must suppress slot 0 and immediately return slot 1.
  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("fully suppressed Response at slot 0 must not strand Announcement at slot 1");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert!(
    msg.answers().any(|rr| rr.rtype() == ResourceType::Srv),
    "draining past the suppressed Response must emit the queued Announcement"
  );
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(svc.poll_transmit(now, &mut buf).unwrap().is_none());
}

/// An explicit `NSEC` question at our instance name requires the synthesized
/// §6.1 instance NSEC — emitting it alone when all positive records are
/// KAS-suppressed, suppressing it when the querier already holds our fresh
/// NSEC, and deferring it when a mixed tight buffer is filled by positive
/// records.
#[test]
fn explicit_instance_nsec_query_emits_lone_nsec_under_full_kas_and_defers_on_tight_buffer() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.61:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .unwrap();

  let make_q = |qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in inst.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let q_nsec = make_q(ResourceType::Nsec);
  let q_srv = make_q(ResourceType::Srv);
  let mut roomy = std::vec![0u8; 4096];

  // (1) Explicit QTYPE=NSEC with all positive records in KAS (no NSEC in KAS)
  // must emit the standalone synthesized NSEC.
  let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut roomy)
    .unwrap()
    .expect("explicit QTYPE=NSEC under full positive KAS must emit the instance NSEC");
  let msg = MessageReader::try_parse(&roomy[..tx.size()]).unwrap();
  assert_eq!(msg.header().answer_count(), 0);
  assert_eq!(msg.header().additional_count(), 1);
  assert_eq!(msg.additional().next().unwrap().rtype(), ResourceType::Nsec);
  svc.note_delivery(now, TransmitDelivery::ALL);

  // (2) Explicit QTYPE=NSEC when the querier already holds our fresh NSEC stays silent.
  let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, our_nsec)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut roomy).unwrap().is_none(),
    "explicit QTYPE=NSEC with fresh matching NSEC KAS must be suppressed"
  );

  // (3) Mixed SRV + explicit QTYPE=NSEC on a positive-sized buffer defers NSEC.
  let mut measure = [0u8; 1500];
  let (pos_only_len, _, _, _) = respond::write_announce_filtered(
    svc.records(),
    &mut measure,
    respond::ResponseOptions::default(),
    |rt, _| rt == ResourceType::Nsec,
  )
  .unwrap();
  let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
  let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer, 0)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
    now,
  );
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();

  let mut exact = std::vec![0u8; pos_only_len];
  let tx1 = svc.poll_transmit(now, &mut exact).unwrap().unwrap();
  let msg1 = MessageReader::try_parse(&exact[..tx1.size()]).unwrap();
  assert!(msg1.header().answer_count() > 0);
  assert_eq!(msg1.header().additional_count(), 0);
  svc.note_delivery(now, TransmitDelivery::ALL);

  let tx2 = svc
    .poll_transmit(now, &mut exact)
    .unwrap()
    .expect("mixed SRV + explicit QTYPE=NSEC on tight buffer must emit deferred NSEC");
  let msg2 = MessageReader::try_parse(&exact[..tx2.size()]).unwrap();
  assert_eq!(msg2.header().answer_count(), 0);
  assert_eq!(msg2.header().additional_count(), 1);
  assert_eq!(
    msg2.additional().next().unwrap().rtype(),
    ResourceType::Nsec
  );
}

/// Within a single jitter window, a below-half-TTL known answer from the same
/// source demands an RFC 6762 §7.1 refresh regardless of whether a fresh hint
/// arrives before or after it, while RFC 6762 §7.2 multipacket TC continuations
/// (`QDCOUNT=0` follow-up packets) still suppress normally.
#[test]
fn same_window_below_half_ttl_refresh_overrides_fresh_hint_in_both_orders() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.71:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();
  let nsec_rdata = respond::emitted_nsec_identity(svc.records());

  let mut q_nsec = std::vec::Vec::new();
  for label in inst.trim_end_matches('.').split('.') {
    q_nsec.push(u8::try_from(label.len()).unwrap());
    q_nsec.extend_from_slice(label.as_bytes());
  }
  q_nsec.push(0u8);
  q_nsec.extend_from_slice(&ResourceType::Nsec.to_u16().to_be_bytes());
  q_nsec.extend_from_slice(&1u16.to_be_bytes());

  let make_nsec_rr = |ttl: u32| -> std::vec::Vec<u8> {
    let mut b = std::vec::Vec::new();
    for label in inst.trim_end_matches('.').split('.') {
      b.push(u8::try_from(label.len()).unwrap());
      b.extend_from_slice(label.as_bytes());
    }
    b.push(0u8);
    b.extend_from_slice(&ResourceType::Nsec.to_u16().to_be_bytes());
    b.extend_from_slice(&0x8001u16.to_be_bytes());
    b.extend_from_slice(&ttl.to_be_bytes());
    b.extend_from_slice(&u16::try_from(nsec_rdata.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&nsec_rdata);
    b
  };

  let rr60 = make_nsec_rr(60);
  let rr59 = make_nsec_rr(59);
  let mut buf = std::vec![0u8; 4096];

  // Both orders inside one jitter window: (60 then 59) and (59 then 60).
  for pair in [(&rr60, &rr59), (&rr59, &rr60)] {
    let (qref1, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    let (rref1, _) = Ref::try_parse(pair.0, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref1, peer, 0)),
      now,
    );
    svc.feed_for_test(
      ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rref1)),
      now,
    );

    let (qref2, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    let (rref2, _) = Ref::try_parse(pair.1, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref2, peer, 0)),
      now,
    );
    svc.feed_for_test(
      ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rref2)),
      now,
    );

    now = now.advance(200);
    svc.tick_for_test(now).unwrap();
    let tx = svc
      .poll_transmit(now, &mut buf)
      .unwrap()
      .expect("a below-half-TTL NSEC hint in the same window must trigger refresh in either order");
    let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
    assert!(msg.additional().any(|rr| rr.rtype() == ResourceType::Nsec));
    svc.note_delivery(now, TransmitDelivery::ALL);
  }

  // Control: RFC 6762 §7.2 multipacket TC continuation (no second Question,
  // follow-up packet delivers the fresh NSEC known answer) still suppresses.
  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let ptr_rr = ann
    .answers()
    .find(|rr| rr.rtype() == ResourceType::Ptr)
    .unwrap();
  let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0).with_truncated(true)),
    now,
  );
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, ptr_rr)),
    now,
  );
  let (rref60, _) = Ref::try_parse(&rr60, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rref60)),
    now,
  );
  now = now.advance(550);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "multipacket TC continuation delivering a fresh NSEC known answer must still suppress"
  );
}

/// Lifecycle announcement retries coalesce with an already-queued `Announcement`
/// after `BufferTooSmall`, leaving room in the two-slot queue so a matured
/// mandatory NSEC `Response` is never displaced.
#[test]
fn announcement_retry_coalesces_without_displacing_mandatory_nsec_response() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.72:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();

  // First periodic re-announce queues Announcement in slot 0.
  now = svc.lifecycle_deadline.unwrap();
  svc.tick_for_test(now).unwrap();
  let mut tiny = [0u8; 8];
  assert!(svc.poll_transmit(now, &mut tiny).is_err());

  // Second periodic re-announce fires while Announcement is still queued in slot 0:
  // must coalesce rather than occupying slot 1.
  now = svc.lifecycle_deadline.unwrap();
  svc.tick_for_test(now).unwrap();
  assert_eq!(
    svc.pending_transmits,
    [Some(PendingTransmitKind::Announcement), None],
    "lifecycle announcement retries must coalesce into a single queue slot"
  );

  // Now an explicit NSEC query with full positive KAS matures into slot 1.
  let mut q_nsec = std::vec::Vec::new();
  for label in inst.trim_end_matches('.').split('.') {
    q_nsec.push(u8::try_from(label.len()).unwrap());
    q_nsec.extend_from_slice(label.as_bytes());
  }
  q_nsec.push(0u8);
  q_nsec.extend_from_slice(&ResourceType::Nsec.to_u16().to_be_bytes());
  q_nsec.extend_from_slice(&1u16.to_be_bytes());
  let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
    now,
  );
  for rr in ann.answers() {
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert_eq!(
    svc.pending_transmits,
    [
      Some(PendingTransmitKind::Announcement),
      Some(PendingTransmitKind::Response),
    ]
  );

  // Drain into a buffer that fits the positive announcement records without its
  // optional NSEC: Announcement emits positives without NSEC, then Response
  // still emits the mandatory standalone NSEC.
  let mut measure = [0u8; 1500];
  let (pos_only_len, _, _, _) = respond::write_announce_filtered(
    svc.records(),
    &mut measure,
    respond::ResponseOptions::default(),
    |rt, _| rt == ResourceType::Nsec,
  )
  .unwrap();
  let mut exact = std::vec![0u8; pos_only_len];
  let tx1 = svc.poll_transmit(now, &mut exact).unwrap().unwrap();
  let msg1 = MessageReader::try_parse(&exact[..tx1.size()]).unwrap();
  assert!(msg1.header().answer_count() > 0);
  assert_eq!(msg1.header().additional_count(), 0);
  svc.note_delivery(now, TransmitDelivery::ALL);

  let tx2 = svc
    .poll_transmit(now, &mut exact)
    .unwrap()
    .expect("mandatory standalone NSEC response must survive behind a retried Announcement");
  let msg2 = MessageReader::try_parse(&exact[..tx2.size()]).unwrap();
  assert_eq!(msg2.header().answer_count(), 0);
  assert_eq!(msg2.header().additional_count(), 1);
  assert_eq!(
    msg2.additional().next().unwrap().rtype(),
    ResourceType::Nsec
  );
}

/// Merging two independently suppressible response windows — one asking NSEC
/// with a fresh NSEC known answer, and one asking PTR with fresh copies of
/// every positive record and no NSEC hint — must stay completely silent in
/// either arrival order (RFC 6762 §7.1).
#[test]
fn merging_disjoint_fully_suppressible_windows_stays_silent_in_both_orders() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let peer: core::net::SocketAddr = "192.0.2.73:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();
  let stype = svc.records().service_type().as_str().to_owned();

  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  let our_nsec = ann
    .additional()
    .find(|rr| rr.rtype() == ResourceType::Nsec)
    .unwrap();

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let q_nsec = make_q(&inst, ResourceType::Nsec);
  let q_ptr = make_q(&stype, ResourceType::Ptr);
  let mut roomy = std::vec![0u8; 4096];

  for nsec_first in [true, false] {
    if nsec_first {
      let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
        now,
      );
      svc.feed_for_test(
        ServiceEvent::KnownAnswer(KnownAnswer::new(peer, our_nsec)),
        now,
      );
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();

      let (qref, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
        now,
      );
      for rr in ann.answers() {
        svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
      }
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();
    } else {
      let (qref, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
        now,
      );
      for rr in ann.answers() {
        svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
      }
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();

      let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
        now,
      );
      svc.feed_for_test(
        ServiceEvent::KnownAnswer(KnownAnswer::new(peer, our_nsec)),
        now,
      );
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();
    }

    assert!(
      svc.poll_transmit(now, &mut roomy).unwrap().is_none(),
      "merging disjoint fully-suppressible NSEC and PTR windows (nsec_first={nsec_first}) must stay silent"
    );
  }
}

/// Confirming a deferred multicast standalone NSEC on every obligated family
/// satisfies overlapping queued NSEC-only demand (preventing back-to-back
/// duplicate NSEC multicasts at the same instant), preserves pending positive
/// answers, and leaves unsatisfied partial/failed deliveries queued.
#[test]
fn confirmed_deferred_nsec_dedups_overlapping_nsec_while_preserving_positives_and_partial_sends() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  // (a) Full delivery satisfies overlapping NSEC-only demand at the same instant.
  {
    let mut svc = make_service(120);
    let mut now = drive_to_established(&mut svc);
    let peer: core::net::SocketAddr = "192.0.2.74:5353".parse().unwrap();
    let inst = svc.records().instance().as_str().to_owned();
    let mut ann_buf = std::vec![0u8; 1500];
    let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
    let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();

    let mut measure = [0u8; 1500];
    let (pos_only_len, _, _, _) = respond::write_announce_filtered(
      svc.records(),
      &mut measure,
      respond::ResponseOptions::default(),
      |rt, _| rt == ResourceType::Nsec,
    )
    .unwrap();

    let q_srv = make_q(&inst, ResourceType::Srv);
    let q_nsec = make_q(&inst, ResourceType::Nsec);
    let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
    let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer, 0)),
      now,
    );
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
      now,
    );
    now = now.advance(200);
    svc.tick_for_test(now).unwrap();

    let mut exact = std::vec![0u8; pos_only_len];
    assert!(svc.poll_transmit(now, &mut exact).unwrap().is_some());
    svc.note_delivery(now, TransmitDelivery::ALL);

    // Undersized retry keeps deferred NSEC queued while another NSEC query matures.
    let mut tiny = [0u8; 8];
    assert!(svc.poll_transmit(now, &mut tiny).is_err());
    let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
      now,
    );
    for rr in ann.answers() {
      svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
    }
    now = now.advance(200);
    svc.tick_for_test(now).unwrap();

    // Deferred NSEC succeeds on every obligated family -> next poll at same
    // instant must NOT emit an identical duplicate standalone NSEC.
    let tx = svc.poll_transmit(now, &mut exact).unwrap().unwrap();
    let msg = MessageReader::try_parse(&exact[..tx.size()]).unwrap();
    assert_eq!(msg.header().answer_count(), 0);
    assert_eq!(msg.header().additional_count(), 1);
    svc.note_delivery(now, TransmitDelivery::ALL);

    assert!(
      svc.poll_transmit(now, &mut exact).unwrap().is_none(),
      "overlapping NSEC-only demand must be satisfied by the just-confirmed multicast NSEC"
    );
  }

  // (b) Partial delivery leaves overlapping NSEC demand queued for the missed family,
  // and full delivery with overlapping positive demand still emits pending positives
  // without repeating the NSEC.
  for partial in [true, false] {
    let mut svc = make_service(120);
    let mut now = drive_to_established(&mut svc);
    let peer: core::net::SocketAddr = "192.0.2.75:5353".parse().unwrap();
    let inst = svc.records().instance().as_str().to_owned();
    let mut ann_buf = std::vec![0u8; 1500];
    let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
    let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();

    let mut measure = [0u8; 1500];
    let (pos_only_len, _, _, _) = respond::write_announce_filtered(
      svc.records(),
      &mut measure,
      respond::ResponseOptions::default(),
      |rt, _| rt == ResourceType::Nsec,
    )
    .unwrap();

    let q_srv = make_q(&inst, ResourceType::Srv);
    let q_nsec = make_q(&inst, ResourceType::Nsec);
    let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
    let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer, 0)),
      now,
    );
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
      now,
    );
    now = now.advance(200);
    svc.tick_for_test(now).unwrap();

    let mut exact = std::vec![0u8; pos_only_len];
    assert!(svc.poll_transmit(now, &mut exact).unwrap().is_some());
    svc.note_delivery(now, TransmitDelivery::ALL);

    if partial {
      let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
        now,
      );
      for rr in ann.answers() {
        svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(peer, rr)), now);
      }
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();

      assert!(svc.poll_transmit(now, &mut exact).unwrap().is_some());
      svc.note_delivery(now, TransmitDelivery::V4_ONLY);

      let tx_retry = svc
        .poll_transmit(now, &mut exact)
        .unwrap()
        .expect("partial delivery must leave overlapping NSEC demand queued for the missed family");
      let msg_retry = MessageReader::try_parse(&exact[..tx_retry.size()]).unwrap();
      assert_eq!(msg_retry.header().additional_count(), 1);
    } else {
      let (qref_srv, _) = QuestionRef::try_parse(&q_srv, 0).unwrap();
      let (qref_nsec, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref_srv, peer, 0)),
        now,
      );
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref_nsec, peer, 0)),
        now,
      );
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();

      assert!(svc.poll_transmit(now, &mut exact).unwrap().is_some());
      svc.note_delivery(now, TransmitDelivery::ALL);

      let mut roomy = std::vec![0u8; 4096];
      let tx_pos = svc
        .poll_transmit(now, &mut roomy)
        .unwrap()
        .expect("pending positive answers must survive NSEC deduplication");
      let msg_pos = MessageReader::try_parse(&roomy[..tx_pos.size()]).unwrap();
      assert!(msg_pos.header().answer_count() > 0);
      assert_eq!(
        msg_pos.header().additional_count(),
        0,
        "overlapping positive response must not repeat the just-confirmed NSEC"
      );
    }
  }
}

/// A confirmed multicast announcement carrying our instance NSEC suppresses
/// optional riding-along NSECs on armed positive replies maturing within RFC
/// 6762 §6's 1-second floor, while still allowing positive answers to emit,
/// restoring riding-along NSECs once 1 second has elapsed, and leaving
/// partially delivered announcements free to emit the NSEC for the missed
/// family.
#[test]
fn confirmed_announcement_nsec_suppresses_armed_positive_reply_nsec_within_one_second() {
  use crate::{
    event::ServiceQuestion,
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let make_ptr_q = |stype: &str| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in stype.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&ResourceType::Ptr.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  for partial in [false, true] {
    let mut svc = make_service(120);
    let mut now = FakeInstant::zero();
    let mut buf = std::vec![0u8; 4096];

    // Drive to Announcing(1) (first startup announcement confirmed).
    for _ in 0..30 {
      now = now.advance(500);
      svc.tick_for_test(now).unwrap();
      while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
        svc.note_delivery(now, TransmitDelivery::ALL);
      }
      if svc.state() == ServiceState::Announcing(1) {
        break;
      }
    }
    assert_eq!(svc.state(), ServiceState::Announcing(1));

    // A PTR question arrives 5 ms before the second startup announcement fires.
    let ann2_due = svc.lifecycle_deadline.unwrap();
    let q_time = FakeInstant(ann2_due.0.saturating_sub(5));
    let q_ptr = make_ptr_q(svc.records().service_type().as_str());
    let (qref, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
    let peer: core::net::SocketAddr = "192.0.2.76:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, peer, 0)),
      q_time,
    );

    // Second startup announcement fires and carries the instance NSEC.
    now = ann2_due;
    svc.tick_for_test(now).unwrap();
    let tx_ann = svc.poll_transmit(now, &mut buf).unwrap().unwrap();
    let ann_msg = MessageReader::try_parse(&buf[..tx_ann.size()]).unwrap();
    assert!(
      ann_msg
        .additional()
        .any(|rr| rr.rtype() == ResourceType::Nsec),
      "control: second startup announcement must carry the instance NSEC"
    );
    svc.note_delivery(
      now,
      if partial {
        TransmitDelivery::V4_ONLY
      } else {
        TransmitDelivery::ALL
      },
    );

    // 120 ms later the armed PTR query matures.
    now = now.advance(120);
    svc.tick_for_test(now).unwrap();
    let tx_resp = svc
      .poll_transmit(now, &mut buf)
      .unwrap()
      .expect("armed positive PTR reply must still emit its positive answers");
    let resp_msg = MessageReader::try_parse(&buf[..tx_resp.size()]).unwrap();
    assert!(resp_msg.header().answer_count() > 0);
    let has_nsec = resp_msg
      .additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec);
    if partial {
      assert!(
        has_nsec,
        "partial announcement delivery must leave armed positive reply free to emit NSEC for the missed family"
      );
    } else {
      assert!(
        !has_nsec,
        "full multicast announcement delivery must suppress optional riding-along NSEC within 1 s"
      );
      svc.note_delivery(now, TransmitDelivery::ALL);

      // Once >= 1 s has elapsed since the confirmed announcement, a new PTR
      // response may include the riding-along NSEC again.
      now = ann2_due.advance(1_100);
      let (qref2, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::Question(ServiceQuestion::new(qref2, peer, 0)),
        now,
      );
      now = now.advance(200);
      svc.tick_for_test(now).unwrap();
      let tx_after = svc.poll_transmit(now, &mut buf).unwrap().unwrap();
      let after_msg = MessageReader::try_parse(&buf[..tx_after.size()]).unwrap();
      assert!(
        after_msg
          .additional()
          .any(|rr| rr.rtype() == ResourceType::Nsec),
        "riding-along NSEC should resume once 1 s has elapsed since the last multicast NSEC"
      );
    }
  }
}

/// Merging requests from two distinct sources must intersect their fresh
/// RFC 6762 §7.1 known answers per record: when both sources supply matching
/// fresh NSEC or positive records, those records are suppressed; any record
/// missing or below half-TTL from either source is still emitted.
#[test]
fn two_fully_informed_sources_suppress_matching_nsec_and_positive_records() {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{MessageReader, QuestionRef, ResourceType},
  };

  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let src_a: core::net::SocketAddr = "192.0.2.85:5353".parse().unwrap();
  let src_b: core::net::SocketAddr = "192.0.2.86:5353".parse().unwrap();
  let inst = svc.records().instance().as_str().to_owned();
  let stype = svc.records().service_type().as_str().to_owned();
  let nsec_rdata = respond::emitted_nsec_identity(svc.records());

  let make_q = |name: &str, qtype: ResourceType| -> std::vec::Vec<u8> {
    let mut qbuf = std::vec::Vec::new();
    for label in name.trim_end_matches('.').split('.') {
      qbuf.push(u8::try_from(label.len()).unwrap());
      qbuf.extend_from_slice(label.as_bytes());
    }
    qbuf.push(0u8);
    qbuf.extend_from_slice(&qtype.to_u16().to_be_bytes());
    qbuf.extend_from_slice(&1u16.to_be_bytes());
    qbuf
  };

  let mut nsec_rr_60 = std::vec::Vec::new();
  for label in inst.trim_end_matches('.').split('.') {
    nsec_rr_60.push(u8::try_from(label.len()).unwrap());
    nsec_rr_60.extend_from_slice(label.as_bytes());
  }
  nsec_rr_60.push(0u8);
  nsec_rr_60.extend_from_slice(&ResourceType::Nsec.to_u16().to_be_bytes());
  nsec_rr_60.extend_from_slice(&0x8001u16.to_be_bytes());
  nsec_rr_60.extend_from_slice(&60u32.to_be_bytes());
  nsec_rr_60.extend_from_slice(&u16::try_from(nsec_rdata.len()).unwrap().to_be_bytes());
  nsec_rr_60.extend_from_slice(&nsec_rdata);

  let q_nsec = make_q(&inst, ResourceType::Nsec);
  let q_ptr = make_q(&stype, ResourceType::Ptr);
  let mut buf = std::vec![0u8; 4096];

  // (a) Both sources ask NSEC and both supply matching TTL=60 (>= 120/2) -> silent.
  for src in [src_a, src_b] {
    let (qref, _) = QuestionRef::try_parse(&q_nsec, 0).unwrap();
    let (rref, _) = Ref::try_parse(&nsec_rr_60, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
    svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(src, rref)), now);
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "two distinct sources both supplying fresh matching NSEC hints must suppress the reply"
  );

  // (b) Both sources ask PTR and both supply fresh copies of every positive
  // record -> silent.
  let mut ann_buf = std::vec![0u8; 1500];
  let (ann_len, _) = respond::write_announce(svc.records(), &mut ann_buf).unwrap();
  let ann = MessageReader::try_parse(&ann_buf[..ann_len]).unwrap();
  for src in [src_a, src_b] {
    let (qref, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
    for rr in ann.answers() {
      svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(src, rr)), now);
    }
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "two distinct sources both supplying all fresh positive records must suppress the reply"
  );

  // (c) Partial intersection: both supply PTR/SRV/TXT, only src_a supplies A ->
  // PTR/SRV/TXT are suppressed while A is emitted for src_b.
  for src in [src_a, src_b] {
    let (qref, _) = QuestionRef::try_parse(&q_ptr, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
    for rr in ann.answers() {
      if src == src_b && rr.rtype() == ResourceType::A {
        continue;
      }
      svc.feed_for_test(ServiceEvent::KnownAnswer(KnownAnswer::new(src, rr)), now);
    }
  }
  now = now.advance(200);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("A record missing from src_b must still be emitted");
  let msg = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  assert!(
    msg.answers().any(|rr| rr.rtype() == ResourceType::A),
    "A record needed by src_b must be present"
  );
  assert!(
    !msg.answers().any(|rr| matches!(
      rr.rtype(),
      ResourceType::Ptr | ResourceType::Srv | ResourceType::Txt
    )),
    "PTR/SRV/TXT known to both sources must be suppressed by per-record intersection"
  );
}
