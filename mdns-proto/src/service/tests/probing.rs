use super::super::*;
use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

// ── same-tick response + lifecycle both fire ──────────────────

/// When both response_deadline and lifecycle_deadline are due at the same
/// `now`, a single call to handle_timeout MUST advance lifecycle state AND
/// queue BOTH transmits (Announcement in slot 0, Response in slot 1).
///
/// Previously, handle_timeout returned early after firing response_deadline,
/// leaving lifecycle_deadline unfired until the next call. This extends this:
/// the two-slot queue now preserves both transmits instead of dropping one.
#[test]
fn same_tick_response_and_lifecycle_both_fire() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);

  // Drive to Announcing(0).
  let mut now = FakeInstant::zero();
  let mut buf4096 = std::vec![0u8; 4096];
  loop {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(0)) {
      break;
    }
    assert!(now.0 < 10_000, "should reach Announcing(0) within 10 s");
  }
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  } // drain any pending

  // Record the lifecycle_deadline (the next announce deadline).
  let announce_dl = svc
    .lifecycle_deadline
    .expect("lifecycle_deadline must be set");

  // Inject a Question with response_deadline set to the SAME instant as the
  // announce lifecycle_deadline. We do this by scheduling the question at
  // announce_dl minus 20ms (minimum jitter), so the response_deadline will
  // be at or before announce_dl. Then advance to exactly announce_dl.
  //
  // For simplicity we directly inject the question at a time such that the
  // jitter puts response_deadline at or before announce_dl.
  // We use a deterministic seed (0), so the jitter offset is deterministic.
  // Instead, we force the scenario by setting response_deadline directly.
  {
    // Inject the question to generate a response_deadline via normal path.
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
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
  };

  // Force both deadlines to the SAME instant (announce_dl) so we can
  // assert the double-drain invariant deterministically.
  svc.response_deadline = Some(announce_dl);

  // Verify setup: both deadlines at announce_dl.
  assert_eq!(svc.lifecycle_deadline, Some(announce_dl));
  assert_eq!(svc.response_deadline, Some(announce_dl));
  let state_before = svc.state();

  // Fire handle_timeout at announce_dl (both deadlines due simultaneously).
  svc.tick_for_test(announce_dl).unwrap();

  // invariant: BOTH transmits must be queued — the two-slot
  // queue holds both the lifecycle (Announcement) and the response (Response).
  // Lifecycle is pushed first (slot 0), then Response (slot 1).
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "lifecycle Announcement must be in slot 0 when both deadlines fire at same tick"
  );
  assert_eq!(
    svc.pending_transmits[1],
    Some(PendingTransmitKind::Response),
    "Response must be in slot 1 when both deadlines fire at same tick"
  );

  // invariant 2 (updated): the lifecycle deadline fired
  // and was NOT dropped — its Announcement is queued (asserted above). The
  // phase now advances on CONFIRMED delivery rather than in handle_timeout, so
  // drain + confirm the queued transmits and verify the phase progressed
  // (Announcing(0) -> Announcing(1)).
  while let Ok(Some(_)) = svc.poll_transmit(announce_dl, &mut buf4096) {
    svc.note_delivery(announce_dl, TransmitDelivery::ALL);
  }
  assert!(
    !matches!(svc.state(), ServiceState::Announcing(0)),
    "lifecycle must advance once the same-tick announcement is confirmed; \
       got {:?} (expected Announcing(1) or Established)",
    svc.state()
  );
  // The response_deadline must be cleared.
  assert!(
    svc.response_deadline.is_none(),
    "response_deadline must be cleared after firing"
  );
  // lifecycle_deadline must have been rescheduled (next announce or re-announce).
  assert!(
    svc.lifecycle_deadline != Some(announce_dl),
    "lifecycle_deadline must be rescheduled after firing"
  );

  let _ = state_before; // informational
}

// ── same-tick response does not drop the lifecycle announcement ─

/// When both response_deadline and lifecycle_deadline (an Announcement) fire
/// at the same `now`, poll_transmit must produce TWO transmits — one
/// Announcement and one Response — rather than dropping the Announcement.
///
/// Previously the single `pending_transmit: Option` field was overwritten
/// by Response, so the Announcement was silently lost and the lifecycle
/// state had already advanced (e.g. Announcing(0)→Announcing(1)) as if the
/// announcement had been sent.
#[test]
fn same_tick_both_transmits_are_queued_and_drained() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);
  let mut buf4096 = std::vec![0u8; 4096];

  // Drive to Announcing(0).
  let mut now = FakeInstant::zero();
  loop {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(0)) {
      break;
    }
    assert!(now.0 < 10_000, "should reach Announcing(0) within 10 s");
  }
  if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
    svc.note_delivery(now, TransmitDelivery::ALL);
  } // drain any pending

  // Record the first-announce lifecycle_deadline.
  let announce_dl = svc
    .lifecycle_deadline
    .expect("lifecycle_deadline must be set in Announcing(0)");

  // Inject a Question and force both deadlines to the same instant.
  {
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
    svc.feed_for_test(
      ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
      now,
    );
  }
  svc.response_deadline = Some(announce_dl); // align with lifecycle

  // Fire handle_timeout with both deadlines at the same instant.
  svc.tick_for_test(announce_dl).unwrap();

  // both slots must be occupied — slot 0 = Announcement, slot 1 = Response.
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "slot 0 must be Announcement when lifecycle fires"
  );
  assert_eq!(
    svc.pending_transmits[1],
    Some(PendingTransmitKind::Response),
    "slot 1 must be Response when response also fires"
  );

  // poll_transmit drains slot 0 first.
  let t1 = svc.poll_transmit(announce_dl, &mut buf4096).unwrap();
  assert!(
    t1.is_some(),
    "first poll_transmit must return Some (Announcement)"
  );
  // the single commit token requires a note_transmit_outcome between
  // polls — the driver confirms after each send, so it still drains both queued
  // transmits across the confirm boundary.
  svc.note_delivery(announce_dl, TransmitDelivery::ALL);

  // After draining slot 0 the tail compacts down (FIFO).  The
  // Response that was in slot 1 is now in slot 0, slot 1 is empty.  Either
  // representation is acceptable, but the queue must still contain the
  // Response.
  assert!(
    svc
      .pending_transmits
      .contains(&Some(PendingTransmitKind::Response)),
    "Response must persist after draining the Announcement"
  );

  // poll_transmit drains slot 1.
  let t2 = svc.poll_transmit(announce_dl, &mut buf4096).unwrap();
  assert!(
    t2.is_some(),
    "second poll_transmit must return Some (Response)"
  );
  svc.note_delivery(announce_dl, TransmitDelivery::ALL);

  // Queue is now empty.
  let t3 = svc.poll_transmit(announce_dl, &mut buf4096).unwrap();
  assert!(
    t3.is_none(),
    "third poll_transmit must return None (queue empty)"
  );
}

/// An established peer defending with BYTE-IDENTICAL records must not cost a
/// probing responder its name — in initial probing or in a §9 re-probe.
///
/// This is the defect this whole PR opened on, in the one arm that still had
/// it. RFC 6762 §9: "resource records with identical rdata are never considered
/// inconsistent, even if they originate from different hosts. This is to permit
/// use of proxies and other fault-tolerance mechanisms that may cause more than
/// one responder to be capable of issuing identical answers on the network."
/// §8.2.1 says it for the probing path: identical sets are "sometimes done for
/// fault tolerance, and there is, in fact, no conflict."
///
/// The endpoint routes a `ProbeConflict` for EVERY same-name SRV/TXT response,
/// so the identical case reaches this arm and used to set `probe_defeated` from
/// origin and `probe_on_wire` alone — never asking whether the rdata differed.
/// Two appliances configured to advertise one service redundantly would take
/// turns renaming each other away, which is exactly the deployment §9 names.
///
/// Both rows are covered because they take different paths to the same arm:
/// initial probing (row B) and a §9 re-probe holding the previous generation's
/// goodbye ownership (row B′).
#[test]
fn an_identical_defending_response_never_costs_a_probing_service_its_name() {
  // `make_service` proposes SRV(priority 0, weight 0, port 631, host.local.)
  // and an empty TXT — so these are byte-identical to ours.
  let identical = |buf: &mut std::vec::Vec<u8>, srv: bool| {
    if srv {
      make_srv_record_ref(
        buf,
        "myprinter._ipp._tcp.local.",
        120,
        0,
        0,
        631,
        "host.local.",
      );
    } else {
      make_txt_record_ref(buf, "myprinter._ipp._tcp.local.", 120, &[]);
    }
  };
  let peer: core::net::SocketAddr = "192.168.1.31:5353".parse().unwrap();

  // ── Row B: initial probing, first probe already on the wire ──────────────
  {
    let mut svc = make_service(120);
    let t0 = probe_once(&mut svc, FakeInstant::zero());
    let original = svc.name().as_str().to_owned();
    for srv in [false, true] {
      let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
      identical(&mut buf, srv);
      let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::ProbeConflict(ProbeConflict::new(
          peer,
          rec,
          dg(1),
          ConflictHistory::Unmatched,
          ConflictRole::Instance,
        )),
        t0,
      );
    }
    assert!(
      !svc.probe_defeated,
      "row B: a defending response carrying OUR OWN rdata is not a conflict, so \
       it must not latch a §8.1 deferral"
    );
    svc.tick_for_test(t0.advance(500)).unwrap();
    assert_eq!(
      svc.name().as_str(),
      original,
      "row B: two responders advertising identical records is the fault-tolerance \
       case §9 exists to permit — neither may rename the other away"
    );
  }

  // ── Row B′: §9 re-probe, previous generation's goodbye still latched ─────
  {
    let mut svc = make_service(120);
    let established_at = drive_to_established(&mut svc);
    while svc.poll().is_some() {}
    // A DIFFERING response reverts us (that part is a real §9 conflict).
    deliver_losing_srv_conflict(
      &mut svc,
      established_at,
      ConflictOrigin::AuthoritativeResponse,
    );
    assert_eq!(
      svc.state(),
      ServiceState::Init,
      "precondition: §9 reverted us"
    );
    assert!(
      svc.goodbye.any_instance(),
      "precondition: the previous generation's ownership is still latched"
    );
    let now = probe_once(&mut svc, established_at);
    let original = svc.name().as_str().to_owned();

    for srv in [false, true] {
      let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
      identical(&mut buf, srv);
      let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::ProbeConflict(ProbeConflict::new(
          peer,
          rec,
          dg(1),
          ConflictHistory::Unmatched,
          ConflictRole::Instance,
        )),
        now,
      );
    }
    assert!(
      !svc.probe_defeated,
      "row B′: the rule is a property of the RECORDS, so a re-probe screens \
       identical rdata exactly as initial probing does"
    );
    svc.tick_for_test(now.advance(500)).unwrap();
    assert_eq!(
      svc.name().as_str(),
      original,
      "row B′: and the re-probe keeps the name it is re-verifying"
    );
  }
}

/// RFC 6762 §8.1 keeps the conflict window open for 250 ms PAST the third probe:
/// the deferral rule runs "from the time the first probe packet is sent until
/// 250 ms after the third probe", and announcing is permitted only "If, by
/// 250 ms after the third probe, no conflicting Multicast DNS responses have
/// been received".
///
/// `FIRST_ANNOUNCE_DELAY` is zero, so before the settling state the third
/// probe's confirm flipped straight to `Announcing` and that window did not
/// exist. A peer's tentative probe arriving in it hit the established-state
/// "defend, don't revert" return, and a conflicting response was misrouted
/// through §9 — so two contenders whose third probes are a few ms apart could
/// both announce.
#[test]
fn the_section81_window_stays_open_250ms_past_the_third_probe() {
  for (origin, what) in [
    (ConflictOrigin::TentativeProbe, "a simultaneous prober"),
    (ConflictOrigin::AuthoritativeResponse, "an existing owner"),
  ] {
    let mut svc = make_service(120);
    let mut now = drive_to_probing_zero(&mut svc);
    // Three probes on the wire, each confirmed — §8.1's sequence is complete.
    for _ in 0..3 {
      let at = emit_probe(&mut svc, now);
      svc.note_delivery(at, TransmitDelivery::ALL);
      now = at;
    }
    assert!(
      matches!(svc.state(), ServiceState::Probing(3)),
      "{what}: the third probe is confirmed, and §8.1 keeps probing active for \
       250 ms more; got {:?}",
      svc.state()
    );
    let original = svc.name().as_str().to_owned();

    // 1 ms into the window — inside it by any reading.
    let inside = now.advance(1);
    let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
    make_srv_record_ref(
      &mut buf,
      "myprinter._ipp._tcp.local.",
      120,
      0,
      0,
      9999,
      "host.local.",
    );
    let peer: core::net::SocketAddr = "192.168.1.77:5353".parse().unwrap();
    // The origin is now carried by the EVENT: §8.2's input is a peer's whole
    // Authority Section, §8.1's is a response's record.
    let proposal = proposal_bytes(
      "myprinter._ipp._tcp.local.",
      &[Rec::Srv {
        port: 9999,
        target: "host.local.",
      }],
    );
    match origin {
      ConflictOrigin::TentativeProbe => svc.feed_for_test(
        ServiceEvent::ProbeProposal(probe_proposal(&proposal, peer, dg(1))),
        inside,
      ),
      ConflictOrigin::AuthoritativeResponse => {
        let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
        svc.feed_for_test(
          ServiceEvent::ProbeConflict(ProbeConflict::new(
            peer,
            rec,
            dg(1),
            ConflictHistory::Unmatched,
            ConflictRole::Instance,
          )),
          inside,
        );
      }
    }
    assert!(
      svc.tiebreak_lost || svc.probe_defeated,
      "{what}: a conflict inside §8.1's window must be resolved by §8.2/§8.1, \
       not by the post-establishment rules"
    );

    let spent = inside.advance(500);
    svc.tick_for_test(spent).unwrap();
    // The two origins part company HERE, and that contrast is the point of
    // running both. INVERTED for the §8.2 half only: the old claim was "a §8.2
    // loss renames", and the admitted outcome now is that a §8.2 loss KEEPS the
    // name and re-probes it after one second — RFC 6762 §8.2: "it defers to the
    // winning host by waiting one second, and then begins probing for this
    // record again." Only a §8.1 loss to a host that already OWNS the name
    // renames, and the §8.1 half below still asserts exactly that.
    //
    // What the fixture pins is untouched: both origins are still resolved INSIDE
    // §8.1's 250 ms window rather than by the post-establishment rules, and each
    // is resolved by its own rule.
    match origin {
      ConflictOrigin::TentativeProbe => assert_tiebreak_deferred(
        &mut svc,
        &original,
        spent,
        &std::format!(
          "{what}: losing to a simultaneous prober inside the window defers for \
           one second and keeps the name, exactly as it would one millisecond \
           earlier"
        ),
      ),
      ConflictOrigin::AuthoritativeResponse => assert_ne!(
        svc.name().as_str(),
        original,
        "{what}: a conflicting RESPONSE inside the window is §8.1's \"the \
         probing host MUST defer to the existing host, and SHOULD choose new \
         names\" — the peer already HOLDS this name, so it costs us the name, \
         exactly as it would one millisecond earlier"
      ),
    }
  }
}

// ── poll_transmit does not lose pending on buffer-too-small ───

/// When `poll_transmit` is called with a buffer that is too small to encode
/// the datagram, it must return an error WITHOUT removing the pending kind
/// from the queue.  A subsequent call with a large-enough buffer must succeed
/// and produce the expected transmit.
///
/// Previously, `pop_pending()` was called before encoding, so a failed
/// encode silently discarded the kind — required probes/announcements were
/// permanently lost and the lifecycle state had already advanced.
#[test]
fn poll_transmit_does_not_lose_pending_on_buffer_too_small() {
  let mut svc = make_service(120);
  let mut buf4096 = std::vec![0u8; 4096];

  // Drive forward until at least one probe is pending.
  // With seed=0 and 500 ms steps, the service passes Init→Probing very quickly.
  let mut now = FakeInstant::zero();
  let mut probe_pending = false;
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if svc
      .pending_transmits
      .contains(&Some(PendingTransmitKind::Probe))
    {
      probe_pending = true;
      break;
    }
    // Drain to avoid blocking state machine, but check before draining.
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf4096) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
  }
  assert!(
    probe_pending,
    "a Probe transmit must be pending before the test can proceed"
  );

  // Attempt to encode into a tiny buffer — this must fail.
  let mut small_buf = [0u8; 4];
  let r = svc.poll_transmit(now, &mut small_buf);
  assert!(
    r.is_err(),
    "poll_transmit with a 4-byte buffer must return an error; got {:?}",
    r
  );

  // The kind must still be in the queue — the failed encode must not have
  // consumed it.
  assert!(
    svc
      .pending_transmits
      .contains(&Some(PendingTransmitKind::Probe)),
    "Probe must still be in pending_transmits after failed encode"
  );

  // Retry with a large buffer — must succeed and return Some.
  let mut big_buf = std::vec![0u8; 1500];
  let tx = svc.poll_transmit(now, &mut big_buf).unwrap();
  assert!(
    tx.is_some(),
    "retry with large buffer must produce a transmit"
  );

  // After a successful encode the kind must have been consumed.
  assert!(
    !svc
      .pending_transmits
      .contains(&Some(PendingTransmitKind::Probe)),
    "Probe must be removed from queue after successful encode"
  );
}

// ── pending_transmits is FIFO after pop + push interleavings ──

/// `pending_transmits` is a 2-slot FIFO.  After popping the head, a
/// subsequent push must land BEHIND any item still queued — never overtake
/// it.  Previously, `pop_pending` cleared whichever slot held the head
/// (leaving a hole at index 0) and `push_pending` re-filled that hole with
/// a NEWER item, so the older item parked in slot 1 was effectively bumped
/// to second place.
#[test]
fn pending_transmits_is_fifo_after_pop_and_push() {
  let mut svc = make_service(120);

  // Seed the queue with two items.  Use the internal helpers directly so
  // the test exercises the pure FIFO mechanics independent of the
  // lifecycle state machine.
  svc.push_pending(PendingTransmitKind::Probe);
  svc.push_pending(PendingTransmitKind::Announcement);
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Probe),
    "first push lands in slot 0"
  );
  assert_eq!(
    svc.pending_transmits[1],
    Some(PendingTransmitKind::Announcement),
    "second push lands in slot 1"
  );

  // Pop the head.  The tail must compact down so the next push lands
  // BEHIND the remaining Announcement, not in front of it.
  let head = svc.pop_pending();
  assert_eq!(
    head,
    Some(PendingTransmitKind::Probe),
    "pop must return the oldest item (Probe)"
  );
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "after pop, tail (Announcement) must compact into slot 0"
  );
  assert_eq!(
    svc.pending_transmits[1], None,
    "slot 1 must be empty after compaction"
  );

  // Push a new item.  It must land AFTER the still-queued Announcement.
  svc.push_pending(PendingTransmitKind::Response);
  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "existing Announcement keeps its head position"
  );
  assert_eq!(
    svc.pending_transmits[1],
    Some(PendingTransmitKind::Response),
    "newer Response must queue BEHIND Announcement"
  );

  // Drain in FIFO order: Announcement first, then Response.
  assert_eq!(
    svc.pop_pending(),
    Some(PendingTransmitKind::Announcement),
    "FIFO order: Announcement before Response"
  );
  assert_eq!(
    svc.pop_pending(),
    Some(PendingTransmitKind::Response),
    "FIFO order: Response last"
  );
  assert_eq!(svc.pop_pending(), None, "queue must be empty after drain");
}

#[test]
fn subtype_ptr_advertised_in_response() {
  // §7.1: a registered subtype is advertised as a shared PTR
  // (`_printer._sub._ipp._tcp.local.` → instance) in responses at positive TTL.
  // The TTL=0 withdrawal of the subtype PTR on unregister is covered at the
  // endpoint level by `poll_withdrawal_emits_ttl0_and_retains_sibling_host_addr`.
  use crate::wire::{MessageReader, ResourceType};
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

  // A question response carries the subtype PTR at positive TTL.
  inject_question_to_set_response_deadline(&mut svc, now);
  let now2 = now.advance(200);
  svc.tick_for_test(now2).unwrap();
  let mut buf = std::vec![0u8; 4096];
  let tx = svc
    .poll_transmit(now2, &mut buf)
    .unwrap()
    .expect("a response must be emitted");
  let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
  let saw_subtype = reader.answers().any(|rec| {
    rec.rtype() == ResourceType::Ptr
      && crate::endpoint::names_match(&sub, &rec.name())
      && rec.ttl() > 0
  });
  assert!(
    saw_subtype,
    "a response must include the subtype PTR at positive TTL"
  );
  svc.note_delivery(now2, TransmitDelivery::ALL);
}

#[test]
fn service_handle_and_canonical_record_accessors() {
  let svc = make_service(120);
  let _ = svc.handle();
  // our_canonical_records_for covers the SRV, TXT, and fallback arms.
  let _ = svc.our_canonical_records_for(crate::wire::ResourceType::Srv);
  let _ = svc.our_canonical_records_for(crate::wire::ResourceType::Txt);
  assert!(
    svc
      .our_canonical_records_for(crate::wire::ResourceType::A)
      .is_empty(),
    "a type this service does not emit at its instance name has no form that \
     could be ours"
  );
}

#[test]
fn poll_transmit_question_response_surfaces_buffer_too_small() {
  let mut svc = make_service(120);
  let now0 = drive_to_established(&mut svc);
  inject_question_to_set_response_deadline(&mut svc, now0);
  // Fire the jittered response deadline, then poll it with a header-only buffer.
  let mut tiny = std::vec![0u8; 12];
  let mut now = now0;
  for _ in 0..10 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Err(TransmitError::BufferTooSmall(_)) = svc.poll_transmit(now, &mut tiny) {
      return;
    }
  }
  panic!("expected the question response to surface BufferTooSmall on a header-only buffer");
}

#[test]
fn partial_probe_re_arms_the_same_probe_and_latches_nothing() {
  // A probe is a QUESTION (RFC 6762 §8.1): it advertises no records, so a partial
  // probe latches no ownership. And a link that never saw the probe has not been
  // asked, so the sequence must not advance — advancing here is precisely the
  // §8.1 violation the `used > 0` driver policy produces.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  // Reach Probing(1) with one fully-delivered probe, so a failure to advance is
  // distinguishable from never having started.
  'reach: for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
      if matches!(svc.state(), ServiceState::Probing(1)) {
        break 'reach;
      }
    }
  }
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "expected Probing(1); got {:?}",
    svc.state()
  );

  // Within the core's patience bound every partial round re-arms the SAME probe
  // index. (The bound's own escape is asserted separately.)
  for _ in 0..MAX_PARTIAL_ROUNDS {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    assert!(svc.poll_transmit(now, &mut buf).unwrap().is_some());
    svc.note_delivery(now, TransmitDelivery::V4_ONLY);
    assert!(
      matches!(svc.state(), ServiceState::Probing(1)),
      "a partially-delivered probe must NOT advance the §8.1 sequence; got {:?}",
      svc.state()
    );
  }
  assert!(
    !svc.advertises_instance() && !svc.advertises_host(),
    "a probe advertises nothing, so no delivery outcome may latch ownership"
  );
  assert!(
    !svc.has_fully_announced().get(),
    "probing is not announcing"
  );

  // Lossless recovery: the very next fully-delivered probe resumes at index 1.
  now = now.advance(500);
  svc.tick_for_test(now).unwrap();
  assert!(svc.poll_transmit(now, &mut buf).unwrap().is_some());
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Probing(2)),
    "recovery resumes the probe sequence where it stood; got {:?}",
    svc.state()
  );
}

/// RFC 6762 §8.1 spaces probes 250 ms apart, and the random 0–250 ms wait it
/// prescribes is the delay before the FIRST probe of a sequence — not a spacing
/// any later transmission may borrow.
///
/// A partially-delivered probe 0 is re-armed LOSSLESSLY: the same probe index
/// goes back on the wire, which is a second transmission of the same question and
/// owes the full inter-probe interval. Scheduling that re-arm with the initial
/// random wait puts it as little as 0 ms after the copy a family already carried.
/// A driver-side per-family wire gate would defer such a send, so the wire stays
/// legal — which is exactly why the defect has to be asserted here, on the
/// schedule, rather than left for the driver to absorb.
#[test]
fn a_partially_delivered_probe_zero_re_arms_a_full_probe_interval_later() {
  let mut svc = make_service(120);
  let now = drive_to_probing_zero(&mut svc);

  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Probing(0)),
    "a partial probe holds the sequence at probe 0; got {:?}",
    svc.state()
  );
  let re_armed = svc
    .lifecycle_deadline
    .expect("a partially-delivered probe always re-arms");
  let gap = crate::Instant::checked_duration_since(re_armed, at)
    .expect("the re-arm is at or after the confirm");
  assert!(
    gap >= schedule::rfc::PROBE_INTERVAL,
    "probe 0 already reached a wire, so its retry owes §8.1's full 250 ms \
     inter-probe interval; re-armed only {gap:?} later"
  );

  // The retry must not be pushed OUT either — §8.1's sequence is 250 ms, and a
  // longer gap would stretch a three-probe claim past the interval the RFC names.
  assert_eq!(
    gap,
    schedule::rfc::PROBE_INTERVAL,
    "…and exactly that interval: probes are exempt from §6's one-second rule and \
     take no rung on the §8.3 ladder"
  );
}

/// The FIRST probe of a sequence keeps §8.1's random 0–250 ms wait: it is a
/// dispersion measure for hosts booting together, and nothing has been asked yet
/// for the interval to space this one from.
#[test]
fn the_first_probe_of_a_sequence_keeps_the_random_initial_wait() {
  let mut svc = make_service(120);
  // `Init → Probing(0)` schedules the first-ever probe. Nothing has reached a
  // wire, so the deadline is drawn from the initial-wait range, not the interval.
  let mut now = FakeInstant::zero();
  now = now.advance(300);
  svc.tick_for_test(now).unwrap();
  let armed = svc
    .lifecycle_deadline
    .expect("Init always schedules a probe deadline");
  let gap =
    crate::Instant::checked_duration_since(armed, now).expect("the schedule is at or after now");
  assert!(
    gap <= Duration::from_millis(u64::from(schedule::rfc::INITIAL_PROBE_WAIT_MAX_MS)),
    "the first probe waits at most §8.1's 250 ms initial dispersion, not a fixed \
     interval; got {gap:?}"
  );
}

/// A link that is obligated but never accepts would pin the §8.1 sequence
/// forever, because a partial probe re-arms losslessly and advances nothing. The
/// core bounds its own patience: `MAX_PARTIAL_ROUNDS` partials are held honestly
/// and the next is EXCUSED, advancing the sequence from exactly where it stood.
///
/// Round-precise, because both edges matter — advancing one round early would be
/// the §8.1 violation ("it MUST send a Multicast DNS query … to see if any of
/// them are already in use") the confirm contract exists to remove, and never
/// advancing is the pin.
#[test]
fn the_partial_bound_excuses_the_probe_instead_of_pinning_the_sequence() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  for round in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    assert!(
      matches!(svc.state(), ServiceState::Probing(0)),
      "round {round} is within the bound, so the §8.1 sequence must not advance; \
       got {:?}",
      svc.state()
    );
    assert_eq!(
      svc.partial_rounds[V6].missed,
      round + 1,
      "each honest partial round spends exactly one unit of the MISSING family's \
       patience"
    );
    assert_eq!(
      svc.partial_rounds[V4].missed, 0,
      "…and none of the family that carried it"
    );
    now = svc
      .lifecycle_deadline
      .expect("a partial probe always re-arms");
  }

  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "the bound must excuse the link that keeps missing rather than pin the \
     sequence; got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.partial_rounds[V6].missed, 0,
    "the excusal restarts the patience budget — the write-off is per-confirm, \
     never sticky"
  );
  assert!(
    svc.partial_rounds[V6].stalled,
    "…but the core has STOPPED WAITING for that family until it delivers, so it \
     no longer drives the refresh schedule: refunding that too would put its \
     frozen anchor straight back in charge of the deadline"
  );
  assert!(
    svc.partial_rounds[V4].in_good_standing(),
    "the family that carried every round is untouched"
  );
  assert!(
    !svc.advertises_instance() && !svc.advertises_host(),
    "a probe advertises nothing, so no outcome — excused or not — may latch \
     ownership"
  );
  assert!(
    !svc.has_fully_announced().get(),
    "probing is not announcing"
  );
}

/// `NoneDelivered` must LEAVE the patience budget alone rather than reset it. A
/// reset would make an alternating partial/failed pattern evade the bound
/// forever — the very pin the bound exists to break.
#[test]
fn a_wholly_failed_round_does_not_reset_the_partial_bound() {
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  for round in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = svc.lifecycle_deadline.expect("re-armed");

    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::NONE);
    assert_eq!(
      svc.partial_rounds[V6].missed,
      round + 1,
      "a round that reached no wire met no obligation, so it may neither spend \
       nor refund the budget"
    );
    now = svc.lifecycle_deadline.expect("re-armed");
    assert!(
      matches!(svc.state(), ServiceState::Announcing(0)),
      "neither round may advance the phase; got {:?}",
      svc.state()
    );
  }

  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "the bound must still fire through an alternating partial/failed pattern; \
     got {:?}",
    svc.state()
  );
}

/// Amendment 1: a family with NO socket must be excluded from the refresh
/// schedule, not read as infinitely stale.
///
/// A v4-only host is the common deployment. Its v6 anchor is `None` forever, so a
/// naive "schedule on the minimum last-delivery across families" makes every
/// confirm overdue and re-arms it at RFC 6762 §8.3's one-second floor for the life
/// of the process — flooding the one link the host actually has, at 96× the
/// intended rate for a 120 s TTL.
#[test]
fn a_single_stack_host_keeps_the_plain_periodic_cadence() {
  const TTL_SECS: u32 = 120;
  let v4_only = TransmitDelivery::new(FamilyDelivery::Delivered, FamilyDelivery::Unobligated);
  let mut svc = make_service(TTL_SECS);
  let mut now = drive_to_established_with(&mut svc, v4_only);

  assert!(
    svc.last_delivered[V6].is_none(),
    "a family with no socket is never anchored, so it cannot be stale"
  );
  assert!(
    svc.has_fully_announced().get(),
    "every obligated family heard the announcement, so this IS a full delivery — \
     an absent family must not hold the reclaim-cancel gate shut"
  );

  for round in 0..6 {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, v4_only);
    let next = svc
      .lifecycle_deadline
      .expect("Established re-arms periodically");
    assert_eq!(
      next.0 - at.0,
      96_000,
      "round {round}: a v4-only host must re-announce on the plain 0.8·TTL \
       cadence, not at the §8.3 one-second floor"
    );
    now = next;
  }
}

/// A round no family accepted has no acceptance to anchor, so the re-arm is
/// spaced from the driver's own instant — the core reads no clock and cannot
/// supply one itself.
#[test]
fn a_round_that_reached_no_wire_anchors_at_the_drivers_own_instant() {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  draw_first_probe(&mut svc, &mut buf);

  let attempted = FakeInstant(3_000);
  let _ = svc.note_transmit_outcome(
    attempted,
    FamilyAttempt::Refused { permanent: false },
    FamilyAttempt::GateShut,
  );
  assert_eq!(
    svc.state(),
    ServiceState::Probing(0),
    "an all-miss round advances no phase"
  );
  assert_eq!(
    svc.poll_timeout(),
    Some(probe_deadline_probe_1(attempted)),
    "the retry is spaced from the attempt, not from the encode"
  );
}

/// The other half of §8.2's scope, and the half nothing checked. Admission is
/// OWNER NAME **and CLASS**; a probe surfaced the class conjunct as unasserted.
///
/// §8.2.1 orders the compared lists "by class, then type, then rdata", so a
/// query asking in another class is contending a different namespace and its
/// Authority Section is no proposal for our IN record — even when the records it
/// carries are themselves class IN and sit at our exact name. The record-level
/// `rclass` screen in `ProposalScope::admits` cannot stand in for this: that
/// one reads the RECORD's class, and this reads the QUESTION's.
///
/// The payload is `winning_pair`, which
/// `the_winning_pair_control_really_does_lose_the_round` proves takes the round
/// outright when it IS admitted — so this fixture fails loudly if the class
/// scope ever stops being applied, rather than passing for want of a conflict.
#[test]
fn a_question_asking_in_another_class_proposes_nothing_about_ours() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  // QCLASS 3 = CH (Chaos). The §5.4 unicast-response bit is the top bit and is
  // stripped before `qclass()` is read, so it is set here exactly as a real
  // probe sets it — the fixture must differ from a conforming probe in CLASS
  // alone, or it would be proving something else.
  let bytes = raw_proposal_bytes_asking_type_class(
    PROBED_NAME,
    crate::wire::ResourceType::Any,
    0x8000u16 | 3,
    &[txt, srv],
  );

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "the query contends a name in class CH, so its Authority Section is not a \
     proposal for the IN record we are probing — and this payload is the one \
     that takes the round outright when it IS admitted"
  );
}

/// R10 finding 5: a query asking about a DIFFERENT name proposes nothing about
/// ours, however its Authority Section is filled.
#[test]
fn a_question_for_another_name_proposes_nothing_about_ours() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  let bytes = raw_proposal_bytes_asking("someone-else._ipp._tcp.local.", &[txt, srv]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "the query asks about another name, so its authority records are not a \
     proposal for ours"
  );
}

// ── R10 finding 2: nothing of a superseded generation reaches the wire ──

/// R10 finding 2: a probe QUEUED before the losing verdict arrived must not be
/// transmitted.
///
/// The permitted order is `handle_timeout` (which queues the probe),
/// `handle_event` (a winning `ProbeProposal`, which latches the loss), then
/// `poll_transmit`. §8.2 does not tell the loser to stop asserting — it tells it
/// to stop: "it defers to the winning host by waiting one second, and then
/// begins probing for this record again". A probe that escapes here is the
/// loser probing through the very second it owes.
#[test]
fn a_probe_queued_before_the_loss_does_not_escape_the_deferral() {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  // Drive to the tick that QUEUES a probe, without polling it out.
  let mut queued = false;
  for _ in 0..8 {
    now = now.advance(100);
    svc.tick_for_test(now).unwrap();
    if svc.peek_pending().is_some() {
      queued = true;
      break;
    }
  }
  assert!(queued, "precondition: a probe is queued and not yet drawn");

  // The winning proposal arrives before the queue is drained.
  let bytes = srv_txt_proposal(9999);
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    now,
  );
  assert!(
    svc.tiebreak_lost,
    "precondition: the peer's proposal took the round"
  );

  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "a §8.2 loser owes one second of silence, so the probe its previous \
     generation queued must be WITHHELD — not sent because a probe 'asserts \
     nothing'"
  );
  assert!(
    svc.peek_pending().is_some(),
    "…and withheld is a PAUSE, not a drop: the queue is left intact for the \
     deferral to clear"
  );
}

/// The wire boundary drops a queued first probe whose enqueue left no fallback
/// deadline behind it — and the service must REPORT that rather than go silent.
///
/// The enqueue arm queues the probe FIRST and only then assigns
/// `probe_deadline(..)`, which does not exist at the very end of a bounded clock.
/// Dropping the probe therefore takes away a `Probing` service's only pending
/// work and leaves nothing armed behind it. Before this was closed, the
/// re-schedule read `Init` alone and `poll_timeout` reported no deadline, so the
/// caller was never called back: the service stayed stuck even once the flood
/// had expired, with no error ever raised.
#[test]
fn a_probe_dropped_at_the_wire_with_no_fallback_deadline_reports_overflow() {
  // Near the clock's end, so §8.1's five-second floor is unrepresentable for the
  // whole of this test and failing closed is the only legal answer.
  let start = FakeInstant(u64::MAX - 4_000);
  assert!(
    <FakeInstant as crate::Instant>::checked_add_duration(start, CONFLICT_BACKOFF_MIN_WAIT)
      .is_none(),
    "premise: this clock cannot represent the wait §8.1 mandates"
  );

  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      make_records(120),
      start,
      [7u8; 32],
      true,
      true,
    );
  let owner = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
  let flood = latched_flood(start, &owner);

  // `Init → Probing(0)`: a free step that queues nothing.
  svc
    .tick_for_test(FakeInstant(u64::MAX - 3_000))
    .expect("scheduling the first probe overflows nothing");
  assert_eq!(svc.state(), ServiceState::Probing(0));

  // The enqueue, at the last instant this clock has. The probe is queued and the
  // fallback deadline behind it does not exist.
  let at_the_end = FakeInstant(u64::MAX);
  svc
    .tick_for_test(at_the_end)
    .expect("a queued probe is work the caller can still draw, so not yet parked");
  assert_eq!(
    svc.poll_timeout(),
    None,
    "premise: the enqueue armed no fallback deadline, which is the whole of what \
     the wire boundary is about to be the last thing standing between"
  );

  // The wire boundary: §8.1's floor is in force, the probe may not go out, and
  // the floor it would be re-armed to does not exist.
  svc.defer_first_probe_under_flood(at_the_end, &flood);
  let mut buf = std::vec![0u8; 4096];
  assert!(
    matches!(svc.poll_transmit(at_the_end, &mut buf), Ok(None)),
    "no probe may leave inside the five seconds §8.1 mandates"
  );

  assert_eq!(
    svc.poll_timeout(),
    Some(at_the_end),
    "a parked sequence is due IMMEDIATELY: nothing is armed, so this is the only \
     thing that brings the caller back to hear about it"
  );
  assert!(
    matches!(
      svc.handle_timeout(at_the_end, &flood, &NamesInUse::EMPTY),
      Err(HandleTimeoutError::Overflow)
    ),
    "and the park is REPORTED — a service that owes a probe it may not schedule \
     is not an idle tick"
  );
  assert_eq!(
    svc.poll_timeout(),
    Some(at_the_end),
    "the verdict is re-derived, so it repeats for as long as the wait cannot be \
     armed rather than arriving once"
  );
}
