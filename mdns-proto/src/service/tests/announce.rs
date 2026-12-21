use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

#[test]
fn non_probing_service_announces_without_probing() {
  // with probe=false (EndpointConfig::probe_unique_names disabled)
  // the service skips the §8.1 probe sequence — it starts in Announcing and
  // reaches Established without ever entering Probing.
  let records = make_records(120);
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      false, // do not probe
      true,  // re-announce
    );
  assert!(
    matches!(svc.state(), ServiceState::Announcing(_)),
    "non-probing service must start in Announcing, got {:?}",
    svc.state()
  );

  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  let mut ever_probed = false;
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if matches!(svc.state(), ServiceState::Probing(_)) {
      ever_probed = true;
    }
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      break;
    }
  }
  assert!(!ever_probed, "non-probing service must never enter Probing");
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "non-probing service must reach Established"
  );
  assert!(
    svc.advertises_host(),
    "having announced, the non-probing service advertises its host records"
  );
}

#[test]
fn announce_guards_latch_only_on_confirmed_delivery() {
  // poll_transmit ENCODING an announcement must not
  // enable goodbye ownership — only a driver-confirmed delivery
  // (a fully-delivered `note_transmit_outcome`) does. Otherwise an announcement that
  // fails to leave the host (all sockets error) could later emit a goodbye
  // that deletes a peer's same-name records.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  // Drive through probing — CONFIRMING each probe so the §8.1 sequence
  // advances — until poll_transmit yields the first announcement,
  // which we deliberately leave UNCONFIRMED (simulating an all-socket send
  // failure). Stop the instant we hold an unconfirmed announcement so the
  // token is not cleared by a subsequent poll_transmit.
  let mut held_unconfirmed_announcement = false;
  'drive: for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      if matches!(svc.awaiting_confirm, Some(AwaitingConfirm::Announcement(_))) {
        held_unconfirmed_announcement = true;
        break 'drive;
      }
      // Confirm each probe so the lifecycle progresses to Announcing.
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
  }
  assert!(
    held_unconfirmed_announcement,
    "service should have produced an announcement within 20 ticks"
  );

  // Encoded but unconfirmed → no goodbye ownership.
  assert!(
    !svc.advertises_host(),
    "host ownership must NOT latch until a send is confirmed"
  );

  // Confirm delivery → guards latch (a goodbye is now produced; the
  // datagram-level withdrawal is covered by the endpoint withdrawal tests).
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    svc.advertises_host(),
    "host ownership must latch on confirmed delivery"
  );
}

#[test]
fn announce_phase_does_not_advance_without_confirmed_send() {
  // if announcements never reach the link (every socket send
  // fails, so the driver never confirms), the announce phase must NOT advance
  // and Established must NOT be emitted — the announcement is retried instead.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  // Drive through probing to Announcing(0), CONFIRMING each probe so the §8.1
  // sequence advances (probes are delivery-confirmed too). No
  // announcement is confirmed here — Announcing(0) is reached right after the
  // third probe is confirmed, before any announcement is emitted.
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(0)) {
      break;
    }
  }
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "should reach Announcing(0); got {:?}",
    svc.state()
  );

  // Repeatedly fire + emit the announcement but report each send as FAILED
  // (delivered = false) — modelling a service whose announcements never reach
  // the link. The driver resolves the commit token after EVERY poll
  // (here with a failed result), which re-arms the retry without advancing; the
  // next cycle therefore re-emits. (Polling again WITHOUT resolving would now
  // correctly return Ok(None) — the single-token contract.)
  for _ in 0..10 {
    now = now.advance(1000);
    svc.tick_for_test(now).unwrap();
    assert!(
      svc.poll_transmit(now, &mut buf).unwrap().is_some(),
      "an announcement must be (re)emitted each cycle while unconfirmed"
    );
    svc.note_delivery(now, TransmitDelivery::NONE); // send failed — re-arm, do NOT advance
    assert!(
      matches!(svc.state(), ServiceState::Announcing(0)),
      "phase must NOT advance without a confirmed send; got {:?}",
      svc.state()
    );
  }
  // No Established update may have been queued.
  let mut saw_established = false;
  while let Some(u) = svc.poll() {
    if matches!(u, ServiceUpdate::Established) {
      saw_established = true;
    }
  }
  assert!(
    !saw_established,
    "Established must NOT be emitted while no announcement was confirmed"
  );

  // Confirm one delivery → the phase finally advances.
  now = now.advance(1000);
  svc.tick_for_test(now).unwrap();
  assert!(svc.poll_transmit(now, &mut buf).unwrap().is_some());
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "phase advances on the first confirmed announcement; got {:?}",
    svc.state()
  );
}

#[test]
fn probe_sequence_does_not_advance_without_confirmed_send() {
  // if probes never reach the link (every socket send fails, so
  // the driver reports `delivered = false`), the §8.1 probe sequence must NOT
  // advance — the service must never reach Announcing/Established and so can
  // never claim a name it failed to probe. The probe is retried instead.
  //
  // Under the pre-fix code the probe sequence advanced on the lifecycle timer
  // regardless of send success, so a service whose probes all failed still
  // marched to Announcing within a few ticks — the bug this guards against.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  let mut probes_emitted = 0usize;
  for _ in 0..50 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      // The probe was ENCODED, but report that every socket send failed.
      if matches!(svc.awaiting_confirm, Some(AwaitingConfirm::Probe)) {
        probes_emitted += 1;
      }
      svc.note_delivery(now, TransmitDelivery::NONE);
    }
    assert!(
      matches!(svc.state(), ServiceState::Init | ServiceState::Probing(_)),
      "a service whose probes never reach the link must not leave probing; got {:?}",
      svc.state()
    );
  }
  assert!(
    probes_emitted >= 3,
    "the probe must be RETRIED (re-emitted) when its send is never confirmed; emitted {probes_emitted}"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(0)),
    "with no confirmed probe the service stays at the first probe; got {:?}",
    svc.state()
  );
  assert!(
    !svc.advertises_host(),
    "an un-probed service must never latch host advertisement (no goodbye ownership)"
  );

  // Liveness: once a probe send IS confirmed, the sequence resumes — the
  // service is not permanently wedged by the earlier failures.
  now = now.advance(500);
  svc.tick_for_test(now).unwrap();
  assert!(svc.poll_transmit(now, &mut buf).unwrap().is_some());
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "a confirmed probe advances the sequence; got {:?}",
    svc.state()
  );
}

// ── cache-flush bit on unique answer records ─────────────────

/// Announcements must set the cache-flush bit (bit 15 of the class field,
/// = 0x8000) on SRV, TXT, A, and AAAA records.  PTR remains unchanged.
///
/// RFC 6762 §10.2: the cache-flush bit signals to peers that prior cached
/// records of the same name/type/class are now invalid.
#[test]
fn announcement_sets_cache_flush_on_unique_records() {
  use crate::wire::{MessageReader, ResourceType};

  let our_ttl: u32 = 120;
  let mut svc = make_service(our_ttl);

  // Drive to Established so we can trigger a re-announce.
  let now = drive_to_established(&mut svc);
  assert_eq!(svc.state(), ServiceState::Established);

  // Jump far forward to trigger the periodic re-announce.
  let now_reannounce = now.advance(u64::from(our_ttl) * 1000 + 1000);
  svc.tick_for_test(now_reannounce).unwrap();

  assert_eq!(
    svc.pending_transmits[0],
    Some(PendingTransmitKind::Announcement),
    "precondition: pending_transmits[0] must be Announcement"
  );

  // Produce the datagram.
  let mut out = std::vec![0u8; 4096];
  let transmit = svc
    .poll_transmit(now_reannounce, &mut out)
    .unwrap()
    .expect("poll_transmit must return Some for Announcement");
  let written = &out[..transmit.size()];
  let reader =
    MessageReader::try_parse(written).expect("announcement datagram must be a valid DNS message");

  // Check each unique-record type for the cache-flush bit via Ref::cache_flush().
  for rr in reader.answers() {
    match rr.rtype() {
      ResourceType::Srv | ResourceType::Txt | ResourceType::A | ResourceType::Aaaa => {
        assert!(
          rr.mdns_class().high_bit(),
          "{:?} record must have cache-flush bit set",
          rr.rtype()
        );
      }
      ResourceType::Ptr => {
        assert!(
          !rr.mdns_class().high_bit(),
          "PTR record must NOT have cache-flush bit set (shared record)"
        );
      }
      _ => {}
    }
  }
}

#[test]
fn poll_transmit_blocks_until_confirmation() {
  // the commit token is a SINGLE slot. Once poll_transmit hands out a
  // datagram, a second poll WITHOUT a note_transmit_outcome must return Ok(None)
  // — never a second datagram that would silently overwrite (and lose) the
  // first send's pending confirmation. Confirming frees the slot.
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  // Advance until the first probe is emitted.
  let mut emitted = false;
  for _ in 0..10 {
    now = now.advance(300);
    svc.tick_for_test(now).unwrap();
    if svc.poll_transmit(now, &mut buf).unwrap().is_some() {
      emitted = true;
      break;
    }
  }
  assert!(emitted, "a probe should eventually be emitted");
  // A second poll WITHOUT confirming the first must be blocked.
  assert!(
    svc.poll_transmit(now, &mut buf).unwrap().is_none(),
    "no datagram may be handed out while a prior send is unconfirmed"
  );
  // Confirming frees the single token slot.
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    svc.awaiting_confirm.is_none(),
    "confirming must clear the commit token"
  );
}

#[test]
fn failed_established_reannounce_retries_within_one_second() {
  // a periodic Established re-announce whose send FAILS must re-arm a
  // short (~1 s) retry, NOT defer a full re-announce interval (~80% of TTL, i.e.
  // ~96 s for ttl=120). Otherwise peers expire our records before the next
  // attempt and the service silently disappears after one transient failure.
  let mut svc = make_service(120);
  let est = drive_to_established(&mut svc);
  // The next scheduled deadline is the periodic re-announce (~96 s out).
  let due = svc
    .poll_timeout()
    .expect("Established schedules a re-announce");
  assert!(
    due.checked_duration_since(est).is_some(),
    "the re-announce is scheduled into the future"
  );
  svc.tick_for_test(due).unwrap();
  // Emit the re-announcement, then report the send as FAILED.
  assert!(
    svc
      .poll_transmit(due, &mut std::vec![0u8; 4096])
      .unwrap()
      .is_some(),
    "the periodic re-announce must be emitted"
  );
  svc.note_delivery(due, TransmitDelivery::NONE);
  assert!(
    matches!(svc.state(), ServiceState::Established),
    "a failed re-announce must not leave Established"
  );
  // The next attempt must be ~1 s out, not the full ~96 s interval.
  let next = svc
    .poll_timeout()
    .expect("a failed re-announce must re-arm");
  let gap = next
    .checked_duration_since(due)
    .expect("the next deadline is at or after the fire time");
  assert!(
    gap <= core::time::Duration::from_secs(2),
    "a failed Established re-announce must retry within ~1 s, got {gap:?}"
  );
}

#[test]
fn poll_transmit_announcement_surfaces_buffer_too_small() {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  // Drive to Announcing(0) (third probe confirmed), confirming each probe.
  // Via the shared helper: it checks the state after `handle_timeout`, not only
  // inside the drain loop, so it sees `Announcing(0)` on the tick that RFC 6762
  // §8.1's post-third-probe settling window closes — a transition that costs no
  // datagram and therefore never appears mid-drain.
  now = drive_to_announcing_zero(&mut svc);
  assert!(matches!(svc.state(), ServiceState::Announcing(0)));
  // Arm + poll the announcement with a header-only buffer → BufferTooSmall.
  let mut tiny = std::vec![0u8; 12];
  for _ in 0..6 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if let Err(TransmitError::BufferTooSmall(_)) = svc.poll_transmit(now, &mut tiny) {
      return;
    }
  }
  panic!("expected the announcement to surface BufferTooSmall on a header-only buffer");
}

#[test]
fn partial_announcement_latches_ownership_without_advancing_the_phase() {
  // The headline case. One logical announce fans out to IPv4 and IPv6; IPv4
  // accepted it and IPv6 did not. Peers on the IPv4 link may now hold our
  // records, so a later unregister MUST retract them (RFC 6762 §10.1) — but the
  // IPv6 link has not been told, so the §8.3 phase must NOT advance.
  //
  // `used > 0` (the shipped hick-reactor policy) gets the ownership right and
  // over-advances the phase; all-delivered (the hick-mio policy) gets the phase
  // right and silently drops the goodbye. Only the enum satisfies both.
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);

  svc.note_delivery(at, TransmitDelivery::V4_ONLY);

  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "a partially-delivered announcement must NOT advance the §8.3 phase; got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.announce_count, 0,
    "the announcement count must not advance on a partial delivery"
  );
  assert!(
    svc.advertises_instance(),
    "the served link's peers may hold our instance records — ownership MUST latch"
  );
  assert!(
    svc.advertises_host(),
    "the served link's peers may hold our host records — ownership MUST latch"
  );
  // The regression the whole change exists to prevent: an unregister in this
  // state must still produce a non-empty goodbye.
  let snap = svc.withdrawal_snapshot();
  assert!(
    v4_half(&snap.owned).ptr() && v4_half(&snap.owned).srv() && v4_half(&snap.owned).txt(),
    "a partially-announced service must still withdraw its instance records"
  );
  assert!(
    !v4_half(&snap.owned).a_slice().is_empty(),
    "a partially-announced service must still withdraw its host addresses"
  );
}

#[test]
fn fully_delivered_announcement_latches_ownership_and_advances_the_phase() {
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);

  svc.note_delivery(at, TransmitDelivery::ALL);

  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "a fully-delivered announcement advances the §8.3 phase; got {:?}",
    svc.state()
  );
  assert!(
    svc.advertises_instance() && svc.advertises_host(),
    "a fully-delivered announcement also latches goodbye ownership"
  );
}

#[test]
fn undelivered_announcement_neither_latches_nor_advances() {
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);

  svc.note_delivery(at, TransmitDelivery::NONE);

  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "an undelivered announcement must NOT advance the phase; got {:?}",
    svc.state()
  );
  assert!(
    !svc.advertises_instance(),
    "nothing reached a wire, so no peer can hold our instance records"
  );
  assert!(
    !svc.advertises_host(),
    "nothing reached a wire, so no peer can hold our host records"
  );
  let snap = svc.withdrawal_snapshot();
  assert!(
    !v4_half(&snap.owned).ptr()
      && !v4_half(&snap.owned).srv()
      && !v4_half(&snap.owned).txt()
      && v4_half(&snap.owned).a_slice().is_empty(),
    "an undelivered announcement must leave the goodbye empty"
  );
}

#[test]
fn repeated_partial_announcements_climb_the_rfc_8_3_doubling_ladder() {
  // RFC 6762 §8.3: a responder "MAY send up to eight unsolicited responses,
  // provided that the interval between unsolicited responses increases by at
  // least a factor of two with every response sent". A partial re-announce puts a
  // REAL datagram on the served link's wire every round (unlike a fully-failed
  // send, which puts nothing anywhere), so a flat 1 s partial retry would flood
  // that link.
  //
  // The ladder must survive the core's patience escape. The round after the bound
  // is EXCUSED — the phase advances without the family that keeps missing — and the
  // served family must NOT then observe a shorter interval than the one before it:
  // the excused round re-arms on the rung it earned (4 s), not on the fresh
  // phase's flat `announce_deadline` (1 s).
  //
  // A 120 s TTL refreshes at 96 s, so the served family's own gap never comes near
  // its deadline and the per-family refresh schedule leaves these rungs alone.
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  let expected_ms = [1_000u64, 2_000, 4_000];
  let mut previous_gap = 0u64;
  for (round, want_ms) in expected_ms.iter().enumerate() {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    let next = svc
      .lifecycle_deadline
      .expect("a partial announcement always re-arms");
    let gap = next.0 - at.0;
    assert_eq!(
      gap, *want_ms,
      "partial re-announce {round} must re-arm {want_ms} ms out, got {gap} ms"
    );
    if round > 0 {
      assert!(
        gap >= previous_gap.saturating_mul(2),
        "§8.3 requires each interval to be at least double the previous one \
         ({gap} ms after {previous_gap} ms)"
      );
    }
    previous_gap = gap;
    now = next;
  }
  // Rounds 0-1 held the phase; round 2 spent the bound and was excused into
  // Announcing(1).
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "exactly one excused advance may have happened across three partial rounds; \
     got {:?}",
    svc.state()
  );
  assert!(
    !svc.has_fully_announced().get(),
    "no announcement ever reached every obligated link, so the reclaim-cancel \
     gate must still be shut — an excused advance is not a delivery"
  );
  assert!(
    svc.advertises_instance(),
    "every one of those rounds still put records on the served link's wire"
  );

  // Recovery is immediate and resumes from exactly where the sequence stood.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Established),
    "recovery resumes the §8.3 sequence at the next step, not from the start; got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.partial_announce_streak, 0,
    "a genuine delivery resets the partial ladder to its bottom rung"
  );
  assert!(
    svc.has_fully_announced().get(),
    "and it is the delivery, not the excuse, that opens the reclaim-cancel gate"
  );
}

#[test]
fn the_partial_announce_ladder_doubles_to_its_cap() {
  // The rung table itself, independent of how many rounds the phase survives:
  // 1, 2, 4, 8, 16, 32, 64 s and then held. RFC 6762 §8.3 permits "up to eight
  // unsolicited responses", i.e. seven intervals. A 120 s TTL refreshes at 96 s,
  // so the periodic cap never binds and the doubling is the whole rule.
  let now = FakeInstant::zero();
  let expected_ms = [
    1_000u64, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 64_000, 64_000,
  ];
  for (streak, want_ms) in expected_ms.iter().enumerate() {
    let at = partial_announce_deadline(now, streak as u8, 120).expect("representable");
    assert_eq!(
      at.0, *want_ms,
      "streak {streak} must re-arm {want_ms} ms out, got {} ms",
      at.0
    );
  }
}

#[test]
fn the_partial_announce_ladder_never_outruns_the_periodic_refresh() {
  // The rung is capped at the periodic refresh interval (0.8·TTL). Without the
  // cap the ladder reaches 64 s while a short-TTL record expires from peer caches
  // at 0.8·TTL, so the ONE link still being served loses the records the ladder
  // exists to keep re-offering it.
  let now = FakeInstant::zero();

  // TTL 10 s → refresh at 8 s: the rung climbs 1, 2, 4 and then holds at 8.
  let expected_ms = [1_000u64, 2_000, 4_000, 8_000, 8_000, 8_000, 8_000];
  for (streak, want_ms) in expected_ms.iter().enumerate() {
    let at = partial_announce_deadline(now, streak as u8, 10).expect("representable");
    assert_eq!(
      at.0, *want_ms,
      "streak {streak} of a 10 s-TTL service must re-arm {want_ms} ms out, got {} ms",
      at.0
    );
  }

  // The cap is floored at §8.3's one-second minimum, so a TTL whose 80 % rounds
  // below a second still spaces its retries out rather than spinning.
  for streak in 0..8u8 {
    let at = partial_announce_deadline(now, streak, 1).expect("representable");
    assert_eq!(
      at.0, 1_000,
      "the cap never drops below the §8.3 one-second interval"
    );
  }

  // A long TTL is untouched: 0.8·120 s = 96 s is beyond the ladder's own 64 s
  // top rung, so the cap cannot bind and the schedule is bit-for-bit the old one.
  for streak in 0..8u8 {
    assert_eq!(
      partial_announce_deadline(now, streak, 120),
      partial_announce_deadline(now, streak, u32::MAX),
      "streak {streak}: the cap must not bind for any TTL at or above 80 s"
    );
  }
}

#[test]
fn undelivered_announcement_keeps_the_flat_one_second_retry() {
  // A fully-failed send reached no wire, so §8.3 counts no unsolicited response
  // to space out: it keeps the flat 1 s retry and does not consume a ladder rung.
  // This is also the bit-for-bit parity row for the old `delivered = false`.
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);

  svc.note_delivery(at, TransmitDelivery::NONE);

  let next = svc
    .lifecycle_deadline
    .expect("an undelivered announcement re-arms");
  assert_eq!(
    next.0 - at.0,
    1_000,
    "an undelivered announcement retries at the flat §8.3 interval"
  );
  assert_eq!(
    svc.partial_announce_streak, 0,
    "a fully-failed send does not climb the ladder"
  );
}

// ── has_fully_announced: the reclaim-cancel gate ──────────────────────

#[test]
fn has_fully_announced_requires_a_fully_delivered_announcement() {
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  assert!(
    !svc.has_fully_announced().get(),
    "a probed-but-unannounced service has announced nothing"
  );

  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    svc.advertises_instance(),
    "the partial announce DID expose the instance records (the any-fact)"
  );
  assert!(
    !svc.has_fully_announced().get(),
    "a partially-delivered announcement has not reached every obligated link, so it \
     must not open the reclaim-cancel gate"
  );

  let at = emit_announcement(&mut svc, at);
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert!(
    svc.has_fully_announced().get(),
    "the first fully-delivered announcement opens the gate"
  );
}

/// The obligation tag a datagram carries is a function of the COMMIT TOKEN — of
/// what was actually encoded — so it always states what `note_transmit_outcome`
/// will do with the confirm: re-arm until every obligated link accepts it
/// (`Sustained`), or never (`OneShot`).
///
/// The `Established` periodic re-announce is the row that rules out deriving the
/// tag from the service PHASE. It advances no phase, yet a partial confirm
/// re-arms it on the RFC 6762 §8.3 doubling ladder, so a phase-derived tag would
/// call it fire-and-forget.
#[test]
fn transmit_obligation_is_a_function_of_the_commit_token() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();

  // ── The §8.1 probe sequence and the §8.3 startup announcements ───────────
  let mut probes = 0u32;
  let mut announcements = 0u32;
  for _ in 0..40 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Some(tx) = svc.poll_transmit(now, &mut buf).unwrap() {
      match &svc.awaiting_confirm {
        Some(AwaitingConfirm::Probe) => {
          probes += 1;
          assert_eq!(
            tx.obligation(),
            TransmitObligation::Sustained,
            "§8.1: a probe is re-armed until every obligated link has been asked"
          );
        }
        Some(AwaitingConfirm::Announcement(_)) => {
          announcements += 1;
          assert_eq!(
            tx.obligation(),
            TransmitObligation::Sustained,
            "§8.3: an announcement is re-armed until every obligated link has been told"
          );
        }
        other => panic!("unexpected commit token during the lifecycle: {other:?}"),
      }
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      break;
    }
  }
  assert_eq!(probes, 3, "§8.1 sends exactly three probes");
  assert_eq!(
    announcements, 2,
    "§8.3's startup sequence is two announcements"
  );

  // ── The Established periodic re-announce ────────────────────────────────
  now = svc
    .poll_timeout()
    .expect("an Established service re-announces periodically");
  svc.tick_for_test(now).unwrap();
  let re_announce = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("the re-announce deadline fired");
  assert!(matches!(
    &svc.awaiting_confirm,
    Some(AwaitingConfirm::Announcement(_))
  ));
  assert_eq!(
    re_announce.obligation(),
    TransmitObligation::Sustained,
    "the periodic re-announce advances no phase, but a partial confirm still \
     re-arms it on the §8.3 ladder — a phase-derived tag would get this wrong"
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  // ── The jittered §6 multicast response ──────────────────────────────────
  inject_question_to_set_response_deadline(&mut svc, now);
  now = svc
    .poll_timeout()
    .expect("a question arms the jittered response deadline");
  svc.tick_for_test(now).unwrap();
  let response = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("the response deadline fired");
  assert!(matches!(
    &svc.awaiting_confirm,
    Some(AwaitingConfirm::Response(..))
  ));
  assert_eq!(
    response.obligation(),
    TransmitObligation::OneShot,
    "a response answers one question once and is never re-armed"
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  // ── The §6.7 legacy unicast reply ───────────────────────────────────────
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let qbuf = question_bytes("_ipp._tcp.local.", 12); // QTYPE PTR
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x55)),
    now,
  );
  let legacy = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy unicast reply is queued");
  assert_eq!(legacy.dst(), legacy_src);
  assert!(matches!(
    &svc.awaiting_confirm,
    Some(AwaitingConfirm::Response(..))
  ));
  assert_eq!(
    legacy.obligation(),
    TransmitObligation::OneShot,
    "§6.7: a legacy reply has one obligated link and is never re-armed, so \
     missing it pins nothing and costs one unanswered question"
  );
  svc.note_delivery(now, TransmitDelivery::ALL);

  // ── The RFC 6763 §9 meta-response, unicast then multicast ───────────────
  let meta_q = question_bytes("_services._dns-sd._udp.local.", 12);
  let (qref, _) = QuestionRef::try_parse(&meta_q, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x56)),
    now,
  );
  let legacy_meta = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy meta reply is queued");
  assert!(matches!(
    &svc.awaiting_confirm,
    Some(AwaitingConfirm::MetaResponse)
  ));
  assert_eq!(legacy_meta.obligation(), TransmitObligation::OneShot);
  svc.note_delivery(now, TransmitDelivery::ALL);

  let meta_src: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();
  let (qref, _) = QuestionRef::try_parse(&meta_q, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, meta_src, 0)),
    now,
  );
  now = now.advance(200); // past the 20–120 ms meta jitter window
  svc.tick_for_test(now).unwrap();
  let meta = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("the meta reply deadline fired");
  assert!(matches!(
    &svc.awaiting_confirm,
    Some(AwaitingConfirm::MetaResponse)
  ));
  assert_eq!(
    meta.obligation(),
    TransmitObligation::OneShot,
    "§9: the shared meta-PTR is emitted once per meta-query and never re-armed"
  );
}

/// The property the whole escape hangs on: an EXCUSED advance moves the phase
/// and takes NONE of the credit a delivery earns. Conflating the two is what made
/// the driver-side predecessor unsound — it reported the excused round as
/// `AllDelivered`, which opened the reclaim-cancel gate for a name a whole family
/// had never heard.
#[test]
fn an_excused_announcement_advance_is_not_a_delivery() {
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  for _ in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    assert!(
      matches!(svc.state(), ServiceState::Announcing(0)),
      "within the bound the §8.3 phase must not advance; got {:?}",
      svc.state()
    );
    now = svc
      .lifecycle_deadline
      .expect("a partial announcement always re-arms");
  }
  let streak_before = svc.partial_announce_streak;

  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);

  // It advances …
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "the excused round must advance the §8.3 phase; got {:?}",
    svc.state()
  );
  // … and nothing else.
  assert!(
    !svc.has_fully_announced().get(),
    "an excused advance must NOT open the reclaim-cancel gate: no complete \
     announcement reached every obligated link, so a renamed-away predecessor's \
     §10.1 goodbye is still owed to the link that heard nothing"
  );
  assert!(
    svc.partial_announce_streak > streak_before,
    "the §8.3 ladder must be CARRIED ACROSS the excuse point, never reset by it \
     ({} after {streak_before})",
    svc.partial_announce_streak
  );
  let gap = svc
    .lifecycle_deadline
    .expect("the advance re-arms")
    .0
    .saturating_sub(at.0);
  assert!(
    gap >= 4_000,
    "the served link must not observe a SHORTER interval across the excuse \
     point than before it — the flat announce_deadline would give 1000 ms, got \
     {gap} ms"
  );
  assert!(
    svc.advertises_instance(),
    "excusal is confined to the PHASE: the round still put records on the served \
     link's wire, so §10.1 ownership latches exactly as an honest partial does"
  );
}

/// A response is `TransmitObligation::OneShot`: the core never re-arms it, so a
/// family that missed one is holding nothing hostage and a family that carried
/// one has discharged no re-armed obligation. Neither may move the budget.
///
/// The counter lives inside the per-kind confirm arms, so this is STRUCTURAL —
/// a `Response` / `MetaResponse` confirm has no path to it at all. This test
/// pins the observable consequence in both directions: an all-delivered §6.7
/// legacy reply must not RESET the budget (which would hold it at zero forever
/// for a service that answers queriers between lifecycle rounds), and a partial
/// multicast response must not PRELOAD it (which would excuse the next partial
/// probe and advance §8.1 although one link never heard the probe).
#[test]
fn a_response_confirm_cannot_move_the_partial_bound() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);
  let mut buf = std::vec![0u8; 4096];

  // One honest partial announcement, so the budget is part-spent.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert_eq!(svc.partial_rounds[V6].missed, 1);
  now = at;

  // A §6.7 legacy unicast reply: exactly one obligated link, so AllDelivered by
  // construction.
  let legacy_src: core::net::SocketAddr = "192.0.2.9:40000".parse().unwrap();
  let qbuf = question_bytes("_ipp._tcp.local.", 12); // QTYPE PTR
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x55)),
    now,
  );
  svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy unicast reply is queued");
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert_eq!(
    svc.partial_rounds[V6].missed, 1,
    "an all-delivered one-shot reply must not RESET the budget"
  );

  // A jittered §6 multicast response, partially delivered.
  inject_question_to_set_response_deadline(&mut svc, now);
  now = svc
    .response_deadline
    .expect("the response deadline is armed");
  svc.tick_for_test(now).unwrap();
  svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("the response deadline fired");
  assert!(matches!(
    svc.awaiting_confirm,
    Some(AwaitingConfirm::Response(..))
  ));
  svc.note_delivery(now, TransmitDelivery::V4_ONLY);
  assert_eq!(
    svc.partial_rounds[V6].missed, 1,
    "a partial one-shot response must not PRELOAD the budget"
  );

  // The lifecycle therefore still gets its full remaining patience.
  now = svc.lifecycle_deadline.expect("still re-armed");
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "with the responses counted this round would have been the excusing one; \
     got {:?}",
    svc.state()
  );
  assert_eq!(svc.partial_rounds[V6].missed, MAX_PARTIAL_ROUNDS);
}

/// `Init → Probing(0)` costs no datagram, so an old-generation probe confirming
/// into the fresh sequence advances it for free: the new name would be claimed
/// after TWO probes on the wire where RFC 6762 §8.1 requires three.
#[test]
fn a_stale_probe_confirm_does_not_advance_the_new_names_sequence() {
  let mut svc = make_non_compliant_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  // One probe of this sequence reaches the wire and is CONFIRMED, which is the
  // only thing that opens §8.1's window — `probe_on_wire` is set by a confirmed
  // delivery and by nothing else, so a fixture that sets it directly would be
  // asserting a state the production machine cannot occupy.
  let first = emit_probe(&mut svc, now);
  svc.note_delivery(first, TransmitDelivery::ALL);

  // A SECOND probe for the ORIGINAL name is encoded and parked.
  let at = emit_probe(&mut svc, first);
  // We defer to an existing owner under §8.1 and rename away while that probe is
  // still in flight. A RESPONSE is the stimulus because a §8.2 tiebreak loss now
  // keeps the name.
  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  now = at.advance(300);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.name().as_str().contains("-1"),
    "the service must have renamed; name={}",
    svc.name().as_str()
  );

  // The fresh sequence takes its free step — no transmit, so the parked probe is
  // still the only datagram outstanding.
  now = svc.poll_timeout().expect("the renamed service re-probes");
  svc.tick_for_test(now).unwrap();
  assert!(matches!(svc.state(), ServiceState::Probing(0)));

  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Probing(0)),
    "a probe of the name we renamed AWAY from is not a step of the new name's \
     §8.1 sequence; got {:?}",
    svc.state()
  );
  assert_eq!(svc.probe_count, 0, "…and it credits no probe either");

  // The new name is claimed only after three probes actually reach the wire.
  let mut buf = std::vec![0u8; 4096];
  let mut wire_probes = 0usize;
  for _ in 0..12 {
    now = svc.poll_timeout().expect("still probing");
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      wire_probes += 1;
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(_)) {
      break;
    }
  }
  assert_eq!(
    wire_probes, 3,
    "§8.1 requires three probes on the wire before the new name is claimed"
  );
}

/// The reclaim-cancel gate and the `Established` update are the app-visible half:
/// a confirm from a generation that was replaced must not report that the CURRENT
/// name completed a §8.3 announcement, because a predecessor's §10.1 goodbye is
/// cancelled on exactly that basis and would strand its records in every peer
/// cache.
///
/// The regression here is the §9 same-name revert, which is where a parked
/// ANNOUNCEMENT can actually be caught by one — see
/// `no_rename_is_reachable_with_an_announcement_parked_across_a_section9_revert`
/// for why a rename cannot catch it. Both halves are load-bearing on this path:
/// the revert does NOT reset `fully_announced` (the name is unchanged, so what
/// it says about this name stays true), so a stale confirm that took the live
/// `Announcement` arm would set it here — the gate is `false` going in precisely
/// because this datagram is the first announcement and it has not been
/// confirmed.
#[test]
fn a_stale_announcement_confirm_neither_establishes_nor_opens_the_reclaim_gate() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);
  assert!(
    !svc.has_fully_announced().get(),
    "precondition: the parked datagram is this name's FIRST announcement, so \
     the gate is shut until something confirms one"
  );

  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "a §9 conflict must revert to re-probing"
  );

  // ALL, deliberately: `fully_announced` is an all-delivered fact, so a partial
  // confirm could not open the gate even through the live arm. This is the
  // delivery that would.
  svc.note_delivery(at, TransmitDelivery::ALL);

  assert!(
    !svc.has_fully_announced().get(),
    "the confirm belongs to the generation this revert replaced — no \
     announcement of the CURRENT §8.1 sequence has reached any link, let alone \
     all of them, and a predecessor's goodbye must keep going"
  );
  let mut updates = std::vec::Vec::new();
  while let Some(upd) = svc.poll() {
    updates.push(upd);
  }
  assert!(
    !updates
      .iter()
      .any(|u| matches!(u, ServiceUpdate::Established)),
    "a name that was never announced must not be reported Established; got {updates:?}"
  );
}

/// The §9 same-name revert is the other regression. The name did NOT change, so
/// the records really are cached under the name this service still holds and must
/// stay retractable — while every piece of lifecycle state the revert reset stays
/// reset, because it now describes the fresh §8.1 sequence.
#[test]
fn a_stale_announcement_confirm_latches_ownership_without_recharging_the_sequence() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let at = emit_announcement(&mut svc, now);
  assert!(!svc.advertises_instance());

  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(svc.state(), ServiceState::Init);
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "the revert starts a fresh §8.1 sequence"
  );

  svc.note_delivery(at, TransmitDelivery::V4_ONLY);

  assert!(
    svc.advertises_instance(),
    "the name did not change: peers hold these records under it, and discarding \
     the latch would trade a false withdrawal for a missing one"
  );
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "the patience spent under the old generation may not excuse a probe of the \
     name we are re-verifying"
  );
  assert_eq!(
    svc.partial_announce_streak, 0,
    "…nor may its §8.3 rung carry into a sequence that has announced nothing"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "and no phase advances on a confirm from a replaced generation"
  );
  assert!(
    svc.rename_goodbye_handoff.is_none(),
    "a same-name revert hands nothing off — this name is still ours"
  );
}

/// When a regression first voids a live announcement into `SameName` and a
/// subsequent rename moves that parked datagram onto `OldName`, confirming
/// delivery must record host ownership on the service while handing the old
/// instance records (including §6.1 NSEC) to `rename_goodbye_handoff`.
#[test]
fn a_stale_old_name_announcement_confirm_installs_rename_goodbye_handoff() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  let old_records = svc.records().clone();
  let at = emit_announcement(&mut svc, now);

  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(svc.state(), ServiceState::Init);

  // Upgrade the already-voided SameName token to OldName as happens when a
  // rename follows before the parked datagram confirms.
  svc.stale_live_commit_token(Some(old_records.clone()));
  svc.note_delivery(at, TransmitDelivery::ALL);

  assert!(
    !svc.advertises_instance(),
    "old-name instance records must not latch onto the renamed instance"
  );
  let handoff = svc
    .take_rename_goodbye_handoff()
    .expect("delivered OldName stale announcement must install rename goodbye handoff");
  assert_eq!(handoff.records.instance(), old_records.instance());
  assert!(handoff.owned[0].srv() && handoff.owned[1].srv());
  assert!(handoff.multicast[0].srv() && handoff.multicast[1].srv());
}

/// The whole rule for an `Established` service under sustained partial delivery,
/// stated as the invariant rather than as a deadline value:
///
/// > The served link's inter-refresh gap must be non-decreasing across an excuse
/// > and must never exceed the periodic refresh interval.
///
/// Both halves are load-bearing and each catches a different defect. A
/// CONTRACTING gap (the excused round re-arming earlier than the honest partial
/// before it) violates RFC 6762 §8.3's "increases by at least a factor of two
/// with every response sent". A gap that OUTRUNS the periodic refresh starves the
/// one link still being served: its records expire from peer caches at 0.8·TTL
/// while the ladder is off at 16 / 32 / 64 s.
///
/// Pinning a deadline VALUE instead codified the contraction rather than
/// detecting it, so this walks the whole gap sequence across BOTH excuse cycles.
#[test]
fn the_partial_ladder_neither_contracts_nor_outruns_the_refresh_interval() {
  // A short TTL is what makes the cap observable: 80 % of a 10 s TTL is 8 s, well
  // below the ladder's uncapped 16 / 32 / 64 s rungs.
  const TTL_SECS: u32 = 10;
  let cap_ms = u64::from(TTL_SECS).saturating_mul(800).max(1_000);

  let mut svc = make_service(TTL_SECS);
  drive_to_established(&mut svc);
  let mut now = svc
    .poll_timeout()
    .expect("an Established service re-announces periodically");

  // Every gap the SERVED link observes: the honest partial re-arms and the
  // excused round's, in order, over two full excuse cycles.
  let mut gaps: std::vec::Vec<u64> = std::vec::Vec::new();
  for cycle in 0..2 {
    for _ in 0..MAX_PARTIAL_ROUNDS {
      let at = emit_announcement(&mut svc, now);
      svc.note_delivery(at, TransmitDelivery::V4_ONLY);
      let re_armed = svc.lifecycle_deadline.expect("a partial round re-arms");
      gaps.push(re_armed.0 - at.0);
      now = re_armed;
    }
    let at = emit_announcement(&mut svc, now);
    let streak_before = svc.partial_announce_streak;
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    assert_eq!(
      svc.state(),
      ServiceState::Established,
      "there is no phase beyond Established to advance into"
    );
    assert!(
      svc.partial_announce_streak > streak_before,
      "cycle {cycle}: an excused round is still not a delivery — only a genuine \
       all-delivered round resets the §8.3 ladder"
    );
    let re_armed = svc
      .lifecycle_deadline
      .expect("an excused round re-arms too");
    gaps.push(re_armed.0 - at.0);
    now = re_armed;
  }

  for pair in gaps.windows(2) {
    assert!(
      pair[1] >= pair[0],
      "§8.3 forbids the next unsolicited response from coming sooner than the \
       last one did; gaps were {gaps:?} ms"
    );
  }
  for gap in &gaps {
    assert!(
      *gap <= cap_ms,
      "a {gap} ms gap outruns the {cap_ms} ms periodic refresh of a {TTL_SECS} s \
       TTL, so the served link loses the records; gaps were {gaps:?} ms"
    );
  }
}

/// The other direction of the same invariant, which a long TTL is what exposes,
/// and the ONE composed rule that replaced the two `Established` re-arm arms.
///
/// The hazard the old ladder-replacement guarded is real: `handle_timeout`
/// pre-arms the periodic re-announce before the datagram goes out, and keeping it
/// postpones the next attempt by a whole refresh interval measured from an
/// announcement one family never received. With a 120 s TTL and the last COMPLETE
/// delivery at t = 0, the partial rounds land at 96 s and the next attempt would
/// not come until 192 s: a family that recovers at 100 s watches the records it is
/// owed expire from every peer cache at 120 s. The outage scales with the TTL —
/// at `u32::MAX` it exceeds 80 years — because it IS a refresh interval.
///
/// The successor rule handles both directions with one clause each, and this walks
/// both:
///
/// * a family in GOOD STANDING that is overdue pulls the deadline in by itself,
///   all the way to §8.3's one-second floor — sooner than any ladder rung, and
///   without a ladder;
/// * a family that has SPENT the core's patience stops driving the deadline
///   entirely, so the healthy family returns to the plain periodic rate instead of
///   being re-announced at the one-second floor forever. Chasing a dead family is
///   the defect the naive stalest rule has, and it is a per-link §8.3 violation on
///   the link that works.
///
/// The `u32::MAX` row pins that the excused re-arm is the ANCHOR plus the refresh
/// interval and nothing else: any deadline derived from the round rather than from
/// the healthy family's own last delivery would differ there by seconds.
#[test]
fn an_established_excusal_re_arms_on_the_stalest_family_in_good_standing() {
  for ttl_secs in [120u32, u32::MAX] {
    let refresh_ms = u64::from(crate::service::schedule::periodic_refresh_secs(ttl_secs).max(1))
      .saturating_mul(1_000);
    let mut svc = make_service(ttl_secs);
    drive_to_established(&mut svc);
    let mut now = svc
      .poll_timeout()
      .expect("an Established service re-announces periodically");

    // v6 is still in good standing here, so its own overdue refresh governs: the
    // deadline is pulled from the pre-armed periodic all the way to the floor.
    let at = emit_announcement(&mut svc, now);
    let pre_armed = svc
      .lifecycle_deadline
      .expect("the fired periodic deadline re-arms the next one");
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    let re_armed = svc.lifecycle_deadline.expect("a partial round re-arms");
    assert_eq!(
      re_armed.0 - at.0,
      1_000,
      "TTL {ttl_secs}: v6 last heard an announcement a full refresh interval ago \
       and is still within its bound, so the retry comes at the §8.3 floor — not \
       {} ms out on the pre-armed periodic deadline",
      pre_armed.0 - at.0
    );
    assert!(
      re_armed < pre_armed,
      "TTL {ttl_secs}: keeping the pre-armed deadline is what strands the family \
       that missed"
    );
    now = re_armed;

    // …and keeps being pulled in for as long as v6 is still owed the datagram and
    // within its bound.
    for round in 1..MAX_PARTIAL_ROUNDS {
      let at = emit_announcement(&mut svc, now);
      svc.note_delivery(at, TransmitDelivery::V4_ONLY);
      let re_armed = svc.lifecycle_deadline.expect("a partial round re-arms");
      assert_eq!(
        re_armed.0 - at.0,
        1_000,
        "TTL {ttl_secs} round {round}: a family in good standing that is overdue \
         keeps the retry at the §8.3 floor"
      );
      now = re_armed;
    }

    // The excusing round. v6 has now spent the core's patience, so it stops
    // driving the schedule and v4 — which heard every one of these — returns to
    // the plain periodic cadence rather than being flooded at the floor.
    let at = emit_announcement(&mut svc, now);
    let streak_before = svc.partial_announce_streak;
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);

    assert_eq!(
      svc.state(),
      ServiceState::Established,
      "TTL {ttl_secs}: there is no phase beyond Established to advance into"
    );
    assert!(
      svc.partial_announce_streak > streak_before,
      "TTL {ttl_secs}: an excused round is still not a delivery — only a genuine \
       all-delivered round resets the §8.3 ladder"
    );
    let re_armed = svc
      .lifecycle_deadline
      .expect("an excused round re-arms too");
    assert_eq!(
      re_armed.0 - at.0,
      refresh_ms,
      "TTL {ttl_secs}: the excused round must re-arm on the stalest family still \
       in good standing — v4, which heard this very announcement — so v4 gets the \
       healthy periodic rate rather than being flooded at the one-second floor \
       chasing a family the core has stopped waiting for"
    );

    // And it STAYS there: v6 is fanned onto every later round and its bound holds
    // until it delivers, so the healthy cadence does not decay back to the floor.
    now = re_armed;
    for round in 0..3 {
      let at = emit_announcement(&mut svc, now);
      svc.note_delivery(at, TransmitDelivery::V4_ONLY);
      let next = svc.lifecycle_deadline.expect("re-armed");
      assert_eq!(
        next.0 - at.0,
        refresh_ms,
        "TTL {ttl_secs} follow-up {round}: a chronically dead family must not \
         drag the healthy one back to the floor"
      );
      now = next;
    }
  }
}

/// The recovery edge of the same rule: the first round the excused family
/// carries, it is back in good standing and its anchor governs again.
#[test]
fn a_recovered_family_returns_to_driving_the_refresh_schedule() {
  const TTL_SECS: u32 = 120;
  let mut svc = make_service(TTL_SECS);
  drive_to_established(&mut svc);
  let mut now = svc.poll_timeout().expect("periodic re-announce");

  // Spend v6's patience.
  for _ in 0..=MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = svc.lifecycle_deadline.expect("re-armed");
  }
  assert!(
    !svc.partial_rounds[V6].in_good_standing(),
    "v6 must be out of good standing before the recovery"
  );

  // v6 carries the next one. Its counter clears and its anchor moves to now, so
  // both families are fresh and the schedule is the plain periodic one.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "a delivery clears the family's own patience — including the latch that took \
     it out of good standing"
  );
  assert!(
    svc.has_fully_announced().get(),
    "…and, unlike an excusal, opens the reclaim-cancel gate"
  );
  let next = svc.lifecycle_deadline.expect("re-armed");
  assert_eq!(
    next.0 - at.0,
    96_000,
    "with both families freshly refreshed the deadline is the plain periodic one"
  );
}

/// Amendment 2, stated as the flooding hazard rather than as a deadline value: a
/// chronically dead but OBLIGATED family must not hold the deadline permanently
/// in the past.
///
/// Its anchor freezes the moment it stops delivering, so a rule that kept
/// consulting it would compute a deadline that is always overdue and re-arm the
/// HEALTHY family at the one-second floor for as long as the dead family stays
/// dead — one defect traded for another, and a per-link §8.3 violation on the link
/// that works.
#[test]
fn a_chronically_dead_family_stops_driving_the_schedule() {
  const TTL_SECS: u32 = 120;
  let mut svc = make_service(TTL_SECS);
  drive_to_established(&mut svc);
  let mut now = svc.poll_timeout().expect("periodic re-announce");

  let mut gaps: std::vec::Vec<u64> = std::vec::Vec::new();
  for _ in 0..12 {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = svc.lifecycle_deadline.expect("re-armed");
    gaps.push(now.0 - at.0);
  }

  let floored = gaps.iter().filter(|g| **g <= 1_000).count();
  assert!(
    floored <= usize::from(MAX_PARTIAL_ROUNDS),
    "only the rounds inside v6's own patience may sit at the §8.3 floor; after \
     that the core has stopped waiting for it and v4 must be back on the periodic \
     cadence. gaps were {gaps:?} ms"
  );
  assert!(
    gaps.iter().rev().take(6).all(|g| *g == 96_000),
    "the healthy family must settle on the plain 0.8·TTL cadence, not be flooded \
     chasing a family the core has given up on; gaps were {gaps:?} ms"
  );
  assert!(
    !svc.partial_rounds[V6].in_good_standing(),
    "…which is exactly the fact that took v6 out of good standing"
  );
}

/// Part C's counter rule, in the direction that matters for RFC 6762 §8.1: an
/// all-miss round must touch NO per-family counter.
///
/// Read naively, "excused after MAX_PARTIAL_ROUNDS of its own misses" would let a
/// streak of rounds that reached NO wire walk a family into excusal, and the
/// §8.1 requirement that a name be probed before it is claimed rests on the
/// excusal being unreachable from silence.
#[test]
fn an_all_miss_round_advances_no_per_family_counter() {
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  for round in 0..8 {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::NONE);
    assert_eq!(
      svc.partial_rounds,
      [FamilyPatience::default(); 2],
      "round {round}: nothing reached a wire, so no obligation was met and none \
       may be written off — in either direction"
    );
    assert!(
      matches!(svc.state(), ServiceState::Announcing(0)),
      "round {round}: a phase may never advance from silence; got {:?}",
      svc.state()
    );
    now = svc.lifecycle_deadline.expect("a failed round retries flat");
  }
  assert!(
    !svc.advertises_instance(),
    "nothing reached a wire across any of those rounds"
  );

  // The same holds when all-miss rounds are INTERLEAVED with honest partials: the
  // silent rounds neither spend nor refund, so the bound still lands on the
  // partials alone.
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);
  for _ in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = svc.lifecycle_deadline.expect("re-armed");
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::NONE);
    now = svc.lifecycle_deadline.expect("re-armed");
  }
  assert_eq!(
    svc.partial_rounds[V6].missed, MAX_PARTIAL_ROUNDS,
    "exactly the partial rounds are counted"
  );
}

/// An all-miss round leaves counters alone because nothing was delivered — but a
/// family reported `Unobligated` in that round is not describing the round, it is
/// describing itself: its socket went away.
///
/// The charge it leaves behind belongs to a family that no longer exists. Carried
/// across the gap it excuses the family the instant it returns — written off
/// after a SINGLE offer, having spent the bound while unreachable — which is
/// precisely the RFC 6762 §8.1 guarantee (the name is probed on the link before
/// it is claimed) that the bound exists to protect.
#[test]
fn an_obligation_gap_in_an_all_miss_round_refunds_the_returning_family() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  // Charge v6 to the bound with honest partials.
  for _ in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = at;
  }
  assert_eq!(svc.partial_rounds[V6].missed, MAX_PARTIAL_ROUNDS);
  assert!(matches!(svc.state(), ServiceState::Probing(0)));

  // v6's socket goes away in a round that reached NO wire.
  let at = emit_probe(&mut svc, now);
  svc.note_delivery(
    at,
    TransmitDelivery::new(FamilyDelivery::Missed, FamilyDelivery::Unobligated),
  );
  now = at;
  assert!(
    matches!(svc.state(), ServiceState::Probing(0)),
    "nothing reached a wire, so no phase may move; got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.partial_rounds[V6],
    FamilyPatience::default(),
    "the departed family owes nothing and is behind on nothing — and its \
     coverage bit stays CLEAR, because coverage records an actual delivery and \
     this round had none"
  );

  // v6 comes back. It is newly obligated, so it is owed the whole offer
  // sequence, and the excusal lands only on the round after the bound is spent.
  for round in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    assert!(
      matches!(svc.state(), ServiceState::Probing(0)),
      "round {round}: the returned family has been asked at most {} times, so \
       §8.1 forbids advancing past it; got {:?}",
      round + 1,
      svc.state()
    );
    now = at;
  }
  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "the bound is spent on genuine re-arms, so the excusal lands on the round \
     after them; got {:?}",
    svc.state()
  );
}

/// The refund is for the family that TRANSITIONED, and nobody else: a family that
/// genuinely missed the same silent round keeps every bit of its charge, or an
/// alternating partial/silent pattern would evade the bound forever.
#[test]
fn an_obligation_gap_refunds_only_the_family_that_left() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  // Charge v4 this time, so the family still obligated in the silent round is
  // the one carrying a charge.
  for _ in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V6_ONLY);
    now = at;
  }
  assert_eq!(svc.partial_rounds[V4].missed, MAX_PARTIAL_ROUNDS);

  let at = emit_probe(&mut svc, now);
  svc.note_delivery(
    at,
    TransmitDelivery::new(FamilyDelivery::Missed, FamilyDelivery::Unobligated),
  );
  assert_eq!(
    svc.partial_rounds[V4].missed, MAX_PARTIAL_ROUNDS,
    "v4 is still obligated and still owed the datagram — silence neither spends \
     nor refunds its bound"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(0)),
    "…and the phase still cannot move out of silence; got {:?}",
    svc.state()
  );
}

/// The same transition, seen through the latch that survives an advance: a family
/// the core has STOPPED WAITING FOR loses the right to drive the per-family
/// refresh schedule, and that latch must not outlive the family it describes.
///
/// A returned family has not been given up on; leaving it latched keeps it out of
/// the refresh schedule indefinitely, so its own records would be left to expire
/// in its peers' caches while the healthy family alone paced the announcements.
#[test]
fn an_obligation_gap_clears_the_stalled_latch() {
  let mut svc = make_service(120);
  drive_to_established(&mut svc);
  let mut now = svc.poll_timeout().expect("periodic re-announce");

  // Spend v6's patience: the round after the bound excuses it and latches it out
  // of good standing.
  for _ in 0..=MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = svc.lifecycle_deadline.expect("re-armed");
  }
  assert!(
    !svc.partial_rounds[V6].in_good_standing(),
    "v6 must be latched out of good standing before the gap"
  );

  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(
    at,
    TransmitDelivery::new(FamilyDelivery::Missed, FamilyDelivery::Unobligated),
  );
  assert!(
    svc.partial_rounds[V6].in_good_standing(),
    "the latch describes a family the core gave up on; that family is gone, and \
     the one that comes back is owed its refreshes like any newly obligated link"
  );
}

/// The same transition, seen through the bit that completes a phase without any
/// single round reaching every family: COVERAGE must not survive an obligation
/// gap either.
///
/// Coverage claims that THIS family already carried the datagram still
/// outstanding. A family that leaves the obligated set and returns is a new link
/// which has carried nothing, so a stale bit lets the next round read
/// `all(covered)` and advance the phase on PRE-GAP evidence — the returned family
/// is never required to receive the current datagram at all, which is exactly
/// what RFC 6762 §8.1 forbids for a name being claimed.
#[test]
fn an_obligation_gap_clears_the_coverage_bit() {
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  // v6 carries the announcement; v4 misses. v6 is now covered for this datagram.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V6_ONLY);
  assert!(
    svc.partial_rounds[V6].covered,
    "the family that carried the datagram is covered for it"
  );
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "v4 has not been told yet, so the phase holds; got {:?}",
    svc.state()
  );
  now = svc.lifecycle_deadline.expect("re-armed");

  // v6's socket goes away in a round that reached NO wire.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(
    at,
    TransmitDelivery::new(FamilyDelivery::Missed, FamilyDelivery::Unobligated),
  );
  assert_eq!(
    svc.partial_rounds[V6],
    FamilyPatience::default(),
    "the departed family leaves NOTHING behind — its coverage describes a link \
     that no longer exists"
  );
  now = svc.lifecycle_deadline.expect("a failed round retries flat");

  // v6 comes back and misses while v4 delivers.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "the returned family has carried nothing since the gap, so this round is \
     PARTIAL: the phase may not advance on coverage earned by the link that went \
     away; got {:?}",
    svc.state()
  );
}

/// The capacity-one transport at the CORE's own seam: the families take turns, so
/// no single round reaches both and NEITHER family is failing.
///
/// A shared counter read this as one chronically failing link and excused its way
/// through the lifecycle. A per-family counter correctly refuses to excuse either
/// — but then nothing would ever advance, because a family's own count resets on
/// its own delivery and neither can reach the bound. The phase advances instead on
/// COVERAGE: a re-arm is lossless, so the same probe index / announcement content
/// reaching v4 in one round and v6 in the next has been asked and told on both.
#[test]
fn alternating_families_advance_the_phase_without_spending_patience() {
  let mut svc = make_service(120);
  let mut now = drive_to_announcing_zero(&mut svc);

  // Round 1: v4 carries it. The phase holds — v6 has not been told yet.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "one family is not every family; got {:?}",
    svc.state()
  );
  now = svc.lifecycle_deadline.expect("re-armed");

  // Round 2: the driver hands the slot to the family that missed, and the SAME
  // announcement reaches it. Both families have now heard it.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V6_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "both families have carried this announcement, so the §8.3 phase advances; \
     got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "neither family is failing, so neither may be left out of good standing — \
     stalling one here is what puts the schedule back to per-round anchoring"
  );
  assert!(
    !svc.has_fully_announced().get(),
    "no ONE datagram was confirmed by every family, so the reclaim-cancel gate \
     stays shut — conservative, exactly as for an excused advance"
  );

  // It keeps advancing: two more alternating rounds reach Established.
  for delivery in [TransmitDelivery::V4_ONLY, TransmitDelivery::V6_ONLY] {
    now = svc.lifecycle_deadline.expect("re-armed");
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, delivery);
  }
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "a capacity-one transport that serves both families in turn must still \
     establish the service"
  );
}

/// A family that is obligated but permanently unable to carry anything — the
/// dual-stack host whose IPv6 binds but has no multicast route, so every
/// `send_to(ff02::fb)` fails — must be written off ONCE, not re-proven per phase.
///
/// `missed` restarts at every advance, so a bound read from it alone hands the same
/// dead family `MAX_PARTIAL_ROUNDS` fresh re-arms in every §8.1 probe step and
/// every §8.3 announcement step. The rounds themselves are cheap; the ladder is
/// not. Each re-arm is a real unsolicited response on the HEALTHY link, and §8.3
/// requires the next interval to at least double, so the extra announcing rounds
/// are paid for in rungs — 1 + 2 + 4 + 8 + 16 s of them before the second
/// announcement is even reached.
///
/// So the §8.3 spacing is not what this bounds, and must not be: what it bounds is
/// the NUMBER of unsolicited responses the dead family costs. §8.3 asks for at
/// least two, and the healthy link gets exactly the two it would get if the dead
/// family were simply absent — the whole write-off is instead paid once, in §8.1
/// probe rounds at that section's own 250 ms cadence.
#[test]
fn a_written_off_family_is_not_re_proven_in_every_phase() {
  let (healthy_at, healthy_rounds, healthy_announcements) = establish_under(TransmitDelivery::ALL);
  let (dead_at, dead_rounds, dead_announcements) = establish_under(TransmitDelivery::V4_ONLY);

  assert_eq!(
    dead_announcements, healthy_announcements,
    "the dead family may not buy itself extra §8.3 unsolicited responses on the \
     healthy link: {dead_announcements} announcements against {healthy_announcements}"
  );
  assert_eq!(
    dead_rounds,
    healthy_rounds.saturating_add(usize::from(MAX_PARTIAL_ROUNDS)),
    "the whole write-off is `MAX_PARTIAL_ROUNDS` re-arms, spent once — {dead_rounds} \
     rounds against a healthy {healthy_rounds}"
  );
  assert_eq!(
    dead_at.0.saturating_sub(healthy_at.0),
    u64::from(MAX_PARTIAL_ROUNDS) * schedule::rfc::PROBE_INTERVAL.as_millis() as u64,
    "…and those re-arms land in `Probing(0)`, where §8.1's flat 250 ms interval \
     governs, so none of them climbs the §8.3 ladder: Established at {} ms against \
     a healthy {} ms",
    dead_at.0,
    healthy_at.0
  );
}

/// The write-off is undone by the family's OWN delivery, and what that hands back
/// is the WHOLE bound.
///
/// Skipping the bound for a family currently latched `stalled` must not decay into
/// skipping it for one that has since recovered. Reading "has ever stalled" rather
/// than "is stalled" would excuse a returned link after a SINGLE offer — it would
/// have spent the bound while unreachable — which is exactly the RFC 6762 §8.1
/// guarantee (the name is probed on the link before it is claimed) that the bound
/// exists to protect. That is a correctness regression, not an optimisation, and it
/// is the failure this test is here for.
#[test]
fn a_recovered_family_is_owed_the_whole_bound_again() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  // v6 spends the bound and is written off on the round after it.
  for _ in 0..=MAX_PARTIAL_ROUNDS {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    now = at;
  }
  assert!(
    svc.partial_rounds[V6].stalled,
    "the excusal must take v6 out of good standing"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "…having advanced §8.1 by exactly one step; got {:?}",
    svc.state()
  );

  // While it stays down the write-off stands: the next partial advances the
  // sequence straight away rather than re-spending a bound already spent.
  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Probing(2)),
    "a family the core has already stopped waiting for must not hold the phase \
     again; got {:?}",
    svc.state()
  );
  now = at;

  // Silence still advances nothing, latch or no latch — an excusal reachable from
  // a round that touched no wire would let the name be claimed unprobed.
  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::NONE);
  assert!(
    matches!(svc.state(), ServiceState::Probing(2)),
    "no phase may advance out of silence; got {:?}",
    svc.state()
  );
  assert!(
    svc.partial_rounds[V6].stalled,
    "…and a silent round neither spends nor refunds the write-off"
  );
  now = at;

  // v6 comes back and carries the probe. The latch clears with the rest of its
  // patience, and §8.1 completes.
  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "a delivery clears the whole of the family's patience, latch included"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(3)),
    "the third probe was confirmed by every obligated family, which enters RFC \
     6762 §8.1's settling window — probing stays active for 250 ms more, so this \
     is Probing(3) and not yet Announcing; got {:?}",
    svc.state()
  );
  now = at;

  // Close that window so the §8.3 rounds below start from `Announcing(0)`,
  // exactly where they did before it existed. It costs no datagram, so the
  // announcement counters this test is about are untouched by it.
  now = svc
    .poll_timeout()
    .expect("the §8.1 settling window always re-arms");
  svc.tick_for_test(now).unwrap();
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "the settling window closes into announcing; got {:?}",
    svc.state()
  );

  // …and now it fails again. This is a NEW failure and is owed the whole bound: the
  // §8.3 phase must hold for `MAX_PARTIAL_ROUNDS` rounds before the next excusal,
  // exactly as it would for a family that had never stalled.
  for round in 0..MAX_PARTIAL_ROUNDS {
    let at = emit_announcement(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::V4_ONLY);
    assert!(
      matches!(svc.state(), ServiceState::Announcing(0)),
      "round {round}: the returned family has been told at most {round} times, so \
       the phase may not advance past it; got {:?}",
      svc.state()
    );
    assert_eq!(
      svc.partial_rounds[V6].missed,
      round + 1,
      "round {round}: the recovered family's budget is spent from the top"
    );
    now = svc
      .lifecycle_deadline
      .expect("a partial announcement always re-arms");
  }
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert!(
    matches!(svc.state(), ServiceState::Announcing(1)),
    "the excusal lands on the round after the fresh bound is spent; got {:?}",
    svc.state()
  );
  now = svc.lifecycle_deadline.expect("an excused advance re-arms");

  // And the recovery path stays open: when v6 carries an announcement the phase
  // takes the full credit a delivery earns, which no excusal ever did.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "the recovered family is still served the §8.3 sequence to its end"
  );
  assert!(
    svc.has_fully_announced().get(),
    "…and one complete announcement reached every obligated link, which opens the \
     reclaim-cancel gate an excused advance leaves shut"
  );
  assert!(
    svc.partial_rounds[V6].in_good_standing(),
    "…and puts v6 back in charge of its own refresh schedule"
  );
}

// ── the confirm-before-anything contract ──────────────────────────────

/// A lifecycle deadline that fires while a datagram is still unconfirmed must
/// queue NOTHING.
///
/// The transmit queue is drained by position, not by deadline, so an entry
/// pushed under a live commit token survives the confirm and then fires the
/// instant the token clears — ignoring the deadline the confirm installed for
/// the phase it actually landed the service in.
#[test]
fn a_lifecycle_timeout_queues_nothing_while_a_datagram_is_unconfirmed() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_probing_zero(&mut svc);
  emit_probe(&mut svc, now);

  // A driver that parks the datagram lets the re-armed probe deadline fire.
  let due = svc
    .poll_timeout()
    .expect("the probe deadline is re-armed at the fire site");
  svc.tick_for_test(due).unwrap();
  assert!(
    svc.peek_pending().is_none(),
    "a lifecycle deadline firing under a live commit token must queue nothing; \
     queue={:?}",
    svc.pending_transmits
  );

  // The confirm advances §8.1 and installs the deadline that governs from here.
  svc.note_delivery(due, TransmitDelivery::ALL);
  assert!(
    matches!(svc.state(), ServiceState::Probing(1)),
    "the delivered probe advances one §8.1 step; got {:?}",
    svc.state()
  );
  let armed = svc
    .lifecycle_deadline
    .expect("the confirm re-arms the next probe");
  let mut buf = std::vec![0u8; 4096];
  assert!(
    svc.poll_transmit(due, &mut buf).unwrap().is_none(),
    "no queued transmit may outlive the confirm and pre-empt the {armed:?} \
     deadline it installed"
  );
}

/// Several lifecycle deadlines can fire while one datagram sits unconfirmed, and
/// `push_pending` does not deduplicate. Each fire would otherwise add another
/// entry, so the confirm would be followed by a burst that walks the §8.1
/// sequence at ~0 ms spacing — a queued probe carries no sequence index, so every
/// drained entry advances a stage. RFC 6762 §8.1 wants 250 ms between probes and
/// three probes on the wire before the name is claimed.
#[test]
fn accumulated_lifecycle_deadlines_cannot_burst_after_the_confirm() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_probing_zero(&mut svc);
  let mut at = emit_probe(&mut svc, now);

  for _ in 0..3 {
    at = svc.poll_timeout().expect("the probe deadline stays armed");
    svc.tick_for_test(at).unwrap();
  }
  svc.note_delivery(at, TransmitDelivery::ALL);
  assert_eq!(
    svc.probe_count, 1,
    "exactly one probe reached the wire, so §8.1 advanced exactly one step"
  );

  let mut buf = std::vec![0u8; 4096];
  let mut burst = 0usize;
  while let Ok(Some(_)) = svc.poll_transmit(at, &mut buf) {
    burst += 1;
    svc.note_delivery(at, TransmitDelivery::ALL);
  }
  assert_eq!(
    burst, 0,
    "the deadlines that fired under the live token left {burst} datagram(s) to \
     drain at once"
  );
  assert_eq!(
    svc.probe_count, 1,
    "…and the §8.1 sequence stands where the single delivered probe left it"
  );
}

/// The same guard on the `Established` periodic re-announce: a refresh deadline
/// firing under a live token must not leave an announcement to fire the moment
/// the confirm clears, which would put two unsolicited responses on the wire
/// inside the one-second interval RFC 6762 §8.3 sets as the floor.
#[test]
fn an_established_refresh_queues_nothing_while_a_datagram_is_unconfirmed() {
  let mut svc = make_non_compliant_service(120);
  drive_to_established(&mut svc);
  let due = svc
    .poll_timeout()
    .expect("an Established service re-announces periodically");
  let at = emit_announcement(&mut svc, due);

  let next = svc
    .poll_timeout()
    .expect("the refresh deadline is re-armed at the fire site");
  svc.tick_for_test(next).unwrap();
  assert!(
    svc.peek_pending().is_none(),
    "queue={:?}",
    svc.pending_transmits
  );

  svc.note_delivery(at, TransmitDelivery::ALL);
  let mut buf = std::vec![0u8; 4096];
  assert!(
    svc.poll_transmit(at, &mut buf).unwrap().is_none(),
    "the confirm's own re-arm governs the next refresh"
  );
}

/// The ordering is not type-checkable, so the debug-build assertions are what a
/// non-compliant driver actually trips. They are what turns a silent state
/// corruption into a failure in that driver's own test suite.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "still awaiting Service::note_transmit_outcome")]
fn handle_timeout_under_a_live_commit_token_trips_the_contract_assertion() {
  let mut svc = make_service(120);
  let now = drive_to_probing_zero(&mut svc);
  let at = emit_probe(&mut svc, now);
  let _ = svc.tick_for_test(at.advance(300));
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "still awaiting Service::note_transmit_outcome")]
fn handle_event_under_a_live_commit_token_trips_the_contract_assertion() {
  let mut svc = make_service(120);
  let now = drive_to_probing_zero(&mut svc);
  let at = emit_probe(&mut svc, now);
  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::TentativeProbe);
}

/// `periodic_refresh_secs` is `ttl * 80 / 100` with integer division, so TTL 0
/// and TTL 1 both truncate to a ZERO-second refresh interval: an `Established`
/// service re-arms at `now` and re-announces on every tick. Registration rejects
/// those TTLs (`MIN_SERVICE_TTL_SECS`) and `Service` cannot be built any other
/// way, so this floor is defence in depth behind that guard — and it mirrors the
/// floor `partial_announce_deadline` already applies to the same quantity.
#[test]
fn the_periodic_refresh_interval_never_re_arms_at_now() {
  let now = FakeInstant::zero();
  for ttl in [0u32, 1, 2] {
    let due = re_announce_deadline(now, ttl).expect("a 1 s offset is representable");
    assert!(
      due.0 >= 1_000,
      "a {ttl} s TTL re-armed the periodic refresh {} ms out, so an Established \
       service would repump every tick",
      due.0
    );
  }
}

/// The confirm anchors at the EARLIEST family acceptance, and the fold now lives
/// in the core rather than in each driver.
///
/// An anchor may only ever UNDERSTATE how fresh a family's peers are: taking the
/// earliest schedules the next transmission sooner than strictly needed, while
/// taking the latest — or a clock read after the fan-out — would backdate every
/// family's freshness by however long the slowest one took and push a healthy
/// family's next send past its records' TTL. Driving the same round in both
/// family orders pins that the fold is a `min` and not "whichever came second".
#[test]
fn the_confirm_anchors_at_the_earliest_family_acceptance() {
  for swapped in [false, true] {
    let mut svc = make_service(120);
    let mut buf = std::vec![0u8; 4096];
    draw_first_probe(&mut svc, &mut buf);

    let early = FakeInstant(1_000);
    let late = FakeInstant(4_000);
    // A driver's own post-fan-out reading, far later than either acceptance. It
    // is the FALLBACK and must not be reached while some family accepted.
    let fallback = FakeInstant(9_000);
    let (v4, v6) = if swapped {
      (
        FamilyAttempt::Accepted { at: late },
        FamilyAttempt::Accepted { at: early },
      )
    } else {
      (
        FamilyAttempt::Accepted { at: early },
        FamilyAttempt::Accepted { at: late },
      )
    };
    let _ = svc.note_transmit_outcome(fallback, v4, v6);

    let due = svc
      .poll_timeout()
      .expect("a confirmed probe re-arms the next one");
    let from_early = probe_deadline_probe_1(early);
    assert_eq!(
      due, from_early,
      "the next probe must be scheduled from the EARLIEST acceptance, not from \
       the late family's and not from the driver's post-fan-out reading"
    );
  }
}

/// A §8.1 probe or a §8.3 announcement that NO transport can ever carry retires
/// its service.
///
/// It is a liveness defect and not wire noise: the core re-arms a sustained
/// datagram until every obligated family accepts it, so a service whose bytes are
/// impossible would probe or announce forever with nothing on any wire and never
/// reach `Established`. No patience bound rescues it either — the core's patience
/// excuses a MISSING family, not a round that can succeed on none of them.
#[test]
fn a_permanently_oversized_sustained_datagram_retires_its_service() {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let now = draw_first_probe(&mut svc, &mut buf);

  let (confirm, _) = svc.note_transmit_outcome(
    now,
    FamilyAttempt::Refused { permanent: true },
    FamilyAttempt::NoSocket,
  );
  assert!(
    confirm.retire_producer(),
    "the one family this host has refused the datagram's SIZE, so re-offering \
     these exact bytes can never put them on a wire"
  );
  assert!(
    !confirm.any_delivered(),
    "and nothing reached a wire, so the confirm latches no goodbye ownership"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Probing(0),
    "the confirm still spends the commit token and advances nothing, so the \
     driver's retirement runs on a settled service"
  );
}

/// A round that is merely FAILING retires nothing, however badly.
///
/// Reading a transient refusal as permanent would destroy a healthy
/// advertisement over a full send buffer, so every may-clear outcome vetoes the
/// verdict — including a shut wire gate, whose very next round carries the SAME
/// datagram.
#[test]
fn a_transient_failure_never_retires_a_service() {
  for (v4, v6) in [
    (
      FamilyAttempt::Refused { permanent: true },
      FamilyAttempt::Refused { permanent: false },
    ),
    (
      FamilyAttempt::Refused { permanent: true },
      FamilyAttempt::GateShut,
    ),
    (
      FamilyAttempt::Refused { permanent: true },
      FamilyAttempt::WouldBlock,
    ),
    (
      FamilyAttempt::Refused { permanent: false },
      FamilyAttempt::Refused { permanent: false },
    ),
  ] {
    let mut svc = make_service(120);
    let mut buf = std::vec![0u8; 4096];
    let now = draw_first_probe(&mut svc, &mut buf);
    let (confirm, _) = svc.note_transmit_outcome(now, v4, v6);
    assert!(
      !confirm.retire_producer(),
      "{} / {}: a family that may carry the same datagram on a later round is \
       waited for",
      v4.as_str(),
      v6.as_str()
    );
  }
}

/// A ONE-SHOT reply that cannot be sent retires nothing.
///
/// It costs exactly one unanswered question — the querier re-asks — and retiring
/// on one would let any remote peer tear down a healthy established service by
/// asking it something whose answer does not fit.
#[test]
fn a_permanently_oversized_one_shot_reply_never_retires_a_service() {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  // Drive to Established so the next due datagram is not a lifecycle one.
  for _ in 0..40 {
    now = now.advance(300);
    svc.tick_for_test(now).unwrap();
    if svc.poll_transmit(now, &mut buf).unwrap().is_some() {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      break;
    }
  }
  assert_eq!(svc.state(), ServiceState::Established);

  // A §6 multicast reply to an on-link question.
  inject_question_to_set_response_deadline(&mut svc, now);
  now = now.advance(1_000);
  svc.tick_for_test(now).unwrap();
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("an answered question emits a reply");
  assert_eq!(
    tx.obligation(),
    TransmitObligation::OneShot,
    "a reply is fire-and-forget; the core never re-arms it"
  );

  let (confirm, _) = svc.note_transmit_outcome(
    now,
    FamilyAttempt::Refused { permanent: true },
    FamilyAttempt::Refused { permanent: true },
  );
  assert!(
    !confirm.retire_producer(),
    "an undeliverable reply is one lost answer, not a dead producer"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "and the service survives it"
  );
}
