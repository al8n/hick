use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

#[test]
fn rename_handoff_withdraws_only_advertised_instance_records() {
  // if §7.1 KAS let only a SUBSET of the instance records onto the wire
  // before a conflict rename, the rename goodbye must withdraw exactly that
  // subset — not all of PTR/SRV/TXT, which would flush a peer's matching
  // same-name record this responder never sent. The Service captures that subset
  // into the handoff (instance ownership latched at rename time); the endpoint's
  // detached item then emits only those records.
  let mut svc = make_service(120);
  // A probe on the wire first: §8.1 acts on a conflicting RESPONSE only once one
  // has been sent. The stimulus is a response because a §8.2 tiebreak loss now
  // DEFERS and keeps the name, while this fixture needs a rename.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  // The old name advertised ONLY its PTR (SRV/TXT were KAS-suppressed on the one
  // confirmed response before the rename).
  svc.goodbye.all.ptr = [true; 2];

  // An existing owner answers with a DIFFERING SRV (port 9999 > ours 631) → §8.1
  // deferral → rename.
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  let now = t0.advance(500);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.name().as_str().contains("-1"),
    "service should have renamed"
  );

  // The handoff carries ONLY the advertised PTR — the KAS-suppressed SRV/TXT are
  // not in the ownership set, so the endpoint's goodbye never withdraws them.
  let RenameGoodbyeHandoff {
    owned: old_owned, ..
  } = svc
    .take_rename_goodbye_handoff()
    .expect("a rename of an (PTR-)announced service must hand off the old-name goodbye");
  assert!(
    v4_half(&old_owned).ptr(),
    "the advertised PTR is in the handoff ownership"
  );
  assert!(
    !v4_half(&old_owned).srv() && !v4_half(&old_owned).txt(),
    "the KAS-suppressed SRV/TXT must NOT be in the handoff ownership"
  );
  assert!(
    v4_half(&old_owned).a_slice().is_empty() && v4_half(&old_owned).aaaa_slice().is_empty(),
    "a rename handoff is instance-only — never host A/AAAA"
  );
}

#[test]
fn advertised_host_addrs_are_the_emitted_subset_not_configured() {
  // advertised_a_addrs / advertised_aaaa_addrs report the per-address
  // CONFIRMED-emitted set (goodbye.a/aaaa), NOT the configured records. The
  // driver builds its shared-host retention set from this, so it must never
  // over-retain a configured address that §7.1 KAS kept off the wire.
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("p._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut records = ServiceRecords::new(stype, inst, host, 631, 120);
  let a1 = core::net::Ipv4Addr::new(10, 0, 0, 2);
  let a2 = core::net::Ipv4Addr::new(10, 0, 0, 3);
  records.add_a(a1);
  records.add_a(a2);
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  assert!(
    svc.advertised_a_addrs().is_empty(),
    "nothing advertised before any confirmed send"
  );
  // A confirmed response that emitted ONLY a2 (a1 was KAS-suppressed).
  svc.goodbye.record_emitted(
    &respond::EmittedRecords::new(
      false,
      false,
      false,
      std::vec![a2],
      std::vec::Vec::new(),
      false,
      false,
    ),
    [true; 2],
    SendClass::Multicast,
  );
  assert_eq!(
    svc.advertised_a_addrs(),
    [a2],
    "only the emitted address is advertised"
  );
  assert_eq!(
    svc.records().a_addrs_slice(),
    [a1, a2],
    "the configured set still has both — advertised must NOT equal configured"
  );
}

#[test]
fn no_goodbye_after_final_probe_before_first_announcement() {
  // reaching Announcing(0) is NOT sufficient. Until an
  // announcement datagram is actually emitted, peers have cached nothing,
  // so removal in this window must NOT produce a goodbye (which could
  // otherwise withdraw a different responder's record for the same name).
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  let mut reached = false;
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    if svc.state() == ServiceState::Announcing(0) {
      // Reached Announcing(0): the third probe was confirmed but no
      // announcement has been confirmed/emitted yet, so `announce_emitted`
      // is still false.
      reached = true;
      break;
    }
    // Drain + CONFIRM probes on the way to Announcing; probes
    // don't make a service cache-visible, so they must not enable a goodbye.
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
  }
  assert!(
    reached,
    "service should reach Announcing(0) within 20 ticks"
  );
  // Reaching Announcing(0) without an emitted announcement must leave nothing
  // withdrawable: the goodbye-ownership latch (captured by the withdrawal
  // snapshot) owns no records and no host addresses.
  let snap = svc.withdrawal_snapshot();
  assert!(
    !v4_half(&snap.owned).ptr()
      && !v4_half(&snap.owned).srv()
      && !v4_half(&snap.owned).txt()
      && !v4_half(&snap.owned).subtypes()
      && v4_half(&snap.owned).a_slice().is_empty()
      && v4_half(&snap.owned).aaaa_slice().is_empty(),
    "no goodbye until an announcement has actually been emitted"
  );
}

#[test]
fn delivered_response_before_first_announcement_latches_goodbye_ownership() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  // a §6.7 legacy reply (or multicast question response) DELIVERED
  // while the service is still in Announcing(0) — before the first §8.3
  // announcement is confirmed — puts our positive-TTL records on the wire, so
  // peers may cache them. The goodbye-ownership guards must latch on that
  // confirmed delivery; otherwise an early unregister/conflict leaves peers
  // with stale records and no goodbye. (poll_transmit drains legacy replies
  // before the announcement queue, so this window is reachable.)
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];

  // Drive through probing to Announcing(0), confirming each probe; stop the
  // instant we reach Announcing(0), BEFORE any announcement is emitted.
  let mut now = FakeInstant::zero();
  // Via the shared helper: it checks the state after `handle_timeout`, not only
  // inside the drain loop, so it sees `Announcing(0)` on the tick that RFC 6762
  // §8.1's post-third-probe settling window closes — a transition that costs no
  // datagram and therefore never appears mid-drain.
  now = drive_to_announcing_zero(&mut svc);
  assert!(matches!(svc.state(), ServiceState::Announcing(0)));
  assert!(
    !svc.advertises_host() && !svc.goodbye.any_instance(),
    "precondition: nothing advertised/withdrawable before any send"
  );

  // A legacy querier (source port != 5353) asks for our PTR record — queues a
  // §6.7 unicast reply that poll_transmit drains immediately (ahead of any
  // announcement).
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

  // poll_transmit emits the legacy reply (unicast to the querier) — NOT an
  // announcement; the service is still Announcing(0).
  let tx = svc
    .poll_transmit(now, &mut buf)
    .unwrap()
    .expect("a legacy reply should be emitted");
  assert_eq!(
    tx.dst(),
    legacy_src,
    "legacy reply is unicast to the querier"
  );
  // the §6.7 legacy reply is NOT KAS-filtered — it carries the FULL
  // positive-TTL record set (PTR/SRV/TXT + the host A), so the commit token
  // records every record actually emitted.
  match &svc.awaiting_confirm {
    Some(AwaitingConfirm::Response(e, _, _)) => assert!(
      e.ptr() && e.srv() && e.txt() && !e.a_slice().is_empty(),
      "a legacy reply emits all instance records plus the host A"
    ),
    other => panic!("expected a Response commit token, got {other:?}"),
  }
  assert!(matches!(svc.state(), ServiceState::Announcing(0)));

  // Confirm delivery → goodbye ownership latches for every emitted record, even
  // though no announcement has been confirmed and the phase is unchanged.
  svc.note_delivery(now, TransmitDelivery::ALL);
  // a legacy reply emits the full set, so BOTH the instance records and
  // the host address latch (earlier the emitted host A was wrongly left
  // unlatched, leaving it unwithdrawn on a later goodbye).
  assert!(
    svc.goodbye.any_instance(),
    "a delivered legacy reply latches the instance records it emitted"
  );
  assert!(
    svc.goodbye.any_host(),
    "the legacy reply also emitted the host A, so host ownership latches"
  );
  assert!(
    matches!(svc.state(), ServiceState::Announcing(0)),
    "a response must NOT advance the announce phase; got {:?}",
    svc.state()
  );
}

/// The exposure is per family at its SOURCE, across every path that latches one:
/// the §8.3 announcement, a §7.1-filtered response, the §9 rename handoff, and
/// the snapshot a forced withdrawal hands to `Endpoint::unregister_service`.
///
/// Without this the endpoint-level tests above would be testing their own
/// fixtures: `GoodbyeOwnership` is where the family fact is either kept or lost.
#[test]
fn goodbye_ownership_latches_only_the_delivering_family() {
  let ip = core::net::Ipv4Addr::new(192, 168, 1, 10);
  let mut g = GoodbyeOwnership::default();
  // An announcement IPv4 accepted and IPv6 refused.
  g.record_emitted(
    &respond::EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      true,
    ),
    [true, false],
    SendClass::Multicast,
  );
  let [v4, v6] = g.per_family();
  assert!(
    v4.srv() && v4.txt() && v4.nsec() && v4.a_slice() == [ip],
    "IPv4 carried the whole announcement"
  );
  assert!(
    v6.is_empty() && !v6.nsec(),
    "IPv6 refused it, so it exposed nothing at all"
  );

  // A §7.1-filtered response that emitted only the TXT, this time on IPv6 alone.
  g.record_emitted(
    &respond::EmittedRecords::new(
      false,
      false,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      false,
    ),
    [false, true],
    SendClass::Multicast,
  );
  let [v4, v6] = g.per_family();
  assert!(
    v4.srv() && v4.a_slice() == [ip],
    "the IPv4 half is unchanged by a send IPv4 did not carry"
  );
  assert!(
    v6.txt() && !v6.srv() && v6.a_slice().is_empty(),
    "IPv6 exposed the TXT and nothing else — not the SRV or the address that \
     only ever went out on IPv4"
  );
}

#[test]
fn goodbye_ownership_accumulates_and_resets_instance_only() {
  // The GoodbyeOwnership contract: record_emitted OR-accumulates per
  // RECORD (a later send can't un-advertise an earlier one, and §7.1 KAS that
  // trims a subset latches only what was sent), and a conflict rename drops ONLY
  // the instance records — host addresses survive.
  let ip = core::net::Ipv4Addr::new(192, 168, 1, 10);
  let mut g = GoodbyeOwnership::default();
  assert!(!g.any_instance() && !g.any_host());
  // A response that emitted only PTR + TXT (SRV was KAS-suppressed): only those
  // two latch — NOT SRV.
  g.record_emitted(
    &respond::EmittedRecords::new(
      true,
      false,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      false,
    ),
    [true; 2],
    SendClass::Multicast,
  );
  assert!(
    g.all.ptr == [true; 2] && g.all.srv == [false; 2] && g.all.txt == [true; 2],
    "only the emitted instance records latch, and on both delivering families"
  );
  assert!(g.any_instance() && !g.any_host());
  // A later host-only send (one A address) accumulates independently.
  g.record_emitted(
    &respond::EmittedRecords::new(
      false,
      false,
      false,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    ),
    [true; 2],
    SendClass::Multicast,
  );
  assert!(
    g.any_instance() && g.any_host(),
    "records accumulate independently"
  );
  assert_eq!(g.all.a, [ip], "the emitted address is tracked");
  // A duplicate emit must not double-insert the address.
  g.record_emitted(
    &respond::EmittedRecords::new(
      false,
      false,
      false,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    ),
    [true; 2],
    SendClass::Multicast,
  );
  assert_eq!(g.all.a, [ip], "duplicate address emit is idempotent");
  g.reset_instance(); // conflict rename
  assert!(
    !g.any_instance() && g.any_host(),
    "rename drops instance records but the host name is unchanged"
  );
  assert_eq!(g.all.a, [ip], "host addresses survive the rename");
}

/// After a rename, the OLD name's goodbye is an INDEPENDENT detached item (handed
/// off + enqueued on the endpoint), so a later teardown `withdrawal_snapshot`
/// captures ONLY the CURRENT (re-announced) name — it no longer carries the old
/// name. This is the post-Commit-2 shape of the old
/// `withdrawal_snapshot_during_rename_captures_old_and_current` test: the two
/// names are now two independent items (handoff for old, snapshot for current),
/// not one combined snapshot.
#[test]
fn withdrawal_snapshot_after_rename_captures_only_current() {
  let mut svc = make_service(120);
  // A probe on the wire first, then a conflicting RESPONSE: §8.1's deferral to
  // an existing owner is what renames. A §8.2 tiebreak loss now keeps the name.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  // The original name `myprinter` was announced (instance records + its host A).
  svc.goodbye.mark_instance();
  let host_addr = core::net::Ipv4Addr::new(192, 168, 1, 10); // matches make_records
  svc.goodbye.mark_host_a(host_addr);

  // An existing owner's differing SRV (port 9999 > ours 631) → rename to
  // `myprinter-1`.
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  let now = t0.advance(500);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc.name().as_str().contains("-1"),
    "service should have renamed to `myprinter-1`"
  );

  // The rename installs a one-shot handoff for the OLD name; the driver would take
  // it and enqueue it as the endpoint's detached item. Take it here so the rest of
  // the test models the post-handoff state.
  let RenameGoodbyeHandoff {
    records: old_records,
    owned: old_owned,
    ..
  } = svc
    .take_rename_goodbye_handoff()
    .expect("the rename hands off the OLD announced name's goodbye");
  assert_eq!(
    old_records.instance().as_str(),
    "myprinter._ipp._tcp.local.",
    "the handoff carries the OLD instance name"
  );
  assert!(
    v4_half(&old_owned).ptr() && v4_half(&old_owned).srv() && v4_half(&old_owned).txt(),
    "the OLD name's advertised instance records are handed off"
  );
  assert!(
    v4_half(&old_owned).a_slice().is_empty() && v4_half(&old_owned).aaaa_slice().is_empty(),
    "the OLD-name handoff is instance-only (a rename never withdraws host addrs)"
  );

  // The rename cleared the instance latch (the new name has not announced yet),
  // but the host address survives (the host name is invariant across a rename).
  assert!(
    !svc.goodbye.any_instance(),
    "reset_instance must clear the instance latch after a rename"
  );
  assert!(
    svc.goodbye.all.a.contains(&host_addr),
    "the host A address survives the instance rename"
  );

  // Simulate the renamed name's CONFIRMED re-announce: its instance records are
  // back on the wire (a delivered announce re-latches the instance ownership).
  svc.goodbye.mark_instance();

  // A teardown snapshot now captures ONLY the CURRENT (re-announced) name — the
  // OLD name is already its own detached item.
  let snap = svc.withdrawal_snapshot();
  assert!(
    snap.records.instance().as_str().contains("-1"),
    "the snapshot's records must be the re-announced `myprinter-1`"
  );
  assert!(
    v4_half(&snap.owned).ptr() && v4_half(&snap.owned).srv() && v4_half(&snap.owned).txt(),
    "the CURRENT name's confirmed instance records are captured"
  );
  assert!(
    v4_half(&snap.owned).a_slice().contains(&host_addr),
    "the CURRENT (still-owned) host A address is captured for withdrawal"
  );

  // The handoff was one-shot — already consumed above, so a second take is empty.
  assert!(
    svc.take_rename_goodbye_handoff().is_none(),
    "the rename handoff is consumed exactly once"
  );
}

// ── withdrawal_snapshot tests ─────────────────────────────────────────────────

#[test]
fn withdrawal_snapshot_of_established_service_owns_its_records() {
  // An established (fully announced) service must snapshot PTR, SRV, TXT
  // ownership and the host A address it advertised.
  let mut svc = make_service(120);
  drive_to_established(&mut svc);

  let snap = svc.withdrawal_snapshot();

  // PTR/SRV/TXT must all be owned after a full announcement cycle.
  assert!(v4_half(&snap.owned).ptr(), "snapshot must own PTR");
  assert!(v4_half(&snap.owned).srv(), "snapshot must own SRV");
  assert!(v4_half(&snap.owned).txt(), "snapshot must own TXT");

  // make_records adds 192.168.1.10 — it must appear in the snapshot.
  let expected = core::net::Ipv4Addr::new(192, 168, 1, 10);
  assert!(
    v4_half(&snap.owned).a_slice().contains(&expected),
    "snapshot host_a must contain {expected}"
  );
}

#[test]
fn withdrawal_snapshot_of_never_announced_service_is_empty() {
  // A service that has not yet been announced (still in Init/Probing) has
  // emitted nothing, so the snapshot must carry an empty owned mask and no
  // host addresses.
  let mut svc = make_service(120);
  // Kick off probing (Init → Probing) but do NOT confirm any sends.
  svc.tick_for_test(FakeInstant::zero()).unwrap();

  let snap = svc.withdrawal_snapshot();

  assert!(
    !v4_half(&snap.owned).ptr(),
    "unanounced: PTR must not be owned"
  );
  assert!(
    !v4_half(&snap.owned).srv(),
    "unannounced: SRV must not be owned"
  );
  assert!(
    !v4_half(&snap.owned).txt(),
    "unannounced: TXT must not be owned"
  );
  assert!(
    !v4_half(&snap.owned).subtypes(),
    "unannounced: subtypes must not be owned"
  );
  assert!(
    v4_half(&snap.owned).a_slice().is_empty(),
    "unannounced: host_a must be empty"
  );
  assert!(
    v4_half(&snap.owned).aaaa_slice().is_empty(),
    "unannounced: host_aaaa must be empty"
  );
}

/// Teardown is the row the contract does the most work on, and the only one whose
/// violation leaves no trace: the snapshot reports what the latch holds, so an
/// unconfirmed announcement is simply absent from the §10.1 goodbye and every
/// later step sees a well-formed — merely incomplete — withdrawal. Nothing but
/// this assertion can tell the difference.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "still awaiting Service::note_transmit_outcome")]
fn withdrawal_snapshot_under_a_live_commit_token_trips_the_contract_assertion() {
  let mut svc = make_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  emit_announcement(&mut svc, now);
  let _ = svc.withdrawal_snapshot();
}

#[test]
fn record_exposure_tracks_individual_emitted_subtypes_per_family() {
  let sub_a = Name::try_from_str("_a._sub._ipp._tcp.local.").unwrap();
  let sub_b = Name::try_from_str("_b._sub._ipp._tcp.local.").unwrap();
  let mut exp = RecordExposure::default();
  assert!(!exp.any_instance());

  let e1 = respond::EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    respond::EmittedSubtypes::Subset(std::vec![sub_a.clone()]),
    false,
  );
  exp.record_emitted(&e1, [true, false]);
  assert!(exp.any_instance());

  // Re-latching the same subtype on IPv6 updates its mask rather than duplicating.
  exp.record_emitted(&e1, [false, true]);
  let e2 = respond::EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    respond::EmittedSubtypes::Subset(std::vec![sub_b.clone()]),
    false,
  );
  exp.record_emitted(&e2, [true, false]);

  let v4 = exp.project(crate::transmit::Family::V4);
  let v6 = exp.project(crate::transmit::Family::V6);
  assert_eq!(
    v4.emitted_subtypes(),
    &respond::EmittedSubtypes::Subset(std::vec![sub_a.clone(), sub_b.clone()])
  );
  assert_eq!(
    v6.emitted_subtypes(),
    &respond::EmittedSubtypes::Subset(std::vec![sub_a.clone()])
  );

  let mut merged = v6.clone();
  merged.merge_instance(&v4);
  assert_eq!(
    merged.emitted_subtypes(),
    &respond::EmittedSubtypes::Subset(std::vec![sub_a.clone(), sub_b.clone()])
  );
  let configured = [sub_a.clone(), sub_b.clone()];
  merged.clear_superseded(true, true, true, &configured, &[sub_a.clone()], true);
  assert_eq!(
    merged.emitted_subtypes(),
    &respond::EmittedSubtypes::Subset(std::vec![sub_b.clone()])
  );
  merged.clear_superseded(true, true, true, &configured, &[sub_b], true);
  assert!(merged.is_empty());

  exp.reset_instance();
  assert!(!exp.any_instance());
}
