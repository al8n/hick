use super::super::*;
use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

// ── service_resumes_probing_after_rename ───────────────────────

/// After a conflicting authoritative RESPONSE inside §8.1's probing window, the
/// service must:
///   - Eventually transition back to Init (after the rename handle_timeout).
///   - Have a non-None lifecycle_deadline (fresh probe delay).
///   - Eventually advance through Probing for the renamed instance.
///
/// The STIMULUS changed with §8.2's deferral: a peer merely PROBING this name
/// owns nothing, so losing that tiebreak now keeps the name (see
/// `tiebreak_we_lose_defers_and_reprobes`). A rename is §8.1's rule — "the
/// probing host MUST defer to the existing host, and SHOULD choose new names" —
/// and its input is a conflicting RESPONSE from a host that already HOLDS the
/// name. Every assertion about what a rename does is unchanged.
#[test]
fn service_resumes_probing_after_rename() {
  let mut svc = make_service(120);

  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  assert!(
    svc.last_now.is_some(),
    "last_now should be set after first handle_timeout"
  );

  // Put a probe on the wire first: §8.1 requires a conflicting response arriving
  // before it to be silently ignored, so the window has to be open first.
  let t0 = probe_once(&mut svc, t0);

  // An existing owner answers with a DIFFERING SRV (port 9999 against our 631).
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);

  // After handle_event: the deferral is recorded but rename has NOT happened yet.
  assert!(
    svc.probe_defeated,
    "the response must be classified as a §8.1 deferral on arrival"
  );

  // Drive the decision: advance time so the next deadline fires and the stored
  // classification is spent. The existing owner wins → rename applied.
  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();

  // After the decision handle_timeout: state must be Init.
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "state must return to Init after the §8.1 rename"
  );

  // fix: lifecycle_deadline must be Some (not None) — the service must
  // not be stranded waiting forever.
  assert!(
    svc.lifecycle_deadline.is_some(),
    "lifecycle_deadline must be scheduled after rename so probing resumes"
  );

  // Stale transmit state must be cleared.
  assert!(
    svc.pending_transmits.iter().all(|s| s.is_none()),
    "pending_transmits must be cleared on rename to avoid re-sending a stale probe"
  );
  assert!(
    svc.response_deadline.is_none(),
    "response_deadline must be cleared on rename"
  );

  // Verify the instance name was actually changed.
  assert!(
    svc.name().as_str().contains("-1"),
    "instance name should include a rename suffix: got {}",
    svc.name().as_str()
  );

  // Advance time well past any probe delay (> 250 ms) and drive the machine.
  let t2 = t1.advance(500);
  svc.tick_for_test(t2).unwrap();

  // The service must have progressed past Init into Probing.
  assert!(
    matches!(svc.state(), ServiceState::Probing(_) | ServiceState::Init),
    "service should be Probing or Init (if probe delay scheduled) after second tick; got {:?}",
    svc.state()
  );

  // Drive once more to ensure we actually reach Probing.
  let t3 = t2.advance(500);
  svc.tick_for_test(t3).unwrap();

  // By now (1500 ms past start) we must be in Probing.
  assert!(
    svc.state().is_probing(),
    "service must be Probing after rename + two handle_timeout ticks; got {:?}",
    svc.state()
  );
}

// ── HostConflict does not auto-rename ──────────────────────────

/// When Service::handle_event receives a HostConflict event it must:
///   - NOT rename the instance (state stays unchanged, name stays the same).
///   - Emit ServiceUpdate::HostConflict via poll().
#[test]
fn host_conflict_does_not_rename_instance() {
  use crate::event::{HostConflict, ServiceEvent};

  let mut svc = make_service(120);

  // Give the service a last_now so timers are initialised.
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let original_name = svc.name().as_str().to_owned();
  let original_state = svc.state();

  // Build a wire A record for "host.local." (the host name in make_records).
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [192, 168, 1, 99]);
  let (record_ref, _) = Ref::try_parse(&buf, 0).unwrap();
  let hc = HostConflict::new(record_ref, ConflictOrigin::AuthoritativeResponse, dg(1));
  svc.feed_for_test(ServiceEvent::HostConflict(hc), t0);

  // Instance name must be unchanged.
  assert_eq!(
    svc.name().as_str(),
    original_name,
    "HostConflict must NOT rename the service instance"
  );

  // State must be unchanged.
  assert_eq!(
    svc.state(),
    original_state,
    "HostConflict must NOT change the service state"
  );

  // A ServiceUpdate::HostConflict must be queued.
  let update = svc
    .poll()
    .expect("Service::poll() must return Some(ServiceUpdate::HostConflict) after HostConflict");
  assert!(
    update.is_host_conflict(),
    "poll() must return ServiceUpdate::HostConflict, got {:?}",
    update
  );

  // No further updates pending.
  assert!(
    svc.poll().is_none(),
    "only one update must be queued per HostConflict event"
  );
}

/// a host A/AAAA carrying an address WE advertise is consistent
/// rdata (our own echo / another instance sharing the host), NOT a conflict —
/// it must NOT surface a HostConflict.
#[test]
fn host_conflict_ignores_our_own_advertised_address() {
  use crate::event::{HostConflict, ServiceEvent};
  let mut svc = make_service(120); // host.local. advertises 192.168.1.10
  svc.tick_for_test(FakeInstant::zero()).unwrap();
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [192, 168, 1, 10]); // OUR address
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    FakeInstant::zero(),
  );
  assert!(
    svc.poll().is_none(),
    "an identical (our own) host A must not surface a HostConflict"
  );
}

/// control: a host A with a DIFFERENT address is a genuine §9
/// conflict and must surface HostConflict.
#[test]
fn host_conflict_surfaces_for_different_address() {
  use crate::event::{HostConflict, ServiceEvent};
  let mut svc = make_service(120);
  svc.tick_for_test(FakeInstant::zero()).unwrap();
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 99]); // NOT ours
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    FakeInstant::zero(),
  );
  assert!(
    svc.poll().is_some_and(|u| u.is_host_conflict()),
    "a different host A must surface HostConflict"
  );
}

/// a conflict rename of an ANNOUNCED service must HAND OFF the OLD name's records
/// for a TTL=0 goodbye, or peers keep the old PTR/SRV/TXT cached as a ghost until
/// TTL. The Service no longer drains the goodbye itself — it surfaces the old
/// name + its instance-only ownership via `take_rename_goodbye_handoff`, which the
/// driver feeds to `Endpoint::enqueue_rename_withdrawal` (the actual TTL=0
/// emission is covered by the endpoint's withdrawal tests, including
/// `rename_enqueues_a_detached_withdrawal_for_the_old_name`).
#[test]
fn conflict_rename_hands_off_old_announced_name() {
  let mut svc = make_service(120);
  // A probe on the wire first, then a conflicting RESPONSE: §8.1's "the probing
  // host MUST defer to the existing host, and SHOULD choose new names" is the
  // rule that renames. A §8.2 tiebreak loss now defers and keeps the name, so it
  // stages no handoff at all.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  svc.goodbye.mark_instance(); // the original name was announced

  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  svc.tick_for_test(t0.advance(500)).unwrap();
  assert!(
    svc.name().as_str().contains("-1"),
    "service should have renamed"
  );

  // The rename installs a one-shot handoff for the OLD announced name.
  let RenameGoodbyeHandoff {
    records: old_records,
    owned: old_owned,
    ..
  } = svc
    .take_rename_goodbye_handoff()
    .expect("a rename of an announced service must hand off the old-name goodbye");
  assert_eq!(
    old_records.instance().as_str(),
    "myprinter._ipp._tcp.local.",
    "the handoff carries the OLD instance name (captured before set_instance)"
  );
  assert!(
    v4_half(&old_owned).ptr() && v4_half(&old_owned).srv() && v4_half(&old_owned).txt(),
    "the OLD name's advertised instance records (PTR/SRV/TXT) are handed off"
  );
  assert!(
    v4_half(&old_owned).a_slice().is_empty() && v4_half(&old_owned).aaaa_slice().is_empty(),
    "a rename never withdraws host A/AAAA — the handoff is instance-only"
  );

  // The handoff is one-shot: taken exactly once.
  assert!(
    svc.take_rename_goodbye_handoff().is_none(),
    "the handoff is consumed by the first take"
  );

  // The Service itself emits NO goodbye now (the old-name withdrawal is the
  // endpoint's detached item). The next transmit is the new-name probe sequence,
  // never a TTL=0 record for `myprinter`.
  let mut out = std::vec![0u8; 4096];
  if let Ok(Some(t)) = svc.poll_transmit(t0.advance(500), &mut out) {
    let reader = crate::wire::MessageReader::try_parse(&out[..t.size()]).unwrap();
    for rr in reader.answers() {
      assert!(
        rr.ttl() != 0,
        "the Service must not emit any TTL=0 goodbye after a rename — that moved to the endpoint"
      );
    }
  }
}

/// when a conflict rename fails (the suffixed name is invalid), the
/// service goes Conflicting but must still clear queued transmit / response
/// state so poll_transmit can't send stale records afterward.
#[test]
fn failed_conflict_rename_clears_stale_transmit_state() {
  // 63-byte instance label is the max valid; rename_with_suffix appends "-1"
  // → 65-byte label → invalid DNS name → the rename fails.
  let long_label = "a".repeat(63);
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str(&std::format!("{long_label}._ipp._tcp.local.")).unwrap();
  let host = Name::try_from_str("host.local.").unwrap();
  let mut r = ServiceRecords::new(stype, inst, host, 631, 120);
  r.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      r,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  // A probe on the wire first, then a conflicting RESPONSE — §8.1's rename is
  // the one that can FAIL here. A §8.2 tiebreak loss now defers and keeps the
  // name, so it never attempts the suffix at all.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  // Stale queued state that must be cleared if the rename fails.
  svc.pending_transmits[0] = Some(PendingTransmitKind::Probe);
  svc.response_deadline = Some(t0.advance(50));

  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  svc.tick_for_test(t0.advance(500)).unwrap();

  assert_eq!(
    svc.state(),
    ServiceState::Conflicting,
    "invalid rename must go Conflicting"
  );
  assert_eq!(
    svc.pending_transmits,
    [None, None],
    "failed rename must clear pending transmits"
  );
  assert!(
    svc.response_deadline.is_none(),
    "failed rename must clear response_deadline"
  );
}

/// ROW D's HOST COLUMN, pinned: a `Conflicting` service still surfaces the
/// terminal `HostConflict`.
///
/// The conflict matrix on `handle_preauthoritative_conflict` used to say row D
/// ignored all four columns, and the code said otherwise — the `HostConflict`
/// arm is `(_, ServiceEvent::HostConflict(hc))`, a wildcard state gated only by
/// the origin test. The DOC was corrected, so the behaviour it now describes
/// needs a test.
///
/// The code is the better rule because `Conflicting` is the INSTANCE name's
/// terminal state and nothing else — it is entered when §8.1's rename cannot
/// produce a valid suffixed name — while the HOST name is a separate name,
/// invariant across renames and shareable with other local services. A caller
/// told to rename and restart needs to know the host is contested too, or it
/// re-registers under a fresh instance name straight back into the same
/// conflict.
#[test]
fn a_terminal_service_still_surfaces_a_host_conflict() {
  use crate::event::{HostConflict, ServiceEvent};

  // Reach `Conflicting` the only way there is: a 63-byte instance label, so
  // §8.1's "-1" suffix cannot make a valid name and the rename fails.
  let long_label = "a".repeat(63);
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str(&std::format!("{long_label}._ipp._tcp.local.")).unwrap();
  let host = Name::try_from_str("host.local.").unwrap();
  let mut r = ServiceRecords::new(stype, inst, host, 631, 120);
  r.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      r,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  svc.tick_for_test(t0.advance(500)).unwrap();
  assert_eq!(
    svc.state(),
    ServiceState::Conflicting,
    "precondition: the failed rename must have left the service terminal"
  );
  while svc.poll().is_some() {}

  // A peer claims the HOST name — a different name from the one that just went
  // terminal — with an address this service does not publish.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 99]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    t0.advance(600),
  );
  assert!(
    svc.poll().is_some_and(|u| u.is_host_conflict()),
    "the instance name's terminal state says nothing about the host name, which \
     other local services may share — row D's host column surfaces §9's \
     conflict exactly as rows A through C do"
  );

  // …and the origin gate still holds here: a peer PROBING the host name is
  // asking whether it is free, not claiming it.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 98]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::TentativeProbe,
      dg(1),
    )),
    t0.advance(700),
  );
  assert!(
    svc.poll().is_none(),
    "row D's host column is §9's response rule, not a blanket delivery: a \
     tentative probe is still ignored"
  );
}

/// RFC 6762 §8.1: "Apparently conflicting Multicast DNS responses received
/// *before* the first probe packet is sent MUST be silently ignored" (see
/// discussion of stale probe packets in Section 8.2).
///
/// The failure this pins was observed cross-process: the losing responder had
/// `packets_tx 0`, `probes_tx 0`, `packets_dropped 0` and still renamed itself
/// 0.32 s after registering — faster than §8.1's three probes 250 ms apart can
/// possibly complete. §8.2 gives the reason the rule exists: what arrives that
/// early may be a stale probe "sent moments ago by this host itself, before some
/// configuration change, which may be echoed back after a short delay by some
/// Ethernet switches".
///
/// The fence is on RESPONSES and on nothing else, which the second half asserts.
/// §8.2's tiebreak input is a peer's QUERY — "When a host that is probing for a
/// record sees another host issue a query for the same record, it consults the
/// Authority Section of that query" — and it states no such precondition, so a
/// simultaneous prober's proposal arriving in the same window is compared, not
/// discarded. Fencing both would blind the tiebreak for the whole of this
/// responder's own 0–250 ms initial delay.
#[test]
fn probe_conflict_before_our_first_probe_is_ignored() {
  let mut svc = make_service(120); // our SRV: port 631
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing(0): nothing on the wire yet
  let original_name = svc.name().as_str().to_owned();

  // A peer whose list would beat ours outright (port 9999 > our 631), so
  // nothing but the §8.1 window can be what keeps the name.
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
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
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

  assert!(
    !svc.tiebreak_lost,
    "a conflicting RESPONSE received before our first probe must not be \
     compared, so it can record no §8.2 loss"
  );

  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();
  assert_eq!(
    svc.name().as_str(),
    original_name,
    "a service that has transmitted nothing must not rename itself"
  );
  assert!(
    svc.poll().is_none(),
    "and it must queue no ServiceUpdate either"
  );

  // Same window, same rdata, different EVENT: a simultaneous prober's whole
  // Authority Section is §8.2's input and is compared regardless. That the two
  // halves differ only in which event carries them is now a property of the
  // type — §8.1's rule is about RESPONSES, and a response is what
  // `ProbeConflict` is.
  let proposal = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[Rec::Srv {
      port: 9999,
      target: "host.local.",
    }],
  );
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&proposal, peer, dg(1))),
    t1,
  );
  assert!(
    svc.tiebreak_lost,
    "§8.1's pre-probe rule is about RESPONSES; a peer's tentative probe is what \
     §8.2 requires comparing, and it must reach the comparator and be scored — \
     not merely be acknowledged"
  );
  // Undo the verdict so the response half below is measured on a clean round.
  svc.tiebreak_lost = false;

  // The response rule is about the WINDOW, not about the record: once a probe
  // has reached the wire, the very same response IS acted on.
  //
  // INVERTED, from `tiebreak_pending` to `probe_defeated`. This used to assert
  // that a response inside the window is buffered for the §8.2 comparator, and
  // §8.1 leaves no room for a comparison: "if any conflicting Multicast DNS
  // response is received, then the probing host MUST defer to the existing
  // host, and SHOULD choose new names for some or all of its resource records
  // as appropriate." The admitted input that replaces it is the one below —
  // response inside the window ⇒ §8.1 deferral, not a tiebreak entry. What the
  // old assertion existed to pin, that the earlier no-rename was the WINDOW and
  // not a broken comparator, is unchanged and still asserted: the same bytes
  // that did nothing before the probe now cost the service its name.
  // `tiebreak_records_that_flatten_alike_are_not_a_tie` and
  // `tiebreak_two_peers_one_wins_we_lose` keep the buffering path covered, from
  // the tentative probes that are actually its input.
  let t2 = probe_once(&mut svc, t1);
  let (rec_again, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec_again,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    t2,
  );
  assert!(
    svc.probe_defeated,
    "after our first probe reached the wire the same response IS acted on — as \
     a §8.1 deferral to a host that already owns the name"
  );
  assert!(
    !svc.tiebreak_lost,
    "…and never as a §8.2 tiebreak entry: that rule is for two hosts probing at \
     once, and this peer is not probing"
  );
  svc.tick_for_test(t2.advance(500)).unwrap();
  assert_ne!(
    svc.name().as_str(),
    original_name,
    "…so the service defers and renames, and the earlier no-rename was the \
     §8.1 window and not a broken comparator"
  );
}

/// RFC 6762 §8.1: "During probing, from the time the first probe packet is sent
/// until 250 ms after the third probe, if any conflicting Multicast DNS response
/// is received, then the probing host MUST defer to the existing host, and
/// SHOULD choose new names for some or all of its resource records as
/// appropriate."
///
/// The peer's SRV here sorts EARLIER than ours (port 80 against our 631), so the
/// §8.2 comparator would say we win and keep probing. That is the case the
/// later-sorting fixture in `probe_conflict_before_our_first_probe_is_ignored`
/// cannot see: there, deferral and the comparator happen to agree, so a
/// comparator applied to a response looks correct.
///
/// It is not correct. §8.2's lexicographic rule resolves two hosts probing
/// SIMULTANEOUSLY, where neither owns the name — "If two hosts are probing for
/// the same name simultaneously, neither will receive any response to the
/// probe". A response means someone already answered for it. Comparing there
/// would let any newcomer whose records happen to sort later keep probing toward
/// a name an existing responder holds, and then announce over it.
#[test]
fn a_response_beats_our_probe_even_when_our_records_sort_later() {
  let mut svc = make_service(120); // our SRV: port 631 (0x0277)
  let t0 = probe_once(&mut svc, FakeInstant::zero()); // §8.1 window open
  let original_name = svc.name().as_str().to_owned();

  // The peer's list has the SAME SHAPE as ours — an empty TXT and one SRV — so
  // the comparison turns on the port and nothing else: 80 (0x0050) is earlier
  // than our 631 (0x0277) at the first differing rdata byte, making the peer's
  // list lexicographically EARLIER and handing us the §8.2 win. (A peer sending
  // only an SRV would lose on shape instead, its `00 21` sorting after our TXT's
  // `00 10`, which is what `tiebreak_always_includes_empty_txt` Case B pins.)
  let peer: core::net::SocketAddr = "192.168.1.60:5353".parse().unwrap();
  let mut buf_srv: std::vec::Vec<u8> = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf_srv,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    80,
    "host.local.",
  );
  let (srv_ref, _) = Ref::try_parse(&buf_srv, 0).unwrap();
  let mut buf_txt: std::vec::Vec<u8> = std::vec::Vec::new();
  make_txt_record_ref(&mut buf_txt, "myprinter._ipp._tcp.local.", 120, &[]);
  let (txt_ref, _) = Ref::try_parse(&buf_txt, 0).unwrap();

  // The §8.2 verdict on this very list, so the test states what it is overriding
  // rather than assuming it. Driven through a SEPARATE service and a real
  // `ProbeProposal`, because §8.2's answer is no longer readable as a value: a
  // proposal is folded on arrival and the only thing it leaves behind is whether
  // the next `handle_timeout` renames.
  {
    let mut as_if_probing = make_service(120); // same records as `svc`
    let p0 = FakeInstant::zero();
    as_if_probing.tick_for_test(p0).unwrap(); // Init → Probing
    let before = as_if_probing.name().as_str().to_owned();
    let bytes = srv_txt_proposal(80); // the peer's TXT(empty) + SRV(80)
    as_if_probing.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      p0,
    );
    as_if_probing.tick_for_test(p0.advance(500)).unwrap();
    assert_eq!(
      as_if_probing.name().as_str(),
      before,
      "precondition: had this been a simultaneous PROBE, §8.2 would say we win \
       — which is exactly why routing a RESPONSE through it is unsound"
    );
  }

  for rref in [txt_ref, srv_ref] {
    svc.feed_for_test(
      ServiceEvent::ProbeConflict(ProbeConflict::new(
        peer,
        rref,
        dg(1),
        ConflictHistory::Unmatched,
        ConflictRole::Instance,
      )),
      t0,
    );
  }
  assert!(
    svc.probe_defeated,
    "a conflicting response inside the probing window is a §8.1 deferral, \
     whatever our records sort like"
  );

  svc.tick_for_test(t0.advance(500)).unwrap();
  assert_ne!(
    svc.name().as_str(),
    original_name,
    "§8.1: the probing host MUST defer to the existing host and SHOULD choose a \
     new name — keeping this one would announce over a responder that already \
     holds it"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "and it re-probes the new name from scratch"
  );
}

/// A peer PROBING our host name must not retire the service.
///
/// `ServiceUpdate::HostConflict` is terminal — every driver withdraws and retires
/// on it — and RFC 6762 §9 defines a conflict over a RESPONSE. A probe is a peer
/// asking whether a name is free, so honouring one here would let a single
/// ordinary probe retire every service sharing that host name: the same denial
/// of service the instance path closes, reached through the host route.
#[test]
fn a_peer_probing_our_host_name_does_not_retire_us() {
  let mut svc = make_service(120); // host.local. -> 192.168.1.10
  let now = drive_to_established(&mut svc);
  while svc.poll().is_some() {}

  // A DIFFERENT address for our host name: a genuine §9 conflict had it come in
  // a response, so only the origin can be what keeps this service alive.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 99]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(crate::event::HostConflict::new(
      rec,
      ConflictOrigin::TentativeProbe,
      dg(1),
    )),
    now,
  );
  assert!(
    svc.poll().is_none(),
    "a peer's tentative probe for our host name is not §9's conflict, so it must \
     queue no terminal HostConflict"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "and the service keeps serving"
  );

  // The same record in a RESPONSE is the §9 conflict, so the difference is the
  // origin and not the address.
  let (rec_resp, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(crate::event::HostConflict::new(
      rec_resp,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    now,
  );
  assert!(
    svc.poll().is_some_and(|u| u.is_host_conflict()),
    "the identical record in a response DOES surface HostConflict"
  );
}

/// `ServiceUpdate::Renamed` is emitted at the rename DECISION, and that decision
/// puts the service back in `Init` to probe the new label from scratch. It never
/// means "advertised": at the moment it is queued the new name has not been
/// probed once, let alone announced.
///
/// Pins the claim `hick-mio/tests/loopback.rs`'s `advertise` helper rests on —
/// that helper waits for `Established` and treats `Renamed` as "keep waiting".
#[test]
fn renamed_update_means_probing_restarted_not_advertised() {
  let mut svc = make_service(120);
  // The stimulus is a conflicting RESPONSE, because that is what renames: §8.1
  // requires one to arrive after a probe of ours has been sent, and a §8.2
  // tiebreak loss now defers and keeps the name instead.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  svc.tick_for_test(t0.advance(500)).unwrap();

  let update = svc
    .poll()
    .expect("a §8.1 deferral to an existing owner queues exactly one update");
  assert!(
    update.is_renamed(),
    "the §8.1 deferral reports Renamed, got {update:?}"
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "Renamed is queued with the service back in Init — a fresh §8.1 sequence, \
     not a finished one"
  );
  assert_eq!(
    svc.probe_count, 0,
    "the new name has not been probed even once when Renamed is reported"
  );
  assert!(
    !svc.has_fully_announced().get(),
    "and it has announced nothing, so Renamed cannot mean advertised"
  );
  assert!(
    !svc.advertises_instance(),
    "no instance record of the new name is in any peer cache yet"
  );

  // Being advertised is a LATER and DIFFERENT update. Drive the new name's own
  // probe → announce sequence and confirm that is what reports it.
  let mut buf = std::vec![0u8; 4096];
  let mut now = t0.advance(500);
  let mut established = false;
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    while let Some(u) = svc.poll() {
      established |= matches!(u, ServiceUpdate::Established);
    }
    if established {
      break;
    }
  }
  assert!(
    established,
    "the renamed service reports being advertised with Established, which is \
     the update `advertise` must wait for; state={:?}",
    svc.state()
  );
}

/// RFC 6762 §9 defines a conflict over a RESPONSE — "it receives a Multicast
/// DNS response message containing a record with the same name, rrtype and
/// rrclass, but inconsistent rdata" — so a peer merely PROBING a name this
/// service already owns must not push it back into probing.
///
/// The right answer to that probe is to defend the name (§8.1: "it SHOULD
/// generate its response to defend that name immediately"), which the `Question`
/// arm does from the question the same probe carries. Reverting instead would
/// hand any host a way to stop an established service serving its name just by
/// probing for it — and then to take the name outright on the §8.2 tiebreak the
/// re-probe runs.
#[test]
fn a_peer_probing_our_established_name_does_not_revert_us() {
  let mut svc = make_service(120); // our SRV: port 631
  let now = drive_to_established(&mut svc);
  while svc.poll().is_some() {} // drain Established

  // Rdata that WOULD be a §9 conflict had it arrived in a response, and that
  // would also beat us on the §8.2 tiebreak — so only which event carries it can
  // be what keeps this service established.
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
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  let proposal = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[Rec::Srv {
      port: 9999,
      target: "host.local.",
    }],
  );
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&proposal, peer, dg(1))),
    now,
  );

  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "§9 needs a RESPONSE; a peer's tentative probe for a name we own is \
     answered, not deferred to"
  );
  assert!(
    svc.poll().is_none(),
    "and it queues no update — nothing about this service changed"
  );

  // The same rdata in a RESPONSE is a genuine §9 conflict, so the difference
  // really is the event and not the record.
  let (rec_resp, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec_resp,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    now,
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "the identical record in a response DOES revert us to re-probing (§9)"
  );
}

/// RFC 6762 §9 sends a conflicted responder through a FRESH §8 startup sequence
/// — "reset its conflicted unique record to probing state, and go through the
/// startup steps described above in Section 8" — so §8.1's pre-probe window
/// re-opens with it, and a conflicting response arriving before the restarted
/// sequence's first probe is ignored.
///
/// This is also what stops ONE datagram being scored as two. A driver dispatches
/// a response's records one at a time, so a response carrying a differing TXT
/// and then a differing SRV reverts on the TXT and offers the SRV to the
/// probing-state arm — which, with the window still open, would buffer a peer
/// "list" holding only the SRV and decide the tiebreak against a fragment of
/// what the peer actually sent. Our own list would then lose on the first record
/// (`00 21…` beats our TXT's `00 10…`) even where the peer's real list loses.
#[test]
fn the_section9_revert_shuts_the_pre_probe_window_again() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  while svc.poll().is_some() {}
  let original_name = svc.name().as_str().to_owned();

  // Record 1 of the peer's response: a differing TXT. This is the §9 conflict,
  // and it reverts us to probing.
  let mut buf_txt: std::vec::Vec<u8> = std::vec::Vec::new();
  make_txt_record_ref(
    &mut buf_txt,
    "myprinter._ipp._tcp.local.",
    120,
    &[b"different"],
  );
  let (txt_ref, _) = Ref::try_parse(&buf_txt, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      txt_ref,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    now,
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "precondition: the differing TXT is a §9 conflict and reverts us"
  );

  // Record 2 of the SAME response: a differing SRV, dispatched immediately
  // after. Alone it would beat our list; as part of the peer's real list it may
  // not, and either way it arrives before the restarted sequence has probed.
  let mut buf_srv: std::vec::Vec<u8> = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf_srv,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    9999,
    "host.local.",
  );
  let (srv_ref, _) = Ref::try_parse(&buf_srv, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      srv_ref,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    now,
  );
  assert!(
    !svc.tiebreak_lost,
    "the §9 revert restarted the §8.1 sequence, so this response arrived before \
     its first probe and §8.1 requires it be ignored — no tiebreak may be \
     decided on the fragment of a response the revert split in half"
  );

  svc.tick_for_test(now.advance(500)).unwrap();
  assert_eq!(
    svc.name().as_str(),
    original_name,
    "so the re-verification runs as §9 asks — probe the name again — instead of \
     renaming off a one-record fragment"
  );
}

/// a conflict on our instance name AFTER we are Established (RFC
/// 6762 §9) with DIFFERENT rdata must trigger re-verification — the service
/// reverts to Probing to re-assert its name (NOT the §8.2 lexicographic
/// tiebreak, and NOT an immediate rename).
#[test]
fn established_service_reprobes_on_different_rdata_conflict() {
  let mut svc = make_service(120); // instance myprinter._ipp._tcp.local., SRV port 631
  drive_to_established(&mut svc);
  assert_eq!(svc.state(), ServiceState::Established);
  let original = svc.name().as_str().to_owned();

  // A DIFFERENT SRV (port 9999 ≠ our 631) for our instance name is a §9
  // conflict.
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
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  let t = FakeInstant::zero().advance(100_000);
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    t,
  );

  // Reverted to Probing to re-verify the SAME name — no immediate rename.
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "a §9 conflict must revert an Established service to re-probing"
  );
  assert_eq!(
    svc.name().as_str(),
    original,
    "re-verification must NOT rename the service immediately"
  );
  assert!(
    svc.poll_timeout().is_some(),
    "the re-probe deadline must be exposed via poll_timeout"
  );
}

/// an IDENTICAL SRV/TXT for our instance name is consistent rdata,
/// NOT a conflict (§9) — an Established service must ignore it and keep
/// serving, rather than treat a benign duplicate / its own echo as a conflict.
#[test]
fn established_service_ignores_identical_rdata() {
  let mut svc = make_service(120);
  drive_to_established(&mut svc);
  assert_eq!(svc.state(), ServiceState::Established);

  // SRV IDENTICAL to ours (priority 0, weight 0, port 631, target host.local.).
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    631,
    "host.local.",
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    FakeInstant::zero().advance(100_000),
  );
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "an identical record is consistent rdata, not a conflict — stay Established"
  );
}

/// a conflict-driven rename clears `announce_emitted`, so no
/// goodbye is emitted for the new (never-announced) name.
#[test]
fn conflict_rename_resets_announce_emitted() {
  let mut svc = make_service(120);
  // A probe on the wire, then a conflicting RESPONSE — §8.1's rename. A §8.2
  // tiebreak loss now defers and keeps the name, so it renames nothing.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  // Simulate that the original name was announced (peers cached it).
  svc.goodbye.mark_instance();

  // An existing owner's differing SRV (port 9999 > 631) → §8.1 deferral → rename.
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  svc.tick_for_test(t0.advance(500)).unwrap();

  assert!(
    svc.name().as_str().contains("-1"),
    "the §8.1 deferral to an existing owner must rename"
  );
  assert!(
    !svc.goodbye.any_instance(),
    "rename must reset announce_emitted so the new name isn't goodbye'd un-announced"
  );
  assert!(
    svc.pending_legacy.is_empty(),
    "rename must clear queued legacy replies bound to the old name"
  );
}

/// A §9 re-probe classifies conflicts the same way whichever order the driver
/// ran its loop — even though the PREVIOUS generation's goodbye ownership is
/// still latched.
///
/// §9 keeps that ownership on purpose: peers hold the old records under this
/// same name and a §10.1 withdrawal must still retract them. But §9 also sends
/// the responder "through the startup steps described above in Section 8", so
/// the conflict rules are §8's again. Keying on `goodbye.any_instance()` made
/// `is_preauthoritative()` true in `Probing(3)` and false the instant a
/// timer-first driver stepped to `Announcing(0)` — so an RX-first driver
/// compared a winning proposal and renamed, and a timer-first driver routed the
/// identical proposal through the post-authoritative arm and ignored it. Both
/// contenders could then announce.
///
/// The never-advertised two-order test cannot see this: it starts from a
/// generation with no goodbye ownership at all, so the two latches agree there.
#[test]
fn a_section9_reprobe_classifies_the_same_in_both_driver_orders() {
  for rx_first in [true, false] {
    let mut svc = make_service(120);
    let established_at = drive_to_established(&mut svc);
    while svc.poll().is_some() {}
    assert!(
      svc.goodbye.any_instance(),
      "precondition: the FIRST generation advertised, so goodbye owns its records"
    );

    // §9: a conflicting response reverts us into a fresh §8 startup sequence.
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
      "precondition: and it KEPT the old generation's ownership — that latch is \
       what used to leak into the conflict rules"
    );

    // Re-probe to the settling window.
    let mut now = established_at;
    for _ in 0..12 {
      now = svc.poll_timeout().unwrap_or(now.advance(250));
      svc.tick_for_test(now).unwrap();
      let mut buf = std::vec![0u8; 4096];
      while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
        svc.note_delivery(now, TransmitDelivery::ALL);
      }
      if matches!(svc.state(), ServiceState::Probing(3)) {
        break;
      }
    }
    assert!(
      matches!(svc.state(), ServiceState::Probing(3)),
      "precondition: the re-probe reached §8.1's settling window; got {:?}",
      svc.state()
    );
    let original = svc.name().as_str().to_owned();

    let due = svc.poll_timeout().expect("the settling window re-arms");
    let bytes = srv_txt_proposal(9999);
    let peer: core::net::SocketAddr = "192.168.1.66:5353".parse().unwrap();
    let deliver = |svc: &mut Service<_, _, _>| {
      svc.feed_for_test(
        ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
        due,
      );
    };
    // The verdict is spent by the FIRST `handle_timeout` that sees it, which is
    // the one at `due` when the datagram was drained first and the one 500 ms
    // later when the deadline transition ran first. §8.2's second is measured
    // from that instant.
    let spent = if rx_first {
      deliver(&mut svc);
      svc.tick_for_test(due).unwrap();
      due
    } else {
      svc.tick_for_test(due).unwrap();
      deliver(&mut svc);
      due.advance(500)
    };

    svc.tick_for_test(due.advance(500)).unwrap();
    // INVERTED, deliberately. The old claim was "a §8.2 loss renames" and this
    // asserted the name moved; the admitted outcome now is that a §8.2 loss
    // KEEPS the name and re-probes it after one second — RFC 6762 §8.2: "it
    // defers to the winning host by waiting one second, and then begins probing
    // for this record again." Only a §8.1 loss to a host that already OWNS the
    // name renames.
    //
    // The subject — that both driver orders classify identically — is if
    // anything sharper for it: the deferral is a five-part observable, and both
    // orders must produce all five.
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      &std::format!(
        "rx_first={rx_first}: a §9 re-probe is inside §8's startup steps, so a \
         winning proposal is deferred to whichever order the driver ran — the \
         old generation's goodbye ownership is a withdrawal obligation, not a \
         claim by the generation now probing"
      ),
    );
  }
}

/// A queued announcement must not overtake a classified conflict.
///
/// The classification and its decision are two separate calls, and state moves
/// between them. Reachable in `hick-smoltcp`, whose `pump` caps RX at
/// `MAX_RX_PER_PUMP`: one pass closes §8.1's settling window and fills the cap,
/// the next queues the first announcement, drains the conflicting response that
/// sets the latch, then transmits and confirms that announcement — and by the
/// following timeout a decision site that re-derived its predicate would find
/// the service advertised and silently never spend the existing owner's
/// response.
///
/// Two things stop it, and this exercises both: `poll_transmit` withholds every
/// positive-TTL claim to the name while a classification is unresolved, and the
/// decision site spends the stored latch rather than reclassifying.
#[test]
fn a_queued_announcement_cannot_overtake_a_classified_conflict() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);
  for _ in 0..3 {
    let at = emit_probe(&mut svc, now);
    svc.note_delivery(at, TransmitDelivery::ALL);
    now = at;
  }
  // Close the settling window, then queue the first announcement.
  now = svc.poll_timeout().expect("settling re-arms");
  svc.tick_for_test(now).unwrap();
  now = svc.poll_timeout().expect("the announcement is due");
  svc.tick_for_test(now).unwrap();
  assert!(
    svc
      .pending_transmits
      .contains(&Some(PendingTransmitKind::Announcement)),
    "precondition: an announcement is queued and not yet transmitted"
  );
  let original = svc.name().as_str().to_owned();

  // The conflicting response lands while that announcement is still queued.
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
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.44:5353".parse().unwrap();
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
  assert!(
    svc.probe_defeated,
    "precondition: the response was classified as a §8.1 deferral"
  );

  // The driver now does what it was going to do: transmit and confirm.
  let mut out = std::vec![0u8; 4096];
  let emitted = svc.poll_transmit(now, &mut out).unwrap();
  assert!(
    emitted.is_none(),
    "the queued announcement must be WITHHELD: claiming a name whose ownership \
     is under adjudication is what turns an unresolved conflict into two owners"
  );
  assert!(
    !svc.generation_advertised,
    "…so nothing of this generation reached the wire, and the decision site \
     cannot be told otherwise"
  );

  svc.tick_for_test(now.advance(500)).unwrap();
  assert_ne!(
    svc.name().as_str(),
    original,
    "the stored classification is spent on its own terms: an announcement that \
     slipped out in between must not be able to answer the question differently"
  );
}

// The per-round proposal cap and the per-proposal record cap are gone, and with
// them `probing_conflict_caps_distinct_peer_sources`,
// `probing_conflict_caps_records_per_source` and
// `proposals_beyond_the_cap_force_a_loss_rather_than_a_win`. A proposal is now
// folded into the round's verdict on arrival and never retained, so there is no
// capacity to exhaust — and no way for exhausting capacity to be read as a
// lexicographic verdict. The defect those three guarded is unrepresentable
// rather than checked for.

/// The §8.1/§8.2 classification must not depend on whether the driver drained
/// RX before or after it fired timeouts.
///
/// The four drivers disagree and cannot be made to agree: `hick-mio` and
/// `hick-reactor` drain RX first, `hick-smoltcp`'s `pump` calls `fire_timeouts`
/// first, and `hick-compio` races them in an unbiased `futures::select!` whose
/// winner is randomized per iteration. So this is `mdns-proto`'s obligation, and
/// the test is shaped like the one this crate already uses for the same class,
/// `duplicate_suppresses_due_retry_independent_of_driver_order`: run BOTH
/// orders, require the same outcome.
///
/// The hazard is concrete. §8.1's settling window ends on a timeout that flips
/// `Probing(3) → Announcing(0)`; a conflict that arrived inside the window but
/// is processed after that flip would be reclassified out of §8.1 and ignored,
/// and two contenders whose third probes are milliseconds apart would both
/// announce.
#[test]
fn the_conflict_classification_is_independent_of_driver_loop_order() {
  for rx_first in [true, false] {
    let mut svc = make_service(120);
    let mut now = drive_to_probing_zero(&mut svc);
    for _ in 0..3 {
      let at = emit_probe(&mut svc, now);
      svc.note_delivery(at, TransmitDelivery::ALL);
      now = at;
    }
    assert!(
      matches!(svc.state(), ServiceState::Probing(3)),
      "precondition: in §8.1's settling window; got {:?}",
      svc.state()
    );
    let original = svc.name().as_str().to_owned();

    // The instant the settling deadline is due — the tick a driver wakes on,
    // carrying a datagram that arrived earlier in the window.
    let due = svc.poll_timeout().expect("the settling window re-arms");
    let bytes = srv_txt_proposal(9999);
    let peer: core::net::SocketAddr = "192.168.1.55:5353".parse().unwrap();
    let deliver = |svc: &mut Service<_, _, _>| {
      svc.feed_for_test(
        ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
        due,
      );
    };

    // The verdict is spent by the FIRST `handle_timeout` that sees it, so §8.2's
    // second runs from `due` in the RX-first order and from 500 ms later in the
    // timer-first one.
    let spent = if rx_first {
      // hick-mio / hick-reactor shape.
      deliver(&mut svc);
      svc.tick_for_test(due).unwrap();
      due
    } else {
      // hick-smoltcp shape: the deadline transition runs BEFORE the queued
      // datagram is drained, so the conflict is seen in `Announcing(0)`.
      svc.tick_for_test(due).unwrap();
      deliver(&mut svc);
      due.advance(500)
    };

    svc.tick_for_test(due.advance(500)).unwrap();
    // INVERTED, deliberately. The old claim was "a §8.2 loss renames" and this
    // asserted the name moved; the admitted outcome now is that a §8.2 loss
    // KEEPS the name and re-probes it after one second — RFC 6762 §8.2: "it
    // defers to the winning host by waiting one second, and then begins probing
    // for this record again." Only a §8.1 loss to a host that already OWNS the
    // name renames.
    //
    // The two-order subject is unchanged, and the assertion is strictly stronger
    // than the rename it replaces: both orders must reach the SAME five-part
    // deferral, not merely agree that the name moved.
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      &std::format!(
        "rx_first={rx_first}: the same conflict at the same instant must be \
         resolved the same way whichever order the driver ran — the decision is \
         keyed on what has been ANNOUNCED, which is nothing either way, not on \
         the state the deadline happened to leave behind"
      ),
    );
  }
}

/// A record whose rdata will not canonicalize is passed over, and passing it
/// over must not change the size of the list §8.2.1 compares.
///
/// The fixture DISCRIMINATES on that second half. Beside the malformed SRV the
/// peer proposes the SRV(631) + TXT(empty) this service proposes, so with the
/// bad record passed over the two lists run out together — §8.2.1's "there is,
/// in fact, no conflict" — and the name is kept. Counted as a member (of any
/// value at all), the peer would hold three records to our two and win on "the
/// list with records remaining".
#[test]
fn probing_conflict_drops_malformed_rdata() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  let original = svc.name().as_str().to_owned();

  // The two well-formed records, then the malformed SRV appended by hand — the
  // builder cannot emit one — with the Authority count corrected to match.
  let mut bytes = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[
      Rec::Txt(&[]),
      Rec::Srv {
        port: 631,
        target: "host.local.",
      },
    ],
  );
  let mut bad = std::vec::Vec::new();
  make_bad_srv_record_ref(&mut bad, "myprinter._ipp._tcp.local.");
  bytes.extend_from_slice(&bad);
  let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
  assert_eq!(
    nscount, 2,
    "precondition: the builder wrote two authority records"
  );
  bytes[8..10].copy_from_slice(&(nscount + 1).to_be_bytes());

  let src: core::net::SocketAddr = "192.168.1.88:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, src, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "a record whose rdata will not canonicalize is not a member of the peer's \
     list, so an otherwise byte-identical proposal stays a tie"
  );
  svc.tick_for_test(t0.advance(500)).unwrap();
  assert_eq!(
    svc.name().as_str(),
    original,
    "…and the malformed record therefore costs us nothing"
  );
}

#[test]
fn post_establishment_conflict_drops_non_srv_txt_record() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  // A §9 conflict carrying an A record (not SRV/TXT) is not a service-identity
  // conflict and must be ignored.
  let mut buf = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 9]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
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
  assert_eq!(svc.state(), ServiceState::Established);
}

#[test]
fn post_establishment_conflict_ignores_identical_srv() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  // An SRV identical to ours (priority 0, weight 0, port 631, target host.local.)
  // is consistent — not a §9 conflict.
  let mut buf = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    631,
    "host.local.",
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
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
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "identical SRV rdata is not a §9 conflict"
  );
}

#[test]
fn post_establishment_conflict_drops_malformed_srv() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let mut buf = std::vec::Vec::new();
  make_bad_srv_record_ref(&mut buf, "myprinter._ipp._tcp.local.");
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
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
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "a malformed §9 conflict record must be dropped"
  );
}

#[test]
fn post_establishment_conflict_is_rate_limited() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  // A re-probe happened "just now".
  svc.last_conflict_reprobe = Some(now);
  // A genuine §9 conflict (different SRV port) within the min interval is
  // dropped rather than triggering another re-probe.
  let mut buf = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    9999,
    "host.local.",
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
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
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "a rate-limited §9 conflict must not re-probe"
  );
}

/// The history label is NOT an exemption from RFC 6762 §9's reset.
///
/// # This cell used to drop the record, and the reason it gave was wrong
///
/// The reason was that §9 self-heals: the revert is already defer-and-
/// re-verify, so a conflict withheld now returns with the peer's next response.
/// §8.3 is what falsifies that. A conforming responder announces "two or three
/// times, at intervals of at least one second" and is then SILENT until
/// something queries it, so a screen that consumes those responses inside the
/// retention window consumes every copy there was — and nothing replays a
/// conflict when the window lapses. §9's "MUST immediately reset its conflicted
/// unique record to probing state" was then not honoured late, it was not
/// honoured at all, and duplicate ownership of an advertised name stood.
///
/// The label could never mean "this record was ours": §9 exists to protect a
/// fault-tolerance twin "capable of issuing identical answers", and such a twin
/// asserting our predecessor's rdata sends the same bytes our ghost would. So
/// this cell spends the label on nothing, and the revert — same name,
/// reversible, rate-limited — asks the network the question no lookup can
/// answer.
#[test]
fn post_establishment_conflict_is_not_exempted_by_the_history_label() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  let kept = svc.name().as_str().to_owned();
  // A genuine incumbent's SRV, on a port this endpoint published under this
  // name and then gave up. Labelled, and still a conflict.
  let mut buf = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    9999,
    "host.local.",
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Relinquished,
      ConflictRole::Instance,
    )),
    now,
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "§9's immediate reset is owed whatever this endpoint published in the past \
     — a twin publishing our predecessor's rdata is exactly the incumbent §9 is \
     about, and the drop left it holding the name alongside us"
  );
  assert_eq!(
    svc.name().as_str(),
    kept,
    "…and it is §9's revert, not a rename: the name is re-verified, not given up"
  );
}

/// …and the revert a labelled record now reaches is still the RATE-LIMITED one.
///
/// The screen sat ABOVE `CONFLICT_REPROBE_MIN_INTERVAL`, so removing it must not
/// be read as removing the flood guard underneath it.
#[test]
fn a_history_labelled_post_establishment_conflict_is_still_rate_limited() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  svc.last_conflict_reprobe = Some(now);
  let mut buf = std::vec::Vec::new();
  make_srv_record_ref(
    &mut buf,
    "myprinter._ipp._tcp.local.",
    120,
    0,
    0,
    9999,
    "host.local.",
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Relinquished,
      ConflictRole::Instance,
    )),
    now,
  );
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "a labelled §9 conflict is adjudicated on the same terms as any other, rate \
     limit included"
  );
}

#[test]
fn identity_form_handles_nsec_and_unknown() {
  // NSEC record → next_name then the type-bitmap bytes.
  let mut nbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  nbuf.extend_from_slice(&[1, b'x', 5, b'l', b'o', b'c', b'a', b'l', 0]); // name
  nbuf.extend_from_slice(&47u16.to_be_bytes()); // TYPE NSEC
  nbuf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  nbuf.extend_from_slice(&120u32.to_be_bytes()); // TTL
  nbuf.extend_from_slice(&12u16.to_be_bytes()); // RDLENGTH = next_name(9) + bitmap(3)
  nbuf.extend_from_slice(&[1, b'x', 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 1, 0x40]);
  let (nrec, _) = Ref::try_parse(&nbuf, 0).unwrap();
  assert_eq!(
    &*crate::wire::canonical_rdata_folded(&nrec).unwrap(),
    &[1, b'x', 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 1, 0x40],
    "NSEC identity is its next_name, case-folded, then its bitmap"
  );

  // Unknown record type → canonicalized via the raw rdata bytes (Other arm).
  let mut obuf: std::vec::Vec<u8> = std::vec::Vec::new();
  obuf.extend_from_slice(&[1, b'x', 5, b'l', b'o', b'c', b'a', b'l', 0]); // name
  obuf.extend_from_slice(&999u16.to_be_bytes()); // TYPE 999 (unknown)
  obuf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  obuf.extend_from_slice(&120u32.to_be_bytes()); // TTL
  obuf.extend_from_slice(&3u16.to_be_bytes()); // RDLENGTH = 3
  obuf.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
  let (orec, _) = Ref::try_parse(&obuf, 0).unwrap();
  assert_eq!(
    &*crate::wire::canonical_rdata_folded(&orec).unwrap(),
    &[0xAA, 0xBB, 0xCC],
    "a type absent from §18.14 is copied verbatim"
  );
}

#[test]
fn a_conflict_rename_closes_the_reclaim_cancel_gate() {
  // The gate names the CURRENT instance name. A §9 rename adopts a name that has
  // announced nothing, so it must re-earn the gate exactly as a fresh service
  // would — otherwise the renamed service would cancel its own old name's
  // goodbye before ever announcing the replacement.
  let mut svc = make_service(120);
  // A probe on the wire first, then a conflicting RESPONSE — §8.1's deferral to
  // an existing owner is what renames; a §8.2 tiebreak loss now keeps the name.
  let t0 = probe_once(&mut svc, FakeInstant::zero());
  // Precondition: the OLD name had fully announced (the state a §9 rename
  // inherits from an Established service reverted to probing).
  svc.goodbye.mark_instance();
  svc.fully_announced = true;

  // An existing owner's differing SRV (port 9999 > ours 631) → rename.
  deliver_losing_srv_conflict(&mut svc, t0, ConflictOrigin::AuthoritativeResponse);
  let later = t0.advance(500);
  svc.tick_for_test(later).unwrap();
  assert!(
    svc.name().as_str().contains("-1"),
    "the service should have renamed; name={}",
    svc.name().as_str()
  );
  assert!(
    !svc.has_fully_announced().get(),
    "the renamed-to name has announced nothing, so the gate must be closed again"
  );
  assert!(
    !svc.advertises_instance(),
    "instance ownership resets alongside the gate on a rename"
  );
}

/// A conflict rename restarts the whole §8.1/§8.3 lifecycle under a NEW name, so
/// the patience already spent waiting for a lagging link under the old one must
/// not excuse a probe of the new one.
#[test]
fn a_conflict_rename_clears_the_partial_bound() {
  let mut svc = make_service(120);
  let mut now = drive_to_probing_zero(&mut svc);

  let at = emit_probe(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert_eq!(
    svc.partial_rounds[V6].missed, 1,
    "one partial probe must be counted against the family that missed it"
  );
  now = at;

  // A rival SRV authority with larger rdata (port 9999 > our 631): we lose the
  // §8.2 tiebreak and rename away.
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
  now = now.advance(300);
  svc.tick_for_test(now).unwrap();

  assert!(
    svc.name().as_str().contains("-1"),
    "the service must have lost the tiebreak and renamed; name={}",
    svc.name().as_str()
  );
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "the new name starts a fresh §8.1 sequence with a fresh patience budget"
  );
}

/// The RFC 6763 §9 same-name revert-to-probe is the other lifecycle regression.
/// It emits no `ServiceUpdate`, so it was invisible to the driver-side
/// predecessor and could inherit a nearly-spent budget; owning the counter in the
/// core makes both regression sites reachable.
#[test]
fn the_section9_revert_to_probe_clears_the_partial_bound() {
  let mut svc = make_service(120);
  drive_to_established(&mut svc);
  let now = FakeInstant::zero().advance(100_000);

  // Spend a partial round on the periodic re-announce.
  let at = emit_announcement(&mut svc, now);
  svc.note_delivery(at, TransmitDelivery::V4_ONLY);
  assert_eq!(svc.partial_rounds[V6].missed, 1);

  // A genuine §9 conflict (different SRV rdata) reverts to re-probing.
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
    at,
  );

  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "§9 conflict must revert to re-probing"
  );
  assert_eq!(
    svc.partial_rounds,
    [FamilyPatience::default(); 2],
    "the re-verified name starts a fresh §8.1 sequence, so the patience spent \
     under the established name may not excuse its probes"
  );
  // The same-name revert deliberately keeps `fully_announced`: this name really
  // did reach every obligated link, and any predecessor goodbye it could cancel
  // was cancelled then.
  assert!(
    svc.has_fully_announced().get(),
    "a same-name revert is not a rename — the announcement proof stands"
  );
}

/// A rename CANNOT happen while an ANNOUNCEMENT is parked across a §9 revert,
/// and this asserts that rather than fabricating it.
///
/// Four facts close the path, and they close it by construction:
///
/// 1. §9's revert clears `probe_on_wire`, because it restarts the §8.1 sequence.
/// 2. §8.1 acts on a conflicting response only once a probe of the CURRENT
///    sequence has reached a link — so with the window shut, responses are
///    ignored.
/// 3. `probe_on_wire` is set by a confirmed delivery and by nothing else, and
///    the single commit token is held by the parked datagram, so `poll_transmit`
///    yields nothing and no probe of the restarted sequence can be sent, let
///    alone confirmed.
/// 4. A §8.2 tiebreak loss no longer renames — it keeps the name and re-probes
///    after one second. §8.2 is the ONE conflict rule that never required
///    `probe_on_wire` (neither host owns the name yet, so there is no window to
///    be inside), so before that change it was the way past fact 1, and it was
///    the last one.
///
/// `StaleRecords::OldName` is the consequence: the only place it is built is a
/// rename over a live commit token, and the four facts say no rename can happen
/// over one. The parked token therefore stays `SameName`, which is asserted
/// below so this test fails if the premise stops holding rather than merely
/// passing more easily.
///
/// If a future change re-opens the path, this fails loudly, which is exactly
/// when someone would want to know. The fixture this replaces got its rename by
/// delivering a losing §8.2 proposal after the revert — the fourth fact above is
/// exactly what stopped that working, and re-staging it would mean asserting
/// behaviour for an input production can no longer produce.
#[test]
fn no_rename_is_reachable_with_an_announcement_parked_across_a_section9_revert() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_announcing_zero(&mut svc);
  // The first announcement of the name is encoded and PARKED. Nothing has
  // latched yet, so this datagram is the ONLY thing that ever exposed the name —
  // the case a rename would have to hand off to the old name's §10.1 goodbye.
  let at = emit_announcement(&mut svc, now);
  assert!(!svc.advertises_instance());
  assert!(svc.rename_goodbye_handoff.is_none());
  let before = svc.name().as_str().to_owned();

  // §9: a genuine conflicting RESPONSE reverts the established name to
  // re-probing. Only a response can — a peer merely probing is answered.
  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "a §9 conflict must revert to re-probing"
  );
  assert!(
    !svc.probe_on_wire,
    "fact 1: the revert restarts the §8.1 sequence, so its window is shut"
  );

  // Every further conflict, of either kind, now bounces off.
  deliver_losing_srv_conflict(&mut svc, at, ConflictOrigin::AuthoritativeResponse);
  assert!(
    !svc.probe_defeated,
    "fact 2: a response before the restarted sequence's first probe is one §8.1 \
     requires be ignored"
  );

  let now = at.advance(300);
  svc.tick_for_test(now).unwrap();
  assert!(
    svc
      .poll_transmit(now, &mut std::vec![0u8; 4096])
      .unwrap()
      .is_none(),
    "fact 3: the parked datagram holds the single commit token, so no probe of \
     the restarted sequence can be emitted — and only a CONFIRMED probe could \
     re-open the window"
  );
  assert_eq!(
    svc.name().as_str(),
    before,
    "so the name survives: with the §8.1 window shut and no way to re-open it \
     while the datagram is parked, and a §8.2 loss now deferring rather than \
     renaming, no rename is reachable from here"
  );
  assert!(
    matches!(
      svc.awaiting_confirm,
      Some(AwaitingConfirm::Stale {
        records: StaleRecords::SameName { .. },
        ..
      })
    ),
    "…so the parked announcement's records are still attributed to the name \
     this service holds: nothing renamed them away, and `StaleRecords::OldName` \
     is what a rename over a live token would have produced; got {:?}",
    svc.awaiting_confirm
  );
  svc.note_delivery(now, TransmitDelivery::ALL);
  assert!(
    svc.rename_goodbye_handoff.is_none(),
    "and a same-name confirm hands nothing off — there is no old name to \
     withdraw under"
  );
}

// ── R10 finding 6: a shared PTR claims no instance name ────────────────

/// R10 finding 6: a confirmed response that emitted only the SHARED
/// service-type PTR must not close the pre-authoritative window.
///
/// `is_preauthoritative` asks whether this generation has CLAIMED the name.
/// The service-type and RFC 6763 §7.1 subtype PTRs are owned by shared names
/// that any number of responders answer for, so emitting one claims nothing —
/// and §7.1 known-answer suppression can trim a response down to exactly those
/// (a querier that already holds our SRV and TXT). Counting it left the window
/// shut with no instance-owned record anywhere on the link, and the next winning
/// `ProbeProposal` was dropped unadjudicated.
#[test]
fn a_shared_ptr_only_response_does_not_close_the_preauthoritative_window() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  // A confirmed Response that emitted the shared PTRs and NOTHING the instance
  // owns — what §7.1 leaves after suppressing a querier's known SRV and TXT.
  svc.awaiting_confirm = Some(AwaitingConfirm::Response(
    respond::EmittedRecords::new(
      true,
      false,
      false,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      true,
      false,
    ),
    0,
    SendClass::Multicast,
  ));
  svc.note_delivery(t0, TransmitDelivery::ALL);

  assert_eq!(
    svc.goodbye.all.ptr, [true; 2],
    "precondition: goodbye ownership DOES count the shared PTR — a peer caches \
     it from us and it must be withdrawn"
  );
  assert!(
    !svc.generation_advertised,
    "…but a shared PTR claims no instance name, so this generation has \
     advertised nothing"
  );

  // The consequence, which is the whole point: a winning proposal is still
  // adjudicated.
  let bytes = srv_txt_proposal(9999);
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    svc.tiebreak_lost,
    "a service that has put no instance-owned record on the wire is still \
     pre-authoritative, so §8.2 still governs it"
  );
}

// ── R10 finding 1: §8.1 defers to an existing owner of ANY type ────────

/// R10 finding 1: an existing owner's A record at our instance name is a
/// conflicting RESPONSE for a name we are probing, and §8.1 defers to it.
///
/// §8.1 says "if any conflicting Multicast DNS response is received, then the probing host
/// MUST defer to the existing host" — and the name we are probing is asked about
/// as type ANY, so every type at it is ours to defend or to lose. Screening the
/// conflict down to SRV/TXT let this service finish probing and announce over a
/// peer that already held the name.
#[test]
fn a_response_of_any_type_at_our_instance_name_defeats_the_probe() {
  let mut svc = make_service(120);
  let start = probe_once(&mut svc, FakeInstant::zero());

  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, PROBED_NAME, 120, [10, 0, 0, 7]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );

  assert!(
    svc.probe_defeated,
    "an existing owner's A record at the name we are probing is a conflicting \
     response, whatever type it happens to be"
  );
}

/// R13 finding 2. A malformed record at the probed name must not rename us, and
/// the reason it used to is that two consumers disagreed about the same bytes.
///
/// Conflict routing widened from SRV/TXT to every positive-TTL IN record at the
/// probed name, because §8.1's question is type ANY — which made an NS at that
/// name reachable for the first time. The identity path then raw-copied unparsed
/// rdata and always succeeded, so a compression pointer that resolves to nothing
/// canonicalized to two bytes, compared unequal to the nothing we assert for NS,
/// and became `Different` — an §8.1 defeat. The §8.2 path decompressed the same
/// record, failed, and abandoned. One decoder later, both answer "undecodable".
///
/// The attack this closes costs one datagram and needs no knowledge of the
/// victim's records at all.
#[test]
fn a_malformed_record_at_the_probed_name_is_not_a_conflict() {
  // An NS record whose whole rdata is a compression pointer targeting its own
  // offset — forward, so it resolves to nothing. `rdata_view` yields
  // `Rdata::Other` and succeeds; only the decode discovers it.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    buf.push(u8::try_from(label.len()).unwrap());
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8);
  buf.extend_from_slice(&2u16.to_be_bytes()); // TYPE NS
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&120u32.to_be_bytes());
  buf.extend_from_slice(&2u16.to_be_bytes()); // RDLENGTH = 2
  let rdata_at = u16::try_from(buf.len()).unwrap();
  buf.extend_from_slice(&(0xC000u16 | rdata_at).to_be_bytes());

  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  assert!(
    rec.rdata_view().is_ok(),
    "precondition: this record PARSES — the divergence was never about parsing"
  );

  let mut svc = make_service(120);
  let start = probe_once(&mut svc, FakeInstant::zero());
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );
  assert!(
    !svc.probe_defeated,
    "a record nobody can decode supports no conclusion, so it must reach \
     neither the §8.1 deferral nor the §9 revert"
  );
}

/// R10 finding 1, the other half: widening the types must not make a
/// byte-identical TWIN a conflict.
///
/// `write_announce` and `write_response` both ride an instance NSEC in the
/// Additional section (RFC 6762 §6.1), so a proxy or fault-tolerance twin — the
/// case §9 names as the reason for the identical-rdata rule — sends the same
/// NSEC we do. With SRV and TXT correctly screened out as identical, that NSEC
/// alone would otherwise have renamed us.
#[test]
fn an_identical_twins_instance_nsec_is_never_a_conflict() {
  let mut svc = make_service(120);
  let start = probe_once(&mut svc, FakeInstant::zero());

  // The NSEC this service itself emits: owner name as next_name, bitmap
  // asserting exactly {SRV, TXT}.
  let mut msg = [0u8; 512];
  let inst = Name::try_from_str(PROBED_NAME).unwrap();
  let mut b =
    crate::wire::MessageBuilder::<'_, 32>::try_new(&mut msg, crate::wire::Header::new()).unwrap();
  b.push_nsec_additional(&inst, 120, &respond::INSTANCE_NSEC_TYPES, true)
    .unwrap();
  let n = b.finish().unwrap();
  let reader = crate::wire::MessageReader::try_parse(&msg[..n]).unwrap();
  let rec = reader.additional().next().unwrap();

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );
  assert!(
    !svc.probe_defeated,
    "identical rdata is never a conflict (§9), and our own instance NSEC is \
     exactly what a byte-identical twin sends"
  );
}

/// …and the OTHER half of the same widening: a peer's DIFFERING instance NSEC
/// is a §9 conflict for an ESTABLISHED service, and must be adjudicated as one.
///
/// The established-state gate used to admit `Srv | Txt` and nothing else, from a
/// hand-written list beside the classifier's. When `canonical_rdata_forms` grew
/// its NSEC arm the list did not follow, so a peer's authoritative,
/// cache-flushed NSEC at our instance name — same owner, class and rrtype,
/// DIFFERENT rdata — was routed, classified as conflicting, and then discarded
/// solely for being an NSEC. An NSEC-only response or additional record left
/// duplicate ownership of this instance name undetected until unrelated SRV/TXT
/// traffic happened to arrive.
///
/// The gate now derives from the same canonical forms the classifier uses, so
/// the two cannot disagree about which types can be ours.
#[test]
fn a_differing_instance_nsec_reverts_an_established_service() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  while svc.poll().is_some() {}

  // A conforming peer's NSEC for the SAME name asserting a DIFFERENT RRset —
  // `{SRV, TXT, A}` where ours asserts `{SRV, TXT}`. Same owner, class and
  // rrtype; inconsistent rdata; §9's conflict exactly.
  let mut msg = [0u8; 512];
  let inst = Name::try_from_str(PROBED_NAME).unwrap();
  let mut b =
    crate::wire::MessageBuilder::<'_, 32>::try_new(&mut msg, crate::wire::Header::new()).unwrap();
  b.push_nsec_additional(
    &inst,
    120,
    &[
      crate::wire::ResourceType::Srv,
      crate::wire::ResourceType::Txt,
      crate::wire::ResourceType::A,
    ],
    true,
  )
  .unwrap();
  let n = b.finish().unwrap();
  let reader = crate::wire::MessageReader::try_parse(&msg[..n]).unwrap();
  let rec = reader.additional().next().unwrap();

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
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
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "a peer's differing instance NSEC is a §9 conflict — it must send this \
     service back through §8's startup steps, not be dropped for its rrtype"
  );
}

/// The widening is still bounded by the RULE rather than by a list: a PTR at the
/// instance name is owned by the SHARED service-type name, so this service
/// asserts no canonical form of it and it can make no §9 conflict.
#[test]
fn a_shared_ptr_at_the_instance_name_still_makes_no_established_conflict() {
  let mut svc = make_service(120);
  let now = drive_to_established(&mut svc);
  while svc.poll().is_some() {}

  let mut msg = [0u8; 512];
  let inst = Name::try_from_str(PROBED_NAME).unwrap();
  let other = Name::try_from_str("somewhere-else.local.").unwrap();
  let mut b =
    crate::wire::MessageBuilder::<'_, 32>::try_new(&mut msg, crate::wire::Header::new()).unwrap();
  b.push_ptr_answer(&inst, 120, &other).unwrap();
  let n = b.finish().unwrap();
  let reader = crate::wire::MessageReader::try_parse(&msg[..n]).unwrap();
  let rec = reader.answers().next().unwrap();

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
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
  assert_eq!(
    svc.state(),
    ServiceState::Established,
    "a shared PTR is not a record this instance name is authoritative for"
  );
}

/// R13 finding 3, CONFLICT SIDE ONLY. A conforming twin's CORRECT NSEC must not
/// rename us just because ours is wrong.
///
/// When the host name IS the instance name, `write_probe` and `write_announce`
/// put this service's A/AAAA records under the instance name too, so the
/// complete RRset at that name is `{A, AAAA, SRV, TXT}` — and a conforming
/// responder's §6.1 NSEC asserts exactly that. Ours asserts `{SRV, TXT}`,
/// denying address records we ourselves emit. THAT defect is in NSEC generation,
/// predates this branch, and is filed against `main`: fixing it changes the wire
/// for every same-name deployment.
///
/// Its consequence here does not get to wait, because it is a rename. A correct
/// twin's correct bitmap differs from our incorrect one, and differing rdata at a
/// name we are probing is an RFC 6762 §8.1 defeat — so the twin the
/// identical-rdata rule exists to protect would take our name from us for being
/// right.
#[test]
fn a_conforming_twins_nsec_is_not_a_conflict_when_the_host_is_the_instance_name() {
  use crate::wire::ResourceType;

  let shared = Name::try_from_str(PROBED_NAME).unwrap();
  let mut records = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    shared.clone(),
    shared.clone(),
    631,
    120,
  );
  records.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  records.add_aaaa(core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      records,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  let start = probe_once(&mut svc, FakeInstant::zero());

  let nsec_record = |types: &[ResourceType], buf: &mut [u8; 512]| -> std::vec::Vec<u8> {
    let mut b =
      crate::wire::MessageBuilder::<'_, 32>::try_new(buf, crate::wire::Header::new()).unwrap();
    b.push_nsec_additional(&shared, 120, types, true).unwrap();
    let n = b.finish().unwrap();
    buf.get(..n).unwrap().to_vec()
  };

  // The bitmap a CONFORMING responder publishes for this name.
  let mut buf = [0u8; 512];
  let conforming = nsec_record(
    &[
      ResourceType::A,
      ResourceType::Aaaa,
      ResourceType::Srv,
      ResourceType::Txt,
    ],
    &mut buf,
  );
  let reader = crate::wire::MessageReader::try_parse(&conforming).unwrap();
  let rec = reader.additional().next().unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );
  assert!(
    !svc.probe_defeated,
    "a twin that correctly asserts {{A, AAAA, SRV, TXT}} at a name that really \
     holds all four is indistinguishable from us, however our own NSEC spells it"
  );

  // And the leniency stays narrow: a bitmap that is neither what we emit nor
  // what a conforming responder would emit here is still a conflict.
  let mut buf2 = [0u8; 512];
  let foreign = nsec_record(&[ResourceType::Ptr], &mut buf2);
  let reader2 = crate::wire::MessageReader::try_parse(&foreign).unwrap();
  let rec2 = reader2.additional().next().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec2,
      dg(2),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );
  assert!(
    svc.probe_defeated,
    "an NSEC asserting an RRset that is not ours is another owner answering for \
     our name"
  );
}

/// R12-2: a malformed authoritative RESPONSE must not defeat the probe.
///
/// `response_rdata_is_ours` returned a plain `bool`, so a parse or
/// canonicalisation failure came back as `false` — which dispatch read as
/// DIFFERING rdata. A QR=1 IN/SRV response whose target is a cyclic or
/// forward-pointing name therefore set `probe_defeated` and renamed the service,
/// and repeating it gave unbounded suffix churn and finally a terminal conflict.
/// An attacker needed one malformed record and no knowledge of our rdata.
///
/// Invalid is now its own answer and stops before every conflict arm — which is
/// what the ESTABLISHED §9 path already did with the same data, so the two
/// halves of one rule had disagreed.
#[test]
fn a_malformed_response_does_not_defeat_the_probe() {
  let mut svc = make_service(120);
  let start = probe_once(&mut svc, FakeInstant::zero());
  let before = svc.name().as_str().to_owned();

  // An SRV at our instance name whose target is a compression pointer past the
  // end of the datagram: it parses as a record, and only resolving the name
  // fails.
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8);
  buf.extend_from_slice(&33u16.to_be_bytes()); // SRV
  buf.extend_from_slice(&1u16.to_be_bytes()); // IN
  buf.extend_from_slice(&120u32.to_be_bytes());
  buf.extend_from_slice(&8u16.to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&[0, 0, 0, 0, 0x27, 0x0F, 0xFF, 0xFF]); // …target unresolvable

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeConflict(ProbeConflict::new(
      peer,
      rec,
      dg(1),
      ConflictHistory::Unmatched,
      ConflictRole::Instance,
    )),
    start,
  );

  assert!(
    !svc.probe_defeated,
    "rdata that will not decode supports no conclusion — it must not be read as \
     DIFFERING rdata and latch an §8.1 defeat"
  );
  let spent = start.advance(500);
  svc.tick_for_test(spent).unwrap();
  assert_eq!(
    svc.name().as_str(),
    before,
    "…and so the service must not rename: repeating this record would otherwise \
     give unbounded suffix churn on one malformed packet"
  );
  let mut updates = std::vec::Vec::new();
  while let Some(u) = svc.poll() {
    updates.push(u);
  }
  assert!(
    !updates.iter().any(ServiceUpdate::is_renamed),
    "…and queue no Renamed update; got {updates:?}"
  );
}

/// RFC 6762 §9 makes a conflict "the same name, **rrtype** and rrclass, but
/// inconsistent rdata". An IPv6-only service asserts no A RRset at its host
/// name, so a peer's A there is not that service's record and cannot be
/// inconsistent with rdata it never published — and never could.
///
/// `contains` over an empty slice answered "differing", which surfaced a
/// TERMINAL `ServiceUpdate::HostConflict`: a same-host sibling's first
/// announcement retired the service over an address it does not advertise.
#[test]
fn a_host_a_record_is_not_a_conflict_for_a_service_publishing_no_a() {
  use crate::event::{HostConflict, ServiceEvent};
  let mut svc = make_service_with(
    &[],
    &[core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
  );
  svc.tick_for_test(FakeInstant::zero()).unwrap();
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_a_record_ref(&mut buf, "host.local.", 120, [10, 0, 0, 99]);
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    FakeInstant::zero(),
  );
  assert!(
    svc.poll().is_none(),
    "we publish no A at this host name, so a peer's A there is not our RRset"
  );
}

/// The same rule in the other family: an IPv4-only service holds no AAAA RRset.
#[test]
fn a_host_aaaa_record_is_not_a_conflict_for_a_service_publishing_no_aaaa() {
  use crate::event::{HostConflict, ServiceEvent};
  let mut svc = make_service_with(&[core::net::Ipv4Addr::new(192, 168, 1, 5)], &[]);
  svc.tick_for_test(FakeInstant::zero()).unwrap();
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_aaaa_record_ref(
    &mut buf,
    "host.local.",
    120,
    [
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
    ],
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    FakeInstant::zero(),
  );
  assert!(
    svc.poll().is_none(),
    "we publish no AAAA at this host name, so a peer's AAAA there is not our RRset"
  );
}

/// Control: once the service DOES own that RRset, a differing address in it is
/// a genuine §9 conflict again — the rule turns on ownership, not on family.
#[test]
fn a_host_aaaa_record_still_conflicts_when_we_own_an_aaaa_rrset() {
  use crate::event::{HostConflict, ServiceEvent};
  let mut svc = make_service_with(
    &[],
    &[core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
  );
  svc.tick_for_test(FakeInstant::zero()).unwrap();
  let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
  make_aaaa_record_ref(
    &mut buf,
    "host.local.",
    120,
    [
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
    ],
  );
  let (rec, _) = Ref::try_parse(&buf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::HostConflict(HostConflict::new(
      rec,
      ConflictOrigin::AuthoritativeResponse,
      dg(1),
    )),
    FakeInstant::zero(),
  );
  assert!(
    svc.poll().is_some_and(|u| u.is_host_conflict()),
    "a different address inside an RRset we DO own is still a §9 conflict"
  );
}
