use super::super::*;
use super::*;
use std::{borrow::ToOwned as _, string::ToString as _};

// ── RFC §8.2 tiebreak — we WIN ────────────────────────────────

/// When our record set beats the peer's (ours is lexicographically later),
/// the service must NOT rename after the tiebreak handle_timeout — probing
/// continues uninterrupted.
///
/// Only SRV and TXT records are compared. Non-SRV/TXT records (A, NSEC, etc.)
/// are passed over, changing neither the elements of the peer's list nor its
/// length. This sub-test verifies the A-record-drop path separately, then the
/// main tiebreak-win path uses a peer SRV with port=80 (< our 631).
///
/// Tiebreak win: peer SRV port=80 < our port=631 → peer's sorted set is
/// lexicographically smaller → `peer >= our` is FALSE → we WIN (no rename).
#[test]
fn tiebreak_we_win_continues_probing() {
  let mut svc = make_service(120);

  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing

  // sub-check: the scope is ANY, so an A record at the probed name IS part of
  // the peer's proposal — and here it is the record that WINS us the round. A
  // probe asks a type-ANY question, so every positive-TTL IN record at that name
  // is "the records and proposed rdata being probed for uniqueness".
  //
  // The fixture is built so the answer DISCRIMINATES, in the direction that
  // costs us the name if the scope is narrowed. A sorts as type 1, below our
  // first record (TXT, type 16), so it is the peer's first element and it
  // compares LOWER — the peer loses on record one. Scope the fold to SRV/TXT and
  // the A vanishes, leaving {TXT(empty), SRV(9999)} against our {TXT(empty),
  // SRV(631)}, which beats us and defers.
  {
    let bytes = proposal_bytes(
      PROBED_NAME,
      &[
        Rec::Txt(&[]),
        Rec::Srv {
          port: 9999, // beats our 631 — and is never reached
          target: "host.local.",
        },
        Rec::A([192, 168, 1, 10]),
      ],
    );
    let src_a: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, src_a, dg(1))),
      t0,
    );
    assert!(
      !svc.tiebreak_lost,
      "§8.2 compares the whole list in order: the peer's first record is an A \
       that sorts below our first, so the peer loses there and its later \
       SRV(9999) is never reached. Dropping the A from the proposal would hand \
       the round to that SRV"
    );
  }

  // Main tiebreak-win path: peer sends SRV(port=80) + TXT(empty).
  // our local set now always includes TXT (even when empty), matching
  // what write_probe emits unconditionally. With both sides having TXT(empty),
  // the TXT entries are identical and cancel out; the SRV comparison dominates.
  // Our SRV port=631 > peer SRV port=80 → our_concat > peer_concat → we WIN.
  let peer_src_win: core::net::SocketAddr = "192.168.1.10:5353".parse().unwrap();

  // One proposal carrying both records: SRV(port=80) — smaller than our 631, so
  // the peer loses on it — and the TXT(empty) a prober emits alongside.
  let bytes = srv_txt_proposal(80);
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src_win, dg(1))),
    t0,
  );

  assert!(
    !svc.tiebreak_lost,
    "the proposal is compared the moment it arrives, and ours sorts later, so \
     this round records no loss"
  );
  let state_before = svc.state();
  let name_before = svc.name().as_str().to_owned();

  // Trigger the tiebreak comparison.
  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();

  // We won: state must not have reset to Init for rename; name unchanged.
  assert_eq!(
    svc.name().as_str(),
    name_before,
    "tiebreak win must NOT rename the service"
  );
  assert!(
    !svc.tiebreak_lost,
    "and the round's verdict is spent by the comparison, leaving no latched \
     loss behind"
  );
  // No Renamed update queued.
  assert!(
    svc.poll().is_none(),
    "no ServiceUpdate::Renamed should be queued when we win the tiebreak"
  );
  // State should still be Init or Probing (not back-tracked by a rename).
  let _ = state_before; // used for doc clarity only
  assert!(
    matches!(svc.state(), ServiceState::Init | ServiceState::Probing(_)),
    "state must remain in probing sequence after winning tiebreak; got {:?}",
    svc.state()
  );
}

// ── RFC §8.2 tiebreak — we LOSE ──────────────────────────────

/// When the peer's SRV record beats ours (peer's is lexicographically greater),
/// the service DEFERS after the tiebreak handle_timeout: it keeps its name and
/// re-probes for it one second later.
///
/// Our SRV: port=631. Peer SRV: port=9999. Since 9999 > 631, peer set is
/// greater → we lose the §8.2 tiebreak. (tiebreak compares SRV+TXT only.)
#[test]
fn tiebreak_we_lose_defers_and_reprobes() {
  let mut svc = make_service(120); // our SRV: port=631

  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing

  // Peer proposes SRV(port=9999) — greater than our 631 — with the TXT(empty)
  // a prober emits alongside, so the comparison turns on the port alone.
  let bytes = srv_txt_proposal(9999);
  let peer_src_lose: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src_lose, dg(1))),
    t0,
  );

  assert!(svc.tiebreak_lost);
  let original_name = svc.name().as_str().to_owned();

  // Trigger the tiebreak: peer wins.
  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();

  // INVERTED, deliberately, and the function was renamed with it
  // (`tiebreak_we_lose_renames` → `tiebreak_we_lose_defers_and_reprobes`). The
  // old claim was "a §8.2 loss renames". The admitted outcome that replaces it
  // is that a §8.2 loss KEEPS the name and re-probes it after one second — RFC
  // 6762 §8.2: "it defers to the winning host by waiting one second, and then
  // begins probing for this record again." Only a §8.1 loss to a host that
  // already OWNS the name renames, which is a conflicting authoritative RESPONSE
  // and not the tentative proposal delivered above.
  //
  // Neither host owns this name yet: both are still asking for it, so the loser
  // has nothing to give up — and if the winning proposal was only a stale echo,
  // the retry a second later goes unanswered and the name is simply kept.
  assert_tiebreak_deferred(&mut svc, &original_name, t1, "a losing SRV proposal");
}

/// §8.2 compares an empty TXT AS THE PEER SENT IT — the SECOND knob the identity
/// form turns and the tiebreak must not.
///
/// RFC 6763 §6.1 says a TXT record MUST contain at least one string, so the
/// identity question ("are these two records the same record") normalises a
/// zero-length rdata to the single zero-length string a compliant sender would
/// have used. §8.2 asks a different question — "a raw comparison of the binary
/// content of the rdata without regard for meaning or structure" — and only
/// resolves a name if BOTH hosts compute the same function over the same two
/// lists. A peer that sent empty rdata will compare empty rdata; rewriting it on
/// our side alone makes the two sides disagree.
///
/// The arithmetic, since one input has to give opposite verdicts for the fixture
/// to be worth anything. TXT (rtype 16) sorts before SRV (rtype 33) in both
/// lists, and the peer here holds the HIGHER SRV:
///
/// | form | peer's TXT element | vs our `[0x00, 0x10, 0x00]` | decided by |
/// |---|---|---|---|
/// | `AS_SENT` | `[0x00, 0x10]` | shorter, so sorts EARLIER | element 0 — we hold |
/// | `FOLDED` | `[0x00, 0x10, 0x00]` | equal | the SRV — the peer wins |
///
/// So normalising the peer's empty TXT hands away a name that the peer itself
/// scores as ours. Every existing fixture spells a peer's empty TXT with
/// `make_txt_record_ref(.., &[&[]])`, which writes the COMPLIANT single
/// zero-length string; both forms render that identically, which is why none of
/// them could see this. Hand-built, because `push_txt_authority` always emits
/// the compliant form and cannot express this peer at all.
#[test]
fn a_peers_empty_txt_rdata_is_compared_as_the_peer_sent_it() {
  let mut svc = make_service(120); // our SRV: port 631, target `host.local.`
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing

  // A TXT record with RDLENGTH = 0 — no strings at all, which is what §6.1
  // forbids and what a normalising comparator would silently rewrite.
  let mut txt: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    txt.push(label.len() as u8);
    txt.extend_from_slice(label.as_bytes());
  }
  txt.push(0u8);
  txt.extend_from_slice(&crate::wire::ResourceType::Txt.to_u16().to_be_bytes());
  txt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  txt.extend_from_slice(&120u32.to_be_bytes());
  txt.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0

  // A WINNING SRV, so that if the TXT elements tie the peer takes the round.
  // Ours is port 631 (0x0277); theirs 65535 (0xFFFF) sorts above it.
  let mut srv = std::vec::Vec::new();
  make_srv_record_ref(&mut srv, PROBED_NAME, 120, 0, 0, 65535, "host.local.");

  let bytes = raw_proposal_bytes(&[txt, srv]);
  let peer: core::net::SocketAddr = "192.168.1.77:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );

  assert!(
    !svc.tiebreak_lost,
    "the peer's TXT rdata is EMPTY as sent, so its element is the rtype prefix \
     alone and sorts below our compliant `0x00` — the round is decided at that \
     first element and the peer's higher SRV never gets to speak. Normalising \
     the peer's empty TXT to §6.1's single zero-length string ties element 0 \
     instead, hands the round to the SRV, and loses the name to a host the peer \
     itself scores as the loser"
  );
}

/// §8.2 compares the bytes the PEER put on the wire, case and all — and this is
/// the fixture where the two canonicalizers give OPPOSITE verdicts on one input.
///
/// The peer proposes our port and an equal TXT, so the whole round turns on the
/// SRV target: theirs `HOSU.local.`, ours `host.local.`.
///
/// * as sent (`RdataForm::AS_SENT`): the first label byte is `H`(0x48) against
///   our `h`(0x68), so the peer's SRV sorts BELOW ours and the peer loses.
/// * normalised (`RdataForm::FOLDED`): lowercased to `hosu.local.`, where
///   `u`(0x75) beats our `t`(0x74), so the peer's SRV sorts ABOVE ours and we
///   would defer to a host we in fact beat.
///
/// Which is right is settled by symmetry, not by taste: the peer is comparing
/// the bytes IT sent against the bytes WE sent, and it will score this round as
/// a win for us. A responder that normalises the peer's side scores the same
/// round as a win for the peer, and then both hosts believe they lost — or, in
/// the mirror case, both believe they won and take the name.
///
/// The datagram is hand-built because `MessageBuilder::write_name` LOWERCASES on
/// transmit (the coupling `proposal::our_proposal` documents), so the ordinary
/// fixture builder cannot express a peer that sent mixed case at all.
#[test]
fn a_peers_mixed_case_target_is_compared_as_the_peer_sent_it() {
  let mut svc = make_service(120); // our SRV: port 631, target `host.local.`
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  let original = svc.name().as_str().to_owned();

  // One zero-length string: byte-for-byte what our own probe puts on the wire
  // for an empty TXT, so the TXT records cancel and the SRV decides.
  let mut txt = std::vec::Vec::new();
  make_txt_record_ref(&mut txt, PROBED_NAME, 120, &[&[]]);
  let mut srv = std::vec::Vec::new();
  make_srv_record_ref(&mut srv, PROBED_NAME, 120, 0, 0, 631, "HOSU.local.");
  let bytes = raw_proposal_bytes(&[txt, srv]);
  let peer: core::net::SocketAddr = "192.168.1.77:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );

  assert!(
    !svc.tiebreak_lost,
    "`HOSU` is what the peer sent and `H` sorts below our `h`, so the peer's \
     proposal is the lower one and this round records no loss — case-folding it \
     to `hosu` would invert the verdict against the very bytes the peer is \
     comparing"
  );

  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();
  assert_eq!(
    svc.name().as_str(),
    original,
    "…so nothing is deferred and nothing renamed"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(_)),
    "…and the §8.1 sequence carries on; got {:?}",
    svc.state()
  );
}

/// An in-scope record whose rdata does not parse ABANDONS the whole proposal:
/// §8.2's input is "*all* the records and proposed rdata being probed for
/// uniqueness", and a list with one member unread is not that list.
///
/// The fixture discriminates in the direction that matters. Skipping the
/// unreadable record leaves {TXT(empty), SRV(9999)}, which beats our
/// {TXT(empty), SRV(631)} and defers — so a shortened list does not merely lose
/// information, it manufactures a verdict against us out of a proposal we could
/// not read. Abandoning records no verdict at all and the probe sequence
/// continues.
#[test]
fn an_unreadable_record_abandons_the_whole_proposal() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  let original = svc.name().as_str().to_owned();

  let mut txt = std::vec::Vec::new();
  make_txt_record_ref(&mut txt, PROBED_NAME, 120, &[&[]]);
  let mut srv = std::vec::Vec::new();
  make_srv_record_ref(&mut srv, PROBED_NAME, 120, 0, 0, 9999, "host.local.");

  // A CNAME at the probed name whose rdata does not parse: the name inside it
  // ends one byte short of RDLENGTH, which `Cname::try_from_message` rejects and
  // `Ref::rdata_view` propagates. The record itself is well-formed enough to
  // ITERATE past — the section stays readable, so this is not the
  // unparseable-section case but the per-record one.
  let mut cname: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    cname.push(label.len() as u8);
    cname.extend_from_slice(label.as_bytes());
  }
  cname.push(0u8); // root
  cname.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
  cname.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  cname.extend_from_slice(&120u32.to_be_bytes()); // TTL — positive, so in scope
  let rdata: &[u8] = &[
    3, b's', b'v', b'c', 5, b'l', b'o', b'c', b'a', b'l', 0,    // `svc.local.`
    0xFF, // one trailing octet inside RDLENGTH
  ];
  #[allow(clippy::cast_possible_truncation)]
  cname.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
  cname.extend_from_slice(rdata);

  let bytes = raw_proposal_bytes(&[txt, srv, cname]);
  let peer: core::net::SocketAddr = "192.168.1.78:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );

  assert!(
    !svc.tiebreak_lost,
    "one unreadable in-scope record abandons the proposal with NO verdict — \
     scoring the two records we could read would adjudicate a list the peer \
     never proposed, and here that shortened list beats ours"
  );

  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();
  assert_eq!(svc.name().as_str(), original, "…so nothing is deferred");
  assert!(
    matches!(svc.state(), ServiceState::Probing(_)),
    "…and the §8.1 sequence carries on; got {:?}",
    svc.state()
  );
}

/// §8.2's "begins probing for this record again" puts the name back under verification,
/// and a host that is verifying a name does not answer for it — so the deferral
/// drops the response cycle exactly as the §9 revert does.
///
/// `pending_legacy` is the one that bites: `poll_transmit` drains queued §6.7
/// unicast replies AHEAD of every state check, so a reply queued while
/// announcing would otherwise leave the host during the deferral carrying the
/// full positive-TTL record set — a claim to a name this service has just been
/// told it may not have, sent while it is asking whether it may.
#[test]
fn the_tiebreak_deferral_stops_answering_for_the_name_it_re_verifies() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};

  let mut svc = make_service(120);
  // `Announcing(0)` with nothing latched and no datagram in flight is the last
  // phase that is still pre-authoritative, so it is the one phase where a
  // response cycle and a §8.2 verdict can both be live at once.
  let now = drive_to_announcing_zero(&mut svc);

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
    "precondition: a legacy querier queues a unicast reply"
  );

  // Peer proposes SRV(port=9999) — greater than our 631 — so we lose.
  let bytes = srv_txt_proposal(9999);
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    now,
  );
  assert!(svc.tiebreak_lost, "precondition: the peer's proposal wins");

  let deferred_at = now.advance(500);
  svc.tick_for_test(deferred_at).unwrap();
  assert_eq!(svc.state(), ServiceState::Init);

  assert!(
    svc.pending_legacy.is_empty(),
    "the deferral must drop the queued legacy reply — the name is back under \
     §8.1 verification and answering for it is the claim the deferral exists to \
     withhold"
  );
  assert!(
    svc
      .poll_transmit(deferred_at, &mut std::vec![0u8; 4096])
      .unwrap()
      .is_none(),
    "…so nothing at all leaves the host during the one-second wait"
  );
}

/// A probe parked across the deferral belongs to the sequence the deferral
/// REPLACED, so its confirm may not re-open §8.1's window on the restarted one.
///
/// The deferral shuts that window deliberately (`probe_on_wire = false`): the
/// restarted sequence has sent nothing, and §8.1 requires a conflicting response
/// arriving "before the first probe packet is sent" to be silently ignored. A
/// confirm that re-opened it would arm the §8.1 rename against the stale echo
/// §8.2's deferral exists to survive — the loss would be handed straight back as
/// a rename, one event later.
#[test]
fn a_probe_parked_across_the_tiebreak_deferral_leaves_the_window_shut() {
  let mut svc = make_non_compliant_service(120);
  let now = drive_to_probing_zero(&mut svc);

  // One probe of THIS sequence reaches the wire and is confirmed, which is the
  // only thing that opens §8.1's window.
  let first = emit_probe(&mut svc, now);
  svc.note_delivery(first, TransmitDelivery::ALL);
  assert!(svc.probe_on_wire, "precondition: the window is open");

  // A SECOND probe is encoded and PARKED.
  let at = emit_probe(&mut svc, first);

  let bytes = srv_txt_proposal(9999);
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    at,
  );
  assert!(svc.tiebreak_lost, "precondition: the peer's proposal wins");
  let kept_name = svc.name().as_str().to_owned();

  let deferred_at = at.advance(300);
  svc.tick_for_test(deferred_at).unwrap();
  assert!(
    !svc.probe_on_wire,
    "the deferral restarts the §8.1 sequence, so its window is shut"
  );

  // The parked datagram is delivered after the deferral has already replaced the
  // sequence it was a step of.
  svc.note_delivery(deferred_at, TransmitDelivery::ALL);
  assert!(
    !svc.probe_on_wire,
    "…and a probe of the sequence the deferral replaced does not re-open it: \
     nothing of the RESTARTED sequence has reached a link"
  );
  assert_tiebreak_deferred(
    &mut svc,
    &kept_name,
    deferred_at,
    "a probe parked across the deferral",
  );
}

/// Two responders proposing BYTE-IDENTICAL record sets is RFC 6762 §8.2.1's
/// "two devices are advertising identical sets of records, as is sometimes done
/// for fault tolerance, and there is, in fact, no conflict" — so neither side
/// renames, and the probe sequence they are both running carries on.
///
/// The whole-`Service` counterpart to `tiebreak_always_includes_empty_txt`'s
/// Case A: that one pins the comparator, this one pins that a tie moves no
/// lifecycle state, queues no `ServiceUpdate`, and keeps the name.
#[test]
fn tiebreak_tie_keeps_the_name_and_the_probe_sequence() {
  let mut svc = make_service(120); // SRV: priority 0, weight 0, port 631, host.local.
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  let original_name = svc.name().as_str().to_owned();

  // The peer proposes exactly what `make_records` proposes. Enumerated
  // literally, not read back from our own `ServiceRecords`: priority 0, weight
  // 0, port 631, target `host.local.`, and the empty TXT `write_probe` always
  // emits.
  let peer: core::net::SocketAddr = "192.168.1.42:5353".parse().unwrap();
  let bytes = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[
      Rec::Txt(&[]),
      Rec::Srv {
        port: 631,
        target: "host.local.",
      },
    ],
  );
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "precondition: the peer's proposal was compared and found identical, so it \
     recorded no loss"
  );

  svc.tick_for_test(t0.advance(500)).unwrap();

  assert_eq!(
    svc.name().as_str(),
    original_name,
    "§8.2.1: identical record sets are \"no conflict\", so the name must not \
     change — a fault-tolerant pair must not rename each other away"
  );
  assert!(
    svc.poll().is_none(),
    "a tie queues no ServiceUpdate at all: not Renamed, not Conflict"
  );
  assert!(
    matches!(svc.state(), ServiceState::Probing(_) | ServiceState::Init),
    "the §8.1 sequence continues through a tie; got {:?}",
    svc.state()
  );
  assert_eq!(
    svc.rename_attempt, 0,
    "a tie is not a loss, so it spends no rename attempt"
  );
}

// ── two peers, one wins → we lose ─────────────────────────────

/// When two different peers send proposals and at least one of them has
/// a larger SRV set (port > ours), the service MUST defer. The tiebreak
/// must evaluate each peer bucket independently; a peer that loses must not
/// protect us from a peer that wins.
///
/// Our SRV: port=631. Peer A: port=80 (loses). Peer B: port=9999 (wins).
/// Because Peer B wins, we must defer to it.
#[test]
fn tiebreak_two_peers_one_wins_we_lose() {
  let mut svc = make_service(120); // our SRV: port=631
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing

  // Peer A (src=.10) proposes TXT(empty) + SRV(80) → Peer A loses (our 631 > 80).
  //
  // The TXT matters: a proposal of SRV alone would WIN on shape, its `00 21`
  // beating our TXT's `00 10` at the first record, whatever the port. Peer A
  // used to send the bare SRV, so "the loser" in this fixture was in fact a
  // winner and the rename below was never evidence that Peer B was consulted.
  let peer_a: core::net::SocketAddr = "192.168.1.10:5353".parse().unwrap();
  let bytes_a = srv_txt_proposal(80);
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes_a, peer_a, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "precondition: Peer A's proposal really does lose, so any loss recorded \
     below can only have come from Peer B"
  );

  // Peer B (src=.200) proposes TXT(empty) + SRV(9999) → Peer B wins (9999 > 631).
  let peer_b: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  let bytes_b = srv_txt_proposal(9999);
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes_b, peer_b, dg(1))),
    t0,
  );

  assert!(
    svc.tiebreak_lost,
    "each proposal is scored on its own, so a peer we beat cannot shield us \
     from one that beats us"
  );
  let original_name = svc.name().as_str().to_owned();

  // Trigger the tiebreak: Peer B wins → we defer to it.
  let t1 = t0.advance(500);
  svc.tick_for_test(t1).unwrap();

  // INVERTED, deliberately. The old claim was "a §8.2 loss renames"; the
  // admitted outcome now is that a §8.2 loss KEEPS the name and re-probes it
  // after one second — RFC 6762 §8.2: "it defers to the winning host by waiting
  // one second, and then begins probing for this record again." Only a §8.1 loss
  // to a host that already OWNS the name renames. What this fixture pins is
  // unchanged either way: the verdict came from Peer B, because Peer A's
  // proposal on its own recorded none (asserted above), and the deferral below
  // can only have come from the peer that beat us.
  assert_tiebreak_deferred(&mut svc, &original_name, t1, "one of two peers beating us");
}

// ── tiebreak always includes TXT (even when empty) ────────────

/// The §8.2 comparison must include TXT in our local set even when
/// txt_segments is empty, matching what write_probe emits unconditionally.
///
/// Previously the TXT was omitted when empty, while write_probe still
/// emitted an empty TXT authority record — causing a tiebreak asymmetry.
///
/// This test verifies two cases:
///
/// Case A — Peer sends SRV + TXT(empty) with the SAME port as ours: the sets are
/// byte-identical, which §8.2.1 calls "no conflict", so we must NOT lose. (This
/// assertion was inverted; the in-body comment records why, and which admitted
/// input replaces the one it used to assert.)
///
/// Case B — Peer sends only SRV(same port) with NO TXT: our set (with TXT
/// prefix) starts with rtype=0x0010(TXT) while peer's starts with 0x0021(SRV).
/// peer_concat > our_concat → we LOSE, and a §8.2 loss DEFERS. This is the case
/// that still discriminates a local set carrying the empty TXT from one that
/// drops it: without the TXT, both sides would be {SRV(631)} and this would be a
/// tie — no loss and so no deferral — instead of a loss.
#[test]
fn tiebreak_always_includes_empty_txt() {
  // `make_service` proposes SRV(priority 0, weight 0, port 631, `host.local.`)
  // and NO TXT segments, which is the local set under test: the empty TXT its
  // proposal carries is supplied by the proposal builder, not by the records.
  let our = make_records(120);
  assert_eq!(
    our.txt_segments().count(),
    0,
    "precondition: no TXT segments"
  );
  drop(our);

  let peer_src: core::net::SocketAddr = "192.168.1.99:5353".parse().unwrap();

  // ── Case A: Peer sends SRV(631) + TXT(empty) → tie → no rename ──────
  {
    let bytes = proposal_bytes(
      "myprinter._ipp._tcp.local.",
      &[
        Rec::Srv {
          port: 631, // SAME port as ours
          target: "host.local.",
        },
        Rec::Txt(&[]),
      ],
    );

    // The peer's proposal under `RdataForm::AS_SENT` — the form the service
    // actually runs over an inbound Authority Section — so the enumerated
    // precondition below is about the bytes actually compared.
    //
    // THERE ARE TWO FORMS AND PICKING THE WRONG ONE FAILS SILENTLY. `FOLDED`
    // answers "are these the same record" and normalises (lowercased SRV target,
    // empty TXT rewritten to one zero-length string); `AS_SENT` answers §8.2's
    // "which sorts later" over the bytes the peer sent. They agree on this
    // fixture's all-lowercase `host.local.` — this site used the identity one and
    // passed — and diverge the moment a fixture uses a mixed-case target, at
    // which point the expectations below would be asserting bytes the comparison
    // never sees.
    let reader = crate::wire::MessageReader::try_parse(&bytes).unwrap();
    let peer_canonical = reader
      .authority()
      .map(|r| {
        let mut canonical = std::vec::Vec::new();
        proposal::tiebreak_bytes_for_fixture(&r, &mut canonical).unwrap();
        (r.rtype(), canonical)
      })
      .collect::<std::vec::Vec<_>>();

    // The tie is established from ENUMERATED LITERALS, never by asking the
    // comparator whether it thinks these are equal. Canonical rdata, byte for
    // byte, for the two records both sides propose:
    //   SRV  = priority 0, weight 0, port 631 (0x0277), target `host.local.`
    //          in uncompressed wire form (§8.2: "the names MUST be
    //          uncompressed before comparison").
    //   TXT  = one zero-length string, the single 0x00 byte `push_txt_authority`
    //          puts on the wire for an empty TXT — and therefore the byte a
    //          §8.2 comparison of "the bytes that side sent" sees.
    const SRV_CANONICAL: &[u8] = &[
      0x00, 0x00, // priority
      0x00, 0x00, // weight
      0x02, 0x77, // port 631
      0x04, b'h', b'o', b's', b't', // "host"
      0x05, b'l', b'o', b'c', b'a', b'l', // "local"
      0x00, // root
    ];
    const TXT_CANONICAL: &[u8] = &[0x00];
    assert_eq!(
      peer_canonical,
      std::vec![
        (crate::wire::ResourceType::Srv, SRV_CANONICAL.to_vec()),
        (crate::wire::ResourceType::Txt, TXT_CANONICAL.to_vec()),
      ],
      "precondition: the peer proposes exactly the SRV(631)+TXT(empty) this \
       service proposes, so the two sets are byte-identical by construction"
    );

    // INVERTED, deliberately. This asserted `we_lose` while the comparator used
    // `>=`, citing a §8.2.1 sentence — "the host MUST rename itself" — that does
    // not exist: the word "rename" appears nowhere in RFC 6762 §8. What §8.2.1
    // actually says about this exact input is the opposite: "If both lists run
    // out of records at the same time without any difference being found, then
    // this indicates that two devices are advertising identical sets of records,
    // as is sometimes done for fault tolerance, and there is, in fact, no
    // conflict." §9 agrees — "resource records with identical rdata are never
    // considered inconsistent, even if they originate from different hosts".
    //
    // The old assertion is NOT preserved as a narrower still-passing case,
    // because no admitted input reaches it: `we_lose` on a byte-identical set is
    // unreachable under §8.2.1 for every input, not merely for this one. What
    // the old assertion was written to PIN — that our local set always carries a
    // TXT entry even with no segments, matching what `write_probe` emits — is
    // preserved by Case B below, whose assertion is unchanged and still passing,
    // and which still discriminates the two implementations under the new rule:
    // with TXT in our set Case B is a LOSS (peer's 0x0021 > our 0x0010); with TXT
    // omitted both sides would be {SRV(631)} and Case B would be a tie, i.e. no
    // loss. So Case B alone still fails if the TXT is ever dropped again.
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap(); // Init → Probing
    let original = svc.name().as_str().to_owned();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src, dg(1))),
      t0,
    );
    svc.tick_for_test(t0.advance(500)).unwrap();
    assert_eq!(
      svc.name().as_str(),
      original,
      "Case A: byte-identical SRV(631)+TXT(empty) on both sides is §8.2.1's \
       \"there is, in fact, no conflict\", NOT a loss — two devices deliberately \
       advertising identical records must both keep the name"
    );
  }

  // ── Case B: Peer sends only SRV(631) with no TXT ─────────────────────
  // Our set (with TXT always included) = sorted [TXT_prefix, SRV(631)].
  // Peer set = [SRV(631)].
  // our_concat[0..2] = 0x00,0x10 (TXT type); peer_concat[0..2] = 0x00,0x21 (SRV type).
  // peer_concat > our_concat → we lose.
  {
    let bytes = proposal_bytes(
      "myprinter._ipp._tcp.local.",
      &[Rec::Srv {
        port: 631, // SAME port as ours — no TXT from peer
        target: "host.local.",
      }],
    );

    // peer set {SRV(631)} starts with 0x0021; our set starts with 0x0010 (TXT)
    // → the peer's first record is greater → we lose.
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap(); // Init → Probing
    let original = svc.name().as_str().to_owned();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src, dg(1))),
      t0,
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    // INVERTED, deliberately: the LOSS is unchanged, what a loss DOES changed.
    // The old claim was "a §8.2 loss renames" and this asserted the name moved;
    // the admitted outcome now is that a §8.2 loss KEEPS the name and re-probes
    // it after one second — RFC 6762 §8.2: "it defers to the winning host by
    // waiting one second, and then begins probing for this record again." Only a
    // §8.1 loss to a host that already OWNS the name renames.
    //
    // What Case B exists to discriminate survives the inversion intact, because
    // the deferral is asserted rather than merely "no rename": with the empty TXT
    // in our local set the peer's 0x0021 beats our 0x0010 and we defer; with the
    // TXT dropped both sides are {SRV(631)}, §8.2.1's tie, and NOTHING is
    // deferred — `Init` + a one-second `lifecycle_deadline` would both be absent.
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      "Case B: peer set starting with SRV(0x0021) > our set starting with \
       TXT(0x0010)",
    );
  }
}

// ── tiebreak compares record LISTS, never their concatenation ─

/// Two genuinely different record lists can flatten to identical bytes, so
/// RFC 6762 §8.2.1's pairwise comparison must never be reduced to a byte
/// comparison of the concatenated lists.
///
/// The collision is constructible against this crate's own canonical encoding
/// (`rtype` big-endian, then canonical rdata, per record):
///
/// * OURS is two records — `TXT("k=v")` and an `SRV` whose rdata is 33 bytes
///   (2+2+2 for priority/weight/port, plus a 27-byte uncompressed target).
///   Flattened: `00 10 | 03 "k=v" | 00 21 | <33 SRV bytes>`.
/// * THEIRS is ONE record — `TXT("k=v", "", <those same 33 SRV bytes>)`.
///   Flattened: `00 10 | 03 "k=v" 00 21 <33 SRV bytes>`.
///
/// The SRV element's `00 21` type prefix is re-read as an empty TXT segment
/// (`00`) followed by a 33-byte one (`21`), and this crate accepts empty TXT
/// segments, so both flatten to the same 41 bytes. Concatenated, that is a tie
/// — "there is, in fact, no conflict" — and BOTH owners would keep the name
/// while serving different rdata, which is the outcome §8.2 exists to prevent.
/// Compared as lists, our first record is a proper prefix of their only record,
/// so they win outright and we defer to them.
#[test]
fn tiebreak_records_that_flatten_alike_are_not_a_tie() {
  // A 27-byte uncompressed target name: `15` + 21 × 'a', `03` + "loc", `00`.
  const TARGET: &str = "aaaaaaaaaaaaaaaaaaaaa.loc.";
  const PORT: u16 = 631; // 0x0277

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str(TARGET).unwrap();
  let mut our = ServiceRecords::new(stype, inst, host, PORT, 120);
  our.add_txt_segment(std::vec![b'k', b'=', b'v']);
  let mut svc: Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> =
    Service::for_test(
      ServiceHandle::from_raw(0),
      our,
      FakeInstant::zero(),
      [0u8; 32],
      true,
      true,
    );
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap(); // Init → Probing
  let original = svc.name().as_str().to_owned();

  // Every byte below is enumerated, so the collision is established by
  // construction rather than by asking the comparator whether it sees one.
  let mut srv_rdata: std::vec::Vec<u8> = std::vec::Vec::new();
  srv_rdata.extend_from_slice(&[0x00, 0x00]); // priority 0
  srv_rdata.extend_from_slice(&[0x00, 0x00]); // weight 0
  srv_rdata.extend_from_slice(&[0x02, 0x77]); // port 631
  srv_rdata.push(21);
  srv_rdata.extend_from_slice(&[b'a'; 21]);
  srv_rdata.push(3);
  srv_rdata.extend_from_slice(b"loc");
  srv_rdata.push(0);
  assert_eq!(
    srv_rdata.len(),
    33,
    "precondition: the SRV rdata must be exactly 33 bytes, so that the `21` of \
     its `00 21` type prefix is re-read as a segment length that consumes all \
     of it"
  );

  // OUR list, sorted: TXT (type 0x0010) then SRV (type 0x0021).
  let mut our_flat: std::vec::Vec<u8> = std::vec![0x00, 0x10, 0x03, b'k', b'=', b'v'];
  our_flat.extend_from_slice(&[0x00, 0x21]);
  our_flat.extend_from_slice(&srv_rdata);

  // THEIR single TXT: segments "k=v", "" and the 33 SRV bytes.
  let mut their_txt_rdata: std::vec::Vec<u8> = std::vec![0x03, b'k', b'=', b'v', 0x00, 0x21];
  their_txt_rdata.extend_from_slice(&srv_rdata);
  let mut their_flat: std::vec::Vec<u8> = std::vec![0x00, 0x10];
  their_flat.extend_from_slice(&their_txt_rdata);

  assert_eq!(
    our_flat, their_flat,
    "precondition: the two lists flatten to identical bytes — this is the \
     collision, and it is what a concatenating comparator cannot see"
  );

  // The peer's proposal: ONE TXT carrying the colliding segments, run through
  // the same canonicalization the service applies to a real inbound record.
  let peer_src: core::net::SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let bytes = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[Rec::Txt(&[b"k=v", b"", &srv_rdata[..]])],
  );
  let reader = crate::wire::MessageReader::try_parse(&bytes).unwrap();
  let peer_rec = reader.authority().next().unwrap();
  assert_eq!(
    peer_rec.rtype(),
    crate::wire::ResourceType::Txt,
    "precondition: the peer's proposal is the single TXT, not a pair"
  );
  // `RdataForm::AS_SENT`, the form the §8.2 comparison actually runs over an
  // inbound record — not `FOLDED`, which normalises.
  //
  // THERE ARE TWO FORMS AND PICKING THE WRONG ONE FAILS SILENTLY. They agree on
  // every non-empty TXT, which is what this collision payload is — this site used
  // the identity one and passed — so the wrong choice would only surface once a
  // fixture proposed an empty TXT or a mixed-case name, and then it would be
  // asserting bytes §8.2 never compares.
  let mut canonical = std::vec::Vec::new();
  proposal::tiebreak_bytes_for_fixture(&peer_rec, &mut canonical).unwrap();
  assert_eq!(
    canonical, their_txt_rdata,
    "precondition: the peer's compared TXT rdata is the enumerated collision \
     payload, so the comparison under test really is the colliding one"
  );

  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src, dg(1))),
    t0,
  );
  let spent = t0.advance(500);
  svc.tick_for_test(spent).unwrap();

  // INVERTED, deliberately. The old claim was "a §8.2 loss renames" and this
  // asserted the name moved; the admitted outcome now is that a §8.2 loss KEEPS
  // the name and re-probes it after one second — RFC 6762 §8.2: "it defers to
  // the winning host by waiting one second, and then begins probing for this
  // record again." Only a §8.1 loss to a host that already OWNS the name
  // renames.
  //
  // The collision this fixture is about is untouched by that: a concatenating
  // comparator sees a TIE here, and a tie moves NOTHING — no `Init`, no
  // one-second deadline — so asserting the deferral still separates the two
  // implementations exactly as asserting the rename used to.
  assert_tiebreak_deferred(
    &mut svc,
    &original,
    spent,
    "§8.2.1 compares the lists pairwise: our first record is a proper prefix of \
     the peer's only record, so the peer is lexicographically later and we \
     lose. Reading the flattened bytes instead makes this a tie, and leaves two \
     owners on one name with different rdata",
  );
}

/// A peer's probe delivered TWICE before one `handle_timeout` is one proposal
/// seen twice, not a longer proposal.
///
/// RFC 6762 §8.2 takes "the Authority Section of that query", and requires it to
/// "contain *all* the records and proposed rdata being probed for uniqueness" —
/// so a proposal is per-datagram. Accumulating both copies into one
/// source-addressed bucket produces `[TXT, TXT, SRV, SRV]`, whose SECOND element
/// is the duplicated TXT (`00 10 …`) where ours is the SRV (`00 21 …`); ours
/// then compares later and a responder that should have LOST concludes it won.
///
/// Reachable without a hostile peer: plain UDP duplication, a `handle_timeout`
/// delayed past two of the peer's own §8.1 retransmissions (which are 250 ms
/// apart, the same cadence as our own probe deadlines), or two co-resident
/// responders sharing one `IP:5353`.
#[test]
fn a_retransmitted_probe_is_not_a_longer_proposal() {
  let peer: core::net::SocketAddr = "192.168.1.90:5353".parse().unwrap();

  // One losing-for-us proposal: SRV(9999) beats our SRV(631), same empty TXT.
  let bytes = srv_txt_proposal(9999);

  // INVERTED, deliberately, in both blocks below. The old claim was "a §8.2 loss
  // renames" and each block asserted the name moved; the admitted outcome now is
  // that a §8.2 loss KEEPS the name and re-probes it after one second — RFC 6762
  // §8.2: "it defers to the winning host by waiting one second, and then begins
  // probing for this record again." Only a §8.1 loss to a host that already OWNS
  // the name renames, and a retransmitted PROBE is by definition not that.
  //
  // The subject is unchanged: whether two copies of one proposal can be read as
  // one longer list. Asserting the DEFERRAL rather than merely "no rename" is
  // what keeps that legible — the merged `[TXT, TXT, SRV, SRV]` reading is a WIN
  // for us, which defers nothing at all.

  // Delivered ONCE: the peer wins and we defer. This is the control — without
  // it, the duplicate case below could pass for want of any conflict at all.
  {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();
    let original = svc.name().as_str().to_owned();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      t0,
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      "control: one copy of this proposal beats ours",
    );
  }

  // Delivered TWICE before the timeout — the SAME proposal, retransmitted.
  // Each datagram is its own `ProbeProposal` and is scored the moment it
  // arrives, so the two copies cannot accumulate into one longer list: the
  // `[TXT, TXT, SRV, SRV]` the old buffer could build is no longer a value this
  // code can hold.
  {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();
    let original = svc.name().as_str().to_owned();
    for datagram in [dg(1), dg(2)] {
      svc.feed_for_test(
        ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, datagram)),
        t0,
      );
    }
    assert!(
      svc.tiebreak_lost,
      "two datagrams are two proposals, even from one source address, and each \
       is scored as exactly the {{TXT, SRV}} the peer actually proposed"
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      "a retransmission cannot turn a loss into a win: merging the two copies \
       into one bucket would sort as [TXT, TXT, SRV, SRV], whose second element \
       is below our SRV, and we would wrongly win outright and defer nothing",
    );
  }
}

/// A record repeated inside ONE Authority Section is compared exactly as sent.
///
/// RFC 6762 §8.2.1 says the two record sets "are sorted into order, and then
/// compared pairwise". It does not say deduplicate. Three copies of one TXT is a
/// THREE-record proposal, and that is what this responder compares against.
///
/// INVERTED, deliberately. This test used to assert the opposite — that the
/// repeat was counted once — on the reasoning that an RRset holds distinct rdata
/// so a repeat is malformed and cheap to reject. The dedup has been REMOVED and
/// the old assertion is replaced rather than narrowed, because the tiebreak only
/// resolves a name if BOTH hosts compute the same function over the same two
/// lists. A conforming peer that repeats a record and does not itself dedup, met
/// by a responder that silently drops the repeat, has the two sides comparing
/// different lists — and "both hosts conclude they won" is the single outcome
/// §8.2 exists to prevent. Interop symmetry between the two hosts outranks
/// tidiness about a peer's malformed section.
#[test]
fn a_record_repeated_within_one_proposal_is_compared_as_sent() {
  let peer: core::net::SocketAddr = "192.168.1.92:5353".parse().unwrap();

  // INVERTED, deliberately, in both blocks below — as to the CONSEQUENCE only;
  // the "compared as sent" subject is untouched. The old claim was "a §8.2 loss
  // renames" and each block asserted the name moved. The admitted outcome now is
  // that a §8.2 loss KEEPS the name and re-probes it after one second — RFC 6762
  // §8.2: "it defers to the winning host by waiting one second, and then begins
  // probing for this record again." Only a §8.1 loss to a host that already OWNS
  // the name renames, and a peer's Authority Section is not that.
  //
  // Deduplicating still fails these blocks: it makes the second one a TIE, and a
  // tie leaves the service in its probe sequence with no `Init` and no
  // one-second deadline — which is precisely what `assert_tiebreak_deferred`
  // requires, so "no rename" cannot be reached by dropping the verdict.

  // The repeat is not filtered out on the way in: this proposal is compared,
  // and its TXT("k=v") beats our TXT(empty) at the first record, so we lose.
  {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();
    let original = svc.name().as_str().to_owned();
    // ONE datagram: this is a repeat within a single proposal.
    let bytes = proposal_bytes(
      "myprinter._ipp._tcp.local.",
      &[
        Rec::Txt(&[b"k=v"]),
        Rec::Txt(&[b"k=v"]),
        Rec::Txt(&[b"k=v"]),
      ],
    );
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      t0,
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      "the repeated proposal is compared, not rejected, and it beats ours",
    );
  }

  // …and the repeat really is COUNTED, which the block above cannot show: with
  // three copies of one TXT the peer wins on the first record whether or not the
  // duplicates survive. Here the peer's smallest two records are byte-identical
  // to ours, so the verdict turns on length alone — §8.2.1's "If either list of
  // records runs out of records before any difference is found, then the list
  // with records remaining is deemed to have won". Deduplicated, the peer's
  // list is our list and the answer is "no conflict"; compared as sent it is one
  // record longer and takes the name.
  {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();
    let original = svc.name().as_str().to_owned();
    let bytes = proposal_bytes(
      "myprinter._ipp._tcp.local.",
      &[
        Rec::Txt(&[]),
        Rec::Srv {
          port: 631,
          target: "host.local.",
        },
        Rec::Srv {
          port: 631,
          target: "host.local.",
        },
      ],
    );
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      t0,
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    assert_tiebreak_deferred(
      &mut svc,
      &original,
      spent,
      "three records, one of them a repeat, is a THREE-record proposal: it has \
       a record remaining where ours runs out, so it wins. Deduplicating would \
       make this a tie, which defers nothing and lets both hosts probe on",
    );
  }
}

/// Two proposals arriving from ONE source address are compared separately, not
/// unioned.
///
/// Two co-resident responders behind one `IP:5353` propose different rdata for
/// the same name. §8.2 compares against each proposal — this responder loses if
/// ANY peer beats it — and a union of the two is a list neither of them sent.
/// Here each proposal on its own LOSES to ours, while their union would win,
/// which is the direction that silently costs a name.
#[test]
fn two_proposals_from_one_source_are_compared_separately() {
  let peer: core::net::SocketAddr = "192.168.1.91:5353".parse().unwrap();
  let mut svc = make_service(120); // SRV(631) + empty TXT
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();
  let original = svc.name().as_str().to_owned();

  // Proposal A: {TXT(empty)} alone — runs out first, so WE win.
  // Proposal B: {SRV(80)} alone — starts `00 21` against our `00 10`, so it wins.
  // Their union {TXT, SRV(80)} would compare equal-then-lower and hand us a win.
  let bytes_a = proposal_bytes("myprinter._ipp._tcp.local.", &[Rec::Txt(&[])]);
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes_a, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "proposal A on its own runs out of records first, so we win it"
  );

  let bytes_b = proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[Rec::Srv {
      port: 80,
      target: "host.local.",
    }],
  );
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes_b, peer, dg(2))),
    t0,
  );

  assert!(
    svc.tiebreak_lost,
    "one source address, two datagrams, two proposals — and proposal B is \
     scored on its own rather than folded into A"
  );
  let spent = t0.advance(500);
  svc.tick_for_test(spent).unwrap();
  // INVERTED, deliberately. The old claim was "a §8.2 loss renames" and this
  // asserted the name moved; the admitted outcome now is that a §8.2 loss KEEPS
  // the name and re-probes it after one second — RFC 6762 §8.2: "it defers to
  // the winning host by waiting one second, and then begins probing for this
  // record again." Only a §8.1 loss to a host that already OWNS the name
  // renames, and two co-resident PROBERS own nothing yet.
  //
  // The union hazard is still what is being separated: unioning hands us the
  // WIN, and a win defers nothing — no `Init`, no one-second deadline.
  assert_tiebreak_deferred(
    &mut svc,
    &original,
    spent,
    "the SRV-only proposal beats ours on its own, so we lose — unioning the two \
     into {TXT, SRV(80)} would compare TXT-equal then SRV-lower and wrongly \
     hand us the win",
  );
}

/// RFC 6762 §8.2.1: "If either list of records runs out of records before any
/// difference is found, then the list with records remaining is deemed to have
/// won the tiebreak." Both directions, since a comparator can get one right and
/// the other backwards.
#[test]
fn tiebreak_the_list_with_records_remaining_wins() {
  // OURS is always exactly two records: SRV(631) + the empty TXT `write_probe`
  // emits unconditionally — which is what `make_service` proposes.
  let peer_src: core::net::SocketAddr = "192.168.1.88:5353".parse().unwrap();

  // INVERTED, deliberately, in the losing direction. The old claim was "a §8.2
  // loss renames", and `run` reported the verdict as "did the name move". The
  // admitted outcome now is that a §8.2 loss KEEPS the name and re-probes it
  // after one second — RFC 6762 §8.2: "it defers to the winning host by waiting
  // one second, and then begins probing for this record again." Only a §8.1 loss
  // to a host that already OWNS the name renames. So `run` now reports the
  // verdict as "did the service defer", and asserts on BOTH paths that the name
  // never moved, which is a §8.2 invariant the old shape could not state.
  //
  // Each direction runs on its own service, because the verdict is no longer a
  // value to read: it is the deferral the next `handle_timeout` does or does not
  // perform.
  let run = |recs: &[Rec<'_>]| -> bool {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap(); // Init → Probing
    let original = svc.name().as_str().to_owned();
    let bytes = proposal_bytes("myprinter._ipp._tcp.local.", recs);
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer_src, dg(1))),
      t0,
    );
    let spent = t0.advance(500);
    svc.tick_for_test(spent).unwrap();
    assert_eq!(
      svc.name().as_str(),
      original,
      "§8.2 never renames in either direction — winner and loser both keep the \
       name; only §8.1's deferral to an existing OWNER chooses a new one"
    );
    // The deferral, whole: `Init` + a fresh sequence + exactly one second. A
    // dropped verdict leaves the service mid-probe-sequence and matches neither.
    svc.state() == ServiceState::Init
      && svc.probe_count == 0
      && svc.lifecycle_deadline == Some(spent.advance(1000))
  };

  // ── THEIR list runs out first: {TXT(empty)} against our {TXT(empty), SRV} ──
  // Record 0 matches; they have nothing left and we still hold the SRV, so we
  // have records remaining and we WIN.
  assert!(
    !run(&[Rec::Txt(&[])]),
    "their list ran out first, so OUR list has records remaining and is \
     deemed to have won — we must not defer, and our probe sequence carries on"
  );

  // ── OUR list runs out first: {TXT(empty), SRV(631), SRV(9999)} ────────────
  // Records 0 and 1 match ours exactly; we then run out while they still hold
  // an SRV, so they have records remaining and we LOSE.
  assert!(
    run(&[
      Rec::Txt(&[]),
      Rec::Srv {
        port: 631, // byte-identical to ours
        target: "host.local.",
      },
      Rec::Srv {
        port: 9999, // sorts after SRV(631), so it is the surplus record
        target: "host.local.",
      },
    ]),
    "our list ran out first, so THEIR list has records remaining and is \
     deemed to have won — we must defer to them for one second and then probe \
     for this same name again"
  );
}

/// CONTROL for every abandonment fixture below: the winning pair ON ITS OWN is
/// adjudicated and DOES take the round. Without this, "no loss recorded" proves
/// nothing — a fixture that stopped reaching the comparator at all would pass
/// every one of them.
#[test]
fn the_winning_pair_control_really_does_lose_the_round() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  let bytes = raw_proposal_bytes(&[txt, srv]);
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    svc.tiebreak_lost,
    "control: the peer's SRV port 9999 beats our 631, so this proposal must \
     take the round — every abandonment fixture below is built on it"
  );
}

/// R10 finding 3: a proposal carrying an UNDECODABLE OWNER NAME is abandoned
/// whole, not adjudicated from the records that happened to read.
///
/// The name matcher answers `false` both for "a different name" and for "a name
/// I could not decode", and `Ref` parsing accepts a compression pointer without
/// ever resolving it — so a cyclic owner name arrived looking exactly like an
/// out-of-scope record and was silently dropped from the list being compared.
/// A dropped record leaves a list the peer never sent, and §8.2.1 walks the two
/// sorted lists pairwise — so the omission can decide the round in either
/// direction. Here the readable subset alone would have taken the round, and the
/// unreadable record could have been anything.
#[test]
fn an_undecodable_owner_name_abandons_the_whole_proposal() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  // The third record sits after the two readable ones; its owner name is a
  // pointer to its own offset.
  let at = first_record_offset(PROBED_NAME) + txt.len() + srv.len();
  let mut cyclic = std::vec::Vec::new();
  make_cyclic_owner_record(&mut cyclic, at, 1, 120, &[10, 0, 0, 7]);
  let bytes = raw_proposal_bytes(&[txt, srv, cyclic]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "a proposal with an undecodable owner name is not a list §8.2.1 can sort — \
     it must be ABANDONED, not adjudicated from the records that read"
  );
}

/// R10 finding 4: an NSEC's `next_name` is part of the bytes §8.2 compares, so
/// an NSEC that will not decode abandons the proposal.
///
/// The §8.2 form dropped `next_name` entirely and kept only the bitmap.
/// Two things followed: an NSEC with a cyclic next-name produced bytes at all,
/// so a proposal of "our SRV, our TXT and one unreadable NSEC" counted as three
/// records and won §8.2.1 on list length against our two; and two NSECs denying
/// the same types at different names compared equal.
#[test]
fn an_undecodable_nsec_next_name_abandons_the_proposal() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  // The NSEC's rdata begins after its owner name (PROBED_NAME uncompressed),
  // type, class, TTL and RDLENGTH.
  let owner_len = PROBED_NAME
    .trim_end_matches('.')
    .split('.')
    .map(|l| 1 + l.len())
    .sum::<usize>()
    + 1;
  let nsec_at = first_record_offset(PROBED_NAME) + txt.len() + srv.len();
  let mut nsec = std::vec::Vec::new();
  make_cyclic_nsec_record(&mut nsec, 120, nsec_at + owner_len + 2 + 2 + 4 + 2);
  let bytes = raw_proposal_bytes(&[txt, srv, nsec]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "an NSEC whose next_name will not decode is a record §8.2 cannot compare, \
     so the whole proposal is abandoned — it must NOT be scored as a third \
     record that wins on list length"
  );
}

/// R10 finding 4: a well-known COMPRESSION-ELIGIBLE type this crate does not
/// parse (NS/SOA/MX/DNAME) cannot be compared as raw bytes, so it abandons the
/// proposal too.
///
/// RFC 3597 §4 forbids compression inside truly-unknown types, which is what
/// makes their raw bytes a stable comparison. These types are the exception:
/// their rdata MAY carry a compression pointer, and a raw copy of one is
/// message-OFFSET-dependent — the same record at a different position in the
/// packet yields different comparison bytes, so the two sides stop computing the
/// same function and the tiebreak stops resolving.
///
/// DNAME (39) rather than NS (2), and the choice is load-bearing. §8.2.1's
/// ordering key begins with the record TYPE, so an extra NS would sort BELOW our
/// TXT(16), become the peer's smallest element, and hand US the round at element
/// 0 — the right verdict for the wrong reason, and one that holds whether or not
/// the proposal was abandoned. DNAME sorts above our SRV(33), so it displaces no
/// comparison: the round is decided by the `winning_pair` control either way,
/// and the only thing that can keep the name here is the abandonment.
#[test]
fn an_unparsed_compressible_type_abandons_the_proposal() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  // A DNAME (type 39) at the probed name whose rdata is a compression pointer.
  // The OWNER name is readable, so this fixture turns on the rdata rule and not
  // on finding 3's owner-name rule.
  let mut dname = std::vec::Vec::new();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    dname.push(label.len() as u8);
    dname.extend_from_slice(label.as_bytes());
  }
  dname.push(0u8);
  dname.extend_from_slice(&39u16.to_be_bytes()); // TYPE DNAME
  dname.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  dname.extend_from_slice(&120u32.to_be_bytes());
  dname.extend_from_slice(&2u16.to_be_bytes()); // RDLENGTH
  dname.extend_from_slice(&[0xFF, 0xFF]); // a pointer past the end of the datagram
  let bytes = raw_proposal_bytes(&[txt, srv, dname]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "a compression-eligible type this crate does not parse has no well-defined \
     comparison bytes, so the proposal is abandoned rather than compared over a \
     raw copy whose value depends on where in the packet it sat"
  );
}

/// R10 finding 5: an Authority Section with NO QUESTION is not a proposal.
///
/// §8.2 reads the proposed rdata off "the Authority Section of *that query*",
/// and §8.1 defines the query as one carrying "the record name in question in
/// the Question Section". A QDCOUNT=0 packet asks nothing, so its authority
/// records answer nothing — adjudicating them let any peer impose a one-second
/// §8.2 deferral by sending records it never proposed.
#[test]
fn a_proposal_with_no_question_is_not_adjudicated() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  let mut bytes = raw_proposal_bytes(&[txt, srv]);
  // Strip the question: QDCOUNT → 0, and drop the question bytes.
  let qlen = first_record_offset(PROBED_NAME) - 12;
  bytes[4] = 0;
  bytes[5] = 0;
  bytes.drain(12..12 + qlen);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "a query that asks nothing proposes nothing — its authority records must \
     record no §8.2 verdict"
  );
}

/// A peer that NARROWS its probe's QTYPE still proposes its whole Authority
/// Section — the both-win regression, and the other half of
/// `the_winning_pair_control_really_does_lose_the_round`.
///
/// The peer asks TXT and carries the `winning_pair`: a TXT byte-identical to
/// ours plus the SRV port 9999 that the control proves takes the round outright.
/// Scoping the fold by QTYPE keeps only that TXT — it ties, our SRV is the
/// record remaining, and §8.2.1's "the list with records remaining is deemed to
/// have won" leaves us holding the name. The PEER meanwhile folds the type-ANY
/// probe §8.1 tells us to send, ties on TXT, and finds its SRV 9999 sorting
/// after our 631, so it holds the name too. Both sides win, both announce, and
/// two responders own one name — the single outcome §8.2 exists to prevent.
///
/// The conflation that once made the narrow reading look right, so it is not
/// adjudicated a third time: this fixture's peer was described as having
/// "proposed no SRV at all". It proposed one. §8.2 says a host "populates the
/// query message's Authority Section with the record or records with the rdata
/// that it would be proposing to use", and that the section must contain "*all*
/// the records and proposed rdata being probed for uniqueness" — the Authority
/// Section IS the proposal. The Question Section says only what the sender wants
/// ANSWERED, which is a different thing and no bound on what it claims.
///
/// The asymmetry is what makes the defect ours and not the peer's:
/// `our_proposal` is not question-scoped either, so a QTYPE gate had the two
/// hosts sorting different PAIRS of lists rather than one pair.
#[test]
fn a_narrowed_qtype_still_proposes_the_whole_authority_section() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let (txt, srv) = winning_pair();
  let bytes =
    raw_proposal_bytes_asking_type(PROBED_NAME, crate::wire::ResourceType::Txt, &[txt, srv]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    svc.tiebreak_lost,
    "the peer's Authority Section is its whole §8.2 proposal whatever its QTYPE \
     asks, so its SRV port 9999 is compared and beats our 631 — dropping it \
     would leave BOTH hosts believing they won this round"
  );
}

/// A record of a type the probe's QTYPE never asked for is STILL in the peer's
/// §8.2 proposal — pinned over a CNAME, a type this crate publishes and probes
/// for nowhere, so no QTYPE in the sweep below can match it by accident.
///
/// §8.2 requires the Authority Section to carry "*all* the records and proposed
/// rdata being probed for uniqueness": it is the sender's complete proposal, and
/// the sender's own QTYPE narrows nothing about it. Scoping any of it away
/// shortens the peer's list, and §8.2.1 sorts both lists and walks them
/// pairwise — so the omission changes which elements meet and decides the round
/// over a list the peer never sent, in whichever direction the removed record's
/// sort position happens to push it.
///
/// The fixture needs `instance == host`: only then does `write_probe` put the
/// A/AAAA records under the contested owner, so our sorted list OPENS with type
/// 1 and the peer's type 5 sorts after it. The peer proposes nothing but that
/// one record, so dropping it leaves an empty list to adjudicate and we hold —
/// while the peer, folding the type-ANY probe §8.1 tells us to send, sees our
/// whole proposal and wins. Two conforming peers, one name.
#[test]
fn a_record_outside_the_probes_qtype_is_still_proposed() {
  // Every QTYPE a probe could narrow to that is not the CNAME's own type.
  for qtype in [
    crate::wire::ResourceType::A,
    crate::wire::ResourceType::Srv,
    crate::wire::ResourceType::Txt,
  ] {
    let shared = Name::try_from_str(PROBED_NAME).unwrap();
    let mut records = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      shared.clone(),
      shared,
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
        true,
        true,
      );
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();

    let mut cname = std::vec::Vec::new();
    make_cname_record_ref(&mut cname, PROBED_NAME, 120, "elsewhere.local.");
    let bytes = raw_proposal_bytes_asking_type(PROBED_NAME, qtype, &[cname]);

    let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      t0,
    );
    assert!(
      svc.tiebreak_lost,
      "the peer's Authority Section is its whole proposal, so this record is in \
       the list §8.2.1 sorts however narrow the {qtype:?} question was — and \
       type 5 sorts after the type 1 our own list opens with, which is the peer \
       winning the round"
    );
  }
}

/// The control for the fixture above: admitting an off-QTYPE record is
/// ADJUDICATING it, not conceding to it.
///
/// With a separate host name our proposal is `{SRV, TXT}` and opens with type
/// 16, so the same type-5 record sorts EARLIER and §8.2.1 leaves us the winner.
/// Without this, a fold that simply lost every round it could not read would
/// pass the fixture above.
#[test]
fn a_record_outside_the_qtype_still_loses_a_round_it_sorts_earlier_than() {
  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();

  let mut cname = std::vec::Vec::new();
  make_cname_record_ref(&mut cname, PROBED_NAME, 120, "elsewhere.local.");
  let bytes = raw_proposal_bytes_asking_type(PROBED_NAME, crate::wire::ResourceType::A, &[cname]);

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "the record is admitted and compared, and type 5 sorts before the type 16 \
     this service's list opens with — §8.2.1 keeps the name"
  );
}

// ── the reader property the fold relies on ──

/// The reader property the fold depends on, pinned rather than asserted in a
/// comment: a question section that will not parse leaves the authority section
/// UNLOCATABLE, so no authority record is surfaced at all.
///
/// `service::proposal::adjudicate` has no separate "abandon on an unreadable
/// question section" arm, and that is only safe if this holds. If it did not,
/// a record admitted by a question parsing BEFORE a broken one would be folded
/// while the rest of the section went unseen — silently shortening the peer's
/// list. §8.2.1 walks the two sorted lists pairwise, so an omission changes which
/// elements meet and can decide the round in either direction, over a list the
/// peer never sent.
#[test]
fn an_unparseable_question_section_surfaces_no_authority_records() {
  let (txt, srv) = winning_pair();
  let mut bytes = raw_proposal_bytes(&[txt, srv]);
  // An OVERSTATED QDCOUNT. Question one is perfectly readable; the rest are
  // parsed off the authority records' bytes and then run off the end of the
  // datagram, so the question section stops parsing partway. That ordering is
  // the whole point — a reader that surfaced records anyway would surface the
  // ones question one admits and silently drop whatever lay past the failure.
  //
  // Overstating the count is the only way to get there, and that is itself worth
  // recording: a question whose NAME is an unresolvable compression pointer does
  // NOT break section location, because `QuestionRef::try_parse` consumes the
  // two pointer bytes without following them. Such a question is still
  // fail-closed at the fold — `names_match` walks the labels, the walk errors,
  // and the question admits nothing — but it is not this case.
  bytes[5] = 8;
  assert!(
    crate::wire::MessageReader::try_parse(&bytes).is_err(),
    "an overstated QDCOUNT fails upfront during message framing so no authority \
     records or ProbeProposal can ever be constructed"
  );
}

/// ABANDONMENT IS BEHAVIOURALLY IDENTICAL TO `WeHold`. Two services in the same
/// state, one handed a proposal the fold abandons and one handed a proposal it
/// resolves in our favour, are indistinguishable from that point on — same
/// state, same name, same deadlines, same bytes on the wire.
///
/// This is an equivalence other code RELIES on, not a curiosity.
/// `RouteEvents::authority_proposes_for` withholds a `ProbeProposal` it cannot
/// read instead of delivering one the fold would only abandon, and that is sound
/// exactly because delivering-then-abandoning and never-delivering leave the
/// `Service` in the same place. §8.2.1 resolves a contest between two lists; a
/// section that is not a list it can sort resolves nothing, and "nothing" is what
/// a host that has not lost its round does next.
///
/// So if `Verdict::Abandoned` ever becomes a yield — a deferral, a rename, a
/// backoff — this test fails FIRST, and the router's fail-closed disposition on
/// the proposal path has to be revisited with it.
///
/// The abandoning fixture is built so a regression is loud rather than quiet: its
/// readable subset is `winning_pair`, which
/// `the_winning_pair_control_really_does_lose_the_round` proves takes the round
/// outright. A fold that skipped the undecodable record instead of abandoning
/// would defer this service, and the two sides would diverge on the first
/// comparison below.
#[test]
fn an_abandoned_proposal_behaves_exactly_like_we_hold() {
  use crate::service::proposal::{Abandon, Verdict, adjudicate};

  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();

  // A peer proposal §8.2.1 resolves in our favour: SRV port 1 sorts before our
  // 631, and the TXTs tie.
  let holds = srv_txt_proposal(1);
  // The same winning pair the control fixture uses, plus a third record whose
  // owner name is a pointer to its own offset: §8.2 requires "*all* the records
  // and proposed rdata", and this section cannot be read to that standard.
  let (txt, srv) = winning_pair();
  let at = first_record_offset(PROBED_NAME) + txt.len() + srv.len();
  let mut cyclic = std::vec::Vec::new();
  make_cyclic_owner_record(&mut cyclic, at, 1, 120, &[10, 0, 0, 7]);
  let abandons = raw_proposal_bytes(&[txt, srv, cyclic]);

  // PRECONDITION: the two datagrams really do reach the two different terminal
  // values. Without this the comparison below could pass by comparing a verdict
  // against itself.
  let records = make_records(120);
  assert_eq!(
    adjudicate(&probe_proposal(&holds, peer, dg(1)), &records),
    Verdict::WeHold,
    "precondition: the peer's SRV port 1 sorts before our 631"
  );
  assert_eq!(
    adjudicate(&probe_proposal(&abandons, peer, dg(1)), &records),
    Verdict::Abandoned(Abandon::UndecodableOwnerName),
    "precondition: an owner name that will not decode abandons the proposal"
  );

  let t0 = FakeInstant::zero();
  let mut held = make_service(120);
  let mut abandoned = make_service(120);
  held.tick_for_test(t0).unwrap();
  abandoned.tick_for_test(t0).unwrap();

  held.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&holds, peer, dg(1))),
    t0,
  );
  abandoned.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&abandons, peer, dg(1))),
    t0,
  );

  // The two §8.1/§8.2 latches, the lifecycle state, the name, and the next
  // deadline — everything the event could have moved.
  assert_eq!(
    (
      abandoned.tiebreak_lost,
      abandoned.probe_defeated,
      abandoned.state(),
      abandoned.name().as_str(),
      abandoned.poll_timeout(),
    ),
    (
      held.tiebreak_lost,
      held.probe_defeated,
      held.state(),
      held.name().as_str(),
      held.poll_timeout(),
    ),
    "an abandonment must leave the service exactly where a WeHold leaves it"
  );

  // …and it stays identical through the rest of the §8.1 sequence, byte for
  // byte. Both services were seeded identically, so any divergence in jitter,
  // deadlines or emitted records shows up here.
  let mut held_buf = std::vec![0u8; 4096];
  let mut abandoned_buf = std::vec![0u8; 4096];
  let mut now = t0;
  for tick in 0..20 {
    now = now.advance(500);
    held.tick_for_test(now).unwrap();
    abandoned.tick_for_test(now).unwrap();
    let h = held.poll_transmit(now, &mut held_buf).unwrap();
    let a = abandoned.poll_transmit(now, &mut abandoned_buf).unwrap();
    assert_eq!(
      h.map(|t| t.size()),
      a.map(|t| t.size()),
      "tick {tick}: the two services must transmit the same datagram or neither"
    );
    if let Some(tx) = h {
      assert_eq!(
        abandoned_buf.get(..tx.size()),
        held_buf.get(..tx.size()),
        "tick {tick}: byte-for-byte identical datagrams"
      );
      held.note_delivery(now, TransmitDelivery::ALL);
      abandoned.note_delivery(now, TransmitDelivery::ALL);
    }
    assert_eq!(
      (abandoned.state(), abandoned.name().as_str()),
      (held.state(), held.name().as_str()),
      "tick {tick}: the two services must stay in lockstep"
    );
  }
  assert_eq!(
    held.state(),
    ServiceState::Established,
    "the control really did carry on and establish, so the lockstep above is \
     over a sequence that goes somewhere"
  );
}

// ── R11: nothing undecodable produces a verdict ────────────────────────

/// R11-1: a KX(36) whose compressed target cannot be resolved must ABANDON the
/// proposal, not lengthen the peer's list.
///
/// The guard was an enumeration of compression-eligible types and it omitted
/// RP(17), AFSDB(18), RT(21), PX(26) and KX(36). So a KX raw-copied into
/// comparison bytes: with otherwise identical SRV and TXT the extra element made
/// the peer's list longer, §8.2.1's "the list with records remaining is deemed to
/// have won" handed it the round, and a peer repeating that packet could defer
/// this host past every probe it ever schedules — establishment prevented
/// indefinitely by a malformed proposal.
///
/// The type is no longer consulted: the rdata holds a `0xC0` octet, so it might
/// be a compression pointer, so it has no position-independent comparison bytes.
#[test]
fn a_compressed_kx_abandons_rather_than_lengthening_the_peers_list() {
  // Every type the old enumeration missed, so a re-narrowing to any list fails
  // here rather than only for the one type a fixture happened to pick.
  for rtype in [36u16, 17, 18, 21, 26] {
    let mut svc = make_service(120);
    let t0 = FakeInstant::zero();
    svc.tick_for_test(t0).unwrap();

    // A TIE on SRV and TXT, so the round turns entirely on the third record.
    let mut txt = std::vec::Vec::new();
    make_txt_record_ref(&mut txt, PROBED_NAME, 120, &[&[]]);
    let mut srv = std::vec::Vec::new();
    make_srv_record_ref(&mut srv, PROBED_NAME, 120, 0, 0, 631, "host.local.");
    let mut exotic = std::vec::Vec::new();
    for label in PROBED_NAME.trim_end_matches('.').split('.') {
      #[allow(clippy::cast_possible_truncation)]
      exotic.push(label.len() as u8);
      exotic.extend_from_slice(label.as_bytes());
    }
    exotic.push(0u8);
    exotic.extend_from_slice(&rtype.to_be_bytes());
    exotic.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    exotic.extend_from_slice(&120u32.to_be_bytes());
    // preference(2) + a compressed target pointing past the end of the datagram,
    // so it cannot be resolved. UNRESOLVABLE is the point: since R12 these types
    // are decompressed and COMPARED when their names resolve, so a resolvable
    // pointer would (correctly) make the peer's longer list win rather than
    // abandon. See `comparability_of_unparsed_rdata_is_a_per_type_question`.
    exotic.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    exotic.extend_from_slice(&[0x00, 0x0A, 0xFF, 0xFF]);
    let bytes = raw_proposal_bytes(&[txt, srv, exotic]);

    let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
    svc.feed_for_test(
      ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
      t0,
    );
    assert!(
      !svc.tiebreak_lost,
      "type {rtype}: a record whose rdata may hold a compression pointer has no \
       comparison bytes, so the proposal is ABANDONED — it must not be scored as \
       a third record that wins §8.2.1 on list length"
    );
  }
}

/// R11-2: a question whose QNAME is an unresolvable compression pointer makes
/// the whole proposal undecodable, even when ANOTHER question admits.
///
/// This is the case the section-location property does NOT cover, and the two
/// statements have to be read together. A question section that will not PARSE
/// leaves the authority section unlocatable, so nothing is folded. But
/// `QuestionRef::try_parse` consumes a compression pointer WITHOUT following it,
/// so a pointer-named question parses, the section is locatable, and the records
/// are surfaced — and `.flatten()` then dropped the error and read the bad
/// question as a non-match, letting the good one admit and the fold return a
/// verdict.
///
/// The valid question is placed FIRST on purpose: admission now walks the whole
/// section instead of stopping at the first match, so ordering cannot hide it.
#[test]
fn a_pointer_named_question_abandons_even_when_another_question_admits() {
  let (txt, srv) = winning_pair();
  let good = raw_proposal_bytes(&[txt, srv]);
  let qlen = first_record_offset(PROBED_NAME) - 12;

  let mut bytes: std::vec::Vec<u8> = std::vec::Vec::new();
  bytes.extend_from_slice(&good[..12]);
  bytes[5] = 2; // QDCOUNT = 2
  bytes.extend_from_slice(&good[12..12 + qlen]); // question 1: valid, ANY, admits
  // question 2: QNAME is a pointer to its own offset, so following it cycles.
  let q2_at = 12 + qlen;
  #[allow(clippy::cast_possible_truncation)]
  bytes.extend_from_slice(&[0xC0 | ((q2_at >> 8) as u8), q2_at as u8]);
  bytes.extend_from_slice(&crate::wire::ResourceType::Any.to_u16().to_be_bytes());
  bytes.extend_from_slice(&1u16.to_be_bytes());
  bytes.extend_from_slice(&good[12 + qlen..]); // the winning authority pair

  // Precondition: the section really does PARSE — this is not the unlocatable
  // case — and the records really are surfaced, so the fold does run.
  let reader = crate::wire::MessageReader::try_parse(&bytes).unwrap();
  assert_eq!(
    reader.questions().len(),
    2,
    "precondition: a pointer QNAME parses; only walking its labels fails"
  );
  assert_eq!(
    reader.authority().count(),
    2,
    "precondition: the authority section is locatable and its records are surfaced"
  );

  let mut svc = make_service(120);
  let t0 = FakeInstant::zero();
  svc.tick_for_test(t0).unwrap();
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
    t0,
  );
  assert!(
    !svc.tiebreak_lost,
    "a question section holding a name that will not decode leaves what the \
     query ASKS unknown, so the proposal is abandoned — the readable question \
     must not adjudicate it alone (control: \
     `the_winning_pair_control_really_does_lose_the_round`)"
  );
}

#[test]
fn phase_advance_predicates_and_proposal_helpers() {
  use schedule::PhaseAdvance;
  assert!(PhaseAdvance::Delivered.advances());
  assert!(!PhaseAdvance::Delivered.advances_without_delivery());
  assert!(PhaseAdvance::Covered.advances());
  assert!(PhaseAdvance::Covered.advances_without_delivery());
  assert!(PhaseAdvance::Excused.advances());
  assert!(PhaseAdvance::Excused.advances_without_delivery());
  assert!(!PhaseAdvance::Partial.advances());
  assert!(!PhaseAdvance::Partial.advances_without_delivery());
  assert!(!PhaseAdvance::Failed.advances());
  assert!(!PhaseAdvance::Failed.advances_without_delivery());

  let mut root = std::vec::Vec::new();
  proposal::write_canonical_wire_name("", &mut root);
  assert_eq!(root, [0]);

  let mut dot = std::vec::Vec::new();
  proposal::write_canonical_wire_name(".", &mut dot);
  assert_eq!(dot, [0]);

  let mut dotted = std::vec::Vec::new();
  proposal::write_canonical_wire_name("Host..LOCAL", &mut dotted);
  assert_eq!(dotted, b"\x04host\x05local\x00");

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let shared = Name::try_from_str("same._ipp._tcp.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, shared.clone(), shared, 631, 120);
  recs.add_a(core::net::Ipv4Addr::new(192, 0, 2, 1));
  recs.add_aaaa(core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
  let prop = proposal::our_proposal(&recs);
  // SRV + TXT + A + AAAA (all four live at the shared instance/host owner).
  assert_eq!(prop.len(), 4);
}
