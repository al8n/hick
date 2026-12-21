use super::*;

/// THE DEFECT, while the §10.1 goodbye is still draining.
///
/// Service `A` publishes host `H` with address set `A1` and is withdrawn. The
/// withdrawing route no longer holds `H` for the registration guard, so `B`
/// registers `H` with a DIFFERENT set `A2` while the goodbye drains. `A`'s
/// delayed positive-TTL announcement of `A1` then arrives: it is our own past,
/// but `B` compares it against `A2`, finds differing rdata at its own host name,
/// and surfaces a TERMINAL `ServiceUpdate::HostConflict` that retires a live
/// service.
///
/// The withdrawing route's record set is resident for the whole drain and is
/// what disowns the echo. Before the screen existed it was consulted only to
/// decide that the route must not RECEIVE conflicts — never as evidence about
/// the record itself.
#[test]
fn a_draining_predecessors_echo_does_not_retire_the_replacement_at_its_host() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "an echo of the WITHDRAWING route's own address set is this endpoint's own \
     past — it must not reach the replacement as a §9 conflict"
  );

  // NOT a blanket suppression of the owner name: a genuine peer asserting an
  // address neither route ever published still reaches `B`.
  let n = build_host_a_response(&mut buf, &host, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "rdata this endpoint never asserted at this owner is a real conflict"
  );
}


/// THE DEFECT, after the goodbye has COMPLETED — round 3's exact scenario.
///
/// The withdrawing route is gone by the time the echo lands: `drain_completed_
/// withdrawals` has freed it, released the name, and removed the item. Nothing
/// resident describes `A1` any more, so the retention list is the only evidence
/// there is.
///
/// The echo is reported as `Provenance::NotFromUs` deliberately. Round 3 found
/// that a take-once credit can be spent by a peer replaying our bytes, after
/// which the GENUINE echo finds no credit and is reported exactly this way — so
/// this is the case no amount of driver-side recognition can reach.
#[test]
fn a_completed_withdrawals_echo_does_not_retire_the_replacement_at_its_host() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  // Drain it to completion: the route is freed and the item removed, so the
  // relinquished set survives only in the retention list.
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  // The name is free again, so the replacement can even reuse `A`'s INSTANCE
  // name — the sharpest form of the takeover.
  let b_handle = register_with_addr_sets(
    &mut e,
    "A._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "a delayed echo of the RELINQUISHED address set must not retire the service \
     that replaced it"
  );

  // The window is finite, and after it the same record adjudicates normally.
  let lapsed = now
    .checked_add(EndpointConfig::new().relinquished_retention())
    .unwrap();
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], lapsed),
    std::vec![b_handle],
    "the screen must LAPSE — it delays detection of a peer that happens to \
     assert exactly our relinquished rdata, it does not suppress it forever"
  );
}


/// The DROP above is now counted, not merely silent. Same setup as
/// [`a_completed_withdrawals_echo_does_not_retire_the_replacement_at_its_host`]:
/// `B`'s instance name differs from the shared host name, so the labelled
/// match has no second (instance) role to fall through to and hits the
/// `continue` in `RouteEvents::next_service_conflict` — the site issue #92
/// tracks for host-name-ownership probing and defence.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn dropping_a_labelled_host_match_increments_relinquished_host_conflicts_suppressed() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(
    freed,
    std::vec![a_handle],
    "precondition: the goodbye must have completed"
  );

  let _b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  assert_eq!(
    e.stats().relinquished_host_conflicts_suppressed,
    0,
    "precondition: nothing has been dropped yet"
  );

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "precondition: the relinquished-history screen still suppresses the \
     HostConflict — this test must not change that"
  );
  assert_eq!(
    e.stats().relinquished_host_conflicts_suppressed,
    1,
    "the drop must be counted exactly once for this one suppressed match"
  );

  // A second, unrelated peer record at an address neither route ever
  // published is a genuine conflict and must not move this counter.
  let n = build_host_a_response(&mut buf, &host, Ipv4Addr::new(10, 0, 0, 99));
  assert!(
    !host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "precondition: an address neither route asserted is a genuine conflict"
  );
  assert_eq!(
    e.stats().relinquished_host_conflicts_suppressed,
    1,
    "a genuine, delivered conflict must not bump the suppression counter"
  );
}


/// THE SECTION, and the serious half of the pair: a CONFORMING responder
/// reaches this with ORDINARY TRAFFIC.
///
/// The exposure records an rrtype and never a section, while QR=1 conflict
/// routing walks Answer, Authority AND Additional into `next_service_conflict`.
/// Every positive multicast encoder in this crate writes A / AAAA / SRV / TXT as
/// ANSWERS — an address of ours has never been in an additional or an authority
/// section — yet a peer's A in either matched a relinquished identity and was
/// disowned. The host cell SUPPRESSES rather than labels, so what went missing
/// was the TERMINAL, caller-visible `HostConflict`, for the whole retention
/// window.
///
/// And RFC 6763 §12 tells a responder to bundle the addresses with the SRV that
/// points at them, which is what a DNS-SD browse answer looks like everywhere.
/// Nothing here is crafted: the peer is answering a query correctly.
///
/// An echo cannot be caught by this narrowing, which is why it costs nothing. An
/// echo is a re-DELIVERY of a datagram — kernel loopback, or the 802.11
/// base-station re-broadcast RFC 6762 §8.2 names — not a re-encoding of it, so
/// the header counts that place a record in its section are the ones this
/// endpoint wrote. The control below is the same address in the section we
/// actually sent it in, and it is still disowned.
#[test]
fn an_address_in_a_section_we_never_wrote_one_in_is_not_our_echo() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let peer_instance = Name::try_from_str("Peer._ipp._tcp.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  // THE CONTROL, first: arriving the way we actually sent it — an ANSWER with
  // the cache-flush bit — the very same record is still disowned.
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "precondition: in the section this endpoint writes addresses in, the echo \
     of a relinquished address must still be screened"
  );

  // The conforming browse answer: the peer's SRV in the answer section, the
  // address it points at in the ADDITIONAL section.
  let mut buf = [0u8; 512];
  let n = build_srv_answer_plus_additional_a(&mut buf, &peer_instance, &host, a1);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "this crate writes addresses only as ANSWERS, so a peer's ADDITIONAL-section \
     A cannot be an echo of ours — disowning it withheld the terminal \
     HostConflict from ordinary DNS-SD traffic"
  );

  // And the authority section of a QR=1 response, which no encoder here writes
  // under a latched exposure at all: `write_probe` is the only authority-section
  // encoder and a probe latches none.
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  relabel_last_answer(&mut buf, NSCOUNT_AT);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "no identity this screen can answer for was ever transmitted in a QR=1 \
     authority section"
  );
}


/// THE CACHE-FLUSH BIT. `rclass()` masks it off and `cache_flush()` preserves
/// it, and neither tier of the screen used to read either.
///
/// Every unique record this crate MULTICASTS sets it — `write_announce`,
/// `write_announce_filtered` and `push_service_nsec` alike — and the shared PTRs
/// that do not are records this screen never answers for, since neither the
/// service-type name nor a `_sub` name is an owner it tests. So every
/// screen-eligible identity went out with the bit SET, and a peer record without
/// it cannot be our echo: the bit is bit 15 of the record's own CLASS field, and
/// an echo carries our bytes.
///
/// It ranks below the section because exploiting it takes a peer that does not
/// set the bit on a unique record, which RFC 6762 §10.2 asks it to. The
/// narrowing is the same shape and the same cost either way.
#[test]
fn a_record_without_the_cache_flush_bit_is_not_our_echo() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  // THE CONTROL: with the bit, exactly as every positive multicast send of ours
  // carried it, the echo is still disowned.
  let mut buf = [0u8; 512];
  let n = build_host_a_response_with_flush(&mut buf, &host, a1, true);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "precondition: the bit set is how we sent it, so the screen still answers"
  );

  // Without it — the one shape no positive multicast send of ours ever had.
  let mut buf = [0u8; 512];
  let n = build_host_a_response_with_flush(&mut buf, &host, a1, false);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "every unique record this crate multicasts sets the §10.2 cache-flush bit, \
     so a peer's record without it is not our echo and its conflict is owed"
  );
}


/// …and the section rule is PER RRTYPE, not "the answer section".
///
/// The RFC 6762 §6.1 instance NSEC is the one identity this crate transmits in
/// the ADDITIONAL section — `push_service_nsec` is the builder's only additional
/// push, and both positive multicast encoders reach it. So the two sections
/// invert for this rrtype, and a rule spelled "answers only" would stop
/// screening our own NSEC echo: the under-claim direction, which re-opens the
/// defect the screen exists for rather than the one this round closes.
#[test]
fn the_instance_nsec_is_screened_in_the_section_it_was_written_in_and_no_other() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  // The successor reuses the vacated instance name, so the NSEC routes to it.
  let b_handle = register_with_addr_sets(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h2.local.",
    &[Ipv4Addr::new(192, 168, 1, 9)],
    &[],
  )
  .unwrap();

  // THE CONTROL: the additional section, which is where `push_service_nsec`
  // puts it and therefore where an echo of it would arrive.
  let mut buf = [0u8; 512];
  let n = build_instance_nsec_response(&mut buf, &instance, &emitted_nsec_types());
  assert_eq!(
    probe_disowned(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "precondition: the NSEC arriving where we wrote it is this endpoint's own \
     recent past"
  );

  // The same NSEC as an ANSWER: a section this crate has never put one in.
  let mut buf = [0u8; 512];
  let n = build_instance_nsec_response(&mut buf, &instance, &emitted_nsec_types());
  relabel_sole_additional_as_answer(&mut buf);
  assert_eq!(
    probe_unscreened(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "the section a record was written in is per RRTYPE — the NSEC's is the \
     additional one, and an answer-section NSEC is no echo of ours"
  );
}


/// The INSTANCE half of the same defect: same-name reuse with changed SRV rdata
/// reaches a false RFC 6762 §8.1 probe defeat by the same route.
///
/// # This test used to assert the record was DROPPED, and that was wrong
///
/// Not wrong about the goal — a delayed echo of our own predecessor must not
/// rename its successor away, and it still does not. Wrong about the PREMISE it
/// used to reach that goal: it read a history match as proof the datagram was
/// ours, and no history match can be that. RFC 6762 §9 protects a
/// fault-tolerance twin "capable of issuing identical answers", so an incumbent
/// peer defending this name with the same bytes our predecessor published sends
/// a byte-identical datagram to the one our ghost would. At the instant of the
/// lookup the two are the same record.
///
/// Dropping it therefore made the wrong guess UNAPPEALABLE: with a live
/// incumbent P holding the name, every defence P sends matches the history and
/// reaches nobody, while the successor completes its probes and announcements
/// well inside the retention window — a usurpation, not a delay, because
/// nothing replays P's lost defences when the window closes.
///
/// So the record is DELIVERED, labelled, and the pre-authoritative cell spends
/// the label on §8.2's one-second deferral instead of §8.1's rename. That asks
/// the only question capable of separating the two cases, and asks it of the
/// network: a ghost cannot answer the re-probe, a live incumbent can. See
/// `a_relinquished_echo_defers_the_successors_probe_rather_than_renaming_it` and
/// `a_ghosts_echo_costs_the_successor_one_second_and_not_the_name` for the two
/// outcomes.
#[test]
fn a_relinquished_instances_echo_does_not_defeat_the_probe_of_its_successor() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("h.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  // The successor takes the same instance name on a different port.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    target.clone(),
    9999,
    120,
  );
  recs.add_a(addr);
  let b_handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  let mut buf = [0u8; 512];
  // The predecessor's own SRV (port 631) — rdata `B` does not hold.
  let n = build_instance_srv_response(&mut buf, &instance, 631, &target);
  assert_eq!(
    probe_conflict_history(&mut e, &buf[..n], now),
    std::vec![(b_handle, ConflictHistory::Relinquished)],
    "an echo of the relinquished instance's own SRV must REACH its successor \
     carrying the history label — the successor may then defer and re-probe, \
     which is the only move that can tell our own ghost from an incumbent twin"
  );

  // A third port is nobody's record here, and conflicts UNLABELLED — §8.1's
  // defeat, which renames rather than defers.
  let n = build_instance_srv_response(&mut buf, &instance, 1234, &target);
  assert_eq!(
    probe_conflict_history(&mut e, &buf[..n], now),
    std::vec![(b_handle, ConflictHistory::Unmatched)],
    "SRV rdata this endpoint never asserted at this instance is a real conflict"
  );
}


/// THE USURPATION, end to end — the scenario the history screen used to allow.
///
/// Local `A` and peer `P` both assert `R1` at one instance name. That is legal
/// and RFC 6762 §9 protects it: "resource records with identical rdata are never
/// considered inconsistent … to permit use of proxies and other fault-tolerance
/// mechanisms that may cause more than one responder to be capable of issuing
/// identical answers on the network." `A` then relinquishes, so `R1` enters this endpoint's
/// history, and successor `B` probes the SAME owner name with different rdata
/// `R2`.
///
/// `P` is alive and defends, correctly, with `R1`. Every one of those defences
/// matches `A`'s history — and while the screen SUPPRESSED on a match, every one
/// of them was discarded before any service saw it. `B` then completed three
/// probes and its announcements inside the retention window (~2.25 s against a
/// 5 s default), and nothing replays a lost defence at expiry: `B` took a name a
/// live peer already held, permanently and silently.
///
/// The label fixes the premise rather than the bookkeeping. A match cannot mean
/// "ours" — `P`'s defence and `A`'s ghost are the same bytes — so the record is
/// delivered LABELLED and `B` spends the label on §8.2's deferral. That asks the
/// one question capable of separating them, and asks it of the network.
#[test]
fn a_relinquished_echo_defers_the_successors_probe_rather_than_renaming_it() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("h.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  // `A` announced `R1` = SRV(631) at this name, then gave it up.
  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: R1 is now this endpoint's relinquished history"
  );

  // `B` takes the same owner name with `R2` = SRV(9999) and starts probing.
  let b_handle = register_probing_successor(&mut e, &instance, &target, 9999, addr, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let probed_at = probe_once_confirmed(&mut e, b_handle, now);

  // `P` defends with `R1`.
  let mut buf = [0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 631, &target);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], probed_at),
    1,
    "P's defence must REACH B. Dropping it here is the defect: a conflict no \
     service receives is not delayed, it is unappealable, and B goes on to \
     announce over a peer that already holds the name"
  );

  let deferred_at = probed_at
    .checked_add(core::time::Duration::from_millis(10))
    .unwrap();
  e.handle_service_timeout(b_handle, deferred_at).unwrap();
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "a history-labelled defeat is §8.2's deferral, which KEEPS the name — \
     renaming on a switch echo is the churn §8.2's one second exists to avoid"
  );
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Init,
    "…and \"begins probing for this record again\" restarts the §8.1 sequence"
  );
  assert_eq!(
    e.poll_service_timeout(b_handle),
    deferred_at.checked_add(core::time::Duration::from_secs(1)),
    "…after waiting one second exactly"
  );
  assert!(
    !drain_updates(&mut e, b_handle).iter().any(ServiceUpdate::is_renamed),
    "…and it is NOT a rename: §8.1's defeat is what renames, and this defeat is \
     not yet known to be one"
  );

  // A SECOND defence inside the window is labelled too — the retention row does
  // not lapse because it was read. So it defers again rather than renaming, and
  // what bounds this loop is the WINDOW closing, not the peer falling silent.
  let again_at = probe_once_confirmed(&mut e, b_handle, deferred_at);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], again_at),
    1,
    "the incumbent's next defence still reaches B"
  );
  let redeferred_at = again_at
    .checked_add(core::time::Duration::from_millis(10))
    .unwrap();
  e.handle_service_timeout(b_handle, redeferred_at).unwrap();
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "still deferring while the label is live, and still claiming nothing: \
     `conflict_classified_unresolved` withholds every claim to the name for the \
     whole of it"
  );

  // Once the window closes the SAME defence arrives unlabelled, and that is
  // §8.1's defeat: "the probing host MUST defer to the existing host, and SHOULD
  // choose new names". The incumbent keeps its name; the successor renames.
  let lapsed = now
    .checked_add(EndpointConfig::new().relinquished_retention())
    .unwrap()
    .checked_add(core::time::Duration::from_millis(1))
    .unwrap()
    .max(redeferred_at);
  let reprobed_at = probe_once_confirmed(&mut e, b_handle, lapsed);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], reprobed_at),
    1,
    "and it still reaches B once the label has lapsed"
  );
  e.handle_service_timeout(
    b_handle,
    reprobed_at
      .checked_add(core::time::Duration::from_millis(10))
      .unwrap(),
  )
  .unwrap();
  assert_ne!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "an UNLABELLED defeat renames — §8.1 is honoured, one window late rather \
     than never, which is the whole of what the deferral costs"
  );
}


/// The GHOST half of the same deferral: nothing answers the retry, so the name
/// is claimed.
///
/// This is the case the screen was built for and the case §8.2 names as its own
/// reason — a probe "maybe from the host itself … which may be echoed back after
/// a short delay by some Ethernet switches and some 802.11 base stations". The
/// deferral is what makes it survivable WITHOUT deciding, at lookup time, a
/// question that cannot be decided at lookup time: our predecessor's echo cannot
/// answer a probe, so one second later the name is ours.
///
/// The cost is that second, and nothing else — no rename, no goodbye, no cache
/// churn, and no name given up.
#[test]
fn a_ghosts_echo_costs_the_successor_one_second_and_not_the_name() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("h.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: R1 is now this endpoint's relinquished history"
  );

  let b_handle = register_probing_successor(&mut e, &instance, &target, 9999, addr, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let probed_at = probe_once_confirmed(&mut e, b_handle, now);

  // A DELAYED ECHO of the predecessor's own SRV — there is no `P` on this link.
  let mut buf = [0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 631, &target);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], probed_at),
    1,
    "the echo reaches B — indistinguishable, here, from the incumbent's defence"
  );

  let deferred_at = probed_at
    .checked_add(core::time::Duration::from_millis(10))
    .unwrap();
  e.handle_service_timeout(b_handle, deferred_at).unwrap();
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Init,
    "the labelled defeat defers rather than renaming"
  );
  assert_eq!(
    e.poll_service_timeout(b_handle),
    deferred_at.checked_add(core::time::Duration::from_secs(1)),
    "…by exactly the one second §8.2 prescribes"
  );

  // Nothing answers the restarted sequence, because a ghost cannot answer a
  // probe. B completes it and takes the name it never gave up.
  let mut txbuf = std::vec![0u8; 4096];
  let mut at = deferred_at;
  for _ in 0..40 {
    at = at
      .checked_add(core::time::Duration::from_millis(300))
      .unwrap();
    e.handle_service_timeout(b_handle, at).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(b_handle, at, &mut txbuf) {
      e.note_service_delivery(b_handle, at, TransmitDelivery::ALL);
    }
    if svc_state(&e, b_handle) == crate::ServiceState::Established {
      break;
    }
  }
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Established,
    "the retry went unanswered, so the §8.1 sequence completes"
  );
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "…on the SAME name: a deferral that ends in silence costs one second and \
     nothing else"
  );
  assert!(
    !drain_updates(&mut e, b_handle).iter().any(ServiceUpdate::is_renamed),
    "…and no rename was ever queued"
  );
}


/// THE USURPATION SURVIVING THE PROBE — packet loss lets the successor finish,
/// so the incumbent's next response arrives in row C instead of row B.
///
/// Nothing about the deferral in the tests above requires the incumbent's
/// defence to arrive WHILE the successor is probing. Drop one datagram per
/// probe — ordinary loss, no attacker — and `B` completes the RFC 6762 §8.1
/// sequence and announces `R2` over a name `P` already holds with `R1`. `P`'s
/// next response is then a §9 conflict against an ADVERTISED name.
///
/// # Why the established cell could not drop it
///
/// Because the cell's stated reason — §9 self-heals, since a live incumbent
/// keeps talking — is false. §8.3 bounds what `P` says unprompted: "two or
/// three times, at intervals of at least one second", and then silence until
/// something queries it. A screen that consumes those responses inside the
/// retention window consumes every copy there was, and nothing replays a
/// conflict once the window lapses. §9's "MUST immediately reset its conflicted
/// unique record to probing state" was then not late, it was never — and two
/// responders held one advertised name until unrelated traffic happened by.
///
/// So the label buys nothing here and the revert runs: same name, rate-limited,
/// claiming nothing while it runs. Against a GHOST the re-probe goes unanswered
/// and `B` re-announces (the cost, and the whole of it); against `P` it is
/// answered, and once the label lapses §8.1 renames `B`.
#[test]
fn an_incumbents_response_reverts_a_successor_that_established_inside_the_window() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("h.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  // `A` announced `R1` = SRV(631) at this name, then gave it up. Peer `P` is a
  // §9 fault-tolerance twin asserting that same `R1`, which §9 makes legal.
  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: R1 is now this endpoint's relinquished history"
  );

  // `B` takes the same owner name with `R2` = SRV(9999), and NOTHING reaches it
  // while it probes.
  let b_handle = register_probing_successor(&mut e, &instance, &target, 9999, addr, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let mut txbuf = std::vec![0u8; 4096];
  let mut at = now;
  for _ in 0..40 {
    at = at
      .checked_add(core::time::Duration::from_millis(300))
      .unwrap();
    e.handle_service_timeout(b_handle, at).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(b_handle, at, &mut txbuf) {
      e.note_service_delivery(b_handle, at, TransmitDelivery::ALL);
    }
    if svc_state(&e, b_handle) == crate::ServiceState::Established {
      break;
    }
  }
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Established,
    "precondition: the loss let the successor finish probing and announce"
  );
  let window_ends = now
    .checked_add(EndpointConfig::new().relinquished_retention())
    .unwrap();
  assert!(
    at < window_ends,
    "precondition: and it got there INSIDE the retention window — the §8.1 \
     sequence and its announcements take about 2.25 s against a 5 s default, so \
     this needs no unusual timing at all"
  );

  // `P`'s next response. Still `R1`, still labelled, and — §8.3's burst being
  // bounded — quite possibly the last one `B` will ever see unprompted.
  let mut buf = [0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 631, &target);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], at),
    1,
    "the incumbent's response must reach B"
  );
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Init,
    "…and §9's immediate reset must be honoured on it. Dropping it for matching \
     this endpoint's own history left TWO responders owning one advertised \
     name, with nothing to replay the conflict at expiry"
  );
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "…and it is §9's revert, on the SAME name: the re-probe is the only thing \
     that can tell a live incumbent from our own ghost"
  );
  assert!(
    !drain_updates(&mut e, b_handle).iter().any(ServiceUpdate::is_renamed),
    "…so nothing is renamed on the evidence of one response"
  );
}


/// THE SAME USURPATION, REACHED THROUGH THE HOST ROLE — when the instance name
/// and the host name are ONE name.
///
/// The conflict fan-out tests the host rule first, so a labelled A/AAAA under
/// that name matched the host branch and was dropped there. The drop is right
/// for the `HostConflict` — it is terminal and nothing re-verifies it — but the
/// record belongs to BOTH roles here: A/AAAA under this name are members of the
/// §8.2 proposal this service is probing with, and §8.1 owes a deferral on "any
/// conflicting Multicast DNS response" for a name being probed, whatever its
/// type. Role precedence decides which EVENT a record becomes; deciding that it
/// is no conflict at all is a different power, and taking it let a live
/// incumbent answer every one of the successor's probes while the successor went
/// on to Established.
///
/// So the labelled record falls through to the instance rule and arrives as a
/// labelled `ProbeConflict`, which the pre-authoritative cell spends on §8.2's
/// one-second deferral. The unlabelled record is untouched and still the host
/// rule's — asserted at the end, because a fix that widened past the label would
/// be turning a terminal host conflict into a probe conflict for every peer.
#[test]
fn an_incumbents_labelled_defence_defers_a_successor_whose_instance_is_its_host() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  // ONE name, worn as both roles — the configuration the fan-out's ordering
  // comment calls pathological and routes for anyway. Still a valid instance
  // of `register_service_with_a`'s hardcoded `_ipp._tcp.local.` service type
  // (RFC 6763 §4.1.1: one label above it), which is what lets it ALSO serve
  // as its own SRV target.
  let shared = Name::try_from_str("h._ipp._tcp.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  // `A` announced `A1` under that name and gave it up.
  let a_handle = register_service_with_a(&mut e, "h._ipp._tcp.local.", "h._ipp._tcp.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: A1 is now this endpoint's relinquished history"
  );

  // `B` takes the same name with `A2` and starts probing.
  let b_handle = register_probing_successor(&mut e, &shared, &shared, 9999, a2, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let mut at = probe_once_confirmed(&mut e, b_handle, now);

  // The incumbent `P` defends the name with `A1`, for as long as the retention
  // window lasts. Every one of those defences carries the history label, and
  // every one of them must still reach `B`.
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &shared, a1);
  let window_ends = now
    .checked_add(EndpointConfig::new().relinquished_retention())
    .unwrap();
  let mut rounds = 0usize;
  while at < window_ends {
    assert_eq!(
      deliver_to_service(&mut e, b_handle, &buf[..n], at),
      1,
      "round {rounds}: the incumbent's defence must REACH B. The host rule owns \
       which EVENT this record becomes, not whether it is a conflict — dropped \
       here, B probes and announces over a peer that is defending correctly"
    );
    at = at.checked_add(core::time::Duration::from_millis(10)).unwrap();
    e.handle_service_timeout(b_handle, at).unwrap();
    assert_ne!(
      svc_state(&e, b_handle),
      crate::ServiceState::Established,
      "round {rounds}: a defended name is not this service's to advertise"
    );
    assert_eq!(
      e.service(b_handle).unwrap().name().as_str(),
      kept,
      "round {rounds}: and a labelled defeat is §8.2's deferral, which KEEPS the \
       name — the re-probe is the only thing that can tell our own ghost from an \
       incumbent twin"
    );
    rounds = rounds.saturating_add(1);
    at = probe_once_confirmed(&mut e, b_handle, at);
  }
  assert!(
    rounds >= 2,
    "the window must have covered more than one probe/defence exchange, or this \
     test proves nothing about a SUSTAINED defence"
  );
  assert!(
    !drain_updates(&mut e, b_handle).iter().any(ServiceUpdate::is_renamed),
    "…and no rename was queued for any of them"
  );

  // THE HOST CELL IS UNCHANGED. An address this endpoint never asserted carries
  // no label, so the host rule still owns it and it is still the terminal
  // `HostConflict` — the fall-through is the label's, and only the label's.
  let n = build_host_a_response(&mut buf, &shared, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], at),
    std::vec![b_handle],
    "an UNLABELLED address at this owner is still the host rule's, and still \
     terminal: role precedence over the event is exactly what did not change"
  );
}


/// THE SAME NAME, THE SAME PEER, ONE LIFECYCLE STATE LATER — and the record used
/// to vanish.
///
/// The test above proves the labelled A/AAAA reaches the PRE-AUTHORITATIVE cell
/// and is spent on §8.2's deferral. Let ordinary packet loss carry the successor
/// past probing — no attacker and no unusual timing, exactly as
/// `an_incumbents_response_reverts_a_successor_that_established_inside_the_window`
/// does for a differing SRV — and the identical record arrives in row C instead,
/// where it was delivered and then SILENTLY DISCARDED.
///
/// Two gates disagreed about which role owns it. The router's host rule proved
/// this route authoritative for an A RRset at this name and then, having
/// withheld the terminal `HostConflict`, handed the record on stripped of that
/// proof; `Service::handle_event` asked its instance-authority gate —
/// `respond::canonical_rdata_forms`, whose domain is SRV / TXT / NSEC — whether
/// it asserts an A there, and answered no. It asserts one: the name is its HOST
/// name. So the same peer response was handled while probing and dropped once
/// announced, and §9's "MUST immediately reset its conflicted unique record to
/// probing state" was not honoured late, it was not honoured at all — §8.3
/// bounds the incumbent's burst, so the window swallowed every copy there was.
///
/// The host cell's own reason for suppressing does not reach this owner either.
/// It suppresses because the host name is NEVER PROBED, so nothing can
/// re-verify a labelled record — and here the owner IS being probed, by
/// `write_probe`'s ANY question proposing exactly these A/AAAA. The
/// re-verification the host cell lacks is the one this service already runs, so
/// §9's reversible same-name reset is available and the label buys it, exactly
/// as it does for a differing SRV.
#[test]
fn an_incumbents_labelled_address_reverts_a_successor_whose_instance_is_its_host() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  // Valid instance of `register_service_with_a`'s hardcoded `_ipp._tcp.local.`
  // service type (RFC 6763 §4.1.1: one label above it), which is what lets it
  // ALSO serve as its own SRV target below.
  let shared = Name::try_from_str("h._ipp._tcp.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  // `A` announced `A1` under the one name it wears as both roles, and gave it up.
  let a_handle = register_service_with_a(&mut e, "h._ipp._tcp.local.", "h._ipp._tcp.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: A1 is now this endpoint's relinquished history"
  );

  // `B` takes the same name with `A2`, and NOTHING reaches it while it probes.
  let b_handle = register_probing_successor(&mut e, &shared, &shared, 9999, a2, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let mut txbuf = std::vec![0u8; 4096];
  let mut at = now;
  for _ in 0..40 {
    at = at
      .checked_add(core::time::Duration::from_millis(300))
      .unwrap();
    e.handle_service_timeout(b_handle, at).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(b_handle, at, &mut txbuf) {
      e.note_service_delivery(b_handle, at, TransmitDelivery::ALL);
    }
    if svc_state(&e, b_handle) == crate::ServiceState::Established {
      break;
    }
  }
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Established,
    "precondition: the loss let the successor finish probing and announce"
  );
  assert!(
    at
      < now
        .checked_add(EndpointConfig::new().relinquished_retention())
        .unwrap(),
    "precondition: and it got there INSIDE the retention window, so the \
     incumbent's next defence still carries the label"
  );

  // The incumbent `P` defends with `A1` — labelled, and §8.3 says quite possibly
  // the last copy `B` will ever see unprompted.
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &shared, a1);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], at),
    1,
    "the incumbent's defence must REACH B — the fall-through already delivered \
     it, which is why the loss was silent"
  );
  assert_eq!(
    svc_state(&e, b_handle),
    crate::ServiceState::Init,
    "…and §9's immediate reset must be honoured ON IT. Delivering it stripped of \
     the host role let row C's instance-authority gate answer 'we assert no A at \
     this name' for an address we assert at exactly this name, so a record the \
     probing cell acted on was discarded the moment the service announced"
  );
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "…and it is §9's revert, on the SAME name: reversible, rate-limited, and \
     claiming nothing while it runs"
  );
  assert!(
    !drain_updates(&mut e, b_handle).iter().any(ServiceUpdate::is_renamed),
    "…so nothing is renamed on the evidence of one response"
  );
  assert!(
    !drain_updates(&mut e, b_handle)
      .iter()
      .any(ServiceUpdate::is_host_conflict),
    "…and the TERMINAL host consequence is still withheld: the fall-through \
     carries the host rule's AUTHORITY, never its verdict"
  );
}


/// …and the host role it now carries is read by the identical-rdata precondition
/// too, which is the other half of the same correction.
///
/// A labelled A/AAAA at a name that is both roles used to be classified by
/// `classify_instance_rdata`, whose rule is `canonical_rdata_forms` — SRV, TXT,
/// NSEC. That function can name no form of an address, so it answered
/// `Different` for every address, INCLUDING one this service publishes at that
/// very name. §9 and §8.2.1 both call that no conflict at all ("two devices
/// advertising identical sets … there is, in fact, no conflict"), and the
/// UNLABELLED copy of this very record is already dropped as consistent by the
/// host rule. Labelling it must not make it MORE conflicting than not labelling
/// it did.
#[test]
fn a_labelled_address_this_service_publishes_is_no_conflict_at_a_shared_name() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  // Valid instance of `register_service_with_a`'s hardcoded `_ipp._tcp.local.`
  // service type (RFC 6763 §4.1.1: one label above it), which is what lets it
  // ALSO serve as its own SRV target below.
  let shared = Name::try_from_str("h._ipp._tcp.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  // `A` announced this address at the shared name and gave it up, so the address
  // is this endpoint's own history…
  let a_handle = register_service_with_a(&mut e, "h._ipp._tcp.local.", "h._ipp._tcp.local.", addr);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[addr]);
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, now),
    std::vec![a_handle],
    "precondition: the address is now this endpoint's relinquished history"
  );

  // …and `B` re-registers the same name publishing the SAME address, which is
  // what makes the arriving record both labelled and consistent.
  let b_handle = register_probing_successor(&mut e, &shared, &shared, 9999, addr, now);
  let kept = e.service(b_handle).unwrap().name().as_str().to_owned();
  let at = probe_once_confirmed(&mut e, b_handle, now);

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &shared, addr);
  assert_eq!(
    deliver_to_service(&mut e, b_handle, &buf[..n], at),
    1,
    "precondition: the labelled record still reaches B as a `ProbeConflict` — \
     what changed is which classifier reads it, not whether it is delivered"
  );
  let after = at
    .checked_add(core::time::Duration::from_millis(10))
    .unwrap();
  e.handle_service_timeout(b_handle, after).unwrap();
  assert_ne!(
    svc_state(&e, b_handle),
    crate::ServiceState::Init,
    "an address this service itself publishes is §9's 'never inconsistent', so \
     it must spend NO deferral — the instance classifier could not read an \
     address at all and called every one of them differing"
  );
  assert_eq!(
    e.service(b_handle).unwrap().name().as_str(),
    kept,
    "…and the name is untouched either way"
  );
}


/// A UNICAST-ONLY GENERATION DISOWNS NOTHING, because no multicast copy of its
/// bytes ever existed.
///
/// An RFC 6762 §6.7 legacy reply is a real, confirmed, positive-TTL send of the
/// FULL record set — so those records are in one resolver's cache and the §10.1
/// goodbye owes them a retraction. It is addressed to that resolver's ephemeral
/// port, nothing re-broadcasts it to the group, and this screen is only ever
/// asked about a MULTICAST arrival. The two facts were one latch, so a service
/// whose ONLY positive send was such a reply retained a row that disowned every
/// matching multicast record for the whole retention window — suppressing a
/// GENUINE peer's terminal host conflict on the strength of bytes no multicast
/// socket ever carried.
///
/// End to end, with no hand-built exposure: the snapshot here is the one
/// `Service::withdrawal_snapshot` actually produces after that reply, which
/// `a_legacy_unicast_reply_is_exposure_but_not_multicast_echo_provenance` pins
/// from the other side.
#[test]
fn a_unicast_only_generation_does_not_screen_a_genuine_peer_conflict() {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("h.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", a1);

  // Probe to `Announcing(0)` and stop there. A probe is a QUESTION (§8.1) and
  // latches no exposure of any kind, so nothing this service has sent so far is
  // a positive assertion.
  let mut txbuf = std::vec![0u8; 4096];
  let mut at = now;
  for _ in 0..40 {
    at = at
      .checked_add(core::time::Duration::from_millis(300))
      .unwrap();
    e.handle_service_timeout(a_handle, at).unwrap();
    if svc_state(&e, a_handle) == crate::ServiceState::Announcing(0) {
      break;
    }
    if let Ok(Some(_)) = e.poll_service_transmit(a_handle, at, &mut txbuf) {
      e.note_service_delivery(a_handle, at, TransmitDelivery::ALL);
    }
  }
  assert_eq!(
    svc_state(&e, a_handle),
    crate::ServiceState::Announcing(0),
    "precondition: probing is done and nothing has been announced"
  );

  // ONE §6.7 legacy reply — drained ahead of the announcement queue, and the
  // only positive send this service ever makes.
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
  e.dispatch_service_event_for_test(
    a_handle,
    ServiceEvent::Question(ServiceQuestion::new(qref, legacy_src, 0x4242)),
    at,
  );
  let tx = e
    .poll_service_transmit(a_handle, at, &mut txbuf)
    .unwrap()
    .expect("the legacy reply drains first");
  assert_eq!(
    tx.dst(),
    legacy_src,
    "precondition: the one positive send went to a resolver's ephemeral port"
  );
  e.note_service_delivery(a_handle, at, TransmitDelivery::ALL);

  // …and is torn down, snapshot and all.
  let snap = e.service_withdrawal_snapshot_for_test(a_handle);
  assert!(
    !crate::transmit::Family::V4.pick_ref(&snap.owned).a_slice().is_empty(),
    "precondition: the goodbye's half DOES own the host address — the legacy \
     querier caches it, so a §10.1 goodbye must retract it"
  );
  e.begin_withdrawal(a_handle, snap, at);
  assert_eq!(
    finish_withdrawal(&mut e, a_handle, at),
    std::vec![a_handle],
    "precondition: the withdrawal completed, so only the retention list is left"
  );

  // A successor takes the host name with a DIFFERENT address, and a genuine peer
  // multicasts the old one. Those bytes match this endpoint's unicast history
  // exactly — and cannot be an echo of it.
  let b_handle = register_probing_successor(
    &mut e,
    &Name::try_from_str("Other._ipp._tcp.local.").unwrap(),
    &host,
    9999,
    a2,
    at,
  );
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], at),
    std::vec![b_handle],
    "a set that was never on the group has no echo to disown, so the peer's \
     conflict must reach the successor. Screening it withheld a TERMINAL, \
     caller-visible host conflict for the whole retention window on the \
     strength of a datagram addressed to one ephemeral port"
  );
}


/// The RFC 6762 §9 RENAME is the other point a record set stops being published,
/// and its detached goodbye is not enough on its own: a SURVIVING rename's
/// old-name goodbye is reclaim-cancelled by `note_service_transmit_outcome` the moment
/// a service fully announces that same name — which is exactly the moment a
/// replacement has taken it. So `enqueue_rename_withdrawal` retains the set at
/// the rename itself.
#[test]
fn a_renamed_away_instances_echo_does_not_conflict_after_its_goodbye_is_reclaimed() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let old = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("h.local.").unwrap();
  let addr = Ipv4Addr::new(192, 168, 1, 5);

  let handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", addr);
  // The service renames away; the driver hands the old name's goodbye over.
  let old_records = e.service(handle).unwrap().records().clone();
  assert!(
    e.rename_service_for_test(
      handle,
      Name::try_from_str("Printer (2)._ipp._tcp.local.").unwrap(),
    ),
    "the vacated name is free"
  );
  let handoff = crate::service::RenameGoodbyeHandoff::announced(
    old_records,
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
  e.enqueue_rename_withdrawal(handoff, now, false);

  // A replacement takes the vacated name and fully announces it, which cancels
  // the detached goodbye — removing the last resident copy of the old set.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    old.clone(),
    target.clone(),
    9999,
    120,
  );
  recs.add_a(addr);
  let b_handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  e.note_service_announced_for_test(b_handle, true, &[addr], &[]);
  assert!(
    e.detached_withdrawal_owed_for(&old).is_none(),
    "the reclaim-cancel must have removed the old name's detached goodbye"
  );

  let mut buf = [0u8; 512];
  let n = build_instance_srv_response(&mut buf, &old, 631, &target);
  assert_eq!(
    probe_disowned(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "the renamed-away name's own SRV echo must reach the service that reclaimed \
     the name LABELLED as this endpoint's own past — a deferral it can appeal by \
     re-probing, never a drop it cannot"
  );
}


/// FORCE-REMOVAL relinquishes too, so it retains too.
///
/// `unregister_service` sends no goodbye and releases the owner names the
/// instant it returns — but a service force-removed after a confirmed positive
/// send has records on the wire and, once its route is gone, none resident
/// anywhere. It used to delete the route and any attached withdrawal item
/// WITHOUT retaining either, so a caller that unregistered and re-registered at
/// the same names left a delayed echo free to reach normal adjudication and
/// retire the replacement. That is a direct path relinquishing a record set
/// without retaining it — precisely what the design claims cannot happen.
#[test]
fn a_force_removed_services_echo_does_not_retire_its_replacement() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", a1);
  // It has to actually ANNOUNCE: force-removal retains what the SERVICE reports
  // having put on a wire, and a set nothing ever carried has no echo to disown.
  let announced_at = drive_to_established(&mut e, a_handle, now);
  assert!(
    e.force_remove_service(a_handle, announced_at),
    "the route was found and removed"
  );
  let now = announced_at;

  // …and re-registers at BOTH owner names in the very next breath.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    host.clone(),
    9999,
    120,
  );
  recs.add_a(a2);
  let b_handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "a delayed echo of the force-removed service's own address must not retire \
     the replacement at its host name"
  );
  let n = build_instance_srv_response(&mut buf, &instance, 631, &host);
  assert_eq!(
    probe_disowned(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "nor its own SRV RENAME the replacement at the instance name — it is labelled \
     as ours, which buys §8.2's one-second re-probe instead"
  );

  // Still bounded, and still not a blanket suppression.
  let n = build_host_a_response(&mut buf, &host, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "rdata the removed service never asserted is a real conflict"
  );
}


/// The same duty for a force-removal that lands MID-GOODBYE: dropping the
/// route-attached withdrawal item removes the last resident copy of a set this
/// endpoint transmitted, which is the same relinquishment
/// `drain_completed_withdrawals` would have retained had the goodbye finished.
#[test]
fn force_removing_a_draining_service_retains_the_item_it_drops() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  e.begin_withdrawal(a_handle, announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]), now);
  assert!(
    e.route_withdrawal_owed(a_handle).is_some(),
    "the goodbye is still draining"
  );
  // No snapshot this time: the caller has nothing left to ask. The ITEM is the
  // description that must survive.
  assert!(e.force_remove_service(a_handle, now));
  assert!(
    e.route_withdrawal_owed(a_handle).is_none(),
    "force-remove drops the route-attached item"
  );

  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted(&mut e, &buf[..n], now).is_empty(),
    "the dropped item's record set must have moved into the retention list"
  );
  let n = build_host_a_response(&mut buf, &host, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "and only that set — a peer's own address still conflicts"
  );
}


/// THE OPPOSITE ERROR, and the more serious one: a relinquishment that
/// TRANSMITTED NOTHING must screen nothing.
///
/// A withdrawal with no owned and no confirmed host records owes no goodbye —
/// registration followed by immediate withdrawal, or a service whose every send
/// failed — but it used to be retained with the service's whole CONFIGURED
/// record set anyway. For the retention window a genuine incumbent's matching
/// QR=1 records were then discarded before any conflict was built, letting a
/// same-name successor finish probing and announce over a peer that already held
/// the name. There is no possible stale positive-TTL echo to justify that: the
/// records were never on any wire.
#[test]
fn a_never_transmitted_withdrawal_does_not_screen_a_genuine_peer_conflict() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  // `A` is registered and withdrawn with nothing on the wire, so its own
  // snapshot reports no exposure at all. This is the DEFAULT path — no test
  // fixture is needed to reach it.
  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "h.local.", a1);
  let snap = e.service_withdrawal_snapshot_for_test(a_handle);
  assert!(
    snap.owned.iter().all(crate::service::EmittedRecords::is_empty),
    "a never-announced service must report no exposure"
  );
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the empty goodbye completes at once");
  assert!(
    e.relinquished.is_empty(),
    "a relinquishment with no transmitted record must retain no row: there is \
     no echo of it for a row to disown, and the row would screen a peer's"
  );

  // The successor takes both owner names, with its own address and port.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    host.clone(),
    9999,
    120,
  );
  recs.add_a(a2);
  let b_handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  // A GENUINE incumbent answers for both names with rdata that happens to match
  // what `A` was configured with — the peer's own address, and the port `A`
  // would have published had it ever announced.
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "a peer's A at our host name is a real conflict when nothing we relinquished \
     ever carried that address"
  );
  let n = build_instance_srv_response(&mut buf, &instance, 631, &host);
  assert_eq!(
    probe_unscreened(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "and so is its SRV at the instance name the successor is probing — UNLABELLED, \
     so it is §8.1's defeat and renames"
  );
}


/// `Duration::ZERO` retains nothing that is ever live, so the screen reduces to
/// the withdrawal items still resident — the documented way to turn the
/// retention half off.
#[test]
fn a_zero_retention_window_keeps_only_the_resident_half_of_the_screen() {
  let now = StdInstant::now();
  use rand::SeedableRng;
  let mut e = TestEndp::try_new(
    EndpointConfig::new().with_relinquished_retention(core::time::Duration::ZERO),
    rand::rngs::StdRng::from_seed([7u8; 32]),
  );
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = announced_snapshot(&e.service(a_handle).unwrap().records().clone(), &[a1]);
  e.begin_withdrawal(a_handle, snap, now);
  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  // Resident half: the withdrawing item still describes `A1`.
  assert!(host_conflicted(&mut e, &buf[..n], now).is_empty());
  // Retention half: disabled, so completing the goodbye reopens the window.
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "with a zero window nothing is retained past the item"
  );
}


/// PARTIAL-FAMILY DELIVERY MUST NOT BECOME GLOBAL EXPOSURE — the screen half.
///
/// Delivery is per family: a fan-out is two sends and either may be refused, so
/// a generation IPv4 accepted and IPv6 refused put nothing in any IPv6 peer's
/// cache. The exposure used to be family-agnostic — any successful family merged
/// the whole emitted set into one `GoodbyeOwnership` — so once that generation
/// was relinquished and replaced, a GENUINE IPv6 responder asserting its records
/// was disowned as an echo of a transmission IPv6 never saw. A loopback copy
/// comes back over the socket that carried the datagram out, so it cannot be an
/// echo at all, and the suppression hid a required §8.1 or §9 conflict.
///
/// The IPv4 arrival of the same record must still be screened: the point is a
/// narrower screen, not a disabled one.
#[test]
fn a_relinquished_generation_is_disowned_only_on_the_family_that_carried_it() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  // `A` announces, IPv4 accepts, IPv6 refuses. Then it is torn down.
  let a_handle = register_service_with_a(&mut e, "Printer._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = crate::service::WithdrawalSnapshot::announced(
    e.service(a_handle).unwrap().records().clone(),
    on_v4_only(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      std::vec![a1],
      std::vec::Vec::new(),
    ),
  );
  e.begin_withdrawal(a_handle, snap, now);
  let freed = finish_withdrawal(&mut e, a_handle, now);
  assert_eq!(freed, std::vec![a_handle], "the goodbye must have completed");

  // The replacement takes both owner names with its own address and port.
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    host.clone(),
    9999,
    120,
  );
  recs.add_a(a2);
  let b_handle = e
    .try_register_service(ServiceSpec::new(recs), now)
    .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted_from(&mut e, &buf[..n], now, "192.168.1.99:5353").is_empty(),
    "an IPv4 arrival of the relinquished address IS a possible echo of the IPv4 \
     transmission, and must still be screened"
  );
  assert_eq!(
    host_conflicted_from(&mut e, &buf[..n], now, "[fe80::99]:5353"),
    std::vec![b_handle],
    "IPv6 never carried this record, so an IPv6 arrival cannot be our echo — \
     suppressing it hides a genuine peer's §9 conflict"
  );

  // The INSTANCE half, by the same rule.
  let n = build_instance_srv_response(&mut buf, &instance, 631, &host);
  assert_eq!(
    probe_disowned_from(&mut e, &buf[..n], now, "192.168.1.99:5353"),
    std::vec![b_handle],
    "the IPv4 echo of the relinquished SRV is still disowned — labelled, deferred, \
     not renamed on"
  );
  assert_eq!(
    probe_unscreened_from(&mut e, &buf[..n], now, "[fe80::99]:5353"),
    std::vec![b_handle],
    "an IPv6 responder asserting the old SRV must still defeat the successor's \
     probe — IPv6 never heard that SRV from us"
  );
}


/// The same rule for a still-RESIDENT withdrawal item, which is the screen's
/// first source and answers before any retention row exists.
#[test]
fn a_draining_withdrawals_exposure_screens_only_the_family_it_reached() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared-host.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let a2 = Ipv4Addr::new(192, 168, 1, 9);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "shared-host.local.", a1);
  let snap = crate::service::WithdrawalSnapshot::announced(
    e.service(a_handle).unwrap().records().clone(),
    on_v4_only(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      std::vec![a1],
      std::vec::Vec::new(),
    ),
  );
  // The item is still draining — nothing is retained yet, so the screen's
  // answer comes from the item itself.
  e.begin_withdrawal(a_handle, snap, now);
  let b_handle = register_with_addr_sets(
    &mut e,
    "B._ipp._tcp.local.",
    "shared-host.local.",
    &[a2],
    &[],
  )
  .unwrap();

  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, a1);
  assert!(
    host_conflicted_from(&mut e, &buf[..n], now, "192.168.1.99:5353").is_empty(),
    "the withdrawing route's own IPv4 address set is this endpoint's own past"
  );
  assert_eq!(
    host_conflicted_from(&mut e, &buf[..n], now, "[fe80::99]:5353"),
    std::vec![b_handle],
    "…on IPv4 only: the item never reached IPv6, so an IPv6 assertion of it is a \
     peer's"
  );
}


/// HISTORY ASSERTS TRANSMITTED BYTES, NOT CLASSIFIER-ACCEPTED FORMS.
///
/// `respond::canonical_rdata_forms` names TWO instance-NSEC bitmaps where the
/// instance name is also the host name and addresses are published: the
/// `{SRV, TXT, A, AAAA}` this crate's encoder writes there — the addresses are at
/// that very name, so the negative answer may not deny them — and the bare
/// `{SRV, TXT}` a §9 twin treating it as an ordinary instance name writes.
/// Accepting both is right for the LIVE classifier: such a twin is
/// indistinguishable from us there, and RFC 6762 §9's identical-rdata rule
/// protects it from our rename.
///
/// It is wrong for the relinquished screen, which claims something narrower and
/// factual: these exact bytes left this endpoint, on this family, in this
/// generation. Expanding the exposure BOOLEAN through the live list made the
/// screen answer for a form no `push_service_nsec` ever encoded, so a GENUINE
/// twin's NSEC read as an old self-echo and the §8.1 / §9 conflict against the
/// successor was withheld for the whole retention window.
///
/// The screen must be NARROWED, not disabled: the bitmap this endpoint really
/// did write is still disowned as its own echo.
#[test]
fn a_conforming_nsec_this_endpoint_never_encoded_is_not_disowned_as_its_own_echo() {
  use crate::wire::ResourceType;

  let now = StdInstant::now();
  let mut e = build_endpoint();
  // The one configuration where the two forms differ: instance name IS host
  // name, and both address families are published there.
  let name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);
  let v6 = core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

  let mut relinquished = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    name.clone(),
    name.clone(),
    631,
    120,
  );
  relinquished.add_a(a1);
  relinquished.add_aaaa(v6);
  let emitted = on_both(
    crate::service::EmittedRecords::new(
      true,
      true,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      true,
    ),
    std::vec![a1],
    std::vec![v6],
  );
  // The premise: the live classifier really does accept two forms here, and
  // history really does keep only one of them.
  assert_eq!(
    crate::service::canonical_rdata_forms(&relinquished, ResourceType::Nsec).len(),
    2,
    "the live classifier must still accept the twin's narrower bitmap — this \
     test is about who ELSE may read that list"
  );
  assert_eq!(
    crate::service::transmitted_rdata_forms(&relinquished, ResourceType::Nsec).len(),
    1,
    "history may claim exactly the one bitmap this crate's encoder writes"
  );
  e.retain_relinquished(relinquished.clone(), emitted.clone(), now);

  // The successor takes both owner names.
  let successor = register_with_addr_sets(
    &mut e,
    "Printer._ipp._tcp.local.",
    "Printer._ipp._tcp.local.",
    &[Ipv4Addr::new(192, 168, 1, 9)],
    &[],
  )
  .unwrap();

  let mut buf = [0u8; 512];
  let emitted_types = [
    ResourceType::Srv,
    ResourceType::Txt,
    ResourceType::A,
    ResourceType::Aaaa,
  ];
  let n = build_instance_nsec_response(&mut buf, &name, &emitted_types);
  assert_eq!(
    probe_disowned_from(&mut e, &buf[..n], now, "192.168.1.99:5353"),
    std::vec![successor],
    "the bitmap this endpoint DID encode is still labelled its own echo — the \
     screen is narrowed, not disabled"
  );

  let twin_types = [ResourceType::Srv, ResourceType::Txt];
  let n = build_instance_nsec_response(&mut buf, &name, &twin_types);
  assert_eq!(
    probe_unscreened_from(&mut e, &buf[..n], now, "192.168.1.99:5353"),
    std::vec![successor],
    "a §9 twin's narrower bitmap is a form this endpoint never put on any wire \
     at this name, so no history of ours may label it — labelling it would cost \
     the peer that sent it §8.1's immediate rename of our successor"
  );

  // The COMPACT tier decomposes to the same one form, or the two tiers would
  // disagree about this generation the moment the row ceiling is reached.
  let compact = super::super::relinquished::identities(&relinquished, &emitted[0]);
  let nsec_forms: std::vec::Vec<_> = compact
    .iter()
    .filter(|(_, rtype, _)| *rtype == ResourceType::Nsec)
    .map(|(_, _, rdata)| rdata.clone())
    .collect();
  assert_eq!(
    nsec_forms,
    crate::service::transmitted_rdata_forms(&relinquished, ResourceType::Nsec),
    "the compact tier must record the transmitted NSEC form and only it"
  );
}


/// THE HISTORY SCREEN IS PER RECORD, NOT PER CANDIDATE SERVICE.
///
/// `Endpoint::relinquished_asserts` is a whole-record answer, but the conflict
/// helper that consults it is re-entered after every match the cursor yields —
/// one event per `next()` — so a record matching `S` services ran the same scan
/// `S + 1` times. Each scan walks the withdrawal map plus up to
/// `MAX_RELINQUISHED_RRSETS` rows and `MAX_RELINQUISHED_IDENTITIES` identities,
/// so a multi-record datagram cost `records × services × history` receive-side
/// work for its sender's `records` bytes.
///
/// The assertion is on WORK DONE rather than on elapsed time, because that is
/// the property and it is deterministic: `RECORDS` screens for `RECORDS`
/// records, whatever the fan-out width. Before the cache it was
/// `RECORDS * (SERVICES + 1)` — fifteen here.
///
/// The routed events are asserted too: a bound that also dropped conflicts would
/// be the far worse defect.
#[test]
fn the_history_screen_runs_once_per_record_however_many_services_match() {
  const SERVICES: usize = 4;
  const RECORDS: usize = 3;

  let now = StdInstant::now();
  let mut e = build_endpoint();
  let host = Name::try_from_str("shared.local.").unwrap();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);

  // Services sharing ONE host name — the registration guard requires them to
  // publish the same address set there, which is exactly the shape that makes a
  // single A record match every one of them.
  for i in 0..SERVICES {
    register_with_addr_sets(
      &mut e,
      &std::format!("S{i}._ipp._tcp.local."),
      "shared.local.",
      &[a1],
      &[],
    )
    .unwrap();
  }
  // …and one relinquished generation, so the screen has history to walk rather
  // than an empty list to fall off the end of.
  retain_generation(&mut e, 99, Ipv4Addr::new(192, 168, 1, 77), now);

  let mut buf = [0u8; 512];
  let n = {
    use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    for i in 0..RECORDS {
      let addr = Ipv4Addr::new(198, 51, 100, u8::try_from(i).unwrap().saturating_add(1));
      b.push_a_answer(&host, 120, addr, true).unwrap();
    }
    b.finish().unwrap()
  };

  let src: core::net::SocketAddr = "192.168.1.99:5353".parse().unwrap();
  e.history_screens = 0;
  let conflicts = route_events(&mut e, now, Received::new(src, &buf[..n], Provenance::NotFromUs))
    .into_iter()
    .filter_map(Result::ok)
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_host_conflict()))
    .count();
  assert_eq!(
    conflicts,
    RECORDS * SERVICES,
    "every service sharing the host name must still receive every record's \
     conflict"
  );
  assert_eq!(
    e.history_screens, RECORDS,
    "the screen's answer does not vary with the route, so it must be taken once \
     per record — re-deriving it per candidate service is what multiplies a \
     hostile packet's receive cost by the fan-out width"
  );
}


/// PARTIAL-FAMILY DELIVERY MUST NOT BECOME GLOBAL EXPOSURE — the goodbye half,
/// which is independent of the screen.
///
/// A family that carried nothing has no peer holding these records from us, so
/// it owes no RFC 6762 §10.1 goodbye. Seeding it one anyway means a later
/// recovered IPv6 transport emits TTL=0 records this endpoint never advertised
/// there, which can cache-flush a peer's matching shared record — the same
/// over-withdrawal class the per-record `EmittedRecords` granularity closes, one
/// dimension over.
#[test]
fn a_family_that_carried_nothing_owes_no_goodbye() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let a1 = Ipv4Addr::new(192, 168, 1, 5);

  let a_handle = register_service_with_a(&mut e, "A._ipp._tcp.local.", "h.local.", a1);
  let snap = crate::service::WithdrawalSnapshot::announced(
    e.service(a_handle).unwrap().records().clone(),
    on_v4_only(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      std::vec![a1],
      std::vec::Vec::new(),
    ),
  );
  e.begin_withdrawal(a_handle, snap, now);
  assert_eq!(
    e.route_withdrawal_owed(a_handle),
    Some([super::super::WITHDRAWAL_SENDS, 0]),
    "only the family that put the records on a wire owes their goodbye"
  );

  // …and the §9 RENAME path, whose detached old-name item is seeded the same way.
  let old_instance = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let mut old_records = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    old_instance.clone(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  old_records.add_a(a1);
  e.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_v4_only(
        crate::service::EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          false,
          true,
        ),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&old_instance),
    Some([super::super::WITHDRAWAL_SENDS, 0]),
    "a renamed-away name IPv6 never carried owes IPv6 no goodbye either"
  );
}


/// THE CAPACITY REGRESSION: reaching the retention ceiling must cost a cheaper
/// REPRESENTATION, never this endpoint's willingness to adjudicate.
///
/// The ceiling used to set an endpoint-wide QUARANTINE deadline, past which the
/// screen answered `true` for every candidate without consulting its name,
/// rrtype, class or rdata. An on-link peer sets the relinquishment rate — RFC
/// 6762 §9 re-probes and §8.1 renames carry no fifteen-conflicts-in-ten-seconds
/// backoff — so 129 conflict-driven relinquishments bought it a window in which
/// authoritative responses for UNRELATED names were discarded: this endpoint's
/// own prober could finish over an incumbent, and an established §9 conflict
/// went unseen. Withholding one generation's conflicts risks one generation;
/// withholding every conflict is a false negative at every name the endpoint
/// holds.
///
/// The overflow generation keeps its screen too, which is what separates this
/// from the eviction the quarantine was chosen over.
#[test]
fn the_relinquished_ceiling_spills_to_identities_rather_than_disabling_the_endpoint() {
  let mut e = build_endpoint();
  let base = StdInstant::now();
  let addr = Ipv4Addr::new(192, 168, 1, 5);
  // An UNRELATED name this endpoint holds — the incumbent whose conflicts the
  // quarantine used to swallow.
  let live_handle = register_with_addr_sets(
    &mut e,
    "Live._ipp._tcp.local.",
    "live-host.local.",
    &[Ipv4Addr::new(10, 0, 0, 1)],
    &[],
  )
  .unwrap();

  // Fill the exact tier, then overflow it by one: 129 distinct generations, each
  // one instant later than the last so their expiries are strictly ordered.
  let overflow = super::super::relinquished::MAX_RELINQUISHED_RRSETS;
  for i in 0..=overflow {
    retain_generation(
      &mut e,
      i,
      addr,
      base + core::time::Duration::from_millis(i as u64),
    );
  }
  let overflow_at = base + core::time::Duration::from_millis(overflow as u64);
  assert_eq!(
    e.relinquished.len(),
    super::super::relinquished::MAX_RELINQUISHED_RRSETS,
    "the exact tier must never exceed its ceiling"
  );
  // NOTHING UNEXPIRED WAS DROPPED. Every row that was there before the ceiling
  // was reached is still there — including the very first, which an
  // earliest-expiry eviction would have taken.
  let first = Name::try_from_str("S0._ipp._tcp.local.").unwrap();
  assert!(
    e.relinquished
      .iter()
      .any(|r| r.records.instance().same_owner(&first)),
    "the earliest-expiring row is still an UNEXPIRED obligation — reaching the \
     ceiling must not evict it"
  );

  let live_instance = Name::try_from_str("Live._ipp._tcp.local.").unwrap();
  let live_host = Name::try_from_str("live-host.local.").unwrap();
  let mut buf = [0u8; 512];

  // LEG 1 — a peer's authoritative SRV at a name we hold, with rdata we do not.
  // §8.1 needs this to reach the service; quarantined, it reached nobody and our
  // own probe would have completed over the incumbent that sent it.
  let n = build_instance_srv_response(
    &mut buf,
    &live_instance,
    1234,
    &Name::try_from_str("elsewhere.local.").unwrap(),
  );
  assert_eq!(
    probe_unscreened(&mut e, &buf[..n], overflow_at),
    std::vec![live_handle],
    "a full retention list says nothing about an UNRELATED name — the conflict \
     for one this endpoint still holds must still be built"
  );

  // LEG 2 — the §9 half, at the host name, and equally unrelated to anything
  // relinquished.
  let n = build_host_a_response(&mut buf, &live_host, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], overflow_at),
    std::vec![live_handle],
    "an address this endpoint never asserted at a live host name is a real \
     conflict whatever the retention list's occupancy is"
  );

  // LEG 3 — and the generation that did not fit is NOT the price. It was
  // recorded compactly, so its own echo is still disowned at the names a
  // SUCCESSOR has since taken; an eviction-based ceiling is what fails here.
  assert!(
    !e.relinquished_identities.is_empty(),
    "the overflowing relinquishment must be recorded in the compact tier"
  );
  let spilled_host = Name::try_from_str(&std::format!("h{overflow}.local.")).unwrap();
  let spilled_instance = Name::try_from_str(&std::format!("S{overflow}._ipp._tcp.local.")).unwrap();
  // The successor reuses BOTH names with different rdata — a different address
  // and a different port — so every screened record below is one this route does
  // not hold and would otherwise adjudicate as a conflict.
  let mut successor = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    spilled_instance.clone(),
    spilled_host.clone(),
    9999,
    120,
  );
  successor.add_a(Ipv4Addr::new(10, 0, 0, 7));
  let spilled_handle = e
    .try_register_service(ServiceSpec::new(successor), overflow_at)
    .unwrap();
  let n = build_host_a_response(&mut buf, &spilled_host, addr);
  assert!(
    host_conflicted(&mut e, &buf[..n], overflow_at).is_empty(),
    "the overflowing generation keeps its screen — the ceiling costs a cheaper \
     representation, not an obligation"
  );
  let n = build_instance_srv_response(&mut buf, &spilled_instance, 631, &spilled_host);
  assert_eq!(
    probe_disowned(&mut e, &buf[..n], overflow_at),
    std::vec![spilled_handle],
    "the compact tier answers for the INSTANCE identities too, not only addresses"
  );

  // The compact tier LAPSES on the same window the exact one does — it delays a
  // peer that happens to assert our relinquished rdata, it does not silence it.
  let lapsed = overflow_at
    .checked_add(EndpointConfig::new().relinquished_retention())
    .unwrap()
    + core::time::Duration::from_millis(1);
  let n = build_host_a_response(&mut buf, &spilled_host, addr);
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], lapsed),
    std::vec![spilled_handle],
    "a compact identity must stop screening when its window closes"
  );
  e.handle_timeout(lapsed).unwrap();
  assert!(
    e.relinquished_identities.is_empty(),
    "and the sweep must reclaim it"
  );
}


/// The compact tier has a ceiling of its own, and reaching IT costs only the
/// identities that did not fit.
///
/// Nothing already recorded is disturbed, and — the property the quarantine
/// destroyed — no record this endpoint cannot name is answered for. The loss
/// lands on the newest relinquishment rather than on an older one because
/// evicting to make room would let a peer choose the victim: filling the table
/// is exactly how it would aim.
#[test]
#[cfg_attr(
  miri,
  ignore = "capacity sweep filling both relinquished tiers spends >1600s under Miri Tree Borrows; covered natively"
)]
fn the_compact_relinquished_ceiling_costs_only_what_did_not_fit() {
  let mut e = build_endpoint();
  let base = StdInstant::now();
  let live_handle = register_with_addr_sets(
    &mut e,
    "Live._ipp._tcp.local.",
    "live-host.local.",
    &[Ipv4Addr::new(10, 0, 0, 1)],
    &[],
  )
  .unwrap();

  // Enough distinct generations to fill both tiers. Each contributes one address
  // identity plus its SRV / TXT / NSEC forms, so the compact ceiling is reached
  // well before this many.
  let generations =
    super::super::relinquished::MAX_RELINQUISHED_RRSETS + super::super::relinquished::MAX_RELINQUISHED_IDENTITIES;
  for i in 0..generations {
    retain_generation(
      &mut e,
      i,
      Ipv4Addr::new(10, 1, (i >> 8) as u8, i as u8),
      base + core::time::Duration::from_millis(i as u64),
    );
  }
  let at = base + core::time::Duration::from_millis(generations as u64);
  assert_eq!(
    e.relinquished.len(),
    super::super::relinquished::MAX_RELINQUISHED_RRSETS,
    "the exact tier must never exceed its ceiling"
  );
  assert_eq!(
    e.relinquished_identities.len(),
    super::super::relinquished::MAX_RELINQUISHED_IDENTITIES,
    "nor the compact one"
  );

  // The FIRST identity the compact tier took is the one an eviction would have
  // reached for. A successor takes its host name with a different address, so
  // the predecessor's own address is a record this route does not hold.
  let spilled = super::super::relinquished::MAX_RELINQUISHED_RRSETS;
  let spilled_host = Name::try_from_str(&std::format!("h{spilled}.local.")).unwrap();
  let mut successor = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Successor._ipp._tcp.local.").unwrap(),
    spilled_host.clone(),
    9999,
    120,
  );
  successor.add_a(Ipv4Addr::new(10, 0, 0, 7));
  e.try_register_service(
    ServiceSpec::new(successor),
    at,
  )
  .unwrap();
  let mut buf = [0u8; 512];
  let n = build_host_a_response(
    &mut buf,
    &spilled_host,
    Ipv4Addr::new(10, 1, (spilled >> 8) as u8, spilled as u8),
  );
  assert!(
    host_conflicted(&mut e, &buf[..n], at).is_empty(),
    "a full compact tier must not evict an unexpired identity"
  );

  // And an unrelated live name still adjudicates — the whole point.
  let live_host = Name::try_from_str("live-host.local.").unwrap();
  let n = build_host_a_response(&mut buf, &live_host, Ipv4Addr::new(10, 0, 0, 99));
  assert_eq!(
    host_conflicted(&mut e, &buf[..n], at),
    std::vec![live_handle],
    "both tiers full is still not a reason to stop adjudicating"
  );
}


/// THE COMPACT TIER'S SECOND PER-FAMILY COLLAPSE: an identity two generations
/// transmitted on DIFFERENT families must expire on EACH FAMILY'S OWN window.
///
/// The compact tier merges identities ACROSS generations — that is what makes it
/// cheaper than a row apiece — and the merge key is `(owner, rrtype, rdata)`,
/// which says nothing about WHEN or WHERE. Carrying one expiry beside a `[v4,
/// v6]` presence mask made the merge write the later generation's window onto
/// the earlier generation's family: retain an identity from an IPv4 generation,
/// then the same rdata from a LATER IPv6 one, and the row read "both families,
/// the later expiry". After the IPv4 generation's own window closed, an IPv4
/// peer asserting that rdata was still disowned as our own echo — suppressing a
/// genuine RFC 6762 §8.1 or §9 conflict against a successor holding different
/// rdata, which is the terminal outcome this screen exists to prevent from the
/// other side.
///
/// The exact tier never agreed: it keeps the two generations in separate rows,
/// each living to its own expiry. Two tiers answering the same question must not
/// disagree about it.
#[test]
fn a_merged_compact_identity_expires_on_each_familys_own_window() {
  let mut e = build_endpoint();
  let base = StdInstant::now();
  let window = EndpointConfig::new().relinquished_retention();
  let gap = core::time::Duration::from_secs(2);
  let shared_addr = Ipv4Addr::new(192, 168, 1, 5);
  let host = Name::try_from_str("shared-host.local.").unwrap();

  // Fill the EXACT tier, so the two generations below land in the compact one —
  // the only tier that merges across generations at all.
  for i in 0..super::super::relinquished::MAX_RELINQUISHED_RRSETS {
    retain_generation(
      &mut e,
      i,
      Ipv4Addr::new(10, 1, (i >> 8) as u8, i as u8),
      base,
    );
  }
  assert_eq!(
    e.relinquished.len(),
    super::super::relinquished::MAX_RELINQUISHED_RRSETS,
    "the exact tier must be full, or nothing spills"
  );

  // Generation 1 reached IPv4 ALONE at `base`; generation 2 reached IPv6 ALONE
  // `gap` later. Both put the same address under the same host name, so the two
  // decompose to ONE identity and the compact tier merges them.
  retain_address_generation(
    &mut e,
    "G1._ipp._tcp.local.",
    &host,
    shared_addr,
    crate::transmit::Family::V4,
    base,
  );
  retain_address_generation(
    &mut e,
    "G2._ipp._tcp.local.",
    &host,
    shared_addr,
    crate::transmit::Family::V6,
    base + gap,
  );
  assert_eq!(
    e.relinquished_identities.len(),
    1,
    "the two generations assert ONE identity — the merge is the case under test"
  );

  // A successor takes the vacated host name with an address of its own, so the
  // predecessors' address is rdata this route does not hold: every arrival below
  // is a §9 conflict unless the screen disowns it.
  let mut successor = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Successor._ipp._tcp.local.").unwrap(),
    host.clone(),
    9999,
    120,
  );
  successor.add_a(Ipv4Addr::new(10, 0, 0, 7));
  let successor_handle = e
    .try_register_service(ServiceSpec::new(successor), base)
    .unwrap();

  // AFTER the IPv4 generation's window and BEFORE the IPv6 generation's.
  let between = base + window + gap / 2;
  let mut buf = [0u8; 512];
  let n = build_host_a_response(&mut buf, &host, shared_addr);
  assert_eq!(
    host_conflicted_from(&mut e, &buf[..n], between, "192.168.1.99:5353"),
    std::vec![successor_handle],
    "the IPv4 generation's window has CLOSED, so an IPv4 peer asserting that \
     rdata is a genuine conflict — inheriting the later IPv6 generation's \
     expiry silently suppresses it"
  );
  assert!(
    host_conflicted_from(&mut e, &buf[..n], between, "[fe80::99]:5353").is_empty(),
    "and the IPv6 generation's own window is still open, so this is a per-family \
     narrowing rather than a shortening of both"
  );

  // The row survives its IPv4 half lapsing: a sweep that dropped it would close
  // the IPv6 window early, which is the same collapse pointing the other way.
  e.handle_timeout(between).unwrap();
  assert_eq!(
    e.relinquished_identities.len(),
    1,
    "an identity live on ONE family is still an obligation owed on that family"
  );
  let both_lapsed = base + gap + window + core::time::Duration::from_millis(1);
  assert_eq!(
    host_conflicted_from(&mut e, &buf[..n], both_lapsed, "[fe80::99]:5353"),
    std::vec![successor_handle],
    "and the IPv6 half lapses on its own window too"
  );
  e.handle_timeout(both_lapsed).unwrap();
  assert!(
    e.relinquished_identities.is_empty(),
    "with both halves lapsed the sweep reclaims the row"
  );
}


/// RAPID SAME-OWNER REUSE: `R1 → R2 → R3` at ONE instance/host pair.
///
/// The list used to be keyed by owner pair, so relinquishing a second rdata
/// generation for the same names OVERWROTE the first — even with the first's
/// window nowhere near elapsed. A delayed `R1` echo then adjudicated against
/// `R3` and recreated the terminal conflict this whole design exists to
/// prevent. Each generation now lives to its own expiry.
#[test]
fn every_relinquished_generation_of_one_owner_pair_screens_to_its_own_expiry() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();

  // Three generations of ONE owner pair, differing only in SRV rdata, each
  // relinquished a moment after the last.
  let emitted = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  for (i, port) in [631u16, 632, 633].into_iter().enumerate() {
    let recs = ServiceRecords::new(
      Name::try_from_str("_ipp._tcp.local.").unwrap(),
      instance.clone(),
      host.clone(),
      port,
      120,
    );
    e.retain_relinquished(
      recs,
      on_both(
        emitted.clone(),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
      now + core::time::Duration::from_millis(i as u64),
    );
  }
  assert_eq!(
    e.relinquished.len(),
    3,
    "three distinct generations, three rows"
  );

  // A successor takes the name with a fourth rdata.
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    host.clone(),
    9999,
    120,
  );
  let b_handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  let mut buf = [0u8; 512];
  for port in [631u16, 632, 633] {
    let n = build_instance_srv_response(&mut buf, &instance, port, &host);
    assert_eq!(
      probe_disowned(&mut e, &buf[..n], now),
      std::vec![b_handle],
      "generation {port}'s own echo must not RENAME the successor while ITS \
       window is still open — it is labelled, so §8.2 defers and re-probes"
    );
  }
  // Still not a blanket suppression of the name.
  let n = build_instance_srv_response(&mut buf, &instance, 1234, &host);
  assert_eq!(
    probe_unscreened(&mut e, &buf[..n], now),
    std::vec![b_handle],
    "rdata no generation ever carried is a real conflict"
  );
}


/// An IDENTICAL generation relinquished twice is ONE row whose window takes the
/// LATER expiry — the merge that is safe, because the identity set is the same
/// one and the new window covers whatever the old still had to.
#[test]
fn an_identical_relinquished_generation_merges_by_extending_its_window() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let emitted = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    host.clone(),
    631,
    120,
  );
  let later = now + core::time::Duration::from_secs(1);
  e.retain_relinquished(
    recs.clone(),
    on_both(
      emitted.clone(),
      std::vec::Vec::new(),
      std::vec::Vec::new(),
    ),
    now,
  );
  e.retain_relinquished(
    recs,
    on_both(
      emitted,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
    ),
    later,
  );
  assert_eq!(e.relinquished.len(), 1, "the same generation is one row");
  assert_eq!(
    e.relinquished.first().map(|r| r.expires_at),
    later.checked_add(EndpointConfig::new().relinquished_retention()),
    "and it screens to the LATER of the two windows"
  );
}

