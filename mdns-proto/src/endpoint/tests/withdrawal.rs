use super::*;

/// the passive cache must compare records by their
/// CANONICAL case-folded rdata, so a TTL=0 goodbye whose PTR target differs
/// from the insert in BOTH compression and case still removes the cached
/// entry. Insert: target "inst" compressed (back-pointer), lowercase.
/// Goodbye: target "INST.SVC.LOCAL." inline + uppercase. Before the fixes the
/// raw bytes differed (compression and/or case) and the goodbye left a stale
/// entry until TTL expiry.
#[test]
fn cache_goodbye_matches_differently_encoded_and_cased_ptr() {
  use crate::wire::{ResourceClass, ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let local_ip: core::net::IpAddr = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let owner = Name::try_from_str("svc.local.").unwrap();

  // QR=1 response header, AN=1; owner "svc.local." parked at offset 12.
  let header_an1 = [0u8, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
  let owner_wire = [3u8, b's', b'v', b'c', 5, b'l', b'o', b'c', b'a', b'l', 0];

  // Insert: PTR with a COMPRESSED, lowercase target ("inst" + ptr→offset 12).
  let mut insert = std::vec::Vec::new();
  insert.extend_from_slice(&header_an1);
  insert.extend_from_slice(&owner_wire);
  insert.extend_from_slice(&12u16.to_be_bytes()); // TYPE PTR
  insert.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  insert.extend_from_slice(&120u32.to_be_bytes()); // positive TTL
  insert.extend_from_slice(&7u16.to_be_bytes()); // RDLENGTH
  insert.extend_from_slice(&[4, b'i', b'n', b's', b't', 0xC0, 0x0C]);
  let _ = e.handle(
    now,
    Received::new(src, &insert, Provenance::Unknown).with_local_ip(local_ip),
  ).unwrap();
  assert!(
    e.cache
      .contains(&owner, ResourceType::Ptr, ResourceClass::In),
    "compressed-target PTR response must populate the cache"
  );

  // Goodbye: same logical PTR, TTL=0, target written INLINE and UPPERCASE.
  let mut goodbye = std::vec::Vec::new();
  goodbye.extend_from_slice(&header_an1);
  goodbye.extend_from_slice(&owner_wire);
  goodbye.extend_from_slice(&12u16.to_be_bytes()); // TYPE PTR
  goodbye.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  goodbye.extend_from_slice(&0u32.to_be_bytes()); // TTL=0 goodbye
  goodbye.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
  goodbye.extend_from_slice(&[
    4, b'I', b'N', b'S', b'T', 3, b'S', b'V', b'C', 5, b'L', b'O', b'C', b'A', b'L', 0,
  ]);
  let _ = e.handle(
    now,
    Received::new(src, &goodbye, Provenance::Unknown).with_local_ip(local_ip),
  ).unwrap();
  // a TTL=0 goodbye does NOT delete immediately — it clamps the
  // matched entry to a 1-second rescue window. The MATCH (canonicalization
  // worked across compression + case) is proven by the entry expiring after
  // that 1s: a goodbye that failed to match would leave the original 120s
  // TTL, so the entry would survive the sweep below.
  let after_rescue = now + core::time::Duration::from_secs(2);
  e.cache.sweep_expired(after_rescue);
  assert!(
    !e.cache
      .contains(&owner, ResourceType::Ptr, ResourceClass::In),
    "a differently-encoded/-cased TTL=0 goodbye must match and expire the cached PTR within the §10.1 rescue window"
  );
}


// ── TTL=0 goodbye records are not collected ──────────────────

/// RFC 6762 §10.1: a record with TTL=0 is a goodbye / deletion
/// signal.  Active queries must NOT collect such records as live
/// answers — under `max_answers` pressure a goodbye could even
/// evict a real prior answer via FIFO.
#[test]
fn query_ignores_ttl_zero_goodbye_records() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qn = Name::try_from_str("printer.local.").unwrap();
  let spec = QuerySpec::new(qn.clone(), ResourceType::A);
  let h = e.try_start_query(spec, now).unwrap();

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // First feed a normal answer (TTL=120) — must land.
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&qn, 120, Ipv4Addr::new(10, 0, 0, 7), false)
      .unwrap();
    let n = b.finish().unwrap();
    let _ = e
      .handle(now, Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
      .unwrap()
      .count();
  }
  assert_eq!(
    e.collected_answers(h).count(),
    1,
    "live (TTL=120) answer must be collected"
  );

  // Now feed a TTL=0 record for the same name — goodbye signal.
  // Must NOT land in collected_answers AND must NOT evict the prior.
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    // TTL=0 is the deletion marker.
    b.push_a_answer(&qn, 0, Ipv4Addr::new(10, 0, 0, 99), false)
      .unwrap();
    let n = b.finish().unwrap();
    let _ = e
      .handle(now, Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
      .unwrap()
      .count();
  }

  let answers: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers.len(),
    1,
    "TTL=0 goodbye record must NOT be collected; \
       prior live answer must remain intact.  Got: {answers:?}"
  );
  e.cancel_query(h).unwrap();
}


// `cancel_query` on an unknown handle returns
// `CancelQueryError::QueryNotFound`; covered alongside the basic
// removal path in `cancel_query_removes_route` above.

// ── begin_withdrawal ─────────────────────────────────────────────────

/// `begin_withdrawal` must leave `services_active` unchanged (it is
/// decremented later) and keep the route in `self.services` so
/// that a same-name re-registration is still rejected.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn begin_withdrawal_holds_the_name_and_keeps_services_active() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();

  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let recs = ServiceRecords::new(st, inst.clone(), host, 631, 120);
  let handle = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  let before = ep.stats().services_active;

  ep.unregister_service(handle, now);

  // services_active must NOT have changed.
  assert_eq!(
    ep.stats().services_active,
    before,
    "beginning a withdrawal must not decrement services_active"
  );

  // The route is still present — same-name re-registration is rejected.
  let st2 = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst2 = inst; // same name
  let host2 = Name::try_from_str("printer-host.local.").unwrap();
  let recs2 = ServiceRecords::new(st2, inst2, host2, 631, 120);
  let result = ep.try_register_service(
    ServiceSpec::new(recs2),
    now,
  );
  assert!(
    matches!(result, Err(RegisterServiceError::NameAlreadyRegistered(_))),
    "same-name re-registration must be rejected while withdrawal route is held"
  );
}


/// `begin_withdrawal` with an unknown handle is a silent no-op.
#[test]
fn begin_withdrawal_unknown_handle_is_noop() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  // Build a dummy snapshot via a temporary service.
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Ghost._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("ghost-host.local.").unwrap();
  let recs = ServiceRecords::new(st, inst, host, 631, 120);
  let _ = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  // Use a handle that was never registered.
  let bogus = ServiceHandle::from_raw(0xDEAD);
  ep.unregister_service(bogus, now); // must not panic
}


/// `poll_withdrawal_transmit` encodes the snapshot's TTL=0 goodbye and RETAINS
/// a host address that a live same-host sibling still ADVERTISES, while
/// withdrawing the withdrawing service's unique address (sibling retention is
/// computed fresh from the route table's CONFIRMED-ADVERTISED set).
#[test]
fn poll_withdrawal_emits_ttl0_and_retains_sibling_host_addr() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let shared = Ipv4Addr::new(192, 168, 1, 5);
  let unique = Ipv4Addr::new(192, 168, 1, 6);
  let host = Name::try_from_str("h.local.").unwrap();

  // Service A (host h) advertises BOTH the shared and the unique address, plus
  // a `_printer` subtype (RFC 6763 §7.1) so the withdrawal must also retract
  // the subtype PTR at TTL 0.
  let mut recs_a = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(shared);
  recs_a.add_a(unique);
  recs_a.add_subtype("_printer").unwrap();
  let sub = Name::try_from_str("_printer._sub._ipp._tcp.local.").unwrap();
  let a_handle = ep
    .try_register_service(
      ServiceSpec::new(recs_a.clone()),
      now,
    )
    .unwrap();

  // Service B (SAME host h) advertises ONLY the shared address.
  let mut recs_b = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("B._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  // The CONFIGURED sets must agree across services sharing a host name — see
  // `Endpoint::host_addresses_disagree`. What separates A from B here is what
  // each has ADVERTISED, which is exactly what retention keys on.
  recs_b.add_a(shared);
  recs_b.add_a(unique);
  let b_handle = ep
    .try_register_service(
      ServiceSpec::new(recs_b),
      now,
    )
    .unwrap();
  // B has CONFIRMED-ADVERTISED only the shared address (its announce was
  // delivered), so the route's advertised set is non-empty — otherwise
  // retention would honour nothing and A would (wrongly) withdraw the shared
  // address.
  ep.note_service_announced_for_test(b_handle, true, &[shared], &[]);

  // A's withdrawal snapshot: owns PTR/SRV/TXT, the subtype PTR, and both host
  // A addresses.
  let snap = crate::service::WithdrawalSnapshot::announced(
    recs_a,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        true,
        false,
      ),
      std::vec![shared, unique],
      std::vec::Vec::new(),
    ),
  );
  ep.begin_withdrawal(a_handle, snap, now);

  let mut buf = std::vec![0u8; 4096];
  let round = ep
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("a due withdrawal must produce a datagram");
  let (len, got) = (round.len(), round.token());
  assert_eq!(
    Some(got),
    ep.route_withdrawal_token(a_handle),
    "the route-attached item for the withdrawing handle is the one emitted"
  );

  let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
  let mut saw_instance = false;
  let mut saw_subtype = false;
  let mut withdrawn_v4: std::vec::Vec<Ipv4Addr> = std::vec::Vec::new();
  for rec in reader.answers() {
    assert_eq!(rec.ttl(), 0, "every goodbye record must carry TTL 0");
    match rec.rtype() {
      crate::wire::ResourceType::A => {
        let d = rec.rdata();
        assert_eq!(d.len(), 4, "A rdata is 4 bytes");
        withdrawn_v4.push(Ipv4Addr::new(d[0], d[1], d[2], d[3]));
      }
      crate::wire::ResourceType::Ptr => {
        if names_match(&sub, &rec.name()) {
          saw_subtype = true;
        } else {
          saw_instance = true;
        }
      }
      crate::wire::ResourceType::Srv | crate::wire::ResourceType::Txt => saw_instance = true,
      _ => {}
    }
  }
  assert!(
    saw_instance,
    "instance records (PTR/SRV/TXT) must be withdrawn at TTL 0"
  );
  assert!(saw_subtype, "the subtype PTR must be withdrawn at TTL 0");
  assert!(
    withdrawn_v4.contains(&unique),
    "A's unique address must be withdrawn"
  );
  assert!(
    !withdrawn_v4.contains(&shared),
    "the sibling-shared address must be RETAINED (not withdrawn)"
  );
}


/// Regression: a withdrawing service MUST withdraw a host
/// address when the only same-host sibling holding it CONFIGURED but NEVER
/// ADVERTISED it. The old scan keyed on configured `a_addrs`, so the real
/// owner wrongly RETAINED the address and left stale records in peer caches.
#[test]
fn withdrawal_withdraws_addr_when_sibling_never_advertised() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("h.local.").unwrap();
  let shared = Ipv4Addr::new(192, 168, 1, 5);
  let unique = Ipv4Addr::new(192, 168, 1, 6);

  // A advertises BOTH .5 and .6 (confirmed announce mirrored in).
  let a = register_host_service(
    &mut ep,
    "A._ipp._tcp.local.",
    &host,
    &[shared, unique],
    Some(&[shared, unique]),
  );
  // B shares the host name, so it is CONFIGURED with the same set A is — but it
  // has NEVER announced, so its advertised set is EMPTY.
  let _b = register_host_service(
    &mut ep,
    "B._ipp._tcp.local.",
    &host,
    &[shared, unique],
    None,
  );

  ep.begin_withdrawal(
    a,
    host_a_snapshot(&host, "A._ipp._tcp.local.", &[shared, unique]),
    now,
  );

  let (withdrawn, token) = poll_withdrawn_v4(&mut ep, now);
  assert_eq!(
    token,
    ep.route_withdrawal_token(a).unwrap(),
    "the datagram is A's route-attached withdrawal item"
  );
  assert!(
    withdrawn.contains(&shared),
    "shared addr must be WITHDRAWN: no LIVE sibling actually advertised it"
  );
  assert!(
    withdrawn.contains(&unique),
    "A's unique addr must be withdrawn"
  );
}


/// A host address a LIVE same-host sibling has actually ADVERTISED is RETAINED
/// (not withdrawn) by the withdrawing service, while its unique address is
/// withdrawn. This is the correct-retention counterpart of the regression.
#[test]
fn withdrawal_retains_addr_advertised_by_live_sibling() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("h.local.").unwrap();
  let shared = Ipv4Addr::new(192, 168, 1, 5);
  let unique = Ipv4Addr::new(192, 168, 1, 6);

  // Both are CONFIGURED with .5 + .6 (a shared host name requires that), but A
  // has advertised both and B (LIVE) has advertised only .5.
  let a = register_host_service(
    &mut ep,
    "A._ipp._tcp.local.",
    &host,
    &[shared, unique],
    Some(&[shared, unique]),
  );
  let _b = register_host_service(
    &mut ep,
    "B._ipp._tcp.local.",
    &host,
    &[shared, unique],
    Some(&[shared]),
  );

  // Only A withdraws; B stays live (not withdrawing).
  ep.begin_withdrawal(
    a,
    host_a_snapshot(&host, "A._ipp._tcp.local.", &[shared, unique]),
    now,
  );

  let (withdrawn, token) = poll_withdrawn_v4(&mut ep, now);
  assert_eq!(
    token,
    ep.route_withdrawal_token(a).unwrap(),
    "the datagram is A's route-attached withdrawal item"
  );
  assert!(
    !withdrawn.contains(&shared),
    "shared addr must be RETAINED: live sibling B still advertises it"
  );
  assert!(
    withdrawn.contains(&unique),
    "A's unique addr must be withdrawn"
  );
}


/// Regression: two same-host services withdrawing TOGETHER must
/// EACH withdraw the shared address. The old scan did not exclude withdrawing
/// siblings, so each retained the other's leaving address and neither emitted
/// the TTL=0 A — leaving the record stale in peer caches until its TTL.
#[test]
fn simultaneous_same_host_withdrawals_each_withdraw_shared_addr() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("h.local.").unwrap();
  let shared = Ipv4Addr::new(192, 168, 1, 5);

  // Both A and B advertised the shared address (confirmed announces mirrored).
  let a = register_host_service(
    &mut ep,
    "A._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );
  let b = register_host_service(
    &mut ep,
    "B._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );

  // BOTH withdraw — each marks its route `withdrawing`, so each is excluded
  // from the other's retention scan.
  ep.begin_withdrawal(
    a,
    host_a_snapshot(&host, "A._ipp._tcp.local.", &[shared]),
    now,
  );
  ep.begin_withdrawal(
    b,
    host_a_snapshot(&host, "B._ipp._tcp.local.", &[shared]),
    now,
  );

  // Each one's next due round must WITHDRAW the shared address. Confirm the
  // round so the second poll advances to the other withdrawer's item.
  let (withdrawn_1, tok1) = poll_withdrawn_v4(&mut ep, now);
  assert!(
    withdrawn_1.contains(&shared),
    "first withdrawer ({tok1:?}) must withdraw the shared addr (sibling is also leaving)"
  );
  ep.note_withdrawal_sends(
    tok1,
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Sent,
  );

  let (withdrawn_2, tok2) = poll_withdrawn_v4(&mut ep, now);
  assert_ne!(
    tok1, tok2,
    "the second poll must advance to the OTHER withdrawer's item"
  );
  assert!(
    withdrawn_2.contains(&shared),
    "second withdrawer ({tok2:?}) must ALSO withdraw the shared addr"
  );
}


/// `note_withdrawal_result` spends a resend round per family that `Sent`; a
/// round where neither family sent (both `Retry`) re-arms at the short backoff
/// WITHOUT spending either family's budget.
#[test]
fn note_withdrawal_delivered_spends_failed_rearms() {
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
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
    .unwrap();
  // A NON-empty snapshot (owns PTR/SRV/TXT) so the resend budget is non-zero
  // and the spend/backoff schedule is actually exercised.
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
  let token = ep.route_withdrawal_token(h).unwrap();

  // A round where NEITHER family sent (both Retry) spends nothing and re-arms at
  // the short backoff.
  ep.note_withdrawal_sends(
    token,
    now,
    super::super::WithdrawalSend::Retry,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "a no-send round must not spend either family's resend budget"
  );
  let backoff_at = ep.route_withdrawal_next_at(h).unwrap();
  assert_eq!(
    backoff_at,
    now
      .checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
      .unwrap()
  );
  assert!(
    backoff_at
      < now
        .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
        .unwrap(),
    "a no-send round must NOT delay a full interval"
  );

  // A dual-stack delivered round spends exactly one PER family and re-arms at
  // the full interval (progress made).
  ep.note_withdrawal_sends(
    token,
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Sent,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS - 1, super::super::WITHDRAWAL_SENDS - 1]),
    "a dual-stack delivered round spends exactly one per family"
  );
  assert_eq!(
    ep.route_withdrawal_next_at(h).unwrap(),
    now
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap()
  );

  // A mixed round (v4 Sent, v6 Retry) spends only v4 and STILL counts as
  // progress (>= 1 Sent), so it re-arms at the full interval.
  ep.note_route_withdrawal_result(
    h,
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS - 2, super::super::WITHDRAWAL_SENDS - 1]),
    "a v4-only round spends only v4's budget; v6 keeps its debt"
  );
  assert_eq!(
    ep.route_withdrawal_next_at(h).unwrap(),
    now
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap(),
    "a round with >= 1 Sent re-arms at the full interval"
  );
}


/// Every [`super::super::WithdrawalSend`] variant has a canonical lowercase slug (and
/// `Display` renders it), per the workspace unit-only-enum convention.
#[test]
fn withdrawal_send_as_str_slug_for_every_variant() {
  assert_eq!(super::super::WithdrawalSend::Sent.as_str(), "sent");
  assert_eq!(super::super::WithdrawalSend::Retry.as_str(), "retry");
  assert_eq!(super::super::WithdrawalSend::WriteOff.as_str(), "write_off");
  assert_eq!(
    std::format!("{}", super::super::WithdrawalSend::WriteOff),
    "write_off"
  );
}


/// regression: a withdrawal is NOT freed until EVERY reachable
/// family has sent the goodbye. Pump WITHDRAWAL_SENDS rounds with `v4 = Sent,
/// v6 = Retry`: v4's debt drains to 0 but v6 still owes, so the withdrawal is
/// held (route still reserved, name still rejected) and does NOT complete. Only
/// once v6 also sends its full budget does it complete and free the name — so a
/// v6 that recovers before the 2 s ceiling still withdraws its records.
#[test]
fn withdrawal_not_freed_until_every_family_sent() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
    .unwrap();
  // Owns instance records (PTR/SRV/TXT), so the withdrawal has a real goodbye.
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
  let token = ep.route_withdrawal_token(h).unwrap();

  // v4 sends every round, v6 is transiently busy (Retry) every round: v4's debt
  // drains, v6's is untouched.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "v4 fully sent but v6 (busy) still owes its whole budget"
  );

  // A drain WELL within the 2 s ceiling must NOT free it: v6 has peers that never
  // got the TTL=0 goodbye.
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.is_empty(),
    "a withdrawal whose v6 family still owes must NOT be freed before the ceiling"
  );
  // The name is still held (route present for the guard).
  let dup = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    matches!(
      ep.try_register_service(
        ServiceSpec::new(dup),
        now,
      ),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "the name must stay held while v6's goodbye debt is unpaid"
  );

  // Now v6 recovers and sends its whole budget (v4 already at 0 → reported Sent
  // is a no-op there). owed reaches [0, 0] → it completes and frees the name.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, 0]),
    "once v6 sends its budget every family's debt is cleared"
  );
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.contains(&h),
    "the withdrawal completes once every family has withdrawn its records"
  );
  // The name is now re-registerable.
  let recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    ep.try_register_service(
      ServiceSpec::new(recs2),
      now,
    )
    .is_ok(),
    "the withdrawn name is re-registerable once all families have sent"
  );
}


/// The round a driver is handed NAMES the families it is for.
///
/// An item stays selectable while EITHER family owes, so once v4 has paid its
/// whole §10.1 budget and v6 is still failing, every further round exists for v6
/// alone. `WithdrawalTransmit::debt` is the only thing that says so; without it a
/// driver can do nothing but fan to both, retracting on v4 records no v4 peer
/// still holds — at the 20 ms retry cadence, since a redundant `Sent` is
/// correctly not progress.
///
/// Also pins what a driver reports for the family it withheld on that basis:
/// `Retry` alone leaves both the debt and the schedule exactly as a family that
/// was never offered the round should leave them.
#[test]
fn a_withdrawal_round_names_the_families_that_still_owe() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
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

  let mut buf = std::vec![0u8; 4096];
  let mut t = now;
  let first = ep
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("a freshly begun withdrawal is due at once");
  assert!(
    first.debt().v4_owed() && first.debt().v6_owed(),
    "a withdrawal that has paid nothing owes on both families"
  );

  // v4 pays its whole budget while v6 stays busy. Each round makes real progress
  // (v4 still owed), so the schedule re-arms at the §10.1 interval.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    let round = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("v4 still owes, so a round is due");
    ep.note_withdrawal_sends(
      round.token(),
      t,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
    t = t.checked_add_duration(super::super::WITHDRAWAL_INTERVAL).unwrap();
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "v4 has paid its whole budget; v6 has paid nothing"
  );

  let round = ep
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v6 still owes, so the item is still selectable");
  assert!(
    !round.debt().v4_owed(),
    "v4 has paid every round it owed, so this datagram is not for it — another \
     copy on v4's wire retracts records no v4 peer still holds"
  );
  assert!(
    round.debt().v6_owed(),
    "v6 is the family this round exists for"
  );

  // v6 finally carries it; v4 is reported as the family the driver withheld.
  ep.note_withdrawal_sends(
    round.token(),
    t,
    super::super::WithdrawalSend::Retry,
    super::super::WithdrawalSend::Sent,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS - 1]),
    "a withheld family's `Retry` moves no debt, and v6's `Sent` spends exactly \
     one of its own rounds"
  );
  assert_eq!(
    ep.route_withdrawal_next_at(h).unwrap(),
    t.checked_add_duration(super::super::WITHDRAWAL_INTERVAL).unwrap(),
    "v6 made real progress, so the item re-arms at the §10.1 interval"
  );

  // The round that produced the storm: v6 fails too, so nothing is spent and the
  // item re-arms on the short backoff — which is exactly the cadence a redundant
  // v4 datagram would then have been emitted at.
  t = t.checked_add_duration(super::super::WITHDRAWAL_INTERVAL).unwrap();
  let round = ep
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v6 still owes");
  assert!(
    !round.debt().v4_owed() && round.debt().v6_owed(),
    "the debt still names v6 alone"
  );
  ep.note_withdrawal_sends(
    round.token(),
    t,
    super::super::WithdrawalSend::Retry,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS - 1]),
    "a round no family carried spends nothing"
  );
  assert_eq!(
    ep.route_withdrawal_next_at(h).unwrap(),
    t.checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
      .unwrap(),
    "no progress, so the item re-arms on the short backoff for v6's sake"
  );
}


/// a family reported `WriteOff` (no socket / permanent error) has its debt
/// zeroed, so the withdrawal can complete via the OTHER family alone — a down
/// family has no reachable peers to withdraw from, so it must not pin the name.
#[test]
fn withdrawal_writeoff_family_completes() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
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
  let token = ep.route_withdrawal_token(h).unwrap();

  // v6 has no socket (WriteOff zeroes its debt immediately); v4 still owes its
  // full budget after one Sent.
  ep.note_withdrawal_sends(
    token,
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::WriteOff,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS - 1, 0]),
    "WriteOff zeroes v6's debt; v4 spent exactly one"
  );

  // v4 sends out its remaining budget; v6 stays written off.
  for _ in 0..(super::super::WITHDRAWAL_SENDS - 1) {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::WriteOff,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, 0]),
    "v4 fully sent + v6 written off → every family's debt cleared"
  );
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.contains(&h),
    "the withdrawal completes via v4 alone once v6 is written off"
  );
}


/// regression: an already-PAID family's redundant `Sent`
/// must NOT count as withdrawal progress. Drivers fan every round to BOTH
/// families, so once v4's debt is 0 it keeps reporting `Sent`; if that counted
/// as progress the schedule would re-arm at the FULL interval and starve a
/// still-busy v6 of its short-backoff retry (risking a missed last-interval v6
/// recovery before the ceiling). Drive v4 to `owed == 0` while v6 stays busy,
/// then a `v4 = Sent (paid), v6 = Retry` round must re-arm at
/// `WITHDRAWAL_RETRY_BACKOFF`, NOT the full interval. A subsequent `v6 = Sent`
/// then decrements v6 and (with v4 already 0) completes the withdrawal.
#[test]
fn withdrawal_retries_owed_family_at_backoff_when_other_is_paid() {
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
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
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
  let token = ep.route_withdrawal_token(h).unwrap();

  // Drain v4's whole budget while v6 is transiently busy (Retry): v4 → 0, v6
  // keeps its full debt. Each of these rounds DID make real progress on v4
  // (its owed was > 0), so they legitimately re-arm at the full interval.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "v4 fully paid; v6 (busy) still owes its whole budget"
  );

  // The crux: v4 is already paid (owed 0) but the driver still fans the round to
  // it, so it reports `Sent` again; v6 is still busy (`Retry`). NO family made
  // real progress this round — the paid v4 `Sent` is redundant — so the schedule
  // must re-arm at the SHORT backoff to retry the still-owed v6 soon, NOT wait a
  // full interval (which could miss a late v6 recovery before the 2 s ceiling).
  ep.note_withdrawal_sends(
    token,
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "a redundant `Sent` on the already-paid v4 must not change any debt"
  );
  let backoff_at = ep.route_withdrawal_next_at(h).unwrap();
  assert_eq!(
    backoff_at,
    now
      .checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
      .unwrap(),
    "an already-paid family's `Sent` is not progress: re-arm at the short backoff"
  );
  assert!(
    backoff_at
      < now
        .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
        .unwrap(),
    "the still-owed v6 must be retried at the short backoff, not a full interval"
  );

  // v6 now recovers: its `Sent` IS real progress (its owed was > 0), so it
  // decrements and — v4 already 0 — owed reaches [0, 0] once v6 drains.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, 0]),
    "v6 draining its budget clears every family's debt"
  );
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.contains(&h),
    "the withdrawal completes once the previously-owed v6 has sent its budget"
  );
}


/// regression: an encode-failing withdrawal must NOT
/// head-of-line block a sibling. Two due withdrawals share one `scratch`: A
/// (first in the vec) owns a goodbye too large for the buffer (many host A
/// records) so `write_goodbye` errors; B owns a minimal goodbye that fits. A
/// single `poll_withdrawal_transmit` must scan PAST the encode-failing A —
/// advancing A's `next_at` past `now` (budget intact) — and RETURN B's
/// datagram, not `None`.
#[test]
fn encode_failing_withdrawal_does_not_block_a_sibling() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();

  // A (registered FIRST → withdrawals index 0): owns PTR + a LARGE host A set so
  // its goodbye overflows the small shared scratch below.
  let inst_a = Name::try_from_str("A._ipp._tcp.local.").unwrap();
  let host_a = Name::try_from_str("ha.local.").unwrap();
  let recs_a = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst_a,
    host_a,
    631,
    120,
  );
  // The goodbye's size is driven by the snapshot's host_a (60 A records), which
  // `write_goodbye` emits from the iterator using the host name — no need to
  // register the addresses on the route.
  let big_a: std::vec::Vec<Ipv4Addr> = (0..60u8).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
  let a = ep
    .try_register_service(
      ServiceSpec::new(recs_a.clone()),
      now,
    )
    .unwrap();
  let snap_a = crate::service::WithdrawalSnapshot::announced(
    recs_a,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        false,
        false,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      big_a,
      std::vec::Vec::new(),
    ),
  );

  // B (registered after A): owns only a single PTR — a minimal goodbye that
  // fits the small scratch.
  let inst_b = Name::try_from_str("B._ipp._tcp.local.").unwrap();
  let recs_b = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst_b,
    Name::try_from_str("hb.local.").unwrap(),
    632,
    120,
  );
  let b = ep
    .try_register_service(
      ServiceSpec::new(recs_b.clone()),
      now,
    )
    .unwrap();
  let snap_b = crate::service::WithdrawalSnapshot::announced(
    recs_b,
    on_both(
      crate::service::EmittedRecords::new(
        true,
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

  ep.begin_withdrawal(a, snap_a, now);
  ep.begin_withdrawal(b, snap_b, now);

  // A scratch big enough for B's single-PTR goodbye but far too small for A's
  // 60-address goodbye. A single pump must scan past the encode-failing A and
  // return B's datagram.
  let mut scratch = std::vec![0u8; 128];
  let got = ep.poll_withdrawal_transmit(now, &mut scratch);
  let got_handle = got
    .expect("the pump must scan past the encode-failing A and return B's goodbye")
    .token();
  assert_eq!(
    Some(got_handle),
    ep.route_withdrawal_token(b),
    "B (encodable) is returned; A (encode-failing) did not head-of-line block"
  );

  // A was advanced past `now` (no longer first-due at this instant) with its
  // per-family budget intact — the 2 s ceiling remains its backstop.
  let a_next = ep.route_withdrawal_next_at(a).unwrap();
  assert!(
    a_next > now,
    "the encode-failing A must have its next_at pushed past now, not left due"
  );
  assert_eq!(
    a_next,
    now
      .checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
      .unwrap(),
    "A re-arms at the short backoff after an encode failure"
  );
  assert_eq!(
    ep.route_withdrawal_owed(a),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "an encode failure must NOT spend A's resend budget"
  );
}


/// Regression: a teardown DURING a still-draining §9 conflict-rename
/// goodbye must withdraw BOTH the OLD instance name AND the CURRENT
/// (re-announced) instance records + host addresses — emitted as TWO SEPARATE
/// single-name datagrams (the current part first, then the rename part), never
/// one combined message.
///
/// After a rename A→B the service clears its old instance ownership and
/// re-announces B, confirming B's PTR/SRV/TXT + host A/AAAA while A's rename
/// goodbye is still spaced out. If the service is retired in that window the
/// snapshot carries the CURRENT name B (records + owned + host addrs) PLUS the
/// rename's OLD name A (instance-only). Both must be retracted at TTL 0: B's
/// instance records + host A/AAAA in the current datagram, then A's instance
/// records (PTR/SRV under owner `A`, NO host — a rename never withdraws host
/// addrs) in the rename datagram. The earlier single combined encoder could
/// drop the rename when current ownership was empty, and could fail entirely
/// when the combined message exceeded the scratch buffer.
#[test]
fn teardown_during_rename_goodbye_withdraws_old_and_new_name() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("A._ipp._tcp.local.").unwrap();
  let new_name = Name::try_from_str("A-1._ipp._tcp.local.").unwrap();
  let host_v4 = Ipv4Addr::new(192, 168, 1, 7);
  let host_v6 = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

  // The CURRENT (re-announced) records under the renamed name B = `A-1`, owning
  // a full instance set + both host addresses.
  let mut recs_b = ServiceRecords::new(stype.clone(), new_name.clone(), host.clone(), 631, 120);
  recs_b.add_a(host_v4);
  recs_b.add_aaaa(host_v6);
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs_b.clone()),
      now,
    )
    .unwrap();

  // The OLD name A's still-in-flight rename goodbye (instance-only: PTR+SRV;
  // host addrs are intentionally absent — a rename never withdraws them).
  let old_records = ServiceRecords::new(stype, old_name.clone(), host.clone(), 631, 120);
  let old_owned = crate::service::EmittedRecords::new(
    true,
    true,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );

  // A teardown DURING a still-draining rename is now two SEPARATE calls, each
  // producing one independent item. The rename happened first, so its old-name
  // (A) goodbye was already enqueued as a DETACHED item; the teardown then
  // begins the route-attached (B) withdrawal from a current-only snapshot.
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  let snap = crate::service::WithdrawalSnapshot::announced(
    recs_b,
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
      std::vec![host_v4],
      std::vec![host_v6],
    ),
  );
  ep.begin_withdrawal(h, snap, now);

  // Both items owe a full per-family budget: the route item for B (it advertised
  // instance + host) and the detached item for A.
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "the route-attached current-name (B) item owes a full budget"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "the detached old-name (A) item owes a full budget independently"
  );

  let mut buf = std::vec![0u8; 4096];

  // Parse one goodbye datagram into (saw old-A SRV, saw new-B SRV, v4 addrs,
  // v6 addrs). SRV is owned by the INSTANCE name, so it disambiguates A vs B
  // directly (the instance PTR is owned by the shared service-type, so it
  // cannot).
  let parse = |bytes: &[u8]| {
    let reader = crate::wire::MessageReader::try_parse(bytes).unwrap();
    let mut saw_old = false;
    let mut saw_new = false;
    let mut v4: std::vec::Vec<Ipv4Addr> = std::vec::Vec::new();
    let mut v6: std::vec::Vec<std::net::Ipv6Addr> = std::vec::Vec::new();
    for rec in reader.answers() {
      assert_eq!(rec.ttl(), 0, "every goodbye record must carry TTL 0");
      match rec.rtype() {
        crate::wire::ResourceType::A => {
          let d = rec.rdata();
          assert_eq!(d.len(), 4, "A rdata is 4 bytes");
          v4.push(Ipv4Addr::new(d[0], d[1], d[2], d[3]));
        }
        crate::wire::ResourceType::Aaaa => {
          let d = rec.rdata();
          assert_eq!(d.len(), 16, "AAAA rdata is 16 bytes");
          let mut o = [0u8; 16];
          o.copy_from_slice(d);
          v6.push(std::net::Ipv6Addr::from(o));
        }
        crate::wire::ResourceType::Srv => {
          if names_match(&old_name, &rec.name()) {
            saw_old = true;
          } else if names_match(&new_name, &rec.name()) {
            saw_new = true;
          }
        }
        _ => {}
      }
    }
    (saw_old, saw_new, v4, v6)
  };

  // The two items are INDEPENDENT, each emitting its own single-name datagram —
  // never combined. Drive each by the token the poll returns and classify the
  // datagram by which name's SRV it carries. Both are due at `now`, so two polls
  // yield the two names in some order.
  let token_b = ep.route_withdrawal_token(h).expect("B's route token");
  let token_a_owed = ep.detached_withdrawal_owed_for(&old_name);
  assert!(token_a_owed.is_some(), "A's detached item exists");

  let mut saw_new_datagram = false;
  let mut saw_old_datagram = false;
  for _ in 0..2 {
    let round = ep
      .poll_withdrawal_transmit(now, &mut buf)
      .expect("each rename-window item is due at now and emits its own datagram");
    let (len, token) = (round.len(), round.token());
    let (saw_old, saw_new, withdrawn_v4, withdrawn_v6) = parse(buf.get(..len).unwrap());
    if saw_new {
      assert_eq!(token, token_b, "B's datagram round-trips B's route token");
      assert!(!saw_old, "B's datagram does NOT carry the old name A");
      assert!(
        withdrawn_v4.contains(&host_v4) && withdrawn_v6.contains(&host_v6),
        "the confirmed host A/AAAA addresses are withdrawn with B"
      );
      saw_new_datagram = true;
    } else {
      assert!(saw_old, "the other datagram carries the old name A");
      assert_ne!(
        token, token_b,
        "A's datagram is a DIFFERENT (detached) item"
      );
      assert!(
        withdrawn_v4.is_empty() && withdrawn_v6.is_empty(),
        "a rename (old-name) goodbye never withdraws host addresses"
      );
      saw_old_datagram = true;
    }
    // Confirm this round so the same item is not re-selected before the other.
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert!(
    saw_new_datagram && saw_old_datagram,
    "BOTH the current name B and the old name A are withdrawn, as separate datagrams"
  );

  // The two items are independent: spending B's first round did not touch A's
  // debt, and vice versa.
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS - 1, super::super::WITHDRAWAL_SENDS - 1]),
    "B's route item spent exactly one round of its own budget"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([super::super::WITHDRAWAL_SENDS - 1, super::super::WITHDRAWAL_SENDS - 1]),
    "A's detached item spent exactly one round of its own budget"
  );
}


/// a rename-COLLISION old-name goodbye (enqueued with holds_name =
/// true) must HOLD its instance name against fresh `try_register_service` reuse
/// until the goodbye completes — otherwise the empty route-attached current-name
/// withdrawal completes first and a quick re-register cancels the only TTL=0
/// retraction, leaving peers with stale PTR/SRV/TXT until TTL. Once the held
/// goodbye drains, the name is reusable.
#[test]
fn collision_old_name_holds_against_reregister_until_goodbye_completes() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let old_name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();

  // The DEAD service's old-name goodbye: instance records only (PTR+SRV+TXT), no
  // host (a rename never withdraws host addrs). Enqueued HELD (collision).
  let old_records = ServiceRecords::new(stype.clone(), old_name.clone(), host.clone(), 631, 120);
  let old_owned = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    true,
  );

  // While the held goodbye is in flight, a fresh registration of the old name is
  // REJECTED (retract-before-reuse), even though no live route holds it.
  let recs = ServiceRecords::new(stype.clone(), old_name.clone(), host.clone(), 631, 120);
  assert!(
    matches!(
      ep.try_register_service(
        ServiceSpec::new(recs),
        now
      ),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "a HELD collision old-name must block re-registration until its goodbye completes"
  );

  // Drive the held withdrawal to completion (confirm sends; the 2 s anti-pin
  // ceiling force-completes any remainder as time advances).
  let mut buf = std::vec![0u8; 4096];
  let mut out: std::vec::Vec<crate::ServiceHandle> = std::vec::Vec::new();
  let mut t = now;
  for _ in 0..20 {
    while let Some(round) = ep.poll_withdrawal_transmit(t, &mut buf) {
      ep.note_withdrawal_sends(
        round.token(),
        t,
        super::super::WithdrawalSend::Sent,
        super::super::WithdrawalSend::Sent,
      );
    }
    ep.drain_completed_withdrawals(t, &mut out);
    if ep.detached_withdrawal_owed_for(&old_name).is_none() {
      break;
    }
    t += std::time::Duration::from_millis(400);
  }
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "the held old-name goodbye must complete"
  );

  // Now the name is free: re-registration succeeds (retract-before-reuse done).
  let recs2 = ServiceRecords::new(stype, old_name, host, 631, 120);
  assert!(
    ep.try_register_service(
      ServiceSpec::new(recs2),
      now
    )
    .is_ok(),
    "once the held goodbye completes, the old name is reusable"
  );
}


/// Contrast to the collision hold: a SURVIVING rename's detached old name
/// (holds_name = false) stays RECLAIMABLE — a fresh registration of the vacated
/// name succeeds immediately (not blocked), and the goodbye is cancelled only when
/// the reclaiming service CONFIRMS it is advertising the name (cancel-on-announce,
/// — not at register time, which the reactor only async-commits across
/// its reply boundary). Until the announce the old goodbye keeps draining.
#[test]
fn surviving_rename_old_name_is_reclaimable_on_announce() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let old_name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();
  let old_records = ServiceRecords::new(stype.clone(), old_name.clone(), host.clone(), 631, 120);
  let old_owned = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "the detached goodbye is queued"
  );
  // A fresh registration of the vacated name SUCCEEDS immediately (not blocked)...
  let recs = ServiceRecords::new(stype, old_name.clone(), host, 631, 120);
  let handle = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .expect("a surviving rename's old name must be reclaimable, not blocked");
  // ...but registration alone must NOT cancel the goodbye — it keeps draining
  // until the reclaiming service confirms advertising the name.
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "registration must NOT cancel the reclaimable goodbye (it survives until announce)"
  );

  // The reclaiming service CONFIRMS advertising its name → cancel-on-announce.
  ep.note_service_announced_for_test(handle, true,
    &[Ipv4Addr::new(192, 168, 1, 10)],
    &[],
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "the reclaimable goodbye is cancelled when the new service announces the name"
  );
}


/// cancel-on-announce must NOT fire on a PROBE. `note_service_transmit_outcome`
/// is called after EVERY delivered service transmit (including probes); the
/// reclaim-cancel is gated on `Service::has_fully_announced`, which is set only
/// by a fully-delivered §8.3 announcement — never a probe — so a probe alone
/// cannot cancel a renamed-away old name's goodbye before the reclaiming service
/// has actually announced. A service with NO host addresses still reaches this
/// gate through its instance records, so the address args cannot serve as the
/// guard.
#[test]
fn probe_does_not_cancel_reclaimed_goodbye_only_a_confirmed_advertise_does() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let old_name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();

  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      ServiceRecords::new(stype.clone(), old_name.clone(), host.clone(), 631, 120),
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
    ),
    now,
    false,
  );
  let recs = ServiceRecords::new(stype, old_name.clone(), host, 631, 120);
  let handle = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  // A delivered PROBE reports fully_announced=false (no instance records
  // emitted yet) — and ALSO an address-less shape (empty address slices). The
  // goodbye MUST survive: if the reclaiming service drops/conflicts after probing
  // but before announcing, the old records still need retracting.
  ep.note_service_announced_for_test(handle, false, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "a probe (fully_announced=false) must NOT cancel the reclaimed goodbye"
  );

  // A CONFIRMED instance-advertise (fully_announced=true, still address-less)
  // cancels it.
  ep.note_service_announced_for_test(handle, true, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "a confirmed instance-advertise cancels the reclaimed goodbye (even address-less)"
  );
}


/// Commit 2: a §9 rename enqueues the OLD name's goodbye as an INDEPENDENT
/// DETACHED withdrawal item via [`Endpoint::enqueue_rename_withdrawal`] (the
/// handoff the driver takes from `Service::take_rename_goodbye_handoff`). The
/// item owns the old name, `poll_withdrawal_transmit` emits its TTL=0 instance
/// goodbye (no host addresses), and it drains independently — freeing no route
/// and reported to nobody on completion.
#[test]
fn rename_enqueues_a_detached_withdrawal_for_the_old_name() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let new_name = Name::try_from_str("Old-1._ipp._tcp.local.").unwrap();

  // A live service that has just renamed Old → Old-1 (registered under the new
  // name). The rename produced a handoff for the OLD name's instance goodbye.
  let recs = ServiceRecords::new(stype.clone(), new_name.clone(), host.clone(), 631, 120);
  let _h = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  // No detached item yet.
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "no detached item exists before the rename handoff is enqueued"
  );

  // The driver feeds the rename handoff (old name + instance-only ownership) to
  // the endpoint — modelling `take_rename_goodbye_handoff()` → enqueue.
  let old_records = ServiceRecords::new(stype, old_name.clone(), host, 631, 120);
  let old_owned = crate::service::EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );

  // A detached item now owns the OLD name with a full per-family budget.
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "the rename enqueues a detached item owning the old name with a full budget"
  );

  // It emits a TTL=0 instance goodbye for the OLD name (PTR/SRV/TXT), no host
  // addresses; the returned token is NOT a route token (it holds no route).
  let mut buf = std::vec![0u8; 4096];
  let round = ep
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("the detached old-name item is due and emits its goodbye");
  let (len, token) = (round.len(), round.token());
  let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
  let mut saw_old_srv = false;
  let mut saw_host_addr = false;
  for rec in reader.answers() {
    assert_eq!(rec.ttl(), 0, "every rename-goodbye record carries TTL 0");
    match rec.rtype() {
      crate::wire::ResourceType::Srv => {
        if names_match(&old_name, &rec.name()) {
          saw_old_srv = true;
        }
      }
      crate::wire::ResourceType::A | crate::wire::ResourceType::Aaaa => saw_host_addr = true,
      _ => {}
    }
  }
  assert!(
    saw_old_srv,
    "the detached goodbye withdraws the OLD instance's SRV at TTL 0"
  );
  assert!(
    !saw_host_addr,
    "a rename (old-name) goodbye never withdraws host A/AAAA"
  );

  // Drain BEFORE the item completes: it holds no route, so nothing is reported.
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.is_empty(),
    "a detached item reports no handle while still in flight"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "the detached item is still owed after one (unconfirmed-by-drain) round"
  );

  // Spend its budget by its own token; it completes and is removed silently.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([0, 0]),
    "the detached old-name budget is fully spent"
  );
  let mut done2: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done2);
  assert!(
    done2.is_empty(),
    "a completed detached item frees no route and reports to nobody"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "the completed detached item is removed"
  );

  // No-op guard: an empty-ownership handoff enqueues nothing.
  let empty_owned = crate::service::EmittedRecords::new(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  let empty_records = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Empty._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      empty_records,
      on_both(
        empty_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  assert!(
    ep.detached_withdrawal_owed_for(&Name::try_from_str("Empty._ipp._tcp.local.").unwrap())
      .is_none(),
    "an empty-ownership handoff is a no-op (nothing for peers to evict)"
  );
}


/// Regression: a RENAME-ONLY withdrawal snapshot — empty current
/// ownership and no host addresses, but a pending OLD-name rename goodbye — must
/// NOT be treated as nothing-to-withdraw. `Service::withdrawal_snapshot` has
/// already consumed the pending rename, so if `begin_withdrawal` zeroed every
/// part's debt the old name would be freed WITHOUT ever sending its goodbye (it
/// would ghost until TTL). The current part owes nothing (`[0, 0]`) while the
/// rename part owes a full budget, and `poll_withdrawal_transmit` emits the old
/// name's instance goodbye.
#[test]
fn rename_only_withdrawal_emits_old_name_goodbye() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let cur_name = Name::try_from_str("Cur._ipp._tcp.local.").unwrap();

  // A registered service whose CURRENT records own nothing on the wire (it
  // renamed away before re-announcing) — its snapshot has empty current
  // ownership and no host addresses.
  let cur_recs = ServiceRecords::new(stype.clone(), cur_name, host.clone(), 631, 120);
  let h = ep
    .try_register_service(
      ServiceSpec::new(cur_recs.clone()),
      now,
    )
    .unwrap();

  // The OLD name's still-in-flight rename goodbye (instance-only PTR+SRV).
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

  // The rename happened first: enqueue the old name's goodbye as its own
  // detached item. The teardown then begins a current-only withdrawal whose
  // snapshot owns nothing on the wire.
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  let snap = crate::service::WithdrawalSnapshot::announced(
    cur_recs,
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
  ep.begin_withdrawal(h, snap, now);

  // The route-attached current-name item owes nothing (it advertised nothing on
  // the wire). The DETACHED old-name item owes a full budget — so the old name
  // is NOT treated as nothing-to-withdraw and will actually be emitted.
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, 0]),
    "the route-attached current-name item owes nothing"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "the detached old-name item owes a full per-family budget"
  );

  // The OLD name's goodbye MUST be emitted (the core regression: a rename-only
  // teardown must not drop it). Poll until a datagram carrying the old name's
  // SRV appears; the empty route item produces no datagram (it head-of-line
  // completes in place), so the only datagram is the detached old-name goodbye.
  let mut buf = std::vec![0u8; 4096];
  let detached_token = {
    let round = ep
      .poll_withdrawal_transmit(now, &mut buf)
      .expect("the detached old-name item must still produce the old-name goodbye");
    let (len, token) = (round.len(), round.token());
    let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
    let mut saw_old = false;
    for rec in reader.answers() {
      assert_eq!(rec.ttl(), 0);
      if rec.rtype() == crate::wire::ResourceType::Srv && names_match(&old_name, &rec.name()) {
        saw_old = true;
      }
    }
    assert!(
      saw_old,
      "the OLD name's instance records are withdrawn at TTL 0 (separate detached item)"
    );
    token
  };

  // The empty route item completes immediately — its handle IS reported on this
  // drain (it owns no records to withdraw). The detached old-name item is
  // independent: it is still owed, so it is NOT freed here, and it reports to
  // NOBODY when it eventually completes (it holds no route/name).
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.contains(&h),
    "the (empty) route-attached item completes immediately and reports its handle"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "the detached old-name item is still in flight (not yet fully sent)"
  );

  // Spend the detached item's budget by its own token; it then completes and is
  // removed silently (reported to nobody — it owns no route).
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_withdrawal_sends(
      detached_token,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([0, 0]),
    "the detached old-name budget is fully spent"
  );
  let mut done2: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done2);
  assert!(
    done2.is_empty(),
    "a detached old-name item completes silently — no handle reported"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "the detached old-name item is removed once fully sent"
  );
}


/// Regression: `unregister_service` is a force-remove, NO-goodbye
/// primitive — it must ALSO drop the handle's ROUTE-attached withdrawal item.
/// Otherwise removing the route (and its name guard) lets the same name be
/// re-registered while a stale route-attached item still owes a TTL=0 goodbye,
/// which would later flush the same-name replacement from peer caches.
#[test]
fn unregister_service_drops_route_attached_withdrawal_no_stale_goodbye() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let inst = Name::try_from_str("Svc._ipp._tcp.local.").unwrap();

  let recs = ServiceRecords::new(stype.clone(), inst.clone(), host, 631, 120);
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
    .unwrap();

  // Begin a ROUTE-attached withdrawal: a goodbye item now owes for `inst`.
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
  assert!(
    ep.route_withdrawal_owed(h).is_some(),
    "a route-attached withdrawal item owes a goodbye for the name"
  );

  // Force-remove must drop the route-attached withdrawal item (no goodbye).
  assert!(
    ep.force_remove_service(h, now),
    "the route was found and removed"
  );
  assert!(
    ep.route_withdrawal_owed(h).is_none(),
    "force-remove dropped the route-attached withdrawal item"
  );

  // The SAME name is reusable, and no stale withdrawal exists to flush it.
  ep.try_register_service(
    ServiceSpec::new(ServiceRecords::new(
      stype,
      inst,
      Name::try_from_str("other.local.").unwrap(),
      700,
      120,
    )),
    now,
  )
  .expect("the name is reusable after force-remove");
  let mut buf = std::vec![0u8; 1500];
  assert!(
    ep.poll_withdrawal_transmit(now, &mut buf).is_none(),
    "no stale TTL=0 goodbye is emitted for the force-removed-then-reused name"
  );
}


/// Regression: a renamed-away old name held by an in-flight
/// DETACHED withdrawal item is RECLAIMED by a new registration rather than the
/// name being rejected (rejecting would needlessly fail a legitimate reuse and,
/// on the auto-rename path, kill the service). The detached goodbye is CANCELLED
/// when the reclaiming service CONFIRMS advertising the name (cancel-on-announce),
/// not at register time — so no late TTL=0 goodbye can flush the new registration.
#[test]
fn reclaiming_a_detached_name_cancels_its_goodbye() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let old_name = Name::try_from_str("Old._ipp._tcp.local.").unwrap();
  let cur_name = Name::try_from_str("Cur._ipp._tcp.local.").unwrap();

  let cur_recs = ServiceRecords::new(stype.clone(), cur_name, host.clone(), 631, 120);
  let h = ep
    .try_register_service(
      ServiceSpec::new(cur_recs.clone()),
      now,
    )
    .unwrap();

  // Teardown during a rename window: the rename enqueued a DETACHED item owning
  // `old_name`, and the teardown began a current-only withdrawal that owns
  // nothing here (isolating the detached item). Keep the current item alive so
  // the route is still held — the focus is the detached old-name reservation.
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
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        old_owned,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  let snap = crate::service::WithdrawalSnapshot::announced(
    cur_recs,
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
  ep.begin_withdrawal(h, snap, now);
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "a detached item owns the renamed-away old name"
  );

  // Reclaiming the old name SUCCEEDS (not rejected).
  let dup = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    old_name.clone(),
    Name::try_from_str("other.local.").unwrap(),
    700,
    120,
  );
  let dup_h = ep
    .try_register_service(
      ServiceSpec::new(dup),
      now,
    )
    .expect("reclaiming a detached-reserved name succeeds (not rejected)");
  // Registration alone does NOT cancel the goodbye — it keeps draining until the
  // reclaiming service confirms advertising the name (cancel-on-announce,
  // ; cancelling at register time could lose it across the reactor's async
  // reply boundary).
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "registration must NOT cancel the goodbye — it survives until the reclaiming service announces"
  );

  // The reclaiming service CONFIRMS advertising the name → cancel-on-announce
  // drops the goodbye, so no late TTL=0 goodbye can flush the new registration.
  ep.note_service_announced_for_test(dup_h, true, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_none(),
    "the detached old-name goodbye is cancelled when the reclaiming service announces"
  );
}


/// THE SUBTYPE PTR A REPLACEMENT'S ANNOUNCEMENT CANNOT SUPERSEDE.
///
/// Cancel-on-announce deleted the WHOLE detached item, on the reasoning that a
/// complete RFC 6762 §10.2 announcement of the same name leaves its goodbye
/// nothing to do. That holds record by record and not for every record. The
/// replacement's own cache-flushed answer supersedes the stale unique SRV and
/// TXT at the instance name, and it re-asserts the IDENTICAL service-type PTR —
/// but a REMOVED subtype's PTR is shared (no cache-flush bit), owned by a
/// `<sub>._sub.<type>` browse name the replacement does not publish, and carried
/// by no answer of the replacement's at all. §10.1's TTL=0 goodbye is its ONLY
/// retraction, so deleting the item while a family still owed one left that
/// family's peers listing the instance under a subtype it no longer has, for the
/// whole positive TTL.
///
/// The item is narrowed to what survives instead, and drains its remaining
/// PER-FAMILY debt for that alone.
#[test]
fn a_reclaim_keeps_the_goodbye_a_dropped_subtype_still_needs() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let removed_sub = Name::try_from_str("_removed._sub._ipp._tcp.local.").unwrap();
  let kept_sub = Name::try_from_str("_kept._sub._ipp._tcp.local.").unwrap();

  // The renamed-away old name published TWO subtypes and put its whole record
  // set on both families' wires.
  let mut old_records = ServiceRecords::new(stype.clone(), name.clone(), host.clone(), 631, 120);
  old_records.add_subtype("_kept").unwrap();
  old_records.add_subtype("_removed").unwrap();
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        crate::service::EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          true,
          true,
        ),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );

  // IPv4 pays its whole §10.1 budget while IPv6 keeps failing — the partial-send
  // case, and the only one in which cancelling can still cost a retraction.
  let mut buf = std::vec![0u8; 4096];
  let mut t = now;
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    let round = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("the detached item is due and has records to retract");
    ep.note_withdrawal_sends(
      round.token(),
      t,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
    t += core::time::Duration::from_millis(300);
  }
  assert_eq!(
    ep.detached_withdrawal_owed_for(&name),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "IPv4 has paid its goodbye and IPv6 has not — the case under test"
  );

  // The replacement takes the same instance name, KEEPS `_kept`, DROPS
  // `_removed`, and fully announces on every obligated link.
  let mut new_records = ServiceRecords::new(stype, name.clone(), host, 631, 120);
  new_records.add_subtype("_kept").unwrap();
  let new_h = ep
    .try_register_service(
      ServiceSpec::new(new_records),
      t,
    )
    .expect("reclaiming a detached-reserved name succeeds");
  ep.note_service_announced_for_test(new_h, true, &[], &[]);

  assert_eq!(
    ep.detached_withdrawal_owed_for(&name),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "the announcement supersedes no record at `_removed._sub…`, so IPv6's \
     unspent goodbye debt survives the reclaim — and IPv4's stays spent"
  );

  // And what it now emits is EXACTLY the non-superseded part.
  let round = ep
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("the surviving debt still has a goodbye to send");
  assert!(
    !round.debt().v4_owed() && round.debt().v6_owed(),
    "the round is IPv6's alone — IPv4 already retracted what it advertised"
  );
  let reader = crate::wire::MessageReader::try_parse(buf.get(..round.len()).unwrap()).unwrap();
  let mut ptr_owners: std::vec::Vec<bool> = std::vec::Vec::new();
  let mut saw_kept_sub = false;
  let mut saw_type_ptr = false;
  let mut saw_unique = false;
  for rec in reader.answers() {
    assert_eq!(rec.ttl(), 0, "every goodbye record carries TTL 0");
    match rec.rtype() {
      crate::wire::ResourceType::Ptr => {
        assert!(
          matches!(
            rec.rdata_view(),
            Ok(crate::wire::Rdata::Ptr(p)) if names_match(&name, &p.target())
          ),
          "a surviving PTR still points at the old instance name"
        );
        saw_kept_sub |= names_match(&kept_sub, &rec.name());
        saw_type_ptr |= names_match(&Name::try_from_str("_ipp._tcp.local.").unwrap(), &rec.name());
        ptr_owners.push(names_match(&removed_sub, &rec.name()));
      }
      crate::wire::ResourceType::Srv | crate::wire::ResourceType::Txt => saw_unique = true,
      _ => {}
    }
  }
  assert_eq!(
    ptr_owners,
    std::vec![true],
    "exactly one PTR, and it retracts the REMOVED subtype's shared record"
  );
  assert!(
    !saw_kept_sub,
    "the replacement re-asserts `_kept._sub…` itself, so retracting it would \
     delete a record it is currently publishing"
  );
  assert!(
    !saw_type_ptr,
    "and the service-type PTR is the IDENTICAL shared record at the same owner \
     with the same rdata — not stale, and not this goodbye's to retract"
  );
  assert!(
    !saw_unique,
    "the SRV and TXT are unique at the instance name and the replacement's \
     cache-flushed announcement supersedes them"
  );

  // It is still an ordinary item: the last owed round drains it, and it holds no
  // name against the replacement in the meantime.
  ep.note_withdrawal_sends(
    round.token(),
    t,
    super::super::WithdrawalSend::Retry,
    super::super::WithdrawalSend::WriteOff,
  );
  let mut freed: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(t, &mut freed);
  assert!(
    freed.is_empty(),
    "a detached item frees no route and is reported to nobody"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_none(),
    "and once its debt is settled the narrowed item completes like any other"
  );
}


/// A reclaim whose replacement publishes EVERY subtype the old name did still
/// cancels the goodbye outright — the narrowing is what survives supersession,
/// not a new reason to keep an item alive.
#[test]
fn a_reclaim_that_supersedes_every_shared_record_still_cancels_outright() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();

  let mut old_records = ServiceRecords::new(stype.clone(), name.clone(), host.clone(), 631, 120);
  old_records.add_subtype("_kept").unwrap();
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      old_records,
      on_both(
        crate::service::EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          true,
          true,
        ),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_some(),
    "the rename enqueued the old name's goodbye"
  );

  // Same service type, same subtype: every shared record the old name emitted is
  // re-asserted at its own owner name, and the unique ones are cache-flushed.
  let mut new_records = ServiceRecords::new(stype, name.clone(), host, 631, 120);
  new_records.add_subtype("_kept").unwrap();
  let new_h = ep
    .try_register_service(
      ServiceSpec::new(new_records),
      now,
    )
    .unwrap();
  ep.note_service_announced_for_test(new_h, true, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_none(),
    "nothing survives the supersession, so the item is cancelled whole"
  );
}


/// an auto-rename onto a HELD (collision) detached name must be
/// REJECTED — the held goodbye must complete (retract the dead service's records)
/// before reuse, and a held item is intentionally NOT cancelled on advertise,
/// so letting a rename claim it would leave the held item to later flush the
/// renamed service's records. A RECLAIMABLE detached name stays reusable by rename
///. Mirrors the `try_register_service` holds_name guard.
#[test]
fn rename_onto_a_held_detached_name_is_rejected_reclaimable_is_not() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let held = Name::try_from_str("Held._ipp._tcp.local.").unwrap();
  let reclaimable = Name::try_from_str("Reclaim._ipp._tcp.local.").unwrap();

  // A live service S that will try to rename.
  let s_recs = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("S._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  let s = ep
    .try_register_service(
      ServiceSpec::new(s_recs),
      now,
    )
    .unwrap();

  let mk = |name: &Name| crate::service::RenameGoodbyeHandoff::announced(
    ServiceRecords::new(stype.clone(), name.clone(), host.clone(), 631, 120),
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
  // A HELD (collision) detached goodbye for `held`, and a RECLAIMABLE one.
  ep.enqueue_rename_withdrawal(mk(&held), now, true);
  ep.enqueue_rename_withdrawal(mk(&reclaimable), now, false);

  // Renaming S onto the HELD name is REJECTED (retract-before-reuse, ); the
  // held goodbye is left intact.
  assert!(
    !ep.rename_service_for_test(s, held.clone()),
    "a rename onto a HELD collision name must be rejected"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&held).is_some(),
    "the held goodbye is untouched by the rejected rename"
  );

  // Renaming S onto the RECLAIMABLE name SUCCEEDS.
  assert!(
    ep.rename_service_for_test(s, reclaimable.clone()),
    "a rename onto a RECLAIMABLE detached name must succeed"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&reclaimable).is_some(),
    "the reclaimable goodbye survives the rename (cancelled only on advertise)"
  );
}


/// regression: a family that recovers in the FINAL window
/// before the ceiling (because the last backoff overshot `ceiling_at`) must
/// still get ONE last goodbye attempt before the route is force-freed.
///
/// v4 is paid; v6 stays busy (Retry). The last `note_withdrawal_result` clamps
/// `next_at` to `ceiling_at` (the schedule cannot skip past the ceiling). AT
/// the ceiling, `poll_withdrawal_transmit` must return a datagram for the owed
/// withdrawal EXACTLY ONCE (the final attempt) — the normal due window
/// (`now < ceiling_at`) no longer matches, so without the final-attempt branch
/// the owed family would never be tried. A SECOND poll at the same instant must
/// return `None` (no infinite emission), and `drain_completed_withdrawals` then
/// force-completes the route.
#[test]
fn owed_family_gets_a_final_attempt_at_ceiling() {
  let mut ep = build_endpoint();
  let t0 = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      t0,
    )
    .unwrap();
  // Owns instance records, so the withdrawal has a real goodbye to emit.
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
  ep.begin_withdrawal(h, snap, t0);
  let ceiling = t0.checked_add_duration(super::super::WITHDRAWAL_CEILING).unwrap();

  // Pay v4 fully; v6 is busy each round. v4's debt drains to 0, v6 still owes.
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_route_withdrawal_result(
      h,
      t0,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "v4 paid; v6 still owes its whole budget"
  );

  // A round JUST before the ceiling with no real progress (v4 already paid →
  // redundant Sent, v6 still Retry) re-arms at the short backoff — which the
  // clamp pins to `ceiling_at` (the backoff would otherwise overshoot it).
  let t_near = t0
    .checked_add_duration(super::super::WITHDRAWAL_CEILING - core::time::Duration::from_millis(1))
    .unwrap();
  ep.note_route_withdrawal_result(
    h,
    t_near,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Retry,
  );
  assert_eq!(
    ep.route_withdrawal_next_at(h),
    Some(ceiling),
    "the re-arm must be CLAMPED to ceiling_at, not pushed past it"
  );

  // AT the ceiling: the normal due window (`now < ceiling_at`) no longer
  // matches, but the owed family still gets ONE final attempt.
  let mut buf = std::vec![0u8; 4096];
  let first = ep.poll_withdrawal_transmit(ceiling, &mut buf);
  let got = first
    .expect("the owed family must get a FINAL goodbye attempt at the ceiling")
    .token();
  assert_eq!(
    Some(got),
    ep.route_withdrawal_token(h),
    "the final attempt is for the owed withdrawal"
  );

  // A second poll at the SAME instant must NOT re-emit (final_attempt guards it)
  // — proving the past-ceiling branch fires at most once (no infinite emission).
  assert!(
    ep.poll_withdrawal_transmit(ceiling, &mut buf).is_none(),
    "the final attempt fires exactly once; a second poll must return None"
  );

  // The route is now force-completed (past the ceiling AND final-attempted).
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(ceiling, &mut done);
  assert!(
    done.contains(&h),
    "after its final ceiling attempt the route is force-completed and freed"
  );
  // The name is re-registerable once the route is freed.
  let recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    ep.try_register_service(
      ServiceSpec::new(recs2),
      ceiling,
    )
    .is_ok(),
    "the withdrawn name is re-registerable after the route is force-freed"
  );
}


/// before the ceiling-attempt fix, a withdrawal past its ceiling with debt
/// still owed but no final attempt must NOT be force-completed — it is held for
/// the final attempt. This pins down the `drain` guard: past the ceiling but
/// `!final_attempt` and `owed != [0,0]` → not yet drained.
#[test]
fn past_ceiling_owed_withdrawal_is_held_until_final_attempt() {
  let mut ep = build_endpoint();
  let t0 = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Printer._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      t0,
    )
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
  ep.begin_withdrawal(h, snap, t0);
  let ceiling = t0.checked_add_duration(super::super::WITHDRAWAL_CEILING).unwrap();

  // A drain PAST the ceiling, with v6 still owed and NO final attempt yet made,
  // must NOT free the route — the owed family is still entitled to its last try.
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(ceiling, &mut done);
  assert!(
    done.is_empty(),
    "a past-ceiling owed withdrawal must be HELD until its final attempt is made"
  );

  // The final attempt happens on the next poll; THEN drain frees it.
  let mut buf = std::vec![0u8; 4096];
  assert!(
    ep.poll_withdrawal_transmit(ceiling, &mut buf).is_some(),
    "the final ceiling attempt is emitted"
  );
  ep.drain_completed_withdrawals(ceiling, &mut done);
  assert!(
    done.contains(&h),
    "after the final attempt the held route is force-completed"
  );
}


/// A withdrawal that spends its whole budget COMPLETES: the route is freed,
/// `services_active` is decremented, the handle is returned for GC, and the
/// name is re-registerable.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn withdrawal_completes_frees_name_and_decrements_active() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  let before = ep.stats().services_active;
  ep.unregister_service(h, now);

  // Spend the whole per-family resend budget via dual-stack delivered
  // confirmations (both families Sent each round → owed reaches [0, 0]).
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    ep.note_route_withdrawal_result(
      h,
      now,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
  }
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);

  assert_eq!(
    done,
    std::vec![h],
    "the completed handle is returned for GC"
  );
  assert_eq!(
    ep.stats().services_active,
    before - 1,
    "services_active is decremented on completion"
  );

  // The name is now re-registerable.
  let recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    ep.try_register_service(
      ServiceSpec::new(recs2),
      now,
    )
    .is_ok(),
    "the withdrawn name is re-registerable after completion"
  );
}


/// A withdrawal whose families never deliver is force-completed at its ceiling
/// (anti-pin), so the name is eventually released.
#[test]
fn withdrawal_force_completes_at_ceiling() {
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
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  ep.unregister_service(h, now);

  // Never deliver; advance to the ceiling (now + WITHDRAWAL_CEILING).
  let at_ceiling = now.checked_add_duration(super::super::WITHDRAWAL_CEILING).unwrap();
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(at_ceiling, &mut done);
  assert_eq!(
    done,
    std::vec![h],
    "ceiling force-completes a wedged withdrawal"
  );
}


/// Regression: a retained-only withdrawal must NOT head-of-line
/// block the pump. Two same-time withdrawals: A is retained-only (its single
/// host address is still advertised by a LIVE non-withdrawing sibling C, and A
/// owns no instance records) and B genuinely needs a TTL=0 goodbye. The pump
/// must scan PAST A (returning B's datagram, not `None`) in the SAME pass, and
/// a subsequent drain must complete/free A at once (not leave it pinned to the
/// 2 s ceiling).
#[test]
fn retained_only_withdrawal_completes_and_does_not_block_a_sibling() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("h.local.").unwrap();
  let shared = Ipv4Addr::new(192, 168, 1, 5);

  // C: a LIVE same-host sibling that has CONFIRMED-ADVERTISED `shared` and is
  // NOT withdrawing — it legitimately keeps the address in peer caches.
  let _c = register_host_service(
    &mut ep,
    "C._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );

  // A (registered FIRST → lower withdrawals index): withdraws only `shared`,
  // owns no instance records. Since C retains `shared`, A has NOTHING to emit.
  let a = register_host_service(
    &mut ep,
    "A._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );
  // B (registered after A): genuinely needs a goodbye (owns PTR/SRV/TXT, no
  // host addresses so it is independent of host retention).
  let recs_b = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("B._ipp._tcp.local.").unwrap(),
    Name::try_from_str("hb.local.").unwrap(),
    632,
    120,
  );
  let b = ep
    .try_register_service(
      ServiceSpec::new(recs_b.clone()),
      now,
    )
    .unwrap();
  let snap_b = crate::service::WithdrawalSnapshot::announced(
    recs_b,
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

  // Both withdraw at the SAME time (A first in the vec, then B).
  ep.begin_withdrawal(
    a,
    host_only_snapshot(&host, "A._ipp._tcp.local.", &[shared]),
    now,
  );
  ep.begin_withdrawal(b, snap_b, now);

  // A single pump must scan PAST the retained-only A and RETURN B's datagram —
  // NOT `None`. (Pre-fix it returned `None` on A, starving B.)
  let mut buf = std::vec![0u8; 4096];
  let round = ep
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("the pump must scan past the retained-only A and return B's goodbye");
  let (len, got) = (round.len(), round.token());
  assert_eq!(
    Some(got),
    ep.route_withdrawal_token(b),
    "the genuine withdrawal B is the one that emits"
  );
  let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
  assert!(
    reader.answers().count() > 0,
    "B's goodbye must carry its TTL=0 instance records"
  );

  // A was marked complete in that scan (owed set to [0, 0]), so the NEXT drain
  // frees it AT ONCE — without waiting for the 2 s ceiling.
  assert_eq!(
    ep.route_withdrawal_owed(a),
    Some([0, 0]),
    "the retained-only A must be COMPLETED (owed = [0, 0]) by the scan"
  );
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert!(
    done.contains(&a),
    "the retained-only A must be freed immediately, not pinned to the ceiling"
  );
  // A's route is gone, so its name is re-registerable now (no ceiling wait).
  let recs_a2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h2.local.").unwrap(),
    633,
    120,
  );
  assert!(
    ep.try_register_service(
      ServiceSpec::new(recs_a2),
      now,
    )
    .is_ok(),
    "A's name is released the moment its retained-only withdrawal completes"
  );
}


/// Regression: a LONE retained-only withdrawal returns `None`
/// from `poll_withdrawal_transmit` (nothing to emit) but is COMPLETED in place
/// (`owed` set to [0, 0]), so the next drain frees it AT ONCE rather than
/// pinning the name to the 2 s ceiling and re-waking `poll_timeout` until then.
#[test]
fn retained_only_withdrawal_completes_immediately() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("h.local.").unwrap();
  let shared = Ipv4Addr::new(192, 168, 1, 5);

  // C: a LIVE same-host sibling that still advertises `shared`.
  let _c = register_host_service(
    &mut ep,
    "C._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );
  // A: retained-only (owns no instance records; its only host addr is retained
  // by C).
  let a = register_host_service(
    &mut ep,
    "A._ipp._tcp.local.",
    &host,
    &[shared],
    Some(&[shared]),
  );
  ep.begin_withdrawal(
    a,
    host_only_snapshot(&host, "A._ipp._tcp.local.", &[shared]),
    now,
  );

  // A lone retained-only withdrawal emits no datagram.
  let mut buf = std::vec![0u8; 4096];
  assert!(
    ep.poll_withdrawal_transmit(now, &mut buf).is_none(),
    "a retained-only withdrawal has nothing to emit"
  );
  // But it is COMPLETED — `owed` is [0, 0], so the drain frees it immediately.
  assert_eq!(
    ep.route_withdrawal_owed(a),
    Some([0, 0]),
    "the retained-only withdrawal must be completed (owed = [0, 0]), not left due"
  );
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert_eq!(
    done,
    std::vec![a],
    "the retained-only withdrawal is freed at once, not at the 2 s ceiling"
  );
}


/// A withdrawing route is NOT routed an incoming question (its service is gone,
/// only its goodbye is draining), but the route is still present so a same-name
/// re-registration is rejected.
#[test]
fn withdrawing_route_is_not_answered_but_still_blocks_reregister() {
  use core::net::SocketAddr;
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    Name::try_from_str("printer-host.local.").unwrap(),
    631,
    120,
  );
  let handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  e.unregister_service(handle, now);

  // A question for the (withdrawing) host must NOT route to the service.
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let mut buf = [0u8; 512];
  let n = build_query_for_host(&mut buf, "printer-host.local.");
  let routed_to_service = route_events(&mut e, StdInstant::now(),
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !routed_to_service,
    "a withdrawing service must not be routed a question"
  );

  // The name is still held (route present for the guard).
  let recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    matches!(
      e.try_register_service(
        ServiceSpec::new(recs2),
        now
      ),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "the withdrawing name must still be held"
  );
}


/// a withdrawing route must receive NO `ToService` dispatch on ANY
/// path — HostConflict, ProbeConflict, AND the QR=0 meta-PTR known-answer fanout
/// — not just no question. The route is retained for the name guard, but
/// dispatching to a service the driver no longer drains (it skips
/// withdrawing/errored contexts) lets a peer flood the proto event slab of a
/// retiring service until GC — a bounded-time but unbounded-size growth path. A
/// positive control feeds the SAME packets while the service is LIVE (they must
/// route), so the negative assertions are not vacuous; the name must still be held
/// afterwards (dispatch-only skip).
#[test]
fn withdrawing_route_receives_no_service_dispatch_but_still_blocks_reregister() {
  use core::net::SocketAddr;

  use crate::wire::{Header, MessageBuilder};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst.clone(),
    host.clone(),
    631,
    120,
  );
  // The host must OWN an A RRset for the peer's A at that name to reach it as a
  // §9 HostConflict at all.
  recs.add_a(Ipv4Addr::new(192, 168, 7, 7));
  let handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

  // A peer claiming our HOST name with a DIFFERENT address → §9 HostConflict.
  let host_pkt = {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_a_authority(&host, 120, Ipv4Addr::new(10, 0, 0, 99))
      .unwrap();
    let n = b.finish().unwrap();
    buf[..n].to_vec()
  };
  // A peer PROBING for our INSTANCE name with rival rdata → §8.2 ProbeProposal.
  // The §8.1 question is what makes it a probe: without it the Authority Section
  // proposes nothing and the datagram routes nowhere at all.
  let inst_pkt = {
    let target = Name::try_from_str("rival.local.").unwrap();
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_question(
      &inst,
      crate::wire::ResourceType::Any,
      crate::wire::ResourceClass::In,
      true,
    )
    .unwrap();
    b.push_srv_authority(&inst, 120, 0, 0, 9999, &target)
      .unwrap();
    let n = b.finish().unwrap();
    buf[..n].to_vec()
  };
  // A QR=0 meta-PTR known-answer (DNS-SD service-type enumeration) fans out to
  // EVERY service; a withdrawing route must be excluded from that fanout too.
  let ka_pkt = {
    let meta = Name::try_from_str("_services._dns-sd._udp.local.").unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
    b.push_ptr_answer(&meta, 120, &stype).unwrap();
    let n = b.finish().unwrap();
    buf[..n].to_vec()
  };
  // (inline handle-and-check: a closure capturing `&mut e` would conflict with
  // the direct `e` uses between calls, and naming the generic Endpoint type for a
  // by-ref-param closure is brittle.)

  // POSITIVE CONTROL: while LIVE, both conflicts DO route a ToService — so the
  // negative assertions below actually exercise the withdrawing skip.
  let live_host = route_events(&mut e, StdInstant::now(),
      Received::new(src, &host_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_host,
    "sanity: a LIVE service must receive the HostConflict dispatch"
  );
  let live_inst = route_events(&mut e, StdInstant::now(),
      Received::new(src, &inst_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_inst,
    "sanity: a LIVE service must receive the ProbeConflict dispatch"
  );
  let live_ka = route_events(&mut e, StdInstant::now(),
      Received::new(src, &ka_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_ka,
    "sanity: a LIVE service must receive the meta-PTR KnownAnswer dispatch"
  );

  // Now retire the route via the endpoint-owned withdrawal.
  e.unregister_service(handle, now);

  // While WITHDRAWING, neither conflict routes any ToService.
  let wd_host = route_events(&mut e, StdInstant::now(),
      Received::new(src, &host_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !wd_host,
    "a withdrawing service must not receive a HostConflict dispatch"
  );
  let wd_inst = route_events(&mut e, StdInstant::now(),
      Received::new(src, &inst_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !wd_inst,
    "a withdrawing service must not receive a ProbeConflict dispatch"
  );
  let wd_ka = route_events(&mut e, StdInstant::now(),
      Received::new(src, &ka_pkt, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !wd_ka,
    "a withdrawing service must not receive a KnownAnswer dispatch"
  );

  // The name is still held (route present for the guard) — the skip is
  // dispatch-only, not a release of the name reservation.
  let recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("h2.local.").unwrap(),
    631,
    120,
  );
  assert!(
    matches!(
      e.try_register_service(
        ServiceSpec::new(recs2),
        now
      ),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "the withdrawing name must still be held"
  );
}


/// `poll_timeout` accounts for a due endpoint-owned withdrawal so the driver
/// wakes to pump it.
#[test]
fn poll_timeout_accounts_for_due_withdrawal() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  e.unregister_service(h, now);
  assert_eq!(
    e.poll_timeout(),
    Some(now),
    "a due-now withdrawal makes poll_timeout return now"
  );
}


/// A never-announced service (empty withdrawal snapshot) completes on the FIRST
/// `drain_completed_withdrawals` — no spurious goodbye, no 2 s ceiling wait.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn empty_withdrawal_completes_immediately() {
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
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  let before = ep.stats().services_active;
  // Never announced → empty snapshot → owed == [0, 0].
  ep.unregister_service(h, now);
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert_eq!(
    done,
    std::vec![h],
    "an empty withdrawal completes on the first drain (no ceiling wait)"
  );
  assert_eq!(ep.stats().services_active, before - 1);
}


/// Regression: `next_withdrawal_deadline` / `has_pending_withdrawals`
/// reflect ONLY in-flight withdrawals — excluding cache and query deadlines — so
/// a last-handle shutdown flush exits as soon as every goodbye is sent instead
/// of parking on an unrelated cache deadline (or the wall-clock backstop).
#[test]
fn next_withdrawal_deadline_reflects_only_withdrawals() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  assert_eq!(
    ep.next_withdrawal_deadline(),
    None,
    "no withdrawal in flight → no withdrawal deadline"
  );
  assert!(!ep.has_pending_withdrawals());

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Svc._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let recs = ServiceRecords::new(stype, inst, host, 631, 120);
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
    .unwrap();

  // A route-attached withdrawal that owns instance records is due NOW.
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
  assert_eq!(
    ep.next_withdrawal_deadline(),
    Some(now),
    "a due-now withdrawal sets the withdrawal deadline"
  );
  assert!(ep.has_pending_withdrawals());

  // Force-remove drops the route-attached item → the withdrawal deadline is gone
  // again, so a shutdown flush would exit (None) rather than wait on any cache
  // or query deadline.
  assert!(ep.force_remove_service(h, now));
  assert_eq!(ep.next_withdrawal_deadline(), None);
  assert!(!ep.has_pending_withdrawals());
}


/// `begin_withdrawal` is idempotent: a second call for an already-withdrawing
/// handle does not enqueue a duplicate (so the handle is GC-reported once).
#[test]
fn begin_withdrawal_is_idempotent() {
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
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  ep.unregister_service(h, now);
  // Second retire of the same handle must be a no-op (no duplicate schedule).
  ep.unregister_service(h, now);
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(now, &mut done);
  assert_eq!(
    done,
    std::vec![h],
    "idempotent begin_withdrawal must report the handle exactly once"
  );
}


/// a TTL=0 record in the ADDITIONAL section (a goodbye/withdrawal) must
/// be skipped by the route-level TTL=0 guard — no ghost answer is surfaced for
/// it — while a following positive-TTL additional for the same query name is
/// still delivered. This exercises the additional-section per-record skip plus
/// the resume-from-cursor advance across two records.
#[test]
fn additional_section_ttl0_withdrawal_skipped_then_later_record_delivered() {
  use crate::{config::QuerySpec, wire::ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let _h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();

  let owner: [u8; 15] = [
    7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
  ];
  // QR=1 response, ARCOUNT=2: record 0 is a TTL=0 A (withdrawal) for the query
  // name; record 1 is a positive-TTL A for the same name.
  let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
  msg.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 2]); // QR=1, ar=2
  msg.extend_from_slice(&owner);
  msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  msg.extend_from_slice(&0u32.to_be_bytes()); // TTL=0 (goodbye)
  msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  msg.extend_from_slice(&[10, 0, 0, 8]);
  msg.extend_from_slice(&owner);
  msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  msg.extend_from_slice(&120u32.to_be_bytes()); // positive TTL
  msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  msg.extend_from_slice(&[10, 0, 0, 9]);

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let to_query = route_events(&mut e, now, Received::new(src, &msg, Provenance::Unknown).with_local_ip(local_ip))
    .into_iter()
    .filter(|r| matches!(r, Ok(TestRoute::ToQuery(_))))
    .count();
  // Exactly one ToQuery: the TTL=0 record 0 is skipped (no ghost answer), the
  // positive-TTL record 1 is delivered.
  assert_eq!(
    to_query, 1,
    "a TTL=0 additional must be skipped while the following positive-TTL one is delivered"
  );
}


/// Endpoint conformance for the driver-audit §2.3 reclaim sequence: a reclaiming
/// service that has announced on only SOME obligated links must NOT cancel the
/// renamed-away old name's in-flight goodbye. The gate is
/// `Service::has_fully_announced`, ferried verbatim; the sequence dies at the
/// step where a v4-only announce would previously have cancelled it, leaving the
/// v6 zone with neither the goodbye nor the replacement announcement.
#[test]
fn a_partially_announced_reclaim_does_not_cancel_the_old_name_goodbye() {
  let mut ep = build_endpoint();
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let name = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();

  // A surviving rename left a RECLAIMABLE detached goodbye for the old name.
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      ServiceRecords::new(stype.clone(), name.clone(), host.clone(), 631, 120),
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
    ),
    now,
    false,
  );

  // A fresh service reclaims the vacated name.
  let mut recs = ServiceRecords::new(stype, name.clone(), host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 168, 1, 10));
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();

  // Drive its §8.1 probes, every one fully delivered. The gate is no longer
  // ferried by anyone: the confirm itself carries it.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..20 {
    if matches!(svc_state(&ep, h), crate::ServiceState::Announcing(0)) {
      break;
    }
    now = ep.poll_service_timeout(h).unwrap_or(now).max(now);
    ep.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = ep.poll_service_transmit(h, now, &mut buf) {
      ep.note_service_delivery(h, now, TransmitDelivery::ALL);
    }
  }
  assert!(
    matches!(svc_state(&ep, h), crate::ServiceState::Announcing(0)),
    "expected the reclaiming service to finish probing; got {:?}",
    svc_state(&ep, h)
  );
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_some(),
    "probing alone must never cancel the old name's goodbye"
  );

  // The first announcement reaches IPv4 only.
  now = ep.poll_service_timeout(h).unwrap_or(now).max(now);
  ep.handle_service_timeout(h, now).unwrap();
  assert!(ep.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
  ep.note_service_delivery(h, now, TransmitDelivery::V4_ONLY);
  assert!(
    ep.service(h).unwrap().advertises_instance(),
    "the v4 zone heard it, so ownership latched"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_some(),
    "the v6 zone has heard neither the goodbye nor the replacement — the old \
     name's goodbye MUST keep draining"
  );

  // IPv6 recovers and the next announcement reaches every obligated link.
  now = ep.poll_service_timeout(h).unwrap_or(now).max(now);
  ep.handle_service_timeout(h, now).unwrap();
  assert!(ep.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
  ep.note_service_delivery(h, now, TransmitDelivery::ALL);
  assert!(
    ep.detached_withdrawal_owed_for(&name).is_none(),
    "once every obligated link has heard the replacement, §10.2's cache-flush \
     announcement supersedes the stale records and the goodbye is cancelled"
  );
}


/// The reclaim-cancel gate reads the ALL-delivered fact off the service ITSELF,
/// so it cannot be transplanted onto another service's name.
///
/// It used to be a token a driver carried from one call to another, and a token
/// in flight is a token that can be paired with the wrong handle: a genuine
/// `true` from a service that had fully announced, offered alongside a DIFFERENT
/// service's handle, cancelled that other name's goodbye while an obligated
/// family still needed it. The endpoint owns both the service and the route now,
/// so it reads the fact and the name from the same place and there is nothing to
/// pair.
#[test]
fn a_fully_announced_proof_cancels_only_its_own_services_goodbye() {
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared.local.").unwrap();
  let name_a = Name::try_from_str("A._ipp._tcp.local.").unwrap();
  let name_b = Name::try_from_str("B._ipp._tcp.local.").unwrap();

  let mut ep = build_endpoint();
  let now = StdInstant::now();

  // Both names have a RECLAIMABLE detached goodbye still draining.
  for name in [&name_a, &name_b] {
    ep.enqueue_rename_withdrawal(
      crate::service::RenameGoodbyeHandoff::announced(
        ServiceRecords::new(stype.clone(), name.clone(), host.clone(), 631, 120),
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
      ),
      now,
      false,
    );
  }

  // Both names are reclaimed by fresh services.
  let handle_a = ep
    .try_register_service(
      ServiceSpec::new(ServiceRecords::new(
        stype.clone(),
        name_a.clone(),
        host.clone(),
        631,
        120,
      )),
      now,
    )
    .unwrap();
  let handle_b = ep
    .try_register_service(
      ServiceSpec::new(ServiceRecords::new(stype, name_b.clone(), host, 631, 120)),
      now,
    )
    .unwrap();

  // Neither has announced anything yet, so neither goodbye may be cancelled.
  assert!(!ep.service(handle_a).unwrap().has_fully_announced().get());
  assert!(!ep.service(handle_b).unwrap().has_fully_announced().get());
  ep.note_service_announced_for_test(handle_a, false, &[], &[]);
  ep.note_service_announced_for_test(handle_b, false, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&name_a).is_some()
      && ep.detached_withdrawal_owed_for(&name_b).is_some(),
    "an incomplete announcement cancels nothing"
  );

  // Only A has fully announced, and the endpoint reads that off A.
  ep.note_service_announced_for_test(handle_a, true, &[], &[]);
  assert!(
    ep.detached_withdrawal_owed_for(&name_a).is_none(),
    "A's own reclaimable goodbye is superseded by A's complete announcement"
  );
  assert!(
    ep.detached_withdrawal_owed_for(&name_b).is_some(),
    "B has announced nothing, so B's goodbye MUST keep draining"
  );
}


/// A goodbye that is permanently too large for a family's transport KEEPS that
/// family's debt.
///
/// The one-sidedness is the whole point. The item's own anti-pin ceiling
/// force-completes it whatever the family answers, so a write-off could only buy
/// finishing marginally sooner — at the price of freeing the route while a BOUND
/// family's peers stay pinned to stale positive-TTL records for the rest of the
/// records' TTL. Only an absent socket writes a debt off.
#[test]
fn a_permanently_oversized_goodbye_keeps_its_family_debt() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let (h, token) = withdrawing_route(&mut ep, now);
  let mut buf = [0u8; 1500];

  let r1 = ep
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("first round due immediately");
  assert_eq!(r1.token(), token);
  ep.note_withdrawal_result(
    token,
    now,
    crate::transmit::FamilyAttempt::Refused { permanent: true },
    crate::transmit::FamilyAttempt::Refused { permanent: true },
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
    "a permanent refusal is a bound socket that did not carry the goodbye, so its \
     debt survives for the retry the ceiling still allows"
  );

  // The contrast that makes the rule sharp: the SAME round with no socket at all
  // on v6 writes only v6 off, because there are no peers on it to retract from.
  let t2 = now
    .checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
    .unwrap();
  let r2 = ep
    .poll_withdrawal_transmit(t2, &mut buf)
    .expect("retry round due after backoff");
  assert_eq!(r2.token(), token);
  ep.note_withdrawal_result(
    token,
    t2,
    crate::transmit::FamilyAttempt::Refused { permanent: true },
    crate::transmit::FamilyAttempt::NoSocket,
  );
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([super::super::WITHDRAWAL_SENDS, 0]),
    "only an ABSENT socket writes a debt off"
  );
}


/// Every non-acceptance keeps a bound family's goodbye debt, whatever the reason.
///
/// Stated as a matrix because the rows used to live in each driver, and two of
/// them disagreed about the permanent-refusal row.
#[test]
fn only_an_absent_socket_writes_a_goodbye_debt_off() {
  use crate::transmit::FamilyAttempt;
  let mut buf = [0u8; 1500];
  for keep in [
    FamilyAttempt::Refused { permanent: false },
    FamilyAttempt::Refused { permanent: true },
    FamilyAttempt::GateShut,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::NotAddressed,
  ] {
    let mut ep = build_endpoint();
    let now = StdInstant::now();
    let (h, token) = withdrawing_route(&mut ep, now);
    let r = ep
      .poll_withdrawal_transmit(now, &mut buf)
      .expect("withdrawal round must be offered before confirmation");
    assert_eq!(r.token(), token);
    ep.note_withdrawal_result(token, now, keep, keep);
    assert_eq!(
      ep.route_withdrawal_owed(h),
      Some([super::super::WITHDRAWAL_SENDS, super::super::WITHDRAWAL_SENDS]),
      "{}: the family did not carry the goodbye, but it may yet",
      keep.as_str()
    );
  }
}


/// A family whose returned [`FamilyDebt`] was ZERO has its whole report
/// discarded.
///
/// A driver offers a round only to the families the debt names, so it has to
/// invent SOME outcome for one it withheld — no honest I/O fact describes "you
/// told me it owed nothing". Masking is what makes that invention unable to cost
/// anything: not the debt, not a spent round, not the item's schedule.
#[test]
fn a_zero_debt_family_report_is_masked() {
  use crate::transmit::FamilyAttempt;
  let now = StdInstant::now();
  let mut buf = [0u8; 1500];

  // Drain v4's debt with the rounds it owes, leaving v6 untouched.
  let mut ep = build_endpoint();
  let (h, token) = withdrawing_route(&mut ep, now);
  let mut t = now;
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    let r = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("dual-stack withdrawal round due");
    assert_eq!(r.token(), token);
    ep.note_withdrawal_result(
      token,
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::Refused { permanent: false },
    );
    t = t
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap();
  }
  assert_eq!(
    ep.route_withdrawal_owed(h),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "v4 paid every round it owed; v6 kept its debt"
  );

  // Every shape a driver could invent for the withheld v4 leaves the item exactly
  // as it stands — including the write-off that would otherwise be the dangerous
  // one, and the acceptance that would otherwise re-arm at the FULL interval and
  // starve the still-failing v6 of its short-backoff retry.
  for invented in [
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Refused { permanent: true },
    FamilyAttempt::GateShut,
    FamilyAttempt::NoSocket,
    FamilyAttempt::NotAddressed,
    FamilyAttempt::WouldBlock,
  ] {
    let r = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("v6-only withdrawal round due");
    assert_eq!(r.token(), token);
    assert!(!r.debt().v4_owed() && r.debt().v6_owed());
    let no_progress_at = t
      .checked_add_duration(super::super::WITHDRAWAL_RETRY_BACKOFF)
      .unwrap();
    ep.note_withdrawal_result(
      token,
      t,
      invented,
      FamilyAttempt::Refused { permanent: false },
    );
    assert_eq!(
      ep.route_withdrawal_owed(h),
      Some([0, super::super::WITHDRAWAL_SENDS]),
      "{}: a report for a family that owed nothing must change nothing",
      invented.as_str()
    );
    assert_eq!(
      ep.route_withdrawal_next_at(h),
      Some(no_progress_at),
      "{}: nor may it count as progress and re-arm at the full interval, which \
       would starve the family that still owes",
      invented.as_str()
    );
    t = no_progress_at;
  }
}


/// And at the retract-before-reuse guard: a rename-COLLISION goodbye still
/// holding its name blocks reuse of that NAME, not of one spelling of it.
/// Otherwise the dead service's stale records are never retracted — the held
/// goodbye is deliberately not cancelled on announce — while a replacement
/// advertises the same owner.
#[test]
fn a_held_goodbye_holds_its_name_through_a_trailing_root_dot() {
  let mut ep = build_endpoint();
  let now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer.local.").unwrap();
  let old_records = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("Printer._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  ep.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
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
    ),
    now,
    true, // holds_name
  );
  let recs = ServiceRecords::new(
    stype,
    Name::try_from_str("Printer._ipp._tcp.local").unwrap(),
    host,
    631,
    120,
  );
  assert!(
    matches!(
      ep.try_register_service(
        ServiceSpec::new(recs),
        now
      ),
      Err(RegisterServiceError::NameAlreadyRegistered(_))
    ),
    "the held goodbye owns this name, however the re-registration spells it"
  );
}


/// A withdrawing service must RETAIN an address a live same-host sibling still
/// advertises, or its TTL=0 goodbye deletes from every peer's cache a record the
/// sibling still owns. The sibling is found by host name, so a spelling that
/// differs only by the root dot must not hide it.
#[test]
fn sibling_host_retention_sees_through_a_trailing_root_dot() {
  let mut e = build_endpoint();
  let shared = Ipv4Addr::new(192, 168, 1, 5);
  let leaving = register_with_addrs(&mut e, "A._ipp._tcp.local.", "h.local.", &[shared]).unwrap();
  let staying = register_with_addrs(&mut e, "B._ipp._tcp.local.", "h.local", &[shared]).unwrap();
  // Only a CONFIRMED-ADVERTISED address is retained, so announce the sibling's.
  e.note_service_announced_for_test(staying, true, &[shared], &[]);
  assert_eq!(
    e.sibling_retained_addrs(leaving),
    std::vec![core::net::IpAddr::V4(shared)],
    "the sibling shares this host name and still advertises the address"
  );
}


/// Unregistering makes an endpoint-owned service INERT at once, and the
/// withdrawal's own goodbye still drains.
///
/// Retirement moved from the drivers into the endpoint, and each driver used to
/// hold a `withdrawing` flag that stopped it ticking, polling and transmitting a
/// service whose goodbye was in flight. The route outlives
/// `unregister_service`, so a caller holding the handle can still reach every
/// `*_service*` accessor and the endpoint has to close them itself: otherwise a
/// positive-TTL datagram queued before the teardown is polled and confirmed
/// AFTER the withdrawal snapshot was taken, and those records sit in peer caches
/// with no goodbye naming them until their own TTL runs out.
#[test]
fn unregistering_makes_the_service_inert_and_the_goodbye_still_drains() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Printer._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(Ipv4Addr::new(192, 168, 1, 5));
  let h = e
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("registration must succeed");
  // Announced, so the goodbye below has something real to retract.
  let established_at = drive_to_established(&mut e, h, now);

  // Queue a positive-TTL datagram — the periodic re-announce — and stop there.
  let due = e
    .poll_service_timeout(h)
    .expect("an established service re-announces");
  e.handle_service_timeout(h, due).unwrap();

  e.unregister_service(h, due);

  let mut buf = std::vec![0u8; 4096];
  assert!(
    matches!(e.poll_service_transmit(h, due, &mut buf), Ok(None)),
    "a retiring service must not put a positive-TTL datagram on the wire: its \
     withdrawal snapshot is already taken, so no goodbye could ever retract it"
  );
  assert_eq!(
    e.poll_service_timeout(h),
    None,
    "a retired state machine is on no clock"
  );
  let later = after(due, 1_000);
  e.handle_service_timeout(h, later).unwrap();
  assert!(
    matches!(e.poll_service_transmit(h, later, &mut buf), Ok(None)),
    "and driving it on does not re-open it"
  );
  assert_eq!(
    e.service(h).map(crate::Service::name),
    Some(&Name::try_from_str("Printer._ipp._tcp.local.").unwrap()),
    "nothing renamed the route out from under the goodbye in flight"
  );
  let _ = established_at;

  // The withdrawal's OWN goodbye is the one thing that still leaves.
  let mut sent = 0usize;
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  let mut t = due;
  for _ in 0..20 {
    while let Some(round) = e.poll_withdrawal_transmit(t, &mut buf) {
      sent = sent.saturating_add(1);
      e.note_withdrawal_sends(
        round.token(),
        t,
        super::super::WithdrawalSend::Sent,
        super::super::WithdrawalSend::Sent,
      );
    }
    e.drain_completed_withdrawals(t, &mut done);
    if !done.is_empty() {
      break;
    }
    t += core::time::Duration::from_millis(400);
  }
  assert!(
    sent > 0,
    "a graceful retirement owes a §10.1 goodbye, and it must still be sent"
  );
  assert_eq!(
    done.as_slice(),
    &[h],
    "and the route is freed once that goodbye completes"
  );
  assert!(e.service(h).is_none(), "the route is gone");
}


/// A latched RFC 6762 §8.1 defeat must not RENAME the route while its §10.1
/// goodbye is in flight.
///
/// This is the facet of a withdrawing service's inertness that only the
/// `handle_service_timeout` gate closes. Discarding the queued transmits does
/// not reach it: `probe_defeated` survives the teardown, and the rename is
/// decided ABOVE every deadline check in the state machine — so one more tick
/// would move the very name the in-flight goodbye is retracting, and the route
/// table would mirror the move in the same borrow.
#[test]
fn a_latched_rename_cannot_move_the_name_a_goodbye_is_retracting() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let (h, at) = flood_victim(
    &mut e,
    "Printer._ipp._tcp.local.",
    "h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  // A conflicting authoritative response inside §8.1's window: the defeat is
  // latched, and the next timeout is the one that would rename.
  assert!(one_conflict(&mut e, &instance, at) >= 1);

  e.unregister_service(h, at);
  e.handle_service_timeout(h, after(at, 500)).unwrap();

  assert_eq!(
    e.service(h).map(crate::Service::name),
    Some(&instance),
    "a retiring route keeps the name its goodbye is built from"
  );
  while let Some(upd) = e.poll_service(h) {
    assert!(
      !upd.is_renamed(),
      "and the caller is told of no rename, because none happened"
    );
  }
}

#[test]
fn dual_stack_differing_subtype_goodbyes_emit_tailored_per_family_payloads() {
  use crate::service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff};

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("old._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs.add_subtype("_a").unwrap();
  recs.add_subtype("_b").unwrap();
  let sub_a = recs.subtype_names()[0].clone();
  let sub_b = recs.subtype_names()[1].clone();

  // IPv4 advertised ALL subtypes; IPv6 advertised ONLY `_a` (e.g. truncated
  // legacy reply before IPv6 full announce succeeded).
  let v4_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::All,
    false,
  );
  let v6_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_a.clone()]),
    false,
  );
  let owned = [v4_owned.clone(), v6_owned.clone()];
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs.clone(),
      owned: owned.clone(),
      multicast: owned,
    },
    t0,
    false,
  );

  // Poll #1 at t0: tailored IPv4-only goodbye containing BOTH `_a` and `_b`.
  let mut buf = [0u8; 1500];
  let tx1 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v4 tailored goodbye must be emitted first");
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());
  let r1 = MessageReader::try_parse(&buf[..tx1.len()]).unwrap();
  let o1: std::vec::Vec<_> = r1
    .answers()
    .map(|r| Name::from_wire_labels(r.name().labels()).unwrap())
    .collect();
  assert_eq!(o1.len(), 2);
  assert!(o1.iter().any(|n| n.same_owner(&sub_a)));
  assert!(o1.iter().any(|n| n.same_owner(&sub_b)));

  // Confirm IPv4 Sent (even if caller passes Sent for v6 too, v6 was NOT
  // offered tx1 so v6 debt MUST remain untouched at 3!).
  e.note_withdrawal_sends(
    tx1.token(),
    t0,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Sent,
  );
  assert_eq!(e.detached_withdrawal_owed_for(&inst), Some([2, 3]));

  // Poll #2 at the SAME t0: tailored IPv6-only goodbye containing ONLY `_a`
  // (never over-withdrawing `_b` on IPv6!).
  let tx2 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v6 tailored goodbye must immediately follow at t0");
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  let r2 = MessageReader::try_parse(&buf[..tx2.len()]).unwrap();
  let o2: std::vec::Vec<_> = r2
    .answers()
    .map(|r| Name::from_wire_labels(r.name().labels()).unwrap())
    .collect();
  assert_eq!(o2.len(), 1);
  assert!(o2[0].same_owner(&sub_a));

  // Confirm IPv6 Sent -> v6 debt decrements 3 -> 2 while v4 stays at 2.
  e.note_withdrawal_sends(
    tx2.token(),
    t0,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::Sent,
  );
  assert_eq!(e.detached_withdrawal_owed_for(&inst), Some([2, 2]));
  assert!(e.poll_withdrawal_transmit(t0, &mut buf).is_none());

  // Reclaim-cancel: a replacement announcing `inst` with subtype `_a` retires
  // IPv6's debt completely (`_a` superseded -> owed[v6] = 0) while IPv4 still
  // owes `_b` alone.
  let mut repl_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  repl_recs.add_subtype("_a").unwrap();
  let repl_h = e
    .try_register_service(ServiceSpec::new(repl_recs), t0)
    .unwrap();
  e.note_service_announced_for_test(repl_h, true, &[], &[]);
  assert_eq!(e.detached_withdrawal_owed_for(&inst), Some([2, 0]));

  let t1 = t0 + core::time::Duration::from_secs(1);
  let tx3 = e
    .poll_withdrawal_transmit(t1, &mut buf)
    .expect("v4 must still retract remaining `_b`");
  assert!(tx3.debt().v4_owed() && !tx3.debt().v6_owed());
  let r3 = MessageReader::try_parse(&buf[..tx3.len()]).unwrap();
  let o3: std::vec::Vec<_> = r3
    .answers()
    .map(|r| Name::from_wire_labels(r.name().labels()).unwrap())
    .collect();
  assert_eq!(o3.len(), 1);
  assert!(o3[0].same_owner(&sub_b));
}

#[test]
fn reclaim_between_poll_and_confirm_does_not_transfer_writeoff_to_unoffered_family() {
  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("old._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs.add_subtype("_a").unwrap();
  recs.add_subtype("_b").unwrap();
  let sub_a = recs.subtype_names()[0].clone();
  let sub_b = recs.subtype_names()[1].clone();

  // IPv4 advertised only `_a`; IPv6 advertised both `_a` and `_b`.
  let v4_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_a.clone()]),
    false,
  );
  let v6_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::All,
    false,
  );
  let owned = [v4_owned, v6_owned];
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs,
      owned: owned.clone(),
      multicast: owned,
    },
    t0,
    false,
  );

  // Poll #1 offers an IPv4-only tailored datagram (`_a`).
  let mut buf = [0u8; 1500];
  let tx1 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v4 tailored goodbye due");
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());

  // Before tx1 is confirmed, a replacement announcing `_a` reclaims IPv4's
  // entire remaining exposure, clearing IPv4's debt and offered bit while IPv6
  // still owes `_b`.
  let mut repl_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  repl_recs.add_subtype("_a").unwrap();
  let repl_h = e
    .try_register_service(ServiceSpec::new(repl_recs), t0)
    .unwrap();
  e.note_service_announced_for_test(repl_h, true, &[], &[]);
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS])
  );

  // Confirming the invalidated IPv4 offer with a NoSocket placeholder on the
  // unoffered IPv6 family must be a no-op and preserve IPv6's debt.
  e.note_withdrawal_result(
    tx1.token(),
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::NoSocket,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "an invalidated offer must never transfer an unoffered NoSocket write-off to IPv6"
  );

  // Poll #2 immediately emits IPv6's tailored goodbye for `_b`.
  let tx2 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v6 goodbye for _b must remain scheduled");
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  let r2 = MessageReader::try_parse(&buf[..tx2.len()]).unwrap();
  let o2: std::vec::Vec<_> = r2
    .answers()
    .map(|r| Name::from_wire_labels(r.name().labels()).unwrap())
    .collect();
  assert_eq!(o2.len(), 1);
  assert!(o2[0].same_owner(&sub_b));

  // Confirm IPv6 once, then verify a duplicate confirmation is a no-op.
  e.note_withdrawal_result(
    tx2.token(),
    t0,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t0 },
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS - 1])
  );
  e.note_withdrawal_result(
    tx2.token(),
    t0,
    FamilyAttempt::NoSocket,
    FamilyAttempt::NoSocket,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS - 1]),
    "duplicate confirmation must not modify remaining debt"
  );
}

#[test]
fn non_advancing_retry_does_not_starve_other_family() {
  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };
  use rand::SeedableRng;

  #[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
  struct BoundedMs(u64);

  impl crate::Instant for BoundedMs {
    fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
      let ms = u64::try_from(dur.as_millis()).ok()?;
      let next = self.0.checked_add(ms)?;
      (next <= 2_500).then_some(Self(next))
    }

    fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
      self
        .0
        .checked_sub(earlier.0)
        .map(core::time::Duration::from_millis)
    }
  }

  #[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
  struct CoarseSecs(u64);

  impl crate::Instant for CoarseSecs {
    fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
      self.0.checked_add(dur.as_secs()).map(Self)
    }

    fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
      self
        .0
        .checked_sub(earlier.0)
        .map(core::time::Duration::from_secs)
    }
  }

  fn make_handoff() -> (Name, RenameGoodbyeHandoff) {
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str("old._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("h.local.").unwrap();
    let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
    recs.add_subtype("_a").unwrap();
    recs.add_subtype("_b").unwrap();
    let sub_a = recs.subtype_names()[0].clone();
    let v4_owned = EmittedRecords::with_emitted_subtypes(
      false,
      false,
      false,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      EmittedSubtypes::All,
      false,
    );
    let v6_owned = EmittedRecords::with_emitted_subtypes(
      false,
      false,
      false,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      EmittedSubtypes::Subset(std::vec![sub_a]),
      false,
    );
    let owned = [v4_owned, v6_owned];
    (
      inst,
      RenameGoodbyeHandoff {
        records: recs,
        owned: owned.clone(),
        multicast: owned,
      },
    )
  }

  // Case 1: bounded millisecond clock with 10 ms before its maximum (2500 ms).
  // The 20 ms retry backoff overflows, while the 2500 ms ceiling is representable.
  let mut ep_bounded: CustomEndp<BoundedMs> = Endpoint::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::from_seed([99u8; 32]),
  );
  let (inst, handoff) = make_handoff();
  ep_bounded.enqueue_rename_withdrawal(handoff, BoundedMs(500), false);
  let mut buf = [0u8; 1500];
  let now = BoundedMs(2_490);
  let tx1 = ep_bounded
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("v4 due at 2490 ms");
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());
  ep_bounded.note_withdrawal_result(
    tx1.token(),
    now,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::NoSocket,
  );

  // Immediately polling again at the same instant must select IPv6 rather than
  // repeating the blocked IPv4 datagram.
  let tx2 = ep_bounded
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("v6 must be selected at 2490 ms once v4 backs off to ceiling");
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  ep_bounded.note_withdrawal_result(
    tx2.token(),
    now,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: now },
  );
  assert_eq!(
    ep_bounded.detached_withdrawal_owed_for(&inst),
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS - 1
    ])
  );
  assert!(ep_bounded.poll_withdrawal_transmit(now, &mut buf).is_none());

  // At the ceiling (2500 ms), IPv4 still gets its final ceiling attempt.
  let tx3 = ep_bounded
    .poll_withdrawal_transmit(BoundedMs(2_500), &mut buf)
    .expect("v4 must still get its final attempt at ceiling");
  assert!(tx3.debt().v4_owed() && !tx3.debt().v6_owed());

  // Case 2: coarse 1-second clock where adding 20 ms returns the same instant.
  let mut ep_coarse: CustomEndp<CoarseSecs> = Endpoint::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::from_seed([99u8; 32]),
  );
  let (_, handoff2) = make_handoff();
  let t0 = CoarseSecs(0);
  ep_coarse.enqueue_rename_withdrawal(handoff2, t0, false);
  let c1 = ep_coarse
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v4 due at t0");
  assert!(c1.debt().v4_owed() && !c1.debt().v6_owed());
  ep_coarse.note_withdrawal_result(
    c1.token(),
    t0,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::NoSocket,
  );
  let c2 = ep_coarse
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v6 must be selected at t0 on a coarse clock");
  assert!(!c2.debt().v4_owed() && c2.debt().v6_owed());
}

#[test]
fn zero_debt_withdrawal_exposes_immediate_deadline() {
  use crate::transmit::FamilyAttempt;

  let mut ep = build_endpoint();
  let t0 = StdInstant::now();
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Unadvertised._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep.try_register_service(ServiceSpec::new(recs), t0).unwrap();
  ep.unregister_service(h, t0);
  assert_eq!(
    ep.next_withdrawal_deadline(),
    Some(t0),
    "an unadvertised zero-debt withdrawal must wake immediately for drain"
  );
  assert_eq!(ep.poll_timeout(), Some(t0));

  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(t0, &mut done);
  assert_eq!(done, std::vec![h]);
  assert_eq!(ep.next_withdrawal_deadline(), None);

  // Also verify a fully-paid withdrawal exposes an immediate deadline before
  // drain_completed_withdrawals is invoked.
  let (h2, token) = withdrawing_route(&mut ep, t0);
  let mut buf = [0u8; 1500];
  let mut t = t0;
  for i in 0..super::super::WITHDRAWAL_SENDS {
    let r = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("withdrawal round due");
    assert_eq!(r.token(), token);
    ep.note_withdrawal_result(
      token,
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::Accepted { at: t },
    );
    if i + 1 < super::super::WITHDRAWAL_SENDS {
      t = t
        .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
        .unwrap();
    }
  }
  assert_eq!(ep.route_withdrawal_owed(h2), Some([0, 0]));
  assert_eq!(
    ep.next_withdrawal_deadline(),
    Some(t),
    "a newly settled zero-debt withdrawal must wake immediately rather than after another interval"
  );
}

#[test]
fn late_confirmation_crossing_ceiling_still_allows_one_final_attempt() {
  use crate::transmit::FamilyAttempt;

  let mut ep = build_endpoint();
  let t0 = StdInstant::now();
  let (h, token) = withdrawing_route(&mut ep, t0);
  let mut buf = [0u8; 1500];

  // Poll 10 ms before the 2 s ceiling (non-final poll).
  let t_pre = t0
    .checked_add_duration(
      super::super::WITHDRAWAL_CEILING - core::time::Duration::from_millis(10),
    )
    .unwrap();
  let pre = ep
    .poll_withdrawal_transmit(t_pre, &mut buf)
    .expect("pre-ceiling poll must be emitted");
  assert_eq!(pre.token(), token);

  // Confirm 1 ms AFTER the ceiling with WouldBlock (late confirmation).
  let t_late = t0
    .checked_add_duration(
      super::super::WITHDRAWAL_CEILING + core::time::Duration::from_millis(1),
    )
    .unwrap();
  ep.note_withdrawal_result(
    token,
    t_late,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::WouldBlock,
  );

  // The pre-ceiling poll was NOT the ceiling attempt: drain must hold the
  // route until one actual ceiling attempt is emitted.
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  ep.drain_completed_withdrawals(t_late, &mut done);
  assert!(
    done.is_empty(),
    "a late confirmation of a pre-ceiling poll must not consume the final ceiling attempt"
  );

  // Exactly one final ceiling attempt is emitted at t_late.
  let final_tx = ep
    .poll_withdrawal_transmit(t_late, &mut buf)
    .expect("owed families must still get one final ceiling attempt");
  assert_eq!(final_tx.token(), token);
  assert!(final_tx.debt().v4_owed() && final_tx.debt().v6_owed());
  assert!(
    ep.poll_withdrawal_transmit(t_late, &mut buf).is_none(),
    "final ceiling attempt must fire at most once"
  );

  ep.drain_completed_withdrawals(t_late, &mut done);
  assert_eq!(done, std::vec![h]);
}

#[test]
fn ipv4_only_sibling_does_not_cancel_ipv6_host_address_goodbye() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared.local.").unwrap();
  let shared_ip = Ipv4Addr::new(10, 0, 0, 9);

  let mut recs1 = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("S1._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs1.add_a(shared_ip);
  let s1 = e
    .try_register_service(ServiceSpec::new(recs1.clone()), t0)
    .unwrap();

  let mut recs2 = ServiceRecords::new(
    stype,
    Name::try_from_str("S2._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs2.add_a(shared_ip);
  let s2 = e
    .try_register_service(ServiceSpec::new(recs2), t0)
    .unwrap();

  // Drive sibling S2 to announce ONLY over IPv4 (no IPv6 socket).
  let mut t = t0;
  let mut buf = [0u8; 1500];
  for _ in 0..32 {
    e.handle_service_timeout(s2, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(s2, t, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        s2,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::NoSocket,
      );
    }
    if !e.sibling_retained_addrs_by_family(s1)[0].is_empty() {
      break;
    }
    t = e.poll_service_timeout(s2).expect("s2 scheduled").max(t);
  }
  assert_eq!(
    e.sibling_retained_addrs_by_family(s1),
    [
      std::vec![core::net::IpAddr::V4(shared_ip)],
      std::vec::Vec::new(),
    ],
    "IPv4-only sibling must retain the shared host address on IPv4 only"
  );

  // S1 advertised instance + host A over IPv4, and ONLY host A over IPv6
  // (e.g. after renaming and announcing the new instance only over IPv4).
  let v4_owned = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![shared_ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  let v6_owned = EmittedRecords::new(
    false,
    false,
    false,
    std::vec![shared_ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  let snap = WithdrawalSnapshot::announced(recs1, [v4_owned, v6_owned]);
  e.begin_withdrawal(s1, snap, t);

  // Poll #1: tailored IPv4-only goodbye carrying instance records while
  // RETAINING `shared_ip` (owned on IPv4 by live sibling S2).
  let tx1 = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v4 goodbye due");
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());
  let r1 = MessageReader::try_parse(&buf[..tx1.len()]).unwrap();
  assert!(
    !r1.answers().any(|r| r.rtype() == ResourceType::A),
    "v4 goodbye must retain the host A record still advertised by S2 on IPv4"
  );
  e.note_withdrawal_result(
    tx1.token(),
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert_eq!(
    e.route_withdrawal_owed(s1),
    Some([
      super::super::WITHDRAWAL_SENDS - 1,
      super::super::WITHDRAWAL_SENDS
    ]),
    "IPv6 debt must stay intact because S2 never advertised shared_ip on IPv6"
  );

  // Poll #2 at the SAME instant: tailored IPv6-only goodbye withdrawing
  // `shared_ip` with TTL=0 on IPv6.
  let tx2 = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v6 goodbye must immediately retract shared_ip on IPv6");
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  let r2 = MessageReader::try_parse(&buf[..tx2.len()]).unwrap();
  let withdrawn_a: std::vec::Vec<_> = r2
    .answers()
    .filter_map(|r| match r.rdata_view() {
      Ok(crate::wire::Rdata::A(a)) => {
        assert_eq!(r.ttl(), 0);
        assert!(names_match(&host, &r.name()));
        Some(a.addr())
      }
      _ => None,
    })
    .collect();
  assert_eq!(
    withdrawn_a,
    std::vec![shared_ip],
    "IPv6 goodbye must still emit TTL=0 A record when sibling advertised it only on IPv4"
  );
}

#[test]
fn partial_sibling_retention_clears_cache_flush_on_withdrawn_host_address() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared.local.").unwrap();
  let x = Ipv4Addr::new(10, 0, 0, 1);
  let y = Ipv4Addr::new(10, 0, 0, 2);

  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(x);
  recs_a.add_a(y);
  let ha = e
    .try_register_service(ServiceSpec::new(recs_a.clone()), t0)
    .unwrap();

  let mut recs_b = ServiceRecords::new(
    stype,
    Name::try_from_str("B._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs_b.add_a(x);
  recs_b.add_a(y);
  let hb = e
    .try_register_service(ServiceSpec::new(recs_b.clone()), t0)
    .unwrap();

  // Sibling B confirmed-advertised X on both families and Y on IPv4 only.
  {
    let (_, route_b) = e
      .services
      .iter_mut()
      .find(|(_, r)| r.handle() == hb)
      .unwrap();
    route_b.advertised_a = [std::vec![x, y], std::vec![x]];
  }

  // Service A advertised both X and Y on both families, then withdraws.
  let a_both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![x, y],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    ha,
    WithdrawalSnapshot::announced(recs_a, [a_both.clone(), a_both]),
    t0,
  );

  // Poll #1: IPv4 goodbye omits both X and Y (B retains both on IPv4).
  let mut buf = [0u8; 1500];
  let tx1 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v4 goodbye due");
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());
  let r1 = MessageReader::try_parse(&buf[..tx1.len()]).unwrap();
  assert!(!r1.answers().any(|r| r.rtype() == ResourceType::A));
  e.note_withdrawal_result(
    tx1.token(),
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::NoSocket,
  );

  // Poll #2: IPv6 goodbye withdraws ONLY Y with cache-flush CLEARED so a
  // receiver applying RFC 6762 §10.2 does not evict B's retained X.
  let tx2 = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("v6 goodbye due");
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  let r2 = MessageReader::try_parse(&buf[..tx2.len()]).unwrap();
  let mut saw_y = false;
  for rr in r2.answers() {
    if rr.rtype() == ResourceType::A {
      assert_eq!(rr.ttl(), 0);
      assert!(
        !rr.mdns_class().high_bit(),
        "partial host A goodbye must clear cache-flush so sibling's retained X survives §10.2"
      );
      let Ok(crate::wire::Rdata::A(a)) = rr.rdata_view() else {
        panic!("expected A rdata");
      };
      assert_eq!(a.addr(), y);
      saw_y = true;
    }
  }
  assert!(saw_y, "IPv6 goodbye must withdraw Y");

  // Once B also begins withdrawing (no live sibling remains on IPv6), B's IPv6
  // goodbye for X sets cache-flush again as the complete remaining RRset.
  let b_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![x, y],
    std::vec::Vec::new(),
    false,
    false,
  );
  let b_v6 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![x],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(hb, WithdrawalSnapshot::announced(recs_b, [b_v4, b_v6]), t0);
  e.note_withdrawal_result(
    tx2.token(),
    t0,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t0 },
  );
  // Drain B's v4 then v6 goodbye at t0.
  let b_tx1 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  e.note_withdrawal_result(
    b_tx1.token(),
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::NoSocket,
  );
  let b_tx2 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(!b_tx2.debt().v4_owed() && b_tx2.debt().v6_owed());
  let br2 = MessageReader::try_parse(&buf[..b_tx2.len()]).unwrap();
  let mut saw_b_x_flushed = false;
  for rr in br2.answers() {
    if rr.rtype() == ResourceType::A {
      assert_eq!(rr.ttl(), 0);
      assert!(rr.mdns_class().high_bit());
      if let Ok(crate::wire::Rdata::A(a)) = rr.rdata_view()
        && a.addr() == x
      {
        saw_b_x_flushed = true;
      }
    }
  }
  assert!(saw_b_x_flushed, "final sibling withdrawal must retract X");
}

#[test]
fn persistent_ipv4_wouldblock_with_25ms_polls_does_not_starve_ipv6_goodbye() {
  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("old._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_subtype("_a").unwrap();
  recs.add_subtype("_b").unwrap();
  let sub_a = recs.subtype_names()[0].clone();

  let v4_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::All,
    false,
  );
  let v6_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_a]),
    false,
  );
  let owned = [v4_owned, v6_owned];
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs,
      owned: owned.clone(),
      multicast: owned,
    },
    t0,
    false,
  );

  // Poll ONCE every 25 ms with IPv4 persistently returning WouldBlock (20 ms
  // backoff) while IPv6 accepts. IPv6 must complete its entire 3-round budget
  // well before the 2 s ceiling.
  let mut buf = [0u8; 1500];
  let ceiling = t0
    .checked_add_duration(super::super::WITHDRAWAL_CEILING)
    .unwrap();
  let mut t = t0;
  let mut v6_completed_at: Option<StdInstant> = None;
  for _ in 0..80 {
    if t >= ceiling {
      break;
    }
    if let Some(tx) = e.poll_withdrawal_transmit(t, &mut buf) {
      let v4_res = if tx.debt().v4_owed() {
        FamilyAttempt::WouldBlock
      } else {
        FamilyAttempt::NoSocket
      };
      let v6_res = if tx.debt().v6_owed() {
        FamilyAttempt::Accepted { at: t }
      } else {
        FamilyAttempt::NoSocket
      };
      e.note_withdrawal_result(tx.token(), t, v4_res, v6_res);
    }
    if e.detached_withdrawal_owed_for(&inst) == Some([super::super::WITHDRAWAL_SENDS, 0]) {
      v6_completed_at = Some(t);
      break;
    }
    t = t
      .checked_add_duration(core::time::Duration::from_millis(25))
      .unwrap();
  }
  assert!(
    v6_completed_at.is_some_and(|done| done < ceiling),
    "IPv6 must finish its full goodbye budget before the ceiling despite 25 ms IPv4 WouldBlock retries"
  );
}

#[test]
fn mixed_all_and_subset_duplicate_subtypes_fit_in_512b_goodbye() {
  use crate::service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff};

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("dup._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
  for _ in 0..40 {
    recs.add_subtype("_a").unwrap();
  }
  let sub_a = recs.subtype_names()[0].clone();

  let v4_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::All,
    false,
  );
  let v6_owned = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_a.clone()]),
    false,
  );
  let owned = [v4_owned, v6_owned];
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs,
      owned: owned.clone(),
      multicast: owned,
    },
    t0,
    false,
  );

  // With 40 duplicate configured subtypes, deduplication inside write_goodbye
  // must keep the shared dual-stack goodbye well inside a 512-byte buffer.
  let mut buf = [0u8; 512];
  let tx = e
    .poll_withdrawal_transmit(t0, &mut buf)
    .expect("deduplicated All/Subset goodbye must fit in 512 bytes");
  assert!(tx.debt().v4_owed() && tx.debt().v6_owed());
  let r = MessageReader::try_parse(&buf[..tx.len()]).unwrap();
  let owners: std::vec::Vec<_> = r
    .answers()
    .map(|rr| {
      assert_eq!(rr.ttl(), 0);
      Name::from_wire_labels(rr.name().labels()).unwrap()
    })
    .collect();
  assert_eq!(owners.len(), 1);
  assert!(owners[0].same_owner(&sub_a));
}

/// Regression for #146:
/// - NSEC-only exposure owes TTL=0 withdrawal rounds and emits the instance
///   NSEC with TTL=0 in Additional (no answers);
/// - per-family asymmetric NSEC exposure splits the goodbye payloads across
///   families rather than emitting TTL=0 NSEC on a family that never sent one;
/// - partial-NSEC reclaim keeps retracting NSEC on the family where the
///   replacement did not emit a superseding NSEC while cancelling the family
///   that did.
#[test]
fn nsec_only_exposure_and_per_family_asymmetry_withdraw_nsec_with_ttl0() {
  use crate::service::{EmittedRecords, RenameGoodbyeHandoff};

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("NsecOnly._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);

  // (1) NSEC-only on IPv4, nothing on IPv6 -> only IPv4 owes rounds, and the
  // emitted goodbye carries a TTL=0 NSEC in Additional.
  let nsec_only = EmittedRecords::new(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [nsec_only.clone(), EmittedRecords::default()]),
    t0,
    false,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([super::super::WITHDRAWAL_SENDS, 0]),
    "NSEC-only exposure on IPv4 owes IPv4 withdrawal rounds"
  );
  let mut buf = [0u8; 1500];
  let tx = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(tx.debt().v4_owed() && !tx.debt().v6_owed());
  let r = MessageReader::try_parse(&buf[..tx.len()]).unwrap();
  assert_eq!(r.answers().count(), 0);
  let nsecs: std::vec::Vec<_> = r
    .additional()
    .filter(|rr| rr.rtype() == ResourceType::Nsec)
    .collect();
  assert_eq!(nsecs.len(), 1);
  assert_eq!(nsecs[0].ttl(), 0);
  assert!(nsecs[0].mdns_class().high_bit());

  // (2) Asymmetric NSEC across families: both families emitted PTR, only IPv4
  // emitted NSEC -> payloads differ so they must be emitted in separate rounds.
  let mut e2 = build_endpoint();
  let v4_with_nsec = EmittedRecords::new(
    true,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  let v6_without_nsec = EmittedRecords::new(
    true,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  e2.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [v4_with_nsec, v6_without_nsec]),
    t0,
    false,
  );
  let tx1 = e2.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(
    tx1.debt().v4_owed() && !tx1.debt().v6_owed(),
    "asymmetric NSEC must split v4 and v6 into distinct goodbye rounds"
  );
  let r1 = MessageReader::try_parse(&buf[..tx1.len()]).unwrap();
  assert!(
    r1.additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() == 0)
  );
  e2.note_withdrawal_sends(
    tx1.token(),
    t0,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::WriteOff,
  );
  let tx2 = e2.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
  let r2 = MessageReader::try_parse(&buf[..tx2.len()]).unwrap();
  assert!(
    r2.additional().all(|rr| rr.rtype() != ResourceType::Nsec),
    "v6 never emitted NSEC so its goodbye must not emit a TTL=0 NSEC"
  );

  // (3) Partial-NSEC reclaim: detached item emitted NSEC on both families; a
  // replacement reclaims the name having emitted NSEC on IPv4 only -> IPv4 is
  // cancelled, IPv6 still owes its TTL=0 NSEC retraction.
  let mut e3 = build_endpoint();
  let both_full = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e3.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both_full.clone(), both_full]),
    t0,
    false,
  );
  let repl = e3
    .try_register_service(ServiceSpec::new(recs), t0)
    .unwrap();
  let v4_full = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  let v6_no_nsec = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  e3.reclaim_detached_goodbyes(repl, &inst, &v4_full, [Some(t0), None], false);
  e3.reclaim_detached_goodbyes(repl, &inst, &v6_no_nsec, [None, Some(t0)], false);
  assert_eq!(
    e3.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "IPv4 NSEC was superseded; IPv6 still owes TTL=0 NSEC withdrawal"
  );
  let tx3 = e3.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(!tx3.debt().v4_owed() && tx3.debt().v6_owed());
  let r3 = MessageReader::try_parse(&buf[..tx3.len()]).unwrap();
  assert_eq!(r3.answers().count(), 0);
  assert!(
    r3.additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() == 0)
  );
}

/// Regression: when a fixed buffer fits all positive goodbye records but fails
/// when appending the trailing TTL=0 NSEC (e.g. union of a tight-buffer
/// announcement without NSEC and a later KAS-filtered response with NSEC),
/// `poll_withdrawal_transmit` must split NSEC into its own independent
/// withdrawal lane so both positive records and the TTL=0 NSEC are retracted
/// cleanly rather than retrying the overflowing combined payload until ceiling.
#[test]
fn combined_goodbye_overflow_splits_positive_and_nsec_into_separate_datagrams() {
  use crate::service::{EmittedRecords, EmittedSubtypes, WithdrawalSnapshot};

  let mut e = build_endpoint();
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("TightBuf._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("tight.local.").unwrap();
  let ip = Ipv4Addr::new(192, 168, 1, 44);
  let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
  recs.add_a(ip);
  let big_txt = std::vec![b'x'; 220];
  recs.add_txt_segment(big_txt);

  let mut measure = [0u8; 1500];
  let pos_len = crate::service::write_goodbye(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &EmittedSubtypes::None,
    false,
    core::iter::once(ip),
    core::iter::empty(),
    true,
    true,
    true,
  )
  .unwrap();
  let full_len = crate::service::write_goodbye(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &EmittedSubtypes::None,
    true,
    core::iter::once(ip),
    core::iter::empty(),
    true,
    true,
    true,
  )
  .unwrap();
  assert!(
    pos_len < full_len,
    "precondition: NSEC adds bytes beyond positive-only goodbye"
  );

  let h = e
    .try_register_service(ServiceSpec::new(recs.clone()), t)
    .unwrap();
  let snap = WithdrawalSnapshot::announced(
    recs,
    on_both(
      EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      std::vec![ip],
      std::vec::Vec::new(),
    ),
  );
  e.begin_withdrawal(h, snap, t);

  // Buffer sized strictly to `pos_len`: fits positive records, rejects combined
  // positive + NSEC with `BufferTooSmall`.
  let mut tight = std::vec![0u8; pos_len];
  let mut saw_positive_rounds = 0u32;
  let mut saw_nsec_rounds = 0u32;
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    // Poll 1 at `t`: positive goodbye (PTR, SRV, TXT, A; 0 NSECs).
    let tx_pos = e
      .poll_withdrawal_transmit(t, &mut tight)
      .expect("positive goodbye must fit after splitting out NSEC");
    let r_pos = MessageReader::try_parse(&tight[..tx_pos.len()]).unwrap();
    assert!(
      r_pos.answers().count() >= 4,
      "positive goodbye must retract PTR/SRV/TXT/A"
    );
    assert!(
      r_pos.additional().all(|rr| rr.rtype() != ResourceType::Nsec),
      "split positive datagram carries no NSEC"
    );
    e.note_withdrawal_sends(
      tx_pos.token(),
      t,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
    saw_positive_rounds += 1;

    // Poll 2 immediately at the same `t`: standalone TTL=0 NSEC in Additional.
    let tx_nsec = e
      .poll_withdrawal_transmit(t, &mut tight)
      .expect("separated NSEC lane must emit standalone TTL=0 NSEC");
    let r_nsec = MessageReader::try_parse(&tight[..tx_nsec.len()]).unwrap();
    assert_eq!(r_nsec.answers().count(), 0);
    let nsecs: std::vec::Vec<_> = r_nsec
      .additional()
      .filter(|rr| rr.rtype() == ResourceType::Nsec)
      .collect();
    assert_eq!(nsecs.len(), 1);
    assert_eq!(nsecs[0].ttl(), 0);
    assert!(nsecs[0].mdns_class().high_bit());
    e.note_withdrawal_sends(
      tx_nsec.token(),
      t,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Sent,
    );
    saw_nsec_rounds += 1;

    e.drain_completed_withdrawals(t, &mut done);
    t = t
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap();
  }
  assert_eq!(saw_positive_rounds, u32::from(super::super::WITHDRAWAL_SENDS));
  assert_eq!(saw_nsec_rounds, u32::from(super::super::WITHDRAWAL_SENDS));
  assert_eq!(
    done,
    std::vec![h],
    "route frees cleanly once both split lanes complete"
  );
}

/// Regression: partial multicast delivery of a reclaiming replacement must
/// supersede the detached goodbye's NSEC on the delivered family immediately
/// (before `has_fully_announced` flips true), so the old goodbye cannot retract
/// the replacement's fresh NSEC while preserving NSEC debt on missed families
/// and dropped subtype PTRs.
#[test]
fn partial_delivery_supersedes_detached_nsec_per_family_before_full_announce() {
  use crate::service::{EmittedRecords, RenameGoodbyeHandoff};

  let mut e = build_endpoint();
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("PartialNsec._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("partial.local.").unwrap();

  let mut old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  old_recs.add_subtype("_old").unwrap();
  let old_sub = old_recs.subtype_names()[0].clone();
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      old_recs,
      on_both(
        EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          true,
          true,
        ),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );

  // Replacement reclaims `inst` without `_old`.
  let mut new_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  new_recs.add_a(Ipv4Addr::new(192, 168, 1, 77));
  let h = e.try_register_service(ServiceSpec::new(new_recs), now).unwrap();

  // Drive probing to Announcing(0).
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..20 {
    if matches!(svc_state(&e, h), crate::ServiceState::Announcing(0)) {
      break;
    }
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      e.note_service_delivery(h, now, TransmitDelivery::ALL);
    }
  }
  assert!(matches!(svc_state(&e, h), crate::ServiceState::Announcing(0)));

  // First announcement delivered on IPv4 ONLY: `has_fully_announced` is still
  // false, yet IPv4's live discovery records (service-type PTR, SRV, TXT, and
  // matching NSEC) must all be protected immediately from the old goodbye while
  // dropped subtype `_old` remains owed on IPv4 and everything remains owed on
  // IPv6.
  now = e.poll_service_timeout(h).unwrap_or(now).max(now);
  e.handle_service_timeout(h, now).unwrap();
  assert!(e.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
  e.note_service_delivery(h, now, TransmitDelivery::V4_ONLY);
  assert!(!e.service(h).unwrap().has_fully_announced().get());

  // Poll detached goodbye at `now`: v4 carries ONLY the dropped `_old` subtype
  // PTR (no live service-type PTR, SRV, TXT, or NSEC), while v6 still carries
  // the full predecessor set including service-type PTR and TTL=0 NSEC.
  let tx_v4 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(tx_v4.debt().v4_owed() && !tx_v4.debt().v6_owed());
  let r_v4 = MessageReader::try_parse(&buf[..tx_v4.len()]).unwrap();
  let v4_answers: std::vec::Vec<_> = r_v4.answers().collect();
  assert_eq!(
    v4_answers.len(),
    1,
    "IPv4 detached goodbye must withdraw ONLY the dropped subtype PTR after IPv4 announce"
  );
  assert_eq!(v4_answers[0].rtype(), ResourceType::Ptr);
  assert!(
    Name::from_wire_labels(v4_answers[0].name().labels())
      .is_some_and(|n| n.same_owner(&old_sub)),
    "IPv4 detached goodbye must not withdraw the live service-type PTR"
  );
  assert!(
    r_v4.additional().all(|rr| rr.rtype() != ResourceType::Nsec),
    "IPv4 detached goodbye must not emit TTL=0 NSEC after IPv4 announcement"
  );
  e.note_withdrawal_sends(
    tx_v4.token(),
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::WriteOff,
  );

  let tx_v6 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(!tx_v6.debt().v4_owed() && tx_v6.debt().v6_owed());
  let r_v6 = MessageReader::try_parse(&buf[..tx_v6.len()]).unwrap();
  assert!(
    r_v6.answers().any(|rr| rr.rtype() == ResourceType::Srv),
    "IPv6 missed the announcement so its detached goodbye still retracts SRV/PTR/TXT"
  );
  assert!(
    r_v6
      .additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() == 0),
    "IPv6 missed the announcement so its detached goodbye still retracts NSEC"
  );
  e.note_withdrawal_sends(
    tx_v6.token(),
    now,
    super::super::WithdrawalSend::WriteOff,
    super::super::WithdrawalSend::Sent,
  );

  // Next partial announcement delivered on IPv6 ONLY (alternating partial
  // delivery — `has_fully_announced` stays false, yet IPv6 now also retires
  // service-type PTR, SRV, TXT, and NSEC, leaving ONLY the dropped `_old`
  // subtype PTR on both families).
  now = e.poll_service_timeout(h).unwrap_or(now).max(now);
  e.handle_service_timeout(h, now).unwrap();
  assert!(e.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
  e.note_service_delivery(h, now, TransmitDelivery::V6_ONLY);
  assert!(!e.service(h).unwrap().has_fully_announced().get());

  // Advance to the next withdrawal schedule tick so both families are due again
  // (the rescue response may fire earlier than `WITHDRAWAL_INTERVAL`).
  now = e.next_withdrawal_deadline().unwrap_or(now).max(now);
  let tx_both = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(tx_both.debt().v4_owed() && tx_both.debt().v6_owed());
  let r_both = MessageReader::try_parse(&buf[..tx_both.len()]).unwrap();
  let both_answers: std::vec::Vec<_> = r_both.answers().collect();
  assert_eq!(
    both_answers.len(),
    1,
    "both families now carry ONLY the dropped subtype PTR"
  );
  assert!(
    Name::from_wire_labels(both_answers[0].name().labels())
      .is_some_and(|n| n.same_owner(&old_sub)),
    "dropped subtype PTR remains owed until drained"
  );
  assert!(
    r_both
      .additional()
      .all(|rr| rr.rtype() != ResourceType::Nsec),
    "both families now superseded NSEC even under alternating partial delivery"
  );

  // Control with NO dropped subtypes: alternating V4_ONLY then V6_ONLY cancels
  // the entire detached goodbye outright even though `has_fully_announced` stays
  // false.
  let mut e2 = build_endpoint();
  let mut t2 = StdInstant::now();
  let stype2 = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst2 = Name::try_from_str("Alternating._ipp._tcp.local.").unwrap();
  let host2 = Name::try_from_str("alt.local.").unwrap();
  let mut recs2 = ServiceRecords::new(stype2, inst2.clone(), host2, 631, 120);
  recs2.add_a(Ipv4Addr::new(192, 168, 1, 78));
  e2.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      recs2.clone(),
      on_both(
        EmittedRecords::new(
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
    t2,
    false,
  );
  let h2 = e2.try_register_service(ServiceSpec::new(recs2), t2).unwrap();
  for _ in 0..20 {
    if matches!(svc_state(&e2, h2), crate::ServiceState::Announcing(0)) {
      break;
    }
    t2 = e2.poll_service_timeout(h2).unwrap_or(t2).max(t2);
    e2.handle_service_timeout(h2, t2).unwrap();
    while let Ok(Some(_)) = e2.poll_service_transmit(h2, t2, &mut buf) {
      e2.note_service_delivery(h2, t2, TransmitDelivery::ALL);
    }
  }
  t2 = e2.poll_service_timeout(h2).unwrap_or(t2).max(t2);
  e2.handle_service_timeout(h2, t2).unwrap();
  assert!(e2.poll_service_transmit(h2, t2, &mut buf).unwrap().is_some());
  e2.note_service_delivery(h2, t2, TransmitDelivery::V4_ONLY);
  assert_eq!(
    e2.detached_withdrawal_owed_for(&inst2),
    Some([0, super::super::WITHDRAWAL_SENDS]),
    "IPv4 announcement cancels IPv4 debt while IPv6 keeps draining"
  );
  t2 = e2.poll_service_timeout(h2).unwrap_or(t2).max(t2);
  e2.handle_service_timeout(h2, t2).unwrap();
  assert!(e2.poll_service_transmit(h2, t2, &mut buf).unwrap().is_some());
  e2.note_service_delivery(h2, t2, TransmitDelivery::V6_ONLY);
  assert!(!e2.service(h2).unwrap().has_fully_announced().get());
  assert_eq!(
    e2.detached_withdrawal_owed_for(&inst2),
    None,
    "alternating V4_ONLY + V6_ONLY supersedes both families and cancels the detached item"
  );
}

/// Regression: when a same-name replacement changes SRV, TXT, or the RFC 6762
/// §6.1 NSEC bitmap within §10.2's 1-second cache-flush grace period (e.g.
/// reclaiming with its host name equal to the instance name and a new TXT
/// record while probing is disabled), supersession must NOT cancel the
/// predecessor's changed SRV, TXT, or NSEC withdrawals:
/// - Inside the 1 s grace window: matching PTR is retired immediately, while
///   changed SRV, TXT, and NSEC stay owed and drain explicitly with TTL=0 and
///   cache-flush cleared, evicting only the stale old entries from peer caches
///   while leaving the replacement's live entries intact (even if the
///   replacement immediately unregisters).
/// - Outside the 1 s grace window: a confirmed multicast send retires changed
///   unique RRtypes ONLY for the RRtypes that post-grace send actually emitted
///   (e.g. if NSEC was omitted under buffer pressure, old NSEC still drains).
#[test]
fn changed_nsec_bitmap_on_rapid_reclaim_retires_old_nsec_without_flushing_replacement() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    wire::ResourceClass,
  };

  let build_no_probe = || {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut e = build_no_probe();
  let mut peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let desk = Name::try_from_str("RapidReclaim._ipp._tcp.local.").unwrap();
  let old_host = Name::try_from_str("other.local.").unwrap();
  let ip = Ipv4Addr::new(192, 168, 1, 88);

  // Predecessor had `host = other.local.` and TXT `v=1` -> NSEC `{TXT, SRV}`.
  let mut old_recs = ServiceRecords::new(stype.clone(), desk.clone(), old_host, 631, 120);
  old_recs.add_a(ip);
  old_recs.add_txt_segment(b"v=1".to_vec());
  let mut buf = std::vec![0u8; 4096];
  let (n_old, wrote_old) = crate::service::respond::write_announce(&old_recs, &mut buf).unwrap();
  assert!(wrote_old);
  let _ = peer
    .handle(
      now,
      Received::new(peer_src, &buf[..n_old], Provenance::NotFromUs),
    )
    .unwrap();
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Nsec, ResourceClass::In),
    1
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Srv, ResourceClass::In),
    1
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Txt, ResourceClass::In),
    1
  );

  // Predecessor renames away, leaving a reclaimable detached goodbye.
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      old_recs.clone(),
      on_both(
        EmittedRecords::new(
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

  // Replacement rapidly reclaims `desk` with `host = desk` (SRV + NSEC changed)
  // and TXT `v=2` (TXT changed), with probing disabled.
  let mut repl_recs = ServiceRecords::new(stype, desk.clone(), desk.clone(), 631, 120);
  repl_recs.add_a(ip);
  repl_recs.add_txt_segment(b"v=2".to_vec());
  let repl = e
    .try_register_service(ServiceSpec::new(repl_recs.clone()), now)
    .unwrap();

  // Replacement announces within 1 second of `old`'s announcement so RFC 6762
  // §10.2's grace window preserves BOTH old and new SRV/TXT/NSEC in peer cache.
  let within_grace = now
    .checked_add_duration(core::time::Duration::from_millis(200))
    .unwrap();
  e.handle_service_timeout(repl, within_grace).unwrap();
  let tx_repl = e
    .poll_service_transmit(repl, within_grace, &mut buf)
    .unwrap()
    .expect("no-probe replacement announces immediately");
  let _ = peer
    .handle(
      within_grace,
      Received::new(peer_src, &buf[..tx_repl.size()], Provenance::NotFromUs),
    )
    .unwrap();
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Srv, ResourceClass::In),
    2,
    "precondition: §10.2 1-second grace window preserves both SRV targets"
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Txt, ResourceClass::In),
    2
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Nsec, ResourceClass::In),
    2
  );

  // Confirm replacement announcement inside grace: matching PTR is retired,
  // while changed SRV, TXT, and NSEC ALL stay owed!
  e.note_service_delivery(repl, within_grace, TransmitDelivery::ALL);
  let full_emitted = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&desk),
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
    "changed SRV/TXT/NSEC inside grace must NOT cancel predecessor withdrawal"
  );

  // Poll the detached goodbye: carries TTL=0 old SRV + old TXT + old NSEC,
  // zero PTRs, and `cache_flush == false` on every unique instance record.
  now = within_grace;
  let tx = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(tx.debt().v4_owed() && tx.debt().v6_owed());
  let bytes = &buf[..tx.len()];
  let r = MessageReader::try_parse(bytes).unwrap();
  assert!(
    r.answers().all(|rr| rr.rtype() != ResourceType::Ptr),
    "live matching service-type PTR was superseded"
  );
  let srvs: std::vec::Vec<_> = r
    .answers()
    .filter(|rr| rr.rtype() == ResourceType::Srv)
    .collect();
  let txts: std::vec::Vec<_> = r
    .answers()
    .filter(|rr| rr.rtype() == ResourceType::Txt)
    .collect();
  let nsecs: std::vec::Vec<_> = r
    .additional()
    .filter(|rr| rr.rtype() == ResourceType::Nsec)
    .collect();
  assert_eq!(srvs.len(), 1);
  assert_eq!(txts.len(), 1);
  assert_eq!(nsecs.len(), 1);
  assert_eq!(srvs[0].ttl(), 0);
  assert_eq!(txts[0].ttl(), 0);
  assert_eq!(nsecs[0].ttl(), 0);
  assert!(!srvs[0].mdns_class().high_bit());
  assert!(!txts[0].mdns_class().high_bit());
  assert!(!nsecs[0].mdns_class().high_bit());

  // Feed the TTL=0 goodbye into `peer`, then advance past the 1 s clamp:
  // only the stale old SRV, TXT, and NSEC are evicted; the replacement's live
  // SRV, TXT, and NSEC survive untouched.
  let _ = peer
    .handle(now, Received::new(peer_src, bytes, Provenance::NotFromUs))
    .unwrap();
  let after_clamp = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after_clamp);
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Srv, ResourceClass::In),
    1
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Txt, ResourceClass::In),
    1
  );
  assert_eq!(
    peer
      .cache
      .count_matching(&desk, ResourceType::Nsec, ResourceClass::In),
    1
  );

  // Even if the replacement immediately unregisters inside the grace window,
  // the detached goodbye for `old` remains active and drains independently.
  e.unregister_service(repl, within_grace);
  assert!(
    e.detached_withdrawal_owed_for(&desk).is_some(),
    "unregistering replacement does not drop predecessor's changed-identity cleanup"
  );

  // Post-grace supersession test: a replacement announcement confirmed >= 1 s
  // after rename with NSEC omitted under buffer pressure (`nsec = false`)
  // supersedes changed SRV/TXT via §10.2 cache-flush on that family while
  // keeping old NSEC owed until NSEC is emitted post-grace (or drains).
  let mut e2 = build_no_probe();
  let t0 = StdInstant::now();
  e2.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      old_recs,
      on_both(
        full_emitted.clone(),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    t0,
    false,
  );
  let repl2 = e2
    .try_register_service(ServiceSpec::new(repl_recs), t0)
    .unwrap();
  let past_grace = t0
    .checked_add_duration(core::time::Duration::from_millis(1100))
    .unwrap();
  let post_grace_no_nsec = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  e2.reclaim_detached_goodbyes(
    repl2,
    &desk,
    &post_grace_no_nsec,
    [Some(past_grace), None],
    false,
  );
  let tx_pg = e2.poll_withdrawal_transmit(past_grace, &mut buf).unwrap();
  assert!(tx_pg.debt().v4_owed() && !tx_pg.debt().v6_owed());
  let r_pg = MessageReader::try_parse(&buf[..tx_pg.len()]).unwrap();
  assert_eq!(
    r_pg.answers().count(),
    0,
    "post-grace IPv4 announcement flushed old SRV and TXT"
  );
  assert!(
    r_pg
      .additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() == 0),
    "omitted post-grace NSEC must keep old NSEC owed on IPv4"
  );
  // Once a post-grace announcement DOES emit NSEC on IPv4, IPv4's old NSEC is
  // retired while IPv6 stays owed.
  e2.reclaim_detached_goodbyes(
    repl2,
    &desk,
    &full_emitted,
    [Some(past_grace), None],
    false,
  );
  assert_eq!(
    e2.detached_withdrawal_owed_for(&desk),
    Some([0, super::super::WITHDRAWAL_SENDS])
  );
}

/// Regression: after an IPv4-only partial announcement, a multicast query
/// response confirmed on the missed family (IPv6) must immediately retire the
/// matching positive records it actually emitted (`PTR`, kept subtype `PTR`,
/// `SRV`, `NSEC`) on IPv6 so the predecessor's detached goodbye cannot delete
/// them, while preserving debt for KAS-suppressed records (`TXT`) and dropped
/// subtype PTRs (`_old`).
#[test]
fn multicast_query_response_on_missed_family_protects_live_records_from_detached_goodbye() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("QueryResp._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("qr.local.").unwrap();

  let mut old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  old_recs.add_subtype("_kept").unwrap();
  old_recs.add_subtype("_old").unwrap();
  old_recs.add_txt_segment(b"k=v".to_vec());
  let old_sub = old_recs.subtype_names()[1].clone();
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      old_recs,
      on_both(
        EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          true,
          true,
        ),
        std::vec::Vec::new(),
        std::vec::Vec::new(),
      ),
    ),
    now,
    false,
  );

  // Replacement reclaims `inst` with identical PTR/SRV/TXT/NSEC and `_kept`
  // (dropping `_old`), probing disabled so it starts in Announcing(0).
  let mut repl_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  repl_recs.add_subtype("_kept").unwrap();
  repl_recs.add_txt_segment(b"k=v".to_vec());
  repl_recs.add_a(Ipv4Addr::new(192, 168, 1, 91));
  let h = e
    .try_register_service(ServiceSpec::new(repl_recs.clone()), now)
    .unwrap();

  // First announcement lands on IPv4 ONLY: IPv4 retires matching records (leaving
  // only `_old`), while IPv6 still owes PTR/SRV/TXT/`_kept`/`_old`/NSEC.
  let mut buf = std::vec![0u8; 4096];
  now = e.poll_service_timeout(h).unwrap_or(now).max(now);
  e.handle_service_timeout(h, now).unwrap();
  assert!(e.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
  e.note_service_delivery(h, now, TransmitDelivery::V4_ONLY);
  assert!(matches!(svc_state(&e, h), crate::ServiceState::Announcing(0)));

  // While still Announcing(0), a peer sends a multicast query for `inst` with
  // a known-answer suppressing TXT (`k=v`, full TTL 120s).
  let mut qbuf = [0u8; 512];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  qb.push_txt_answer(&inst, 120, repl_recs.txt_segments(), false)
    .unwrap();
  let qlen = qb.finish().unwrap();
  let querier: core::net::SocketAddr = "192.168.1.99:5353".parse().unwrap();
  for _ in e
    .handle(
      now,
      Received::new(querier, &qbuf[..qlen], Provenance::NotFromUs),
    )
    .unwrap()
  {}

  // Drive the jittered response deadline (~20-120ms, well before the 1s
  // announcement retry) and confirm the multicast query response on IPv6 ONLY.
  now = e.poll_service_timeout(h).unwrap_or(now).max(now);
  e.handle_service_timeout(h, now).unwrap();
  let tx_resp = e
    .poll_service_transmit(h, now, &mut buf)
    .unwrap()
    .expect("jittered multicast response must be emitted");
  let r_resp = MessageReader::try_parse(&buf[..tx_resp.size()]).unwrap();
  assert!(
    r_resp.answers().any(|rr| rr.rtype() == ResourceType::Srv),
    "precondition: response carried SRV"
  );
  assert!(
    r_resp.answers().all(|rr| rr.rtype() != ResourceType::Txt),
    "precondition: known-answer suppressed TXT from the response"
  );
  e.note_service_delivery(h, now, TransmitDelivery::V6_ONLY);

  // Now poll the detached goodbye on IPv4 and IPv6:
  // - IPv4 owes ONLY `_old` subtype PTR.
  // - IPv6 retired PTR, SRV, `_kept`, and NSEC via the multicast query
  //   response, and STILL owes ONLY the KAS-suppressed `TXT` and dropped `_old`.
  let tx_v4 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(tx_v4.debt().v4_owed() && !tx_v4.debt().v6_owed());
  e.note_withdrawal_sends(
    tx_v4.token(),
    now,
    super::super::WithdrawalSend::Sent,
    super::super::WithdrawalSend::WriteOff,
  );

  let tx_v6 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(!tx_v6.debt().v4_owed() && tx_v6.debt().v6_owed());
  let r_v6 = MessageReader::try_parse(&buf[..tx_v6.len()]).unwrap();
  let v6_answers: std::vec::Vec<_> = r_v6.answers().collect();
  assert_eq!(
    v6_answers.len(),
    2,
    "IPv6 detached goodbye must carry ONLY KAS-suppressed TXT and dropped `_old` subtype PTR"
  );
  assert!(v6_answers.iter().any(|rr| rr.rtype() == ResourceType::Txt));
  assert!(v6_answers.iter().any(|rr| {
    rr.rtype() == ResourceType::Ptr
      && Name::from_wire_labels(rr.name().labels()).is_some_and(|n| n.same_owner(&old_sub))
  }));
  assert!(
    v6_answers.iter().all(|rr| rr.rtype() != ResourceType::Srv),
    "IPv6 multicast query response protected live SRV"
  );
  assert!(
    r_v6.additional().all(|rr| rr.rtype() != ResourceType::Nsec),
    "IPv6 multicast query response protected live NSEC"
  );
}

/// Regression: when a withdrawing service sends a TTL=0 host-address goodbye on
/// IPv6 while a live same-host sibling actively advertises that identical
/// address on IPv4 (IPv6 excused), confirming the IPv6 goodbye must schedule an
/// RFC 6762 §10.1 rescue response on the sibling within 20–120 ms so a
/// dual-stack shared-cache peer rescues the live address before the 1-second
/// expiry (including retrying on transient all-miss inside the rescue window).
#[test]
fn cross_family_sibling_goodbye_schedules_rescue_preserving_dual_stack_peer_cache() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = build_endpoint();
  let mut peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("dualstack.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 9);

  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("SvcA._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(ip);
  let ha = e
    .try_register_service(ServiceSpec::new(recs_a.clone()), now)
    .unwrap();

  let mut recs_b = ServiceRecords::new(
    stype,
    Name::try_from_str("SvcB._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs_b.add_a(ip);
  let hb = e.try_register_service(ServiceSpec::new(recs_b), now).unwrap();

  // Drive sibling B to Established with IPv4-only delivery (IPv6 excused),
  // feeding its IPv4 announcement into the dual-stack peer's shared cache.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..80 {
    if matches!(svc_state(&e, hb), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(hb).unwrap_or(now).max(now);
    e.handle_service_timeout(hb, now).unwrap();
    while let Ok(Some(tx)) = e.poll_service_transmit(hb, now, &mut buf) {
      let bytes = &buf[..tx.size()];
      let _ = peer
        .handle(now, Received::new(peer_src_v4, bytes, Provenance::NotFromUs))
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        hb,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::WouldBlock,
      );
    }
  }
  assert!(matches!(svc_state(&e, hb), crate::ServiceState::Established));
  // Advance past §6's 1-second spacing window so B is idle in Established.
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  assert!(
    peer.cache.contains(&host, ResourceType::A, ResourceClass::In),
    "precondition: dual-stack peer holds B's live host A record"
  );
  let long_refresh = e.poll_service_timeout(hb).unwrap();
  assert!(
    long_refresh
      .checked_duration_since(now)
      .is_some_and(|d| d > core::time::Duration::from_secs(10)),
    "precondition: Established B's periodic re-announce is far beyond 1 s"
  );

  // Service A advertised `ip` on both families and now withdraws.
  let a_both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    true,
  );
  e.begin_withdrawal(
    ha,
    WithdrawalSnapshot::announced(recs_a, [a_both.clone(), a_both]),
    now,
  );

  // Poll A's v4 goodbye (retains `ip` because B confirmed on v4), then A's v6
  // goodbye (retracts `ip` with TTL=0 on v6 because B never confirmed on v6).
  let tx_v4 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(tx_v4.debt().v4_owed() && !tx_v4.debt().v6_owed());
  e.note_withdrawal_result(
    tx_v4.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  let tx_v6 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(!tx_v6.debt().v4_owed() && tx_v6.debt().v6_owed());
  let v6_bytes = &buf[..tx_v6.len()];
  let r_v6 = MessageReader::try_parse(v6_bytes).unwrap();
  assert!(
    r_v6
      .answers()
      .any(|rr| rr.rtype() == ResourceType::A && rr.ttl() == 0),
    "precondition: A sent TTL=0 A on IPv6"
  );
  // Dual-stack peer receives A's IPv6 goodbye -> clamps shared `host A` to 1 s.
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v6, v6_bytes, Provenance::NotFromUs),
    )
    .unwrap();
  // Confirm A's IPv6 goodbye -> B must schedule a rescue within 120 ms!
  e.note_withdrawal_result(
    tx_v6.token(),
    now,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: now },
  );
  let rescue_due = e
    .poll_service_timeout(hb)
    .expect("live sibling B must schedule a goodbye rescue");
  assert!(
    rescue_due
      .checked_duration_since(now)
      .is_some_and(|d| d <= core::time::Duration::from_millis(120)),
    "rescue deadline must fall well inside §10.1's 1-second clamp"
  );

  // Transient all-miss on B's first rescue attempt must re-arm inside the 900 ms window.
  now = rescue_due;
  e.handle_service_timeout(hb, now).unwrap();
  assert!(e.poll_service_transmit(hb, now, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    hb,
    now,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::WouldBlock,
  );
  let retry_due = e
    .poll_service_timeout(hb)
    .expect("transient miss on rescue must retry inside the rescue window");
  assert!(
    retry_due
      .checked_duration_since(now)
      .is_some_and(|d| d <= core::time::Duration::from_millis(100)),
    "rescue retry must land well before the 1-second expiry"
  );

  // Second attempt succeeds on IPv4 ONLY: feed into dual-stack peer -> rescues
  // `host A` back to full TTL so it survives past the 1-second clamp!
  now = retry_due;
  e.handle_service_timeout(hb, now).unwrap();
  let tx_rescue = e
    .poll_service_transmit(hb, now, &mut buf)
    .unwrap()
    .expect("rescue retry must emit targeted host A response");
  assert_eq!(
    tx_rescue.min_family_gap(),
    core::time::Duration::from_secs(1),
    "positive goodbye rescue must carry RFC 6762 §6's 1-second minimum gap"
  );
  let r_rescue = MessageReader::try_parse(&buf[..tx_rescue.size()]).unwrap();
  assert!(
    r_rescue.answers().all(|rr| rr.rtype() == ResourceType::A),
    "sibling host-address rescue must emit ONLY the affected A record, not unrelated PTR/SRV/TXT"
  );
  assert_eq!(
    r_rescue.additional().count(),
    0,
    "sibling host-address rescue must not emit unrelated NSEC"
  );
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v4, &buf[..tx_rescue.size()], Provenance::NotFromUs),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    hb,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::WouldBlock,
  );

  let after_clamp = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after_clamp);
  assert!(
    peer.cache.contains(&host, ResourceType::A, ResourceClass::In),
    "sibling B's IPv4 rescue must keep host A alive in a dual-stack shared cache"
  );
}

/// Regression: when a detached predecessor goodbye transmits TTL=0 on IPv6 for
/// identical records that a live same-name replacement has already confirmed on
/// IPv4, confirming the IPv6 goodbye must schedule an immediate §10.1 rescue on
/// the replacement so dual-stack shared-cache peers keep the live replacement.
#[test]
fn cross_family_detached_goodbye_schedules_rescue_for_partial_replacement() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("RescueRepl._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("rr.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 168, 1, 92));

  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(
      recs.clone(),
      on_both(
        EmittedRecords::new(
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
  let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Replacement announces on IPv4 ONLY: cancels detached IPv4 debt while IPv6
  // stays owed; dual-stack peer caches the replacement from IPv4.
  let mut buf = std::vec![0u8; 4096];
  e.handle_service_timeout(repl, now).unwrap();
  let tx_ann = e
    .poll_service_transmit(repl, now, &mut buf)
    .unwrap()
    .expect("no-probe replacement announces at t0");
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v4, &buf[..tx_ann.size()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_service_delivery(repl, now, TransmitDelivery::V4_ONLY);
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([0, super::super::WITHDRAWAL_SENDS])
  );

  // Detached predecessor sends TTL=0 on IPv6 -> dual-stack peer clamps `inst`
  // to 1 s; confirming the IPv6 goodbye schedules a 20–120 ms rescue on `repl`.
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  assert!(!tx_gb.debt().v4_owed() && tx_gb.debt().v6_owed());
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v6, &buf[..tx_gb.len()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: now },
  );

  let rescue_due = e
    .poll_service_timeout(repl)
    .expect("replacement must schedule rescue after cross-family detached goodbye");
  assert!(
    rescue_due
      .checked_duration_since(now)
      .is_some_and(|d| d <= core::time::Duration::from_millis(120)),
    "rescue deadline must fire inside §10.1's 1-second clamp"
  );

  // Replacement sends rescue response (delivering on both IPv4 & IPv6):
  // dual-stack peer rescues all live records AND detached IPv6 debt cancels.
  now = rescue_due;
  e.handle_service_timeout(repl, now).unwrap();
  let tx_rescue = e
    .poll_service_transmit(repl, now, &mut buf)
    .unwrap()
    .expect("replacement must emit rescue response");
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v4, &buf[..tx_rescue.size()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_service_delivery(repl, now, TransmitDelivery::ALL);

  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    None,
    "dual-stack rescue also cancels remaining detached IPv6 goodbye debt"
  );
  let after_clamp = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after_clamp);
  assert!(peer.cache.contains(&inst, ResourceType::Srv, ResourceClass::In));
  assert!(peer.cache.contains(&inst, ResourceType::Txt, ResourceClass::In));
  assert!(peer.cache.contains(&inst, ResourceType::Nsec, ResourceClass::In));
}

/// Regression: when a rescue response fits all positive records into a tight
/// buffer while rolling back the trailing NSEC, delivery of the positives must
/// NOT clear the NSEC rescue obligation; the service must immediately follow up
/// with a compact standalone NSEC rescue within the rescue window.
#[test]
fn rescue_tight_buffer_follows_up_with_compact_standalone_nsec() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("TightNsec._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("tn.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_txt_segment(std::vec![b'z'; 220]);

  let mut measure = [0u8; 1500];
  let (pos_len, _) = crate::service::respond::write_rescue(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &[],
    false,
    false,
    false,
  )
  .unwrap();
  let (full_len, _) = crate::service::respond::write_rescue(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &[],
    false,
    false,
    true,
  )
  .unwrap();
  assert!(pos_len < full_len);

  let both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
    now,
    false,
  );
  let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Drive replacement to Established on IPv6 ONLY (so IPv4 detached debt stays
  // owed and `lifecycle_deadline` is ~96 s away; dual-stack peer caches
  // PTR/SRV/TXT/NSEC).
  let mut big = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
    e.handle_service_timeout(repl, now).unwrap();
    while let Ok(Some(tx_ann)) = e.poll_service_transmit(repl, now, &mut big) {
      let _ = peer
        .handle(
          now,
          Received::new(peer_src_v6, &big[..tx_ann.size()], Provenance::NotFromUs),
        )
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        repl,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, repl), crate::ServiceState::Established));

  // Advance 2 seconds (past §6's 1-second floor). Predecessor sends IPv4 goodbye.
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let tx_gb = e.poll_withdrawal_transmit(now, &mut big).unwrap();
  assert!(tx_gb.debt().v4_owed() && !tx_gb.debt().v6_owed());
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v4, &big[..tx_gb.len()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  // Rescue #1 into `tight` (fits positives only; NSEC rolls back).
  now = e.poll_service_timeout(repl).unwrap().max(now);
  let mut tight = std::vec![0u8; pos_len];
  let tx_pos = e
    .poll_service_transmit(repl, now, &mut tight)
    .unwrap()
    .expect("positives must emit into tight buffer");
  let r_pos = MessageReader::try_parse(&tight[..tx_pos.size()]).unwrap();
  assert_eq!(r_pos.answers().count(), 3);
  assert_eq!(r_pos.additional().count(), 0);
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v6, &tight[..tx_pos.size()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_service_delivery(repl, now, TransmitDelivery::V6_ONLY);

  // NSEC rescue obligation MUST survive and immediately emit a compact
  // standalone NSEC follow-up fitting in `tight` with zero driver gap.
  assert!(
    e.poll_service_timeout(repl).is_some_and(|d| d <= now),
    "omitted NSEC must remain scheduled immediately for compact follow-up"
  );
  let tx_nsec = e
    .poll_service_transmit(repl, now, &mut tight)
    .unwrap()
    .expect("compact standalone NSEC follow-up must fit in tight buffer");
  assert_eq!(tx_nsec.min_family_gap(), core::time::Duration::ZERO);
  let r_nsec = MessageReader::try_parse(&tight[..tx_nsec.size()]).unwrap();
  assert_eq!(r_nsec.answers().count(), 0);
  assert!(
    r_nsec
      .additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() > 0)
  );
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v6, &tight[..tx_nsec.size()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_service_delivery(repl, now, TransmitDelivery::V6_ONLY);

  // Advance past 1-second goodbye clamp: live NSEC survived in peer cache.
  let after = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after);
  assert!(peer.cache.contains(&inst, ResourceType::Nsec, ResourceClass::In));
}

/// Regression: if a replacement confirms on IPv4 BETWEEN `poll_withdrawal_transmit`
/// and `note_withdrawal_result` (reclaiming and removing the detached item),
/// confirming the already-encoded IPv4 goodbye must still schedule a rescue on
/// the replacement, and if IPv4 is `GateShut` on the first rescue attempt while
/// IPv6 delivers, IPv4 must still follow up once its 1-second §6 gap elapses.
#[test]
fn intervening_reclaim_between_poll_and_confirm_still_rescues_replacement() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut v4_peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("RaceRepl._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("race.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_txt_segment(std::vec![b'r'; 220]);

  let both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
    now,
    false,
  );
  let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Drive replacement to Established on IPv6 ONLY so `lifecycle_deadline` is
  // ~96 s away while detached IPv4 goodbye debt remains owed.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
    e.handle_service_timeout(repl, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(repl, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        repl,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, repl), crate::ServiceState::Established));
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    Some([super::super::WITHDRAWAL_SENDS, 0])
  );

  // 1. Poll the detached IPv4 goodbye BEFORE the replacement answers on IPv4.
  let mut gb_buf = std::vec![0u8; 1500];
  let tx_gb = e.poll_withdrawal_transmit(now, &mut gb_buf).unwrap();
  let gb_token = tx_gb.token();
  let gb_len = tx_gb.len();

  // 2. Intervening replacement answers a multicast query on IPv4, reclaiming
  // and REMOVING the detached withdrawal item completely.
  {
    use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        now,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
  }
  let repl_sent_at = e.poll_service_timeout(repl).unwrap().max(now);
  now = repl_sent_at;
  e.handle_service_timeout(repl, now).unwrap();
  let tx_resp = e.poll_service_transmit(repl, now, &mut buf).unwrap().unwrap();
  let _ = v4_peer
    .handle(
      now,
      Received::new(peer_src_v4, &buf[..tx_resp.size()], Provenance::NotFromUs),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    repl,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  assert_eq!(
    e.detached_withdrawal_owed_for(&inst),
    None,
    "precondition: reclaim removed the detached item before goodbye confirm"
  );

  // 3. The already-encoded IPv4 goodbye now lands on the wire and is confirmed
  // 150 ms later (clamping v4_peer to expire at `now + 1000 ms`, leaving a
  // 100 ms margin past `repl_sent_at + 1000 ms` for a split-packet retry).
  now = now
    .checked_add_duration(core::time::Duration::from_millis(150))
    .unwrap();
  let _ = v4_peer
    .handle(
      now,
      Received::new(peer_src_v4, &gb_buf[..gb_len], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_withdrawal_result(
    gb_token,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  // 4. Because ONLY IPv4 owes rescue (`per_family[0]`), scheduling paces
  // directly to `repl_sent_at + 1000 ms` (respecting §6's 1-second gap on IPv4
  // while still landing strictly before `now + 1000 ms` expiry!).
  let v4_due = e
    .poll_service_timeout(repl)
    .expect("intervening reclaim race must schedule IPv4 §6 floor follow-up");
  let expected_floor = repl_sent_at
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  assert_eq!(v4_due, expected_floor);

  // 5. Split-packet tight-buffer check on IPv4: measure positives-only buffer
  // so IPv4 rescue emits PTR/SRV/TXT while rolling back NSEC. Confirm on IPv4
  // -> positives clear from `per_family[0]` while NSEC STAYS owed on IPv4!
  let (pos_len, _) = crate::service::respond::write_rescue(
    e.service(repl).unwrap().records(),
    &mut buf,
    true,
    true,
    true,
    &[],
    false,
    false,
    false,
  )
  .unwrap();
  let mut tight = std::vec![0u8; pos_len];
  let tx_v4_pos = e
    .poll_service_transmit(repl, v4_due, &mut tight)
    .unwrap()
    .expect("IPv4 positives must emit into tight buffer");
  let _ = v4_peer
    .handle(
      v4_due,
      Received::new(
        peer_src_v4,
        &tight[..tx_v4_pos.size()],
        Provenance::NotFromUs,
      ),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    repl,
    v4_due,
    FamilyAttempt::Accepted { at: v4_due },
    FamilyAttempt::NoSocket,
  );
  assert!(
    e.service(repl).unwrap().has_pending_rescue(),
    "omitted NSEC must remain owed on IPv4 after IPv4 delivered positives only"
  );

  // 6. On the standalone NSEC follow-up, IPv4 transiently returns WouldBlock
  // while IPv6 accepts: IPv6 delivery MUST NOT clear IPv4's NSEC obligation!
  assert!(
    e.poll_service_transmit(repl, v4_due, &mut tight)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    repl,
    v4_due,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::Accepted { at: v4_due },
  );
  assert!(
    e.service(repl).unwrap().has_pending_rescue(),
    "IPv6-only delivery of standalone NSEC must NOT drop IPv4's NSEC obligation"
  );

  // 7. At the retry deadline (still before `now + 1000 ms` expiry), IPv4
  // accepts the standalone NSEC follow-up, clearing the obligation and keeping
  // both SRV and NSEC alive in `v4_peer`.
  let retry_due = e
    .poll_service_timeout(repl)
    .expect("IPv4 NSEC follow-up retry must be scheduled strictly past v4_due");
  assert!(retry_due > v4_due);
  let tx_v4_nsec = e
    .poll_service_transmit(repl, retry_due, &mut tight)
    .unwrap()
    .expect("standalone NSEC retry must fit in tight buffer");
  let _ = v4_peer
    .handle(
      retry_due,
      Received::new(
        peer_src_v4,
        &tight[..tx_v4_nsec.size()],
        Provenance::NotFromUs,
      ),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    repl,
    retry_due,
    FamilyAttempt::Accepted { at: retry_due },
    FamilyAttempt::NoSocket,
  );
  assert!(
    !e.service(repl).unwrap().has_pending_rescue(),
    "IPv4 NSEC confirmation must complete the split-packet rescue"
  );

  let after = retry_due
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  v4_peer.cache.sweep_expired(after);
  assert!(
    v4_peer
      .cache
      .contains(&inst, ResourceType::Srv, ResourceClass::In),
    "IPv4 peer must keep live replacement SRV after same-family goodbye race"
  );
  assert!(
    v4_peer
      .cache
      .contains(&inst, ResourceType::Nsec, ResourceClass::In),
    "IPv4 peer must keep live replacement NSEC after split-packet IPv4 follow-up"
  );
}

/// Regression: repeated 250 ms cross-family goodbyes must pace rescue
/// reassertions at least 1 second apart per RFC 6762 §6 (coalescing rounds 2
/// and 3 into one rescue before the 1-second clamp expires) and pick at most
/// one live sibling per shared host address.
#[test]
fn repeated_cross_family_goodbyes_pace_rescues_at_one_second_and_coalesce_siblings() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared-pace.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 22);

  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("PaceA._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(ip);
  let ha = e
    .try_register_service(ServiceSpec::new(recs_a.clone()), now)
    .unwrap();

  let mut recs_b1 = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("PaceB1._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs_b1.add_a(ip);
  let hb1 = e.try_register_service(ServiceSpec::new(recs_b1), now).unwrap();

  let mut recs_b2 = ServiceRecords::new(
    stype,
    Name::try_from_str("PaceB2._ipp._tcp.local.").unwrap(),
    host,
    633,
    120,
  );
  recs_b2.add_a(ip);
  let hb2 = e.try_register_service(ServiceSpec::new(recs_b2), now).unwrap();

  // Drive both B1 and B2 to Established on IPv6 ONLY, then advance 2 seconds past §6.
  let mut buf = std::vec![0u8; 4096];
  for h in [hb1, hb2] {
    let mut t_h = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      t_h = e.poll_service_timeout(h).unwrap_or(t_h).max(t_h);
      e.handle_service_timeout(h, t_h).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, t_h, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          t_h,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: t_h },
        );
      }
    }
    assert!(matches!(svc_state(&e, h), crate::ServiceState::Established));
    now = now.max(t_h);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // A withdraws IPv4-only (`ip` on v4).
  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    ha,
    WithdrawalSnapshot::announced(recs_a, [v4_exp, EmittedRecords::default()]),
    now,
  );

  // Round 1 at `t0`: exactly ONE sibling schedules a rescue.
  let t0 = now;
  let tx1 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx1.token(),
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::NoSocket,
  );
  let r1_b1 = e.service(hb1).unwrap().has_pending_rescue();
  let r1_b2 = e.service(hb2).unwrap().has_pending_rescue();
  assert!(
    r1_b1 ^ r1_b2,
    "at most one live shared-host sibling may schedule a rescue for the shared address"
  );
  let rescuer = if r1_b1 { hb1 } else { hb2 };
  let t_rescue1 = e.poll_service_timeout(rescuer).unwrap();
  assert!(e.poll_service_transmit(rescuer, t_rescue1, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    rescuer,
    t_rescue1,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::Accepted { at: t_rescue1 },
  );

  // Round 2 at `t0 + 250 ms`: rescue #2 must be paced >= 1 s after `t_rescue1`
  // AND before Round 2's `t0 + 1250 ms` clamp expiry.
  let t_r2 = t0
    .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
    .unwrap();
  let tx2 = e.poll_withdrawal_transmit(t_r2, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx2.token(),
    t_r2,
    FamilyAttempt::Accepted { at: t_r2 },
    FamilyAttempt::NoSocket,
  );
  let t_rescue2 = e.poll_service_timeout(rescuer).unwrap();
  assert!(
    t_rescue2
      .checked_duration_since(t_rescue1)
      .is_some_and(|gap| gap >= core::time::Duration::from_secs(1)),
    "consecutive rescues on the same transport must respect RFC 6762 §6's 1-second gap"
  );
  let r2_expiry = t_r2
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  assert!(
    t_rescue2 < r2_expiry,
    "paced rescue #2 must still land before Round 2's 1-second clamp expires"
  );

  // Round 3 at `t0 + 500 ms`: coalesces into the same `t_rescue2` without
  // scheduling a second sibling or violating the 1-second gap.
  let t_r3 = t_r2
    .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
    .unwrap();
  let tx3 = e.poll_withdrawal_transmit(t_r3, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx3.token(),
    t_r3,
    FamilyAttempt::Accepted { at: t_r3 },
    FamilyAttempt::NoSocket,
  );
  let other = if rescuer == hb1 { hb2 } else { hb1 };
  assert!(!e.service(other).unwrap().has_pending_rescue());
  assert_eq!(e.poll_service_timeout(rescuer), Some(t_rescue2));
}

/// Regression: on a coarse 125 ms clock where `now + 100 ms == now` while
/// `now + 950 ms > now`, an all-miss rescue must advance strictly past `now`
/// (never spinning at a fixed `now`) and clear cleanly at `until`.
#[test]
fn coarse_clock_all_miss_rescue_advances_strictly_without_spinning() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };
  use rand::SeedableRng;

  #[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
  struct Coarse125Ms(u64);

  impl crate::Instant for Coarse125Ms {
    fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
      let ticks = u64::try_from(dur.as_millis()).ok()? / 125;
      self.0.checked_add(ticks).map(Self)
    }

    fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
      self
        .0
        .checked_sub(earlier.0)
        .and_then(|d| d.checked_mul(125))
        .map(core::time::Duration::from_millis)
    }
  }

  let mut e: CustomEndp<Coarse125Ms> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::from_seed([99u8; 32]),
  );
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Coarse._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("coarse.local.").unwrap();
  let recs = ServiceRecords::new(stype, inst, host, 631, 120);

  let both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
    Coarse125Ms(0),
    false,
  );
  let repl = e
    .try_register_service(ServiceSpec::new(recs), Coarse125Ms(0))
    .unwrap();

  let mut buf = std::vec![0u8; 4096];
  let mut t_est = Coarse125Ms(0);
  for _ in 0..10 {
    if matches!(
      e.service(repl).unwrap().state(),
      crate::ServiceState::Established
    ) {
      break;
    }
    t_est = e.poll_service_timeout(repl).unwrap_or(t_est).max(t_est);
    e.handle_service_timeout(repl, t_est).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(repl, t_est, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        repl,
        t_est,
        FamilyAttempt::Accepted { at: t_est },
        FamilyAttempt::NoSocket,
      );
    }
  }
  assert!(matches!(
    e.service(repl).unwrap().state(),
    crate::ServiceState::Established
  ));

  // Advance 16 ticks (2 seconds) past Established so §6's 1 s floor has elapsed.
  let t = Coarse125Ms(t_est.0 + 16);
  let tx_gb = e.poll_withdrawal_transmit(t, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    t,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t },
  );

  let first_due = e.poll_service_timeout(repl).unwrap();
  assert!(
    e.poll_service_transmit(repl, first_due, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    repl,
    first_due,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::WouldBlock,
  );
  let retry_due = e
    .poll_service_timeout(repl)
    .expect("rescue retry should advance to rescue ceiling");
  assert!(
    retry_due > first_due,
    "coarse clock all-miss retry must advance strictly past now"
  );

  // At `retry_due` (= `until`), a second all-miss clears the rescue cleanly.
  assert!(
    e.poll_service_transmit(repl, retry_due, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    repl,
    retry_due,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::WouldBlock,
  );
  assert!(
    !e.service(repl).unwrap().has_pending_rescue(),
    "rescue must terminate cleanly at its ceiling without spinning"
  );
}

/// Regression: under `with_re_announce(false)`, once a sibling's announced
/// records have aged past their TTL, unregistering another same-host service
/// must NOT schedule an unsolicited multicast rescue on the silent sibling.
#[test]
fn expired_non_announcing_sibling_stays_silent_on_cross_family_goodbye() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new()
        .with_probe_unique_names(false)
        .with_re_announce(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("silent.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 33);

  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("SilentA._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    60,
  );
  recs_a.add_a(ip);
  let ha = e
    .try_register_service(ServiceSpec::new(recs_a.clone()), now)
    .unwrap();

  let mut recs_b = ServiceRecords::new(
    stype,
    Name::try_from_str("SilentB._ipp._tcp.local.").unwrap(),
    host,
    632,
    60,
  );
  recs_b.add_a(ip);
  let hb = e.try_register_service(ServiceSpec::new(recs_b), now).unwrap();

  // Drive sibling B to complete startup on IPv6 ONLY under `re_announce(false)`.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..40 {
    if matches!(svc_state(&e, hb), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(hb).unwrap_or(now).max(now);
    e.handle_service_timeout(hb, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(hb, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        hb,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, hb), crate::ServiceState::Established));
  assert_eq!(
    e.poll_service_timeout(hb),
    None,
    "precondition: non-announcing Established sibling is completely silent"
  );

  // Advance past B's 60-second TTL so peer caches have expired B's records.
  now = now
    .checked_add_duration(core::time::Duration::from_secs(65))
    .unwrap();
  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    ha,
    WithdrawalSnapshot::announced(recs_a, [v4_exp, EmittedRecords::default()]),
    now,
  );
  let tx = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  assert!(
    !e.service(hb).unwrap().has_pending_rescue(),
    "expired non-announcing sibling must NOT schedule an unsolicited rescue"
  );
  assert_eq!(e.poll_service_timeout(hb), None);
  assert!(e.poll_service_transmit(hb, now, &mut buf).unwrap().is_none());
}

/// Regression: when a dual-stack goodbye rescue uses a tight buffer that fits
/// positives OR standalone NSEC (not both), IPv4 accepting positives while IPv6
/// returns `WouldBlock` must immediately follow up with standalone NSEC for
/// IPv4 without being crowded out by IPv6's outstanding positives.
#[test]
fn blocked_family_does_not_strand_healthy_family_nsec_rescue() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut v4_peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("AsymTight._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("asym.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_txt_segment(std::vec![b'a'; 220]);

  let mut measure = [0u8; 1500];
  let (pos_len, _) = crate::service::respond::write_rescue(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &[],
    false,
    false,
    false,
  )
  .unwrap();
  let (full_len, _) = crate::service::respond::write_rescue(
    &recs,
    &mut measure,
    true,
    true,
    true,
    &[],
    false,
    false,
    true,
  )
  .unwrap();
  assert!(pos_len < full_len);

  let both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
    now,
    false,
  );
  let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Poll the detached dual-stack goodbye BEFORE replacement announces.
  let mut gb_buf = std::vec![0u8; 1500];
  let tx_gb = e.poll_withdrawal_transmit(now, &mut gb_buf).unwrap();
  let gb_token = tx_gb.token();
  let gb_len = tx_gb.len();

  // Replacement announces on BOTH IPv4 and IPv6 (reclaiming the detached item),
  // then advances > 1 s so §6's per-interface floor has elapsed on both.
  let mut big = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
    e.handle_service_timeout(repl, now).unwrap();
    while let Ok(Some(tx_ann)) = e.poll_service_transmit(repl, now, &mut big) {
      let _ = v4_peer
        .handle(
          now,
          Received::new(peer_src_v4, &big[..tx_ann.size()], Provenance::NotFromUs),
        )
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        repl,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, repl), crate::ServiceState::Established));
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Confirm the already-polled goodbye on BOTH families: both `per_family[0]`
  // and `per_family[1]` now owe `{ ptr, srv, txt, nsec }`.
  let _ = v4_peer
    .handle(
      now,
      Received::new(peer_src_v4, &gb_buf[..gb_len], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_withdrawal_result(
    gb_token,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::Accepted { at: now },
  );

  // Packet 1 into `tight`: emits positives only; IPv4 accepts while IPv6 is
  // blocked (`WouldBlock`).
  let rescue_due = e.poll_service_timeout(repl).unwrap().max(now);
  now = rescue_due;
  let mut tight = std::vec![0u8; pos_len];
  let tx_pos = e
    .poll_service_transmit(repl, now, &mut tight)
    .unwrap()
    .expect("positives must emit into tight buffer");
  let r_pos = MessageReader::try_parse(&tight[..tx_pos.size()]).unwrap();
  assert_eq!(r_pos.answers().count(), 3);
  assert_eq!(r_pos.additional().count(), 0);
  let _ = v4_peer
    .handle(
      now,
      Received::new(peer_src_v4, &tight[..tx_pos.size()], Provenance::NotFromUs),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    repl,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::WouldBlock,
  );

  // Packet 2 (immediately due at `now`!): must select IPv4's compact
  // standalone NSEC rather than refilling `tight` with IPv6's positives!
  assert!(
    e.poll_service_timeout(repl).is_some_and(|d| d <= now),
    "IPv4 standalone NSEC follow-up must be immediately due"
  );
  let tx_nsec = e
    .poll_service_transmit(repl, now, &mut tight)
    .unwrap()
    .expect("standalone NSEC must emit into tight buffer despite IPv6 positives owed");
  assert_eq!(tx_nsec.min_family_gap(), core::time::Duration::ZERO);
  let r_nsec = MessageReader::try_parse(&tight[..tx_nsec.size()]).unwrap();
  assert_eq!(r_nsec.answers().count(), 0);
  assert!(
    r_nsec
      .additional()
      .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() > 0),
    "follow-up packet must carry standalone live NSEC"
  );
  let _ = v4_peer
    .handle(
      now,
      Received::new(peer_src_v4, &tight[..tx_nsec.size()], Provenance::NotFromUs),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    repl,
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::WouldBlock,
  );

  // IPv6's outstanding positives remain queued for retry strictly past `now`
  // with a 1-second gap protecting IPv4.
  assert!(
    e.service(repl).unwrap().has_pending_rescue(),
    "IPv6 outstanding positives must be preserved after IPv4 finishes NSEC"
  );
  let v6_retry = e.poll_service_timeout(repl).unwrap();
  assert!(v6_retry > now);
  let tx_v6 = e
    .poll_service_transmit(repl, v6_retry, &mut tight)
    .unwrap()
    .expect("IPv6 retry must still emit its outstanding positives");
  assert_eq!(tx_v6.min_family_gap(), core::time::Duration::from_secs(1));
  let r_v6 = MessageReader::try_parse(&tight[..tx_v6.size()]).unwrap();
  assert_eq!(r_v6.answers().count(), 3);
  let _ = e.note_service_transmit_outcome(
    repl,
    v6_retry,
    FamilyAttempt::GateShut,
    FamilyAttempt::WouldBlock,
  );

  // Even with IPv6 persistently blocked, healthy IPv4 peer kept BOTH SRV and
  // NSEC past the 1-second goodbye clamp.
  let after = v6_retry
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  v4_peer.cache.sweep_expired(after);
  assert!(
    v4_peer
      .cache
      .contains(&inst, ResourceType::Srv, ResourceClass::In)
  );
  assert!(
    v4_peer
      .cache
      .contains(&inst, ResourceType::Nsec, ResourceClass::In)
  );
}

/// Regression: shared-host rescue coalescing must aggregate unexpired exposure
/// and latest multicast send times across ALL live same-host siblings before
/// classifying transports (for both A and AAAA, in both sibling registration
/// orders), so an IPv6-only sibling never shadows another sibling's same-family
/// IPv4 rescue obligation or violates RFC 6762 §6 on IPv4.
#[test]
fn shared_host_coalescing_preserves_same_family_obligation_in_both_orders() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  for v6_first in [true, false] {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut v4_peer = build_endpoint();
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("coalesce-order.local.").unwrap();
    let ip4 = Ipv4Addr::new(10, 0, 0, 71);
    let ip6: Ipv6Addr = "fd00::71".parse().unwrap();

    let mut recs_w = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str("CoalesceW._ipp._tcp.local.").unwrap(),
      host.clone(),
      631,
      120,
    );
    recs_w.add_a(ip4);
    recs_w.add_aaaa(ip6);
    let hw = e
      .try_register_service(ServiceSpec::new(recs_w.clone()), now)
      .unwrap();

    let make_sib = |inst_str: &str, port: u16| {
      let mut r = ServiceRecords::new(
        stype.clone(),
        Name::try_from_str(inst_str).unwrap(),
        host.clone(),
        port,
        120,
      );
      r.add_a(ip4);
      r.add_aaaa(ip6);
      r
    };
    let (h_v6, h_v4) = if v6_first {
      let a = e
        .try_register_service(
          ServiceSpec::new(make_sib("CoalesceV6._ipp._tcp.local.", 632)),
          now,
        )
        .unwrap();
      let b = e
        .try_register_service(
          ServiceSpec::new(make_sib("CoalesceV4._ipp._tcp.local.", 633)),
          now,
        )
        .unwrap();
      (a, b)
    } else {
      let b = e
        .try_register_service(
          ServiceSpec::new(make_sib("CoalesceV4._ipp._tcp.local.", 633)),
          now,
        )
        .unwrap();
      let a = e
        .try_register_service(
          ServiceSpec::new(make_sib("CoalesceV6._ipp._tcp.local.", 632)),
          now,
        )
        .unwrap();
      (a, b)
    };

    // Drive BOTH `h_v6` and `h_v4` to Established on IPv6 ONLY (so neither has
    // advertised on IPv4 yet when `hw` polls its IPv4 goodbye, and both have
    // `lifecycle_deadline` ~96 s away).
    let mut buf = std::vec![0u8; 4096];
    for h in [h_v6, h_v4] {
      let mut t_h = now;
      for _ in 0..10 {
        if matches!(svc_state(&e, h), crate::ServiceState::Established) {
          break;
        }
        t_h = e.poll_service_timeout(h).unwrap_or(t_h).max(t_h);
        e.handle_service_timeout(h, t_h).unwrap();
        while let Ok(Some(_)) = e.poll_service_transmit(h, t_h, &mut buf) {
          let _ = e.note_service_transmit_outcome(
            h,
            t_h,
            FamilyAttempt::NoSocket,
            FamilyAttempt::Accepted { at: t_h },
          );
        }
      }
      assert!(matches!(svc_state(&e, h), crate::ServiceState::Established));
      now = now.max(t_h);
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    // `hw` begins IPv4-only withdrawal and polls its IPv4 goodbye BEFORE `h_v4`
    // advertises on IPv4 (so `hw`'s goodbye retracts both `ip4` and `ip6` on IPv4).
    let v4_exp = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip4],
      std::vec![ip6],
      false,
      false,
    );
    e.begin_withdrawal(
      hw,
      WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
      now,
    );
    let mut gb_buf = std::vec![0u8; 1500];
    let tx_gb = e.poll_withdrawal_transmit(now, &mut gb_buf).unwrap();
    let gb_token = tx_gb.token();
    let gb_len = tx_gb.len();

    // Now `h_v4` answers a multicast query on IPv4 ONLY (`v4_peer` caches `ip4`
    // and `ip6` from `h_v4`) before `hw`'s goodbye hits the wire.
    {
      use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
      let mut qbuf = [0u8; 256];
      let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
        MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
      let qname = Name::try_from_str("CoalesceV4._ipp._tcp.local.").unwrap();
      qb.push_question(&qname, ResourceType::Any, ResourceClass::In, false)
        .unwrap();
      let qlen = qb.finish().unwrap();
      for _ in e
        .handle(
          now,
          Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
        )
        .unwrap()
      {}
    }
    let v4_sent_at = e.poll_service_timeout(h_v4).unwrap().max(now);
    e.handle_service_timeout(h_v4, v4_sent_at).unwrap();
    let tx_v4_resp = e
      .poll_service_transmit(h_v4, v4_sent_at, &mut buf)
      .unwrap()
      .expect("h_v4 must answer multicast query on IPv4");
    let _ = v4_peer
      .handle(
        v4_sent_at,
        Received::new(
          peer_src_v4,
          &buf[..tx_v4_resp.size()],
          Provenance::NotFromUs,
        ),
      )
      .unwrap();
    let _ = e.note_service_transmit_outcome(
      h_v4,
      v4_sent_at,
      FamilyAttempt::Accepted { at: v4_sent_at },
      FamilyAttempt::NoSocket,
    );

    // 200 ms later, `hw`'s already-polled IPv4 goodbye lands on `v4_peer` and
    // confirms on IPv4.
    let gb_at = v4_sent_at
      .checked_add_duration(core::time::Duration::from_millis(200))
      .unwrap();
    let _ = v4_peer
      .handle(
        gb_at,
        Received::new(peer_src_v4, &gb_buf[..gb_len], Provenance::NotFromUs),
      )
      .unwrap();
    e.note_withdrawal_result(
      gb_token,
      gb_at,
      FamilyAttempt::Accepted { at: gb_at },
      FamilyAttempt::NoSocket,
    );

    // Exactly ONE sibling schedules the coalesced rescue.
    let has_v6 = e.service(h_v6).unwrap().has_pending_rescue();
    let has_v4 = e.service(h_v4).unwrap().has_pending_rescue();
    assert!(
      has_v6 ^ has_v4,
      "v6_first={v6_first}: exactly one sibling must schedule the shared-host rescue"
    );
    let rescuer = if has_v6 { h_v6 } else { h_v4 };

    // Pacing MUST respect `h_v4`'s 1-second §6 floor on IPv4 (even when `h_v6`
    // is the chosen sender!) AND land before `gb_at + 1000 ms` expiry.
    let rescue_due = e.poll_service_timeout(rescuer).unwrap();
    let v4_floor = v4_sent_at
      .checked_add_duration(core::time::Duration::from_secs(1))
      .unwrap();
    let gb_expiry = gb_at
      .checked_add_duration(core::time::Duration::from_secs(1))
      .unwrap();
    assert!(
      rescue_due >= v4_floor,
      "v6_first={v6_first}: rescue must respect sibling's 1-second §6 floor on IPv4"
    );
    assert!(
      rescue_due < gb_expiry,
      "v6_first={v6_first}: rescue must still land before IPv4 goodbye clamp expires"
    );

    // Attempt 1 at `rescue_due`: IPv6 accepts while IPv4 returns `WouldBlock`.
    // IPv6 delivery MUST NOT clear IPv4's same-family A/AAAA obligation!
    assert!(
      e.poll_service_transmit(rescuer, rescue_due, &mut buf)
        .unwrap()
        .is_some()
    );
    let _ = e.note_service_transmit_outcome(
      rescuer,
      rescue_due,
      FamilyAttempt::WouldBlock,
      FamilyAttempt::Accepted { at: rescue_due },
    );
    assert!(
      e.service(rescuer).unwrap().has_pending_rescue(),
      "v6_first={v6_first}: IPv6-only rescue must NOT drop sibling's IPv4 obligation"
    );

    // Attempt 2 at retry deadline (< `gb_expiry`): IPv4 accepts, completing
    // the obligation and keeping BOTH A and AAAA alive in `v4_peer`.
    let retry_due = e.poll_service_timeout(rescuer).unwrap();
    assert!(retry_due > rescue_due && retry_due < gb_expiry);
    let tx_v4_rescue = e
      .poll_service_transmit(rescuer, retry_due, &mut buf)
      .unwrap()
      .expect("IPv4 retry must emit A and AAAA rescue");
    let _ = v4_peer
      .handle(
        retry_due,
        Received::new(
          peer_src_v4,
          &buf[..tx_v4_rescue.size()],
          Provenance::NotFromUs,
        ),
      )
      .unwrap();
    let _ = e.note_service_transmit_outcome(
      rescuer,
      retry_due,
      FamilyAttempt::Accepted { at: retry_due },
      FamilyAttempt::NoSocket,
    );
    assert!(
      !e.service(rescuer).unwrap().has_pending_rescue(),
      "v6_first={v6_first}: IPv4 confirmation must clear the remaining obligation"
    );

    let after = retry_due
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();
    v4_peer.cache.sweep_expired(after);
    assert!(
      v4_peer.cache.contains(&host, ResourceType::A, ResourceClass::In),
      "v6_first={v6_first}: IPv4 peer must retain A"
    );
    assert!(
      v4_peer
        .cache
        .contains(&host, ResourceType::Aaaa, ResourceClass::In),
      "v6_first={v6_first}: IPv4 peer must retain AAAA"
    );
  }
}

/// Regression: an already-due ordinary multicast response drains BEFORE a due
/// goodbye rescue so both coalesce into one packet without repeating records at
/// the same instant, and any ordinary multicast response whose records overlap
/// a rescue sent inside the last second defers until that 1-second §6 floor
/// expires.
#[test]
fn queued_query_response_coalesces_with_rescue_and_defers_within_one_second() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("CoalesceResp._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("cresp.local.").unwrap();
  let recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);

  let both = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
    now,
    false,
  );
  let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Drive replacement to Established on IPv6 ONLY, then advance 2 seconds.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
    e.handle_service_timeout(repl, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(repl, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        repl,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, repl), crate::ServiceState::Established));
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let send_query = |endp: &mut TestEndp, at: StdInstant| {
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in endp
      .handle(
        at,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
  };

  // Part A: both a query Response and a goodbye rescue are due at the same
  // instant -> ordinary Response emits first, satisfies the rescue, and a
  // second poll at the same instant emits NOTHING.
  let tx_gb1 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb1.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  send_query(&mut e, now);
  let both_due = now
    .checked_add_duration(core::time::Duration::from_millis(150))
    .unwrap();
  e.handle_service_timeout(repl, both_due).unwrap();
  assert!(e.service(repl).unwrap().has_pending_rescue());
  let tx_first = e
    .poll_service_transmit(repl, both_due, &mut buf)
    .unwrap()
    .expect("queued ordinary response must emit first");
  assert_eq!(tx_first.min_family_gap(), core::time::Duration::ZERO);
  let _ = e.note_service_transmit_outcome(
    repl,
    both_due,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: both_due },
  );
  assert!(
    !e.service(repl).unwrap().has_pending_rescue(),
    "ordinary response must clear the overlapping rescue obligation"
  );
  assert!(
    e.poll_service_transmit(repl, both_due, &mut buf)
      .unwrap()
      .is_none(),
    "no duplicate rescue packet may follow at the same instant"
  );

  // Part B: a rescue transmits first, and 50 ms later a query arrives -> the
  // overlapping ordinary multicast response must defer until `t_rescue + 1 s`.
  now = both_due
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let recs_b = e.service(repl).unwrap().records().clone();
  let v4_only_gb = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs_b, [v4_only_gb, EmittedRecords::default()]),
    now,
    false,
  );
  let tx_gb2 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb2.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  let t_rescue = e.poll_service_timeout(repl).unwrap().max(now);
  assert!(
    e.poll_service_transmit(repl, t_rescue, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    repl,
    t_rescue,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t_rescue },
  );
  assert!(!e.service(repl).unwrap().has_pending_rescue());

  let q_at = t_rescue
    .checked_add_duration(core::time::Duration::from_millis(50))
    .unwrap();
  // Part B simulates an IPv6-only transport (`NoSocket` on V4), so the query
  // arrives over IPv6 as well.
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  {
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        q_at,
        Received::new(peer_src_v6, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
  }
  let early_rd = e.poll_service_timeout(repl).unwrap();
  let rescue_floor = t_rescue
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  assert!(early_rd < rescue_floor);
  e.handle_service_timeout(repl, early_rd).unwrap();
  assert!(
    e.poll_service_transmit(repl, early_rd, &mut buf)
      .unwrap()
      .is_none(),
    "ordinary multicast response must defer rather than repeat rescued records inside 1 s"
  );
  assert_eq!(
    e.poll_service_timeout(repl),
    Some(rescue_floor),
    "deferred response must schedule directly at the 1-second §6 floor"
  );
  e.handle_service_timeout(repl, rescue_floor).unwrap();
  assert!(
    e.poll_service_transmit(repl, rescue_floor, &mut buf)
      .unwrap()
      .is_some(),
    "deferred response must emit once the 1-second §6 floor expires"
  );
}

/// Regression: when a withdrawing service releases host H with `[X]` while a
/// live replacement holds H with expanded `[X, Y]` (both A and AAAA), a
/// cross-family goodbye for `[X]` must rescue the replacement's COMPLETE
/// distinct A and AAAA RRsets (`[X, Y]`) with RFC 6762 §10.2's cache-flush bit
/// set on every member.
#[test]
fn replacement_address_set_expansion_rescues_complete_rrset_with_cache_flush() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::Rdata,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("expand.local.").unwrap();
  let x4 = Ipv4Addr::new(10, 0, 0, 81);
  let y4 = Ipv4Addr::new(10, 0, 0, 82);
  let x6: Ipv6Addr = "fd00::81".parse().unwrap();
  let y6: Ipv6Addr = "fd00::82".parse().unwrap();

  let mut old_recs = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("ExpandOld._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  old_recs.add_a(x4);
  old_recs.add_aaaa(x6);
  let h_old = e
    .try_register_service(ServiceSpec::new(old_recs.clone()), now)
    .unwrap();

  // Begin IPv4-only withdrawal on `h_old` so `host_addresses_disagree` skips it
  // and admits the live replacement with expanded `[x, y]` sets.
  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![x4],
    std::vec![x6],
    false,
    false,
  );
  e.begin_withdrawal(
    h_old,
    WithdrawalSnapshot::announced(old_recs, [v4_exp, EmittedRecords::default()]),
    now,
  );

  let mut new_recs = ServiceRecords::new(
    stype,
    Name::try_from_str("ExpandNew._ipp._tcp.local.").unwrap(),
    host,
    632,
    120,
  );
  new_recs.add_a(x4);
  new_recs.add_a(y4);
  new_recs.add_aaaa(x6);
  new_recs.add_aaaa(y6);
  let h_new = e
    .try_register_service(ServiceSpec::new(new_recs), now)
    .unwrap();

  // Drive replacement to Established on IPv6 ONLY, then advance > 1 s.
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, h_new), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h_new).unwrap_or(now).max(now);
    e.handle_service_timeout(h_new, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h_new, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        h_new,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, h_new), crate::ServiceState::Established));
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Predecessor withdraws `[x4, x6]` on IPv4 -> replacement schedules rescue.
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  let rescue_due = e.poll_service_timeout(h_new).unwrap().max(now);
  let tx_rescue = e
    .poll_service_transmit(h_new, rescue_due, &mut buf)
    .unwrap()
    .expect("replacement must emit complete host address rescue");

  let reader = MessageReader::try_parse(&buf[..tx_rescue.size()]).unwrap();
  assert_eq!(
    reader.additional().count(),
    0,
    "host address rescue must not emit unrelated additional records"
  );
  let mut got_a: std::vec::Vec<Ipv4Addr> = std::vec::Vec::new();
  let mut got_aaaa: std::vec::Vec<Ipv6Addr> = std::vec::Vec::new();
  for rr in reader.answers() {
    assert!(
      rr.mdns_class().high_bit(),
      "RFC 6762 §10.2 requires cache-flush set on every member of complete unique RRset ({:?})",
      rr.rtype()
    );
    match rr.rdata_view().unwrap() {
      Rdata::A(a) => got_a.push(a.addr()),
      Rdata::Aaaa(a) => got_aaaa.push(a.addr()),
      other => panic!("unexpected record in host address rescue: {other:?}"),
    }
  }
  assert_eq!(got_a, std::vec![x4, y4]);
  assert_eq!(got_aaaa, std::vec![x6, y6]);
}

/// Regression: any confirmed sibling multicast carrying a shared host address
/// must settle another sibling's scheduled host rescue on the delivered
/// families (preventing duplicate §6 repeats), and in the reverse direction a
/// confirmed host rescue must defer a same-host sibling's overlapping
/// `Announcement` until the post-handoff 1-second §6 floor expires.
#[test]
fn sibling_multicast_settles_host_rescue_and_rescue_defers_sibling_announcement() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("sib-race.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 91);

  let make_recs = |inst_str: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(inst_str).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip);
    r
  };

  let recs_w = make_recs("RaceW._ipp._tcp.local.", 631);
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let hs1 = e
    .try_register_service(
      ServiceSpec::new(make_recs("RaceS1._ipp._tcp.local.", 632)),
      now,
    )
    .unwrap();
  let hs2 = e
    .try_register_service(
      ServiceSpec::new(make_recs("RaceS2._ipp._tcp.local.", 633)),
      now,
    )
    .unwrap();

  // Drive S1 and S2 to Established on IPv6 ONLY, then advance 2 seconds.
  let mut buf = std::vec![0u8; 4096];
  for h in [hs1, hs2] {
    let mut t_h = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      t_h = e.poll_service_timeout(h).unwrap_or(t_h).max(t_h);
      e.handle_service_timeout(h, t_h).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, t_h, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          t_h,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: t_h },
        );
      }
    }
    assert!(matches!(svc_state(&e, h), crate::ServiceState::Established));
    now = now.max(t_h);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Part A: W withdraws on IPv4 -> schedules host-A rescue on one sibling (`rescuer`).
  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
    now,
  );
  let tx_gb1 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb1.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  let rescuer = if e.service(hs1).unwrap().has_pending_rescue() {
    hs1
  } else {
    hs2
  };
  let other = if rescuer == hs1 { hs2 } else { hs1 };
  assert!(e.service(rescuer).unwrap().has_pending_rescue());
  assert!(!e.service(other).unwrap().has_pending_rescue());

  // During `rescuer`'s jitter window, `other` answers an ordinary multicast
  // query on IPv6 (emitting `ip`) -> MUST settle `rescuer`'s pending host-A
  // rescue so `rescuer` does NOT repeat `A` on IPv6 milliseconds later!
  {
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    let qname = e.service(other).unwrap().records().instance().clone();
    qb.push_question(&qname, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        now,
        Received::new(peer_src_v6, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
  }
  let other_rd = e.poll_service_timeout(other).unwrap().max(now);
  e.handle_service_timeout(other, other_rd).unwrap();
  assert!(
    e.poll_service_transmit(other, other_rd, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    other,
    other_rd,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: other_rd },
  );
  assert!(
    !e.service(rescuer).unwrap().has_pending_rescue(),
    "ordinary sibling multicast on IPv6 must settle the selected sender's host-A rescue"
  );

  // Part B (reverse ordering): register a fresh third sibling S3 (in
  // Announcing(0)), advance 2 s past Part A, trigger a confirmed rescue on
  // `rescuer`, then verify S3's overlapping `Announcement` defers until
  // `t_rescue + 1 s`.
  let t_part_b = other_rd
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let tx_gb2 = e.poll_withdrawal_transmit(t_part_b, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb2.token(),
    t_part_b,
    FamilyAttempt::Accepted { at: t_part_b },
    FamilyAttempt::NoSocket,
  );
  let t_rescue = e.poll_service_timeout(rescuer).unwrap().max(t_part_b);
  assert!(
    e.poll_service_transmit(rescuer, t_rescue, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    rescuer,
    t_rescue,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t_rescue },
  );

  // Register S3 right after the rescue; S3's Announcement would fire at
  // t_rescue + 50 ms, which MUST defer until t_rescue + 1 s!
  let hs3 = e
    .try_register_service(
      ServiceSpec::new(make_recs("RaceS3._ipp._tcp.local.", 634)),
      t_part_b,
    )
    .unwrap();
  // Re-trigger one more rescue after S3 is registered so S3 receives the
  // sibling rescue spacing notification directly.
  let t_part_b2 = t_rescue
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let recs_w2 = make_recs("RaceW2._ipp._tcp.local.", 635);
  let hw2 = e
    .try_register_service(ServiceSpec::new(recs_w2.clone()), t_part_b2)
    .unwrap();
  let v4_exp2 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw2,
    WithdrawalSnapshot::announced(recs_w2, [v4_exp2, EmittedRecords::default()]),
    t_part_b2,
  );
  let tx_gb3 = e.poll_withdrawal_transmit(t_part_b2, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb3.token(),
    t_part_b2,
    FamilyAttempt::Accepted { at: t_part_b2 },
    FamilyAttempt::NoSocket,
  );
  let t_rescue2 = e.poll_service_timeout(rescuer).unwrap().max(t_part_b2);
  assert!(
    e.poll_service_transmit(rescuer, t_rescue2, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    rescuer,
    t_rescue2,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t_rescue2 },
  );
  let early = t_rescue2
    .checked_add_duration(core::time::Duration::from_millis(50))
    .unwrap();
  let floor = t_rescue2
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  e.handle_service_timeout(hs3, early).unwrap();
  assert!(
    e.poll_service_transmit(hs3, early, &mut buf)
      .unwrap()
      .is_none(),
    "sibling Announcement overlapping a recent host rescue must defer"
  );
  assert_eq!(
    e.poll_service_timeout(hs3),
    Some(floor),
    "deferred sibling Announcement must wake at the post-handoff 1-second floor"
  );
  e.handle_service_timeout(hs3, floor).unwrap();
  assert!(
    e.poll_service_transmit(hs3, floor, &mut buf)
      .unwrap()
      .is_some(),
    "deferred sibling Announcement must emit once the 1-second floor expires"
  );
}

/// Regression: under a strict driver that records EVERY successful handoff per
/// family, a recovered transport that previously accepted a disjoint NSEC
/// follow-up (or a disjoint KAS-filtered ordinary response) must still emit
/// its remaining positive rescue before expiry with `target_families`
/// withholding repeats on the already-served transport and `min_family_gap ==
/// ZERO` so its own disjoint handoff does not block it.
#[test]
fn recovered_transport_delivers_positive_rescue_after_split_nsec_and_disjoint_kas() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  // Part A: split NSEC + recovered IPv6 under a strict every-handoff gate.
  {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut v6_peer = build_endpoint();
    let mut now = StdInstant::now();
    let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str("RecoverSplit._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("rsplit.local.").unwrap();
    let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
    recs.add_txt_segment(std::vec![b'k'; 220]);

    let mut measure = [0u8; 1500];
    let (pos_len, _) = crate::service::respond::write_rescue(
      &recs,
      &mut measure,
      true,
      true,
      true,
      &[],
      false,
      false,
      false,
    )
    .unwrap();
    let both = EmittedRecords::new(
      true,
      true,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      true,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff::announced(recs.clone(), [both.clone(), both]),
      now,
      false,
    );
    let repl = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

    // Poll detached dual-stack goodbye BEFORE replacement announces.
    let mut gb_buf = std::vec![0u8; 1500];
    let tx_gb = e.poll_withdrawal_transmit(now, &mut gb_buf).unwrap();
    let gb_token = tx_gb.token();
    let gb_len = tx_gb.len();

    // Drive replacement to Established on BOTH families (`last_ann_at`).
    let mut big = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
      e.handle_service_timeout(repl, now).unwrap();
      while let Ok(Some(tx_ann)) = e.poll_service_transmit(repl, now, &mut big) {
        let _ = v6_peer
          .handle(
            now,
            Received::new(peer_src_v6, &big[..tx_ann.size()], Provenance::NotFromUs),
          )
          .unwrap();
        let _ = e.note_service_transmit_outcome(
          repl,
          now,
          FamilyAttempt::Accepted { at: now },
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    let last_ann_at = now;
    // Strict driver wire gate recording EVERY successful handoff per family.
    let mut strict_gate: [Option<StdInstant>; 2] = [Some(last_ann_at), Some(last_ann_at)];

    // 500 ms later, final matching goodbye lands on both families.
    let gb_at = last_ann_at
      .checked_add_duration(core::time::Duration::from_millis(500))
      .unwrap();
    let _ = v6_peer
      .handle(
        gb_at,
        Received::new(peer_src_v6, &gb_buf[..gb_len], Provenance::NotFromUs),
      )
      .unwrap();
    e.note_withdrawal_result(
      gb_token,
      gb_at,
      FamilyAttempt::Accepted { at: gb_at },
      FamilyAttempt::Accepted { at: gb_at },
    );

    // Rescue is due at `gb_at + 500 ms` (`last_ann_at + 1000 ms`).
    let t_rescue = e.poll_service_timeout(repl).unwrap();
    let mut tight = std::vec![0u8; pos_len];

    // Packet 1: positives into `tight`; IPv4 accepts, IPv6 returns `WouldBlock`.
    let tx_pos = e.poll_service_transmit(repl, t_rescue, &mut tight).unwrap().unwrap();
    assert_eq!(tx_pos.target_families(), [true, true]);
    strict_gate[0] = Some(t_rescue);
    let _ = e.note_service_transmit_outcome(
      repl,
      t_rescue,
      FamilyAttempt::Accepted { at: t_rescue },
      FamilyAttempt::WouldBlock,
    );

    // Packet 2: compact standalone NSEC; BOTH IPv4 and IPv6 accept (strict gate
    // records `t_rescue` on BOTH families!).
    let tx_nsec = e.poll_service_transmit(repl, t_rescue, &mut tight).unwrap().unwrap();
    assert_eq!(tx_nsec.min_family_gap(), core::time::Duration::ZERO);
    let _ = v6_peer
      .handle(
        t_rescue,
        Received::new(peer_src_v6, &tight[..tx_nsec.size()], Provenance::NotFromUs),
      )
      .unwrap();
    strict_gate[0] = Some(t_rescue);
    strict_gate[1] = Some(t_rescue);
    let _ = e.note_service_transmit_outcome(
      repl,
      t_rescue,
      FamilyAttempt::Accepted { at: t_rescue },
      FamilyAttempt::Accepted { at: t_rescue },
    );

    // Packet 3 (immediately due at `t_rescue`, because IPv6 recovered and
    // shrank its bucket on Packet 2 and IPv6's positives already cleared §6!):
    // `target_families` MUST be `[false, true]` (strictly withholding IPv4) AND
    // `min_family_gap` MUST be `Duration::ZERO` so IPv6's disjoint NSEC handoff
    // at `strict_gate[1] == Some(t_rescue)` does NOT gate it!
    let t_v6 = e.poll_service_timeout(repl).unwrap();
    assert_eq!(t_v6, t_rescue);
    assert!(
      t_v6 < gb_at
        .checked_add_duration(core::time::Duration::from_secs(1))
        .unwrap()
    );
    let tx_v6 = e
      .poll_service_transmit(repl, t_v6, &mut tight)
      .unwrap()
      .expect("recovered IPv6 must emit its remaining positives before expiry");
    assert_eq!(
      tx_v6.target_families(),
      [false, true],
      "already-served IPv4 must be withheld while recovered IPv6 receives positives"
    );
    assert_eq!(
      tx_v6.min_family_gap(),
      core::time::Duration::ZERO,
      "disjoint NSEC handoff on IPv6 must not gate IPv6's positive rescue"
    );
    let v6_admitted = tx_v6.min_family_gap().is_zero()
      || strict_gate[1].is_none_or(|g| {
        t_v6
          .checked_duration_since(g)
          .is_some_and(|d| d >= tx_v6.min_family_gap())
      });
    assert!(v6_admitted, "strict every-handoff wire gate must admit IPv6 positives");
    let _ = v6_peer
      .handle(
        t_v6,
        Received::new(peer_src_v6, &tight[..tx_v6.size()], Provenance::NotFromUs),
      )
      .unwrap();
    let _ = e.note_service_transmit_outcome(
      repl,
      t_v6,
      FamilyAttempt::GateShut,
      FamilyAttempt::Accepted { at: t_v6 },
    );
    assert!(!e.service(repl).unwrap().has_pending_rescue());

    let after = t_v6
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();
    v6_peer.cache.sweep_expired(after);
    assert!(
      v6_peer
        .cache
        .contains(&inst, ResourceType::Srv, ResourceClass::In)
    );
    assert!(
      v6_peer
        .cache
        .contains(&inst, ResourceType::Nsec, ResourceClass::In)
    );
  }

  // Part B: disjoint KAS-filtered ordinary Response leaves `{ ptr }` owed and
  // immediately emits `{ ptr }` with `min_family_gap() == ZERO` so a strict
  // driver gate does not block it.
  {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str("DisjointKas._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("dkas.local.").unwrap();
    let recs = ServiceRecords::new(stype.clone(), inst.clone(), host, 631, 120);

    // Predecessor exposed PTR only on IPv4 so goodbye retracts ONLY PTR.
    let ptr_only = EmittedRecords::new(
      true,
      false,
      false,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      false,
    );
    let repl = e.try_register_service(ServiceSpec::new(recs.clone()), now).unwrap();
    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, repl), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(repl).unwrap_or(now).max(now);
      e.handle_service_timeout(repl, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(repl, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          repl,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff::announced(recs, [ptr_only, EmittedRecords::default()]),
      now,
      false,
    );
    let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::NoSocket,
    );

    // Inject a query with a fresh PTR Known-Answer so the ordinary Response
    // emits SRV/TXT/NSEC (suppressing PTR completely!).
    let mut qbuf = [0u8; 512];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    qb.push_ptr_answer(&stype, 120, &inst).unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        now,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}

    let both_due = now
      .checked_add_duration(core::time::Duration::from_millis(150))
      .unwrap();
    e.handle_service_timeout(repl, both_due).unwrap();
    let tx_resp = e.poll_service_transmit(repl, both_due, &mut buf).unwrap().unwrap();
    let r_resp = MessageReader::try_parse(&buf[..tx_resp.size()]).unwrap();
    assert!(
      r_resp.answers().all(|rr| rr.rtype() != ResourceType::Ptr),
      "precondition: KAS suppressed PTR from the ordinary response"
    );
    let _ = e.note_service_transmit_outcome(
      repl,
      both_due,
      FamilyAttempt::NoSocket,
      FamilyAttempt::Accepted { at: both_due },
    );

    // Disjoint PTR rescue MUST emit immediately at `both_due` with
    // `min_family_gap() == ZERO` even though `Response` didn't shrink `{ ptr }`!
    let tx_ptr_rescue = e
      .poll_service_transmit(repl, both_due, &mut buf)
      .unwrap()
      .expect("disjoint PTR rescue must follow KAS-filtered response immediately");
    assert_eq!(tx_ptr_rescue.min_family_gap(), core::time::Duration::ZERO);
    let r_ptr = MessageReader::try_parse(&buf[..tx_ptr_rescue.size()]).unwrap();
    assert!(r_ptr.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
  }
}

/// Regression: retiring (via `unregister_service` or `force_remove_service`)
/// the sibling selected to send a shared-host rescue BEFORE its jitter
/// deadline must transfer the rescue obligation (preserving original deadline
/// and family masks) to a surviving eligible same-host sibling.
#[test]
fn retiring_selected_rescue_sender_transfers_obligation_to_surviving_sibling() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::ResourceClass,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut peer = build_endpoint();
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("transfer.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 95);

  let make_recs = |inst_str: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(inst_str).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip);
    r
  };

  let recs_w = make_recs("TransW._ipp._tcp.local.", 631);
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let hs1 = e
    .try_register_service(
      ServiceSpec::new(make_recs("TransS1._ipp._tcp.local.", 632)),
      now,
    )
    .unwrap();
  let hs2 = e
    .try_register_service(
      ServiceSpec::new(make_recs("TransS2._ipp._tcp.local.", 633)),
      now,
    )
    .unwrap();
  let hs3 = e
    .try_register_service(
      ServiceSpec::new(make_recs("TransS3._ipp._tcp.local.", 634)),
      now,
    )
    .unwrap();

  // Drive S1, S2, S3 to Established on IPv6 ONLY (peer caches host A), then advance 2 s.
  let mut buf = std::vec![0u8; 4096];
  for h in [hs1, hs2, hs3] {
    let mut t_h = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      t_h = e.poll_service_timeout(h).unwrap_or(t_h).max(t_h);
      e.handle_service_timeout(h, t_h).unwrap();
      while let Ok(Some(tx)) = e.poll_service_transmit(h, t_h, &mut buf) {
        let _ = peer
          .handle(
            t_h,
            Received::new(peer_src_v6, &buf[..tx.size()], Provenance::NotFromUs),
          )
          .unwrap();
        let _ = e.note_service_transmit_outcome(
          h,
          t_h,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: t_h },
        );
      }
    }
    assert!(matches!(svc_state(&e, h), crate::ServiceState::Established));
    now = now.max(t_h);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // W withdraws on IPv4 -> schedules rescue on S1.
  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
    now,
  );
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  let _ = peer
    .handle(
      now,
      Received::new(peer_src_v4, &buf[..tx_gb.len()], Provenance::NotFromUs),
    )
    .unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  assert!(e.service(hs1).unwrap().has_pending_rescue());
  let orig_due = e.poll_service_timeout(hs1).unwrap();

  // Retire S1 gracefully BEFORE `orig_due` -> obligation MUST transfer to S2
  // preserving `orig_due`!
  e.unregister_service(hs1, now);
  assert!(!e.service(hs1).unwrap().has_pending_rescue());
  assert!(
    e.service(hs2).unwrap().has_pending_rescue(),
    "unregistering selected rescue sender must transfer host rescue to surviving sibling S2"
  );
  assert_eq!(e.poll_service_timeout(hs2), Some(orig_due));

  // Force-remove S2 BEFORE `orig_due` -> obligation MUST transfer to S3
  // preserving `orig_due`!
  assert!(e.force_remove_service(hs2, now));
  assert!(
    e.service(hs3).unwrap().has_pending_rescue(),
    "force-removing selected rescue sender must transfer host rescue to surviving sibling S3"
  );
  assert_eq!(e.poll_service_timeout(hs3), Some(orig_due));

  // S3 emits the rescue at `orig_due`, keeping host A alive in dual-stack peer.
  let tx_rescue = e
    .poll_service_transmit(hs3, orig_due, &mut buf)
    .unwrap()
    .expect("surviving sibling S3 must emit transferred host-A rescue");
  let _ = peer
    .handle(
      orig_due,
      Received::new(peer_src_v6, &buf[..tx_rescue.size()], Provenance::NotFromUs),
    )
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    hs3,
    orig_due,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: orig_due },
  );
  let after = orig_due
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after);
  assert!(peer.cache.contains(&host, ResourceType::A, ResourceClass::In));
}

/// Regression: RFC 6762 §6 1-second spacing for overlapping ordinary responses
/// (on both self and same-host siblings) must measure from the post-handoff
/// confirm instant (`now`), never from the pre-syscall `Accepted.at` anchor.
#[test]
fn response_spacing_uses_post_handoff_timestamp_not_pre_syscall_anchor() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("posthandoff.local.").unwrap();
  let ip = Ipv4Addr::new(10, 0, 0, 96);

  let make_recs = |inst_str: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(inst_str).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip);
    r
  };

  let recs_w = make_recs("PostW._ipp._tcp.local.", 631);
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let hs1 = e
    .try_register_service(
      ServiceSpec::new(make_recs("PostS1._ipp._tcp.local.", 632)),
      now,
    )
    .unwrap();
  let hs2 = e
    .try_register_service(
      ServiceSpec::new(make_recs("PostS2._ipp._tcp.local.", 633)),
      now,
    )
    .unwrap();

  let mut buf = std::vec![0u8; 4096];
  for h in [hs1, hs2] {
    let mut t_h = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      t_h = e.poll_service_timeout(h).unwrap_or(t_h).max(t_h);
      e.handle_service_timeout(h, t_h).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, t_h, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          t_h,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: t_h },
        );
      }
    }
    now = now.max(t_h);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let v4_exp = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
    now,
  );
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );

  // S1 emits rescue sampled pre-syscall at `t_pre`, handed off 100 ms later
  // at `t_post`.
  let t_pre = e.poll_service_timeout(hs1).unwrap().max(now);
  assert!(e.poll_service_transmit(hs1, t_pre, &mut buf).unwrap().is_some());
  let t_post = t_pre
    .checked_add_duration(core::time::Duration::from_millis(100))
    .unwrap();
  let _ = e.note_service_transmit_outcome(
    hs1,
    t_post,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t_pre },
  );

  // Query both S1 and sibling S2 on IPv6 (matching their IPv6-only transport)
  // at `t_post + 50 ms`; at `t_pre + 1000 ms` (only 900 ms after handoff!),
  // unrescued instance records may emit immediately while host A MUST stay
  // deferred until `t_post + 1000 ms` on BOTH S1 and sibling S2!
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let q_at = t_post
    .checked_add_duration(core::time::Duration::from_millis(50))
    .unwrap();
  let pre_floor = t_pre
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let post_floor = t_post
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  for h in [hs1, hs2] {
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    let qname = e.service(h).unwrap().records().instance().clone();
    qb.push_question(&qname, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        q_at,
        Received::new(peer_src_v6, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    e.handle_service_timeout(h, pre_floor).unwrap();
    let tx_early = e
      .poll_service_transmit(h, pre_floor, &mut buf)
      .unwrap()
      .expect("unrescued instance records emit immediately while host A defers");
    let r_early = MessageReader::try_parse(&buf[..tx_early.size()]).unwrap();
    assert!(
      r_early.answers().all(|rr| rr.rtype() != ResourceType::A),
      "900 ms post-handoff must still withhold host A under RFC 6762 §6"
    );
    let _ = e.note_service_transmit_outcome(
      h,
      pre_floor,
      FamilyAttempt::NoSocket,
      FamilyAttempt::Accepted { at: pre_floor },
    );
    assert_eq!(
      e.poll_service_timeout(h),
      Some(post_floor),
      "host A deferral floor must anchor at post-handoff timestamp + 1 s"
    );
  }
  // Once the post-handoff 1-second floor expires, S1 emits host A (and
  // confirming S1's A at `post_floor` (after `q_at`) coalesces sibling S2's duplicate!).
  e.handle_service_timeout(hs1, post_floor).unwrap();
  let tx_post = e
    .poll_service_transmit(hs1, post_floor, &mut buf)
    .unwrap()
    .expect("deferred host A must emit once post-handoff 1-second floor expires");
  let r_post = MessageReader::try_parse(&buf[..tx_post.size()]).unwrap();
  assert!(
    r_post.answers().any(|rr| rr.rtype() == ResourceType::A),
    "post-floor follow-up must carry host A"
  );
  let _ = e.note_service_transmit_outcome(
    hs1,
    post_floor,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: post_floor },
  );
}

/// Regression: a long-lived A-only sibling must ignore unrelated AAAA rescues
/// on the same host (never storing historical AAAA addresses or falsely
/// deferring its own A-only responses).
#[test]
fn a_only_sibling_ignores_unrelated_aaaa_rescues_with_bounded_memory() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("bounded-sib.local.").unwrap();
  let a_ip = Ipv4Addr::new(10, 0, 0, 99);

  let mut a_only = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("LongAOnly._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  a_only.add_a(a_ip);
  let ha = e.try_register_service(ServiceSpec::new(a_only), now).unwrap();

  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, ha), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(ha).unwrap_or(now).max(now);
    e.handle_service_timeout(ha, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(ha, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        ha,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  assert!(matches!(svc_state(&e, ha), crate::ServiceState::Established));

  // Cycle 4 distinct AAAA-only pairs across the same host, each triggering a
  // cross-family AAAA rescue.
  for round in 1u16..=4 {
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();
    let ip6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, round);
    let mut w_rec = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(&std::format!("GenW{round}._ipp._tcp.local.")).unwrap(),
      host.clone(),
      700 + round,
      120,
    );
    w_rec.add_aaaa(ip6);
    let hw = e
      .try_register_service(ServiceSpec::new(w_rec.clone()), now)
      .unwrap();

    let mut r_rec = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(&std::format!("GenR{round}._ipp._tcp.local.")).unwrap(),
      host.clone(),
      800 + round,
      120,
    );
    r_rec.add_aaaa(ip6);
    let hr = e.try_register_service(ServiceSpec::new(r_rec), now).unwrap();

    for _ in 0..10 {
      if matches!(svc_state(&e, hr), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(hr).unwrap_or(now).max(now);
      e.handle_service_timeout(hr, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(hr, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          hr,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    let v4_exp = EmittedRecords::new(
      true,
      true,
      true,
      std::vec::Vec::new(),
      std::vec![ip6],
      false,
      false,
    );
    e.begin_withdrawal(
      hw,
      WithdrawalSnapshot::announced(w_rec, [v4_exp, EmittedRecords::default()]),
      now,
    );
    let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::NoSocket,
    );
    let t_res = e.poll_service_timeout(hr).unwrap().max(now);
    assert!(e.poll_service_transmit(hr, t_res, &mut buf).unwrap().is_some());
    let _ = e.note_service_transmit_outcome(
      hr,
      t_res,
      FamilyAttempt::NoSocket,
      FamilyAttempt::Accepted { at: t_res },
    );

    // Immediately after the AAAA rescue, A-only `ha` answers a query inside 1 s
    // without false deferral!
    let q_at = t_res
      .checked_add_duration(core::time::Duration::from_millis(20))
      .unwrap();
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    let qname = e.service(ha).unwrap().records().instance().clone();
    qb.push_question(&qname, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        q_at,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    let rd = e.poll_service_timeout(ha).unwrap();
    assert!(
      rd < t_res
        .checked_add_duration(core::time::Duration::from_secs(1))
        .unwrap()
    );
    e.handle_service_timeout(ha, rd).unwrap();
    assert!(
      e.poll_service_transmit(ha, rd, &mut buf).unwrap().is_some(),
      "round={round}: A-only sibling must not be deferred by unrelated AAAA rescues"
    );
    let _ = e.note_service_transmit_outcome(
      ha,
      rd,
      FamilyAttempt::Accepted { at: rd },
      FamilyAttempt::NoSocket,
    );
    now = rd;
    assert!(e.force_remove_service(hw, now));
    assert!(e.force_remove_service(hr, now));
  }
}

/// Regression: a recent host A rescue must NEVER suppress prompt RFC 6762
/// §8.1 / §6 probe defenses for a distinct instance name (at 10, 260, 510 ms),
/// and must enforce RFC 6762 §6's 250 ms probe-defense spacing while omitting
/// unrelated recently multicast records (including when `instance == host`).
#[test]
fn host_rescue_does_not_suppress_distinct_instance_probe_defense() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let build_probe = |owner: &Name, rival_host: &Name, port: u16| -> std::vec::Vec<u8> {
    let mut pbuf = [0u8; 512];
    let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
    pb.push_question(owner, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    pb.push_srv_authority(owner, 120, 0, 0, port, rival_host)
      .unwrap();
    let plen = pb.finish().unwrap();
    pbuf[..plen].to_vec()
  };

  // Part A: distinct instance X and host H.
  {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst_x = Name::try_from_str("InstX._ipp._tcp.local.").unwrap();
    let inst_w = Name::try_from_str("InstW._ipp._tcp.local.").unwrap();
    let host_h = Name::try_from_str("host-h.local.").unwrap();
    let rival = Name::try_from_str("rival.local.").unwrap();
    let ip = Ipv4Addr::new(10, 0, 1, 10);

    let mut recs_w = ServiceRecords::new(stype.clone(), inst_w, host_h.clone(), 631, 120);
    recs_w.add_a(ip);
    let mut recs_x = ServiceRecords::new(stype, inst_x.clone(), host_h, 632, 120);
    recs_x.add_a(ip);

    let hw = e
      .try_register_service(ServiceSpec::new(recs_w.clone()), now)
      .unwrap();
    let hx = e.try_register_service(ServiceSpec::new(recs_x), now).unwrap();

    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, hx), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(hx).unwrap_or(now).max(now);
      e.handle_service_timeout(hx, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(hx, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          hx,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    // W withdraws host A on IPv4 -> X rescues host H's A at `t0`.
    let v4_exp = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    );
    e.begin_withdrawal(
      hw,
      WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
      now,
    );
    let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::NoSocket,
    );
    let t0 = e.poll_service_timeout(hx).unwrap().max(now);
    assert!(e.poll_service_transmit(hx, t0, &mut buf).unwrap().is_some());
    let _ = e.note_service_transmit_outcome(
      hx,
      t0,
      FamilyAttempt::Accepted { at: t0 },
      FamilyAttempt::Accepted { at: t0 },
    );

    // Peer probes X with conflicting SRV at 10, 260, and 510 ms after `t0`.
    let probe = build_probe(&inst_x, &rival, 9999);
    for offset_ms in [10u64, 260, 510] {
      let at = t0
        .checked_add_duration(core::time::Duration::from_millis(offset_ms))
        .unwrap();
      for _ in e
        .handle(at, Received::new(peer_src_v4, &probe, Provenance::NotFromUs))
        .unwrap()
      {}
      assert_eq!(
        e.poll_service_timeout(hx),
        Some(at),
        "probe at +{offset_ms} ms must schedule an immediate defense"
      );
      let tx = e
        .poll_service_transmit(hx, at, &mut buf)
        .unwrap()
        .expect("probe defense must emit promptly without waiting for host A's 1 s floor");
      assert_eq!(tx.target_families(), [true, false]);
      assert_eq!(tx.min_family_gap(), core::time::Duration::ZERO);
      let reader = MessageReader::try_parse(&buf[..tx.size()]).unwrap();
      assert!(reader.answers().any(|rr| rr.rtype() == ResourceType::Srv));
      assert!(reader.answers().any(|rr| rr.rtype() == ResourceType::Txt));
      assert!(
        reader.answers().all(|rr| rr.rtype() != ResourceType::A),
        "distinct-instance probe defense must omit unrelated recently rescued host A"
      );
      let _ = e.note_service_transmit_outcome(
        hx,
        at,
        FamilyAttempt::Accepted { at },
        FamilyAttempt::GateShut,
      );
    }

    // A follow-up probe only 90 ms after the 510 ms defense (at 600 ms) must
    // respect RFC 6762 §6's 250 ms probe-defense interval and wait until 760 ms.
    let too_soon = t0
      .checked_add_duration(core::time::Duration::from_millis(600))
      .unwrap();
    let expected_floor = t0
      .checked_add_duration(core::time::Duration::from_millis(760))
      .unwrap();
    for _ in e
      .handle(
        too_soon,
        Received::new(peer_src_v4, &probe, Provenance::NotFromUs),
      )
      .unwrap()
    {}
    assert_eq!(e.poll_service_timeout(hx), Some(expected_floor));
    assert!(
      e.poll_service_transmit(hx, too_soon, &mut buf)
        .unwrap()
        .is_none()
    );
    assert!(
      e.poll_service_transmit(hx, expected_floor, &mut buf)
        .unwrap()
        .is_some()
    );
  }

  // Part B (sibling case): `instance == host` — host A rescued at t=0, peer
  // probes X at 10 ms -> SRV/TXT/NSEC defend immediately at 10 ms while A
  // waits for the 250 ms probe-defense interval.
  {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let same = Name::try_from_str("SameOwner._ipp._tcp.local.").unwrap();
    let sib_w = Name::try_from_str("SibW._ipp._tcp.local.").unwrap();
    let rival = Name::try_from_str("rival.local.").unwrap();
    let ip = Ipv4Addr::new(10, 0, 1, 11);

    let mut recs_same = ServiceRecords::new(stype.clone(), same.clone(), same.clone(), 632, 120);
    recs_same.add_a(ip);
    let mut recs_w = ServiceRecords::new(stype, sib_w, same.clone(), 631, 120);
    recs_w.add_a(ip);

    let h_same = e.try_register_service(ServiceSpec::new(recs_same), now).unwrap();
    let hw = e
      .try_register_service(ServiceSpec::new(recs_w.clone()), now)
      .unwrap();

    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, h_same), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(h_same).unwrap_or(now).max(now);
      e.handle_service_timeout(h_same, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h_same, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h_same,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    let v4_exp = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    );
    e.begin_withdrawal(
      hw,
      WithdrawalSnapshot::announced(recs_w, [v4_exp, EmittedRecords::default()]),
      now,
    );
    let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::NoSocket,
    );
    let t0 = e.poll_service_timeout(h_same).unwrap().max(now);
    assert!(e.poll_service_transmit(h_same, t0, &mut buf).unwrap().is_some());
    let _ = e.note_service_transmit_outcome(
      h_same,
      t0,
      FamilyAttempt::Accepted { at: t0 },
      FamilyAttempt::Accepted { at: t0 },
    );

    let probe = build_probe(&same, &rival, 9999);
    let t10 = t0
      .checked_add_duration(core::time::Duration::from_millis(10))
      .unwrap();
    let t250 = t0
      .checked_add_duration(core::time::Duration::from_millis(250))
      .unwrap();
    for _ in e
      .handle(t10, Received::new(peer_src_v4, &probe, Provenance::NotFromUs))
      .unwrap()
    {}
    let tx1 = e
      .poll_service_transmit(h_same, t10, &mut buf)
      .unwrap()
      .expect("SRV/TXT defense must emit immediately even when host A was just rescued");
    let r1 = MessageReader::try_parse(&buf[..tx1.size()]).unwrap();
    assert!(r1.answers().any(|rr| rr.rtype() == ResourceType::Srv));
    assert!(r1.answers().all(|rr| rr.rtype() != ResourceType::A));
    let _ = e.note_service_transmit_outcome(
      h_same,
      t10,
      FamilyAttempt::Accepted { at: t10 },
      FamilyAttempt::GateShut,
    );
    assert_eq!(e.poll_service_timeout(h_same), Some(t250));
    let tx2 = e
      .poll_service_transmit(h_same, t250, &mut buf)
      .unwrap()
      .expect("host A probe defense must follow at the 250 ms floor");
    let r2 = MessageReader::try_parse(&buf[..tx2.size()]).unwrap();
    assert!(r2.answers().any(|rr| rr.rtype() == ResourceType::A));
    assert!(r2.answers().all(|rr| rr.rtype() != ResourceType::Srv));
  }
}

/// Regression: merging a newly triggered goodbye rescue whose RRset has a
/// later §6 spacing floor must NEVER postpone an earlier rescue deadline past
/// peer cache expiry; each RRset and transport family is evaluated and emitted
/// independently as soon as its own floor clears.
#[test]
fn later_goodbye_preserves_earlier_rescue_deadline_per_rrset_and_family() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  for both_families_reassert_aaaa in [false, true] {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut peer = build_endpoint();
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("merge-rrset.local.").unwrap();
    let ip4 = Ipv4Addr::new(10, 0, 2, 10);
    let ip6 = Ipv6Addr::new(0xfd00, 0, 2, 0, 0, 0, 0, 10);

    let make_dual = |inst_str: &str, port: u16| {
      let mut r = ServiceRecords::new(
        stype.clone(),
        Name::try_from_str(inst_str).unwrap(),
        host.clone(),
        port,
        120,
      );
      r.add_a(ip4);
      r.add_aaaa(ip6);
      r
    };
    let mut recs_a_sib = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str("RetiringA._ipp._tcp.local.").unwrap(),
      host.clone(),
      630,
      120,
    );
    recs_a_sib.add_a(ip4);
    let recs_live = make_dual("LiveDual._ipp._tcp.local.", 631);
    let recs_w1 = {
      let mut r = ServiceRecords::new(
        stype.clone(),
        Name::try_from_str("WithdrawA._ipp._tcp.local.").unwrap(),
        host.clone(),
        632,
        120,
      );
      r.add_a(ip4);
      r
    };
    let recs_w2 = {
      let mut r = ServiceRecords::new(
        stype.clone(),
        Name::try_from_str("WithdrawAAAA._ipp._tcp.local.").unwrap(),
        host.clone(),
        633,
        120,
      );
      r.add_aaaa(ip6);
      r
    };

    let h_live = e
      .try_register_service(ServiceSpec::new(recs_live.clone()), now)
      .unwrap();
    let h_w1 = e
      .try_register_service(ServiceSpec::new(recs_w1.clone()), now)
      .unwrap();
    let h_w2 = e
      .try_register_service(ServiceSpec::new(recs_w2.clone()), now)
      .unwrap();

    // Drive `h_live` to Established on IPv6 ONLY (dual-stack peer caches A and AAAA).
    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, h_live), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(h_live).unwrap_or(now).max(now);
      e.handle_service_timeout(h_live, now).unwrap();
      while let Ok(Some(tx)) = e.poll_service_transmit(h_live, now, &mut buf) {
        let _ = peer
          .handle(
            now,
            Received::new(peer_src_v6, &buf[..tx.size()], Provenance::NotFromUs),
          )
          .unwrap();
        let _ = e.note_service_transmit_outcome(
          h_live,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    // Register an A-only sibling, have it announce A on BOTH families at `t_minus_100`,
    // then force-remove it so `h_live` inherits `sibling_host_a_spaced` at `t_minus_100`.
    let t_minus_100 = now;
    let h_sib = e
      .try_register_service(ServiceSpec::new(recs_a_sib), t_minus_100)
      .unwrap();
    e.handle_service_timeout(h_sib, t_minus_100).unwrap();
    assert!(
      e.poll_service_transmit(h_sib, t_minus_100, &mut buf)
        .unwrap()
        .is_some()
    );
    let _ = e.note_service_transmit_outcome(
      h_sib,
      t_minus_100,
      FamilyAttempt::Accepted { at: t_minus_100 },
      FamilyAttempt::Accepted { at: t_minus_100 },
    );
    assert!(e.force_remove_service(h_sib, t_minus_100));

    // t = 0 ms (+100 ms after sibling A): W1 sends IPv4 goodbye for A -> schedules
    // rescue on `h_live` at `t + 900 ms` (`t_minus_100 + 1000 ms`).
    let t0 = t_minus_100
      .checked_add_duration(core::time::Duration::from_millis(100))
      .unwrap();
    let t900 = t0
      .checked_add_duration(core::time::Duration::from_millis(900))
      .unwrap();
    let w1_v4 = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip4],
      std::vec::Vec::new(),
      false,
      false,
    );
    e.begin_withdrawal(
      h_w1,
      WithdrawalSnapshot::announced(recs_w1, [w1_v4, EmittedRecords::default()]),
      t0,
    );
    let tx_gb1 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
    let _ = peer
      .handle(
        t0,
        Received::new(peer_src_v4, &buf[..tx_gb1.len()], Provenance::NotFromUs),
      )
      .unwrap();
    e.note_withdrawal_result(
      tx_gb1.token(),
      t0,
      FamilyAttempt::Accepted { at: t0 },
      FamilyAttempt::NoSocket,
    );
    assert_eq!(
      e.poll_service_timeout(h_live),
      Some(t900),
      "initial A rescue must anchor at 900 ms (inherited sibling floor)"
    );

    // In Variant B (`both_families_reassert_aaaa`), poll W2's IPv4 goodbye
    // BEFORE `h_live` answers on IPv4 at `t_kas` so the already-encoded
    // goodbye still retracts `ip6` when it lands on the wire at `t240`.
    let w2_v4 = EmittedRecords::new(
      true,
      true,
      true,
      std::vec::Vec::new(),
      std::vec![ip6],
      false,
      false,
    );
    let mut gb2_buf = std::vec![0u8; 1500];
    let pre_polled_gb2 = if both_families_reassert_aaaa {
      e.begin_withdrawal(
        h_w2,
        WithdrawalSnapshot::announced(recs_w2.clone(), [w2_v4.clone(), EmittedRecords::default()]),
        t0,
      );
      let tx = e.poll_withdrawal_transmit(t0, &mut gb2_buf).unwrap();
      Some((tx.token(), tx.len()))
    } else {
      None
    };

    // Send a KAS-filtered query at `t0` so `h_live` reasserts AAAA (suppressing
    // A!) on IPv6 (or both families in Variant B) at its jittered response
    // deadline `t_kas` (20..=120 ms after `t0`).
    let mut qbuf = [0u8; 512];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&host, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    qb.push_a_answer(&host, 120, ip4, false).unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        t0,
        Received::new(peer_src_v6, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    let t_kas = e.poll_service_timeout(h_live).unwrap();
    assert!(t_kas > t0 && t_kas < t900);
    e.handle_service_timeout(h_live, t_kas).unwrap();
    let tx_kas = e
      .poll_service_transmit(h_live, t_kas, &mut buf)
      .unwrap()
      .unwrap();
    let r_kas = MessageReader::try_parse(&buf[..tx_kas.size()]).unwrap();
    assert!(r_kas.answers().any(|rr| rr.rtype() == ResourceType::Aaaa));
    assert!(r_kas.answers().all(|rr| rr.rtype() != ResourceType::A));
    let v4_kas_attempt = if both_families_reassert_aaaa {
      FamilyAttempt::Accepted { at: t_kas }
    } else {
      FamilyAttempt::NoSocket
    };
    let _ = e.note_service_transmit_outcome(
      h_live,
      t_kas,
      v4_kas_attempt,
      FamilyAttempt::Accepted { at: t_kas },
    );

    // t = 240 ms (before W1's 250 ms resend): W2's IPv4 goodbye for AAAA lands
    // and merges AAAA into `pending_rescue`.
    let t240 = t0
      .checked_add_duration(core::time::Duration::from_millis(240))
      .unwrap();
    if let Some((gb2_token, gb2_len)) = pre_polled_gb2 {
      let _ = peer
        .handle(
          t240,
          Received::new(peer_src_v4, &gb2_buf[..gb2_len], Provenance::NotFromUs),
        )
        .unwrap();
      e.note_withdrawal_result(
        gb2_token,
        t240,
        FamilyAttempt::Accepted { at: t240 },
        FamilyAttempt::NoSocket,
      );
    } else {
      e.begin_withdrawal(
        h_w2,
        WithdrawalSnapshot::announced(recs_w2, [w2_v4, EmittedRecords::default()]),
        t240,
      );
      let tx_gb2 = e.poll_withdrawal_transmit(t240, &mut buf).unwrap();
      let _ = peer
        .handle(
          t240,
          Received::new(peer_src_v4, &buf[..tx_gb2.len()], Provenance::NotFromUs),
        )
        .unwrap();
      e.note_withdrawal_result(
        tx_gb2.token(),
        t240,
        FamilyAttempt::Accepted { at: t240 },
        FamilyAttempt::NoSocket,
      );
    }

    // Merged deadline MUST stay == 900 ms (NEVER pushed to `t_kas + 1000 ms`!).
    let due_after_merge = e.poll_service_timeout(h_live).unwrap();
    assert_eq!(
      due_after_merge, t900,
      "both_families={both_families_reassert_aaaa}: merging AAAA with >1000 ms floor \
       must preserve A's 900 ms rescue deadline"
    );

    // t = 500 ms: W1 & W2 retries arrive -> must STILL keep `due == 900 ms`!
    let t500 = t0
      .checked_add_duration(core::time::Duration::from_millis(500))
      .unwrap();
    while let Some(tx_retry) = e.poll_withdrawal_transmit(t500, &mut buf) {
      let _ = peer
        .handle(
          t500,
          Received::new(peer_src_v4, &buf[..tx_retry.len()], Provenance::NotFromUs),
        )
        .unwrap();
      e.note_withdrawal_result(
        tx_retry.token(),
        t500,
        FamilyAttempt::Accepted { at: t500 },
        FamilyAttempt::NoSocket,
      );
    }
    assert_eq!(
      e.poll_service_timeout(h_live),
      Some(t900),
      "500 ms retry goodbye must not push A rescue past 900 ms"
    );

    // At 900 ms (BEFORE peer cache expires A at 1000 ms!), A MUST rescue!
    let tx_a = e
      .poll_service_transmit(h_live, t900, &mut buf)
      .unwrap()
      .expect("A rescue must emit at 900 ms before 1000 ms peer cache expiry");
    let r_a = MessageReader::try_parse(&buf[..tx_a.size()]).unwrap();
    assert!(r_a.answers().any(|rr| rr.rtype() == ResourceType::A));
    if !both_families_reassert_aaaa {
      // Variant A: IPv4 never sent AAAA while IPv6 is still inside 1 s for
      // AAAA -> IPv4 alone rescues BOTH A and AAAA in one packet at 900 ms
      // while withholding IPv6 (`[true, false]`).
      assert_eq!(tx_a.target_families(), [true, false]);
      assert!(r_a.answers().any(|rr| rr.rtype() == ResourceType::Aaaa));
      let _ = peer
        .handle(
          t900,
          Received::new(peer_src_v4, &buf[..tx_a.size()], Provenance::NotFromUs),
        )
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        h_live,
        t900,
        FamilyAttempt::Accepted { at: t900 },
        FamilyAttempt::GateShut,
      );
      assert!(!e.service(h_live).unwrap().has_pending_rescue());
    } else {
      // Variant B: AAAA is blocked on BOTH families until `t_kas + 1000 ms` ->
      // at 900 ms emit A alone on `[true, true]` (omitting blocked AAAA), then
      // emit AAAA independently once its 1-second floor expires!
      assert_eq!(tx_a.target_families(), [true, true]);
      assert!(
        r_a.answers().all(|rr| rr.rtype() != ResourceType::Aaaa),
        "blocked AAAA (floor > 1000 ms) must be omitted from the 900 ms A rescue"
      );
      let _ = peer
        .handle(
          t900,
          Received::new(peer_src_v4, &buf[..tx_a.size()], Provenance::NotFromUs),
        )
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        h_live,
        t900,
        FamilyAttempt::Accepted { at: t900 },
        FamilyAttempt::Accepted { at: t900 },
      );

      let t_aaaa_floor = t_kas
        .checked_add_duration(core::time::Duration::from_secs(1))
        .unwrap();
      assert_eq!(e.poll_service_timeout(h_live), Some(t_aaaa_floor));
      let tx_aaaa2 = e
        .poll_service_transmit(h_live, t_aaaa_floor, &mut buf)
        .unwrap()
        .expect("AAAA must emit once its 1-second floor expires");
      let r_aaaa2 = MessageReader::try_parse(&buf[..tx_aaaa2.size()]).unwrap();
      assert!(r_aaaa2.answers().any(|rr| rr.rtype() == ResourceType::Aaaa));
      let _ = peer
        .handle(
          t_aaaa_floor,
          Received::new(peer_src_v6, &buf[..tx_aaaa2.size()], Provenance::NotFromUs),
        )
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        h_live,
        t_aaaa_floor,
        FamilyAttempt::Accepted { at: t_aaaa_floor },
        FamilyAttempt::Accepted { at: t_aaaa_floor },
      );
    }

    // Both A and AAAA survive past t0 + 1500 ms in the dual-stack peer cache!
    let after = t0
      .checked_add_duration(core::time::Duration::from_millis(1500))
      .unwrap();
    peer.cache.sweep_expired(after);
    assert!(peer.cache.contains(&host, ResourceType::A, ResourceClass::In));
    assert!(peer.cache.contains(&host, ResourceType::Aaaa, ResourceClass::In));
  }
}

/// Regression: when a rescue defers BOTH a periodic announcement and a queued
/// ordinary response onto the same 1-second floor, confirming the announcement
/// coalesces the already-covered records on each delivered family while
/// preserving uncovered records on any missed family or rolled-back NSEC.
#[test]
fn deferred_announcement_coalesces_queued_response_and_preserves_uncovered() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  for partial_announce_v4_only in [false, true] {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("coalesce.local.").unwrap();

    // TTL = 3 s -> periodic re-announce fires at 2 s (0.8 * 3 truncated to 2 s),
    // leaving a full 1.5 s gap past startup announcements so a detached
    // withdrawal at +1500 ms makes `hs` rescue its complete record set
    // (`PTR/SRV/TXT/NSEC`) at ~`periodic_dl - 450 ms`, deferring BOTH the
    // periodic announcement AND a concurrent query response onto `t_rescue + 1 s`.
    let recs_s = ServiceRecords::new(
      stype,
      Name::try_from_str("CoalesceS._ipp._tcp.local.").unwrap(),
      host,
      631,
      3,
    );

    let hs = e
      .try_register_service(ServiceSpec::new(recs_s.clone()), now)
      .unwrap();

    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, hs), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(hs).unwrap_or(now).max(now);
      e.handle_service_timeout(hs, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(hs, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          hs,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    let periodic_dl = e.poll_service_timeout(hs).unwrap();
    let t_gb = now
      .checked_add_duration(core::time::Duration::from_millis(1500))
      .unwrap();
    let v4_exp = EmittedRecords::new(
      true,
      true,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      true,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff::announced(recs_s, [v4_exp, EmittedRecords::default()]),
      t_gb,
      false,
    );
    let tx_gb = e.poll_withdrawal_transmit(t_gb, &mut buf).unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      t_gb,
      FamilyAttempt::Accepted { at: t_gb },
      FamilyAttempt::NoSocket,
    );
    let t_rescue = e.poll_service_timeout(hs).unwrap().max(t_gb);
    assert!(t_rescue < periodic_dl);
    let tx_res = e.poll_service_transmit(hs, t_rescue, &mut buf).unwrap().unwrap();
    let _ = e.note_service_transmit_outcome(
      hs,
      t_rescue,
      FamilyAttempt::Accepted { at: t_rescue },
      if tx_res.target_families()[1] {
        FamilyAttempt::Accepted { at: t_rescue }
      } else {
        FamilyAttempt::GateShut
      },
    );

    // Ordinary query arrives 10 ms after rescue.
    let q_at = t_rescue
      .checked_add_duration(core::time::Duration::from_millis(10))
      .unwrap();
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    let qname = e.service(hs).unwrap().records().instance().clone();
    qb.push_question(&qname, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        q_at,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}

    // Fire both response and periodic announcement before `t_rescue + 1 s` ->
    // both defer onto `t_floor` (`t_rescue + 1 s`).
    let t_floor = t_rescue
      .checked_add_duration(core::time::Duration::from_secs(1))
      .unwrap();
    e.handle_service_timeout(hs, periodic_dl).unwrap();
    assert!(
      e.poll_service_transmit(hs, periodic_dl, &mut buf)
        .unwrap()
        .is_none()
    );
    assert_eq!(e.poll_service_timeout(hs), Some(t_floor));

    // At `t_floor`, `handle_service_timeout` queues `[Announcement, Response]`.
    e.handle_service_timeout(hs, t_floor).unwrap();
    let tx_ann = e
      .poll_service_transmit(hs, t_floor, &mut buf)
      .unwrap()
      .expect("deferred Announcement must emit at 1-second floor");
    assert_eq!(tx_ann.min_family_gap(), core::time::Duration::from_secs(1));
    let v6_ann = if partial_announce_v4_only {
      FamilyAttempt::WouldBlock
    } else {
      FamilyAttempt::Accepted { at: t_floor }
    };
    let _ = e.note_service_transmit_outcome(
      hs,
      t_floor,
      FamilyAttempt::Accepted { at: t_floor },
      v6_ann,
    );

    // Next poll at `t_floor`:
    // - If Announcement delivered on BOTH families -> Response MUST coalesce
    //   (`Ok(None)` — zero immediate RFC 6762 §6 repeat!).
    // - If Announcement delivered on V4 ONLY -> Response emits ONLY on V6
    //   (`target_families == [false, true]`, zero repeat on V4!).
    let second = e.poll_service_transmit(hs, t_floor, &mut buf).unwrap();
    if partial_announce_v4_only {
      let tx_resp = second.expect("unserved V6 family must still receive the queued response");
      assert_eq!(
        tx_resp.target_families(),
        [false, true],
        "covered V4 must be withheld while unserved V6 receives the response"
      );
    } else {
      assert!(
        second.is_none(),
        "queued response fully covered by just-confirmed announcement must coalesce"
      );
    }
  }
}

/// Regression: a newly registered sibling sharing host H (with probing
/// disabled) MUST inherit recent shared-host rescue timestamps from matching
/// live siblings AND from recently retired predecessors so its initial
/// announcement does not repeat H's A / AAAA inside RFC 6762 §6's 1-second
/// window; also exercises AAAA `HostRescueHandoff` transfer across retirement.
#[test]
fn newly_registered_sibling_inherits_shared_host_rescue_spacing_even_after_retire() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("new-sib.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 4, 10);
  let ip6 = Ipv6Addr::new(0xfd00, 0, 4, 0, 0, 0, 0, 10);

  let make_a = |name: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(name).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip4);
    r
  };
  let make_aaaa = |name: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(name).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_aaaa(ip6);
    r
  };

  // Part A: live sibling S1 confirms an A rescue at `t_rescue`; S2 registers
  // 10 ms later with probing disabled -> S2's announcement defers to `t_rescue + 1 s`.
  let recs_w1 = make_a("NewSibW1._ipp._tcp.local.", 631);
  let hw1 = e
    .try_register_service(ServiceSpec::new(recs_w1.clone()), now)
    .unwrap();
  let hs1 = e
    .try_register_service(
      ServiceSpec::new(make_a("NewSibS1._ipp._tcp.local.", 632)),
      now,
    )
    .unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, hs1), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(hs1).unwrap_or(now).max(now);
    e.handle_service_timeout(hs1, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(hs1, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        hs1,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let w1_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw1,
    WithdrawalSnapshot::announced(recs_w1, [w1_v4, EmittedRecords::default()]),
    now,
  );
  let tx_gb1 = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb1.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  let t_rescue_a = e.poll_service_timeout(hs1).unwrap().max(now);
  assert!(e.poll_service_transmit(hs1, t_rescue_a, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    hs1,
    t_rescue_a,
    FamilyAttempt::Accepted { at: t_rescue_a },
    FamilyAttempt::Accepted { at: t_rescue_a },
  );

  // Register S2 10 ms later (probing disabled!).
  let t_reg_s2 = t_rescue_a
    .checked_add_duration(core::time::Duration::from_millis(10))
    .unwrap();
  let floor_a = t_rescue_a
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let hs2 = e
    .try_register_service(
      ServiceSpec::new(make_a("NewSibS2._ipp._tcp.local.", 633)),
      t_reg_s2,
    )
    .unwrap();
  assert_eq!(
    e.poll_service_timeout(hs2),
    Some(floor_a),
    "newly registered sibling must inherit live sibling's host A rescue floor"
  );
  e.handle_service_timeout(hs2, t_reg_s2).unwrap();
  assert!(
    e.poll_service_transmit(hs2, t_reg_s2, &mut buf)
      .unwrap()
      .is_none(),
    "newly registered sibling must not repeat host A inside 1 second"
  );
  e.handle_service_timeout(hs2, floor_a).unwrap();
  assert!(
    e.poll_service_transmit(hs2, floor_a, &mut buf)
      .unwrap()
      .is_some(),
    "newly registered sibling must announce once the 1-second floor expires"
  );
  let _ = e.note_service_transmit_outcome(
    hs2,
    floor_a,
    FamilyAttempt::Accepted { at: floor_a },
    FamilyAttempt::Accepted { at: floor_a },
  );
  assert!(e.force_remove_service(hw1, floor_a));

  // Part B: AAAA rescue handoff on retire + inheritance after predecessor is
  // force-removed.
  let mut t_b = floor_a
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let recs_w6 = make_aaaa("NewSibW6._ipp._tcp.local.", 634);
  let hw6 = e
    .try_register_service(ServiceSpec::new(recs_w6.clone()), t_b)
    .unwrap();
  let h6_1 = e
    .try_register_service(
      ServiceSpec::new(make_aaaa("NewSib6A._ipp._tcp.local.", 635)),
      t_b,
    )
    .unwrap();
  let h6_2 = e
    .try_register_service(
      ServiceSpec::new(make_aaaa("NewSib6B._ipp._tcp.local.", 636)),
      t_b,
    )
    .unwrap();
  for h in [h6_1, h6_2] {
    let mut th = t_b;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    t_b = t_b.max(th);
  }
  t_b = t_b
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let w6_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec![ip6],
    false,
    false,
  );
  e.begin_withdrawal(
    hw6,
    WithdrawalSnapshot::announced(recs_w6, [w6_v4, EmittedRecords::default()]),
    t_b,
  );
  let tx_gb6 = e.poll_withdrawal_transmit(t_b, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb6.token(),
    t_b,
    FamilyAttempt::Accepted { at: t_b },
    FamilyAttempt::NoSocket,
  );
  assert!(e.service(h6_1).unwrap().has_pending_rescue());
  let orig_due6 = e.poll_service_timeout(h6_1).unwrap();
  // Retire h6_1 -> transfers AAAA rescue to h6_2!
  e.unregister_service(h6_1, t_b);
  assert!(e.service(h6_2).unwrap().has_pending_rescue());
  assert_eq!(e.poll_service_timeout(h6_2), Some(orig_due6));
  // h6_2 emits and confirms the AAAA rescue, then is immediately force-removed!
  assert!(
    e.poll_service_transmit(h6_2, orig_due6, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    h6_2,
    orig_due6,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: orig_due6 },
  );
  let t_remove = orig_due6
    .checked_add_duration(core::time::Duration::from_millis(5))
    .unwrap();
  assert!(e.force_remove_service(h6_2, t_remove));

  // Register h6_3 10 ms after AAAA rescue -> MUST still inherit the 1-second
  // floor from Endpoint's bounded `recent_host_spacing` cache!
  let t_reg_63 = orig_due6
    .checked_add_duration(core::time::Duration::from_millis(10))
    .unwrap();
  let floor_6 = orig_due6
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let h6_3 = e
    .try_register_service(
      ServiceSpec::new(make_aaaa("NewSib6C._ipp._tcp.local.", 637)),
      t_reg_63,
    )
    .unwrap();
  assert_eq!(
    e.poll_service_timeout(h6_3),
    Some(floor_6),
    "newly registered sibling must inherit recent host AAAA rescue floor even after rescuer retired"
  );
}

/// Regression: IPv6 probe defenses, RFC 6762 §6 250 ms probe-defense deferral,
/// transient-failure cross-family fairness (`prefer_v6`), `NoSocket` cleanup,
/// and sibling host A/AAAA multicast clearing of pending host probe defenses.
#[test]
fn probe_defense_ipv6_spacing_failure_fairness_and_sibling_clear() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("DefOne._ipp._tcp.local.").unwrap();
  let inst2 = Name::try_from_str("DefTwo._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("def-host.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 5, 10);
  let ip6 = Ipv6Addr::new(0xfd00, 0, 5, 0, 0, 0, 0, 10);

  let mut recs1 = ServiceRecords::new(stype.clone(), inst1.clone(), host.clone(), 631, 120);
  recs1.add_a(ip4);
  recs1.add_aaaa(ip6);
  let mut recs2 = ServiceRecords::new(stype, inst2, host.clone(), 632, 120);
  recs2.add_a(ip4);
  recs2.add_aaaa(ip6);

  let h1 = e.try_register_service(ServiceSpec::new(recs1), now).unwrap();
  let h2 = e.try_register_service(ServiceSpec::new(recs2), now).unwrap();

  let mut buf = std::vec![0u8; 4096];
  for h in [h1, h2] {
    let mut th = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::Accepted { at: th },
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    now = now.max(th);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let build_inst_probe = |owner: &Name| -> std::vec::Vec<u8> {
    let mut pbuf = [0u8; 512];
    let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
    pb.push_question(owner, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    pb.push_srv_authority(owner, 120, 0, 0, 9999, &rival)
      .unwrap();
    let plen = pb.finish().unwrap();
    pbuf[..plen].to_vec()
  };
  let build_host_probe = |owner: &Name| -> std::vec::Vec<u8> {
    let mut pbuf = [0u8; 512];
    let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
    pb.push_question(owner, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    pb.push_a_authority(owner, 120, Ipv4Addr::new(10, 0, 5, 99))
      .unwrap();
    let plen = pb.finish().unwrap();
    pbuf[..plen].to_vec()
  };

  // Part A: IPv6 probe defense + 250 ms probe-defense spacing floor on IPv6.
  let inst_probe = build_inst_probe(&inst1);
  for _ in e
    .handle(
      now,
      Received::new(peer_src_v6, &inst_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let tx_v6 = e
    .poll_service_transmit(h1, now, &mut buf)
    .unwrap()
    .expect("IPv6 probe defense must emit immediately");
  assert_eq!(tx_v6.target_families(), [false, true]);
  let _ = e.note_service_transmit_outcome(
    h1,
    now,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: now },
  );

  let t100 = now
    .checked_add_duration(core::time::Duration::from_millis(100))
    .unwrap();
  let t250 = now
    .checked_add_duration(core::time::Duration::from_millis(250))
    .unwrap();
  for _ in e
    .handle(
      t100,
      Received::new(peer_src_v6, &inst_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  assert_eq!(e.poll_service_timeout(h1), Some(t250));
  assert!(
    e.poll_service_transmit(h1, t100, &mut buf)
      .unwrap()
      .is_none()
  );
  // Confirm NoSocket on V6 clears pending IPv6 probe defense cleanly.
  assert!(
    e.poll_service_transmit(h1, t250, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    h1,
    t250,
    FamilyAttempt::GateShut,
    FamilyAttempt::NoSocket,
  );
  assert!(
    e.poll_service_transmit(h1, t250, &mut buf)
      .unwrap()
      .is_none()
  );

  // Part B: Asymmetric V4 (instance) vs V6 (host) probe defenses: a transient
  // failure on V4 must rotate to V6 on retry instead of starving V6.
  let t_b = t250
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let host_probe = build_host_probe(&host);
  for _ in e
    .handle(
      t_b,
      Received::new(peer_src_v4, &inst_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  for _ in e
    .handle(
      t_b,
      Received::new(peer_src_v6, &host_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let tx_b1 = e
    .poll_service_transmit(h1, t_b, &mut buf)
    .unwrap()
    .expect("V4 probe defense due");
  assert_eq!(tx_b1.target_families(), [true, false]);
  // V4 fails transiently -> eligible unattempted V6 gets an immediate pass at
  // `t_b`, while failed V4 backs off strictly past `t_b` without spinning!
  let _ = e.note_service_transmit_outcome(
    h1,
    t_b,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::GateShut,
  );
  let t_b_retry = e.poll_service_timeout(h1).unwrap();
  assert_eq!(t_b_retry, t_b);
  let tx_b2 = e
    .poll_service_transmit(h1, t_b_retry, &mut buf)
    .unwrap()
    .expect("eligible V6 probe defense must get immediate pass after V4 failure");
  assert_eq!(tx_b2.target_families(), [false, true]);
  let _ = e.note_service_transmit_outcome(
    h1,
    t_b_retry,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: t_b_retry },
  );
  // Just-failed V4 backs off cleanly past `t_b`, then succeeds at `t_b_v4`!
  let t_b_v4 = e.poll_service_timeout(h1).unwrap();
  assert!(t_b_v4 > t_b);
  let tx_b3 = e
    .poll_service_transmit(h1, t_b_v4, &mut buf)
    .unwrap()
    .expect("remaining V4 defense must retry after backoff");
  assert_eq!(tx_b3.target_families(), [true, false]);
  let _ = e.note_service_transmit_outcome(
    h1,
    t_b_v4,
    FamilyAttempt::Accepted { at: t_b_v4 },
    FamilyAttempt::GateShut,
  );
  let t_b_retry = t_b_v4;

  // Part C: Sibling host multicast (A + AAAA) satisfies pending host probe
  // defense on h1 across both families.
  let t_c = t_b_retry
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  // Drain h2's pending host probe defense from Part B first (if any).
  while let Ok(Some(tx)) = e.poll_service_transmit(h2, t_c, &mut buf) {
    let _ = e.note_service_transmit_outcome(
      h2,
      t_c,
      if tx.target_families()[0] {
        FamilyAttempt::Accepted { at: t_c }
      } else {
        FamilyAttempt::GateShut
      },
      if tx.target_families()[1] {
        FamilyAttempt::Accepted { at: t_c }
      } else {
        FamilyAttempt::GateShut
      },
    );
  }
  let t_c2 = t_c
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  for _ in e
    .handle(
      t_c2,
      Received::new(peer_src_v4, &host_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  for _ in e
    .handle(
      t_c2,
      Received::new(peer_src_v6, &host_probe, Provenance::NotFromUs),
    )
    .unwrap()
  {}
  // h2 answers the host probe on BOTH families -> sibling coordination clears
  // h1's pending host probe defense completely so h1 does not duplicate it.
  let tx_h2 = e
    .poll_service_transmit(h2, t_c2, &mut buf)
    .unwrap()
    .expect("h2 defends shared host");
  assert_eq!(tx_h2.target_families(), [true, true]);
  let _ = e.note_service_transmit_outcome(
    h2,
    t_c2,
    FamilyAttempt::Accepted { at: t_c2 },
    FamilyAttempt::Accepted { at: t_c2 },
  );
  assert!(
    e.poll_service_transmit(h1, t_c2, &mut buf)
      .unwrap()
      .is_none(),
    "sibling host A+AAAA defense must clear h1's pending host probe defense"
  );
}

/// Regression: exercises subtype goodbye rescue + subtype spacing, asymmetric
/// two-family response subset re-encoding (`write_rescue`) with non-spinning
/// `NoSocket` completion on the first family, and `HostRescueHandoff::merge`
/// across two retiring siblings onto a survivor that already holds a rescue.
#[test]
fn asymmetric_response_subset_subtype_rescue_and_merged_handoffs() {
  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("sub-merge.local.").unwrap();
  let host_m = Name::try_from_str("merge-only.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 6, 10);
  let ip6 = Ipv6Addr::new(0xfd00, 0, 6, 0, 0, 0, 0, 10);

  let make_dual = |name: &str, h: &Name, port: u16, with_sub: bool| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(name).unwrap(),
      h.clone(),
      port,
      120,
    );
    r.add_a(ip4);
    r.add_aaaa(ip6);
    if with_sub {
      r.add_subtype("_printer").unwrap();
    }
    r
  };

  // Part A: Detached subtype goodbye rescue + asymmetric two-family response
  // re-encoding with non-spinning NoSocket on the larger family.
  let recs_live = make_dual("SubLive._ipp._tcp.local.", &host, 631, true);
  let recs_sib = make_dual("SubSib._ipp._tcp.local.", &host, 632, false);
  let sub_name = recs_live.subtype_names()[0].clone();
  let w_v4 = EmittedRecords::with_emitted_subtypes(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_name]),
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff::announced(recs_live.clone(), [w_v4, EmittedRecords::default()]),
    now,
    false,
  );

  let h_live = e
    .try_register_service(ServiceSpec::new(recs_live.clone()), now)
    .unwrap();
  let h_sib = e
    .try_register_service(ServiceSpec::new(recs_sib), now)
    .unwrap();

  let mut buf = std::vec![0u8; 4096];
  for h in [h_live, h_sib] {
    let mut th = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    now = now.max(th);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Detached predecessor emits its IPv4 goodbye carrying PTR + subtype PTR ->
  // triggers cross-family subtype rescue on `h_live` via `write_rescue`.
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  let t_res = e.poll_service_timeout(h_live).unwrap().max(now);
  let tx_res = e
    .poll_service_transmit(h_live, t_res, &mut buf)
    .unwrap()
    .expect("h_live must rescue subtype PTR");
  let r_res = MessageReader::try_parse(&buf[..tx_res.size()]).unwrap();
  assert!(r_res.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
  let _ = e.note_service_transmit_outcome(
    h_live,
    t_res,
    FamilyAttempt::Accepted { at: t_res },
    if tx_res.target_families()[1] {
      FamilyAttempt::Accepted { at: t_res }
    } else {
      FamilyAttempt::GateShut
    },
  );
  assert!(!e.service(h_live).unwrap().has_pending_rescue());

  // Advance 1100 ms past rescue (`rescue_spacing_active` is STILL true within
  // 2 s, while all prior 1-second floors have expired!).
  let t_q = t_res
    .checked_add_duration(core::time::Duration::from_millis(1100))
    .unwrap();
  let mut qbuf = [0u8; 256];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(
    recs_live.instance(),
    ResourceType::Any,
    ResourceClass::In,
    false,
  )
  .unwrap();
  let qlen = qb.finish().unwrap();
  for _ in e
    .handle(
      t_q,
      Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  // Sibling `h_sib` sends a host response on IPv4 ONLY at `t_q + 5 ms`
  // (>= `query_at`), so on V4 `h_live` coalesces A/AAAA (subset without A/AAAA)
  // while on V6 `h_live` still needs the full set including A/AAAA!
  let t_sib_q = t_q
    .checked_add_duration(core::time::Duration::from_millis(5))
    .unwrap();
  let mut hqbuf = [0u8; 256];
  let mut hqb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hqbuf, Header::new()).unwrap();
  hqb
    .push_question(&host, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let hqlen = hqb.finish().unwrap();
  for _ in e
    .handle(
      t_sib_q,
      Received::new(peer_src_v4, &hqbuf[..hqlen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let t_sib_rd = e.poll_service_timeout(h_sib).unwrap();
  e.handle_service_timeout(h_sib, t_sib_rd).unwrap();
  if let Ok(Some(_)) = e.poll_service_transmit(h_sib, t_sib_rd, &mut buf) {
    let _ = e.note_service_transmit_outcome(
      h_sib,
      t_sib_rd,
      FamilyAttempt::Accepted { at: t_sib_rd },
      FamilyAttempt::NoSocket,
    );
  }
  // Now fire `h_live`'s response deadline (after `t_sib_rd` so V4 saw sibling A).
  let t_live_rd = e.poll_service_timeout(h_live).unwrap().max(t_sib_rd);
  e.handle_service_timeout(h_live, t_live_rd).unwrap();
  let tx_first = e
    .poll_service_transmit(h_live, t_live_rd, &mut buf)
    .unwrap()
    .expect("first half of asymmetric response (V6 full set) must emit");
  assert_eq!(tx_first.target_families(), [false, true]);
  // Confirm V6 with NoSocket to prove ZERO 1 ms spin: next tick must skip V6
  // and emit the re-encoded V4 subset (omitting coalesced A/AAAA), then clear cycle!
  let _ = e.note_service_transmit_outcome(
    h_live,
    t_live_rd,
    FamilyAttempt::GateShut,
    FamilyAttempt::NoSocket,
  );
  let t_second = e.poll_service_timeout(h_live).unwrap();
  assert_eq!(
    t_second,
    t_live_rd
      .checked_add_duration(core::time::Duration::from_millis(1))
      .unwrap()
  );
  e.handle_service_timeout(h_live, t_second).unwrap();
  let tx_second = e
    .poll_service_transmit(h_live, t_second, &mut buf)
    .unwrap()
    .expect("second half (V4 subset without coalesced A) must emit via write_rescue");
  assert_eq!(tx_second.target_families(), [true, false]);
  let r_second = MessageReader::try_parse(&buf[..tx_second.size()]).unwrap();
  assert!(r_second.answers().any(|rr| rr.rtype() == ResourceType::Srv));
  assert!(
    r_second.answers().all(|rr| rr.rtype() != ResourceType::A),
    "coalesced host A must be omitted from the V4 subset response"
  );
  let _ = e.note_service_transmit_outcome(
    h_live,
    t_second,
    FamilyAttempt::Accepted { at: t_second },
    FamilyAttempt::GateShut,
  );
  // Response cycle cleared: next timeout must be the distant periodic refresh.
  let next_after = e.poll_service_timeout(h_live).unwrap();
  assert!(
    next_after
      > t_second
        .checked_add_duration(core::time::Duration::from_secs(10))
        .unwrap(),
    "asymmetric response cycle must clear cleanly with zero 1 ms spin"
  );

  // Part B: Two siblings holding pending host rescues on a fresh shared host
  // retire in sequence onto a survivor that already holds a pending rescue
  // (exercises `apply_host_rescue_handoff` merge onto existing `pending_rescue`
  // AND `HostRescueHandoff::merge`).
  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut t_m = StdInstant::now();
  let mut recs_m1 = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("Merge1._ipp._tcp.local.").unwrap(),
    host_m.clone(),
    634,
    120,
  );
  recs_m1.add_a(ip4);
  let h_m1 = e
    .try_register_service(ServiceSpec::new(recs_m1), t_m)
    .unwrap();
  let h_m2 = e
    .try_register_service(
      ServiceSpec::new(make_dual("Merge2._ipp._tcp.local.", &host_m, 635, false)),
      t_m,
    )
    .unwrap();
  let h_m3 = e
    .try_register_service(
      ServiceSpec::new(make_dual("Merge3._ipp._tcp.local.", &host_m, 637, false)),
      t_m,
    )
    .unwrap();
  let h_wm = e
    .try_register_service(
      ServiceSpec::new(make_dual("MergeW._ipp._tcp.local.", &host_m, 636, false)),
      t_m,
    )
    .unwrap();
  for h in [h_m1, h_m2, h_m3] {
    let mut th = t_m;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    t_m = t_m.max(th);
  }
  t_m = t_m
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let wm_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec![ip6],
    false,
    false,
  );
  e.begin_withdrawal(
    h_wm,
    WithdrawalSnapshot::announced(
      make_dual("MergeW._ipp._tcp.local.", &host_m, 636, false),
      [wm_v4, EmittedRecords::default()],
    ),
    t_m,
  );
  let tx_wm = e.poll_withdrawal_transmit(t_m, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_wm.token(),
    t_m,
    FamilyAttempt::Accepted { at: t_m },
    FamilyAttempt::NoSocket,
  );
  // Shared-host coalescing elects h_m1 (A-only) for A and h_m2 (dual-stack)
  // for AAAA; retiring h_m1 merges A into h_m2's existing AAAA rescue, and
  // retiring h_m2 hands both A and AAAA to h_m3.
  assert!(e.service(h_m1).unwrap().has_pending_rescue());
  assert!(e.service(h_m2).unwrap().has_pending_rescue());
  assert!(!e.service(h_m3).unwrap().has_pending_rescue());
  e.unregister_service(h_m1, t_m);
  assert!(e.service(h_m2).unwrap().has_pending_rescue());
  e.unregister_service(h_m2, t_m);
  assert!(e.service(h_m3).unwrap().has_pending_rescue());
  let t_m3 = e.poll_service_timeout(h_m3).unwrap().max(t_m);
  let tx_m3 = e
    .poll_service_transmit(h_m3, t_m3, &mut buf)
    .unwrap()
    .expect("h_m3 must emit merged A and AAAA rescues");
  let r_m3 = MessageReader::try_parse(&buf[..tx_m3.size()]).unwrap();
  assert!(r_m3.answers().any(|rr| rr.rtype() == ResourceType::A));
  assert!(r_m3.answers().any(|rr| rr.rtype() == ResourceType::Aaaa));
}

/// Regression: an instance uniqueness probe arriving while a browse response is
/// pending emits SRV/TXT/NSEC immediately and activates §6 response coalescing
/// so the browse response omits already-sent SRV/TXT/NSEC on covered families
/// instead of repeating them milliseconds later; also verifies that asymmetric
/// rescue transport failure rotates to the healthy family on retry.
#[test]
fn probe_defense_coalesces_pending_browse_response_and_rescue_rotates_on_failure() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  // Part A: Pending browse response + arriving instance probe (V4-only and dual-stack).
  for probe_on_both_families in [false, true] {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let inst = Name::try_from_str("BrowseProbe._ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("bp-host.local.").unwrap();
    let rival = Name::try_from_str("rival.local.").unwrap();
    let ip4 = Ipv4Addr::new(10, 0, 7, 10);

    let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host, 631, 120);
    recs.add_a(ip4);
    let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(h).unwrap_or(now).max(now);
      e.handle_service_timeout(h, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          now,
          FamilyAttempt::Accepted { at: now },
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    // Browse query arrives at `now`, arming jittered response deadline.
    let mut qbuf = [0u8; 256];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
      .unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        now,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    let resp_dl = e.poll_service_timeout(h).unwrap();
    assert!(resp_dl > now);

    // Instance probe arrives 5 ms later (before `resp_dl`).
    let t_probe = now
      .checked_add_duration(core::time::Duration::from_millis(5))
      .unwrap();
    let mut pbuf = [0u8; 512];
    let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
    pb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    pb.push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
      .unwrap();
    let plen = pb.finish().unwrap();
    for _ in e
      .handle(
        t_probe,
        Received::new(peer_src_v4, &pbuf[..plen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    if probe_on_both_families {
      for _ in e
        .handle(
          t_probe,
          Received::new(peer_src_v6, &pbuf[..plen], Provenance::NotFromUs),
        )
        .unwrap()
      {}
    }
    let tx_def = e
      .poll_service_transmit(h, t_probe, &mut buf)
      .unwrap()
      .expect("instance probe defense must emit immediately");
    let r_def = MessageReader::try_parse(&buf[..tx_def.size()]).unwrap();
    assert!(r_def.answers().any(|rr| rr.rtype() == ResourceType::Srv));
    assert!(r_def.answers().any(|rr| rr.rtype() == ResourceType::Txt));
    let _ = e.note_service_transmit_outcome(
      h,
      t_probe,
      FamilyAttempt::Accepted { at: t_probe },
      if probe_on_both_families {
        FamilyAttempt::Accepted { at: t_probe }
      } else {
        FamilyAttempt::GateShut
      },
    );

    // Now fire `resp_dl` milliseconds later: SRV/TXT/NSEC MUST NOT be repeated
    // on any family that just received the probe defense.
    e.handle_service_timeout(h, resp_dl).unwrap();
    let tx1 = e
      .poll_service_transmit(h, resp_dl, &mut buf)
      .unwrap()
      .expect("browse response must emit uncovered PTR and A");
    let r1 = MessageReader::try_parse(&buf[..tx1.size()]).unwrap();
    if probe_on_both_families {
      assert_eq!(tx1.target_families(), [true, true]);
      assert!(r1.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
      assert!(
        r1.answers().all(|rr| rr.rtype() != ResourceType::Srv && rr.rtype() != ResourceType::Txt),
        "dual-stack browse response must not repeat SRV/TXT sent milliseconds earlier"
      );
      let _ = e.note_service_transmit_outcome(
        h,
        resp_dl,
        FamilyAttempt::Accepted { at: resp_dl },
        FamilyAttempt::Accepted { at: resp_dl },
      );
    } else {
      // Unserved V6 gets full set first; then V4 gets ONLY PTR+A (no SRV/TXT).
      assert_eq!(tx1.target_families(), [false, true]);
      assert!(r1.answers().any(|rr| rr.rtype() == ResourceType::Srv));
      let _ = e.note_service_transmit_outcome(
        h,
        resp_dl,
        FamilyAttempt::GateShut,
        FamilyAttempt::Accepted { at: resp_dl },
      );
      let t_v4 = e.poll_service_timeout(h).unwrap();
      e.handle_service_timeout(h, t_v4).unwrap();
      let tx2 = e
        .poll_service_transmit(h, t_v4, &mut buf)
        .unwrap()
        .expect("V4 browse response must emit uncovered PTR and A");
      assert_eq!(tx2.target_families(), [true, false]);
      let r2 = MessageReader::try_parse(&buf[..tx2.size()]).unwrap();
      assert!(r2.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
      assert!(
        r2.answers().all(|rr| rr.rtype() != ResourceType::Srv && rr.rtype() != ResourceType::Txt),
        "V4 browse response must omit SRV/TXT already sent by V4 probe defense"
      );
      let _ = e.note_service_transmit_outcome(
        h,
        t_v4,
        FamilyAttempt::Accepted { at: t_v4 },
        FamilyAttempt::GateShut,
      );
    }
  }

  // Part B: Asymmetric per-family rescue where larger transport (V6: A+AAAA)
  // fails with WouldBlock must rotate to healthy V4 (A) on the very next retry.
  {
    let mut e = {
      use rand::SeedableRng;
      TestEndp::try_new(
        EndpointConfig::new().with_probe_unique_names(false),
        rand::rngs::StdRng::from_seed([99u8; 32]),
      )
    };
    let mut now = StdInstant::now();
    let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
    let host = Name::try_from_str("rot-fail.local.").unwrap();
    let ip4 = Ipv4Addr::new(10, 0, 7, 20);
    let ip6 = Ipv6Addr::new(0xfd00, 0, 7, 0, 0, 0, 0, 20);

    let make = |name: &str, port: u16| {
      let mut r = ServiceRecords::new(
        stype.clone(),
        Name::try_from_str(name).unwrap(),
        host.clone(),
        port,
        120,
      );
      r.add_a(ip4);
      r.add_aaaa(ip6);
      r
    };
    let h_live = e
      .try_register_service(ServiceSpec::new(make("RotLive._ipp._tcp.local.", 631)), now)
      .unwrap();
    let recs_w = make("RotW._ipp._tcp.local.", 632);
    let h_w = e
      .try_register_service(ServiceSpec::new(recs_w.clone()), now)
      .unwrap();
    let mut buf = std::vec![0u8; 4096];
    for _ in 0..10 {
      if matches!(svc_state(&e, h_live), crate::ServiceState::Established) {
        break;
      }
      now = e.poll_service_timeout(h_live).unwrap_or(now).max(now);
      e.handle_service_timeout(h_live, now).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h_live, now, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h_live,
          now,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: now },
        );
      }
    }
    now = now
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();

    // Put an AAAA multicast on V4 ONLY at `now` (KAS-suppressing A) so on V4
    // AAAA is inside its 1 s floor while A is ready, and on V6 BOTH A and AAAA
    // are ready (`c6 > c4`).
    let mut qbuf = [0u8; 512];
    let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
    qb.push_question(&host, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    qb.push_a_answer(&host, 120, ip4, false).unwrap();
    let qlen = qb.finish().unwrap();
    for _ in e
      .handle(
        now,
        Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
      )
      .unwrap()
    {}
    let t_kas = e.poll_service_timeout(h_live).unwrap();
    e.handle_service_timeout(h_live, t_kas).unwrap();
    assert!(
      e.poll_service_transmit(h_live, t_kas, &mut buf)
        .unwrap()
        .is_some()
    );
    // Pre-poll W's IPv4 goodbye for A+AAAA BEFORE confirming AAAA on V4 so W
    // withdraws both A and AAAA on V4.
    let w_v4 = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip4],
      std::vec![ip6],
      false,
      false,
    );
    e.begin_withdrawal(
      h_w,
      WithdrawalSnapshot::announced(recs_w, [w_v4, EmittedRecords::default()]),
      t_kas,
    );
    let mut gb_buf = std::vec![0u8; 1500];
    let tx_gb = e.poll_withdrawal_transmit(t_kas, &mut gb_buf).unwrap();
    let _ = e.note_service_transmit_outcome(
      h_live,
      t_kas,
      FamilyAttempt::Accepted { at: t_kas },
      FamilyAttempt::NoSocket,
    );
    let t_gb = t_kas
      .checked_add_duration(core::time::Duration::from_millis(10))
      .unwrap();
    e.note_withdrawal_result(
      tx_gb.token(),
      t_gb,
      FamilyAttempt::Accepted { at: t_gb },
      FamilyAttempt::NoSocket,
    );

    // Attempt 1 (cursor 2): picks larger V6 (`[false, true]`, A+AAAA) ->
    // V6 fails with WouldBlock!
    let t1 = e.poll_service_timeout(h_live).unwrap().max(t_gb);
    let tx1 = e
      .poll_service_transmit(h_live, t1, &mut buf)
      .unwrap()
      .expect("attempt 1 must try larger V6 ready set first");
    assert_eq!(tx1.target_families(), [false, true]);
    let _ = e.note_service_transmit_outcome(
      h_live,
      t1,
      FamilyAttempt::GateShut,
      FamilyAttempt::WouldBlock,
    );

    // Attempt 2 (immediate alternate failover at `t1`, cursor 0): MUST rotate to
    // healthy unattempted V4 without retrying just-failed V6 at `t1`!
    let t2 = e.poll_service_timeout(h_live).unwrap();
    assert_eq!(t2, t1);
    let tx2 = e
      .poll_service_transmit(h_live, t2, &mut buf)
      .unwrap()
      .expect("attempt 2 must rotate immediately to healthy V4 ready set");
    assert_eq!(
      tx2.target_families(),
      [true, false],
      "immediate alternate pass must target healthy V4 and exclude just-failed V6"
    );
    let r2 = MessageReader::try_parse(&buf[..tx2.size()]).unwrap();
    assert!(r2.answers().any(|rr| rr.rtype() == ResourceType::A));
    assert!(
      r2.answers().all(|rr| rr.rtype() != ResourceType::Aaaa),
      "V4 retry must respect AAAA's 1 s floor while rescuing A"
    );
  }
}

/// Regression (R13 #1): an unrelated failed multicast probe defense at the
/// rescue deadline and retry ceiling must NOT consume or discard a due rescue
/// on a healthy transport (and symmetrically, an unrelated failed rescue miss
/// must not discard a due probe defense).
#[test]
fn unrelated_probe_defense_miss_preserves_due_rescue_at_ceiling() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst_s = Name::try_from_str("KeepRescueS._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("keep-rescue.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 8, 10);

  let mut recs_s = ServiceRecords::new(stype.clone(), inst_s.clone(), host.clone(), 631, 120);
  recs_s.add_a(ip4);
  let mut recs_w = ServiceRecords::new(
    stype,
    Name::try_from_str("KeepRescueW._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs_w.add_a(ip4);

  let hs = e.try_register_service(ServiceSpec::new(recs_s), now).unwrap();
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, hs), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(hs).unwrap_or(now).max(now);
    e.handle_service_timeout(hs, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(hs, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        hs,
        now,
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // `hs` defends host A on IPv6 at `t_def` (50 ms before IPv4 goodbye).
  let t_def = now;
  let mut hpbuf = [0u8; 512];
  let mut hpb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hpbuf, Header::new()).unwrap();
  hpb
    .push_question(&host, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  hpb
    .push_a_authority(&host, 120, Ipv4Addr::new(10, 0, 8, 99))
    .unwrap();
  let hplen = hpb.finish().unwrap();
  for _ in e
    .handle(
      t_def,
      Received::new(peer_src_v6, &hpbuf[..hplen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  assert!(
    e.poll_service_transmit(hs, t_def, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    hs,
    t_def,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: t_def },
  );

  // 50 ms later (`t_gb`): W sends IPv4 goodbye for A -> `hs` has cross-family
  // rescue due at `t_gb + 950 ms` (matching both IPv6's 1 s floor and
  // `clamp_margin`!).
  let t_gb = t_def
    .checked_add_duration(core::time::Duration::from_millis(50))
    .unwrap();
  let t_due = t_gb
    .checked_add_duration(core::time::Duration::from_millis(950))
    .unwrap();
  let w_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [w_v4, EmittedRecords::default()]),
    t_gb,
  );
  let tx_gb = e.poll_withdrawal_transmit(t_gb, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    t_gb,
    FamilyAttempt::Accepted { at: t_gb },
    FamilyAttempt::NoSocket,
  );
  assert!(e.service(hs).unwrap().has_pending_rescue());
  assert_eq!(e.poll_service_timeout(hs), Some(t_due));

  // At `t_due`: an unrelated IPv6 QM instance probe arrives -> probe defense
  // drains BEFORE the rescue and fails with `(GateShut, WouldBlock)`.
  let mut ipbuf = [0u8; 512];
  let mut ipb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut ipbuf, Header::new()).unwrap();
  ipb
    .push_question(&inst_s, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  ipb
    .push_srv_authority(&inst_s, 120, 0, 0, 9999, &rival)
    .unwrap();
  let iplen = ipb.finish().unwrap();
  for _ in e
    .handle(
      t_due,
      Received::new(peer_src_v6, &ipbuf[..iplen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let tx_pd = e
    .poll_service_transmit(hs, t_due, &mut buf)
    .unwrap()
    .expect("unrelated IPv6 instance probe defense runs first");
  assert_eq!(tx_pd.target_families(), [false, true]);
  let _ = e.note_service_transmit_outcome(
    hs,
    t_due,
    FamilyAttempt::GateShut,
    FamilyAttempt::WouldBlock,
  );

  // `pending_rescue` MUST STILL BE ALIVE and immediately emit on healthy IPv4!
  assert!(
    e.service(hs).unwrap().has_pending_rescue(),
    "unrelated failed probe defense must never discard a due rescue at ceiling"
  );
  let tx_res = e
    .poll_service_transmit(hs, t_due, &mut buf)
    .unwrap()
    .expect("due host A rescue must still emit immediately on healthy IPv4");
  let r_res = MessageReader::try_parse(&buf[..tx_res.size()]).unwrap();
  assert!(r_res.answers().any(|rr| rr.rtype() == ResourceType::A));
  let _ = e.note_service_transmit_outcome(
    hs,
    t_due,
    FamilyAttempt::Accepted { at: t_due },
    FamilyAttempt::WouldBlock,
  );
  assert!(!e.service(hs).unwrap().has_pending_rescue());
}

/// Regression (R13 #2): a split response cycle that begins at the 2-second
/// activity boundary MUST retain its per-family `response_cycle_sent` mask at
/// 2001 ms so the second packet sends ONLY the uncovered IPv4 subset instead
/// of repeating IPv6 records after 1 ms and IPv4's host address after 26 ms.
#[test]
fn split_response_preserves_done_mask_across_two_second_boundary() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("BoundA._ipp._tcp.local.").unwrap();
  let inst2 = Name::try_from_str("BoundB._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("boundary.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 8, 20);

  let mut r1 = ServiceRecords::new(stype.clone(), inst1.clone(), host.clone(), 631, 120);
  r1.add_a(ip4);
  let mut r2 = ServiceRecords::new(stype, inst2, host.clone(), 632, 120);
  r2.add_a(ip4);

  let h1 = e.try_register_service(ServiceSpec::new(r1), now).unwrap();
  let h2 = e.try_register_service(ServiceSpec::new(r2), now).unwrap();
  let mut buf = std::vec![0u8; 4096];
  for h in [h1, h2] {
    let mut th = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::Accepted { at: th },
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    now = now.max(th);
  }
  let base = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // t = 0: instance QM defense on h1 starts the 2-second activity window.
  let mut pbuf = [0u8; 512];
  let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
  pb.push_question(&inst1, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  pb.push_srv_authority(&inst1, 120, 0, 0, 9999, &rival)
    .unwrap();
  let plen = pb.finish().unwrap();
  for _ in e
    .handle(
      base,
      Received::new(peer_src_v4, &pbuf[..plen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  assert!(e.poll_service_transmit(h1, base, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    h1,
    base,
    FamilyAttempt::Accepted { at: base },
    FamilyAttempt::GateShut,
  );

  // Browse arrives on h1 at 1850 ms, and sibling h2 receives a host query at
  // 1855 ms -> h2 confirms an ordinary IPv4-only multicast covering A before
  // 2000 ms (without extending h1's `last_rescue_activity`!).
  let t1850 = base
    .checked_add_duration(core::time::Duration::from_millis(1850))
    .unwrap();
  let t1855 = base
    .checked_add_duration(core::time::Duration::from_millis(1855))
    .unwrap();
  let mut qbuf = [0u8; 256];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(&inst1, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  let qlen = qb.finish().unwrap();
  for _ in e
    .handle(
      t1850,
      Received::new(peer_src_v4, &qbuf[..qlen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let mut hqbuf = [0u8; 256];
  let mut hqb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hqbuf, Header::new()).unwrap();
  hqb
    .push_question(&host, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let hqlen = hqb.finish().unwrap();
  for _ in e
    .handle(
      t1855,
      Received::new(peer_src_v4, &hqbuf[..hqlen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  let t_h2_rd = e.poll_service_timeout(h2).unwrap();
  let t2000 = base
    .checked_add_duration(core::time::Duration::from_millis(2000))
    .unwrap();
  assert!(t_h2_rd < t2000);
  e.handle_service_timeout(h2, t_h2_rd).unwrap();
  assert!(
    e.poll_service_transmit(h2, t_h2_rd, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    h2,
    t_h2_rd,
    FamilyAttempt::Accepted { at: t_h2_rd },
    FamilyAttempt::NoSocket,
  );

  // Fire h1's browse response right at 2000 ms (the exact 2-second edge!):
  // Packet 1 emits V6 full set (`[false, true]`), setting `response_cycle_sent`
  // and scheduling follow-up at 2001 ms (strictly past the 2-second window!).
  e.handle_service_timeout(h1, t2000).unwrap();
  let tx_p1 = e
    .poll_service_transmit(h1, t2000, &mut buf)
    .unwrap()
    .expect("Packet 1 at 2000 ms must send V6 full set");
  assert_eq!(tx_p1.target_families(), [false, true]);
  let _ = e.note_service_transmit_outcome(
    h1,
    t2000,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: t2000 },
  );

  // At 2001 ms (past the 2 s `last_rescue_activity` window!): MUST STILL emit
  // ONLY the uncovered IPv4 subset (no A, no repeat on V6!).
  let t2001 = base
    .checked_add_duration(core::time::Duration::from_millis(2001))
    .unwrap();
  assert_eq!(e.poll_service_timeout(h1), Some(t2001));
  e.handle_service_timeout(h1, t2001).unwrap();
  let tx_p2 = e
    .poll_service_transmit(h1, t2001, &mut buf)
    .unwrap()
    .expect("Packet 2 at 2001 ms must send only uncovered V4 subset");
  assert_eq!(
    tx_p2.target_families(),
    [true, false],
    "split response at 2001 ms must never repeat V6 records"
  );
  let r_p2 = MessageReader::try_parse(&buf[..tx_p2.size()]).unwrap();
  assert!(r_p2.answers().any(|rr| rr.rtype() == ResourceType::Srv));
  assert!(
    r_p2.answers().all(|rr| rr.rtype() != ResourceType::A),
    "split response at 2001 ms must still omit V4 host A covered by sibling"
  );
}

/// Regression (R13 #3): an IPv4 instance probe defense at t=0 must NOT delay
/// an unrelated fresh IPv6 browse or IPv4's ready PTR/A records until t=1 s;
/// eligible records emit immediately and ONLY IPv4's deferred SRV/TXT/NSEC
/// waits until t=1 s.
#[test]
fn recent_ipv4_defense_does_not_delay_ready_ipv6_or_ptr_browse_answers() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_src_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("NoDelay._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("nodelay.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 8, 30);

  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host, 631, 120);
  recs.add_a(ip4);
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, h), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        h,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // t = 0: IPv4 QM instance probe defense sends SRV, TXT, NSEC on IPv4 only.
  let mut pbuf = [0u8; 512];
  let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
  pb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  pb.push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
    .unwrap();
  let plen = pb.finish().unwrap();
  for _ in e
    .handle(t0, Received::new(peer_src_v4, &pbuf[..plen], Provenance::NotFromUs))
    .unwrap()
  {}
  let tx_def = e.poll_service_transmit(h, t0, &mut buf).unwrap().unwrap();
  assert_eq!(tx_def.target_families(), [true, false]);
  let _ = e.note_service_transmit_outcome(
    h,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // t = 20 ms: fresh IPv6 browse arrives.
  let t20 = t0
    .checked_add_duration(core::time::Duration::from_millis(20))
    .unwrap();
  let t1000 = t0
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let mut qbuf = [0u8; 256];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  let qlen = qb.finish().unwrap();
  for _ in e
    .handle(t20, Received::new(peer_src_v6, &qbuf[..qlen], Provenance::NotFromUs))
    .unwrap()
  {}

  // At browse jitter deadline (< 200 ms): IPv6 gets ALL records immediately!
  let rd = e.poll_service_timeout(h).unwrap();
  assert!(rd < t1000);
  e.handle_service_timeout(h, rd).unwrap();
  let tx_v6 = e
    .poll_service_transmit(h, rd, &mut buf)
    .unwrap()
    .expect("IPv6 browse answer must emit immediately at jitter deadline");
  assert_eq!(tx_v6.target_families(), [false, true]);
  let r_v6 = MessageReader::try_parse(&buf[..tx_v6.size()]).unwrap();
  assert!(r_v6.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
  assert!(r_v6.answers().any(|rr| rr.rtype() == ResourceType::Srv));
  let _ = e.note_service_transmit_outcome(
    h,
    rd,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: rd },
  );

  // +1 ms: IPv4 gets ready PTR and A immediately (omitting deferred SRV/TXT/NSEC)!
  let rd_plus_1 = rd
    .checked_add_duration(core::time::Duration::from_millis(1))
    .unwrap();
  assert_eq!(e.poll_service_timeout(h), Some(rd_plus_1));
  e.handle_service_timeout(h, rd_plus_1).unwrap();
  let tx_v4_ready = e
    .poll_service_transmit(h, rd_plus_1, &mut buf)
    .unwrap()
    .expect("IPv4 ready PTR and A must emit immediately without waiting 1 s");
  assert_eq!(tx_v4_ready.target_families(), [true, false]);
  let r_v4_ready = MessageReader::try_parse(&buf[..tx_v4_ready.size()]).unwrap();
  assert!(r_v4_ready.answers().any(|rr| rr.rtype() == ResourceType::Ptr));
  assert!(r_v4_ready.answers().any(|rr| rr.rtype() == ResourceType::A));
  assert!(
    r_v4_ready.answers().all(|rr| rr.rtype() != ResourceType::Srv && rr.rtype() != ResourceType::Txt),
    "deferred SRV/TXT must remain withheld on IPv4 until t = 1 s"
  );
  let _ = e.note_service_transmit_outcome(
    h,
    rd_plus_1,
    FamilyAttempt::Accepted { at: rd_plus_1 },
    FamilyAttempt::GateShut,
  );

  // Remaining deferred SRV/TXT/NSEC schedules cleanly at t = 1000 ms!
  assert_eq!(e.poll_service_timeout(h), Some(t1000));
  e.handle_service_timeout(h, t1000).unwrap();
  let tx_v4_def = e
    .poll_service_transmit(h, t1000, &mut buf)
    .unwrap()
    .expect("deferred IPv4 SRV/TXT/NSEC must emit at 1-second floor");
  assert_eq!(tx_v4_def.target_families(), [true, false]);
  let r_v4_def = MessageReader::try_parse(&buf[..tx_v4_def.size()]).unwrap();
  assert!(r_v4_def.answers().any(|rr| rr.rtype() == ResourceType::Srv));
  assert!(
    r_v4_def.answers().all(|rr| rr.rtype() != ResourceType::Ptr && rr.rtype() != ResourceType::A),
    "already-sent PTR and A must not repeat at t = 1 s"
  );
}

/// Regression (R13 #4): QU uniqueness probes (as emitted by `write_probe`)
/// receive an immediate directed mDNS unicast defense with cache-flush
/// semantics even when multicast pacing delays multicast by ~250 ms, plus an
/// optional RFC 6762 §5.4 multicast refresh only when stale past TTL/4.
#[test]
fn qu_probe_sends_immediate_unicast_defense_even_under_multicast_pacing() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_a: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_b: core::net::SocketAddr = "192.168.1.51:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("QuDef._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("qudef.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 8, 40);

  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_a(ip4);
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, h), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        h,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let build_probe = |qu: bool| -> std::vec::Vec<u8> {
    let mut pbuf = [0u8; 512];
    let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
    pb.push_question(&inst, ResourceType::Any, ResourceClass::In, qu)
      .unwrap();
    pb.push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
      .unwrap();
    let plen = pb.finish().unwrap();
    pbuf[..plen].to_vec()
  };

  // Part A: QM probe triggers multicast defense at t0 -> multicast is now
  // paced until t0 + 250 ms. 10 ms later, two peers send QU probes -> BOTH
  // receive immediate directed unicast defenses with cache-flush set!
  let qm_probe = build_probe(false);
  let qu_probe = build_probe(true);
  for _ in e
    .handle(t0, Received::new(peer_a, &qm_probe, Provenance::NotFromUs))
    .unwrap()
  {}
  let tx_mcast = e.poll_service_transmit(h, t0, &mut buf).unwrap().unwrap();
  assert!(tx_mcast.dst().ip().is_multicast());
  let _ = e.note_service_transmit_outcome(
    h,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  let t10 = t0
    .checked_add_duration(core::time::Duration::from_millis(10))
    .unwrap();
  for src in [peer_a, peer_b] {
    for _ in e
      .handle(t10, Received::new(src, &qu_probe, Provenance::NotFromUs))
      .unwrap()
    {}
  }
  assert_eq!(e.poll_service_timeout(h), Some(t10));
  for expected_dst in [peer_a, peer_b] {
    let tx_u = e
      .poll_service_transmit(h, t10, &mut buf)
      .unwrap()
      .expect("QU probe must receive immediate directed unicast defense");
    assert_eq!(tx_u.dst(), expected_dst);
    let r_u = MessageReader::try_parse(&buf[..tx_u.size()]).unwrap();
    assert!(r_u.header().flags().is_response());
    let mut saw_srv = false;
    for rr in r_u.answers() {
      if rr.rtype() == ResourceType::Srv {
        assert!(rr.mdns_class().high_bit(), "QU defense SRV must set cache-flush");
        saw_srv = true;
      }
    }
    assert!(saw_srv);
    let _ = e.note_service_transmit_outcome(
      h,
      t10,
      FamilyAttempt::Accepted { at: t10 },
      FamilyAttempt::GateShut,
    );
  }
  // Recent multicast (< TTL/4 = 30 s) -> NO redundant multicast queued!
  assert!(e.poll_service_transmit(h, t10, &mut buf).unwrap().is_none());

  // Part B: 35 s later (>= TTL/4 = 30 s) -> QU probe sends BOTH immediate
  // directed unicast AND §5.4 multicast refresh!
  let t35 = t0
    .checked_add_duration(core::time::Duration::from_secs(35))
    .unwrap();
  for _ in e
    .handle(t35, Received::new(peer_a, &qu_probe, Provenance::NotFromUs))
    .unwrap()
  {}
  let tx_u2 = e
    .poll_service_transmit(h, t35, &mut buf)
    .unwrap()
    .expect("stale-TTL QU probe must still emit immediate unicast");
  assert_eq!(tx_u2.dst(), peer_a);
  let _ = e.note_service_transmit_outcome(
    h,
    t35,
    FamilyAttempt::Accepted { at: t35 },
    FamilyAttempt::GateShut,
  );
  let tx_m2 = e
    .poll_service_transmit(h, t35, &mut buf)
    .unwrap()
    .expect("stale-TTL QU probe must also schedule RFC 6762 §5.4 multicast refresh");
  assert!(tx_m2.dst().ip().is_multicast());
}

/// Regression (R13 #5): `Endpoint::recent_host_spacing` MUST prefer evicting
/// entries whose 1-second spacing floors have elapsed (then oldest `updated_at`)
/// rather than blindly popping slot 0, so a refreshed host in slot 0 survives
/// force-removal and a 17th host announcement.
#[test]
fn recent_host_spacing_evicts_expired_floors_before_refreshed_owner() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_src_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let mut buf = std::vec![0u8; 4096];

  let make_host_svc = |idx: u8| {
    let inst = Name::try_from_str(&std::format!("Hist{idx}._ipp._tcp.local.")).unwrap();
    let host = Name::try_from_str(&std::format!("hist-{idx}.local.")).unwrap();
    let mut r = ServiceRecords::new(stype.clone(), inst, host, 600 + u16::from(idx), 120);
    r.add_a(Ipv4Addr::new(10, 0, 9, idx.saturating_add(1)));
    r
  };

  // Fill all 16 slots of `recent_host_spacing` at `now` with host-0 in slot 0
  // (driven to Established so it can answer a probe defense) and host-1..15 in
  // slots 1..15 (force-removed after one announcement to stay fast under Miri).
  let h0 = e
    .try_register_service(ServiceSpec::new(make_host_svc(0)), now)
    .unwrap();
  for _ in 0..10 {
    if matches!(svc_state(&e, h0), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h0).unwrap_or(now).max(now);
    e.handle_service_timeout(h0, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h0, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        h0,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  for idx in 1..16u8 {
    let h = e
      .try_register_service(ServiceSpec::new(make_host_svc(idx)), now)
      .unwrap();
    e.handle_service_timeout(h, now).unwrap();
    assert!(e.poll_service_transmit(h, now, &mut buf).unwrap().is_some());
    let _ = e.note_service_transmit_outcome(
      h,
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::Accepted { at: now },
    );
    assert!(e.force_remove_service(h, now));
  }

  // Advance 1.2 s: all 15 other hosts have ELAPSED 1-second spacing floors
  // while still sitting inside the 2-second retention window.
  let t_refresh = now
    .checked_add_duration(core::time::Duration::from_millis(1200))
    .unwrap();
  let host0 = Name::try_from_str("hist-0.local.").unwrap();
  let mut hpbuf = [0u8; 512];
  let mut hpb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hpbuf, Header::new()).unwrap();
  hpb
    .push_question(&host0, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  hpb
    .push_a_authority(&host0, 120, Ipv4Addr::new(10, 0, 9, 250))
    .unwrap();
  let hplen = hpb.finish().unwrap();
  for _ in e
    .handle(
      t_refresh,
      Received::new(peer_src_v4, &hpbuf[..hplen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  assert!(
    e.poll_service_transmit(h0, t_refresh, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    h0,
    t_refresh,
    FamilyAttempt::Accepted { at: t_refresh },
    FamilyAttempt::GateShut,
  );
  // Force-remove host-0, then announce a 17th host (host-16) at `t_refresh`.
  assert!(e.force_remove_service(h0, t_refresh));
  let h16 = e
    .try_register_service(ServiceSpec::new(make_host_svc(16)), t_refresh)
    .unwrap();
  e.handle_service_timeout(h16, t_refresh).unwrap();
  assert!(
    e.poll_service_transmit(h16, t_refresh, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome(
    h16,
    t_refresh,
    FamilyAttempt::Accepted { at: t_refresh },
    FamilyAttempt::Accepted { at: t_refresh },
  );

  // Immediately re-register host-0 (probing disabled): MUST STILL inherit
  // `t_refresh + 1 s` because eviction removed an expired-floor entry, NOT slot 0!
  let t_rereg = t_refresh
    .checked_add_duration(core::time::Duration::from_millis(10))
    .unwrap();
  let expected_floor = t_refresh
    .checked_add_duration(core::time::Duration::from_secs(1))
    .unwrap();
  let h0_new = e
    .try_register_service(ServiceSpec::new(make_host_svc(0)), t_rereg)
    .unwrap();
  assert_eq!(
    e.poll_service_timeout(h0_new),
    Some(expected_floor),
    "refreshed host-0 must not be evicted ahead of expired 1.2s-old entries"
  );
}

/// Regression (R14 #1): routine service timeouts and routed events must NOT
/// copy a live `pending_rescue` to a same-host sibling, and alternating failed
/// sends on two same-host siblings must terminate strictly at the retry ceiling.
#[test]
fn routine_timeouts_do_not_duplicate_live_host_rescue_across_siblings() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("nodup-rescue.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 10, 1);

  let make = |name: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(name).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip4);
    r
  };
  let h1 = e
    .try_register_service(ServiceSpec::new(make("NoDup1._ipp._tcp.local.", 631)), now)
    .unwrap();
  let h2 = e
    .try_register_service(ServiceSpec::new(make("NoDup2._ipp._tcp.local.", 632)), now)
    .unwrap();
  let recs_w = make("NoDupW._ipp._tcp.local.", 633);
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let mut buf = std::vec![0u8; 4096];
  for h in [h1, h2] {
    let mut th = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::NoSocket,
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    now = now.max(th);
  }
  now = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let w_v4 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [w_v4, EmittedRecords::default()]),
    now,
  );
  let tx_gb = e.poll_withdrawal_transmit(now, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    now,
    FamilyAttempt::Accepted { at: now },
    FamilyAttempt::NoSocket,
  );
  assert!(e.service(h1).unwrap().has_pending_rescue());
  assert!(!e.service(h2).unwrap().has_pending_rescue());

  // Routine timeouts on h1 and h2 MUST NEVER copy h1's live rescue onto h2!
  e.handle_service_timeout(h1, now).unwrap();
  e.handle_service_timeout(h2, now).unwrap();
  assert!(
    !e.service(h2).unwrap().has_pending_rescue(),
    "routine timeout must never duplicate a live pending rescue onto a sibling"
  );

  // Drive repeated failed sends on h1 up to and past the 950 ms ceiling ->
  // MUST terminate in a bounded number of retries with neither sibling retrying.
  let mut t = e.poll_service_timeout(h1).unwrap().max(now);
  let mut attempts = 0usize;
  while e.service(h1).unwrap().has_pending_rescue() && attempts < 20 {
    e.handle_service_timeout(h1, t).unwrap();
    e.handle_service_timeout(h2, t).unwrap();
    assert!(!e.service(h2).unwrap().has_pending_rescue());
    if let Ok(Some(_)) = e.poll_service_transmit(h1, t, &mut buf) {
      let post = t
        .checked_add_duration(core::time::Duration::from_millis(250))
        .unwrap();
      let _ = e.note_service_transmit_outcome(
        h1,
        post,
        FamilyAttempt::WouldBlock,
        FamilyAttempt::WouldBlock,
      );
      t = e.poll_service_timeout(h1).unwrap_or(post).max(post);
      attempts += 1;
    } else {
      break;
    }
  }
  assert!(attempts <= 6, "retries must terminate cleanly within ceiling");
  assert!(!e.service(h1).unwrap().has_pending_rescue());
  assert!(!e.service(h2).unwrap().has_pending_rescue());
}

/// Regression (R14 #2): a unicast reply whose unselected family reports
/// `NoSocket` (as Mio does for unicast sends) must NEVER mark that healthy
/// family absent and suppress a pending multicast browse reply on it.
#[test]
fn unicast_nosocket_on_unselected_family_does_not_suppress_ipv6_browse() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let peer_v6: core::net::SocketAddr = "[fe80::50]:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("MioUnicast._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("miouni.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 10, 2);

  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host, 631, 120);
  recs.add_a(ip4);
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, h), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        h,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Start an active spacing window via an IPv4 QM probe defense at t0.
  let mut pbuf = [0u8; 512];
  let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
  pb.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  pb.push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
    .unwrap();
  let plen = pb.finish().unwrap();
  for _ in e
    .handle(t0, Received::new(peer_v4, &pbuf[..plen], Provenance::NotFromUs))
    .unwrap()
  {}
  assert!(e.poll_service_transmit(h, t0, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    h,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // At t0 + 10 ms: IPv6 browse arrives, followed by an IPv4 QU probe whose
  // immediate unicast confirm reports `(Accepted, NoSocket)` (Mio's pattern).
  let t10 = t0
    .checked_add_duration(core::time::Duration::from_millis(10))
    .unwrap();
  let mut qbuf = [0u8; 256];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(&stype, ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  let qlen = qb.finish().unwrap();
  for _ in e
    .handle(t10, Received::new(peer_v6, &qbuf[..qlen], Provenance::NotFromUs))
    .unwrap()
  {}
  let mut qubuf = [0u8; 512];
  let mut qub: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qubuf, Header::new()).unwrap();
  qub.push_question(&inst, ResourceType::Any, ResourceClass::In, true)
    .unwrap();
  qub.push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
    .unwrap();
  let qulen = qub.finish().unwrap();
  for _ in e
    .handle(t10, Received::new(peer_v4, &qubuf[..qulen], Provenance::NotFromUs))
    .unwrap()
  {}
  let tx_qu = e.poll_service_transmit(h, t10, &mut buf).unwrap().unwrap();
  assert_eq!(tx_qu.dst(), peer_v4);
  let _ = e.note_service_transmit_outcome(
    h,
    t10,
    FamilyAttempt::Accepted { at: t10 },
    FamilyAttempt::NoSocket,
  );

  // Now fire the IPv6 browse deadline -> IPv6 MUST STILL be targeted!
  let rd = e.poll_service_timeout(h).unwrap();
  e.handle_service_timeout(h, rd).unwrap();
  let tx_browse = e
    .poll_service_transmit(h, rd, &mut buf)
    .unwrap()
    .expect("healthy IPv6 browse reply must not be suppressed by Mio unicast NoSocket");
  assert!(
    tx_browse.target_families()[1],
    "IPv6 must remain active after an IPv4 unicast reported NoSocket on the unselected side"
  );
}

/// Regression (R14 #3): an overlapping fresh question arriving right at the
/// 2-second activity edge while a split response is in flight must NOT disable
/// §6 per-family filtering and repeat IPv6 records after 1 ms.
#[test]
fn overlapping_query_preserves_split_response_spacing_past_two_seconds() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst1 = Name::try_from_str("Over1._ipp._tcp.local.").unwrap();
  let inst2 = Name::try_from_str("Over2._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("overlap-q.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 10, 3);

  let mut r1 = ServiceRecords::new(stype.clone(), inst1.clone(), host.clone(), 631, 120);
  r1.add_a(ip4);
  let mut r2 = ServiceRecords::new(stype, inst2, host.clone(), 632, 120);
  r2.add_a(ip4);
  let h1 = e.try_register_service(ServiceSpec::new(r1), now).unwrap();
  let h2 = e.try_register_service(ServiceSpec::new(r2), now).unwrap();
  let mut buf = std::vec![0u8; 4096];
  for h in [h1, h2] {
    let mut th = now;
    for _ in 0..10 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      th = e.poll_service_timeout(h).unwrap_or(th).max(th);
      e.handle_service_timeout(h, th).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, th, &mut buf) {
        let _ = e.note_service_transmit_outcome(
          h,
          th,
          FamilyAttempt::Accepted { at: th },
          FamilyAttempt::Accepted { at: th },
        );
      }
    }
    now = now.max(th);
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // Start 2-second activity window on h1 at t0 via QM instance probe defense.
  let mut pbuf = [0u8; 512];
  let mut pb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pbuf, Header::new()).unwrap();
  pb.push_question(&inst1, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  pb.push_srv_authority(&inst1, 120, 0, 0, 9999, &rival)
    .unwrap();
  let plen = pb.finish().unwrap();
  for _ in e
    .handle(t0, Received::new(peer_v4, &pbuf[..plen], Provenance::NotFromUs))
    .unwrap()
  {}
  assert!(e.poll_service_transmit(h1, t0, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    h1,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // Sibling h2 covers host A on IPv4 at ~1900 ms; h1 gets browse #1 at 1850 ms
  // and sends Packet 1 (V6 full set) at 1999 ms, scheduling V4 at 2000 ms.
  let t1850 = t0
    .checked_add_duration(core::time::Duration::from_millis(1850))
    .unwrap();
  let t1855 = t0
    .checked_add_duration(core::time::Duration::from_millis(1855))
    .unwrap();
  let t1999 = t0
    .checked_add_duration(core::time::Duration::from_millis(1999))
    .unwrap();
  let t2001 = t0
    .checked_add_duration(core::time::Duration::from_millis(2001))
    .unwrap();
  let mut qbuf = [0u8; 256];
  let mut qb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qbuf, Header::new()).unwrap();
  qb.push_question(&inst1, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  let qlen = qb.finish().unwrap();
  for _ in e
    .handle(t1850, Received::new(peer_v4, &qbuf[..qlen], Provenance::NotFromUs))
    .unwrap()
  {}
  let mut hqbuf = [0u8; 256];
  let mut hqb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hqbuf, Header::new()).unwrap();
  hqb
    .push_question(&host, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let hqlen = hqb.finish().unwrap();
  for _ in e
    .handle(t1855, Received::new(peer_v4, &hqbuf[..hqlen], Provenance::NotFromUs))
    .unwrap()
  {}
  let t_h2 = e.poll_service_timeout(h2).unwrap();
  assert!(t_h2 < t1999);
  e.handle_service_timeout(h2, t_h2).unwrap();
  assert!(e.poll_service_transmit(h2, t_h2, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    h2,
    t_h2,
    FamilyAttempt::Accepted { at: t_h2 },
    FamilyAttempt::NoSocket,
  );
  e.handle_service_timeout(h1, t1999).unwrap();
  let tx1 = e.poll_service_transmit(h1, t1999, &mut buf).unwrap().unwrap();
  assert_eq!(tx1.target_families(), [false, true]);
  let _ = e.note_service_transmit_outcome(
    h1,
    t1999,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: t1999 },
  );

  // Overlapping fresh query arrives at 2000 ms (clearing `response_cycle_sent`),
  // then poll at 2001 ms (strictly past the 2-second window!): V6 records sent
  // at 1999 ms and V4 host A sent at `t_h2` MUST NOT repeat!
  let t2000 = t0
    .checked_add_duration(core::time::Duration::from_millis(2000))
    .unwrap();
  for _ in e
    .handle(t2000, Received::new(peer_v4, &qbuf[..qlen], Provenance::NotFromUs))
    .unwrap()
  {}
  e.handle_service_timeout(h1, t2001).unwrap();
  let tx2 = e
    .poll_service_transmit(h1, t2001, &mut buf)
    .unwrap()
    .expect("eligible V4 instance records must still emit");
  assert_eq!(
    tx2.target_families(),
    [true, false],
    "overlapping query past 2 s must never repeat V6 records sent 2 ms earlier"
  );
  let r2 = MessageReader::try_parse(&buf[..tx2.size()]).unwrap();
  assert!(
    r2.answers().all(|rr| rr.rtype() != ResourceType::A),
    "overlapping query past 2 s must still withhold V4 host A sent inside 1 s"
  );
}

/// Regression (R14 #4 + per-RRset QU multicast refresh): a tight transmit
/// buffer that encodes SRV but rolls back TXT on a QU probe reply MUST retain
/// TXT for an immediate unicast follow-up; and optional §5.4 multicast refresh
/// selects ONLY stale RRsets individually instead of re-multicasting fresh ones.
#[test]
fn partial_qu_probe_reply_retains_unencoded_txt_and_refreshes_only_stale_rrset() {
  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("TightQu._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("tightqu.local.").unwrap();
  let rival = Name::try_from_str("rival.local.").unwrap();

  let mut recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  recs.add_txt_segment(std::vec![b'x'; 180]);
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Part A: Establish on a tight buffer that fits PTR+SRV+TXT on normal 4096 B,
  // then test QU reply on a tight buffer (160 B) where SRV fits (~70 B) and
  // 180 B TXT rolls back -> TXT MUST follow in Packet 2 (NOT be lost!).
  let mut big = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, h), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut big) {
      let _ = e.note_service_transmit_outcome(
        h,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  let mut qubuf = [0u8; 512];
  let mut qub: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut qubuf, Header::new()).unwrap();
  qub
    .push_question(&inst, ResourceType::Any, ResourceClass::In, true)
    .unwrap();
  qub
    .push_srv_authority(&inst, 120, 0, 0, 9999, &rival)
    .unwrap();
  let qulen = qub.finish().unwrap();
  for _ in e
    .handle(t0, Received::new(peer_v4, &qubuf[..qulen], Provenance::NotFromUs))
    .unwrap()
  {}

  // Tight 140 B buffer fits SRV alone, rolling back the 180 B TXT!
  let mut tight = [0u8; 140];
  let tx1 = e
    .poll_service_transmit(h, t0, &mut tight)
    .unwrap()
    .expect("Packet 1 must emit SRV unicast into tight buffer");
  assert_eq!(tx1.dst(), peer_v4);
  let r1 = MessageReader::try_parse(&tight[..tx1.size()]).unwrap();
  assert!(r1.answers().any(|rr| rr.rtype() == ResourceType::Srv));
  assert!(r1.answers().all(|rr| rr.rtype() != ResourceType::Txt));
  let _ = e.note_service_transmit_outcome(
    h,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // Follow-up poll MUST retain and emit the unencoded TXT!
  assert_eq!(e.poll_service_timeout(h), Some(t0));
  let tx2 = e
    .poll_service_transmit(h, t0, &mut big)
    .unwrap()
    .expect("Packet 2 must deliver the previously rolled-back TXT unicast");
  assert_eq!(tx2.dst(), peer_v4);
  let r2 = MessageReader::try_parse(&big[..tx2.size()]).unwrap();
  assert!(r2.answers().any(|rr| rr.rtype() == ResourceType::Txt));
  assert!(r2.answers().all(|rr| rr.rtype() != ResourceType::Srv));
  let _ = e.note_service_transmit_outcome(
    h,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // Part B: Establish a service using a tight 285 B buffer where PTR+SRV+TXT
  // (~276 B) fit while NSEC (~295 B total) rolls back, so SRV and TXT are fresh
  // (< TTL/4) while NSEC was never multicast (stale!). A QU probe MUST emit a
  // full unicast reply to peer_v4 AND schedule optional §5.4 multicast refresh
  // carrying ONLY stale NSEC (never re-multicasting fresh SRV or TXT!).
  let mut e2 = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut n2 = StdInstant::now();
  let mut recs2 = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    inst,
    Name::try_from_str("tightqu2.local.").unwrap(),
    631,
    120,
  );
  recs2.add_txt_segment(std::vec![b'y'; 180]);
  let h2 = e2.try_register_service(ServiceSpec::new(recs2), n2).unwrap();
  let mut ann_tight = [0u8; 285];
  for _ in 0..10 {
    if matches!(svc_state(&e2, h2), crate::ServiceState::Established) {
      break;
    }
    n2 = e2.poll_service_timeout(h2).unwrap_or(n2).max(n2);
    e2.handle_service_timeout(h2, n2).unwrap();
    while let Ok(Some(tx)) = e2.poll_service_transmit(h2, n2, &mut ann_tight) {
      let r = MessageReader::try_parse(&ann_tight[..tx.size()]).unwrap();
      assert!(r.answers().any(|rr| rr.rtype() == ResourceType::Srv));
      assert!(r.answers().any(|rr| rr.rtype() == ResourceType::Txt));
      assert!(r.additional().all(|rr| rr.rtype() != ResourceType::Nsec));
      let _ = e2.note_service_transmit_outcome(
        h2,
        n2,
        FamilyAttempt::Accepted { at: n2 },
        FamilyAttempt::Accepted { at: n2 },
      );
    }
  }
  let t_qu = n2
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  for _ in e2
    .handle(
      t_qu,
      Received::new(peer_v4, &qubuf[..qulen], Provenance::NotFromUs),
    )
    .unwrap()
  {}
  // Packet 1: full unicast reply to peer_v4 (SRV + TXT + NSEC).
  let tx_u = e2.poll_service_transmit(h2, t_qu, &mut big).unwrap().unwrap();
  assert_eq!(tx_u.dst(), peer_v4);
  let _ = e2.note_service_transmit_outcome(
    h2,
    t_qu,
    FamilyAttempt::Accepted { at: t_qu },
    FamilyAttempt::GateShut,
  );
  // Packet 2: optional §5.4 multicast refresh carries ONLY stale NSEC (zero
  // retransmission of fresh SRV or TXT!).
  let tx_m = e2
    .poll_service_transmit(h2, t_qu, &mut big)
    .unwrap()
    .expect("stale NSEC alone must schedule §5.4 multicast refresh");
  assert!(tx_m.dst().ip().is_multicast());
  let r_m = MessageReader::try_parse(&big[..tx_m.size()]).unwrap();
  assert!(r_m.answers().count() == 0, "fresh SRV/TXT must not be re-multicast");
  assert!(
    r_m.additional().any(|rr| rr.rtype() == ResourceType::Nsec),
    "only stale NSEC must be multicast-refreshed"
  );
}

/// Regression (R14 #5): a single-family rescue miss confirmed just past the
/// ceiling (`until`) while the alternate unattempted family is eligible MUST
/// allow ONE immediate pass on that alternate family (excluding the failed one)
/// and then retire cleanly if it also fails.
#[test]
fn delayed_single_family_miss_past_ceiling_offers_eligible_alternate_rescue() {
  use crate::{
    service::{EmittedRecords, WithdrawalSnapshot},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass},
  };

  let mut e = {
    use rand::SeedableRng;
    TestEndp::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::from_seed([99u8; 32]),
    )
  };
  let mut now = StdInstant::now();
  let peer_v4: core::net::SocketAddr = "192.168.1.50:5353".parse().unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("alt-ceil.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 0, 10, 5);

  let make = |name: &str, port: u16| {
    let mut r = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str(name).unwrap(),
      host.clone(),
      port,
      120,
    );
    r.add_a(ip4);
    r
  };
  let hs = e
    .try_register_service(ServiceSpec::new(make("AltS._ipp._tcp.local.", 631)), now)
    .unwrap();
  let recs_w = make("AltW._ipp._tcp.local.", 632);
  let hw = e
    .try_register_service(ServiceSpec::new(recs_w.clone()), now)
    .unwrap();
  let mut buf = std::vec![0u8; 4096];
  for _ in 0..10 {
    if matches!(svc_state(&e, hs), crate::ServiceState::Established) {
      break;
    }
    now = e.poll_service_timeout(hs).unwrap_or(now).max(now);
    e.handle_service_timeout(hs, now).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(hs, now, &mut buf) {
      let _ = e.note_service_transmit_outcome(
        hs,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::NoSocket,
      );
    }
  }
  let t0 = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();

  // `hs` sends an IPv4-only host QM probe defense at t0 (setting IPv4's 1 s
  // floor to `t0 + 1000 ms`, while IPv6 has no floor!).
  let mut hpbuf = [0u8; 512];
  let mut hpb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut hpbuf, Header::new()).unwrap();
  hpb
    .push_question(&host, ResourceType::Any, ResourceClass::In, false)
    .unwrap();
  hpb
    .push_a_authority(&host, 120, Ipv4Addr::new(10, 0, 10, 99))
    .unwrap();
  let hplen = hpb.finish().unwrap();
  for _ in e
    .handle(t0, Received::new(peer_v4, &hpbuf[..hplen], Provenance::NotFromUs))
    .unwrap()
  {}
  assert!(e.poll_service_transmit(hs, t0, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome(
    hs,
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );

  // 20 ms later (`t20`): W sends an IPv6 goodbye for A -> `hs` has a
  // cross-family rescue whose IPv4 floor & ceiling is `t0 + 1000 ms` (`t20 + 980 ms`),
  // while IPv6 is immediately eligible at jittered `t_v6 < t20 + 980 ms`.
  let t20 = t0
    .checked_add_duration(core::time::Duration::from_millis(20))
    .unwrap();
  let t_confirm_late = t0
    .checked_add_duration(core::time::Duration::from_millis(1001))
    .unwrap();
  let w_v6 = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.begin_withdrawal(
    hw,
    WithdrawalSnapshot::announced(recs_w, [EmittedRecords::default(), w_v6]),
    t20,
  );
  let tx_gb = e.poll_withdrawal_transmit(t20, &mut buf).unwrap();
  e.note_withdrawal_result(
    tx_gb.token(),
    t20,
    FamilyAttempt::NoSocket,
    FamilyAttempt::Accepted { at: t20 },
  );
  let t_v6 = e.poll_service_timeout(hs).unwrap().max(t20);
  let tx_v6 = e
    .poll_service_transmit(hs, t_v6, &mut buf)
    .unwrap()
    .expect("IPv6 attempt runs first while IPv4 is inside its 1 s floor");
  assert_eq!(tx_v6.target_families(), [false, true]);

  // Delayed IPv6 miss confirms at `t0 + 1001 ms` (1 ms PAST ceiling `t0 + 1000 ms`):
  // IPv4 is now eligible and unattempted -> MUST get ONE immediate pass on
  // `[true, false]` (excluding just-failed IPv6!).
  let _ = e.note_service_transmit_outcome(
    hs,
    t_confirm_late,
    FamilyAttempt::GateShut,
    FamilyAttempt::WouldBlock,
  );
  assert!(
    e.service(hs).unwrap().has_pending_rescue(),
    "delayed IPv6 miss past ceiling must grant eligible unattempted IPv4 one pass"
  );
  assert_eq!(e.poll_service_timeout(hs), Some(t_confirm_late));
  let tx_v4 = e
    .poll_service_transmit(hs, t_confirm_late, &mut buf)
    .unwrap()
    .expect("alternate IPv4 pass must emit immediately");
  assert_eq!(
    tx_v4.target_families(),
    [true, false],
    "alternate pass must exclude IPv6 which already failed at this instant"
  );

  // If IPv4 ALSO fails at `t_confirm_late`, rescue retires cleanly with zero spin!
  let _ = e.note_service_transmit_outcome(
    hs,
    t_confirm_late,
    FamilyAttempt::WouldBlock,
    FamilyAttempt::GateShut,
  );
  assert!(
    !e.service(hs).unwrap().has_pending_rescue(),
    "once both families failed at ceiling, rescue must retire cleanly"
  );
}

