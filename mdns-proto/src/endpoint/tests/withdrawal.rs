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
  let _ = e
    .handle(
      now,
      Received::new(src, &insert, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();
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
  let _ = e
    .handle(
      now,
      Received::new(src, &goodbye, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();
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
      .handle(
        now,
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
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
      .handle(
        now,
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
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
    .try_register_service(ServiceSpec::new(recs), now)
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
  let result = ep.try_register_service(ServiceSpec::new(recs2), now);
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
    .try_register_service(ServiceSpec::new(recs), now)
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
    .try_register_service(ServiceSpec::new(recs_a.clone()), now)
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
    .try_register_service(ServiceSpec::new(recs_b), now)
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
    .try_register_service(ServiceSpec::new(recs.clone()), now)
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
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
    Some([
      super::super::WITHDRAWAL_SENDS - 1,
      super::super::WITHDRAWAL_SENDS - 1
    ]),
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
    Some([
      super::super::WITHDRAWAL_SENDS - 2,
      super::super::WITHDRAWAL_SENDS - 1
    ]),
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
    .try_register_service(ServiceSpec::new(recs.clone()), now)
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
      ep.try_register_service(ServiceSpec::new(dup), now,),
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
    ep.try_register_service(ServiceSpec::new(recs2), now,)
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

  let mut buf = std::vec![0u8; 4096];
  let mut t = now;

  // v4 pays its whole budget while v6 stays busy. Each round makes real progress
  // (v4 still owed), so the schedule re-arms at the §10.1 interval.
  for i in 0..super::super::WITHDRAWAL_SENDS {
    let round = ep
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("v4 still owes, so a round is due");
    if i == 0 {
      assert!(
        round.debt().v4_owed() && round.debt().v6_owed(),
        "a withdrawal that has paid nothing owes on both families"
      );
    }
    ep.note_withdrawal_sends(
      round.token(),
      t,
      super::super::WithdrawalSend::Sent,
      super::super::WithdrawalSend::Retry,
    );
    t = t
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap();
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
    t.checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap(),
    "v6 made real progress, so the item re-arms at the §10.1 interval"
  );

  // The round that produced the storm: v6 fails too, so nothing is spent and the
  // item re-arms on the short backoff — which is exactly the cadence a redundant
  // v4 datagram would then have been emitted at.
  t = t
    .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
    .unwrap();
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
    .try_register_service(ServiceSpec::new(recs_a.clone()), now)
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
    .try_register_service(ServiceSpec::new(recs_b.clone()), now)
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
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
    .try_register_service(ServiceSpec::new(recs_b.clone()), now)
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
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
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
    "the route-attached current-name (B) item owes a full budget"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
    Some([
      super::super::WITHDRAWAL_SENDS - 1,
      super::super::WITHDRAWAL_SENDS - 1
    ]),
    "B's route item spent exactly one round of its own budget"
  );
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([
      super::super::WITHDRAWAL_SENDS - 1,
      super::super::WITHDRAWAL_SENDS - 1
    ]),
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
    ),
    now,
    true,
  );

  // While the held goodbye is in flight, a fresh registration of the old name is
  // REJECTED (retract-before-reuse), even though no live route holds it.
  let recs = ServiceRecords::new(stype.clone(), old_name.clone(), host.clone(), 631, 120);
  assert!(
    matches!(
      ep.try_register_service(ServiceSpec::new(recs), now),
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
    ep.try_register_service(ServiceSpec::new(recs2), now)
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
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
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("a surviving rename's old name must be reclaimable, not blocked");
  // ...but registration alone must NOT cancel the goodbye — it keeps draining
  // until the reclaiming service confirms advertising the name.
  assert!(
    ep.detached_withdrawal_owed_for(&old_name).is_some(),
    "registration must NOT cancel the reclaimable goodbye (it survives until announce)"
  );

  // The reclaiming service CONFIRMS advertising its name → cancel-on-announce.
  ep.note_service_announced_for_test(handle, true, &[Ipv4Addr::new(192, 168, 1, 10)], &[]);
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
    .try_register_service(ServiceSpec::new(recs), now)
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
    .try_register_service(ServiceSpec::new(recs), now)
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
    ),
    now,
    false,
  );

  // A detached item now owns the OLD name with a full per-family budget.
  assert_eq!(
    ep.detached_withdrawal_owed_for(&old_name),
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
      on_both(empty_owned, std::vec::Vec::new(), std::vec::Vec::new()),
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
    .try_register_service(ServiceSpec::new(cur_recs.clone()), now)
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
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
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
    .try_register_service(ServiceSpec::new(recs.clone()), now)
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
    .try_register_service(ServiceSpec::new(cur_recs.clone()), now)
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
      on_both(old_owned, std::vec::Vec::new(), std::vec::Vec::new()),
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
    .try_register_service(ServiceSpec::new(dup), now)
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
    .try_register_service(ServiceSpec::new(new_records), t)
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
        saw_type_ptr |= names_match(
          &Name::try_from_str("_ipp._tcp.local.").unwrap(),
          &rec.name(),
        );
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
    .try_register_service(ServiceSpec::new(new_records), now)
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
    .try_register_service(ServiceSpec::new(s_recs), now)
    .unwrap();

  let mk = |name: &Name| {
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
    )
  };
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
    .try_register_service(ServiceSpec::new(recs.clone()), t0)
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
  let ceiling = t0
    .checked_add_duration(super::super::WITHDRAWAL_CEILING)
    .unwrap();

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
    ep.try_register_service(ServiceSpec::new(recs2), ceiling,)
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
    .try_register_service(ServiceSpec::new(recs.clone()), t0)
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
  let ceiling = t0
    .checked_add_duration(super::super::WITHDRAWAL_CEILING)
    .unwrap();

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
    .try_register_service(ServiceSpec::new(recs), now)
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
    ep.try_register_service(ServiceSpec::new(recs2), now,)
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
    .try_register_service(ServiceSpec::new(recs), now)
    .unwrap();
  ep.unregister_service(h, now);

  // Never deliver; advance to the ceiling (now + WITHDRAWAL_CEILING).
  let at_ceiling = now
    .checked_add_duration(super::super::WITHDRAWAL_CEILING)
    .unwrap();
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
    .try_register_service(ServiceSpec::new(recs_b.clone()), now)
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
    ep.try_register_service(ServiceSpec::new(recs_a2), now,)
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
  let handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
  e.unregister_service(handle, now);

  // A question for the (withdrawing) host must NOT route to the service.
  let src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let local_ip = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let mut buf = [0u8; 512];
  let n = build_query_for_host(&mut buf, "printer-host.local.");
  let routed_to_service = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
  )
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
      e.try_register_service(ServiceSpec::new(recs2), now),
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
  let handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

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
  let live_host = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &host_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_host,
    "sanity: a LIVE service must receive the HostConflict dispatch"
  );
  let live_inst = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &inst_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_inst,
    "sanity: a LIVE service must receive the ProbeConflict dispatch"
  );
  let live_ka = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &ka_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    live_ka,
    "sanity: a LIVE service must receive the meta-PTR KnownAnswer dispatch"
  );

  // Now retire the route via the endpoint-owned withdrawal.
  e.unregister_service(handle, now);

  // While WITHDRAWING, neither conflict routes any ToService.
  let wd_host = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &host_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !wd_host,
    "a withdrawing service must not receive a HostConflict dispatch"
  );
  let wd_inst = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &inst_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
  .into_iter()
  .any(|ev| matches!(ev, Ok(TestRoute::ToService(_))));
  assert!(
    !wd_inst,
    "a withdrawing service must not receive a ProbeConflict dispatch"
  );
  let wd_ka = route_events(
    &mut e,
    StdInstant::now(),
    Received::new(src, &ka_pkt, Provenance::Unknown).with_local_ip(local_ip),
  )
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
      e.try_register_service(ServiceSpec::new(recs2), now),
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
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();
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
    .try_register_service(ServiceSpec::new(recs), now)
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
    .try_register_service(ServiceSpec::new(recs.clone()), now)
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
    .try_register_service(ServiceSpec::new(recs), now)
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
  let to_query = route_events(
    &mut e,
    now,
    Received::new(src, &msg, Provenance::Unknown).with_local_ip(local_ip),
  )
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
    .try_register_service(ServiceSpec::new(recs), now)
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
  assert!(
    ep.poll_service_transmit(h, now, &mut buf)
      .unwrap()
      .is_some()
  );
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
  assert!(
    ep.poll_service_transmit(h, now, &mut buf)
      .unwrap()
      .is_some()
  );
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
    Some([
      super::super::WITHDRAWAL_SENDS,
      super::super::WITHDRAWAL_SENDS
    ]),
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
      Some([
        super::super::WITHDRAWAL_SENDS,
        super::super::WITHDRAWAL_SENDS
      ]),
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
      ep.try_register_service(ServiceSpec::new(recs), now),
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
    .checked_add_duration(super::super::WITHDRAWAL_CEILING - core::time::Duration::from_millis(10))
    .unwrap();
  let pre = ep
    .poll_withdrawal_transmit(t_pre, &mut buf)
    .expect("pre-ceiling poll must be emitted");
  assert_eq!(pre.token(), token);

  // Confirm 1 ms AFTER the ceiling with WouldBlock (late confirmation).
  let t_late = t0
    .checked_add_duration(super::super::WITHDRAWAL_CEILING + core::time::Duration::from_millis(1))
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
  let s2 = e.try_register_service(ServiceSpec::new(recs2), t0).unwrap();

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

#[test]
fn publication_delta_targets_newly_confirmed_host_and_reclaimed_instance_records_per_family() {
  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("shared-delta.local.").unwrap();
  let x = Ipv4Addr::new(10, 0, 0, 1);
  let y = Ipv4Addr::new(10, 0, 0, 2);
  let z = Ipv4Addr::new(10, 0, 0, 3);

  // Encode three TTL=0 goodbyes and one positive-TTL announcement for host H:
  // - g_xy: TTL=0 {H/X, H/Y}
  // - g_y:  TTL=0 {H/Y} only
  // - pos_x: TTL=120 {H/X}
  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let encode_addrs = |addrs: &[(Ipv4Addr, u32)]| {
    let mut buf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, resp_hdr).unwrap();
    for &(ip, ttl) in addrs {
      b.push_a_answer(&host, ttl, ip, true).unwrap();
    }
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
  };
  let g_xy = encode_addrs(&[(x, 0), (y, 0)]);
  let g_y = encode_addrs(&[(y, 0)]);
  let pos_x = encode_addrs(&[(x, 120)]);

  // Register sibling S2 on host H with {X, Z} and drive it to announce on IPv4 ONLY.
  let mut recs2 = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("S2._ipp._tcp.local.").unwrap(),
    host.clone(),
    632,
    120,
  );
  recs2.add_a(x);
  recs2.add_a(z);
  let s2 = e.try_register_service(ServiceSpec::new(recs2), t0).unwrap();

  let mut t = t0;
  let mut buf = [0u8; 1500];
  let mut first_confirm_delta = None;
  let mut second_confirm_delta = None;
  for _ in 0..32 {
    e.handle_service_timeout(s2, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(s2, t, &mut buf) {
      let (_, delta) = e.note_service_transmit_outcome_with_delta(
        s2,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::NoSocket,
      );
      if !delta.is_empty() && first_confirm_delta.is_none() {
        first_confirm_delta = Some(delta);
      } else if first_confirm_delta.is_some()
        && e.service(s2).unwrap().state() == crate::ServiceState::Established
      {
        second_confirm_delta = Some(delta);
      }
    }
    if second_confirm_delta.is_some() {
      break;
    }
    t = e.poll_service_timeout(s2).expect("s2 scheduled").max(t);
  }

  let delta = first_confirm_delta.expect("first v4 announcement must emit a non-empty delta");
  assert!(
    delta.invalidates_goodbye_v4(&g_xy),
    "v4 goodbye carrying newly confirmed X must be invalidated"
  );
  assert!(
    !delta.invalidates_goodbye_v6(&g_xy),
    "v6 was never confirmed, so v6 goodbye credits stay untouched"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&g_y),
    "v4 goodbye carrying only unconfirmed Y must stay untouched"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&pos_x),
    "positive-TTL announcements are not goodbyes and must stay untouched"
  );
  assert!(
    second_confirm_delta
      .expect("second announce observed")
      .is_empty(),
    "subsequent announces with no new records must emit an empty delta"
  );

  // Detached old-name reclaim with partial subtype overlap:
  // Old S1 advertised subtypes {_s1, _s2}; replacement S3 advertises ONLY {_s1}.
  let inst_reclaim = Name::try_from_str("Reclaimed._ipp._tcp.local.").unwrap();
  let host3 = Name::try_from_str("reclaim-host.local.").unwrap();
  let mut old_recs =
    ServiceRecords::new(stype.clone(), inst_reclaim.clone(), host3.clone(), 633, 120);
  old_recs.add_subtype("_s1").unwrap();
  old_recs.add_subtype("_s2").unwrap();
  let sub1 = old_recs.subtype_names()[0].clone();
  let sub2 = old_recs.subtype_names()[1].clone();
  let full_inst = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    true,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: old_recs,
      owned: [full_inst.clone(), full_inst.clone()],
      multicast: [full_inst.clone(), full_inst],
    },
    t,
    false,
  );

  // Encode two subtype-only TTL=0 goodbyes: one for kept `_s1`, one for removed `_s2`.
  let encode_ptr = |owner: &Name, target: &Name| {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_ptr_answer(owner, 0, target).unwrap();
    let len = b.finish().unwrap();
    bbuf.truncate(len);
    bbuf
  };
  let g_sub1 = encode_ptr(&sub1, &inst_reclaim);
  let g_sub2 = encode_ptr(&sub2, &inst_reclaim);

  let mut new_recs = ServiceRecords::new(stype, inst_reclaim, host3, 633, 120);
  new_recs.add_subtype("_s1").unwrap();
  let s3 = e
    .try_register_service(ServiceSpec::new(new_recs), t)
    .unwrap();
  let mut reclaim_delta = None;
  for _ in 0..32 {
    e.handle_service_timeout(s3, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(s3, t, &mut buf) {
      let (_, d) = e.note_service_transmit_outcome_with_delta(
        s3,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::Accepted { at: t },
      );
      if !d.is_empty() {
        reclaim_delta = Some(d);
      }
    }
    if reclaim_delta.is_some() {
      break;
    }
    t = e.poll_service_timeout(s3).expect("s3 scheduled").max(t);
  }
  let rd = reclaim_delta.expect("reclaiming replacement must emit instance delta");
  assert!(
    rd.invalidates_goodbye_v4(&g_sub1) && rd.invalidates_goodbye_v6(&g_sub1),
    "kept subtype PTR goodbye must be invalidated on both families"
  );
  assert!(
    !rd.invalidates_goodbye_v4(&g_sub2) && !rd.invalidates_goodbye_v6(&g_sub2),
    "removed subtype PTR goodbye is NOT superseded and must stay current"
  );
}

#[test]
fn partial_announce_intervening_goodbye_drain_invalidates_on_retry() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  // probe_unique_names(false): replacement immediately announces without probing.
  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1172),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("PartialReclaim._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("partial-reclaim.local.").unwrap();

  let old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  let full_inst = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  // Replacement registers first, then a non-reclaimable held detached goodbye
  // is queued alongside its partial IPv4 announce so both IPv4 and IPv6
  // goodbyes actually drain before the replacement's retry confirmation.
  let new_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  let h = e
    .try_register_service(ServiceSpec::new(new_recs), t)
    .unwrap();
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: old_recs,
      owned: [full_inst.clone(), full_inst.clone()],
      multicast: [full_inst.clone(), full_inst],
    },
    t,
    true,
  );
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(h).unwrap_or(t).max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, partial_delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Refused { permanent: false },
  );
  assert!(!partial_delta.is_empty());
  assert!(
    e.detached_withdrawal_owed_for(&inst).is_some(),
    "held detached goodbye must stay alive across partial IPv4-only announce"
  );

  // Intervening detached goodbye sends all rounds on IPv4 & IPv6 and drains
  // completely BEFORE the replacement retries its announcement.
  let mut captured_goodbye = std::vec::Vec::new();
  for _ in 0..super::super::WITHDRAWAL_SENDS {
    let wtx = e
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("detached goodbye round due");
    captured_goodbye = buf[..wtx.len()].to_vec();
    e.note_withdrawal_result(
      wtx.token(),
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::Accepted { at: t },
    );
    t = t
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap();
  }
  let mut done = std::vec::Vec::new();
  e.drain_completed_withdrawals(t, &mut done);
  assert!(
    e.detached_withdrawal_owed_for(&inst).is_none(),
    "precondition: detached goodbye drained completely before retry"
  );

  // Replacement retries and confirms on BOTH IPv4 and IPv6: despite `withdrawals`
  // being empty and IPv4 exposure already latched, the intervening IPv4 goodbye
  // MUST be invalidated by the retry delta.
  t = e.poll_service_timeout(h).expect("retry scheduled").max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, retry_delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Accepted { at: t },
  );
  assert!(
    retry_delta.invalidates_goodbye_v4(&captured_goodbye),
    "intervening IPv4 detached goodbye must be invalidated on retry confirm"
  );
  assert!(
    retry_delta.invalidates_goodbye_v6(&captured_goodbye),
    "IPv6 detached goodbye must also be invalidated on retry confirm"
  );

  // Subsequent announcement with no intervening goodbye emits an empty delta.
  t = e
    .poll_service_timeout(h)
    .expect("next announce scheduled")
    .max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, steady_delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Accepted { at: t },
  );
  assert!(
    steady_delta.is_empty(),
    "steady-state announcement after reconfirming pending goodbye identities must emit an empty delta"
  );
}

#[test]
fn single_stack_reclaim_does_not_invalidate_unpublished_family() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1173),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("SingleStack._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("single-stack.local.").unwrap();

  let mut old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  old_recs.add_subtype("_color").unwrap();
  let sub = old_recs.subtype_names()[0].clone();
  let full_inst = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    true,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: old_recs,
      owned: [full_inst.clone(), full_inst.clone()],
      multicast: [full_inst.clone(), full_inst],
    },
    t,
    false,
  );

  let mut new_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  new_recs.add_subtype("_color").unwrap();
  let h = e
    .try_register_service(ServiceSpec::new(new_recs), t)
    .unwrap();
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(h).unwrap_or(t).max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());

  // Single-stack IPv4 announce (`v6 = NoSocket`): satisfies `has_fully_announced`
  // and reclaims the detached goodbye, yet IPv6 never published anything.
  let (_, delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(e.detached_withdrawal_owed_for(&inst).is_none());

  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut gbuf = [0u8; 512];
  let glen = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut gbuf, resp_hdr).unwrap();
    b.push_ptr_answer(&stype, 0, &inst).unwrap();
    b.push_ptr_answer(&sub, 0, &inst).unwrap();
    b.push_srv_answer(&inst, 0, 0, 0, 631, &host, true).unwrap();
    b.push_txt_answer(&inst, 0, core::iter::empty::<&[u8]>(), true)
      .unwrap();
    b.finish().unwrap()
  };

  assert!(
    delta.invalidates_goodbye_v4(&gbuf[..glen]),
    "IPv4 published and reclaimed the instance records"
  );
  assert!(
    !delta.invalidates_goodbye_v6(&gbuf[..glen]),
    "IPv6 had NoSocket and published nothing, so IPv6 goodbye credits must stay untouched"
  );
}

#[test]
fn publication_delta_requires_matching_canonical_rdata_for_srv_and_txt() {
  use rand::SeedableRng;

  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1174),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("RdataCheck._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("target-host.local.").unwrap();
  let host_upper = Name::try_from_str("TARGET-HOST.LOCAL.").unwrap();
  let other_host = Name::try_from_str("other-host.local.").unwrap();

  let mut recs = ServiceRecords::new(stype, inst.clone(), host.clone(), 631, 120);
  recs.add_txt_segment(b"ver=2".to_vec());
  let h = e.try_register_service(ServiceSpec::new(recs), t).unwrap();
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(h).unwrap_or(t).max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let encode_srv = |port: u16, target: &Name| {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_srv_answer(&inst, 0, 0, 0, port, target, true)
      .unwrap();
    let len = b.finish().unwrap();
    bbuf.truncate(len);
    bbuf
  };
  let encode_txt = |seg: &[u8]| {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_txt_answer(&inst, 0, core::iter::once(seg), true)
      .unwrap();
    let len = b.finish().unwrap();
    bbuf.truncate(len);
    bbuf
  };

  assert!(
    delta.invalidates_goodbye_v4(&encode_srv(631, &host)),
    "exact SRV rdata match must invalidate"
  );
  assert!(
    delta.invalidates_goodbye_v4(&encode_srv(631, &host_upper)),
    "case-folded SRV target host must match canonically"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&encode_srv(632, &host)),
    "SRV goodbye with different port must NOT be invalidated"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&encode_srv(631, &other_host)),
    "SRV goodbye with different target host must NOT be invalidated"
  );

  assert!(
    delta.invalidates_goodbye_v4(&encode_txt(b"ver=2")),
    "exact TXT rdata match must invalidate"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&encode_txt(b"ver=1")),
    "TXT goodbye with different value must NOT be invalidated"
  );
}

#[test]
fn probes_and_single_stack_refreshes_with_subtypes_emit_empty_delta() {
  use crate::transmit::FamilyAttempt;

  let mut e = build_endpoint();
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Subtypes._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("subtypes.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
  recs.add_subtype("_duplex").unwrap();
  recs.add_subtype("_color").unwrap();
  recs.add_a(Ipv4Addr::new(10, 0, 0, 7));

  let h = e.try_register_service(ServiceSpec::new(recs), t).unwrap();
  let mut buf = [0u8; 1500];
  let mut saw_probe = false;
  let mut first_announce_delta = None;
  let mut refresh_delta = None;
  for _ in 0..32 {
    e.handle_service_timeout(h, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, t, &mut buf) {
      let probing = matches!(
        e.service(h).unwrap().state(),
        crate::ServiceState::Probing(_)
      );
      let (_, delta) = e.note_service_transmit_outcome_with_delta(
        h,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::NoSocket,
      );
      if probing {
        saw_probe = true;
        assert!(delta.is_empty(), "accepted probe must emit an empty delta");
      } else if first_announce_delta.is_none() {
        first_announce_delta = Some(delta);
      } else if e.service(h).unwrap().state() == crate::ServiceState::Established {
        refresh_delta = Some(delta);
      }
    }
    if refresh_delta.is_some() {
      break;
    }
    t = e.poll_service_timeout(h).expect("scheduled").max(t);
  }
  assert!(saw_probe, "must exercise accepted probe path");
  assert!(
    !first_announce_delta.expect("first announce").is_empty(),
    "first single-stack announce must emit a non-empty delta"
  );
  assert!(
    refresh_delta.expect("second announce").is_empty(),
    "steady-state single-stack refresh with subtypes must emit an empty delta"
  );
}

#[test]
fn unrelated_goodbye_keeps_non_reannouncing_responses_empty_delta() {
  use core::net::SocketAddr;

  use rand::SeedableRng;

  use crate::{
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  // Re-announce disabled: an established service never runs periodic
  // announcements, only answering queries via multicast responses.
  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new()
      .with_probe_unique_names(false)
      .with_re_announce(false),
    rand::rngs::StdRng::seed_from_u64(1175),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let live_inst = Name::try_from_str("Live._ipp._tcp.local.").unwrap();
  let live_host = Name::try_from_str("live-host.local.").unwrap();
  let other_inst = Name::try_from_str("Other._ipp._tcp.local.").unwrap();
  let other_host = Name::try_from_str("other-host.local.").unwrap();

  let mut live_recs = ServiceRecords::new(stype.clone(), live_inst.clone(), live_host, 631, 120);
  live_recs.add_a(Ipv4Addr::new(10, 0, 1, 1));
  let s_live = e
    .try_register_service(ServiceSpec::new(live_recs), t)
    .unwrap();

  let mut other_recs = ServiceRecords::new(stype.clone(), other_inst, other_host, 632, 120);
  other_recs.add_a(Ipv4Addr::new(10, 0, 1, 2));
  let s_other = e
    .try_register_service(ServiceSpec::new(other_recs), t)
    .unwrap();

  let mut buf = [0u8; 1500];
  // Drive both services to Established on IPv4.
  for _ in 0..16 {
    for h in [s_live, s_other] {
      if let Some(due) = e.poll_service_timeout(h) {
        t = t.max(due);
      }
      e.handle_service_timeout(h, t).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, t, &mut buf) {
        let _ = e.note_service_transmit_outcome_with_delta(
          h,
          t,
          FamilyAttempt::Accepted { at: t },
          FamilyAttempt::NoSocket,
        );
      }
    }
    if e.service(s_live).unwrap().state() == crate::ServiceState::Established
      && e.service(s_other).unwrap().state() == crate::ServiceState::Established
    {
      break;
    }
  }
  assert_eq!(
    e.service(s_live).unwrap().state(),
    crate::ServiceState::Established
  );

  // Withdraw the UNRELATED service and confirm its goodbye on IPv4.
  e.unregister_service(s_other, t);
  let wtx = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("unrelated goodbye due");
  e.note_withdrawal_result(
    wtx.token(),
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  // Repeated multicast queries for `s_live` must each produce an empty delta.
  let peer: SocketAddr = "10.0.1.99:5353".parse().unwrap();
  let mut qbuf = [0u8; 256];
  let qlen = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut qbuf, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&live_inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    b.finish().unwrap()
  };

  for round in 0..3 {
    t = t
      .checked_add_duration(core::time::Duration::from_secs(2))
      .unwrap();
    for ev in e
      .handle(t, Received::new(peer, &qbuf[..qlen], Provenance::NotFromUs))
      .unwrap()
    {
      let _ = ev.unwrap();
    }
    let due = e.poll_service_timeout(s_live).expect("response scheduled");
    t = t.max(due);
    e.handle_service_timeout(s_live, t).unwrap();
    let tx = e
      .poll_service_transmit(s_live, t, &mut buf)
      .unwrap()
      .expect("response transmit");
    assert_eq!(tx.dst(), crate::service::multicast_dst());
    let (_, delta) = e.note_service_transmit_outcome_with_delta(
      s_live,
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::NoSocket,
    );
    assert!(
      delta.is_empty(),
      "round {round}: unrelated goodbye must NOT force non-empty delta on established non-reannouncing multicast responses"
    );
  }
}

#[test]
fn kas_filtered_response_retires_only_reconfirmed_goodbye_identities() {
  use core::net::SocketAddr;

  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new()
      .with_probe_unique_names(false)
      .with_re_announce(false),
    rand::rngs::StdRng::seed_from_u64(1176),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("KasPartial._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("kas-host.local.").unwrap();

  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs.add_txt_segment(b"k=v".to_vec());
  let h = e
    .try_register_service(ServiceSpec::new(recs.clone()), t)
    .unwrap();
  let mut buf = [0u8; 1500];
  for _ in 0..8 {
    if let Some(due) = e.poll_service_timeout(h) {
      t = t.max(due);
    }
    e.handle_service_timeout(h, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, t, &mut buf) {
      let _ = e.note_service_transmit_outcome_with_delta(
        h,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::NoSocket,
      );
    }
    if e.service(h).unwrap().state() == crate::ServiceState::Established {
      break;
    }
  }

  // Enqueue and accept a detached goodbye carrying PTR + SRV + TXT on IPv4.
  let full_inst = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs,
      owned: [full_inst.clone(), EmittedRecords::default()],
      multicast: [full_inst, EmittedRecords::default()],
    },
    t,
    false,
  );
  let wtx = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("detached goodbye due");
  e.note_withdrawal_result(
    wtx.token(),
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  // Build individual PTR / SRV / TXT TTL=0 goodbye test packets.
  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let gb_ptr = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_ptr_answer(&stype, 0, &inst).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  let gb_srv = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_srv_answer(&inst, 0, 0, 0, 631, &host, true).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  let gb_txt = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_txt_answer(&inst, 0, core::iter::once(&b"k=v"[..]), true)
      .unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };

  // Query 1: asks for `inst` ANY with KAS hints suppressing PTR and TXT
  // (leaving only SRV emitted in the response).
  let peer: SocketAddr = "10.0.1.99:5353".parse().unwrap();
  t = t
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let mut q_kas = [0u8; 512];
  let q_kas_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut q_kas, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    b.push_ptr_answer(&stype, 120, &inst).unwrap();
    b.push_txt_answer(&inst, 120, core::iter::once(&b"k=v"[..]), false)
      .unwrap();
    b.finish().unwrap()
  };
  for ev in e
    .handle(
      t,
      Received::new(peer, &q_kas[..q_kas_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  t = t.max(e.poll_service_timeout(h).expect("response 1 due"));
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, delta1) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta1.invalidates_goodbye_v4(&gb_srv),
    "emitted SRV must retire and invalidate pending SRV goodbye"
  );
  assert!(
    !delta1.invalidates_goodbye_v4(&gb_ptr) && !delta1.invalidates_goodbye_v4(&gb_txt),
    "KAS-suppressed PTR and TXT were NOT emitted and must remain pending"
  );

  // Query 2 (after KAS hints expire): asks without KAS hints -> emits PTR + SRV + TXT.
  // Only the remaining pending PTR and TXT should be emitted in delta2.
  t = t
    .checked_add_duration(core::time::Duration::from_secs(5))
    .unwrap();
  let mut q_plain = [0u8; 256];
  let q_plain_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut q_plain, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    b.finish().unwrap()
  };
  for ev in e
    .handle(
      t,
      Received::new(peer, &q_plain[..q_plain_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  t = t.max(e.poll_service_timeout(h).expect("response 2 due"));
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, delta2) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta2.invalidates_goodbye_v4(&gb_ptr) && delta2.invalidates_goodbye_v4(&gb_txt),
    "previously KAS-suppressed PTR and TXT must invalidate once actually emitted"
  );
  assert!(
    !delta2.invalidates_goodbye_v4(&gb_srv),
    "SRV was already retired by response 1 and must not re-emit"
  );

  // Query 3: all pending identities retired -> empty delta.
  t = t
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  for ev in e
    .handle(
      t,
      Received::new(peer, &q_plain[..q_plain_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  t = t.max(e.poll_service_timeout(h).expect("response 3 due"));
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, delta3) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta3.is_empty(),
    "steady-state response after all pending goodbye identities are retired must be empty"
  );
}

#[test]
fn pipelined_goodbye_polled_before_sibling_confirm_invalidates_on_next_announce() {
  use rand::SeedableRng;

  use crate::transmit::FamilyAttempt;

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1177),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("pipe-host.local.").unwrap();
  let shared_ip = Ipv4Addr::new(10, 0, 2, 1);

  // A announces host H/shared_ip on IPv4, then begins withdrawing.
  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(shared_ip);
  let a = e.try_register_service(ServiceSpec::new(recs_a), t).unwrap();
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(a).unwrap_or(t).max(t);
  e.handle_service_timeout(a, t).unwrap();
  assert!(e.poll_service_transmit(a, t, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome_with_delta(
    a,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  e.unregister_service(a, t);

  // Register sibling B on the same host H/shared_ip (not yet announced, so A's
  // goodbye still retracts shared_ip).
  let mut recs_b = ServiceRecords::new(
    stype,
    Name::try_from_str("B._ipp._tcp.local.").unwrap(),
    host,
    632,
    120,
  );
  recs_b.add_a(shared_ip);
  let b = e.try_register_service(ServiceSpec::new(recs_b), t).unwrap();

  // Interleaving:
  // 1. Poll A's goodbye BEFORE B confirms, holding A's token unconfirmed.
  let wtx = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("A goodbye due");
  let a_goodbye = buf[..wtx.len()].to_vec();

  // 2. Confirm B's FIRST announcement while A's goodbye has NOT yet been sent.
  //    Also force-remove A (or let A's withdrawal vanish) to prove the in-flight
  //    offer survives item removal until `note_withdrawal_result`.
  t = e.poll_service_timeout(b).unwrap_or(t).max(t);
  e.handle_service_timeout(b, t).unwrap();
  assert!(e.poll_service_transmit(b, t, &mut buf).unwrap().is_some());
  let (_, b_first_delta) = e.note_service_transmit_outcome_with_delta(
    b,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(!b_first_delta.is_empty());
  assert!(e.force_remove_service(a, t));

  // 3. Now A's delayed goodbye actually sends and is reported Accepted.
  e.note_withdrawal_result(
    wtx.token(),
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  // 4. B's SECOND announcement MUST emit a non-empty delta invalidating A's
  //    delayed goodbye credit on IPv4 (even though B's exposure was already
  //    latched in step 2 and A's withdrawal item was already removed).
  t = e
    .poll_service_timeout(b)
    .expect("B second announce due")
    .max(t);
  e.handle_service_timeout(b, t).unwrap();
  assert!(e.poll_service_transmit(b, t, &mut buf).unwrap().is_some());
  let (_, b_second_delta) = e.note_service_transmit_outcome_with_delta(
    b,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    b_second_delta.invalidates_goodbye_v4(&a_goodbye),
    "B's second announcement must invalidate A's delayed pipelined goodbye"
  );

  // 5. B's subsequent periodic announcement sees no pending goodbye -> empty.
  t = e.poll_service_timeout(b).expect("B refresh due").max(t);
  e.handle_service_timeout(b, t).unwrap();
  assert!(e.poll_service_transmit(b, t, &mut buf).unwrap().is_some());
  let (_, b_third_delta) = e.note_service_transmit_outcome_with_delta(
    b,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    b_third_delta.is_empty(),
    "once A's delayed goodbye is invalidated, subsequent announces must be empty"
  );
}

#[test]
fn refused_goodbye_offer_records_no_pending_invalidation() {
  use rand::SeedableRng;

  use crate::transmit::FamilyAttempt;

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1178),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("refused-host.local.").unwrap();
  let shared_ip = Ipv4Addr::new(10, 0, 3, 1);

  let mut recs_a = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    host.clone(),
    631,
    120,
  );
  recs_a.add_a(shared_ip);
  let a = e.try_register_service(ServiceSpec::new(recs_a), t).unwrap();
  let mut recs_b = ServiceRecords::new(
    stype,
    Name::try_from_str("B._ipp._tcp.local.").unwrap(),
    host,
    632,
    120,
  );
  recs_b.add_a(shared_ip);
  let b = e.try_register_service(ServiceSpec::new(recs_b), t).unwrap();

  // Announce A first, withdraw A, poll A's goodbye, report Refused (never sent).
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(a).unwrap_or(t).max(t);
  e.handle_service_timeout(a, t).unwrap();
  assert!(e.poll_service_transmit(a, t, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome_with_delta(
    a,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  e.unregister_service(a, t);

  let wtx = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("A goodbye due");
  // Drive B's first announcement so B is already latched.
  t = e.poll_service_timeout(b).unwrap_or(t).max(t);
  e.handle_service_timeout(b, t).unwrap();
  assert!(e.poll_service_transmit(b, t, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome_with_delta(
    b,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  // Report A's goodbye offer as Refused (nothing reached the wire).
  e.note_withdrawal_result(
    wtx.token(),
    t,
    FamilyAttempt::Refused { permanent: false },
    FamilyAttempt::NoSocket,
  );

  // B's second announcement must emit an empty delta because A's refused offer
  // never created a self-send goodbye credit.
  t = e
    .poll_service_timeout(b)
    .expect("B second announce due")
    .max(t);
  e.handle_service_timeout(b, t).unwrap();
  assert!(e.poll_service_transmit(b, t, &mut buf).unwrap().is_some());
  let (_, delta) = e.note_service_transmit_outcome_with_delta(
    b,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta.is_empty(),
    "a refused goodbye offer must not create pending invalidation work"
  );
}

#[test]
#[cfg_attr(
  miri,
  ignore = "cap-overflow sweep over >256 withdrawals spends >50s under Miri Tree Borrows; covered natively"
)]
fn goodbye_reconfirmation_survives_pending_identity_cap_overflow_and_recovers_after_retention() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1179),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let pred_inst = Name::try_from_str("Target._ipp._tcp.local.").unwrap();
  let pred_host = Name::try_from_str("target-host.local.").unwrap();
  let pred_ip = Ipv4Addr::new(10, 0, 9, 1);

  let mut pred_recs = ServiceRecords::new(
    stype.clone(),
    pred_inst.clone(),
    pred_host.clone(),
    631,
    120,
  );
  pred_recs.add_a(pred_ip);

  // Replacement registers and announces on IPv4 BEFORE predecessor's non-
  // reclaimable held goodbye finishes draining on IPv4, so `repl` already holds
  // IPv4 exposure when the detached goodbye drains.
  let repl = e
    .try_register_service(ServiceSpec::new(pred_recs.clone()), t)
    .unwrap();
  let pred_emitted = EmittedRecords::new(
    true,
    true,
    true,
    std::vec![pred_ip],
    std::vec::Vec::new(),
    false,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: pred_recs,
      owned: [pred_emitted.clone(), EmittedRecords::default()],
      multicast: [pred_emitted, EmittedRecords::default()],
    },
    t,
    true,
  );
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(repl).unwrap_or(t).max(t);
  e.handle_service_timeout(repl, t).unwrap();
  assert!(
    e.poll_service_transmit(repl, t, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome_with_delta(
    repl,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Refused { permanent: false },
  );

  // Drain all 3 rounds of predecessor's IPv4 detached goodbye and capture its
  // wire bytes; after round 3 the detached item is drained and removed.
  let mut pred_goodbye = std::vec::Vec::new();
  for _ in 0..WITHDRAWAL_SENDS {
    let wtx = e
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("predecessor goodbye due");
    pred_goodbye = buf[..wtx.len()].to_vec();
    e.note_withdrawal_result(
      wtx.token(),
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::NoSocket,
    );
    t += WITHDRAWAL_INTERVAL;
  }
  let mut done = std::vec::Vec::new();
  e.drain_completed_withdrawals(t, &mut done);
  assert!(
    e.withdrawals.is_empty(),
    "predecessor detached goodbye must be drained"
  );

  // Overflow the 256-identity IPv4 pending table with 65 distinct withdrawals
  // carrying 4 identities each (260 > MAX_PENDING_GOODBYE_IDENTITIES = 256),
  // evicting predecessor's tracked identities while its UDP credit stays live.
  let mut unrelated_goodbye = std::vec::Vec::new();
  for i in 0u16..65 {
    let ip = Ipv4Addr::new(
      10,
      1,
      u8::try_from(i / 200).unwrap(),
      u8::try_from((i % 200) + 1).unwrap(),
    );
    let inst = Name::try_from_str(&std::format!("Flood{i}._ipp._tcp.local.")).unwrap();
    let host = Name::try_from_str(&std::format!("flood-{i}.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype.clone(), inst, host, 631 + i, 120);
    recs.add_a(ip);
    let em = EmittedRecords::new(
      true,
      true,
      true,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff {
        records: recs,
        owned: [em.clone(), EmittedRecords::default()],
        multicast: [em, EmittedRecords::default()],
      },
      t,
      false,
    );
    let wtx = e
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("flood goodbye due");
    if i == 0 {
      unrelated_goodbye = buf[..wtx.len()].to_vec();
    }
    e.note_withdrawal_result(
      wtx.token(),
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::NoSocket,
    );
  }
  assert!(
    e.pending_goodbye_overflow[0],
    "exceeding 256 distinct IPv4 identities must arm IPv4 overflow fallback"
  );
  assert!(
    !e.pending_goodbye_overflow[1],
    "IPv6 was untouched and must not arm overflow fallback"
  );

  // Even after a long stall (e.g. 20s before an unsealed UDP credit seals),
  // replacement's next IPv4 confirmation has no new exposure and predecessor's
  // identities were evicted, yet overflow fallback emits a delta covering the
  // replacement's actual IPv4 emitted records.
  t = e
    .poll_service_timeout(repl)
    .expect("repl retry announce")
    .max(t + core::time::Duration::from_secs(20));
  e.handle_service_timeout(repl, t).unwrap();
  assert!(
    e.poll_service_transmit(repl, t, &mut buf)
      .unwrap()
      .is_some()
  );
  let (_, delta) = e.note_service_transmit_outcome_with_delta(
    repl,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta.invalidates_goodbye_v4(&pred_goodbye),
    "overflow fallback must still invalidate predecessor's live IPv4 goodbye"
  );
  assert!(
    !delta.has_v6() && !delta.invalidates_goodbye_v6(&pred_goodbye),
    "IPv4 overflow fallback must never widen invalidation onto IPv6"
  );
  assert!(
    !delta.invalidates_goodbye_v4(&unrelated_goodbye),
    "overflow fallback must stay exact to emitted records and leave unrelated goodbyes intact"
  );

  // Also encode an unrelated IPv4 goodbye on another host to double-check exactness.
  let other_host = Name::try_from_str("other-unrelated.local.").unwrap();
  let other_gb = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(
      &mut bbuf,
      Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true)),
    )
    .unwrap();
    b.push_a_answer(&other_host, 0, Ipv4Addr::new(192, 0, 2, 200), true)
      .unwrap();
    let len = b.finish().unwrap();
    bbuf.truncate(len);
    bbuf
  };
  assert!(!delta.invalidates_goodbye_v4(&other_gb));

  // Once the driver reports IPv4 goodbye credits have retired, overflow state
  // and pending identities clear immediately and steady-state announces return
  // empty deltas.
  e.clear_pending_goodbye_reconfirm(true, false);
  assert!(!e.pending_goodbye_overflow[0]);
  assert!(e.pending_goodbye_reconfirm[0].is_empty());

  t = e
    .poll_service_timeout(repl)
    .expect("repl periodic refresh scheduled")
    .max(t);
  e.handle_service_timeout(repl, t).unwrap();
  assert!(
    e.poll_service_transmit(repl, t, &mut buf)
      .unwrap()
      .is_some()
  );
  let (_, steady_delta) = e.note_service_transmit_outcome_with_delta(
    repl,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    steady_delta.is_empty(),
    "steady-state refreshes after driver clears retired credits must return an empty delta"
  );
}

#[test]
fn pipelined_in_flight_goodbye_offer_reconfirms_without_breaking_kas_filtering() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1180),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("PipeKas._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("pipe-kas.local.").unwrap();

  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs.add_txt_segment(b"k=v".to_vec());

  // Replacement registers and announces on IPv4 first so its IPv4 exposure is
  // already latched; then a dual-stack detached goodbye is polled (and held
  // unconfirmed while IPv4 retries).
  let h = e
    .try_register_service(ServiceSpec::new(recs.clone()), t)
    .unwrap();
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(h).unwrap_or(t).max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Refused { permanent: false },
  );

  let full_inst = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    false,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs,
      owned: [full_inst.clone(), full_inst.clone()],
      multicast: [full_inst.clone(), full_inst.clone()],
    },
    t,
    false,
  );

  // Pipelined driver polls the dual-stack detached goodbye (sending on IPv4
  // first while IPv6 is still awaiting completion -> note_withdrawal_result
  // has NOT been called yet!).
  let wtx = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("detached goodbye due");
  assert!(wtx.debt().v4_owed() && wtx.debt().v6_owed());

  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let gb_ptr = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_ptr_answer(&stype, 0, &inst).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  let gb_srv = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_srv_answer(&inst, 0, 0, 0, 631, &host, true).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  let gb_txt = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_txt_answer(&inst, 0, core::iter::once(&b"k=v"[..]), true)
      .unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };

  // Drive replacement to Established first via IPv4-only retry? Wait: keep it
  // in Announcing or send a KAS-filtered query after driving to Established?
  // Note a KAS-filtered response occurs in Established state; send the retry
  // first with v4 Accepted + v6 Refused -> STILL has_in_flight!
  t = e.poll_service_timeout(h).expect("retry scheduled").max(t);
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, retry_delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Refused { permanent: false },
  );
  assert!(
    retry_delta.invalidates_goodbye_v4(&gb_srv)
      && retry_delta.invalidates_goodbye_v4(&gb_ptr)
      && retry_delta.invalidates_goodbye_v4(&gb_txt),
    "IPv4 reconfirm must invalidate the in-flight IPv4 goodbye offer even before note_withdrawal_result"
  );
  assert!(
    !retry_delta.has_v6(),
    "IPv6 was refused on the reconfirm and must stay untouched"
  );

  // Now complete announcement so h is Established, enqueue a fresh in-flight
  // goodbye offer without confirming it, and answer a KAS-filtered query
  // suppressing PTR and TXT -> delta must invalidate ONLY SRV!
  e.note_withdrawal_result(
    wtx.token(),
    t,
    FamilyAttempt::NoSocket,
    FamilyAttempt::NoSocket,
  );
  e.clear_pending_goodbye_reconfirm(true, true);
  let mut done = std::vec::Vec::new();
  e.drain_completed_withdrawals(t, &mut done);
  for _ in 0..8 {
    if e.service(h).unwrap().state() == crate::ServiceState::Established {
      break;
    }
    t = e.poll_service_timeout(h).expect("announce due").max(t);
    e.handle_service_timeout(h, t).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, t, &mut buf) {
      let _ = e.note_service_transmit_outcome_with_delta(
        h,
        t,
        FamilyAttempt::Accepted { at: t },
        FamilyAttempt::NoSocket,
      );
    }
  }
  assert_eq!(
    e.service(h).unwrap().state(),
    crate::ServiceState::Established
  );

  let mut recs2 = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs2.add_txt_segment(b"k=v".to_vec());
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: recs2,
      owned: [full_inst.clone(), EmittedRecords::default()],
      multicast: [full_inst, EmittedRecords::default()],
    },
    t,
    false,
  );
  let _wtx2 = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("in-flight goodbye due");

  let peer: SocketAddr = "10.0.1.99:5353".parse().unwrap();
  t = t
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  let mut q_kas = [0u8; 512];
  let q_kas_len = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut q_kas, Header::new().with_flags(Flags::new())).unwrap();
    b.push_question(&inst, ResourceType::Any, ResourceClass::In, false)
      .unwrap();
    b.push_ptr_answer(&stype, 120, &inst).unwrap();
    b.push_txt_answer(&inst, 120, core::iter::once(&b"k=v"[..]), false)
      .unwrap();
    b.finish().unwrap()
  };
  for ev in e
    .handle(
      t,
      Received::new(peer, &q_kas[..q_kas_len], Provenance::NotFromUs),
    )
    .unwrap()
  {
    let _ = ev.unwrap();
  }
  t = t.max(e.poll_service_timeout(h).expect("kas response due"));
  e.handle_service_timeout(h, t).unwrap();
  assert!(e.poll_service_transmit(h, t, &mut buf).unwrap().is_some());
  let (_, kas_delta) = e.note_service_transmit_outcome_with_delta(
    h,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    kas_delta.invalidates_goodbye_v4(&gb_srv),
    "in-flight goodbye offer must invalidate emitted SRV"
  );
  assert!(
    !kas_delta.invalidates_goodbye_v4(&gb_ptr) && !kas_delta.invalidates_goodbye_v4(&gb_txt),
    "in-flight goodbye matching must preserve KAS filtering for omitted PTR and TXT"
  );
}

#[test]
#[cfg_attr(
  miri,
  ignore = "cap-overflow sweep over >128 in-flight offers spends >65s under Miri Tree Borrows; covered natively"
)]
fn evicted_in_flight_goodbye_offer_survives_empty_tracker_clear_and_resolves_on_result() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1181),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let shared_host = Name::try_from_str("evict-shared.local.").unwrap();
  let shared_ip = Ipv4Addr::new(10, 2, 0, 1);

  // Register a sibling holding `shared_host` / `shared_ip` (NOT yet announced,
  // so it retains nothing when the 129 ceiling withdrawals are encoded below).
  let mut sib_recs = ServiceRecords::new(
    stype.clone(),
    Name::try_from_str("Sibling._ipp._tcp.local.").unwrap(),
    shared_host.clone(),
    631,
    120,
  );
  sib_recs.add_a(shared_ip);
  let sib = e
    .try_register_service(ServiceSpec::new(sib_recs), t)
    .unwrap();
  let mut buf = [0u8; 1500];

  // Enqueue 129 detached withdrawals and poll all 129 at the ceiling (without
  // calling `note_withdrawal_result` yet), so token 0 (carrying `shared_ip`) is
  // evicted from `in_flight_goodbye_offers` (cap 128) into
  // `evicted_in_flight_goodbye_offers`.
  let mut first_tok = None;
  let mut first_goodbye = std::vec::Vec::new();
  for i in 0u16..129 {
    let inst = Name::try_from_str(&std::format!("Evict{i}._ipp._tcp.local.")).unwrap();
    let (host, ip) = if i == 0 {
      (shared_host.clone(), shared_ip)
    } else {
      (
        Name::try_from_str(&std::format!("evict-{i}.local.")).unwrap(),
        Ipv4Addr::new(10, 2, 1, u8::try_from(i).unwrap()),
      )
    };
    let mut recs = ServiceRecords::new(stype.clone(), inst, host, 631 + i, 120);
    recs.add_a(ip);
    let em = EmittedRecords::new(
      true,
      false,
      false,
      std::vec![ip],
      std::vec::Vec::new(),
      false,
      false,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff {
        records: recs,
        owned: [em.clone(), EmittedRecords::default()],
        multicast: [em, EmittedRecords::default()],
      },
      t,
      false,
    );
  }
  let ceiling_t = t + WITHDRAWAL_CEILING;
  for i in 0u16..129 {
    let wtx = e
      .poll_withdrawal_transmit(ceiling_t, &mut buf)
      .expect("ceiling final_attempt must advance selection across all 129 items");
    if i == 0 {
      first_tok = Some(wtx.token());
      first_goodbye = buf[..wtx.len()].to_vec();
    }
  }
  let first_tok = first_tok.unwrap();
  assert_eq!(e.evicted_in_flight_goodbye_offers.len(), 1);

  // Clearing an empty tracker BEFORE `first_tok` resolves MUST NOT discard
  // `evicted_in_flight_goodbye_offers`.
  e.clear_pending_goodbye_reconfirm(true, true);
  assert_eq!(e.evicted_in_flight_goodbye_offers.len(), 1);

  // Sibling confirms its first IPv4 announcement (latching `shared_ip` before
  // `first_tok`'s delayed acceptance arrives).
  t = e
    .poll_service_timeout(sib)
    .unwrap_or(ceiling_t)
    .max(ceiling_t);
  e.handle_service_timeout(sib, t).unwrap();
  assert!(e.poll_service_transmit(sib, t, &mut buf).unwrap().is_some());
  let _ = e.note_service_transmit_outcome_with_delta(
    sib,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );

  // Drain all 129 items so `first_tok` is no longer in `withdrawals`, then
  // report delayed acceptance of `first_tok` -> promotes into
  // `pending_goodbye_overflow[0]` and removes `first_tok` from evicted offers.
  let mut done = std::vec::Vec::new();
  e.drain_completed_withdrawals(t, &mut done);
  e.note_withdrawal_result(
    first_tok,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::NoSocket,
  );
  assert!(e.evicted_in_flight_goodbye_offers.is_empty());
  assert!(e.pending_goodbye_overflow[0]);

  // Sibling's next unchanged IPv4 announcement invalidates `first_goodbye`!
  let next_t = e
    .poll_service_timeout(sib)
    .expect("sib next announce")
    .max(t);
  e.handle_service_timeout(sib, next_t).unwrap();
  assert!(
    e.poll_service_transmit(sib, next_t, &mut buf)
      .unwrap()
      .is_some()
  );
  let (_, delta) = e.note_service_transmit_outcome_with_delta(
    sib,
    next_t,
    FamilyAttempt::Accepted { at: next_t },
    FamilyAttempt::NoSocket,
  );
  assert!(
    delta.invalidates_goodbye_v4(&first_goodbye),
    "evicted unresolved offer must promote to overflow on delayed acceptance"
  );
  e.clear_pending_goodbye_reconfirm(true, true);
  assert!(!e.pending_goodbye_overflow[0]);
}

#[test]
fn pending_goodbye_byte_budget_bounds_retained_txt_and_falls_back_to_merge_emitted() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
    wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder},
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1182),
  );
  let t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("BigTxt._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("big-txt.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 3, 0, 1);
  let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

  // Build 12 dual-stack services each with ~1 KiB TXT (> 8 KiB per-family cap).
  let big_kv = std::format!("pad={}", "x".repeat(200));
  let mut buf = [0u8; 4096];
  for i in 0u16..12 {
    let i_inst = Name::try_from_str(&std::format!("Txt{i}._ipp._tcp.local.")).unwrap();
    let i_host = Name::try_from_str(&std::format!("txt-{i}.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype.clone(), i_inst, i_host, 700 + i, 120);
    for seg in 0..5 {
      recs.add_txt_segment(std::format!("s{seg}_{big_kv}").into_bytes());
    }
    let em = EmittedRecords::new(
      false,
      false,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      false,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff {
        records: recs,
        owned: [em.clone(), em.clone()],
        multicast: [em.clone(), em],
      },
      t,
      false,
    );
    let wtx = e
      .poll_withdrawal_transmit(t, &mut buf)
      .expect("txt goodbye due");
    e.note_withdrawal_result(
      wtx.token(),
      t,
      FamilyAttempt::Accepted { at: t },
      FamilyAttempt::Accepted { at: t },
    );
  }
  assert!(
    e.pending_goodbye_bytes[0] <= MAX_PENDING_GOODBYE_BYTES_PER_FAMILY
      && e.pending_goodbye_bytes[1] <= MAX_PENDING_GOODBYE_BYTES_PER_FAMILY,
    "retained pending goodbye bytes must stay bounded by MAX_PENDING_GOODBYE_BYTES_PER_FAMILY"
  );
  assert!(
    e.pending_goodbye_overflow[0] && e.pending_goodbye_overflow[1],
    "exceeding the per-family byte budget must arm overflow fallback on both families"
  );

  // Exercise `PublicationDelta::merge_emitted` across A, AAAA, PTR, SRV, TXT,
  // and subtypes (`All` and `Subset`) on both families while overflow is armed.
  let mut recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  recs.add_a(ip4);
  recs.add_aaaa(ip6);
  recs.add_subtype("_sub1").unwrap();
  recs.add_subtype("_sub2").unwrap();
  let sub1 = recs.subtype_names()[0].clone();
  let sub2 = recs.subtype_names()[1].clone();

  let mut delta = PublicationDelta::default();
  let em_all = EmittedRecords::with_emitted_subtypes(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec![ip6],
    EmittedSubtypes::All,
    false,
  );
  delta.merge_emitted(0, &recs, &em_all, true);
  let em_subset = EmittedRecords::with_emitted_subtypes(
    true,
    true,
    true,
    std::vec![ip4],
    std::vec![ip6],
    EmittedSubtypes::Subset(std::vec![sub1.clone()]),
    false,
  );
  delta.merge_emitted(1, &recs, &em_subset, true);

  let resp_hdr =
    Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let gb_aaaa = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_aaaa_answer(&host, 0, ip6, true).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  let gb_sub2 = {
    let mut bbuf = std::vec![0u8; 256];
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut bbuf, resp_hdr).unwrap();
    b.push_ptr_answer(&sub2, 0, &inst).unwrap();
    let n = b.finish().unwrap();
    bbuf.truncate(n);
    bbuf
  };
  assert!(delta.invalidates_goodbye_v4(&gb_aaaa) && delta.invalidates_goodbye_v6(&gb_aaaa));
  assert!(delta.invalidates_goodbye_v4(&gb_sub2));
  assert!(!delta.invalidates_goodbye_v6(&gb_sub2));

  // Clearing frees retained buffers completely.
  e.clear_pending_goodbye_reconfirm(true, true);
  assert_eq!(e.pending_goodbye_bytes, [0, 0]);
  assert_eq!(e.pending_goodbye_reconfirm[0].capacity(), 0);
  assert_eq!(e.pending_goodbye_reconfirm[1].capacity(), 0);
}

#[test]
fn split_final_rounds_do_not_overwrite_unresolved_goodbye_offer_in_either_order() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, EmittedSubtypes, RenameGoodbyeHandoff, WithdrawalSnapshot},
    transmit::FamilyAttempt,
  };

  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("split-shared.local.").unwrap();
  let ip4 = Ipv4Addr::new(10, 4, 0, 1);
  let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 4);

  // Run both family orders at the ceiling:
  // - v6_first = false: IPv4 offered first, sibling confirms ip4 on IPv4 before
  //   the IPv4 goodbye result lands, then IPv6 final round follows.
  // - v6_first = true: pre-ceiling IPv4 retry pushes next_v4 > next_v6 so IPv6
  //   is offered first, sibling confirms ip6 on IPv6 before the IPv6 goodbye
  //   result lands, then IPv4 final round follows.
  for v6_first in [false, true] {
    let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
      EndpointConfig::new().with_probe_unique_names(false),
      rand::rngs::StdRng::seed_from_u64(if v6_first { 1184 } else { 1183 }),
    );
    let t0 = StdInstant::now();
    let mut buf = [0u8; 1500];

    let mut recs_a = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str("Leaving._ipp._tcp.local.").unwrap(),
      host.clone(),
      631,
      120,
    );
    recs_a.add_a(ip4);
    recs_a.add_aaaa(ip6);
    let ha = e
      .try_register_service(ServiceSpec::new(recs_a.clone()), t0)
      .unwrap();

    // Sibling S2 shares `host` with ip4 and ip6, not yet announced.
    let mut recs_b = ServiceRecords::new(
      stype.clone(),
      Name::try_from_str("Sibling._ipp._tcp.local.").unwrap(),
      host.clone(),
      632,
      120,
    );
    recs_b.add_a(ip4);
    recs_b.add_aaaa(ip6);
    let hb = e
      .try_register_service(ServiceSpec::new(recs_b), t0)
      .unwrap();

    // Divergent v4/v6 goodbye payloads: v4 retracts ip4, v6 retracts ip6.
    let v4_owned = EmittedRecords::new(
      true,
      false,
      false,
      std::vec![ip4],
      std::vec::Vec::new(),
      false,
      false,
    );
    let v6_owned = EmittedRecords::new(
      true,
      false,
      false,
      std::vec::Vec::new(),
      std::vec![ip6],
      false,
      false,
    );
    e.begin_withdrawal(
      ha,
      WithdrawalSnapshot::announced(recs_a, [v4_owned, v6_owned]),
      t0,
    );

    if v6_first {
      // Back off IPv4 once pre-ceiling so next_v6 < next_v4 at ceiling.
      let pre = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
      assert!(pre.debt().v4_owed() && !pre.debt().v6_owed());
      e.note_withdrawal_result(
        pre.token(),
        t0,
        FamilyAttempt::WouldBlock,
        FamilyAttempt::GateShut,
      );
    }

    let ceiling = t0 + WITHDRAWAL_CEILING;
    let first = e
      .poll_withdrawal_transmit(ceiling, &mut buf)
      .expect("first split final round due at ceiling");
    let first_gb = buf[..first.len()].to_vec();
    if v6_first {
      assert!(!first.debt().v4_owed() && first.debt().v6_owed());
    } else {
      assert!(first.debt().v4_owed() && !first.debt().v6_owed());
    }

    // While the first split final offer is unresolved:
    // 1. polling again MUST NOT emit the second family or overwrite the offer;
    // 2. next_withdrawal_deadline MUST NOT spin;
    // 3. drain_completed_withdrawals MUST hold the route for the other family.
    assert!(
      e.poll_withdrawal_transmit(ceiling, &mut buf).is_none(),
      "unresolved offer must block a second poll of the same item"
    );
    assert_eq!(e.next_withdrawal_deadline(), None);
    let mut done = std::vec::Vec::new();
    e.drain_completed_withdrawals(ceiling, &mut done);
    assert!(done.is_empty());

    // Intervening sibling confirms its initial announcement on the first family
    // BEFORE the first split goodbye's send result is reported.
    let sib_t = e.poll_service_timeout(hb).unwrap_or(ceiling).max(ceiling);
    e.handle_service_timeout(hb, sib_t).unwrap();
    assert!(
      e.poll_service_transmit(hb, sib_t, &mut buf)
        .unwrap()
        .is_some()
    );
    let (sib_v4, sib_v6) = if v6_first {
      (
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: sib_t },
      )
    } else {
      (
        FamilyAttempt::Accepted { at: sib_t },
        FamilyAttempt::NoSocket,
      )
    };
    let _ = e.note_service_transmit_outcome_with_delta(hb, sib_t, sib_v4, sib_v6);

    // Report delayed acceptance of the first split final round -> promotes its
    // identities into `pending_goodbye_reconfirm` and unlocks the second family.
    let (res1_v4, res1_v6) = if v6_first {
      (
        FamilyAttempt::GateShut,
        FamilyAttempt::Accepted { at: sib_t },
      )
    } else {
      (
        FamilyAttempt::Accepted { at: sib_t },
        FamilyAttempt::GateShut,
      )
    };
    e.note_withdrawal_result(first.token(), sib_t, res1_v4, res1_v6);
    assert!(
      e.next_withdrawal_deadline().is_some_and(|d| d <= ceiling),
      "confirming the first split final round must immediately wake the second family"
    );

    let second = e
      .poll_withdrawal_transmit(sib_t, &mut buf)
      .expect("second split final round must now be emitted");
    if v6_first {
      assert!(second.debt().v4_owed() && !second.debt().v6_owed());
    } else {
      assert!(!second.debt().v4_owed() && second.debt().v6_owed());
    }
    assert!(e.poll_withdrawal_transmit(sib_t, &mut buf).is_none());
    let (res2_v4, res2_v6) = if v6_first {
      (
        FamilyAttempt::Accepted { at: sib_t },
        FamilyAttempt::GateShut,
      )
    } else {
      (
        FamilyAttempt::GateShut,
        FamilyAttempt::Accepted { at: sib_t },
      )
    };
    e.note_withdrawal_result(second.token(), sib_t, res2_v4, res2_v6);
    e.drain_completed_withdrawals(sib_t, &mut done);
    assert_eq!(done, std::vec![ha]);

    // Sibling's next unchanged refresh on the first family MUST still
    // invalidate the first split goodbye!
    let next_t = e
      .poll_service_timeout(hb)
      .expect("sibling next announce")
      .max(sib_t);
    e.handle_service_timeout(hb, next_t).unwrap();
    assert!(
      e.poll_service_transmit(hb, next_t, &mut buf)
        .unwrap()
        .is_some()
    );
    let (ref_v4, ref_v6) = if v6_first {
      (
        FamilyAttempt::NoSocket,
        FamilyAttempt::Accepted { at: next_t },
      )
    } else {
      (
        FamilyAttempt::Accepted { at: next_t },
        FamilyAttempt::NoSocket,
      )
    };
    let (_, delta) = e.note_service_transmit_outcome_with_delta(hb, next_t, ref_v4, ref_v6);
    if v6_first {
      assert!(
        delta.invalidates_goodbye_v6(&first_gb),
        "v6-first split final goodbye must remain tracked through sibling refresh"
      );
    } else {
      assert!(
        delta.invalidates_goodbye_v4(&first_gb),
        "v4-first split final goodbye must remain tracked through sibling refresh"
      );
    }
  }

  // Reclaim narrowing one family while its offer is unresolved must also keep
  // the item blocked until `note_withdrawal_result` resolves that offer.
  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1185),
  );
  let t0 = StdInstant::now();
  let mut buf = [0u8; 1500];
  let inst = Name::try_from_str("ReclaimInFlight._ipp._tcp.local.").unwrap();
  let mut old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  old_recs.add_subtype("_a").unwrap();
  old_recs.add_subtype("_b").unwrap();
  let sub_a = old_recs.subtype_names()[0].clone();
  let v4_em = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::Subset(std::vec![sub_a]),
    false,
  );
  let v6_em = EmittedRecords::with_emitted_subtypes(
    false,
    false,
    false,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    EmittedSubtypes::All,
    false,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: old_recs,
      owned: [v4_em.clone(), v6_em.clone()],
      multicast: [v4_em, v6_em],
    },
    t0,
    false,
  );
  let tx1 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(tx1.debt().v4_owed() && !tx1.debt().v6_owed());
  let mut repl_recs = ServiceRecords::new(stype, inst, host, 631, 120);
  repl_recs.add_subtype("_a").unwrap();
  let repl = e
    .try_register_service(ServiceSpec::new(repl_recs), t0)
    .unwrap();
  e.note_service_announced_for_test(repl, true, &[], &[]);
  assert!(
    e.poll_withdrawal_transmit(t0, &mut buf).is_none(),
    "reclaiming v4 while its offer is unresolved must not let v6 overwrite the v4 offer"
  );
  e.note_withdrawal_result(
    tx1.token(),
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::GateShut,
  );
  assert_eq!(e.pending_goodbye_reconfirm[0].len(), 1);
  let tx2 = e.poll_withdrawal_transmit(t0, &mut buf).unwrap();
  assert!(!tx2.debt().v4_owed() && tx2.debt().v6_owed());
}

#[test]
fn partial_replacement_announcement_narrows_detached_goodbye_per_family() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1186),
  );
  let mut t = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("PartialReclaim._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("partial-reclaim.local.").unwrap();

  let mut old_recs = ServiceRecords::new(stype.clone(), inst.clone(), host.clone(), 631, 120);
  old_recs.add_subtype("_kept").unwrap();
  old_recs.add_subtype("_removed").unwrap();
  let kept_sub = old_recs.subtype_names()[0].clone();
  let removed_sub = old_recs.subtype_names()[1].clone();

  let full_em = EmittedRecords::new(
    true,
    true,
    true,
    std::vec::Vec::new(),
    std::vec::Vec::new(),
    true,
    true,
  );
  e.enqueue_rename_withdrawal(
    RenameGoodbyeHandoff {
      records: old_recs,
      owned: [full_em.clone(), full_em.clone()],
      multicast: [full_em.clone(), full_em],
    },
    t,
    false,
  );

  // Replacement keeps `_kept` and drops `_removed`, announcing on IPv4 only
  // while IPv6 returns WouldBlock.
  let mut repl_recs = ServiceRecords::new(stype, inst.clone(), host, 631, 120);
  repl_recs.add_subtype("_kept").unwrap();
  let repl = e
    .try_register_service(ServiceSpec::new(repl_recs), t)
    .unwrap();
  let mut buf = [0u8; 1500];
  t = e.poll_service_timeout(repl).unwrap_or(t).max(t);
  e.handle_service_timeout(repl, t).unwrap();
  assert!(
    e.poll_service_transmit(repl, t, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome_with_delta(
    repl,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::WouldBlock,
  );

  // IPv4 is narrowed immediately to ONLY `_removed` (never retracting the
  // replacement's live PTR/SRV/TXT/`_kept`), while IPv6 keeps its full
  // exposure (PTR/SRV/TXT/`_kept`/`_removed`) until IPv6 also announces!
  let w_v4 = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v4 narrowed goodbye for _removed due");
  assert!(w_v4.debt().v4_owed() && !w_v4.debt().v6_owed());
  let r_v4 = MessageReader::try_parse(&buf[..w_v4.len()]).unwrap();
  let v4_answers: std::vec::Vec<_> = r_v4.answers().collect();
  assert_eq!(v4_answers.len(), 1);
  assert_eq!(v4_answers[0].rtype(), ResourceType::Ptr);
  assert!(names_match(&removed_sub, &v4_answers[0].name()));
  e.note_withdrawal_result(
    w_v4.token(),
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::GateShut,
  );

  let w_v6 = e
    .poll_withdrawal_transmit(t, &mut buf)
    .expect("v6 un-reclaimed full goodbye due");
  assert!(!w_v6.debt().v4_owed() && w_v6.debt().v6_owed());
  let r_v6 = MessageReader::try_parse(&buf[..w_v6.len()]).unwrap();
  assert!(
    r_v6
      .answers()
      .any(|rr| rr.rtype() == ResourceType::Srv && names_match(&inst, &rr.name())),
    "IPv6 still retracts SRV until IPv6 announces"
  );
  assert!(
    r_v6
      .answers()
      .any(|rr| rr.rtype() == ResourceType::Ptr && names_match(&kept_sub, &rr.name())),
    "IPv6 still retracts `_kept` until IPv6 announces"
  );
  assert!(
    r_v6
      .answers()
      .any(|rr| rr.rtype() == ResourceType::Ptr && names_match(&removed_sub, &rr.name())),
    "IPv6 still retracts `_removed`"
  );
  e.note_withdrawal_result(
    w_v6.token(),
    t,
    FamilyAttempt::GateShut,
    FamilyAttempt::Accepted { at: t },
  );

  // Now IPv6 announces too -> IPv6 narrows to ONLY `_removed` as well.
  t = e
    .poll_service_timeout(repl)
    .expect("retry announce due")
    .max(t);
  e.handle_service_timeout(repl, t).unwrap();
  assert!(
    e.poll_service_transmit(repl, t, &mut buf)
      .unwrap()
      .is_some()
  );
  let _ = e.note_service_transmit_outcome_with_delta(
    repl,
    t,
    FamilyAttempt::Accepted { at: t },
    FamilyAttempt::Accepted { at: t },
  );
  let t_next = t + WITHDRAWAL_INTERVAL;
  let w_both = e
    .poll_withdrawal_transmit(t_next, &mut buf)
    .expect("shared narrowed _removed goodbye due on both families");
  assert!(w_both.debt().v4_owed() && w_both.debt().v6_owed());
  let r_both = MessageReader::try_parse(&buf[..w_both.len()]).unwrap();
  let both_answers: std::vec::Vec<_> = r_both.answers().collect();
  assert_eq!(both_answers.len(), 1);
  assert!(names_match(&removed_sub, &both_answers[0].name()));
}

#[test]
fn in_flight_goodbye_offers_respect_byte_budget_and_spill_to_evicted_tokens() {
  use rand::SeedableRng;

  use crate::{
    service::{EmittedRecords, RenameGoodbyeHandoff},
    transmit::FamilyAttempt,
  };

  let mut e: Endpoint<StdInstant, rand::rngs::StdRng, SlabPools> = Endpoint::try_new(
    EndpointConfig::new().with_probe_unique_names(false),
    rand::rngs::StdRng::seed_from_u64(1187),
  );
  let t0 = StdInstant::now();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let big_kv = std::format!("pad={}", "y".repeat(200));
  let mut buf = [0u8; 4096];

  // Enqueue 12 withdrawals with ~1 KiB TXT each and poll all 12 WITHOUT calling
  // `note_withdrawal_result` yet -> aggregate in-flight bytes must stay within
  // `MAX_IN_FLIGHT_GOODBYE_BYTES` (8 KiB) while spilling oldest offers into
  // compact `evicted_in_flight_goodbye_offers`.
  let mut tokens = std::vec::Vec::new();
  for i in 0u16..12 {
    let inst = Name::try_from_str(&std::format!("PipeTxt{i}._ipp._tcp.local.")).unwrap();
    let host = Name::try_from_str(&std::format!("pipe-txt-{i}.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype.clone(), inst, host, 800 + i, 120);
    for seg in 0..5 {
      recs.add_txt_segment(std::format!("s{seg}_{big_kv}").into_bytes());
    }
    let em = EmittedRecords::new(
      false,
      false,
      true,
      std::vec::Vec::new(),
      std::vec::Vec::new(),
      false,
      false,
    );
    e.enqueue_rename_withdrawal(
      RenameGoodbyeHandoff {
        records: recs,
        owned: [em.clone(), EmittedRecords::default()],
        multicast: [em, EmittedRecords::default()],
      },
      t0,
      false,
    );
    let wtx = e
      .poll_withdrawal_transmit(t0, &mut buf)
      .expect("pipelined withdrawal due");
    tokens.push(wtx.token());
  }
  assert!(
    e.in_flight_goodbye_bytes <= MAX_IN_FLIGHT_GOODBYE_BYTES,
    "in-flight goodbye identity bytes ({}) must stay within MAX_IN_FLIGHT_GOODBYE_BYTES",
    e.in_flight_goodbye_bytes
  );
  assert!(
    !e.evicted_in_flight_goodbye_offers.is_empty(),
    "evicted offers must spill to compact token records"
  );

  // Confirming the earliest spilled token promotes cleanly to IPv4 overflow,
  // and confirming all remaining tokens resets in_flight_goodbye_bytes to 0.
  e.note_withdrawal_result(
    tokens[0],
    t0,
    FamilyAttempt::Accepted { at: t0 },
    FamilyAttempt::NoSocket,
  );
  assert!(e.pending_goodbye_overflow[0]);
  for &tok in &tokens[1..] {
    e.note_withdrawal_result(tok, t0, FamilyAttempt::NoSocket, FamilyAttempt::NoSocket);
  }
  assert_eq!(e.in_flight_goodbye_bytes, 0);
  assert!(e.in_flight_goodbye_offers.is_empty());
  assert!(e.evicted_in_flight_goodbye_offers.is_empty());
}
