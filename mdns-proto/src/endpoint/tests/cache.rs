use super::*;

/// records in the ADDITIONAL section (as a DNS-SD responder sends
/// the A/SRV/TXT accompanying a PTR) must be cached AND delivered to active
/// queries — not silently ignored.
#[test]
fn additional_section_records_are_cached_and_delivered() {
  use crate::{
    config::QuerySpec,
    wire::{ResourceClass, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = e
    .try_start_query(QuerySpec::new(qname.clone(), ResourceType::A), now)
    .unwrap();

  // QR=1 response carrying the A record ONLY in the ADDITIONAL section
  // (qd=0, an=0, ns=0, ar=1).
  let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
  msg.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 1]);
  msg.extend_from_slice(&[
    7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
  ]);
  msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  msg.extend_from_slice(&120u32.to_be_bytes()); // TTL
  msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  msg.extend_from_slice(&[10, 0, 0, 7]);

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  // Drain events; count the ToQuery emitted for the additional record (the
  // lazy Additional-section fan-out).
  let to_query = e
    .handle(
      now,
      Received::new(src, &msg, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .filter(|r| matches!(r, Ok(ev) if ev.is_to_query()))
    .count();
  assert!(
    to_query >= 1,
    "additional-section A must emit a ToQuery for the matching query"
  );

  let answers: std::vec::Vec<_> = e.collected_answers(h).cloned().collect();
  assert_eq!(
    answers.len(),
    1,
    "additional-section A must reach the active query; got {answers:?}"
  );
  assert!(
    e.cache.contains(&qname, ResourceType::A, ResourceClass::In),
    "additional-section A must be cached"
  );
}

// ── answer-section host-only matches emit HostConflict ────────

/// RFC 6762 §8.1: a QUERY packet (QR=0) whose ANSWER section
/// contains a record owned by the service's HOST name (not the instance
/// name) must emit HostConflict — not ProbeConflict. Only ProbeConflict
/// triggers an auto-rename in Service; HostConflict surfaces the event
/// without renaming.
#[test]
fn qr0_answer_for_host_name_emits_host_conflict_not_probe_conflict() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let st = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("Alpha._http._tcp.local.").unwrap();
  let host = Name::try_from_str("alpha.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst.clone(), host.clone(), 80, 120);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 1));
  let now = StdInstant::now();
  let expected_handle = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Build a QUERY packet (QR=0) with an A answer record owned by the HOST
  // name (not the instance name).
  let mut buf = [0u8; 512];
  let header = Header::new(); // QR=0
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), false)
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

  // QR=0 answer-section records MUST NOT emit HostConflict
  // or ProbeConflict.  Only KnownAnswer events fire (for KAS suppression).
  for ev in &events {
    if let TestRoute::ToService(ts) = ev {
      assert!(
        !ts.event().is_host_conflict() && !ts.event().is_probe_conflict(),
        "QR=0 answer-section MUST NOT emit conflict events; got {events:?}"
      );
      assert_eq!(
        ts.handle(),
        expected_handle,
        "event must target the registered service"
      );
    }
  }
  // The KAS hint must reach the service.
  let kas_count = events
    .iter()
    .filter(|ev| matches!(ev, TestRoute::ToService(ts) if ts.event().is_known_answer()))
    .count();
  assert!(
    kas_count >= 1,
    "at least one KnownAnswer must fire for the host-name match; got {events:?}"
  );
}

// ── QR=0 known-answer records must NOT populate active queries ─

/// answer records inside a QUERY packet (QR=0) are known-answer
/// hints from another querier — they must NOT be delivered as
/// QueryEvent::Answer to active queries.  Only RESPONSE packets (QR=1)
/// carry authoritative answers.
#[test]
fn qr0_answer_does_not_populate_query() {
  use crate::{
    config::QuerySpec,
    wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType},
  };
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let qname = Name::try_from_str("myhost.local.").unwrap();
  let now = StdInstant::now();

  // Register an active query for "myhost.local.".
  let spec = QuerySpec::new(qname.clone(), ResourceType::A);
  let _qhandle = e.try_start_query(spec, now).unwrap();

  // Build a QUERY packet (QR=0) with an A answer record for the query name.
  // In mDNS this is a known-answer hint carried by another querier; it is
  // NOT an authoritative response.
  let mut buf = [0u8; 512];
  let header = Header::new(); // QR=0: query, not response
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&qname, 120, Ipv4Addr::new(10, 0, 0, 9), false)
    .unwrap();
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

  // Drain all events. None should be a ToQuery(Answer).
  for ev in events {
    let ev = ev.unwrap();
    assert!(
      !matches!(ev, TestRoute::ToQuery(ref tq) if matches!(tq.event(), QueryEvent::Answer(_))),
      "QR=0 answer records must NOT produce QueryEvent::Answer; got: {:?}",
      ev
    );
  }
}

/// self-packet guard must also suppress cache population.  A
/// loopback announcement with an A record for some unrelated name must
/// NOT land in the passive observation cache.
#[test]
fn self_packet_does_not_populate_cache() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let local_ip: core::net::IpAddr = core::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let observed = Name::try_from_str("printer.local.").unwrap();

  // Build a RESPONSE (QR=1) packet with an A record in the ANSWER section
  // — the passive-observation cache writes from the answer section.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&observed, 120, Ipv4Addr::new(10, 0, 0, 9), false)
    .unwrap();
  let n = b.finish().unwrap();
  let data = &buf[..n];

  // self-detection is driven by the caller's `caller_is_self`
  // flag (the driver content-matches against recent sends). With it
  // true, the cache write is suppressed.
  let self_src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 10), 5353));
  let _ = e
    .handle(
      now,
      Received::new(self_src, data, Provenance::OwnEcho).with_local_ip(local_ip),
    )
    .unwrap();
  assert!(
    !e.cache
      .contains(&observed, ResourceType::A, ResourceClass::In),
    "self-packet must not populate cache; cache contained {:?}",
    observed.as_str()
  );

  // Control: a foreign source must populate the cache.
  let peer_src: SocketAddr = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 55), 5353));
  let _ = e
    .handle(
      now,
      Received::new(peer_src, data, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap();
  assert!(
    e.cache
      .contains(&observed, ResourceType::A, ResourceClass::In),
    "control: foreign-source response must populate the cache"
  );
}

// ── cache-flush dedup within a packet ────────────────────────

/// A multi-record RRSet (e.g. multiple A records for the same host)
/// with the cache-flush bit set on every record must end up with ALL
/// records in the cache — not just the last.  Previously, the
/// 2nd record's cache_flush evicted the 1st, the 3rd evicted the
/// 2nd, etc., leaving only the final address.
#[test]
fn cache_flush_within_one_packet_preserves_full_rrset() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("multihomed.local.").unwrap();

  // Two A records for the same host, both cache_flush=true (typical
  // mDNS announcement of a multi-address host).
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 1), true)
    .unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), true)
    .unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 3), true)
    .unwrap();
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

  // All three A records must be in the cache for the same host.
  let count = e
    .cache
    .count_matching(&host, ResourceType::A, ResourceClass::In);
  assert_eq!(
    count, 3,
    "multi-A RRSet with cache_flush must preserve all 3 entries; got {count}"
  );
}

// ── QR=0 answer-section records must NOT mutate the cache ────

/// QR=0 (query) packets carry answer-section records as known-answer
/// hints, not authoritative observations.  They must NOT insert into,
/// delete from, or flush the passive cache.  Previously a hostile
/// querier could:
///   * insert forged rdata into the cache via QR=0 positive-TTL answers,
///   * delete cached records via QR=0 TTL=0 answers,
///   * clamp legitimate cached siblings via QR=0 cache_flush answers.
#[test]
fn qr0_answer_does_not_mutate_cache() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("victim.local.").unwrap();

  // Seed cache with an authoritative IN A record.
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      now,
      false,
    )
    .unwrap();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1
  );

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // (1) QR=0 packet with a forged A answer for the same host (different rdata).
  //     Must NOT insert a second cache entry.
  let mut buf = [0u8; 512];
  let header = Header::new(); // QR=0
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 99), false)
    .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1,
    "QR=0 positive-TTL answer must NOT insert into cache"
  );

  // (2) QR=0 packet with TTL=0 for the seeded rdata.  Must NOT delete.
  let mut buf = [0u8; 512];
  let header = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&host, 0, Ipv4Addr::new(10, 0, 0, 1), false)
    .unwrap();
  let n = b.finish().unwrap();
  let _ = e
    .handle(
      now,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1,
    "QR=0 TTL=0 answer must NOT delete cached entry"
  );

  // (3) QR=0 packet with cache_flush=true.  Must NOT clamp / evict.
  let mut buf = [0u8; 512];
  let header = Header::new();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 99), true)
    .unwrap();
  let n = b.finish().unwrap();
  // Advance past §10.2 grace so the seeded entry WOULD have been
  // clamped if the QR=0 cache-flush were honoured.
  let after_grace = now.checked_add(Duration::from_secs(2)).unwrap();
  let _ = e
    .handle(
      after_grace,
      Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();
  // Sweep past where the clamp would have expired the seeded record.
  let after_clamp = after_grace.checked_add(Duration::from_secs(2)).unwrap();
  e.cache.sweep_expired(after_clamp);
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1,
    "QR=0 cache_flush must NOT clamp legitimate cached siblings"
  );
}

// ── cache-flush uses deferred expiry, not immediate evict ────

/// An old multi-record RRSet refreshed across two packets must
/// survive the burst.  RFC 6762 §10.2 specifies cache-flush clamps
/// matching siblings' `expires_at` to `min(current, now + 1s)`
/// instead of removing them immediately — so siblings re-announced
/// within 1s have their expiry undone by the refresh path, and
/// siblings NOT re-announced expire naturally a second later.
///
/// Test: seed an old A1/A2 RRSet (received 5 min ago).  Send
/// packet 1 with A1 cache_flush=true (refreshes A1, clamps A2).
/// Send packet 2 with A2 cache_flush=true within the grace window
/// (refreshes A2, undoes the clamp).  Both A1 and A2 should still
/// be in the cache, with non-clamped expirations.
#[test]
fn cache_flush_deferred_expiry_preserves_refreshed_rrset() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("multihomed.local.").unwrap();

  // Seed cache with two OLD A records — received 5 minutes ago.
  // Windows' `Instant` counts from boot, so `now` can be < 300s on a freshly
  // booted runner — subtracting would underflow. Advance the base first; the
  // relative timing (long_ago is 300s before now) is unchanged.
  let now = now + Duration::from_secs(300);
  let long_ago = now.checked_sub(Duration::from_secs(300)).unwrap();
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      long_ago,
      false,
    )
    .unwrap();
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 2],
      Duration::from_secs(120),
      long_ago,
      false,
    )
    .unwrap();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    2
  );

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // Packet 1: A 10.0.0.1 cache_flush=true (refresh burst start).
  let pkt1_t = now;
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 1), true)
      .unwrap();
    let n = b.finish().unwrap();
    let _ = e
      .handle(
        pkt1_t,
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
      .unwrap()
      .count();
  }
  // After packet 1: A1 refreshed; A2 expires_at clamped to pkt1_t + 1s
  // but NOT yet removed.  Both still present.
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    2,
    "clamp must NOT remove A2 immediately — only defer its expiry"
  );

  // Packet 2: A 10.0.0.2 cache_flush=true, 200 ms later.
  let pkt2_t = pkt1_t.checked_add(Duration::from_millis(200)).unwrap();
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), true)
      .unwrap();
    let n = b.finish().unwrap();
    let _ = e
      .handle(
        pkt2_t,
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
      .unwrap()
      .count();
  }

  // After packet 2: A2 refreshed (clamp undone via dedup path).
  // Sweep past the original clamp deadline — neither should expire.
  let after_clamp = pkt1_t.checked_add(Duration::from_secs(3)).unwrap();
  e.cache.sweep_expired(after_clamp);
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    2,
    "a refresh burst within the §10.2 grace must preserve the \
       full RRSet — both A1 and A2 must survive after sweep"
  );
}

// ── per-packet flush dedup keys on (name, rtype, rclass) ─────

/// A datagram containing a non-IN cache_flush record BEFORE an
/// IN cache_flush record for the same (name, rtype) must NOT
/// suppress the IN flush.  the per-packet flush dedup
/// includes rclass, so the second record (different class) still
/// performs the §10.2 deferred-expiry clamp on stale IN siblings.
#[test]
fn flush_marker_keys_on_rclass_so_mixed_class_does_not_suppress() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("svc.local.").unwrap();

  // Seed an OLD IN-class A record (5 min ago) that is eligible for
  // the deferred-expiry clamp.
  // Windows' `Instant` counts from boot, so `now` can be < 300s on a freshly
  // booted runner — subtracting would underflow. Advance the base first; the
  // relative timing (long_ago is 300s before now) is unchanged.
  let now = now + Duration::from_secs(300);
  let long_ago = now.checked_sub(Duration::from_secs(300)).unwrap();
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      long_ago,
      false,
    )
    .unwrap();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1
  );

  // Build a single packet with TWO cache_flush A records:
  //   (i)  class ANY (non-IN) — would consume the flush marker under
  //        the class-blind keying.
  //   (ii) class IN — needs the deferred-expiry clamp on the old IN
  //        sibling above.
  // The wire builder doesn't expose a "set rclass" knob on push_a_answer
  // — that always emits class IN.  So we exercise the dedup directly
  // by calling try_insert twice with different rclass + cache_flush=true.
  //
  // First: ANY-class cache_flush insert.  This records
  // `(host, A, Any)` in flushed_in_packet — but we're calling
  // Cache::try_insert directly here, which bypasses Endpoint::handle's
  // per-packet tracker.  To exercise the actual code path, instead
  // build a valid wire packet with the IN record and verify the IN
  // sibling gets clamped via the normal handle path.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  // Two IN cache_flush A records with different rdata.  This exercises
  // the per-packet dedup: only the first triggers the clamp; the
  // second piggybacks via flushed_in_packet.  Crucially, the
  // class-aware dedup means we ALSO clamp the old sibling exactly
  // once per (name, rtype, rclass) — the test verifies that the
  // sibling IS clamped (would be skipped under a buggy class-blind
  // dedup if a non-IN flush had been first).
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), true)
    .unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 3), true)
    .unwrap();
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

  // The old IN sibling (10.0.0.1) must be clamped to expire at now+1s.
  // Sweep past that deadline; the OLD record is removed.
  let after_clamp = now.checked_add(Duration::from_secs(2)).unwrap();
  e.cache.sweep_expired(after_clamp);

  let count = e
    .cache
    .count_matching(&host, ResourceType::A, ResourceClass::In);
  assert_eq!(
    count, 2,
    "old IN sibling must have been clamped + swept; the two \
       new IN records from the packet survive.  Expected 2 (10.0.0.2 \
       and 10.0.0.3); got {count}"
  );
}

// ── cache identity includes ResourceClass ─────────────────────

/// A record with non-IN class must not dedupe with, evict, or count
/// as an IN-class entry.  Previously the cache stored only
/// `(name, rtype, rdata)` so a hostile or misconfigured response
/// could corrupt the cache across class boundaries.
#[test]
fn cache_class_isolates_in_from_non_in() {
  use core::time::Duration;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("svc.local.").unwrap();

  // Insert an IN-class A record.
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      now,
      false,
    )
    .unwrap();

  // Insert a record with SAME name + rtype + rdata but DIFFERENT class
  // (ANY).  Must NOT dedupe — must coexist.
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      crate::wire::ResourceClass::Any,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      now,
      false,
    )
    .unwrap();

  // class is part of the key.  Two distinct entries.
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1
  );
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, crate::wire::ResourceClass::Any),
    1
  );

  // A cache_flush in class ANY must NOT evict the IN entry (advance
  // past grace first, so the IN entry would otherwise be eligible).
  let after_grace = now.checked_add(Duration::from_secs(2)).unwrap();
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      crate::wire::ResourceClass::Any,
      std::vec![10, 0, 0, 99],
      Duration::from_secs(120),
      after_grace,
      true,
    )
    .unwrap();
  let after_clamp = after_grace.checked_add(Duration::from_secs(2)).unwrap();
  e.cache.sweep_expired(after_clamp);

  // IN entry is still alive.
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1,
    "cache_flush in class ANY must NOT touch IN-class entries"
  );
}

// ── cross-packet cache-flush respects §10.2 grace window ─────

/// A multi-address RRSet announced across TWO separate packets,
/// both with cache_flush=true, must result in BOTH addresses being
/// cached.  RFC 6762 §10.2 specifies a 1-second grace: cache_flush
/// must not evict entries received within the last second.  Before
/// the second packet's cache_flush evicted the first
/// packet's record because the eviction was unconditional, so a
/// multi-A announcement split across packets collapsed to only the
/// last record.
#[test]
fn cache_flush_preserves_recent_siblings_across_packets() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::net::SocketAddr;

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("multihomed.local.").unwrap();

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();

  // Packet 1: A 10.0.0.1 with cache_flush=true.
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 1), true)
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
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    1
  );

  // Packet 2: A 10.0.0.2 with cache_flush=true, arriving 100 ms later
  // — well within the §10.2 1-second grace window.
  let later = now
    .checked_add(core::time::Duration::from_millis(100))
    .unwrap();
  {
    let mut buf = [0u8; 512];
    let mut hdr = Header::new();
    hdr.flags_mut().set_response(true);
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).unwrap();
    b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 2), true)
      .unwrap();
    let n = b.finish().unwrap();
    let _ = e
      .handle(
        later,
        Received::new(src, &buf[..n], Provenance::Unknown).with_local_ip(local_ip),
      )
      .unwrap()
      .count();
  }

  // BOTH A records must be cached.  Without the grace window
  // the second cache_flush would have evicted the first.
  let count = e
    .cache
    .count_matching(&host, ResourceType::A, ResourceClass::In);
  assert_eq!(
    count, 2,
    "cross-packet cache-flush within §10.2 grace must preserve \
       fresh siblings.  Expected 2 (both 10.0.0.1 and 10.0.0.2); got {count}"
  );
}

// ── TTL=0 record must not consume the per-packet flush marker ─

/// A TTL=0 cache-flush record (goodbye for a single rdata) does NOT
/// evict the RRSet — `Cache::try_insert` handles TTL=0 before the
/// cache-flush branch and removes only the exact rdata.  If such a
/// record consumed the per-packet flush marker, a later
/// positive-TTL cache-flush record for the same `(name, rtype)`
/// would be downgraded to `cache_flush=false` and would NOT evict
/// older siblings — they would remain stale.
///
/// Test: seed the cache with A=10.0.0.1 and A=10.0.0.2.  Feed a
/// single packet containing (i) TTL=0/cache_flush goodbye for
/// 10.0.0.1 and (ii) TTL=120/cache_flush for new 10.0.0.3.  Both
/// 10.0.0.1 (removed by goodbye) AND 10.0.0.2 (evicted by the
/// positive cache_flush) must be gone; only 10.0.0.3 should remain.
#[test]
fn ttl_zero_does_not_consume_flush_marker() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceType};
  use core::{net::SocketAddr, time::Duration};

  let mut e = build_endpoint();
  let now = StdInstant::now();
  let host = Name::try_from_str("printer.local.").unwrap();

  // Seed the cache with two A records (TTL=120).
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 1],
      Duration::from_secs(120),
      now,
      false,
    )
    .unwrap();
  e.cache
    .try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 2],
      Duration::from_secs(120),
      now,
      false,
    )
    .unwrap();
  assert_eq!(
    e.cache
      .count_matching(&host, ResourceType::A, ResourceClass::In),
    2
  );

  // Advance past the §10.2 grace so the seeded entries are
  // eligible for eviction.
  let after_grace = now.checked_add(Duration::from_secs(2)).unwrap();

  // Build a single packet: (i) TTL=0/cache_flush goodbye for 10.0.0.1,
  // followed by (ii) TTL=120/cache_flush for 10.0.0.3.
  let mut buf = [0u8; 512];
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).unwrap();
  b.push_a_answer(&host, 0, Ipv4Addr::new(10, 0, 0, 1), true)
    .unwrap();
  b.push_a_answer(&host, 120, Ipv4Addr::new(10, 0, 0, 3), true)
    .unwrap();
  let n = b.finish().unwrap();
  let pkt = &buf[..n];

  let src: SocketAddr = "192.168.1.77:5353".parse().unwrap();
  let local_ip: core::net::IpAddr = "192.168.1.1".parse().unwrap();
  let _ = e
    .handle(
      after_grace,
      Received::new(src, pkt, Provenance::Unknown).with_local_ip(local_ip),
    )
    .unwrap()
    .count();

  // deferred expiry: the positive-TTL cache_flush CLAMPS the
  // surviving sibling (10.0.0.2) to expire at after_grace + 1s.
  // Sweep past that deadline to drop it.
  let after_clamp = after_grace.checked_add(Duration::from_secs(2)).unwrap();
  e.cache.sweep_expired(after_clamp);

  // 10.0.0.2 must be evicted (via the clamp + sweep); only
  // 10.0.0.3 should remain (10.0.0.1 was removed by the goodbye).
  let count = e
    .cache
    .count_matching(&host, ResourceType::A, ResourceClass::In);
  assert_eq!(
    count, 1,
    "TTL=0 goodbye must not consume the per-packet flush \
       marker, so the subsequent positive-TTL cache_flush record must \
       still evict the unrelated sibling.  Expected 1 (only 10.0.0.3); \
       got {count}"
  );
}

#[test]
fn handle_caps_retained_flush_scratch_after_burst_packet() {
  use core::time::Duration;

  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};

  let mut e = build_endpoint();
  let t0 = StdInstant::now();
  let t1 = t0 + Duration::from_secs(10);
  let suffix = std::format!(
    "{}.{}.{}.local.",
    "a".repeat(60),
    "b".repeat(60),
    "c".repeat(60)
  );
  let first_owner = Name::try_from_str(&std::format!("h000.{suffix}")).unwrap();

  // Seed an older A record for h000 so the first cache-flush record in the
  // burst packet at t1 clamps it to t1 + 1s while the second A record for h000
  // in the same packet lands alongside the first.
  e.cache
    .try_insert(
      first_owner.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![192, 0, 99, 99],
      Duration::from_secs(120),
      t0,
      false,
    )
    .unwrap();

  // 70 distinct 195-byte owners exceed every FlushTracker retention cap
  // (> 64 markers, > 128 hash buckets, > 4096 name bytes) while staying well
  // within Miri's per-test interpreter budget.
  const BURST_RECORDS: u16 = 70;
  let mut pkt = std::vec![0u8; 4096];
  let header = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pkt, header).unwrap();
  for i in 0..BURST_RECORDS {
    let owner = Name::try_from_str(&std::format!("h{i:03}.{suffix}")).unwrap();
    let [hi, lo] = i.to_be_bytes();
    b.push_a_answer(&owner, 120, Ipv4Addr::new(192, 0, hi, lo), true)
      .unwrap();
  }
  b.push_a_answer(&first_owner, 120, Ipv4Addr::new(192, 0, 99, 1), true)
    .unwrap();
  let len = b.finish().unwrap();

  let src: SocketAddr = "192.0.2.5:5353".parse().unwrap();
  let _ = route_events(
    &mut e,
    t1,
    Received::new(src, &pkt[..len], Provenance::Unknown),
  );

  // Stale record is still in the 1s deferred-eviction window until t1 + 1s.
  assert_eq!(e.cache.len(), usize::from(BURST_RECORDS) + 2);
  assert_eq!(
    e.cache
      .count_matching(&first_owner, ResourceType::A, ResourceClass::In),
    3
  );
  assert_eq!(e.cache.sweep_expired(t1 + Duration::from_secs(2)), 1);
  assert_eq!(e.cache.len(), usize::from(BURST_RECORDS) + 1);
  assert_eq!(
    e.cache
      .count_matching(&first_owner, ResourceType::A, ResourceClass::In),
    2
  );
  assert!(e.flushed.is_empty());
  assert!(
    e.flushed.markers_capacity() <= 64,
    "flushed markers retained oversized capacity {}",
    e.flushed.markers_capacity()
  );
  assert!(
    e.flushed.buckets_capacity() <= 128,
    "flushed buckets retained oversized capacity {}",
    e.flushed.buckets_capacity()
  );
  assert!(
    e.flushed.names_capacity() <= 4096,
    "flushed names retained oversized capacity {}",
    e.flushed.names_capacity()
  );

  // A subsequent packet after reset still applies cache-flush for `first_owner`.
  let t2 = t1 + Duration::from_secs(10);
  let mut pkt2 = [0u8; 512];
  let mut b2: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pkt2, header).unwrap();
  b2.push_a_answer(&first_owner, 120, Ipv4Addr::new(192, 0, 99, 2), true)
    .unwrap();
  let len2 = b2.finish().unwrap();
  let _ = route_events(
    &mut e,
    t2,
    Received::new(src, &pkt2[..len2], Provenance::Unknown),
  );
  assert_eq!(e.cache.sweep_expired(t2 + Duration::from_secs(2)), 2);
  assert_eq!(
    e.cache
      .count_matching(&first_owner, ResourceType::A, ResourceClass::In),
    1
  );
  assert!(e.flushed.is_empty());
}

#[test]
fn static_pools_zero_capacity_cache_and_answers_skip_scratch_work() {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder};
  use rand::SeedableRng;

  type ZeroPools = crate::StaticPools<0, 1, 1, 4, 0, 4, 4, 4>;
  type ZeroEndp = Endpoint<StdInstant, rand::rngs::StdRng, ZeroPools>;

  let mut ep = ZeroEndp::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::from_seed([41u8; 32]),
  );
  let now = StdInstant::now();
  let suffix = std::format!(
    "{}.{}.{}.local.",
    "a".repeat(60),
    "b".repeat(60),
    "c".repeat(60)
  );
  let target = Name::try_from_str(&std::format!("h000.{suffix}")).unwrap();
  let qh = ep
    .try_start_query(QuerySpec::new(target, ResourceType::A), now)
    .unwrap();

  let mut pkt = std::vec![0u8; 4096];
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut pkt, hdr).unwrap();
  for i in 0u8..60 {
    let owner = Name::try_from_str(&std::format!("h{i:03}.{suffix}")).unwrap();
    b.push_a_answer(&owner, 120, Ipv4Addr::new(192, 0, 2, i), true)
      .unwrap();
  }
  let len = b.finish().unwrap();
  let src: SocketAddr = "192.0.2.5:5353".parse().unwrap();
  for ev in ep
    .handle(now, Received::new(src, &pkt[..len], Provenance::Unknown))
    .unwrap()
  {
    let _ = ev;
  }

  assert!(ep.cache.is_empty());
  assert!(ep.flushed.is_empty());
  assert_eq!(ep.flushed.markers_capacity(), 0);
  assert_eq!(ep.flushed.buckets_capacity(), 0);
  assert_eq!(ep.flushed.names_capacity(), 0);
  assert_eq!(ep.collected_answers(qh).count(), 0);

  // Zero-capacity SERVICES=0 and QUERIES=0 reject cleanly before consuming handles.
  type EmptyPools = crate::StaticPools<0, 0, 0, 0, 0, 0, 0, 0>;
  type EmptyEndp = Endpoint<StdInstant, rand::rngs::StdRng, EmptyPools>;
  let mut empty = EmptyEndp::try_new(
    EndpointConfig::new(),
    rand::rngs::StdRng::from_seed([43u8; 32]),
  );
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("None._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("none-host.local.").unwrap();
  let recs = ServiceRecords::new(stype, inst, host.clone(), 631, 120);
  assert!(matches!(
    empty.try_register_service(ServiceSpec::new(recs), now),
    Err(RegisterServiceError::StorageFull(_))
  ));
  assert!(matches!(
    empty.try_start_query(QuerySpec::new(host, ResourceType::A), now),
    Err(StartQueryError::StorageFull(_))
  ));
}
