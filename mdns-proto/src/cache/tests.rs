use super::*;
use core::time::Duration;
use std::time::Instant;

fn make_entry(
  name: &str,
  rtype: ResourceType,
  rdata: u8,
  ttl_secs: u64,
) -> (Name, ResourceType, std::vec::Vec<u8>, Duration) {
  (
    Name::try_from_str(name).unwrap(),
    rtype,
    std::vec![rdata],
    Duration::from_secs(ttl_secs),
  )
}

#[test]
fn cache_evicts_on_max_entries() {
  let mut cache: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(4);

  let now = Instant::now();
  // Insert 5 entries; each has a distinct name, rtype, and rdata.
  for i in 0u8..5 {
    let name = std::format!("entry{}.local.", i);
    let (n, rt, rd, ttl) = make_entry(&name, ResourceType::A, i, 30);
    cache
      .try_insert(n, rt, ResourceClass::In, rd, ttl, now, false)
      .unwrap();
  }

  assert!(
    cache.entries.len() <= 4,
    "expected at most 4 entries after 5 inserts with max_entries=4, got {}",
    cache.entries.len()
  );
}

#[test]
fn len_and_is_empty_track_entry_count() {
  let mut cache: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  assert!(cache.is_empty());
  assert_eq!(cache.len(), 0);

  let now = Instant::now();
  let (n, rt, rd, ttl) = make_entry("len.local.", ResourceType::A, 1, 30);
  cache
    .try_insert(n, rt, ResourceClass::In, rd, ttl, now, false)
    .unwrap();

  assert!(!cache.is_empty());
  assert_eq!(cache.len(), 1);
}

#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
#[test]
fn cache_insert_and_eviction_bump_stats() {
  use std::sync::Arc;
  let mut cache: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(2);
  cache.set_stats(Arc::new(hick_trace::stats::Stats::default()));

  let now = Instant::now();
  // Insert past the cap: every insert updates the cache-size gauge, and the
  // over-cap inserts force a proactive eviction (both stats paths).
  for i in 0u8..4 {
    let (n, rt, rd, ttl) = make_entry(&std::format!("e{}.local.", i), ResourceType::A, i, 30);
    cache
      .try_insert(n, rt, ResourceClass::In, rd, ttl, now, false)
      .unwrap();
  }
  assert!(cache.len() <= 2);
}

#[test]
fn max_entries_accessor_and_default_cap() {
  let custom: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(9);
  assert_eq!(custom.max_entries(), 9);
  let default: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::default();
  assert_eq!(default.max_entries(), DEFAULT_MAX_ENTRIES);
}

#[test]
fn cache_flush_insert_walks_siblings_and_inserts_fresh() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let now = Instant::now();
  let name = "host.local.";
  // An existing A record for the name.
  let (n, rt, rd, ttl) = make_entry(name, ResourceType::A, 1, 120);
  c.try_insert(n, rt, ResourceClass::In, rd, ttl, now, false)
    .unwrap();
  // A cache-flush insert of a DIFFERENT rdata for the same (name, rtype,
  // rclass) walks the just-inserted sibling (recent -> not clamped) then
  // inserts itself fresh, so both records coexist for the grace window.
  let (n2, rt2, rd2, ttl2) = make_entry(name, ResourceType::A, 2, 120);
  c.try_insert(n2, rt2, ResourceClass::In, rd2, ttl2, now, true)
    .unwrap();
  assert_eq!(
    c.count_matching(
      &Name::try_from_str(name).unwrap(),
      ResourceType::A,
      ResourceClass::In
    ),
    2
  );
}

/// a TTL=0 goodbye (RFC 6762 §10.1) must NOT delete immediately —
/// it clamps the entry to a 1-second rescue window.
#[test]
fn ttl_zero_goodbye_clamps_to_one_second_not_immediate_delete() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let (n, rt, rd, ttl) = make_entry("host.local.", ResourceType::A, 7, 120);
  let now = Instant::now();
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    ttl,
    now,
    false,
  )
  .unwrap();
  assert!(c.contains(&n, rt, ResourceClass::In));

  // Goodbye: clamps, does not delete.
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    Duration::ZERO,
    now,
    false,
  )
  .unwrap();
  c.sweep_expired(now);
  assert!(
    c.contains(&n, rt, ResourceClass::In),
    "TTL=0 must NOT delete immediately (§10.1 rescue window)"
  );
  // After the ~1s window it expires.
  c.sweep_expired(now + Duration::from_secs(2));
  assert!(
    !c.contains(&n, rt, ResourceClass::In),
    "the clamped entry must expire ~1s after the goodbye"
  );
}

/// a positive re-announce within the rescue window restores the
/// record's normal TTL (another responder still using it rescues it).
#[test]
fn ttl_zero_goodbye_can_be_rescued_by_reannounce() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let (n, rt, rd, ttl) = make_entry("host.local.", ResourceType::A, 7, 120);
  let now = Instant::now();
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    ttl,
    now,
    false,
  )
  .unwrap();
  // Goodbye clamps to ~1s.
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    Duration::ZERO,
    now,
    false,
  )
  .unwrap();
  // A positive re-announce within the window refreshes the full TTL.
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    ttl,
    now,
    false,
  )
  .unwrap();
  c.sweep_expired(now + Duration::from_secs(5));
  assert!(
    c.contains(&n, rt, ResourceClass::In),
    "a re-announce within the rescue window must restore the record"
  );
}

// ── cache-flush eviction ────────────────────────────────────

/// RFC 6762 §10.2: when a record is received with the cache-flush bit set,
/// existing cache entries for the same (name, rtype) MORE THAN 1 SECOND
/// OLD must be evicted before inserting the new record.  Records received
/// within the last second are protected by the §10.2 grace window.
/// Only the flush record and very-recent siblings survive.
#[test]
fn cache_flush_evicts_existing_entries_for_same_name_rtype() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let name = Name::try_from_str("host.local.").unwrap();
  let now = Instant::now();
  let ttl = Duration::from_secs(120);

  // Insert two non-flush A records with distinct rdata.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 1],
    ttl,
    now,
    false,
  )
  .unwrap();
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 2],
    ttl,
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.entries.len(), 2, "expected 2 entries before flush");

  // Advance the clock past the §10.2 grace window so the prior entries
  // are eligible for the deferred-expiry clamp.
  let after_grace = now.checked_add(Duration::from_secs(2)).unwrap();

  // Insert with cache_flush=true — prior entries' expires_at is
  // CLAMPED to `after_grace + 1s`.  New record inserted.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 99],
    ttl,
    after_grace,
    true,
  )
  .unwrap();

  // Sweep at `after_grace + 2s` (past the clamped expiry) to drop the
  // clamped siblings.  Only the flushed record survives.
  let after_clamp = after_grace.checked_add(Duration::from_secs(2)).unwrap();
  c.sweep_expired(after_clamp);

  assert_eq!(
    c.entries.len(),
    1,
    "cache_flush=true after §10.2 grace + sweep must leave exactly 1 entry"
  );
  // The surviving entry must be the newly inserted rdata.
  let surviving = c
    .entries
    .iter()
    .next()
    .map(|(_, e)| e.rdata_slice().to_vec());
  assert_eq!(
    surviving,
    Some(std::vec![10, 0, 0, 99]),
    "surviving rdata must be the cache-flush record"
  );
}

/// cache_flush=true must NOT evict entries for a different rtype,
/// even when the name matches.
#[test]
fn cache_flush_does_not_evict_different_rtype() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let name = Name::try_from_str("host.local.").unwrap();
  let now = Instant::now();
  let ttl = Duration::from_secs(120);

  // An AAAA record and an A record share the same name.
  c.try_insert(
    name.clone(),
    ResourceType::Aaaa,
    ResourceClass::In,
    std::vec![0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ttl,
    now,
    false,
  )
  .unwrap();

  // Flush only the A records.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 1],
    ttl,
    now,
    true,
  )
  .unwrap();

  // AAAA must still be present; A is the only entry for that rtype.
  assert_eq!(
    c.entries.len(),
    2,
    "cache_flush for A must not evict the AAAA entry"
  );
  assert!(
    c.contains(&name, ResourceType::Aaaa, ResourceClass::In),
    "AAAA entry must survive a cache_flush targeting A"
  );
  assert!(
    c.contains(&name, ResourceType::A, ResourceClass::In),
    "A entry (flush record) must be present"
  );
}

// ── cache_flush insert respects max_entries ──────────────────

/// A cache_flush insert into a full cache must NOT grow past `max_entries`.
///
/// Previously the cache_flush path called `self.entries.insert(...)` directly,
/// bypassing the proactive eviction that the non-flush path performed.  This meant
/// a cache_flush record with a new `(name, rtype)` could silently expand the
/// cache beyond the configured cap.
#[test]
fn cache_flush_respects_max_entries() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(3);
  let now = Instant::now();
  let ttl = Duration::from_secs(120);

  // Fill the cache to max_entries (3 entries, each distinct (name, rtype)).
  c.try_insert(
    Name::try_from_str("a.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![1],
    ttl,
    now,
    false,
  )
  .unwrap();
  c.try_insert(
    Name::try_from_str("b.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![2],
    ttl,
    now,
    false,
  )
  .unwrap();
  c.try_insert(
    Name::try_from_str("c.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![3],
    ttl,
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.entries.len(), 3, "cache must be full before flush test");

  // A cache_flush insert with a NEW name must NOT grow past max_entries.
  c.try_insert(
    Name::try_from_str("d.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![4],
    ttl,
    now,
    true, // cache_flush=true
  )
  .unwrap();

  let count = c.entries.len();
  assert!(
    count <= 3,
    "cache must not grow past max_entries=3 after cache_flush insert; got {count}"
  );
}

// ── max_entries == 0 short-circuits insertion ────────────────

/// A cache built with `max_entries == 0` must never accept inserts via either
/// the regular path or the cache_flush path.  Both must return `Ok(None)`
/// and leave the cache empty.
#[test]
fn zero_cap_cache_rejects_inserts() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(0);
  let now = Instant::now();
  let ttl = Duration::from_secs(120);

  // Non-flush insert into a zero-cap cache.
  let key = c
    .try_insert(
      Name::try_from_str("a.local.").unwrap(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![1],
      ttl,
      now,
      false,
    )
    .unwrap();
  assert!(
    key.is_none(),
    "zero-cap cache must return Ok(None) on regular insert"
  );
  assert_eq!(c.entries.len(), 0);

  // cache_flush insert into a zero-cap cache (RFC 6762 §10.2).
  let key = c
    .try_insert(
      Name::try_from_str("b.local.").unwrap(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![2],
      ttl,
      now,
      true,
    )
    .unwrap();
  assert!(
    key.is_none(),
    "zero-cap cache must return Ok(None) on cache_flush insert"
  );
  assert_eq!(
    c.entries.len(),
    0,
    "zero-cap cache must remain empty after cache_flush insert"
  );
}

// ── TTL=0 goodbye: no matching entry / sooner-expiry no-op ────

/// A TTL=0 goodbye (RFC 6762 §10.1) for a record that is NOT in the cache
/// must be a harmless no-op: the goodbye walks the entries, finds no
/// matching `(name, rtype, rclass, rdata)` victim, and returns `Ok(None)`
/// without inserting or mutating anything.  This drives the
/// "victim stays `None`" path of the goodbye-clamp guard.
#[test]
fn ttl_zero_goodbye_for_absent_record_is_noop() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let now = Instant::now();

  // Cache holds an unrelated record.
  let (n, rt, rd, ttl) = make_entry("present.local.", ResourceType::A, 1, 120);
  c.try_insert(n, rt, ResourceClass::In, rd, ttl, now, false)
    .unwrap();
  assert_eq!(c.entries.len(), 1);

  // Goodbye for a DIFFERENT name that the cache has never seen.
  let absent = Name::try_from_str("absent.local.").unwrap();
  let key = c
    .try_insert(
      absent.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![9],
      Duration::ZERO,
      now,
      false,
    )
    .unwrap();
  assert!(key.is_none(), "TTL=0 goodbye must return Ok(None)");
  assert_eq!(
    c.entries.len(),
    1,
    "a goodbye for an absent record must not insert or remove anything"
  );
  assert!(
    !c.contains(&absent, ResourceType::A, ResourceClass::In),
    "the absent record must remain absent after its goodbye"
  );
}

/// A TTL=0 goodbye must only ever SHORTEN an entry's deadline, never push it
/// out.  When the matching entry already expires at or before the 1-second
/// rescue deadline (`now + 1s`), the `expires_at() > deadline` guard is false
/// and the entry is left exactly as-is.  This drives the guard's false branch
/// and asserts the no-extension invariant.
#[test]
fn ttl_zero_goodbye_does_not_extend_a_sooner_expiry() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let now = Instant::now();

  // Insert with a 1-second TTL: expires_at == now + 1s, exactly the goodbye
  // rescue deadline, so `expires_at() > deadline` is false.
  let (n, rt, rd, ttl) = make_entry("brief.local.", ResourceType::A, 1, 1);
  c.try_insert(
    n.clone(),
    rt,
    ResourceClass::In,
    rd.clone(),
    ttl,
    now,
    false,
  )
  .unwrap();
  let before = c
    .entries
    .iter()
    .next()
    .map(|(_, e)| e.expires_at())
    .unwrap();

  // Goodbye for the same record. The clamp would set expires_at to now + 1s,
  // but the existing deadline is already now + 1s, so nothing changes.
  c.try_insert(n, rt, ResourceClass::In, rd, Duration::ZERO, now, false)
    .unwrap();
  let after = c
    .entries
    .iter()
    .next()
    .map(|(_, e)| e.expires_at())
    .unwrap();
  assert_eq!(
    before, after,
    "a goodbye must never push a sooner-or-equal expiry further out"
  );
}

// ── cache-flush §10.2 grace: future received_at counts as recent ──

/// RFC 6762 §10.2 grace skips siblings received within the last second.  A
/// sibling whose `received_at` is in the FUTURE relative to the flush's `now`
/// (e.g. clock instants arriving out of order) yields `None` from
/// `checked_duration_since` and must be treated as "recent" — i.e. left
/// untouched, not clamped.  This drives the `None => true` grace arm.
#[test]
fn cache_flush_grace_treats_future_received_at_as_recent() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let base = Instant::now();
  let ttl = Duration::from_secs(120);
  let name = Name::try_from_str("host.local.").unwrap();

  // Sibling A record received at a FUTURE instant relative to the flush below.
  let future = base.checked_add(Duration::from_secs(10)).unwrap();
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 1],
    ttl,
    future,
    false,
  )
  .unwrap();

  // Cache-flush a DIFFERENT rdata at the earlier `base` instant. The existing
  // sibling's received_at (future) is newer than `base`, so the grace check
  // sees it as recent and does NOT clamp it.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 2],
    ttl,
    base,
    true,
  )
  .unwrap();

  // The future-received sibling keeps its full TTL: a sweep at base + 5s (well
  // past a hypothetical base + 1s clamp) must NOT drop it.
  c.sweep_expired(base.checked_add(Duration::from_secs(5)).unwrap());
  assert_eq!(
    c.count_matching(&name, ResourceType::A, ResourceClass::In),
    2,
    "a future-received sibling must be treated as recent (no §10.2 clamp)"
  );
}

// ── reactive eviction: fallible pool capacity error + retry ──

/// When the backing [`Pool`] is fixed-capacity and FALLIBLE (here a
/// [`FixedPool`](crate::pool::FixedPool), whose `insert` returns `Err` once
/// full), an insert that overflows the pool must trigger `bounded_insert`'s
/// reactive eviction: evict the soonest-expiring entry, then retry the insert
/// once (which now succeeds).
///
/// `max_entries` is set ABOVE the pool's fixed capacity so the proactive
/// `len >= max_entries` eviction (Step 1) never fires — the only thing that
/// can make room is the reactive Step 3 driven by the pool's capacity error.
#[cfg(feature = "slab")]
#[test]
fn fallible_pool_capacity_error_triggers_reactive_eviction() {
  // Fixed capacity 2; cap deliberately higher so proactive eviction is inert.
  let mut c: Cache<Instant, crate::pool::FixedPool<CacheEntry<Instant>, 2>> =
    Cache::with_max_entries(100);
  // Attach stats so the reactive-eviction counter bump is exercised too.
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  c.set_stats(std::sync::Arc::new(hick_trace::stats::Stats::default()));
  let now = Instant::now();
  let name = Name::try_from_str("host.local.").unwrap();

  // Entry A: soonest expiry (10s) — this is the reactive-eviction victim.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 1],
    Duration::from_secs(10),
    now,
    false,
  )
  .unwrap();
  // Entry B: later expiry (300s) — must survive.
  c.try_insert(
    name.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![10, 0, 0, 2],
    Duration::from_secs(300),
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 2, "pool is now at its fixed capacity of 2");

  // Entry C: a third distinct record. The pool is full, so the underlying
  // `insert` returns Err and reactive eviction kicks in: the soonest-expiring
  // entry (A) is evicted, then C is inserted on retry.
  let key = c
    .try_insert(
      name.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![10, 0, 0, 3],
      Duration::from_secs(300),
      now,
      false,
    )
    .unwrap();
  assert!(
    key.is_some(),
    "reactive eviction + retry must insert the new entry successfully"
  );
  assert_eq!(c.len(), 2, "cache must stay at the pool's fixed capacity");

  // A (the soonest-expiring victim) was evicted; B and C remain.
  let surviving: std::vec::Vec<std::vec::Vec<u8>> = c
    .entries
    .iter()
    .map(|(_, e)| e.rdata_slice().to_vec())
    .collect();
  assert!(
    !surviving.contains(&std::vec![10, 0, 0, 1]),
    "the soonest-expiring entry must be the reactive-eviction victim"
  );
  assert!(
    surviving.contains(&std::vec![10, 0, 0, 2]),
    "the later-expiring sibling must survive reactive eviction"
  );
  assert!(
    surviving.contains(&std::vec![10, 0, 0, 3]),
    "the newly inserted entry must be present after the retry"
  );
}

fn assert_index_invariants(idx: &CacheIndex) {
  let cap = idx.rrset_buckets.len();
  assert_eq!(idx.exact_buckets.len(), cap);
  if idx.nodes.is_empty() {
    assert!(idx.rrset_buckets.iter().all(|&head| head == NONE));
    assert!(idx.exact_buckets.iter().all(|&head| head == NONE));
    return;
  }
  assert!(cap.is_power_of_two());
  let mask = cap.wrapping_sub(1);

  // Verify RRset chain invariants.
  let mut visited = std::vec![false; idx.nodes.len()];
  let mut total = 0usize;
  for (bucket_idx, &head) in idx.rrset_buckets.iter().enumerate() {
    let mut cur = head;
    let mut prev = NONE;
    while cur != NONE {
      let pos = usize::try_from(cur).unwrap();
      let node = idx.nodes.get(pos).copied().expect("valid node index");
      let slot = visited.get_mut(pos).expect("in-bounds visited flag");
      assert!(!*slot, "cycle or duplicate rrset link at node {pos}");
      *slot = true;
      total += 1;
      assert_eq!(
        node.rrset_prev, prev,
        "broken rrset_prev link at node {pos} in bucket {bucket_idx}"
      );
      assert_eq!(
        CacheIndex::bucket_of(node.rrset_hash, mask),
        bucket_idx,
        "node {pos} linked into wrong rrset bucket"
      );
      prev = cur;
      cur = node.rrset_next;
    }
  }
  assert_eq!(
    total,
    idx.nodes.len(),
    "unreachable orphan node in rrset chain"
  );

  // Verify exact-record chain invariants.
  visited.fill(false);
  total = 0;
  for (bucket_idx, &head) in idx.exact_buckets.iter().enumerate() {
    let mut cur = head;
    let mut prev = NONE;
    while cur != NONE {
      let pos = usize::try_from(cur).unwrap();
      let node = idx.nodes.get(pos).copied().expect("valid node index");
      let slot = visited.get_mut(pos).expect("in-bounds visited flag");
      assert!(!*slot, "cycle or duplicate exact link at node {pos}");
      *slot = true;
      total += 1;
      assert_eq!(
        node.exact_prev, prev,
        "broken exact_prev link at node {pos} in bucket {bucket_idx}"
      );
      assert_eq!(
        CacheIndex::bucket_of(node.exact_hash, mask),
        bucket_idx,
        "node {pos} linked into wrong exact bucket"
      );
      prev = cur;
      cur = node.exact_next;
    }
  }
  assert_eq!(
    total,
    idx.nodes.len(),
    "unreachable orphan node in exact chain"
  );
}

// ── CacheIndex: forced collisions, duplicates, swap-remove, rehash ──────────

#[test]
fn cache_index_forced_collisions_duplicates_and_wraparound() {
  let mut idx = CacheIndex::new();
  // Empty fast paths must be harmless no-ops.
  assert!(!idx.remove(42, 420, 0));
  assert_eq!(idx.find_rrset(42, |_| true), None);
  assert_eq!(idx.find_exact(420, |_| true), None);

  let exact_for = |h: u64, k: usize| hash_exact(h, &k.to_be_bytes());

  // Use a reference list of `(rrset_hash, exact_hash, key)` triples so we can
  // verify exact parity and dual doubly-linked arena invariants after every mutation.
  let mut model: std::vec::Vec<(u64, u64, usize)> = std::vec::Vec::new();
  let check_parity = |idx: &CacheIndex, model: &[(u64, u64, usize)]| {
    assert_eq!(idx.len(), model.len());
    assert_index_invariants(idx);
    let mut distinct_hashes: std::vec::Vec<u64> = model.iter().map(|&(h, _, _)| h).collect();
    distinct_hashes.sort_unstable();
    distinct_hashes.dedup();
    // Also probe an absent hash landing in a populated bucket.
    distinct_hashes.push(0xdead_beef_0000_000f);
    for h in distinct_hashes {
      let mut got = std::vec::Vec::new();
      idx.for_each_rrset(h, |k| got.push(k));
      got.sort_unstable();
      let mut want: std::vec::Vec<usize> = model
        .iter()
        .filter(|&&(mh, _, _)| mh == h)
        .map(|&(_, _, mk)| mk)
        .collect();
      want.sort_unstable();
      assert_eq!(got, want, "bucket parity mismatch for hash {h:#x}");
      for &k in &want {
        assert_eq!(
          idx.find_rrset(h, |cand| cand == k),
          Some(k),
          "lost rrset key {k} for hash {h:#x}"
        );
      }
    }
    for &(_, eh, k) in model {
      assert_eq!(
        idx.find_exact(eh, |cand| cand == k),
        Some(k),
        "lost exact key {k} for exact hash {eh:#x}"
      );
    }
  };

  let pairs: [(u64, usize); 11] = [
    (15, 100),      // bucket 15
    (15, 101),      // duplicate rrset hash 15 (multi-record RRset)
    (15, 102),      // third record at rrset hash 15
    (15 + 16, 200), // distinct rrset hash, same bucket 15
    (15 + 32, 201), // distinct rrset hash, same bucket 15
    (0, 300),       // bucket 0
    (0, 301),       // duplicate rrset hash 0
    (14, 400),      // bucket 14
    (14 + 16, 401), // bucket 14 collision
    (1, 500),       // bucket 1
    (2, 600),       // bucket 2
  ];
  for &(h, k) in &pairs {
    let eh = exact_for(h, k);
    idx.insert(h, eh, k);
    model.push((h, eh, k));
    check_parity(&idx, &model);
  }
  assert_eq!(idx.rrset_buckets.len(), MIN_INDEX_CAP);
  assert_eq!(idx.exact_buckets.len(), MIN_INDEX_CAP);

  // Removing a missing key from an occupied bucket must return false and leave
  // every live entry intact.
  assert!(!idx.remove(15, exact_for(15, 9999), 9999));
  check_parity(&idx, &model);

  // Delete entries from the front, middle, tail, and adjacent swap-remove
  // positions in adversarial order.
  let delete_order = [
    (15, 100),
    (14, 400),
    (0, 300),
    (15 + 16, 200),
    (15, 102),
    (1, 500),
  ];
  for (h, k) in delete_order {
    let eh = exact_for(h, k);
    assert!(idx.remove(h, eh, k));
    model.retain(|&(mh, meh, mk)| !(mh == h && meh == eh && mk == k));
    check_parity(&idx, &model);
  }

  // Trigger a rehash (grow past 75% load of 16 -> 32 -> 64) with mixed
  // colliding and duplicate hashes, then clear and reinsert while verifying
  // both bucket tables and node arena retain capacity across clear.
  for i in 0usize..30 {
    let h = ((i % 7) as u64) | (((i / 7) as u64) << 8);
    let k = 1000 + i;
    let eh = exact_for(h, k);
    idx.insert(h, eh, k);
    model.push((h, eh, k));
  }
  check_parity(&idx, &model);
  let cap_after_grow = idx.rrset_buckets.len();
  let nodes_cap_after_grow = idx.nodes.capacity();
  assert!(cap_after_grow >= 64);

  idx.clear();
  model.clear();
  assert_eq!(idx.len(), 0);
  assert_eq!(
    idx.rrset_buckets.len(),
    cap_after_grow,
    "clear must retain rrset bucket capacity across sweeps"
  );
  assert_eq!(
    idx.exact_buckets.len(),
    cap_after_grow,
    "clear must retain exact bucket capacity across sweeps"
  );
  assert_eq!(
    idx.nodes.capacity(),
    nodes_cap_after_grow,
    "clear must retain node arena capacity across sweeps"
  );
  check_parity(&idx, &model);

  for &(h, k) in &pairs {
    let eh = exact_for(h, k);
    idx.insert(h, eh, k);
    model.push((h, eh, k));
  }
  check_parity(&idx, &model);
  assert_eq!(
    idx.rrset_buckets.len(),
    cap_after_grow,
    "reinsert within warmed capacity must not reallocate rrset buckets"
  );
  assert_eq!(
    idx.exact_buckets.len(),
    cap_after_grow,
    "reinsert within warmed capacity must not reallocate exact buckets"
  );
  assert_eq!(
    idx.nodes.capacity(),
    nodes_cap_after_grow,
    "reinsert within warmed capacity must not reallocate nodes"
  );
}

#[test]
fn cache_index_parity_across_rrsets_flush_goodbye_evict_and_sweep() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(24);
  let base = Instant::now();

  let assert_linear_parity = |c: &Cache<Instant, slab::Slab<CacheEntry<Instant>>>| {
    let mut keys: std::vec::Vec<(Name, ResourceType, ResourceClass)> = c
      .entries
      .iter()
      .map(|(_, e)| (e.name().clone(), e.rtype(), e.rclass()))
      .collect();
    keys.push((
      Name::try_from_str("absent.local.").unwrap(),
      ResourceType::A,
      ResourceClass::In,
    ));
    for (name, rt, rc) in keys {
      let linear_count = c
        .entries
        .iter()
        .filter(|(_, e)| e.name() == &name && e.rtype() == rt && e.rclass() == rc)
        .count();
      assert_eq!(c.count_matching(&name, rt, rc), linear_count);
      assert_eq!(c.contains(&name, rt, rc), linear_count > 0);
    }
    let linear_min = c.entries.iter().map(|(_, e)| e.expires_at()).min();
    assert_eq!(c.next_expiration(), linear_min);
  };

  // Multi-record RRsets sharing `(name, rtype, rclass)` + multiple classes/types.
  for host_i in 0u8..6 {
    let host = std::format!("h{host_i}.local.");
    for addr_i in 0u8..3 {
      let ttl = Duration::from_secs(10 + u64::from(host_i) * 10 + u64::from(addr_i) * 5);
      c.try_insert_ref(
        &host,
        ResourceType::A,
        ResourceClass::In,
        &[192, 0, 2, host_i * 10 + addr_i],
        ttl,
        base,
        false,
      )
      .unwrap();
    }
  }
  assert_eq!(c.len(), 18);
  assert_linear_parity(&c);

  // Dedup refresh raising the soonest expiry (marks min_expiry dirty -> exact recompute).
  c.try_insert_ref(
    "h0.local.",
    ResourceType::A,
    ResourceClass::In,
    &[192, 0, 2, 0],
    Duration::from_secs(500),
    base,
    false,
  )
  .unwrap();
  assert_linear_parity(&c);

  // Dedup refresh lowering an expiry below the current minimum.
  c.try_insert_ref(
    "h5.local.",
    ResourceType::A,
    ResourceClass::In,
    &[192, 0, 2, 50],
    Duration::from_secs(3),
    base,
    false,
  )
  .unwrap();
  assert_linear_parity(&c);

  // Sweep BEFORE min_expiry must be an O(1) no-op.
  assert_eq!(c.sweep_expired(base + Duration::from_secs(1)), 0);
  assert_linear_parity(&c);

  // TTL=0 goodbye shortens a long entry to `t1 + 1s`.
  let t1 = base + Duration::from_secs(2);
  c.try_insert_ref(
    "h0.local.",
    ResourceType::A,
    ResourceClass::In,
    &[192, 0, 2, 0],
    Duration::ZERO,
    t1,
    false,
  )
  .unwrap();
  assert_linear_parity(&c);

  // Cache-flush after grace window clamps older siblings of `h1.local.`.
  c.try_insert_ref(
    "h1.local.",
    ResourceType::A,
    ResourceClass::In,
    &[192, 0, 2, 99],
    Duration::from_secs(120),
    t1,
    true,
  )
  .unwrap();
  assert_linear_parity(&c);

  // Insert past max_entries=24 to trigger proactive eviction + index removal.
  for extra in 0u8..10 {
    let host = std::format!("extra{extra}.local.");
    c.try_insert_ref(
      &host,
      ResourceType::Txt,
      ResourceClass::In,
      &[1, extra],
      Duration::from_secs(60),
      t1,
      false,
    )
    .unwrap();
    assert_linear_parity(&c);
  }
  assert_eq!(c.len(), 24);

  // Partial sweep (removes clamped + short entries), then full sweep to empty.
  let swept_partial = c.sweep_expired(base + Duration::from_secs(25));
  assert!(swept_partial > 0);
  assert_linear_parity(&c);

  let swept_rest = c.sweep_expired(base + Duration::from_secs(1000));
  assert!(swept_rest > 0);
  assert!(c.is_empty());
  assert_eq!(c.next_expiration(), None);
  assert_eq!(c.sweep_expired(base + Duration::from_secs(2000)), 0);
  assert_linear_parity(&c);

  // Reinsert after sweeping to empty works cleanly with the retained index.
  c.try_insert_ref(
    "reborn.local.",
    ResourceType::A,
    ResourceClass::In,
    &[10, 0, 0, 1],
    Duration::from_secs(30),
    base,
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 1);
  assert_linear_parity(&c);
}

#[test]
fn cache_try_insert_ignores_opt_without_evicting() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(1);
  let now = Instant::now();
  let host = Name::try_from_str("keep.local.").unwrap();
  let root = Name::try_from_str(".").unwrap();

  c.try_insert(
    host.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![192, 0, 2, 1],
    Duration::from_secs(120),
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 1);

  for opt_type in [ResourceType::Opt, ResourceType::Unknown(41)] {
    let res = c
      .try_insert(
        root.clone(),
        opt_type,
        ResourceClass::from_u16(1232),
        std::vec![],
        Duration::from_secs(32_768),
        now,
        false,
      )
      .unwrap();
    assert!(res.is_none(), "OPT pseudo-RR must never be cached");
  }
  assert_eq!(
    c.len(),
    1,
    "existing cache entry must not be evicted by OPT"
  );
  assert!(c.contains(&host, ResourceType::A, ResourceClass::In));
}

#[test]
fn sweep_expired_removes_in_forward_pool_order_preserving_eviction_tiebreak() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(2);
  let t0 = Instant::now();

  let a = Name::try_from_str("a.local.").unwrap();
  let b = Name::try_from_str("b.local.").unwrap();
  let x = Name::try_from_str("x.local.").unwrap();
  let y = Name::try_from_str("y.local.").unwrap();
  let z = Name::try_from_str("z.local.").unwrap();

  let ka = c
    .try_insert(
      a,
      ResourceType::A,
      ResourceClass::In,
      std::vec![1],
      Duration::from_secs(1),
      t0,
      false,
    )
    .unwrap()
    .unwrap();
  let kb = c
    .try_insert(
      b,
      ResourceType::A,
      ResourceClass::In,
      std::vec![2],
      Duration::from_secs(1),
      t0,
      false,
    )
    .unwrap()
    .unwrap();
  assert_eq!((ka, kb), (0, 1));

  // Forward removal removes key 0 then key 1, so slab's LIFO free-list hands
  // out key 1 then key 0 on the next two inserts (matching pre-index order).
  let t1 = t0 + Duration::from_secs(2);
  assert_eq!(c.sweep_expired(t1), 2);

  let kx = c
    .try_insert(
      x.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![3],
      Duration::from_secs(30),
      t1,
      false,
    )
    .unwrap()
    .unwrap();
  let ky = c
    .try_insert(
      y.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![4],
      Duration::from_secs(30),
      t1,
      false,
    )
    .unwrap()
    .unwrap();
  assert_eq!((kx, ky), (1, 0));

  // Equal deadlines tie-break by lowest pool iteration key (key 0 = y.local.).
  c.try_insert(
    z.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![5],
    Duration::from_secs(30),
    t1,
    false,
  )
  .unwrap();
  assert!(c.contains(&x, ResourceType::A, ResourceClass::In));
  assert!(!c.contains(&y, ResourceType::A, ResourceClass::In));
  assert!(c.contains(&z, ResourceType::A, ResourceClass::In));
}

#[test]
fn bounded_insert_retries_reactively_when_insert_fails_despite_vacant_key() {
  #[derive(Debug)]
  struct GrowLimitReached;

  impl core::fmt::Display for GrowLimitReached {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      f.write_str("grow limit reached")
    }
  }

  impl core::error::Error for GrowLimitReached {}

  struct GrowFailPool<T> {
    inner: slab::Slab<T>,
  }

  impl<T> Pool<T> for GrowFailPool<T> {
    type Error = GrowLimitReached;
    type Iter<'a>
      = slab::Iter<'a, T>
    where
      Self: 'a,
      T: 'a;
    type IterMut<'a>
      = slab::IterMut<'a, T>
    where
      Self: 'a,
      T: 'a;

    fn new() -> Self {
      Self {
        inner: slab::Slab::new(),
      }
    }

    fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
      Ok(Self {
        inner: slab::Slab::with_capacity(capacity),
      })
    }

    fn vacant_key(&self) -> Result<usize, Self::Error> {
      // Simulates a growable fallible pool that predicts a vacant slot yet can
      // still fail inside `insert` when memory/capacity is exhausted.
      Ok(self.inner.vacant_key())
    }

    fn is_empty(&self) -> bool {
      self.inner.is_empty()
    }

    fn len(&self) -> usize {
      self.inner.len()
    }

    fn get(&self, key: usize) -> Option<&T> {
      self.inner.get(key)
    }

    fn get_mut(&mut self, key: usize) -> Option<&mut T> {
      self.inner.get_mut(key)
    }

    fn insert(&mut self, value: T) -> Result<usize, Self::Error> {
      if self.inner.len() >= 2 {
        return Err(GrowLimitReached);
      }
      Ok(self.inner.insert(value))
    }

    fn try_remove(&mut self, key: usize) -> Option<T> {
      self.inner.try_remove(key)
    }

    fn iter(&self) -> Self::Iter<'_> {
      self.inner.iter()
    }

    fn iter_mut(&mut self) -> Self::IterMut<'_> {
      self.inner.iter_mut()
    }
  }

  let mut c: Cache<Instant, GrowFailPool<CacheEntry<Instant>>> = Cache::with_max_entries(10);
  let now = Instant::now();
  let early = Name::try_from_str("early.local.").unwrap();
  let late = Name::try_from_str("late.local.").unwrap();
  let fresh = Name::try_from_str("fresh.local.").unwrap();
  let fresh2 = Name::try_from_str("fresh2.local.").unwrap();

  c.try_insert(
    early.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![1],
    Duration::from_secs(10),
    now,
    false,
  )
  .unwrap();
  c.try_insert(
    late.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![2],
    Duration::from_secs(60),
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 2);

  // `try_insert`: pool fails at len==2 even though `vacant_key()` succeeded;
  // reactive eviction must drop `early.local.` and retry once.
  assert!(
    c.try_insert(
      fresh.clone(),
      ResourceType::A,
      ResourceClass::In,
      std::vec![3],
      Duration::from_secs(30),
      now,
      false,
    )
    .unwrap()
    .is_some()
  );
  assert_eq!(c.len(), 2);
  assert!(!c.contains(&early, ResourceType::A, ResourceClass::In));
  assert!(c.contains(&late, ResourceType::A, ResourceClass::In));
  assert!(c.contains(&fresh, ResourceType::A, ResourceClass::In));

  // `try_insert_ref`: same reactive eviction + retry path must drop `fresh.local.`.
  assert!(
    c.try_insert_ref(
      "fresh2.local.",
      ResourceType::A,
      ResourceClass::In,
      &[4],
      Duration::from_secs(45),
      now,
      false,
    )
    .unwrap()
    .is_some()
  );
  assert_eq!(c.len(), 2);
  assert!(!c.contains(&fresh, ResourceType::A, ResourceClass::In));
  assert!(c.contains(&late, ResourceType::A, ResourceClass::In));
  assert!(c.contains(&fresh2, ResourceType::A, ResourceClass::In));
}

#[test]
fn cache_index_retain_handles_wrap_around_and_shared_rrset_partial_sweeps() {
  let check_parity = |idx: &CacheIndex, model: &[(u64, u64, usize)]| {
    assert_eq!(idx.len(), model.len());
    assert_index_invariants(idx);
    for h in [0u64, 1, 2, 14, 15, 14 + 16, 15 + 16, 15 + 32] {
      let mut got = std::vec::Vec::new();
      idx.for_each_rrset(h, |k| got.push(k));
      got.sort_unstable();
      let mut want: std::vec::Vec<usize> = model
        .iter()
        .filter_map(|&(mh, _, mk)| (mh == h).then_some(mk))
        .collect();
      want.sort_unstable();
      assert_eq!(got, want, "retain mismatch for hash {h:#x}");
    }
    for &(_, eh, k) in model {
      assert_eq!(idx.find_exact(eh, |cand| cand == k), Some(k));
    }
  };

  let pairs: [(u64, usize); 11] = [
    (15, 100),
    (15, 101),
    (15, 102),
    (15 + 16, 200),
    (15 + 32, 201),
    (0, 300),
    (0, 301),
    (14, 400),
    (14 + 16, 401),
    (1, 500),
    (2, 600),
  ];
  for mask in [0u16, 0x0001, 0x0555, 0x02AA, 0x0401, 0x07FF] {
    let mut idx = CacheIndex::new();
    let mut model = std::vec::Vec::new();
    for &(h, k) in &pairs {
      let eh = hash_exact(h, &k.to_be_bytes());
      idx.insert(h, eh, k);
      model.push((h, eh, k));
    }
    let keep_set: std::vec::Vec<usize> = pairs
      .iter()
      .enumerate()
      .filter_map(|(i, &(_, k))| ((mask >> i) & 1 == 1).then_some(k))
      .collect();
    idx.retain(|k| keep_set.contains(&k));
    model.retain(|&(_, _, k)| keep_set.contains(&k));
    check_parity(&idx, &model);
  }

  // Exercise every adjacent swap-remove ordering when nodes share BOTH the same
  // rrset bucket AND the same exact bucket (forcing tail/target adjacency in
  // both doubly-linked chains simultaneously).
  for remove_order in [
    [0usize, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
  ] {
    let mut idx = CacheIndex::new();
    let mut model = std::vec::Vec::new();
    for k in 0usize..3 {
      idx.insert(77, 88, k);
      model.push((77u64, 88u64, k));
      assert_index_invariants(&idx);
    }
    for k in remove_order {
      assert!(idx.remove(77, 88, k));
      model.retain(|&(_, _, mk)| mk != k);
      assert_eq!(idx.len(), model.len());
      assert_index_invariants(&idx);
      let mut got = std::vec::Vec::new();
      idx.for_each_rrset(77, |x| got.push(x));
      got.sort_unstable();
      let mut want: std::vec::Vec<usize> = model.iter().map(|&(_, _, mk)| mk).collect();
      want.sort_unstable();
      assert_eq!(got, want);
    }
  }

  // 1024 same-owner IN PTR records sharing one RRset hash: exact dedup lookups
  // stay O(1) per insert (bounded total predicate checks, not quadratic), and
  // partial sweeps of 512 and 511 entries stay O(cap + len).
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::with_max_entries(1024);
  let base = Instant::now();
  let owner = Name::try_from_str("_http._tcp.local.").unwrap();
  let rrset_h = hash_rrset(owner.as_str(), ResourceType::Ptr, ResourceClass::In);
  let mut exact_checks = 0usize;
  for i in 0u16..1024 {
    let ttl = if i < 512 {
      Duration::from_secs(10)
    } else if i < 1023 {
      Duration::from_secs(20)
    } else {
      Duration::from_secs(60)
    };
    let rdata = i.to_be_bytes();
    let eh = hash_exact(rrset_h, &rdata);
    assert_eq!(
      c.index.find_exact(eh, |_| {
        exact_checks += 1;
        false
      }),
      None
    );
    c.try_insert_ref(
      owner.as_str(),
      ResourceType::Ptr,
      ResourceClass::In,
      &rdata,
      ttl,
      base,
      false,
    )
    .unwrap();
  }
  // Exact-identity hashing must avoid scanning the 1024-member RRset chain.
  assert!(
    exact_checks < 64,
    "expected near-zero exact hash collisions across 1024 distinct PTRs, saw {exact_checks}"
  );
  assert_eq!(c.len(), 1024);
  assert_eq!(c.index.len(), 1024);
  assert_index_invariants(&c.index);
  assert_eq!(
    c.count_matching(&owner, ResourceType::Ptr, ResourceClass::In),
    1024
  );

  assert_eq!(c.sweep_expired(base + Duration::from_secs(15)), 512);
  assert_eq!(c.len(), 512);
  assert_eq!(c.index.len(), 512);
  assert_index_invariants(&c.index);
  assert_eq!(
    c.count_matching(&owner, ResourceType::Ptr, ResourceClass::In),
    512
  );

  assert_eq!(c.sweep_expired(base + Duration::from_secs(25)), 511);
  assert_eq!(c.len(), 1);
  assert_eq!(c.index.len(), 1);
  assert_index_invariants(&c.index);
  assert_eq!(
    c.count_matching(&owner, ResourceType::Ptr, ResourceClass::In),
    1
  );

  // The sole surviving record (1023) still deduplicates in place.
  let survivor_rdata = 1023u16.to_be_bytes();
  c.try_insert_ref(
    owner.as_str(),
    ResourceType::Ptr,
    ResourceClass::In,
    &survivor_rdata,
    Duration::from_secs(60),
    base + Duration::from_secs(25),
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 1);
  assert_eq!(c.index.len(), 1);
  assert_index_invariants(&c.index);

  assert_eq!(c.sweep_expired(base + Duration::from_secs(100)), 1);
  assert!(c.is_empty());
  assert_eq!(c.index.len(), 0);
  assert_index_invariants(&c.index);

  // Two disjoint 512-record shared-hash PTR RRsets: expiring the last 8 records
  // of the second RRset compacts cleanly with all surviving entries intact.
  let smb = Name::try_from_str("_smb._tcp.local.").unwrap();
  let ipp = Name::try_from_str("_ipp._tcp.local.").unwrap();
  for i in 0u16..512 {
    let rdata = i.to_be_bytes();
    c.try_insert_ref(
      smb.as_str(),
      ResourceType::Ptr,
      ResourceClass::In,
      &rdata,
      Duration::from_secs(120),
      base,
      false,
    )
    .unwrap();
  }
  for i in 0u16..512 {
    let ttl = if i >= 504 {
      Duration::from_secs(5)
    } else {
      Duration::from_secs(120)
    };
    let rdata = i.to_be_bytes();
    c.try_insert_ref(
      ipp.as_str(),
      ResourceType::Ptr,
      ResourceClass::In,
      &rdata,
      ttl,
      base,
      false,
    )
    .unwrap();
  }
  assert_eq!(c.len(), 1024);
  assert_eq!(c.sweep_expired(base + Duration::from_secs(10)), 8);
  assert_eq!(c.len(), 1016);
  assert_eq!(c.index.len(), 1016);
  assert_index_invariants(&c.index);
  assert_eq!(
    c.count_matching(&smb, ResourceType::Ptr, ResourceClass::In),
    512
  );
  assert_eq!(
    c.count_matching(&ipp, ResourceType::Ptr, ResourceClass::In),
    504
  );
}

#[test]
fn bounded_insert_array_pool_evicts_before_materializing_and_skips_zero_cap() {
  struct CountingArrayPool<T, const N: usize> {
    inner: crate::ArrayPool<T, N>,
    insert_calls: usize,
  }

  impl<T, const N: usize> Pool<T> for CountingArrayPool<T, N> {
    type Error = crate::ArrayPoolFull;
    type Iter<'a>
      = crate::pool::ArrayPoolIter<'a, T>
    where
      Self: 'a,
      T: 'a;
    type IterMut<'a>
      = crate::pool::ArrayPoolIterMut<'a, T>
    where
      Self: 'a,
      T: 'a;

    fn new() -> Self {
      Self {
        inner: crate::ArrayPool::new(),
        insert_calls: 0,
      }
    }

    fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
      Ok(Self {
        inner: crate::ArrayPool::with_capacity(capacity)?,
        insert_calls: 0,
      })
    }

    fn vacant_key(&self) -> Result<usize, Self::Error> {
      self.inner.vacant_key()
    }

    fn is_empty(&self) -> bool {
      self.inner.is_empty()
    }

    fn len(&self) -> usize {
      self.inner.len()
    }

    fn get(&self, key: usize) -> Option<&T> {
      self.inner.get(key)
    }

    fn get_mut(&mut self, key: usize) -> Option<&mut T> {
      self.inner.get_mut(key)
    }

    fn insert(&mut self, value: T) -> Result<usize, Self::Error> {
      self.insert_calls = self.insert_calls.saturating_add(1);
      self.inner.insert(value)
    }

    fn try_remove(&mut self, key: usize) -> Option<T> {
      self.inner.try_remove(key)
    }

    fn iter(&self) -> Self::Iter<'_> {
      self.inner.iter()
    }

    fn iter_mut(&mut self) -> Self::IterMut<'_> {
      self.inner.iter_mut()
    }
  }

  let now = Instant::now();

  // Zero-capacity ArrayPool: must reject without calling `insert` / materializing.
  let mut zero: Cache<Instant, CountingArrayPool<CacheEntry<Instant>, 0>> = Cache::new();
  assert!(
    zero
      .try_insert_ref(
        "zero.local.",
        ResourceType::A,
        ResourceClass::In,
        &[192, 0, 2, 1],
        Duration::from_secs(30),
        now,
        false,
      )
      .is_err()
  );
  assert_eq!(zero.entries.insert_calls, 0);
  assert!(zero.is_empty());

  // Small fixed ArrayPool (N=2 < DEFAULT_MAX_ENTRIES=1024): replacing when full
  // evicts via vacant_key pre-check so each fresh record calls `insert` once.
  let mut small: Cache<Instant, CountingArrayPool<CacheEntry<Instant>, 2>> = Cache::new();
  small
    .try_insert_ref(
      "a.local.",
      ResourceType::A,
      ResourceClass::In,
      &[192, 0, 2, 1],
      Duration::from_secs(10),
      now,
      false,
    )
    .unwrap();
  small
    .try_insert_ref(
      "b.local.",
      ResourceType::A,
      ResourceClass::In,
      &[192, 0, 2, 2],
      Duration::from_secs(60),
      now,
      false,
    )
    .unwrap();
  assert_eq!(small.entries.insert_calls, 2);

  small
    .try_insert_ref(
      "c.local.",
      ResourceType::A,
      ResourceClass::In,
      &[192, 0, 2, 3],
      Duration::from_secs(30),
      now,
      false,
    )
    .unwrap();
  assert_eq!(
    small.entries.insert_calls, 3,
    "full ArrayPool must evict before materializing so insert runs once, not twice"
  );
  assert_eq!(small.len(), 2);
  assert!(!small.contains(
    &Name::try_from_str("a.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
  assert!(small.contains(
    &Name::try_from_str("b.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
  assert!(small.contains(
    &Name::try_from_str("c.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
}

#[test]
fn bounded_insert_retries_transient_failure_after_proactive_eviction_empties_pool() {
  #[derive(Debug)]
  struct TransientErr;

  impl core::fmt::Display for TransientErr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      f.write_str("transient insert error")
    }
  }

  impl core::error::Error for TransientErr {}

  struct TransientFailPool<T> {
    inner: slab::Slab<T>,
    fail_next: bool,
  }

  impl<T> Pool<T> for TransientFailPool<T> {
    type Error = TransientErr;
    type Iter<'a>
      = slab::Iter<'a, T>
    where
      Self: 'a,
      T: 'a;
    type IterMut<'a>
      = slab::IterMut<'a, T>
    where
      Self: 'a,
      T: 'a;

    fn new() -> Self {
      Self {
        inner: slab::Slab::new(),
        fail_next: false,
      }
    }

    fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
      Ok(Self {
        inner: slab::Slab::with_capacity(capacity),
        fail_next: false,
      })
    }

    fn vacant_key(&self) -> Result<usize, Self::Error> {
      Ok(self.inner.vacant_key())
    }

    fn is_empty(&self) -> bool {
      self.inner.is_empty()
    }

    fn len(&self) -> usize {
      self.inner.len()
    }

    fn get(&self, key: usize) -> Option<&T> {
      self.inner.get(key)
    }

    fn get_mut(&mut self, key: usize) -> Option<&mut T> {
      self.inner.get_mut(key)
    }

    fn insert(&mut self, value: T) -> Result<usize, Self::Error> {
      if self.fail_next {
        self.fail_next = false;
        return Err(TransientErr);
      }
      Ok(self.inner.insert(value))
    }

    fn try_remove(&mut self, key: usize) -> Option<T> {
      self.inner.try_remove(key)
    }

    fn iter(&self) -> Self::Iter<'_> {
      self.inner.iter()
    }

    fn iter_mut(&mut self) -> Self::IterMut<'_> {
      self.inner.iter_mut()
    }
  }

  let now = Instant::now();
  let mut c: Cache<Instant, TransientFailPool<CacheEntry<Instant>>> = Cache::with_max_entries(1);

  // Fresh empty growable pool transiently failing once must retry and succeed.
  c.entries.fail_next = true;
  assert!(
    c.try_insert_ref(
      "first.local.",
      ResourceType::A,
      ResourceClass::In,
      &[192, 0, 2, 1],
      Duration::from_secs(30),
      now,
      false,
    )
    .unwrap()
    .is_some()
  );
  assert_eq!(c.len(), 1);

  // Proactive eviction empties the 1-entry pool; a transient insert failure
  // must skip eviction (already empty) yet still retry once and succeed.
  c.entries.fail_next = true;
  assert!(
    c.try_insert_ref(
      "second.local.",
      ResourceType::A,
      ResourceClass::In,
      &[192, 0, 2, 2],
      Duration::from_secs(60),
      now,
      false,
    )
    .unwrap()
    .is_some()
  );
  assert_eq!(c.len(), 1);
  assert!(!c.contains(
    &Name::try_from_str("first.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
  assert!(c.contains(
    &Name::try_from_str("second.local.").unwrap(),
    ResourceType::A,
    ResourceClass::In
  ));
}

#[test]
fn zero_capacity_cache_try_insert_skips_rdata_conversion() {
  struct NeverConvertRdata;

  #[allow(clippy::from_over_into)]
  impl Into<RdataBuf> for NeverConvertRdata {
    fn into(self) -> RdataBuf {
      panic!("rdata.into() must not be called when cache insert cannot store");
    }
  }

  let now = Instant::now();
  let host = Name::try_from_str("zero-cap.local.").unwrap();
  let root = Name::try_from_str(".").unwrap();

  let mut zero_pool: Cache<Instant, crate::ArrayPool<CacheEntry<Instant>, 0>> = Cache::new();
  // Positive TTL cacheable record propagates ArrayPoolFull without converting rdata.
  assert_eq!(
    zero_pool.try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      NeverConvertRdata,
      Duration::from_secs(120),
      now,
      false,
    ),
    Err(crate::ArrayPoolFull)
  );
  // TTL=0 goodbye on empty zero-capacity pool preserves Ok(None) without converting rdata.
  assert_eq!(
    zero_pool.try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      NeverConvertRdata,
      Duration::ZERO,
      now,
      false,
    ),
    Ok(None)
  );
  // OPT pseudo-RR preserves Ok(None) without converting rdata.
  assert_eq!(
    zero_pool.try_insert(
      root,
      ResourceType::Opt,
      ResourceClass::from_u16(1232),
      NeverConvertRdata,
      Duration::from_secs(120),
      now,
      false,
    ),
    Ok(None)
  );

  // Logical cap 0 preserves Ok(None) without converting rdata.
  let mut logical_zero: Cache<Instant, crate::ArrayPool<CacheEntry<Instant>, 0>> =
    Cache::with_max_entries(0);
  assert_eq!(
    logical_zero.try_insert(
      host.clone(),
      ResourceType::A,
      ResourceClass::In,
      NeverConvertRdata,
      Duration::from_secs(120),
      now,
      false,
    ),
    Ok(None)
  );

  // Empty non-zero pool with TTL=0 goodbye also skips rdata conversion.
  let mut empty_slab: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  assert_eq!(
    empty_slab.try_insert(
      host,
      ResourceType::A,
      ResourceClass::In,
      NeverConvertRdata,
      Duration::ZERO,
      now,
      false,
    ),
    Ok(None)
  );
}

/// Regression for #101: caller-supplied `Name`s with or without the optional
/// trailing root dot (or differing ASCII case) must resolve identically across
/// every `Cache` API (`contains`, `count_matching`, `try_insert` dedup,
/// TTL=0 goodbye, cache-flush clamp, and wire-decoded `from_wire_labels`).
#[test]
fn cache_apis_treat_trailing_dot_and_bare_names_identically() {
  let mut c: Cache<Instant, slab::Slab<CacheEntry<Instant>>> = Cache::new();
  let now = Instant::now();
  let ttl = Duration::from_secs(120);

  let dotted = Name::try_from_str("printer.local.").unwrap();
  let bare = Name::try_from_str("printer.local").unwrap();
  let mixed = Name::try_from_str("PRINTER.LOCAL").unwrap();
  let from_wire = Name::from_wire_labels::<core::convert::Infallible, _>([
    Ok(b"Printer".as_slice()),
    Ok(b"local".as_slice()),
  ])
  .unwrap();

  // Insert via wire-decoded name (the path `Endpoint::handle` takes).
  c.try_insert(
    from_wire.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![192, 168, 1, 10],
    ttl,
    now,
    false,
  )
  .unwrap();

  // All spellings hit `contains` and `count_matching`.
  for q in [&dotted, &bare, &mixed, &from_wire] {
    assert!(
      c.contains(q, ResourceType::A, ResourceClass::In),
      "cache must contain entry for spelling {q:?}"
    );
    assert_eq!(c.count_matching(q, ResourceType::A, ResourceClass::In), 1);
  }

  // Inserting the same record via bare spelling deduplicates in place.
  c.try_insert(
    bare.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![192, 168, 1, 10],
    ttl,
    now,
    false,
  )
  .unwrap();
  assert_eq!(c.len(), 1);
  assert_eq!(
    c.count_matching(&dotted, ResourceType::A, ResourceClass::In),
    1
  );

  // Cache-flush via mixed-case bare spelling clamps the existing sibling after grace.
  let after_grace = now.checked_add(Duration::from_secs(2)).unwrap();
  c.try_insert(
    mixed.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![192, 168, 1, 20],
    ttl,
    after_grace,
    true,
  )
  .unwrap();
  c.sweep_expired(after_grace.checked_add(Duration::from_secs(2)).unwrap());
  assert_eq!(
    c.count_matching(&bare, ResourceType::A, ResourceClass::In),
    1
  );

  // TTL=0 goodbye via bare spelling clamps the surviving record to 1s.
  let t_gb = after_grace.checked_add(Duration::from_secs(3)).unwrap();
  c.try_insert(
    bare.clone(),
    ResourceType::A,
    ResourceClass::In,
    std::vec![192, 168, 1, 20],
    Duration::ZERO,
    t_gb,
    false,
  )
  .unwrap();
  c.sweep_expired(t_gb.checked_add(Duration::from_secs(2)).unwrap());
  assert!(!c.contains(&dotted, ResourceType::A, ResourceClass::In));
  assert!(!c.contains(&bare, ResourceType::A, ResourceClass::In));
}
