//! Passive record cache observed from incoming traffic.

use core::time::Duration;

use crate::{
  Instant, Name, Pool,
  backend::RdataBuf,
  trace::*,
  wire::{MdnsClass, ResourceClass, ResourceType},
};

/// One cached resource record.

#[derive(Debug, Clone)]
pub struct CacheEntry<I: Instant> {
  name: Name,
  rtype: ResourceType,
  /// cache key includes ResourceClass so a non-IN-class record
  /// cannot dedupe with, evict, or count as an IN-class record.  Without
  /// this, a malformed or hostile response with the same `(name, rtype)`
  /// but class != IN could corrupt the cache across protocol identity
  /// boundaries.
  rclass: ResourceClass,
  rdata: RdataBuf,
  expires_at: I,
  /// When this record was last received / refreshed.  used to
  /// implement the RFC 6762 §10.2 "1-second grace" on cache-flush —
  /// an incoming cache-flush only affects siblings whose
  /// `now - received_at >= 1 second`, so a multi-address RRSet
  /// announced across two back-to-back packets is not collapsed.
  received_at: I,
}

impl<I: Instant> CacheEntry<I> {
  /// Build a new cache entry.  `received_at` is the wall instant at
  /// which this record arrived; `expires_at` is the TTL-derived
  /// future deadline.
  pub(crate) fn new(
    name: Name,
    rtype: ResourceType,
    rclass: ResourceClass,
    rdata: RdataBuf,
    expires_at: I,
    received_at: I,
  ) -> Self {
    Self {
      name,
      rtype,
      rclass,
      rdata,
      expires_at,
      received_at,
    }
  }

  /// The record's name.
  #[inline]
  pub fn name(&self) -> &Name {
    &self.name
  }

  /// The record's type.
  #[inline]
  pub const fn rtype(&self) -> ResourceType {
    self.rtype
  }

  /// The record's class.
  #[inline]
  pub const fn rclass(&self) -> ResourceClass {
    self.rclass
  }

  /// The record's raw rdata bytes.
  #[inline]
  pub fn rdata_slice(&self) -> &[u8] {
    self.rdata.as_ref()
  }

  /// Absolute expiration deadline.
  #[inline]
  pub fn expires_at(&self) -> I {
    self.expires_at
  }

  /// Wall instant at which this record was last received / refreshed.
  #[inline]
  pub fn received_at(&self) -> I {
    self.received_at
  }
}

/// Default maximum number of cache entries before eviction kicks in.
const DEFAULT_MAX_ENTRIES: usize = 1024;

/// Minimum power-of-two bucket table capacity for [`CacheIndex`].
const MIN_INDEX_CAP: usize = 16;

/// Minimum expired-entry count in a partial sweep before [`Cache::sweep_expired`]
/// compacts [`CacheIndex`] in one `O(cap + len)` bulk retain pass instead of
/// per-key chain removals.
const BULK_RETAIN_THRESHOLD: usize = 8;

/// Upper bound on retained capacity for [`Cache::scratch_keys`] after a sweep or
/// cache-flush clamp, matching the default cache cap so normal caches never
/// reallocate while custom huge-cap bursts release temporary scratch.
const MAX_RETAINED_SCRATCH_KEYS: usize = DEFAULT_MAX_ENTRIES;

/// Sentinel node index indicating an empty bucket or chain boundary.
const NONE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct IndexNode {
  rrset_hash: u64,
  exact_hash: u64,
  key: usize,
  rrset_prev: u32,
  rrset_next: u32,
  exact_prev: u32,
  exact_next: u32,
}

/// Deterministic FNV-1a + SplitMix64 hash of the canonical `(name, rtype, rclass)`
/// RRset identity.
///
/// The index is strictly a hint: every lookup verifies full `(name, rtype, rclass)`
/// equality against the live [`CacheEntry`] in the backing pool.
#[inline]
pub(crate) fn hash_rrset(name: &str, rtype: ResourceType, rclass: ResourceClass) -> u64 {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in name.as_bytes() {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0100_0000_01b3);
  }
  let tag = (u64::from(rtype.to_u16()) << 16) | u64::from(rclass.to_u16());
  h ^= tag;
  h = h.wrapping_mul(0x0100_0000_01b3);
  // SplitMix64 finalizer for uniform bit dispersion across low table-mask bits.
  h ^= h >> 30;
  h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
  h ^= h >> 27;
  h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
  h ^ (h >> 31)
}

/// Deterministic hash of the full `(name, rtype, rclass, rdata)` record
/// identity built from `rrset_hash` and canonical folded `rdata`.
#[inline]
fn hash_exact(rrset_hash: u64, rdata: &[u8]) -> u64 {
  let mut h = rrset_hash ^ 0x9e37_79b9_7f4a_7c15;
  for &b in rdata {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0100_0000_01b3);
  }
  h ^= u64::try_from(rdata.len()).unwrap_or(u64::MAX);
  h = h.wrapping_mul(0x0100_0000_01b3);
  h ^= h >> 30;
  h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
  h ^= h >> 27;
  h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
  h ^ (h >> 31)
}

/// Dual-chain flat-arena secondary index mapping both RRset identity
/// `(name, rtype, rclass)` and exact record identity `(name, rtype, rclass, rdata)`
/// to backing pool keys, with `O(1)` insertion, `O(1)` exact dedup/goodbye/removal,
/// `O(cap + len)` rehash and bulk retain, and capacity retention across sweeps.
struct CacheIndex {
  rrset_buckets: std::vec::Vec<u32>,
  exact_buckets: std::vec::Vec<u32>,
  nodes: std::vec::Vec<IndexNode>,
}

impl CacheIndex {
  const fn new() -> Self {
    Self {
      rrset_buckets: std::vec::Vec::new(),
      exact_buckets: std::vec::Vec::new(),
      nodes: std::vec::Vec::new(),
    }
  }

  #[cfg(all(test, feature = "std", feature = "slab"))]
  fn len(&self) -> usize {
    self.nodes.len()
  }

  #[inline]
  fn bucket_of(hash: u64, mask: usize) -> usize {
    // Low bits of the 64-bit hash modulo the power-of-two table mask; truncation
    // on 32-bit targets is intentional.
    #[allow(clippy::cast_possible_truncation)]
    let raw = hash as usize;
    raw & mask
  }

  fn insert(&mut self, rrset_hash: u64, exact_hash: u64, key: usize) {
    let Ok(node_idx) = u32::try_from(self.nodes.len()) else {
      return;
    };
    if node_idx == NONE {
      return;
    }
    let cap = self.rrset_buckets.len();
    let next_len = self.nodes.len().saturating_add(1);
    // Keep load factor <= 75% so both RRset and exact chains stay O(1) expected
    // length without linear-probing spillover.
    if cap == 0 || next_len.saturating_mul(4) > cap.saturating_mul(3) {
      let new_cap = if cap == 0 {
        MIN_INDEX_CAP
      } else {
        cap.saturating_mul(2)
      };
      self.rehash(new_cap);
    }
    let cap = self.rrset_buckets.len();
    if cap == 0 {
      return;
    }
    let mask = cap.wrapping_sub(1);
    let rb = Self::bucket_of(rrset_hash, mask);
    let eb = Self::bucket_of(exact_hash, mask);
    let old_rrset_head = self.rrset_buckets.get(rb).copied().unwrap_or(NONE);
    let old_exact_head = self.exact_buckets.get(eb).copied().unwrap_or(NONE);
    self.nodes.push(IndexNode {
      rrset_hash,
      exact_hash,
      key,
      rrset_prev: NONE,
      rrset_next: old_rrset_head,
      exact_prev: NONE,
      exact_next: old_exact_head,
    });
    if let Some(head) = self.rrset_buckets.get_mut(rb) {
      *head = node_idx;
    }
    if old_rrset_head != NONE
      && let Ok(old_idx) = usize::try_from(old_rrset_head)
      && let Some(old_node) = self.nodes.get_mut(old_idx)
    {
      old_node.rrset_prev = node_idx;
    }
    if let Some(head) = self.exact_buckets.get_mut(eb) {
      *head = node_idx;
    }
    if old_exact_head != NONE
      && let Ok(old_idx) = usize::try_from(old_exact_head)
      && let Some(old_node) = self.nodes.get_mut(old_idx)
    {
      old_node.exact_prev = node_idx;
    }
  }

  /// Re-links every live node in `self.nodes` into both bucket tables in a
  /// single `O(cap + len)` pass with zero probing and zero heap allocation.
  fn rebuild_buckets(&mut self) {
    let cap = self.rrset_buckets.len();
    if cap == 0 {
      return;
    }
    self.rrset_buckets.fill(NONE);
    self.exact_buckets.fill(NONE);
    let mask = cap.wrapping_sub(1);
    for idx in 0..self.nodes.len() {
      let Ok(node_idx) = u32::try_from(idx) else {
        break;
      };
      let Some((rrset_hash, exact_hash)) = self
        .nodes
        .get(idx)
        .map(|n| (n.rrset_hash, n.exact_hash))
      else {
        break;
      };
      let rb = Self::bucket_of(rrset_hash, mask);
      let eb = Self::bucket_of(exact_hash, mask);
      let old_rrset_head = self.rrset_buckets.get(rb).copied().unwrap_or(NONE);
      let old_exact_head = self.exact_buckets.get(eb).copied().unwrap_or(NONE);
      if let Some(node) = self.nodes.get_mut(idx) {
        node.rrset_prev = NONE;
        node.rrset_next = old_rrset_head;
        node.exact_prev = NONE;
        node.exact_next = old_exact_head;
      }
      if let Some(head) = self.rrset_buckets.get_mut(rb) {
        *head = node_idx;
      }
      if old_rrset_head != NONE
        && let Ok(old_idx) = usize::try_from(old_rrset_head)
        && let Some(old_node) = self.nodes.get_mut(old_idx)
      {
        old_node.rrset_prev = node_idx;
      }
      if let Some(head) = self.exact_buckets.get_mut(eb) {
        *head = node_idx;
      }
      if old_exact_head != NONE
        && let Ok(old_idx) = usize::try_from(old_exact_head)
        && let Some(old_node) = self.nodes.get_mut(old_idx)
      {
        old_node.exact_prev = node_idx;
      }
    }
  }

  fn rehash(&mut self, new_cap: usize) {
    let Some(new_cap) = new_cap.max(MIN_INDEX_CAP).checked_next_power_of_two() else {
      return;
    };
    self.rrset_buckets.resize(new_cap, NONE);
    self.exact_buckets.resize(new_cap, NONE);
    self.rebuild_buckets();
  }

  fn remove(&mut self, rrset_hash: u64, exact_hash: u64, key: usize) -> bool {
    let cap = self.exact_buckets.len();
    if cap == 0 || self.nodes.is_empty() {
      return false;
    }
    let mask = cap.wrapping_sub(1);
    let eb = Self::bucket_of(exact_hash, mask);
    let mut cur = self.exact_buckets.get(eb).copied().unwrap_or(NONE);
    let mut found: Option<usize> = None;
    for _ in 0..self.nodes.len() {
      if cur == NONE {
        break;
      }
      let Ok(idx) = usize::try_from(cur) else {
        break;
      };
      let Some(node) = self.nodes.get(idx) else {
        break;
      };
      if node.exact_hash == exact_hash && node.rrset_hash == rrset_hash && node.key == key {
        found = Some(idx);
        break;
      }
      cur = node.exact_next;
    }
    let Some(target_idx) = found else {
      return false;
    };
    let Some(target) = self.nodes.get(target_idx).copied() else {
      return false;
    };

    // Unlink `target` from BOTH chains BEFORE popping the arena tail, so if the
    // tail node was adjacent to `target` in either chain its links are already
    // updated and never dangle at `target_idx`.
    let rb = Self::bucket_of(target.rrset_hash, mask);
    if target.rrset_prev != NONE {
      if let Ok(prev_idx) = usize::try_from(target.rrset_prev)
        && let Some(prev_node) = self.nodes.get_mut(prev_idx)
      {
        prev_node.rrset_next = target.rrset_next;
      }
    } else if let Some(head) = self.rrset_buckets.get_mut(rb) {
      *head = target.rrset_next;
    }
    if target.rrset_next != NONE
      && let Ok(next_idx) = usize::try_from(target.rrset_next)
      && let Some(next_node) = self.nodes.get_mut(next_idx)
    {
      next_node.rrset_prev = target.rrset_prev;
    }

    if target.exact_prev != NONE {
      if let Ok(prev_idx) = usize::try_from(target.exact_prev)
        && let Some(prev_node) = self.nodes.get_mut(prev_idx)
      {
        prev_node.exact_next = target.exact_next;
      }
    } else if let Some(head) = self.exact_buckets.get_mut(eb) {
      *head = target.exact_next;
    }
    if target.exact_next != NONE
      && let Ok(next_idx) = usize::try_from(target.exact_next)
      && let Some(next_node) = self.nodes.get_mut(next_idx)
    {
      next_node.exact_prev = target.exact_prev;
    }

    // Compact `nodes` in O(1) by moving the tail node into `target_idx` and
    // rewriting its immediate neighbors in both chains.
    let Some(moved) = self.nodes.pop() else {
      return true;
    };
    if target_idx == self.nodes.len() {
      return true;
    }
    let Ok(new_idx) = u32::try_from(target_idx) else {
      return true;
    };
    if let Some(slot) = self.nodes.get_mut(target_idx) {
      *slot = moved;
    }
    if moved.rrset_prev != NONE {
      if let Ok(prev_idx) = usize::try_from(moved.rrset_prev)
        && let Some(prev_node) = self.nodes.get_mut(prev_idx)
      {
        prev_node.rrset_next = new_idx;
      }
    } else {
      let moved_rb = Self::bucket_of(moved.rrset_hash, mask);
      if let Some(head) = self.rrset_buckets.get_mut(moved_rb) {
        *head = new_idx;
      }
    }
    if moved.rrset_next != NONE
      && let Ok(next_idx) = usize::try_from(moved.rrset_next)
      && let Some(next_node) = self.nodes.get_mut(next_idx)
    {
      next_node.rrset_prev = new_idx;
    }

    if moved.exact_prev != NONE {
      if let Ok(prev_idx) = usize::try_from(moved.exact_prev)
        && let Some(prev_node) = self.nodes.get_mut(prev_idx)
      {
        prev_node.exact_next = new_idx;
      }
    } else {
      let moved_eb = Self::bucket_of(moved.exact_hash, mask);
      if let Some(head) = self.exact_buckets.get_mut(moved_eb) {
        *head = new_idx;
      }
    }
    if moved.exact_next != NONE
      && let Ok(next_idx) = usize::try_from(moved.exact_next)
      && let Some(next_node) = self.nodes.get_mut(next_idx)
    {
      next_node.exact_prev = new_idx;
    }
    true
  }

  fn clear(&mut self) {
    self.rrset_buckets.fill(NONE);
    self.exact_buckets.fill(NONE);
    self.nodes.clear();
  }

  /// Removes every node for which `keep(key)` is `false` and re-links surviving
  /// nodes into both bucket tables in `O(cap + len)` time without allocating.
  fn retain(&mut self, mut keep: impl FnMut(usize) -> bool) {
    if self.nodes.is_empty() {
      return;
    }
    self.nodes.retain(|node| keep(node.key));
    self.rebuild_buckets();
  }

  fn find_exact(&self, exact_hash: u64, mut pred: impl FnMut(usize) -> bool) -> Option<usize> {
    let cap = self.exact_buckets.len();
    if cap == 0 || self.nodes.is_empty() {
      return None;
    }
    let mask = cap.wrapping_sub(1);
    let mut cur = self
      .exact_buckets
      .get(Self::bucket_of(exact_hash, mask))
      .copied()
      .unwrap_or(NONE);
    for _ in 0..self.nodes.len() {
      if cur == NONE {
        return None;
      }
      let idx = usize::try_from(cur).ok()?;
      let node = self.nodes.get(idx)?;
      if node.exact_hash == exact_hash && pred(node.key) {
        return Some(node.key);
      }
      cur = node.exact_next;
    }
    None
  }

  fn find_rrset(&self, rrset_hash: u64, mut pred: impl FnMut(usize) -> bool) -> Option<usize> {
    let cap = self.rrset_buckets.len();
    if cap == 0 || self.nodes.is_empty() {
      return None;
    }
    let mask = cap.wrapping_sub(1);
    let mut cur = self
      .rrset_buckets
      .get(Self::bucket_of(rrset_hash, mask))
      .copied()
      .unwrap_or(NONE);
    for _ in 0..self.nodes.len() {
      if cur == NONE {
        return None;
      }
      let idx = usize::try_from(cur).ok()?;
      let node = self.nodes.get(idx)?;
      if node.rrset_hash == rrset_hash && pred(node.key) {
        return Some(node.key);
      }
      cur = node.rrset_next;
    }
    None
  }

  fn for_each_rrset(&self, rrset_hash: u64, mut f: impl FnMut(usize)) {
    let cap = self.rrset_buckets.len();
    if cap == 0 || self.nodes.is_empty() {
      return;
    }
    let mask = cap.wrapping_sub(1);
    let mut cur = self
      .rrset_buckets
      .get(Self::bucket_of(rrset_hash, mask))
      .copied()
      .unwrap_or(NONE);
    for _ in 0..self.nodes.len() {
      if cur == NONE {
        return;
      }
      let Ok(idx) = usize::try_from(cur) else {
        return;
      };
      let Some(node) = self.nodes.get(idx) else {
        return;
      };
      if node.rrset_hash == rrset_hash {
        f(node.key);
      }
      cur = node.rrset_next;
    }
  }
}

enum LookupOutcome<I> {
  Done(Option<usize>),
  Insert {
    rrset_hash: u64,
    exact_hash: u64,
    expires_at: I,
  },
}

/// Passive record cache.
pub struct Cache<I, P> {
  entries: P,
  index: CacheIndex,
  min_expiry: Option<I>,
  min_expiry_dirty: bool,
  scratch_keys: std::vec::Vec<usize>,
  max_entries: usize,
  _phantom: core::marker::PhantomData<I>,
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  stats: Option<std::sync::Arc<hick_trace::stats::Stats>>,
}

impl<I, P> Cache<I, P>
where
  I: Instant,
  P: Pool<CacheEntry<I>>,
{
  /// Empty cache with the default maximum entry cap (1024).
  pub fn new() -> Self {
    Self {
      entries: P::new(),
      index: CacheIndex::new(),
      min_expiry: None,
      min_expiry_dirty: false,
      scratch_keys: std::vec::Vec::new(),
      max_entries: DEFAULT_MAX_ENTRIES,
      _phantom: core::marker::PhantomData,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats: None,
    }
  }

  /// Empty cache with a custom maximum entry cap.
  ///
  /// When `try_insert` is called and the number of stored entries has reached
  /// `max`, the soonest-expiring entry is evicted proactively before the new
  /// entry is inserted. This bounds memory usage even when the backing
  /// [`Pool`] grows without error (e.g. `slab::Slab`).
  pub fn with_max_entries(max: usize) -> Self {
    Self {
      entries: P::new(),
      index: CacheIndex::new(),
      min_expiry: None,
      min_expiry_dirty: false,
      scratch_keys: std::vec::Vec::new(),
      max_entries: max,
      _phantom: core::marker::PhantomData,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats: None,
    }
  }

  /// Attach the shared [`hick_trace::stats::Stats`] handle from the owning
  /// [`crate::endpoint::Endpoint`]. No allocation — the Arc is cloned from the
  /// endpoint's existing single Arc. Called immediately after construction by
  /// the `Endpoint` so that all per-cache counters accumulate into the
  /// endpoint-level stats. Before this is called, stats bumps are no-ops
  /// (the field is `None`).
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  pub(crate) fn set_stats(&mut self, stats: std::sync::Arc<hick_trace::stats::Stats>) {
    self.stats = Some(stats);
  }

  /// Borrow the stats handle if one has been attached.
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  #[inline]
  fn stat(&self) -> Option<&hick_trace::stats::Stats> {
    self.stats.as_deref()
  }

  /// The configured maximum number of entries.
  #[inline]
  pub const fn max_entries(&self) -> usize {
    self.max_entries
  }

  /// The current number of cached entries.
  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Whether the cache is empty.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.len() == 0
  }

  /// Whether the cache cannot store any entry (logical cap `0` or an empty
  /// zero-capacity backing pool).
  #[inline]
  pub(crate) fn is_zero_capacity(&self) -> bool {
    self.max_entries == 0 || (self.entries.is_empty() && self.entries.vacant_key().is_err())
  }

  #[inline]
  fn note_min_expiry_lower_bound(&mut self, candidate: I) {
    if !self.min_expiry_dirty {
      self.min_expiry = Some(match self.min_expiry {
        Some(prev) if prev <= candidate => prev,
        _ => candidate,
      });
    }
  }

  /// Insert (or update / remove) a record observation.
  ///
  /// Semantics:
  /// - If `ttl == 0`, treat as "record going away" (RFC 6762 §10.1): clamp the
  ///   matching `(name, rtype, rclass, rdata)` entry's `expires_at` to one
  ///   second out (rescue window, never extending a sooner expiry) and return
  ///   `Ok(None)` — NOT an immediate delete.
  /// - If `cache_flush == true` (RFC 6762 §10.2), DEFER eviction by 1 second:
  ///   clamp the `expires_at` of every existing sibling matching
  ///   `(name, rtype, rclass)` (and not the new rdata) to `min(current,
  ///   now + 1s)`.  This gives a refresh burst time to re-announce
  ///   missing siblings before they disappear from the cache.
  /// - If a matching `(name, rtype, rclass, rdata)` entry already exists,
  ///   refresh its expiration in place and return `Ok(Some(key))`
  ///   (deduplication).
  /// - Otherwise insert a new entry.  If the pool is full, evict the
  ///   soonest-expiring entry first (best-effort) then retry.  If the
  ///   retry still fails the error is propagated.
  ///
  /// cache identity is `(name, rtype, rclass, rdata)`.  A non-IN
  /// class record cannot dedupe with, evict, or count as an IN record.
  // Mirrors DNS resource record fields (owner, type, class, TTL, cache-flush, rdata, instant).
  #[allow(clippy::too_many_arguments)]
  pub fn try_insert(
    &mut self,
    name: Name,
    rtype: ResourceType,
    rclass: ResourceClass,
    rdata: impl Into<RdataBuf>,
    ttl: Duration,
    now: I,
    cache_flush: bool,
  ) -> Result<Option<usize>, P::Error> {
    if self.max_entries == 0 {
      return Ok(None);
    }
    let rtype = ResourceType::from_u16(rtype.to_u16());
    // RFC 6891 §6.1.1: OPT is a message-level EDNS0 pseudo-RR, never a
    // cacheable DNS resource record.
    if rtype == ResourceType::Opt {
      return Ok(None);
    }
    if ttl == Duration::ZERO && self.entries.is_empty() {
      return Ok(None);
    }
    if self.entries.is_empty()
      && let Err(err) = self.entries.vacant_key()
    {
      return Err(err);
    }
    let rclass = MdnsClass::from_raw(rclass.to_u16()).class();
    let rdata: RdataBuf = rdata.into();
    match self.lookup_or_update(
      name.as_str(),
      rtype,
      rclass,
      rdata.as_ref(),
      ttl,
      now,
      cache_flush,
    ) {
      LookupOutcome::Done(res) => Ok(res),
      LookupOutcome::Insert {
        rrset_hash,
        exact_hash,
        expires_at,
      } => {
        let name_ref = &name;
        let rdata_ref = &rdata;
        self.insert_fresh(rrset_hash, exact_hash, rtype, expires_at, || {
          CacheEntry::new(
            name_ref.clone(),
            rtype,
            rclass,
            rdata_ref.clone(),
            expires_at,
            now,
          )
        })
      }
    }
  }

  /// Borrowed counterpart of [`Self::try_insert`] taking a canonical lowercase
  /// owner name `&str` and canonical folded RDATA `&[u8]`.
  ///
  /// Allocates an owned [`Name`] and [`RdataBuf`] only when inserting a new
  /// cache entry; steady-state dedup refreshes, TTL=0 goodbyes, and cache-flush
  /// clamps perform zero heap allocations.
  // Borrowed-wire counterpart of `try_insert` taking the same DNS record fields.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn try_insert_ref(
    &mut self,
    name: &str,
    rtype: ResourceType,
    rclass: ResourceClass,
    rdata: &[u8],
    ttl: Duration,
    now: I,
    cache_flush: bool,
  ) -> Result<Option<usize>, P::Error> {
    if self.max_entries == 0 {
      return Ok(None);
    }
    let rtype = ResourceType::from_u16(rtype.to_u16());
    // RFC 6891 §6.1.1: OPT is a message-level EDNS0 pseudo-RR, never a
    // cacheable DNS resource record.
    if rtype == ResourceType::Opt {
      return Ok(None);
    }
    if ttl == Duration::ZERO && self.entries.is_empty() {
      return Ok(None);
    }
    if self.entries.is_empty()
      && let Err(err) = self.entries.vacant_key()
    {
      return Err(err);
    }
    let rclass = MdnsClass::from_raw(rclass.to_u16()).class();
    match self.lookup_or_update(name, rtype, rclass, rdata, ttl, now, cache_flush) {
      LookupOutcome::Done(res) => Ok(res),
      LookupOutcome::Insert {
        rrset_hash,
        exact_hash,
        expires_at,
      } => self.insert_fresh(rrset_hash, exact_hash, rtype, expires_at, || {
        CacheEntry::new(
          Name::from_canonical_str(name),
          rtype,
          rclass,
          crate::backend::rdata_from_slice(rdata),
          expires_at,
          now,
        )
      }),
    }
  }

  // Internal cache lookup/update helper mirroring the DNS record identity fields.
  #[allow(clippy::too_many_arguments)]
  fn lookup_or_update(
    &mut self,
    name: &str,
    rtype: ResourceType,
    rclass: ResourceClass,
    rdata: &[u8],
    ttl: Duration,
    now: I,
    cache_flush: bool,
  ) -> LookupOutcome<I> {
    let rrset_hash = hash_rrset(name, rtype, rclass);
    let exact_hash = hash_exact(rrset_hash, rdata);

    // TTL=0 → goodbye (RFC 6762 §10.1). Do NOT delete immediately: shorten the
    // matching entry to expire in ONE SECOND. Only ever SHORTENS — never extends
    // a sooner natural expiry.
    if ttl == Duration::ZERO {
      if let Some(deadline) = now.checked_add_duration(Duration::from_secs(1)) {
        let entries = &self.entries;
        let victim = self.index.find_exact(exact_hash, |key| {
          entries.get(key).is_some_and(|entry| {
            entry.rtype() == rtype
              && entry.rclass() == rclass
              && entry.name().as_str() == name
              && entry.rdata_slice() == rdata
          })
        });
        if let Some(key) = victim
          && let Some(entry) = self.entries.get_mut(key)
          && entry.expires_at() > deadline
        {
          entry.expires_at = deadline;
          self.note_min_expiry_lower_bound(deadline);
        }
      }
      return LookupOutcome::Done(None);
    }

    // cache_flush=true → RFC 6762 §10.2 deferred expiry: clamp older siblings
    // matching `(name, rtype, rclass)` (and not the new rdata) to
    // `min(current, now + 1s)`, skipping entries received within the last second.
    if cache_flush && let Some(deadline) = now.checked_add_duration(Duration::from_secs(1)) {
      self.scratch_keys.clear();
      let entries = &self.entries;
      let scratch = &mut self.scratch_keys;
      self.index.for_each_rrset(rrset_hash, |key| {
        let Some(entry) = entries.get(key) else {
          return;
        };
        if entry.rtype() != rtype || entry.rclass() != rclass || entry.name().as_str() != name {
          return;
        }
        // grace: do not touch entries received within the last second.
        let recent = match now.checked_duration_since(entry.received_at()) {
          Some(d) => d < Duration::from_secs(1),
          None => true, // received_at in the future — treat as recent
        };
        if recent || entry.rdata_slice() == rdata {
          return;
        }
        if entry.expires_at() > deadline {
          scratch.push(key);
        }
      });
      let mut any_clamped = false;
      for key in self.scratch_keys.drain(..) {
        if let Some(entry) = self.entries.get_mut(key) {
          entry.expires_at = deadline;
          any_clamped = true;
        }
      }
      if self.scratch_keys.capacity() > MAX_RETAINED_SCRATCH_KEYS {
        self.scratch_keys.shrink_to(MAX_RETAINED_SCRATCH_KEYS);
      }
      if any_clamped {
        self.note_min_expiry_lower_bound(deadline);
      }
    }

    let expires_at = now.checked_add_duration(ttl).unwrap_or(now);

    // Deduplicate in O(1) via exact-identity hash: refresh an existing matching
    // entry without scanning sibling RRset members.
    let entries = &self.entries;
    let update_key = self.index.find_exact(exact_hash, |key| {
      entries.get(key).is_some_and(|entry| {
        entry.rtype() == rtype
          && entry.rclass() == rclass
          && entry.name().as_str() == name
          && entry.rdata_slice() == rdata
      })
    });
    if let Some(key) = update_key {
      if let Some(entry) = self.entries.get_mut(key) {
        let old_exp = entry.expires_at;
        entry.expires_at = expires_at;
        entry.received_at = now;
        if expires_at < old_exp {
          self.note_min_expiry_lower_bound(expires_at);
        } else if expires_at > old_exp && self.min_expiry == Some(old_exp) {
          self.min_expiry_dirty = true;
        }
      }
      trace!(
        target: "mdns_proto::cache",
        rtype = ?rtype,
        "cache: refreshed existing entry (dedup)"
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      if let Some(s) = self.stat() {
        s.cache_refreshes(1);
        s.set_cache_size(self.entries.len() as u64);
      }
      return LookupOutcome::Done(Some(key));
    }

    LookupOutcome::Insert {
      rrset_hash,
      exact_hash,
      expires_at,
    }
  }

  fn insert_fresh(
    &mut self,
    rrset_hash: u64,
    exact_hash: u64,
    rtype: ResourceType,
    expires_at: I,
    make_entry: impl FnMut() -> CacheEntry<I>,
  ) -> Result<Option<usize>, P::Error> {
    let _ = rtype;
    let result = self
      .bounded_insert(rrset_hash, exact_hash, expires_at, make_entry)
      .map(Some);
    if result.is_ok() {
      trace!(
        target: "mdns_proto::cache",
        rtype = ?rtype,
        "cache: inserted new entry"
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      if let Some(s) = self.stat() {
        s.cache_inserts(1);
        s.set_cache_size(self.entries.len() as u64);
      }
    }
    result
  }

  /// Evict the soonest-expiring entry from both the backing pool and the
  /// secondary index, keeping `min_expiry` exact via the second-soonest entry.
  fn evict_soonest(&mut self, proactive: bool) {
    let _ = proactive;
    let mut victim: Option<(usize, I)> = None;
    let mut second_exp: Option<I> = None;
    for (key, e) in self.entries.iter() {
      let exp = e.expires_at();
      match victim {
        None => victim = Some((key, exp)),
        Some((_, vexp)) if exp < vexp => {
          second_exp = Some(vexp);
          victim = Some((key, exp));
        }
        Some(_) => {
          if !matches!(second_exp, Some(s) if s <= exp) {
            second_exp = Some(exp);
          }
        }
      }
    }
    if let Some((vk, _)) = victim {
      if let Some(removed) = self.entries.try_remove(vk) {
        let rh = hash_rrset(removed.name().as_str(), removed.rtype(), removed.rclass());
        let eh = hash_exact(rh, removed.rdata_slice());
        self.index.remove(rh, eh, vk);
      }
      self.min_expiry = second_exp;
      self.min_expiry_dirty = false;
      if proactive {
        trace!(
          target: "mdns_proto::cache",
          "cache: proactive eviction (cap reached)"
        );
      } else {
        trace!(
          target: "mdns_proto::cache",
          "cache: reactive eviction (pool capacity error)"
        );
      }
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      if let Some(s) = self.stat() {
        s.cache_evictions(1);
      }
    }
  }

  /// Insert an entry produced by `make_entry` into the backing pool while
  /// respecting `max_entries`.
  ///
  /// Algorithm:
  /// 1. Proactive eviction: if the pool is at or above `max_entries`, evict the
  ///    soonest-expiring entry BEFORE inserting.
  /// 2. Fixed-capacity pre-check: if `vacant_key()` reports the backing pool is
  ///    already full (e.g. `ArrayPool<_, CACHE>` with `CACHE < max_entries`),
  ///    return the error immediately on a zero-capacity pool without calling
  ///    `make_entry`, or evict the soonest-expiring entry once before calling
  ///    `make_entry` so the entry is materialized only once.
  /// 3. Reactive fallback + single retry: if a growable fallible pool still
  ///    returns an error from `insert`, evict the soonest-expiring entry and
  ///    retry once.
  /// 4. Record the new key in the secondary index and update `min_expiry`.
  fn bounded_insert(
    &mut self,
    rrset_hash: u64,
    exact_hash: u64,
    expires_at: I,
    mut make_entry: impl FnMut() -> CacheEntry<I>,
  ) -> Result<usize, P::Error> {
    if self.entries.len() >= self.max_entries {
      self.evict_soonest(true);
    }
    if let Err(err) = self.entries.vacant_key() {
      if self.entries.is_empty() {
        return Err(err);
      }
      self.evict_soonest(false);
    }
    let key = match self.entries.insert(make_entry()) {
      Ok(k) => k,
      Err(_) => {
        if !self.entries.is_empty() {
          self.evict_soonest(false);
        }
        self.entries.insert(make_entry())?
      }
    };
    self.index.insert(rrset_hash, exact_hash, key);
    self.note_min_expiry_lower_bound(expires_at);
    Ok(key)
  }

  /// Sweep expired entries, returning how many were removed.
  pub fn sweep_expired(&mut self, now: I) -> usize {
    if !self.min_expiry_dirty {
      match self.min_expiry {
        None => return 0,
        Some(min_exp) if min_exp > now => return 0,
        Some(_) => {}
      }
    }
    self.scratch_keys.clear();
    let mut next_min: Option<I> = None;
    for (key, entry) in self.entries.iter() {
      let exp = entry.expires_at();
      if exp <= now {
        self.scratch_keys.push(key);
      } else if !matches!(next_min, Some(prev) if prev <= exp) {
        next_min = Some(exp);
      }
    }
    let clearing_all = self.scratch_keys.len() == self.entries.len();
    let bulk_retain = !clearing_all && self.scratch_keys.len() >= BULK_RETAIN_THRESHOLD;
    let mut removed = 0usize;
    for key in self.scratch_keys.drain(..) {
      if let Some(entry) = self.entries.try_remove(key) {
        removed = removed.saturating_add(1);
        if !clearing_all && !bulk_retain {
          let rh = hash_rrset(entry.name().as_str(), entry.rtype(), entry.rclass());
          let eh = hash_exact(rh, entry.rdata_slice());
          self.index.remove(rh, eh, key);
        }
      }
    }
    if clearing_all && self.entries.is_empty() {
      if removed > 0 {
        self.index.clear();
      }
    } else if (bulk_retain || clearing_all) && removed > 0 {
      let entries = &self.entries;
      self.index.retain(|k| entries.get(k).is_some());
    }
    if self.scratch_keys.capacity() > MAX_RETAINED_SCRATCH_KEYS {
      self.scratch_keys.shrink_to(MAX_RETAINED_SCRATCH_KEYS);
    }
    self.min_expiry = next_min;
    self.min_expiry_dirty = false;
    if removed > 0 {
      trace!(
        target: "mdns_proto::cache",
        removed,
        "cache: swept expired entries"
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      if let Some(s) = self.stat() {
        // `removed` is bounded by pool length and fits in `u64` on every target <= 64-bit.
        #[allow(clippy::cast_possible_truncation)]
        s.cache_expirations(removed as u64);
        s.set_cache_size(self.entries.len() as u64);
      }
    }
    removed
  }

  /// Next deadline (soonest expiration), if any.
  pub fn next_expiration(&self) -> Option<I> {
    if !self.min_expiry_dirty {
      return self.min_expiry;
    }
    let mut best: Option<I> = None;
    for (_, entry) in self.entries.iter() {
      let exp = entry.expires_at();
      best = Some(match best {
        Some(prev) if prev < exp => prev,
        _ => exp,
      });
    }
    best
  }

  /// Look up whether the cache contains a record matching
  /// `(name, rtype, rclass)`.  class is part of the cache key.
  pub fn contains(&self, name: &Name, rtype: ResourceType, rclass: ResourceClass) -> bool {
    let rtype = ResourceType::from_u16(rtype.to_u16());
    let rclass = MdnsClass::from_raw(rclass.to_u16()).class();
    let rrset_hash = hash_rrset(name.as_str(), rtype, rclass);
    self
      .index
      .find_rrset(rrset_hash, |key| {
        self.entries.get(key).is_some_and(|e| {
          e.rtype() == rtype && e.rclass() == rclass && e.name().as_str() == name.as_str()
        })
      })
      .is_some()
  }

  /// Count the number of cached entries matching `(name, rtype, rclass)`.
  ///
  /// Multiple distinct records can share `(name, rtype, rclass)` (e.g. a
  /// multi-homed host with several A records), so a single `contains`
  /// check cannot tell you whether the full RRSet landed.  Use this for
  /// RRSet-coherency checks.
  pub fn count_matching(&self, name: &Name, rtype: ResourceType, rclass: ResourceClass) -> usize {
    let rtype = ResourceType::from_u16(rtype.to_u16());
    let rclass = MdnsClass::from_raw(rclass.to_u16()).class();
    let rrset_hash = hash_rrset(name.as_str(), rtype, rclass);
    let mut count = 0usize;
    self.index.for_each_rrset(rrset_hash, |key| {
      if self.entries.get(key).is_some_and(|e| {
        e.rtype() == rtype && e.rclass() == rclass && e.name().as_str() == name.as_str()
      }) {
        count = count.saturating_add(1);
      }
    });
    count
  }
}

impl<I, P> Default for Cache<I, P>
where
  I: Instant,
  P: Pool<CacheEntry<I>>,
{
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(all(test, feature = "std", feature = "slab"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
