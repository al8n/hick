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
  #[inline(always)]
  pub fn name(&self) -> &Name {
    &self.name
  }

  /// The record's type.
  #[inline(always)]
  pub const fn rtype(&self) -> ResourceType {
    self.rtype
  }

  /// The record's class.
  #[inline(always)]
  pub const fn rclass(&self) -> ResourceClass {
    self.rclass
  }

  /// The record's raw rdata bytes.
  #[inline(always)]
  pub fn rdata_slice(&self) -> &[u8] {
    self.rdata.as_ref()
  }

  /// Absolute expiration deadline.
  #[inline(always)]
  pub fn expires_at(&self) -> I {
    self.expires_at
  }

  /// Wall instant at which this record was last received / refreshed.
  #[inline(always)]
  pub fn received_at(&self) -> I {
    self.received_at
  }
}

/// Default maximum number of cache entries before eviction kicks in.
const DEFAULT_MAX_ENTRIES: usize = 1024;

/// Minimum power-of-two slot table capacity for [`CacheIndex`].
const MIN_INDEX_CAP: usize = 16;

/// Minimum expired-entry count in a partial sweep before [`Cache::sweep_expired`]
/// compacts [`CacheIndex`] in one `O(cap)` bulk pass instead of per-key backward
/// shifts, avoiding `O(k * L)` work on large shared-hash RRset clusters.
const BULK_RETAIN_THRESHOLD: usize = 8;

/// Upper bound on retained capacity for [`Cache::scratch_keys`] after a sweep or
/// cache-flush clamp, matching the default cache cap so normal caches never
/// reallocate while custom huge-cap bursts release temporary scratch.
const MAX_RETAINED_SCRATCH_KEYS: usize = DEFAULT_MAX_ENTRIES;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum IndexSlot {
  Empty,
  Occupied { hash: u64, key: usize },
}

/// Deterministic FNV-1a + SplitMix64 hash of the canonical `(name, rtype, rclass)`
/// cache identity.
///
/// The index is strictly a hint: every lookup verifies full `(name, rtype, rclass)`
/// equality against the live [`CacheEntry`] in the backing pool.
#[inline]
fn hash_key(name: &str, rtype: ResourceType, rclass: ResourceClass) -> u64 {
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

/// Open-addressed secondary index mapping `(name, rtype, rclass)` hashes to
/// backing pool keys, with backward-shift deletion and capacity retention across
/// sweeps.
///
/// Multiple pool entries may share the same `(name, rtype, rclass)` (multi-record
/// RRsets) or collide in hash; each live entry occupies one distinct slot in the
/// contiguous probe run starting at its home bucket `(hash as usize) & mask`.
struct CacheIndex {
  slots: std::vec::Vec<IndexSlot>,
  len: usize,
}

impl CacheIndex {
  const fn new() -> Self {
    Self {
      slots: std::vec::Vec::new(),
      len: 0,
    }
  }

  #[inline]
  fn home_slot(hash: u64, mask: usize) -> usize {
    // Low bits of the 64-bit hash modulo the power-of-two table mask; truncation
    // on 32-bit targets is intentional.
    #[allow(clippy::cast_possible_truncation)]
    let raw = hash as usize;
    raw & mask
  }

  fn insert(&mut self, hash: u64, key: usize) {
    let cap = self.slots.len();
    let next_len = self.len.saturating_add(1);
    // Keep load factor <= 75% so at least 25% of slots stay empty and probe runs
    // remain O(1) expected length.
    if cap == 0 || next_len.saturating_mul(4) > cap.saturating_mul(3) {
      let new_cap = if cap == 0 {
        MIN_INDEX_CAP
      } else {
        cap.saturating_mul(2)
      };
      self.rehash(new_cap);
    }
    if self.insert_into_table(hash, key) {
      self.len = self.len.saturating_add(1);
    }
  }

  fn insert_into_table(&mut self, hash: u64, key: usize) -> bool {
    let cap = self.slots.len();
    if cap == 0 {
      return false;
    }
    let mask = cap.wrapping_sub(1);
    let mut idx = Self::home_slot(hash, mask);
    for _ in 0..cap {
      if let Some(slot) = self.slots.get_mut(idx)
        && matches!(*slot, IndexSlot::Empty)
      {
        *slot = IndexSlot::Occupied { hash, key };
        return true;
      }
      idx = idx.wrapping_add(1) & mask;
    }
    false
  }

  fn rehash(&mut self, new_cap: usize) {
    let new_cap = new_cap.max(MIN_INDEX_CAP).next_power_of_two();
    let old = core::mem::replace(&mut self.slots, std::vec![IndexSlot::Empty; new_cap]);
    self.len = 0;
    for slot in old {
      if let IndexSlot::Occupied { hash, key } = slot
        && self.insert_into_table(hash, key)
      {
        self.len = self.len.saturating_add(1);
      }
    }
  }

  fn remove(&mut self, hash: u64, key: usize) -> bool {
    let cap = self.slots.len();
    if cap == 0 || self.len == 0 {
      return false;
    }
    let mask = cap.wrapping_sub(1);
    let mut hole = Self::home_slot(hash, mask);
    let mut found = false;
    for _ in 0..cap {
      match self.slots.get(hole).copied() {
        Some(IndexSlot::Empty) | None => return false,
        Some(IndexSlot::Occupied { hash: sh, key: sk }) if sh == hash && sk == key => {
          found = true;
          break;
        }
        Some(IndexSlot::Occupied { .. }) => {
          hole = hole.wrapping_add(1) & mask;
        }
      }
    }
    if !found {
      return false;
    }
    if let Some(slot) = self.slots.get_mut(hole) {
      *slot = IndexSlot::Empty;
    }
    self.len = self.len.saturating_sub(1);

    // Backward-shift displaced entries in the remainder of this probe cluster so
    // every surviving entry (including hash collisions and duplicate RRset keys)
    // stays in a contiguous non-empty run from its home bucket without tombstones.
    let mut cursor = hole.wrapping_add(1) & mask;
    for _ in 0..cap {
      let (ch, ck) = match self.slots.get(cursor).copied() {
        Some(IndexSlot::Occupied { hash: ch, key: ck }) => (ch, ck),
        _ => break,
      };
      let ideal = Self::home_slot(ch, mask);
      let dist_hole = hole.wrapping_sub(ideal) & mask;
      let dist_cursor = cursor.wrapping_sub(ideal) & mask;
      if dist_hole < dist_cursor {
        if let Some(dst) = self.slots.get_mut(hole) {
          *dst = IndexSlot::Occupied { hash: ch, key: ck };
        }
        if let Some(src) = self.slots.get_mut(cursor) {
          *src = IndexSlot::Empty;
        }
        hole = cursor;
      }
      cursor = cursor.wrapping_add(1) & mask;
    }
    true
  }

  fn clear(&mut self) {
    self.slots.fill(IndexSlot::Empty);
    self.len = 0;
  }

  /// Removes every slot for which `keep(key)` is `false` and compacts surviving
  /// probe clusters in place in `O(cap)` time without allocating.
  fn retain(&mut self, mut keep: impl FnMut(usize) -> bool) {
    let cap = self.slots.len();
    if cap == 0 || self.len == 0 {
      return;
    }
    // Load factor stays <= 75%, so at least one slot is already `Empty` before
    // deletions. Because no original cluster crosses `orig_empty`, linearizing
    // slot ranks starting at `(orig_empty + 1) & mask` removes wrap-around and
    // ensures `home_rank <= pos_rank` for every surviving entry.
    let Some(orig_empty) = self
      .slots
      .iter()
      .position(|s| matches!(*s, IndexSlot::Empty))
    else {
      return;
    };

    for slot in &mut self.slots {
      if let IndexSlot::Occupied { key, .. } = *slot
        && !keep(key)
      {
        *slot = IndexSlot::Empty;
        self.len = self.len.saturating_sub(1);
      }
    }
    if self.len == 0 {
      return;
    }

    let mask = cap.wrapping_sub(1);
    let base = orig_empty.wrapping_add(1) & mask;
    let mut run_start = 0usize;
    let mut run_end = 0usize;

    for pos_rank in 0..cap.saturating_sub(1) {
      let pos_idx = base.wrapping_add(pos_rank) & mask;
      let Some(IndexSlot::Occupied { hash, key }) = self.slots.get(pos_idx).copied() else {
        continue;
      };
      let home_idx = Self::home_slot(hash, mask);
      let home_rank = home_idx.wrapping_sub(base) & mask;
      if home_rank > pos_rank {
        continue;
      }
      // Every slot in `[run_start, run_end)` is guaranteed `Occupied` and
      // `run_end <= pos_rank`, so a probe starting inside that run jumps
      // directly to `run_end` in O(1).
      let mut dst_rank = if (run_start..run_end).contains(&home_rank) {
        run_end
      } else {
        home_rank
      };
      while dst_rank < pos_rank {
        let dst_idx = base.wrapping_add(dst_rank) & mask;
        if matches!(self.slots.get(dst_idx), Some(IndexSlot::Empty)) {
          break;
        }
        dst_rank = dst_rank.saturating_add(1);
      }
      if dst_rank < pos_rank {
        let dst_idx = base.wrapping_add(dst_rank) & mask;
        if let Some(dst) = self.slots.get_mut(dst_idx) {
          *dst = IndexSlot::Occupied { hash, key };
        }
        if let Some(src) = self.slots.get_mut(pos_idx) {
          *src = IndexSlot::Empty;
        }
      }
      let new_start = home_rank;
      let new_end = dst_rank.saturating_add(1);
      if run_start == run_end {
        run_start = new_start;
        run_end = new_end;
      } else if new_start <= run_end && new_end >= run_start {
        run_start = run_start.min(new_start);
        run_end = run_end.max(new_end);
      } else if new_end.saturating_sub(new_start) > run_end.saturating_sub(run_start) {
        run_start = new_start;
        run_end = new_end;
      }
    }
  }

  fn find_key(&self, hash: u64, mut pred: impl FnMut(usize) -> bool) -> Option<usize> {
    let cap = self.slots.len();
    if cap == 0 || self.len == 0 {
      return None;
    }
    let mask = cap.wrapping_sub(1);
    let mut idx = Self::home_slot(hash, mask);
    for _ in 0..cap {
      match self.slots.get(idx).copied() {
        Some(IndexSlot::Empty) | None => return None,
        Some(IndexSlot::Occupied { hash: sh, key }) => {
          if sh == hash && pred(key) {
            return Some(key);
          }
        }
      }
      idx = idx.wrapping_add(1) & mask;
    }
    None
  }

  fn for_each_key(&self, hash: u64, mut f: impl FnMut(usize)) {
    let cap = self.slots.len();
    if cap == 0 || self.len == 0 {
      return;
    }
    let mask = cap.wrapping_sub(1);
    let mut idx = Self::home_slot(hash, mask);
    for _ in 0..cap {
      match self.slots.get(idx).copied() {
        Some(IndexSlot::Empty) | None => return,
        Some(IndexSlot::Occupied { hash: sh, key }) => {
          if sh == hash {
            f(key);
          }
        }
      }
      idx = idx.wrapping_add(1) & mask;
    }
  }
}

enum LookupOutcome<I> {
  Done(Option<usize>),
  Insert { hash: u64, expires_at: I },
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
  #[inline(always)]
  pub const fn max_entries(&self) -> usize {
    self.max_entries
  }

  /// The current number of cached entries.
  #[inline(always)]
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Whether the cache is empty.
  #[inline(always)]
  pub fn is_empty(&self) -> bool {
    self.entries.len() == 0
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
      LookupOutcome::Insert { hash, expires_at } => {
        let name_ref = &name;
        let rdata_ref = &rdata;
        self.insert_fresh(hash, rtype, expires_at, || {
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
    let rclass = MdnsClass::from_raw(rclass.to_u16()).class();
    match self.lookup_or_update(name, rtype, rclass, rdata, ttl, now, cache_flush) {
      LookupOutcome::Done(res) => Ok(res),
      LookupOutcome::Insert { hash, expires_at } => self.insert_fresh(hash, rtype, expires_at, || {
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
    let hash = hash_key(name, rtype, rclass);

    // TTL=0 → goodbye (RFC 6762 §10.1). Do NOT delete immediately: shorten the
    // matching entry to expire in ONE SECOND. Only ever SHORTENS — never extends
    // a sooner natural expiry.
    if ttl == Duration::ZERO {
      if let Some(deadline) = now.checked_add_duration(Duration::from_secs(1)) {
        let entries = &self.entries;
        let victim = self.index.find_key(hash, |key| {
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
      self.index.for_each_key(hash, |key| {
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

    // Deduplicate: refresh the expiration of an existing matching entry.
    let entries = &self.entries;
    let update_key = self.index.find_key(hash, |key| {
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

    LookupOutcome::Insert { hash, expires_at }
  }

  fn insert_fresh(
    &mut self,
    hash: u64,
    rtype: ResourceType,
    expires_at: I,
    make_entry: impl FnMut() -> CacheEntry<I>,
  ) -> Result<Option<usize>, P::Error> {
    let _ = rtype;
    let result = self.bounded_insert(hash, expires_at, make_entry).map(Some);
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
        let h = hash_key(removed.name().as_str(), removed.rtype(), removed.rclass());
        self.index.remove(h, vk);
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
  /// 2. Attempt the insert once (`make_entry` runs only once on the common path).
  /// 3. Reactive eviction + single retry: if the pool returns an error (either a
  ///    fixed-capacity pool or a growable fallible pool whose allocation fails at
  ///    insertion time), evict the soonest-expiring entry and retry once.
  /// 4. Record the new key in the secondary index and update `min_expiry`.
  fn bounded_insert(
    &mut self,
    hash: u64,
    expires_at: I,
    mut make_entry: impl FnMut() -> CacheEntry<I>,
  ) -> Result<usize, P::Error> {
    if self.entries.len() >= self.max_entries {
      self.evict_soonest(true);
    }
    let key = match self.entries.insert(make_entry()) {
      Ok(k) => k,
      Err(_) => {
        self.evict_soonest(false);
        self.entries.insert(make_entry())?
      }
    };
    self.index.insert(hash, key);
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
          let h = hash_key(entry.name().as_str(), entry.rtype(), entry.rclass());
          self.index.remove(h, key);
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
    let hash = hash_key(name.as_str(), rtype, rclass);
    self
      .index
      .find_key(hash, |key| {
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
    let hash = hash_key(name.as_str(), rtype, rclass);
    let mut count = 0usize;
    self.index.for_each_key(hash, |key| {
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
