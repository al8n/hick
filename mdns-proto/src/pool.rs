//! Pluggable backing storage for the protocol state machines.
//!
//! [`Pool<V>`] abstracts over slab-like containers so the proto crate can
//! support multiple storage strategies — `slab::Slab` on alloc-capable targets,
//! or caller-defined types — without baking any one choice into the API.

/// Opaque resumption cursor for [`Pool::next_entry`] and
/// [`Pool::next_entry_mut`].
///
/// Lets a caller step through live entries in [`Pool::iter`] order without
/// holding a borrow of the pool across pauses and without re-walking earlier
/// entries. A cursor is valid only while the pool is not mutated structurally
/// (no inserts or removals) between steps.
///
/// External [`Pool`] implementations can use [`PoolCursor::new`],
/// [`PoolCursor::pos`], [`PoolCursor::remaining`], [`PoolCursor::set_pos`],
/// [`PoolCursor::advance_remaining`], and [`PoolCursor::finish`] to implement
/// `O(1)` amortized overrides of [`Pool::cursor`], [`Pool::next_entry`], and
/// [`Pool::next_entry_mut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolCursor {
  pos: usize,
  remaining: usize,
}

impl PoolCursor {
  /// Create a cursor positioned at `pos` with `remaining` live entries left to
  /// visit.
  #[inline]
  pub const fn new(pos: usize, remaining: usize) -> Self {
    Self { pos, remaining }
  }

  /// Current backend-defined cursor position (slot index, list head, or offset).
  #[inline]
  pub const fn pos(self) -> usize {
    self.pos
  }

  /// Number of live entries remaining to be visited.
  #[inline]
  pub const fn remaining(self) -> usize {
    self.remaining
  }

  /// Update the backend-defined cursor position.
  #[inline]
  pub const fn set_pos(&mut self, pos: usize) {
    self.pos = pos;
  }

  /// Decrement the remaining live-entry count by one (saturating at zero).
  #[inline]
  pub const fn advance_remaining(&mut self) {
    self.remaining = self.remaining.saturating_sub(1);
  }

  /// Mark this cursor exhausted (`remaining == 0`).
  #[inline]
  pub const fn finish(&mut self) {
    self.remaining = 0;
  }
}

/// Pre-allocated storage for a uniform data type.
pub trait Pool<V> {
  /// The error type raised when capacity is exhausted or invariants are violated.
  type Error: core::error::Error;

  /// The iterator type returned by [`Pool::iter`].
  type Iter<'a>: Iterator<Item = (usize, &'a V)>
  where
    Self: 'a,
    V: 'a;

  /// The iterator type returned by [`Pool::iter_mut`].
  type IterMut<'a>: Iterator<Item = (usize, &'a mut V)>
  where
    Self: 'a,
    V: 'a;

  /// Returns a new, empty pool.
  fn new() -> Self;

  /// Returns a new pool with the specified capacity.
  ///
  /// Returns an error if the pool cannot hold the specified number of entries.
  fn with_capacity(capacity: usize) -> Result<Self, Self::Error>
  where
    Self: Sized;

  /// Returns the key that would be assigned to the next inserted value.
  ///
  /// Returns an error if the pool is full.
  fn vacant_key(&self) -> Result<usize, Self::Error>;

  /// Returns `true` if the pool contains no values.
  fn is_empty(&self) -> bool;

  /// Returns the number of values currently stored.
  fn len(&self) -> usize;

  /// Returns a reference to the value associated with the given key, or `None`.
  fn get(&self, key: usize) -> Option<&V>;

  /// Returns a mutable reference to the value associated with the given key, or `None`.
  fn get_mut(&mut self, key: usize) -> Option<&mut V>;

  /// Inserts a value, returning the key assigned to it.
  ///
  /// Returns an error if the pool is at capacity.
  fn insert(&mut self, value: V) -> Result<usize, Self::Error>;

  /// Removes the value associated with the given key, returning it if it existed.
  fn try_remove(&mut self, key: usize) -> Option<V>;

  /// Returns an iterator over `(key, &value)` pairs.
  fn iter(&self) -> Self::Iter<'_>;

  /// Returns an iterator over `(key, &mut value)` pairs.
  ///
  /// Enables single-pass eager mutation of multiple pool entries (e.g.
  /// applying an inbound event to every matching entry without
  /// collecting matching keys into a separate Vec).  Required by
  /// `Endpoint::handle` to apply `QueryEvent::Answer` to all matching
  /// owned queries in one pass.
  fn iter_mut(&mut self) -> Self::IterMut<'_>;

  /// Returns `true` if [`Pool::iter`] yields live entries in strict insertion
  /// (FIFO) order even after removals and slot reuse.
  ///
  /// The default returns `false`, which is appropriate for index-ordered pools
  /// such as `slab::Slab`. Fixed-capacity pools such as [`ArrayPool`] override
  /// this to `true` so callers that require FIFO draining avoid extra
  /// bookkeeping allocations.
  #[inline]
  fn preserves_insertion_order(&self) -> bool {
    false
  }

  /// Returns a fresh [`PoolCursor`] positioned at the start of [`Pool::iter`]
  /// order.
  #[inline]
  fn cursor(&self) -> PoolCursor {
    PoolCursor {
      pos: 0,
      remaining: self.len(),
    }
  }

  /// Advances `cursor` by one live entry in [`Pool::iter`] order and returns
  /// its `(key, &value)` pair.
  ///
  /// The default implementation delegates to [`Pool::iter`]; pools such as
  /// [`ArrayPool`] and `slab::Slab` override this for `O(1)` amortized
  /// per-entry resumption without re-walking earlier entries.
  #[inline]
  fn next_entry(&self, cursor: &mut PoolCursor) -> Option<(usize, &V)> {
    if cursor.remaining == 0 {
      return None;
    }
    let item = self.iter().nth(cursor.pos)?;
    cursor.pos = cursor.pos.saturating_add(1);
    cursor.remaining = cursor.remaining.saturating_sub(1);
    Some(item)
  }

  /// Advances `cursor` by one live entry in [`Pool::iter`] order and returns
  /// its `(key, &mut value)` pair.
  ///
  /// Unlike [`Pool::iter_mut`], this yields one mutable reference at a time,
  /// allowing fixed-capacity pools such as [`ArrayPool`] to follow their
  /// intrusive FIFO linkage in `O(1)` per step without `unsafe`.
  #[inline]
  fn next_entry_mut(&mut self, cursor: &mut PoolCursor) -> Option<(usize, &mut V)> {
    if cursor.remaining == 0 {
      return None;
    }
    let key = self.iter().nth(cursor.pos)?.0;
    cursor.pos = cursor.pos.saturating_add(1);
    cursor.remaining = cursor.remaining.saturating_sub(1);
    self.get_mut(key).map(|value| (key, value))
  }
}

/// Capacity error returned when an [`ArrayPool`] is full or asked to reserve
/// more slots than its compile-time capacity `N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArrayPoolFull;

impl core::fmt::Display for ArrayPoolFull {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("array pool capacity exhausted")
  }
}

impl core::error::Error for ArrayPoolFull {}

const ARRAY_POOL_NONE: usize = usize::MAX;

#[derive(Debug)]
struct ArraySlot<V> {
  value: Option<V>,
  prev: usize,
  next: usize,
}

/// Fixed-capacity, fallible, zero-allocation [`Pool`] backed by inline slots
/// with intrusive FIFO linkage.
///
/// Suitable for bare-metal or bounded-memory targets that cannot grow storage
/// dynamically. Constructed without `unsafe` and available in every feature
/// tier, including `--no-default-features`.
///
/// [`Pool::iter`] yields live entries in strict insertion (FIFO) order in
/// `O(len)` time even after removals and slot reuse; [`Pool::iter_mut`] yields
/// live entries in slot index order.
#[derive(Debug)]
pub struct ArrayPool<V, const N: usize> {
  slots: [ArraySlot<V>; N],
  head: usize,
  tail: usize,
  len: usize,
}

impl<V, const N: usize> Default for ArrayPool<V, N> {
  #[inline]
  fn default() -> Self {
    <Self as Pool<V>>::new()
  }
}

/// Immutable iterator over live `(key, &value)` pairs in an [`ArrayPool`],
/// yielded in insertion (FIFO) order.
#[derive(Debug)]
pub struct ArrayPoolIter<'a, V> {
  slots: &'a [ArraySlot<V>],
  next: usize,
  remaining: usize,
}

impl<'a, V> Iterator for ArrayPoolIter<'a, V> {
  type Item = (usize, &'a V);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining == 0 {
      return None;
    }
    let idx = self.next;
    let slot = self.slots.get(idx)?;
    let value = slot.value.as_ref()?;
    self.next = slot.next;
    self.remaining = self.remaining.saturating_sub(1);
    Some((idx, value))
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    (self.remaining, Some(self.remaining))
  }
}

/// Mutable iterator over live `(key, &mut value)` pairs in an [`ArrayPool`].
#[derive(Debug)]
pub struct ArrayPoolIterMut<'a, V> {
  inner: core::iter::Enumerate<core::slice::IterMut<'a, ArraySlot<V>>>,
}

impl<'a, V> Iterator for ArrayPoolIterMut<'a, V> {
  type Item = (usize, &'a mut V);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    for (idx, slot) in self.inner.by_ref() {
      if let Some(v) = slot.value.as_mut() {
        return Some((idx, v));
      }
    }
    None
  }
}

impl<V, const N: usize> Pool<V> for ArrayPool<V, N> {
  type Error = ArrayPoolFull;

  type Iter<'a>
    = ArrayPoolIter<'a, V>
  where
    Self: 'a,
    V: 'a;

  type IterMut<'a>
    = ArrayPoolIterMut<'a, V>
  where
    Self: 'a,
    V: 'a;

  #[inline]
  fn new() -> Self {
    Self {
      slots: core::array::from_fn(|_| ArraySlot {
        value: None,
        prev: ARRAY_POOL_NONE,
        next: ARRAY_POOL_NONE,
      }),
      head: ARRAY_POOL_NONE,
      tail: ARRAY_POOL_NONE,
      len: 0,
    }
  }

  #[inline]
  fn with_capacity(capacity: usize) -> Result<Self, Self::Error>
  where
    Self: Sized,
  {
    if capacity > N {
      Err(ArrayPoolFull)
    } else {
      Ok(Self::new())
    }
  }

  #[inline]
  fn vacant_key(&self) -> Result<usize, Self::Error> {
    self
      .slots
      .iter()
      .position(|slot| slot.value.is_none())
      .ok_or(ArrayPoolFull)
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.len == 0
  }

  #[inline]
  fn len(&self) -> usize {
    self.len
  }

  #[inline]
  fn get(&self, key: usize) -> Option<&V> {
    self.slots.get(key)?.value.as_ref()
  }

  #[inline]
  fn get_mut(&mut self, key: usize) -> Option<&mut V> {
    self.slots.get_mut(key)?.value.as_mut()
  }

  #[inline]
  fn insert(&mut self, value: V) -> Result<usize, Self::Error> {
    let key = self.vacant_key()?;
    let old_tail = self.tail;
    let slot = self.slots.get_mut(key).ok_or(ArrayPoolFull)?;
    slot.value = Some(value);
    slot.prev = old_tail;
    slot.next = ARRAY_POOL_NONE;
    if old_tail == ARRAY_POOL_NONE {
      self.head = key;
    } else if let Some(tail_slot) = self.slots.get_mut(old_tail) {
      tail_slot.next = key;
    }
    self.tail = key;
    self.len = self.len.saturating_add(1);
    Ok(key)
  }

  #[inline]
  fn try_remove(&mut self, key: usize) -> Option<V> {
    let (removed, prev, next) = {
      let slot = self.slots.get_mut(key)?;
      let removed = slot.value.take()?;
      let prev = slot.prev;
      let next = slot.next;
      slot.prev = ARRAY_POOL_NONE;
      slot.next = ARRAY_POOL_NONE;
      (removed, prev, next)
    };
    if prev == ARRAY_POOL_NONE {
      self.head = next;
    } else if let Some(prev_slot) = self.slots.get_mut(prev) {
      prev_slot.next = next;
    }
    if next == ARRAY_POOL_NONE {
      self.tail = prev;
    } else if let Some(next_slot) = self.slots.get_mut(next) {
      next_slot.prev = prev;
    }
    self.len = self.len.saturating_sub(1);
    Some(removed)
  }

  #[inline]
  fn iter(&self) -> Self::Iter<'_> {
    ArrayPoolIter {
      slots: &self.slots,
      next: self.head,
      remaining: self.len,
    }
  }

  #[inline]
  fn iter_mut(&mut self) -> Self::IterMut<'_> {
    ArrayPoolIterMut {
      inner: self.slots.iter_mut().enumerate(),
    }
  }

  #[inline]
  fn preserves_insertion_order(&self) -> bool {
    true
  }

  #[inline]
  fn cursor(&self) -> PoolCursor {
    PoolCursor {
      pos: self.head,
      remaining: self.len,
    }
  }

  #[inline]
  fn next_entry(&self, cursor: &mut PoolCursor) -> Option<(usize, &V)> {
    if cursor.remaining == 0 {
      return None;
    }
    let idx = cursor.pos;
    let slot = self.slots.get(idx)?;
    let value = slot.value.as_ref()?;
    cursor.pos = slot.next;
    cursor.remaining = cursor.remaining.saturating_sub(1);
    Some((idx, value))
  }

  #[inline]
  fn next_entry_mut(&mut self, cursor: &mut PoolCursor) -> Option<(usize, &mut V)> {
    if cursor.remaining == 0 {
      return None;
    }
    let idx = cursor.pos;
    let slot = self.slots.get_mut(idx)?;
    let next = slot.next;
    let value = slot.value.as_mut()?;
    cursor.pos = next;
    cursor.remaining = cursor.remaining.saturating_sub(1);
    Some((idx, value))
  }
}

cfg_heap! {
  /// Bundle of all eight backing [`Pool`] types required by an
  /// [`Endpoint`](crate::Endpoint).
  ///
  /// Condenses [`Endpoint`](crate::Endpoint) from ten generic parameters down to
  /// three (`Endpoint<I, R, P>`), while preserving full static polymorphism over
  /// dynamic (`SlabPools`) and fixed-capacity (`StaticPools`) storage strategies.
  pub trait EndpointPools<I: crate::Instant> {
    /// Backing pool for passive cache entries.
    type Cache: Pool<crate::cache::CacheEntry<I>>;
    /// Backing pool for answers collected by an active [`Query`](crate::Query).
    type Answers: Pool<crate::query::CollectedAnswer>;
    /// Backing pool for pending [`QueryUpdate`](crate::event::QueryUpdate) notifications.
    type QueryUpdates: Pool<crate::event::QueryUpdate>;
    /// Backing pool for pending [`Transmit`](crate::transmit::Transmit) descriptors.
    type Transmits: Pool<crate::transmit::Transmit>;
    /// Backing pool for pending [`ServiceUpdate`](crate::event::ServiceUpdate) notifications.
    type ServiceUpdates: Pool<crate::event::ServiceUpdate>;
    /// Backing pool for registered [`ServiceRoute`](crate::endpoint::ServiceRoute)s.
    type Services: Pool<crate::endpoint::ServiceRoute<I, Self::Transmits, Self::ServiceUpdates>>;
    /// Backing pool for active [`Query`](crate::Query) state machines.
    type Queries: Pool<crate::query::Query<I, Self::Answers, Self::QueryUpdates>>;
    /// Backing pool for pending [`EndpointEventEntry`](crate::endpoint::EndpointEventEntry) values.
    type EndpointEvents: Pool<crate::endpoint::EndpointEventEntry>;
  }

  /// Dynamic [`slab::Slab`]-backed [`EndpointPools`] implementation for
  /// alloc-capable targets.
  #[cfg(feature = "slab")]
  #[cfg_attr(docsrs, doc(cfg(feature = "slab")))]
  #[derive(Debug, Default, Clone, Copy)]
  pub struct SlabPools;

  #[cfg(feature = "slab")]
  #[cfg_attr(docsrs, doc(cfg(feature = "slab")))]
  impl<I: crate::Instant> EndpointPools<I> for SlabPools {
    type Cache = slab::Slab<crate::cache::CacheEntry<I>>;
    type Answers = slab::Slab<crate::query::CollectedAnswer>;
    type QueryUpdates = slab::Slab<crate::event::QueryUpdate>;
    type Transmits = slab::Slab<crate::transmit::Transmit>;
    type ServiceUpdates = slab::Slab<crate::event::ServiceUpdate>;
    type Services = slab::Slab<crate::endpoint::ServiceRoute<I, Self::Transmits, Self::ServiceUpdates>>;
    type Queries = slab::Slab<crate::query::Query<I, Self::Answers, Self::QueryUpdates>>;
    type EndpointEvents = slab::Slab<crate::endpoint::EndpointEventEntry>;
  }

  /// Fixed-capacity [`ArrayPool`]-backed [`EndpointPools`] implementation for
  /// bounded-memory or embedded targets.
  #[derive(Debug, Default, Clone, Copy)]
  pub struct StaticPools<
    const CACHE: usize,
    const SERVICES: usize,
    const QUERIES: usize,
    const EVENTS: usize,
    const ANSWERS: usize,
    const QUERY_UPDATES: usize,
    const TRANSMITS: usize,
    const SERVICE_UPDATES: usize,
  >;

  impl<
    I: crate::Instant,
    const CACHE: usize,
    const SERVICES: usize,
    const QUERIES: usize,
    const EVENTS: usize,
    const ANSWERS: usize,
    const QUERY_UPDATES: usize,
    const TRANSMITS: usize,
    const SERVICE_UPDATES: usize,
  > EndpointPools<I>
    for StaticPools<
      CACHE,
      SERVICES,
      QUERIES,
      EVENTS,
      ANSWERS,
      QUERY_UPDATES,
      TRANSMITS,
      SERVICE_UPDATES,
    >
  {
    type Cache = ArrayPool<crate::cache::CacheEntry<I>, CACHE>;
    type Answers = ArrayPool<crate::query::CollectedAnswer, ANSWERS>;
    type QueryUpdates = ArrayPool<crate::event::QueryUpdate, QUERY_UPDATES>;
    type Transmits = ArrayPool<crate::transmit::Transmit, TRANSMITS>;
    type ServiceUpdates = ArrayPool<crate::event::ServiceUpdate, SERVICE_UPDATES>;
    type Services =
      ArrayPool<crate::endpoint::ServiceRoute<I, Self::Transmits, Self::ServiceUpdates>, SERVICES>;
    type Queries = ArrayPool<crate::query::Query<I, Self::Answers, Self::QueryUpdates>, QUERIES>;
    type EndpointEvents = ArrayPool<crate::endpoint::EndpointEventEntry, EVENTS>;
  }
}

#[cfg(feature = "slab")]
#[cfg_attr(docsrs, doc(cfg(feature = "slab")))]
impl<T> Pool<T> for slab::Slab<T> {
  type Error = core::convert::Infallible;

  type Iter<'a>
    = slab::Iter<'a, T>
  where
    Self: 'a;

  type IterMut<'a>
    = slab::IterMut<'a, T>
  where
    Self: 'a;

  #[inline]
  fn new() -> Self {
    slab::Slab::new()
  }

  #[inline]
  fn with_capacity(capacity: usize) -> Result<Self, Self::Error>
  where
    Self: Sized,
  {
    Ok(slab::Slab::with_capacity(capacity))
  }

  #[inline]
  fn vacant_key(&self) -> Result<usize, Self::Error> {
    Ok(slab::Slab::vacant_key(self))
  }

  #[inline]
  fn is_empty(&self) -> bool {
    slab::Slab::is_empty(self)
  }

  #[inline]
  fn len(&self) -> usize {
    slab::Slab::len(self)
  }

  #[inline]
  fn get(&self, key: usize) -> Option<&T> {
    slab::Slab::get(self, key)
  }

  #[inline]
  fn get_mut(&mut self, key: usize) -> Option<&mut T> {
    slab::Slab::get_mut(self, key)
  }

  #[inline]
  fn insert(&mut self, value: T) -> Result<usize, Self::Error> {
    Ok(slab::Slab::insert(self, value))
  }

  #[inline]
  fn try_remove(&mut self, key: usize) -> Option<T> {
    slab::Slab::try_remove(self, key)
  }

  #[inline]
  fn iter(&self) -> Self::Iter<'_> {
    slab::Slab::iter(self)
  }

  #[inline]
  fn iter_mut(&mut self) -> Self::IterMut<'_> {
    slab::Slab::iter_mut(self)
  }

  #[inline]
  fn next_entry(&self, cursor: &mut PoolCursor) -> Option<(usize, &T)> {
    if cursor.remaining == 0 {
      return None;
    }
    let cap = slab::Slab::capacity(self);
    while cursor.pos < cap {
      let key = cursor.pos;
      cursor.pos = cursor.pos.saturating_add(1);
      if let Some(value) = slab::Slab::get(self, key) {
        cursor.remaining = cursor.remaining.saturating_sub(1);
        return Some((key, value));
      }
    }
    cursor.remaining = 0;
    None
  }

  #[inline]
  fn next_entry_mut(&mut self, cursor: &mut PoolCursor) -> Option<(usize, &mut T)> {
    if cursor.remaining == 0 {
      return None;
    }
    let cap = slab::Slab::capacity(self);
    while cursor.pos < cap {
      let key = cursor.pos;
      cursor.pos = cursor.pos.saturating_add(1);
      if slab::Slab::contains(self, key) {
        cursor.remaining = cursor.remaining.saturating_sub(1);
        return slab::Slab::get_mut(self, key).map(|value| (key, value));
      }
    }
    cursor.remaining = 0;
    None
  }
}

/// Test-only fixed-capacity, FALLIBLE [`Pool`] — a [`slab::Slab`] capped at `N`.
/// Stands in for the removed `heapless` backend so the `Pool` fallible contract
/// and the cache's reactive-eviction-on-capacity-error path stay covered without
/// a `heapless` dependency. Reuses slab's iterators.
#[cfg(all(test, feature = "slab"))]
pub(crate) struct FixedPool<V, const N: usize>(slab::Slab<V>);

/// Capacity error for [`FixedPool`].
#[cfg(all(test, feature = "slab"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FixedPoolFull;

#[cfg(all(test, feature = "slab"))]
impl core::fmt::Display for FixedPoolFull {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("fixed pool capacity exhausted")
  }
}

#[cfg(all(test, feature = "slab"))]
impl core::error::Error for FixedPoolFull {}

#[cfg(all(test, feature = "slab"))]
impl<V, const N: usize> Pool<V> for FixedPool<V, N> {
  type Error = FixedPoolFull;

  type Iter<'a>
    = slab::Iter<'a, V>
  where
    Self: 'a;

  type IterMut<'a>
    = slab::IterMut<'a, V>
  where
    Self: 'a;

  fn new() -> Self {
    Self(slab::Slab::new())
  }

  fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
    if capacity > N {
      Err(FixedPoolFull)
    } else {
      Ok(Self(slab::Slab::new()))
    }
  }

  fn vacant_key(&self) -> Result<usize, Self::Error> {
    if slab::Slab::len(&self.0) >= N {
      Err(FixedPoolFull)
    } else {
      Ok(slab::Slab::vacant_key(&self.0))
    }
  }

  fn is_empty(&self) -> bool {
    slab::Slab::is_empty(&self.0)
  }

  fn len(&self) -> usize {
    slab::Slab::len(&self.0)
  }

  fn get(&self, key: usize) -> Option<&V> {
    slab::Slab::get(&self.0, key)
  }

  fn get_mut(&mut self, key: usize) -> Option<&mut V> {
    slab::Slab::get_mut(&mut self.0, key)
  }

  fn insert(&mut self, value: V) -> Result<usize, Self::Error> {
    if slab::Slab::len(&self.0) >= N {
      return Err(FixedPoolFull);
    }
    Ok(slab::Slab::insert(&mut self.0, value))
  }

  fn try_remove(&mut self, key: usize) -> Option<V> {
    slab::Slab::try_remove(&mut self.0, key)
  }

  fn iter(&self) -> Self::Iter<'_> {
    slab::Slab::iter(&self.0)
  }

  fn iter_mut(&mut self) -> Self::IterMut<'_> {
    slab::Slab::iter_mut(&mut self.0)
  }

  fn next_entry(&self, cursor: &mut PoolCursor) -> Option<(usize, &V)> {
    <slab::Slab<V> as Pool<V>>::next_entry(&self.0, cursor)
  }

  fn next_entry_mut(&mut self, cursor: &mut PoolCursor) -> Option<(usize, &mut V)> {
    <slab::Slab<V> as Pool<V>>::next_entry_mut(&mut self.0, cursor)
  }
}

#[cfg(test)]
mod tests;
