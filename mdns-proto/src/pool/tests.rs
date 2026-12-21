#[cfg(feature = "slab")]
#[allow(clippy::unwrap_used)]
mod tests_fixed {
  use super::super::Pool;
  // The test-only `FixedPool` (a capacity-`N` slab) exercises the FALLIBLE `Pool`
  // contract — `insert`/`vacant_key`/`with_capacity` error when full — which the
  // infallible `slab::Slab` impl below cannot. UFCS keeps the call sites explicit.
  type P4 = super::super::FixedPool<u32, 4>;
  type P2 = super::super::FixedPool<u32, 2>;

  #[test]
  fn insert_get_remove_roundtrip() {
    let mut p: P4 = Pool::<u32>::new();
    assert_eq!(Pool::len(&p), 0);
    let k0 = Pool::insert(&mut p, 10).unwrap();
    let k1 = Pool::insert(&mut p, 20).unwrap();
    assert_eq!(Pool::get(&p, k0), Some(&10));
    assert_eq!(Pool::get(&p, k1), Some(&20));
    assert_eq!(Pool::len(&p), 2);
    let removed = Pool::try_remove(&mut p, k0);
    assert_eq!(removed, Some(10));
    assert_eq!(Pool::get(&p, k0), None);
    assert_eq!(Pool::len(&p), 1);
  }

  #[test]
  fn capacity_exhaustion_returns_error() {
    let mut p: P2 = Pool::<u32>::new();
    assert!(Pool::insert(&mut p, 1).is_ok());
    assert!(Pool::insert(&mut p, 2).is_ok());
    let err = Pool::insert(&mut p, 3).unwrap_err();
    assert_eq!(err, super::super::FixedPoolFull);
    #[cfg(any(feature = "alloc", feature = "std"))]
    assert_eq!(std::format!("{err}"), "fixed pool capacity exhausted");
    // Full pool: vacant_key reports exhaustion too.
    assert!(Pool::vacant_key(&p).is_err());
  }

  #[test]
  fn with_capacity_vacant_empty_and_iters() {
    assert!(<P2 as Pool<u32>>::with_capacity(2).is_ok());
    assert!(<P2 as Pool<u32>>::with_capacity(3).is_err()); // > N

    let mut p: P4 = Pool::<u32>::new();
    assert!(Pool::is_empty(&p));
    assert_eq!(Pool::vacant_key(&p), Ok(0));
    let k0 = Pool::insert(&mut p, 1).unwrap();
    let k1 = Pool::insert(&mut p, 2).unwrap();
    assert!(!Pool::is_empty(&p));
    assert_eq!(Pool::vacant_key(&p), Ok(2)); // next free slot past the tail

    *Pool::get_mut(&mut p, k0).unwrap() += 100;
    let mut sum = 0;
    for (_, v) in Pool::iter(&p) {
      sum += *v;
    }
    assert_eq!(sum, 101 + 2);
    for (_, v) in Pool::iter_mut(&mut p) {
      *v += 1;
    }
    assert_eq!(Pool::get(&p, k0), Some(&102));
    assert_eq!(Pool::get(&p, k1), Some(&3));

    Pool::try_remove(&mut p, k0); // hole at 0
    assert_eq!(Pool::vacant_key(&p), Ok(0)); // reuses the hole
  }
}

#[cfg(feature = "slab")]
#[allow(clippy::unwrap_used)]
mod tests_slab {
  use super::super::Pool;

  #[test]
  fn slab_pool_trait_capacity_vacant_empty() {
    let mut p: slab::Slab<u32> = Pool::with_capacity(4).unwrap();
    assert!(Pool::is_empty(&p));
    assert_eq!(Pool::vacant_key(&p), Ok(0));
    let _ = Pool::insert(&mut p, 7).unwrap();
    assert!(!Pool::is_empty(&p));
  }

  #[test]
  fn slab_cursor_matches_iter_and_stops_at_remaining() {
    // Large pre-allocated capacity with only two sparse live entries: the
    // cursor must visit both in iter() order and stop as soon as `remaining`
    // hits zero rather than scanning empty tail capacity.
    let mut p: slab::Slab<u32> = Pool::with_capacity(1024).unwrap();
    let k0 = Pool::insert(&mut p, 10).unwrap();
    let k1 = Pool::insert(&mut p, 20).unwrap();
    let k2 = Pool::insert(&mut p, 30).unwrap();
    assert_eq!(Pool::try_remove(&mut p, k1), Some(20));

    let mut cur = Pool::cursor(&p);
    assert_eq!(Pool::next_entry(&p, &mut cur), Some((k0, &10)));
    assert_eq!(Pool::next_entry(&p, &mut cur), Some((k2, &30)));
    assert_eq!(Pool::next_entry(&p, &mut cur), None);
    assert_eq!(Pool::next_entry(&p, &mut cur), None);

    let mut cur = Pool::cursor(&p);
    while let Some((_, v)) = Pool::next_entry_mut(&mut p, &mut cur) {
      *v += 5;
    }
    assert_eq!(Pool::get(&p, k0), Some(&15));
    assert_eq!(Pool::get(&p, k2), Some(&35));
  }
}

#[allow(clippy::unwrap_used)]
mod tests_array_pool {
  use super::super::{ArrayPool, ArrayPoolFull, Pool};

  #[test]
  fn array_pool_roundtrip_capacity_and_iterators() {
    assert!(<ArrayPool<u32, 2> as Pool<u32>>::with_capacity(2).is_ok());
    let cap_err = <ArrayPool<u32, 2> as Pool<u32>>::with_capacity(3).unwrap_err();
    assert_eq!(cap_err, ArrayPoolFull);
    #[cfg(any(feature = "alloc", feature = "std"))]
    assert_eq!(std::format!("{cap_err}"), "array pool capacity exhausted");

    let mut p: ArrayPool<u32, 3> = ArrayPool::default();
    assert!(p.is_empty());
    assert_eq!(p.len(), 0);
    assert_eq!(p.vacant_key(), Ok(0));

    let k0 = p.insert(10).unwrap();
    let k1 = p.insert(20).unwrap();
    let k2 = p.insert(30).unwrap();
    assert_eq!(p.len(), 3);
    assert!(!p.is_empty());
    assert_eq!(p.vacant_key(), Err(ArrayPoolFull));
    assert_eq!(p.insert(40), Err(ArrayPoolFull));

    assert_eq!(p.try_remove(k1), Some(20));
    assert_eq!(p.try_remove(k1), None);
    assert_eq!(p.try_remove(99), None);
    assert_eq!(p.len(), 2);
    assert_eq!(p.vacant_key(), Ok(k1));

    *p.get_mut(k0).unwrap() += 5;
    assert_eq!(p.get(k0), Some(&15));
    assert_eq!(p.get(k1), None);
    assert_eq!(p.get(k2), Some(&30));

    let mut sum = 0u32;
    for (_, v) in p.iter() {
      sum += *v;
    }
    assert_eq!(sum, 45);

    for (_, v) in p.iter_mut() {
      *v *= 2;
    }
    assert_eq!(p.get(k0), Some(&30));
    assert_eq!(p.get(k2), Some(&60));

    let k1_reused = p.insert(99).unwrap();
    assert_eq!(k1_reused, k1);
    assert_eq!(p.len(), 3);
    assert!(p.preserves_insertion_order());
    let mut it = p.iter();
    assert_eq!(it.size_hint(), (3, Some(3)));
    assert_eq!(it.next(), Some((k0, &30)));
    assert_eq!(it.next(), Some((k2, &60)));
    assert_eq!(it.next(), Some((k1_reused, &99)));
    assert_eq!(it.next(), None);
  }

  #[test]
  fn array_pool_preserves_fifo_order_across_slot_reuse_and_zero_cap() {
    let mut zero: ArrayPool<u32, 0> = Pool::new();
    assert!(zero.preserves_insertion_order());
    assert!(zero.is_empty());
    assert_eq!(zero.vacant_key(), Err(ArrayPoolFull));
    assert_eq!(zero.insert(1), Err(ArrayPoolFull));
    assert_eq!(zero.try_remove(0), None);
    assert_eq!(zero.iter().next(), None);
    assert_eq!(zero.iter_mut().next(), None);

    let mut p: ArrayPool<u32, 3> = Pool::new();
    let k0 = p.insert(10).unwrap();
    let k1 = p.insert(20).unwrap();
    let k2 = p.insert(30).unwrap();
    assert_eq!((k0, k1, k2), (0, 1, 2));

    // Remove head (0), then reuse slot 0 -> order must be [1, 2, 0].
    assert_eq!(p.try_remove(k0), Some(10));
    let k0_reused = p.insert(40).unwrap();
    assert_eq!(k0_reused, 0);
    let mut it = p.iter();
    assert_eq!(it.next(), Some((1, &20)));
    assert_eq!(it.next(), Some((2, &30)));
    assert_eq!(it.next(), Some((0, &40)));
    assert_eq!(it.next(), None);

    // Remove tail (0), then head (1), leaving only 2, then drain to empty.
    assert_eq!(p.try_remove(0), Some(40));
    assert_eq!(p.try_remove(1), Some(20));
    assert_eq!(p.iter().next(), Some((2, &30)));
    assert_eq!(p.try_remove(2), Some(30));
    assert!(p.is_empty());
    assert_eq!(p.iter().next(), None);
  }

  #[test]
  fn array_pool_cursor_preserves_fifo_order_for_shared_and_mut_walks() {
    let mut zero: ArrayPool<u32, 0> = Pool::new();
    let mut zcur = zero.cursor();
    assert_eq!(zero.next_entry(&mut zcur), None);
    assert_eq!(zero.next_entry_mut(&mut zcur), None);

    let mut p: ArrayPool<u32, 3> = Pool::new();
    let k0 = p.insert(10).unwrap();
    let k1 = p.insert(20).unwrap();
    let k2 = p.insert(30).unwrap();
    assert_eq!(p.try_remove(k0), Some(10));
    let k0_reused = p.insert(40).unwrap();
    assert_eq!(k0_reused, 0);

    let mut cur = p.cursor();
    assert_eq!(p.next_entry(&mut cur), Some((k1, &20)));
    assert_eq!(p.next_entry(&mut cur), Some((k2, &30)));
    assert_eq!(p.next_entry(&mut cur), Some((k0_reused, &40)));
    assert_eq!(p.next_entry(&mut cur), None);

    let mut cur = p.cursor();
    let mut visited = [0usize; 3];
    let mut n = 0usize;
    while let Some((k, v)) = p.next_entry_mut(&mut cur) {
      visited[n] = k;
      *v += 1;
      n += 1;
    }
    assert_eq!(visited, [k1, k2, k0_reused]);
    assert_eq!(p.get(k1), Some(&21));
    assert_eq!(p.get(k2), Some(&31));
    assert_eq!(p.get(k0_reused), Some(&41));
  }

  #[test]
  fn external_pool_can_implement_o1_cursor_using_pool_cursor_ops() {
    use super::super::PoolCursor;

    struct CustomPool<V> {
      slots: [Option<V>; 4],
      len: usize,
    }

    struct CustomIter<'a, V> {
      slots: &'a [Option<V>; 4],
      idx: usize,
    }

    impl<'a, V> Iterator for CustomIter<'a, V> {
      type Item = (usize, &'a V);

      fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.slots.len() {
          let i = self.idx;
          self.idx += 1;
          if let Some(v) = self.slots[i].as_ref() {
            return Some((i, v));
          }
        }
        None
      }
    }

    struct CustomIterMut<'a, V> {
      inner: core::iter::Enumerate<core::slice::IterMut<'a, Option<V>>>,
    }

    impl<'a, V> Iterator for CustomIterMut<'a, V> {
      type Item = (usize, &'a mut V);

      fn next(&mut self) -> Option<Self::Item> {
        for (i, slot) in self.inner.by_ref() {
          if let Some(v) = slot.as_mut() {
            return Some((i, v));
          }
        }
        None
      }
    }

    impl<V> Pool<V> for CustomPool<V> {
      type Error = super::super::ArrayPoolFull;
      type Iter<'a>
        = CustomIter<'a, V>
      where
        Self: 'a,
        V: 'a;
      type IterMut<'a>
        = CustomIterMut<'a, V>
      where
        Self: 'a,
        V: 'a;

      fn new() -> Self {
        Self {
          slots: [None, None, None, None],
          len: 0,
        }
      }

      fn with_capacity(capacity: usize) -> Result<Self, Self::Error> {
        if capacity > 4 {
          Err(super::super::ArrayPoolFull)
        } else {
          Ok(Self::new())
        }
      }

      fn vacant_key(&self) -> Result<usize, Self::Error> {
        self
          .slots
          .iter()
          .position(Option::is_none)
          .ok_or(super::super::ArrayPoolFull)
      }

      fn is_empty(&self) -> bool {
        self.len == 0
      }

      fn len(&self) -> usize {
        self.len
      }

      fn get(&self, key: usize) -> Option<&V> {
        self.slots.get(key)?.as_ref()
      }

      fn get_mut(&mut self, key: usize) -> Option<&mut V> {
        self.slots.get_mut(key)?.as_mut()
      }

      fn insert(&mut self, value: V) -> Result<usize, Self::Error> {
        let key = self.vacant_key()?;
        self.slots[key] = Some(value);
        self.len += 1;
        Ok(key)
      }

      fn try_remove(&mut self, key: usize) -> Option<V> {
        let removed = self.slots.get_mut(key)?.take()?;
        self.len -= 1;
        Some(removed)
      }

      fn iter(&self) -> Self::Iter<'_> {
        CustomIter {
          slots: &self.slots,
          idx: 0,
        }
      }

      fn iter_mut(&mut self) -> Self::IterMut<'_> {
        CustomIterMut {
          inner: self.slots.iter_mut().enumerate(),
        }
      }

      fn cursor(&self) -> PoolCursor {
        PoolCursor::new(0, self.len)
      }

      fn next_entry(&self, cursor: &mut PoolCursor) -> Option<(usize, &V)> {
        if cursor.remaining() == 0 {
          return None;
        }
        while cursor.pos() < self.slots.len() {
          let idx = cursor.pos();
          cursor.set_pos(idx + 1);
          if let Some(v) = self.slots[idx].as_ref() {
            cursor.advance_remaining();
            return Some((idx, v));
          }
        }
        cursor.finish();
        None
      }

      fn next_entry_mut(&mut self, cursor: &mut PoolCursor) -> Option<(usize, &mut V)> {
        if cursor.remaining() == 0 {
          return None;
        }
        while cursor.pos() < self.slots.len() {
          let idx = cursor.pos();
          cursor.set_pos(idx + 1);
          if self.slots[idx].is_some() {
            cursor.advance_remaining();
            return self.slots[idx].as_mut().map(|v| (idx, v));
          }
        }
        cursor.finish();
        None
      }
    }

    let mut p: CustomPool<u32> = Pool::new();
    let k0 = p.insert(10).unwrap();
    let k1 = p.insert(20).unwrap();
    let k2 = p.insert(30).unwrap();
    assert_eq!(p.try_remove(k1), Some(20));

    let mut cur = p.cursor();
    assert_eq!(p.next_entry(&mut cur), Some((k0, &10)));
    assert_eq!(p.next_entry(&mut cur), Some((k2, &30)));
    assert_eq!(cur.remaining(), 0);
    assert_eq!(p.next_entry(&mut cur), None);

    let mut cur = p.cursor();
    while let Some((_, v)) = p.next_entry_mut(&mut cur) {
      *v += 5;
    }
    assert_eq!(p.get(k0), Some(&15));
    assert_eq!(p.get(k2), Some(&35));
  }
}
