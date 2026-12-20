//! Incremental mDNS message encoder with bounded compression table.
//!
//! The builder writes into a caller-supplied `&mut [u8]` and tracks the
//! number of bytes used. A const-generic `CompressionTable<COMP_N>` records
//! up to `COMP_N` name-offset entries for back-references; names beyond
//! capacity or past [`MAX_COMPRESSION_OFFSET`] are written uncompressed
//! (legal per RFC 1035 §4.1.4 — slightly larger output).
//!
//! Works on every feature tier, including bare `no_std` without an allocator,
//! via the `push_*_str` methods. When a heap tier (`alloc`, `std`, or
//! `no-atomic`) is enabled, matching `push_*` methods accepting `&Name` are
//! also provided.

use super::{HEADER_SIZE, Header, NameRef, ResourceClass, ResourceType};
cfg_heap! {
  use crate::Name;
}
use crate::{
  constants::{MAX_LABEL_BYTES, MAX_NAME_BYTES, MAX_POINTER_HOPS},
  error::{BufferTooSmallDetail, EncodeError},
  name::{LabelTooLongDetail, NameError, NameTooLongDetail, validate_name},
};

/// Default compression-table size used by [`MessageBuilder`] when the user
/// doesn't override.
pub const DEFAULT_COMPRESSION_TABLE: usize = 32;

/// Maximum byte offset representable by a 14-bit DNS name compression pointer
/// (`0x3FFF` = 16,383, RFC 1035 §4.1.4).
///
/// Suffixes written at offsets `>= 0x4000` are never inserted into
/// [`CompressionTable`] and are encoded uncompressed rather than silently
/// truncating the top two offset bits.
pub const MAX_COMPRESSION_OFFSET: usize = 0x3FFF;

/// Bounded compression table — stores `(name-bytes-hash, offset-in-message)`
/// pairs as back-references. Hashes (instead of names) so encoding runs with
/// zero heap allocation; [`MessageBuilder`] verifies the stored wire name in
/// the output buffer before emitting any compression pointer.
#[derive(Debug, Copy, Clone)]
pub struct CompressionTable<const COMP_N: usize> {
  entries: [(u64, u16); COMP_N],
  used: usize,
}

impl<const COMP_N: usize> CompressionTable<COMP_N> {
  /// Empty compression table.
  pub const fn new() -> Self {
    Self {
      entries: [(0, 0); COMP_N],
      used: 0,
    }
  }

  /// Looks up the first recorded offset for a name hash, if known.
  pub fn lookup(&self, hash: u64) -> Option<u16> {
    let mut i = 0usize;
    while i < self.used {
      let entry = self.entries.get(i)?;
      if entry.0 == hash {
        return Some(entry.1);
      }
      i = i.saturating_add(1);
    }
    None
  }

  /// Iterates every slot with `entry.0 == hash` and returns the first offset
  /// whose wire bytes satisfy `predicate`, ensuring hash collisions never
  /// produce a bogus compression pointer or mask a later exact match.
  pub(crate) fn lookup_verified<F>(&self, hash: u64, mut predicate: F) -> Option<u16>
  where
    F: FnMut(u16) -> bool,
  {
    let mut i = 0usize;
    while i < self.used {
      let entry = self.entries.get(i)?;
      if entry.0 == hash && predicate(entry.1) {
        return Some(entry.1);
      }
      i = i.saturating_add(1);
    }
    None
  }

  /// Records a `(hash, offset)` pair. Silently drops the entry if the table
  /// is full or if `offset` exceeds [`MAX_COMPRESSION_OFFSET`] (legal — yields
  /// a larger but valid message).
  pub fn insert(&mut self, hash: u64, offset: u16) {
    if usize::from(offset) > MAX_COMPRESSION_OFFSET {
      return;
    }
    if self.used < COMP_N
      && let Some(slot) = self.entries.get_mut(self.used)
    {
      *slot = (hash, offset);
      self.used = self.used.saturating_add(1);
    }
  }
}

impl<const COMP_N: usize> Default for CompressionTable<COMP_N> {
  fn default() -> Self {
    Self::new()
  }
}

/// Deterministic FNV-1a hash of a DNS suffix (the remaining labels at a
/// given position), case-insensitive. Used by the compression table.
// FNV-1a XOR/wrapping multiply cannot overflow; bit ops trigger clippy's
// arithmetic_side_effects restriction lint.
#[allow(clippy::arithmetic_side_effects)]
fn hash_suffix(labels: &[&[u8]]) -> u64 {
  const FNV_BASIS: u64 = 0xcbf29ce484222325;
  const FNV_PRIME: u64 = 0x100000001b3;
  let mut h: u64 = FNV_BASIS;
  for label in labels {
    for &b in *label {
      h ^= b.to_ascii_lowercase() as u64;
      h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= b'.' as u64;
    h = h.wrapping_mul(FNV_PRIME);
  }
  h
}

/// An opaque snapshot of a [`MessageBuilder`]'s full encode state — write
/// cursor, header counts, and compression-table size. Used to speculatively
/// append an OPTIONAL record group (e.g. an RFC 6762 §6.1 NSEC) and roll back
/// cleanly if it does not fit, without discarding records already written.
#[derive(Copy, Clone)]
pub struct BuilderCheckpoint {
  cursor: usize,
  header: Header,
  compression_used: usize,
}

/// Incremental mDNS message encoder.
pub struct MessageBuilder<'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  out: &'a mut [u8],
  cursor: usize,
  header: Header,
  compression: CompressionTable<COMP_N>,
}

impl<'a, const COMP_N: usize> MessageBuilder<'a, COMP_N> {
  /// Begin building. Reserves the 12-byte header slot and finalises it on
  /// [`Self::finish`].
  pub fn try_new(out: &'a mut [u8], header: Header) -> Result<Self, EncodeError> {
    if out.len() < HEADER_SIZE {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        HEADER_SIZE,
        out.len(),
      )));
    }
    Ok(Self {
      out,
      cursor: HEADER_SIZE,
      header,
      compression: CompressionTable::new(),
    })
  }

  /// Snapshot the full encode state — cursor, header counts, and
  /// compression-table size (see [`BuilderCheckpoint`]).
  pub fn checkpoint(&self) -> BuilderCheckpoint {
    BuilderCheckpoint {
      cursor: self.cursor,
      header: self.header,
      compression_used: self.compression.used,
    }
  }

  /// Roll back to a [`Self::checkpoint`], fully restoring the encode state: the
  /// write cursor, the header counts, AND the compression table — entries
  /// recorded after the snapshot are dropped. Without truncating the
  /// table, a later name write could emit a back-reference pointer into the
  /// rolled-back (now-overwritten) region and corrupt the message; restoring
  /// `used` makes those stale entries invisible to lookup, so appending after
  /// a restore is safe.
  pub fn restore(&mut self, cp: BuilderCheckpoint) {
    self.cursor = cp.cursor;
    self.header = cp.header;
    self.compression.used = cp.compression_used;
  }

  /// Runs `f` atomically against the builder state, enforcing the 16-bit DNS
  /// message-length limit (`u16::MAX`) before committing and restoring cursor,
  /// header, and compression table on any error.
  fn transactional<F>(&mut self, f: F) -> Result<(), EncodeError>
  where
    F: FnOnce(&mut Self) -> Result<(), EncodeError>,
  {
    let cp = self.checkpoint();
    let res = f(self).and_then(|()| {
      let _ = u16::try_from(self.cursor)?;
      Ok(())
    });
    match res {
      Ok(()) => Ok(()),
      Err(err) => {
        self.restore(cp);
        Err(err)
      }
    }
  }

  // ── Bare `no_std` / `no_alloc` writers (accept `&str` names) ────────

  /// Append a question to the message using a dotted DNS name string.
  pub fn push_question_str(
    &mut self,
    name: &str,
    qtype: ResourceType,
    qclass: ResourceClass,
    unicast_response: bool,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.question_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(qtype.to_u16())?;
      let class_raw = qclass.to_u16()
        | if unicast_response {
          super::resource_class::UNICAST_RESPONSE_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.header.set_question_count(next_count);
      Ok(())
    })
  }

  /// Append an A record answer using a dotted DNS name string.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2, bit 15
  /// of the class field) is set. Set this for unique records (A/AAAA/SRV/TXT
  /// owned by a single host); leave clear for shared records such as PTR.
  pub fn push_a_answer_str(
    &mut self,
    name: &str,
    ttl: u32,
    addr: core::net::Ipv4Addr,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.answer_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::A.to_u16())?;
      let class_raw = ResourceClass::In.to_u16()
        | if cache_flush {
          super::resource_class::CACHE_FLUSH_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.write_u32(ttl)?;
      b.write_u16(4)?;
      b.write_slice(&addr.octets())?;
      b.header.set_answer_count(next_count);
      Ok(())
    })
  }

  /// Append an AAAA record answer using a dotted DNS name string.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// Unique records such as AAAA should always set this.
  pub fn push_aaaa_answer_str(
    &mut self,
    name: &str,
    ttl: u32,
    addr: core::net::Ipv6Addr,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.answer_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::AAAA.to_u16())?;
      let class_raw = ResourceClass::In.to_u16()
        | if cache_flush {
          super::resource_class::CACHE_FLUSH_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.write_u32(ttl)?;
      b.write_u16(16)?;
      b.write_slice(&addr.octets())?;
      b.header.set_answer_count(next_count);
      Ok(())
    })
  }

  /// Append an SRV record answer using dotted DNS name strings.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// SRV records are unique and should always set this.
  // SRV records carry seven wire/mDNS fields (owner, TTL, priority, weight,
  // port, target, cache-flush) so all parameters are required.
  #[allow(clippy::too_many_arguments)]
  pub fn push_srv_answer_str(
    &mut self,
    name: &str,
    ttl: u32,
    priority: u16,
    weight: u16,
    port: u16,
    target: &str,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.answer_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Srv.to_u16())?;
      let class_raw = ResourceClass::In.to_u16()
        | if cache_flush {
          super::resource_class::CACHE_FLUSH_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_u16(priority)?;
      b.write_u16(weight)?;
      b.write_u16(port)?;
      b.write_name_str(target)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_answer_count(next_count);
      Ok(())
    })
  }

  /// Append a TXT record answer using a dotted DNS name string.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// TXT records are unique and should always set this.
  pub fn push_txt_answer_str<I, S>(
    &mut self,
    name: &str,
    ttl: u32,
    segments: I,
    cache_flush: bool,
  ) -> Result<(), EncodeError>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.answer_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Txt.to_u16())?;
      let class_raw = ResourceClass::In.to_u16()
        | if cache_flush {
          super::resource_class::CACHE_FLUSH_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_txt_rdata(segments)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_answer_count(next_count);
      Ok(())
    })
  }

  /// Append a PTR record answer using dotted DNS name strings.
  pub fn push_ptr_answer_str(
    &mut self,
    name: &str,
    ttl: u32,
    target: &str,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.answer_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Ptr.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_name_str(target)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_answer_count(next_count);
      Ok(())
    })
  }

  // ── Bare authority-section record writers ───────────────────────────

  /// Append an A record to the authority section using a dotted DNS name string.
  pub fn push_a_authority_str(
    &mut self,
    name: &str,
    ttl: u32,
    addr: core::net::Ipv4Addr,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.authority_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::A.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      b.write_u16(4)?;
      b.write_slice(&addr.octets())?;
      b.header.set_authority_count(next_count);
      Ok(())
    })
  }

  /// Append an AAAA record to the authority section using a dotted DNS name string.
  pub fn push_aaaa_authority_str(
    &mut self,
    name: &str,
    ttl: u32,
    addr: core::net::Ipv6Addr,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.authority_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::AAAA.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      b.write_u16(16)?;
      b.write_slice(&addr.octets())?;
      b.header.set_authority_count(next_count);
      Ok(())
    })
  }

  /// Append an SRV record to the authority section using dotted DNS name strings.
  pub fn push_srv_authority_str(
    &mut self,
    name: &str,
    ttl: u32,
    priority: u16,
    weight: u16,
    port: u16,
    target: &str,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.authority_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Srv.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_u16(priority)?;
      b.write_u16(weight)?;
      b.write_u16(port)?;
      b.write_name_str(target)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_authority_count(next_count);
      Ok(())
    })
  }

  /// Append a TXT record to the authority section using a dotted DNS name string.
  pub fn push_txt_authority_str<I, S>(
    &mut self,
    name: &str,
    ttl: u32,
    segments: I,
  ) -> Result<(), EncodeError>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.authority_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Txt.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_txt_rdata(segments)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_authority_count(next_count);
      Ok(())
    })
  }

  /// Append a PTR record to the authority section using dotted DNS name strings.
  pub fn push_ptr_authority_str(
    &mut self,
    name: &str,
    ttl: u32,
    target: &str,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.authority_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Ptr.to_u16())?;
      b.write_u16(ResourceClass::In.to_u16())?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      b.write_name_str(target)?;
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_authority_count(next_count);
      Ok(())
    })
  }

  /// Append an NSEC record to the **additional** section (RFC 6762 §6.1,
  /// "negative responses") using a dotted DNS name string. `present_types`
  /// lists the resource-record types that DO exist at `name` — e.g. `[A]` for
  /// an IPv4-only host, or `[SRV, TXT]` for a service instance. Every type must
  /// be `< 256` so it maps into RFC 4034 §4.1.2 window block 0; any `>= 256`
  /// entry is ignored.
  ///
  /// `cache_flush` — set for the unique RRset this NSEC asserts (RFC 6762
  /// §10.2), as the host/instance records it describes are themselves unique.
  pub fn push_nsec_additional_str(
    &mut self,
    name: &str,
    ttl: u32,
    present_types: &[u16],
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.transactional(|b| {
      let next_count = u16::try_from(u32::from(b.header.additional_count()).saturating_add(1))?;
      b.write_name_str(name)?;
      b.write_u16(ResourceType::Nsec.to_u16())?;
      let class_raw = ResourceClass::In.to_u16()
        | if cache_flush {
          super::resource_class::CACHE_FLUSH_BIT
        } else {
          0
        };
      b.write_u16(class_raw)?;
      b.write_u32(ttl)?;
      let len_offset = b.cursor;
      b.write_u16(0)?;
      let rdata_start = b.cursor;
      // RFC 6762 §6.1: the NSEC "Next Domain Name" is the owner name itself.
      b.write_name_str(name)?;
      // Type bitmap (RFC 4034 §4.1.2). Every mDNS type we assert (A=1, TXT=16,
      // AAAA=28, SRV=33) lives in window block 0 (types 0..=255), so a single
      // window suffices. Bit for type T = byte (T/8), mask 0x80 >> (T%8).
      let mut bitmap = [0u8; 32];
      let mut max_byte: Option<usize> = None;
      // `t < 256` bounds `t >> 3` to 0..=31 and `t & 0x07` to 0..=7.
      #[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
      for &t in present_types {
        if t >= 256 {
          continue;
        }
        let byte_idx = (t >> 3) as usize;
        let mask = 0x80u8 >> (t & 0x07);
        if let Some(slot) = bitmap.get_mut(byte_idx) {
          *slot |= mask;
          max_byte = Some(max_byte.map_or(byte_idx, |m| m.max(byte_idx)));
        }
      }
      if let Some(max_byte) = max_byte {
        let blen = max_byte.saturating_add(1);
        // `blen` is in 1..=32 because `max_byte < 32`.
        #[allow(clippy::cast_possible_truncation)]
        b.write_slice(&[0, blen as u8])?;
        if let Some(slice) = bitmap.get(..blen) {
          b.write_slice(slice)?;
        }
      }
      b.patch_rdlen(len_offset, rdata_start)?;
      b.header.set_additional_count(next_count);
      Ok(())
    })
  }

  // ── Heap-tier `&Name` convenience writers ───────────────────────────

  cfg_heap! {
  /// Append a question to the message.
  pub fn push_question(
    &mut self,
    name: &Name,
    qtype: ResourceType,
    qclass: ResourceClass,
    unicast_response: bool,
  ) -> Result<(), EncodeError> {
    self.push_question_str(name.as_str(), qtype, qclass, unicast_response)
  }

  /// Append an A record answer.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2, bit 15
  /// of the class field) is set. Set this for unique records (A/AAAA/SRV/TXT
  /// owned by a single host); leave clear for shared records such as PTR.
  pub fn push_a_answer(
    &mut self,
    name: &Name,
    ttl: u32,
    addr: core::net::Ipv4Addr,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.push_a_answer_str(name.as_str(), ttl, addr, cache_flush)
  }

  /// Append an AAAA record answer.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// Unique records such as AAAA should always set this.
  pub fn push_aaaa_answer(
    &mut self,
    name: &Name,
    ttl: u32,
    addr: core::net::Ipv6Addr,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.push_aaaa_answer_str(name.as_str(), ttl, addr, cache_flush)
  }

  /// Append an SRV record answer.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// SRV records are unique and should always set this.
  // SRV records carry seven wire/mDNS fields (owner, TTL, priority, weight,
  // port, target, cache-flush) so all parameters are required.
  #[allow(clippy::too_many_arguments)]
  pub fn push_srv_answer(
    &mut self,
    name: &Name,
    ttl: u32,
    priority: u16,
    weight: u16,
    port: u16,
    target: &Name,
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.push_srv_answer_str(
      name.as_str(),
      ttl,
      priority,
      weight,
      port,
      target.as_str(),
      cache_flush,
    )
  }

  /// Append a TXT record answer.
  ///
  /// `cache_flush` — when `true`, the cache-flush bit (RFC 6762 §10.2) is set.
  /// TXT records are unique and should always set this.
  pub fn push_txt_answer<I, S>(
    &mut self,
    name: &Name,
    ttl: u32,
    segments: I,
    cache_flush: bool,
  ) -> Result<(), EncodeError>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self.push_txt_answer_str(name.as_str(), ttl, segments, cache_flush)
  }

  /// Append a PTR record answer.
  pub fn push_ptr_answer(
    &mut self,
    name: &Name,
    ttl: u32,
    target: &Name,
  ) -> Result<(), EncodeError> {
    self.push_ptr_answer_str(name.as_str(), ttl, target.as_str())
  }

  /// Append an A record to the authority section.
  pub fn push_a_authority(
    &mut self,
    name: &Name,
    ttl: u32,
    addr: core::net::Ipv4Addr,
  ) -> Result<(), EncodeError> {
    self.push_a_authority_str(name.as_str(), ttl, addr)
  }

  /// Append an AAAA record to the authority section.
  pub fn push_aaaa_authority(
    &mut self,
    name: &Name,
    ttl: u32,
    addr: core::net::Ipv6Addr,
  ) -> Result<(), EncodeError> {
    self.push_aaaa_authority_str(name.as_str(), ttl, addr)
  }

  /// Append an SRV record to the authority section.
  pub fn push_srv_authority(
    &mut self,
    name: &Name,
    ttl: u32,
    priority: u16,
    weight: u16,
    port: u16,
    target: &Name,
  ) -> Result<(), EncodeError> {
    self.push_srv_authority_str(name.as_str(), ttl, priority, weight, port, target.as_str())
  }

  /// Append a TXT record to the authority section.
  pub fn push_txt_authority<I, S>(
    &mut self,
    name: &Name,
    ttl: u32,
    segments: I,
  ) -> Result<(), EncodeError>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self.push_txt_authority_str(name.as_str(), ttl, segments)
  }

  /// Append a PTR record to the authority section.
  pub fn push_ptr_authority(
    &mut self,
    name: &Name,
    ttl: u32,
    target: &Name,
  ) -> Result<(), EncodeError> {
    self.push_ptr_authority_str(name.as_str(), ttl, target.as_str())
  }

  /// Append an NSEC record to the **additional** section (RFC 6762 §6.1,
  /// "negative responses"). `present_types` lists the resource-record types
  /// that DO exist at `name` — e.g. `[A]` for an IPv4-only host, or
  /// `[SRV, TXT]` for a service instance. A querier asking for any type NOT in
  /// the bitmap thereby learns authoritatively that no such record exists,
  /// instead of waiting out a retransmission timeout. The NSEC "Next Domain
  /// Name" field is the owner name itself (§6.1; legacy DNSSEC chaining does
  /// not apply to mDNS). Every type must be `< 256` so it maps into RFC 4034
  /// §4.1.2 window block 0 — the only block mDNS service types need; any
  /// `>= 256` entry is ignored.
  ///
  /// `cache_flush` — set for the unique RRset this NSEC asserts (RFC 6762
  /// §10.2), as the host/instance records it describes are themselves unique.
  pub fn push_nsec_additional(
    &mut self,
    name: &Name,
    ttl: u32,
    present_types: &[u16],
    cache_flush: bool,
  ) -> Result<(), EncodeError> {
    self.push_nsec_additional_str(name.as_str(), ttl, present_types, cache_flush)
  }
  }

  // ── Internal encoding helpers ───────────────────────────────────────

  fn write_txt_rdata<I, S>(&mut self, segments: I) -> Result<(), EncodeError>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    let mut wrote_any = false;
    for seg in segments {
      let s = seg.as_ref();
      if s.len() > 255 {
        return Err(EncodeError::InvalidTxtSegmentLen(s.len()));
      }
      // Checked `s.len() <= 255` directly above.
      #[allow(clippy::cast_possible_truncation)]
      self.write_byte(s.len() as u8)?;
      self.write_slice(s)?;
      wrote_any = true;
    }
    // RFC 6763 §6.1: a TXT record MUST contain at least one string. The "no
    // information" representation is a single zero-length string (one 0x00
    // length byte), NOT empty rdata — an empty TXT RR (RDLENGTH 0) is invalid.
    if !wrote_any {
      self.write_byte(0)?;
    }
    Ok(())
  }

  fn patch_rdlen(&mut self, len_offset: usize, rdata_start: usize) -> Result<(), EncodeError> {
    let rdlen =
      u16::try_from(self.cursor.saturating_sub(rdata_start)).map_err(EncodeError::from)?;
    let slot = self
      .out
      .get_mut(len_offset..)
      .and_then(|rest| rest.first_chunk_mut::<2>())
      .ok_or_else(|| EncodeError::BufferTooSmall(BufferTooSmallDetail::new(2, 0)))?;
    *slot = rdlen.to_be_bytes();
    Ok(())
  }

  /// Verifies that the wire name encoded in `written` at `offset` matches
  /// `suffix` label-by-label, ASCII case-insensitively, while reserving one
  /// pointer hop for the outgoing compression pointer to `offset`.
  fn wire_name_matches_labels(written: &[u8], offset: usize, suffix: &[&[u8]]) -> bool {
    let Some(max_target_hops) = MAX_POINTER_HOPS.checked_sub(1) else {
      return false;
    };
    if offset > MAX_COMPRESSION_OFFSET || offset >= written.len() {
      return false;
    }
    let (name_ref, _consumed) = match NameRef::try_parse(written, offset) {
      Ok(parsed) => parsed,
      Err(_) => return false,
    };
    let mut stored = name_ref.labels_with_max_hops(max_target_hops);
    let mut wanted = suffix.iter();
    loop {
      match (stored.next(), wanted.next()) {
        (None, None) => return true,
        (Some(Ok(a)), Some(b)) => {
          if !a.eq_ignore_ascii_case(b) {
            return false;
          }
        }
        _ => return false,
      }
    }
  }

  /// Writes a dotted DNS name string into the message, using compression where
  /// a suffix has been seen before.
  fn write_name_str(&mut self, s: &str) -> Result<(), EncodeError> {
    validate_name(s)?;
    if s.is_empty() || s == "." {
      return self.write_byte(0);
    }
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    // `validate_name` bounds the expanded wire form to `MAX_NAME_BYTES` (255),
    // which holds at most 127 non-empty labels.
    let mut labels: [&[u8]; 128] = [&[]; 128];
    let mut nlabels = 0usize;
    for label in trimmed.split('.') {
      if let Some(slot) = labels.get_mut(nlabels) {
        *slot = label.as_bytes();
        nlabels = nlabels.saturating_add(1);
      }
    }
    let slice = labels.get(..nlabels).unwrap_or(&[]);
    self.write_name_labels(slice)
  }

  /// Writes a DNS name from raw labels into the message, compressing against
  /// verified earlier suffixes at offsets `<= MAX_COMPRESSION_OFFSET`.
  fn write_name_labels(&mut self, labels: &[&[u8]]) -> Result<(), EncodeError> {
    if labels.is_empty() {
      return self.write_byte(0);
    }

    // Validate label lengths and total expanded wire length (RFC 1035 §3.1)
    // before emitting any bytes so invalid names never corrupt the wire stream.
    let mut wire_len: usize = 1; // terminating root label
    for &label in labels {
      if label.is_empty() {
        return Err(EncodeError::InvalidName(NameError::EmptyLabel));
      }
      if label.len() > usize::from(MAX_LABEL_BYTES) {
        return Err(EncodeError::InvalidName(NameError::LabelTooLong(
          LabelTooLongDetail::new(label.len()),
        )));
      }
      wire_len = wire_len.saturating_add(1).saturating_add(label.len());
      if wire_len > MAX_NAME_BYTES {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_len),
        )));
      }
    }

    let nlabels = labels.len();
    let written = self.out.get(..self.cursor).unwrap_or(&[]);

    // Find longest known suffix in the compression table, verifying stored wire
    // bytes label-by-label (ASCII case-insensitively) to prevent hash-collision
    // corruption.
    let mut suffix_start = nlabels;
    let mut pointer_target: Option<u16> = None;
    let mut i = 0usize;
    while i < nlabels {
      let suffix = match labels.get(i..nlabels) {
        Some(s) => s,
        None => break,
      };
      let h = hash_suffix(suffix);
      if let Some(off) = self.compression.lookup_verified(h, |off| {
        Self::wire_name_matches_labels(written, usize::from(off), suffix)
      }) {
        suffix_start = i;
        pointer_target = Some(off);
        break;
      }
      i = i.saturating_add(1);
    }

    // Emit labels [0..suffix_start) inline, then a pointer (if any).
    let saved_cursor = self.cursor;
    let saved_comp_used = self.compression.used;
    let mut j = 0usize;
    while j < suffix_start {
      let label = match labels.get(j) {
        Some(l) => *l,
        None => break,
      };
      let suffix_slice = match labels.get(j..nlabels) {
        Some(s) => s,
        None => break,
      };
      let label_offset = self.cursor;
      // Checked `label.len() <= MAX_LABEL_BYTES` (63) upfront.
      #[allow(clippy::cast_possible_truncation)]
      if let Err(err) = self.write_byte(label.len() as u8) {
        self.cursor = saved_cursor;
        self.compression.used = saved_comp_used;
        return Err(err);
      }
      // LOAD-BEARING BEYOND THIS FILE: the RFC 6762 §8.2 tiebreak compares raw
      // rdata bytes, and it only resolves a name if both hosts compare the same
      // pair of lists. `Service::our_proposal` therefore lowercases OUR side to
      // match what this emits, while `RdataForm::AS_SENT` leaves a PEER's
      // bytes exactly as received. If this stops lowercasing, `our_proposal`
      // must stop in the same change, or our comparison bytes stop being the
      // bytes we transmit and every tiebreak against a byte-comparing peer can
      // disagree.
      if let Err(err) = self.write_slice_lowercase(label) {
        self.cursor = saved_cursor;
        self.compression.used = saved_comp_used;
        return Err(err);
      }
      // RFC 1035 §4.1.4: compression pointers carry a 14-bit offset
      // (0..=0x3FFF). Suffixes starting at or beyond 0x4000 are written
      // uncompressed rather than silently truncating the high offset bits.
      if label_offset <= MAX_COMPRESSION_OFFSET
        && let Ok(offset) = u16::try_from(label_offset)
      {
        let h = hash_suffix(suffix_slice);
        self.compression.insert(h, offset);
      }
      j = j.saturating_add(1);
    }
    let term_res = match pointer_target {
      Some(off) => {
        // `off <= MAX_COMPRESSION_OFFSET` (0x3FFF) is guaranteed by
        // `CompressionTable::insert` and `wire_name_matches_labels`.
        #[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
        let hi = ((off >> 8) as u8) | 0b1100_0000;
        #[allow(clippy::cast_possible_truncation)]
        let lo = (off & 0x00ff) as u8;
        self.write_slice(&[hi, lo])
      }
      None => self.write_byte(0),
    };
    if let Err(err) = term_res {
      self.cursor = saved_cursor;
      self.compression.used = saved_comp_used;
      return Err(err);
    }
    Ok(())
  }

  fn write_byte(&mut self, b: u8) -> Result<(), EncodeError> {
    let slot = self
      .out
      .get_mut(self.cursor)
      .ok_or_else(|| EncodeError::BufferTooSmall(BufferTooSmallDetail::new(1, 0)))?;
    *slot = b;
    self.cursor = self.cursor.saturating_add(1);
    Ok(())
  }

  fn write_slice(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
    let remaining = self.out.len().saturating_sub(self.cursor);
    let end = self.cursor.checked_add(bytes.len()).ok_or_else(|| {
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(bytes.len(), remaining))
    })?;
    let dest = self.out.get_mut(self.cursor..end).ok_or_else(|| {
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(bytes.len(), remaining))
    })?;
    dest.copy_from_slice(bytes);
    self.cursor = end;
    Ok(())
  }

  fn write_slice_lowercase(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
    let remaining = self.out.len().saturating_sub(self.cursor);
    let end = self.cursor.checked_add(bytes.len()).ok_or_else(|| {
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(bytes.len(), remaining))
    })?;
    let dest = self.out.get_mut(self.cursor..end).ok_or_else(|| {
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(bytes.len(), remaining))
    })?;
    dest.copy_from_slice(bytes);
    dest.make_ascii_lowercase();
    self.cursor = end;
    Ok(())
  }

  fn write_u16(&mut self, v: u16) -> Result<(), EncodeError> {
    self.write_slice(&v.to_be_bytes())
  }

  fn write_u32(&mut self, v: u32) -> Result<(), EncodeError> {
    self.write_slice(&v.to_be_bytes())
  }

  /// Finalise: write the header into the reserved 12-byte slot and return
  /// the total number of bytes written.
  pub fn finish(self) -> Result<usize, EncodeError> {
    self.header.write(self.out)?;
    Ok(self.cursor)
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
