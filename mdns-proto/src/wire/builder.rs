//! Incremental mDNS message encoder wrapping [`dns_proto::MessageBuilder`].
//!
//! Pre-configures [`NameCase::Lowercase`] (maintaining RFC 6762 §8.2 tiebreak
//! symmetry with `Service::our_proposal`) and [`CompressionMode::Mdns`]
//! (RFC 6762 §18.14), and exposes mDNS-ergonomic writers carrying bit-15
//! `QU` / `Cache-Flush` flags, RFC 6763 §6.1 empty-TXT normalization, and full
//! 256-window RFC 4034 §4.1.2 NSEC type bitmaps.
//!
//! Works on every feature tier, including bare `no_std` without an allocator,
//! via the `push_*_str` methods. When a heap tier (`alloc`, `std`, or
//! `no-atomic`) is enabled, matching `push_*` methods accepting `&Name` are
//! also provided.

use super::{
  CompressionMode, DEFAULT_COMPRESSION_TABLE, Header, NameCase, ResourceClass, ResourceType,
  collect_dotted_labels,
};
cfg_heap! {
  use crate::Name;
}
use crate::error::EncodeError;
use core::net::{Ipv4Addr, Ipv6Addr};
use dns_proto::{NameInput, NsecWrite, RdataWrite, RecordSection, SrvWrite, WireName};

/// Literal dotted DNS-SD name adapter for [`WireName`].
///
/// Uses [`dns_proto`]'s SWAR presentation fast path when the string contains no
/// backslash, and splits literally on `.` otherwise so DNS-SD labels containing
/// a literal `\` are preserved verbatim.
struct DottedName<'a>(&'a str);

impl WireName for DottedName<'_> {
  #[inline]
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; dns_proto::MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; dns_proto::MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    if !self.0.as_bytes().contains(&b'\\') {
      return self.0.collect_labels(scratch, out_labels);
    }
    collect_dotted_labels(self.0, out_labels)
  }
}

/// Feeds a dotted DNS-SD name into a [`NameInput`]-accepting closure without
/// interpreting literal backslashes as RFC 1035 escapes.
#[inline]
fn with_dotted_input<R, F>(s: &str, f: F) -> Result<R, EncodeError>
where
  F: FnOnce(NameInput<'_>) -> Result<R, EncodeError>,
{
  if !s.as_bytes().contains(&b'\\') {
    return f(NameInput::Str(s));
  }
  let mut labels: [&[u8]; dns_proto::MAX_LABELS] = [&[]; dns_proto::MAX_LABELS];
  let n = collect_dotted_labels(s, &mut labels)?;
  f(NameInput::Labels(labels.get(..n).unwrap_or(&[])))
}

/// Generates the full set of mDNS question/record writer methods for any wrapper
/// whose `self.inner` forwards `push_question_raw`, `push_record_raw`, and
/// `push_txt_record_raw`.
macro_rules! impl_mdns_writers {
  ($comp_n:ident => $ty:ty) => {
    impl<const $comp_n: usize> $ty {
      // ── Bare `no_std` / `no_alloc` writers (accept `&str` names) ────────

      /// Appends a question using a dotted DNS name string.
      #[inline]
      pub fn push_question_str(
        &mut self,
        name: &str,
        qtype: ResourceType,
        qclass: ResourceClass,
        unicast_response: bool,
      ) -> Result<(), EncodeError> {
        self.inner.push_question_raw(
          &DottedName(name),
          qtype,
          qclass.with_mdns_bit(unicast_response),
        )
      }

      /// Appends an `A` record answer using a dotted DNS name string.
      ///
      /// `cache_flush` sets RFC 6762 §10.2 bit 15 of the class field for unique
      /// records; leave clear for shared records.
      #[inline]
      pub fn push_a_answer_str(
        &mut self,
        name: &str,
        ttl: u32,
        addr: Ipv4Addr,
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        self.inner.push_record_raw(
          RecordSection::Answer,
          &DottedName(name),
          ResourceType::A,
          ResourceClass::In.with_mdns_bit(cache_flush),
          ttl,
          &RdataWrite::A(addr),
        )
      }

      /// Appends an `AAAA` record answer using a dotted DNS name string.
      #[inline]
      pub fn push_aaaa_answer_str(
        &mut self,
        name: &str,
        ttl: u32,
        addr: Ipv6Addr,
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        self.inner.push_record_raw(
          RecordSection::Answer,
          &DottedName(name),
          ResourceType::Aaaa,
          ResourceClass::In.with_mdns_bit(cache_flush),
          ttl,
          &RdataWrite::Aaaa(addr),
        )
      }

      /// Appends an `SRV` record answer using dotted DNS name strings.
      // SRV records carry seven wire/mDNS fields (owner, TTL, priority, weight,
      // port, target, cache-flush) so all parameters are required.
      #[allow(clippy::too_many_arguments)]
      #[inline]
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
        with_dotted_input(target, |target_in| {
          self.inner.push_record_raw(
            RecordSection::Answer,
            &DottedName(name),
            ResourceType::Srv,
            ResourceClass::In.with_mdns_bit(cache_flush),
            ttl,
            &RdataWrite::Srv(SrvWrite::new(priority, weight, port, target_in)),
          )
        })
      }

      /// Appends a `TXT` record answer using a dotted DNS name string.
      ///
      /// An empty `segments` iterator encodes as a single `[0x00]` zero-length
      /// character-string per RFC 6763 §6.1.
      #[inline]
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
        self.inner.push_txt_record_raw(
          RecordSection::Answer,
          &DottedName(name),
          ResourceClass::In.with_mdns_bit(cache_flush),
          ttl,
          segments,
          true,
        )
      }

      /// Appends a `PTR` record answer using dotted DNS name strings.
      #[inline]
      pub fn push_ptr_answer_str(
        &mut self,
        name: &str,
        ttl: u32,
        target: &str,
      ) -> Result<(), EncodeError> {
        with_dotted_input(target, |target_in| {
          self.inner.push_record_raw(
            RecordSection::Answer,
            &DottedName(name),
            ResourceType::Ptr,
            ResourceClass::In.to_u16(),
            ttl,
            &RdataWrite::Ptr(target_in),
          )
        })
      }

      // ── Bare authority-section record writers ───────────────────────────

      /// Appends an `A` record to the authority section using a dotted DNS name
      /// string.
      #[inline]
      pub fn push_a_authority_str(
        &mut self,
        name: &str,
        ttl: u32,
        addr: Ipv4Addr,
      ) -> Result<(), EncodeError> {
        self.inner.push_record_raw(
          RecordSection::Authority,
          &DottedName(name),
          ResourceType::A,
          ResourceClass::In.to_u16(),
          ttl,
          &RdataWrite::A(addr),
        )
      }

      /// Appends an `AAAA` record to the authority section using a dotted DNS name
      /// string.
      #[inline]
      pub fn push_aaaa_authority_str(
        &mut self,
        name: &str,
        ttl: u32,
        addr: Ipv6Addr,
      ) -> Result<(), EncodeError> {
        self.inner.push_record_raw(
          RecordSection::Authority,
          &DottedName(name),
          ResourceType::Aaaa,
          ResourceClass::In.to_u16(),
          ttl,
          &RdataWrite::Aaaa(addr),
        )
      }

      /// Appends an `SRV` record to the authority section using dotted DNS name
      /// strings.
      #[inline]
      pub fn push_srv_authority_str(
        &mut self,
        name: &str,
        ttl: u32,
        priority: u16,
        weight: u16,
        port: u16,
        target: &str,
      ) -> Result<(), EncodeError> {
        with_dotted_input(target, |target_in| {
          self.inner.push_record_raw(
            RecordSection::Authority,
            &DottedName(name),
            ResourceType::Srv,
            ResourceClass::In.to_u16(),
            ttl,
            &RdataWrite::Srv(SrvWrite::new(priority, weight, port, target_in)),
          )
        })
      }

      /// Appends a `TXT` record to the authority section using a dotted DNS name
      /// string.
      #[inline]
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
        self.inner.push_txt_record_raw(
          RecordSection::Authority,
          &DottedName(name),
          ResourceClass::In.to_u16(),
          ttl,
          segments,
          true,
        )
      }

      /// Appends a `PTR` record to the authority section using dotted DNS name
      /// strings.
      #[inline]
      pub fn push_ptr_authority_str(
        &mut self,
        name: &str,
        ttl: u32,
        target: &str,
      ) -> Result<(), EncodeError> {
        with_dotted_input(target, |target_in| {
          self.inner.push_record_raw(
            RecordSection::Authority,
            &DottedName(name),
            ResourceType::Ptr,
            ResourceClass::In.to_u16(),
            ttl,
            &RdataWrite::Ptr(target_in),
          )
        })
      }

      /// Appends an `NSEC` negative-response record to the additional section
      /// (RFC 6762 §6.1) using a dotted DNS name string.
      ///
      /// `present_types` may be unsorted or duplicated and spans all 256 RFC 4034
      /// §4.1.2 type-bitmap windows (`0..=65535`). The NSEC next-domain field is
      /// the owner `name` itself, compressed per RFC 6762 §18.14.
      #[inline]
      pub fn push_nsec_additional_str(
        &mut self,
        name: &str,
        ttl: u32,
        present_types: &[ResourceType],
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        with_dotted_input(name, |next_domain| {
          self.inner.push_record_raw(
            RecordSection::Additional,
            &DottedName(name),
            ResourceType::Nsec,
            ResourceClass::In.with_mdns_bit(cache_flush),
            ttl,
            &RdataWrite::Nsec(NsecWrite::new(next_domain, present_types)),
          )
        })
      }

      // ── Heap-tier `&Name` convenience writers ───────────────────────────

      cfg_heap! {
      /// Appends a question to the message.
      #[inline]
      pub fn push_question(
        &mut self,
        name: &Name,
        qtype: ResourceType,
        qclass: ResourceClass,
        unicast_response: bool,
      ) -> Result<(), EncodeError> {
        self.push_question_str(name.as_str(), qtype, qclass, unicast_response)
      }

      /// Appends an `A` record answer.
      #[inline]
      pub fn push_a_answer(
        &mut self,
        name: &Name,
        ttl: u32,
        addr: Ipv4Addr,
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        self.push_a_answer_str(name.as_str(), ttl, addr, cache_flush)
      }

      /// Appends an `AAAA` record answer.
      #[inline]
      pub fn push_aaaa_answer(
        &mut self,
        name: &Name,
        ttl: u32,
        addr: Ipv6Addr,
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        self.push_aaaa_answer_str(name.as_str(), ttl, addr, cache_flush)
      }

      /// Appends an `SRV` record answer.
      // SRV records carry seven wire/mDNS fields (owner, TTL, priority, weight,
      // port, target, cache-flush) so all parameters are required.
      #[allow(clippy::too_many_arguments)]
      #[inline]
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

      /// Appends a `TXT` record answer.
      #[inline]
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

      /// Appends a `PTR` record answer.
      #[inline]
      pub fn push_ptr_answer(
        &mut self,
        name: &Name,
        ttl: u32,
        target: &Name,
      ) -> Result<(), EncodeError> {
        self.push_ptr_answer_str(name.as_str(), ttl, target.as_str())
      }

      /// Appends an `A` record to the authority section.
      #[inline]
      pub fn push_a_authority(
        &mut self,
        name: &Name,
        ttl: u32,
        addr: Ipv4Addr,
      ) -> Result<(), EncodeError> {
        self.push_a_authority_str(name.as_str(), ttl, addr)
      }

      /// Appends an `AAAA` record to the authority section.
      #[inline]
      pub fn push_aaaa_authority(
        &mut self,
        name: &Name,
        ttl: u32,
        addr: Ipv6Addr,
      ) -> Result<(), EncodeError> {
        self.push_aaaa_authority_str(name.as_str(), ttl, addr)
      }

      /// Appends an `SRV` record to the authority section.
      #[inline]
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

      /// Appends a `TXT` record to the authority section.
      #[inline]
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

      /// Appends a `PTR` record to the authority section.
      #[inline]
      pub fn push_ptr_authority(
        &mut self,
        name: &Name,
        ttl: u32,
        target: &Name,
      ) -> Result<(), EncodeError> {
        self.push_ptr_authority_str(name.as_str(), ttl, target.as_str())
      }

      /// Appends an `NSEC` negative-response record to the additional section
      /// (RFC 6762 §6.1).
      #[inline]
      pub fn push_nsec_additional(
        &mut self,
        name: &Name,
        ttl: u32,
        present_types: &[ResourceType],
        cache_flush: bool,
      ) -> Result<(), EncodeError> {
        self.push_nsec_additional_str(name.as_str(), ttl, present_types, cache_flush)
      }
      }
    }
  };
}

/// Borrow-checked RAII rollback guard for [`MessageBuilder`].
///
/// Created by [`MessageBuilder::checkpoint`], [`Self::checkpoint`], or
/// [`BuilderScope::checkpoint`]. Call [`Self::commit`] to retain writes made
/// inside the scope, or [`Self::rollback`] (or drop the guard) to restore
/// cursor, header counts, active section, and compression entries atomically.
#[derive(Debug)]
#[must_use = "dropping a BuilderCheckpoint without calling commit() rolls back all writes"]
pub struct BuilderCheckpoint<'b, 'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  inner: dns_proto::BuilderCheckpoint<'b, 'a, COMP_N>,
}

impl<'a, const COMP_N: usize> BuilderCheckpoint<'_, 'a, COMP_N> {
  /// Current builder header (counts reflect entries pushed so far).
  #[inline]
  pub fn header(&self) -> &Header {
    self.inner.header()
  }

  /// Mutable reference to the guarded builder's header (restored on rollback).
  #[inline]
  pub fn header_mut(&mut self) -> &mut Header {
    self.inner.header_mut()
  }

  /// Total message bytes written so far, including the 12-byte header.
  #[inline]
  pub fn len(&self) -> usize {
    self.inner.len()
  }

  /// Returns `true` when no questions or records have been appended yet.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.inner.is_empty()
  }

  /// Remaining writable capacity in octets.
  #[inline]
  pub fn remaining(&self) -> usize {
    self.inner.remaining()
  }

  /// Starts a nested borrow-checked atomic rollback scope over this builder.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    BuilderCheckpoint {
      inner: self.inner.checkpoint(),
    }
  }

  /// Runs `f` inside a nested atomic checkpoint scope, committing on `Ok` and
  /// rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, '_, 'a, COMP_N>) -> Result<T, E>,
  {
    self.inner.try_with_checkpoint(|inner| {
      let mut scope = BuilderScope { inner };
      f(&mut scope)
    })
  }

  /// Commits all writes performed inside this checkpoint scope.
  #[inline]
  pub fn commit(self) {
    self.inner.commit();
  }

  /// Explicitly rolls back all writes performed inside this checkpoint scope.
  #[inline]
  pub fn rollback(self) {
    self.inner.rollback();
  }
}

impl_mdns_writers!(COMP_N => BuilderCheckpoint<'_, '_, COMP_N>);

/// Non-owning transactional view passed to
/// [`MessageBuilder::try_with_checkpoint`],
/// [`BuilderCheckpoint::try_with_checkpoint`], and
/// [`Self::try_with_checkpoint`] callbacks.
#[derive(Debug)]
pub struct BuilderScope<'s, 'b, 'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  inner: &'s mut dns_proto::BuilderScope<'b, 'a, COMP_N>,
}

impl<'a, const COMP_N: usize> BuilderScope<'_, '_, 'a, COMP_N> {
  /// Current builder header (counts reflect entries pushed so far).
  #[inline]
  pub fn header(&self) -> &Header {
    self.inner.header()
  }

  /// Mutable reference to the guarded builder's header (restored on rollback).
  #[inline]
  pub fn header_mut(&mut self) -> &mut Header {
    self.inner.header_mut()
  }

  /// Total message bytes written so far, including the 12-byte header.
  #[inline]
  pub fn len(&self) -> usize {
    self.inner.len()
  }

  /// Returns `true` when no questions or records have been appended yet.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.inner.is_empty()
  }

  /// Remaining writable capacity in octets.
  #[inline]
  pub fn remaining(&self) -> usize {
    self.inner.remaining()
  }

  /// Starts a nested borrow-checked atomic rollback scope over this builder.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    BuilderCheckpoint {
      inner: self.inner.checkpoint(),
    }
  }

  /// Runs `f` inside a nested atomic checkpoint scope, committing on `Ok` and
  /// rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, '_, 'a, COMP_N>) -> Result<T, E>,
  {
    self.inner.try_with_checkpoint(|inner| {
      let mut scope = BuilderScope { inner };
      f(&mut scope)
    })
  }
}

impl_mdns_writers!(COMP_N => BuilderScope<'_, '_, '_, COMP_N>);

/// Incremental mDNS message encoder writing directly into a caller-supplied
/// `&mut [u8]`.
///
/// Enforces DNS section order (`Question -> Answer -> Authority -> Additional`),
/// byte-verified 14-bit name compression, RFC 6762 §18.14 RDATA compression,
/// and atomic transactional rollback on every `push_*` error.
#[derive(Debug)]
pub struct MessageBuilder<'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  inner: dns_proto::MessageBuilder<'a, COMP_N>,
}

impl<'a, const COMP_N: usize> MessageBuilder<'a, COMP_N> {
  /// Begins building an mDNS message into `out`, reserving the 12-byte header
  /// slot (finalised on [`Self::finish`]).
  pub fn try_new(out: &'a mut [u8], header: Header) -> Result<Self, EncodeError> {
    // LOAD-BEARING BEYOND THIS FILE: RFC 6762 §8.2 tiebreak compares raw wire
    // bytes; `Service::our_proposal` lowercases our side to match what this
    // builder emits (`NameCase::Lowercase`).
    let inner = dns_proto::MessageBuilder::try_new(out, header)?
      .with_name_case(NameCase::Lowercase)
      .with_compression_mode(CompressionMode::Mdns);
    Ok(Self { inner })
  }

  /// Overrides the [`CompressionMode`] policy (defaults to
  /// [`CompressionMode::Mdns`]).
  ///
  /// Use [`CompressionMode::Unicast`] for RFC 6762 §6.7 legacy unicast replies
  /// so non-well-known RDATA names such as `SRV` targets are emitted
  /// uncompressed per RFC 3597 §4 and RFC 6762 §18.14.
  #[inline]
  pub const fn with_compression_mode(mut self, mode: CompressionMode) -> Self {
    self.inner = self.inner.with_compression_mode(mode);
    self
  }

  /// Active [`CompressionMode`] policy.
  #[inline]
  pub const fn compression_mode(&self) -> CompressionMode {
    self.inner.compression_mode()
  }

  /// Current builder header (counts reflect entries pushed so far).
  #[inline]
  pub const fn header(&self) -> &Header {
    self.inner.header()
  }

  /// Mutable reference to the builder header (for example, to set `TC = 1`
  /// after an overflow rollback before calling [`Self::finish`]).
  #[inline]
  pub const fn header_mut(&mut self) -> &mut Header {
    self.inner.header_mut()
  }

  /// Total message bytes written so far, including the 12-byte header.
  #[inline]
  pub const fn len(&self) -> usize {
    self.inner.len()
  }

  /// Returns `true` when no questions or records have been appended yet.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.inner.is_empty()
  }

  /// Remaining writable capacity in octets.
  #[inline]
  pub fn remaining(&self) -> usize {
    self.inner.remaining()
  }

  /// Starts a borrow-checked atomic rollback scope over this builder.
  ///
  /// Call [`BuilderCheckpoint::commit`] to retain writes appended through the
  /// returned guard, or [`BuilderCheckpoint::rollback`] (or drop the guard) to
  /// discard speculative writes and compression entries atomically.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    BuilderCheckpoint {
      inner: self.inner.checkpoint(),
    }
  }

  /// Runs `f` inside an atomic checkpoint scope, committing all writes on `Ok`
  /// and rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, '_, 'a, COMP_N>) -> Result<T, E>,
  {
    self.inner.try_with_checkpoint(|inner| {
      let mut scope = BuilderScope { inner };
      f(&mut scope)
    })
  }

  /// Finalises the message by writing the 12-byte header into `out[..12]` and
  /// returns total encoded bytes written.
  #[inline]
  pub fn finish(self) -> Result<usize, EncodeError> {
    self.inner.finish()
  }
}

impl_mdns_writers!(COMP_N => MessageBuilder<'_, COMP_N>);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
