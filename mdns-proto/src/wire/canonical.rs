//! Heap-tier canonical RDATA expansion helpers built over bare
//! [`dns_proto::RecordRef::write_canonical_rdata_into`].
//!
//! Keeps `dns-proto` dependency-free (`default-features = false`) while
//! avoiding intermediate `Vec` growth allocations on the common `<= 512` byte
//! path.

use crate::{
  backend::{RdataBuf, rdata_from_slice},
  error::{BufferTooShortDetail, CanonicalRdataError, ParseError},
  wire::{CanonicalRdataForm, Ref, ResourceType},
};

/// Stack buffer size covering every typical mDNS record (A/AAAA/PTR/SRV/TXT/NSEC)
/// with zero temporary heap allocation.
const STACK_CAP: usize = 512;

/// Worst-case extra bytes added when expanding compressed embedded names in an
/// RFC 6762 §18.14 compressible record (at most two 255-byte names, padded to 512).
const EXPANSION_SLACK: usize = 512;

/// Expands `record`'s RDATA in self-contained wire form, preserving name case
/// and normalizing empty TXT to `[0x00]` (for query display, RFC 6762 §16).
pub(crate) fn canonical_rdata(record: &Ref<'_>) -> Result<RdataBuf, ParseError> {
  with_canonical_rdata(
    record,
    CanonicalRdataForm::MDNS_PRESERVING_CASE,
    rdata_from_slice,
  )
}

/// Expands `record`'s RDATA in case-folded identity form, normalizing empty TXT
/// to `[0x00]` (for cache dedup, known-answer suppression, and conflict screens).
pub(crate) fn canonical_rdata_folded(record: &Ref<'_>) -> Result<RdataBuf, ParseError> {
  with_canonical_rdata(record, CanonicalRdataForm::MDNS_FOLDED, rdata_from_slice)
}

/// Appends `record`'s canonical RDATA under `form` to `out`.
pub(crate) fn write_canonical_rdata(
  record: &Ref<'_>,
  form: CanonicalRdataForm,
  out: &mut std::vec::Vec<u8>,
) -> Result<(), ParseError> {
  with_canonical_rdata(record, form, |bytes| out.extend_from_slice(bytes))
}

/// Returns `true` when `raw` is a sequence of well-formed DNS
/// `<character-string>` segments (`<len><bytes>...`) terminating cleanly at
/// `raw.len()`.
fn is_valid_txt_wire(raw: &[u8]) -> bool {
  let mut pos = 0usize;
  while let Some(&seg_len) = raw.get(pos) {
    let Some(next) = pos
      .checked_add(1)
      .and_then(|p| p.checked_add(usize::from(seg_len)))
    else {
      return false;
    };
    if next > raw.len() {
      return false;
    }
    pos = next;
  }
  pos == raw.len()
}

/// Expands `record`'s canonical RDATA under `form` into a stack buffer (or a
/// temporary heap buffer only when it exceeds [`STACK_CAP`]) and passes the
/// resulting slice to `f`.
///
/// Valid non-empty `TXT` records contain no embedded domain names and are not
/// case-folded under any canonical form, so they borrow `record.rdata()`
/// directly with zero stack copy and zero heap allocation regardless of length.
pub(crate) fn with_canonical_rdata<R>(
  record: &Ref<'_>,
  form: CanonicalRdataForm,
  f: impl FnOnce(&[u8]) -> R,
) -> Result<R, ParseError> {
  if record.rtype() == ResourceType::Txt {
    let raw = record.rdata();
    if !raw.is_empty() && is_valid_txt_wire(raw) {
      return Ok(f(raw));
    }
  }
  let mut stack = [0u8; STACK_CAP];
  match record.write_canonical_rdata_into(form, &mut stack) {
    Ok(n) => Ok(f(stack.get(..n).unwrap_or(&[]))),
    Err(CanonicalRdataError::Parse(err)) => Err(err),
    Err(CanonicalRdataError::BufferTooSmall(_)) => {
      let cap = record.rdata().len().saturating_add(EXPANSION_SLACK).max(1);
      let mut heap = std::vec![0u8; cap];
      let n = record
        .write_canonical_rdata_into(form, &mut heap)
        .map_err(|e| match e {
          CanonicalRdataError::Parse(err) => err,
          CanonicalRdataError::BufferTooSmall(d) => {
            ParseError::BufferTooShort(BufferTooShortDetail::new(d.needed(), 0, d.have()))
          }
          _ => ParseError::MalformedRdata(record.rtype()),
        })?;
      Ok(f(heap.get(..n).unwrap_or(&[])))
    }
    Err(_) => Err(ParseError::MalformedRdata(record.rtype())),
  }
}
