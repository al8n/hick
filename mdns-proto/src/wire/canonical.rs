//! Heap-tier canonical RDATA expansion helpers built over bare
//! [`dns_proto::RecordRef::write_canonical_rdata_into`].
//!
//! Keeps `dns-proto` dependency-free (`default-features = false`) while
//! avoiding intermediate `Vec` growth allocations on the common `<= 512` byte
//! path.

use crate::{
  backend::{RdataBuf, rdata_from_slice, rdata_from_vec},
  error::{BufferTooShortDetail, CanonicalRdataError, ParseError},
  wire::{CanonicalRdataForm, Ref},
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
  canonical_rdata_buf(record, CanonicalRdataForm::MDNS_PRESERVING_CASE)
}

/// Expands `record`'s RDATA in case-folded identity form, normalizing empty TXT
/// to `[0x00]` (for cache dedup, known-answer suppression, and conflict screens).
pub(crate) fn canonical_rdata_folded(record: &Ref<'_>) -> Result<RdataBuf, ParseError> {
  canonical_rdata_buf(record, CanonicalRdataForm::MDNS_FOLDED)
}

fn canonical_rdata_buf(record: &Ref<'_>, form: CanonicalRdataForm) -> Result<RdataBuf, ParseError> {
  let mut stack = [0u8; STACK_CAP];
  match record.write_canonical_rdata_into(form, &mut stack) {
    Ok(n) => Ok(rdata_from_slice(stack.get(..n).unwrap_or(&[]))),
    Err(CanonicalRdataError::Parse(err)) => Err(err),
    Err(CanonicalRdataError::BufferTooSmall(_)) => {
      let cap = record.rdata().len().saturating_add(EXPANSION_SLACK).max(1);
      let mut heap = std::vec![0u8; cap];
      match record.write_canonical_rdata_into(form, &mut heap) {
        Ok(n) => {
          heap.truncate(n);
          Ok(rdata_from_vec(heap))
        }
        Err(CanonicalRdataError::Parse(err)) => Err(err),
        Err(CanonicalRdataError::BufferTooSmall(d)) => Err(ParseError::BufferTooShort(
          BufferTooShortDetail::new(d.needed(), 0, d.have()),
        )),
        Err(_) => Err(ParseError::MalformedRdata(record.rtype())),
      }
    }
    Err(_) => Err(ParseError::MalformedRdata(record.rtype())),
  }
}

/// Appends `record`'s canonical RDATA under `form` to `out`.
pub(crate) fn write_canonical_rdata(
  record: &Ref<'_>,
  form: CanonicalRdataForm,
  out: &mut std::vec::Vec<u8>,
) -> Result<(), ParseError> {
  let mut stack = [0u8; STACK_CAP];
  match record.write_canonical_rdata_into(form, &mut stack) {
    Ok(n) => {
      out.extend_from_slice(stack.get(..n).unwrap_or(&[]));
      Ok(())
    }
    Err(CanonicalRdataError::Parse(err)) => Err(err),
    Err(CanonicalRdataError::BufferTooSmall(_)) => {
      let cap = record.rdata().len().saturating_add(EXPANSION_SLACK).max(1);
      let mut heap = std::vec![0u8; cap];
      match record.write_canonical_rdata_into(form, &mut heap) {
        Ok(n) => {
          out.extend_from_slice(heap.get(..n).unwrap_or(&[]));
          Ok(())
        }
        Err(CanonicalRdataError::Parse(err)) => Err(err),
        Err(CanonicalRdataError::BufferTooSmall(d)) => Err(ParseError::BufferTooShort(
          BufferTooShortDetail::new(d.needed(), 0, d.have()),
        )),
        Err(_) => Err(ParseError::MalformedRdata(record.rtype())),
      }
    }
    Err(_) => Err(ParseError::MalformedRdata(record.rtype())),
  }
}
