//! mDNS wire format — panic-free, `no_alloc`-capable parser and encoder backed
//! by [`dns_proto`].
//!
//! Parsing is zero-copy (`NameRef<'a>` borrows into the input datagram);
//! encoding writes into a caller-supplied `&mut [u8]` with a bounded,
//! byte-verified 14-bit compression table.

use crate::error::EncodeError;

pub use dns_proto::{
  A, Aaaa, Aaaa as AAAA, BuilderCheckpoint, CanonicalRdataForm, Cname, CompressionMode,
  CompressionProfile, CompressionTable, DEFAULT_COMPRESSION_TABLE, DnsClass as ResourceClass,
  Flags, HEADER_SIZE, Header, MAX_COMPRESSION_OFFSET, MDNS_HIGH_BIT, MdnsClass,
  MessageView as MessageReader, NameCase, NameLabels, NameRef, Nsec, NsecTypes, Opcode, Ptr,
  QuestionRef, Questions, Rdata, RdataCompression, RecordRef as Ref, Records, ResourceType,
  ResponseCode, Srv, Txt, TxtSegments, TypeBitmap,
};

/// RFC 6762 §10.2 cache-flush bit (bit 15 of the RR class field).
pub const CACHE_FLUSH_BIT: u16 = MDNS_HIGH_BIT;

/// RFC 6762 §5.4 unicast-response bit (bit 15 of the question QCLASS field).
pub const UNICAST_RESPONSE_BIT: u16 = MDNS_HIGH_BIT;

mod builder;
pub use builder::MessageBuilder;

cfg_heap! {
  mod canonical;
  pub(crate) use canonical::{canonical_rdata, canonical_rdata_folded, write_canonical_rdata};
}

/// Splits a dotted DNS-SD name string into validated raw label slices without
/// interpreting RFC 1035 backslash escapes.
///
/// DNS-SD names (`Name` and `MessageBuilder::push_*_str`) treat every byte
/// between `.` separators — including literal `\` — as raw label bytes.
pub(crate) fn collect_dotted_labels<'a>(
  s: &'a str,
  out_labels: &mut [&'a [u8]; dns_proto::MAX_LABELS],
) -> Result<usize, EncodeError> {
  let trimmed = match s.strip_suffix('.') {
    Some(rest) => rest,
    None => s,
  };
  if trimmed.is_empty() {
    return Ok(0);
  }
  let mut nlabels = 0usize;
  let mut wire_octets = 1usize; // terminating root 0x00
  for label in trimmed.split('.') {
    if label.is_empty() {
      return Err(EncodeError::InvalidName(dns_proto::NameError::EmptyLabel));
    }
    let bytes = label.as_bytes();
    if bytes.len() > usize::from(dns_proto::MAX_LABEL_BYTES) {
      return Err(EncodeError::InvalidName(
        dns_proto::NameError::LabelTooLong(dns_proto::LabelTooLongDetail::new(bytes.len())),
      ));
    }
    wire_octets = wire_octets.saturating_add(1).saturating_add(bytes.len());
    if wire_octets > dns_proto::MAX_NAME_BYTES {
      return Err(EncodeError::InvalidName(dns_proto::NameError::NameTooLong(
        dns_proto::NameTooLongDetail::new(wire_octets),
      )));
    }
    let Some(slot) = out_labels.get_mut(nlabels) else {
      return Err(EncodeError::InvalidName(dns_proto::NameError::NameTooLong(
        dns_proto::NameTooLongDetail::new(wire_octets),
      )));
    };
    *slot = bytes;
    nlabels = nlabels.saturating_add(1);
  }
  Ok(nlabels)
}
