use super::{DEFAULT_COMPRESSION_TABLE, MessageBuilder};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::Name;
use crate::{
  error::EncodeError,
  wire::{
    CompressionTable, HEADER_SIZE, Header, MAX_COMPRESSION_OFFSET, MessageReader, NameRef, Rdata,
    ResourceClass, ResourceType,
  },
};

fn assert_labels(name: NameRef<'_>, expected: &[&[u8]]) {
  let mut got = name.labels();
  for &exp in expected {
    assert_eq!(got.next().unwrap().unwrap(), exp);
  }
  assert!(got.next().is_none());
}

#[test]
fn compression_table_default_and_14bit_bound() {
  let mut t: CompressionTable<4> = CompressionTable::default();
  assert!(t.is_empty());
  t.insert(1, MAX_COMPRESSION_OFFSET);
  assert_eq!(t.len(), 1);
  // Offsets past 0x3FFF are ignored rather than silently truncated.
  t.insert(2, MAX_COMPRESSION_OFFSET + 1);
  t.insert(3, usize::from(u16::MAX));
  assert_eq!(t.len(), 1);
}

#[test]
fn compression_pointer_boundary_0x3fff_compresses_and_0x4000_writes_uncompressed() {
  // Part A: a name starting at exact offset 0x3FFF (16_383) is representable in
  // 14 bits and compresses to `[0xFF, 0xFF]`.
  let seg255 = [b'p'; 255];
  let seg231 = [b'q'; 231];
  let mut pad_3fff: [&[u8]; 64] = [&seg255[..]; 64];
  pad_3fff[63] = &seg231[..];

  let mut buf = [0u8; 0x4100];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  // Header (12) + root owner (1) + RR header (10) + 63*256 (16_128) + 232 = 16_383 = 0x3FFF.
  b.push_txt_answer_str("", 120, pad_3fff, false).unwrap();
  assert_eq!(b.len(), MAX_COMPRESSION_OFFSET);

  b.push_a_answer_str(
    "edge3fff.local.",
    120,
    core::net::Ipv4Addr::LOCALHOST,
    false,
  )
  .unwrap();
  let second_start = b.len();
  b.push_a_answer_str(
    "edge3fff.local.",
    120,
    core::net::Ipv4Addr::LOCALHOST,
    false,
  )
  .unwrap();
  // Compressed name (2 bytes) + TYPE/CLASS/TTL/RDLEN (10) + IPv4 (4) = 16 bytes.
  assert_eq!(b.len(), second_start + 16);
  let n = b.finish().unwrap();

  assert_eq!(&buf[second_start..second_start + 2], &[0xFF, 0xFF]);
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().answer_count(), 3);
  let mut ans = reader.answers();
  let _pad = ans.next().unwrap();
  let a1 = ans.next().unwrap();
  let a2 = ans.next().unwrap();
  assert_labels(a1.name(), &[b"edge3fff", b"local"]);
  assert_labels(a2.name(), &[b"edge3fff", b"local"]);
  assert!(ans.next().is_none());

  // Part B: a name starting at exact offset 0x4000 (16_384) exceeds the 14-bit
  // pointer limit and is written uncompressed.
  let seg232 = [b'q'; 232];
  let mut pad_4000: [&[u8]; 64] = [&seg255[..]; 64];
  pad_4000[63] = &seg232[..];

  let mut buf2 = [0u8; 0x4100];
  let mut b2: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf2, Header::new()).unwrap();
  b2.push_txt_answer_str("", 120, pad_4000, false).unwrap();
  assert_eq!(b2.len(), MAX_COMPRESSION_OFFSET + 1);

  b2.push_a_answer_str("at4000.other.", 120, core::net::Ipv4Addr::LOCALHOST, false)
    .unwrap();
  let second_start_2 = b2.len();
  b2.push_a_answer_str("at4000.other.", 120, core::net::Ipv4Addr::LOCALHOST, false)
    .unwrap();
  // Uncompressed name (1+6+1+5+1 = 14 bytes) + 10 + 4 = 28 bytes.
  assert_eq!(b2.len(), second_start_2 + 28);
  let n2 = b2.finish().unwrap();

  // First byte at second_start_2 is literal label length 6, never a 0xC0 pointer.
  assert_eq!(buf2[second_start_2], 6);
  let reader2 = MessageReader::try_parse(&buf2[..n2]).unwrap();
  assert_eq!(reader2.header().answer_count(), 3);
  let mut ans2 = reader2.answers();
  let _pad2 = ans2.next().unwrap();
  let r1 = ans2.next().unwrap();
  let r2 = ans2.next().unwrap();
  assert_labels(r1.name(), &[b"at4000", b"other"]);
  assert_labels(r2.name(), &[b"at4000", b"other"]);
  assert!(ans2.next().is_none());
}

#[test]
fn bare_builder_roundtrips_all_record_types() {
  let mut buf = [0u8; 1024];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new().with_id(0x4242)).unwrap();
  assert!(b.is_empty());
  assert_eq!(b.remaining(), 1024 - HEADER_SIZE);

  b.push_question_str(
    "_http._tcp.local.",
    ResourceType::Ptr,
    ResourceClass::In,
    true,
  )
  .unwrap();
  assert!(!b.is_empty());
  b.push_a_answer_str(
    "Host.Local.",
    120,
    core::net::Ipv4Addr::new(10, 0, 0, 1),
    true,
  )
  .unwrap();
  b.push_aaaa_answer_str("Host.Local.", 120, core::net::Ipv6Addr::LOCALHOST, true)
    .unwrap();
  b.push_srv_answer_str(
    "Dev._http._tcp.local.",
    120,
    0,
    0,
    8080,
    "host.local.",
    true,
  )
  .unwrap();
  b.push_txt_answer_str("Dev._http._tcp.local.", 120, [b"k=v".as_slice()], true)
    .unwrap();
  b.push_ptr_answer_str("_http._tcp.local.", 120, "Dev._http._tcp.local.")
    .unwrap();
  b.push_a_authority_str("auth.local.", 120, core::net::Ipv4Addr::LOCALHOST)
    .unwrap();
  b.push_aaaa_authority_str("auth.local.", 120, core::net::Ipv6Addr::LOCALHOST)
    .unwrap();
  b.push_srv_authority_str("s._http._tcp.local.", 120, 1, 2, 80, "auth.local.")
    .unwrap();
  let empty_txt: [&[u8]; 0] = [];
  b.push_txt_authority_str("s._http._tcp.local.", 120, empty_txt)
    .unwrap();
  b.push_ptr_authority_str("_http._tcp.local.", 120, "s._http._tcp.local.")
    .unwrap();

  // Checkpoint + rollback discards speculative record cleanly.
  let mut cp = b.checkpoint();
  cp.push_nsec_additional_str("discard.local.", 120, &[ResourceType::A], true)
    .unwrap();
  cp.rollback();

  b.push_nsec_additional_str(
    "host.local.",
    120,
    &[ResourceType::A, ResourceType::Aaaa],
    true,
  )
  .unwrap();

  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().id(), 0x4242);
  assert_eq!(reader.header().question_count(), 1);
  assert_eq!(reader.header().answer_count(), 5);
  assert_eq!(reader.header().authority_count(), 5);
  assert_eq!(reader.header().additional_count(), 1);

  let q = reader.questions().next().unwrap();
  assert!(q.mdns_class().high_bit());
  assert_eq!(q.mdns_class().class(), ResourceClass::In);
  assert_labels(q.qname(), &[b"_http", b"_tcp", b"local"]);

  let mut ans = reader.answers();
  let a = ans.next().unwrap();
  assert!(a.mdns_class().high_bit());
  assert_eq!(a.mdns_class().class(), ResourceClass::In);
  assert_labels(a.name(), &[b"host", b"local"]);
  assert!(matches!(
    a.rdata_view().unwrap(),
    Rdata::A(v) if v.addr() == core::net::Ipv4Addr::new(10, 0, 0, 1)
  ));
  let aaaa = ans.next().unwrap();
  assert!(matches!(
    aaaa.rdata_view().unwrap(),
    Rdata::Aaaa(v) if v.addr() == core::net::Ipv6Addr::LOCALHOST
  ));
  let srv = ans.next().unwrap();
  match srv.rdata_view().unwrap() {
    Rdata::Srv(s) => {
      assert_eq!(s.port(), 8080);
      assert_labels(s.target(), &[b"host", b"local"]);
    }
    other => panic!("expected SRV, got {other:?}"),
  }
  let txt = ans.next().unwrap();
  match txt.rdata_view().unwrap() {
    Rdata::Txt(t) => {
      let mut segs = t.segments();
      assert_eq!(segs.next(), Some(b"k=v".as_slice()));
      assert!(segs.next().is_none());
    }
    other => panic!("expected TXT, got {other:?}"),
  }
  let ptr = ans.next().unwrap();
  match ptr.rdata_view().unwrap() {
    Rdata::Ptr(p) => assert_labels(p.target(), &[b"dev", b"_http", b"_tcp", b"local"]),
    other => panic!("expected PTR, got {other:?}"),
  }

  let nsec = reader.additional().next().unwrap();
  assert_labels(nsec.name(), &[b"host", b"local"]);
}

#[test]
fn bare_write_name_str_without_trailing_dot_root_backslash_and_validation() {
  // Trailing dot vs bare string produce identical wire bytes.
  let mut buf_dotted = [0u8; 64];
  let mut bd: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_dotted, Header::new()).unwrap();
  bd.push_question_str("foo.local.", ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let nd = bd.finish().unwrap();

  let mut buf_bare = [0u8; 64];
  let mut bb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_bare, Header::new()).unwrap();
  bb.push_question_str("foo.local", ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let nb = bb.finish().unwrap();
  assert_eq!(&buf_dotted[..nd], &buf_bare[..nb]);

  // Both "" and "." encode as a single 0x00 root label.
  let mut buf_root = [0u8; 64];
  let mut br: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_root, Header::new()).unwrap();
  br.push_ptr_answer_str("_svc._tcp.local.", 120, ".")
    .unwrap();
  let nr = br.finish().unwrap();
  let reader = MessageReader::try_parse(&buf_root[..nr]).unwrap();
  let rec = reader.answers().next().unwrap();
  assert_eq!(rec.rdata(), &[0u8]);

  // Literal backslashes in DNS-SD labels survive verbatim (no RFC 1035 unescape).
  let mut buf_bs = [0u8; 256];
  let mut bbs: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_bs, Header::new()).unwrap();
  bbs
    .push_question_str(
      r"a\b._http._tcp.local.",
      ResourceType::Srv,
      ResourceClass::In,
      false,
    )
    .unwrap();
  bbs
    .push_srv_answer_str(r"a\b._http._tcp.local.", 120, 0, 0, 80, r"h\1.local.", true)
    .unwrap();
  bbs
    .push_nsec_additional_str(r"a\b._http._tcp.local.", 120, &[ResourceType::Srv], true)
    .unwrap();
  let nbs = bbs.finish().unwrap();
  let reader_bs = MessageReader::try_parse(&buf_bs[..nbs]).unwrap();
  let q_bs = reader_bs.questions().next().unwrap();
  assert_labels(q_bs.qname(), &[br"a\b", b"_http", b"_tcp", b"local"]);
  let srv_bs = reader_bs.answers().next().unwrap();
  match srv_bs.rdata_view().unwrap() {
    Rdata::Srv(s) => assert_labels(s.target(), &[br"h\1", b"local"]),
    other => panic!("expected SRV, got {other:?}"),
  }
  let nsec_bs = reader_bs.additional().next().unwrap();
  match nsec_bs.rdata_view().unwrap() {
    Rdata::Nsec(ns) => assert_labels(ns.next_domain(), &[br"a\b", b"_http", b"_tcp", b"local"]),
    other => panic!("expected NSEC, got {other:?}"),
  }

  // Invalid inputs (empty internal label, >63-byte label, backslash + invalid) are rejected cleanly.
  let mut err_buf = [0u8; 512];
  let mut be: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut err_buf, Header::new()).unwrap();
  assert!(matches!(
    be.push_question_str("a..b.local.", ResourceType::A, ResourceClass::In, false),
    Err(EncodeError::InvalidName(_))
  ));
  assert!(matches!(
    be.push_question_str(r"a\b..c.local.", ResourceType::A, ResourceClass::In, false),
    Err(EncodeError::InvalidName(_))
  ));
  let long_label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 64 bytes
  assert!(matches!(
    be.push_question_str(long_label, ResourceType::A, ResourceClass::In, false),
    Err(EncodeError::InvalidName(_))
  ));
  let long_bs = r"\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 64 bytes with '\'
  assert!(matches!(
    be.push_question_str(long_bs, ResourceType::A, ResourceClass::In, false),
    Err(EncodeError::InvalidName(_))
  ));
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn builds_minimal_query_and_name_wire_name() {
  let mut buf = [0u8; 512];
  let name = Name::try_from_str("foo.local.").unwrap();
  let header = Header::new().with_id(0x1234);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, header).unwrap();
  b.push_question(&name, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();
  let msg = buf.get(..n).unwrap();

  let reader = MessageReader::try_parse(msg).unwrap();
  assert_eq!(reader.header().id(), 0x1234);
  assert_eq!(reader.header().question_count(), 1);
  let q = reader.questions().next().unwrap();
  assert_eq!(q.qtype(), ResourceType::A);
  assert_eq!(q.mdns_class().class(), ResourceClass::In);

  // `Name` implements `dns_proto::WireName` directly, including literal `\`.
  let bs_name = Name::try_from_str(r"my\host.local.").unwrap();
  let mut direct_buf = [0u8; 128];
  let mut db = dns_proto::MessageBuilder::<8>::try_new(&mut direct_buf, Header::new()).unwrap();
  db.push_question(&bs_name, ResourceType::A, ResourceClass::In)
    .unwrap();
  let dn = db.finish().unwrap();
  let dr = MessageReader::try_parse(&direct_buf[..dn]).unwrap();
  assert_labels(
    dr.questions().next().unwrap().qname(),
    &[br"my\host", b"local"],
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn builds_ptr_txt_authority_and_nsec_additional() {
  let mut buf = [0u8; 512];
  let stype = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("Dev._http._tcp.local.").unwrap();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();

  b.push_ptr_authority(&stype, 120, &inst).unwrap();
  b.push_txt_authority(&inst, 120, [b"path=/".as_slice()])
    .unwrap();
  b.push_nsec_additional(
    &inst,
    120,
    &[
      ResourceType::A,
      ResourceType::Srv,
      ResourceType::Unknown(300),
    ],
    true,
  )
  .unwrap();

  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().authority_count(), 2); // PTR + TXT
  assert_eq!(reader.header().additional_count(), 1); // NSEC
  let nsec_rr = reader.additional().next().unwrap();
  match nsec_rr.rdata_view().unwrap() {
    Rdata::Nsec(nsec) => {
      assert!(nsec.type_bitmap().contains(ResourceType::A));
      assert!(nsec.type_bitmap().contains(ResourceType::Srv));
      assert!(nsec.type_bitmap().contains(ResourceType::Unknown(300)));
    }
    other => panic!("expected NSEC, got {other:?}"),
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_txt_authority_rejects_oversized_segment() {
  let mut buf = [0u8; 512];
  let name = Name::try_from_str("x.local.").unwrap();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let big = [b'a'; 256];
  assert!(matches!(
    b.push_txt_authority(&name, 120, [big.as_slice()]),
    Err(EncodeError::InvalidTxtSegmentLen(256))
  ));
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_txt_authority_empty_writes_single_zero_segment() {
  let mut buf = [0u8; 512];
  let name = Name::try_from_str("x.local.").unwrap();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let empty: [&[u8]; 0] = [];
  b.push_txt_authority(&name, 120, empty).unwrap();
  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().authority_count(), 1);
  assert_eq!(reader.authority().next().unwrap().rdata(), &[0u8]);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn write_name_without_trailing_dot_canonicalizes_like_dotted() {
  let dotted = Name::try_from_str("foo.local.").unwrap();
  let bare = Name::try_from_str("foo.local").unwrap();
  assert_eq!(bare, dotted);
  assert_eq!(bare.as_str(), "foo.local.");

  let mut buf_dotted = [0u8; 64];
  let mut bd: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_dotted, Header::new()).unwrap();
  bd.push_question(&dotted, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let nd = bd.finish().unwrap();

  let mut buf_bare = [0u8; 64];
  let mut bb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf_bare, Header::new()).unwrap();
  bb.push_question(&bare, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let nb = bb.finish().unwrap();

  assert_eq!(buf_dotted.get(..nd), buf_bare.get(..nb));

  let reader = MessageReader::try_parse(buf_bare.get(..nb).unwrap()).unwrap();
  assert_eq!(reader.header().question_count(), 1);
  let q = reader.questions().next().unwrap();
  assert_eq!(q.qtype(), ResourceType::A);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn write_name_empty_emits_root_label() {
  let empty = Name::try_from_str("").unwrap();
  assert!(empty.as_str().is_empty());
  let owner = Name::try_from_str("_svc._tcp.local.").unwrap();

  let mut buf = [0u8; 128];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_ptr_answer(&owner, 120, &empty).unwrap();
  let n = b.finish().unwrap();

  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().answer_count(), 1);
  let rec = reader.answers().next().unwrap();
  assert_eq!(rec.rtype(), ResourceType::Ptr);
  assert_eq!(rec.rdata(), &[0u8]);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_nsec_additional_without_cache_flush_sets_multi_window_bitmap() {
  let name = Name::try_from_str("host.local.").unwrap();
  let mut buf = [0u8; 256];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_nsec_additional(
    &name,
    120,
    &[ResourceType::A, ResourceType::Aaaa, ResourceType::Uri],
    false,
  )
  .unwrap();
  let n = b.finish().unwrap();

  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().additional_count(), 1);
  let rec = reader.additional().next().unwrap();
  assert_eq!(rec.rtype(), ResourceType::Nsec);
  assert_eq!(rec.mdns_class().class(), ResourceClass::In);
  assert!(!rec.mdns_class().high_bit());
  match rec.rdata_view().unwrap() {
    Rdata::Nsec(nsec) => {
      assert!(nsec.type_bitmap().contains(ResourceType::A));
      assert!(nsec.type_bitmap().contains(ResourceType::Aaaa));
      assert!(nsec.type_bitmap().contains(ResourceType::Uri));
      assert!(!nsec.type_bitmap().contains(ResourceType::Srv));
    }
    other => panic!("expected NSEC, got {other:?}"),
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn undersized_buffers_roll_back_atomically() {
  let name = Name::try_from_str("a.local.").unwrap();
  let mut buf = [0u8; 12];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  assert!(matches!(
    b.push_a_answer(&name, 120, core::net::Ipv4Addr::LOCALHOST, true),
    Err(EncodeError::BufferTooSmall(_))
  ));
  assert!(matches!(
    b.push_nsec_additional(&name, 120, &[ResourceType::A], true),
    Err(EncodeError::BufferTooSmall(_))
  ));

  // Partial write rolls back cleanly to HEADER_SIZE so finish() yields a valid header.
  let mut buf14 = [0u8; 14];
  let mut b14: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf14, Header::new()).unwrap();
  assert!(matches!(
    b14.push_a_answer(&name, 120, core::net::Ipv4Addr::LOCALHOST, false),
    Err(EncodeError::BufferTooSmall(_))
  ));
  b14.header_mut().flags_mut().set_truncated(true);
  let n = b14.finish().unwrap();
  assert_eq!(n, HEADER_SIZE);
  let r = MessageReader::try_parse(&buf14[..n]).unwrap();
  assert!(r.header().flags().is_truncated());
  assert_eq!(r.header().answer_count(), 0);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn canonical_rdata_handles_both_stack_and_heap_fallback_sizes() {
  use crate::wire::{
    CanonicalRdataForm, canonical_rdata, canonical_rdata_folded, write_canonical_rdata,
  };

  // Large (>512 B) TXT payload exercises the heap fallback path in canonical.rs.
  let seg = [b'x'; 200];
  let mut buf = [0u8; 1024];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_txt_answer_str("big.local.", 120, [&seg[..], &seg[..], &seg[..]], false)
    .unwrap();
  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  let rec = reader.answers().next().unwrap();
  let preserved = canonical_rdata(&rec).unwrap();
  let folded = canonical_rdata_folded(&rec).unwrap();
  assert_eq!(preserved.len(), 603);
  assert_eq!(folded.as_ref(), preserved.as_ref());

  let mut vec_out = std::vec::Vec::new();
  write_canonical_rdata(&rec, CanonicalRdataForm::MDNS_AS_SENT, &mut vec_out).unwrap();
  assert_eq!(vec_out.as_slice(), preserved.as_ref());

  // Fuzz internals forwarders must match `write_canonical_rdata` identically.
  let mut as_sent = std::vec::Vec::new();
  let mut folded_out = std::vec::Vec::new();
  crate::__fuzz_internals::write_canonical_rdata_as_sent(&rec, &mut as_sent).unwrap();
  crate::__fuzz_internals::write_canonical_rdata_folded(&rec, &mut folded_out).unwrap();
  assert_eq!(as_sent.as_slice(), preserved.as_ref());
  assert_eq!(folded_out.as_slice(), folded.as_ref());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn header_accessor_dotted_edge_cases_and_wire_name_fast_path() {
  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  assert_eq!(b.header().question_count(), 0);
  b.push_question_str(".", ResourceType::Ptr, ResourceClass::In, false)
    .unwrap();
  assert_eq!(b.header().question_count(), 1);
  let _ = b.finish().unwrap();

  // Overlong (>255 wire bytes: 5 * 61 + 7 = 312) dotted name with literal `\`.
  let long_label = "a\\".repeat(30); // 60 bytes per label
  let overlong =
    std::format!("{long_label}.{long_label}.{long_label}.{long_label}.{long_label}.local.");
  let mut labels = [&[][..]; dns_proto::MAX_LABELS];
  assert!(matches!(
    crate::wire::collect_dotted_labels(&overlong, &mut labels),
    Err(EncodeError::InvalidName(dns_proto::NameError::NameTooLong(
      _
    )))
  ));
  assert_eq!(
    crate::wire::collect_dotted_labels(".", &mut labels).unwrap(),
    0
  );

  // `Name` implements `Display` and `dns_proto::WireName` (both fast path and `\`).
  let plain = Name::try_from_str("Host.Local.").unwrap();
  assert_eq!(std::format!("{plain}"), "host.local.");
  let mut raw = [0u8; 128];
  let mut inner: dns_proto::MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    dns_proto::MessageBuilder::try_new(&mut raw, Header::new()).unwrap();
  inner
    .push_question(&plain, ResourceType::A, ResourceClass::In)
    .unwrap();
  let n = inner.finish().unwrap();
  let reader = MessageReader::try_parse(&raw[..n]).unwrap();
  let q = reader.questions().next().unwrap();
  assert_eq!(
    Name::from_wire_labels(q.qname().labels()).as_ref(),
    Some(&plain)
  );
}

#[test]
fn checkpoint_and_scope_commit_rollback_and_nested_accessors() {
  let mut buf = [0u8; 256];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  assert!(b.is_empty());
  assert_eq!(b.len(), HEADER_SIZE);
  assert_eq!(b.remaining(), 256 - HEADER_SIZE);

  // Explicit checkpoint accessors + nested checkpoint + commit.
  {
    let mut cp = b.checkpoint();
    assert!(cp.is_empty());
    assert_eq!(cp.len(), HEADER_SIZE);
    assert_eq!(cp.remaining(), 256 - HEADER_SIZE);
    cp.header_mut().set_id(0x1111);
    assert_eq!(cp.header().id(), 0x1111);
    cp.push_question_str("keep.local.", ResourceType::A, ResourceClass::In, false)
      .unwrap();
    assert!(!cp.is_empty());

    // Nested checkpoint rolled back via implicit drop.
    {
      let mut inner = cp.checkpoint();
      inner
        .push_question_str("drop.local.", ResourceType::A, ResourceClass::In, false)
        .unwrap();
      assert_eq!(inner.header().question_count(), 2);
    }
    assert_eq!(cp.header().question_count(), 1);

    // Nested try_with_checkpoint error rolls back cleanly.
    let err: Result<(), EncodeError> = cp.try_with_checkpoint(|scope| {
      scope.push_question_str("bad..name.", ResourceType::A, ResourceClass::In, false)
    });
    assert!(err.is_err());
    assert_eq!(cp.header().question_count(), 1);
    cp.commit();
  }
  assert_eq!(b.header().id(), 0x1111);
  assert_eq!(b.header().question_count(), 1);

  // BuilderScope accessors + nested checkpoint + nested try_with_checkpoint.
  b.try_with_checkpoint(|scope| -> Result<(), EncodeError> {
    assert!(!scope.is_empty());
    assert!(scope.len() > HEADER_SIZE);
    assert!(scope.remaining() < 256 - HEADER_SIZE);
    scope.header_mut().set_id(0x2222);
    assert_eq!(scope.header().id(), 0x2222);
    scope.push_a_answer_str("keep.local.", 120, core::net::Ipv4Addr::LOCALHOST, true)?;
    let mut nested = scope.checkpoint();
    nested.push_a_answer_str("rolled.local.", 120, core::net::Ipv4Addr::LOCALHOST, true)?;
    nested.rollback();
    let _: Result<(), ()> = scope.try_with_checkpoint(|inner| {
      inner.header_mut().set_id(0x3333);
      Err(())
    });
    assert_eq!(scope.header().id(), 0x2222);
    Ok(())
  })
  .unwrap();

  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().id(), 0x2222);
  assert_eq!(reader.header().question_count(), 1);
  assert_eq!(reader.header().answer_count(), 1);
}

#[test]
fn failed_push_rolls_back_and_pointer_chain_stays_within_hop_limit() {
  // Failed push in tight buffer rolls back cleanly so a smaller retry succeeds.
  let mut tiny = [0u8; 20];
  let mut bt: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut tiny, Header::new()).unwrap();
  assert!(matches!(
    bt.push_question_str("abcdefgh", ResourceType::A, ResourceClass::In, false),
    Err(EncodeError::BufferTooSmall(_))
  ));
  assert!(bt.is_empty());
  bt.push_question_str("a", ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let nt = bt.finish().unwrap();
  let rt = MessageReader::try_parse(&tiny[..nt]).unwrap();
  assert_eq!(rt.header().question_count(), 1);
  assert_labels(rt.questions().next().unwrap().qname(), &[b"a"]);

  // 34 successively longer names x, x.x, ..., x^34 must stay within MAX_POINTER_HOPS.
  let mut buf = [0u8; 640];
  let mut b: MessageBuilder<'_, 64> = MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let mut name_buf = [0u8; 68];
  for depth in 1..=34usize {
    let mut len = 0usize;
    for idx in 0..depth {
      if idx > 0 {
        name_buf[len] = b'.';
        len += 1;
      }
      name_buf[len] = b'x';
      len += 1;
    }
    let name = core::str::from_utf8(&name_buf[..len]).unwrap();
    b.push_question_str(name, ResourceType::A, ResourceClass::In, false)
      .unwrap();
  }
  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().question_count(), 34);
  for (idx, q) in reader.questions().enumerate() {
    let mut count = 0usize;
    for lbl in q.qname().labels() {
      assert_eq!(lbl.unwrap(), b"x");
      count += 1;
    }
    assert_eq!(count, idx + 1);
  }
}
