use super::{
  CompressionTable, DEFAULT_COMPRESSION_TABLE, MAX_COMPRESSION_OFFSET, MessageBuilder, hash_suffix,
};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::Name;
use crate::{
  error::EncodeError,
  name::NameError,
  wire::{HEADER_SIZE, Header, MessageReader, NameRef, Rdata, ResourceClass, ResourceType},
};

fn assert_labels(name: NameRef<'_>, expected: &[&[u8]]) {
  let mut got = name.labels();
  for &exp in expected {
    assert_eq!(got.next().unwrap().unwrap(), exp);
  }
  assert!(got.next().is_none());
}

#[test]
fn compression_table_default_equals_new() {
  // `Default::default()` must delegate to `new()` and yield an empty table
  // whose `lookup` finds nothing.
  let from_default: CompressionTable<DEFAULT_COMPRESSION_TABLE> = CompressionTable::default();
  assert_eq!(from_default.lookup(0), None);
  assert_eq!(from_default.lookup(0xdead_beef), None);
  // An inserted-then-looked-up entry confirms the defaulted table is usable,
  // not merely constructed.
  let mut t: CompressionTable<4> = CompressionTable::default();
  assert_eq!(t.lookup(42), None);
  t.insert(42, 12);
  assert_eq!(t.lookup(42), Some(12));
}

#[test]
fn compression_table_ignores_offsets_above_max_compression_offset() {
  let mut t: CompressionTable<4> = CompressionTable::new();
  #[allow(clippy::cast_possible_truncation)]
  let max_u16 = MAX_COMPRESSION_OFFSET as u16;
  t.insert(1, max_u16);
  t.insert(2, max_u16.saturating_add(1)); // 0x4000
  t.insert(3, u16::MAX);
  assert_eq!(t.lookup(1), Some(0x3FFF));
  assert_eq!(t.lookup(2), None);
  assert_eq!(t.lookup(3), None);
}

#[test]
fn compression_pointer_boundary_0x3fff_compresses_and_0x4000_writes_uncompressed() {
  // Part A: a name starting at exact offset 0x3FFF (16_383) is representable in
  // 14 bits and MUST compress to `[0xFF, 0xFF]`.
  let seg255 = [b'p'; 255];
  let seg231 = [b'q'; 231];
  let mut pad_3fff: [&[u8]; 64] = [&seg255[..]; 64];
  pad_3fff[63] = &seg231[..];

  let mut buf = [0u8; 0x4100];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  // Header (12) + root owner (1) + RR header (10) + 63*256 (16_128) + 232 = 16_383 = 0x3FFF.
  b.push_txt_answer_str("", 120, pad_3fff, false).unwrap();
  assert_eq!(b.cursor, MAX_COMPRESSION_OFFSET);

  b.push_a_answer_str(
    "edge3fff.local.",
    120,
    core::net::Ipv4Addr::LOCALHOST,
    false,
  )
  .unwrap();
  let second_start = b.cursor;
  b.push_a_answer_str(
    "edge3fff.local.",
    120,
    core::net::Ipv4Addr::LOCALHOST,
    false,
  )
  .unwrap();
  // Compressed name (2 bytes) + TYPE/CLASS/TTL/RDLEN (10) + IPv4 (4) = 16 bytes.
  assert_eq!(b.cursor, second_start + 16);
  let n = b.finish().unwrap();

  assert_eq!(&buf[second_start..second_start + 2], &[0xFF, 0xFF]);
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().answer_count(), 3);
  let mut ans = reader.answers();
  let _pad = ans.next().unwrap().unwrap();
  let a1 = ans.next().unwrap().unwrap();
  let a2 = ans.next().unwrap().unwrap();
  assert_labels(*a1.name(), &[b"edge3fff", b"local"]);
  assert_labels(*a2.name(), &[b"edge3fff", b"local"]);
  assert!(ans.next().is_none());

  // Part B: a name starting at exact offset 0x4000 (16_384) exceeds the 14-bit
  // pointer limit and MUST NOT be inserted or truncated modulo 16_384.
  let seg232 = [b'q'; 232];
  let mut pad_4000: [&[u8]; 64] = [&seg255[..]; 64];
  pad_4000[63] = &seg232[..];

  let mut buf2 = [0u8; 0x4100];
  let mut b2: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf2, Header::new()).unwrap();
  b2.push_txt_answer_str("", 120, pad_4000, false).unwrap();
  assert_eq!(b2.cursor, MAX_COMPRESSION_OFFSET + 1);

  b2.push_a_answer_str("at4000.other.", 120, core::net::Ipv4Addr::LOCALHOST, false)
    .unwrap();
  assert_eq!(b2.compression.used, 0);
  let second_start_2 = b2.cursor;
  b2.push_a_answer_str("at4000.other.", 120, core::net::Ipv4Addr::LOCALHOST, false)
    .unwrap();
  // Uncompressed name (1+6+1+5+1 = 14 bytes) + 10 + 4 = 28 bytes.
  assert_eq!(b2.cursor, second_start_2 + 28);
  let n2 = b2.finish().unwrap();

  // First byte at second_start_2 is literal label length 6, never a 0xC0 pointer.
  assert_eq!(buf2[second_start_2], 6);
  let reader2 = MessageReader::try_parse(&buf2[..n2]).unwrap();
  assert_eq!(reader2.header().answer_count(), 3);
  let mut ans2 = reader2.answers();
  let _pad2 = ans2.next().unwrap().unwrap();
  let r1 = ans2.next().unwrap().unwrap();
  let r2 = ans2.next().unwrap().unwrap();
  assert_labels(*r1.name(), &[b"at4000", b"other"]);
  assert_labels(*r2.name(), &[b"at4000", b"other"]);
  assert!(ans2.next().is_none());
}

#[test]
fn forced_hash_collision_in_compression_table_is_rejected() {
  let mut buf = [0u8; 512];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();

  // Write "alpha.local." at offset HEADER_SIZE (12).
  b.push_question_str("alpha.local.", ResourceType::A, ResourceClass::In, false)
    .unwrap();

  // Force-inject a bogus hash collision: map the hash of "beta.other." to the
  // wire offset of "alpha.local." (12).
  let beta_hash = hash_suffix(&[b"beta", b"other"]);
  #[allow(clippy::cast_possible_truncation)]
  b.compression.insert(beta_hash, HEADER_SIZE as u16);

  // Writing "beta.other." MUST reject the colliding slot via byte verification
  // and write "beta.other." inline, recording its real offset in the table.
  let q2_start = b.cursor;
  b.push_question_str("beta.other.", ResourceType::A, ResourceClass::In, false)
    .unwrap();

  // Writing "beta.other." a second time MUST skip the earlier colliding slot
  // and still compress against the real "beta.other." entry at `q2_start`.
  let q3_start = b.cursor;
  b.push_question_str("beta.other.", ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();

  assert_eq!(buf[q2_start], 4); // inline label length for "beta", not a pointer
  #[allow(clippy::cast_possible_truncation)]
  let expected_ptr = [((q2_start >> 8) as u8) | 0xC0, (q2_start & 0xFF) as u8];
  assert_eq!(&buf[q3_start..q3_start + 2], &expected_ptr);

  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().question_count(), 3);
  let mut qs = reader.questions();
  assert_labels(*qs.next().unwrap().unwrap().qname(), &[b"alpha", b"local"]);
  assert_labels(*qs.next().unwrap().unwrap().qname(), &[b"beta", b"other"]);
  assert_labels(*qs.next().unwrap().unwrap().qname(), &[b"beta", b"other"]);
  assert!(qs.next().is_none());
}

#[test]
fn bare_builder_roundtrips_all_record_types() {
  let mut buf = [0u8; 1024];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new().with_id(0x4242)).unwrap();

  b.push_question_str(
    "_http._tcp.local.",
    ResourceType::Ptr,
    ResourceClass::In,
    true,
  )
  .unwrap();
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
  let cp = b.checkpoint();
  b.push_nsec_additional_str("discard.local.", 120, &[1], true)
    .unwrap();
  b.restore(cp);

  b.push_nsec_additional_str("host.local.", 120, &[1, 28], true)
    .unwrap();

  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().id(), 0x4242);
  assert_eq!(reader.header().question_count(), 1);
  assert_eq!(reader.header().answer_count(), 5);
  assert_eq!(reader.header().authority_count(), 5);
  assert_eq!(reader.header().additional_count(), 1);

  let q = reader.questions().next().unwrap().unwrap();
  assert!(q.unicast_response_requested());
  assert_labels(*q.qname(), &[b"_http", b"_tcp", b"local"]);

  let mut ans = reader.answers();
  let a = ans.next().unwrap().unwrap();
  assert!(a.cache_flush());
  assert_labels(*a.name(), &[b"host", b"local"]);
  assert!(matches!(
    a.rdata_view().unwrap(),
    Rdata::A(v) if v.addr() == core::net::Ipv4Addr::new(10, 0, 0, 1)
  ));
  let aaaa = ans.next().unwrap().unwrap();
  assert!(matches!(
    aaaa.rdata_view().unwrap(),
    Rdata::AAAA(v) if v.addr() == core::net::Ipv6Addr::LOCALHOST
  ));
  let srv = ans.next().unwrap().unwrap();
  match srv.rdata_view().unwrap() {
    Rdata::Srv(s) => {
      assert_eq!(s.port(), 8080);
      assert_labels(*s.target(), &[b"host", b"local"]);
    }
    other => panic!("expected SRV, got {other:?}"),
  }
  let txt = ans.next().unwrap().unwrap();
  match txt.rdata_view().unwrap() {
    Rdata::Txt(t) => {
      let mut segs = t.segments();
      assert_eq!(segs.next().unwrap().unwrap(), b"k=v");
      assert!(segs.next().is_none());
    }
    other => panic!("expected TXT, got {other:?}"),
  }
  let ptr = ans.next().unwrap().unwrap();
  match ptr.rdata_view().unwrap() {
    Rdata::Ptr(p) => assert_labels(*p.target(), &[b"dev", b"_http", b"_tcp", b"local"]),
    other => panic!("expected PTR, got {other:?}"),
  }

  let nsec = reader.additional().next().unwrap().unwrap();
  assert_labels(*nsec.name(), &[b"host", b"local"]);
}

#[test]
fn bare_write_name_str_without_trailing_dot_root_and_validation() {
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
  let rec = reader.answers().next().unwrap().unwrap();
  assert_eq!(rec.rdata(), &[0u8]);

  // Invalid inputs (empty internal label, repeated dots, >63-byte label,
  // >255-byte expanded wire name) report `EncodeError::InvalidName`, not
  // `BufferTooSmall`.
  let mut err_buf = [0u8; 512];
  let mut be: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut err_buf, Header::new()).unwrap();
  let err_empty = be
    .push_question_str("a..b.local.", ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(
    err_empty,
    EncodeError::InvalidName(NameError::EmptyLabel)
  ));
  let err_double_dot = be
    .push_question_str("..", ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(
    err_double_dot,
    EncodeError::InvalidName(NameError::EmptyLabel)
  ));
  let err_trailing_dots = be
    .push_question_str("a.local..", ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(
    err_trailing_dots,
    EncodeError::InvalidName(NameError::EmptyLabel)
  ));
  let long_label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 64 bytes
  let err_long = be
    .push_question_str(long_label, ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(
    err_long,
    EncodeError::InvalidName(NameError::LabelTooLong(_))
  ));
  // 63 + 1 + 63 + 1 + 63 + 1 + 62 = 254 chars without trailing dot -> 256 wire bytes.
  let mut overlong = [b'a'; 254];
  overlong[63] = b'.';
  overlong[127] = b'.';
  overlong[191] = b'.';
  let overlong_str = core::str::from_utf8(&overlong).unwrap();
  let err_overlong = be
    .push_question_str(overlong_str, ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(
    err_overlong,
    EncodeError::InvalidName(NameError::NameTooLong(_))
  ));
}

#[test]
fn failed_push_rolls_back_state_for_subsequent_retry() {
  // 20-byte buffer: "abcdefgh" needs 1 + 8 + 1 + 4 = 14 bytes (26 total),
  // so the first push fails mid-name. Rollback must restore cursor, header,
  // and compression table so retrying with "a" produces a valid packet.
  let mut buf = [0u8; 20];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let err = b
    .push_question_str("abcdefgh", ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(err, EncodeError::BufferTooSmall(_)));
  assert_eq!(b.cursor, HEADER_SIZE);
  assert_eq!(b.compression.used, 0);
  assert_eq!(b.header.question_count(), 0);

  b.push_question_str("a", ResourceType::A, ResourceClass::In, false)
    .unwrap();
  let n = b.finish().unwrap();
  assert_eq!(n, HEADER_SIZE + 3 + 4);
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().question_count(), 1);
  let q = reader.questions().next().unwrap().unwrap();
  assert_labels(*q.qname(), &[b"a"]);

  // Invalid PTR/SRV targets after writing a valid owner name must also roll
  // back cursor, header, and compression entries recorded for the owner.
  let mut rbuf = [0u8; 128];
  let mut rb: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut rbuf, Header::new()).unwrap();
  let err_ptr = rb
    .push_ptr_answer_str("_svc._tcp.local.", 120, "bad..target.")
    .unwrap_err();
  assert!(matches!(
    err_ptr,
    EncodeError::InvalidName(NameError::EmptyLabel)
  ));
  assert_eq!(rb.cursor, HEADER_SIZE);
  assert_eq!(rb.compression.used, 0);
  assert_eq!(rb.header.answer_count(), 0);

  let err_srv = rb
    .push_srv_answer_str("inst._svc._tcp.local.", 120, 0, 0, 8080, "bad..host.", true)
    .unwrap_err();
  assert!(matches!(
    err_srv,
    EncodeError::InvalidName(NameError::EmptyLabel)
  ));
  assert_eq!(rb.cursor, HEADER_SIZE);
  assert_eq!(rb.compression.used, 0);
  assert_eq!(rb.header.answer_count(), 0);

  rb.push_ptr_answer_str("_svc._tcp.local.", 120, "ok._svc._tcp.local.")
    .unwrap();
  let rn = rb.finish().unwrap();
  let rreader = MessageReader::try_parse(&rbuf[..rn]).unwrap();
  assert_eq!(rreader.header().answer_count(), 1);
  let rec = rreader.answers().next().unwrap().unwrap();
  assert!(rec.rtype().is_ptr());
  assert_labels(*rec.name(), &[b"_svc", b"_tcp", b"local"]);
}

#[test]
fn compression_respects_reader_pointer_hop_limit() {
  // Pushing 34 names x, x.x, ..., x^34 would chain 33 compression pointers if
  // candidate verification did not reserve one hop for the outgoing pointer.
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
  for (idx, q_res) in reader.questions().enumerate() {
    let q = q_res.unwrap();
    let mut count = 0usize;
    for lbl in q.qname().labels() {
      assert_eq!(lbl.unwrap(), b"x");
      count += 1;
    }
    assert_eq!(count, idx + 1);
  }
}

#[test]
fn header_count_overflow_fails_and_rolls_back() {
  let mut buf = [0u8; 64];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new().with_question_count(u16::MAX)).unwrap();
  let err = b
    .push_question_str("a.local.", ResourceType::A, ResourceClass::In, false)
    .unwrap_err();
  assert!(matches!(err, EncodeError::IntegerConversion(_)));
  assert_eq!(b.cursor, HEADER_SIZE);
  assert_eq!(b.compression.used, 0);
  assert_eq!(b.header.question_count(), u16::MAX);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn message_exceeding_u16_max_fails_and_preserves_prior_records() {
  // Header (12) + owner "a" (3) + RR header (10) + 255*256 (65_280) + 229 = 65_534.
  let seg255 = [b'p'; 255];
  let seg228 = [b'q'; 228];
  let mut segs: [&[u8]; 256] = [&seg255[..]; 256];
  segs[255] = &seg228[..];

  let mut buf = std::vec![0u8; 70_000];
  let mut b: MessageBuilder<'_, 0> = MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b.push_txt_answer_str("a", 120, segs, false).unwrap();
  assert_eq!(b.cursor, 65_534);

  // Appending an A answer for "x.y" would advance cursor to 65_553 > u16::MAX
  // (where NameLabels' u16 cursor cannot decode it). Must fail and roll back.
  let err = b
    .push_a_answer_str("x.y", 120, core::net::Ipv4Addr::LOCALHOST, false)
    .unwrap_err();
  assert!(matches!(err, EncodeError::IntegerConversion(_)));
  assert_eq!(b.cursor, 65_534);
  assert_eq!(b.header.answer_count(), 1);

  let n = b.finish().unwrap();
  assert_eq!(n, 65_534);
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().answer_count(), 1);
  let rec = reader.answers().next().unwrap().unwrap();
  assert_labels(*rec.name(), &[b"a"]);
  assert!(rec.rtype().is_txt());

  // Exact u16::MAX (65_535) boundary still succeeds and decodes cleanly.
  let seg229 = [b'r'; 229];
  segs[255] = &seg229[..];
  let mut b_exact: MessageBuilder<'_, 0> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  b_exact.push_txt_answer_str("a", 120, segs, false).unwrap();
  assert_eq!(b_exact.cursor, usize::from(u16::MAX));
  let n_exact = b_exact.finish().unwrap();
  assert_eq!(n_exact, usize::from(u16::MAX));
  let reader_exact = MessageReader::try_parse(&buf[..n_exact]).unwrap();
  assert_eq!(reader_exact.header().answer_count(), 1);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn builds_minimal_query() {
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
  let q = reader.questions().next().unwrap().unwrap();
  assert!(q.qtype().is_a());
  assert!(q.qclass().is_in());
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
  // A(1) + SRV(33) present; the 300 entry exercises the type >= 256 skip; the
  // cache-flush bit is set on the class field.
  b.push_nsec_additional(&inst, 120, &[1, 33, 300], true)
    .unwrap();

  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().authority_count(), 2); // PTR + TXT
  assert_eq!(reader.header().additional_count(), 1); // NSEC
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_txt_authority_rejects_oversized_segment() {
  let mut buf = [0u8; 512];
  let name = Name::try_from_str("x.local.").unwrap();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  // A single TXT segment longer than 255 bytes cannot be length-prefixed.
  let big = [b'a'; 256];
  let err = b
    .push_txt_authority(&name, 120, [big.as_slice()])
    .unwrap_err();
  assert!(matches!(err, EncodeError::InvalidTxtSegmentLen(256)));
  assert_eq!(b.cursor, HEADER_SIZE);
  assert_eq!(b.compression.used, 0);
  assert_eq!(b.header.authority_count(), 0);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_txt_authority_empty_writes_single_zero_segment() {
  // RFC 6763 §6.1: no segments -> the "no information" single zero-length
  // string, not empty rdata.
  let mut buf = [0u8; 512];
  let name = Name::try_from_str("x.local.").unwrap();
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let empty: [&[u8]; 0] = [];
  b.push_txt_authority(&name, 120, empty).unwrap();
  let n = b.finish().unwrap();
  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().authority_count(), 1);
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

  // And it still round-trips through the reader as a single question.
  let reader = MessageReader::try_parse(buf_bare.get(..nb).unwrap()).unwrap();
  assert_eq!(reader.header().question_count(), 1);
  let q = reader.questions().next().unwrap().unwrap();
  assert!(q.qtype().is_a());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn write_name_empty_emits_root_label() {
  // An empty `Name` (`""` is accepted by `validate_name`) drives the empty-name
  // arm of `write_name_str`, which writes a single 0x00 root label. Use it as a
  // PTR target so the emitted root label lands in the rdata.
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
  let rec = reader.answers().next().unwrap().unwrap();
  assert!(rec.rtype().is_ptr());
  // The PTR rdata is exactly the one-byte root label produced for the empty
  // target name.
  assert_eq!(rec.rdata(), &[0u8]);
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_nsec_additional_without_cache_flush_sets_bitmap() {
  // Exercises the `cache_flush == false` arm (class field has no flush bit) and
  // the bitmap-emission path (a present type < 256 sets `max_byte`, so the
  // window block + bitmap bytes are written).
  let name = Name::try_from_str("host.local.").unwrap();
  let mut buf = [0u8; 256];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  // A=1 and AAAA=28 are present; 256 is skipped (>= 256, out of window 0).
  b.push_nsec_additional(&name, 120, &[1, 28, 256], false)
    .unwrap();
  let n = b.finish().unwrap();

  let reader = MessageReader::try_parse(buf.get(..n).unwrap()).unwrap();
  assert_eq!(reader.header().additional_count(), 1);
  let rec = reader.additional().next().unwrap().unwrap();
  assert!(rec.rtype().is_nsec());
  assert!(rec.rclass().is_in());
  // cache_flush == false must NOT set the flush bit on the parsed class.
  assert!(!rec.cache_flush());
  // rdata = owner name (root label here, "host.local." compressed to a pointer
  // back to the record owner) + window(0) + bitmap-len + bitmap bytes. AAAA=28
  // lives in byte 3 (28/8), so the bitmap length is 4 bytes; the rdata must be
  // longer than a bare name and the window/length header must be present.
  let rdata = rec.rdata();
  assert!(
    rdata.len() >= 2 + 4,
    "rdata too short for window+bitmap: {rdata:?}"
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_a_answer_into_undersized_buffer_errors() {
  // A buffer with room for only the 12-byte header cannot hold any record;
  // `write_name` (its first `write_byte`) overruns and surfaces
  // `EncodeError::BufferTooSmall`.
  let name = Name::try_from_str("a.local.").unwrap();
  let mut buf = [0u8; 12];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let err = b
    .push_a_answer(&name, 120, core::net::Ipv4Addr::LOCALHOST, true)
    .unwrap_err();
  assert!(matches!(err, EncodeError::BufferTooSmall(_)));
  assert!(err.is_buffer_too_small());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_srv_answer_truncated_rdata_errors() {
  // Enough room for the name + type/class/ttl + rdlen placeholder, but not for
  // the SRV rdata body (priority/weight/port + target). The `write_u16` for the
  // priority overruns -> `BufferTooSmall`.
  let name = Name::try_from_str("s.local.").unwrap();
  let target = Name::try_from_str("t.local.").unwrap();
  // name "s.local." = 1+1 + 5+1 + 1 = 9 bytes; +2 type +2 class +4 ttl +2 rdlen
  // = 19 bytes used before the rdata body. Size the buffer to header + 19 so the
  // first rdata write fails.
  let mut buf = [0u8; 12 + 19];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let err = b
    .push_srv_answer(&name, 120, 0, 0, 8080, &target, true)
    .unwrap_err();
  assert!(err.is_buffer_too_small());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn push_nsec_additional_into_undersized_buffer_errors() {
  // The NSEC writer must surface `BufferTooSmall` when the buffer cannot hold
  // the full record (here it overruns while writing the owner name).
  let name = Name::try_from_str("host.local.").unwrap();
  let mut buf = [0u8; 12];
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  let err = b.push_nsec_additional(&name, 120, &[1], true).unwrap_err();
  assert!(err.is_buffer_too_small());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn finish_propagates_record_buffer_error_late() {
  // After a record fails to fit, transactional rollback restores cursor and
  // header counts so `finish` writes a valid 12-byte header with 0 answers.
  let name = Name::try_from_str("a.local.").unwrap();
  let mut buf = [0u8; 14]; // header + 2 bytes: name's second label won't fit
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, Header::new()).unwrap();
  assert!(
    b.push_a_answer(&name, 120, core::net::Ipv4Addr::LOCALHOST, false)
      .is_err()
  );
  // The header slot is still finishable with rolled-back cursor.
  let n = b.finish().unwrap();
  assert_eq!(n, HEADER_SIZE);
  let reader = MessageReader::try_parse(&buf[..n]).unwrap();
  assert_eq!(reader.header().answer_count(), 0);
}
