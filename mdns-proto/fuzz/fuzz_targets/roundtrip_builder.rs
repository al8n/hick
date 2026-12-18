#![no_main]
use core::net::{Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use mdns_proto::wire::{
  DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder, MessageReader, NameRef, Rdata,
  ResourceClass, ResourceType,
};

struct Cursor<'a> {
  bytes: &'a [u8],
  pos: usize,
}

impl<'a> Cursor<'a> {
  fn new(bytes: &'a [u8]) -> Self {
    Self { bytes, pos: 0 }
  }

  fn next_u8(&mut self) -> Option<u8> {
    let b = *self.bytes.get(self.pos)?;
    self.pos += 1;
    Some(b)
  }

  fn next_u16(&mut self) -> Option<u16> {
    let hi = self.next_u8()?;
    let lo = self.next_u8()?;
    Some(u16::from_be_bytes([hi, lo]))
  }

  fn next_u32(&mut self) -> Option<u32> {
    let a = self.next_u8()?;
    let b = self.next_u8()?;
    let c = self.next_u8()?;
    let d = self.next_u8()?;
    Some(u32::from_be_bytes([a, b, c, d]))
  }

  fn next_slice(&mut self, len: usize) -> &'a [u8] {
    let avail = self.bytes.len().saturating_sub(self.pos);
    let take = len.min(avail);
    let start = self.pos;
    self.pos += take;
    &self.bytes[start..start + take]
  }

  /// Build a valid RFC 1035 dotted ASCII domain name (bounded <= 63 bytes per
  /// label and <= 255 wire bytes) so the builder always accepts it unless the
  /// output buffer itself runs out of space.
  fn next_valid_name(&mut self) -> String {
    let label_count = usize::from(self.next_u8().unwrap_or(1) % 5) + 1;
    let mut name = String::new();
    let mut wire_len = 1usize; // root 0x00
    for idx in 0..label_count {
      let raw_len = usize::from(self.next_u8().unwrap_or(1) % 24) + 1;
      if wire_len + 1 + raw_len > 255 {
        break;
      }
      if idx > 0 {
        name.push('.');
      }
      for _ in 0..raw_len {
        let b = self.next_u8().unwrap_or(b'a');
        let ch = match b % 38 {
          0..=25 => (b'a' + (b % 26)) as char,
          26..=35 => (b'0' + (b % 10)) as char,
          36 => '-',
          _ => '_',
        };
        name.push(ch);
      }
      wire_len += 1 + raw_len;
    }
    if name.is_empty() {
      return String::from("a.local.");
    }
    if self.next_u8().unwrap_or(0) & 1 == 0 {
      name.push('.');
    }
    name
  }
}

fn names_match_case_insensitive(wire: &NameRef<'_>, expected_dotted: &str) -> bool {
  let trimmed = expected_dotted.strip_suffix('.').unwrap_or(expected_dotted);
  let mut expected = trimmed.split('.').filter(|s| !s.is_empty());
  let mut actual = wire.labels();
  loop {
    match (actual.next(), expected.next()) {
      (None, None) => return true,
      (Some(Ok(a)), Some(b)) if a.eq_ignore_ascii_case(b.as_bytes()) => {}
      _ => return false,
    }
  }
}

fuzz_target!(|data: &[u8]| {
  if data.is_empty() {
    return;
  }
  let mut cur = Cursor::new(data);
  let cap = 12usize + usize::from(cur.next_u16().unwrap_or(512) % 2048);
  let mut buf = vec![0u8; cap];

  let hdr = Header::new()
    .with_id(cur.next_u16().unwrap_or(0))
    .with_flags(Flags::from_u16(cur.next_u16().unwrap_or(0)));
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(&mut buf, hdr).expect("cap >= HEADER_SIZE");

  // Also feed arbitrary UTF-8 (when valid) through `push_question_str` with
  // rollback so invalid-name rejection paths never panic.
  if let Ok(raw_str) = core::str::from_utf8(data) {
    let cp = b.checkpoint();
    let _ = b.push_question_str(raw_str, ResourceType::Any, ResourceClass::In, false);
    b.restore(cp);
  }

  let mut expected_questions: Vec<(String, ResourceType, bool)> = Vec::new();
  let mut expected_answers: Vec<(String, ResourceType, u32, bool)> = Vec::new();
  let mut expected_authority: Vec<(String, ResourceType, u32)> = Vec::new();
  let mut expected_additional: Vec<(String, u32, bool)> = Vec::new();

  // Phase 1: Questions (must precede answers/authority/additional in wire order).
  let n_q = usize::from(cur.next_u8().unwrap_or(0) % 6);
  for _ in 0..n_q {
    let name = cur.next_valid_name();
    let qtype = match cur.next_u8().unwrap_or(0) % 6 {
      0 => ResourceType::A,
      1 => ResourceType::AAAA,
      2 => ResourceType::Ptr,
      3 => ResourceType::Srv,
      4 => ResourceType::Txt,
      _ => ResourceType::Any,
    };
    let unicast = cur.next_u8().unwrap_or(0) & 1 != 0;
    let cp = b.checkpoint();
    if b
      .push_question_str(&name, qtype, ResourceClass::In, unicast)
      .is_ok()
    {
      expected_questions.push((name, qtype, unicast));
    } else {
      b.restore(cp);
      break;
    }
  }

  // Phase 2: Answers.
  let n_an = usize::from(cur.next_u8().unwrap_or(0) % 8);
  for _ in 0..n_an {
    let kind = cur.next_u8().unwrap_or(0) % 5;
    let name = cur.next_valid_name();
    let ttl = cur.next_u32().unwrap_or(120);
    let flush = cur.next_u8().unwrap_or(0) & 1 != 0;
    let cp = b.checkpoint();
    let (rtype, res) = match kind {
      0 => {
        let octs = [
          cur.next_u8().unwrap_or(192),
          cur.next_u8().unwrap_or(0),
          cur.next_u8().unwrap_or(2),
          cur.next_u8().unwrap_or(1),
        ];
        (
          ResourceType::A,
          b.push_a_answer_str(&name, ttl, Ipv4Addr::from(octs), flush),
        )
      }
      1 => {
        let mut octs = [0u8; 16];
        for slot in &mut octs {
          *slot = cur.next_u8().unwrap_or(0);
        }
        (
          ResourceType::AAAA,
          b.push_aaaa_answer_str(&name, ttl, Ipv6Addr::from(octs), flush),
        )
      }
      2 => {
        let target = cur.next_valid_name();
        (
          ResourceType::Ptr,
          b.push_ptr_answer_str(&name, ttl, &target),
        )
      }
      3 => {
        let priority = cur.next_u16().unwrap_or(0);
        let weight = cur.next_u16().unwrap_or(0);
        let port = cur.next_u16().unwrap_or(8080);
        let target = cur.next_valid_name();
        (
          ResourceType::Srv,
          b.push_srv_answer_str(&name, ttl, priority, weight, port, &target, flush),
        )
      }
      _ => {
        let seg_count = usize::from(cur.next_u8().unwrap_or(0) % 4);
        let mut segs: Vec<&[u8]> = Vec::with_capacity(seg_count);
        for _ in 0..seg_count {
          let slen = usize::from(cur.next_u8().unwrap_or(0) % 32);
          segs.push(cur.next_slice(slen));
        }
        (
          ResourceType::Txt,
          b.push_txt_answer_str(&name, ttl, segs, flush),
        )
      }
    };
    let expected_flush = if kind == 2 { false } else { flush };
    if res.is_ok() {
      expected_answers.push((name, rtype, ttl, expected_flush));
    } else {
      b.restore(cp);
      break;
    }
  }

  // Phase 3: Authority.
  let n_ns = usize::from(cur.next_u8().unwrap_or(0) % 4);
  for _ in 0..n_ns {
    let name = cur.next_valid_name();
    let ttl = cur.next_u32().unwrap_or(120);
    let cp = b.checkpoint();
    let (rtype, res) = match cur.next_u8().unwrap_or(0) % 3 {
      0 => (
        ResourceType::A,
        b.push_a_authority_str(&name, ttl, Ipv4Addr::new(192, 0, 2, 2)),
      ),
      1 => {
        let target = cur.next_valid_name();
        (
          ResourceType::Srv,
          b.push_srv_authority_str(&name, ttl, 0, 0, 80, &target),
        )
      }
      _ => {
        let target = cur.next_valid_name();
        (
          ResourceType::Ptr,
          b.push_ptr_authority_str(&name, ttl, &target),
        )
      }
    };
    if res.is_ok() {
      expected_authority.push((name, rtype, ttl));
    } else {
      b.restore(cp);
      break;
    }
  }

  // Phase 4: Additional (NSEC).
  let n_ar = usize::from(cur.next_u8().unwrap_or(0) % 3);
  for _ in 0..n_ar {
    let name = cur.next_valid_name();
    let ttl = cur.next_u32().unwrap_or(120);
    let flush = cur.next_u8().unwrap_or(0) & 1 != 0;
    let type_count = usize::from(cur.next_u8().unwrap_or(1) % 6);
    let mut types = Vec::with_capacity(type_count);
    for _ in 0..type_count {
      types.push(cur.next_u16().unwrap_or(1) % 300);
    }
    let cp = b.checkpoint();
    if b
      .push_nsec_additional_str(&name, ttl, &types, flush)
      .is_ok()
    {
      expected_additional.push((name, ttl, flush));
    } else {
      b.restore(cp);
      break;
    }
  }

  let written = b.finish().expect("header slot always fits");
  let reader = MessageReader::try_parse(&buf[..written]).expect("encoded message must parse");
  assert_eq!(
    usize::from(reader.header().question_count()),
    expected_questions.len()
  );
  assert_eq!(
    usize::from(reader.header().answer_count()),
    expected_answers.len()
  );
  assert_eq!(
    usize::from(reader.header().authority_count()),
    expected_authority.len()
  );
  assert_eq!(
    usize::from(reader.header().additional_count()),
    expected_additional.len()
  );

  let parsed_qs: Vec<_> = reader
    .questions()
    .map(|q| q.expect("encoded question must parse"))
    .collect();
  assert_eq!(parsed_qs.len(), expected_questions.len());
  for (got, (name, qtype, unicast)) in parsed_qs.iter().zip(&expected_questions) {
    assert!(names_match_case_insensitive(got.qname(), name));
    assert_eq!(got.qtype(), *qtype);
    assert_eq!(got.unicast_response_requested(), *unicast);
  }

  let parsed_ans: Vec<_> = reader
    .answers()
    .map(|r| r.expect("encoded answer must parse"))
    .collect();
  assert_eq!(parsed_ans.len(), expected_answers.len());
  for (got, (name, rtype, ttl, flush)) in parsed_ans.iter().zip(&expected_answers) {
    assert!(names_match_case_insensitive(got.name(), name));
    assert_eq!(got.rtype(), *rtype);
    assert_eq!(got.ttl(), *ttl);
    assert_eq!(got.cache_flush(), *flush);
    let rdata = got.rdata_view().expect("encoded rdata must decode");
    if let Rdata::Txt(t) = rdata {
      let mut segs = 0usize;
      for seg in t.segments() {
        let _ = seg.expect("encoded TXT segment must parse");
        segs += 1;
      }
      assert!(segs >= 1, "RFC 6763 §6.1 TXT always emits >= 1 segment");
    }
  }

  let parsed_ns: Vec<_> = reader
    .authority()
    .map(|r| r.expect("encoded authority record must parse"))
    .collect();
  assert_eq!(parsed_ns.len(), expected_authority.len());
  for (got, (name, rtype, ttl)) in parsed_ns.iter().zip(&expected_authority) {
    assert!(names_match_case_insensitive(got.name(), name));
    assert_eq!(got.rtype(), *rtype);
    assert_eq!(got.ttl(), *ttl);
    let _ = got
      .rdata_view()
      .expect("encoded authority rdata must decode");
  }

  let parsed_ar: Vec<_> = reader
    .additional()
    .map(|r| r.expect("encoded additional record must parse"))
    .collect();
  assert_eq!(parsed_ar.len(), expected_additional.len());
  for (got, (name, ttl, flush)) in parsed_ar.iter().zip(&expected_additional) {
    assert!(names_match_case_insensitive(got.name(), name));
    assert_eq!(got.rtype(), ResourceType::Nsec);
    assert_eq!(got.ttl(), *ttl);
    assert_eq!(got.cache_flush(), *flush);
    let _ = got.rdata_view().expect("encoded NSEC rdata must decode");
  }
});
