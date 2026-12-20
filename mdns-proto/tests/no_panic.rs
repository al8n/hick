//! Link-time panic-freedom verification for `mdns-proto`'s core wire primitives.
//!
//! Panic-freedom is enforced statically by the clippy lint wall in `src/lib.rs`
//! and verified at link time here: each hot wire leaf is wrapped in a
//! [`no_panic::no_panic`] shim invoked from a `#[test]` so building this test
//! binary in `--release` with fat LTO materialises every shim and fails the
//! link if any reachable panic landing pad survives optimisation.
//!
//! # Every argument goes through `black_box`
//!
//! Every call site passes every argument through [`core::hint::black_box`]
//! (with slices wrapped as slices, never fixed-length array references) and
//! consumes the return value. Otherwise LLVM constant-folds the shim over
//! literal inputs and prunes unreachable panic branches before `no-panic`
//! checks the link.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent control: under the
//! internal `test-no-panic-lie` feature the binary adds `shim_lie`, which
//! indexes an opaque slice and MUST fail to link under release + fat LTO.
//!
//! # Running it
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p mdns-proto --release --features test-no-panic --test no_panic
//!
//! # And the must-fail lie-check:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p mdns-proto --release --features test-no-panic-lie --test no_panic
//! ```
#![cfg(feature = "test-no-panic")]

// `no-panic` only proves anything once the optimiser has pruned provably-dead
// panic branches, so the link guard applies in release only. In debug builds
// (`cargo test --all-features`, coverage, miri) the shims run as normal tests.
macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::{hint::black_box, net::Ipv4Addr};

use mdns_proto::wire::{
  DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder, MessageReader, NameRef, Opcode,
  QuestionRef, Rdata, Ref, ResourceClass, ResourceType, ResponseCode, Txt,
};

// ── Header and Flags ────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`Header::try_parse`].
  fn shim_header_try_parse(buf: &[u8]) -> bool {
    Header::try_parse(buf).is_ok()
  }
}

#[test]
fn header_try_parse_is_panic_free() {
  let valid = [0u8, 1, 0x84, 0x00, 0, 1, 0, 2, 0, 0, 0, 1];
  assert!(shim_header_try_parse(black_box(valid.as_slice())));
  assert!(!shim_header_try_parse(black_box([0u8; 11].as_slice())));
  assert!(!shim_header_try_parse(black_box([].as_slice())));
}

no_panic_shim! {
  /// Shim over [`Flags`] mutators and [`Header::write_into`].
  fn shim_header_write_and_flags(
    id: u16,
    bits: u16,
    qd: u16,
    an: u16,
    ns: u16,
    ar: u16,
    out: &mut [u8],
  ) -> bool {
    let mut flags = Flags::from_u16(bits)
      .with_response(true)
      .with_opcode(Opcode::Query)
      .with_authoritative(true)
      .with_truncated(true)
      .with_response_code(ResponseCode::NoError);
    flags
      .set_truncated(false)
      .set_authoritative(false)
      .set_response(false)
      .set_response(true)
      .set_authoritative(true)
      .set_opcode(Opcode::Query)
      .set_response_code(ResponseCode::NoError);
    let mut hdr = Header::new()
      .with_id(id)
      .with_flags(flags)
      .with_question_count(qd)
      .with_answer_count(an)
      .with_authority_count(ns)
      .with_additional_count(ar);
    hdr.flags_mut().set_truncated(true);
    hdr.write_into(out).is_ok()
  }
}

#[test]
fn header_write_and_flags_are_panic_free() {
  let mut out = [0u8; 12];
  assert!(shim_header_write_and_flags(
    black_box(0),
    black_box(0x8400),
    black_box(1),
    black_box(2),
    black_box(0),
    black_box(1),
    black_box(&mut out[..]),
  ));
  let mut tiny = [0u8; 4];
  assert!(!shim_header_write_and_flags(
    black_box(42),
    black_box(0),
    black_box(0),
    black_box(0),
    black_box(0),
    black_box(0),
    black_box(&mut tiny[..]),
  ));
}

// ── NameRef ─────────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`NameRef::try_parse`] and full [`NameRef::labels`] iteration.
  fn shim_name_parse_and_labels(buf: &[u8], offset: usize) -> usize {
    let Ok((name, consumed)) = NameRef::try_parse(buf, offset) else {
      return 0;
    };
    let mut total = consumed;
    for label in name.labels() {
      match label {
        Ok(bytes) => total = total.saturating_add(bytes.len()),
        Err(_) => return 0,
      }
    }
    total
  }
}

#[test]
fn name_parse_and_labels_are_panic_free() {
  // Valid name: "host.local."
  let wire = b"\x04host\x05local\x00";
  assert!(shim_name_parse_and_labels(black_box(wire.as_slice()), black_box(0)) > 0);
  // Pointer cycle / forward pointer / truncated inputs.
  let self_ptr = [0xC0u8, 0x00];
  assert_eq!(
    shim_name_parse_and_labels(black_box(self_ptr.as_slice()), black_box(0)),
    0
  );
  assert_eq!(
    shim_name_parse_and_labels(black_box([].as_slice()), black_box(0)),
    0
  );
}

no_panic_shim! {
  /// Shim over [`NameRef::eq_ignore_ascii_case`].
  fn shim_name_equals_ignoring_case(buf: &[u8], off_a: usize, off_b: usize) -> bool {
    let Ok((a, _)) = NameRef::try_parse(buf, off_a) else {
      return false;
    };
    let Ok((b, _)) = NameRef::try_parse(buf, off_b) else {
      return false;
    };
    a.eq_ignore_ascii_case(&b).unwrap_or(false)
  }
}

#[test]
fn name_equals_ignoring_case_is_panic_free() {
  let wire = b"\x04Host\x05LOCAL\x00\x04host\x05local\x00";
  assert!(shim_name_equals_ignoring_case(
    black_box(wire.as_slice()),
    black_box(0),
    black_box(12),
  ));
  assert!(!shim_name_equals_ignoring_case(
    black_box(wire.as_slice()),
    black_box(0),
    black_box(99),
  ));
}

// ── QuestionRef, Ref, Rdata, Txt ────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`QuestionRef::try_parse`].
  fn shim_question_try_parse(buf: &[u8], offset: usize) -> bool {
    match QuestionRef::try_parse(buf, offset) {
      Ok((q, _next)) => {
        let mc = q.mdns_class();
        let _ = (q.qtype(), mc.class(), mc.high_bit());
        true
      }
      Err(_) => false,
    }
  }
}

#[test]
fn question_try_parse_is_panic_free() {
  // "host.local." QTYPE=A(1) QCLASS=IN|QU(0x8001)
  let wire = b"\x04host\x05local\x00\x00\x01\x80\x01";
  assert!(shim_question_try_parse(
    black_box(wire.as_slice()),
    black_box(0)
  ));
  assert!(!shim_question_try_parse(
    black_box(wire.as_slice()),
    black_box(10)
  ));
}

no_panic_shim! {
  /// Shim over [`Ref::try_parse`] and [`Ref::rdata_view`].
  fn shim_record_parse_and_rdata_view(buf: &[u8], offset: usize) -> usize {
    let Ok((rec, next)) = Ref::try_parse(buf, offset) else {
      return 0;
    };
    let Ok(rdata) = rec.rdata_view() else {
      return 0;
    };
    let detail = match rdata {
      Rdata::A(a) => usize::from(a.addr().octets()[0]),
      Rdata::Aaaa(a) => usize::from(a.addr().octets()[0]),
      Rdata::Ptr(p) => usize::from(p.target().start()),
      Rdata::Cname(c) => usize::from(c.target().start()),
      Rdata::Srv(s) => usize::from(s.port()),
      Rdata::Txt(t) => {
        let mut count = 0usize;
        for seg in t.segments() {
          count = count.saturating_add(seg.len());
        }
        count
      }
      Rdata::Nsec(n) => n.type_bitmap().as_bytes().len(),
      Rdata::Other(raw) => raw.len(),
      _ => 0,
    };
    next.saturating_add(detail)
  }
}

#[test]
fn record_parse_and_rdata_view_are_panic_free() {
  // Minimal A record at offset 0: "a.local." TYPE=A CLASS=IN TTL=120 RDLEN=4 192.0.2.1
  let a_rec = b"\x01a\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x78\x00\x04\xc0\x00\x02\x01";
  assert!(shim_record_parse_and_rdata_view(black_box(a_rec.as_slice()), black_box(0)) > 0);
  assert_eq!(
    shim_record_parse_and_rdata_view(black_box([0u8; 4].as_slice()), black_box(0)),
    0
  );
}

no_panic_shim! {
  /// Shim over [`Txt::try_parse`] and [`Txt::segments`].
  fn shim_txt_segments(rdata: &[u8]) -> usize {
    let Ok(txt) = Txt::try_parse(rdata) else {
      return 0;
    };
    let mut total = 0usize;
    for seg in txt.segments() {
      total = total.saturating_add(seg.len());
    }
    total
  }
}

#[test]
fn txt_segments_are_panic_free() {
  let valid = b"\x03k=v\x04flag";
  assert_eq!(shim_txt_segments(black_box(valid.as_slice())), 7);
  // Truncated segment length (claims 9 bytes, only 2 follow).
  let bad = b"\x09ab";
  assert_eq!(shim_txt_segments(black_box(bad.as_slice())), 0);
}

// ── MessageReader (all 4 sections) ──────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`MessageReader::try_parse`] and walking all four sections.
  fn shim_message_reader_all_sections(buf: &[u8]) -> usize {
    let Ok(reader) = MessageReader::try_parse(buf) else {
      return 0;
    };
    let mut items = 0usize;
    for _q in reader.questions() {
      items = items.saturating_add(1);
    }
    for rec in reader.answers() {
      if rec.rdata_view().is_ok() {
        items = items.saturating_add(1);
      }
    }
    for rec in reader.authority() {
      if rec.rdata_view().is_ok() {
        items = items.saturating_add(1);
      }
    }
    for rec in reader.additional() {
      if rec.rdata_view().is_ok() {
        items = items.saturating_add(1);
      }
    }
    items
  }
}

#[test]
fn message_reader_all_sections_are_panic_free() {
  let mut buf = [0u8; 512];
  let len = {
    let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(&mut buf, hdr).expect("builder");
    b.push_question_str(
      "_http._tcp.local.",
      ResourceType::Ptr,
      ResourceClass::In,
      false,
    )
    .expect("question");
    b.push_a_answer_str("host.local.", 120, Ipv4Addr::new(192, 0, 2, 1), true)
      .expect("answer");
    b.push_a_authority_str("host.local.", 120, Ipv4Addr::new(192, 0, 2, 1))
      .expect("authority");
    b.push_nsec_additional_str("host.local.", 120, &[ResourceType::A], true)
      .expect("additional");
    b.finish().expect("finish")
  };
  assert_eq!(shim_message_reader_all_sections(black_box(&buf[..len])), 4);
  assert_eq!(
    shim_message_reader_all_sections(black_box([0u8; 8].as_slice())),
    0
  );
}

// ── Bare MessageBuilder ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over bare `MessageBuilder` question + A record encoding.
  fn shim_builder_question_and_a(
    name: &str,
    ttl: u32,
    ip: [u8; 4],
    cache_flush: bool,
    unicast: bool,
    out: &mut [u8],
  ) -> usize {
    let Ok(mut b) = MessageBuilder::<DEFAULT_COMPRESSION_TABLE>::try_new(out, Header::new()) else {
      return 0;
    };
    if b
      .push_question_str(name, ResourceType::A, ResourceClass::In, unicast)
      .is_err()
    {
      return 0;
    }
    if b
      .push_a_answer_str(name, ttl, Ipv4Addr::from(ip), cache_flush)
      .is_err()
    {
      return 0;
    }
    b.finish().unwrap_or(0)
  }
}

#[test]
fn builder_question_and_a_are_panic_free() {
  let mut buf = [0u8; 256];
  assert!(
    shim_builder_question_and_a(
      black_box("host.local."),
      black_box(120),
      black_box([192, 0, 2, 1]),
      black_box(true),
      black_box(false),
      black_box(&mut buf[..]),
    ) > 12
  );
  let mut tiny = [0u8; 8];
  assert_eq!(
    shim_builder_question_and_a(
      black_box("host.local."),
      black_box(120),
      black_box([192, 0, 2, 1]),
      black_box(true),
      black_box(true),
      black_box(&mut tiny[..]),
    ),
    0
  );
}

no_panic_shim! {
  /// Shim over bare `MessageBuilder` SRV and TXT encoding.
  fn shim_builder_srv_and_txt(
    inst: &str,
    host: &str,
    ttl: u32,
    port: u16,
    txt_seg: &[u8],
    cache_flush: bool,
    out: &mut [u8],
  ) -> usize {
    let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
    let Ok(mut b) = MessageBuilder::<DEFAULT_COMPRESSION_TABLE>::try_new(out, hdr) else {
      return 0;
    };
    if b
      .push_srv_answer_str(inst, ttl, 0, 0, port, host, cache_flush)
      .is_err()
    {
      return 0;
    }
    if b
      .push_txt_answer_str(inst, ttl, core::iter::once(txt_seg), cache_flush)
      .is_err()
    {
      return 0;
    }
    b.finish().unwrap_or(0)
  }
}

#[test]
fn builder_srv_and_txt_are_panic_free() {
  let mut buf = [0u8; 512];
  assert!(
    shim_builder_srv_and_txt(
      black_box("demo._http._tcp.local."),
      black_box("host.local."),
      black_box(120),
      black_box(8080),
      black_box(b"path=/".as_slice()),
      black_box(true),
      black_box(&mut buf[..]),
    ) > 12
  );
  let mut tiny = [0u8; 20];
  assert_eq!(
    shim_builder_srv_and_txt(
      black_box("demo._http._tcp.local."),
      black_box("host.local."),
      black_box(120),
      black_box(8080),
      black_box(b"path=/".as_slice()),
      black_box(true),
      black_box(&mut tiny[..]),
    ),
    0
  );
}

no_panic_shim! {
  /// Shim over bare `MessageBuilder` NSEC encoding with checkpoint/rollback.
  fn shim_builder_nsec_and_checkpoint(
    name: &str,
    ttl: u32,
    present_types: &[ResourceType],
    cache_flush: bool,
    out: &mut [u8],
  ) -> usize {
    let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
    let Ok(mut b) = MessageBuilder::<DEFAULT_COMPRESSION_TABLE>::try_new(out, hdr) else {
      return 0;
    };
    let mut cp = b.checkpoint();
    if cp
      .push_nsec_additional_str(name, ttl, present_types, cache_flush)
      .is_ok()
    {
      cp.commit();
    } else {
      cp.rollback();
    }
    b.finish().unwrap_or(0)
  }
}

#[test]
fn builder_nsec_and_checkpoint_are_panic_free() {
  let mut buf = [0u8; 256];
  let types = [
    ResourceType::A,
    ResourceType::Txt,
    ResourceType::Aaaa,
    ResourceType::Srv,
  ];
  assert!(
    shim_builder_nsec_and_checkpoint(
      black_box("host.local."),
      black_box(120),
      black_box(types.as_slice()),
      black_box(true),
      black_box(&mut buf[..]),
    ) > 12
  );
  // Header fits (12 bytes), NSEC overflows -> rollback via `restore`, returns 12.
  let mut exact_header = [0u8; 16];
  assert_eq!(
    shim_builder_nsec_and_checkpoint(
      black_box("host.local."),
      black_box(120),
      black_box(types.as_slice()),
      black_box(true),
      black_box(&mut exact_header[..]),
    ),
    12
  );
}

// ── Lie-check control (MUST FAIL under release + fat LTO) ───────────────────

#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// Control shim with a deliberately reachable bounds check.
  ///
  /// Fed through `black_box` like every real shim above so building with
  /// `--release --features test-no-panic-lie` fails to link with `no-panic`'s
  /// diagnostic naming `shim_lie`.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x".as_slice())), b'x');
}
