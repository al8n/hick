#![allow(warnings)]

pub(super) use core::time::Duration;

use super::*;
pub(super) use crate::{
  Name, ServiceHandle,
  event::{
    ConflictHistory, ConflictOrigin, ConflictRole, KnownAnswer, ProbeConflict, ProbeProposal,
    ServiceEvent,
  },
  records::ServiceRecords,
  transmit::{FamilyDelivery, V4, V6},
  wire::Ref,
};
// Bring `ToOwned` / `ToString` into scope explicitly — under
// `--no-default-features --features alloc` (no `std`) these heap traits are not
// in the prelude, so `&str::to_owned()` / `&str::to_string()` fail to resolve.
// Imported via the alias (`std::` → `alloc::` in that tier) with `as _` so the
// `std` build, where they're already in the prelude, raises no redundant-import
// warning.
use std::{borrow::ToOwned as _, string::ToString as _};

mod announce;
mod conflict;
mod probing;
mod response;
mod tiebreak;
mod withdrawal;

// ── Minimal Instant implementation for tests ──────────────────────────

/// A trivial Instant for tests: just a u64 of milliseconds.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct FakeInstant(pub(super) u64);

impl FakeInstant {
  pub(super) fn zero() -> Self {
    Self(0)
  }
  pub(super) fn advance(self, ms: u64) -> Self {
    Self(self.0 + ms)
  }
}

impl crate::Instant for FakeInstant {
  fn checked_add_duration(self, dur: Duration) -> Option<Self> {
    let ms = dur.as_millis();
    u64::try_from(ms)
      .ok()
      .and_then(|m| self.0.checked_add(m))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    self.0.checked_sub(earlier.0).map(Duration::from_millis)
  }
}

// ── Helper: build a minimal ServiceRecords ────────────────────────────

pub(super) fn make_records(ttl_secs: u32) -> ServiceRecords {
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("myprinter._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("host.local.").unwrap();
  let mut r = ServiceRecords::new(stype, inst, host, 631, ttl_secs);
  r.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  r
}

/// Build a Service in Init state with last_now = FakeInstant::zero().
pub(super) fn make_service(
  ttl_secs: u32,
) -> Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> {
  let handle = ServiceHandle::from_raw(0);
  let records = make_records(ttl_secs);
  Service::for_test(handle, records, FakeInstant::zero(), [0u8; 32], true, true)
}

/// One record of a peer's §8.2 proposal, as it goes on the wire.
#[derive(Clone, Copy)]
pub(super) enum Rec<'a> {
  Srv {
    port: u16,
    target: &'a str,
  },
  Txt(&'a [&'a [u8]]),
  /// A real prober puts its host records in the same Authority Section. A probe
  /// asks a type-ANY question, so an A record AT THE PROBED NAME is part of the
  /// proposal like any other — this variant exists to let a fixture prove it is
  /// compared rather than passed over.
  A([u8; 4]),
}

/// Bytes of a peer's §8.2 proposal for `owner`: a QR=0 query whose Authority
/// Section carries `recs`, exactly as a prober puts them there.
///
/// Fixtures build the DATAGRAM rather than synthesising per-record events,
/// because §8.2's unit is the whole section — "the Authority Section must
/// contain *all* the records and proposed rdata being probed for uniqueness".
/// Constructing records individually was how a partial proposal became
/// representable in the first place.
pub(super) fn proposal_bytes(owner: &str, recs: &[Rec<'_>]) -> std::vec::Vec<u8> {
  use crate::wire::{Header, MessageBuilder};
  let mut buf = [0u8; 1024];
  let name = Name::try_from_str(owner).unwrap();
  let mut b = MessageBuilder::<'_, 32>::try_new(&mut buf, Header::new()).unwrap();
  // The QUESTION a probe asks, because it is what makes the Authority Section a
  // proposal at all: §8.1 sends "a query with the record name in question in the
  // Question Section", §5.4 sets the unicast-response bit on it, and §8.2 reads
  // the proposed rdata off "the Authority Section of *that query*". These
  // fixtures carried QDCOUNT=0 and were therefore not probes — a receiver that
  // adjudicated them was adjudicating records that answered nothing. Exactly
  // what `respond::write_probe` emits.
  b.push_question(
    &name,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  for r in recs {
    match *r {
      Rec::Srv { port, target } => {
        let t = Name::try_from_str(target).unwrap();
        b.push_srv_authority(&name, 120, 0, 0, port, &t).unwrap();
      }
      Rec::Txt(segs) => {
        b.push_txt_authority(&name, 120, segs.iter().copied())
          .unwrap();
      }
      Rec::A(octets) => {
        b.push_a_authority(&name, 120, core::net::Ipv4Addr::from(octets))
          .unwrap();
      }
    }
  }
  let n = b.finish().unwrap();
  buf[..n].to_vec()
}

/// Bytes of a peer's §8.2 proposal assembled from HAND-BUILT records.
///
/// [`proposal_bytes`] goes through [`crate::wire::MessageBuilder`], which is OUR
/// transmit path: it lowercases every name it writes and always emits a
/// compliant TXT. Both are right for what we send and wrong for a fixture about
/// what a PEER sent — a peer's mixed-case target, or a record whose rdata does
/// not parse, cannot be expressed through it at all. Those fixtures write the
/// wire bytes themselves and assemble them here.
pub(super) fn raw_proposal_bytes(records: &[std::vec::Vec<u8>]) -> std::vec::Vec<u8> {
  raw_proposal_bytes_asking(PROBED_NAME, records)
}

/// [`raw_proposal_bytes`] with the probe's QUESTION named explicitly, for the
/// fixtures that turn on what the query asks rather than on what it proposes.
pub(super) fn raw_proposal_bytes_asking(
  qname: &str,
  records: &[std::vec::Vec<u8>],
) -> std::vec::Vec<u8> {
  raw_proposal_bytes_asking_type(qname, crate::wire::ResourceType::Any, records)
}

/// [`raw_proposal_bytes_asking`] with the QTYPE named too. A conforming probe
/// asks ANY (§8.1); a query naming one type still proposes its WHOLE Authority
/// Section, which `a_narrowed_qtype_still_proposes_the_whole_authority_section`
/// is about.
pub(super) fn raw_proposal_bytes_asking_type(
  qname: &str,
  qtype: crate::wire::ResourceType,
  records: &[std::vec::Vec<u8>],
) -> std::vec::Vec<u8> {
  // QU | class IN — the shape `respond::write_probe` sends.
  raw_proposal_bytes_asking_type_class(qname, qtype, 0x8000u16 | 1, records)
}

/// [`raw_proposal_bytes_asking_type`] with the raw QCLASS word named too, for
/// the one fixture that asks in a class §8.2 does not scope.
pub(super) fn raw_proposal_bytes_asking_type_class(
  qname: &str,
  qtype: crate::wire::ResourceType,
  qclass_raw: u16,
  records: &[std::vec::Vec<u8>],
) -> std::vec::Vec<u8> {
  let mut msg: std::vec::Vec<u8> = std::vec::Vec::new();
  msg.extend_from_slice(&0u16.to_be_bytes()); // ID
  msg.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 — a probe is a QUERY
  msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT — a probe asks about the name
  msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
  #[allow(clippy::cast_possible_truncation)]
  msg.extend_from_slice(&(records.len() as u16).to_be_bytes()); // NSCOUNT
  msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
  // The §8.1 question, uncompressed, with the §5.4 unicast-response bit set —
  // the same shape `respond::write_probe` sends.
  for label in qname.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    msg.push(label.len() as u8);
    msg.extend_from_slice(label.as_bytes());
  }
  msg.push(0);
  msg.extend_from_slice(&qtype.to_u16().to_be_bytes());
  msg.extend_from_slice(&qclass_raw.to_be_bytes());
  for r in records {
    msg.extend_from_slice(r);
  }
  msg
}

/// The instance name every proposal fixture probes for.
pub(super) const PROBED_NAME: &str = "myprinter._ipp._tcp.local.";

/// Parse proposal bytes into the event a peer's probe delivers.
pub(super) fn probe_proposal<'a>(
  bytes: &'a [u8],
  src: core::net::SocketAddr,
  datagram: crate::event::DatagramId,
) -> crate::event::ProbeProposal<'a> {
  let reader = crate::wire::MessageReader::try_parse(bytes).expect("proposal parses");
  crate::event::ProbeProposal::new(src, reader, datagram)
}

/// The common fixture: a peer proposing SRV(`port`) plus the empty TXT that
/// `write_probe` always emits — the same shape this service proposes.
pub(super) fn srv_txt_proposal(port: u16) -> std::vec::Vec<u8> {
  proposal_bytes(
    "myprinter._ipp._tcp.local.",
    &[
      Rec::Txt(&[]),
      Rec::Srv {
        port,
        target: "host.local.",
      },
    ],
  )
}

/// A distinct RFC 6762 §8.2 proposal identity for a fixture: "these records
/// arrived in datagram N".
///
/// Fixtures that stage ONE peer probe pass one value for all of its records,
/// because §8.2's proposal is one query's whole Authority Section. Two values
/// mean two datagrams, which is what
/// `a_retransmitted_probe_is_not_a_longer_proposal` and
/// `two_proposals_from_one_source_are_compared_separately` turn on.
pub(super) fn dg(n: u64) -> crate::event::DatagramId {
  crate::event::DatagramId::new(n)
}

/// Drive a freshly-registered service until one probe has actually reached the
/// wire, and return the `now` at which it did.
///
/// RFC 6762 §8.1: "Apparently conflicting Multicast DNS responses received
/// *before* the first probe packet is sent MUST be silently ignored". So a test
/// that wants a conflicting RESPONSE to be ACTED on must first open that window
/// the way a driver does — transmit a probe and confirm its delivery.
///
/// Only responses need it. A `ConflictOrigin::TentativeProbe` is §8.2's input
/// and carries no such precondition, which is why the §8.2 tiebreak tests inject
/// one straight after `make_service` and do not call this.
pub(super) fn probe_once(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  start: FakeInstant,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut now = start;
  for _ in 0..10 {
    now = now.advance(300);
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
      return now;
    }
  }
  panic!(
    "no probe reached the wire within 10 ticks; state={:?}",
    svc.state()
  );
}

/// Assert RFC 6762 §8.2's DEFERRAL in full: the host that loses the
/// simultaneous-probe tiebreak KEEPS ITS NAME and probes for it again one second
/// later.
///
/// §8.2: "it defers to the winning host by waiting one second, and then begins
/// probing for this record again."
///
/// Every conjunct is load-bearing, and "the name did not change" is deliberately
/// not asserted on its own: a service that dropped the proposal on the floor and
/// carried on probing satisfies that just as well, and dropping a verdict is the
/// one failure a tiebreak fixture exists to catch. So the restart (`Init`,
/// `probe_count == 0`) and the one-second wait (`lifecycle_deadline`) are pinned
/// with it, plus the absence of any `ServiceUpdate::Renamed`.
///
/// `deferred_at` is the instant of the `handle_timeout` that SPENT the verdict:
/// §8.2's second is measured from the deferral, not from the proposal's arrival.
pub(super) fn assert_tiebreak_deferred(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  kept_name: &str,
  deferred_at: FakeInstant,
  what: &str,
) {
  assert_eq!(
    svc.name().as_str(),
    kept_name,
    "{what}: a §8.2 loss KEEPS the name — \"it defers to the winning host by \
     waiting one second, and then begins probing for this record again\""
  );
  assert_eq!(
    svc.state(),
    ServiceState::Init,
    "{what}: …and \"begins probing for this record again\" means the §8.1 \
     sequence restarts from the start"
  );
  assert_eq!(
    svc.probe_count, 0,
    "{what}: …with no probe of the restarted sequence credited yet"
  );
  assert_eq!(
    svc.lifecycle_deadline,
    Some(deferred_at.advance(1000)),
    "{what}: …after \"waiting one second\" exactly — \
     schedule::rfc::TIEBREAK_DEFER_WAIT"
  );
  assert!(
    !svc.tiebreak_lost,
    "{what}: and the verdict is spent by the deferral, leaving no latched loss \
     behind"
  );
  let mut updates = std::vec::Vec::new();
  while let Some(u) = svc.poll() {
    updates.push(u);
  }
  assert!(
    !updates.iter().any(ServiceUpdate::is_renamed),
    "{what}: a §8.2 loss queues NO ServiceUpdate::Renamed — only a §8.1 loss to \
     a host that already OWNS the name renames; got {updates:?}"
  );
}

impl GoodbyeOwnership {
  /// Test helper: simulate that the instance records (PTR/SRV/TXT) were
  /// confirmed-announced. The ownership model uses per-record flags rather than a
  /// single `instance` bool, so a "the original name was announced" precondition sets
  /// all three.
  /// Both halves, so a fixture that says "the original name was announced"
  /// means it multicast the name — which is what an announcement is.
  pub(super) fn mark_instance(&mut self) {
    for half in [&mut self.all, &mut self.multicast] {
      half.ptr = [true; 2];
      half.srv = [true; 2];
      half.txt = [true; 2];
    }
  }

  /// Test helper: simulate that `ip` was confirmed-emitted on both families.
  ///
  /// It goes through the ONE writer rather than pushing onto `a` directly: the
  /// address list and its family masks are index-for-index, so a raw push would
  /// leave an address no family claims — which projects to nothing, exactly as a
  /// never-emitted address should.
  pub(super) fn mark_host_a(&mut self, ip: core::net::Ipv4Addr) {
    self.record_host_emitted(
      &respond::EmittedRecords::new(
        false,
        false,
        false,
        std::vec![ip],
        std::vec::Vec::new(),
        false,
        false,
      ),
      [true; 2],
      SendClass::Multicast,
    );
  }
}

/// The IPv4 half of a per-family exposure pair.
///
/// The tests below deliver on both families unless they say otherwise, so the
/// halves agree and either one states the per-record fact under test. The tests
/// that are ABOUT a partial fan-out read both halves explicitly.
pub(super) fn v4_half(e: &[respond::EmittedRecords; 2]) -> &respond::EmittedRecords {
  crate::transmit::Family::V4.pick_ref(e)
}

/// Build a minimal raw A record in wire format and parse it via Ref::try_parse.
/// The resulting `Ref` lives for the lifetime of `buf`.
pub(super) fn make_a_record_ref(
  buf: &mut std::vec::Vec<u8>,
  name_str: &str,
  ttl: u32,
  addr: [u8; 4],
) {
  // Encode name labels.
  buf.clear();
  for label in name_str.trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root label

  // TYPE=A(1), CLASS=IN(1), TTL, RDLENGTH=4, RDATA
  buf.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());
  buf.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&addr);
}

/// Build a minimal raw SRV record in wire format for tiebreak tests.
///
/// The resulting `Ref` lives for the lifetime of `buf`.
/// `owner_str` is the FQDN that owns this SRV record (the instance name).
/// `target_str` is the SRV target hostname.
pub(super) fn make_srv_record_ref(
  buf: &mut std::vec::Vec<u8>,
  owner_str: &str,
  ttl: u32,
  priority: u16,
  weight: u16,
  port: u16,
  target_str: &str,
) {
  buf.clear();
  // Owner name (length-prefixed labels + root).
  for label in owner_str.trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root label

  // TYPE=SRV(33), CLASS=IN(1), TTL, then compute rdlength.
  buf.extend_from_slice(&33u16.to_be_bytes()); // TYPE SRV
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());

  // Build rdata: priority(2) + weight(2) + port(2) + target_name
  let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
  rdata.extend_from_slice(&priority.to_be_bytes());
  rdata.extend_from_slice(&weight.to_be_bytes());
  rdata.extend_from_slice(&port.to_be_bytes());
  for label in target_str.trim_end_matches('.').split('.') {
    rdata.push(label.len() as u8);
    rdata.extend_from_slice(label.as_bytes());
  }
  rdata.push(0u8); // root label

  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&rdata);
}

/// Build a minimal raw TXT record in wire format for tiebreak tests.
///
/// `owner_str` is the FQDN that owns the record. `segments` is the list of
/// raw TXT segments (each is a raw byte slice; an empty slice = empty TXT).
pub(super) fn make_txt_record_ref(
  buf: &mut std::vec::Vec<u8>,
  owner_str: &str,
  ttl: u32,
  segments: &[&[u8]],
) {
  buf.clear();
  // Owner name (length-prefixed labels + root).
  for label in owner_str.trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root label

  // TYPE=TXT(16), CLASS=IN(1), TTL, RDLENGTH, RDATA.
  buf.extend_from_slice(&16u16.to_be_bytes()); // TYPE TXT
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());

  let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
  for seg in segments {
    #[allow(clippy::cast_possible_truncation)]
    rdata.push(seg.len() as u8);
    rdata.extend_from_slice(seg);
  }

  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&rdata);
}

// ── kas_does_not_suppress_below_half_ttl ───────────────────────

/// Helper for KAS tests: inject a synthetic Question event so the
/// service has a pending `response_deadline`, which is the
/// pre-condition for accepting KAS hints.
pub(super) fn inject_question_to_set_response_deadline(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  now: FakeInstant,
) {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  let src: core::net::SocketAddr = "0.0.0.0:5353".parse().unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );
}

// ── kas_does_not_suppress_unsolicited_announcement ────────────

/// Helper: drive a service from Init all the way to Established.
///
/// Advances time by 500 ms per tick until the state reaches Established.
/// Drains poll_transmit after each deadline to avoid blocking the state
/// machine. Panics if Established is not reached within 20 ticks.
pub(super) fn drive_to_established(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    // Simulate the driver confirming a successful send so the
    // announce/host_advertised guards latch as they would in production.
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if svc.state() == ServiceState::Established {
      return now;
    }
  }
  panic!(
    "service did not reach Established within 20 ticks; state={:?}",
    svc.state()
  );
}

/// returns the destination of the Response transmit a service
/// emits for a PTR question with the given raw QCLASS from `src`.
pub(super) fn response_dst_for(
  qclass_raw: u16,
  src: core::net::SocketAddr,
) -> core::net::SocketAddr {
  use crate::{event::ServiceQuestion, wire::QuestionRef};
  let mut svc = make_service(120);
  let mut now = drive_to_established(&mut svc);
  let mut buf = std::vec![0u8; 4096];
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&qclass_raw.to_be_bytes());
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, src, 0)),
    now,
  );
  now = now.advance(200); // past the jitter window
  svc.tick_for_test(now).unwrap();
  match svc.poll_transmit(now, &mut buf).unwrap() {
    Some(t) => t.dst(),
    None => panic!("expected a response transmit"),
  }
}

/// [`meta_reply_fires_at`] with the reply polled on the same instant the
/// jittered deadline is fired, which is the ordinary driver shape.
pub(super) fn meta_reply_fires(with_ka: bool, ka_from_questioner: bool, ka_ttl: u32) -> bool {
  meta_reply_fires_at(with_ka, ka_from_questioner, ka_ttl, 200)
}

/// Drive to Established, deliver a §9 meta-query from a 5353 source, optionally
/// deliver a meta known-answer (PTR owned by the DNS-SD meta name, target =
/// our service type) with the given TTL and source, fire the jittered deadline
/// at 200 ms, then poll `poll_after_ms` after the meta-query arrived. Returns
/// whether a meta-PTR reply was emitted (the only thing `poll_transmit` can
/// produce in this window — so `false` means suppressed).
pub(super) fn meta_reply_fires_at(
  with_ka: bool,
  ka_from_questioner: bool,
  ka_ttl: u32,
  poll_after_ms: u64,
) -> bool {
  use crate::{
    event::{KnownAnswer, ServiceQuestion},
    wire::{QuestionRef, Ref},
  };

  let mut svc = make_service(120); // service_type _ipp._tcp.local., TTL 120 (half = 60)
  let now = drive_to_established(&mut svc);
  let qsrc: core::net::SocketAddr = "192.0.2.7:5353".parse().unwrap();

  // Meta-query for _services._dns-sd._udp.local.
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8);
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  let (qref, _) = QuestionRef::try_parse(&qbuf, 0).unwrap();
  svc.feed_for_test(
    ServiceEvent::Question(ServiceQuestion::new(qref, qsrc, 0)),
    now,
  );

  // Optional meta known-answer: PTR _services._dns-sd._udp.local. -> _ipp._tcp.local.
  let mut kbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  if with_ka {
    for label in "_services._dns-sd._udp.local."
      .trim_end_matches('.')
      .split('.')
    {
      kbuf.push(label.len() as u8);
      kbuf.extend_from_slice(label.as_bytes());
    }
    kbuf.push(0u8);
    kbuf.extend_from_slice(&12u16.to_be_bytes()); // TYPE PTR
    kbuf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    kbuf.extend_from_slice(&ka_ttl.to_be_bytes());
    let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
    for label in "_ipp._tcp.local.".trim_end_matches('.').split('.') {
      rdata.push(label.len() as u8);
      rdata.extend_from_slice(label.as_bytes());
    }
    rdata.push(0u8);
    kbuf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    kbuf.extend_from_slice(&rdata);
    let ka_src: core::net::SocketAddr = if ka_from_questioner {
      qsrc
    } else {
      "192.0.2.99:5353".parse().unwrap()
    };
    let (rref, _) = Ref::try_parse(&kbuf, 0).unwrap();
    svc.feed_for_test(
      ServiceEvent::KnownAnswer(KnownAnswer::new(ka_src, rref)),
      now,
    );
  }

  let t = now.advance(200); // past the 20–120 ms meta jitter window
  svc.tick_for_test(t).unwrap();
  // Only the clock handed to `poll_transmit` moves on from here — no further
  // event or timeout, which is what a Sans-I/O caller is allowed to do.
  let polled = now.advance(poll_after_ms);
  let mut buf = std::vec![0u8; 4096];
  svc.poll_transmit(polled, &mut buf).unwrap().is_some()
}

// ── probe-conflict (§8.2) + post-establishment-conflict (§9) edges ──────

/// An SRV record whose header parses but whose rdata target name is truncated,
/// so `rdata_view()` fails. Used to drive the malformed-rdata drop arms.
pub(super) fn make_bad_srv_record_ref(buf: &mut std::vec::Vec<u8>, owner_str: &str) {
  buf.clear();
  for label in owner_str.trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root
  buf.extend_from_slice(&33u16.to_be_bytes()); // TYPE SRV
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&120u32.to_be_bytes()); // TTL
  // rdata: priority(2) + weight(2) + port(2) + a truncated target (label length
  // 5 with no payload) so the SRV name parse overruns the rdata.
  let rdata = [0u8, 0, 0, 0, 0, 80, 5];
  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH = 7
  buf.extend_from_slice(&rdata);
}

// ── meta-response must count responses_tx ───────────────────────────

/// Helper: build a raw §9 meta-query question (for _services._dns-sd._udp.local.)
/// and return the encoded bytes.  The caller parses it via `QuestionRef::try_parse`.
#[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
pub(super) fn build_meta_question_bytes() -> std::vec::Vec<u8> {
  let mut qbuf: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in "_services._dns-sd._udp.local."
    .trim_end_matches('.')
    .split('.')
  {
    qbuf.push(label.len() as u8);
    qbuf.extend_from_slice(label.as_bytes());
  }
  qbuf.push(0u8); // root label
  qbuf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
  qbuf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  qbuf
}

// NOTE: the old `withdrawal_snapshot_of_pending_rename_goodbye_captures_old_name_in_rename_field`
// asserted the deleted `WithdrawalSnapshot.rename` field. Post-Commit-2 the old
// name is handed off as its own detached item, so `withdrawal_snapshot` captures
// only the CURRENT name — covered by `withdrawal_snapshot_after_rename_captures_only_current`
// (snapshot side) and `conflict_rename_hands_off_old_announced_name` (handoff side).

// ── TransmitDelivery: the invariant pair ───────────────────────────────
//
// Goodbye ownership latches iff `any_delivered()`; lifecycle phase advances iff
// `all_delivered()`. Under a one-bit confirm those two answers were forced to be
// the same, and every shipped driver resolved the collision wrongly in one
// direction or the other.

/// Drive a service from Init to `Announcing(0)` with every probe fully
/// delivered, leaving no unconfirmed commit token. Returns the current instant.
pub(super) fn drive_to_announcing_zero(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  for _ in 0..20 {
    now = now.advance(500);
    svc.tick_for_test(now).unwrap();
    while let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, TransmitDelivery::ALL);
    }
    if matches!(svc.state(), ServiceState::Announcing(0)) {
      return now;
    }
  }
  panic!(
    "service did not reach Announcing(0) within 20 ticks; state={:?}",
    svc.state()
  );
}

/// Fire the announce deadline and encode one announcement, leaving its commit
/// token unresolved. Returns the instant the datagram was produced at.
pub(super) fn emit_announcement(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  now: FakeInstant,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let due = svc
    .poll_timeout()
    .expect("an announcing service always has a lifecycle deadline");
  let at = if due > now { due } else { now };
  svc.tick_for_test(at).unwrap();
  svc
    .poll_transmit(at, &mut buf)
    .unwrap()
    .expect("the fired announce deadline must produce a datagram");
  assert!(
    matches!(svc.awaiting_confirm, Some(AwaitingConfirm::Announcement(_))),
    "expected an Announcement commit token, got {:?}",
    svc.awaiting_confirm
  );
  at
}

/// Build the wire bytes of a single question (`qname`, `qtype`, CLASS IN).
pub(super) fn question_bytes(qname: &str, qtype: u16) -> std::vec::Vec<u8> {
  let mut q: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in qname.trim_end_matches('.').split('.') {
    q.push(label.len() as u8);
    q.extend_from_slice(label.as_bytes());
  }
  q.push(0u8);
  q.extend_from_slice(&qtype.to_be_bytes());
  q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
  q
}

// ── The core's patience bound ───────────────────────────────────────────────

/// Fire the probe deadline and encode one probe, leaving its commit token
/// unresolved. Returns the instant the datagram was produced at.
pub(super) fn emit_probe(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  now: FakeInstant,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let due = svc
    .poll_timeout()
    .expect("a probing service always has a lifecycle deadline");
  let at = if due > now { due } else { now };
  svc.tick_for_test(at).unwrap();
  svc
    .poll_transmit(at, &mut buf)
    .unwrap()
    .expect("the fired probe deadline must produce a datagram");
  assert!(
    matches!(svc.awaiting_confirm, Some(AwaitingConfirm::Probe)),
    "expected a Probe commit token, got {:?}",
    svc.awaiting_confirm
  );
  at
}

/// Drive an Init service to `Probing(0)` with nothing yet confirmed.
pub(super) fn drive_to_probing_zero(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
) -> FakeInstant {
  let mut now = FakeInstant::zero();
  for _ in 0..8 {
    now = now.advance(300);
    svc.tick_for_test(now).unwrap();
    if matches!(svc.state(), ServiceState::Probing(0)) {
      return now;
    }
  }
  panic!("service did not reach Probing(0); state={:?}", svc.state());
}

// ── the commit token across a lifecycle regression ────────────────────

/// Build a service exempted from the debug-build contract assertions.
///
/// A live commit token can only still be live when `handle_event` /
/// `handle_timeout` run if the caller broke the confirm-before-anything contract
/// documented on `Service::poll_transmit`, and `assert_no_live_commit_token`
/// exists to catch exactly that. The `Stale` rewrite is the RELEASE-mode
/// backstop for the same violation, so pinning its behaviour means reproducing
/// the violation the assertions forbid.
pub(super) fn make_non_compliant_service(
  ttl_secs: u32,
) -> Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> {
  let mut svc = make_service(ttl_secs);
  svc.disable_contract_assertions();
  svc
}

/// Deliver a conflicting SRV whose rdata differs from ours (port 9999 vs our
/// 631) — a genuine §9 conflict when established, and a tiebreak we LOSE when
/// probing, since the peer's sorted list compares greater than ours.
///
/// `origin` is explicit rather than defaulted because the two rules take
/// different inputs, do different things, and the caller is what knows which one
/// it is staging:
///
/// * `TentativeProbe` — a peer's §8.2 proposal. Losing it DEFERS: the name is
///   kept and probed for again one second later ("it defers to the winning host
///   by waiting one second, and then begins probing for this record again").
/// * `AuthoritativeResponse` — one record of a RESPONSE. §9 acts only on this,
///   and inside §8.1's probing window it is the deferral that RENAMES ("the
///   probing host MUST defer to the existing host, and SHOULD choose new
///   names"). It is acted on only once a probe of the current sequence has
///   reached the wire, so callers staging a rename open that window first.
pub(super) fn deliver_losing_srv_conflict(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  now: FakeInstant,
  origin: ConflictOrigin,
) {
  let peer: core::net::SocketAddr = "192.168.1.200:5353".parse().unwrap();
  // The origin is carried by the EVENT now: §8.2's input is a peer's whole
  // Authority Section, §8.1's and §9's is one record of a RESPONSE.
  match origin {
    ConflictOrigin::TentativeProbe => {
      let bytes = proposal_bytes(
        svc.name().as_str(),
        &[Rec::Srv {
          port: 9999,
          target: "host.local.",
        }],
      );
      svc.feed_for_test(
        ServiceEvent::ProbeProposal(probe_proposal(&bytes, peer, dg(1))),
        now,
      );
    }
    ConflictOrigin::AuthoritativeResponse => {
      let mut sbuf: std::vec::Vec<u8> = std::vec::Vec::new();
      make_srv_record_ref(
        &mut sbuf,
        svc.name().as_str(),
        120,
        0,
        0,
        9999,
        "host.local.",
      );
      let (srec, _) = Ref::try_parse(&sbuf, 0).unwrap();
      svc.feed_for_test(
        ServiceEvent::ProbeConflict(ProbeConflict::new(
          peer,
          srec,
          dg(1),
          ConflictHistory::Unmatched,
          ConflictRole::Instance,
        )),
        now,
      );
    }
  }
}

// ── per-family delivery: the amendments to the stalest rule ───────────

/// Drive a service to `Established` with every confirm reporting `delivery`,
/// returning the instant it arrived. Unlike [`drive_to_established`] this lets a
/// test choose the per-family shape of the whole startup.
pub(super) fn drive_to_established_with(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  delivery: TransmitDelivery,
) -> FakeInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  for _ in 0..40 {
    now = match svc.poll_timeout() {
      Some(due) if due > now => due,
      _ => now.advance(250),
    };
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      svc.note_delivery(now, delivery);
    }
    if svc.state() == ServiceState::Established {
      return now;
    }
  }
  panic!(
    "service did not reach Established within 40 ticks; state={:?}",
    svc.state()
  );
}

// ── the write-off is charged once ─────────────────────────────────────

/// Drive a fresh service from `Init` to `Established` with every confirm
/// reporting `delivery`. Returns the instant it arrived, how many datagrams the
/// startup took, and how many of those were §8.3 announcements.
///
/// Time only ever moves to a deadline the core itself armed, so the instant is the
/// schedule's own latency rather than an artefact of the tick size.
pub(super) fn establish_under(delivery: TransmitDelivery) -> (FakeInstant, usize, usize) {
  let mut svc = make_service(120);
  let mut buf = std::vec![0u8; 4096];
  let mut now = FakeInstant::zero();
  let mut rounds = 0usize;
  let mut announcements = 0usize;
  for _ in 0..64 {
    if let Some(due) = svc.poll_timeout()
      && due > now
    {
      now = due;
    }
    svc.tick_for_test(now).unwrap();
    if let Ok(Some(_)) = svc.poll_transmit(now, &mut buf) {
      rounds = rounds.saturating_add(1);
      if matches!(svc.awaiting_confirm, Some(AwaitingConfirm::Announcement(_))) {
        announcements = announcements.saturating_add(1);
      }
      svc.note_delivery(now, delivery);
    }
    if svc.state() == ServiceState::Established {
      return (now, rounds, announcements);
    }
  }
  panic!(
    "service did not reach Established within 64 rounds; state={:?}",
    svc.state()
  );
}

/// The instant the second §8.1 probe is due, given the first one's anchor. The
/// interval is spent from the anchor with no jitter at index 1, so the deadline
/// is exact.
pub(super) fn probe_deadline_probe_1(anchor: FakeInstant) -> FakeInstant {
  anchor
    .checked_add_duration(crate::service::schedule::rfc::PROBE_INTERVAL)
    .unwrap()
}

/// Arm and draw the FIRST §8.1 probe, returning the instant it was drawn at.
///
/// A freshly built service sits in `Init` until its §8.1 random 0-250 ms initial
/// delay elapses, so the probe has to be waited for rather than polled straight
/// out.
pub(super) fn draw_first_probe(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  buf: &mut std::vec::Vec<u8>,
) -> FakeInstant {
  let mut now = FakeInstant::zero();
  for _ in 0..8 {
    now = now.advance(100);
    svc.tick_for_test(now).unwrap();
    if svc.poll_transmit(now, buf).unwrap().is_some() {
      return now;
    }
  }
  panic!("no probe was drawn within the §8.1 initial delay");
}

// ── R10: the §8.2 proposal is scoped by what the query ASKS ────────────

/// Byte offset at which the first authority record of
/// [`raw_proposal_bytes_asking`] begins: the 12-byte header, then the question's
/// uncompressed name, QTYPE and QCLASS.
///
/// Fixtures that hand-build a COMPRESSION POINTER need it — a pointer is an
/// absolute offset into the datagram, so a record that points at itself can only
/// be written once its own position is known.
pub(super) fn first_record_offset(qname: &str) -> usize {
  let mut n = 12usize;
  for label in qname.trim_end_matches('.').split('.') {
    n += 1 + label.len();
  }
  n + 1 + 4
}

/// A record whose OWNER NAME is a compression pointer to `at_offset` — the
/// record's own position, so following it loops forever.
///
/// `Ref` parsing accepts a pointer without resolving it, so this record parses
/// and only fails when its labels are walked. That is precisely the shape that
/// used to read as "some other name" and get skipped.
pub(super) fn make_cyclic_owner_record(
  buf: &mut std::vec::Vec<u8>,
  at_offset: usize,
  rtype: u16,
  ttl: u32,
  rdata: &[u8],
) {
  buf.clear();
  #[allow(clippy::cast_possible_truncation)]
  {
    buf.push(0xC0 | ((at_offset >> 8) as u8));
    buf.push(at_offset as u8);
  }
  buf.extend_from_slice(&rtype.to_be_bytes());
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());
  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
  buf.extend_from_slice(rdata);
}

/// An NSEC at `PROBED_NAME` whose `next_name` is a compression pointer to
/// `rdata_offset` — the pointer's own position inside the rdata, so it cycles.
pub(super) fn make_cyclic_nsec_record(buf: &mut std::vec::Vec<u8>, ttl: u32, rdata_offset: usize) {
  buf.clear();
  for label in PROBED_NAME.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8);
  buf.extend_from_slice(&47u16.to_be_bytes()); // TYPE NSEC
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());
  // rdata = cyclic next_name (2 bytes) + a window-0 bitmap asserting SRV.
  let rdata: [u8; 7] = [
    #[allow(clippy::cast_possible_truncation)]
    {
      0xC0 | ((rdata_offset >> 8) as u8)
    },
    #[allow(clippy::cast_possible_truncation)]
    {
      rdata_offset as u8
    },
    0,
    5,
    0,
    0,
    0x40,
  ];
  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
  buf.extend_from_slice(&rdata);
}

/// The peer list every abandonment fixture below starts from: a proposal that
/// BEATS ours outright (SRV port 9999 against our 631, and the same empty TXT),
/// so "we did not lose" can only be the abandonment under test and never a
/// proposal that was harmless anyway.
pub(super) fn winning_pair() -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
  let mut txt = std::vec::Vec::new();
  make_txt_record_ref(&mut txt, PROBED_NAME, 120, &[&[]]);
  let mut srv = std::vec::Vec::new();
  make_srv_record_ref(&mut srv, PROBED_NAME, 120, 0, 0, 9999, "host.local.");
  (txt, srv)
}

/// Build a raw CNAME record in wire format, for the fixture below.
///
/// [`crate::wire::MessageBuilder`] has no CNAME writer — this crate never
/// publishes one — so a fixture about a PEER's CNAME writes the bytes itself.
pub(super) fn make_cname_record_ref(
  buf: &mut std::vec::Vec<u8>,
  owner_str: &str,
  ttl: u32,
  target_str: &str,
) {
  buf.clear();
  for label in owner_str.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root label

  buf.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());

  let mut rdata: std::vec::Vec<u8> = std::vec::Vec::new();
  for label in target_str.trim_end_matches('.').split('.') {
    #[allow(clippy::cast_possible_truncation)]
    rdata.push(label.len() as u8);
    rdata.extend_from_slice(label.as_bytes());
  }
  rdata.push(0u8); // root label

  #[allow(clippy::cast_possible_truncation)]
  buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&rdata);
}

// ── §9's conflict is per RRTYPE: an unowned type is not our RRset ────────────

/// Build a minimal raw AAAA record in wire format. The `Ref` lives as long as
/// `buf`. Counterpart of [`make_a_record_ref`].
pub(super) fn make_aaaa_record_ref(
  buf: &mut std::vec::Vec<u8>,
  name_str: &str,
  ttl: u32,
  addr: [u8; 16],
) {
  buf.clear();
  for label in name_str.trim_end_matches('.').split('.') {
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
  }
  buf.push(0u8); // root label
  buf.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
  buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
  buf.extend_from_slice(&ttl.to_be_bytes());
  buf.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
  buf.extend_from_slice(&addr);
}

pub(super) fn make_service_with(
  a: &[core::net::Ipv4Addr],
  aaaa: &[core::net::Ipv6Addr],
) -> Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> {
  let mut r = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("myprinter._ipp._tcp.local.").unwrap(),
    Name::try_from_str("host.local.").unwrap(),
    631,
    120,
  );
  for addr in a {
    r.add_a(*addr);
  }
  for addr in aaaa {
    r.add_aaaa(*addr);
  }
  Service::for_test(
    ServiceHandle::from_raw(0),
    r,
    FakeInstant::zero(),
    [0u8; 32],
    true,
    true,
  )
}

// RFC 6762 §8.1's fifteen-conflicts-in-ten-seconds flood limit is the
// ENDPOINT's, not one record set's: its history aggregates across every record
// set an endpoint routes for, outlives any one `Service`, and floors a fresh
// registration's first probe. Its tests live with it, in `endpoint::tests` —
// driving one `Service` in isolation cannot state the rule, because the
// quantity it bounds is not visible from here.

// ── §7.1 owner binding where the instance name IS the host name ──

/// A service whose INSTANCE name IS its HOST name, with one A address — a
/// supported configuration, and the one in which the two halves of §7.1
/// suppression used to classify the same record differently.
pub(super) fn make_same_name_service(
  ttl_secs: u32,
) -> Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>> {
  let name = Name::try_from_str(PROBED_NAME).unwrap();
  let mut records = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    name.clone(),
    name,
    631,
    ttl_secs,
  );
  records.add_a(core::net::Ipv4Addr::new(192, 168, 1, 10));
  Service::for_test(
    ServiceHandle::from_raw(0),
    records,
    FakeInstant::zero(),
    [0u8; 32],
    true,
    true,
  )
}

/// Drive `svc` to Established, open a response cycle, feed it an A known-answer
/// owned by `ka_owner` carrying `addr`, and report whether our A record survived
/// into the §7.1-filtered response.
pub(super) fn a_record_survives_known_answer(
  svc: &mut Service<FakeInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>,
  ka_owner: &str,
  addr: [u8; 4],
) -> bool {
  use crate::wire::{MessageReader, ResourceType};

  let now = drive_to_established(svc);
  inject_question_to_set_response_deadline(svc, now);
  let mut a_buf: std::vec::Vec<u8> = std::vec::Vec::new();
  // TTL 120 == our TTL, comfortably over the §7.1 half-TTL threshold.
  make_a_record_ref(&mut a_buf, ka_owner, 120, addr);
  let (a_ref, _) = Ref::try_parse(&a_buf, 0).unwrap();
  let ka = KnownAnswer::new("0.0.0.0:5353".parse().unwrap(), a_ref);
  svc.feed_for_test(ServiceEvent::KnownAnswer(ka), now);

  let now2 = now.advance(200);
  svc.tick_for_test(now2).unwrap();
  let mut out = std::vec![0u8; 4096];
  let transmit = svc
    .poll_transmit(now2, &mut out)
    .unwrap()
    .expect("a response must be emitted");
  let reader = MessageReader::try_parse(&out[..transmit.size()]).unwrap();
  reader.answers().any(|rec| rec.rtype() == ResourceType::A)
}

// ── a startup sequence a bounded clock cannot schedule is PARKED, not idle ──
//
// RFC 6762 §8.1's flood limit is the ENDPOINT's and its counting rule is pinned
// there. What is pinned HERE is the other half: what one `Service` does when the
// verdict is in force and its clock cannot express the five seconds §8.1
// mandates. Arming nothing is the required answer — every instant such a clock
// can name is sooner than the wait — so being stuck is what compliance looks
// like, and the whole of what is left is to say so.

/// A latched §8.1 history, built directly.
///
/// Fifteen conflicts at one instant, each in its own datagram, which is what the
/// dedupe key counts. Built by hand because a `Service` driven in isolation has
/// no route table to receive them through, and the verdict is all this test
/// needs from the ring.
pub(super) fn latched_flood(at: FakeInstant, owner: &Name) -> ConflictFlood<FakeInstant> {
  let mut flood = ConflictFlood::new();
  for i in 0..CONFLICT_BURST_LEN as u64 {
    assert!(
      flood.accept(at, crate::event::DatagramId::new(i), owner),
      "each datagram is its own conflict about this owner"
    );
  }
  assert!(
    flood.in_force(at),
    "premise: fifteen conflicts inside one window latch the limit"
  );
  flood
}
