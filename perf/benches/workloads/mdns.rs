//! Initial `mdns-proto` workloads (`M1`..`M4`) establishing the Phase A
//! baseline before Phase B (`dns-proto` migration) and Phase C (`Cache` index
//! and scratch reuse).

use std::{
  hint::black_box,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  time::Duration,
};

use bytes::Bytes;
use mdns_proto::{
  Cache, CollectedAnswer, FamilyAttempt, Instant, Name, Query,
  cache::CacheEntry,
  config::{EndpointConfig, QuerySpec, ServiceSpec},
  endpoint::{Endpoint, EndpointEventEntry, Provenance, Received, ServiceRoute},
  event::{QueryUpdate, ServiceUpdate},
  records::ServiceRecords,
  transmit::Transmit,
  wire::{
    DEFAULT_COMPRESSION_TABLE, Flags, Header, MessageBuilder, MessageReader, NameRef, Rdata,
    ResourceClass, ResourceType,
  },
};
use rand::{SeedableRng, rngs::StdRng};
use slab::Slab;

use super::Region;

/// Real Apple Bonjour DNS-SD announcement carrying PTR, enumeration PTR, SRV,
/// TXT, A, and two NSEC records with compression pointers and cache-flush bits.
const BONJOUR_ANNOUNCE: &[u8] = include_bytes!("../../fixtures/bonjour_dnssd_announcement.bin");

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct PerfInstant(u128);

impl Instant for PerfInstant {
  fn checked_add_duration(self, dur: Duration) -> Option<Self> {
    self.0.checked_add(dur.as_nanos()).map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    let nanos = self.0.checked_sub(earlier.0)?;
    let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
    let subsec = (nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, subsec))
  }
}

type PerfQuery = Query<PerfInstant, Slab<CollectedAnswer>, Slab<QueryUpdate>>;

type PerfEndpoint = Endpoint<
  PerfInstant,
  StdRng,
  Slab<CacheEntry<PerfInstant>>,
  Slab<ServiceRoute<PerfInstant, Slab<Transmit>, Slab<ServiceUpdate>>>,
  Slab<PerfQuery>,
  Slab<EndpointEventEntry>,
  Slab<CollectedAnswer>,
  Slab<QueryUpdate>,
  Slab<Transmit>,
  Slab<ServiceUpdate>,
>;

fn walk_name(name: &NameRef<'_>) -> usize {
  let mut bytes = 0usize;
  for label in name.labels() {
    let lbl = label.expect("fixture label parses");
    bytes = bytes.saturating_add(lbl.len());
  }
  bytes
}

fn parse_one(packet: &[u8]) -> usize {
  let reader = MessageReader::try_parse(packet).expect("fixture message parses");
  let mut acc = usize::from(reader.header().answer_count());
  for q in reader.questions() {
    acc = acc.saturating_add(walk_name(&q.qname()));
  }
  for rec in reader
    .answers()
    .chain(reader.authority())
    .chain(reader.additional())
  {
    acc = acc.saturating_add(walk_name(&rec.name()));
    match rec.rdata_view().expect("rdata decodes") {
      Rdata::Ptr(p) => acc = acc.saturating_add(walk_name(&p.target())),
      Rdata::Cname(c) => acc = acc.saturating_add(walk_name(&c.target())),
      Rdata::Srv(s) => {
        acc = acc
          .saturating_add(usize::from(s.port()))
          .saturating_add(walk_name(&s.target()));
      }
      Rdata::Txt(t) => {
        for seg in t.segments() {
          acc = acc.saturating_add(seg.len());
        }
      }
      Rdata::Nsec(n) => {
        acc = acc
          .saturating_add(walk_name(&n.next_domain()))
          .saturating_add(n.type_bitmap().as_bytes().len());
      }
      Rdata::A(a) => acc = acc.saturating_add(usize::from(a.addr().octets()[0])),
      Rdata::Aaaa(a) => acc = acc.saturating_add(usize::from(a.addr().octets()[0])),
      Rdata::Other(raw) => acc = acc.saturating_add(raw.len()),
      _ => {}
    }
  }
  acc
}

/// M1: zero-copy wire parse of `n` full DNS-SD responses (all 4 sections,
/// RDATA decode, label walks, and TXT segment walks).
pub fn parse_response(n: usize, region: &mut Region<'_>) {
  // Verify once outside the measured region so a broken fixture never looks fast.
  let single = parse_one(BONJOUR_ANNOUNCE);
  assert!(single > 0);

  region(&mut || {
    let mut sum = 0usize;
    for _ in 0..n {
      sum = sum.wrapping_add(parse_one(black_box(BONJOUR_ANNOUNCE)));
    }
    black_box(sum);
  });
}

fn encode_one(out: &mut [u8]) -> usize {
  let hdr = Header::new().with_flags(Flags::new().with_response(true).with_authoritative(true));
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(out, hdr).expect("builder fits");
  b.push_ptr_answer_str(
    "_services._dns-sd._udp.local.",
    4500,
    "_hickgold._tcp.local.",
  )
  .expect("enum ptr");
  b.push_ptr_answer_str(
    "_hickgold._tcp.local.",
    4500,
    "goldeninst._hickgold._tcp.local.",
  )
  .expect("inst ptr");
  b.push_srv_answer_str(
    "goldeninst._hickgold._tcp.local.",
    120,
    0,
    0,
    8080,
    "goldenhost.local.",
    true,
  )
  .expect("srv");
  b.push_txt_answer_str(
    "goldeninst._hickgold._tcp.local.",
    4500,
    [b"txtvers=1".as_slice(), b"path=/golden".as_slice()],
    true,
  )
  .expect("txt");
  b.push_a_answer_str("goldenhost.local.", 120, Ipv4Addr::new(192, 0, 2, 1), true)
    .expect("a");
  b.push_aaaa_answer_str(
    "goldenhost.local.",
    120,
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    true,
  )
  .expect("aaaa");
  b.push_nsec_additional_str(
    "goldeninst._hickgold._tcp.local.",
    120,
    &[ResourceType::Txt, ResourceType::Srv],
    true,
  )
  .expect("nsec inst");
  b.push_nsec_additional_str(
    "goldenhost.local.",
    120,
    &[ResourceType::A, ResourceType::Aaaa],
    true,
  )
  .expect("nsec host");
  b.finish().expect("finish")
}

/// M2: bare bounded-buffer encode of `n` full DNS-SD response bundles with
/// compression pointers and NSEC records.
pub fn encode_bundle(n: usize, region: &mut Region<'_>) {
  let mut scratch = [0u8; 1500];
  let written = encode_one(&mut scratch);
  assert!(MessageReader::try_parse(&scratch[..written]).is_ok());

  region(&mut || {
    let mut sum = 0usize;
    for _ in 0..n {
      sum = sum.wrapping_add(encode_one(black_box(&mut scratch[..])));
    }
    black_box(sum);
  });
}

/// M3: `Cache::try_insert` + `next_expiration` + `sweep_expired` at `lo = 128`,
/// `hi = 256` entries.
pub fn cache_churn(n: usize, region: &mut Region<'_>) {
  // Pre-build inline `Name`s (`<= 23` bytes -> zero heap alloc on clone) and
  // static `Bytes` payloads outside the measured window.
  let names: Vec<Name> = (0..n)
    .map(|i| Name::try_from_str(&format!("h{i:04}.local.")).expect("valid host name"))
    .collect();
  let rdata = Bytes::from_static(&[192, 0, 2, 1]);
  let mut cache: Cache<PerfInstant, Slab<CacheEntry<PerfInstant>>> = Cache::with_max_entries(n);
  let t0 = PerfInstant(1_000_000_000);
  let t_half = PerfInstant(61_000_000_000);
  let t_all = PerfInstant(181_000_000_000);
  let short_ttl = Duration::from_secs(30);
  let long_ttl = Duration::from_secs(120);

  // Warm up once outside the measured region so the Slab's backing capacity is
  // settled and repeated runs measure algorithmic churn rather than first-growth.
  for (i, name) in names.iter().enumerate() {
    let ttl = if i & 1 == 0 { short_ttl } else { long_ttl };
    let _ = cache
      .try_insert(
        name.clone(),
        ResourceType::A,
        ResourceClass::In,
        rdata.clone(),
        ttl,
        t0,
        false,
      )
      .expect("insert");
  }
  assert_eq!(cache.len(), n);
  let swept1 = cache.sweep_expired(t_half);
  let swept2 = cache.sweep_expired(t_all);
  assert_eq!(swept1 + swept2, n);
  assert!(cache.is_empty());

  region(&mut || {
    for (i, name) in names.iter().enumerate() {
      let ttl = if i & 1 == 0 { short_ttl } else { long_ttl };
      let _ = cache
        .try_insert(
          name.clone(),
          ResourceType::A,
          ResourceClass::In,
          rdata.clone(),
          ttl,
          t0,
          false,
        )
        .expect("insert");
    }
    let next = cache.next_expiration();
    let s1 = cache.sweep_expired(t_half);
    let s2 = cache.sweep_expired(t_all);
    black_box((next, s1, s2));
  });
}

/// M4: `Endpoint::handle` response burst (`n` inbound DNS-SD announcements)
/// with an established local service and active browse query.
pub fn endpoint_handle(n: usize, region: &mut Region<'_>) {
  let rng = StdRng::from_seed([0x42u8; 32]);
  let mut ep = PerfEndpoint::try_new(EndpointConfig::new(), rng);
  let mut now = PerfInstant(1_000_000_000);

  let stype = Name::try_from_str("_ipp._tcp.local.").expect("stype");
  let inst = Name::try_from_str("PerfPrinter._ipp._tcp.local.").expect("inst");
  let host = Name::try_from_str("perfhost.local.").expect("host");
  let mut recs = ServiceRecords::new(stype, inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 0, 2, 10));
  let sh = ep
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("register service");

  let mut tx_buf = [0u8; 1500];
  for _ in 0..8 {
    now = PerfInstant(now.0 + 300_000_000);
    let _ = ep.handle_service_timeout(sh, now);
    while ep
      .poll_service_transmit(sh, now, &mut tx_buf)
      .ok()
      .flatten()
      .is_some()
    {
      let _ = ep.note_service_transmit_outcome(
        sh,
        now,
        FamilyAttempt::Accepted { at: now },
        FamilyAttempt::Accepted { at: now },
      );
    }
  }

  let qname = Name::try_from_str("_hickgold._tcp.local.").expect("qname");
  let qh = ep
    .try_start_query(QuerySpec::new(qname, ResourceType::Ptr), now)
    .expect("start query");
  // Drain and confirm the initial query transmit so `handle` obeys the
  // confirm-before-handle contract.
  while ep
    .poll_query_transmit(qh, || now, &mut tx_buf)
    .ok()
    .flatten()
    .is_some()
  {
    let _ = ep.note_query_transmit_outcome(
      qh,
      now,
      FamilyAttempt::Accepted { at: now },
      FamilyAttempt::Accepted { at: now },
    );
  }

  let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 50), 5353));
  let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

  // Warm up once outside the measured region so steady-state cache + query
  // updates are populated before timing / counting.
  let warm_events = ep
    .handle(
      now,
      Received::new(src, BONJOUR_ANNOUNCE, Provenance::Unknown).with_local_ip(local_ip),
    )
    .expect("warm handle")
    .count();
  assert!(warm_events > 0);
  while ep.poll_query(qh).is_some() {}
  while ep.poll_service(sh).is_some() {}

  region(&mut || {
    let mut routed = 0usize;
    for _ in 0..n {
      if let Ok(events) = ep.handle(
        now,
        Received::new(src, black_box(BONJOUR_ANNOUNCE), Provenance::Unknown)
          .with_local_ip(local_ip),
      ) {
        for ev in events {
          let _ = black_box(ev);
          routed = routed.saturating_add(1);
        }
      }
      while ep.poll_query(qh).is_some() {}
      while ep.poll_service(sh).is_some() {}
    }
    black_box(routed);
  });
}
