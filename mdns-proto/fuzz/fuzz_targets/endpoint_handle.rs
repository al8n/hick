#![no_main]
use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};

use libfuzzer_sys::fuzz_target;
use mdns_proto::{
  CollectedAnswer, FamilyAttempt, Instant, Name, Query,
  cache::CacheEntry,
  config::{EndpointConfig, QuerySpec, ServiceSpec},
  endpoint::{Endpoint, EndpointEventEntry, Provenance, Received, ServiceRoute},
  event::{QueryUpdate, ServiceUpdate},
  records::ServiceRecords,
  slab::Slab,
  transmit::Transmit,
  wire::ResourceType,
};
use rand::{SeedableRng, rngs::StdRng};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct FakeInstant(u128);

impl Instant for FakeInstant {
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

type FuzzQuery = Query<FakeInstant, Slab<CollectedAnswer>, Slab<QueryUpdate>>;

type FuzzEndpoint = Endpoint<
  FakeInstant,
  StdRng,
  Slab<CacheEntry<FakeInstant>>,
  Slab<ServiceRoute<FakeInstant, Slab<Transmit>, Slab<ServiceUpdate>>>,
  Slab<FuzzQuery>,
  Slab<EndpointEventEntry>,
  Slab<CollectedAnswer>,
  Slab<QueryUpdate>,
  Slab<Transmit>,
  Slab<ServiceUpdate>,
>;

fuzz_target!(|data: &[u8]| {
  if data.is_empty() {
    return;
  }
  let mode = data[0];
  let payload = &data[1..];

  let rng = StdRng::from_seed([0x5Au8; 32]);
  let mut ep = FuzzEndpoint::try_new(EndpointConfig::new(), rng);
  let mut now = FakeInstant(1_000_000_000);

  let stype = Name::try_from_str("_ipp._tcp.local.").expect("valid service type");
  let inst = Name::try_from_str("FuzzPrinter._ipp._tcp.local.").expect("valid instance");
  let host = Name::try_from_str("fuzzhost.local.").expect("valid host");
  let mut recs = ServiceRecords::new(stype.clone(), inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 0, 2, 10));
  let sh = ep
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("register service");
  let qh = ep
    .try_start_query(QuerySpec::new(stype, ResourceType::Ptr), now)
    .expect("start query");

  let mut tx_buf = [0u8; 1500];

  // Optionally advance the service past probing into announcing/established so
  // both probe-conflict and response-generation paths are fuzzed.
  if mode & 1 != 0 {
    for _ in 0..8 {
      now = FakeInstant(now.0 + 300_000_000);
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
  } else {
    now = FakeInstant(now.0 + 300_000_000);
    let _ = ep.handle_service_timeout(sh, now);
  }

  let provenance = if mode & 2 != 0 {
    Provenance::OwnEcho
  } else {
    Provenance::Unknown
  };
  let src_port = if mode & 4 != 0 { 49_152 } else { 5353 };
  let src = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 50), src_port));
  let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

  let packets: [&[u8]; 2] = if mode & 8 != 0 && payload.len() >= 2 {
    let mid = payload.len() / 2;
    [&payload[..mid], &payload[mid..]]
  } else {
    [payload, &[]]
  };

  for (idx, pkt) in packets.iter().enumerate() {
    if idx == 1 && pkt.is_empty() {
      continue;
    }
    now = FakeInstant(now.0 + 10_000_000);
    if let Ok(events) = ep.handle(
      now,
      Received::new(src, pkt, provenance).with_local_ip(local_ip),
    ) {
      for ev in events {
        let _ = ev;
      }
    }

    let _ = ep.poll_transmit(now, &mut tx_buf);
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
    while ep.poll_service(sh).is_some() {}
    while ep.poll_query(qh).is_some() {}
  }

  now = FakeInstant(now.0 + 500_000_000);
  let _ = ep.handle_timeout(now);
  let _ = ep.handle_service_timeout(sh, now);
  let _ = ep.handle_query_timeout(qh, now);
  let _ = ep.poll_transmit(now, &mut tx_buf);
});
