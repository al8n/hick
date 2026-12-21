use super::*;
pub(super) use crate::{SlabPools, records::ServiceRecords, transmit::TransmitDelivery};
pub(super) use std::time::Instant as StdInstant;

mod cache;
mod conflict;
mod owner_role;
mod query;
mod relinquished;
mod routing;
mod withdrawal;

pub(super) type TestSvcRoute = ServiceRoute<StdInstant, slab::Slab<Transmit>, slab::Slab<ServiceUpdate>>;

pub(super) type TestQuery = Query<StdInstant, slab::Slab<CollectedAnswer>, slab::Slab<QueryUpdate>>;

pub(super) type CustomEndp<I> = Endpoint<I, rand::rngs::StdRng, SlabPools>;

pub(super) type TestEndp = CustomEndp<StdInstant>;


pub(super) fn build_endpoint() -> TestEndp {
  use rand::SeedableRng;
  let rng = rand::rngs::StdRng::from_seed([99u8; 32]);
  TestEndp::try_new(EndpointConfig::new(), rng)
}


/// The lifecycle state of a registered service, through the endpoint's
/// read-only view.
pub(super) fn svc_state(e: &TestEndp, h: ServiceHandle) -> crate::ServiceState {
  e.service(h).expect("service must be registered").state()
}


/// Test-only mirror of everything one datagram DECIDED: the events the iterator
/// yielded, plus the service dispatches it performed inside the endpoint.
///
/// A `ServiceEvent` never leaves the endpoint — [`RouteEvent`] has no
/// `ToService`, because the router applies each one to the addressed service in
/// its own borrow, at the datagram's receipt instant. A routing test still has
/// to say WHICH service was told WHAT, so the dispatch log is folded back into
/// this shape: the decision itself, read where the router made it.
#[derive(Debug, Clone)]
pub(super) enum TestRoute<'a> {
  ToService(Dispatched),
  ToQuery(crate::event::ToQuery<'a>),
  CacheUpdated,
}


/// Route one datagram and return every decision it made.
///
/// DISPATCHES FIRST, then the yielded events, each in its own order. The two
/// are no longer interleaved because dispatch is not a yield; no test here turns
/// on their relative order, and the order WITHIN each is what routing tests
/// actually assert.
pub(super) fn route_events<'a>(
  e: &mut TestEndp,
  now: StdInstant,
  rx: Received<'a>,
) -> std::vec::Vec<Result<TestRoute<'a>, HandleError>> {
  e.dispatched.clear();
  let mut yielded: std::vec::Vec<Result<TestRoute<'a>, HandleError>> = std::vec::Vec::new();
  match e.handle(now, rx) {
    Ok(events) => {
      for ev in events {
        match ev {
          Ok(crate::event::RouteEvent::ToQuery(q)) => yielded.push(Ok(TestRoute::ToQuery(q))),
          Ok(crate::event::RouteEvent::CacheUpdated) => yielded.push(Ok(TestRoute::CacheUpdated)),
          Err(err) => yielded.push(Err(err)),
        }
      }
    }
    Err(err) => return std::vec![Err(err)],
  }
  let mut out: std::vec::Vec<Result<TestRoute<'a>, HandleError>> =
    core::mem::take(&mut e.dispatched)
      .into_iter()
      .map(|d| Ok(TestRoute::ToService(d)))
      .collect();
  out.extend(yielded);
  out
}


// ── host question routing ─────────────────────────────────────

/// Helper: encode a minimal mDNS query message with a single A question.
/// Returns the number of bytes written into `buf`.
pub(super) fn build_query_for_host(buf: &mut [u8; 512], host_str: &str) -> usize {
  use crate::wire::{Header, MessageBuilder, ResourceClass, ResourceType};
  // Header::new() zero-initialises flags; opcode 0 == Query.
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(buf, hdr).unwrap();
  let name = Name::try_from_str(host_str).unwrap();
  b.push_question(&name, ResourceType::A, ResourceClass::In, false)
    .unwrap();
  b.finish().unwrap()
}


/// Helper: encode a minimal mDNS probe message with an A record in the
/// authority section (RFC 6762 §8.1 simultaneous-probe tie-breaking). Use for
/// HOST-name conflicts (a host claims A/AAAA).
pub(super) fn build_probe_authority_for_host(buf: &mut [u8; 512], host_str: &str) -> usize {
  use crate::wire::{Header, MessageBuilder};
  // Header::new() zero-initialises flags; opcode 0 == Query.
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(buf, hdr).unwrap();
  let name = Name::try_from_str(host_str).unwrap();
  b.push_a_authority(&name, 120, Ipv4Addr::new(192, 168, 1, 99))
    .unwrap();
  b.finish().unwrap()
}


/// Helper: encode a PROBE for `host_str` — the §8.1 ANY question plus the A
/// record the prober proposes to put at that name. Unlike
/// [`build_probe_authority_for_host`] this carries the question too, which is
/// what makes it a probe rather than a bare authority record: §8.1 defines the
/// probe as "a query with the record name in question in the Question Section",
/// and `RouteEvents::is_probe_for` — the §8.1 defence gate — requires both.
pub(super) fn build_probe_for_host(buf: &mut [u8; 512], host_str: &str, addr: Ipv4Addr) -> usize {
  use crate::wire::{Header, MessageBuilder, ResourceClass, ResourceType};
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(buf, hdr).unwrap();
  let name = Name::try_from_str(host_str).unwrap();
  b.push_question(&name, ResourceType::Any, ResourceClass::In, true)
    .unwrap();
  b.push_a_authority(&name, 120, addr).unwrap();
  b.finish().unwrap()
}


/// Helper: encode a PROBE for `instance_str` — the §8.1 ANY question plus an SRV
/// record in the authority section. Use for INSTANCE-name conflicts.
///
/// The question is not decoration: §8.1 defines a probe as "a query with the
/// record name in question in the Question Section" (§5.4 sets the
/// unicast-response bit on it), and §8.2 reads the proposal off "the Authority
/// Section of *that query*". A QDCOUNT=0 packet proposes nothing, so building
/// one here asserted the routing of a datagram no prober sends.
pub(super) fn build_probe_srv_authority(buf: &mut [u8; 512], instance_str: &str) -> usize {
  use crate::wire::{Header, MessageBuilder};
  let hdr = Header::new();
  let mut b = MessageBuilder::<'_, 32>::try_new(buf, hdr).unwrap();
  let name = Name::try_from_str(instance_str).unwrap();
  let target = Name::try_from_str("other-host.local.").unwrap();
  b.push_question(
    &name,
    crate::wire::ResourceType::Any,
    crate::wire::ResourceClass::In,
    true,
  )
  .unwrap();
  b.push_srv_authority(&name, 120, 0, 0, 8080, &target)
    .unwrap();
  b.finish().unwrap()
}


/// Helper: build a test endpoint with one registered service whose host is
/// "printer-host.local." and instance is "Printer._ipp._tcp.local.".
///
/// The host publishes an A record, because a host name that owns no address
/// RRset owns nothing that RFC 6762 §9 can put in conflict — its conflict is
/// over "the same name, rrtype and rrclass", so an addressless route is not a
/// party to any A/AAAA at its host name and receives no `HostConflict` for one.
/// An addressless fixture would assert host-conflict routing no real responder
/// reaches.
pub(super) fn build_endpoint_with_printer() -> (TestEndp, ServiceHandle) {
  let mut e = build_endpoint();
  let st = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str("Printer._ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("printer-host.local.").unwrap();
  let mut recs = ServiceRecords::new(st, inst, host, 631, 120);
  recs.add_a(Ipv4Addr::new(192, 168, 7, 7));
  let now = StdInstant::now();
  let handle = e
    .try_register_service(
      ServiceSpec::new(recs),
      now,
    )
    .unwrap();
  (e, handle)
}


/// Helper: register a same-host service advertising the given A addresses and
/// (optionally) mirror an advertised set into its route, returning its handle.
/// `advertised == None` models a registered-but-never-announced sibling (its
/// route advertised set stays EMPTY); `Some(addrs)` mirrors a confirmed
/// announce via `note_service_transmit_outcome`.
pub(super) fn register_host_service(
  ep: &mut TestEndp,
  instance: &str,
  host: &Name,
  configured_a: &[Ipv4Addr],
  advertised: Option<&[Ipv4Addr]>,
) -> ServiceHandle {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    host.clone(),
    631,
    120,
  );
  for a in configured_a {
    recs.add_a(*a);
  }
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs),
      StdInstant::now(),
    )
    .unwrap();
  if let Some(adv) = advertised {
    ep.note_service_announced_for_test(h, true, adv, &[]);
  }
  h
}


/// Collect the A addresses a withdrawal datagram WITHDRAWS (TTL 0) for the
/// next due round of `handle`.
pub(super) fn poll_withdrawn_v4(
  ep: &mut TestEndp,
  now: StdInstant,
) -> (std::vec::Vec<Ipv4Addr>, WithdrawalToken) {
  let mut buf = std::vec![0u8; 4096];
  let round = ep
    .poll_withdrawal_transmit(now, &mut buf)
    .expect("a due withdrawal must produce a datagram");
  let (len, token) = (round.len(), round.token());
  let reader = crate::wire::MessageReader::try_parse(buf.get(..len).unwrap()).unwrap();
  let mut withdrawn = std::vec::Vec::new();
  for rec in reader.answers() {
    if rec.rtype() == crate::wire::ResourceType::A {
      let d = rec.rdata();
      withdrawn.push(Ipv4Addr::new(d[0], d[1], d[2], d[3]));
    }
  }
  (withdrawn, token)
}


/// Build a withdrawal snapshot owning PTR/SRV/TXT plus the given host A set.
pub(super) fn host_a_snapshot(
  host: &Name,
  instance: &str,
  host_a: &[Ipv4Addr],
) -> crate::service::WithdrawalSnapshot {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    host.clone(),
    631,
    120,
  );
  for a in host_a {
    recs.add_a(*a);
  }
  crate::service::WithdrawalSnapshot::announced(
    recs,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      host_a.to_vec(),
      std::vec::Vec::new(),
    ),
  )
}


/// Build a withdrawal snapshot owning NO instance records, withdrawing only
/// the given host A set (models a host-record-only withdrawal).
pub(super) fn host_only_snapshot(
  host: &Name,
  instance: &str,
  host_a: &[Ipv4Addr],
) -> crate::service::WithdrawalSnapshot {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    host.clone(),
    631,
    120,
  );
  for a in host_a {
    recs.add_a(*a);
  }
  crate::service::WithdrawalSnapshot::announced(
    recs,
    on_both(
      crate::service::EmittedRecords::new(
        false,
        false,
        false,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      host_a.to_vec(),
      std::vec::Vec::new(),
    ),
  )
}


// ── TransmitDelivery at the endpoint boundary ─────────────────────────

/// Drive one query at the ENDPOINT boundary, confirming every send with
/// `delivery`, until it stops transmitting. Returns how many questions it put on a
/// wire.
pub(super) fn questions_before_the_query_retires(delivery: TransmitDelivery) -> usize {
  let mut ep = build_endpoint();
  let mut now = StdInstant::now();
  let qname = Name::try_from_str("printer.local.").unwrap();
  let h = ep
    .try_start_query(
      crate::config::QuerySpec::new(qname, ResourceType::Any),
      now,
    )
    .unwrap();
  let mut buf = std::vec![0u8; 512];
  let mut sent = 0usize;
  while ep
    .poll_query_transmit(h, || now, &mut buf)
    .unwrap()
    .is_some()
  {
    sent = sent.saturating_add(1);
    assert!(sent < 64, "the query never reached its §5.2 terminal");
    ep.note_query_delivery(h, now, delivery);
    let Some(due) = ep.poll_query_timeout(h) else {
      break;
    };
    assert!(
      due > now,
      "a {delivery:?} send must re-arm strictly later than §5.2's floor allows, \
       not at the instant it was confirmed"
    );
    now = due;
    ep.handle_query_timeout(h, due).unwrap();
  }
  sent
}


// ── the minimum advertisable TTL ──────────────────────────────────────

pub(super) fn spec_with_ttl(instance: &str, ttl_secs: u32) -> ServiceSpec {
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let inst = Name::try_from_str(instance).unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let mut recs = ServiceRecords::new(stype, inst, host, 631, ttl_secs);
  recs.add_a(Ipv4Addr::new(10, 0, 0, 5));
  ServiceSpec::new(recs)
}


// ── service_type must be the parent label sequence of instance ───────────

pub(super) fn spec_with_names(service_type: &str, instance: &str) -> ServiceSpec {
  let stype = Name::try_from_str(service_type).unwrap();
  let inst = Name::try_from_str(instance).unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  ServiceSpec::new(ServiceRecords::new(stype, inst, host, 631, 120))
}


/// A withdrawal item whose goodbye owns PTR/SRV/TXT, so its per-family resend
/// budget is non-zero and the spend / keep / write-off table is actually
/// exercised. Returns the handle and the item's token.
pub(super) fn withdrawing_route(ep: &mut TestEndp, now: StdInstant) -> (ServiceHandle, super::WithdrawalToken) {
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("A._ipp._tcp.local.").unwrap(),
    Name::try_from_str("h.local.").unwrap(),
    631,
    120,
  );
  let h = ep
    .try_register_service(
      ServiceSpec::new(recs.clone()),
      now,
    )
    .unwrap();
  let snap = crate::service::WithdrawalSnapshot::announced(
    recs,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        false,
      ),
      std::vec::Vec::new(),
      std::vec::Vec::new(),
    ),
  );
  ep.begin_withdrawal(h, snap, now);
  let token = ep.route_withdrawal_token(h).unwrap();
  (h, token)
}


// ── the trust tier: what each `Provenance` admits ───────────────────────────

/// Build an endpoint with one registered service, plus the datagram bytes for a
/// probe naming that service's instance — the shape that exercises every
/// permission at once: an RFC 6762 §8.1 question to answer, and an §8.2 proposal
/// to adjudicate.
pub(super) fn probe_against_our_instance(buf: &mut [u8; 512]) -> (TestEndp, ServiceHandle, usize) {
  let (e, handle) = build_endpoint_with_printer();
  let n = build_probe_srv_authority(buf, "Printer._ipp._tcp.local.");
  (e, handle, n)
}


// ── the host address-set registration invariant ─────────────────────────────

pub(super) fn register_with_addrs(
  e: &mut TestEndp,
  instance: &str,
  host: &str,
  a_addrs: &[Ipv4Addr],
) -> Result<ServiceHandle, RegisterServiceError> {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  for a in a_addrs {
    recs.add_a(*a);
  }
  e.try_register_service(ServiceSpec::new(recs), StdInstant::now())
}


// ── the host invariant and the host fan-out are PER RRTYPE ───────────────────

pub(super) fn register_with_addr_sets(
  e: &mut TestEndp,
  instance: &str,
  host: &str,
  a_addrs: &[Ipv4Addr],
  aaaa_addrs: &[core::net::Ipv6Addr],
) -> Result<ServiceHandle, RegisterServiceError> {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  for a in a_addrs {
    recs.add_a(*a);
  }
  for a in aaaa_addrs {
    recs.add_aaaa(*a);
  }
  e.try_register_service(ServiceSpec::new(recs), StdInstant::now())
}


// ── the relinquished-RRset screen (`endpoint::relinquished`) ─────────────────
//
// A stale positive-TTL echo — OUR OWN bytes, carrying records we no longer
// publish — must not be adjudicated against whatever now holds that owner name.
// Every test below feeds the echo with `Provenance::NotFromUs`, because that is
// what a driver honestly reports for it: a replaying peer spends the one credit
// the send was given, or the medium delivers a second copy (kernel loopback plus
// an 802.11 base-station re-broadcast, which RFC 6762 §8.2 names), or the credit
// was evicted under load. Whichever it is, the datagram reaches adjudication
// with no driver-side recognition left, so what screens it has to be here.

/// Build a QR=1 authoritative response carrying one A record at `owner`, with
/// the RFC 6762 §10.2 cache-flush bit set — the way this crate's own encoders
/// write every unique record they multicast.
pub(super) fn build_host_a_response(buf: &mut [u8], owner: &Name, addr: Ipv4Addr) -> usize {
  build_host_a_response_with_flush(buf, owner, addr, true)
}


/// [`build_host_a_response`], with the cache-flush bit under the caller's
/// control — so a test can send the one shape no positive multicast send of
/// ours ever had.
pub(super) fn build_host_a_response_with_flush(
  buf: &mut [u8],
  owner: &Name,
  addr: Ipv4Addr,
  cache_flush: bool,
) -> usize {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(buf, hdr).unwrap();
  b.push_a_answer(owner, 120, addr, cache_flush).unwrap();
  b.finish().unwrap()
}


/// Byte offsets of the section counts in a DNS header: ANCOUNT, NSCOUNT and
/// ARCOUNT, in wire order after the id, flags and QDCOUNT.
pub(super) const ANCOUNT_AT: usize = 6;

pub(super) const NSCOUNT_AT: usize = 8;

pub(super) const ARCOUNT_AT: usize = 10;


/// Move ONE record off the answer count and onto `onto`, leaving every byte
/// after the header untouched.
///
/// A record's own bytes say nothing about which section it is in — only the
/// header counts do, and the sections are laid out contiguously in the order
/// answers → authority → additional. So a message whose LAST record is an
/// answer is byte-identical to the same message carrying that record in a later
/// section, and moving one off ANCOUNT is the whole difference between them.
///
/// That is what lets these tests write the shapes a CONFORMING responder sends
/// and this crate's encoders never do — an address in the additional section
/// beside the SRV that points at it (RFC 6763 §12), or an authority record on a
/// response.
pub(super) fn relabel_last_answer(pkt: &mut [u8], onto: usize) {
  let take = |pkt: &[u8], at: usize| u16::from_be_bytes([pkt[at], pkt[at + 1]]);
  let ancount = take(pkt, ANCOUNT_AT);
  assert!(ancount > 0, "there must be an answer to relabel");
  let moved = take(pkt, onto).checked_add(1).unwrap();
  pkt[ANCOUNT_AT..ANCOUNT_AT + 2].copy_from_slice(&(ancount - 1).to_be_bytes());
  pkt[onto..onto + 2].copy_from_slice(&moved.to_be_bytes());
}


/// Build the CONFORMING DNS-SD response shape: a peer's own SRV in the ANSWER
/// section, and the address that SRV points at in the ADDITIONAL section.
///
/// RFC 6763 §12 tells a responder to bundle the address records with the SRV
/// exactly this way, so this is ordinary browse traffic rather than a crafted
/// datagram — and it is the shape this crate's encoders never produce, since
/// they write every address as an ANSWER.
pub(super) fn build_srv_answer_plus_additional_a(
  buf: &mut [u8],
  peer_instance: &Name,
  host: &Name,
  addr: Ipv4Addr,
) -> usize {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let n = {
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
      MessageBuilder::try_new(buf, hdr).unwrap();
    b.push_srv_answer(peer_instance, 120, 0, 0, 631, host, true)
      .unwrap();
    b.push_a_answer(host, 120, addr, true).unwrap();
    b.finish().unwrap()
  };
  relabel_last_answer(buf, ARCOUNT_AT);
  n
}


/// The `{SRV, TXT}` bitmap `push_service_nsec` writes, for the tests that build
/// the §6.1 instance NSEC an echo of ours would carry.
pub(super) fn emitted_nsec_types() -> [crate::wire::ResourceType; 2] {
  [
    crate::wire::ResourceType::Srv,
    crate::wire::ResourceType::Txt,
  ]
}


/// Move the sole ADDITIONAL record onto the answer count — the inverse of
/// [`relabel_last_answer`], for the one identity this crate transmits in the
/// additional section rather than the answer one.
pub(super) fn relabel_sole_additional_as_answer(pkt: &mut [u8]) {
  let take = |pkt: &[u8], at: usize| u16::from_be_bytes([pkt[at], pkt[at + 1]]);
  assert_eq!(take(pkt, ANCOUNT_AT), 0, "the answer section must be empty");
  assert_eq!(take(pkt, ARCOUNT_AT), 1, "there must be one additional");
  pkt[ANCOUNT_AT..ANCOUNT_AT + 2].copy_from_slice(&1u16.to_be_bytes());
  pkt[ARCOUNT_AT..ARCOUNT_AT + 2].copy_from_slice(&0u16.to_be_bytes());
}


/// Build a QR=1 authoritative response carrying one SRV record at `owner`.
pub(super) fn build_instance_srv_response(buf: &mut [u8], owner: &Name, port: u16, target: &Name) -> usize {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(buf, hdr).unwrap();
  b.push_srv_answer(owner, 120, 0, 0, port, target, true)
    .unwrap();
  b.finish().unwrap()
}


/// The withdrawal snapshot of a service that CONFIRMED-EMITTED its instance
/// records (SRV, TXT, the §6.1 NSEC) and `host_a` — i.e. one that actually
/// announced.
///
/// Every screen test states its exposure explicitly, because that is the fact
/// the screen turns on: it disowns an echo of a record this endpoint
/// TRANSMITTED, and a set nothing ever carried has no echo to disown.
/// `Service::withdrawal_snapshot` on a never-announced service reports no
/// exposure at all — see
/// `a_never_transmitted_withdrawal_does_not_screen_a_genuine_peer_conflict`.
pub(super) fn announced_snapshot(
  records: &ServiceRecords,
  host_a: &[Ipv4Addr],
) -> crate::service::WithdrawalSnapshot {
  crate::service::WithdrawalSnapshot::announced(
    records.clone(),
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      host_a.to_vec(),
      std::vec::Vec::new(),
    ),
  )
}


/// Settle `handle`'s route-attached goodbye and free its route, returning what
/// `drain_completed_withdrawals` reported.
///
/// Both families write their debt off — [`WithdrawalSend::WriteOff`] is the
/// "nothing bound on this family" row, the one outcome that clears a debt rather
/// than keeping it — so the item completes in one round. A test that snapshots a
/// service which ACTUALLY ANNOUNCED needs this: such an item owes a real §10.1
/// budget, where a never-announced one settled on the first drain with nothing
/// owed at all.
pub(super) fn finish_withdrawal(
  e: &mut TestEndp,
  handle: ServiceHandle,
  now: StdInstant,
) -> std::vec::Vec<ServiceHandle> {
  e.note_route_withdrawal_result(
    handle,
    now,
    super::WithdrawalSend::WriteOff,
    super::WithdrawalSend::WriteOff,
  );
  let mut freed: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  e.drain_completed_withdrawals(now, &mut freed);
  freed
}


/// A per-family exposure whose two halves are IDENTICAL — the generation both
/// families carried.
///
/// What almost every test below means when it states an exposure: the fan-out
/// succeeded on both stacks, so v4 and v6 hold the same records. The tests that
/// are ABOUT a partial fan-out state the halves themselves.
pub(super) fn on_both(
  owned: crate::service::EmittedRecords,
  host_a: std::vec::Vec<Ipv4Addr>,
  host_aaaa: std::vec::Vec<core::net::Ipv6Addr>,
) -> [crate::service::EmittedRecords; 2] {
  let one = crate::service::EmittedRecords::new(
    owned.ptr(),
    owned.srv(),
    owned.txt(),
    host_a,
    host_aaaa,
    owned.subtypes(),
    owned.nsec(),
  );
  [one.clone(), one]
}


/// A per-family exposure ONLY IPv4 carried — the partial fan-out the family
/// dimension exists for. IPv6 refused the datagram, so its half is empty.
pub(super) fn on_v4_only(
  owned: crate::service::EmittedRecords,
  host_a: std::vec::Vec<Ipv4Addr>,
  host_aaaa: std::vec::Vec<core::net::Ipv6Addr>,
) -> [crate::service::EmittedRecords; 2] {
  let [v4, _] = on_both(owned, host_a, host_aaaa);
  [v4, crate::service::EmittedRecords::default()]
}


/// Every `ServiceHandle` this datagram raises a `HostConflict` on.
pub(super) fn host_conflicted(e: &mut TestEndp, pkt: &[u8], now: StdInstant) -> std::vec::Vec<ServiceHandle> {
  host_conflicted_from(e, pkt, now, "192.168.1.99:5353")
}


/// [`host_conflicted`], but from a named source — so a test can say which
/// address FAMILY the datagram arrived on.
pub(super) fn host_conflicted_from(
  e: &mut TestEndp,
  pkt: &[u8],
  now: StdInstant,
  src: &str,
) -> std::vec::Vec<ServiceHandle> {
  let src: core::net::SocketAddr = src.parse().unwrap();
  route_events(e, now, Received::new(src, pkt, Provenance::NotFromUs))
    .into_iter()
    .filter_map(Result::ok)
    .filter_map(|ev| match ev {
      TestRoute::ToService(ts) if ts.event().is_host_conflict() => Some(ts.handle()),
      _ => None,
    })
    .collect()
}


/// Every `ProbeConflict` this datagram raises, with the
/// [`ConflictHistory`] label the router attached to it.
///
/// The instance half of the relinquished screen no longer suppresses: a record
/// matching this endpoint's own recent history is DELIVERED carrying
/// [`ConflictHistory::Relinquished`], and the receiving service spends that on
/// RFC 6762 §8.2's one-second deferral rather than on §8.1's rename. So the
/// screen tests assert the LABEL, which is what the router decides, instead of
/// absence, which is what it used to decide and could not safely.
pub(super) fn probe_conflict_history(
  e: &mut TestEndp,
  pkt: &[u8],
  now: StdInstant,
) -> std::vec::Vec<(ServiceHandle, ConflictHistory)> {
  probe_conflict_history_from(e, pkt, now, "192.168.1.99:5353")
}


/// [`probe_conflict_history`], but from a named source — so a test can say which
/// address FAMILY the datagram arrived on.
pub(super) fn probe_conflict_history_from(
  e: &mut TestEndp,
  pkt: &[u8],
  now: StdInstant,
  src: &str,
) -> std::vec::Vec<(ServiceHandle, ConflictHistory)> {
  let src: core::net::SocketAddr = src.parse().unwrap();
  route_events(e, now, Received::new(src, pkt, Provenance::NotFromUs))
    .into_iter()
    .filter_map(Result::ok)
    .filter_map(|ev| match ev {
      TestRoute::ToService(ts) if ts.event().is_probe_conflict() => Some((
        ts.handle(),
        ts.history()
          .expect("a probe conflict always carries its history label"),
      )),
      _ => None,
    })
    .collect()
}


/// The handles a datagram raises a RELINQUISHED-labelled `ProbeConflict` on:
/// [`probe_conflict_history`] filtered to the label, for the tests whose subject
/// is which services the screen disowns the record for.
pub(super) fn probe_disowned(e: &mut TestEndp, pkt: &[u8], now: StdInstant) -> std::vec::Vec<ServiceHandle> {
  probe_conflict_history(e, pkt, now)
    .into_iter()
    .filter(|(_, h)| h.is_relinquished())
    .map(|(handle, _)| handle)
    .collect()
}


/// [`probe_disowned`], from a named source.
pub(super) fn probe_disowned_from(
  e: &mut TestEndp,
  pkt: &[u8],
  now: StdInstant,
  src: &str,
) -> std::vec::Vec<ServiceHandle> {
  probe_conflict_history_from(e, pkt, now, src)
    .into_iter()
    .filter(|(_, h)| h.is_relinquished())
    .map(|(handle, _)| handle)
    .collect()
}


/// The handles a datagram raises an UNLABELLED `ProbeConflict` on — a genuine
/// peer conflict, as far as the endpoint's history can tell.
pub(super) fn probe_unscreened(e: &mut TestEndp, pkt: &[u8], now: StdInstant) -> std::vec::Vec<ServiceHandle> {
  probe_unscreened_from(e, pkt, now, "192.168.1.99:5353")
}


/// [`probe_unscreened`], from a named source.
pub(super) fn probe_unscreened_from(
  e: &mut TestEndp,
  pkt: &[u8],
  now: StdInstant,
  src: &str,
) -> std::vec::Vec<ServiceHandle> {
  probe_conflict_history_from(e, pkt, now, src)
    .into_iter()
    .filter(|(_, h)| h.is_unmatched())
    .map(|(handle, _)| handle)
    .collect()
}


/// Register `instance` at `host` with one A address, and hand back BOTH the
/// handle and the `Service`, so a test can take a withdrawal snapshot from it.
pub(super) fn register_service_with_a(
  e: &mut TestEndp,
  instance: &str,
  host: &str,
  addr: Ipv4Addr,
) -> ServiceHandle {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  recs.add_a(addr);
  e.try_register_service(
    ServiceSpec::new(recs),
    StdInstant::now(),
  )
  .unwrap()
}


/// Drive `svc` until one probe has actually reached a link and been confirmed,
/// which is what opens RFC 6762 §8.1's window: a conflicting response arriving
/// "before the first probe packet is sent MUST be silently ignored", so a
/// fixture that wants a defence ACTED on has to get there first.
pub(super) fn probe_once_confirmed(e: &mut TestEndp, h: ServiceHandle, start: StdInstant) -> StdInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut now = start;
  for _ in 0..20 {
    now = now
      .checked_add(core::time::Duration::from_millis(300))
      .unwrap();
    e.handle_service_timeout(h, now).unwrap();
    if let Ok(Some(_)) = e.poll_service_transmit(h, now, &mut buf) {
      e.note_service_delivery(h, now, TransmitDelivery::ALL);
      return now;
    }
  }
  panic!("no probe reached the wire; state={:?}", svc_state(e, h));
}


/// Route `pkt` through the endpoint and report how many events it DISPATCHED to
/// `handle` — the whole of what a driver's receive path does now.
///
/// The COUNT is the assertion these regression tests turn on: a conflict the
/// router drops reaches no service, and a defence that reaches no service cannot
/// be appealed, deferred or spent — it is simply gone.
pub(super) fn deliver_to_service(
  e: &mut TestEndp,
  handle: ServiceHandle,
  pkt: &[u8],
  now: StdInstant,
) -> usize {
  let src: core::net::SocketAddr = "192.168.1.99:5353".parse().unwrap();
  route_events(e, now, Received::new(src, pkt, Provenance::NotFromUs))
    .into_iter()
    .filter(|ev| matches!(ev, Ok(TestRoute::ToService(d)) if d.handle() == handle))
    .count()
}


/// Every `ServiceUpdate` this service has queued, drained.
pub(super) fn drain_updates(e: &mut TestEndp, h: ServiceHandle) -> std::vec::Vec<ServiceUpdate> {
  let mut out = std::vec::Vec::new();
  while let Some(u) = e.poll_service(h) {
    out.push(u);
  }
  out
}


/// Register a successor at `instance` proposing SRV(`port`), and hand back its
/// handle so the fixture can drive its lifecycle through the endpoint.
pub(super) fn register_probing_successor(
  e: &mut TestEndp,
  instance: &Name,
  target: &Name,
  port: u16,
  addr: Ipv4Addr,
  now: StdInstant,
) -> ServiceHandle {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    instance.clone(),
    target.clone(),
    port,
    120,
  );
  recs.add_a(addr);
  e.try_register_service(
    ServiceSpec::new(recs),
    now,
  )
  .unwrap()
}


/// Relinquish one generation, exposure-complete (SRV, TXT, the §6.1 NSEC and one
/// host address), at `at`. Names are derived from `i` so every generation is
/// distinct and nothing merges.
pub(super) fn retain_generation(e: &mut TestEndp, i: usize, addr: Ipv4Addr, at: StdInstant) {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(&std::format!("S{i}._ipp._tcp.local.")).unwrap(),
    Name::try_from_str(&std::format!("h{i}.local.")).unwrap(),
    631,
    120,
  );
  recs.add_a(addr);
  e.retain_relinquished(
    recs,
    on_both(
      crate::service::EmittedRecords::new(
        true,
        true,
        true,
        std::vec::Vec::new(),
        std::vec::Vec::new(),
        false,
        true,
      ),
      std::vec![addr],
      std::vec::Vec::new(),
    ),
    at,
  );
}


/// Build a QR=1 authoritative response carrying one instance NSEC at `owner`
/// asserting exactly `types` — the RFC 6762 §6.1 negative a DNS-SD responder
/// puts in the Additional section.
pub(super) fn build_instance_nsec_response(
  buf: &mut [u8],
  owner: &Name,
  types: &[crate::wire::ResourceType],
) -> usize {
  use crate::wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder};
  let mut hdr = Header::new();
  hdr.flags_mut().set_response(true);
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(buf, hdr).unwrap();
  b.push_nsec_additional(owner, 120, types, true).unwrap();
  b.finish().unwrap()
}


/// Relinquish ONE generation that put `addr` under `host` on ONE family alone,
/// at `at`.
///
/// The exposure is ADDRESS-ONLY, so the generation decomposes into exactly one
/// compact identity and two generations sharing an address share that identity —
/// which is what makes the merge below observable at all.
pub(super) fn retain_address_generation(
  e: &mut TestEndp,
  instance: &str,
  host: &Name,
  addr: Ipv4Addr,
  family: crate::transmit::Family,
  at: StdInstant,
) {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    host.clone(),
    631,
    120,
  );
  recs.add_a(addr);
  let carried = crate::service::EmittedRecords::new(
    false,
    false,
    false,
    std::vec![addr],
    std::vec::Vec::new(),
    false,
    false,
  );
  let none = crate::service::EmittedRecords::default();
  let emitted = match family {
    crate::transmit::Family::V4 => [carried, none],
    crate::transmit::Family::V6 => [none, carried],
  };
  e.retain_relinquished(recs, emitted, at);
}


// ── RFC 6762 §8.1's fifteen-conflicts-in-ten-seconds flood limit ──────────────
//
// > If fifteen conflicts occur within any ten-second period, then the host MUST
// > wait at least five seconds before each successive additional probe attempt.
//
// The obligation is the HOST's, so the history is the ENDPOINT's: it aggregates
// across every record set this endpoint routes for, outlives any one `Service`,
// and floors a fresh registration's first probe. Everything below drives it
// through `Endpoint::handle` — the only door a conflict comes through — because
// the whole point is that no caller sits between routing a conflict and spacing
// the probe it caused.

/// Register a service that owns `instance` at host `host` with `addr`, and get
/// one probe onto the wire so RFC 6762 §8.1's window is OPEN for it: "Apparently
/// conflicting Multicast DNS responses received *before* the first probe packet
/// is sent MUST be silently ignored".
pub(super) fn flood_victim(
  e: &mut TestEndp,
  instance: &str,
  host: &str,
  addr: Ipv4Addr,
  now: StdInstant,
) -> (ServiceHandle, StdInstant) {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  recs.add_a(addr);
  let h = e
    .try_register_service(ServiceSpec::new(recs), now)
    .expect("registration must succeed");
  let probed_at = probe_once_confirmed(e, h, now);
  (h, probed_at)
}


/// Drive `h` all the way to `Established`, confirming every send on both
/// families, and report the instant it got there.
pub(super) fn drive_to_established(e: &mut TestEndp, h: ServiceHandle, from: StdInstant) -> StdInstant {
  let mut buf = std::vec![0u8; 4096];
  let mut at = from;
  for _ in 0..60 {
    at = e.poll_service_timeout(h).filter(|d| *d > at).unwrap_or(at);
    e.handle_service_timeout(h, at).unwrap();
    while let Ok(Some(_)) = e.poll_service_transmit(h, at, &mut buf) {
      e.note_service_delivery(h, at, TransmitDelivery::ALL);
    }
    if svc_state(e, h) == crate::ServiceState::Established {
      return at;
    }
  }
  panic!("the service never reached Established; state={:?}", svc_state(e, h));
}


/// One conflicting authoritative SRV response at `owner`, delivered as its OWN
/// datagram at `at`. Returns how many service dispatches it produced.
pub(super) fn one_conflict(e: &mut TestEndp, owner: &Name, at: StdInstant) -> usize {
  let target = Name::try_from_str("rival-host.local.").unwrap();
  let mut buf = std::vec![0u8; 512];
  let n = build_instance_srv_response(&mut buf, owner, 9999, &target);
  deliver_to_service_any(e, &buf[..n], at)
}


/// Route `pkt` and report how many service dispatches it made, to any service.
pub(super) fn deliver_to_service_any(e: &mut TestEndp, pkt: &[u8], now: StdInstant) -> usize {
  let src: core::net::SocketAddr = "192.168.1.99:5353".parse().unwrap();
  route_events(e, now, Received::new(src, pkt, Provenance::NotFromUs))
    .into_iter()
    .filter(|ev| matches!(ev, Ok(TestRoute::ToService(_))))
    .count()
}


/// `count` conflicts, one datagram each, all at `at`.
pub(super) fn conflicts_at(e: &mut TestEndp, owner: &Name, at: StdInstant, count: usize) {
  for _ in 0..count {
    assert!(
      one_conflict(e, owner, at) >= 1,
      "each conflict datagram must reach the service that owns the name"
    );
  }
}


/// `now + millis`, on the test clock.
pub(super) fn after(now: StdInstant, millis: u64) -> StdInstant {
  now
    .checked_add(core::time::Duration::from_millis(millis))
    .expect("the test clock represents this")
}


/// Is the floor in force? Read off the one thing it changes for a NEW record
/// set: "each successive additional probe attempt" covers a fresh registration's
/// first probe, so a service registered while the limit holds is scheduled five
/// seconds out instead of at §8.1's ordinary 0-250 ms.
pub(super) fn registration_is_floored(e: &mut TestEndp, instance: &str, at: StdInstant) -> bool {
  let recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str("probe-host.local.").unwrap(),
    631,
    120,
  );
  let h = e
    .try_register_service(ServiceSpec::new(recs), at)
    .expect("registration must succeed");
  let due = e
    .poll_service_timeout(h)
    .expect("a probing service is on a clock");
  due >= after(at, 5_000)
}


/// A service, a rival, fourteen conflicts standing, and `b`'s FIRST probe
/// sitting in the transmit queue unpolled.
///
/// Fourteen is one short of RFC 6762 §8.1's threshold, so the limit is OFF while
/// `b` registers and is scheduled: its first probe is armed at §8.1's ordinary
/// 0-250 ms, exactly as it would be on a quiet endpoint. Returns the endpoint,
/// `b`, the instant `b`'s sequence started, the instant its probe is due, and
/// the rival's instance name.
pub(super) fn queued_first_probe_fixture() -> (TestEndp, ServiceHandle, StdInstant, StdInstant, Name) {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let rival = Name::try_from_str("Rival._ipp._tcp.local.").unwrap();
  let (_a, at) = flood_victim(
    &mut e,
    "Rival._ipp._tcp.local.",
    "rival-h.local.",
    Ipv4Addr::new(192, 168, 1, 5),
    now,
  );
  conflicts_at(&mut e, &rival, at, 14);

  let mut recs = ServiceRecords::new(
    Name::try_from_str("_ipp._tcp.local.").unwrap(),
    Name::try_from_str("Queued._ipp._tcp.local.").unwrap(),
    Name::try_from_str("queued-h.local.").unwrap(),
    631,
    120,
  );
  recs.add_a(Ipv4Addr::new(192, 168, 1, 6));
  let b = e
    .try_register_service(ServiceSpec::new(recs), at)
    .expect("registration must succeed");

  // Two ticks: `Init → Probing(0)` costs no datagram, and the second ENQUEUES
  // the first probe. Nothing is polled, so it is still in the queue.
  let mut due = at;
  for _ in 0..2 {
    due = e
      .poll_service_timeout(b)
      .expect("a probing service is on a clock");
    e.handle_service_timeout(b, due).unwrap();
  }
  assert_eq!(svc_state(&e, b), crate::ServiceState::Probing(0));
  (e, b, at, due, rival)
}

