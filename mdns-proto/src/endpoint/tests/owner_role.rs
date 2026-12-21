//! One owner name, one role (#145, #146, #147).
//!
//! The guard and the RFC 6762 §6.1 invariant it exists to make true. The
//! property test derives what lands at every instance name from the ENCODERS,
//! over endpoint states built only through the registration and withdrawal
//! APIs, so nothing here restates the rule it is checking.

use super::*;

/// The RFC 6763 §9 service-type enumeration name, as an owned [`Name`].
fn meta_name() -> Name {
  Name::try_from_str(DNS_SD_META_QUERY_NAME).unwrap()
}

/// One candidate registration: the four owner names and the address families,
/// in the shape [`Endpoint::try_register_service`] takes them.
///
/// `host` is the sentinel `""` for the instance's own name, which is exception
/// (1) — a record set whose host name IS its instance name. Every case
/// publishes the SAME addresses, so `host_addresses_disagree` never fires and
/// the sweeps below are about ROLES alone.
#[derive(Clone, Copy, Debug)]
struct OwnerCase {
  service_type: &'static str,
  instance: &'static str,
  host: &'static str,
  subtypes: &'static [&'static str],
  a: bool,
  aaaa: bool,
}

const SWEEP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 7);
const SWEEP_AAAA: core::net::Ipv6Addr = core::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7);

fn owner_spec(c: &OwnerCase) -> ServiceSpec {
  let host = if c.host.is_empty() { c.instance } else { c.host };
  let mut recs = ServiceRecords::new(
    Name::try_from_str(c.service_type).unwrap(),
    Name::try_from_str(c.instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  for sub in c.subtypes {
    recs.add_subtype(sub).unwrap();
  }
  if c.a {
    recs.add_a(SWEEP_A);
  }
  if c.aaaa {
    recs.add_aaaa(SWEEP_AAAA);
  }
  ServiceSpec::new(recs)
}

/// A one-line spec builder for the hand-written cases.
fn spec_of(
  service_type: &str,
  instance: &str,
  host: &str,
  subtypes: &[&str],
  a: bool,
  aaaa: bool,
) -> ServiceSpec {
  let mut recs = ServiceRecords::new(
    Name::try_from_str(service_type).unwrap(),
    Name::try_from_str(instance).unwrap(),
    Name::try_from_str(host).unwrap(),
    631,
    120,
  );
  for sub in subtypes {
    recs.add_subtype(sub).unwrap();
  }
  if a {
    recs.add_a(SWEEP_A);
  }
  if aaaa {
    recs.add_aaaa(SWEEP_AAAA);
  }
  ServiceSpec::new(recs)
}

/// The `NameRoleTaken` detail a refused registration carries, or a panic naming
/// what came back instead.
fn role_taken(err: RegisterServiceError) -> crate::NameRoleTakenDetail {
  match err {
    RegisterServiceError::NameRoleTaken(detail) => detail,
    other => panic!("expected NameRoleTaken, got {other:?}"),
  }
}

/// Assert a registration was refused with `NameRoleTaken` naming `name` as
/// already held in `held_as`.
fn assert_role_taken(err: RegisterServiceError, name: &str, held_as: crate::NameRole) {
  let detail = role_taken(err);
  let expected = Name::try_from_str(name).unwrap();
  assert!(
    detail.name().same_owner(&expected),
    "the error must name the offending owner: wanted {name}, got {}",
    detail.name()
  );
  assert_eq!(
    detail.held_as(),
    held_as,
    "the error must report the role the endpoint ALREADY holds {name} in"
  );
}

/// #147, both registration orders. `S1` owns instance `X`; `S2` would publish
/// A/AAAA at `X` as its HOST name, which no bitmap built from `S1`'s records
/// can see — so `S1`'s §6.1 NSEC at `X` denies address records that genuinely
/// exist on the link, for the whole negative-cache lifetime, and §9 never
/// corrects it because `S1` has no canonical address form at `X` to compare
/// against.
#[test]
fn a_sibling_may_not_take_our_instance_name_as_its_host() {
  let now = StdInstant::now();
  // S1 first: X is already an instance name when the host arrives.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of(
      "_a._tcp.local.",
      "x._a._tcp.local.",
      "h.local.",
      &[],
      true,
      false,
    ),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "y._a._tcp.local.",
        "x._a._tcp.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, "x._a._tcp.local.", crate::NameRole::Instance);

  // S2 first: X is already a host name when the instance arrives. The rule is
  // symmetric, or the admitted set would depend on registration order.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      "x._a._tcp.local.",
      &[],
      true,
      false,
    ),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "x._a._tcp.local.",
        "h.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, "x._a._tcp.local.", crate::NameRole::Host);
}

/// Exception (2), and its tightening. A host name shared with the route that
/// holds it as its own INSTANCE name is admitted — but only when the sibling's
/// address FAMILIES fit inside the instance owner's, because the instance NSEC
/// at that name names A/AAAA for its own families and denies the rest.
#[test]
fn a_shared_host_that_is_an_instance_name_must_agree_on_families() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  // S1: instance IS host, IPv4 only. `X` therefore carries SRV, TXT and A.
  let s1 = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "x._a._tcp.local.",
        "x._a._tcp.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap();

  // An IPv6-only sibling at that host name would put AAAA under `X`, which
  // S1's bitmap does not name. Refused — even though `host_addresses_disagree`
  // deliberately admits disjoint families at a host name nobody probes.
  let err = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "y._a._tcp.local.",
        "x._a._tcp.local.",
        &[],
        false,
        true,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, "x._a._tcp.local.", crate::NameRole::Instance);

  // The same sibling with S1's own family and address is admitted: everything
  // it puts at `X` is an A record, which S1's bitmap already names.
  e.try_register_service(
    spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      "x._a._tcp.local.",
      &[],
      true,
      false,
    ),
    now,
  )
  .unwrap();

  let types = crate::service::respond::emitted_nsec_types(e.service(s1).unwrap().records());
  let mut got: std::vec::Vec<u16> = types.into_iter().map(ResourceType::to_u16).collect();
  got.sort_unstable();
  let mut want = std::vec![
    ResourceType::Srv.to_u16(),
    ResourceType::Txt.to_u16(),
    ResourceType::A.to_u16(),
  ];
  want.sort_unstable();
  assert_eq!(
    got, want,
    "the NSEC at a name that is instance AND host asserts {{SRV, TXT, A}}"
  );
}

/// #145's narrow case: the DNS-SD meta-query name. The endpoint emits a PTR
/// there for every registered service, so it is a `PtrOwner` reserved
/// unconditionally — registering it as an instance name would have that PTR
/// denied by the very NSEC the instance emits.
#[test]
fn the_meta_query_name_is_reserved_as_a_ptr_owner() {
  let now = StdInstant::now();
  let meta = DNS_SD_META_QUERY_NAME;

  // As an INSTANCE name, under the service type that is genuinely its parent.
  let mut e = build_endpoint();
  let err = e
    .try_register_service(
      spec_of("_dns-sd._udp.local.", meta, "h.local.", &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, meta, crate::NameRole::PtrOwner);

  // As a HOST name: A/AAAA under the meta PTR owner.
  let mut e = build_endpoint();
  let err = e
    .try_register_service(
      spec_of("_a._tcp.local.", "x._a._tcp.local.", meta, &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, meta, crate::NameRole::PtrOwner);

  // As a SERVICE TYPE — a PTR owner like the meta name itself, but refused all
  // the same: the §9 enumeration answer would be a PTR at that name pointing
  // at that name.
  let mut e = build_endpoint();
  let err = e
    .try_register_service(
      spec_of(
        meta,
        "z._services._dns-sd._udp.local.",
        "h.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, meta, crate::NameRole::PtrOwner);

  // And the reservation is on the OWNER, not on the label: a `_services`
  // subtype of `_dns-sd._udp` browses at `_services._sub._dns-sd._udp.local.`,
  // a different owner, and is accepted.
  let mut e = build_endpoint();
  let h = e
    .try_register_service(
      spec_of(
        "_dns-sd._udp.local.",
        "x._dns-sd._udp.local.",
        "h.local.",
        &["_services"],
        true,
        false,
      ),
      now,
    )
    .unwrap();
  assert_eq!(
    e.service(h).unwrap().records().subtype_names()[0].as_str(),
    "_services._sub._dns-sd._udp.local.",
    "the browse name is two labels above the service type, not the meta name"
  );
}

/// #145's general case: a PTR owner and an instance name are different roles,
/// in both directions and for both kinds of PTR owner (the service type and an
/// RFC 6763 §7.1 subtype browse name).
#[test]
fn a_ptr_owner_and_an_instance_name_are_different_roles() {
  let now = StdInstant::now();
  let type_a = "_a._tcp.local.";
  let browse_p = "_p._sub._a._tcp.local.";

  // An instance name equal to a live route's SERVICE TYPE, both orders.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of(type_a, "x._a._tcp.local.", "h.local.", &[], true, false),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of("_tcp.local.", type_a, "h.local.", &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, type_a, crate::NameRole::PtrOwner);

  let mut e = build_endpoint();
  e.try_register_service(
    spec_of("_tcp.local.", type_a, "h.local.", &[], true, false),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of(type_a, "x._a._tcp.local.", "h.local.", &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, type_a, crate::NameRole::Instance);

  // An instance name equal to a live route's SUBTYPE BROWSE NAME, both orders.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of(
      type_a,
      "x._a._tcp.local.",
      "h.local.",
      &["_p"],
      true,
      false,
    ),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of("_sub._a._tcp.local.", browse_p, "h.local.", &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, browse_p, crate::NameRole::PtrOwner);

  let mut e = build_endpoint();
  e.try_register_service(
    spec_of("_sub._a._tcp.local.", browse_p, "h.local.", &[], true, false),
    now,
  )
  .unwrap();
  let err = e
    .try_register_service(
      spec_of(
        type_a,
        "x._a._tcp.local.",
        "h.local.",
        &["_p"],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, browse_p, crate::NameRole::Instance);
}

/// The rename is the SECOND door onto an instance name, and it must refuse
/// exactly what registration refuses — otherwise an RFC 6762 §8.1 defeat lets
/// in by the back door the configuration the front door rejects. The reverted
/// guard in #143 could not do this: `Service` renamed itself before the
/// endpoint could object. It picks the name from the endpoint's own set now.
#[test]
fn a_rename_may_not_land_on_any_owner_set_name() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let subject = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "x._a._tcp.local.",
        "xh.local.",
        &["_x"],
        true,
        false,
      ),
      now,
    )
    .unwrap();
  e.try_register_service(
    spec_of(
      "_b._tcp.local.",
      "y._b._tcp.local.",
      "yh.local.",
      &["_y"],
      true,
      false,
    ),
    now,
  )
  .unwrap();

  // Every name the endpoint publishes at, in every role, including the
  // renaming route's OWN PTR owners and the endpoint's meta PTR owner.
  //
  // Its own HOST name is deliberately absent: that entry is CONDITIONAL, since
  // landing there is exception (1) and only a sibling sharing the name can make
  // the merge unsafe. `a_rename_may_land_on_its_own_host_only_when_no_sibling_forbids_it`
  // covers both sides of it.
  for taken in [
    "y._b._tcp.local.",       // a sibling's instance
    "yh.local.",              // a sibling's host
    "_b._tcp.local.",         // a sibling's service type
    "_y._sub._b._tcp.local.", // a sibling's subtype browse name
    "_a._tcp.local.",         // its OWN service type
    "_x._sub._a._tcp.local.", // its OWN subtype browse name
    DNS_SD_META_QUERY_NAME,
  ] {
    assert!(
      !e.rename_service_for_test(subject, Name::try_from_str(taken).unwrap()),
      "a rename must refuse `{taken}`, which this endpoint already publishes at"
    );
  }
  assert!(
    e.rename_service_for_test(
      subject,
      Name::try_from_str("free._a._tcp.local.").unwrap()
    ),
    "…and still take a name nothing holds"
  );
}

/// The same rule under a REAL RFC 6762 §8.1 defeat: the name the generator
/// settles on is drawn from the endpoint's owner set, so a forced rename can
/// never select one — and the endpoint the rename leaves behind still satisfies
/// the §6.1 invariant.
#[test]
fn a_forced_rename_never_selects_an_owner_set_name() {
  let mut e = build_endpoint();
  let now = StdInstant::now();
  let instance = Name::try_from_str("WebServer._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("server.local.").unwrap();
  let handle = register_probing_successor(
    &mut e,
    &instance,
    &target,
    80,
    Ipv4Addr::new(10, 0, 0, 1),
    now,
  );
  // The suffix the first rename reaches for is a sibling's HOST name — a role
  // the old instance-only screen could not see.
  let blocked = Name::try_from_str("WebServer-1._ipp._tcp.local.").unwrap();
  e.try_register_service(
    spec_of(
      "_c._tcp.local.",
      "sib._c._tcp.local.",
      blocked.as_str(),
      &[],
      true,
      false,
    ),
    now,
  )
  .unwrap();

  let probed_at = probe_once_confirmed(&mut e, handle, now);
  let mut buf = std::vec![0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 9999, &target);
  assert_eq!(
    deliver_to_service(&mut e, handle, &buf[..n], probed_at),
    1,
    "precondition: the §8.1 defence reaches the service being renamed"
  );
  e.handle_service_timeout(handle, probed_at).unwrap();

  let renamed = e.service(handle).unwrap().name().clone();
  assert!(
    !renamed.same_owner(&instance),
    "the contested name must be given up"
  );
  assert!(
    !renamed.same_owner(&blocked),
    "and the new name must not be one this endpoint publishes at as a HOST"
  );
  assert_nsec_bitmaps_are_exact(&e);
}

/// Every `(owner name, rrtype)` one record set can put on the wire, read back
/// off the ENCODERS.
///
/// All six encoders `Service::poll_transmit` reaches for are run and their
/// output PARSED, so this cannot drift from what the crate actually emits the
/// way a restated list of owner names would. `write_announce_filtered` is
/// covered by `write_announce`: known-answer suppression only removes records,
/// never moves one to another owner.
fn wire_owner_types(records: &ServiceRecords) -> std::vec::Vec<(Name, ResourceType)> {
  use crate::{service::respond, wire::MessageReader};
  let meta = meta_name();
  let mut out = std::vec::Vec::new();
  let mut buf = std::vec![0u8; 8192];

  let absorb = |bytes: &[u8], out: &mut std::vec::Vec<(Name, ResourceType)>| {
    let reader = MessageReader::try_parse(bytes).unwrap();
    for rec in reader
      .answers()
      .chain(reader.authority())
      .chain(reader.additional())
    {
      let owner = Name::from_wire_labels(rec.name().labels()).unwrap();
      out.push((owner, rec.rtype()));
    }
  };

  let n = respond::write_probe(records, &mut buf).unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  let (n, _) = respond::write_announce(records, &mut buf).unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  let n = respond::write_meta_response(records, &meta, &mut buf).unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  let n = respond::write_legacy_meta_response(
    records,
    7,
    &meta,
    ResourceType::Ptr,
    ResourceClass::In,
    &mut buf,
  )
  .unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  let (n, _) = respond::write_legacy_response(
    records,
    7,
    records.instance(),
    ResourceType::Any,
    ResourceClass::In,
    &mut buf,
  )
  .unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  let n = respond::write_goodbye(
    records,
    &mut buf,
    true,
    true,
    true,
    &respond::EmittedSubtypes::All,
    true,
    records.a_addrs_slice().iter().copied(),
    records.aaaa_addrs_slice().iter().copied(),
    true,
    true,
    true,
  )
  .unwrap();
  absorb(buf.get(..n).unwrap(), &mut out);
  out
}

/// THE RFC 6762 §6.1 INVARIANT, over a whole endpoint.
///
/// > A responder MUST only generate negative responses to queries for which it
/// > has legitimate ownership of the name, rrtype, and rrclass in question, and
/// > can legitimately assert that no record with that name, rrtype, and
/// > rrclass exists.
///
/// So for every route, the set of rrtypes THIS ENDPOINT would land at that
/// route's instance name — across every route's records and every encoder, the
/// meta PTRs included — must equal the bitmap that route asserts there,
/// EXACTLY. Anything landing there that the bitmap omits is #145 or #147;
/// anything the bitmap names that never lands is a negative answer withheld.
///
/// NSEC itself is excluded from the landed set: the §6.1 record is the negative
/// answer, not one of the records it vouches for, and RFC 6762's own examples
/// do not name it in its bitmap. Whether it should is a separate question from
/// this invariant.
///
/// # A WITHDRAWING route asserts its own bitmap and lands nothing on anyone else
///
/// The lifecycle is asymmetric and the invariant has to be read the same way, or
/// it would flag the very handover the endpoint is designed to allow:
///
/// * a withdrawing route's §6.1 NSEC is still in peer caches until its §10.1
///   TTL=0 goodbye (#146) drains, so its bitmap is still ASSERTED and still has
///   to be exact while withdrawing — that is what keeps its instance name
///   reserved until withdrawal completes;
/// * everything it can still SEND at any OTHER route's name is that goodbye —
///   TTL=0, a deletion — so it LANDS nothing there. Reading its retracted
///   addresses as live is what would make a replacement taking over its host
///   name look like a violation.
///
/// Its own records are still counted at its OWN names: they were announced with
/// a full TTL alongside the NSEC that names them, and both are resident in the
/// same caches.
fn assert_nsec_bitmaps_are_exact(e: &TestEndp) {
  let wire: std::vec::Vec<(usize, bool, Name, ResourceType)> = e
    .services
    .iter()
    .flat_map(|(key, route)| {
      let withdrawing = route.withdrawing;
      wire_owner_types(route.proto.records())
        .into_iter()
        .map(move |(owner, rtype)| (key, withdrawing, owner, rtype))
    })
    .collect();
  assert_nsec_bitmaps_against_wire(e, &wire);
}

fn assert_nsec_bitmaps_against_wire(
  e: &TestEndp,
  wire: &[(usize, bool, Name, ResourceType)],
) {
  for (owner_key, route) in e.services.iter() {
    let records = route.proto.records();
    let mut landed: std::vec::Vec<u16> = wire
      .iter()
      .filter(|(src, src_withdrawing, owner, rtype)| {
        *rtype != ResourceType::Nsec
          && owner.same_owner(records.instance())
          && (*src == owner_key || !*src_withdrawing)
      })
      .map(|(_, _, _, rtype)| rtype.to_u16())
      .collect();
    landed.sort_unstable();
    landed.dedup();
    let mut asserted: std::vec::Vec<u16> = crate::service::respond::emitted_nsec_types(records)
      .into_iter()
      .map(ResourceType::to_u16)
      .collect();
    asserted.sort_unstable();
    asserted.dedup();
    assert_eq!(
      landed,
      asserted,
      "the §6.1 bitmap at `{}` must name exactly what this endpoint puts there; \
       routes = {:?}",
      records.instance(),
      e.services
        .iter()
        .map(|(_, r)| (
          r.name().as_str().to_string(),
          r.host().as_str().to_string(),
          r.service_type().as_str().to_string()
        ))
        .collect::<std::vec::Vec<_>>()
    );
  }
}

/// Same invariant check as [`assert_nsec_bitmaps_are_exact`], using the
/// pre-parsed encoder outputs for each fixed sweep candidate so the exhaustive
/// sweeps do not re-encode and re-parse the same 288 static record sets
/// hundreds of thousands of times.
fn assert_nsec_bitmaps_are_exact_cached(
  e: &TestEndp,
  handle_cases: &[(ServiceHandle, usize)],
  wire_table: &[std::vec::Vec<(Name, ResourceType)>],
) {
  let mut wire: std::vec::Vec<(usize, bool, Name, ResourceType)> = std::vec::Vec::new();
  for (key, route) in e.services.iter() {
    let case_idx = handle_cases
      .iter()
      .find_map(|&(h, idx)| (h == route.handle()).then_some(idx))
      .expect("every route in the sweep came from a known case index");
    for (owner, rtype) in &wire_table[case_idx] {
      wire.push((key, route.withdrawing, owner.clone(), *rtype));
    }
  }
  assert_nsec_bitmaps_against_wire(e, &wire);
}

/// Every candidate registration the sweeps draw from.
///
/// The names are chosen so that each role can COLLIDE with each other role: an
/// instance name that is another case's service type (`_a._tcp.local.` under
/// `_tcp.local.`), one that is another case's subtype browse name
/// (`_p._sub._a._tcp.local.` under `_sub._a._tcp.local.`), one that is the
/// DNS-SD meta-query name, hosts drawn from every one of those, and the
/// instance-is-host case (`""`). Families range over all four combinations so
/// exception (2)'s tightening is exercised in both directions.
#[cfg(not(miri))]
fn owner_cases() -> std::vec::Vec<OwnerCase> {
  const TYPED: [(&str, &str); 6] = [
    ("_a._tcp.local.", "x._a._tcp.local."),
    ("_a._tcp.local.", "y._a._tcp.local."),
    ("_b._tcp.local.", "x._b._tcp.local."),
    ("_dns-sd._udp.local.", DNS_SD_META_QUERY_NAME),
    ("_tcp.local.", "_a._tcp.local."),
    ("_sub._a._tcp.local.", "_p._sub._a._tcp.local."),
  ];
  const HOSTS: [&str; 6] = [
    "", // exception (1): the instance's own name
    "h.local.",
    "x._a._tcp.local.",
    "_a._tcp.local.",
    "_p._sub._a._tcp.local.",
    DNS_SD_META_QUERY_NAME,
  ];
  const SUBTYPES: [&[&str]; 2] = [&[], &["_p"]];
  const FAMILIES: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

  let mut cases = std::vec::Vec::new();
  for (service_type, instance) in TYPED {
    for host in HOSTS {
      for subtypes in SUBTYPES {
        for (a, aaaa) in FAMILIES {
          cases.push(OwnerCase {
            service_type,
            instance,
            host,
            subtypes,
            a,
            aaaa,
          });
        }
      }
    }
  }
  cases
}

/// Compact representative sweep matrix under Miri so Stacked and Tree Borrows
/// still exercise every role collision, exception (1)/(2) family subset, and
/// withdrawing transition well within the per-test Miri budget.
#[cfg(miri)]
fn owner_cases() -> std::vec::Vec<OwnerCase> {
  std::vec![
    // Instance == host with various family sets (Exception 1 & 2 superset/subset)
    OwnerCase { service_type: "_a._tcp.local.", instance: "x._a._tcp.local.", host: "", subtypes: &["_p"], a: true, aaaa: true },
    OwnerCase { service_type: "_a._tcp.local.", instance: "x._a._tcp.local.", host: "", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_a._tcp.local.", instance: "x._a._tcp.local.", host: "h.local.", subtypes: &["_p"], a: true, aaaa: false },
    // Sibling taking x._a as host with subset, superset, and disjoint families
    OwnerCase { service_type: "_a._tcp.local.", instance: "y._a._tcp.local.", host: "x._a._tcp.local.", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_a._tcp.local.", instance: "y._a._tcp.local.", host: "x._a._tcp.local.", subtypes: &[], a: false, aaaa: true },
    OwnerCase { service_type: "_a._tcp.local.", instance: "y._a._tcp.local.", host: "x._a._tcp.local.", subtypes: &[], a: true, aaaa: true },
    OwnerCase { service_type: "_a._tcp.local.", instance: "y._a._tcp.local.", host: "h.local.", subtypes: &[], a: false, aaaa: true },
    // Distinct service type sharing host / colliding PTR owner
    OwnerCase { service_type: "_b._tcp.local.", instance: "x._b._tcp.local.", host: "h.local.", subtypes: &[], a: false, aaaa: false },
    OwnerCase { service_type: "_b._tcp.local.", instance: "x._b._tcp.local.", host: "_a._tcp.local.", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_b._tcp.local.", instance: "x._b._tcp.local.", host: "_p._sub._a._tcp.local.", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_b._tcp.local.", instance: "x._b._tcp.local.", host: DNS_SD_META_QUERY_NAME, subtypes: &[], a: true, aaaa: false },
    // Instance colliding with meta name, service type, and subtype browse name
    OwnerCase { service_type: "_dns-sd._udp.local.", instance: DNS_SD_META_QUERY_NAME, host: "h.local.", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_tcp.local.", instance: "_a._tcp.local.", host: "h.local.", subtypes: &[], a: true, aaaa: false },
    OwnerCase { service_type: "_sub._a._tcp.local.", instance: "_p._sub._a._tcp.local.", host: "h.local.", subtypes: &[], a: true, aaaa: false },
  ]
}

/// #145 AND #147, CLOSED BY CONSTRUCTION: over every endpoint state the
/// registration API ADMITS from these candidates, every route's §6.1 bitmap is
/// exact.
///
/// Two sweeps, because the two failure modes have different shapes. The
/// ORDERED-PAIR sweep is exhaustive and covers both registration orders of
/// every pair — the asymmetry #147's guard has to avoid. The PERMUTATION sweep
/// offers the whole candidate list to one endpoint in many orders, so states
/// with three and more interacting routes are reached, which no pair can show.
///
/// Refused registrations are simply skipped: the property is about what the
/// endpoint ADMITS, and a guard that refused everything would pass it — which
/// is why the counters below require the sweeps to have admitted a substantial
/// number of multi-route states.
#[test]
fn every_record_at_an_instance_name_is_named_by_its_nsec() {
  let now = StdInstant::now();
  let cases = owner_cases();
  let wire_table: std::vec::Vec<std::vec::Vec<(Name, ResourceType)>> = cases
    .iter()
    .map(|c| wire_owner_types(owner_spec(c).records()))
    .collect();

  #[cfg(not(miri))]
  const PERM_SEEDS: u64 = 96;
  #[cfg(miri)]
  const PERM_SEEDS: u64 = 8;

  #[cfg(not(miri))]
  const MIN_PAIRS_WITH_TWO: usize = 1000;
  #[cfg(miri)]
  const MIN_PAIRS_WITH_TWO: usize = 20;

  #[cfg(not(miri))]
  const MIN_STATES_WITH_THREE: usize = 80;
  #[cfg(miri)]
  const MIN_STATES_WITH_THREE: usize = 4;

  #[cfg(not(miri))]
  const MIN_WITHDRAWN_ADMITTED: usize = 200;
  #[cfg(miri)]
  const MIN_WITHDRAWN_ADMITTED: usize = 10;

  #[cfg(not(miri))]
  const MIN_WITHDRAWING_STATES: usize = 80;
  #[cfg(miri)]
  const MIN_WITHDRAWING_STATES: usize = 4;

  let mut pairs_with_two = 0usize;
  for (i, first) in cases.iter().enumerate() {
    for (j, second) in cases.iter().enumerate() {
      let mut e = build_endpoint();
      let mut admitted = std::vec::Vec::new();
      for (idx, case) in [(i, first), (j, second)] {
        if let Ok(h) = e.try_register_service(owner_spec(case), now) {
          admitted.push((h, idx));
        }
      }
      if admitted.len() == 2 {
        pairs_with_two += 1;
      }
      assert_nsec_bitmaps_are_exact_cached(&e, &admitted, &wire_table);
    }
  }
  assert!(
    pairs_with_two > MIN_PAIRS_WITH_TWO,
    "the pair sweep must ADMIT a large number of two-route states, not merely \
     refuse everything (admitted {pairs_with_two})"
  );

  // A deterministic multiplicative-congruential shuffle: no rand dependency,
  // and a failing seed is reproducible from the test alone.
  let mut states_with_three = 0usize;
  for seed in 0u64..PERM_SEEDS {
    let mut order: std::vec::Vec<usize> = (0..cases.len()).collect();
    let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    for i in (1..order.len()).rev() {
      state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      let j = usize::try_from(state >> 33).unwrap() % (i + 1);
      order.swap(i, j);
    }
    let mut e = build_endpoint();
    let mut admitted = std::vec::Vec::new();
    for idx in order {
      if let Ok(h) = e.try_register_service(owner_spec(cases.get(idx).unwrap()), now) {
        admitted.push((h, idx));
      }
    }
    if admitted.len() >= 3 {
      states_with_three += 1;
    }
    assert_nsec_bitmaps_are_exact_cached(&e, &admitted, &wire_table);
  }
  assert!(
    states_with_three > MIN_STATES_WITH_THREE,
    "the permutation sweep must reach endpoint states with three or more live \
     routes (reached {states_with_three})"
  );

  // THE LIFECYCLE SWEEP. The two sweeps above build endpoints out of
  // REGISTRATIONS alone, so no state either of them can reach has a retiring
  // route in it — and the claim that the guard makes the bitmap exact applies
  // to every state the endpoint can be in, not only the ones registration can
  // build. Here the first candidate is established and then WITHDRAWN before
  // the second is offered, so the cross-role registrations a retirement opens
  // up are inside the state space: the withdrawing route's §6.1 NSEC is still
  // on the wire (it is not withdrawn by its own §10.1 goodbye — #146), while
  // its host, service type and subtype names are released for a replacement to
  // take.
  let mut withdrawn_then_admitted = 0usize;
  for (i, first) in cases.iter().enumerate() {
    for (j, second) in cases.iter().enumerate() {
      let mut e = build_endpoint();
      let Ok(retiring) = e.try_register_service(owner_spec(first), now) else {
        continue;
      };
      let mut admitted = std::vec![(retiring, i)];
      e.unregister_service(retiring, now);
      if let Ok(h) = e.try_register_service(owner_spec(second), now) {
        admitted.push((h, j));
        withdrawn_then_admitted += 1;
      }
      assert_nsec_bitmaps_are_exact_cached(&e, &admitted, &wire_table);
    }
  }
  assert!(
    withdrawn_then_admitted > MIN_WITHDRAWN_ADMITTED,
    "the lifecycle sweep must ADMIT a substantial number of registrations \
     ALONGSIDE a withdrawing route, or it proves only that everything is \
     refused (admitted {withdrawn_then_admitted})"
  );

  // And the same transition inside a MULTI-ROUTE endpoint, where a withdrawing
  // route coexists with live siblings that were admitted both before and after
  // it began retiring. Every third admitted registration retires the one before
  // it, so the states reached carry live and withdrawing routes together.
  let mut states_with_a_withdrawing_route = 0usize;
  for seed in 0u64..PERM_SEEDS {
    let mut order: std::vec::Vec<usize> = (0..cases.len()).collect();
    let mut state = seed
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(0x9E37_79B9_7F4A_7C15);
    for i in (1..order.len()).rev() {
      state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      let j = usize::try_from(state >> 33).unwrap() % (i + 1);
      order.swap(i, j);
    }
    let mut e = build_endpoint();
    let mut admitted = std::vec::Vec::new();
    let mut previous: Option<ServiceHandle> = None;
    let mut retired = 0usize;
    for idx in order {
      let Ok(handle) = e.try_register_service(owner_spec(cases.get(idx).unwrap()), now) else {
        continue;
      };
      admitted.push((handle, idx));
      if admitted.len().is_multiple_of(3)
        && let Some(h) = previous.take()
      {
        e.unregister_service(h, now);
        retired += 1;
      }
      previous = Some(handle);
    }
    if retired > 0 && admitted.len() >= 3 {
      states_with_a_withdrawing_route += 1;
    }
    assert_nsec_bitmaps_are_exact_cached(&e, &admitted, &wire_table);
  }
  assert!(
    states_with_a_withdrawing_route > MIN_WITHDRAWING_STATES,
    "the interleaved sweep must reach endpoint states holding a withdrawing \
     route beside live ones (reached {states_with_a_withdrawing_route})"
  );
}

/// A WITHDRAWING route keeps its INSTANCE name and gives up the other three.
///
/// Its §10.1 goodbye retracts the positive records at its host name and its PTR
/// owners, so a replacement may take those — that is the handover
/// `host_addresses_disagree` and `endpoint::relinquished` exist to make safe.
/// The goodbye does NOT retract the §6.1 NSEC at its instance name (#146), which
/// stays cacheable for its full TTL, so a sibling publishing A/AAAA or a PTR
/// there would sit under a negative answer nothing on the wire corrects.
#[test]
fn a_withdrawing_route_holds_its_instance_name_alone() {
  let now = StdInstant::now();
  let inst = "x._a._tcp.local.";

  // As a HOST name.
  let mut e = build_endpoint();
  let retiring = e
    .try_register_service(
      spec_of("_a._tcp.local.", inst, "xh.local.", &["_x"], true, false),
      now,
    )
    .unwrap();
  e.unregister_service(retiring, now);
  let err = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "y._a._tcp.local.",
        inst,
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, inst, crate::NameRole::Instance);

  // As a PTR owner — a service type whose PTRs would land at that same name.
  let err = e
    .try_register_service(
      spec_of(inst, "z.x._a._tcp.local.", "zh.local.", &[], true, false),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, inst, crate::NameRole::Instance);
  assert_nsec_bitmaps_are_exact(&e);

  // …and the three names it DOES give up. Its host, its service type and its
  // subtype browse name are all takeable as a replacement's instance name.
  for (service_type, instance) in [
    ("local.", "xh.local."),
    ("_tcp.local.", "_a._tcp.local."),
    ("_sub._a._tcp.local.", "_x._sub._a._tcp.local."),
  ] {
    let mut e = build_endpoint();
    let retiring = e
      .try_register_service(
        spec_of("_a._tcp.local.", inst, "xh.local.", &["_x"], true, false),
        now,
      )
      .unwrap();
    e.unregister_service(retiring, now);
    e.try_register_service(
      spec_of(service_type, instance, "rh.local.", &[], true, false),
      now,
    )
    .unwrap_or_else(|err| panic!("a withdrawing route releases `{instance}`; got {err:?}"));
    assert_nsec_bitmaps_are_exact(&e);
  }
}

/// The same rule for the OTHER retiring state: a detached rename-collision
/// goodbye that still HOLDS its instance name. `try_register_service` already
/// refused an equal INSTANCE name; what the owner set adds is the cross-role
/// half, which is the same NSEC-on-the-wire warrant.
#[test]
fn a_detached_name_holding_goodbye_holds_its_name_in_every_role() {
  let now = StdInstant::now();
  let held = "Printer._ipp._tcp.local.";
  let enqueue = |e: &mut TestEndp| {
    e.enqueue_rename_withdrawal(
      crate::service::RenameGoodbyeHandoff::announced(
        ServiceRecords::new(
          Name::try_from_str("_ipp._tcp.local.").unwrap(),
          Name::try_from_str(held).unwrap(),
          Name::try_from_str("printer.local.").unwrap(),
          631,
          120,
        ),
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
      ),
      now,
      true, // holds_name
    );
  };

  // As a HOST name.
  let mut e = build_endpoint();
  enqueue(&mut e);
  let err = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "y._a._tcp.local.",
        held,
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, held, crate::NameRole::Instance);

  // As a SERVICE TYPE.
  let err = e
    .try_register_service(
      spec_of(
        held,
        "z.Printer._ipp._tcp.local.",
        "zh.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, held, crate::NameRole::Instance);

  // As a §7.1 SUBTYPE browse name: `_p._sub._x._tcp.local.` is what a `_p`
  // subtype of `_x._tcp.local.` browses at, so a held name of that shape is a
  // PTR owner a spec can reach for.
  let sub_held = "_p._sub._x._tcp.local.";
  let mut e = build_endpoint();
  e.enqueue_rename_withdrawal(
    crate::service::RenameGoodbyeHandoff::announced(
      ServiceRecords::new(
        Name::try_from_str("_sub._x._tcp.local.").unwrap(),
        Name::try_from_str(sub_held).unwrap(),
        Name::try_from_str("printer.local.").unwrap(),
        631,
        120,
      ),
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
    ),
    now,
    true,
  );
  let err = e
    .try_register_service(
      spec_of(
        "_x._tcp.local.",
        "q._x._tcp.local.",
        "qh.local.",
        &["_p"],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, sub_held, crate::NameRole::Instance);
}

/// Exception (2) is a SUBSET rule, not an equality one, and the superset side is
/// always the route that owns the name as its INSTANCE name.
///
/// A host-only sibling publishing FEWER families than the instance owner adds no
/// rrtype the owner's bitmap omits, and its absent RRset is one
/// `host_addresses_disagree` does not compare either. Rejecting it banned a
/// configuration that is safe in one direction because it is unsafe in the
/// other.
#[test]
fn a_shared_host_that_is_an_instance_name_admits_a_family_subset() {
  let now = StdInstant::now();
  let shared = "x._a._tcp.local.";

  // The instance owner has BOTH families; the host-only sibling has one. Both
  // registration orders, because the rule names the instance owner rather than
  // the incoming spec.
  for owner_first in [true, false] {
    let mut e = build_endpoint();
    let owner = spec_of("_a._tcp.local.", shared, shared, &[], true, true);
    let sibling = spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      shared,
      &[],
      true,
      false,
    );
    let (a, b) = if owner_first {
      (owner, sibling)
    } else {
      (sibling, owner)
    };
    e.try_register_service(a, now).unwrap();
    e.try_register_service(b, now).unwrap_or_else(|err| {
      panic!("a host-only sibling inside the instance owner's families is safe; got {err:?}")
    });
    assert_nsec_bitmaps_are_exact(&e);
  }

  // The other direction stays refused: the sibling would put AAAA under a
  // bitmap that names only A.
  for owner_first in [true, false] {
    let mut e = build_endpoint();
    let owner = spec_of("_a._tcp.local.", shared, shared, &[], true, false);
    let sibling = spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      shared,
      &[],
      true,
      true,
    );
    let (a, b, held_as) = if owner_first {
      (owner, sibling, crate::NameRole::Instance)
    } else {
      (sibling, owner, crate::NameRole::Host)
    };
    e.try_register_service(a, now).unwrap();
    let err = e.try_register_service(b, now).unwrap_err();
    assert_role_taken(err, shared, held_as);
    assert_nsec_bitmaps_are_exact(&e);
  }
}

/// The rename may land on its OWN host name when no sibling makes the merge
/// unsafe — and must still refuse it when one does.
///
/// Refusing it unconditionally spends a rename attempt on a configuration
/// registration would have admitted, and rename attempts are not free: the
/// suffix grows the instance label against a hard 63-byte limit.
///
/// The host names here sit under the renaming route's own service type, so the
/// state each rename produces is one a real §8.1 rename could have reached —
/// its generator only ever yields `<label>.<service type>`.
#[test]
fn a_rename_may_land_on_its_own_host_only_when_no_sibling_forbids_it() {
  let now = StdInstant::now();
  let own_host = "xh._a._tcp.local.";

  // No sibling touches the host name — exception (1), and nothing else to
  // widen the bitmap that name acquires.
  let mut e = build_endpoint();
  let subject = e
    .try_register_service(
      spec_of("_a._tcp.local.", "x._a._tcp.local.", own_host, &[], true, true),
      now,
    )
    .unwrap();
  assert!(
    e.rename_service_for_test(subject, Name::try_from_str(own_host).unwrap()),
    "an unshared own host name is a name the rename may take"
  );
  assert_nsec_bitmaps_are_exact(&e);

  // A sibling SHARING the host name with families INSIDE the renaming route's
  // is still safe: everything it puts there is named by the bitmap that name
  // acquires. This is `shared_host_admissible`'s `(Host, Instance)` arm, asked
  // of the state the rename would produce.
  let mut e = build_endpoint();
  let subject = e
    .try_register_service(
      spec_of("_a._tcp.local.", "x._a._tcp.local.", own_host, &[], true, true),
      now,
    )
    .unwrap();
  e.try_register_service(
    spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      own_host,
      &[],
      true,
      false,
    ),
    now,
  )
  .unwrap();
  assert!(
    e.rename_service_for_test(subject, Name::try_from_str(own_host).unwrap()),
    "a sibling inside our families does not forbid the merge"
  );
  assert_nsec_bitmaps_are_exact(&e);

  // A sibling publishing a family the renaming route does NOT: refused, because
  // the bitmap that name acquires would deny the sibling's AAAA.
  let mut e = build_endpoint();
  let subject = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "x._a._tcp.local.",
        own_host,
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap();
  e.try_register_service(
    spec_of(
      "_a._tcp.local.",
      "y._a._tcp.local.",
      own_host,
      &[],
      false,
      true,
    ),
    now,
  )
  .unwrap();
  assert!(
    !e.rename_service_for_test(subject, Name::try_from_str(own_host).unwrap()),
    "a sibling publishing a family we do not still forbids the merge"
  );
  assert_nsec_bitmaps_are_exact(&e);

  // A sibling that holds the name as its OWN INSTANCE name — exception (2),
  // which registration admits — forbids it outright: landing there would give
  // one endpoint two routes at one instance name.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of("_a._tcp.local.", own_host, own_host, &[], true, true),
    now,
  )
  .unwrap();
  let subject = e
    .try_register_service(
      spec_of(
        "_a._tcp.local.",
        "x._a._tcp.local.",
        own_host,
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap();
  assert!(
    !e.rename_service_for_test(subject, Name::try_from_str(own_host).unwrap()),
    "a name a sibling already holds as its instance name is never free"
  );
  assert_nsec_bitmaps_are_exact(&e);
}

/// The exhaustion the unconditional entry caused, end to end: every suffix but
/// the route's own host name is taken, and the next one exceeds the 63-byte DNS
/// label limit — so refusing the safe one terminated the service as
/// `Conflicting` instead of renaming it.
#[test]
fn a_rename_reaches_its_own_host_rather_than_exhausting_the_label_limit() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let base: std::string::String = core::iter::repeat_n('b', 61).collect();
  let instance = Name::try_from_str(&std::format!("{base}._a._tcp.local.")).unwrap();
  // 61 + "-1" is exactly 63 bytes; "-10" would be 64 and is not a DNS label.
  let own_host = std::format!("{base}-1._a._tcp.local.");

  let mut recs = ServiceRecords::new(
    Name::try_from_str("_a._tcp.local.").unwrap(),
    instance.clone(),
    Name::try_from_str(&own_host).unwrap(),
    80,
    120,
  );
  recs.add_a(SWEEP_A);
  let subject = e
    .try_register_service(ServiceSpec::new(recs), now)
    .unwrap();

  // Every remaining single-digit suffix is a sibling's instance name.
  for n in 2..=9u32 {
    e.try_register_service(
      spec_of(
        "_a._tcp.local.",
        &std::format!("{base}-{n}._a._tcp.local."),
        "sib.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap();
  }

  let probed_at = probe_once_confirmed(&mut e, subject, now);
  let mut buf = std::vec![0u8; 1024];
  let target = Name::try_from_str("elsewhere.local.").unwrap();
  let n = build_instance_srv_response(&mut buf, &instance, 9999, &target);
  assert_eq!(
    deliver_to_service(&mut e, subject, &buf[..n], probed_at),
    1,
    "precondition: the §8.1 defence reaches the service being renamed"
  );
  e.handle_service_timeout(subject, probed_at).unwrap();

  assert_ne!(
    svc_state(&e, subject),
    crate::ServiceState::Conflicting,
    "the rename must find a name rather than terminating the service"
  );
  assert_eq!(
    e.service(subject).unwrap().name().as_str(),
    own_host,
    "the only free suffix is the route's own host name, and it is safe here"
  );
  assert_nsec_bitmaps_are_exact(&e);
}

/// A rename must never regenerate the name it was just required to relinquish.
///
/// `rename_with_suffix` STRIPS an existing `-N` before appending its own, so a
/// counter starting at zero turned `base-1` back into `base-1` on the first
/// defeat — and `NamesInUse` cannot catch it, because a route never holds its
/// own instance name against itself. The name was then accepted, `set_instance`
/// was a no-op, and `drain_rename_goodbye` marked the old-name handoff
/// `holds_name`: a detached TTL=0 goodbye for the very records the live service
/// was at that moment re-probing.
#[test]
fn a_rename_never_regenerates_the_name_it_just_gave_up() {
  let now = StdInstant::now();
  let mut e = build_endpoint();
  let instance = Name::try_from_str("WebServer-1._ipp._tcp.local.").unwrap();
  let target = Name::try_from_str("server.local.").unwrap();
  let handle = register_probing_successor(
    &mut e,
    &instance,
    &target,
    80,
    Ipv4Addr::new(10, 0, 0, 1),
    now,
  );

  let probed_at = probe_once_confirmed(&mut e, handle, now);
  let mut buf = std::vec![0u8; 512];
  let n = build_instance_srv_response(&mut buf, &instance, 9999, &target);
  assert_eq!(
    deliver_to_service(&mut e, handle, &buf[..n], probed_at),
    1,
    "precondition: the §8.1 defence reaches the service being renamed"
  );
  e.handle_service_timeout(handle, probed_at).unwrap();

  let renamed = e.service(handle).unwrap().name().clone();
  assert!(
    !renamed.same_owner(&instance),
    "the contested name must actually be given up, not regenerated"
  );
  assert!(
    renamed.same_owner(&Name::try_from_str("WebServer-2._ipp._tcp.local.").unwrap()),
    "the counter is seeded past the suffix the label already carried; got {renamed}"
  );

  // And nothing HOLDS the live service's name: a held detached goodbye retracts
  // PTR/SRV/TXT for the owner it names, which here would be the owner the
  // service is re-probing.
  let held: std::vec::Vec<std::string::String> = e
    .withdrawals
    .iter()
    .filter(|(_, item)| item.route.is_none() && item.holds_name)
    .map(|(_, item)| item.records.instance().as_str().to_string())
    .collect();
  assert!(
    held.is_empty(),
    "a rename that MOVED leaves a reclaimable old name, never a held one: {held:?}"
  );
}

/// Regression for #146 + surviving-rename detached-goodbye cross-role guard:
///
/// An announced `instance == host` IPv4-only service (`Desk._ipp._tcp.local.`)
/// suffers a §8.1/§9 conflict and renames to `Desk-1._ipp._tcp.local.`, keeping
/// `host = Desk._ipp._tcp.local.` and leaving a surviving (`holds_name = false`)
/// detached goodbye for `Desk._ipp._tcp.local.`.
///
/// While that detached goodbye is still draining:
/// - registering an IPv6-only sibling with `host = Desk._ipp._tcp.local.` is
///   rejected (`NameRoleTaken(..., Instance)`);
/// - registering a service whose `service_type` is `Desk._ipp._tcp.local.` is
///   rejected (`NameRoleTaken(..., Instance)`);
/// - the detached goodbye emits the previously emitted instance NSEC with
///   TTL=0 in Additional, which clamps a peer's cached NSEC to 1 s on receive;
/// - once the detached goodbye drains, the IPv6-only sibling is admitted.
/// - meanwhile, same-instance reclaim (including `instance == host`) remains
///   admissible while the surviving rename's detached goodbye is still draining.
#[test]
fn surviving_rename_blocks_cross_role_reuse_until_ttl0_nsec_goodbye_drains() {
  use crate::wire::{MessageReader, ResourceClass, ResourceType};

  let mut now = StdInstant::now();
  let mut e = build_endpoint();
  let desk = Name::try_from_str("Desk._ipp._tcp.local.").unwrap();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let peer_src: SocketAddr = "192.168.1.50:5353".parse().unwrap();

  let mut recs = ServiceRecords::new(stype.clone(), desk.clone(), desk.clone(), 631, 120);
  recs.add_a(SWEEP_A);
  let h = e.try_register_service(ServiceSpec::new(recs), now).unwrap();

  // Drive to first confirmed announcement so the instance NSEC `{A, TXT, SRV}`
  // goes out on both families, and feed that announcement into a peer cache.
  let mut peer = build_endpoint();
  let mut buf = std::vec![0u8; 4096];
  let mut saw_announce_nsec = false;
  for _ in 0..24 {
    now = e.poll_service_timeout(h).unwrap_or(now).max(now);
    e.handle_service_timeout(h, now).unwrap();
    while let Ok(Some(tx)) = e.poll_service_transmit(h, now, &mut buf) {
      let bytes = buf.get(..tx.size()).unwrap();
      let r = MessageReader::try_parse(bytes).unwrap();
      if r.header().flags().is_response()
        && r
          .additional()
          .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() > 0)
      {
        saw_announce_nsec = true;
        let _ = peer
          .handle(now, Received::new(peer_src, bytes, Provenance::NotFromUs))
          .unwrap();
      }
      e.note_service_delivery(h, now, TransmitDelivery::ALL);
    }
    if saw_announce_nsec {
      break;
    }
  }
  assert!(
    saw_announce_nsec,
    "precondition: announcement emitted positive-TTL NSEC"
  );
  assert!(
    peer
      .cache
      .contains(&desk, ResourceType::Nsec, ResourceClass::In),
    "precondition: peer cached Desk's NSEC"
  );

  // Trigger a §9 conflict at `Desk._ipp._tcp.local.` so `h` renames to `Desk-1`
  // while keeping `host = Desk._ipp._tcp.local.` and queuing a surviving
  // (`holds_name = false`) detached goodbye for `Desk._ipp._tcp.local.`.
  let conflict_target = Name::try_from_str("elsewhere.local.").unwrap();
  let mut cbuf = std::vec![0u8; 1024];
  let cn = build_instance_srv_response(&mut cbuf, &desk, 9999, &conflict_target);
  assert_eq!(deliver_to_service(&mut e, h, &cbuf[..cn], now), 1);
  // Service reverts to Init; drive its first probe and defeat it so it renames.
  let probed_at = probe_once_confirmed(&mut e, h, now);
  now = probed_at;
  assert_eq!(deliver_to_service(&mut e, h, &cbuf[..cn], now), 1);
  e.handle_service_timeout(h, now).unwrap();

  assert_eq!(
    e.service(h).unwrap().name().as_str(),
    "desk-1._ipp._tcp.local.",
    "service renamed away from Desk"
  );
  assert!(
    e.detached_withdrawal_owed_for(&desk).is_some(),
    "surviving rename queued a detached goodbye for Desk"
  );

  // While the detached goodbye is draining:
  // (1) IPv6-only sibling sharing `host = Desk._ipp._tcp.local.` is REJECTED.
  let err = e
    .try_register_service(
      spec_of(
        "_ipp._tcp.local.",
        "Other._ipp._tcp.local.",
        desk.as_str(),
        &[],
        false,
        true,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, desk.as_str(), crate::NameRole::Instance);

  // (2) Because `h` still holds `Desk` as its live host after renaming its
  // instance to `Desk-1`, trying to use `Desk` as a PTR owner is rejected as
  // `NameRole::Host`. Verify separately below that a surviving rename with a
  // distinct host rejects BOTH Host and PtrOwner strictly as `NameRole::Instance`
  // solely from the draining detached goodbye until its TTL=0 NSEC finishes.
  let err = e
    .try_register_service(
      spec_of(
        desk.as_str(),
        "sub.Desk._ipp._tcp.local.",
        "subhost.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, desk.as_str(), crate::NameRole::Host);

  // Separate-host surviving rename: no live route holds `Desk` in any role;
  // ONLY the surviving-rename detached goodbye holds `Desk` as `Instance`.
  {
    let mut e_sep = build_endpoint();
    let sep_host = Name::try_from_str("sep.local.").unwrap();
    let mut sep_recs = ServiceRecords::new(stype.clone(), desk.clone(), sep_host, 631, 120);
    sep_recs.add_a(SWEEP_A);
    e_sep.enqueue_rename_withdrawal(
      crate::service::RenameGoodbyeHandoff::announced(
        sep_recs,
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
          std::vec::Vec::new(),
          std::vec::Vec::new(),
        ),
      ),
      now,
      false,
    );
    let err_host = e_sep
      .try_register_service(
        spec_of(
          "_ipp._tcp.local.",
          "HostUser._ipp._tcp.local.",
          desk.as_str(),
          &[],
          true,
          false,
        ),
        now,
      )
      .unwrap_err();
    assert_role_taken(err_host, desk.as_str(), crate::NameRole::Instance);

    let err_ptr = e_sep
      .try_register_service(
        spec_of(
          desk.as_str(),
          "sub.Desk._ipp._tcp.local.",
          "subhost.local.",
          &[],
          true,
          false,
        ),
        now,
      )
      .unwrap_err();
    assert_role_taken(err_ptr, desk.as_str(), crate::NameRole::Instance);
  }

  // (3) Same-instance reclaim (including Exception 1 `instance == host` with
  // superset families) stays ADMISSIBLE on a fresh clone of this state.
  // Verify on a parallel endpoint so we still drain `e`'s detached goodbye below.
  {
    let mut e2 = build_endpoint();
    let mut recs2 = ServiceRecords::new(stype.clone(), desk.clone(), desk.clone(), 631, 120);
    recs2.add_a(SWEEP_A);
    e2.enqueue_rename_withdrawal(
      crate::service::RenameGoodbyeHandoff::announced(
        recs2.clone(),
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
          std::vec::Vec::new(),
          std::vec::Vec::new(),
        ),
      ),
      now,
      false,
    );
    e2.try_register_service(ServiceSpec::new(recs2), now)
      .expect("same-instance Exception 1 reclaim of a surviving rename must succeed");
  }

  // Drain the detached goodbye; verify it carries a TTL=0 NSEC in Additional
  // and that feeding it to `peer` clamps the cached NSEC to expire after 1 s.
  let mut saw_ttl0_nsec = false;
  let mut done: std::vec::Vec<ServiceHandle> = std::vec::Vec::new();
  for _ in 0..10 {
    if e.detached_withdrawal_owed_for(&desk).is_none() {
      break;
    }
    if let Some(tx) = e.poll_withdrawal_transmit(now, &mut buf) {
      let bytes = buf.get(..tx.len()).unwrap();
      let r = MessageReader::try_parse(bytes).unwrap();
      if r
        .additional()
        .any(|rr| rr.rtype() == ResourceType::Nsec && rr.ttl() == 0)
      {
        saw_ttl0_nsec = true;
        let _ = peer
          .handle(now, Received::new(peer_src, bytes, Provenance::NotFromUs))
          .unwrap();
      }
      e.note_withdrawal_sends(
        tx.token(),
        now,
        super::super::WithdrawalSend::Sent,
        super::super::WithdrawalSend::Sent,
      );
      e.drain_completed_withdrawals(now, &mut done);
    }
    now = now
      .checked_add_duration(super::super::WITHDRAWAL_INTERVAL)
      .unwrap();
  }
  assert!(
    saw_ttl0_nsec,
    "detached goodbye must emit TTL=0 NSEC in Additional (#146)"
  );
  assert!(
    e.detached_withdrawal_owed_for(&desk).is_none(),
    "detached goodbye finished draining"
  );
  // After RFC 6762 §10.1's 1-second clamp passes, peer's cached NSEC expires.
  let after_clamp = now
    .checked_add_duration(core::time::Duration::from_secs(2))
    .unwrap();
  peer.cache.sweep_expired(after_clamp);
  assert!(
    !peer
      .cache
      .contains(&desk, ResourceType::Nsec, ResourceClass::In),
    "TTL=0 NSEC goodbye must evict the peer's cached negative entry"
  );

  // Now that the detached goodbye has drained, the IPv6-only sibling sharing
  // `host = Desk._ipp._tcp.local.` is admitted cleanly.
  e.try_register_service(
    spec_of(
      "_ipp._tcp.local.",
      "Other._ipp._tcp.local.",
      desk.as_str(),
      &[],
      false,
      true,
    ),
    now,
  )
  .expect("IPv6-only sibling is admitted once Desk's detached NSEC goodbye has drained");
  assert_nsec_bitmaps_are_exact(&e);
}

/// Intra-spec Host vs PtrOwner check: even on an empty endpoint, a spec whose
/// `host` equals its own `service_type` or any of its own subtype browse names
/// is rejected with `NameRoleTaken(_, PtrOwner)`, while `instance == host`
/// (exception 1) remains admitted.
#[test]
fn registration_rejects_host_equal_to_own_ptr_owners() {
  let now = StdInstant::now();

  // Case-insensitive `host == service_type` on an empty endpoint.
  let mut e = build_endpoint();
  let err = e
    .try_register_service(
      spec_of(
        "_ipp._tcp.local.",
        "Printer._ipp._tcp.local.",
        "_IPP._TCP.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(err, "_IPP._TCP.local.", crate::NameRole::PtrOwner);

  // `host == subtype` browse name on an empty endpoint.
  let mut e = build_endpoint();
  let err = e
    .try_register_service(
      spec_of(
        "_ipp._tcp.local.",
        "Printer._ipp._tcp.local.",
        "_universal._sub._ipp._tcp.local.",
        &["_universal"],
        true,
        false,
      ),
      now,
    )
    .unwrap_err();
  assert_role_taken(
    err,
    "_universal._sub._ipp._tcp.local.",
    crate::NameRole::PtrOwner,
  );

  // Control: Exception (1) (`instance == host`) still succeeds.
  let mut e = build_endpoint();
  e.try_register_service(
    spec_of(
      "_ipp._tcp.local.",
      "Printer._ipp._tcp.local.",
      "Printer._ipp._tcp.local.",
      &["_universal"],
      true,
      false,
    ),
    now,
  )
  .expect("instance == host (exception 1) remains admitted");
  assert_nsec_bitmaps_are_exact(&e);
}

/// Suffix seeding falls back to shorter/lower suffixes (`1..seed`) instead of
/// retiring into `Conflicting` when advancing past `seed` hits the 63-byte DNS
/// label limit or the `u32::MAX` ceiling, and retires cleanly only when every
/// fitting suffix is genuinely exhausted.
#[test]
fn rename_falls_back_to_shorter_suffixes_at_label_limit_and_u32_ceiling() {
  let now = StdInstant::now();
  let base61: std::string::String = core::iter::repeat_n('b', 61).collect();

  // (1) `<61 'b's>-9`: advancing to `-10` is 64 bytes (`LabelTooLong`);
  // fallback picks `-1` (63 bytes).
  {
    let mut e = build_endpoint();
    let inst = Name::try_from_str(&std::format!("{base61}-9._ipp._tcp.local.")).unwrap();
    let target = Name::try_from_str("h.local.").unwrap();
    let h = register_probing_successor(&mut e, &inst, &target, 80, SWEEP_A, now);
    let probed_at = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 512];
    let n = build_instance_srv_response(&mut buf, &inst, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n], probed_at), 1);
    e.handle_service_timeout(h, probed_at).unwrap();
    assert_ne!(svc_state(&e, h), crate::ServiceState::Conflicting);
    assert_eq!(
      e.service(h).unwrap().name().as_str(),
      std::format!("{base61}-1._ipp._tcp.local.")
    );
  }

  // (2) `web-4294967295` (`u32::MAX`): `checked_add(1)` overflows; fallback
  // picks `web-1`.
  {
    let mut e = build_endpoint();
    let inst = Name::try_from_str("web-4294967295._ipp._tcp.local.").unwrap();
    let target = Name::try_from_str("h.local.").unwrap();
    let h = register_probing_successor(&mut e, &inst, &target, 80, SWEEP_A, now);
    let probed_at = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 512];
    let n = build_instance_srv_response(&mut buf, &inst, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n], probed_at), 1);
    e.handle_service_timeout(h, probed_at).unwrap();
    assert_ne!(svc_state(&e, h), crate::ServiceState::Conflicting);
    assert_eq!(
      e.service(h).unwrap().name().as_str(),
      "web-1._ipp._tcp.local."
    );
  }

  // (3) `web-4294967294` with `web-4294967295` taken: phase 1 sees `-4294967295`
  // taken, hits overflow on next step, and fallback picks `web-1`.
  {
    let mut e = build_endpoint();
    let inst = Name::try_from_str("web-4294967294._ipp._tcp.local.").unwrap();
    let target = Name::try_from_str("h.local.").unwrap();
    e.try_register_service(
      spec_of(
        "_ipp._tcp.local.",
        "web-4294967295._ipp._tcp.local.",
        "sib.local.",
        &[],
        true,
        false,
      ),
      now,
    )
    .unwrap();
    let h = register_probing_successor(&mut e, &inst, &target, 80, SWEEP_A, now);
    let probed_at = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 512];
    let n = build_instance_srv_response(&mut buf, &inst, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n], probed_at), 1);
    e.handle_service_timeout(h, probed_at).unwrap();
    assert_ne!(svc_state(&e, h), crate::ServiceState::Conflicting);
    assert_eq!(
      e.service(h).unwrap().name().as_str(),
      "web-1._ipp._tcp.local."
    );
  }

  // (4) `<61 'b's>-9` with `-1..=-8` ALL taken: no fitting suffix remains, so
  // the service retires cleanly into `Conflicting`.
  {
    let mut e = build_endpoint();
    let inst = Name::try_from_str(&std::format!("{base61}-9._ipp._tcp.local.")).unwrap();
    let target = Name::try_from_str("h.local.").unwrap();
    for n in 1..=8u32 {
      e.try_register_service(
        spec_of(
          "_ipp._tcp.local.",
          &std::format!("{base61}-{n}._ipp._tcp.local."),
          "sib.local.",
          &[],
          true,
          false,
        ),
        now,
      )
      .unwrap();
    }
    let h = register_probing_successor(&mut e, &inst, &target, 80, SWEEP_A, now);
    let probed_at = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 512];
    let n = build_instance_srv_response(&mut buf, &inst, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n], probed_at), 1);
    e.handle_service_timeout(h, probed_at).unwrap();
    assert_eq!(svc_state(&e, h), crate::ServiceState::Conflicting);
  }
}

/// Regression: consecutive remote peer defeats across a tight 63-byte label
/// budget must wrap at most once and then retire cleanly into `Conflicting`
/// instead of cycling indefinitely between peer-owned names (e.g. `-9 <-> -8`),
/// while reaching `Established` resets the streak so a later §9 conflict gets a
/// fresh suffix search.
#[test]
fn consecutive_remote_peer_defeats_wrap_once_then_retire_into_conflict() {
  let now = StdInstant::now();
  let base61: std::string::String = core::iter::repeat_n('b', 61).collect();
  let target = Name::try_from_str("h.local.").unwrap();

  // (1) Local siblings hold 1..=7; remote peers defend 9 and 8.
  // Defeat at 9 -> wraps to 8; defeat at 8 -> retires into Conflicting (no
  // infinite 9 <-> 8 cycle).
  {
    let mut e = build_endpoint();
    for n in 1..=7u32 {
      e.try_register_service(
        spec_of(
          "_ipp._tcp.local.",
          &std::format!("{base61}-{n}._ipp._tcp.local."),
          "sib.local.",
          &[],
          true,
          false,
        ),
        now,
      )
      .unwrap();
    }
    let inst9 = Name::try_from_str(&std::format!("{base61}-9._ipp._tcp.local.")).unwrap();
    let inst8 = Name::try_from_str(&std::format!("{base61}-8._ipp._tcp.local.")).unwrap();
    let h = register_probing_successor(&mut e, &inst9, &target, 80, SWEEP_A, now);

    // Defeat 1 at -9 -> wraps to -8.
    let t1 = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 512];
    let n1 = build_instance_srv_response(&mut buf, &inst9, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n1], t1), 1);
    e.handle_service_timeout(h, t1).unwrap();
    assert_eq!(e.service(h).unwrap().name().as_str(), inst8.as_str());
    assert_ne!(svc_state(&e, h), crate::ServiceState::Conflicting);

    // Defeat 2 at -8 -> must NOT cycle back to -9; surfaces terminal Conflict.
    let t2 = probe_once_confirmed(&mut e, h, t1);
    let n2 = build_instance_srv_response(&mut buf, &inst8, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n2], t2), 1);
    e.handle_service_timeout(h, t2).unwrap();
    assert_eq!(
      svc_state(&e, h),
      crate::ServiceState::Conflicting,
      "second remote defeat after wrapping must retire instead of cycling back to -9"
    );
  }

  // (2) Establishing ownership on -8 resets the streak: a later §9 conflict on
  // -8 starts a fresh search and can rename to -9.
  {
    let mut e = build_endpoint();
    for n in 1..=7u32 {
      e.try_register_service(
        spec_of(
          "_ipp._tcp.local.",
          &std::format!("{base61}-{n}._ipp._tcp.local."),
          "sib.local.",
          &[],
          true,
          false,
        ),
        now,
      )
      .unwrap();
    }
    let inst9 = Name::try_from_str(&std::format!("{base61}-9._ipp._tcp.local.")).unwrap();
    let inst8 = Name::try_from_str(&std::format!("{base61}-8._ipp._tcp.local.")).unwrap();
    let h = register_probing_successor(&mut e, &inst9, &target, 80, SWEEP_A, now);

    let mut t = probe_once_confirmed(&mut e, h, now);
    let mut buf = std::vec![0u8; 4096];
    let n1 = build_instance_srv_response(&mut buf, &inst9, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n1], t), 1);
    e.handle_service_timeout(h, t).unwrap();
    assert_eq!(e.service(h).unwrap().name().as_str(), inst8.as_str());

    // Drive -8 all the way to Established (resets rename streak state).
    for _ in 0..32 {
      if matches!(svc_state(&e, h), crate::ServiceState::Established) {
        break;
      }
      t = e.poll_service_timeout(h).unwrap_or(t).max(t);
      e.handle_service_timeout(h, t).unwrap();
      while let Ok(Some(_)) = e.poll_service_transmit(h, t, &mut buf) {
        e.note_service_delivery(h, t, TransmitDelivery::ALL);
      }
    }
    assert_eq!(svc_state(&e, h), crate::ServiceState::Established);

    // Later §9 conflict on -8 reverts to probing; defeat on re-probe starts a
    // fresh search and renames cleanly to -9.
    let n2 = build_instance_srv_response(&mut buf, &inst8, 9999, &target);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n2], t), 1);
    let t_probe = probe_once_confirmed(&mut e, h, t);
    assert_eq!(deliver_to_service(&mut e, h, &buf[..n2], t_probe), 1);
    e.handle_service_timeout(h, t_probe).unwrap();
    assert_ne!(svc_state(&e, h), crate::ServiceState::Conflicting);
    assert_eq!(e.service(h).unwrap().name().as_str(), inst9.as_str());
  }
}

/// Regression: zero-padded suffixes (e.g. `<60B>-01`, `<60B>-05`) must include
/// the canonical spelling of the seed (`-1`, `-5`) in their single bounded
/// fallback wrap before retiring into `Conflicting`.
#[test]
fn zero_padded_suffix_falls_back_to_canonical_suffix_then_retires() {
  use crate::service::{NamesInUse, Service};

  let base60: std::string::String = core::iter::repeat_n('b', 60).collect();
  let stype = Name::try_from_str("_ipp._tcp.local.").unwrap();
  let host = Name::try_from_str("h.local.").unwrap();
  let peer_src: SocketAddr = "192.168.1.99:5353".parse().unwrap();

  let run_case = |start_suffix: &str, occupied: core::ops::RangeInclusive<u32>, expected: &str| {
    let mut now = StdInstant::now();
    let mut flood = super::super::ConflictFlood::new();
    let inst =
      Name::try_from_str(&std::format!("{base60}-{start_suffix}._ipp._tcp.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype.clone(), inst, host.clone(), 80, 120);
    recs.add_a(SWEEP_A);
    let mut svc: Service<StdInstant, slab::Slab<crate::Transmit>, slab::Slab<crate::ServiceUpdate>> =
      Service::for_test(ServiceHandle::from_raw(1), recs, now, [7u8; 32], true, true);

    let taken_vec: std::vec::Vec<Name> = occupied
      .map(|n| Name::try_from_str(&std::format!("{base60}-{n}._ipp._tcp.local.")).unwrap())
      .collect();
    let taken = NamesInUse::new(&taken_vec);

    let mut drive_one_defeat =
      |svc: &mut Service<StdInstant, slab::Slab<crate::Transmit>, slab::Slab<crate::ServiceUpdate>>,
       now: &mut StdInstant,
       dgram: u64| {
        let mut buf = std::vec![0u8; 1024];
        for _ in 0..20 {
          *now = now
            .checked_add(core::time::Duration::from_millis(300))
            .unwrap();
          svc.handle_timeout(*now, &flood, &taken).unwrap();
          if svc.poll_transmit(*now, &mut buf).unwrap().is_some() {
            svc.note_delivery(*now, TransmitDelivery::ALL);
            break;
          }
        }
        let cur = svc.name().clone();
        let n = build_instance_srv_response(&mut buf, &cur, 9999, &host);
        let r = crate::wire::MessageReader::try_parse(&buf[..n]).unwrap();
        let rec = r.answers().next().unwrap();
        let ev = crate::event::ServiceEvent::ProbeConflict(crate::event::ProbeConflict::new(
          peer_src,
          rec,
          crate::event::DatagramId::new(dgram),
          crate::event::ConflictHistory::Unmatched,
          crate::event::ConflictRole::Instance,
        ));
        svc.handle_event(ev, *now, &mut flood);
        svc.handle_timeout(*now, &flood, &taken).unwrap();
      };

    // Defeat 1: forward search hits `-100` (64B), single wrap picks `expected`.
    drive_one_defeat(&mut svc, &mut now, 1);
    assert_ne!(svc.state(), crate::ServiceState::Conflicting);
    assert_eq!(svc.name().as_str(), expected);

    // Defeat 2 on `expected`: no further suffixes remain -> retires cleanly.
    drive_one_defeat(&mut svc, &mut now, 2);
    assert_eq!(
      svc.state(),
      crate::ServiceState::Conflicting,
      "second defeat after canonical zero-padded fallback must retire"
    );
  };

  // (1) `<60B>-01` with `2..=99` occupied -> falls back to `<60B>-1`, then retires.
  run_case("01", 2..=99, &std::format!("{base60}-1._ipp._tcp.local."));
  // (2) `<60B>-05` with `1..=4` and `6..=99` occupied -> includes canonical
  // `<60B>-5` in the wrap, then retires.
  {
    let mut now = StdInstant::now();
    let mut flood = super::super::ConflictFlood::new();
    let inst = Name::try_from_str(&std::format!("{base60}-05._ipp._tcp.local.")).unwrap();
    let mut recs = ServiceRecords::new(stype, inst, host.clone(), 80, 120);
    recs.add_a(SWEEP_A);
    let mut svc: Service<StdInstant, slab::Slab<crate::Transmit>, slab::Slab<crate::ServiceUpdate>> =
      Service::for_test(ServiceHandle::from_raw(2), recs, now, [8u8; 32], true, true);
    let taken_vec: std::vec::Vec<Name> = (1..=99u32)
      .filter(|&n| n != 5)
      .map(|n| Name::try_from_str(&std::format!("{base60}-{n}._ipp._tcp.local.")).unwrap())
      .collect();
    let taken = NamesInUse::new(&taken_vec);
    let mut buf = std::vec![0u8; 1024];
    for step in 0..2u64 {
      for _ in 0..20 {
        now = now
          .checked_add(core::time::Duration::from_millis(300))
          .unwrap();
        svc.handle_timeout(now, &flood, &taken).unwrap();
        if svc.poll_transmit(now, &mut buf).unwrap().is_some() {
          svc.note_delivery(now, TransmitDelivery::ALL);
          break;
        }
      }
      let cur = svc.name().clone();
      let n = build_instance_srv_response(&mut buf, &cur, 9999, &host);
      let r = crate::wire::MessageReader::try_parse(&buf[..n]).unwrap();
      let rec = r.answers().next().unwrap();
      let ev = crate::event::ServiceEvent::ProbeConflict(crate::event::ProbeConflict::new(
        peer_src,
        rec,
        crate::event::DatagramId::new(step + 1),
        crate::event::ConflictHistory::Unmatched,
        crate::event::ConflictRole::Instance,
      ));
      svc.handle_event(ev, now, &mut flood);
      svc.handle_timeout(now, &flood, &taken).unwrap();
      if step == 0 {
        assert_ne!(svc.state(), crate::ServiceState::Conflicting);
        assert_eq!(
          svc.name().as_str(),
          std::format!("{base60}-5._ipp._tcp.local.")
        );
      } else {
        assert_eq!(svc.state(), crate::ServiceState::Conflicting);
      }
    }
  }
}
