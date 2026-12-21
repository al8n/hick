//! Service registration, unregistration, and conflict-driven rename.

use super::*;

use crate::records::ServiceRecords;

/// Every name a record set would publish at, paired with the ROLE it holds that
/// name in.
///
/// THE ENUMERATION OF THE OWNER SET, and the only copy of it. These are exactly
/// the owner names `service::respond`'s encoders write at — `instance()` carries
/// SRV/TXT and the §6.1 NSEC, `host()` carries A/AAAA, `service_type()` and each
/// RFC 6763 §7.1 subtype browse name carry PTRs — with the endpoint's own
/// meta-query PTR owner handled separately in `Endpoint::name_role_taken`, since
/// it belongs to no record set.
///
/// A DNS-SD extension that put a record at a FIFTH kind of owner name would have
/// to be added here, or the one-role rule stops covering it and the §6.1 bitmap
/// stops being exact. `route_owner_names` is its mirror over a live route and
/// the two must name the same four kinds.
fn spec_owner_names(records: &ServiceRecords) -> impl Iterator<Item = (&Name, NameRole)> {
  [
    (records.instance(), NameRole::Instance),
    (records.host(), NameRole::Host),
    (records.service_type(), NameRole::PtrOwner),
  ]
  .into_iter()
  .chain(
    records
      .subtype_names()
      .iter()
      .map(|sub| (sub, NameRole::PtrOwner)),
  )
}

/// `spec_owner_names` over a LIVE ROUTE — the same four owner kinds, read off
/// the routing metadata the endpoint mirrors from the record set.
fn route_owner_names<I, TQ, EvS>(
  route: &ServiceRoute<I, TQ, EvS>,
) -> impl Iterator<Item = (&Name, NameRole)> {
  [
    (route.name(), NameRole::Instance),
    (route.host(), NameRole::Host),
    (route.service_type(), NameRole::PtrOwner),
  ]
  .into_iter()
  .chain(route.subtypes.iter().map(|sub| (sub, NameRole::PtrOwner)))
}

/// Which address FAMILIES a set publishes: `(has A, has AAAA)`.
///
/// The unit exception (2) compares in, because it is the unit the §6.1 bitmap is
/// built in — `service::respond::emitted_nsec_types` names A when the A slice is
/// non-empty and AAAA when the AAAA slice is, and nothing finer.
fn spec_families(records: &ServiceRecords) -> (bool, bool) {
  (
    !records.a_addrs_slice().is_empty(),
    !records.aaaa_addrs_slice().is_empty(),
  )
}

/// Is every address family in `sub` also in `sup`?
///
/// The containment the §6.1 bitmap needs: a route publishing a family the
/// INSTANCE OWNER at that name does not is a record the owner's negative answer
/// denies, while a family the owner has and the other lacks is an RRset the
/// other simply does not assert — which `host_addresses_disagree`'s
/// `rrset_disagrees` also reads as not compared.
const fn families_subset(sub: (bool, bool), sup: (bool, bool)) -> bool {
  (!sub.0 || sup.0) && (!sub.1 || sup.1)
}

/// `spec_families` over a live route's CONFIGURED address sets — not the
/// confirmed-advertised ones, because what a route has announced so far is a
/// subset of what it may announce next, and only the configured sets bound every
/// record it can still put at that name.
fn route_families<I, TQ, EvS>(route: &ServiceRoute<I, TQ, EvS>) -> (bool, bool) {
  (!route.a_addrs().is_empty(), !route.aaaa_addrs().is_empty())
}

/// EXCEPTION (2) to the one-role rule: may this `Instance`/`Host` clash at one
/// name stand?
///
/// Several services SHARING a host name is how services on one machine
/// advertise one address set, and it is supported (`host_addresses_disagree`
/// governs the addresses themselves). The clash this admits is that shared host
/// name ALSO being a service's own instance name — exception (1) seen from the
/// outside, where the name is one probed unique owner carrying SRV, TXT and the
/// A/AAAA of that one service.
///
/// # Why the families must be a SUBSET, and in which direction
///
/// The §6.1 NSEC at that name is built from the instance-owning record set
/// alone, and names A / AAAA only for the families THAT set publishes. A
/// host-only sibling publishing a family the instance owner does not is denied
/// by a negative answer that rode out with the cache-flush bit set. So the
/// sibling's families must be contained in the instance owner's — and only
/// contained, not equal: a sibling that publishes A where the owner publishes A
/// and AAAA introduces no rrtype the bitmap omits, and its ABSENT AAAA RRset
/// asserts nothing for the owner's AAAA to be exact about. `rrset_disagrees` in
/// `host_addresses_disagree` reads an absent RRset the same way, so the two
/// halves stay together.
///
/// That is still strictly tighter than `host_addresses_disagree`, which
/// deliberately admits a fully DISJOINT IPv4-only/IPv6-only pair at one host
/// name: at a host name that is nobody's instance name no NSEC vouches for it,
/// and the pair stays admitted there.
///
/// The containment is DIRECTIONAL — the instance owner must have the superset —
/// and which side that is depends on the arrangement, not on the registration
/// ORDER: the route owns the instance name in `(Host, Instance)` and the
/// incoming spec owns it in `(Instance, Host)`. Naming the instance owner in
/// each arm is what keeps the two orders admitting the same set.
const fn shared_host_admissible(
  role: NameRole,
  held_role: NameRole,
  spec_instance_is_host: bool,
  route_instance_is_host: bool,
  families: (bool, bool),
  held_families: (bool, bool),
) -> bool {
  match (role, held_role) {
    // The spec would hold this name as a HOST and the route already holds it as
    // its INSTANCE. Admissible only if the route holds it in BOTH roles — its
    // instance name IS its host name — because otherwise the instance owner
    // publishes no address record there at all and its bitmap names no family.
    // The route is the instance owner, so the SPEC's families must fit inside
    // the route's.
    (NameRole::Host, NameRole::Instance) => {
      route_instance_is_host && families_subset(families, held_families)
    }
    // The mirror image: the spec's instance name IS its own host name, and the
    // route already publishes that name as a host. The spec is the instance
    // owner now, so the containment turns around with it.
    (NameRole::Instance, NameRole::Host) => {
      spec_instance_is_host && families_subset(held_families, families)
    }
    // No other cross-role pair has an exception. A PTR owner never coincides
    // with a probed unique name, and a `PtrOwner`/`PtrOwner` or `Host`/`Host`
    // pair is not a clash in the first place.
    _ => false,
  }
}

impl<I, R, P> Endpoint<I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  /// Does any LIVE route publish `host` with an A or AAAA set that CONTRADICTS
  /// the one given? `exclude` skips one route key, for a check that re-examines a
  /// route already in the table.
  ///
  /// # The invariant, and what it protects
  ///
  /// Two services may share a host name — that is how several services on one
  /// machine advertise one set of addresses, and it is supported. What must not
  /// differ is the ADDRESSES WITHIN AN RRTYPE BOTH PUBLISH: RFC 6762 §9's
  /// conflict test compares a record against the RECEIVING service's own records,
  /// so a sibling's A/AAAA at a shared host name with rdata this service holds a
  /// contradicting set for is, by that test, a genuine conflict — and `Endpoint`
  /// has no auto-rename for a host name, so it surfaces as a TERMINAL
  /// `ServiceUpdate::HostConflict`, raised by a sibling on the same machine
  /// rather than by any peer.
  ///
  /// Nothing upstream blocks that path: a content match with no ordering
  /// evidence adjudicates rather than being suppressed (see
  /// [`Provenance::OwnEchoLikely`](crate::Provenance::OwnEchoLikely)), which is
  /// what makes this guard the FOURTH invariant that cell's safety rests on.
  ///
  /// # PER RRTYPE, and only where both routes publish that type
  ///
  /// §9 makes a conflict "the same name, **rrtype** and rrclass, but
  /// inconsistent rdata", so the A RRset at a host name and the AAAA RRset at it
  /// are two DISTINCT unique RRsets, each singly owned. An IPv4-only service and
  /// an IPv6-only service sharing one host name publish disjoint RRsets that
  /// cannot be inconsistent with each other — a legitimate configuration this
  /// crate documents as supported, and one an all-or-nothing comparison bans.
  ///
  /// A route that publishes no record of a type asserts nothing at that name for
  /// the other to disagree with, so that type is simply not compared. This is
  /// the same rule the conflict fan-out applies — see
  /// [`route_publishes_host_rtype`](crate::endpoint::route_publishes_host_rtype)
  /// and `Service::classify_host_rdata` — and the two halves must stay together:
  /// relaxing only this one would admit the split-family pair and then let a
  /// fan-out that reads an ABSENT RRtype as differing raise a terminal
  /// `HostConflict` on the sibling's first announcement.
  ///
  /// # Set equality, and only of what is configured
  ///
  /// Where both DO publish a type, the two sets are compared as SETS in both
  /// directions, because the conflict classifier asks `contains`, and mutual
  /// containment is exactly what makes it answer "identical" for every address
  /// either side can put on the wire. Order and repetition are therefore
  /// irrelevant, and a re-registration that lists the same addresses differently
  /// is not rejected.
  ///
  /// The CONFIGURED sets are compared, not the confirmed-advertised ones: what a
  /// service has advertised so far is a subset of what it may advertise next, so
  /// only the configured sets bound every datagram a sibling can send.
  ///
  /// Interface SCOPES are not compared. The host-conflict classifier reads bare
  /// A/AAAA rdata and has no scope to compare against, so scope cannot turn an
  /// identical address into a conflict.
  ///
  /// # Withdrawing routes are skipped
  ///
  /// A withdrawing route is skipped by every conflict fan-out in
  /// [`RouteEvents`](super::RouteEvents), so it can neither raise nor receive the
  /// event this guards against, and `withdrawing` is set once and never cleared.
  /// Counting one would block a replacement service from taking over a host name
  /// with a new address set until the outgoing goodbye drained.
  ///
  /// Skipped as a PARTY to the conflict, that is — its record set is still read
  /// as EVIDENCE. Letting the replacement in is precisely what puts a delayed
  /// echo of the outgoing route's own addresses in front of a service that holds
  /// different ones, so `Endpoint::relinquished_asserts` screens every conflict
  /// candidate against the withdrawing route's set before the fan-out builds an
  /// event from it. The two halves belong together: relaxing this guard without
  /// that screen is what makes our own past retire our own present.
  fn host_addresses_disagree(
    &self,
    host: &Name,
    a_addrs: &[Ipv4Addr],
    aaaa_addrs: &[Ipv6Addr],
    exclude: Option<usize>,
  ) -> bool {
    /// Do these two routes DISAGREE about one RRtype at the shared host name?
    ///
    /// Only when both publish it: an empty side is a route that asserts no
    /// record of that type there, which §9 leaves out of the conflict entirely.
    fn rrset_disagrees<T: PartialEq>(theirs: &[T], ours: &[T]) -> bool {
      if theirs.is_empty() || ours.is_empty() {
        return false;
      }
      !(theirs.iter().all(|x| ours.contains(x)) && ours.iter().all(|x| theirs.contains(x)))
    }
    self.services.iter().any(|(key, route)| {
      if Some(key) == exclude {
        return false;
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      if route.withdrawing {
        return false;
      }
      // Semantic DNS-name equality, because that is how the routing path
      // matches a record against a host name — a string test here lets a
      // spelling that differs only in case or in the optional trailing root dot
      // register past the guard and conflict on the wire anyway. See
      // [`Name::same_owner`], which is where the rule lives.
      if !route.host().same_owner(host) {
        return false;
      }
      rrset_disagrees(route.a_addrs(), a_addrs) || rrset_disagrees(route.aaaa_addrs(), aaaa_addrs)
    })
  }

  /// ONE OWNER NAME, ONE ROLE. Would any name in `records` be published in a
  /// role this endpoint already holds it in? `Some(detail)` names the offending
  /// name and the role that is taken.
  ///
  /// # What this buys, and why it is a guard rather than a map
  ///
  /// It is what makes `service::respond::emitted_nsec_types` — built from ONE
  /// `ServiceRecords`, which cannot see a sibling — an EXACT answer to what
  /// this endpoint puts at this instance name. RFC 6762 §6.1 lets a responder
  /// emit a negative answer only where it "can legitimately assert that no
  /// record with that name, rrtype, and rrclass exists"; a sibling publishing
  /// at our instance name in any other role destroys that warrant, and no
  /// per-NSEC test over one record set can detect one. Refusing the
  /// CONFIGURATION at the door restores it at zero cost per emitted record.
  ///
  /// An endpoint-wide owner→rrtype map was the alternative and was rejected: it
  /// would make every bitmap a function of endpoint TOPOLOGY, so an NSEC already
  /// in peer caches would be contradicted by the next one whenever a sibling
  /// registered or left — and it would buy only the ability to admit
  /// configurations (a second route's addresses or PTRs at a name the first
  /// PROBED as unique) that RFC 6762 §9's conflict path cannot resolve
  /// coherently anyway.
  ///
  /// # The owner set
  ///
  /// `route_owner_names` over every live route, plus the RFC 6763 §9 meta-query
  /// name `_services._dns-sd._udp.local.` as a [`NameRole::PtrOwner`] held
  /// UNCONDITIONALLY — the endpoint answers the service-type enumeration
  /// there for every registered service, so it is reserved even with no route in
  /// the table. `Endpoint::collect_names_in_use` collects the same set for a
  /// rename, which is the other door onto an instance name.
  ///
  /// # THE OWNER SET SPANS THE WHOLE LIFECYCLE, NOT ONLY LIVE ROUTES
  ///
  /// A name is held for as long as an unwithdrawn §6.1 NSEC vouches for it, and
  /// that outlives the live phase of a route. Two retiring states therefore
  /// carry entries of their own, and the rule for both is the same one: the
  /// INSTANCE role survives retirement, the other three do not.
  ///
  /// * a route with `withdrawing` set still holds its INSTANCE name until its
  ///   §10.1 goodbye (including the TTL=0 retraction of any emitted §6.1 NSEC,
  ///   #146) finishes draining. A sibling taking that name as a host or PTR
  ///   owner mid-drain would race the in-flight withdrawal and any still-cached
  ///   negative entry.
  ///
  ///   Its HOST, service type and subtype browse names are released, which is
  ///   the point of the skip: those names carry only positive records, the
  ///   goodbye retracts them, and no NSEC vouches for them — so a replacement
  ///   service must be able to take over a host name from a predecessor still
  ///   draining. `host_addresses_disagree` releases exactly that same host name
  ///   for exactly that reason, and `endpoint::relinquished` is the screen that
  ///   makes the handover safe.
  ///
  /// * a DETACHED rename goodbye (`item.route.is_none()`) holds its INSTANCE
  ///   name against CROSS-ROLE reuse regardless of `holds_name` until its TTL=0
  ///   goodbye (including any emitted NSEC) drains or is superseded by a
  ///   reclaiming same-instance announcement. Same-instance reclaimability
  ///   (`!holds_name`, including exception (1) where the reclaiming spec takes
  ///   that name as both its instance and its own host) remains open; a
  ///   `holds_name` collision teardown continues to refuse same-instance reuse
  ///   via [`RegisterServiceError::NameAlreadyRegistered`].
  ///
  /// A force-removal ([`Self::force_remove_service`]) is the documented
  /// exception: it releases every name at once, by design, and retains only what
  /// `endpoint::relinquished` needs to screen the echo.
  ///
  /// # The two exceptions
  ///
  /// (1) is silent: a record set's own instance name may BE its own host name,
  /// and this never compares a set against itself.
  ///
  /// (2) is `shared_host_admissible` above — a HOST name shared with a route
  /// that holds it as its INSTANCE name too, which is exception (1) seen from
  /// the outside. RE-ARGUE AT #92: host-name probing makes `Host` a probed role,
  /// and how one shared host owner is probed ONCE decides whether this exception
  /// survives in this shape. It is the fourth such marker, beside
  /// `host_addresses_disagree`'s.
  fn name_role_taken(&self, records: &ServiceRecords) -> Option<NameRoleTakenDetail> {
    // The RFC 6763 §9 meta-query PTR owner. Built rather than stored because it
    // is a `&'static str` constant everywhere else; the `Err` arm is
    // unreachable for a constant that is a valid DNS name, and skipping the
    // reservation is what failing open would look like — so it is asserted in
    // debug builds rather than passed over silently.
    let meta = Name::try_from_str(DNS_SD_META_QUERY_NAME);
    debug_assert!(meta.is_ok(), "DNS_SD_META_QUERY_NAME must be a valid DNS name");
    if let Ok(meta) = meta {
      for (name, role) in spec_owner_names(records) {
        if role != NameRole::PtrOwner && meta.same_owner(name) {
          return Some(NameRoleTakenDetail::new(name.clone(), NameRole::PtrOwner));
        }
      }
      // The one same-role pair still refused: a SERVICE TYPE equal to the meta
      // name makes this endpoint answer the §9 enumeration with a PTR whose
      // target is the enumeration name itself — a self-loop, and RFC 6763 §9
      // defines that owner's rdata as a service type, not as itself. Subtype
      // browse names are `PtrOwner` too and cannot equal the meta name by
      // shape (`<sub>._sub.<type>` has `_sub` as its second label), so they
      // need no test.
      if meta.same_owner(records.service_type()) {
        return Some(NameRoleTakenDetail::new(
          records.service_type().clone(),
          NameRole::PtrOwner,
        ));
      }
    }

    // Intra-spec Host vs PtrOwner check: `is_parent_of` and `add_subtype`
    // separate `instance` from `service_type` and every subtype by label count,
    // so only `host` can collide with this spec's own PTR owners. Preserves
    // exception (1) (`instance == host`), because `instance` never equals a PTR
    // owner of its own spec.
    if records.host().same_owner(records.service_type())
      || records
        .subtype_names()
        .iter()
        .any(|sub| records.host().same_owner(sub))
    {
      return Some(NameRoleTakenDetail::new(
        records.host().clone(),
        NameRole::PtrOwner,
      ));
    }

    let families = spec_families(records);
    let spec_instance_is_host = records.instance().same_owner(records.host());
    for (_, route) in self.services.iter() {
      // The skip is DIRECTIONAL, and the direction is the difference between a
      // name a goodbye can free and a name an unwithdrawn NSEC still vouches
      // for. See the lifecycle section above.
      let withdrawing = route.withdrawing;
      let held_families = route_families(route);
      let route_instance_is_host = route.name().same_owner(route.host());
      for (name, role) in spec_owner_names(records) {
        for (held, held_role) in route_owner_names(route) {
          if withdrawing && held_role != NameRole::Instance {
            continue;
          }
          // Semantic DNS-name equality, not string equality: a name differing
          // only in the optional trailing root dot is the SAME owner on the
          // wire. See [`Name::same_owner`], which is where that rule lives.
          if held_role == role || !held.same_owner(name) {
            continue;
          }
          if shared_host_admissible(
            role,
            held_role,
            spec_instance_is_host,
            route_instance_is_host,
            families,
            held_families,
          ) {
            continue;
          }
          return Some(NameRoleTakenDetail::new(name.clone(), held_role));
        }
      }
    }
    // Detached rename goodbyes (both `holds_name` collision teardowns and
    // surviving renames): separate same-instance reclaimability from cross-role
    // protection. While the detached TTL=0 goodbye (including any emitted NSEC)
    // is still draining, no spec may claim the old instance name as a Host of a
    // different instance or as a PtrOwner. A reclaimable (`!holds_name`) spec
    // taking that same name as its Instance — including exception (1) where it
    // also uses that name as its own Host — stays admissible because its fresh
    // announcement supersedes the old NSEC.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    for (_, item) in self.withdrawals.iter() {
      if item.route.is_some() {
        continue;
      }
      // Once a reclaimable (`!holds_name`) detached goodbye has been narrowed
      // by a replacement's announcement to dropped shared PTRs only, it no
      // longer holds any record owned by `old_inst` (SRV, TXT, or NSEC), and
      // the live replacement route itself governs `old_inst`.
      let owns_instance_record = item
        .owned
        .iter()
        .any(|half| half.srv() || half.txt() || half.nsec())
        || item.nsec_owed != [0, 0];
      if !item.holds_name && !owns_instance_record {
        continue;
      }
      let old_inst = item.records.instance();
      let reclaiming_instance = !item.holds_name && old_inst.same_owner(records.instance());
      for (name, role) in spec_owner_names(records) {
        if role == NameRole::Instance || !old_inst.same_owner(name) {
          continue;
        }
        if reclaiming_instance && role == NameRole::Host {
          continue;
        }
        return Some(NameRoleTakenDetail::new(name.clone(), NameRole::Instance));
      }
    }
    None
  }

  /// Register a new service. Returns its [`ServiceHandle`].
  ///
  /// The [`Service`] state machine is owned by the endpoint and driven via the
  /// `*_service*` accessors ([`Self::poll_service`],
  /// [`Self::poll_service_timeout`], [`Self::handle_service_timeout`],
  /// [`Self::poll_service_transmit`], [`Self::note_service_transmit_outcome`],
  /// [`Self::unregister_service`]), exactly as a query is driven through the
  /// `*_query*` ones. [`Self::service`] hands out a read-only view.
  ///
  /// # RFC 6762 §8.1's flood floor applies to this registration's first probe
  ///
  /// §8.1 obliges the HOST to "wait at least five seconds before each successive
  /// additional probe attempt" once fifteen conflicts have occurred inside ten
  /// seconds, and a record set registered while that limit is in force is making
  /// one of those attempts. So the first probe deadline is floored here, not
  /// merely on conflict-driven restarts — otherwise unregistering and
  /// re-registering, which is the ordinary response to a terminal conflict,
  /// would hand the replacement §8.1's ordinary 0-250 ms delay and walk straight
  /// past the limit.
  ///
  /// # Errors
  ///
  /// Returns [`RegisterServiceError::NameAlreadyRegistered`] if the instance name
  /// belongs to another registered service, or is still held by an unfinished
  /// RFC 6762 §10.1 goodbye that must retract it before the name is reused.
  ///
  /// Returns [`RegisterServiceError::TtlTooSmall`] if the records' TTL is below
  /// [`MIN_SERVICE_TTL_SECS`](crate::constants::MIN_SERVICE_TTL_SECS): a TTL of 0
  /// is the §10.1 goodbye encoding rather than an advertisement, and a TTL of 1
  /// refreshes inside §8.3's one-second floor. The TTL is rejected rather than
  /// clamped — silently publishing a service at a lifetime the caller did not ask
  /// for is the kind of surprise a registration API should not hand back.
  ///
  /// Returns [`RegisterServiceError::ServiceTypeIsRoot`] if `service_type` is
  /// the DNS root (the empty [`Name`]). RFC 6763 §4.1.2 defines `<Service>` as
  /// exactly two labels, so the root can never be valid — checked before, and
  /// independently of, the parent-label-sequence test below, because the root
  /// genuinely IS the immediate parent of any single-label `instance` and so
  /// would otherwise pass it.
  ///
  /// Returns [`RegisterServiceError::ServiceTypeNotParent`] if `service_type`
  /// is not the parent label sequence of `instance` — i.e. `instance` is not
  /// exactly one label longer than `service_type` (case-insensitively, and
  /// blind to the optional trailing root dot on either name). RFC 6763 §4.1: a
  /// Service Instance Name is `<Instance> . <Service> . <Domain>`, and §4.1.1
  /// stores `<Instance>` as a single DNS label, so this can only ever be
  /// EXACTLY one label — never zero, never several.
  ///
  /// Returns [`RegisterServiceError::NameRoleTaken`] if any of this spec's names
  /// — the instance, the host, the service type, or an RFC 6763 §7.1 subtype
  /// browse name — is a name this endpoint already publishes at in a DIFFERENT
  /// role, or is the §9 meta-query name `_services._dns-sd._udp.local.` in any
  /// role but PTR owner (or as a service type). **One owner name, one role,
  /// across the whole endpoint** — see `Endpoint::name_role_taken` for why the
  /// RFC 6762 §6.1 bitmap depends on it and for the two exceptions (a record
  /// set's own instance name may be its own host name; several services may
  /// share a host name, and where that name is also someone's instance name any
  /// host-only sibling's address families must be a subset of the instance
  /// owner's).
  ///
  /// Returns [`RegisterServiceError::HostAddressesDiffer`] if a live route
  /// already publishes this host name with a different A or AAAA set. **Two live
  /// services may share a host name, but where both publish an RRtype they must
  /// publish the same addresses under it.** RFC 6762 §9 classifies a conflict
  /// against the RECEIVING service's own records, so a sibling advertising that
  /// host with a different set is a genuine conflict by that test — and a host
  /// name has no auto-rename, so it surfaces as a terminal update rather than
  /// resolving itself.
  ///
  /// The comparison is PER RRTYPE, because §9's conflict is "the same name,
  /// rrtype and rrclass, but inconsistent rdata": an IPv4-only service and an
  /// IPv6-only service may share a host name, since disjoint A and AAAA RRsets
  /// cannot be inconsistent with one another. Where both routes do publish a
  /// type, its two sets are compared as SETS, so order and repeats do not matter
  /// and an IPv6 scope id does. The host name is matched by DNS-name equality
  /// ([`Name::same_owner`] — case-insensitive, and blind to the optional
  /// trailing root dot), the way the routing path matches a record against it. A
  /// route already withdrawing under §10.1 no longer holds its host name for
  /// this test.
  ///
  /// Returns [`RegisterServiceError::StorageFull`] if the routing pool is at
  /// capacity.
  pub fn try_register_service(
    &mut self,
    spec: ServiceSpec,
    now: I,
  ) -> Result<ServiceHandle, RegisterServiceError> {
    // A TTL the periodic refresh cannot legally sustain is rejected before the
    // name is reserved: `periodic_refresh_secs` truncates a sub-2 s TTL to a
    // zero-second re-announce interval, so an Established service would re-arm at
    // `now` and repump every tick.
    let ttl_secs = spec.records().ttl_secs();
    if ttl_secs < crate::constants::MIN_SERVICE_TTL_SECS {
      return Err(RegisterServiceError::TtlTooSmall(ttl_secs));
    }
    // `service_type` must not be the DNS root: RFC 6763 §4.1.2 defines
    // `<Service>` as exactly two labels, so the root is structurally invalid
    // regardless of what the parent-label-sequence check below says — and
    // that check's `is_parent_of` correctly treats the root as the immediate
    // parent of any single-label `instance`, so without this guard a root
    // `service_type` would pass it. Checked before that call, same reason the
    // TTL is checked before either: reject before the name is reserved.
    if spec.records().service_type().is_empty() {
      return Err(RegisterServiceError::ServiceTypeIsRoot(
        spec.records().instance().clone(),
      ));
    }
    // `service_type` must be the parent label sequence of `instance`
    // (`ServiceRecords::new` documents this but is an infallible constructor
    // and cannot enforce it itself) — rejected before the name is reserved,
    // same as the TTL above. Otherwise the PTR this service answers for
    // points into a service type its own SRV owner does not belong to: a
    // registration that is internally inconsistent on the wire.
    if !spec
      .records()
      .service_type()
      .is_parent_of(spec.records().instance())
    {
      return Err(RegisterServiceError::ServiceTypeNotParent(
        ServiceTypeNotParentDetail::new(
          spec.records().service_type().clone(),
          spec.records().instance().clone(),
        ),
      ));
    }
    // Reject duplicate names. DNS-name equality, not string equality: a name
    // differing only in the optional trailing root dot is the SAME owner on the
    // wire, so a string test lets both spellings register and probe for one
    // name. See [`Name::same_owner`].
    for (_, route) in self.services.iter() {
      if route.name().same_owner(spec.records().instance()) {
        return Err(RegisterServiceError::NameAlreadyRegistered(
          spec.records().instance().clone(),
        ));
      }
    }
    // Also reject if a rename-COLLISION teardown's detached goodbye is still
    // HOLDING this name: the dead service's stale records must be retracted before
    // the name is reused, or a quick re-register would cancel the only TTL=0
    // goodbye and leave peers with stale PTR/SRV/TXT until TTL. A
    // SURVIVING rename's detached old name does NOT hold — it is reclaimed/
    // cancelled by the retain below.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    for (_, item) in self.withdrawals.iter() {
      if item.route.is_none()
        && item.holds_name
        && item.records.instance().same_owner(spec.records().instance())
      {
        return Err(RegisterServiceError::NameAlreadyRegistered(
          spec.records().instance().clone(),
        ));
      }
    }
    // INTRA-SPEC collisions are impossible by SHAPE, and pinned rather than
    // checked: `is_parent_of` above has just established that `instance` is
    // exactly one label above `service_type`, and `add_subtype` derives every
    // browse name as `<sub>._sub.<service_type>`, two or more labels above it.
    // So no name in one spec can carry two roles by itself, and the scan below
    // only has to compare this spec against OTHER owners.
    debug_assert!(
      !spec
        .records()
        .instance()
        .same_owner(spec.records().service_type()),
      "an instance name is one label above its service type"
    );
    debug_assert!(
      !spec
        .records()
        .subtype_names()
        .iter()
        .any(|sub| sub.same_owner(spec.records().instance())),
      "a subtype browse name is two or more labels above the service type"
    );
    // ONE OWNER NAME, ONE ROLE. Reject a spec that would publish at a name this
    // endpoint already publishes at in another role — the guard the RFC 6762
    // §6.1 bitmap's exactness rests on. See `name_role_taken`.
    if let Some(detail) = self.name_role_taken(spec.records()) {
      return Err(RegisterServiceError::NameRoleTaken(detail));
    }
    // Reject a host name shared with a live route that publishes DIFFERENT
    // addresses. See `host_addresses_disagree` for what this buys and why it is
    // checked here rather than left to the conflict path.
    if self.host_addresses_disagree(
      spec.records().host(),
      spec.records().a_addrs_slice(),
      spec.records().aaaa_addrs_slice(),
      None,
    ) {
      return Err(RegisterServiceError::HostAddressesDiffer(
        spec.records().host().clone(),
      ));
    }
    self
      .services
      .vacant_key()
      .map_err(|_| RegisterServiceError::StorageFull(StorageFullError))?;
    let new_h = self.next_service_handle;
    self.next_service_handle = self.next_service_handle.saturating_add(1);
    let handle = ServiceHandle::from_raw(new_h);

    let mut seed = [0u8; 32];
    self.rng.fill_bytes(&mut seed);
    // honor EndpointConfig::probe_unique_names — when disabled the
    // service skips the §8.1 probe sequence and announces immediately.
    // EndpointConfig::re_announce(false) switches the service to a
    // non-announcing responder: the §8.3 startup burst still runs, but the
    // periodic re-announce is suppressed, so nothing unsolicited is sent
    // afterwards.
    //
    // `self.flood` is what makes this registration's FIRST probe subject to
    // §8.1's floor. The phrase "each successive additional probe attempt" is the host's
    // obligation, and a record set registered into an active flood is making
    // one — which is precisely the bypass a per-record-set counter could not
    // close, since every fresh `Service` started with an empty history.
    // The routing metadata is read off the spec BEFORE the records move into the
    // state machine, so neither is cloned for the other's sake.
    let service_type = spec.records().service_type().clone();
    let name = spec.records().instance().clone();
    let host = spec.records().host().clone();
    let a_addrs = spec.records().a_addrs_slice().to_vec();
    let aaaa_addrs = spec.records().aaaa_addrs_slice().to_vec();
    let aaaa_scopes = spec.records().aaaa_scopes_slice().to_vec();
    let subtypes = spec.records().subtype_names().to_vec();

    let proto = {
      let mut s = Service::try_new(
        handle,
        spec.into_records(),
        now,
        seed,
        self.config.probe_unique_names(),
        self.config.re_announce(),
        &self.flood,
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      s.set_stats(self.stats.clone());
      // Initialize shared-host post-handoff spacing and rescue timestamps from
      // all existing same-host routes (including withdrawing ones) and bounded
      // recent host spacing history so a newly registered sibling — even with
      // probing disabled or right after a rescuer retired — respects RFC 6762
      // §6's 1-second floor for shared host A / AAAA records.
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      {
        let mut a_spaced = [None, None];
        let mut aaaa_spaced = [None, None];
        let mut a_rescue = [None, None];
        let mut aaaa_rescue = [None, None];
        let merge_pair = |dst: &mut [Option<I>; 2], src: [Option<I>; 2]| {
          let [d4, d6] = dst;
          let [s4, s6] = src;
          if let Some(c) = s4 {
            *d4 = Some(match *d4 {
              Some(p) if p >= c => p,
              _ => c,
            });
          }
          if let Some(c) = s6 {
            *d6 = Some(match *d6 {
              Some(p) if p >= c => p,
              _ => c,
            });
          }
        };
        for (_, r) in self.services.iter() {
          if !r.host().same_owner(&host) {
            continue;
          }
          merge_pair(&mut a_spaced, r.proto.latest_multicast_a_spacing());
          merge_pair(&mut aaaa_spaced, r.proto.latest_multicast_aaaa_spacing());
          merge_pair(&mut a_rescue, r.proto.latest_rescue_a_spacing());
          merge_pair(&mut aaaa_rescue, r.proto.latest_rescue_aaaa_spacing());
        }
        for entry in &self.recent_host_spacing {
          if entry.host.same_owner(&host) {
            merge_pair(&mut a_spaced, entry.a_spaced);
            merge_pair(&mut aaaa_spaced, entry.aaaa_spaced);
            merge_pair(&mut a_rescue, entry.a_rescue);
            merge_pair(&mut aaaa_rescue, entry.aaaa_rescue);
          }
        }
        s.seed_sibling_host_spacing(
          now,
          self.config.probe_unique_names(),
          a_spaced,
          aaaa_spaced,
          a_rescue,
          aaaa_rescue,
        );
      }
      s
    };

    self
      .services
      .insert(ServiceRoute {
        proto,
        service_type,
        name,
        host,
        handle,
        a_addrs,
        aaaa_addrs,
        aaaa_scopes,
        subtypes,
        // EMPTY at registration: a service has CONFIRMED-ADVERTISED nothing
        // until its first announce is delivered (then mirrored in here by
        // `note_service_transmit_outcome`).
        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        advertised_a: [std::vec::Vec::new(), std::vec::Vec::new()],
        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        advertised_aaaa: [std::vec::Vec::new(), std::vec::Vec::new()],
        withdrawing: false,
      })
      .map_err(|_| RegisterServiceError::StorageFull(StorageFullError))?;

    // NOTE: a reclaimable detached old-name goodbye for this instance name is NOT
    // cancelled here. Registration only RESERVES the name; the reclaiming service
    // probes (~750 ms, RFC 6762 §8.1) before it advertises. The reclaim-cancel now
    // fires on the CERTAIN live event — `note_service_transmit_outcome`, when this service
    // confirms it is announcing the name — not at register time, because the
    // reactor only async-commits a registration across its reply boundary and
    // cancelling here could lose the goodbye when the caller drops the registration
    // before owning the service. Until then the old goodbye keeps
    // draining; if this registration is orphaned or renames away before announcing,
    // the goodbye completes normally and retracts the old records. A name-HOLDING
    // goodbye — one left by a rename that could not move off its own name — still
    // blocks reuse via the duplicate-name + holds_name scans above, and a rename
    // sees the same two lists through `collect_names_in_use`.

    debug!(
      target: "mdns_proto::endpoint",
      handle = handle.raw(),
      "try_register_service: service registered"
    );
    #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
    {
      self.stats.services_registered(1);
      self.stats.incr_services_active(1);
    }
    Ok(handle)
  }


  /// Find the pool key for a registered service handle. `None` once the route
  /// has been freed (a completed withdrawal, or a force-removal).
  pub(crate) fn service_key(&self, handle: ServiceHandle) -> Option<usize> {
    self
      .services
      .iter()
      .find(|(_, route)| route.handle() == handle)
      .map(|(k, _)| k)
  }

  /// A READ-ONLY view of a registered service's state machine.
  ///
  /// Everything a caller needs to observe — [`Service::handle`],
  /// [`Service::name`], [`Service::records`], [`Service::state`],
  /// [`Service::advertises_host`], [`Service::advertises_instance`],
  /// [`Service::has_fully_announced`], [`Service::advertised_a_addrs`],
  /// [`Service::advertised_aaaa_addrs`] — and nothing that mutates. Every
  /// state-mutating entry point is a `*_service*` method on `Endpoint`, because
  /// each of them has to be paired with something the endpoint owns: the flood
  /// history, the route table's names, or the withdrawal lifecycle.
  ///
  /// # `&self` is not the whole test: a SCHEDULE is not an observation
  ///
  /// This view is open for a WITHDRAWING route as well, so every method reached
  /// through it must be harmless for one — and "harmless" is not the same as
  /// "does not mutate". A reader that reports a DEADLINE is a caller's
  /// instruction to come back and drive, and driving a withdrawing service is
  /// exactly what [`Self::poll_service_timeout`] refuses. `Service::poll_timeout`
  /// was `pub` and reported a quiesced Init/probing service as due immediately —
  /// its deadlines and queues are cleared, which is what a parked startup
  /// sequence looks like — so a driver following it busy-woke forever on a
  /// service the endpoint would not tick, and starved the §10.1 goodbye that
  /// frees the route. It is crate-private now, and the endpoint's gate is the
  /// only door. The methods listed above report what this record set IS and what
  /// it has already put in peer caches; none of them names an instant, and every
  /// one of them stays true and useful while the goodbye drains.
  ///
  /// `None` for a handle whose route has been freed.
  #[inline]
  pub fn service(&self, handle: ServiceHandle) -> Option<&Service<I, P::Transmits, P::ServiceUpdates>> {
    self
      .service_key(handle)
      .and_then(|key| self.services.get(key))
      .map(|route| &route.proto)
  }

  /// Drain the next app-level update for a registered service
  /// ([`ServiceUpdate::Renamed`], [`ServiceUpdate::Conflict`],
  /// [`ServiceUpdate::HostConflict`], …).
  ///
  /// A `Renamed` here is a NOTIFICATION, never an instruction. The route table
  /// already carries the new name — it was mirrored in the same borrow that
  /// chose it, from a set of names the route table itself supplied — so there is
  /// nothing for a caller to apply and no way for a caller to disagree.
  ///
  /// Returns `None` when the service has no pending update, or the handle no
  /// longer names a registered service.
  ///
  /// # Still open while the service is WITHDRAWING
  ///
  /// Every other `*_service*` entry point goes inert the moment
  /// [`Self::unregister_service`] begins a §10.1 goodbye; this one does not.
  /// It drains an update QUEUE and can put nothing on a link — a `Conflict` or
  /// `HostConflict` raised just before the teardown is news the caller still has
  /// to hear, and dropping it on the floor would be the only way it could be
  /// lost.
  pub fn poll_service(&mut self, handle: ServiceHandle) -> Option<ServiceUpdate> {
    let key = self.service_key(handle)?;
    self.services.get_mut(key)?.proto.poll()
  }

  /// Next deadline at which [`Self::handle_service_timeout`] must be called for
  /// this service. `None` if it is idle, WITHDRAWING, or no longer registered.
  ///
  /// A service whose RFC 6762 §8 startup sequence is PARKED — nothing armed
  /// because this clock cannot represent a wait the protocol mandates — is
  /// reported as due IMMEDIATELY. It is not idle: it owes a probe it may not
  /// schedule, and [`Self::handle_service_timeout`] is where that is reported as
  /// [`HandleTimeoutError::Overflow`]. Reporting no deadline would let the caller
  /// sleep on a service that will never move again.
  ///
  /// A withdrawing service is reported as having no deadline because it has
  /// nothing left to do: its lifecycle is finished, and the RFC 6762 §10.1
  /// goodbye that outlives it is the endpoint's own withdrawal item, scheduled
  /// through [`Self::poll_withdrawal_transmit`] and reported by
  /// [`Self::poll_timeout`]. Reporting the retired state machine's stale
  /// deadline here is what kept a caller ticking it. See
  /// [`Self::unregister_service`].
  pub fn poll_service_timeout(&self, handle: ServiceHandle) -> Option<I> {
    let key = self.service_key(handle)?;
    let route = self.services.get(key)?;
    if route.withdrawing {
      return None;
    }
    route.proto.poll_timeout()
  }

  /// Drive timer-based transitions on a registered service — RFC 6762 §8.1's
  /// probe sequence, §8.3's announcements, the periodic re-announce, and the one
  /// site where a conflicted name is given up.
  ///
  /// # A rename is COMPLETE when this returns
  ///
  /// A §8.1 defeat renames the service here, and it picks a name this endpoint
  /// does not already hold: the route table's instance names are collected on
  /// exactly the ticks a rename is imminent and handed to the state machine, so
  /// the name it settles on is one the route table accepts, and the route's own
  /// `name` is updated in the same borrow. There is no second call to make, no
  /// error to handle, and no window in which the service and the router disagree
  /// about which name is being probed.
  ///
  /// That window used to be a caller's to close, and closing it took a hundred
  /// lines in every driver: offer the new name, handle a refusal by retiring the
  /// renamer and synthesizing a conflict, take the old name's goodbye handoff,
  /// and enqueue it as a name-HOLDING item so the dead service's records were
  /// retracted before the name could be reused. None of that is reachable now —
  /// the collision it reconciled cannot occur.
  ///
  /// The old name's §10.1 goodbye is enqueued here too, as an independent
  /// detached withdrawal item with its own per-family debt and schedule.
  ///
  /// # Errors
  ///
  /// [`HandleTimeoutError::Overflow`] when a deadline could not be computed, or
  /// when RFC 6762 §8.1's flood limit is in force and this clock cannot
  /// represent the five-second wait it mandates — in which case the service is
  /// PARKED with nothing armed, which is what failing closed looks like, and
  /// this reports it rather than leaving it indistinguishable from an idle tick.
  /// [`Self::poll_service_timeout`] reports a parked service as due immediately,
  /// so the error repeats until the wait can be armed rather than arriving once
  /// and then never again.
  ///
  /// `Ok(())` for an unknown handle, and for one already WITHDRAWING: there is
  /// nothing to drive. A retired state machine driven on has nothing legitimate
  /// left to do and one illegitimate thing it can still do — a §8.1 defeat would
  /// rename the route mid-teardown, moving the very name whose goodbye is in
  /// flight. See [`Self::unregister_service`].
  pub fn handle_service_timeout(
    &mut self,
    handle: ServiceHandle,
    now: I,
  ) -> Result<(), HandleTimeoutError> {
    let Some(key) = self.service_key(handle) else {
      return Ok(());
    };
    if self.services.get(key).is_some_and(|route| route.withdrawing) {
      return Ok(());
    }
    // The names a rename must avoid — collected ONLY on a tick where one is
    // actually imminent, since it costs a clone per live route, and collected
    // BEFORE the route holding this service is mutably borrowed.
    self.rename_scratch.clear();
    if self
      .services
      .get(key)
      .is_some_and(|route| route.proto.rename_imminent())
    {
      self.collect_names_in_use(key);
    }

    let outcome = {
      let Self {
        services,
        flood,
        rename_scratch,
        ..
      } = self;
      let Some(route) = services.get_mut(key) else {
        return Ok(());
      };
      let outcome = route
        .proto
        .handle_timeout(now, flood, &NamesInUse::new(rename_scratch));
      // THE MIRROR, in the same borrow that chose the name. Routing and the
      // state machine cannot disagree about this service's instance name for
      // even one statement, let alone for the span of a driver's reply.
      if !route.name.same_owner(route.proto.name()) {
        warn!(
          target: "mdns_proto::endpoint",
          handle = handle.raw(),
          old_name = route.name.as_str(),
          new_name = route.proto.name().as_str(),
          "handle_service_timeout: service renamed due to conflict"
        );
        route.name = route.proto.name().clone();
      }
      outcome
    };

    // The renamed-away name's TTL=0 goodbye, modelled as its own detached item.
    self.drain_rename_goodbye(key, now);
    // Transfer any pending shared-host rescue if this route regressed/conflicted.
    self.drain_host_rescue_handoff(key);
    outcome
  }

  /// May the route at `key` land a rename candidate on its OWN host name?
  ///
  /// Landing there is exception (1) — one record set whose instance name IS its
  /// host name — and in isolation it is always admissible. What justified
  /// refusing it unconditionally was the SIBLING case: a route sharing that host
  /// name publishes A/AAAA under what has just become a probed unique instance
  /// name, and the §6.1 bitmap built from the renaming route's own records
  /// cannot see it.
  ///
  /// That danger is CONDITIONAL, so the refusal has to be too. An avoid-set
  /// entry that spends a rename attempt on a configuration registration would
  /// have admitted is not free: `rename_with_suffix` grows the instance label,
  /// a 63-byte label is a hard DNS limit, and a base label long enough makes
  /// each refused suffix the difference between a rename and a terminal
  /// `ServiceUpdate::Conflict`.
  ///
  /// So this asks the registration guard's own question about the state the
  /// rename would produce:
  ///
  /// * no other route may hold that name as its INSTANCE name — that is a
  ///   duplicate, which no exception admits;
  /// * no route may hold it as a PTR owner (its service type or an RFC 6763
  ///   §7.1 subtype browse name): `shared_host_admissible` has no exception for
  ///   that pair;
  /// * a route SHARING it as a host name is admissible exactly when its families
  ///   fit inside the renaming route's — `shared_host_admissible`'s
  ///   `(Host, Instance)` arm, with the renaming route as the instance owner.
  ///   The addresses themselves need no test here: they already agree, because
  ///   `host_addresses_disagree` admitted the share;
  /// * no detached name-holding §10.1 goodbye may hold it.
  ///
  /// A route already holding this name in BOTH roles returns `false` and keeps
  /// the entry: its host name is its CURRENT instance name, which is the one
  /// name a rename must move off.
  ///
  /// WITHDRAWING routes are counted here rather than skipped, which is
  /// deliberately stricter than `Endpoint::name_role_taken`'s directional skip.
  /// A registration that takes a draining predecessor's host name is screened by
  /// `endpoint::relinquished` on the way in; a rename onto a name a sibling is
  /// still emitting goodbyes for buys nothing but one avoided suffix, and this
  /// is the set a fresh probe is started against.
  fn own_host_admissible_as_instance(&self, key: usize) -> bool {
    let Some(subject) = self.services.get(key) else {
      return false;
    };
    let host = subject.host();
    if subject.name().same_owner(host) {
      return false;
    }
    let families = route_families(subject);
    for (other, route) in self.services.iter() {
      if other == key {
        continue;
      }
      if route.name().same_owner(host)
        || route.service_type().same_owner(host)
        || route.subtypes.iter().any(|sub| sub.same_owner(host))
      {
        return false;
      }
      if route.host().same_owner(host) && !families_subset(route_families(route), families) {
        return false;
      }
    }
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    for (_, item) in self.withdrawals.iter() {
      if item.route.is_none() && item.holds_name && item.records.instance().same_owner(host) {
        return false;
      }
    }
    true
  }

  /// Fill [`Self::rename_scratch`] with the whole OWNER SET — every name this
  /// endpoint publishes at in any role — except the instance name of route
  /// `except`, which is the one the rename is moving off.
  ///
  /// # The rename is the second door onto an instance name
  ///
  /// [`Self::try_register_service`] is the first, and both must enforce the same
  /// rule or a §8.1 defeat lets in by the back door exactly the configuration
  /// registration refuses: an instance name that some other role already
  /// publishes at. So this is the FULL set `Endpoint::name_role_taken` compares
  /// against, not just the instance names it used to hold —
  ///
  /// * every route's instance name, host name, service type and RFC 6763 §7.1
  ///   subtype browse names;
  /// * the §9 meta-query name `_services._dns-sd._udp.local.`, the PTR owner the
  ///   endpoint answers the service-type enumeration at;
  /// * every rename-failure teardown's detached goodbye that still HOLDS its
  ///   instance name. The dead service's stale records must be retracted before
  ///   that name is claimed again, which is the same guard
  ///   [`Self::try_register_service`] applies to the same items.
  ///
  /// `except` skips ONE name and not one route: the renaming route's own service
  /// type and subtype browse names stay in the set. Its own HOST name is the
  /// conditional entry — see [`Self::own_host_admissible_as_instance`], which
  /// decides it, and which is skipped from EVERY route's host push, since a
  /// sibling sharing that name would otherwise push it back.
  ///
  /// A WITHDRAWING route is not skipped here, though `name_role_taken` skips
  /// one: this set is what a rename must avoid, and a name still draining a
  /// §10.1 goodbye is a name a fresh probe should not be started on.
  fn collect_names_in_use(&mut self, except: usize) {
    let own_host = if self.own_host_admissible_as_instance(except) {
      self.services.get(except).map(|route| route.host().clone())
    } else {
      None
    };
    let Self {
      services,
      rename_scratch,
      ..
    } = self;
    for (other, route) in services.iter() {
      if other != except {
        rename_scratch.push(route.name().clone());
      }
      if !own_host
        .as_ref()
        .is_some_and(|free| free.same_owner(route.host()))
      {
        rename_scratch.push(route.host().clone());
      }
      rename_scratch.push(route.service_type().clone());
      for sub in &route.subtypes {
        rename_scratch.push(sub.clone());
      }
    }
    let Self {
      withdrawals,
      rename_scratch,
      ..
    } = self;
    for (_, item) in withdrawals.iter() {
      if item.route.is_none() && item.holds_name {
        rename_scratch.push(item.records.instance().clone());
      }
    }
    // The endpoint's own PTR owner. Unreachable `Err` for a constant that is a
    // valid DNS name; asserted rather than passed over, because dropping it is
    // what failing open would look like.
    let meta = Name::try_from_str(DNS_SD_META_QUERY_NAME);
    debug_assert!(meta.is_ok(), "DNS_SD_META_QUERY_NAME must be a valid DNS name");
    if let Ok(meta) = meta {
      self.rename_scratch.push(meta);
    }
  }

  /// Test-only: move a registered service onto `new_name`, refusing exactly what
  /// a real rename refuses. Returns whether the name was free.
  ///
  /// It runs the SAME screen [`Self::handle_service_timeout`] hands to the state
  /// machine — [`Self::collect_names_in_use`] — so a fixture that asserts which
  /// names a rename may take is asserting the shipped rule rather than a
  /// restatement of it. What it skips is only the conflict that would normally
  /// cause the rename.
  ///
  /// Gated to match `endpoint/tests.rs`, its only consumer, whose `mod tests;`
  /// declaration carries this same predicate. A bare `#[cfg(test)]` compiles it
  /// dead in every `test` build without `std` + `slab`, where the paired
  /// `#[allow(dead_code)]` — not the gate — was what kept `-D warnings` quiet.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn rename_service_for_test(&mut self, handle: ServiceHandle, new_name: Name) -> bool {
    let Some(key) = self.service_key(handle) else {
      return false;
    };
    self.rename_scratch.clear();
    self.collect_names_in_use(key);
    if NamesInUse::new(&self.rename_scratch).holds(&new_name) {
      return false;
    }
    let Some(route) = self.services.get_mut(key) else {
      return false;
    };
    route.proto.rename_for_test(new_name.clone());
    route.name = new_name;
    true
  }

  /// Take whatever RFC 6762 §10.1 goodbye a rename left behind for the OLD name
  /// and enqueue it as a detached withdrawal item.
  ///
  /// It HOLDS the name exactly when the service did not actually move off it —
  /// the suffixed candidate was not a valid DNS name, so the service went
  /// terminal under the name it already had. Its records must then be retracted
  /// before that name is reused: the route-attached teardown that follows owns
  /// no instance records (the handoff took them), so it completes at once and
  /// frees the name, and a quick re-registration would otherwise cancel the only
  /// real goodbye and leave peers with stale PTR/SRV/TXT until TTL.
  ///
  /// A SURVIVING rename's old name is reclaimable instead: the service is alive
  /// under a new name, and a fresh registration of the vacated one supersedes
  /// the goodbye rather than being blocked by it.
  fn drain_rename_goodbye(&mut self, key: usize, now: I) {
    let Some(handoff) = self
      .services
      .get_mut(key)
      .and_then(|route| route.proto.take_rename_goodbye_handoff())
    else {
      return;
    };
    let holds_name = self
      .services
      .get(key)
      .is_some_and(|route| route.name().same_owner(handoff.records.instance()));
    self.enqueue_rename_withdrawal(handoff, now, holds_name);
  }

  /// Produce the next outgoing datagram for a registered service, if one is due.
  /// Writes into `buf` and returns the [`Transmit`] descriptor.
  ///
  /// # The confirm-before-anything contract
  ///
  /// > Once this returns a datagram, NO other state-mutating entry point for
  /// > this service — [`Self::handle_service_timeout`], [`Self::handle`],
  /// > [`Self::unregister_service`] — may be invoked until that datagram's
  /// > [`Self::note_service_transmit_outcome`].
  ///
  /// The core cannot type-check the ordering, so it is enforced by cheap
  /// backstops rather than assumed: a `debug_assert!` at each entry point fails a
  /// non-compliant driver loudly in its own test suite, and in release the single
  /// commit-token slot keeps the damage defined.
  ///
  /// # This is the WIRE COMMIT BOUNDARY
  ///
  /// Probes leave this host only through this method, so RFC 6762 §8.1's
  /// five-second floor is re-read HERE and not only where a probe was enqueued.
  /// The fifteenth conflict of a burst can land between the two — it is counted
  /// endpoint-wide, so it need not even concern this service — and a probe
  /// queued before that latch engaged has never been tested against it. There is
  /// no point after this one, which is why the check lives here — see
  /// `Service::defer_first_probe_under_flood`, which states the rule.
  ///
  /// A service that is WITHDRAWING transmits nothing at all. Its §10.1 goodbye
  /// is the endpoint's own withdrawal item, drained through
  /// [`Self::poll_withdrawal_transmit`]; anything still queued on the service is
  /// a POSITIVE-TTL claim to a name whose goodbye snapshot has already been
  /// taken, so no goodbye could ever retract it. See
  /// [`Self::unregister_service`].
  ///
  /// `Ok(None)` when nothing is due, the service is withdrawing, or the handle
  /// is not registered.
  pub fn poll_service_transmit(
    &mut self,
    handle: ServiceHandle,
    now: I,
    buf: &mut [u8],
  ) -> Result<Option<Transmit>, TransmitError> {
    let Some(key) = self.service_key(handle) else {
      return Ok(None);
    };
    let Self {
      services, flood, ..
    } = self;
    let Some(route) = services.get_mut(key) else {
      return Ok(None);
    };
    if route.withdrawing {
      return Ok(None);
    }
    route.proto.defer_first_probe_under_flood(now, flood);
    route.proto.poll_transmit(now, buf)
  }

  /// Report what each address family's transport did with the datagram most
  /// recently produced by [`Self::poll_service_transmit`] for `handle`.
  ///
  /// ALL lifecycle progression happens here rather than at the poll, so a send
  /// that reached no link advances nothing — neither the goodbye-ownership
  /// latches for an announcement nor the RFC 6762 §8.1 probe sequence. See
  /// [`Self::poll_service_transmit`] for the full contract, including what
  /// [`TransmitConfirm::retire_producer`] obliges the caller to do.
  ///
  /// It also mirrors what the confirm latched into the route: the host addresses
  /// this service has now CONFIRMED-ADVERTISED (which is what a sibling's
  /// withdrawal retention honours), and — once a COMPLETE announcement of this
  /// name has reached every obligated link — the reclaim of any detached
  /// old-name goodbye the announcement supersedes.
  ///
  /// An empty confirm for an unknown handle.
  ///
  /// # It also drains the §9 rename goodbye handoff
  ///
  /// A confirm that resolves a datagram PARKED across a conflict rename installs
  /// a fresh handoff for the old name — its records really are in peer caches —
  /// and it lands after the rename that would otherwise have drained it. Draining
  /// here is what anchors the old name's detached goodbye, and its two-second
  /// anti-pin ceiling, at the confirm rather than at whenever the next service
  /// timeout happens to fall. A confirm that installed nothing drains a `None`,
  /// which is every confirm from a transport that cannot park.
  ///
  /// # The ONE mutating accessor a withdrawal does not close
  ///
  /// [`Self::unregister_service`] makes every other `*_service*` entry point
  /// inert, and this one deliberately stays open: it is the COMPLETION half of a
  /// poll → confirm pair, and the commit token is a single slot. A datagram
  /// handed out before the withdrawal began still owes its outcome, and refusing
  /// it would leave that slot occupied for as long as the route lives while
  /// stranding the route's confirmed-advertised mirror — which is what a
  /// sibling's §10.1 retention screen reads. It advances a lifecycle that is
  /// already retired and enqueues nothing: the transmit queue was emptied when
  /// the withdrawal began and [`Self::poll_service_transmit`] can no longer fill
  /// it.
  ///
  /// A conforming caller never reaches that state — the contract on
  /// [`Self::unregister_service`] forbids retiring a service with a datagram
  /// outstanding — so this is a backstop, not a path.
  pub fn note_service_transmit_outcome(
    &mut self,
    handle: ServiceHandle,
    now: I,
    v4: FamilyAttempt<I>,
    v6: FamilyAttempt<I>,
  ) -> TransmitConfirm {
    let Some(key) = self.service_key(handle) else {
      return TransmitConfirm::NOTHING;
    };
    let (confirm, reclaim_work) = {
      let Self { services, .. } = self;
      let Some(route) = services.get_mut(key) else {
        return TransmitConfirm::NOTHING;
      };
      let (confirm, mcast_emitted) = route.proto.note_transmit_outcome(now, v4, v6);
      // The CONFIRMED-ADVERTISED host addresses, mirrored into the route so
      // sibling retention reads what peers actually hold rather than what was
      // configured. Disjoint fields of one route, so no clone is needed.
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      {
        let [a4, a6] = &mut route.advertised_a;
        a4.clear();
        a6.clear();
        for (ip, [on4, on6]) in route.proto.advertised_a_by_family() {
          if on4 {
            a4.push(ip);
          }
          if on6 {
            a6.push(ip);
          }
        }
        let [aaaa4, aaaa6] = &mut route.advertised_aaaa;
        aaaa4.clear();
        aaaa6.clear();
        for (ip, [on4, on6]) in route.proto.advertised_aaaa_by_family() {
          if on4 {
            aaaa4.push(ip);
          }
          if on6 {
            aaaa6.push(ip);
          }
        }
      }
      // Reclaim superseded records on detached goodbyes PER RECORD and PER
      // FAMILY directly from this confirmed multicast transmission (covering
      // both announcements and multicast query responses), honoring RFC 6762
      // §10.2's 1-second cache-flush grace period for changed identities.
      // Also coordinate ALL confirmed complete host A / AAAA multicasts across
      // live same-host siblings (settling matching rescues by family and
      // recording bounded post-handoff §6 spacing).
      let post_mcast = mcast_emitted.map(|mcast| {
        let svc_handle = route.proto.has_fully_announced().handle();
        let a_addrs = route.proto.records().a_addrs_slice();
        let aaaa_addrs = route.proto.records().aaaa_addrs_slice();
        let full_a = !a_addrs.is_empty()
          && a_addrs.iter().all(|ip| mcast.emitted.a_slice().contains(ip));
        let full_aaaa = !aaaa_addrs.is_empty()
          && aaaa_addrs
            .iter()
            .all(|ip| mcast.emitted.aaaa_slice().contains(ip));
        (
          svc_handle,
          route.name().clone(),
          route.host().clone(),
          mcast,
          full_a,
          full_aaaa,
        )
      });
      (confirm, post_mcast)
    };
    if let Some((svc_handle, name, host, mcast, full_a, full_aaaa)) = reclaim_work {
      if full_a || full_aaaa {
        let [s4, s6] = mcast.spaced_at;
        let delivered_on = [s4.is_some(), s6.is_some()];
        for (_, r) in self.services.iter_mut() {
          if r.withdrawing || r.handle() == svc_handle || !r.host().same_owner(&host) {
            continue;
          }
          if full_a {
            r.proto.note_sibling_host_mcast(
              true,
              now,
              mcast.spaced_at,
              delivered_on,
              mcast.was_rescue,
            );
          }
          if full_aaaa {
            r.proto.note_sibling_host_mcast(
              false,
              now,
              mcast.spaced_at,
              delivered_on,
              mcast.was_rescue,
            );
          }
        }
        self.record_recent_host_spacing(
          &host,
          now,
          full_a,
          full_aaaa,
          mcast.spaced_at,
          mcast.was_rescue,
        );
      }
      if !self.withdrawals.is_empty() {
        self.reclaim_detached_goodbyes(
          svc_handle,
          &name,
          &mcast.emitted,
          mcast.accepted_at,
          false,
        );
      }
    }
    // A confirm can INSTALL a rename handoff (a datagram parked across the
    // rename), and it lands after the rename's own drain, so the old name's
    // goodbye is enqueued here rather than at the next service timeout.
    self.drain_rename_goodbye(key, now);
    confirm
  }

  /// Test-only: RFC 6762 §8.1's conflict history, for the tests that are about
  /// the history itself rather than about what it does to a schedule.
  ///
  /// Gated like [`Self::rename_service_for_test`]: `endpoint/tests.rs` is the
  /// only consumer, and its `mod tests;` declaration carries this predicate.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn flood_for_test(&self) -> &ConflictFlood<I> {
    &self.flood
  }

  /// Test-only: route one [`ServiceEvent`] to a registered service without
  /// building a datagram for it.
  ///
  /// The shipped path is `RouteEvents::next`, which is where every real event
  /// comes from; this is for fixtures that need one specific event delivered at
  /// one specific instant and have no reason to encode a message to get it. The
  /// flood history is the endpoint's own, so what the event counts, it counts.
  ///
  /// Gated like [`Self::rename_service_for_test`]: `endpoint/tests.rs` is the
  /// only consumer, and its `mod tests;` declaration carries this predicate.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn dispatch_service_event_for_test(
    &mut self,
    handle: ServiceHandle,
    event: ServiceEvent<'_>,
    now: I,
  ) {
    let Some(key) = self.service_key(handle) else {
      return;
    };
    let Self {
      services, flood, ..
    } = self;
    if let Some(route) = services.get_mut(key) {
      route.proto.handle_event(event, now, flood);
    }
    self.drain_host_rescue_handoff(key);
  }

  /// Test-only: what a registered service says a §10.1 goodbye must retract.
  ///
  /// [`Self::unregister_service`] takes this itself; a fixture reads it directly
  /// when the SNAPSHOT is the thing under test rather than the withdrawal.
  ///
  /// Gated like [`Self::rename_service_for_test`]: `endpoint/tests.rs` is the
  /// only consumer, and its `mod tests;` declaration carries this predicate.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn service_withdrawal_snapshot_for_test(
    &mut self,
    handle: ServiceHandle,
  ) -> crate::service::WithdrawalSnapshot {
    let key = self
      .service_key(handle)
      .expect("service must be registered");
    self
      .services
      .get_mut(key)
      .expect("route must resolve")
      .proto
      .withdrawal_snapshot()
  }

  /// Test-only: confirm from a projected delivery SHAPE rather than a pair of
  /// per-family attempts.
  ///
  /// Gated like [`Self::rename_service_for_test`]: `endpoint/tests.rs` is the
  /// only consumer, and its `mod tests;` declaration carries this predicate.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn note_service_delivery(
    &mut self,
    handle: ServiceHandle,
    now: I,
    delivery: crate::transmit::TransmitDelivery,
  ) {
    let (v4, v6) = delivery.as_attempts(now);
    let _ = self.note_service_transmit_outcome(handle, now, v4, v6);
  }

  /// Retire a registered service GRACEFULLY: capture what it put on the wire and
  /// begin its RFC 6762 §10.1 TTL=0 goodbye.
  ///
  /// The route is KEPT — so the instance name stays blocked against
  /// re-registration — until the goodbye drains. The caller then pumps
  /// [`Self::poll_withdrawal_transmit`] / [`Self::note_withdrawal_result`] and
  /// learns the route was freed from
  /// [`Self::drain_completed_withdrawals`], which is also what drops the
  /// `Service` itself.
  ///
  /// Two goodbyes can be owed at once and each becomes its own item: a rename
  /// still draining its old name's handoff is enqueued here before the current
  /// name's, so neither can starve the other nor be dropped because their
  /// combined message overflowed a scratch buffer.
  ///
  /// Idempotent, and a no-op for an unknown handle: a driver may retire the same
  /// service more than once (an encode-failure escalation on an already-retiring
  /// service, say) and must not enqueue a duplicate.
  ///
  /// # The service goes INERT here, not when the caller stops calling it
  ///
  /// The route survives the call, so a caller holding its handle can still reach
  /// every `*_service*` accessor. All of them are closed from this point, and
  /// the endpoint closes them rather than trusting a caller to stop:
  ///
  /// * [`Self::poll_service_timeout`] reports no deadline;
  /// * [`Self::handle_service_timeout`] drives nothing — in particular it cannot
  ///   rename the route out from under the goodbye that is already in flight;
  /// * [`Self::poll_service_transmit`] emits nothing, and the queued transmits
  ///   and response deadlines are DISCARDED here rather than left unreachable;
  /// * [`Self::note_service_transmit_outcome`] is the single exception, and its
  ///   own documentation says why.
  ///
  /// The snapshot above names exactly what peers hold, so a positive-TTL
  /// datagram emitted after it — a queued first announcement, a §6.7 legacy
  /// reply, a periodic re-announce — would put records in peer caches that this
  /// goodbye cannot mention and nothing else will ever retract. They would stand
  /// until their own TTL expired. Each bundled driver used to hold a flag of its
  /// own to prevent that; the flag belongs where the state machine now lives.
  ///
  /// # Contract
  ///
  /// Must NOT be called while a datagram from [`Self::poll_service_transmit`] is
  /// still awaiting its [`Self::note_service_transmit_outcome`]: the snapshot
  /// taken here cannot know about records that datagram is about to place in
  /// peer caches, so the goodbye would never withdraw them.
  pub fn unregister_service(&mut self, handle: ServiceHandle, now: I) {
    let Some(key) = self.service_key(handle) else {
      return;
    };
    // A still-undrained rename handoff first: it is a DIFFERENT name, and its
    // goodbye is independent of this teardown's.
    self.drain_rename_goodbye(key, now);
    let Some(snapshot) = self
      .services
      .get_mut(key)
      .map(|route| route.proto.withdrawal_snapshot())
    else {
      return;
    };
    self.begin_withdrawal(handle, snapshot, now);
  }

  /// **Force-remove** the registered service for `handle` IMMEDIATELY, with NO
  /// RFC 6762 §10.1 goodbye.
  ///
  /// This drops the route — and with it the `Service` — and decrements
  /// `services_active` at once: it does NOT send a TTL=0 goodbye, so peers keep
  /// the service in their caches until the records' own TTLs expire, AND the
  /// instance name is released for re-use the moment this returns. It is
  /// intended ONLY for forced / non-graceful removal (an abort path, or after a
  /// confirmed goodbye has already drained).
  ///
  /// # Prefer [`Self::unregister_service`]
  ///
  /// The graceful lifecycle announces a §10.1 goodbye AND holds the name until
  /// that goodbye is confirmed-sent, closing the same-name-reuse race this
  /// primitive deliberately does not guard. The bundled drivers retire services
  /// that way.
  ///
  /// # It still RELINQUISHES, so it still has to say what it asserted
  ///
  /// Sending no goodbye does not make this path quiet. A service force-removed
  /// straight after a confirmed positive send has records on the wire and none
  /// resident anywhere, and the caller may register a replacement at the same
  /// owner names in the very next statement. A delayed echo of the removed
  /// service's own records would then reach normal conflict adjudication and
  /// retire the replacement.
  ///
  /// So this RETAINS what it gives up, taking the removed service's own
  /// withdrawal snapshot on the way out — the same value the graceful path takes
  /// — and keeping it for
  /// [`EndpointConfig::relinquished_retention`](crate::EndpointConfig::relinquished_retention)
  /// on the family that carried it. A never-announced service's snapshot retains
  /// nothing at all, which is correct: it put nothing on any wire.
  ///
  /// A still-draining ROUTE-ATTACHED withdrawal item is retained here too:
  /// dropping the item removes the last resident description of that set, which
  /// is the same relinquishment [`Self::drain_completed_withdrawals`] would have
  /// retained had the goodbye been allowed to finish.
  ///
  /// # Behaviour
  ///
  /// Returns `true` if a route was found and removed, `false` if the handle was
  /// already unknown (idempotent). When this returns, re-registering the same
  /// instance name via [`Self::try_register_service`] succeeds immediately, and
  /// inbound packets no longer match the removed route.
  pub fn force_remove_service(&mut self, handle: ServiceHandle, now: I) -> bool {
    let Some(key) = self.service_key(handle) else {
      return false;
    };
    // BEFORE the route goes: capture any pending shared-host rescue obligation
    // and its post-handoff spacing so a surviving same-host sibling adopts it
    // instead of letting a retiring sender discard a live address rescue.
    let handoff = self.services.get_mut(key).and_then(|route| {
      route.proto.take_host_rescue_handoff_for_removal().map(|h| {
        (
          route.host().clone(),
          h,
          route.proto.latest_multicast_a_spacing(),
          route.proto.latest_multicast_aaaa_spacing(),
          route.proto.latest_rescue_a_spacing(),
          route.proto.latest_rescue_aaaa_spacing(),
        )
      })
    });
    // BEFORE the route goes: what this service put on the wire outlives it, and
    // once the name is released there is nothing left to say it was ours. The
    // MULTICAST half is the screen's, because it asks what could still be
    // echoing and a §6.7 legacy reply left no copy on the group to echo.
    let snapshot = self
      .services
      .get_mut(key)
      .map(|route| route.proto.withdrawal_snapshot());
    if let Some(snapshot) = snapshot {
      self.retain_relinquished(snapshot.records, snapshot.multicast, now);
    }
    let removed = self.services.try_remove(key).is_some();
    if let Some((host, h, a_spaced, aaaa_spaced, a_rescue, aaaa_rescue)) = handoff {
      self.transfer_host_rescue_handoff(
        None,
        &host,
        h,
        a_spaced,
        aaaa_spaced,
        a_rescue,
        aaaa_rescue,
      );
    }
    // Force-remove is a NO-goodbye primitive: also drop any ROUTE-attached
    // withdrawal item for this handle. Otherwise removing the route (and thus
    // the name guard) would let the same name be re-registered while a stale
    // route-attached item still owed a TTL=0 goodbye — a late goodbye would then
    // flush the same-name replacement, contradicting "no goodbye". Detached
    // items (renamed-away OLD names) are independent of this handle's route and
    // are left to drain / be cancelled on reclaim.
    //
    // Each dropped item's record set is RELINQUISHED on the way out, exactly as
    // `drain_completed_withdrawals` would have relinquished it: the item was the
    // last resident copy of a set this endpoint transmitted, and this is the
    // moment it stops being consultable.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      let mut dropped = std::vec::Vec::new();
      self.withdrawals.retain(|(_, item)| {
        let keep = item.route != Some(handle);
        if !keep {
          dropped.push((item.records.clone(), item.multicast.clone()));
        }
        keep
      });
      for (records, multicast) in dropped {
        self.retain_relinquished(records, multicast, now);
      }
    }
    #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
    if removed {
      self.stats.decr_services_active(1);
    }
    removed
  }

  /// Record a confirmed complete host A / AAAA post-handoff multicast (and
  /// rescue) timestamp in the bounded per-host cache so siblings registered
  /// right after inherit it even if the sender retires before registration.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn record_recent_host_spacing(
    &mut self,
    host: &Name,
    now: I,
    full_a: bool,
    full_aaaa: bool,
    spaced_at: [Option<I>; 2],
    was_rescue: bool,
  ) {
    let merge_pair = |dst: &mut [Option<I>; 2], src: [Option<I>; 2]| {
      let [d4, d6] = dst;
      let [s4, s6] = src;
      if let Some(c) = s4 {
        *d4 = Some(match *d4 {
          Some(p) if p >= c => p,
          _ => c,
        });
      }
      if let Some(c) = s6 {
        *d6 = Some(match *d6 {
          Some(p) if p >= c => p,
          _ => c,
        });
      }
    };
    self.recent_host_spacing.retain(|entry| {
      now
        .checked_duration_since(entry.updated_at)
        .is_none_or(|age| age < core::time::Duration::from_secs(2))
    });
    if let Some(entry) = self
      .recent_host_spacing
      .iter_mut()
      .find(|e| e.host.same_owner(host))
    {
      if full_a {
        merge_pair(&mut entry.a_spaced, spaced_at);
        if was_rescue {
          merge_pair(&mut entry.a_rescue, spaced_at);
        }
      }
      if full_aaaa {
        merge_pair(&mut entry.aaaa_spaced, spaced_at);
        if was_rescue {
          merge_pair(&mut entry.aaaa_rescue, spaced_at);
        }
      }
      entry.updated_at = entry.updated_at.max(now);
      return;
    }
    if self.recent_host_spacing.len() >= MAX_RECENT_HOST_SPACING {
      let has_active_floor = |entry: &RecentHostSpacing<I>| {
        let active = |times: [Option<I>; 2]| {
          let [t4, t6] = times;
          [t4, t6].into_iter().flatten().any(|ts| {
            now
              .checked_duration_since(ts)
              .is_none_or(|age| age < core::time::Duration::from_secs(1))
          })
        };
        active(entry.a_spaced)
          || active(entry.aaaa_spaced)
          || active(entry.a_rescue)
          || active(entry.aaaa_rescue)
      };
      if let Some((victim_idx, _)) = self
        .recent_host_spacing
        .iter()
        .enumerate()
        .min_by_key(|(_, entry)| (has_active_floor(entry), entry.updated_at))
      {
        let _ = self.recent_host_spacing.swap_remove(victim_idx);
      }
    }
    let none = [None, None];
    self.recent_host_spacing.push(RecentHostSpacing {
      host: host.clone(),
      a_spaced: if full_a { spaced_at } else { none },
      aaaa_spaced: if full_aaaa { spaced_at } else { none },
      a_rescue: if full_a && was_rescue {
        spaced_at
      } else {
        none
      },
      aaaa_rescue: if full_aaaa && was_rescue {
        spaced_at
      } else {
        none
      },
      updated_at: now,
    });
  }
}
