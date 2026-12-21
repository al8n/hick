//! The `RouteEvents` iterator: demuxes one inbound message into routing events.

use super::*;

type QueryIter<'e, I, P> = <<P as EndpointPools<I>>::Queries as Pool<
  Query<I, <P as EndpointPools<I>>::Answers, <P as EndpointPools<I>>::QueryUpdates>,
>>::Iter<'e>;

/// Iterator over routing decisions for a single incoming datagram.
///
/// Borrows the endpoint mutably for the duration of iteration, and DISPATCHES —
/// it does not merely describe. A [`ServiceEvent`] is applied to the addressed
/// [`Service`] inside this borrow, at the `now` [`Endpoint::handle`] was called
/// with, before any event is yielded; `QueryEvent::Answer` was already applied
/// eagerly in `handle`, and [`RouteEvent::ToQuery`] reports it.
///
/// So a caller dispatches nothing. That is what makes the datagram's receipt
/// instant the instant its conflicts are classified and counted at — RFC 6762
/// §8.1's flood history is folded here, synchronously — rather than whenever a
/// caller got round to forwarding an event it had been handed.
///
/// All wire sections are walked forward via stored [`crate::wire::Records`] /
/// [`crate::wire::Questions`] iterators (zero replay `.nth()` walks), service
/// fan-outs run in one linear [`Pool::for_each_mut`] pass per record, and
/// `ToQuery` fan-outs retain the pool's [`Pool::Iter`] across `next()` calls
/// via split field borrows without allocating or re-walking earlier entries.
pub struct RouteEvents<'a, 'e, I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  src: SocketAddr,
  queries: &'e P::Queries,
  services: &'e mut P::Services,
  flood: &'e mut ConflictFlood<I>,
  withdrawals: &'e [(WithdrawalToken, WithdrawalItem<I>)],
  relinquished: &'e [Relinquished<I>],
  relinquished_identities: &'e [RelinquishedIdentity<I>],
  /// Preserves `&'e mut Endpoint<I, R, P>` variance and inferred outlives
  /// bounds without widening `RouteEvents`' public `where` clause.
  _endpoint: core::marker::PhantomData<&'e mut Endpoint<I, R, P>>,
  #[cfg(test)]
  history_screens: &'e mut usize,
  #[cfg(all(test, feature = "std", feature = "slab"))]
  dispatched: &'e mut std::vec::Vec<Dispatched>,
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  stats: &'e std::sync::Arc<hick_trace::stats::Stats>,
  reader: Option<MessageReader<'a>>,
  /// The instant [`Endpoint::handle`] processed this datagram at, carried in so
  /// the query fan-out weighs the caller's `QuerySpec::with_timeout` window
  /// against the SAME reading that decided whether the answer was collected.
  ///
  /// Without it the two sites disagree about one datagram: `handle` applies and
  /// refuses a late answer eagerly, while the query intentionally stays live
  /// until its own timer fires — so the fan-out below, which screens only
  /// `is_done` / `terminal_emitted`, would announce a record refused for
  /// standing past a boundary the CALLER set. These events are informational, so
  /// that is a report of an answer no caller can find in `collected_answers`
  /// rather than a state change; the remedy is the same either way, because a
  /// consumer cannot tell such a report apart from an accepted one.
  ///
  /// This aligns the two sites on the caller's window and on nothing else.
  /// `Query::handle_event` also declines records on its own terms — a zero
  /// `max_answers` cap, a duplicate, undecodable rdata, a full answer pool — and
  /// the fan-out screens none of those, which is why [`RouteEvent::ToQuery`]
  /// states an offer rather than a receipt. Those refusals stay deliberately
  /// unreported, and a consumer cannot in general reconstruct them: a duplicate
  /// the query already held and an equal record it has just kept leave
  /// `collected_answers` looking the same, and a pool refusal turns on occupancy
  /// no event carries. The window is mirrored because it is the one refusal that
  /// is otherwise INVISIBLE — it turns on a reading taken inside `handle`, so
  /// leaving it unmirrored would let a driver's tick order decide what the
  /// consumer is told.
  ///
  /// It is not re-read per record. The datagram is one event with one processing
  /// instant, which is what keeps its cache writes, its collections and this
  /// fan-out in one epoch instead of splitting a single message across two.
  now: I,
  /// `true` when the QR bit is set (this is a response, not a query).
  /// Used to gate KnownAnswer-suppression routing: KAS hints must only be
  /// extracted from QUERY packets (QR=0); response packets must not poison
  /// the KAS ring.
  is_response: bool,
  /// Identifies THIS datagram, stamped on every conflict it raises so a
  /// service keeps one query's proposal separate from the next. See
  /// [`crate::event::DatagramId`].
  datagram: crate::event::DatagramId,
  /// What this datagram is permitted to do, decided once in `Endpoint::handle`
  /// and consulted per arm below rather than at the iterator's mouth.
  ///
  /// A whole-iterator gate can only answer all-or-nothing, and that is what made
  /// a datagram this endpoint half-believed it had sent itself delete an RFC 6762
  /// §8.2 proposal along with everything else. Gating each arm lets one
  /// permission be denied while another stands.
  admits: Admits,
  state: RouteState<'a, 'e, I, P>,
}

enum RouteState<'a, 'e, I, P>
where
  I: Instant + 'e,
  P: EndpointPools<I> + 'e,
{
  Questions,
  Answers {
    iter: crate::wire::Records<'a>,
    /// Current answer record being fanned out to active queries. Service-side
    /// dispatches for this record have already completed before `current` is
    /// populated, so re-entry on the next `Iterator::next` call resumes only
    /// query fan-out from the retained [`Pool::Iter`].
    current: Option<(crate::wire::Ref<'a>, QueryIter<'e, I, P>)>,
  },
  /// QR=0 only: one whole §8.2 proposal per matching service, before the
  /// per-record authority fan-out below.
  AuthorityProposals,
  Authority,
  Additional {
    iter: crate::wire::Records<'a>,
    /// Current additional record being fanned out to active queries, after its
    /// service-side conflict pass has completed.
    current: Option<(crate::wire::Ref<'a>, QueryIter<'e, I, P>)>,
  },
  Done,
}

impl<'a, 'e, I, R, P> RouteEvents<'a, 'e, I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  /// Construct an active routing iterator for a parsed datagram.
  pub(crate) fn new(
    endpoint: &'e mut Endpoint<I, R, P>,
    src: SocketAddr,
    reader: MessageReader<'a>,
    now: I,
    is_response: bool,
    datagram: crate::event::DatagramId,
    admits: Admits,
  ) -> Self {
    let Endpoint {
      queries,
      services,
      flood,
      withdrawals,
      relinquished,
      relinquished_identities,
      #[cfg(test)]
      history_screens,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats,
      ..
    } = endpoint;
    Self {
      src,
      queries,
      services,
      flood,
      withdrawals,
      relinquished,
      relinquished_identities,
      _endpoint: core::marker::PhantomData,
      #[cfg(test)]
      history_screens,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats,
      reader: Some(reader),
      now,
      is_response,
      datagram,
      admits,
      state: RouteState::Questions,
    }
  }

  /// Construct an inert routing iterator that yields nothing (every permission
  /// denied).
  pub(crate) fn done(
    endpoint: &'e mut Endpoint<I, R, P>,
    src: SocketAddr,
    now: I,
    is_response: bool,
    datagram: crate::event::DatagramId,
    admits: Admits,
  ) -> Self {
    let Endpoint {
      queries,
      services,
      flood,
      withdrawals,
      relinquished,
      relinquished_identities,
      #[cfg(test)]
      history_screens,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats,
      ..
    } = endpoint;
    Self {
      src,
      queries,
      services,
      flood,
      withdrawals,
      relinquished,
      relinquished_identities,
      _endpoint: core::marker::PhantomData,
      #[cfg(test)]
      history_screens,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats,
      reader: None,
      now,
      is_response,
      datagram,
      admits,
      state: RouteState::Done,
    }
  }

  /// Does this datagram's Authority Section carry at least one record proposing
  /// something about `name`? A §8.2 proposal is only worth delivering if it
  /// proposes something about a name we own.
  ///
  /// # Every type, because the probe asks ANY
  ///
  /// EVERY positive-TTL IN record at the name counts, not just SRV/TXT. The
  /// uniqueness question a probe asks is type ANY, so the peer's proposed list —
  /// the one §8.2.1 sorts against ours — is everything it puts at that name.
  /// Filtering to SRV/TXT here makes a peer proposing only an AAAA invisible:
  /// that peer folds our SRV/TXT into its own comparison, finds its AAAA sorts
  /// later, and continues as the winner, while this endpoint receives no
  /// `ProbeProposal` at all and also continues. Two conforming peers, one name,
  /// and duplicate ownership — the outcome the whole mechanism exists to
  /// prevent, invisible unless the peer proposes a type we do not.
  ///
  /// A narrowing survives only where it is actually the rule: RFC 6762 §9's
  /// post-establishment conflict, which `Service` applies to exactly the records
  /// it is authoritative for at that name — asked of its own canonical rdata
  /// forms rather than of a list of rrtypes.
  ///
  /// # …but only what the query ASKS about
  ///
  /// §8.1 defines a probe as a query "with the record name in question in the
  /// Question Section", and §8.2 reads the proposal off "the Authority Section
  /// of *that query*". An Authority Section read without its questions is not a
  /// proposal at all: a QDCOUNT=0 packet, or one asking about an unrelated name,
  /// would trigger §8.2 on any authority record that happens to mention a name
  /// of ours — records it never proposed, and a free one-second deferral on
  /// demand.
  ///
  /// "Asks about" is the QUESTION'S NAME and class, never its QTYPE. §8.2
  /// requires the Authority Section to carry "*all* the records and proposed
  /// rdata being probed for uniqueness", so it is the sender's complete
  /// proposal, and narrowing it by the sender's own QTYPE compares a list that
  /// host never made — see [`matching::question_is_about`].
  ///
  /// # One predicate, one home
  ///
  /// Both halves above are [`ProposalScope`], USED rather than restated —
  /// `service::proposal::adjudicate` scopes the fold with the same type over the
  /// same records, so the two layers cannot answer differently. A second
  /// spelling of the rule is what produces the SRV/TXT defect above: correct one
  /// copy, leave the other, and a peer proposing a type we do not publish goes
  /// unseen by a whole endpoint while it considers itself the winner.
  ///
  /// The invariant that buys — ROUTING OVER-APPROXIMATES VERDICTS: if the fold
  /// would reach `PeerWins` or `WeHold` for a datagram, a `ProbeProposal` was
  /// routed for it. Non-verdicts need not be delivered. Pinned by
  /// `routing_over_approximates_what_the_fold_adjudicates`, which drives
  /// `Endpoint::handle` and `service::proposal::adjudicate` over the SAME
  /// constructed datagrams rather than trusting two spellings to agree.
  ///
  /// # …and it fails CLOSED, unlike [`Self::is_probe_for`]
  ///
  /// Undecodable bytes answer NO here. Nothing is lost by that, because the only
  /// terminal value the fold has for such a datagram is `Verdict::Abandoned`,
  /// and an abandonment is behaviourally identical to `WeHold` — it traces and
  /// changes nothing. So not delivering and delivering-then-abandoning are
  /// indistinguishable to the `Service`, and withholding a whole proposal decides
  /// no more than abandoning it does.
  ///
  /// `Verdict::Abandoned` being a non-yield is what makes this equivalence hold,
  /// and it is pinned by `an_abandoned_proposal_behaves_exactly_like_we_hold`. If
  /// abandonment ever becomes a yield, this disposition must be revisited.
  fn authority_proposes_for(reader: MessageReader<'a>, name: &crate::Name) -> bool {
    // ONE scope for the whole section: the question section decides scope by
    // owner name and class, which does not vary with the record, so it is read
    // at most once here instead of once per authority record.
    let mut scope = ProposalScope::new(|| reader.questions(), name);
    for r in reader.authority() {
      // Exhaustive on purpose: `Admission` has no arm meaning "ours, but skip",
      // so a record admitted here is one the fold folds.
      match scope.admits(&r) {
        Ok(Admission::Ours) => return true,
        Ok(Admission::NotOurs(_)) => continue,
        // Scope is undecidable for the whole datagram, so no later record can
        // answer differently; the fold's only terminal value here is an
        // abandonment, which changes nothing.
        Err(QuestionsUnreadable) => return false,
      }
    }
    false
  }

  /// Is this datagram a probe for `name` — a query actually PROPOSING to take
  /// it, rather than one merely asking about it?
  ///
  /// The RFC 6762 §8.1 defence gate under `answer_questions(false)`. §8.2
  /// defines the probe by what it carries: "each host populates the query
  /// message's Authority Section with the record or records with the rdata that
  /// it would be proposing to use". So the exemption a passive endpoint grants
  /// is owed to a datagram that carries such a record FOR THE QUESTIONED NAME —
  /// not to any datagram that merely declares a nonzero NSCOUNT, and not to a
  /// discovery query that happens to carry an unrelated Authority record. Either
  /// of those would walk a normal query past the suppression boundary that
  /// configuration exists to draw, and out to the service response path.
  ///
  /// [`ProposalScope`] again, so the record this asks for is exactly the record
  /// §8.2 adjudication would fold: owner name and class IN, in the scope of a
  /// question this query asked. The scope's name is the one the question matched,
  /// which is why the gate is per question and service rather than per datagram —
  /// a peer probing our host name proposes nothing about our instance name.
  ///
  /// # …and it OVER-approximates, unlike [`Self::authority_proposes_for`]
  ///
  /// The two gates answer an unreadable Question Section oppositely because what
  /// they release is opposite, and this is the one that must say YES.
  ///
  /// It is not on the verdict path at all. What it releases is a §8.1 DEFENCE of
  /// a name this endpoint has already established — "a host that is not currently
  /// probing … MUST … defend" — against a datagram that is already probe-shaped
  /// at that name in class IN, since `QuestionsUnreadable` is only reachable
  /// after a record has matched `name` in class IN. Failing closed here would let
  /// a prober whose Question Section will not read take an advertised name from a
  /// passive endpoint, purely because the endpoint could not read the section.
  /// §8.1 makes defending a name in use a duty this configuration has not opted
  /// out of.
  ///
  /// The other direction has no such cost: withholding a whole `ProbeProposal`
  /// decides nothing, exactly as abandoning one decides nothing, so the proposal
  /// gate is free to fail closed. A RECORD that will not parse is still NO here —
  /// the exemption is owed to a record that reads, not to a nonzero NSCOUNT.
  fn is_probe_for(reader: MessageReader<'a>, name: &crate::Name) -> bool {
    let mut scope = ProposalScope::new(|| reader.questions(), name);
    for r in reader.authority() {
      // `names_match_record` is already false for an owner name that will not
      // decode, but the requirement is stated where it is required: the
      // exemption is owed to a record that is fully readable, not to one whose
      // owner merely might have been ours.
      if !name_fully_decodes(&r.name()) {
        continue;
      }
      match scope.admits(&r) {
        // FAIL-OPEN, and deliberately: see above. An undecidable Question
        // Section must not cost an established name its §8.1 defence.
        Ok(Admission::Ours) | Err(QuestionsUnreadable) => return true,
        Ok(Admission::NotOurs(_)) => continue,
      }
    }
    false
  }

  /// Evaluate the relinquished-history screen ONCE for a single section record
  /// before fanning conflicts out across every candidate service.
  ///
  /// `Endpoint::relinquished_asserts` is a whole-record answer — it depends on
  /// the record, this endpoint's own history, the arriving family and the
  /// section the record arrived in, never on which route the fan-out visits.
  /// Because each conflict fan-out now walks `services` in a single pass per
  /// record, calling this once at the start of the fan-out guarantees at most
  /// one history scan per record regardless of how many services match it.
  ///
  /// The answer is a [`ConflictHistory`] rather than a decision because the two
  /// consumers spend it differently and only one of them may suppress: see the
  /// note in [`Self::dispatch_service_conflicts`].
  fn relinquished_screen_for_record(
    &mut self,
    r: &crate::wire::Ref<'_>,
    section: crate::service::RecordSection,
  ) -> ConflictHistory {
    let answer = if Endpoint::<I, R, P>::relinquished_asserts(
      self.withdrawals,
      self.relinquished,
      self.relinquished_identities,
      r,
      self.now,
      crate::transmit::Family::of(self.src),
      section,
    ) {
      ConflictHistory::Relinquished
    } else {
      ConflictHistory::Unmatched
    };
    #[cfg(test)]
    {
      *self.history_screens = self.history_screens.saturating_add(1);
    }
    answer
  }

  /// Fan out QR=0 known-answer suppression hints (`ServiceEvent::KnownAnswer`)
  /// across every matching live service in a single linear pass.
  fn dispatch_known_answers(&mut self, r: &crate::wire::Ref<'a>) {
    if self.services.is_empty() {
      return;
    }
    // A QR=0 PTR owned by the DNS-SD service-type enumeration meta name is a
    // known-answer for the §9 meta reply. Its owner is none of our RRset names,
    // so fan it out to EVERY service (mirroring how the meta QUESTION routes to
    // all of them); each service decides whether the PTR target matches its own
    // type.
    let is_meta_ptr = is_meta_query_name(&r.name()) && r.rtype() == ResourceType::Ptr;
    let src = self.src;
    let now = self.now;
    let Self {
      services,
      flood,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      ..
    } = self;
    services.for_each_mut(|_, route| {
      // A withdrawing route's service is being torn down — never route a
      // known-answer to it either, matching the question-dispatch and conflict
      // skips (no dispatch after retirement).
      if route.withdrawing {
        return;
      }
      if is_meta_ptr
        || names_match_record(route.name(), r)
        || names_match_record(route.host(), r)
        || names_match_record(route.service_type(), r)
      {
        let ev = ServiceEvent::KnownAnswer(KnownAnswer::new(src, *r));
        #[cfg(all(test, feature = "std", feature = "slab"))]
        dispatched.push(super::Dispatched::new(route.handle(), &ev));
        route.proto.handle_event(ev, now, flood);
      }
    });
  }

  /// The HOST half of the conflict fan-out, for the QR=0 authority path whose
  /// INSTANCE half is delivered whole as a [`ProbeProposal`] instead. Walks all
  /// registered services in one linear pass per record.
  fn dispatch_host_conflicts(
    &mut self,
    r: &crate::wire::Ref<'a>,
    origin: ConflictOrigin,
    section: crate::service::RecordSection,
  ) {
    if r.mdns_class().class() != ResourceClass::In || self.services.is_empty() {
      return;
    }
    // THE RELINQUISHED-RRSET SCREEN, and this helper builds only `HostConflict`
    // — the one consequence that still SUPPRESSES on a history match rather than
    // being delivered labelled. See the note on the same call in
    // `dispatch_service_conflicts` for why the two consequences part company
    // here, and why this call is asked of the family the datagram ARRIVED on.
    if self
      .relinquished_screen_for_record(r, section)
      .is_relinquished()
    {
      return;
    }
    let now = self.now;
    let datagram = self.datagram;
    let Self {
      services,
      flood,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      ..
    } = self;
    services.for_each_mut(|_, route| {
      if route.withdrawing {
        return;
      }
      if names_match_record(route.host(), r)
        && is_host_conflict_rtype(r.rtype())
        && route_publishes_host_rtype(route, r.rtype())
      {
        let ev = ServiceEvent::HostConflict(HostConflict::new(*r, origin, datagram));
        #[cfg(all(test, feature = "std", feature = "slab"))]
        dispatched.push(super::Dispatched::new(route.handle(), &ev));
        route.proto.handle_event(ev, now, flood);
      }
    });
  }

  /// The ONE conflict-routing decision for a record `r`, shared by the Answers,
  /// Authority and Additional sections. Walks registered services once in
  /// `Pool::iter` order and dispatches to every matching live route:
  ///   * instance-name match, ANY rrtype → ProbeConflict. §8.1's input is every
  ///     type at a name being probed, so the router routes every type and the
  ///     narrower §9 rule is applied by `Service` on the established side.
  ///     Service-type / shared names are never conflicts;
  ///   * host-name match + A/AAAA → HostConflict.
  ///
  /// Conflicts are only routed for class-IN records — a record with class ANY or
  /// an unknown class is not the same-class RRset RFC 6762 §9 requires, so it
  /// must not drive rename / host-conflict surfacing.
  ///
  /// `origin` is the caller's witness for HOW `r` arrived, and it is a parameter
  /// rather than something inferred here because only the caller knows: this
  /// helper sees one record and cannot tell an Authority-section proposal from
  /// an Answer-section assertion. It rides on the `ProbeConflict` so `Service`
  /// can apply §8.2's tiebreak to a peer's tentative probe and §8.1/§9 to a
  /// peer's response — different rules over different inputs. See
  /// [`ConflictOrigin`].
  fn dispatch_service_conflicts(
    &mut self,
    r: &crate::wire::Ref<'a>,
    origin: ConflictOrigin,
    section: crate::service::RecordSection,
  ) {
    if r.mdns_class().class() != ResourceClass::In || self.services.is_empty() {
      return;
    }
    // THE RELINQUISHED-RRSET SCREEN.
    //
    // RFC 6762 §9's "identical rdata is never a conflict", asked of what this
    // ENDPOINT recently asserted rather than only of what the receiving service
    // still publishes. It is a whole-record answer, so it is taken once here
    // rather than per candidate route.
    //
    // A LABEL FOR THE INSTANCE HALF, A SUPPRESSION FOR THE HOST HALF. A match
    // cannot mean "this was ours" — a §9 fault-tolerance twin publishing
    // identical rdata is indistinguishable from our own ghost at the instant of
    // the lookup, and §9 exists to protect exactly that twin. What a match
    // licenses therefore depends on what the receiver would DO with it:
    //
    //   * A pre-authoritative `ProbeConflict` costs, at most, §8.2's one-second
    //     deferral — and §8.2's own script separates the two cases for us,
    //     because a ghost cannot answer the re-probe and a live incumbent can.
    //     So it is DELIVERED carrying [`ConflictHistory::Relinquished`] and the
    //     service defers instead of renaming. Dropping it here instead lets a
    //     successor probe and announce clean over an incumbent inside the
    //     retention window: a defence that never reaches a service is not merely
    //     delayed, it is unappealable.
    //   * A `HostConflict` is TERMINAL and caller-visible, and nothing in this
    //     crate re-verifies it — the HOST NAME is never probed, so there is no
    //     re-probe whose silence could convict a ghost. It stays suppressed.
    //     Suppressing the EVENT is all that buys, though: where the owner is
    //     also the route's instance name the record is still delivered as a
    //     labelled `ProbeConflict` carrying [`ConflictRole::InstanceAndHost`],
    //     because the instance role is the one being probed and it owes §8.1 an
    //     answer for every type at that name — and because that premise, "the
    //     name is never probed", is FALSE for this owner: `write_probe` asks ANY
    //     for it and proposes exactly these A/AAAA, so §9's reversible same-name
    //     reset has the re-verification the host cell lacks. The role is what
    //     carries the host rule's proven AUTHORITY across the fall-through, so
    //     the established cell can spend it.
    //
    // The router still cannot see lifecycle state and does not need to: it
    // states the fact, and `Service::handle_event` — which knows the phase —
    // decides. NEITHER instance cell drops a labelled record. An ESTABLISHED
    // service spends the label on nothing at all: §9's revert-to-probing runs as it
    // would unlabelled, because dropping it there risked consuming a conforming
    // peer's whole BOUNDED §8.3 announcement burst — at least two responses one
    // second apart, MAY continue to eight with the interval at least doubling each
    // time, then silence until queried — inside the window, and nothing replays a
    // conflict once the window lapses.
    //
    // THE DOUBLING FLOOR BOUNDS HOW MUCH OF THAT BURST THE WINDOW CAN EVER COVER
    // WHOLE. By the fourth response, elapsed time since the first is at least 1 +
    // 2 + 4 = 7 seconds, and no 5-second window that holds the first response can
    // also hold one 7 seconds later — so only a MINIMUM-CONFORMANT burst (two or
    // three responses, near the one-second floor) is ever wholly swallowed. A peer
    // that sends four or more always leaves a later response outside the window.
    //
    // The gap it closes: a withdrawing route stops holding its host name for the
    // registration guard, so a replacement may take host `H` with address set
    // `A2` while the route that held `H` with `A1` is still draining its §10.1
    // goodbye. A delayed positive-TTL echo of `A1` — OUR OWN BYTES — is then
    // adjudicated against `A2` and retires a live service with a TERMINAL
    // `ServiceUpdate::HostConflict`. Service B structurally cannot recognise
    // `A1`; only the endpoint can, which is why the screen is here and not in
    // `Service::handle_event` beside the rule it extends.
    //
    // It is NOT an attempt at RECOGNISING the datagram as our own echo, and no
    // such attempt can be sound — the three independent reasons are in
    // `endpoint::relinquished`: a replaying peer reproduces every signal a
    // driver's send log weighs, one send can be delivered as several copies
    // while a credit is spent once, and recognition state is evicted under
    // traffic while the obligation is per copy. This screen turns on none of
    // that — it reads what this endpoint published and gave up.
    //
    // ASKED OF THIS DATAGRAM'S OWN FAMILY. A multicast datagram travels back
    // over a socket that carried it out, so a record only IPv4 ever transmitted
    // can hold no IPv6 echo — and disowning one would be silencing a GENUINE
    // peer's conflict purely for agreeing with a transmission that family never
    // saw.
    //
    // AND ONCE PER RECORD, not once per candidate service.
    let history = self.relinquished_screen_for_record(r, section);
    let src = self.src;
    let now = self.now;
    let datagram = self.datagram;
    let Self {
      services,
      flood,
      #[cfg(all(test, feature = "std", feature = "slab"))]
      dispatched,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats,
      ..
    } = self;
    services.for_each_mut(|_, route| {
      // A withdrawing route's service is being torn down (only its goodbye is still
      // draining) — never route a conflict to it. The route is retained for the
      // name guard, but dispatching ProbeConflict/HostConflict here would feed
      // terminal events into a proto the driver no longer drains (it skips
      // withdrawing/errored contexts), letting a peer flood the proto event slab
      // of a retiring service until GC — a bounded-time but unbounded-size
      // growth path. Mirrors the question-dispatch and known-answer skips.
      if route.withdrawing {
        return;
      }
      // HOST first, INSTANCE second, which is only observable when one service's
      // instance and host names are the SAME name. The instance test below does
      // not screen by rtype, so leading with it would swallow an A/AAAA that the
      // host test owns and turn a `HostConflict` into a `ProbeConflict`. Testing
      // the narrower rule first keeps every A/AAAA-at-the-host-name decision
      // the host rule's, and confines the widening to records only the instance
      // test claims.
      //
      // Precedence over the EVENT, never over the CONFLICT. The one case where
      // the host rule matches and still does not consume the record is a
      // history-labelled record at a name that is this route's instance name
      // too — see below.
      //
      // `route_publishes_host_rtype` is the RRSET-OWNERSHIP half of the host
      // rule, and a route that fails it FALLS THROUGH to the instance test
      // rather than being skipped. That is deliberate: the two rules are
      // independent predicates over different names, and when one service's
      // instance name IS its host name a record we hold no host RRset for is
      // still a peer asserting something at a UNIQUE INSTANCE name — §8.1's
      // "any conflicting Multicast DNS response" while probing, and once
      // advertised, screened by the established arm against the records this
      // service is actually authoritative for there. Declining the host rule
      // must not also delete the instance rule's input.
      //
      // WHICH ROLE the record reaches the instance rule UNDER is a separate
      // question from whether it reaches it, and the two fall-throughs answer it
      // oppositely — see [`ConflictRole`]. Declining the host rule leaves the
      // instance role alone to be authoritative; falling through a MATCHED host
      // rule does not.
      let mut role = ConflictRole::Instance;
      if names_match_record(route.host(), r)
        && is_host_conflict_rtype(r.rtype())
        && route_publishes_host_rtype(route, r.rtype())
      {
        if !history.is_relinquished() {
          let ev = ServiceEvent::HostConflict(HostConflict::new(*r, origin, datagram));
          #[cfg(all(test, feature = "std", feature = "slab"))]
          dispatched.push(super::Dispatched::new(route.handle(), &ev));
          route.proto.handle_event(ev, now, flood);
          return;
        }
        // THE LABELLED RECORD RAISES NO `HostConflict`: the terminal
        // consequence is the one a history match still suppresses outright.
        //
        // WHAT THE DROP MAY NOT ALSO DO is answer for the INSTANCE role. When
        // this route's instance name IS its host name the record belongs to BOTH
        // roles: A/AAAA under that name are members of the §8.2 proposal this
        // service is probing with, and §8.1's "any conflicting Multicast DNS
        // response" covers every type at a name being probed. Role precedence
        // decides which EVENT a record becomes; it may not decide that the
        // record is no conflict at all. An unconditional `return` here — the
        // obvious way to stop a suppressed `HostConflict` sliding into the
        // instance arm — discards a live incumbent's defence of a name we are
        // actively probing, and the successor then completes probing and
        // announcing over it: precisely the usurpation the pre-authoritative
        // cell prevents, reached through the other role.
        //
        // So a route wearing both roles for this owner FALLS THROUGH to the
        // instance rule below and takes the labelled `ProbeConflict`. A route
        // with no second role to fall through to is skipped.
        if !names_match_record(route.name(), r) {
          // The suppression stands here, but observably rather than silently.
          // Standing obligation, filed as issue #92 — once host-name ownership
          // gets its own probing and defence, this becomes delivery-labelled,
          // exactly as the instance cells already are.
          warn!(
            target: "mdns_proto::endpoint",
            handle = route.handle().raw(),
            rtype = ?r.rtype(),
            "dispatch_service_conflicts: relinquished-history host match dropped — no \
             instance role to fall through to"
          );
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          stats.relinquished_host_conflicts_suppressed(1);
          return;
        }
        // AND IT FALLS THROUGH WEARING BOTH ROLES. Suppressing the host
        // CONSEQUENCE does not unprove the host AUTHORITY: this route publishes
        // an RRset of this rrtype at this name, which is §9's "a unique record
        // for which it is currently authoritative" in as many words. Delivering
        // the record as a bare instance-role conflict throws that away, and the
        // ESTABLISHED cell then drops it — `canonical_rdata_forms` names SRV,
        // TXT and NSEC and never an address, so its instance-authority gate
        // answers "we assert no record of this type at this name" for an A/AAAA
        // that we do in fact assert there. The same peer response would then be
        // handled while probing and silently discarded once announced.
        //
        // The host cell's own reason for suppressing does not reach this case.
        // It suppresses because a `HostConflict` is terminal AND the host name
        // is never probed, so nothing can re-verify a labelled record. Here the
        // owner IS being probed — `write_probe` asks ANY for it and proposes
        // exactly these A/AAAA — so the re-verification the host cell lacks
        // already exists, and §9's reversible same-name reset can spend it.
        role = ConflictRole::InstanceAndHost;
      }
      // EVERY type at the instance name, not just SRV/TXT. A probing host owes
      // §8.1 a deferral on "any conflicting Multicast DNS response" for a name
      // it is probing, and the name it is probing is asked about as type ANY —
      // so an existing owner's A, AAAA or NSEC at that name is a response
      // claiming our tentative name just as much as its SRV is. Screening
      // those out here let this service finish probing and announce over a peer
      // that already holds the name.
      //
      // Widening is safe because the narrowing lives where the narrow rule is
      // true: §9's post-establishment arm in `Service::handle_event` asks its
      // OWN canonical rdata forms whether it is authoritative for this type at
      // this name before reverting an ESTABLISHED service to probing, so a type
      // it asserts nothing of — a shared PTR, say — is dropped there. A record
      // it does assert (SRV, TXT, and the §6.1 instance NSEC) is §9's conflict
      // and is adjudicated. What reaches a PRE-authoritative service is §8.1's
      // input, which is every type.
      if names_match_record(route.name(), r) {
        let ev = ServiceEvent::ProbeConflict(ProbeConflict::new(src, *r, datagram, history, role));
        #[cfg(all(test, feature = "std", feature = "slab"))]
        dispatched.push(super::Dispatched::new(route.handle(), &ev));
        route.proto.handle_event(ev, now, flood);
      }
    });
  }
}

impl<'a, I, R, P> Iterator for RouteEvents<'a, '_, I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  type Item = Result<RouteEvent<'a>, HandleError>;

  fn next(&mut self) -> Option<Self::Item> {
    let Some(reader) = self.reader else {
      self.state = RouteState::Done;
      return None;
    };

    loop {
      match self.state {
        RouteState::Questions => {
          // RFC 6762 §6: questions in received responses MUST be silently
          // ignored regardless of answering mode.
          if !self.is_response && !self.services.is_empty() {
            // Gate question→service routing on `EndpointConfig::answer_questions`
            // and datagram provenance (already folded into `self.admits`).
            //
            // Under `DefenceOnly`, ONLY a real Multicast DNS peer on port 5353
            // carrying a proposed Authority record for a unique name this
            // endpoint owns gets the RFC 6762 §8.1 defence exemption.
            let defence_only = match self.admits.answering() {
              Answering::All => Some(false),
              Answering::DefenceOnly => Some(true),
              Answering::None => None,
            };
            let could_be_a_probe = reader.header().authority_count() > 0
              && self.src.port() == crate::constants::MDNS_PORT;
            if let Some(defence_only) = defence_only
              && (!defence_only || could_be_a_probe)
            {
              let id = reader.header().id();
              let truncated = reader.header().flags().is_truncated();
              let src = self.src;
              let now = self.now;
              let datagram = self.datagram;
              for q in reader.questions() {
                let qname = q.qname();
                // RFC 6763 §9 service-type enumeration: route the meta-query to
                // EVERY live service so each answerable one emits its type PTR.
                let is_meta = !defence_only
                  && is_meta_query_name(&qname)
                  && matches!(q.qtype(), ResourceType::Ptr | ResourceType::Any);
                // The §8.1 defence gate's answer for THIS question, shared
                // across routes with the same unique name and cached per
                // `(route, [instance, host])` for the whole datagram so
                // repeated questions scan the Authority section at most once.
                let mut is_a_probe: Option<bool> = None;
                let Self {
                  services,
                  flood,
                  #[cfg(all(test, feature = "std", feature = "slab"))]
                  dispatched,
                  ..
                } = self;
                services.for_each_mut(|_, route| {
                  // A withdrawing route's service is gone (only its goodbye is
                  // still draining) — never route an incoming question to it,
                  // or it could emit a positive-TTL answer contradicting its
                  // own TTL=0 goodbye.
                  if route.withdrawing {
                    return;
                  }
                  // The UNIQUE names this route owns (slot 0 = instance,
                  // slot 1 = host), and the only ones a §8.1 defence covers —
                  // which is all `defence_only` mode routes.
                  let questioned_unique_slot = if names_match(route.name(), &qname) {
                    Some(0usize)
                  } else if names_match(route.host(), &qname) {
                    Some(1usize)
                  } else {
                    None
                  };
                  let unique_name_match = match questioned_unique_slot {
                    None => false,
                    // Answering is enabled, so the question routes on the name alone.
                    Some(_) if !defence_only => true,
                    // Passive: only a datagram that actually PROPOSES to take
                    // this name gets the §8.1 exemption.
                    Some(slot_idx) => {
                      if route.probe_cache_datagram != Some(datagram) {
                        route.probe_cache_datagram = Some(datagram);
                        route.probe_cache = [None, None];
                      }
                      if let Some(known) = is_a_probe {
                        if let Some(slot) = route.probe_cache.get_mut(slot_idx) {
                          *slot = Some(known);
                        }
                        known
                      } else if let Some(Some(known)) = route.probe_cache.get(slot_idx).copied() {
                        is_a_probe = Some(known);
                        known
                      } else {
                        let name = if slot_idx == 0 {
                          route.name()
                        } else {
                          route.host()
                        };
                        let probe = Self::is_probe_for(reader, name);
                        is_a_probe = Some(probe);
                        if let Some(slot) = route.probe_cache.get_mut(slot_idx) {
                          *slot = Some(probe);
                        }
                        probe
                      }
                    }
                  };
                  if unique_name_match
                    || (!defence_only
                      && (is_meta
                        || names_match(route.service_type(), &qname)
                        || route.subtypes.iter().any(|s| names_match(s, &qname))))
                  {
                    let ev = ServiceEvent::Question(
                      ServiceQuestion::new(q, src, id)
                        // RFC 6762 §7.2: a TC-bit query spreads its known
                        // answers across multiple packets — the responder delays
                        // longer so the follow-up packets accumulate before it
                        // suppresses.
                        .with_truncated(truncated),
                    );
                    #[cfg(all(test, feature = "std", feature = "slab"))]
                    dispatched.push(super::Dispatched::new(route.handle(), &ev));
                    route.proto.handle_event(ev, now, flood);
                  }
                });
              }
            }
          }
          self.state = RouteState::Answers {
            iter: reader.answers(),
            current: None,
          };
          continue;
        }
        RouteState::Answers { .. } => {
          // Query-side fan-out (QR=1 only), resumed via the retained
          // `Pool::Iter` in O(1) amortized per query. The eager pass in
          // `Endpoint::handle` already applied accepted answers; events yielded
          // here are informational.
          let query_ev = if let RouteState::Answers {
            current: Some((r, ref mut query_iter)),
            ..
          } = self.state
          {
            let now = self.now;
            let mut found = None;
            for (_, q) in query_iter.by_ref() {
              if q.is_done() || q.terminal_emitted() || q.caller_window_shut(now) {
                continue;
              }
              if names_match_record(q.qname(), &r) && qry_query_accepts(q, &r) {
                found = Some(RouteEvent::ToQuery(ToQuery::new(
                  q.handle(),
                  QueryEvent::Answer(r),
                )));
                break;
              }
            }
            found
          } else {
            None
          };
          if let Some(ev) = query_ev {
            return Some(Ok(ev));
          }

          // Advance the stored `Records<'a>` wire iterator to the next answer
          // record without re-walking earlier records.
          let next_record = if let RouteState::Answers {
            ref mut iter,
            ref mut current,
          } = self.state
          {
            *current = None;
            iter.next()
          } else {
            None
          };
          let Some(r) = next_record else {
            self.state = RouteState::AuthorityProposals;
            continue;
          };

          // Exclude EDNS0 OPT pseudo-RRs (RFC 6891 §6.1.1) and TTL=0 goodbyes
          // (RFC 6762 §10.1): goodbyes were already offered to the cache in
          // `Endpoint::handle` and must not surface ghost answers or conflicts.
          if r.rtype() == ResourceType::Opt || r.ttl() == 0 {
            continue;
          }

          // Service-side fan-out (single linear pass across `services`):
          //   * QR=1: ProbeConflict / HostConflict when adjudication is admitted.
          //   * QR=0: KnownAnswer suppression hints when quieting is admitted
          //     (never conflicts — a querier mentioning our names must not
          //     trigger auto-rename).
          if self.is_response {
            if self.admits.adjudication() {
              self.dispatch_service_conflicts(
                &r,
                ConflictOrigin::AuthoritativeResponse,
                crate::service::RecordSection::Answer,
              );
            }
          } else if self.admits.quieting() {
            self.dispatch_known_answers(&r);
          }

          // Enter query fan-out for this answer record if observation is
          // admitted and at least one query is active.
          if self.is_response && self.admits.observation() && !self.queries.is_empty() {
            let query_iter = self.queries.iter();
            if let RouteState::Answers { current, .. } = &mut self.state {
              *current = Some((r, query_iter));
            }
          }
          continue;
        }
        RouteState::AuthorityProposals => {
          // RFC 6762 §8.2's tiebreak input is a whole query: deliver one
          // `ProbeProposal` per matching live service before per-record host
          // conflict routing below.
          //
          // QR=0 from port 5353 only, gated on ADJUDICATION.
          if !self.is_response
            && self.src.port() == crate::constants::MDNS_PORT
            && self.admits.adjudication()
            && reader.header().authority_count() > 0
            && !self.services.is_empty()
          {
            let src = self.src;
            let now = self.now;
            let datagram = self.datagram;
            let Self {
              services,
              flood,
              #[cfg(all(test, feature = "std", feature = "slab"))]
              dispatched,
              ..
            } = self;
            services.for_each_mut(|_, route| {
              if route.withdrawing {
                return;
              }
              if Self::authority_proposes_for(reader, route.name()) {
                let ev = ServiceEvent::ProbeProposal(ProbeProposal::new(src, reader, datagram));
                #[cfg(all(test, feature = "std", feature = "slab"))]
                dispatched.push(super::Dispatched::new(route.handle(), &ev));
                route.proto.handle_event(ev, now, flood);
              }
            });
          }
          self.state = RouteState::Authority;
          continue;
        }
        RouteState::Authority => {
          // Authority-section records are tentative-probe claims (RFC 6762 §8.2)
          // on QR=0 or response authority records on QR=1. Both require port
          // 5353 and ADJUDICATION (section-level suppression, not a datagram
          // drop, so `packets_dropped` is not bumped).
          if self.src.port() == crate::constants::MDNS_PORT
            && self.admits.adjudication()
            && !self.services.is_empty()
          {
            for r in reader.authority() {
              if r.rtype() == ResourceType::Opt || r.ttl() == 0 {
                continue;
              }
              // The INSTANCE half of a QR=0 authority section was already
              // delivered whole by `AuthorityProposals` above, so QR=0 runs
              // host-conflict routing only; QR=1 keeps full per-record
              // conflict routing.
              if self.is_response {
                self.dispatch_service_conflicts(
                  &r,
                  ConflictOrigin::AuthoritativeResponse,
                  crate::service::RecordSection::Authority,
                );
              } else {
                self.dispatch_host_conflicts(
                  &r,
                  ConflictOrigin::TentativeProbe,
                  crate::service::RecordSection::Authority,
                );
              }
            }
          }
          self.state = if self.is_response {
            RouteState::Additional {
              iter: reader.additional(),
              current: None,
            }
          } else {
            RouteState::Done
          };
          continue;
        }
        RouteState::Additional { .. } => {
          // Query fan-out (QR=1 only; non-responses transitioned directly to
          // `Done` after `Authority`), resumed via the retained `Pool::Iter`.
          let query_ev = if let RouteState::Additional {
            current: Some((r, ref mut query_iter)),
            ..
          } = self.state
          {
            let now = self.now;
            let mut found = None;
            for (_, q) in query_iter.by_ref() {
              if q.is_done() || q.terminal_emitted() || q.caller_window_shut(now) {
                continue;
              }
              if names_match_record(q.qname(), &r) && qry_query_accepts(q, &r) {
                found = Some(RouteEvent::ToQuery(ToQuery::new(
                  q.handle(),
                  QueryEvent::Answer(r),
                )));
                break;
              }
            }
            found
          } else {
            None
          };
          if let Some(ev) = query_ev {
            return Some(Ok(ev));
          }

          let next_record = if let RouteState::Additional {
            ref mut iter,
            ref mut current,
          } = self.state
          {
            *current = None;
            iter.next()
          } else {
            None
          };
          let Some(r) = next_record else {
            self.state = RouteState::Done;
            return None;
          };

          if r.rtype() == ResourceType::Opt || r.ttl() == 0 {
            continue;
          }

          // DNS-SD responders carry SRV/TXT/A/AAAA (and the §6.1 instance NSEC)
          // in the Additional section, so QR=1 additionals run service-conflict
          // detection FIRST (when adjudication is admitted) and query fan-out
          // second (when observation is admitted), never KAS.
          if self.admits.adjudication() {
            self.dispatch_service_conflicts(
              &r,
              ConflictOrigin::AuthoritativeResponse,
              crate::service::RecordSection::Additional,
            );
          }
          if self.admits.observation() && !self.queries.is_empty() {
            let query_iter = self.queries.iter();
            if let RouteState::Additional { current, .. } = &mut self.state {
              *current = Some((r, query_iter));
            }
          }
          continue;
        }
        RouteState::Done => return None,
      }
    }
  }
}
