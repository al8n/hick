//! RFC 6762 §8.2 simultaneous-probe tiebreak and §9 conflict classification, resolution, and renaming.

use super::*;

/// The instance names this endpoint ALREADY HOLDS, handed to a rename so it
/// picks one that is free.
///
/// A rename used to choose blind and let the caller discover the collision:
/// the `Service` mutated its own records, emitted `Renamed`, and a driver then
/// offered the new name to the route table, which could refuse it. Every
/// driver had to carry the same reconciliation for that refusal — retire the
/// renamer, synthesize a `Conflict`, take the old name's goodbye handoff and
/// enqueue it as a NAME-HOLDING item so the dead service's records were
/// retracted before the name could be reused — and each driver had to get all
/// of it right.
///
/// Now the endpoint owns the `Service`, so the names in use and the name being
/// chosen are readable in ONE borrow, and the rename simply does not choose a
/// taken one. The collision arm has no state that can reach it.
///
/// It is a borrowed slice rather than the route table itself because the route
/// holding the `Service` is mutably borrowed while the rename runs — the names
/// are collected first, on the tick a rename is actually imminent.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NamesInUse<'a> {
  names: &'a [crate::Name],
}

impl<'a> NamesInUse<'a> {
  /// Every instance name this endpoint holds EXCEPT the renaming service's own
  /// — a route never collides with itself.
  #[inline]
  pub(crate) const fn new(names: &'a [crate::Name]) -> Self {
    Self { names }
  }

  /// Nothing is held. Used by tests that drive a `Service` with no route table
  /// behind it.
  ///
  /// Gated to match its only callers — [`Service::tick_for_test`] and
  /// `service/tests.rs`, whose `mod tests;` declaration carries this same
  /// predicate. A `cfg_attr(not(test), allow(dead_code))` silenced only the
  /// non-test build and left it compiled, and dead, in any `test` build that
  /// reached this heap tier without `slab`.
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) const EMPTY: Self = Self { names: &[] };

  /// DNS-name equality, not string equality: a name differing only in the
  /// optional trailing root dot is the SAME owner on the wire, so a string
  /// test would let a rename claim a name the route table already holds. See
  /// [`crate::Name::same_owner`].
  #[inline]
  pub(crate) fn holds(&self, candidate: &crate::Name) -> bool {
    self.names.iter().any(|n| n.same_owner(candidate))
  }

  /// How many names must be stepped over at worst. Each rename attempt yields
  /// a distinct suffix, so one more attempt than this always reaches a free
  /// name — which is what makes the search terminate without a magic bound.
  #[inline]
  pub(super) fn len(&self) -> usize {
    self.names.len()
  }
}

/// Build a new instance-name string by appending (or replacing) a `-N` suffix
/// on the first DNS label.
///
/// `current` is the full FQDN of the instance (e.g. `"myprinter._ipp._tcp.local."`).
/// `attempt` is the rename counter (1, 2, …).
///
/// For a name like `"myprinter._ipp._tcp.local."` and attempt `2` the result
/// is `"myprinter-2._ipp._tcp.local."`.  Any existing `-N` suffix on the
/// instance label is stripped first so repeated conflicts don't accumulate.
pub(super) fn rename_with_suffix(current: &str, attempt: u32) -> std::string::String {
  use std::string::ToString;
  // Strip optional trailing dot so we can work with the plain label sequence.
  let (body, trailing_dot) = match current.strip_suffix('.') {
    Some(b) => (b, true),
    None => (current, false),
  };
  // Split off the first label (the instance name) from the rest of the FQDN.
  let (instance, rest) = match body.split_once('.') {
    Some((i, r)) => (i, Some(r)),
    None => (body, None),
  };
  // Strip any existing "-N" suffix from the instance label.
  let base_instance = match instance.rsplit_once('-') {
    Some((prefix, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => prefix,
    _ => instance,
  };
  let mut out = std::string::String::new();
  out.push_str(base_instance);
  out.push('-');
  out.push_str(&attempt.to_string());
  if let Some(r) = rest {
    out.push('.');
    out.push_str(r);
  }
  if trailing_dot {
    out.push('.');
  }
  out
}

/// The `-N` already on the first label of `current`, or 0 when it carries none
/// (or one too large to count from).
///
/// [`rename_with_suffix`] STRIPS that suffix before appending its own, so a
/// counter starting below it regenerates a name the service ALREADY has:
/// `base-1` at attempt 1 is `base-1` again. Seeding past it is what makes the
/// sequence make progress instead of relying on a rejection to notice it did
/// not. The parse mirrors the generator's stripping rule exactly — same label,
/// same `rsplit_once('-')`, same all-digits test — or the two would disagree
/// about what the base label is.
pub(super) fn existing_rename_suffix(current: &str) -> u32 {
  let body = current.strip_suffix('.').unwrap_or(current);
  let instance = body.split_once('.').map_or(body, |(i, _)| i);
  match instance.rsplit_once('-') {
    Some((_, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => {
      n.parse().unwrap_or(0)
    }
    _ => 0,
  }
}

/// What a peer's record says about ours: it matches, it differs, we hold no
/// RRset of that type at all, or it could not be read.
///
/// The last two are the answers that have to exist. Folding "unreadable" into
/// "differs" is a fail-OPEN default that hands an attacker a rename for the
/// price of one malformed record, and it is the same class as the two
/// `.flatten()` defects on this branch — an error becoming an ordinary answer.
/// Folding "we hold none" into "differs" is the same mistake about ownership
/// rather than readability.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum PeerRdata {
  /// The rdata would not parse or canonicalize. It supports NO conclusion, so
  /// it must reach neither the §8.1 deferral nor the §9 revert.
  Invalid,
  /// We assert NO record of this rrtype at this name, so §9's "same name,
  /// rrtype and rrclass" test has nothing of ours to be inconsistent with.
  ///
  /// Not [`Self::Different`]: differing means we hold that RRset and the
  /// peer's copy of it disagrees. Holding none is a statement about
  /// OWNERSHIP, and folding it into "differs" is what retired an IPv6-only
  /// service over a same-host sibling's A record — an address it never
  /// published and never could.
  ///
  /// Only the HOST path produces it. At the INSTANCE name a type we do not
  /// publish is deliberately `Different`: a probe asks type ANY, so §8.1's
  /// "any conflicting response" covers every type at a name we are claiming.
  /// The host name is not probed at all — see the `HostConflict` arm of
  /// `Service::handle_event` — which is exactly why only §9 governs it.
  UnownedRrtype,
  /// Byte-identical to what we advertise — RFC 6762 §9's "resource records
  /// with identical rdata are never considered inconsistent".
  Identical,
  /// Decoded, and genuinely not ours. Only this may drive a conflict.
  Different,
}

impl PeerRdata {
  pub(super) const fn from_identical(identical: bool) -> Self {
    if identical { Self::Identical } else { Self::Different }
  }
}

impl<I, TQ, EV> Service<I, TQ, EV>
where
  I: Instant,
  TQ: Pool<Transmit>,
  EV: Pool<ServiceUpdate>,
{
  /// whether `record` (an A/AAAA owned by our host name) carries an
  /// address WE advertise — CONSISTENT rdata (our own multicast echo, or another
  /// instance correctly sharing the host), which RFC 6762 §9 makes no conflict
  /// at all.
  ///
  /// FOUR answers, not two, and the body says why each of the other three is
  /// not `Different`: an address we hold is `Identical`, LINK-LOCAL INCLUDED;
  /// rdata that will not decode is `Invalid`; an RRtype we publish no record of
  /// at this name is `UnownedRrtype`; and only a decodable address we do not
  /// hold is `Different`.
  ///
  /// It does not assume the record came from a peer. A self-echo DOES reach
  /// here — [`Provenance::OwnEchoLikely`](crate::Provenance::OwnEchoLikely)
  /// adjudicates — and an echo of what this service still publishes answers
  /// `Identical` by this test, rather than by any upstream suppression.
  pub(super) fn classify_host_rdata(&self, record: &crate::wire::Ref<'_>) -> PeerRdata {
    match record.rdata_view() {
      // A LINK-LOCAL CARVE-OUT USED TO LIVE HERE, and it was wrong. Matching
      // link-local addresses were reported as conflicts on the reasoning that
      // "the same raw address on a different interface is a real conflict". But
      // on the SAME link an identical address is exactly what §9 excludes, and
      // across DIFFERENT links a link-local address is not routable, so no
      // observer sees a collision either way. It cost a terminal, caller-visible
      // retirement in precisely the fault-tolerance case §9 exists to protect.
      //
      // What would have to exist for it to return: per-address interface scope
      // on `ServiceRecords`, so "we advertise fe80::1 on eth0" could be
      // distinguished from "a peer advertises fe80::1 on wlan0". `ServiceRecords`
      // cannot express that today, and adding it belongs with host-name
      // ownership (#92) rather than here. Carrying `interface_index` through
      // `HostConflict` alone would not help: without per-address scope on OUR
      // side there is nothing to compare it against.
      //
      // PER RRTYPE, because §9's conflict is "the same name, rrtype and rrclass,
      // but inconsistent rdata". An IPv4-only service holds no AAAA RRset at its
      // host name and an IPv6-only one holds no A RRset, so the other family's
      // record is not that service's record at all — `contains` over an empty
      // slice answers "differing" for it, which is how a same-host sibling's
      // first announcement retired a service over an address it never published.
      Ok(crate::wire::Rdata::A(a)) => {
        let ours = self.records.a_addrs_slice();
        if ours.is_empty() {
          PeerRdata::UnownedRrtype
        } else {
          PeerRdata::from_identical(ours.contains(&a.addr()))
        }
      }
      Ok(crate::wire::Rdata::Aaaa(a)) => {
        let ours = self.records.aaaa_addrs_slice();
        if ours.is_empty() {
          PeerRdata::UnownedRrtype
        } else {
          PeerRdata::from_identical(ours.contains(&a.addr()))
        }
      }
      // Rdata that will not parse tells us NOTHING about whether it conflicts,
      // so it must not be reported as differing — that is a terminal
      // `HostConflict` driven by a record nobody could read.
      Err(_) => PeerRdata::Invalid,
      // A readable non-address type at the host name: the host arm's own rtype
      // gate decides what to do with it.
      Ok(_) => PeerRdata::Different,
    }
  }

  /// Whether an authoritative RESPONSE carries exactly the rdata this service
  /// already proposes for that rtype — RFC 6762's "not a conflict at all".
  ///
  /// §9 states the rule as a property of the records rather than of any phase:
  /// "resource records with identical rdata are never considered inconsistent,
  /// even if they originate from different hosts. This is to permit use of
  /// proxies and other fault-tolerance mechanisms that may cause more than one
  /// responder to be capable of issuing identical answers on the network."
  /// §8.2.1 says the same thing about the probing path — two devices advertising
  /// identical sets is "sometimes done for fault tolerance, and there is, in
  /// fact, no conflict".
  ///
  /// A malformed or unparseable record is NOT ours: it falls through to the
  /// matrix, whose arms drop it.
  ///
  /// No rtype pre-screen. Which types can be "ours" is
  /// [`respond::canonical_rdata_forms`]'s question, and it answers it by
  /// enumerating what this service actually emits at its instance name; a type
  /// it does not emit yields no forms at all, which no peer record equals. A
  /// screen here would be a second, independently-maintained copy of that list —
  /// and when conflict routing widened past SRV/TXT it was the copy that went
  /// stale, so a twin's identical instance NSEC read as a conflicting response.
  pub(super) fn classify_instance_rdata(&self, record: &crate::wire::Ref<'_>) -> PeerRdata {
    let rtype = record.rtype();
    // NOT `Different`. A record whose rdata will not decode is one this service
    // cannot reason about at all, and reporting it as differing is what made a
    // malformed SRV response a real §8.1 probe defeat.
    //
    // `canonical_rdata_folded` is THE decoder — the same one §8.2's fold runs,
    // under a different `RdataForm`. That is what keeps this answer and the
    // tiebreak's agreeing about which records are readable at all: while the two
    // paths held separate serializers, an undecodable NS at this name abandoned
    // the §8.2 comparison but reached here as ordinary DIFFERING rdata, and
    // differing rdata at a name we are probing is an §8.1 defeat.
    let Ok(identical) = crate::wire::with_canonical_rdata(
      record,
      crate::wire::CanonicalRdataForm::MDNS_FOLDED,
      |peer_canonical| respond::matches_canonical_rdata_form(&self.records, rtype, peer_canonical),
    ) else {
      return PeerRdata::Invalid;
    };
    // NO FORMS means "we assert no record of this type at this name", which is
    // not the same as "we assert a zero-length one" — and a peer CAN send
    // zero-length rdata for an unknown type, whose identity bytes are also
    // empty. Without this, that record would compare equal to nothing at all and
    // be waved through as ours.
    PeerRdata::from_identical(identical)
  }

  /// Will the next [`Service::handle_timeout`] RENAME this service?
  ///
  /// Read by the endpoint one statement before it drives that timeout, so the
  /// instance names the rename must avoid can be collected from the route table
  /// while the route holding this service is not yet mutably borrowed — and on
  /// no other tick, since collecting them costs a clone per live route.
  ///
  /// It is the §8.1 defeat latch and nothing else: a §8.2 loss re-probes the
  /// SAME name and a §9 revert re-verifies it, so neither needs a free one.
  #[inline]
  pub(crate) const fn rename_imminent(&self) -> bool {
    self.probe_defeated
  }

  /// Whether a conflict has been CLASSIFIED pre-authoritative and not yet
  /// resolved — the stored witness that connects the classification in
  /// [`Service::handle_event`] to the decision in [`Service::handle_timeout`].
  ///
  /// The two sites must not re-derive [`Service::is_preauthoritative`]
  /// independently: state moves between them, so the same predicate at two
  /// sites is not the same answer. A queued announcement is enough to make them
  /// disagree — pass one closes §8.1's settling window, pass two queues the
  /// first announcement, drains the conflicting response that sets a latch, then
  /// transmits and confirms that announcement; by the next timeout the service
  /// is advertised, a re-derived predicate is false, and the existing owner's
  /// response is silently never spent. So the latches themselves ARE the
  /// classification, and they are spent on their own terms.
  ///
  /// While one is live, [`Service::poll_transmit`] emits NOTHING from the queue
  /// — announcement, question response, legacy reply, and probe alike. Claiming
  /// a name whose ownership is under adjudication is what turns an unresolved
  /// conflict into two owners, and a §8.2 loser owes a full second of silence
  /// before it may probe again, so the queue pauses whole rather than by kind.
  /// The shared §9 meta-PTR is unaffected: it asserts nothing about this
  /// instance.
  pub(super) fn conflict_classified_unresolved(&self) -> bool {
    self.probe_defeated || self.tiebreak_lost
  }


  /// Whether this name is still PRE-AUTHORITATIVE: rows A and B of the §8
  /// conflict matrix on [`Service::handle_preauthoritative_conflict`].
  ///
  /// True while nothing of this name has been announced — so RFC 6762 §9's
  /// "has a unique record for which it is currently authoritative" is false and
  /// §8.1/§8.2 still govern. `Announcing(0)` qualifies because §8.1's settling
  /// window exits on a TIMEOUT while conflicts arrive on RX, and the four
  /// drivers order those two differently (`hick-compio` randomizes it per
  /// iteration), so keying on the state name alone would make the decision a
  /// function of the driver's loop.
  ///
  /// Used by BOTH the classification in [`Service::handle_event`] and the
  /// decision site in [`Service::handle_timeout`] that spends the latches it
  /// sets. They must agree: classifying a conflict as §8.1/§8.2 and then
  /// declining to spend its latch loses the conflict entirely.
  pub(super) fn is_preauthoritative(&self) -> bool {
    match self.state {
      ServiceState::Init | ServiceState::Probing(_) => true,
      ServiceState::Announcing(0) => {
        !self.generation_advertised && self.awaiting_confirm.is_none()
      }
      _ => false,
    }
  }

  /// Resolve a conflict on a name this service has NOT yet put in any peer's
  /// cache, under RFC 6762 §8.1 and §8.2.
  ///
  /// # The precondition, before the table
  ///
  /// **Identical rdata is never a conflict, in any phase.** §9: "resource
  /// records with identical rdata are never considered inconsistent, even if
  /// they originate from different hosts. This is to permit use of proxies and
  /// other fault-tolerance mechanisms that may cause more than one responder to
  /// be capable of issuing identical answers on the network." §8.2.1 says it for
  /// the probing path too.
  ///
  /// It is checked once in [`Service::handle_event`], above the dispatch, and
  /// deliberately NOT as a column of the table below. The rule went missing
  /// three separate times — the §8.2.1 tie, the §9 post-establishment path, and
  /// the probing path — precisely because it was restated per-arm; a rule that
  /// keeps going missing in individual arms is one that wants stating above
  /// them. Splitting each `AuthoritativeResponse` cell into consistent and
  /// inconsistent halves would restate it four times and leave the fifth arm
  /// free to forget it again.
  ///
  /// It screens RESPONSES only. A tentative probe's records are §8.2.1's input
  /// as a LIST, and dropping members would hand the comparator a list the peer
  /// never proposed; the fold already answers "identical lists" with "no
  /// conflict". Host records have the same rule with a documented
  /// exception — see `Service::host_record_is_ours`, where a link-local
  /// address is scope-ambiguous and is surfaced rather than screened.
  ///
  /// # The §8 conflict matrix
  ///
  /// Read with the precondition above already applied: every cell below is
  /// about a record whose rdata DIFFERS from ours (or, for a tentative probe, a
  /// proposal that may or may not tie as a whole list).
  ///
  /// The whole table, because an unenumerated cell is a cell decided by
  /// accident. The rows are the only three phases that change a decision, and
  /// they are named by what is TRUE OF THE WIRE rather than by the state enum,
  /// because that is what each RFC rule actually keys on — a state name drifts
  /// from it.
  ///
  /// The two instance columns are two TYPES, not two values of one field: a
  /// peer's tentative proposal arrives as `ProbeProposal` carrying a whole
  /// Authority Section, and an authoritative record arrives as `ProbeConflict`.
  /// The rules take different units of input, so they take different events, and
  /// a partial proposal is unrepresentable rather than screened for.
  /// `ConflictOrigin` survives only on `HostConflict`, whose shape is per record.
  ///
  /// | phase | instance / `ProbeProposal` (§8.2) | instance / `ProbeConflict` (response) | host / TentativeProbe | host / AuthoritativeResponse |
  /// |---|---|---|---|---|
  /// | **A. nothing of ours on the link** (`Init`/`Probing(_)`, `!probe_on_wire`) | §8.2: buffer the proposal | §8.1: silently ignore — "responses received *before* the first probe packet is sent MUST be silently ignored" | ignore (filed gap) | §9: surface terminal `HostConflict` |
  /// | **B. probed, nothing announced** (`Init`/`Probing(_)`, or `Announcing(0)` with no announcement latched or in flight) | §8.2: buffer the proposal | §8.1: defer to the existing host, `probe_defeated` → rename. No comparison. History-labelled: §8.2's regress instead — see below | ignore (filed gap) | §9: surface terminal `HostConflict` |
  /// | **B′. previous generation advertised, current one re-probing** (§9 revert: `goodbye.any_instance()` but `!generation_advertised`) | §8.2: buffer the proposal | §8.1: defer → rename; history-labelled as row B | ignore (filed gap) | §9: surface terminal `HostConflict` |
  /// | **C. advertised** (`generation_advertised`) | not §9 — defend by answering the probe's own question (§8.1) | §9: revert to probing; the history label buys no exemption | ignore (filed gap) | §9: surface terminal `HostConflict` |
  /// | **D. terminal** (`Conflicting`) | ignore | ignore | ignore | §9: surface terminal `HostConflict` — see below |
  ///
  /// # Row D's host column is NOT "ignore"
  ///
  /// The `HostConflict` arm is `(_, ServiceEvent::HostConflict(hc))` — a
  /// wildcard state, gated only by the [`ConflictOrigin`](crate::event::ConflictOrigin)
  /// test — so a `Conflicting` service surfaces the terminal update like any
  /// other.
  ///
  /// `Conflicting` is the INSTANCE name's terminal state and nothing else. It is
  /// entered from exactly one place — when §8.1's rename cannot produce a valid
  /// suffixed name — and says nothing whatever about the HOST name, which is a
  /// different name, invariant across renames, and shareable with other local
  /// services. Whether a peer is claiming it is an independent fact, and one a
  /// caller told to "rename and restart" needs: re-registering under a fresh
  /// instance name with the same host walks straight back into it.
  ///
  /// Making it "ignore" would also put a lifecycle dependence into the ONE
  /// column that has none. The host name is never probed here, so
  /// `is_preauthoritative` has nothing to say about it and rows A through C
  /// already answer identically; row D would become the sole exception, to save
  /// a duplicate that is benign anyway — `pending_updates` is a set, and a
  /// caller already told about this service is not told twice.
  ///
  /// # The history label crosses the table, and does NOT read the same in every cell
  ///
  /// A `ProbeConflict` may carry [`crate::event::ConflictHistory::Relinquished`]:
  /// its rdata repeats a set this endpoint recently transmitted and gave up. The
  /// label is a FACT the endpoint alone can state and a DECISION only this table
  /// can make, because what a match licenses depends entirely on what the cell
  /// would otherwise do:
  ///
  /// | cell | with the label | why |
  /// |---|---|---|
  /// | **B / B′, instance `ProbeConflict`** | §8.2's regress instead of §8.1's rename — `tiebreak_lost`, one second, SAME name | reversible, and the re-probe is the only thing that can tell a ghost from a twin |
  /// | **C, instance `ProbeConflict`** | nothing — §9's revert runs exactly as it would unlabelled | that revert already IS the re-verification: same name, rate-limited, reversible. Dropping it instead consumes a conforming peer's whole BOUNDED §8.3 burst inside the window, and nothing replays a conflict at expiry |
  /// | **any host / AuthoritativeResponse** | the `HostConflict` is dropped, in the router | terminal and caller-visible, and the HOST NAME is never probed — there is no re-probe whose silence could convict a ghost |
  ///
  /// The last row drops an EVENT, not a record. Where a route's instance name IS
  /// its host name the router tests the host rule first but does not let it
  /// consume a labelled A/AAAA: the record is also a member of the §8.2 proposal
  /// this service is probing with, so it falls through and arrives as a labelled
  /// `ProbeConflict`, read by rows B / B′ and C exactly as the table says. Only
  /// the unlabelled record is the host rule's alone.
  ///
  /// AND IT FALLS THROUGH WEARING BOTH ROLES —
  /// [`ConflictRole::InstanceAndHost`](crate::event::ConflictRole) — because the
  /// last row's own reason does not reach this owner. It suppresses on the
  /// premise that nothing can re-verify a labelled host record, and that premise
  /// is FALSE where the host name is also the instance name: `write_probe` asks
  /// ANY for exactly this owner and proposes exactly these A/AAAA, so the
  /// re-probe the host cell lacks is the one this service already runs. The role
  /// is what carries the host rule's proven authority across the fall-through,
  /// and two gates read it:
  ///
  /// * the identical-rdata precondition classifies the record as a HOST record,
  ///   so an address this service publishes is §9's "never inconsistent" rather
  ///   than a conflict the instance classifier cannot even read;
  /// * row C's instance-authority gate — `canonical_rdata_forms`, whose domain
  ///   is SRV / TXT / NSEC — is not asked of it, because the authority in
  ///   question is the host name's. Asking it drops every labelled A/AAAA the
  ///   moment the service announces, so the same peer response would be handled
  ///   in rows B / B′ and discarded in row C.
  ///
  /// What the label is NOT is "this record was ours". That question has no
  /// answer at the instant of the lookup: §9 protects a fault-tolerance twin
  /// "capable of issuing identical answers", and such a twin's defence is
  /// byte-identical to our own ghost's echo. A row B that acted as though a
  /// match settled it would never let the record reach a service at all, and a
  /// successor could then probe and announce clean over an incumbent that was
  /// defending correctly — inside the retention window, with nothing replaying
  /// the lost defences afterwards. Deferring asks the only question that CAN
  /// separate them, and asks it of the future rather than of a table.
  ///
  /// Where each decision lives: rows A and B are this method, plus the
  /// `probe_defeated` / `tiebreak_lost` latches it
  /// sets and the single decision site in [`Service::handle_timeout`] that
  /// spends them. Row C's instance column is the `Announcing`/`Established`
  /// arm; its defence is routed by the endpoint as a `Question` (including
  /// under `answer_questions(false)`, which exempts a probe for a unique name).
  /// The host column is the `HostConflict` arm.
  ///
  /// Row B′ is the easiest row to leave out, because two obligations run
  /// together there. §9 deliberately KEEPS goodbye ownership across its revert,
  /// because peers still hold the previous generation's records under this same
  /// name and a §10.1 withdrawal must still retract them. But §9 also sends the
  /// responder "through the startup steps described above in Section 8", so the
  /// CONFLICT rules are §8's again while the withdrawal obligation is unchanged.
  /// One latch cannot answer both questions, which is why
  /// `generation_advertised` is separate from `goodbye.any_instance()`.
  ///
  /// # A classification and its decision are joined by a stored witness
  ///
  /// Not by re-deriving a predicate at each site. State moves between them, so
  /// the same predicate asked twice is not the same answer, and this crate has
  /// been wrong that way three separate ways:
  ///
  /// * the classification arm and the decision site keyed on DIFFERENT
  ///   predicates, so a conflict was classified and its latch never spent;
  /// * they keyed on the same predicate and still disagreed, because an
  ///   announcement was queued, transmitted and confirmed in between;
  /// * and the predicate itself read a latch belonging to a previous
  ///   generation (row B′).
  ///
  /// So the latches ARE the classification. [`Service::handle_timeout`] spends
  /// them on their own terms and never re-derives
  /// [`Service::is_preauthoritative`], and
  /// [`Service::conflict_classified_unresolved`] keeps the interval between the
  /// two empty of claims to this name — no announcement, question response, or
  /// legacy reply — so nothing can move the answer while it is pending.
  ///
  /// # Why the rows are not the state enum
  ///
  /// `Probing(3)` is §8.1's 250 ms settling window, and the state leaves it on a
  /// TIMEOUT while conflicts arrive on RX. A driver that fires timeouts before
  /// draining already-queued RX — `hick-smoltcp`'s `pump` does — would hand row
  /// B's traffic to row C purely on that ordering. And the four drivers do not
  /// agree: `hick-mio` and `hick-reactor` drain RX first, `hick-smoltcp` fires
  /// timers first, and `hick-compio` races them in an unbiased `futures::select!`
  /// whose winner is randomized per iteration — so no contract could be written
  /// that all four satisfy. This crate already refuses that dependency
  /// elsewhere by name (see `Query`'s deadline handling and
  /// `duplicate_suppresses_due_retry_independent_of_driver_order`), and refuses
  /// it here the same way: row B is keyed on what has been ANNOUNCED, not on the
  /// state name and not on the clock. Nothing has been announced whichever order
  /// the driver chose, so the classification is the same either way.
  ///
  /// "Nothing announced" is `!goodbye.any_instance()` — the confirm-driven
  /// ownership latch this crate uses for every other "is it really on the wire"
  /// question — plus no datagram in flight. A compliant driver never has one
  /// here (`handle_event`'s confirm-before-anything contract), so that conjunct
  /// only distinguishes the backstop case where the contract is broken, and it
  /// keeps a service with an announcement it has emitted but not confirmed on
  /// the §9 side where its own records may already be cached.
  ///
  /// # There are no caps
  ///
  /// A peer's proposal arrives whole and is folded into a verdict on arrival, so
  /// nothing is retained between events and there is no per-round proposal cap
  /// or per-proposal record cap. That is deliberate: a bound on our memory is a
  /// fact about US, and while proposals were buffered a full buffer could be
  /// read as a lexicographic verdict about the WIRE. Capacity exhaustion is now
  /// unrepresentable rather than guarded against.
  pub(super) fn handle_preauthoritative_conflict(&mut self, pc: &crate::event::ProbeConflict<'_>) {
    // RFC 6762 §8.1: "Apparently conflicting Multicast DNS responses received
    // *before* the first probe packet is sent MUST be silently ignored" (see
    // discussion of stale probe packets in Section 8.2). Nothing of ours has
    // been on the link, so nothing on the link can be a reply to us, and §8.2's
    // stale-packet discussion is explicit that what arrives may be a probe "sent
    // moments ago by this host itself ... echoed back after a short delay by
    // some Ethernet switches".
    if !self.probe_on_wire {
      trace!(
        target: "mdns_proto::service",
        handle = self.handle.raw(),
        state = ?self.state,
        src = %pc.src(),
        "service: conflicting response before our first probe reached the wire — ignoring (§8.1)"
      );
      return;
    }
    // Inside the window, §8.1 admits no comparison at all: "During probing, from
    // the time the first probe packet is sent until 250 ms after the third
    // probe, if any conflicting Multicast DNS response is received, then the
    // probing host MUST defer to the existing host, and SHOULD choose new names
    // for some or all of its resource records as appropriate." The peer has
    // ALREADY claimed this name; we are still asking. Lexicographic ordering is
    // §8.2's rule for two hosts probing SIMULTANEOUSLY, where neither owns the
    // name — applying it here would let a later-sorting newcomer keep probing
    // toward a name an existing responder holds, and then take it.
    //
    // THE HISTORY-LABELLED DEFEAT.
    //
    // The record repeats rdata this endpoint recently transmitted and gave up
    // (see [`crate::event::ConflictHistory`]), so it is EITHER our own delayed
    // echo — a rename or unregister whose records are still in flight — OR a §9
    // fault-tolerance twin defending the name with the bytes we published until
    // that relinquishment. At this instant those two ARE the same datagram and
    // no lookup can separate them: §9 exists precisely to protect the twin, and
    // the twin's defence is byte-for-byte what the ghost's echo would be.
    //
    // Only FUTURE behaviour separates them, and §8.2 already knows how to ask.
    // §8.2 says "it defers to the winning host by waiting one second, and then begins
    // probing for this record again" — and §8.2 names this very case as its
    // reason, a probe "maybe from the host itself … echoed back after a short
    // delay by some Ethernet switches and some 802.11 base stations". A GHOST
    // cannot answer that re-probe, so the name is claimed a second later. A LIVE
    // INCUMBENT answers it, and once the label lapses with the retention window
    // that defeat renames us — §8.1 honoured, late rather than never.
    //
    // Latching §8.2's regress rather than §8.1's rename is the whole difference,
    // and it is a REGRESS, not a suppression. Dropping this record in the
    // endpoint before any service saw it would let a successor probe and
    // announce clean over an incumbent that was defending its name correctly: a
    // defence that reaches no service is not delayed, it is unappealable. A
    // deferral costs a second and claims nothing in the meantime, because
    // `conflict_classified_unresolved` withholds every claim to this name until
    // the latch is spent.
    if pc.history().is_relinquished() {
      trace!(
        target: "mdns_proto::service",
        handle = self.handle.raw(),
        state = ?self.state,
        src = %pc.src(),
        "service: conflicting response repeats rdata this endpoint relinquished — deferring one second and re-probing the SAME name (§8.2)"
      );
      self.tiebreak_lost = true;
      return;
    }
    // Latched rather than acted on, because renaming is a lifecycle move and
    // `handle_event` makes none: `handle_timeout` owns the single rename path,
    // and routing both defeats through it keeps one implementation of it.
    trace!(
      target: "mdns_proto::service",
      handle = self.handle.raw(),
      state = ?self.state,
      src = %pc.src(),
      "service: conflicting response during probing — deferring to the existing host (§8.1)"
    );
    self.probe_defeated = true;
  }

  /// Fold one peer's COMPLETE RFC 6762 §8.2 proposal into this round's verdict.
  ///
  /// The comparison itself lives in [`proposal`] — the module that owns BOTH
  /// sides' serializers, because §8.2 only resolves a name if the two hosts
  /// compute the same function over the same two lists, which makes them a
  /// matched pair. This method's whole job is to turn its [`proposal::Verdict`] into
  /// lifecycle state and a trace: it does not, and cannot, serialize a record
  /// itself. That is the point of the split — reaching for the wrong
  /// canonicalizer is what silently broke the tiebreak twice, and outside
  /// `proposal` the right one is no longer nameable.
  ///
  /// An abandonment is a NON-VERDICT, not a win for either side: the peer's
  /// Authority Section was not a list §8.2.1 could sort, so this round records
  /// nothing and the §8.1 sequence continues untouched.
  ///
  /// Returns whether the PEER won, which is the only outcome that costs this
  /// service a probe attempt and so the only one RFC 6762 §8.1's flood limit
  /// counts.
  pub(super) fn handle_probe_proposal(&mut self, pp: &crate::event::ProbeProposal<'_>) -> bool {
    match proposal::adjudicate(pp, &self.records) {
      proposal::Verdict::PeerWins => {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          src = %pp.src(),
          "service: peer proposal beats ours (§8.2.1) — losing this round"
        );
        self.tiebreak_lost = true;
        true
      }
      proposal::Verdict::WeHold => false,
      proposal::Verdict::Abandoned(_why) => {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          src = %pp.src(),
          why = ?_why,
          "service: proposal is not a list §8.2.1 can sort — abandoning it with no verdict"
        );
        false
      }
    }
  }
}
