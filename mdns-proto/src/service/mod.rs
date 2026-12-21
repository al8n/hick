//! Service state machine — probing, announcing, response generation.

cfg_heap! {
  use crate::trace::*;

  // `pub(crate)` for the PATH only. The seal this module keeps is that nothing
  // outside it picks an `RdataForm` for §8.2 — see its own documentation — and
  // that is enforced by what it exports (a finished `Verdict`), not by where it
  // can be named from. The endpoint's routing tests adjudicate real datagrams
  // through `adjudicate` rather than restating the fold, which is the whole
  // point of `routing_over_approximates_what_the_fold_adjudicates`.
  mod announce;
  mod conflict;
  mod probe;
  pub(crate) mod proposal;
  // `pub(crate)`: `endpoint/tests/owner_role.rs` derives the RFC 6762 §6.1
  // invariant from these encoders rather than restating which owner name each
  // record lands at — see `every_record_at_an_instance_name_is_named_by_its_nsec`.
  pub(crate) mod respond;
  pub(crate) mod schedule;
  mod withdraw;
}
mod state;

cfg_heap! {
  /// A single observed known-answer hint. §7.1 suppression checks each
  /// candidate record against this list before emitting it.
  ///
  /// THERE IS NO OWNER FIELD, and that absence is the rule. RFC 6762 §7.1
  /// identifies an RRset by (name, type, class, rdata), so a hint may suppress
  /// one of our records only when it names the very owner that record sits at —
  /// and [`respond::emitted_owner_name`] already answered that from the rtype
  /// when the hint was ADMITTED, rejecting anything arriving at another name. A
  /// stored hint is therefore a hint at the owner its rtype implies, and
  /// matching the rtype IS matching the owner.
  ///
  /// While the owner was carried here it was classified TWICE by two different
  /// rules — by name on the way in, by rtype on the way out — and the two
  /// disagreed wherever a service's instance name is also its host name.
  #[derive(Debug, Clone, Copy)]
  struct KasHint<I> {
    rtype: crate::wire::ResourceType,
    rdata_hash: u64,
    expires_at: I,
  }

  /// Number of KAS hints we'll remember at once (per service).
  const KAS_RING_SIZE: usize = 16;

  /// Cap on the number of distinct questioner sources tracked per
  /// response cycle.  Bursts of
  /// queries from more than this many distinct sources within one
  /// jitter window get the excess sources rejected (no hint storage
  /// for them), which is conservative but bounded.
  const MAX_QUESTIONER_SRCS: usize = 8;

  /// Maximum legacy unicast responses queued per response cycle. Each
  /// distinct legacy querier gets its own reply; beyond this cap, excess legacy
  /// queriers in the same window are dropped (bounded against a flood).
  const MAX_LEGACY_RESPONSES: usize = 8;

  /// A pending RFC 6762 §6.7 legacy unicast response: a non-mDNS querier (source
  /// port != 5353) gets a direct reply that echoes its query ID + question.
  #[derive(Debug, Clone)]
  struct LegacyResp {
    dst: core::net::SocketAddr,
    query_id: u16,
    /// The matched owned name to echo in the response's question section (our
    /// own canonical name; case-insensitively equal to the querier's qname). For
    /// a meta reply (`is_meta`) this is the `_services._dns-sd._udp.<domain>`
    /// meta-query name.
    name: crate::Name,
    qtype: crate::wire::ResourceType,
    qclass: crate::wire::ResourceClass,
    /// this is an RFC 6763 §9 service-type enumeration reply — emit the
    /// shared meta-PTR (`<meta> -> service_type`) rather than the instance record
    /// set. A legacy resolver isn't on the multicast group, so the §9 reply it
    /// needs must go out as a unicast echo too.
    is_meta: bool,
  }

  /// minimum interval between conflict-driven re-probes of an
  /// Established/Announcing service (RFC 6762 §9 conflict rate-limiting). A
  /// conflict flood cannot reset us to Probing more than once per interval.
  ///
  /// # That is a RATE bound, and it is not a guarantee of progress
  ///
  /// It does not follow, and this comment used to say it did, that the service
  /// eventually (re)establishes. A peer that watches for each first probe and
  /// answers it immediately with conflicting authoritative data for the CURRENT
  /// renamed instance restarts the sequence before probes two and three ever go
  /// out. Those conflicts arrive PRE-AUTHORITATIVELY — §8.1's rename and §8.2's
  /// deferral adjudicate them, and this interval guards neither; it guards the
  /// §9 established-state revert only. So a peer willing to conflict with every
  /// name this service attempts keeps it out of `Announcing` indefinitely, and
  /// no responder-side rule can stop that: denying a name on the local link is
  /// something a same-link adversary can simply do.
  ///
  /// What the two limits bound between them is the COST of being denied. Once
  /// §8.1's floor is latched, the loop turns roughly once per five seconds
  /// instead of several times a second.
  ///
  /// This is NOT the §8.1 flood limit below it, and both are live at once. This
  /// one bounds how often an ESTABLISHED name may be sent back to probing at
  /// all; §8.1's bounds how soon each restarted probe SEQUENCE may begin,
  /// whatever sent it back. A §9 revert therefore meets both — this interval
  /// decides whether the revert happens, and [`CONFLICT_BACKOFF_MIN_WAIT`]
  /// floors the probe deadline that the revert, once allowed, arms.
  ///
  /// THE TWO ARE SCOPED DIFFERENTLY, and each to what its own sentence is about.
  /// This one is per record set, which is the right scope for it — §9's reset is
  /// about a specific conflicted record. §8.1's is stated on the HOST, so it is
  /// counted across every record set one endpoint routes for; see
  /// [`CONFLICT_BURST_LEN`].
  const CONFLICT_REPROBE_MIN_INTERVAL: core::time::Duration = core::time::Duration::from_secs(1);

  /// RFC 6762 §8.1's flood limit lives on the [`Endpoint`](crate::Endpoint) —
  /// see [`ConflictFlood`], which owns the fifteen-in-ten history, and
  /// [`CONFLICT_BURST_LEN`], which states the rule and its scope. A `Service` is
  /// handed the verdict at the two points that need it: the regress that starts
  /// a fresh probe sequence, and the commit point where a probe would go out.
  // `CONFLICT_BURST_LEN` / `CONFLICT_BURST_WINDOW` are in scope for the doc
  // links above and below, which is the whole reason the rule's three numbers
  // are named rather than spelled out here.
  #[allow(unused_imports)]
  pub(crate) use crate::endpoint::flood::{
    CONFLICT_BACKOFF_MIN_WAIT, CONFLICT_BURST_LEN, CONFLICT_BURST_WINDOW, ConflictFlood,
  };
}

cfg_heap! {

  /// FNV-1a hash of rdata bytes — used to dedupe KAS hints without storing rdata.
  fn hash_rdata(bytes: &[u8]) -> u64 {
    const FNV_BASIS: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut h: u64 = FNV_BASIS;
    for &b in bytes {
      h ^= b as u64;
      h = h.wrapping_mul(FNV_PRIME);
    }
    h
  }
}

cfg_heap! {
  pub(crate) use conflict::NamesInUse;
  use conflict::{PeerRdata, existing_rename_suffix, rename_with_suffix};
  pub(crate) use withdraw::{
    HostRescueHandoff, RenameGoodbyeHandoff, RescueRecords, WithdrawalSnapshot,
  };
  use withdraw::{GoodbyeOwnership, MulticastFreshness, RescueOverlap, SendClass, any_family};
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  use withdraw::RecordExposure;

  // Re-exported for `endpoint` (`EmittedRecords`, `write_goodbye`, etc.) and `service/tests`.
  #[allow(unused_imports)]
  pub(crate) use respond::{
    EmittedRecords, EmittedSubtypes, INSTANCE_CANONICAL_RTYPES, RecordSection,
    canonical_rdata_forms, instance_rtype_exposed, matches_transmitted_rdata_form, multicast_dst,
    transmitted_envelope,
    transmitted_rdata_forms, write_goodbye,
  };
  // Re-exported for `query` (`FamilyPatience`, `PhaseAdvance`, `classify_advance`) and `service/tests`.
  #[allow(unused_imports)]
  pub(crate) use schedule::{
    FamilyPatience, MAX_PARTIAL_ROUNDS, PhaseAdvance, announce_deadline, classify_advance,
    compose_announce_deadline, partial_announce_deadline, probe_deadline, probe_retry_deadline,
    re_announce_deadline, stalest_refresh_due,
  };
}
pub use state::ServiceState;

cfg_heap! {
  use core::time::Duration;

  use rand::SeedableRng;

  use crate::error::{HandleTimeoutError, TransmitError};
  use crate::event::{DatagramId, ServiceEvent, ServiceUpdate};
  use crate::records::ServiceRecords;
  use crate::transmit::{
    FamilyAttempt, FamilyDelivery, Transmit, TransmitConfirm, TransmitDelivery, TransmitObligation,
  };
  use crate::{Instant, Pool, ServiceHandle};

  type Rng = rand::rngs::StdRng;
}

cfg_heap! {
  /// What kind of transmit is pending for a service.
  ///
  /// Capturing the kind at deadline-fire time (before state is advanced) ensures
  /// `poll_transmit` encodes the correct packet type even when state has already
  /// transitioned (e.g., Probing(2) → Announcing(0) on the final probe tick).
  #[derive(Debug, Copy, Clone, Eq, PartialEq)]
  enum PendingTransmitKind {
    /// Send a probe (state was Probing(_) when the deadline fired).
    Probe,
    /// Send an unsolicited announcement (state was Announcing(_) or Established
    /// firing the periodic re-announce deadline). KAS filtering is NOT applied —
    /// RFC 6762 §7.1 known-answer suppression only applies to question responses,
    /// not to unsolicited multicast announcements.
    Announcement,
    /// Send a jittered question response (the response_pending path in Established
    /// or Announcing(_) state). KAS filtering IS applied (RFC 6762 §7.1).
    Response,
  }

  /// The commit token stamped by `poll_transmit` and resolved by
  /// `note_transmit_outcome`. Unlike [`PendingTransmitKind`] (which is
  /// queued at deadline-fire time), this carries what was ACTUALLY encoded, so a
  /// response that known-answer-suppression (§7.1) trimmed latches goodbye
  /// ownership only for the concrete records it really put on the wire
  /// (per record, not per group).
  ///
  /// # Token lifecycle across every state-mutating entry point
  ///
  /// The confirm-before-anything contract on [`Service::poll_transmit`] means no
  /// state-mutating entry point may run while a token is live, so for a compliant
  /// driver every row below except `poll_transmit` and `note_transmit_outcome` is
  /// unreachable. The core cannot type-check the ordering, though, and a
  /// violation must stay defined rather than silently corrupting state in
  /// release — so each entry point still declares what it does to a live token.
  /// Every cell marked "rewrite" is a BACKSTOP: unreachable for a compliant
  /// driver, and what happens if the contract is broken.
  ///
  /// The counter column covers all three pieces of per-round state: the
  /// per-family patience (`partial_rounds`, a [`FamilyPatience`] each), the §8.3
  /// ladder exponent (`partial_announce_streak`), and the per-family refresh
  /// anchors (`last_delivered`). "zeroed" means `FamilyPatience::default()` — the
  /// count, the coverage bit, and the good-standing latch together.
  ///
  /// | entry point | live token | partial counters (`partial_rounds` / `partial_announce_streak` / `last_delivered`) | deadlines |
  /// |---|---|---|---|
  /// | `handle_event` §8.2 probe-conflict buffer | untouched — buffering a peer record is not a lifecycle move | untouched | untouched |
  /// | `handle_event` §9 same-name revert (`Init`) | backstop: **rewrite** → `Stale`, name unchanged | `partial_rounds` zeroed (fresh §8.1 sequence); streak untouched — same name, same §8.3 ladder; `last_delivered` untouched, since peers still hold THESE records under THIS name and each family still races the same TTL | `response_deadline` cleared, `lifecycle_deadline` = fresh probe |
  /// | `handle_event` Question / KnownAnswer / HostConflict | untouched — none of them regress a phase | untouched | `response_deadline` / `meta_response_deadline` only |
  /// | `handle_timeout` §8.2 tiebreak → rename (`Init`) | backstop: **rewrite** → `Stale`, old-name records captured | all three cleared by `reset_advertised_name_state` — a NEW name starts every sequence over, and no family is owed a refresh of a name it has never heard | `response_deadline` cleared, `lifecycle_deadline` = fresh probe |
  /// | `handle_timeout` §8.2 tiebreak → `Conflicting` (invalid new name) | backstop: **rewrite** → `Stale`, old-name records captured | streak zeroed; `partial_rounds` / `last_delivered` untouched — terminal, nothing left to excuse and nothing left to schedule | all cleared |
  /// | `handle_timeout` `Init` → `Probing(0)` | untouched — a forward step, and it emits nothing | untouched | re-armed |
  /// | `handle_timeout` `Probing`/`Announcing`/`Established` fire | untouched; backstop: `push_lifecycle_pending` queues NOTHING while a token is live, so no lifecycle transmit outlives the confirm | untouched | re-armed |
  /// | `handle_timeout` `Conflicting` | untouched — no progression | untouched | untouched |
  /// | `poll_transmit` | refuses (`Ok(None)`) while one is live — the single slot is what matches one confirm to one datagram | untouched | untouched |
  /// | `note_transmit_outcome` | consumed (`.take()`) | per the confirm arms; only the Probe and Announcement arms touch patience, and only the Announcement arm touches `last_delivered` | per the confirm arms |
  /// | `withdrawal_snapshot` | untouched — a pure read of the latch, and it asserts rather than reporting a short goodbye | untouched | untouched |
  /// | `take_rename_goodbye_handoff` | untouched — pure `.take()` of the handoff field | untouched | untouched |
  ///
  /// Teardown is the row where the contract is doing the most work.
  /// [`Service::withdrawal_snapshot`] can only report what a confirm has already
  /// latched, so a datagram outstanding across a teardown would put records in
  /// peer caches that the §10.1 goodbye then never withdraws — and those records'
  /// TTLs would only START at that late transmission, so the exposure is not
  /// bounded by the teardown at all. Confirming before tearing down is what makes
  /// the snapshot complete.
  #[derive(Debug, Clone)]
  enum AwaitingConfirm {
    /// A probe is awaiting its delivery result (§8.1 sequence advance). A probe is
    /// a QUESTION — it advertises no records, so it latches no goodbye ownership.
    Probe,
    /// An unsolicited announcement is awaiting confirmation (§8.3 phase advance).
    /// Carries the concrete records it emitted (a full announcement: all of
    /// PTR/SRV/TXT plus every host address) so a confirmed send latches exactly
    /// those for goodbye ownership.
    Announcement(respond::EmittedRecords),
    /// A question/legacy response is awaiting confirmation. Carries the concrete
    /// records actually emitted (§7.1 KAS may have trimmed any subset), so only
    /// those latch goodbye ownership on a confirmed send.  The second field is
    /// the count of records §7.1 KAS suppressed from THIS response (partial
    /// suppression); it is bumped into `answers_suppressed_kas` ONLY on a
    /// confirmed delivery so a socket failure cannot inflate the counter.
    ///
    /// The third is the ONE token variant whose destination class is not fixed:
    /// a jittered multicast reply and a §6.7 legacy unicast reply are both
    /// positive-TTL sends of this service's records and both stamp this token.
    /// The confirm needs to tell them apart — see [`SendClass`] — and by then
    /// the destination is gone, so it is captured here at the stamp.
    Response(respond::EmittedRecords, u64, SendClass),
    /// A RFC 6763 §9 service-type enumeration meta-response (multicast or legacy
    /// unicast) is awaiting confirmation. The meta-PTR is a shared record — it
    /// advertises no instance-owned records and is never withdrawn — so a confirmed
    /// delivery bumps `responses_tx` WITHOUT touching goodbye ownership or any
    /// lifecycle state.
    MetaResponse,
    /// A datagram whose LIFECYCLE meaning a regression to [`ServiceState::Init`]
    /// has voided: it was encoded for a generation of the state machine that a
    /// RFC 6762 §9 same-name revert-to-probe, a §8.2 tiebreak deferral, or a §8.1
    /// conflict rename has since replaced.
    ///
    /// The datagram itself is real and may well be delivered, so the token keeps
    /// exactly the two facts that outlive the generation — which counter the send
    /// earned, and WHOSE records it put on the wire — and drops everything else.
    /// See [`Service::stale_live_commit_token`] for why the second fact is
    /// captured at the regression rather than reconstructed at confirm time.
    Stale {
      /// The wire fact the datagram still earns on delivery.
      fact: StaleWireFact,
      /// Where a delivered confirm must latch the records it carried.
      records: StaleRecords,
    },
  }

  /// Which counter a regression-voided datagram's confirm still owes.
  ///
  /// Only the counters: every LIFECYCLE effect of the original token is void. The
  /// distinction is the code's own documented split between wire facts and
  /// lifecycle facts — `responses_tx` reflects every datagram that left the host,
  /// and `probes_tx` / `announcements_tx` mean "confirmed delivered by every
  /// obligated link" — neither of which says anything about which generation the
  /// datagram belonged to.
  // `Response(u64)` payload is only read when the `stats` counter feature is enabled.
  #[cfg_attr(not(all(feature = "stats", any(feature = "alloc", feature = "std"))), allow(dead_code))]
  #[derive(Debug, Clone, Copy, Eq, PartialEq)]
  enum StaleWireFact {
    /// RFC 6762 §8.1 probe: `probes_tx` on a fully-delivered confirm.
    Probe,
    /// §8.3 unsolicited announcement: `announcements_tx` on a fully-delivered
    /// confirm.
    Announcement,
    /// §6 multicast or §6.7 legacy-unicast response: `responses_tx` on ANY
    /// delivery, plus the §7.1 partial-suppression count the response carried.
    Response(u64),
  }

  /// Which name a regression-voided datagram advertised, and therefore where a
  /// delivered confirm must latch its records so they can still be withdrawn.
  #[derive(Debug, Clone)]
  enum StaleRecords {
    /// Nothing to latch. A probe is a QUESTION (§8.1) — it advertises no records
    /// at all — and it is the only stale datagram that carries none.
    None,
    /// The service STILL holds the name these records were emitted under (the §9
    /// same-name revert-to-probe): they latch into the live `goodbye` exactly as
    /// they would have without the regression — including into the half that
    /// depends on [`SendClass`], which a regression does not change.
    SameName {
      /// What the parked datagram emitted.
      emitted: respond::EmittedRecords,
      /// Where it went. Carried for the same reason
      /// [`AwaitingConfirm::Response`] carries it: the confirm latches by
      /// destination class and cannot re-derive one.
      class: SendClass,
    },
    /// The service has RENAMED AWAY from the name these instance records were
    /// emitted under. `records` is the OLD name, cloned at the regression site
    /// before `ServiceRecords::set_instance` overwrote it, so the detached
    /// old-name §10.1 goodbye can still withdraw them.
    ///
    /// NO PATH BUILDS THIS TODAY, and the reason is worth stating so a change
    /// that re-opens one is recognised as doing so. Building it needs a rename
    /// over a LIVE commit token; the only rename is §8.1's, which needs
    /// `probe_on_wire`; every regression that could park a record-carrying token
    /// (the §9 revert, the §8.2 deferral) clears `probe_on_wire`; and a parked
    /// token makes `poll_transmit` return `Ok(None)`, so no probe can be sent to
    /// re-open it. A §8.2 arm that renamed without needing `probe_on_wire` would
    /// be the way through; RFC 6762 §8.2's deferral is what removes it.
    /// `no_rename_is_reachable_with_an_announcement_parked_across_a_section9_revert`
    /// asserts the closure. Kept as a backstop rather than deleted: the argument
    /// rests on four separate invariants, and the failure it guards against —
    /// records stranded in every peer cache under a name nothing will ever
    /// withdraw — is not one to re-derive under a future edit.
    OldName {
      /// The OLD instance name's records.
      records: ServiceRecords,
      /// What the datagram actually emitted under that name.
      emitted: respond::EmittedRecords,
      /// Where it went. See [`Self::SameName`].
      class: SendClass,
    },
  }

  impl AwaitingConfirm {
    /// The [`TransmitObligation`] this token implies, i.e. whether
    /// [`Service::note_transmit_outcome`] will re-arm the datagram until every
    /// obligated link accepts it.
    ///
    /// Derived from the token — what was actually ENCODED — and never from
    /// `self.state`. Two things make the state wrong here. The periodic
    /// `Established` re-announce advances no phase yet is still re-armed on the
    /// RFC 6762 §8.3 doubling ladder while a link keeps missing it, so a
    /// phase-derived tag would call it fire-and-forget. And the state can advance
    /// between the deadline firing and the datagram being encoded — the drift
    /// [`PendingTransmitKind`] already exists to absorb.
    #[inline]
    fn obligation(&self) -> TransmitObligation {
      match self {
        // Re-armed until every obligated link hears it: the §8.1 probe sequence
        // and the §8.3 announcement (startup phase AND periodic re-announce).
        Self::Probe | Self::Announcement(_) => TransmitObligation::Sustained,
        // A response is emitted once for the question that provoked it and is
        // never re-armed, so no link can pin anything by missing it. A
        // regression-voided datagram belongs to a generation that no longer
        // exists, so nothing will ever re-arm it either. (Unreachable in
        // practice: `stamped_obligation` reads the token `poll_transmit` just
        // stamped, and `poll_transmit` never stamps `Stale`.)
        Self::Response(..) | Self::MetaResponse | Self::Stale { .. } => TransmitObligation::OneShot,
      }
    }

    /// The minimum gap this token's datagram owes each family it is fanned
    /// onto ([`Transmit::min_family_gap`]).
    ///
    /// Kind-dependent, and read from the token for the same reason the
    /// obligation is: it describes what was actually ENCODED, not what
    /// `self.state` has since become.
    ///
    /// * A probe is RFC 6762 §8.1's, spaced [`schedule::rfc::PROBE_INTERVAL`]
    ///   apart and explicitly exempt from the one-second rule §6 applies to
    ///   records — §8.1's own sequence would be illegal under it.
    /// * An unsolicited announcement — the §8.3 burst and the periodic
    ///   `Established` re-announce alike — is not exempt: §6 forbids
    ///   re-multicasting a record on an interface inside
    ///   [`schedule::rfc::ANNOUNCE_INTERVAL`] of the last time it went out on
    ///   that same interface, and §8.3's own floor says the same.
    /// * Everything else is one-shot and ungated (see
    ///   [`Transmit::min_family_gap`]).
    #[inline]
    fn min_family_gap(&self) -> Duration {
      match self {
        Self::Probe => schedule::rfc::PROBE_INTERVAL,
        Self::Announcement(_) => schedule::rfc::ANNOUNCE_INTERVAL,
        Self::Response(..) | Self::MetaResponse | Self::Stale { .. } => Duration::ZERO,
      }
    }
  }
}

cfg_heap! {
  /// Which bucket of [`PendingRescue`] was selected for the next rescue
  /// datagram.
  #[derive(Debug, Clone, Copy, Eq, PartialEq)]
  pub(super) enum SelectedBucket {
    /// All non-empty buckets hold the exact same record set (so one datagram
    /// serves every required transport together).
    Union,
    /// Buckets diverged; emitting IPv4's dedicated obligation.
    PerV4,
    /// Buckets diverged; emitting IPv6's dedicated obligation.
    PerV6,
    /// Buckets diverged; emitting the cross-family any-transport obligation.
    AnyFamily,
  }

  /// Pending RFC 6762 §10.1 goodbye rescue reassertion scheduled on this live
  /// service. Splits obligations into records that must reach AT LEAST ONE
  /// transport (`any_family`, for cross-family dual-stack shared-cache rescue)
  /// and records that must reach a SPECIFIC transport (`per_family: [v4, v6]`,
  /// for same-family races), so split-packet or partial emissions only clear
  /// the exact records confirmed on the required transport.
  #[derive(Debug, Clone)]
  struct PendingRescue<I> {
    any_family: RescueRecords,
    per_family: [RescueRecords; 2],
    /// Rotation cursor (0 for v4, 1 for v6, 2 for any/larger) used when
    /// buckets diverge or a transport misses so neither family can starve.
    bucket_cursor: u8,
    /// Per-family instant of the most recent failed rescue attempt so an
    /// immediate follow-up on the healthy transport never retries a family
    /// that already failed at the same instant.
    failed_at: [Option<I>; 2],
    due: I,
    until: I,
  }

  impl<I> PendingRescue<I> {
    fn is_empty(&self) -> bool {
      let [ref p4, ref p6] = self.per_family;
      self.any_family.is_empty() && p4.is_empty() && p6.is_empty()
    }

    fn union_records(&self) -> RescueRecords {
      let [ref p4, ref p6] = self.per_family;
      let mut out = self.any_family.clone();
      out.merge(p4.clone());
      out.merge(p6.clone());
      out
    }

    /// Extract any host-level (A / AAAA) obligations into a
    /// [`HostRescueHandoff`] without altering instance obligations, preserving
    /// the original `due`, `until`, and per-family masks.
    fn extract_host_handoff(&self) -> Option<HostRescueHandoff<I>>
    where
      I: Instant,
    {
      let [ref p4, ref p6] = self.per_family;
      let handoff = HostRescueHandoff {
        any_a: self.any_family.a,
        any_aaaa: self.any_family.aaaa,
        v4_a: p4.a,
        v4_aaaa: p4.aaaa,
        v6_a: p6.a,
        v6_aaaa: p6.aaaa,
        due: self.due,
        until: self.until,
      };
      if handoff.is_empty() {
        None
      } else {
        Some(handoff)
      }
    }

    /// Choose the record set to encode next from `cursor`. When every
    /// non-empty bucket asks for the same records, returns the union so one
    /// packet serves every family. When buckets diverge, returns the single
    /// bucket pointed to by `cursor` so a blocked family's positives cannot
    /// crowd out a healthy family's follow-up.
    fn select_packet_from(&self, cursor: u8) -> (RescueRecords, SelectedBucket) {
      let [ref p4, ref p6] = self.per_family;
      let any = &self.any_family;
      let mut first_non_empty: Option<&RescueRecords> = None;
      let mut all_equal = true;
      for b in [p4, p6, any] {
        if b.is_empty() {
          continue;
        }
        match first_non_empty {
          None => first_non_empty = Some(b),
          Some(first) => {
            if !first.same_set(b) {
              all_equal = false;
              break;
            }
          }
        }
      }
      if all_equal {
        return (self.union_records(), SelectedBucket::Union);
      }
      let order = match cursor {
        0 => [
          (p4, SelectedBucket::PerV4),
          (p6, SelectedBucket::PerV6),
          (any, SelectedBucket::AnyFamily),
        ],
        1 => [
          (p6, SelectedBucket::PerV6),
          (any, SelectedBucket::AnyFamily),
          (p4, SelectedBucket::PerV4),
        ],
        _ => [
          (any, SelectedBucket::AnyFamily),
          (p4, SelectedBucket::PerV4),
          (p6, SelectedBucket::PerV6),
        ],
      };
      for (b, tag) in order {
        if !b.is_empty() {
          return (b.clone(), tag);
        }
      }
      (RescueRecords::default(), SelectedBucket::Union)
    }

    /// Which transports (`[v4, v6]`) want the selected bucket's records.
    fn wanted_families(&self, bucket: SelectedBucket) -> [bool; 2] {
      let [ref p4, ref p6] = self.per_family;
      let any = !self.any_family.is_empty();
      match bucket {
        SelectedBucket::PerV4 => [true, false],
        SelectedBucket::PerV6 => [false, true],
        SelectedBucket::AnyFamily => [true, true],
        SelectedBucket::Union => [!p4.is_empty() || any, !p6.is_empty() || any],
      }
    }

    fn subtract(
      &mut self,
      records: &ServiceRecords,
      emitted: &respond::EmittedRecords,
      delivered_on: [bool; 2],
      no_socket: [bool; 2],
    ) -> [bool; 3] {
      let [d4, d6] = delivered_on;
      let [ns4, ns6] = no_socket;
      let any_shrank = if d4 || d6 {
        self.any_family.subtract_emitted(records, emitted)
      } else {
        false
      };
      let [p4, p6] = &mut self.per_family;
      let p4_shrank = if ns4 && !p4.is_empty() {
        *p4 = RescueRecords::default();
        true
      } else if d4 {
        p4.subtract_emitted(records, emitted)
      } else {
        false
      };
      let p6_shrank = if ns6 && !p6.is_empty() {
        *p6 = RescueRecords::default();
        true
      } else if d6 {
        p6.subtract_emitted(records, emitted)
      } else {
        false
      };
      [any_shrank, p4_shrank, p6_shrank]
    }
  }

  /// Pending RFC 6762 §8.1 / §8.2 unique-name probe defense, tracked per
  /// address family so incoming probes are answered promptly with ONLY the
  /// challenged unique RRsets under RFC 6762 §6's 250 ms interval.
  #[derive(Debug, Clone, Copy)]
  struct PendingProbeDefense<I> {
    per_family: [withdraw::ProbeDefenseRecords; 2],
    prefer_v6: bool,
    failed_at: [Option<I>; 2],
    due: I,
    until: I,
  }

  impl<I> PendingProbeDefense<I> {
    fn is_empty(&self) -> bool {
      let [p4, p6] = self.per_family;
      p4.is_empty() && p6.is_empty()
    }
  }

  /// Sub-kind of the currently in-flight multicast `AwaitingConfirm::Response`.
  #[derive(Debug, Clone, Copy)]
  enum MulticastSubKind {
    Ordinary,
    Rescue {
      min_gap: Duration,
      attempted: [bool; 2],
    },
    ProbeDefense {
      attempted: [bool; 2],
    },
  }

  /// Return the later of two optional instants.
  pub(super) fn max_instant_pair<I: Instant>(a: Option<I>, b: Option<I>) -> Option<I> {
    match (a, b) {
      (Some(x), Some(y)) => Some(x.max(y)),
      (x, y) => x.or(y),
    }
  }

  /// Return the earlier of two optional instants.
  pub(super) fn min_instant_pair<I: Instant>(a: Option<I>, b: Option<I>) -> Option<I> {
    match (a, b) {
      (Some(x), Some(y)) => Some(x.min(y)),
      (x, y) => x.or(y),
    }
  }

  /// Advance strictly past `now` by `gap`, clamped to `ceiling`, or fall back
  /// to `ceiling` on coarse clocks where `now + gap == now`. Returns `None`
  /// when `now >= ceiling` so a fixed-instant drain loop can never spin.
  pub(super) fn next_strict_deadline<I: Instant>(
    now: I,
    gap: Duration,
    ceiling: I,
  ) -> Option<I> {
    if now >= ceiling {
      return None;
    }
    match now.checked_add_duration(gap) {
      Some(t) if t > now => Some(t.min(ceiling)),
      _ => Some(ceiling),
    }
  }

  /// Multicast records confirmed by one [`Service::note_transmit_outcome`]
  /// call together with each family's pre-syscall acceptance timestamp
  /// (`accepted_at`, for TTL accounting), post-handoff spacing timestamp
  /// (`spaced_at`, for RFC 6762 §6 spacing), and whether the transmit was a
  /// goodbye rescue.
  pub(crate) struct ConfirmedMulticast<I> {
    pub(crate) emitted: respond::EmittedRecords,
    pub(crate) accepted_at: [Option<I>; 2],
    pub(crate) spaced_at: [Option<I>; 2],
    pub(crate) was_rescue: bool,
  }

  /// Unforgeable proof of [`Service::has_fully_announced`] — the reclaim-cancel
  /// gate of
  /// [`Endpoint::note_service_transmit_outcome`](crate::Endpoint::note_service_transmit_outcome).
  ///
  /// There is NO public constructor and no `From<bool>`: the only way a driver can
  /// obtain a value is to ask the `Service` that owns the fact. That is the whole
  /// purpose of the type. The gate's predecessor took a plain `bool`, and every
  /// shipped driver filled it with [`Service::advertises_instance`] — the
  /// ANY-delivered exposure latch, which is a different fact and makes the cancel
  /// unsound (a v4-only announcement, or an RFC 6762 §6.7 legacy unicast reply,
  /// would retire a goodbye the unserved family still needs). A `bool` parameter
  /// cannot reject that; this type can, at compile time.
  ///
  /// The distinction matters more here than at the other confirm boundaries
  /// because this is the ONE migration leg with no compile-time forcing function:
  /// deleting the boolean confirm METHODS makes every other call site fail to
  /// compile, whereas a same-arity `bool` parameter whose MEANING changed would
  /// silently survive both the driver migration and any external upgrade.
  ///
  /// The token also NAMES the service it was minted from, and
  /// [`Endpoint::note_service_transmit_outcome`](crate::Endpoint::note_service_transmit_outcome)
  /// takes no separate handle. An unforgeable fact is still transplantable while
  /// the subject is a second argument: a genuine `true` from service A, paired
  /// with service B's handle, would cancel B's reclaimable goodbye while an
  /// obligated family still needs it. Carrying the subject inside the proof makes
  /// that pairing unrepresentable rather than merely validated.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  #[must_use]
  pub struct FullyAnnounced {
    handle: ServiceHandle,
    fully_announced: bool,
  }

  impl FullyAnnounced {
    /// Wrap the fact together with the service it is a fact ABOUT.
    /// Crate-internal: [`Service::has_fully_announced`] is the sole caller, which
    /// is what makes the type unforgeable outside this crate.
    #[inline]
    pub(crate) const fn new(handle: ServiceHandle, fully_announced: bool) -> Self {
      Self {
        handle,
        fully_announced,
      }
    }

    /// The service this fact is about — the [`Service`] that minted it. The
    /// endpoint routes on this instead of a caller-supplied handle, so the fact
    /// and its subject cannot be separated.
    #[inline]
    pub(crate) const fn handle(self) -> ServiceHandle {
      self.handle
    }

    /// Whether a complete announcement of the service's current instance name has
    /// reached every obligated link.
    #[inline]
    pub const fn get(self) -> bool {
      self.fully_announced
    }
  }
}

cfg_heap! {
  /// Terminal service-conflict notification kinds preserved across bounded
  /// `ServiceUpdates` pool overflow in exact FIFO arrival order.
  #[derive(Clone, Copy, Eq, PartialEq)]
  enum TerminalUpdate {
    Conflict,
    HostConflict,
  }

  impl TerminalUpdate {
    const fn into_update(self) -> ServiceUpdate {
      match self {
        Self::Conflict => ServiceUpdate::Conflict,
        Self::HostConflict => ServiceUpdate::HostConflict,
      }
    }
  }

  /// Service state machine. One per registered service.
  ///
  /// One per registered service, OWNED by the
  /// [`Endpoint`](crate::Endpoint) that registered it and driven through that
  /// endpoint's `*_service*` accessors. [`Endpoint::service`](crate::Endpoint::service)
  /// hands out this read-only view: the name it is probing for or holds, its
  /// lifecycle state, its records, and what it has confirmed-advertised.
  ///
  /// Driving one means honouring two call-ordering contracts, both stated on
  /// [`Endpoint::poll_service_transmit`](crate::Endpoint::poll_service_transmit):
  /// drain it until it returns `Ok(None)`, and confirm each datagram it hands
  /// out — via
  /// [`Endpoint::note_service_transmit_outcome`](crate::Endpoint::note_service_transmit_outcome)
  /// — before invoking any other state-mutating entry point for this service.
  pub struct Service<I, TQ, EV> {
  handle: ServiceHandle,
  state: ServiceState,
  /// Whether to keep sending the periodic re-announce.  When `true` (the
  /// default) the service runs the full RFC 6762 lifecycle: §8.1 probes, §8.3
  /// startup announcements and the periodic re-announce that keeps peers'
  /// caches fresh.  When `false` the service is a non-announcing responder: it
  /// still probes and announces once at startup (RFC 6762 §8.1/§8.3), but the
  /// periodic re-announce is suppressed, so after the startup burst nothing is
  /// put on the wire unless an explicit query asks for its records.  Set via
  /// `EndpointConfig::with_re_announce(false)`.
  re_announce: bool,
  records: ServiceRecords,
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  stats: Option<std::sync::Arc<hick_trace::stats::Stats>>,
  /// The next scheduled lifecycle deadline (probe, announce, re-announce).
  /// Never modified by response scheduling — only advanced by lifecycle logic.
  lifecycle_deadline: Option<I>,
  /// The jittered question-response deadline, if any (RFC 6762 §6).
  /// Independent of `lifecycle_deadline`; whichever is earlier fires first.
  /// Set directly by `handle_event(Question)`; cleared when it fires in
  /// `handle_timeout`. `response_deadline.is_some()` replaces the old
  /// `response_pending` + `response_deadline_active` flags.
  response_deadline: Option<I>,
  /// Per-record, per-family pre-syscall acceptance timestamps (`Accepted.at`)
  /// of this service's own confirmed multicast transmissions, used ONLY for
  /// RFC 6762 §10.1 TTL freshness checks (never overstated by post-send skew).
  mcast_freshness: MulticastFreshness<I>,
  /// Per-record, per-family post-handoff timestamps (`at.max(post_now)`) of
  /// this service's own confirmed multicast transmissions, used ONLY for RFC
  /// 6762 §6 1-second per-interface spacing.
  mcast_spacing: MulticastFreshness<I>,
  /// Per-record, per-family post-handoff timestamps of this service's own
  /// confirmed multicast goodbye rescues, used to defer overlapping ordinary
  /// multicast responses and announcements until §6's 1-second floor expires.
  rescue_mcast_spacing: MulticastFreshness<I>,
  /// Post-handoff timestamps (`[v4, v6]`) of this service's most recent
  /// confirmed multicast transmit of ANY kind, used to detect recent disjoint
  /// transmissions so a disjoint rescue follow-up is never blocked by the
  /// driver's per-service `FamilyWireGate`.
  last_any_mcast_spaced: [Option<I>; 2],
  /// Bounded O(1) post-handoff timestamps (`[v4, v6]`) of the most recent
  /// confirmed complete host A / AAAA multicast by any OTHER live sibling on
  /// this service's host (recorded ONLY for an RRtype this service itself
  /// publishes so memory is strictly O(1) across historical registrations).
  sibling_host_a_spaced: [Option<I>; 2],
  sibling_host_aaaa_spaced: [Option<I>; 2],
  /// Bounded O(1) post-handoff timestamps (`[v4, v6]`) of the most recent
  /// confirmed host A / AAAA goodbye rescue by any OTHER live sibling on this
  /// service's host (recorded ONLY for an RRtype this service publishes), used
  /// to defer overlapping ordinary responses and announcements for 1 second.
  sibling_host_a_rescue_spaced: [Option<I>; 2],
  sibling_host_aaaa_rescue_spaced: [Option<I>; 2],
  /// Targeted RFC 6762 §10.1 goodbye rescue waiting to be emitted.
  pending_rescue: Option<PendingRescue<I>>,
  /// Pending RFC 6762 §8.1 / §8.2 unique-name probe defense waiting to be
  /// emitted under RFC 6762 §6's 250 ms probe-defense interval.
  pending_probe_defense: Option<PendingProbeDefense<I>>,
  /// Bounded pending RFC 6762 §5.4 unicast replies to QU uniqueness probes,
  /// drained immediately with authoritative TTLs and cache-flush semantics.
  pending_qu_probe_defenses: std::vec::Vec<(core::net::SocketAddr, withdraw::ProbeDefenseRecords)>,
  /// One-shot handoff of pending host-level (A / AAAA) rescue obligations
  /// stashed whenever `clear_response_cycle_state` drops `pending_rescue` so
  /// the endpoint can transfer them to a surviving eligible same-host sibling.
  host_rescue_handoff: Option<HostRescueHandoff<I>>,
  /// Sub-kind of the currently in-flight multicast `AwaitingConfirm::Response`.
  mcast_sub_kind: MulticastSubKind,
  /// Arrival timestamp of the latest ordinary multicast query in the current
  /// response cycle, used to coalesce records already answered by a confirmed
  /// announcement at or after that instant.
  response_cycle_latest_query: Option<I>,
  /// Per-family RRsets already attempted in the current split or partially
  /// deferred response cycle so each RRset is emitted at most once per family
  /// even across the 2-second activity boundary or transport failures.
  response_cycle_sent: [RescueRecords; 2],
  /// Whether the active response cycle entered §6 per-family filtering (either
  /// because a question arrived during an active spacing window or a split
  /// response is in flight). Persists across overlapping questions so clearing
  /// `response_cycle_sent` can never disable §6 rechecking past the 2 s edge.
  split_response_active: bool,
  /// Observed absent-socket state `[v4, v6]` from recent transmit outcomes
  /// (cleared for a family whenever traffic arrives on or uses that family),
  /// preventing phantom response splits for non-existent sockets.
  family_has_no_socket: [bool; 2],
  /// Whether the current response cycle or lifecycle announcement was deferred
  /// by a recent goodbye rescue, activating full-multicast §6 recheck and
  /// announcement-response coalescing.
  rescue_deferred_response: bool,
  rescue_deferred_announce: bool,
  /// Latest post-handoff timestamp of any confirmed goodbye rescue affecting
  /// this service (its own rescues or same-host sibling rescues on a published
  /// host RRtype).
  last_rescue_activity: Option<I>,
  probe_count: u8,
  announce_count: u8,
  rename_attempt: u32,
  /// Upper bound for the single bounded wrap during one consecutive unresolved
  /// rename streak (`None` until a rename begins; cleared when ownership is
  /// established). Captures the highest suffix below (or equal to, when the
  /// starting name had a zero-padded suffix whose canonical spelling differs)
  /// the starting suffix of the streak, so consecutive peer defeats visit each
  /// fitting suffix at most once before surfacing terminal `Conflict`.
  rename_streak_wrap_end: Option<u32>,
  /// Whether the current consecutive unresolved rename streak has already
  /// performed its single wrap to `1..=wrap_end`. Cleared when ownership is
  /// established.
  rename_wrapped: bool,
  /// Up to 2 pending transmits (a response can ride alongside an announcement
  /// when both deadlines fire at the same `now`).  `poll_transmit` drains one
  /// per call in queue order, so the driver loop emits both in the same poll
  /// cycle by calling `poll_transmit` until it returns `Ok(None)`.
  pending_transmits: [Option<PendingTransmitKind>; 2],
  rng: Rng,
  _pending_tx: core::marker::PhantomData<TQ>,
  pending_updates: EV,
  /// Insertion-order FIFO of pool keys stored in `pending_updates` for pools
  /// whose [`Pool::iter`](crate::Pool::iter) does not natively preserve
  /// insertion order (such as `slab::Slab`). Pools with
  /// `preserves_insertion_order() == true` (such as
  /// [`ArrayPool`](crate::ArrayPool)) leave this empty so FIFO delivery incurs
  /// zero heap allocation.
  pending_update_order: std::collections::VecDeque<usize>,
  /// Outstanding flags for terminal conflict notifications (across both
  /// `pending_updates` and `terminal_overflow`) so duplicate terminal triggers
  /// coalesce until delivered by [`Self::poll`].
  outstanding_conflict: bool,
  outstanding_host_conflict: bool,
  /// Bounded FIFO overflow queue preserving arrival order for terminal conflict
  /// notifications when `pending_updates` is full or zero-capacity.
  terminal_overflow: [Option<TerminalUpdate>; 2],
  /// Most-recently-seen `now`, kept for [`Self::poll_timeout`] — the one
  /// clock-sensitive method with no `now` of its own. It answers "due
  /// immediately" by naming an instant in the past, and this is the only
  /// instant it has. Set at construction and refreshed by `handle_timeout` and
  /// `handle_event`.
  ///
  /// It is NOT a clock for anything that receives one. A method given `now`
  /// reads its parameter: this field only tracks the last call that happened to
  /// carry an instant, and a caller may poll any number of times in between, so
  /// it is a lower bound on the real time and never the real time.
  last_now: Option<I>,
  /// Ring buffer of observed known-answer hints (RFC 6762 §7.1).
  kas_hints: [Option<KasHint<I>>; KAS_RING_SIZE],
  /// Next slot index for writing a new KAS hint (wraps at KAS_RING_SIZE).
  kas_next_slot: usize,
  /// sources that have issued a Question in the current
  /// response cycle.  KAS hints are only accepted from sources in
  /// this set — otherwise an attacker could inject hints during a
  /// legitimate questioner's jitter window and suppress the
  /// response.  Cleared alongside `kas_hints` when the Response
  /// fires.  Bounded by `MAX_QUESTIONER_SRCS`.
  questioner_srcs: std::vec::Vec<core::net::SocketAddr>,
  /// Whether a probe for the CURRENT instance name has reached at least one
  /// link — i.e. whether RFC 6762 §8.1's conflict window has opened for it.
  ///
  /// §8.1: "Apparently conflicting Multicast DNS responses received *before* the
  /// first probe packet is sent MUST be silently ignored" (see discussion of
  /// stale probe packets in Section 8.2). Until this is set, an inbound
  /// `ProbeConflict` is dropped rather than buffered for the §8.2 tiebreak —
  /// otherwise a peer's probe (or a switch's echo of a probe sent moments ago)
  /// can decide a tiebreak against a name we have never once claimed on the
  /// wire, and the service renames having transmitted nothing at all.
  ///
  /// Latched on the first probe confirm that any family accepted, because a
  /// probe every link refused is a packet that was not sent.
  ///
  /// Per §8.1 SEQUENCE, so every fresh probing generation closes it again: a
  /// §8.2 rename (via [`Service::reset_advertised_name_state`], which clears the
  /// rest of the per-advertised-name generation state with it) and a §9
  /// revert-to-probing alike. §9 says to "go through the startup steps described
  /// above in Section 8", and §8.1's rule is scoped to the first probe packet of
  /// the sequence it introduces — not to the first one the name ever sent.
  probe_on_wire: bool,
  /// Whether an instance record of the CURRENT probing generation has been
  /// confirmed onto the wire.
  ///
  /// Distinct from `goodbye.any_instance()`, and the distinction is the whole
  /// point. Goodbye ownership answers "what must a §10.1 withdrawal retract",
  /// so a §9 revert deliberately KEEPS it — peers still hold the previous
  /// generation's records under this same name. The conflict rules ask a
  /// different question: RFC 6762 §9 sends a conflicted responder "through the
  /// startup steps described above in Section 8", and throughout those steps
  /// §8.1/§8.2 govern however loudly the PREVIOUS generation advertised.
  ///
  /// Reusing the goodbye latch for both made a §9 re-probe's conflict handling a
  /// function of the driver's loop order all over again: `is_preauthoritative`
  /// was true in `Probing(3)` and false the moment a timer-first driver stepped
  /// to `Announcing(0)`, purely because the OLD generation's ownership was still
  /// latched — so an RX-first driver renamed on a winning proposal and a
  /// timer-first driver ignored the same one.
  ///
  /// Cleared wherever a generation starts — a §8.2 rename and a §9 revert — and
  /// set only by a confirmed emission of THIS generation's instance records. A
  /// stale confirm for a datagram the previous generation encoded does not set
  /// it: those records reached peers, which is why goodbye still owns them, but
  /// the generation now probing has claimed nothing.
  ///
  /// "Instance records" is [`respond::EmittedRecords::claims_instance_name`],
  /// which is SRV or TXT and nothing else. The service-type PTR and the RFC 6763
  /// §7.1 subtype PTRs are owned by shared names, so emitting them claims no
  /// instance — and a §7.1 known-answer-filtered response can emit exactly those
  /// alone. Counting them here closed the pre-authoritative window with nothing
  /// instance-owned on the link at all, and the next winning `ProbeProposal` went
  /// unadjudicated.
  generation_advertised: bool,
  /// Set when some peer's COMPLETE §8.2 proposal beat ours this round.
  ///
  /// An accumulated verdict, not a buffer. Each proposal arrives whole and is
  /// folded into this the moment it does, so there is nothing to retain, no cap
  /// to exhaust, and no partial list that a timeout could adjudicate early.
  tiebreak_lost: bool,
  /// Set when a conflicting authoritative RESPONSE arrived inside RFC 6762
  /// §8.1's probing window, so the next `handle_timeout` must defer to the host
  /// that already owns this name and rename.
  ///
  /// Separate from `tiebreak_lost` because the two are different rules with
  /// different inputs and different outcomes. §8.2's tiebreak resolves two hosts
  /// probing at once, neither of which owns the name, and can be WON. §8.1's
  /// deferral is not a comparison at all: an existing responder answered, so the
  /// name is taken whatever our records sort like. This one therefore outranks a
  /// pending tiebreak wherever both are set.
  probe_defeated: bool,
  /// Which owner groups peers may have cached from us, i.e. what a goodbye must
  /// withdraw. The SOLE source of truth for goodbye ownership; see
  /// [`GoodbyeOwnership`] for the invariants (confirmed-send-driven, instance
  /// resets on rename, host persists).
  goodbye: GoodbyeOwnership,
  /// Whether a COMPLETE §8.3 announcement of the CURRENT instance name has
  /// reached every obligated link. Set ONLY by an `AllDelivered` announcement
  /// confirm; reset by a §9 conflict rename alongside
  /// [`GoodbyeOwnership::reset_instance`], because the new name has announced
  /// nothing. Distinct from `goodbye.any_instance()`, which is an ANY-delivered
  /// exposure latch: see [`Service::has_fully_announced`] for why the endpoint's
  /// reclaim-cancel needs the all-delivered fact and not the exposure one.
  fully_announced: bool,
  /// Consecutive `PartiallyDelivered` announcement confirms since the last phase
  /// advance — the exponent of the RFC §8.3 doubling ladder
  /// (`partial_announce_deadline`). A partial announcement puts a real datagram
  /// on the served link's wire every re-arm, so its repetition must respect
  /// §8.3's "increases by at least a factor of two with every response sent";
  /// a fully-failed send reaches no wire and so neither uses nor advances this.
  partial_announce_streak: u8,
  /// Per family (`[0]` = v4, `[1]` = v6): consecutive LIFECYCLE confirms (§8.1 probe
  /// or §8.3 announcement) in which THAT family was obligated and missed a
  /// datagram some other family carried — the core's own patience, bounded by
  /// `MAX_PARTIAL_ROUNDS`. Reaching the bound EXCUSES that family, so the phase
  /// advances from exactly where it stood instead of pinning forever, and takes it
  /// out of good standing so it stops driving the refresh schedule below until it
  /// delivers again.
  ///
  /// Per family rather than per round because those disagree exactly where it
  /// matters: two families alternating under a capacity-one transport look
  /// identical to one chronically dead family through a shared counter, and the
  /// first must not be excused at all.
  ///
  /// The bound is charged once per stretch of failure, not once per phase: the
  /// excusal sets `FamilyPatience::stalled` and a family carrying that latch is
  /// excusable on sight, so a link that is chronically dead costs one round per
  /// phase rather than `MAX_PARTIAL_ROUNDS + 1` — and the healthy link is not made
  /// to pay for it in §8.3 ladder rungs.
  ///
  /// It lives beside the per-kind confirm arms that maintain it, so a §6 response
  /// or a §9 meta reply — never re-armed, so evidence of nothing — structurally
  /// cannot touch it. Reset by that family's OWN delivery and by it ceasing to be
  /// obligated; left ALONE by a wholly-failed round (see `classify_advance`); and
  /// zeroed wherever the lifecycle regresses to `Init`, which starts a fresh
  /// §8.1 sequence.
  partial_rounds: [FamilyPatience; 2],
  /// Per family (`[0]` = v4, `[1]` = v6): when this family last had an ANNOUNCEMENT
  /// delivered to it — the event that refreshes the record TTLs in that family's
  /// peer caches. `None` means the family is not obligated (no socket for it).
  ///
  /// Each family races its OWN copy of the TTL, so the periodic re-announce is
  /// scheduled off the stalest of these rather than off the last round: under a
  /// capacity-one transport every round is partial while each family is served
  /// only every other one, so a round-anchored schedule refreshes each family at
  /// TWICE the periodic interval and its records expire from every peer cache
  /// while every per-round invariant still holds.
  ///
  /// Only the announcement confirm arm writes it. A probe advertises nothing, and
  /// a §6 response refreshes one querier's cache with whatever §7.1 left of it —
  /// neither is a refresh this schedule may count on.
  ///
  /// A family that becomes obligated at runtime is anchored at THAT moment rather
  /// than left `None`: unanchored reads as "not obligated" and would defer it
  /// silently, while anchoring it in the past would read as infinitely stale and
  /// re-arm every confirm at the §8.3 floor.
  last_delivered: [Option<I>; 2],
  /// the commit token for the datagram `poll_transmit`
  /// most recently produced — `Some(kind)` while that send is awaiting a
  /// delivery result, `None` otherwise. This is the structural heart of the
  /// confirm-on-send invariant: `poll_transmit` ONLY stamps this token and
  /// advances no lifecycle state; ALL lifecycle progression happens in
  /// [`Self::note_transmit_outcome`], keyed on the token. Because of that a send
  /// that never reaches the link (all sockets error) advances nothing — neither
  /// the goodbye-ownership latches (`announce_emitted` / `host_advertised`) for
  /// an announcement, nor the probe sequence (RFC 6762 §8.1) for a probe.
  awaiting_confirm: Option<AwaitingConfirm>,
  /// queued legacy unicast responses (RFC 6762 §6.7) for
  /// non-mDNS queriers (source port != 5353). Each is drained by
  /// `poll_transmit` into its own unicast, query-shaped datagram. QU-bit
  /// queriers (§5.4) are on the multicast group and are served by the normal
  /// multicast response, so they do NOT go here. Bounded by
  /// [`MAX_LEGACY_RESPONSES`].
  pending_legacy: std::vec::Vec<LegacyResp>,
  /// instant of the last conflict-driven revert-to-probe, used to
  /// rate-limit RFC 6762 §9 re-probing under a conflict flood.
  last_conflict_reprobe: Option<I>,
  /// When the CURRENT RFC 6762 §8 startup sequence began — set at construction
  /// and re-set by every regress that starts a fresh one.
  ///
  /// It is one of the two anchors under §8.1's five-second flood floor — the
  /// other being the instant the limit engaged, whichever is LATER — and it is
  /// a fact about the SEQUENCE rather than each tick's `now` because the floor
  /// is re-evaluated at more than one point. A relative `now + 5 s` re-applied
  /// at the commit point would push the probe five seconds further out every
  /// time it was consulted; an absolute floor converges — once `now` has reached
  /// it the wait is served, so it costs at most one re-arm per arm. See
  /// [`Service::backoff_floor`].
  sequence_started_at: I,
  /// RFC 6762 §8.1 count eligibility for ONE received datagram, captured at the
  /// first conflict that datagram produces: `(which datagram, was this
  /// generation's first probe already on the wire)`.
  ///
  /// # Why the answer is per DATAGRAM and not per record
  ///
  /// §8.1's gate on counting — "Apparently conflicting Multicast DNS responses
  /// received *before* the first probe packet is sent MUST be silently ignored"
  /// — is a question about the instant the datagram ARRIVED. One datagram
  /// carries many records, and an earlier record of it can move the very state a
  /// later record's gate reads: an established service whose instance and host
  /// names differ is sent through §9's revert by a conflicting SRV at its
  /// instance name, which shuts `probe_on_wire`, so a conflicting A at its host
  /// name two records later was read as pre-authoritative and not counted. The
  /// declared key is `(datagram, contested owner)` and those are two owners, so
  /// the count depended on the order the two records happened to appear in.
  ///
  /// Captured once and re-read for the rest of that datagram, which is the rule
  /// this crate already applies to the clock one field over: the router's `now`
  /// is "not re-read per record. The datagram is one event with one processing
  /// instant." Eligibility is the same kind of fact about the same event.
  ///
  /// Keyed by [`DatagramId`], so the next datagram simply replaces the capture
  /// and no lifecycle transition has to remember to clear it.
  ///
  /// It gates COUNTING and nothing else. WHICH conflict rule a record falls
  /// under is still decided from live state, because a regress genuinely does
  /// shut §8.1's window for the generation it starts — see
  /// [`Service::restart_probe_cycle`].
  flood_eligibility: Option<(DatagramId, bool)>,
  /// One-shot handoff of the OLD instance name's TTL=0 goodbye when a §9 conflict
  /// renames an ANNOUNCED service. Set at the rename site (`handle_timeout`) with
  /// the OLD records and WHICH instance records that name actually advertised
  /// (`EmittedRecords` with the instance bits set, addresses empty — a rename
  /// never withdraws host A/AAAA, the host name is invariant). The Service no
  /// longer drains this itself: the ENDPOINT takes it via
  /// [`Self::take_rename_goodbye_handoff`] and hands it to
  /// [`crate::Endpoint::enqueue_rename_withdrawal`], which models the old-name
  /// goodbye as an INDEPENDENT detached withdrawal item (its own per-family debt,
  /// schedule, and loss-resilience resends). `None` when the renamed name had
  /// never advertised an instance record (nothing for peers to evict) or after
  /// the handoff has been taken.
  rename_goodbye_handoff: Option<RenameGoodbyeHandoff>,
  /// §9: jittered deadline for a pending RFC 6763 service-type
  /// enumeration (`_services._dns-sd._udp.<domain>`) reply. Set when a meta-query
  /// arrives; `poll_transmit` emits a standalone shared meta-PTR when it fires.
  /// Independent of `response_deadline` — the meta reply carries no instance
  /// records and latches no goodbye ownership, so it stays isolated from the
  /// normal response/confirm cycle.
  meta_response_deadline: Option<I>,
  /// sources that issued a §9 service-type enumeration meta-query in the
  /// current meta cycle. A meta known-answer is only honoured from a source in
  /// this set (mirrors `questioner_srcs`), so an off-cycle peer cannot
  /// inject a known-answer that suppresses our meta reply. Bounded by
  /// `MAX_QUESTIONER_SRCS`; cleared when the meta reply fires or is suppressed.
  meta_questioner_srcs: std::vec::Vec<core::net::SocketAddr>,
  /// (RFC 6763 §9 + §7.1): when a meta questioner's known-answer section
  /// already carries the meta-PTR for OUR service type, the instant that
  /// known answer STOPS being one — the arriving record's own TTL counted from
  /// the instant its event carried. Our pending meta reply is suppressed only
  /// while `now` is still before it. Reset each meta cycle.
  ///
  /// A deadline rather than a flag for the same reason `KasHint::expires_at` is
  /// one: §7.1 licenses withholding only a record the querier STILL holds, and a
  /// conforming Sans-I/O caller may queue the meta reply and poll it with no
  /// `handle_event` or `handle_timeout` in between, so an unconditional flag
  /// could silence a service-type enumeration whose known answer had already
  /// lapsed — leaving the querier with no answer at all, from us or from anyone.
  meta_known_answered: Option<I>,
  /// Test-only: silence [`Service::assert_no_live_commit_token`] so a test can
  /// drive the entry points the way a NON-COMPLIANT driver would and pin what
  /// the release-mode backstops actually do. Those backstops only exist for a
  /// driver that breaks the contract, so the assertion that catches such a
  /// driver in debug builds would otherwise make them untestable. `cfg(test)`:
  /// it does not exist in a shipped build and no public API sets it.
  #[cfg(test)]
  contract_assertions_off: bool,
  }
}

cfg_heap! {
impl<I, TQ, EV> Service<I, TQ, EV>
where
  I: Instant,
  TQ: Pool<Transmit>,
  EV: Pool<ServiceUpdate>,
{
  /// Construct a new Service.
  ///
  /// When `probe` is `true` (RFC 6762 §8.1, the conformant default) the service
  /// starts in `Init` and probes for name uniqueness before announcing. When
  /// `false` the caller asserts the name is already unique (§8.1 permits
  /// skipping probing in that case), so the service starts directly in
  /// `Announcing(0)` and announces without the probe sequence. A later §9
  /// conflict still reverts it to probing to resolve the collision.
  ///
  /// When `re_announce` is `false` the service is a non-announcing responder: it
  /// runs the startup steps above exactly once — probing (§8.1) if `probe` is
  /// `true`, then the two §8.3 announcements — and afterwards never sends
  /// unsolicited traffic. The periodic re-announce is suppressed, so once the
  /// startup burst is confirmed peers' cached records expire at their TTL and
  /// the service is only findable by an explicit query.  `re_announce` and
  /// `probe` are orthogonal: `re_announce` controls the post-startup
  /// re-announce, `probe` controls whether the name is verified before it is
  /// claimed.
  ///
  /// `flood` is the endpoint's RFC 6762 §8.1 history, and it floors this
  /// service's FIRST probe exactly as it floors every restarted sequence's.
  /// The phrase "each successive additional probe attempt" belongs to the host, so a record
  /// set registered while the limit is in force does not get to start at §8.1's
  /// ordinary 0-250 ms delay — that is the bypass a per-record-set counter could
  /// not close, since a fresh `Service` always began with an empty history.
  pub(crate) fn try_new(
    handle: ServiceHandle,
    records: ServiceRecords,
    now: I,
    rng_seed: [u8; 32],
    probe: bool,
    re_announce: bool,
    flood: &ConflictFlood<I>,
  ) -> Self {
    let mut rng = Rng::from_seed(rng_seed);
    let (state, lifecycle_deadline) = if probe {
      let base = probe_deadline(now, 0, &mut rng);
      // The floor, applied at the one point a fresh sequence has: its start.
      // Anchored to the LATER of this sequence's start and the instant the limit
      // engaged, which is the same anchor [`Service::backoff_floor`] uses
      // everywhere else — here `now` is the sequence start, and a latch epoch
      // ahead of it belongs to a caller reading on a stale instant.
      // `None` when the clock cannot express that floor is the same fail-closed
      // answer the regress gives — every instant such a clock can name is sooner
      // than the wait §8.1 mandates, so there is no deadline this may arm. The
      // service is then parked in `Init`, and `handle_timeout`'s `Init`
      // re-schedule re-evaluates it on every tick.
      let deadline = match flood.latch_epoch(now) {
        Some(epoch) => now
          .max(epoch)
          .checked_add_duration(CONFLICT_BACKOFF_MIN_WAIT)
          .map(|floor| base.map_or(floor, |d| d.max(floor))),
        None => base,
      };
      (ServiceState::Init, deadline)
    } else {
      // A non-probing service makes no probe attempt for §8.1 to space out.
      (ServiceState::Announcing(0), announce_deadline(now, 0))
    };
    Self {
      handle,
      state,
      re_announce,
      records,
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      stats: None,
      lifecycle_deadline,
      response_deadline: None,
      mcast_freshness: MulticastFreshness::default(),
      mcast_spacing: MulticastFreshness::default(),
      rescue_mcast_spacing: MulticastFreshness::default(),
      last_any_mcast_spaced: [None, None],
      sibling_host_a_spaced: [None, None],
      sibling_host_aaaa_spaced: [None, None],
      sibling_host_a_rescue_spaced: [None, None],
      sibling_host_aaaa_rescue_spaced: [None, None],
      pending_rescue: None,
      pending_probe_defense: None,
      pending_qu_probe_defenses: std::vec::Vec::new(),
      host_rescue_handoff: None,
      mcast_sub_kind: MulticastSubKind::Ordinary,
      response_cycle_latest_query: None,
      response_cycle_sent: [RescueRecords::default(), RescueRecords::default()],
      split_response_active: false,
      family_has_no_socket: [false, false],
      rescue_deferred_response: false,
      rescue_deferred_announce: false,
      last_rescue_activity: None,
      probe_count: 0,
      announce_count: 0,
      rename_attempt: 0,
      rename_streak_wrap_end: None,
      rename_wrapped: false,
      pending_transmits: [None, None],
      rng,
      _pending_tx: core::marker::PhantomData,
      pending_updates: EV::new(),
      pending_update_order: std::collections::VecDeque::new(),
      outstanding_conflict: false,
      outstanding_host_conflict: false,
      terminal_overflow: [None, None],
      last_now: Some(now),
      kas_hints: [None; KAS_RING_SIZE],
      kas_next_slot: 0,
      questioner_srcs: std::vec::Vec::new(),
      probe_on_wire: false,
      probe_defeated: false,
      tiebreak_lost: false,
      generation_advertised: false,
      goodbye: GoodbyeOwnership::default(),
      fully_announced: false,
      partial_announce_streak: 0,
      partial_rounds: [FamilyPatience::default(); 2],
      last_delivered: [None, None],
      awaiting_confirm: None,
      pending_legacy: std::vec::Vec::new(),
      last_conflict_reprobe: None,
      sequence_started_at: now,
      flood_eligibility: None,
      rename_goodbye_handoff: None,
      meta_response_deadline: None,
      meta_questioner_srcs: std::vec::Vec::new(),
      meta_known_answered: None,
      #[cfg(test)]
      contract_assertions_off: false,
    }
  }

  /// Test-only: current heap capacity of `pending_update_order`, used to verify
  /// zero heap allocation for FIFO notification ordering on fixed-capacity pools.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn pending_update_order_capacity(&self) -> usize {
    self.pending_update_order.capacity()
  }

  /// Test-only: take `new_name` without going through a conflict.
  ///
  /// The shipped rename is inside [`Service::handle_timeout`], where §8.1's
  /// defeat is spent; this is for endpoint fixtures whose subject is what a
  /// rename does to the WITHDRAWAL lifecycle — which name is reserved, which
  /// goodbye survives — and which have no reason to stage a probe sequence and a
  /// peer's defence to get there.
  ///
  /// Gated to match its only caller, `Endpoint::rename_service_for_test`, which
  /// carries `endpoint/tests.rs`'s predicate: a bare `#[cfg(test)]` left this
  /// compiled and dead in every `test` build without `std` + `slab`.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn rename_for_test(&mut self, new_name: crate::Name) {
    self.records.set_instance(new_name);
    self.rename_streak_wrap_end = None;
    self.rename_wrapped = false;
    self.reset_advertised_name_state();
  }

  /// Test-only: build a `Service` with no endpoint behind it and therefore an
  /// EMPTY RFC 6762 §8.1 flood history.
  ///
  /// The flood limit is the endpoint's, and these tests exercise one record
  /// set's own state machine. An empty history is "the limit is not in force",
  /// which is what every test that is not about the limit means. The limit's own
  /// behaviour is pinned against the endpoint API, where it lives.
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) fn for_test(
    handle: ServiceHandle,
    records: ServiceRecords,
    now: I,
    rng_seed: [u8; 32],
    probe: bool,
    re_announce: bool,
  ) -> Self {
    Self::try_new(
      handle,
      records,
      now,
      rng_seed,
      probe,
      re_announce,
      &ConflictFlood::new(),
    )
  }

  /// Test-only: drive a timeout with an empty flood history and an empty
  /// name-in-use set. See [`Service::for_test`]; the name set is empty because
  /// there is no route table, so every rename candidate is free.
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) fn tick_for_test(&mut self, now: I) -> Result<(), HandleTimeoutError> {
    self.handle_timeout(now, &ConflictFlood::new(), &NamesInUse::EMPTY)
  }

  /// Test-only: dispatch one event with an empty flood history. See
  /// [`Service::for_test`].
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) fn feed_for_test(&mut self, event: ServiceEvent<'_>, now: I) {
    self.handle_event(event, now, &mut ConflictFlood::new());
  }

  /// Test-only: opt this service out of the debug-build contract assertions.
  ///
  /// The only callers are the backstop tests, which must reproduce a
  /// non-compliant driver to observe what release builds do when the contract is
  /// broken.
  #[cfg(test)]
  #[cfg(all(any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) fn disable_contract_assertions(&mut self) {
    self.contract_assertions_off = true;
  }

  /// Attach the shared [`hick_trace::stats::Stats`] handle from the owning
  /// [`crate::endpoint::Endpoint`]. No allocation — the Arc is cloned from the
  /// endpoint's existing single Arc. Called immediately after construction by
  /// `Endpoint::try_register_service` so that all per-service counters accumulate
  /// into the endpoint-level stats. Before this is called, stats bumps are no-ops
  /// (the field is `None`).
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  pub(crate) fn set_stats(&mut self, stats: std::sync::Arc<hick_trace::stats::Stats>) {
    self.stats = Some(stats);
  }

  /// Borrow the stats handle if one has been attached.
  #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
  #[inline]
  fn stat(&self) -> Option<&hick_trace::stats::Stats> {
    self.stats.as_deref()
  }

  /// Returns the handle assigned at registration.
  #[inline]
  pub const fn handle(&self) -> ServiceHandle {
    self.handle
  }
  /// Returns the current state.
  #[inline]
  pub const fn state(&self) -> ServiceState {
    self.state
  }
  /// Returns the canonical name of this service.
  #[inline]
  pub fn name(&self) -> &crate::Name {
    self.records.instance()
  }
  /// Returns the records this service advertises.
  #[inline]
  pub const fn records(&self) -> &ServiceRecords {
    &self.records
  }

  /// Whether this service has advertised (announced) its host A/AAAA records
  /// and they may still be cached by peers.
  ///
  /// Unlike the instance-level announce state, this latch survives a conflict
  /// rename (the host name does not change). The driver consults it to decide
  /// whether a same-host sibling genuinely owns the shared host records: a
  /// merely-registered (still probing / never announced) sibling has put
  /// nothing into peer caches and so does NOT keep the withdrawing service from
  /// retracting the host addresses, whereas a renamed-but-previously-announced
  /// sibling DOES.
  ///
  /// also requires the service to actually carry host A/AAAA — an
  /// address-less service advertises no host records and so owns none.
  #[inline]
  pub fn advertises_host(&self) -> bool {
    // per-address ownership is non-empty ONLY if we confirmed-emitted at
    // least one host address, which in turn requires the service to carry one —
    // so this subsumes the earlier explicit "has addresses" guard.
    self.goodbye.any_host()
  }

  /// Whether this service has CONFIRMED-EMITTED at least one INSTANCE record
  /// (PTR/SRV/TXT) on the wire — i.e. it has truly advertised its name, not merely
  /// probed for it. Unlike [`Self::advertises_host`] this is set even for an
  /// address-less service.
  ///
  /// This is the ANY-delivered EXPOSURE latch: it answers "may some peer hold
  /// these records?", which is what a §10.1 goodbye must retract. It is
  /// deliberately NOT the reclaim-cancel gate — that is
  /// [`Self::has_fully_announced`], which requires EVERY obligated link to have
  /// heard a complete announcement. See that method for why substituting this one
  /// there is unsound, and why the fact is handed out wrapped so it cannot be.
  #[inline]
  pub fn advertises_instance(&self) -> bool {
    self.goodbye.any_instance()
  }

  /// Whether a COMPLETE §8.3 announcement of the CURRENT instance name has
  /// reached EVERY obligated link — i.e. at least one announcement was accepted
  /// by every family that was obligated to carry it.
  ///
  /// This is the reclaim-cancel gate the driver ferries into
  /// [`Endpoint::note_service_transmit_outcome`](crate::Endpoint::note_service_transmit_outcome):
  /// only once every link the driver still obligates has heard the reclaiming
  /// name may that name's renamed-away predecessor stop sending its TTL=0
  /// goodbye. For every such link §10.2's cache-flush announcement supersedes the
  /// stale unique records, so the goodbye has nothing left to do.
  ///
  /// It is deliberately NOT [`Self::advertises_instance`], which latches on ANY
  /// delivery and would make the gate unsound in two ways: a v4-only (partial)
  /// announcement would cancel a goodbye the v6 zone still needs, and — because
  /// an RFC 6762 §6.7 legacy UNICAST reply has a single obligated link and so
  /// reports `AllDelivered` by construction — a mere unicast reply would satisfy
  /// any "advertises_instance() && all_delivered()" formula without ever having
  /// multicast the name. Only the Announcement confirm arm sets this, so no
  /// response of any kind can.
  ///
  /// The result is wrapped in [`FullyAnnounced`] so that the wrong fact cannot be
  /// substituted where this one is meant; use [`FullyAnnounced::get`] to read it.
  /// The endpoint reads the fact off the service itself when it decides whether
  /// a detached old-name goodbye has been superseded, so the token never travels
  /// between calls and cannot be paired with another service's handle at all.
  ///
  /// Reset by a §9 conflict rename: the new name has announced nothing.
  #[inline]
  pub const fn has_fully_announced(&self) -> FullyAnnounced {
    FullyAnnounced::new(self.handle, self.fully_announced)
  }

  /// The host IPv4 addresses this service has actually ADVERTISED (confirmed-
  /// emitted), per address. This is the set a sibling truly owns in peer
  /// caches — NOT [`ServiceRecords::a_addrs_slice`], which is the configured set
  /// (a §7.1 KAS-filtered send may have emitted only a subset). The driver
  /// builds its shared-host retention set from this so a withdrawing service
  /// retracts only addresses no remaining service actually advertised.
  #[inline]
  pub fn advertised_a_addrs(&self) -> &[core::net::Ipv4Addr] {
    &self.goodbye.all.a
  }

  /// The host IPv6 addresses this service has actually ADVERTISED, per address
  /// (the AAAA counterpart of [`Self::advertised_a_addrs`]).
  #[inline]
  pub fn advertised_aaaa_addrs(&self) -> &[core::net::Ipv6Addr] {
    &self.goodbye.all.aaaa
  }

  /// Confirmed-advertised host IPv4 addresses together with the per-family
  /// exposure mask `[v4, v6]` for each address.
  #[inline]
  pub(crate) fn advertised_a_by_family(
    &self,
  ) -> impl Iterator<Item = (core::net::Ipv4Addr, [bool; 2])> + '_ {
    self
      .goodbye
      .all
      .a
      .iter()
      .copied()
      .zip(self.goodbye.all.a_on.iter().copied())
  }

  /// Confirmed-advertised host IPv6 addresses together with the per-family
  /// exposure mask `[v4, v6]` for each address.
  #[inline]
  pub(crate) fn advertised_aaaa_by_family(
    &self,
  ) -> impl Iterator<Item = (core::net::Ipv6Addr, [bool; 2])> + '_ {
    self
      .goodbye
      .all
      .aaaa
      .iter()
      .copied()
      .zip(self.goodbye.all.aaaa_on.iter().copied())
  }

  /// Whether this service currently has a pending goodbye rescue queued.
  #[inline]
  pub(crate) fn has_pending_rescue(&self) -> bool {
    self.pending_rescue.is_some()
  }

  /// Whether this service is currently in an authoritative state eligible to
  /// emit an RFC 6762 §10.1 goodbye rescue.
  #[inline]
  pub(crate) fn can_send_goodbye_rescue(&self) -> bool {
    matches!(
      self.state,
      ServiceState::Announcing(_) | ServiceState::Established
    )
  }

  /// Latest post-handoff multicast spacing timestamps (`[v4, v6]`) across this
  /// service's complete configured host A RRset (for RFC 6762 §6 spacing).
  #[inline]
  pub(crate) fn latest_multicast_a_spacing(&self) -> [Option<I>; 2] {
    let mut latest = self
      .mcast_spacing
      .latest_a_rrset(self.records.a_addrs_slice());
    if !self.records.a_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut latest, self.sibling_host_a_spaced);
    }
    latest
  }

  /// Latest post-handoff multicast spacing timestamps (`[v4, v6]`) across this
  /// service's complete configured host AAAA RRset (for RFC 6762 §6 spacing).
  #[inline]
  pub(crate) fn latest_multicast_aaaa_spacing(&self) -> [Option<I>; 2] {
    let mut latest = self
      .mcast_spacing
      .latest_aaaa_rrset(self.records.aaaa_addrs_slice());
    if !self.records.aaaa_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut latest, self.sibling_host_aaaa_spaced);
    }
    latest
  }

  /// Latest post-handoff goodbye-rescue spacing timestamps (`[v4, v6]`) across
  /// this service's complete configured host A RRset.
  #[inline]
  pub(crate) fn latest_rescue_a_spacing(&self) -> [Option<I>; 2] {
    let mut latest = self
      .rescue_mcast_spacing
      .latest_a_rrset(self.records.a_addrs_slice());
    if !self.records.a_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut latest, self.sibling_host_a_rescue_spaced);
    }
    latest
  }

  /// Latest post-handoff goodbye-rescue spacing timestamps (`[v4, v6]`) across
  /// this service's complete configured host AAAA RRset.
  #[inline]
  pub(crate) fn latest_rescue_aaaa_spacing(&self) -> [Option<I>; 2] {
    let mut latest = self
      .rescue_mcast_spacing
      .latest_aaaa_rrset(self.records.aaaa_addrs_slice());
    if !self.records.aaaa_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut latest, self.sibling_host_aaaa_rescue_spaced);
    }
    latest
  }

  fn note_rescue_activity(&mut self, times: [Option<I>; 2]) {
    let [t4, t6] = times;
    withdraw::max_instant_opt(&mut self.last_rescue_activity, t4);
    withdraw::max_instant_opt(&mut self.last_rescue_activity, t6);
  }

  /// Whether full-multicast §6 spacing and announcement-response coalescing
  /// are active on this service (during or immediately after a goodbye rescue
  /// or rescue-driven deferral).
  fn rescue_spacing_active(&self, now: I) -> bool {
    self.rescue_deferred_response
      || self.rescue_deferred_announce
      || self.last_rescue_activity.is_some_and(|at| {
        now
          .checked_duration_since(at)
          .is_none_or(|age| age <= Duration::from_secs(2))
      })
  }

  /// Initialize bounded shared-host spacing and rescue timestamps at
  /// registration from existing same-host siblings and recent host history.
  /// When probing is disabled (`!probe`), defers the initial announcement past
  /// any active 1-second host-rescue floor so a newly registered sibling never
  /// repeats a recently rescued shared host A / AAAA record inside one second.
  pub(crate) fn seed_sibling_host_spacing(
    &mut self,
    now: I,
    probe: bool,
    a_spaced: [Option<I>; 2],
    aaaa_spaced: [Option<I>; 2],
    a_rescue: [Option<I>; 2],
    aaaa_rescue: [Option<I>; 2],
  ) {
    let mut max_floor: Option<I> = None;
    let mut fold_floor = |times: [Option<I>; 2]| {
      let [t4, t6] = times;
      for ts in [t4, t6].into_iter().flatten() {
        let is_recent = now
          .checked_duration_since(ts)
          .is_none_or(|age| age < Duration::from_secs(1));
        if is_recent
          && let Some(floor) = ts.checked_add_duration(Duration::from_secs(1))
          && floor > now
        {
          withdraw::max_instant_opt(&mut max_floor, Some(floor));
        }
      }
    };
    if !self.records.a_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut self.sibling_host_a_spaced, a_spaced);
      withdraw::merge_family_times(&mut self.sibling_host_a_rescue_spaced, a_rescue);
      self.note_rescue_activity(a_rescue);
      fold_floor(a_rescue);
    }
    if !self.records.aaaa_addrs_slice().is_empty() {
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_spaced, aaaa_spaced);
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_rescue_spaced, aaaa_rescue);
      self.note_rescue_activity(aaaa_rescue);
      fold_floor(aaaa_rescue);
    }
    if !probe && let Some(defer_to) = max_floor {
      self.lifecycle_deadline = Some(match self.lifecycle_deadline {
        Some(prev) if prev >= defer_to => prev,
        _ => defer_to,
      });
      self.rescue_deferred_announce = true;
    }
  }

  /// Evaluate per-RRset, per-family §6 spacing for every bucket in `rescue` at
  /// `at`, returning `(any_ready_at, earliest_blocked_floor, latest_blocked_floor)`.
  fn rescue_schedule_bounds(
    &self,
    rescue: &PendingRescue<I>,
    at: I,
  ) -> (bool, Option<I>, Option<I>) {
    let mut any_ready = false;
    let mut earliest_floor: Option<I> = None;
    let mut latest_floor: Option<I> = None;
    let fold_min = |slot: &mut Option<I>, cand: Option<I>| {
      if let Some(c) = cand {
        *slot = Some(match *slot {
          Some(prev) if prev <= c => prev,
          _ => c,
        });
      }
    };
    let [ref p4, ref p6] = rescue.per_family;
    if !p4.is_empty() {
      let (r4, e4, l4) = self.mcast_spacing.filter_ready_for_family(
        &self.records,
        p4,
        crate::transmit::Family::V4,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        Duration::from_secs(1),
        at,
      );
      if !r4.is_empty() {
        any_ready = true;
      }
      fold_min(&mut earliest_floor, e4);
      withdraw::max_instant_opt(&mut latest_floor, l4);
    }
    if !p6.is_empty() {
      let (r6, e6, l6) = self.mcast_spacing.filter_ready_for_family(
        &self.records,
        p6,
        crate::transmit::Family::V6,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        Duration::from_secs(1),
        at,
      );
      if !r6.is_empty() {
        any_ready = true;
      }
      fold_min(&mut earliest_floor, e6);
      withdraw::max_instant_opt(&mut latest_floor, l6);
    }
    if !rescue.any_family.is_empty() {
      let (r4, _, _) = self.mcast_spacing.filter_ready_for_family(
        &self.records,
        &rescue.any_family,
        crate::transmit::Family::V4,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        Duration::from_secs(1),
        at,
      );
      let (r6, _, _) = self.mcast_spacing.filter_ready_for_family(
        &self.records,
        &rescue.any_family,
        crate::transmit::Family::V6,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        Duration::from_secs(1),
        at,
      );
      if !r4.is_empty() || !r6.is_empty() {
        any_ready = true;
      }
      let mut still_blocked = rescue.any_family.clone();
      still_blocked.subtract_set(&r4);
      still_blocked.subtract_set(&r6);
      if !still_blocked.is_empty() {
        let (_, e4, l4) = self.mcast_spacing.filter_ready_for_family(
          &self.records,
          &still_blocked,
          crate::transmit::Family::V4,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          Duration::from_secs(1),
          at,
        );
        let (_, e6, l6) = self.mcast_spacing.filter_ready_for_family(
          &self.records,
          &still_blocked,
          crate::transmit::Family::V6,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          Duration::from_secs(1),
          at,
        );
        fold_min(&mut earliest_floor, e4);
        fold_min(&mut earliest_floor, e6);
        withdraw::max_instant_opt(&mut latest_floor, max_instant_pair(l4, l6));
      }
    }
    (any_ready, earliest_floor, latest_floor)
  }

  /// Whether at least one pending RRset in `rescue` is ready at `at` on a
  /// transport `f` allowed by `allow_family`.
  fn rescue_has_ready_on(&self, rescue: &PendingRescue<I>, at: I, allow_family: [bool; 2]) -> bool {
    let [allow_v4, allow_v6] = allow_family;
    let [ref p4, ref p6] = rescue.per_family;
    let check = |need: &RescueRecords, family: crate::transmit::Family| {
      !need.is_empty()
        && !self
          .mcast_spacing
          .filter_ready_for_family(
            &self.records,
            need,
            family,
            self.sibling_host_a_spaced,
            self.sibling_host_aaaa_spaced,
            Duration::from_secs(1),
            at,
          )
          .0
          .is_empty()
    };
    (allow_v4 && (check(p4, crate::transmit::Family::V4) || check(&rescue.any_family, crate::transmit::Family::V4)))
      || (allow_v6 && (check(p6, crate::transmit::Family::V6) || check(&rescue.any_family, crate::transmit::Family::V6)))
  }

  /// Select the next eligible rescue packet `(records, target_families)` at
  /// `now`, evaluating RFC 6762 §6 eligibility per RRset and per family so a
  /// newly merged RRset with a later floor never delays an already-eligible
  /// RRset. Returns `(None, earliest_blocked_floor)` if every pending RRset on
  /// every wanted transport is inside its 1-second floor.
  fn select_ready_rescue_packet(
    &self,
    rescue: &PendingRescue<I>,
    now: I,
  ) -> (Option<(RescueRecords, [bool; 2])>, Option<I>) {
    let mut earliest_blocked_floor: Option<I> = None;
    let fold_min = |slot: &mut Option<I>, cand: Option<I>| {
      if let Some(c) = cand {
        *slot = Some(match *slot {
          Some(prev) if prev <= c => prev,
          _ => c,
        });
      }
    };
    let cursors = match rescue.bucket_cursor {
      0 => [0u8, 1, 2],
      1 => [1u8, 2, 0],
      _ => [2u8, 0, 1],
    };
    for cursor in cursors {
      let (cand, bucket) = rescue.select_packet_from(cursor);
      if cand.is_empty() {
        continue;
      }
      let [want_v4, want_v6] = rescue.wanted_families(bucket);
      let [fail_v4, fail_v6] = rescue.failed_at;
      let want_v4 = want_v4 && fail_v4 != Some(now);
      let want_v6 = want_v6 && fail_v6 != Some(now);
      let (ready_v4, floor_v4) = if want_v4 {
        let (r, e, _) = self.mcast_spacing.filter_ready_for_family(
          &self.records,
          &cand,
          crate::transmit::Family::V4,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          Duration::from_secs(1),
          now,
        );
        (r, e)
      } else {
        (RescueRecords::default(), None)
      };
      let (ready_v6, floor_v6) = if want_v6 {
        let (r, e, _) = self.mcast_spacing.filter_ready_for_family(
          &self.records,
          &cand,
          crate::transmit::Family::V6,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          Duration::from_secs(1),
          now,
        );
        (r, e)
      } else {
        (RescueRecords::default(), None)
      };
      match (!ready_v4.is_empty(), !ready_v6.is_empty()) {
        (true, true) => {
          if ready_v4.same_set(&ready_v6) {
            return (Some((ready_v4, [true, true])), None);
          }
          let pick_v4 = match bucket {
            SelectedBucket::PerV4 => true,
            SelectedBucket::PerV6 => false,
            SelectedBucket::AnyFamily | SelectedBucket::Union => match rescue.bucket_cursor {
              0 => true,
              1 => false,
              _ => ready_v4.rrset_count() >= ready_v6.rrset_count(),
            },
          };
          if pick_v4 {
            let also_v6 = ready_v4.is_subset_of(&ready_v6);
            return (Some((ready_v4, [true, also_v6])), None);
          }
          let also_v4 = ready_v6.is_subset_of(&ready_v4);
          return (Some((ready_v6, [also_v4, true])), None);
        }
        (true, false) => return (Some((ready_v4, [true, false])), None),
        (false, true) => return (Some((ready_v6, [false, true])), None),
        (false, false) => {
          fold_min(&mut earliest_blocked_floor, floor_v4);
          fold_min(&mut earliest_blocked_floor, floor_v6);
        }
      }
      if matches!(bucket, SelectedBucket::Union) {
        break;
      }
    }
    (None, earliest_blocked_floor)
  }

  /// Evaluate per-RRset, per-family 250 ms probe-defense spacing across
  /// `defense`, returning `(any_ready_at, earliest_blocked_floor)`.
  fn probe_defense_schedule_bounds(
    &self,
    defense: &PendingProbeDefense<I>,
    at: I,
  ) -> (bool, Option<I>) {
    let [p4, p6] = defense.per_family;
    let mut any_ready = false;
    let mut earliest: Option<I> = None;
    for (need, family) in [
      (p4, crate::transmit::Family::V4),
      (p6, crate::transmit::Family::V6),
    ] {
      if need.is_empty() {
        continue;
      }
      let (ready, floor) = self.mcast_spacing.filter_probe_defense_for_family(
        &self.records,
        need,
        family,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        at,
      );
      if !ready.is_empty() {
        any_ready = true;
      }
      if let Some(f) = floor {
        earliest = Some(match earliest {
          Some(prev) if prev <= f => prev,
          _ => f,
        });
      }
    }
    (any_ready, earliest)
  }

  /// Check whether any record in `emitted` overlaps a recent multicast within
  /// RFC 6762 §6's 1-second post-handoff floor. During active rescue spacing /
  /// deferral, checks ALL confirmed multicast timestamps (`mcast_spacing` and
  /// `sibling_host_*_spaced`); otherwise checks only rescue timestamps.
  fn ordinary_mcast_overlap_floor(
    &self,
    emitted: &respond::EmittedRecords,
    now: I,
  ) -> RescueOverlap<I> {
    let full = self.rescue_spacing_active(now);
    let table = if full {
      &self.mcast_spacing
    } else {
      &self.rescue_mcast_spacing
    };
    let (sib_a, sib_aaaa) = if full {
      (self.sibling_host_a_spaced, self.sibling_host_aaaa_spaced)
    } else {
      (
        self.sibling_host_a_rescue_spaced,
        self.sibling_host_aaaa_rescue_spaced,
      )
    };
    let mut any_recent = false;
    let mut max_floor: Option<I> = None;
    if let RescueOverlap::Recent { floor } = table.overlap_floor(&self.records, emitted, now) {
      any_recent = true;
      withdraw::max_instant_opt(&mut max_floor, floor);
    }
    let mut check_pair = |times: [Option<I>; 2]| {
      let [t4, t6] = times;
      for ts in [t4, t6].into_iter().flatten() {
        let is_recent = now
          .checked_duration_since(ts)
          .is_none_or(|age| age < Duration::from_secs(1));
        if is_recent {
          any_recent = true;
          withdraw::max_instant_opt(&mut max_floor, ts.checked_add_duration(Duration::from_secs(1)));
        }
      }
    };
    if !emitted.a_slice().is_empty() && !self.records.a_addrs_slice().is_empty() {
      check_pair(sib_a);
    }
    if !emitted.aaaa_slice().is_empty() && !self.records.aaaa_addrs_slice().is_empty() {
      check_pair(sib_aaaa);
    }
    if any_recent {
      RescueOverlap::Recent { floor: max_floor }
    } else {
      RescueOverlap::None
    }
  }

  /// Coordinate a same-host sibling's confirmed complete host A (`is_a == true`)
  /// or AAAA (`is_a == false`) multicast (announcement, ordinary response, or
  /// rescue): updates bounded O(1) spacing timestamps (only when this service
  /// actually publishes that RRtype) and settles matching pending rescues and
  /// probe defenses per family.
  pub(crate) fn note_sibling_host_mcast(
    &mut self,
    is_a: bool,
    post_now: I,
    spaced_at: [Option<I>; 2],
    delivered_on: [bool; 2],
    was_rescue: bool,
  ) {
    let publishes = if is_a {
      !self.records.a_addrs_slice().is_empty()
    } else {
      !self.records.aaaa_addrs_slice().is_empty()
    };
    if !publishes {
      return;
    }
    if is_a {
      withdraw::merge_family_times(&mut self.sibling_host_a_spaced, spaced_at);
      if was_rescue {
        withdraw::merge_family_times(&mut self.sibling_host_a_rescue_spaced, spaced_at);
        self.note_rescue_activity(spaced_at);
      }
    } else {
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_spaced, spaced_at);
      if was_rescue {
        withdraw::merge_family_times(&mut self.sibling_host_aaaa_rescue_spaced, spaced_at);
        self.note_rescue_activity(spaced_at);
      }
    }
    let [d4, d6] = delivered_on;
    if let Some(ref mut defense) = self.pending_probe_defense {
      let [p4, p6] = &mut defense.per_family;
      if d4 {
        if is_a {
          p4.a = false;
        } else {
          p4.aaaa = false;
        }
      }
      if d6 {
        if is_a {
          p6.a = false;
        } else {
          p6.aaaa = false;
        }
      }
      if defense.is_empty() {
        self.pending_probe_defense = None;
      }
    }
    if let Some(ref mut rescue) = self.pending_rescue {
      let clear = |r: &mut RescueRecords| {
        if is_a {
          r.a = false;
        } else {
          r.aaaa = false;
        }
      };
      if d4 || d6 {
        clear(&mut rescue.any_family);
      }
      let [p4, p6] = &mut rescue.per_family;
      if d4 {
        clear(p4);
      }
      if d6 {
        clear(p6);
      }
      if rescue.is_empty() {
        self.pending_rescue = None;
      } else {
        self.re_pace_pending_rescue_if_blocked(post_now);
      }
    }
  }

  /// Take any pending host-level (A / AAAA) rescue handoff explicitly stashed
  /// when `clear_response_cycle_state` dropped `pending_rescue` (on withdrawal
  /// quiescing, rename, or conflict regression). Never copies a live
  /// `pending_rescue`, so routine timeouts and events cannot duplicate rescues.
  pub(crate) fn take_host_rescue_handoff(&mut self) -> Option<HostRescueHandoff<I>> {
    self.host_rescue_handoff.take()
  }

  /// Take any stashed OR live host-level (A / AAAA) rescue obligation when the
  /// route is being force-removed without quiescing, clearing `pending_rescue`.
  pub(crate) fn take_host_rescue_handoff_for_removal(&mut self) -> Option<HostRescueHandoff<I>> {
    let mut out = self.host_rescue_handoff.take();
    if let Some(rescue) = self.pending_rescue.take()
      && let Some(live) = rescue.extract_host_handoff()
    {
      match &mut out {
        Some(existing) => existing.merge(live),
        None => out = Some(live),
      }
    }
    out
  }

  /// Adopt a transferred shared-host (A or AAAA) rescue handoff from a retiring
  /// or restarting sibling, preserving the original `due`, `until`, and
  /// per-family obligations while merging bounded post-handoff spacing
  /// timestamps.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn adopt_host_rescue_handoff(
    &mut self,
    is_a: bool,
    any_rr: bool,
    v4_rr: bool,
    v6_rr: bool,
    due: I,
    until: I,
    peer_spaced: [Option<I>; 2],
    peer_rescue: [Option<I>; 2],
  ) {
    if !self.can_send_goodbye_rescue() {
      return;
    }
    let publishes = if is_a {
      !self.records.a_addrs_slice().is_empty()
    } else {
      !self.records.aaaa_addrs_slice().is_empty()
    };
    if !publishes {
      return;
    }
    if is_a {
      withdraw::merge_family_times(&mut self.sibling_host_a_spaced, peer_spaced);
      withdraw::merge_family_times(&mut self.sibling_host_a_rescue_spaced, peer_rescue);
    } else {
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_spaced, peer_spaced);
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_rescue_spaced, peer_rescue);
    }
    self.note_rescue_activity(peer_rescue);
    let make = |flag: bool| RescueRecords {
      a: is_a && flag,
      aaaa: !is_a && flag,
      ..RescueRecords::default()
    };
    let any_need = make(any_rr);
    let v4_need = make(v4_rr);
    let v6_need = make(v6_rr);
    if any_need.is_empty() && v4_need.is_empty() && v6_need.is_empty() {
      return;
    }
    let (mut any_family, mut per_family, prev_cursor, prev_failed, merged_due, merged_until) =
      match self.pending_rescue.take() {
        Some(prev) => (
          prev.any_family,
          prev.per_family,
          prev.bucket_cursor,
          prev.failed_at,
          prev.due.min(due),
          prev.until.max(until),
        ),
        None => (
          RescueRecords::default(),
          [RescueRecords::default(), RescueRecords::default()],
          2u8,
          [None, None],
          due,
          until.max(due),
        ),
      };
    any_family.merge(any_need);
    let [p4, p6] = &mut per_family;
    p4.merge(v4_need);
    p6.merge(v6_need);
    self.pending_rescue = Some(PendingRescue {
      any_family,
      per_family,
      bucket_cursor: prev_cursor,
      failed_at: prev_failed,
      due: merged_due,
      until: merged_until,
    });
    self.re_pace_pending_rescue_if_blocked(merged_due);
  }

  /// Ensure `pending_rescue.due` respects the earliest eligible RRset and
  /// transport floor when NO pending RRset is eligible at `rescue.due.max(at)`.
  fn re_pace_pending_rescue_if_blocked(&mut self, at: I) {
    let Some(rescue) = self.pending_rescue.clone() else {
      return;
    };
    let check_at = rescue.due.max(at);
    let (any_ready, earliest_floor, _) = self.rescue_schedule_bounds(&rescue, check_at);
    if any_ready {
      return;
    }
    if let Some(ref mut r) = self.pending_rescue
      && let Some(f) = earliest_floor
      && f > r.due
    {
      r.due = f;
      if f > r.until {
        r.until = f;
      }
    }
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast PTR
  /// emission is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_ptr(&self, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_ptr_by_family(now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast SRV
  /// emission is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_srv(&self, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_srv_by_family(now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast TXT
  /// emission is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_txt(&self, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_txt_by_family(now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast NSEC
  /// emission is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_nsec(&self, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_nsec_by_family(now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast subtype PTR
  /// emission for `sub` is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_subtype(&self, sub: &crate::Name, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self
      .mcast_freshness
      .unexpired_subtype_by_family(self.records.subtype_names(), sub, now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast host A
  /// emission for `ip` is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_a(&self, ip: core::net::Ipv4Addr, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_a_by_family(ip, now, ttl)
  }

  /// Per-family mask `[v4, v6]` of whether this service's multicast host AAAA
  /// emission for `ip` is still unexpired at `now`.
  #[inline]
  pub(crate) fn unexpired_multicast_aaaa(&self, ip: core::net::Ipv6Addr, now: I) -> [bool; 2] {
    let ttl = Duration::from_secs(u64::from(self.records.ttl_secs()));
    self.mcast_freshness.unexpired_aaaa_by_family(ip, now, ttl)
  }

  /// Schedule a targeted, RFC 6762 §6-paced multicast rescue reassertion within
  /// RFC 6762 §10.1's 1-second goodbye rescue window.
  ///
  /// `any_need` lists records needing reassertion on at least one transport
  /// (cross-family dual-stack shared-cache rescue), while `per_family_need`
  /// (`[v4, v6]`) lists records that must reach that specific transport
  /// (same-family goodbye races). `host_a_peer_spaced` and
  /// `host_aaaa_peer_spaced` carry bounded O(1) post-handoff timestamps from
  /// OTHER live same-host siblings (merged only when this service publishes
  /// that RRtype). Each obligation clears independently only when the exact
  /// records (including complete distinct A / AAAA RRsets) are confirmed
  /// emitted on a qualifying transport.
  pub(crate) fn schedule_goodbye_rescue(
    &mut self,
    now: I,
    mut any_need: RescueRecords,
    mut per_family_need: [RescueRecords; 2],
    host_a_peer_spaced: [Option<I>; 2],
    host_aaaa_peer_spaced: [Option<I>; 2],
  ) {
    // Strip empty host-address flags defensively so `write_rescue` never sees
    // an unsatisfiable address flag on an addressless record set.
    let has_a = !self.records.a_addrs_slice().is_empty();
    let has_aaaa = !self.records.aaaa_addrs_slice().is_empty();
    any_need.a &= has_a;
    any_need.aaaa &= has_aaaa;
    for pf in &mut per_family_need {
      pf.a &= has_a;
      pf.aaaa &= has_aaaa;
    }
    let [pf_v4, pf_v6] = per_family_need;
    if (any_need.is_empty() && pf_v4.is_empty() && pf_v6.is_empty())
      || !self.can_send_goodbye_rescue()
    {
      return;
    }
    if has_a {
      withdraw::merge_family_times(&mut self.sibling_host_a_spaced, host_a_peer_spaced);
    }
    if has_aaaa {
      withdraw::merge_family_times(&mut self.sibling_host_aaaa_spaced, host_aaaa_peer_spaced);
    }
    let (mut any_family, mut per_family, prev_cursor, prev_failed, existing_due, existing_until) =
      match self.pending_rescue.take() {
        Some(prev) => (
          prev.any_family,
          prev.per_family,
          prev.bucket_cursor,
          prev.failed_at,
          Some(prev.due),
          Some(prev.until),
        ),
        None => (
          RescueRecords::default(),
          [RescueRecords::default(), RescueRecords::default()],
          2u8,
          [None, None],
          None,
          None,
        ),
      };
    any_family.merge(any_need.clone());
    let [p4, p6] = &mut per_family;
    p4.merge(pf_v4.clone());
    p6.merge(pf_v6.clone());

    use rand_core::Rng as _;
    let jitter_ms = 20u32.saturating_add(self.rng.next_u32() % 101); // [20, 120]
    let jittered = now
      .checked_add_duration(Duration::from_millis(u64::from(jitter_ms)))
      .unwrap_or(now);
    let clamp_margin = now
      .checked_add_duration(Duration::from_millis(950))
      .unwrap_or(now);

    // Evaluate per-RRset and per-family §6 eligibility for the newly added
    // obligations first (coalescing dual-stack floors that fit inside
    // `clamp_margin` for a single RRset while keeping distinct RRsets
    // independent), then combine with any existing earlier deadline so a
    // later-floored newly merged RRset NEVER postpones an already-eligible
    // earlier rescue past cache expiry.
    let mut new_due_opt: Option<I> = None;
    let mut new_latest_floor: Option<I> = None;
    let fold_min = |slot: &mut Option<I>, cand: Option<I>| {
      if let Some(c) = cand {
        *slot = Some(match *slot {
          Some(prev) if prev <= c => prev,
          _ => c,
        });
      }
    };
    for (need, want) in [
      (&pf_v4, [true, false]),
      (&pf_v6, [false, true]),
      (&any_need, [true, true]),
    ] {
      if need.is_empty() {
        continue;
      }
      let (d, lf) = self.mcast_spacing.per_rrset_due_bounds(
        &self.records,
        need,
        want,
        self.sibling_host_a_spaced,
        self.sibling_host_aaaa_spaced,
        jittered,
        clamp_margin,
      );
      fold_min(&mut new_due_opt, d);
      withdraw::max_instant_opt(&mut new_latest_floor, lf);
    }
    let new_due = new_due_opt.unwrap_or(jittered);

    let merged_probe = PendingRescue {
      any_family,
      per_family,
      bucket_cursor: prev_cursor,
      failed_at: prev_failed,
      due: new_due,
      until: clamp_margin,
    };
    let candidate_due = match existing_due {
      Some(prev) if prev <= new_due => prev,
      _ => new_due,
    };
    let (ready_at_candidate, merged_earliest_floor, merged_latest_floor) =
      self.rescue_schedule_bounds(&merged_probe, candidate_due);
    let merged_due = if ready_at_candidate {
      candidate_due
    } else {
      merged_earliest_floor.map_or(candidate_due, |f| f.max(candidate_due))
    };
    let until_floor = max_instant_pair(new_latest_floor, merged_latest_floor);
    let until = match until_floor {
      Some(f) => clamp_margin.max(f),
      None => clamp_margin,
    }
    .max(merged_due);
    let merged_until = match existing_until {
      Some(prev) if prev >= until => prev,
      _ => until,
    };
    self.pending_rescue = Some(PendingRescue {
      any_family: merged_probe.any_family,
      per_family: merged_probe.per_family,
      bucket_cursor: prev_cursor,
      failed_at: prev_failed,
      due: merged_due,
      until: merged_until,
    });
  }
  /// Returns the next deadline at which `handle_timeout` should be called.
  ///
  /// This is the minimum of `lifecycle_deadline` and `response_deadline`
  /// (either or both may be `None`). The caller should drive `handle_timeout`
  /// when this instant is reached.
  ///
  /// # Crate-private: the WITHDRAWAL gate is on the endpoint
  ///
  /// `Endpoint::poll_service_timeout` reports no deadline for a route whose
  /// §10.1 goodbye is in flight, because the state machine behind it is retired
  /// and only the endpoint's own withdrawal item may still put anything on a
  /// link. This method cannot know that — it sees a `Service`, not a route — and
  /// while it was `pub` a caller holding the `&Service` from
  /// `Endpoint::service` could reach past that gate. It reported a withdrawing
  /// Init/probing service as due IMMEDIATELY, too: quiescing clears its
  /// deadlines and queues, which is exactly [`Self::startup_parked`], so the
  /// stale `last_now` came back on every poll while endpoint-side timeout
  /// handling was inert — a driver following the public API busy-woke forever
  /// and starved the goodbye that frees the route. Public plus a stale deadline
  /// is not inert. One door in, and it is the endpoint's.
  pub(crate) fn poll_timeout(&self) -> Option<I> {
    // a queued legacy unicast response or QU uniqueness probe reply is due
    // immediately (no jitter or multicast pacing delay).
    if !self.pending_legacy.is_empty() || !self.pending_qu_probe_defenses.is_empty() {
      return self.last_now;
    }
    // An unresolved conflict classification is due immediately too, and for a
    // stronger reason: until it is spent `poll_transmit` will not claim this
    // name, so a distant lifecycle deadline would stall the service rather than
    // merely delay a reply.
    if self.conflict_classified_unresolved() {
      return self.last_now;
    }
    // A PARKED startup sequence is due immediately as well, and this is the only
    // thing that keeps the caller awake for it. Nothing is armed, so every
    // deadline below is `None` and a driver that folded them would park on some
    // other producer — or sleep — and never call `handle_timeout` again, which is
    // where the park is reported. The wakeup is what turns a silent stall into a
    // repeating `HandleTimeoutError::Overflow`, and it stops of its own accord
    // the moment a deadline can be armed. See [`Self::startup_parked`].
    if self.startup_parked() {
      return self.last_now;
    }
    // Earliest of: lifecycle, response, and the meta-response deadline. The §9
    // rename goodbye is no longer drained by the Service — it is handed off to
    // the endpoint as a detached withdrawal item — so it contributes no wakeup
    // here.
    let mut best: Option<I> = None;
    for d in [
      self.lifecycle_deadline,
      self.response_deadline,
      self.meta_response_deadline,
      self.pending_probe_defense.as_ref().map(|d| d.due),
      self.pending_rescue.as_ref().map(|r| r.due),
    ]
    .into_iter()
    .flatten()
    {
      best = Some(match best {
        Some(b) if b <= d => b,
        _ => d,
      });
    }
    best
  }

  /// Push a transmit kind onto the tail of the FIFO queue.
  ///
  /// Invariant: the queue is left-packed — slot 0 is always `Some` whenever
  /// the queue is non-empty, and slot 1 is `Some` only if slot 0 is.  This
  /// makes `peek_pending` a cheap slot-0 read and keeps FIFO order across
  /// pop / push interleavings.
  ///
  /// If both slots are already occupied the entry is silently dropped.  Under
  /// normal scheduling at most one lifecycle event + one response are queued
  /// per tick, so overflow should not occur.
  fn push_pending(&mut self, kind: PendingTransmitKind) {
    if self.pending_transmits[0].is_none() {
      self.pending_transmits[0] = Some(kind);
    } else if self.pending_transmits[1].is_none() {
      self.pending_transmits[1] = Some(kind);
    }
    // Both slots full — drop.
  }

  /// Fail loudly, in debug builds, when a state-mutating entry point runs while
  /// a datagram produced by [`Self::poll_transmit`] is still awaiting its
  /// [`Self::note_transmit_outcome`].
  ///
  /// The confirm-before-anything contract documented on [`Self::poll_transmit`]
  /// is not something the core can type-check, so this is where a driver that
  /// breaks it discovers the fact — in its own test suite, at the offending call,
  /// instead of through corrupted lifecycle state in release. It compiles out of
  /// release builds, where the structural backstops (the single-slot refusal in
  /// `poll_transmit`, [`Self::push_lifecycle_pending`], and the `Stale` token
  /// rewrite) absorb the violation.
  #[inline]
  fn assert_no_live_commit_token(&self, entry_point: &str) {
    #[cfg(test)]
    if self.contract_assertions_off {
      return;
    }
    debug_assert!(
      self.awaiting_confirm.is_none(),
      "{entry_point} was called while a datagram from Service::poll_transmit is \
       still awaiting Service::note_transmit_outcome",
    );
  }

  /// Queue a LIFECYCLE transmit (a §8.1 probe or a §8.3 announcement), unless a
  /// datagram is still awaiting its delivery result.
  ///
  /// A live commit token means the previous datagram's lifecycle effect has not
  /// been applied yet, and [`Self::note_transmit_outcome`] re-arms
  /// `lifecycle_deadline` from post-confirm time for exactly the phase the
  /// confirm lands the service in. Queuing another lifecycle transmit here would
  /// outlive that confirm and then ignore the deadline it installed: the queue
  /// is drained by position, not by deadline, so the entry fires as soon as the
  /// token clears. A queued `Probe` also carries no sequence index, so several
  /// accumulated entries would advance the §8.1 sequence at ~0 ms spacing rather
  /// than at §8.1's 250 ms cadence.
  ///
  /// The confirm's own re-arm governs instead. This is unreachable for a driver
  /// that honours the confirm-before-anything contract documented on
  /// [`Self::poll_transmit`] — nothing may call `handle_timeout` while a token is
  /// live — and is the structural backstop for one that does not.
  fn push_lifecycle_pending(&mut self, kind: PendingTransmitKind) {
    if self.awaiting_confirm.is_some() {
      return;
    }
    self.push_pending(kind);
  }

  /// Pop the head of the FIFO queue, compacting the tail down.
  ///
  /// a previous implementation cleared whichever slot held the head
  /// (leaving a hole at index 0 when the head was popped from there), then
  /// `push_pending` re-filled that hole with a NEWER item — overtaking the
  /// older item still parked in slot 1.  Compacting on pop preserves true
  /// FIFO order: shift slot 1 down to slot 0 every time we drain slot 0.
  fn pop_pending(&mut self) -> Option<PendingTransmitKind> {
    let head = self.pending_transmits[0].take();
    if head.is_some() {
      // Shift the tail (slot 1) into the head position so the queue stays
      // left-packed.  If slot 1 was None this is a no-op.
      self.pending_transmits[0] = self.pending_transmits[1].take();
    }
    head
  }

  /// Peek at the head of the FIFO queue without removing it.
  ///
  /// Relies on the left-packed invariant maintained by `push_pending` and
  /// `pop_pending`: if anything is queued, it is in slot 0.
  fn peek_pending(&self) -> Option<PendingTransmitKind> {
    self.pending_transmits[0]
  }

  /// Enqueue a non-terminal update (`Established` / `Renamed`) into
  /// `pending_updates`, refusing to jump ahead of any terminal conflict already
  /// waiting in `terminal_overflow`.
  pub(super) fn push_non_terminal_update(&mut self, update: ServiceUpdate) {
    let [first, _] = self.terminal_overflow;
    if first.is_none()
      && let Ok(key) = self.pending_updates.insert(update)
      && !self.pending_updates.preserves_insertion_order()
    {
      self.pending_update_order.push_back(key);
    }
  }

  /// Enqueue a terminal conflict update (`Conflict` / `HostConflict`),
  /// coalescing duplicates until delivered and preserving arrival order across
  /// both `pending_updates` and `terminal_overflow`.
  fn push_terminal_update(&mut self, kind: TerminalUpdate) {
    let outstanding = match kind {
      TerminalUpdate::Conflict => &mut self.outstanding_conflict,
      TerminalUpdate::HostConflict => &mut self.outstanding_host_conflict,
    };
    if *outstanding {
      return;
    }
    *outstanding = true;
    let [first, _] = self.terminal_overflow;
    if first.is_none()
      && let Ok(key) = self.pending_updates.insert(kind.into_update())
    {
      if !self.pending_updates.preserves_insertion_order() {
        self.pending_update_order.push_back(key);
      }
      return;
    }
    let [first, second] = &mut self.terminal_overflow;
    if first.is_none() {
      *first = Some(kind);
    } else if second.is_none() {
      *second = Some(kind);
    }
  }

  /// Drain a pending app-level update, if any.
  pub(crate) fn poll(&mut self) -> Option<ServiceUpdate> {
    let mut upd = None;
    if !self.pending_updates.preserves_insertion_order() {
      while let Some(key) = self.pending_update_order.pop_front() {
        if let Some(found) = self.pending_updates.try_remove(key) {
          upd = Some(found);
          break;
        }
      }
      if self.pending_update_order.is_empty() && self.pending_update_order.capacity() > 16 {
        self.pending_update_order.shrink_to(16);
      }
    }
    if upd.is_none() {
      let entry = self.pending_updates.iter().next().map(|(k, _)| k);
      upd = if let Some(entry) = entry {
        self.pending_updates.try_remove(entry)
      } else {
        let [first, second] = &mut self.terminal_overflow;
        first.take().map(|kind| {
          *first = second.take();
          kind.into_update()
        })
      };
    }
    match upd {
      Some(ServiceUpdate::Conflict) => self.outstanding_conflict = false,
      Some(ServiceUpdate::HostConflict) => self.outstanding_host_conflict = false,
      _ => {}
    }
    if upd.is_some() {
      debug!(
        target: "mdns_proto::service",
        handle = self.handle.raw(),
        update = ?upd,
        "Service::poll emitted update"
      );
    }
    upd
  }

  /// OUR canonical rdata for `rtype`, in the SAME byte format
  /// [`CanonicalRdataForm::MDNS_FOLDED`](crate::wire::CanonicalRdataForm::MDNS_FOLDED) produces for a peer
  /// record, so a §9 conflict check can tell identical (consistent) rdata from a
  /// real conflict. SRV → priority+weight+port (BE) + lowercased wire-form host;
  /// TXT → length-prefixed segments; NSEC → see [`respond::our_nsec_identities`].
  ///
  /// The arms are EXACTLY the record types this service emits under its instance
  /// name, because that is what "identical to ours" can be true of. NSEC joined
  /// them when conflict routing widened past SRV/TXT: `write_announce` and
  /// `write_response` both ride an instance NSEC in the Additional section, so a
  /// byte-identical twin sends one too, and without this arm that twin's NSEC —
  /// alone, with matching SRV and TXT correctly screened out — read as a
  /// conflicting response and renamed us.
  ///
  /// A LIST, because one rtype can have more than one indistinguishable
  /// spelling: §9's rule is about proxies and fault-tolerance twins, which are
  /// required to be correct rather than to be this crate, and NSEC is a type
  /// where the two currently differ. See [`respond::our_nsec_identities`].
  ///
  /// Empty → we assert no record of this type at this name, which never matches
  /// a peer record: a peer record canonicalizes to at least one byte for every
  /// type. That is NOT the same as asserting a zero-length one.
  ///
  /// THE rule lives in [`respond::canonical_rdata_forms`], over a bare
  /// `&ServiceRecords`, because the endpoint asks the same question of record
  /// sets this endpoint has RELINQUISHED — sets no live `Service` holds. This is
  /// the `Service`-shaped door onto it, not a second copy.
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  fn our_canonical_records_for(
    &self,
    rtype: crate::wire::ResourceType,
  ) -> std::vec::Vec<std::vec::Vec<u8>> {
    respond::canonical_rdata_forms(&self.records, rtype)
  }

  /// Clear per-response-cycle suppression and per-family attempt state.
  fn clear_response_cycle(&mut self) {
    self.kas_hints = [None; KAS_RING_SIZE];
    self.questioner_srcs.clear();
    self.response_cycle_latest_query = None;
    self.response_cycle_sent = [RescueRecords::default(), RescueRecords::default()];
    self.split_response_active = false;
    self.rescue_deferred_response = false;
  }

  /// clear pending response-CYCLE state — queued legacy unicast
  /// replies and the KAS-hint / questioner-source suppression set. Called when a
  /// response cycle is cancelled: on a §9 revert-to-probe (we must NOT answer
  /// for a name we are re-verifying — `pending_legacy` is drained by
  /// `poll_transmit` before any state check) and on a conflict rename. Does NOT
  /// touch `announce_emitted` — see [`Self::reset_advertised_name_state`].
  fn clear_response_cycle_state(&mut self) {
    self.pending_legacy.clear();
    self.clear_response_cycle();
    self.kas_next_slot = 0;
    // §9: a pending meta-query reply belongs to the response cycle of the
    // old (Established) name — drop it on a revert-to-probe / rename so we don't
    // answer the meta-query while not authoritative.
    self.meta_response_deadline = None;
    self.meta_questioner_srcs.clear();
    self.meta_known_answered = None;
    if let Some(ref rescue) = self.pending_rescue
      && let Some(handoff) = rescue.extract_host_handoff()
    {
      match &mut self.host_rescue_handoff {
        Some(existing) => existing.merge(handoff),
        None => self.host_rescue_handoff = Some(handoff),
      }
    }
    self.pending_rescue = None;
    self.pending_probe_defense = None;
    self.pending_qu_probe_defenses.clear();
    self.mcast_sub_kind = MulticastSubKind::Ordinary;
  }

  /// clear the state that is about a NAME, on a conflict-driven RENAME. The NEW
  /// instance name has not been announced, so the instance goodbye must not fire
  /// for it (host ownership persists — the host name is unchanged).
  ///
  /// ONLY the per-NAME facts. Everything about the probing GENERATION —
  /// `probe_on_wire`, both §8 latches, `generation_advertised`, `partial_rounds`,
  /// the response cycle — belongs to [`Service::restart_probe_cycle`], which
  /// every regress path runs including this one, and which a rename calls just
  /// before this. Setting them in both places is harmless while the two agree,
  /// and is exactly the drift that makes a regress path's post-state hard to
  /// reason about, so each fact has one owner. The test for whether
  /// something belongs here: would a SAME-name regress (§9's revert, §8.2's
  /// deferral) want it? If yes it is the generation's, not the name's —
  /// `fully_announced` is the canonical example of one that is genuinely the
  /// name's.
  fn reset_advertised_name_state(&mut self) {
    self.goodbye.reset_instance();
    self.mcast_freshness.reset_instance();
    self.mcast_spacing.reset_instance();
    self.rescue_mcast_spacing.reset_instance();
    self.rescue_deferred_announce = false;
    self.rescue_deferred_response = false;
    // The NEW name has announced nothing, so it cannot yet supersede the old
    // name's in-flight goodbye — the reclaim-cancel gate must re-earn its `true`.
    self.fully_announced = false;
    // A fresh name restarts the §8.3 announcement sequence at the bottom rung.
    self.partial_announce_streak = 0;
    // The NEW name has been announced to nobody, so no family is owed a refresh
    // of it. Each is re-anchored by its first announcement round under this name.
    self.last_delivered = [None, None];
  }

  /// Process an event routed to this service by the Endpoint.
  ///
  /// Crate-internal, and reached only from `RouteEvents::next` — the endpoint
  /// dispatches a service event inside its own routing borrow, exactly as it
  /// already applied a query answer inside one. That is what makes `now` here
  /// the datagram's RECEIPT instant rather than whenever a caller got round to
  /// forwarding the event, and it is what lets `flood` be counted at the same
  /// instant the conflict is classified.
  ///
  /// `now` is the current time; it is cached so that `handle_event` can
  /// compute KAS-hint expiration times and schedule the jittered response
  /// deadline without needing `handle_timeout` to have fired first.
  ///
  /// # What goes into `flood`, and what does not
  ///
  /// §8.1 counts CONFLICTS, and only this method can tell one from a record that
  /// merely matched a name: identical rdata is never a conflict, undecodable
  /// rdata is not one either way, a type this service asserts nothing of at that
  /// name is not its RRset, and a response arriving before this name's first
  /// probe packet is one §8.1 requires be ignored. So the count is taken HERE,
  /// after classification, and never at the router's emission points — where all
  /// four of those are still indistinguishable from a genuine conflict.
  ///
  /// Counted:
  ///
  /// * a pre-authoritative `ProbeConflict`, once this generation's first probe
  ///   has reached a link (`probe_on_wire`) — including a history-labelled one,
  ///   which regresses this service exactly as an unlabelled one does;
  /// * a `ProbeProposal` whose §8.2.1 verdict is `PeerWins`, which is the only
  ///   verdict that costs a probe attempt. `WeHold` and an abandonment leave the
  ///   sequence running and cost nothing to space out;
  /// * an established §9 conflict — counted BEFORE §9's own re-probe interval
  ///   decides whether to revert, because §8.1 counts what OCCURRED and a
  ///   conflict that rule drops still occurred;
  /// * a `HostConflict` from an authoritative response, once `probe_on_wire`.
  ///
  /// Not counted: everything screened above, a peer's tentative probe for a host
  /// name (not §9's conflict at all), and a `HostConflict` surfaced before this
  /// name's first probe reached the wire — that one is TERMINAL and is still
  /// surfaced, but §8.1's flood limit spaces probe attempts, and a service the
  /// caller must now intervene on makes none.
  ///
  /// # Contract
  ///
  /// Must NOT be called while a datagram from [`Self::poll_transmit`] is still
  /// awaiting its [`Self::note_transmit_outcome`] — an inbound RFC 6762 §9
  /// conflict processed in that window regresses the exact state the pending
  /// confirm is about to apply. See [`Self::poll_transmit`] for the full
  /// contract; debug builds assert it.
  pub(crate) fn handle_event(
    &mut self,
    event: ServiceEvent<'_>,
    now: I,
    flood: &mut ConflictFlood<I>,
  ) {
    #[cfg(feature = "tracing")]
    let _span = hick_trace::trace_span!("service", handle = self.handle.raw()).entered();
    self.assert_no_live_commit_token("Service::handle_event");
    // Refresh the instant `poll_timeout` reports as "due immediately" — an
    // event can make a service due (a Question arms `response_deadline`) with
    // no `handle_timeout` between it and the next `poll_timeout`. The arms
    // below read this method's `now`, not this field.
    self.last_now = Some(now);
    // §8.1 COUNT ELIGIBILITY, settled here rather than in the arm that reads it.
    //
    // It is a fact about the datagram, so it must be captured before any arm of
    // any record of that datagram has had the chance to move the state it is
    // about — and the arm that does move it is not the arm that reads it. An
    // established service's §9 revert (the `ProbeConflict` arm below) shuts
    // §8.1's window, and it is the `HostConflict` arm of a LATER record that
    // then finds it shut. Capturing at every conflict-bearing event, not only
    // at the two that gate on the answer, is what makes the capture belong to
    // the first record of the datagram whichever arm that record takes.
    //
    // The same rule the router applies to the clock: its `now` is "not re-read
    // per record. The datagram is one event with one processing instant." See
    // [`Service::flood_eligibility`].
    if let Some(datagram) = event.datagram() {
      let _ = self.flood_eligible(datagram);
    }
    trace!(
      target: "mdns_proto::service",
      handle = self.handle.raw(),
      state = ?self.state,
      event = ?core::mem::discriminant(&event),
      "service: handle_event"
    );
    // RFC 6762's "identical rdata is never a conflict", stated ONCE here rather
    // than inside individual arms — which is how the rule kept going missing.
    // It was applied to the §8.2.1 list comparison and to the §9
    // post-establishment path, and NOT to the probing path, so an established
    // fault-tolerant peer defending with byte-identical records made a second
    // identical responder rename itself away the moment its first probe hit the
    // wire. That is the very case §9 names as the reason for the rule: proxies
    // and fault-tolerance mechanisms "capable of issuing identical answers".
    //
    // A precondition, not a table cell: it holds in every phase, so splitting
    // each `AuthoritativeResponse` cell in two would restate one rule four times
    // and leave the fifth arm free to forget it again.
    //
    // RESPONSES only, and that is now a property of the TYPE: a peer's tentative
    // proposal arrives as `ProbeProposal` and is §8.2.1's input as a LIST, where
    // dropping members would hand the comparator a list the peer never made.
    // THREE answers, not two. A peer's record is identical to ours, genuinely
    // different, or NOT DECODABLE AT ALL — and collapsing the third into
    // "different" is what let malformed data drive a real §8.1 defeat: a QR=1
    // IN/SRV response whose target is a cyclic or forward pointer set
    // `probe_defeated` and RENAMED the service, and repeating it gave unbounded
    // suffix churn and eventually a terminal conflict. An attacker needed one
    // malformed record and no knowledge of our rdata at all.
    //
    // The established §9 arm already dropped the same invalid data instead of
    // reverting on it, so the two halves of one rule disagreed. Now the
    // classification is made ONCE, here, and invalid stops before every conflict
    // arm rather than in some of them.
    let peer_rdata = match &event {
      // BY ROLE, not by event type. A `ProbeConflict` whose owner is this
      // service's HOST name as well as its instance name carries an A/AAAA that
      // BOTH roles own, and the instance classifier cannot read it: its rule is
      // `canonical_rdata_forms`, whose domain is SRV / TXT / NSEC, so it answers
      // `Different` for every address — including one this service publishes at
      // that very name, which §9 and §8.2.1 both call no conflict at all. The
      // host classifier is the one that can compare an address against an
      // address, and the routing fan-out has already proved this route
      // authoritative for that RRset at that name.
      ServiceEvent::ProbeConflict(pc) if pc.role().is_instance_and_host() => {
        self.classify_host_rdata(pc.record())
      }
      ServiceEvent::ProbeConflict(pc) => self.classify_instance_rdata(pc.record()),
      // The HOST half of the same rule, stated in the same place rather than a
      // fourth time inside its own arm. It is the last of the four places this
      // rule went missing: the §8.2.1 tie, the §9 post-establishment path, the
      // probing path, and here — and it had the identical invalid-reads-as-
      // differing defect, where a malformed A/AAAA at our host name surfaced a
      // TERMINAL, caller-visible `HostConflict`.
      ServiceEvent::HostConflict(hc) => self.classify_host_rdata(hc.record()),
      _ => PeerRdata::Different,
    };
    match peer_rdata {
      PeerRdata::Identical => {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          "service: record carries rdata we already advertise — never a conflict (§9)"
        );
        return;
      }
      PeerRdata::Invalid => {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          "service: record's rdata will not decode — not a conflict either way, dropping it"
        );
        return;
      }
      PeerRdata::UnownedRrtype => {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          "service: we publish no record of this rrtype at this name — not our RRset (§9)"
        );
        return;
      }
      PeerRdata::Different => {}
    }
    match (self.state, event) {
      // Pre-authoritative: nothing of this name is announced, so RFC 6762
      // §8.1/§8.2 govern. See the conflict matrix on
      // [`Service::handle_preauthoritative_conflict`], and note that the same
      // predicate gates the decision site in `handle_timeout` — classifying a
      // conflict here and then declining to spend its latch there would lose it.
      (_, ServiceEvent::ProbeConflict(pc)) if self.is_preauthoritative() => {
        // §8.1 ignores a conflicting response received before this generation's
        // first probe packet is sent, and a conflict this service is required to
        // ignore is not one the host may count. `handle_preauthoritative_conflict`
        // applies the same gate to the record itself — from LIVE state, because
        // whether to act on the record is a question about the generation now
        // running, while whether to COUNT it is a question about the datagram
        // that arrived. See [`Service::flood_eligibility`].
        if self.flood_eligible(pc.datagram()) {
          flood.accept(now, pc.datagram(), self.records.instance());
        }
        self.handle_preauthoritative_conflict(&pc);
      }
      // §8.2's tiebreak, and its only input. Folded on arrival; a proposal that
      // reaches a service already past adjudication is simply not compared,
      // which is the same answer the old buffer would have reached by never
      // being spent.
      (_, ServiceEvent::ProbeProposal(pp)) if self.is_preauthoritative() => {
        // ONLY a loss is a conflict for §8.1 to space out: `WeHold` and an
        // abandonment leave the §8.1 sequence running untouched, so neither
        // costs the probe attempt the limit exists to slow down.
        if self.handle_probe_proposal(&pp) {
          flood.accept(now, pp.datagram(), self.records.instance());
        }
      }
      (
        ServiceState::Announcing(_) | ServiceState::Established,
        ServiceEvent::ProbeConflict(pc),
      ) => {
        // RFC 6762 §9 post-establishment conflict — NOT the §8.2
        // lexicographic probe tiebreak. A §9 conflict is the same name/type/
        // class with DIFFERENT rdata; an identical record is consistent and
        // MUST be ignored (otherwise a benign duplicate / our own echo would
        // force a healthy service to rename). A genuine conflict triggers
        // re-verification: revert to Probing, which re-announces the name on
        // success (active defense) and renames via the §8.2 tiebreak only if
        // the conflict persists during re-probe.
        //
        // A RESPONSE is what §9 is about, and the definition is the whole
        // sentence: "A conflict occurs when a Multicast DNS responder has a
        // unique record for which it is currently authoritative, and it
        // receives a Multicast DNS response message containing a record with
        // the same name, rrtype and rrclass, but inconsistent rdata." A peer
        // merely PROBING this name is not that, and needs no origin test to
        // exclude: it arrives as `ProbeProposal`, which this arm does not match,
        // so §9's "receives a Multicast DNS response message" is satisfied by
        // the event TYPE rather than by a check. The right answer to such a
        // probe is to defend the name, which §8.1 requires and which the
        // `Question` arm does from the same datagram — answering the probe's
        // question is what makes the prober back off. Letting the probe's
        // Authority record through here instead would regress an established
        // service to probing on demand: any host that probes our name could stop
        // us serving it, and could then take it from us on the §8.2 tiebreak
        // that the re-probe runs.
        //
        // The rtype screen is §9's OWN — "a unique record for which it is
        // currently authoritative … with the same name, rrtype and rrclass" —
        // and it is applied HERE rather than in the router because the router
        // cannot see lifecycle state. §8.1 needs every type at this name
        // delivered (a peer's existing A/AAAA/NSEC is a conflicting response for
        // a name we are PROBING), so the router routes every type and the narrow
        // rule lives where it is true: on the established side.
        //
        // "Authoritative for" is asked of the RECORD SET, through the same
        // function the classifier just used, rather than of a hand-written list
        // of rrtypes. A hand-written `Srv | Txt` goes stale the moment
        // `canonical_rdata_forms` gains an arm, as it did for NSEC: a peer's
        // authoritative, cache-flushed NSEC at this instance name with DIFFERENT
        // rdata is classified as conflicting and then dropped here for being an
        // NSEC, so an NSEC-only response leaves duplicate ownership of this name
        // undetected until unrelated SRV/TXT traffic arrives. A shared PTR is
        // still
        // excluded, and by the rule rather than by a special case: it is owned
        // by the service-type name, so this set asserts no form of it.
        //
        // ASKED OF THE ROLE THE RECORD ARRIVED UNDER. `canonical_rdata_forms`
        // answers for the INSTANCE name's RRsets; a record that is also this
        // service's host record is authoritative under the HOST name, and that
        // authority was proved by the routing fan-out's host rule and re-checked
        // by `classify_host_rdata` above (a type we hold no RRset of there is
        // `UnownedRrtype` and never reaches this arm). Asking the instance
        // question of it returns "we assert no record of this type at this
        // name" for an address we assert at exactly this name, so the §9 reset
        // this cell exists to run would never run — the record handled while
        // probing, where §8.1 admits every type, and silently dropped the moment
        // the service announced. See [`crate::event::ConflictRole`].
        if pc.role().is_instance() && !respond::has_instance_canonical_form(pc.record().rtype()) {
          return;
        }
        // THE HISTORY LABEL BUYS NOTHING HERE, and its absence is the decision.
        //
        // This cell dropped a labelled record for one round, on the premise that
        // §9 self-heals because a real incumbent's traffic recurs. THAT PREMISE
        // IS FALSE, and §8.3 is what falsifies it: a conforming responder
        // announces AT LEAST TWICE, one second apart, MAY continue to eight
        // times with the interval at least doubling each time, and is then
        // SILENT until something queries it. A screen that consumes a burst
        // landing wholly inside the retention window consumes every copy there
        // was, and nothing replays a conflict when the window lapses — so
        // duplicate ownership of an ADVERTISED name stood until unrelated
        // traffic happened to arrive, which is §9's "MUST immediately reset its
        // conflicted unique record to probing state" not happening at all.
        // Reaching that costs a peer nothing to arrange: packet loss over the
        // successor's probes is enough, and then the incumbent's next response
        // lands here rather than pre-authoritatively.
        //
        // The label could not be spent as a suppression here for the same reason
        // it could not be spent as one pre-authoritatively: a match says these
        // bytes left this endpoint, not that this datagram did, and §9's
        // fault-tolerance twin publishes them BY DESIGN. What differs between
        // the two cells is only which reversible move the label buys — §8.2's
        // one-second regress there, §9's own revert here — and both put the
        // question to the network, which is the only place an answer exists.
        //
        // So our OWN delayed echo costs the revert below: the same name,
        // rate-limited by `CONFLICT_REPROBE_MIN_INTERVAL`, claiming nothing
        // while it runs, and ending in a re-announcement because a ghost cannot
        // answer the re-probe. It cannot cost the name — `probe_defeated` is the
        // only path to a rename, and the pre-authoritative cell never latches it
        // on a labelled record.
        //
        // A record whose rdata will not decode is not one this service can
        // reason about; drop it rather than revert on it. The identical-rdata check
        // is the precondition above `match (self.state, event)`, so every arm
        // gets it.
        if crate::wire::canonical_rdata_folded(pc.record()).is_err() {
          return;
        }
        // COUNTED HERE, above §9's own rate limit. §8.1 counts conflicts that
        // OCCUR, and a conflict the interval below declines to act on still
        // occurred — while #139's counter, which counted regresses, missed every
        // one of them. Everything §9 would drop for NOT being a conflict has
        // already returned above: identical rdata, undecodable rdata, and a type
        // this service asserts no record of at this name.
        flood.accept(now, pc.datagram(), self.records.instance());
        // Rate-limit (§9): don't thrash on a conflict flood — if we reverted to
        // re-probe within the last interval, ignore further conflicts. (Once we
        // are back in Probing, subsequent conflicts route through the §8.2 arm.)
        if let Some(last) = self.last_conflict_reprobe
          && let Some(elapsed) = now.checked_duration_since(last)
          && elapsed < CONFLICT_REPROBE_MIN_INTERVAL
        {
          return;
        }
        // Genuine §9 conflict: revert to Probing to re-verify the SAME name
        // (do NOT rename yet — peers still hold our records, so `announce_emitted`
        // stays set for goodbye-on-unregister). But we MUST stop
        // serving the name while it is unverified — clear the cancelled response
        // cycle (queued legacy replies drained before any state check, plus KAS
        // / questioner suppression state) so the re-probe window doesn't answer
        // the very name we reverted to re-verify.
        warn!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          rtype = ?pc.record().rtype(),
          "service: ProbeConflict (§9 post-establishment) — reverting to probe"
        );
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        if let Some(s) = self.stat() {
          s.conflicts(1);
        }
        self.last_conflict_reprobe = Some(now);
        // §9 sends this service through a FRESH §8 startup sequence — "MUST
        // immediately reset its conflicted unique record to probing state, and
        // go through the startup steps described above in Section 8" — which is
        // exactly what `restart_probe_cycle` is. The NAME is unchanged (§9
        // re-verifies what we still own), so `renamed_from` is `None` and a
        // parked datagram's records still latch into `goodbye` under this name.
        //
        // Shutting §8.1's window is part of that regress and it is also what
        // stops ONE datagram being scored as two: a driver dispatches a
        // response's records one at a time, so a response carrying a differing
        // TXT and then a differing SRV reverts on the TXT and hands the SRV
        // straight to the arm above — which would adjudicate a peer "list"
        // holding only the SRV, a fragment of what the peer actually sent. With
        // the window shut, the SRV is a response arriving before the restarted
        // sequence's first probe, and §8.1 says to ignore it.
        //
        // Note what is NOT reset with it: the per-advertised-NAME state, and
        // `fully_announced` in particular. This is the same name, so unlike a
        // rename it carries over — the only thing it can do is cancel a
        // renamed-away predecessor's §10.1 goodbye, and any goodbye this name
        // could cancel was already cancelled when it first fully announced.
        let deadline = probe_deadline(now, 0, &mut self.rng);
        // The parked outcome CANNOT be returned: `handle_event` has no error
        // channel, and `ServiceUpdate` has no variant that means "this service
        // is parked because its clock cannot express a mandated wait" — inventing
        // one is a public-API decision, not this fix's. A `warn!` is what the
        // path can honestly offer; `handle_timeout` reports it properly on every
        // other route into this function, including the next tick of this one,
        // whose `Init` re-schedule re-evaluates the same floor.
        if self.restart_probe_cycle(now, deadline, None, flood).is_err() {
          warn!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            "service: §9 revert parked — the clock cannot express §8.1's mandated wait"
          );
        }
      }
      (ServiceState::Established | ServiceState::Announcing(_), ServiceEvent::Question(sq)) => {
        let qclass = sq.question().mdns_class().class();
        if !matches!(
          qclass,
          crate::wire::ResourceClass::In | crate::wire::ResourceClass::Any
        ) {
          return;
        }
        let src = sq.src();
        let [ref mut ns4, ref mut ns6] = self.family_has_no_socket;
        match crate::transmit::Family::of(src) {
          crate::transmit::Family::V4 => *ns4 = false,
          crate::transmit::Family::V6 => *ns6 = false,
        }
        let qname = sq.question().qname();
        let qtype = sq.question().qtype();
        // RFC 6763 §9 service-type enumeration meta-query: reply with a shared
        // PTR `_services._dns-sd._udp.<domain>. -> <service_type>` only when
        // QTYPE asks for PTR or ANY. A non-PTR/non-ANY question for the meta
        // name falls through to ordinary owner matching so an overlapping
        // owner is answered normally and non-owners remain silent.
        if crate::endpoint::is_meta_query_name(&qname)
          && matches!(
            qtype,
            crate::wire::ResourceType::Ptr | crate::wire::ResourceType::Any
          )
        {
          if src.port() != crate::constants::MDNS_PORT {
            if self.pending_legacy.len() < MAX_LEGACY_RESPONSES
              && let Ok(meta) = crate::Name::try_from_str(crate::endpoint::DNS_SD_META_QUERY_NAME)
            {
              let query_id = sq.query_id();
              let dup = self
                .pending_legacy
                .iter()
                .any(|l| l.dst == src && l.query_id == query_id && l.is_meta);
              if !dup {
                self.pending_legacy.push(LegacyResp {
                  dst: src,
                  query_id,
                  name: meta,
                  qtype,
                  qclass,
                  is_meta: true,
                });
              }
            }
          } else {
            use rand_core::Rng as _;
            // record this meta questioner so a later meta known-answer
            // from the SAME source can suppress our reply (§9 + §7.1). Mirrors
            // the normal cycle's `questioner_srcs` gate.
            if !self.meta_questioner_srcs.contains(&src)
              && self.meta_questioner_srcs.len() < MAX_QUESTIONER_SRCS
            {
              self.meta_questioner_srcs.push(src);
            }
            // RFC 6762 §7.2: a TC-bit meta-query is also spreading its known
            // answers across packets (a large service-type enumeration can carry
            // many known PTRs), so delay 400–500 ms instead of 20–120 ms.
            let jitter_ms = if sq.truncated() {
              400u32.saturating_add(self.rng.next_u32() % 101) // [400, 500]
            } else {
              20u32.saturating_add(self.rng.next_u32() % 101) // [20, 120]
            };
            if let Some(due) =
              now.checked_add_duration(core::time::Duration::from_millis(u64::from(jitter_ms)))
            {
              self.meta_response_deadline = Some(match self.meta_response_deadline {
                Some(existing) if existing <= due => existing,
                _ => due,
              });
            }
          }
          return;
        }
        // Only answer questions targeting an owner name this service actually
        // publishes (also ensures non-PTR/non-ANY meta-name queries remain
        // silent for non-owners).
        let matched_owner = if crate::endpoint::names_match(self.records.service_type(), &qname) {
          Some(self.records.service_type())
        } else if crate::endpoint::names_match(self.records.instance(), &qname) {
          Some(self.records.instance())
        } else if crate::endpoint::names_match(self.records.host(), &qname) {
          Some(self.records.host())
        } else {
          self
            .records
            .subtype_names()
            .iter()
            .find(|s| crate::endpoint::names_match(s, &qname))
        };
        let Some(matched_owner) = matched_owner else {
          return;
        };
        // RFC 6762 §6.7 legacy unicast. A querier whose source port
        // is not 5353 is a non-mDNS resolver — NOT joined to the multicast
        // group, so a multicast response never reaches it. Queue a direct,
        // query-shaped unicast reply (echoing its query ID + question) drained
        // by `poll_transmit`. This is independent of the multicast response
        // cycle below, and one entry per distinct querier.
        if src.port() != crate::constants::MDNS_PORT {
          if self.pending_legacy.len() < MAX_LEGACY_RESPONSES {
            let query_id = sq.query_id();
            // dedup on the FULL request key, not just `dst` — a
            // resolver reuses one socket for distinct transactions (A+AAAA,
            // different query IDs), and each must get its own ID-echoing
            // reply. Only a verbatim duplicate (e.g. a retransmit) coalesces.
            let dup = self.pending_legacy.iter().any(|l| {
              l.dst == src
                && l.query_id == query_id
                && l.qtype == qtype
                && l.qclass == qclass
                && l.name == *matched_owner
            });
            if !dup {
              self.pending_legacy.push(LegacyResp {
                dst: src,
                query_id,
                name: matched_owner.clone(),
                qtype,
                qclass,
                is_meta: false,
              });
            }
          }
          return;
        }

        // RFC 6762 §8.1 / §5.4 / §6 prompt probe defense: a genuine uniqueness
        // probe from port 5353 challenges ONLY the questioned unique owner's
        // RRsets (instance SRV/TXT/NSEC and/or host A/AAAA). QU probes receive
        // an immediate directed mDNS unicast reply with cache-flush semantics
        // (and an optional multicast refresh only when stale past TTL/4 per
        // §5.4); QM probes schedule multicast under §6's 250 ms interval.
        if sq.is_probe_defense() {
          let mut need = withdraw::ProbeDefenseRecords::default();
          if crate::endpoint::names_match(self.records.instance(), &qname) {
            need.srv = true;
            need.txt = true;
            need.nsec = true;
          }
          if crate::endpoint::names_match(self.records.host(), &qname) {
            need.a = !self.records.a_addrs_slice().is_empty();
            need.aaaa = !self.records.aaaa_addrs_slice().is_empty();
          }
          if need.is_empty() {
            return;
          }
          let family = crate::transmit::Family::of(src);
          let mcast_need = if sq.question().mdns_class().high_bit() {
            if let Some((_, existing)) = self
              .pending_qu_probe_defenses
              .iter_mut()
              .find(|(dst, _)| *dst == src)
            {
              existing.merge(need);
            } else if self.pending_qu_probe_defenses.len() < MAX_LEGACY_RESPONSES {
              self.pending_qu_probe_defenses.push((src, need));
            }
            self.mcast_spacing.probe_defense_stale_multicast_subset(
              &self.records,
              need,
              family,
              self.sibling_host_a_spaced,
              self.sibling_host_aaaa_spaced,
              now,
            )
          } else {
            need
          };
          if mcast_need.is_empty() {
            return;
          }
          let new_until = now
            .checked_add_duration(Duration::from_secs(1))
            .unwrap_or(now);
          let mut defense = match self.pending_probe_defense.take() {
            Some(prev) => PendingProbeDefense {
              per_family: prev.per_family,
              prefer_v6: prev.prefer_v6,
              failed_at: prev.failed_at,
              due: prev.due,
              until: prev.until.max(new_until),
            },
            None => PendingProbeDefense {
              per_family: [withdraw::ProbeDefenseRecords::default(); 2],
              prefer_v6: false,
              failed_at: [None, None],
              due: now,
              until: new_until,
            },
          };
          let [p4, p6] = &mut defense.per_family;
          match family {
            crate::transmit::Family::V4 => p4.merge(mcast_need),
            crate::transmit::Family::V6 => p6.merge(mcast_need),
          }
          let (any_ready, earliest_floor) = self.probe_defense_schedule_bounds(&defense, now);
          defense.due = if any_ready {
            now
          } else {
            match earliest_floor {
              Some(f) => {
                if f > defense.until {
                  defense.until = f;
                }
                f
              }
              None => now,
            }
          };
          self.pending_probe_defense = Some(defense);
          return;
        }

        // Item 2: schedule a jittered MULTICAST response (RFC 6762 §6 — 20–120
        // ms for shared records). QU-bit queriers (§5.4) are group members, so
        // this multicast reply serves them too. The deadline uses `now` so it
        // stays independent of the lifecycle deadline, and multiple
        // questions in the window coalesce onto the earliest deadline.
        //
        // RFC 6762 §7.2 (multipacket known-answer suppression): a query with the
        // TC bit set means the querier is spreading its known-answer list across
        // multiple packets. Delay 400–500 ms instead of 20–120 ms so the
        // follow-up known-answer packets (routed as `KnownAnswer` hints from the
        // same source) arrive and accumulate before we decide what to suppress.
        use rand_core::Rng as _;
        let jitter_ms = if sq.truncated() {
          400u32.saturating_add(self.rng.next_u32() % 101) // [400, 500]
        } else {
          20u32.saturating_add(self.rng.next_u32() % 101) // [20, 120]
        };
        let wait = core::time::Duration::from_millis(u64::from(jitter_ms));
        let new_rd = match now.checked_add_duration(wait) {
          Some(t) => t,
          None => return,
        };
        self.response_deadline = Some(match self.response_deadline {
          Some(existing) if existing <= new_rd => existing,
          _ => new_rd,
        });
        if self.rescue_spacing_active(now) {
          self.split_response_active = true;
        }
        withdraw::max_instant_opt(&mut self.response_cycle_latest_query, Some(now));
        self.response_cycle_sent = [RescueRecords::default(), RescueRecords::default()];
        // record the questioner's source so KAS hints from this same
        // source can be accepted in the current response cycle (bounded).
        if !self.questioner_srcs.contains(&src) && self.questioner_srcs.len() < MAX_QUESTIONER_SRCS
        {
          self.questioner_srcs.push(src);
        }
      }
      (_, ServiceEvent::KnownAnswer(ka)) => {
        // (RFC 6763 §9 + §7.1): a PTR known-answer whose OWNER is the DNS-SD
        // service-type enumeration meta name suppresses only our meta reply.
        // Non-PTR records (e.g. A/AAAA for an overlapping host at that owner)
        // fall through to the ordinary §7.1 KAS handler below.
        if crate::endpoint::is_meta_query_name(&ka.record().name())
          && ka.record().rtype() == crate::wire::ResourceType::Ptr
        {
          if self.meta_response_deadline.is_some()
            && self.meta_questioner_srcs.contains(&ka.src())
            && ka.record().mdns_class().class() == crate::wire::ResourceClass::In
            && ka.record().ttl().saturating_mul(2) >= self.records.ttl_secs()
            && let Ok(crate::wire::Rdata::Ptr(p)) = ka.record().rdata_view()
            && crate::endpoint::names_match(self.records.service_type(), &p.target())
          {
            // Date the hint, exactly as the ordinary §7.1 path dates a
            // `KasHint`: the arriving record's own TTL from the instant this
            // event carries. The half-TTL test above says the answer is fresh
            // ENOUGH to suppress; it does not say for how long, and
            // `poll_transmit` runs on a clock of its own.
            //
            // An un-representable deadline drops the hint rather than counting
            // as valid: a TTL that overflows the clock is not evidence the
            // querier holds anything, and failing to suppress costs one
            // redundant but truthful meta-PTR, where suppressing wrongly costs
            // the enumeration entirely.
            let ttl = core::time::Duration::from_secs(u64::from(ka.record().ttl()));
            if let Some(expires_at) = now.checked_add_duration(ttl) {
              self.meta_known_answered = Some(expires_at);
            }
          }
          return;
        }
        // KAS hints are tied to the response cycle initiated by
        // a Question.  RFC 6762 §7.1 specifies known-answer suppression
        // as a per-query mechanism: the hint applies to the response
        // we are about to send for THIS query.  Without that scope, a
        // hostile peer could pre-seed long-TTL hints that suppress
        // responses to UNRELATED future queriers.
        //
        // tighten the gate further by also requiring the
        // hint's source to be one that issued a Question in the
        // current response cycle.  Without this, an attacker could
        // wait for a legitimate Question to schedule
        // response_deadline and then inject hints from a different
        // source during the jitter window, suppressing the response
        // to the legitimate questioner.  The hints from an attacker
        // who never asked a question are now silently dropped.
        if self.response_deadline.is_none() {
          return;
        }
        if !self.questioner_srcs.contains(&ka.src()) {
          return;
        }
        // class is part of RRset identity. We only ever emit CLASS=IN
        // records, so a known-answer in a different class (e.g. CLASS=ANY or
        // CHAOS) is NOT the same RRset and MUST NOT suppress our IN response —
        // otherwise a querier could send a matching-rdata wrong-class answer to
        // silence us (§7.1). `mdns_class().class()` strips the cache-flush bit.
        if ka.record().mdns_class().class() != crate::wire::ResourceClass::In {
          return;
        }

        // RFC 6762 §7.1 half-TTL rule: a known-answer MUST NOT suppress our
        // record if the querier's remaining TTL is less than half of our
        // authoritative TTL — their cache is about to expire, so suppressing
        // would force them to re-query before we re-announce.
        let querier_ttl = ka.record().ttl();
        let our_ttl = self.records.ttl_secs();
        if querier_ttl.saturating_mul(2) < our_ttl {
          // Querier's record is below the half-TTL threshold — don't suppress.
          return;
        }

        // The hint expires on the arriving record's own TTL, counted from the
        // instant this event carries.
        let ttl = core::time::Duration::from_secs(u64::from(ka.record().ttl()));
        let expires_at = match now.checked_add_duration(ttl) {
          Some(t) => t,
          None => return,
        };
        // Use canonical rdata bytes so the hash matches what write_announce_filtered
        // produces, regardless of wire-level name compression in the incoming packet.
        // Drop the hint on any decode error rather than storing an incorrect hash.
        let canonical = match crate::wire::canonical_rdata_folded(ka.record()) {
          Ok(c) => c,
          Err(_) => return, // malformed rdata / pointer cycle — drop the hint
        };
        let rdata_hash = hash_rdata(&canonical);
        // A known-answer may only suppress the RRset it actually NAMES — §7.1
        // identifies one by name, type, class and rdata — so bind the hint by
        // asking `respond::emitted_owner_name` which of our names a record of
        // THIS rtype sits at, then requiring the arriving record to carry that
        // name. A type these encoders never write has no such owner, and a
        // record at any other name is a different RRset; either way it can
        // suppress nothing, so it is dropped here rather than stored to be
        // filtered out later.
        //
        // Deriving the owner from the RTYPE is what keeps this side and the
        // emit-side filter from disagreeing: they read ONE rule, so the filter
        // needs no owner test of its own. Classifying by NAME here — walking our
        // three names in a precedence order, first match consuming — is what
        // broke where the instance name IS the host name: an inbound A took the
        // instance arm because that name matched first, while the A candidate
        // was owned by the host, and §7.1 suppression for host addresses could
        // never fire.
        let Some(owner) = respond::emitted_owner_name(&self.records, ka.record().rtype()) else {
          return; // a type these encoders never write — nothing of ours to suppress
        };
        if !crate::endpoint::names_match_record(owner, ka.record()) {
          return; // a different owner name is a different RRset (§7.1)
        }
        let hint = KasHint {
          rtype: ka.record().rtype(),
          rdata_hash,
          expires_at,
        };
        if let Some(slot) = self.kas_hints.get_mut(self.kas_next_slot) {
          *slot = Some(hint);
          self.kas_next_slot = self.kas_next_slot.saturating_add(1) % KAS_RING_SIZE;
          trace!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            rtype = ?ka.record().rtype(),
            "service: KnownAnswer hint stored (§7.1 KAS)"
          );
        }
      }
      (_, ServiceEvent::HostConflict(hc)) => {
        // §9 defines a conflict over a RESPONSE, and this update is TERMINAL:
        // every driver retires and withdraws the service on it. A peer's
        // tentative probe for a host name is that peer asking whether the name
        // is free, not a claim that it owns it — and honouring it here would let
        // one ordinary probe retire every service sharing that host name, the
        // same denial of service the instance path closes. It is not lost, only
        // deferred: a prober that goes on to win announces, and that
        // announcement is a response which does surface here.
        //
        // KNOWN GAP, wider than this arm and deliberately not closed here: this
        // responder has no host-name ownership protocol at all. `write_probe`
        // asks its ANY question for the INSTANCE name only, while putting the
        // host A/AAAA in the Authority Section — so the host name is proposed
        // but never probed, and no peer's `Question` arm matches it unless that
        // peer happens to share the instance name too.
        //
        // Two consequences follow from the gap, and the origin test below
        // neither causes nor closes them. A peer probing instance B with OUR
        // host H gets no defence from us, because our question-matching never
        // sees a question for H. And two fresh peers proposing the same H never
        // tiebreak their host RRsets, so both can announce it. What the origin
        // test decides is only WHEN the loser finds out. A peer's PROBE does not
        // retire us — that would let any host retire every service sharing a
        // host name — its ANNOUNCEMENT does: a response, which is what §9
        // defines the conflict over, and the same end state by the legitimate
        // route.
        //
        // Closing the gap means probing the host name in its own right and
        // giving host records the ownership handling instance records have:
        // immediate non-terminal defence when established, full A/AAAA RRset
        // comparison when probing, and both under
        // `answer_questions(false)`. That is a protocol this crate does not
        // implement, not a rule it applies to the wrong input.
        if !hc.origin().is_authoritative_response() {
          trace!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            state = ?self.state,
            rtype = ?hc.record().rtype(),
            "service: peer probe for our host name — not a §9 conflict, ignoring"
          );
          return;
        }
        // RFC 6762 §9 only treats DIFFERENT rdata as a conflict. A
        // host A/AAAA whose address is one WE advertise is consistent (our own
        // multicast echo, or another instance correctly sharing the host) — not
        // a conflict. Ignore it; surface HostConflict only for a genuinely
        // different address. The identical-rdata check is the precondition above
        // `match (self.state, event)`, so every arm gets it.

        // A peer is claiming our host name (A/AAAA owner) with a DIFFERENT
        // address. Unlike an instance-name conflict we do NOT auto-rename —
        // renaming only the instance would leave the host conflict unresolved,
        // and multiple services may share one host so renaming all of them would
        // be incorrect. Surface the event to the caller via
        // ServiceUpdate::HostConflict; the caller must intervene (e.g. choose a
        // new host name and re-register).
        warn!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          rtype = ?hc.record().rtype(),
          "service: HostConflict — peer claimed our host name with different rdata"
        );
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        if let Some(s) = self.stat() {
          s.conflicts(1);
        }
        // COUNTED under the HOST name, which is what makes one arriving A/AAAA
        // at a shared host name ONE conflict for the endpoint however many
        // services publish that name — and two contested host names in one
        // datagram two. The instance-role conflicts above key on the instance
        // name for the same reason, and a service whose instance name IS its
        // host name therefore counts SRV and A from one datagram once.
        //
        // Gated on the DATAGRAM's eligibility, exactly as the pre-authoritative
        // instance cell is. Before this name's first probe reached a link, §8.1
        // has us ignore conflicting responses; this one is still SURFACED,
        // because it is terminal and the caller must intervene, but it spaces
        // out no probe attempt because a `Conflicting` service makes none.
        //
        // Reading live `probe_on_wire` here made one datagram's count depend on
        // the order of its records: a conflicting SRV at the instance name runs
        // §9's revert, which shuts §8.1's window, so a conflicting A at the host
        // name behind it went uncounted while the same pair in the other order
        // counted twice. See [`Service::flood_eligibility`].
        if self.flood_eligible(hc.datagram()) {
          flood.accept(now, hc.datagram(), self.records.host());
        }
        self.push_terminal_update(TerminalUpdate::HostConflict);
      }
      _ => {}
    }
  }

  /// Drive timer-based transitions. Returns Ok unless arithmetic overflowed.
  ///
  /// [`HandleTimeoutError::Overflow`] also covers the case where a mandated WAIT
  /// cannot be represented rather than a deadline merely failing to compute:
  /// when RFC 6762 §8.1's flood limit is in force and `now + 5 s` does not exist
  /// on this clock, the restarted probe sequence is parked with no deadline —
  /// see the backoff floor the restart path applies — and this reports that
  /// rather than leaving it indistinguishable from an idle tick. The condition is
  /// re-evaluated on every subsequent call, so the error repeats for as long as
  /// the service stays parked and stops when it can be scheduled again.
  ///
  /// A sequence parked from `Probing` reports the same way and is re-scheduled
  /// the same way, which is what closes the one route to a silent stall: the
  /// wire-boundary floor can drop a queued first probe whose enqueue left no
  /// deadline behind it (see
  /// [`Service::defer_first_probe_under_flood`]), and [`Service::poll_timeout`]
  /// is what keeps the caller coming back to hear about it.
  ///
  /// # Contract
  ///
  /// Must NOT be called while a datagram from [`Self::poll_transmit`] is still
  /// awaiting its [`Self::note_transmit_outcome`]: the confirm installs the
  /// deadline for the phase it lands the service in, so a lifecycle deadline
  /// fired before it would queue a transmit that then ignores that deadline. See
  /// [`Self::poll_transmit`] for the full contract; debug builds assert it, and
  /// the lifecycle queue refuses to accept an entry under a live token in
  /// release.
  // Random jitter modulo uses non-zero constants; deadline arithmetic uses `checked_add_duration`.
  #[allow(clippy::arithmetic_side_effects)]
  pub(crate) fn handle_timeout(
    &mut self,
    now: I,
    flood: &ConflictFlood<I>,
    taken: &NamesInUse<'_>,
  ) -> Result<(), HandleTimeoutError> {
    #[cfg(feature = "tracing")]
    let _span = hick_trace::trace_span!("service", handle = self.handle.raw()).entered();
    self.assert_no_live_commit_token("Service::handle_timeout");
    // Refresh the instant `poll_timeout` reports as "due immediately"; every
    // other clock-sensitive path is handed a `now` of its own and reads that.
    self.last_now = Some(now);

    // Item 5: prune expired KAS hints.
    for slot in self.kas_hints.iter_mut() {
      if let Some(hint) = slot
        && hint.expires_at <= now
      {
        *slot = None;
      }
    }

    // The ONE place a probing service gives up its name, fed by the two RFC 6762
    // rules that can take it — which are different rules, over different inputs,
    // and only one of them is a comparison. Both apply ONLY to Init/Probing;
    // post-establishment (§9) conflicts are handled in `handle_event`
    // (revert-to-probe), never here.
    //
    // §8.1, `probe_defeated`: a conflicting authoritative RESPONSE arrived
    // inside the probing window, so an existing responder already owns this
    // name: "the probing host MUST defer to the existing host, and SHOULD choose
    // new names for some or all of its resource records as appropriate." Not a comparison — it outranks a pending tiebreak, because a
    // host that owns the name outranks one still asking for it.
    //
    // §8.2, `tiebreak_lost`: another host is probing for the same name at the
    // same time, neither owns it, and the lexicographically later proposed
    // record LIST wins. A tie is §8.2.1's "there is, in fact, no conflict" and
    // leaves the probe sequence running.
    //
    // The two rules do DIFFERENT things and each is implemented as written: a
    // §8.2 loser "defers to the winning host by waiting one second, and then
    // begins probing for this record again" — it keeps the name, so a stale echo
    // of our own earlier probe cannot cost us one — while a §8.1 defeat renames,
    // which is exactly what §8.1 prescribes for it.
    // Spends the STORED classification. Deliberately not re-derived from
    // `is_preauthoritative()`: `handle_event` already decided this conflict was
    // pre-authoritative, and re-asking here lets an announcement that slipped
    // out in between answer differently. `poll_transmit` is what makes "in
    // between" empty of claims to this name.
    if self.conflict_classified_unresolved() {
      let defeated_by_owner = core::mem::take(&mut self.probe_defeated);
      let lost_tiebreak = core::mem::take(&mut self.tiebreak_lost);
      // No arrival instant is carried across: the endpoint counted this conflict
      // into its flood history at RECEIPT, inside the same `handle` borrow that
      // classified it, so nothing here has to re-date it. That also ends the
      // undercount the carried instant papered over — a §8.2 loss superseded by
      // a §8.1 defeat before either was spent used to yield ONE ring entry for
      // two received conflicts, because the ring was written per regress rather
      // than per conflict.
      // TWO WAYS TO LOSE, AND THEY DO DIFFERENT THINGS. Neither is re-derived
      // here; both were decided when the conflict was classified.
      //
      // §8.2 — `lost_tiebreak`: another host was probing for this name at the
      // same time and its proposal sorted later. NEITHER host owns the name yet,
      // so the loser does not give it up: "it defers to the winning host by
      // waiting one second, and then begins probing for this record again."
      // Handled below WITHOUT renaming.
      //
      // §8.1 — `defeated_by_owner`: a conflicting authoritative response arrived
      // inside the probing window, so someone already HOLDS the name: "the
      // probing host MUST defer to the existing host, and SHOULD choose new
      // names for some or all of its resource records as appropriate." That is a rename, and it outranks a tiebreak deferral: a host
      // that owns the name outranks one still asking for it.
      if !defeated_by_owner && lost_tiebreak {
        // §8.2's deferral. The name is kept, the §8.1 sequence restarts from the
        // beginning after one second, and `poll_transmit` withholds every claim
        // to the name until then because the classification is still unresolved.
        //
        // This TERMINATES, which is what makes the deferral safe: §8.2 explains
        // that "If the winning simultaneous probe was from a real other host on
        // the network, then after one second it will have completed its probing,
        // and will answer subsequent probes." That answer is a RESPONSE, which
        // is `defeated_by_owner` above, which renames. Telling the two apart is
        // what `ConflictOrigin` is for: an unconditional defer would otherwise
        // loop against a real owner forever.
        //
        // A HISTORY-LABELLED defeat reaches this same branch, and its
        // termination argument is a DIFFERENT one, because the incumbent's next
        // defence carries the same rdata and so carries the same label: the
        // label is what lapses, not the traffic. It lapses on a deadline fixed
        // when the record was relinquished — `EndpointConfig::
        // relinquished_retention` past the last resident copy of that set — so
        // the loop is bounded by the window rather than by the peer, and the
        // first unlabelled defence after it renames. Within the window nothing
        // is claimed: the classification stays unresolved between rounds, and
        // `poll_transmit` withholds every claim to the name while it is. So the
        // cost of a wrong guess here is latency, bounded and self-clearing,
        // where the cost of the drop it replaces was the name itself.
        //
        // And if the "winner" was only a stale echo of our own earlier probe,
        // the retry goes unanswered and we keep the name. That is the whole
        // reason §8.2 waits instead of renaming, and renaming here caused
        // needless goodbye and cache churn on transient traffic.
        warn!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          "service: lost the §8.2 tiebreak — deferring one second and re-probing the SAME name"
        );
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        if let Some(s) = self.stat() {
          s.conflicts(1);
        }
        // The SAME regress the §9 revert runs, differing only in WHEN the fresh
        // sequence may begin: §8.2's loser "defers to the winning host by
        // waiting one second". The NAME is kept — that is the whole point of the
        // deferral — so `renamed_from` is `None` and a parked datagram's records
        // still latch into `goodbye` under it.
        return self.restart_probe_cycle(
          now,
          now.checked_add_duration(schedule::rfc::TIEBREAK_DEFER_WAIT),
          None,
          flood,
        );
      }
      if defeated_by_owner {
        // SEED THE COUNTER PAST THE SUFFIX THE NAME ALREADY CARRIES. Without
        // this an instance already named `base-1` regenerates `base-1` on its
        // first defeat — the generator strips the suffix and the counter starts
        // at zero — and `NamesInUse` cannot catch it, because a route never
        // holds its own instance name against itself. See
        // [`existing_rename_suffix`].
        self.rename_attempt = self
          .rename_attempt
          .max(existing_rename_suffix(self.records.instance().as_str()));
        // if the OLD name had been announced, peers have its
        // PTR/SRV/TXT cached — withdraw them with a TTL=0 goodbye BEFORE
        // switching names, or they linger as a ghost/duplicate until TTL.
        // Snapshot the old records now (records are about to be mutated /
        // instance ownership about to be reset). Probe-time names that were
        // never announced have nothing cached, so no goodbye.
        warn!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          rename_attempt = self.rename_attempt.saturating_add(1),
          defeated_by_owner,
          "service: probe lost — renaming (§8.1 deferral to an existing owner, or §8.2 tiebreak)"
        );
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        if let Some(s) = self.stat() {
          s.conflicts(1);
          s.renames(1);
        }
        // `|| nsec` covers a §7.1-filtered response that emitted only host
        // addresses alongside the instance NSEC: the old name still has a
        // negative entry in peer caches, so the rename handoff carries it to
        // `Endpoint::enqueue_rename_withdrawal` both for echo screening and for
        // TTL=0 NSEC withdrawal (#146).
        if self.goodbye.any_instance() || any_family(self.goodbye.all.nsec) {
          // capture WHICH instance records the old name actually put on
          // the wire (§7.1 KAS may have emitted only a subset), so the rename
          // goodbye withdraws exactly those — not all of PTR/SRV/TXT, which
          // could flush a peer's matching same-name record we never sent. Host
          // A/AAAA are not withdrawn by a rename (the host name is unchanged).
          // Captured BEFORE `set_instance(new_name)` below, so `self.records`
          // still names the OLD instance. The Service no longer drains this —
          // it is handed off (`take_rename_goodbye_handoff`) to the endpoint as
          // an independent detached withdrawal item.
          // Per family, because the old name's exposure is: an announcement
          // only IPv4 accepted put nothing under that name in an IPv6 peer's
          // cache, so IPv6 owes it no goodbye and cannot hold an echo of it.
          // The instance-only projection of one exposure pair — applied to BOTH
          // halves, because the screen's half narrows by destination class and
          // by nothing else. The old name's records reached one legacy
          // resolver's cache whether or not they reached the group, so `owned`
          // still owes them a §10.1 retraction; only `multicast` decides whether
          // an echo of them can exist.
          let instance_only = |e: &respond::EmittedRecords| {
            respond::EmittedRecords::with_emitted_subtypes(
              e.ptr(),
              e.srv(),
              e.txt(),
              std::vec::Vec::new(),
              std::vec::Vec::new(),
              e.emitted_subtypes().clone(),
              e.nsec(),
            )
          };
          let owned = self.goodbye.per_family().map(|e| instance_only(&e));
          let multicast = self
            .goodbye
            .per_family_multicast()
            .map(|e| instance_only(&e));
          self.rename_goodbye_handoff = Some(RenameGoodbyeHandoff {
            records: self.records.clone(),
            owned,
            multicast,
          });
        }
        // PICK A NAME THIS ENDPOINT DOES NOT ALREADY HOLD. `taken` is the route
        // table's own answer, read in the same call, so the name this rename
        // settles on is one the route table will accept — there is no second
        // party to refuse it and no collision arm to write.
        //
        // Bounded single-pass ring over eligible suffixes per unresolved rename
        // streak:
        // - On the first rename of a streak, record `wrap_end`: `0` when `seed`
        //   is 0; `seed - 1` when the current name already equals canonical
        //   `-seed` (so `-seed` is not retried); or `seed` inclusive when the
        //   current name has a zero-padded suffix (e.g. `-01`, `-05`) whose
        //   canonical `-seed` is a distinct owner.
        // - Phase 1 walks upward from `seed + 1` via `checked_add(1)` up to
        //   `u32::MAX` (before wrapping) or `wrap_end` (after wrapping),
        //   stopping on overflow or when a wider suffix exceeds the 63-byte
        //   label limit.
        // - Phase 2 runs at most ONCE per unresolved streak (`!rename_wrapped`)
        //   over `1..=wrap_end` (capped at `taken.len() + 2` steps), so remote
        //   peer defeats across a tight label budget visit every fitting suffix
        //   at most once and surface terminal `Conflict` instead of cycling.
        let chosen = {
          let seed = self.rename_attempt;
          let wrap_end = *self.rename_streak_wrap_end.get_or_insert_with(|| {
            if seed == 0 {
              0
            } else {
              let canonical_seed = rename_with_suffix(self.records.instance().as_str(), seed);
              if crate::Name::try_from_str(&canonical_seed)
                .is_ok_and(|n| n.same_owner(self.records.instance()))
              {
                seed.saturating_sub(1)
              } else {
                seed
              }
            }
          });
          let phase1_cap = if self.rename_wrapped {
            wrap_end
          } else {
            u32::MAX
          };
          let mut found = None;
          let mut next_attempt = seed;
          for _ in 0..=taken.len() {
            let Some(attempt) = next_attempt.checked_add(1) else {
              break;
            };
            if attempt > phase1_cap {
              break;
            }
            next_attempt = attempt;
            let candidate = rename_with_suffix(self.records.instance().as_str(), attempt);
            match crate::Name::try_from_str(&candidate) {
              Ok(name) if name.same_owner(self.records.instance()) => continue,
              Ok(name) if taken.holds(&name) => continue,
              Ok(name) => {
                self.rename_attempt = attempt;
                found = Some(name);
                break;
              }
              // The suffixed name is not a valid DNS name (too long, most
              // likely). A longer suffix cannot help; fall back once to
              // `1..=wrap_end` if this streak has not wrapped yet.
              Err(_) => break,
            }
          }
          if found.is_none() && !self.rename_wrapped && wrap_end >= 1 {
            self.rename_wrapped = true;
            let fallback_limit = taken.len().saturating_add(2);
            for attempt in (1..=wrap_end).take(fallback_limit) {
              let candidate = rename_with_suffix(self.records.instance().as_str(), attempt);
              match crate::Name::try_from_str(&candidate) {
                Ok(name) if name.same_owner(self.records.instance()) => continue,
                Ok(name) if taken.holds(&name) => continue,
                Ok(name) => {
                  self.rename_attempt = attempt;
                  found = Some(name);
                  break;
                }
                Err(_) => break,
              }
            }
          }
          found
        };
        // Capture the OLD name BEFORE `set_instance` overwrites it — a live
        // commit token's records are cached under this name and nowhere else, and
        // by confirm time nothing here still says so.
        let renamed_from = self.records.clone();
        // Carried out of the match rather than propagated with `?`: the rename's
        // remaining work — the new name, the `Renamed` update, the per-name reset
        // — is owed whether or not the restarted sequence could be scheduled.
        let mut outcome: Result<(), HandleTimeoutError> = Ok(());
        match chosen {
          Some(new_name) => {
            // The SAME regress as §9 and §8.2 — this is the third caller, and
            // the only one that changes the name. `renamed_from` carries the OLD
            // records so a parked datagram's confirm latches ownership under the
            // name it actually advertised; `set_instance` runs INSIDE the regress
            // window, between the stale-token capture the regress does first and
            // the per-name reset below.
            let deadline = probe_deadline(now, 0, &mut self.rng);
            outcome = self.restart_probe_cycle(now, deadline, Some(renamed_from), flood);
            self.records.set_instance(new_name.clone());
            self.push_non_terminal_update(ServiceUpdate::Renamed(
              crate::event::ServiceRenamed::new(new_name),
            ));
            // The NEW name has announced nothing, and the old name's
            // per-advertised-NAME state must not leak into it — otherwise a later
            // unregister/local-collision could goodbye a never-announced name,
            // and queued legacy replies / KAS hints would advertise/suppress
            // under the wrong (un-probed) name. This is what a rename does and
            // the two SAME-name regressions must NOT: `fully_announced` is about
            // a NAME, and their name did not change.
            self.reset_advertised_name_state();
          }
          None => {
            // rename failed (the suffixed name isn't a valid DNS
            // name) — give up. Mirror the success-branch cleanup so no stale
            // transmit / response-cycle work can still be drained by
            // poll_transmit after we've declared Conflicting.
            //
            // The name is NOT mutated on this branch, but `goodbye.reset_instance`
            // below moves its ownership into the handoff installed above, so a
            // parked datagram's records must go to the same place: treating this
            // as a rename-away is what keeps a late confirm from re-latching
            // ownership the handoff now holds (a double withdrawal) and from
            // opening the reclaim-cancel gate on a terminal service.
            self.stale_live_commit_token(Some(renamed_from));
            self.state = ServiceState::Conflicting;
            self.push_terminal_update(TerminalUpdate::Conflict);
            self.lifecycle_deadline = None;
            self.pending_transmits = [None, None];
            self.response_deadline = None;
            self.goodbye.reset_instance();
            self.mcast_freshness.reset_instance();
            self.mcast_spacing.reset_instance();
            self.rescue_mcast_spacing.reset_instance();
            self.fully_announced = false;
            self.partial_announce_streak = 0;
            self.clear_response_cycle_state();
          }
        }
        return outcome;
      }
      // We win: continue probing as if no conflict happened.
    }

    // Drain BOTH deadlines if both are due at `now`. The old
    // code returned early after firing response_deadline, silently skipping
    // lifecycle_deadline if it was also due. Now we check both independently,
    // push each kind into the two-slot queue via push_pending, and drain them
    // in poll_transmit one-by-one.  Both transmits are preserved — the old
    // single-slot design would drop the lifecycle transmit when both fired.

    // Step 1: check response deadline.
    let response_fired = if let Some(rd) = self.response_deadline {
      if now >= rd {
        self.response_deadline = None;
        true
      } else {
        false
      }
    } else {
      false
    };

    // Step 2: check lifecycle deadline (Init-synthesis + normal fire path).
    // A PARKED startup sequence — nothing armed, nothing queued, nothing in
    // flight — is re-scheduled here, and this is the only place that can be.
    //
    // `Probing(n)` and not only `Init`. The `Init` case is the older one (a
    // rename before the first `handle_timeout`, or a construction whose floor was
    // unrepresentable), but a probe sequence can be left with nothing armed from
    // `Probing` too: the enqueue arm below queues the probe FIRST and only then
    // assigns `probe_deadline(..)`, which is itself `None` at the end of a
    // bounded clock — and the wire-boundary floor then drops that queued probe.
    // With the recovery reading `Init` alone, such a service kept its state, lost
    // its only pending work, and was never called again.
    //
    // Through the SAME floor the regress used. This is the one path that can
    // fabricate a start time for a sequence that has none, so it is also the
    // one path that could hand a latched flood a fresh 0-250 ms delay and undo
    // the wait §8.1 mandates. With the floor applied it re-evaluates instead:
    // `None` again while the clock still cannot express the mandated wait, and a
    // properly floored deadline once it can.
    if self.startup_parked() {
      let base = probe_deadline(now, 0, &mut self.rng);
      self.lifecycle_deadline = self.apply_backoff_floor(now, base, flood);
      // lifecycle didn't "fire" a transmit here — just scheduled; fall through.
    }

    // RFC 6762 §8.1's flood floor, re-read AT THE COMMIT POINT.
    //
    // The regress that started this sequence already floored its deadline, but
    // the limit can latch AFTER that: the fifteenth conflict of a burst can
    // arrive in the 0-250 ms between a service being scheduled and its probe
    // going out — including on a service registered a moment ago, whose first
    // probe "each successive additional probe attempt" also covers. So the
    // verdict is read again here, where a probe would actually be enqueued,
    // rather than only where one was scheduled.
    //
    // That is what makes the rule ORDER-INDEPENDENT. The fifteenth conflict is
    // folded inside `Endpoint::handle`, synchronously, before the iterator
    // yields anything — so a service due at that same instant reads the true
    // verdict whether the driver ticks timers first or routes the datagram
    // first, and neither order can put a probe on the wire inside the five
    // seconds §8.1 mandates.
    //
    // Only while `!probe_on_wire`: once this generation's first probe has
    // reached a link the sequence is committed, and §8.1's floor is a floor on
    // STARTING a probe sequence, not a stall between its second and third
    // packets.
    let mut parked = false;
    if !self.probe_on_wire
      && matches!(
        self.state,
        ServiceState::Init | ServiceState::Probing(_)
      )
      && self.lifecycle_deadline.is_some_and(|due| now >= due)
      && flood.in_force(now)
    {
      match self.backoff_floor(now, flood) {
        // Re-armed to the ABSOLUTE floor and NOTHING is enqueued. Absolute, so
        // this costs one re-arm per arm rather than sliding the probe forward
        // every tick the limit stays in force.
        Some(floor) if floor > now => self.lifecycle_deadline = Some(floor),
        // The wait has been served — fall through and probe.
        Some(_) => {}
        // Fail closed, exactly as the regress does: every instant this clock can
        // express is sooner than the wait §8.1 mandates, so there is no deadline
        // that may be armed and no probe that may go out.
        None => {
          self.lifecycle_deadline = None;
          parked = true;
        }
      }
    }

    let lifecycle_fired = if let Some(due) = self.lifecycle_deadline {
      if now >= due {
        // Advance lifecycle state and push a transmit kind into the queue via
        // push_pending.  The state advance MUST happen regardless of whether
        // the response deadline also fired at the same tick.
        match self.state {
          ServiceState::Init => {
            // Enter Probing phase; schedule the first probe delay.
            // No transmit yet — the probe fires when the delay elapses.
            self.state = ServiceState::Probing(0);
            self.lifecycle_deadline = probe_deadline(now, 0, &mut self.rng);
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: Init → Probing(0)"
            );
            // Init→Probing(0) schedules the NEXT deadline; no transmit this tick.
            false // no lifecycle transmit this tick
          }
          // §8.1's settling window has closed with no conflict: "If, by 250 ms
          // after the third probe, no conflicting Multicast DNS responses have
          // been received, the host may move to the next step, announcing." The
          // deadline that fired already carries whatever §8.3 spacing the third
          // probe's confirm chose, so the announcement goes out on this tick
          // rather than waiting again.
          //
          // Placed ABOVE the general `Probing(n)` arm: `Probing(3)` is a
          // settling state, not a fourth probe, and §8.1 permits exactly three.
          ServiceState::Probing(n) if n >= 3 => {
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: §8.1 settling window closed — Probing(3) → Announcing(0)"
            );
            self.state = ServiceState::Announcing(0);
            // A free step that emits nothing, exactly like `Init → Probing(0)`:
            // the wait this state exists to impose has just been served, and any
            // §8.3 ladder spacing the third probe's confirm chose was served with
            // it, so the announcement is due now and the `Announcing` arm below
            // queues it on the next tick.
            self.lifecycle_deadline = announce_deadline(now, 0);
            false
          }
          ServiceState::Probing(n) => {
            // a probe deadline fired — ENQUEUE the probe and re-arm a
            // fallback retry deadline, but do NOT advance the probe sequence
            // here. The §8.1 progression (next probe, or entering the §8.1
            // settling window after the third) happens in `note_transmit_outcome`
            // ONLY once the driver confirms the probe actually reached the link —
            // mirroring the Announcing arm below. An unconfirmed probe is retried
            // at the probe interval instead of the service silently marching
            // toward Announcing with nothing on the wire (RFC 6762 §8.1: a name
            // must be probed before it is claimed).
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              probe_n = n,
              "service: Probing — enqueueing probe"
            );
            self.push_lifecycle_pending(PendingTransmitKind::Probe);
            self.lifecycle_deadline = probe_deadline(now, n, &mut self.rng);
            true
          }
          ServiceState::Announcing(_n) => {
            // an announce deadline fired — schedule the announcement
            // transmit but do NOT advance the phase here. The phase progression
            // and the Established update happen on CONFIRMED delivery
            // (`note_transmit_outcome`); peers learn of us only once a send
            // actually reaches the link. Re-arm at the announce interval so an
            // unconfirmed (all-socket-failed) send is retried rather than the
            // service silently progressing to Established with nothing on the
            // wire. A confirmed send overwrites this deadline.
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              announce_n = _n,
              "service: Announcing — enqueueing announcement"
            );
            self.push_lifecycle_pending(PendingTransmitKind::Announcement);
            self.lifecycle_deadline = announce_deadline(now, 1);
            true
          }
          ServiceState::Established => {
            // The lifecycle deadline that fired is the periodic re-announce.
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: Established — enqueueing periodic re-announce"
            );
            self.push_lifecycle_pending(PendingTransmitKind::Announcement);
            self.lifecycle_deadline = re_announce_deadline(now, self.records.ttl_secs());
            true
          }
          ServiceState::Conflicting => {
            // No automatic progression — caller must intervene.
            false
          }
        }
      } else {
        false
      }
    } else {
      false
    };

    // Step 3: push a Response transmit if the response deadline fired.
    // The lifecycle arm already pushed its transmit (Probe/Announcement) above
    // via push_pending.  When both fire at the same tick, BOTH entries land in
    // the two-slot queue and poll_transmit drains them one-by-one.  This
    // preserves both transmits — the old single-slot design would silently drop
    // the lifecycle transmit by overwriting it with Response (fix).
    if response_fired {
      self.push_pending(PendingTransmitKind::Response);
    }
    let _ = lifecycle_fired; // used for clarity

    // ONE rule, stated once at the one exit the early returns do not take: a
    // service left with nothing armed because a wait the protocol mandates is
    // unrepresentable on this clock is parked, not idle — and a caller that
    // cannot tell the two apart will wait forever for a service that will never
    // move. The conflict block's own returns carry the same verdict up from
    // `restart_probe_cycle`.
    //
    // `parked` covers the commit-point floor above, which can leave a queued
    // RESPONSE behind it — work the driver will still draw, so
    // [`Self::startup_parked`] does not call that service parked even though its
    // probe sequence is. The predicate covers the re-schedule and every other way
    // this method can exit with a startup sequence that owes a probe and has
    // nothing to draw it from, including the wire boundary's drop of a queued
    // first probe on an earlier pass.
    if parked || self.startup_parked() {
      return Err(HandleTimeoutError::Overflow);
    }
    Ok(())
  }

  /// Produce the next outgoing datagram, if any. Writes into `buf`.
  ///
  /// Returns `Ok(None)` when the transmit queue is empty.  The caller should
  /// loop on this method until it returns `Ok(None)` to drain all pending
  /// transmits (at most 2 can be queued when both a response deadline and a
  /// lifecycle deadline fired at the same `now`).
  ///
  /// # The confirm-before-anything contract
  ///
  /// > Once this method returns a datagram, NO other state-mutating entry point
  /// > for this service — [`Self::handle_event`], [`Self::handle_timeout`],
  /// > [`Self::withdrawal_snapshot`] or any other teardown step — may be invoked
  /// > until that datagram's [`Self::note_transmit_outcome`]. `poll_transmit`
  /// > itself is excepted: it refuses (`Ok(None)`) while a datagram is
  /// > outstanding, which is what makes one confirm resolve exactly one datagram.
  ///
  /// A driver therefore does `poll_transmit` → send → `note_transmit_outcome` as
  /// one indivisible step. A send the transport cannot accept right now is
  /// **dropped and confirmed** — every family missed — not parked:
  /// every re-armed datagram is re-encoded from live state on the next poll, so
  /// dropping one costs nothing but the re-encode.
  ///
  /// The reason parking looks attractive is a fidelity that does not exist.
  /// "Delivered" at this layer already means only *the kernel accepted the
  /// datagram synchronously* — a successful `sendto` says nothing about whether
  /// anything reached the wire, let alone a peer, and UDP offers no way to learn
  /// otherwise. Deferring the confirm to report a truer answer therefore buys
  /// nothing, while everything the interim breaks is real: `poll_transmit` stamps
  /// a commit token before returning, and that token is the ONLY record of what
  /// the encoded bytes mean. An entry point that runs while it is live regresses
  /// or re-encodes the very state the pending confirm is about to apply — a §9
  /// conflict processed between the poll and the confirm voids the datagram's
  /// whole generation, and a teardown between them takes a
  /// [`Self::withdrawal_snapshot`] that cannot know about records the unconfirmed
  /// datagram is putting in peer caches, so the goodbye never withdraws them and
  /// their TTL only starts counting once that late datagram lands.
  ///
  /// The core cannot type-check the ordering, so it is enforced by cheap
  /// backstops rather than assumed: a `debug_assert!` at each entry point fails a
  /// non-compliant driver loudly in its own test suite, and in release the single
  /// slot above, the lifecycle queue's own token check, and the `Stale` token
  /// rewrite keep the damage defined. All are unreachable for a compliant driver.
  ///
  /// Precedent for call-ordering contracts on this type: the drain-to-`Ok(None)`
  /// rule above, and the rename-handoff drain contract on
  /// [`Self::note_transmit_outcome`].
  pub(crate) fn poll_transmit(
    &mut self,
    now: I,
    buf: &mut [u8],
  ) -> Result<Option<Transmit>, TransmitError> {
    #[cfg(feature = "tracing")]
    let _span = hick_trace::trace_span!("service", handle = self.handle.raw()).entered();
    // the commit token is a SINGLE slot. If a previously produced
    // datagram has not yet been confirmed via `note_transmit_outcome`, do NOT
    // hand out (and silently overwrite the token of) another one — that would
    // lose the first send's pending confirmation and mis-apply the next result
    // to the wrong datagram. Returning `Ok(None)` makes the documented
    // "poll until Ok(None)" drain contract enforce poll→confirm→poll ordering
    // for EVERY Sans-I/O caller, not just the tokio driver (which already
    // confirms after each send). The token is cleared by `note_transmit_outcome`
    // (`.take()`), so the next poll after a confirm proceeds normally; a probe/
    // announce/response branch below re-stamps it, while the early-return
    // datagram (legacy unicast) only stamps where it owns lifecycle/ownership
    // state.
    if self.awaiting_confirm.is_some() {
      return Ok(None);
    }
    // §9: emit a pending service-type enumeration reply (a single shared
    // meta-PTR). It stamps a `MetaResponse` commit token — every datagram this
    // method returns stamps exactly one token, which is what makes one outcome
    // per datagram well defined — but that token gates no lifecycle or goodbye
    // state: the meta-PTR is shared, advertises no instance records, and is never
    // withdrawn, so its confirm only counts `responses_tx`. An un-encodable reply
    // (near-MTU) is dropped, not surfaced as an error, so a remote meta-query
    // can't poison the service.
    if self.meta_response_deadline.is_some_and(|due| now >= due) {
      // Consume the meta cycle up-front: clear the deadline, the questioner set,
      // and the suppression flag regardless of outcome.
      self.meta_response_deadline = None;
      // (§9 + §7.1): suppress our redundant meta reply if a meta
      // questioner already holds our service-type PTR (sent it as a
      // known-answer). Only when EXACTLY ONE meta questioner coalesced
      // this window — mirrors the guard for the normal response path. With several
      // coalesced meta queriers a single source that already has our type must
      // NOT suppress the multicast reply the others still need.
      // Expiry is judged against THIS call's `now`, never a cached one, and
      // never on the flag alone — see the field. A known answer that has lapsed
      // by the time the jittered reply is polled suppresses nothing.
      let suppressed = self.meta_known_answered.is_some_and(|until| now < until)
        && self.meta_questioner_srcs.len() == 1;
      self.meta_questioner_srcs.clear();
      self.meta_known_answered = None;
      if !suppressed
        && let Ok(meta) = crate::Name::try_from_str(crate::endpoint::DNS_SD_META_QUERY_NAME)
        && let Ok(n) = respond::write_meta_response(&self.records, &meta, buf)
      {
        // Stamp the MetaResponse token so note_transmit_outcome can count
        // responses_tx on a confirmed delivery.  No goodbye ownership is
        // latched (the meta-PTR is shared and never withdrawn).
        self.awaiting_confirm = Some(AwaitingConfirm::MetaResponse);
        return Ok(Some(Transmit::new(
          respond::multicast_dst(),
          None,
          n,
          self.stamped_obligation(),
          self.stamped_min_family_gap(),
        )));
      }
      // Suppressed, or name build (impossible) / encode failed — drop the reply
      // (state already cleared above), do not poison; fall through to the queue.
    }
    // drain legacy unicast responses (RFC 6762 §6.7) first — one
    // query-shaped, ID-echoing, TTL-capped datagram per legacy querier, sent
    // to its source.
    // A §6.7 legacy reply puts the FULL positive-TTL record set on the wire, so
    // it is as much a claim to this name as an announcement. Withheld on the
    // same terms while a conflict is under adjudication; the queue is untouched
    // and drains once the classification is spent.
    if let Some(legacy) = self
      .pending_legacy
      .first()
      .filter(|_| !self.conflict_classified_unresolved())
    {
      // a §9 meta reply emits only the shared meta-PTR (no instance
      // records, no goodbye ownership); a normal reply emits the full record set
      // and reports the EmittedRecords to latch on a confirmed delivery.
      let encoded = if legacy.is_meta {
        respond::write_legacy_meta_response(
          &self.records,
          legacy.query_id,
          &legacy.name,
          legacy.qtype,
          legacy.qclass,
          buf,
        )
        .map(|n| (n, None::<respond::EmittedRecords>))
      } else {
        respond::write_legacy_response(
          &self.records,
          legacy.query_id,
          &legacy.name,
          legacy.qtype,
          legacy.qclass,
          buf,
        )
        .map(|(n, emitted)| (n, Some(emitted)))
      };
      match encoded {
        Ok((n, emitted)) => {
          let resp = self.pending_legacy.remove(0);
          // a §6.7 legacy reply puts positive-TTL records on
          // the wire — the FULL record set, since legacy replies are not
          // KAS-filtered. Stamp the Response commit token with exactly what the
          // encoder reported it emitted; a confirmed delivery then latches
          // goodbye ownership for those records via `note_transmit_outcome`. A
          // meta reply (`emitted` is None) uses MetaResponse — shared PTR, no
          // goodbye ownership — but still counts responses_tx on delivery.
          // Legacy replies are not KAS-filtered, so the partial-suppression
          // count is always 0.
          self.mcast_sub_kind = MulticastSubKind::Ordinary;
          self.awaiting_confirm = match emitted {
            // §6.7 LEGACY UNICAST: one resolver's ephemeral port, never the
            // group — so these bytes can produce no multicast echo, and the
            // relinquished-history screen must not answer for them.
            Some(e) => Some(AwaitingConfirm::Response(e, 0, SendClass::Unicast)),
            None => Some(AwaitingConfirm::MetaResponse),
          };
          return Ok(Some(Transmit::new(
            resp.dst,
            None,
            n,
            self.stamped_obligation(),
            self.stamped_min_family_gap(),
          )));
        }
        // a legacy reply echoes the question, so it can exceed the
        // buffer for a near-MTU service whose normal announcement still fits.
        // DROP the un-encodable entry rather than (a) leaving it stuck at the
        // head blocking all transmits, or (b) surfacing BufferTooSmall — which
        // the driver counts as a SERVICE encode failure and would use to
        // unregister an otherwise-healthy service. A remote query
        // must not be able to poison the service. The legacy querier simply
        // gets no reply (it retries / falls back); the service is untouched.
        Err(_) => {
          let _ = self.pending_legacy.remove(0);
          // Fall through to the normal (announce/probe/response) queue.
        }
      }
    }
    // RFC 6762 §5.4 / §8.1 immediate directed unicast replies to QU uniqueness
    // probes: sent with full authoritative TTLs and cache-flush semantics,
    // never delayed by multicast spacing floors, withheld while a conflict is
    // unresolved. On a tight buffer where only a subset of challenged RRsets
    // fit, retain the remaining unencoded RRsets for an immediate bounded
    // follow-up; drop entries only once complete or unable to make progress.
    while !self.conflict_classified_unresolved()
      && let Some((dst, mut need)) = self.pending_qu_probe_defenses.first().copied()
    {
      if let Ok((n, emitted)) = respond::write_rescue(
        &self.records,
        buf,
        false,
        need.srv,
        need.txt,
        &[],
        need.a,
        need.aaaa,
        need.nsec,
      ) && !emitted.is_empty()
      {
        let shrank = need.subtract_emitted(&self.records, &emitted);
        if !shrank || need.is_empty() {
          let _ = self.pending_qu_probe_defenses.remove(0);
        } else if let Some((_, slot)) = self.pending_qu_probe_defenses.first_mut() {
          *slot = need;
        }
        self.mcast_sub_kind = MulticastSubKind::Ordinary;
        self.awaiting_confirm = Some(AwaitingConfirm::Response(emitted, 0, SendClass::Unicast));
        return Ok(Some(Transmit::new(
          dst,
          None,
          n,
          TransmitObligation::OneShot,
          Duration::ZERO,
        )));
      }
      let _ = self.pending_qu_probe_defenses.remove(0);
    }
    // RFC 6762 §8.1 / §6 prompt probe defense: drained BEFORE ordinary queued
    // transmits and rescues so an active uniqueness defense for a challenged
    // owner is never held behind unrelated recently multicast records.
    if !self.conflict_classified_unresolved()
      && let Some(defense) = self.pending_probe_defense
      && now >= defense.due
    {
      if defense.is_empty() {
        self.pending_probe_defense = None;
      } else {
        let [p4, p6] = defense.per_family;
        let [fail_v4, fail_v6] = defense.failed_at;
        let (ready_v4, floor_v4) = if !p4.is_empty() && fail_v4 != Some(now) {
          self.mcast_spacing.filter_probe_defense_for_family(
            &self.records,
            p4,
            crate::transmit::Family::V4,
            self.sibling_host_a_spaced,
            self.sibling_host_aaaa_spaced,
            now,
          )
        } else {
          (withdraw::ProbeDefenseRecords::default(), None)
        };
        let (ready_v6, floor_v6) = if !p6.is_empty() && fail_v6 != Some(now) {
          self.mcast_spacing.filter_probe_defense_for_family(
            &self.records,
            p6,
            crate::transmit::Family::V6,
            self.sibling_host_a_spaced,
            self.sibling_host_aaaa_spaced,
            now,
          )
        } else {
          (withdraw::ProbeDefenseRecords::default(), None)
        };
        let chosen = match (!ready_v4.is_empty(), !ready_v6.is_empty()) {
          (true, true) => {
            if ready_v4 == ready_v6 {
              Some((ready_v4, [true, true]))
            } else if defense.prefer_v6 {
              Some((ready_v6, [ready_v6.is_subset_of(ready_v4), true]))
            } else {
              Some((ready_v4, [true, ready_v4.is_subset_of(ready_v6)]))
            }
          }
          (true, false) => Some((ready_v4, [true, false])),
          (false, true) => Some((ready_v6, [false, true])),
          (false, false) => None,
        };
        if let Some((selected, target_families)) = chosen {
          let (n, emitted) = respond::write_rescue(
            &self.records,
            buf,
            false,
            selected.srv,
            selected.txt,
            &[],
            selected.a,
            selected.aaaa,
            selected.nsec,
          )
          .map_err(|_| {
            TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
              buf.len(),
              buf.len(),
            ))
          })?;
          if emitted.is_empty() {
            self.pending_probe_defense = None;
          } else {
            self.mcast_sub_kind = MulticastSubKind::ProbeDefense {
              attempted: target_families,
            };
            self.awaiting_confirm = Some(AwaitingConfirm::Response(
              emitted,
              0,
              SendClass::Multicast,
            ));
            return Ok(Some(
              Transmit::new(
                respond::multicast_dst(),
                None,
                n,
                TransmitObligation::OneShot,
                Duration::ZERO,
              )
              .with_target_families(target_families),
            ));
          }
        } else {
          let earliest = match (floor_v4, floor_v6) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
          };
          match earliest.filter(|&f| f <= defense.until) {
            Some(next_due) => {
              if let Some(ref mut d) = self.pending_probe_defense {
                d.due = next_due;
              }
            }
            None => self.pending_probe_defense = None,
          }
        }
      }
    }
    // Drain ordinary queued transmits (Probe / Announcement / Response) BEFORE
    // any due goodbye rescue so an already-due Announcement or Response
    // satisfies overlapping rescue obligations in one packet instead of
    // emitting both at the same instant. Records omitted by §7.1 suppression
    // or failed delivery stay in `pending_rescue` for a disjoint follow-up.
    // Loop at most over the 2-slot queue so a fully-suppressed or
    // §6-deferred Response falls through cleanly to any remaining slot or a
    // due `pending_rescue`.
    while let Some(kind) = self.peek_pending() {
      // A classified, unresolved conflict withholds EVERY queued datagram of
      // the generation under adjudication — probe included. The queue is left
      // intact — this is a pause, not a drop — and `poll_timeout` reports the
      // service due immediately so the next `handle_timeout` spends the
      // classification and either renames or defers.
      //
      // # Why the probe is no longer excepted
      //
      // "A probe is a question and asserts nothing" is true, and it is not the
      // rule. §8.2 does not tell the loser to stop ASSERTING; it tells it to
      // STOP: "it defers to the winning host by waiting one second, and then
      // begins probing for this record again". A probe queued by
      // `handle_timeout` before the winning proposal arrived is a probe of the
      // generation that just lost, and this method is the only thing standing
      // between it and the wire — `handle_timeout` clears `pending_transmits`,
      // but a permitted call order (queue `Probe`, `handle_event` a winning
      // `ProbeProposal`, `poll_transmit`) reaches the wire first. The loser
      // then keeps probing through the very second it owes, and against a real
      // winner that is a race it may win.
      //
      // Stated as one rule over the whole queue rather than a list of kinds,
      // because the list is what went stale: withholding `Announcement` and
      // `Response` was correct for §8.1's pending rename and simply had no
      // entry for the deferral §8.2 gained. Enumerating what may pass invites
      // the same omission; nothing of a superseded generation may pass.
      //
      // The two things this does NOT gate are unaffected by construction: a
      // §6.7 legacy reply is withheld by its own filter above (it is drained
      // before the queue is even peeked), and the §9 meta-PTR is a SHARED
      // record that asserts nothing about this instance.
      if self.conflict_classified_unresolved() {
        trace!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          state = ?self.state,
          kind = ?kind,
          "service: withholding a datagram of a generation under §8 adjudication"
        );
        return Ok(None);
      }
      // which owner groups a Response actually emitted (after KAS).
      let mut resp_emitted = respond::EmittedRecords::default();
      // Whether an Announcement's best-effort §6.1 instance NSEC survived into
      // the encoded message — read by the `AwaitingConfirm::Announcement` arm
      // below, which is where an announcement's emitted set is built.
      let mut announce_nsec = false;
      // Per-response KAS suppression count (derived from records actually
      // omitted by `write_announce_filtered`, then bumped into stats).
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      let mut kas_suppressed = 0u64;
      let n = match kind {
        PendingTransmitKind::Probe => {
          let n = respond::write_probe(&self.records, buf).map_err(|_| {
            warn!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: poll_transmit probe BufferTooSmall"
            );
            TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
              buf.len(),
              buf.len(),
            ))
          })?;
          debug!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            bytes = n,
            "service: poll_transmit emitting probe"
          );
          // probes_tx is bumped in note_transmit_outcome on confirmed delivery.
          n
        }
        PendingTransmitKind::Announcement => {
          // Unsolicited announcements (Announcing(_) phase and periodic
          // re-announce from Established) are sent without KAS filtering. RFC
          // 6762 §7.1 known-answer suppression only applies to question
          // responses.
          let (n, nsec) = respond::write_announce(&self.records, buf).map_err(|_| {
            warn!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: poll_transmit announcement BufferTooSmall"
            );
            TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
              buf.len(),
              buf.len(),
            ))
          })?;
          // The §6.1 NSEC is best-effort — `write_announce` rolls it back
          // rather than fail when the buffer is full — so exposure is latched
          // from what the encoder REPORTS, never from the fact that it was
          // asked for.
          announce_nsec = nsec;
          debug!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            bytes = n,
            "service: poll_transmit emitting announcement"
          );
          // announcements_tx is bumped in note_transmit_outcome on confirmed
          // delivery.
          n
        }
        PendingTransmitKind::Response => {
          // Jittered question responses normally apply KAS filtering
          // (RFC 6762 §7.1) — skip records the querier already holds.
          //
          // when MULTIPLE questioners coalesced in the same
          // response window, hints from one source must NOT suppress
          // records that another source needs.  Per-source KAS state
          // is a deeper refactor; this defensive simplification
          // disables KAS filtering entirely for coalesced responses.
          // The cost is sending a few extra records the single hinter
          // already had; the gain is closing the cross-source DoS
          // path where peer B's hint suppresses peer A's answer.
          let single_questioner = self.questioner_srcs.len() <= 1;
          let hints = self.kas_hints;
          let (encoded, emitted) =
            respond::write_announce_filtered(&self.records, buf, |rtype, rdata| {
              if !single_questioner {
                return false;
              }
              let h = hash_rdata(rdata);
              // Expiry is judged against THIS call's `now`, never a cached
              // one. A hint suppresses on the claim that the querier still
              // holds the record, and that claim expires on the clock the
              // caller is holding: a conforming Sans-I/O caller may queue a
              // response and poll it with no `handle_event` or `handle_timeout`
              // in between, so any cached instant can sit arbitrarily far
              // behind the real one and keep an expired hint alive.
              // Over-suppression is the terminal direction — §7.1 licenses
              // withholding only a record the querier still has, and nobody
              // else will send this one — so the parameter is the only
              // admissible reading.
              //
              // A hint may only suppress the RRset it actually names, and a
              // stored hint was already bound to the owner name its rtype sits
              // at — see `respond::emitted_owner_name`, which is what admitted
              // it. So matching the rtype here IS matching the owner, and there
              // is no second classification left to disagree with the first.
              hints.iter().any(|slot| match slot {
                Some(hint) => hint.rtype == rtype && hint.rdata_hash == h && hint.expires_at > now,
                None => false,
              })
            })
            .map_err(|_| {
              warn!(
                target: "mdns_proto::service",
                handle = self.handle.raw(),
                "service: poll_transmit response BufferTooSmall"
              );
              TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
                buf.len(),
                buf.len(),
              ))
            })?;
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          {
            kas_suppressed = u64::from(!emitted.ptr())
              .saturating_add(u64::from(!emitted.srv()))
              .saturating_add(u64::from(!emitted.txt()));
            if !self.records.a_addrs_slice().is_empty() && emitted.a_slice().is_empty() {
              kas_suppressed = kas_suppressed.saturating_add(
                u64::try_from(self.records.a_addrs_slice().len()).unwrap_or(u64::MAX),
              );
            }
            if !self.records.aaaa_addrs_slice().is_empty() && emitted.aaaa_slice().is_empty() {
              kas_suppressed = kas_suppressed.saturating_add(
                u64::try_from(self.records.aaaa_addrs_slice().len()).unwrap_or(u64::MAX),
              );
            }
          }
          resp_emitted = emitted;
          debug!(
            target: "mdns_proto::service",
            handle = self.handle.raw(),
            bytes = encoded,
            "service: poll_transmit emitting response"
          );
          encoded
        }
      };
      // Encoding succeeded — NOW remove from the queue (peek-then-pop).
      let kind = self.peek_pending();
      self.pop_pending();
      // the datagram has been ENCODED, but no lifecycle state advances here.
      // Map the queued kind to the commit token the driver resolves via
      // `note_transmit_outcome` — the SOLE place probe/announce progression
      // AND goodbye-ownership latching happen, and only on a confirmed send.
      self.mcast_sub_kind = MulticastSubKind::Ordinary;
      let mut out_len = n;
      let mut out_target_families = [true, true];
      self.awaiting_confirm = match kind {
        Some(PendingTransmitKind::Probe) => Some(AwaitingConfirm::Probe),
        Some(PendingTransmitKind::Announcement) => {
          // A full (unfiltered) announcement carries every instance record
          // (PTR/SRV/TXT) and every host address — §7.1 known-answer
          // suppression does NOT apply to unsolicited announcements. Latch
          // goodbye ownership for exactly that record set, same path as a
          // response.
          let announce_emitted = respond::EmittedRecords::new(
            true,
            true,
            true,
            self.records.a_addrs_slice().to_vec(),
            self.records.aaaa_addrs_slice().to_vec(),
            !self.records.subtype_names().is_empty(),
            announce_nsec,
          );
          // RFC 6762 §6: if any record of this announcement overlaps a recent
          // rescue (or any recent multicast while rescue spacing is active,
          // including a same-host sibling's host A / AAAA), defer the
          // announcement until that post-handoff 1-second floor expires.
          if let RescueOverlap::Recent { floor } =
            self.ordinary_mcast_overlap_floor(&announce_emitted, now)
          {
            self.rescue_deferred_announce = true;
            if let Some(defer_to) = floor
              && defer_to > now
            {
              self.lifecycle_deadline = Some(defer_to);
            }
            continue;
          }
          self.rescue_deferred_announce = false;
          Some(AwaitingConfirm::Announcement(announce_emitted))
        }
        Some(PendingTransmitKind::Response) => {
          // §7.1: if KAS suppressed EVERY record the response is header-only —
          // do not put an empty response on the wire, and latch nothing (a
          // header-only datagram advertises nothing to withdraw).
          //
          // Full suppression: no datagram leaves the host, so there is no
          // delivery to wait for. Count answers_suppressed_kas immediately at
          // the point of suppression — this is a genuine suppression event,
          // not a send failure. Continue so any remaining queued transmit or
          // due goodbye rescue still drains.
          if resp_emitted.is_empty() {
            self.clear_response_cycle();
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            if let Some(s) = self.stat() {
              let suppressed = kas_suppressed;
              if suppressed > 0 {
                s.answers_suppressed_kas(suppressed);
              }
            }
            continue;
          }
          // RFC 6762 §6: while rescue / probe-reply spacing is active OR a
          // split / partially deferred response cycle is already in progress,
          // evaluate ALL confirmed multicast timestamps per RRset and per
          // family. Eligible records emit immediately at the browse deadline
          // rather than waiting behind unrelated deferred RRsets; records
          // already multicast at or after `query_at` coalesce, and deferred
          // RRsets schedule only their outstanding portion at their earliest
          // legal 1-second floor.
          let mut keep_response_cycle = false;
          let [ref sent_v4, ref sent_v6] = self.response_cycle_sent;
          let in_split_cycle = !sent_v4.is_empty() || !sent_v6.is_empty();
          if self.rescue_spacing_active(now) || self.split_response_active || in_split_cycle {
            let full_set = RescueRecords::from_emitted(&self.records, &resp_emitted);
            let [ns_v4, ns_v6] = self.family_has_no_socket;
            let (ready_v4, coal_v4, def_v4, floor_v4) = if ns_v4 {
              (
                RescueRecords::default(),
                RescueRecords::default(),
                false,
                None,
              )
            } else {
              let mut rem = full_set.clone();
              rem.subtract_set(sent_v4);
              if rem.is_empty() {
                (
                  RescueRecords::default(),
                  RescueRecords::default(),
                  false,
                  None,
                )
              } else {
                self.mcast_spacing.filter_response_for_family(
                  &self.records,
                  &rem,
                  crate::transmit::Family::V4,
                  self.sibling_host_a_spaced,
                  self.sibling_host_aaaa_spaced,
                  self.response_cycle_latest_query,
                  now,
                )
              }
            };
            let (ready_v6, coal_v6, def_v6, floor_v6) = if ns_v6 {
              (
                RescueRecords::default(),
                RescueRecords::default(),
                false,
                None,
              )
            } else {
              let mut rem = full_set.clone();
              rem.subtract_set(sent_v6);
              if rem.is_empty() {
                (
                  RescueRecords::default(),
                  RescueRecords::default(),
                  false,
                  None,
                )
              } else {
                self.mcast_spacing.filter_response_for_family(
                  &self.records,
                  &rem,
                  crate::transmit::Family::V6,
                  self.sibling_host_a_spaced,
                  self.sibling_host_aaaa_spaced,
                  self.response_cycle_latest_query,
                  now,
                )
              }
            };
            if ready_v4.is_empty() && ready_v6.is_empty() {
              if def_v4 || def_v6 {
                let [ref mut s4, ref mut s6] = self.response_cycle_sent;
                s4.merge(coal_v4);
                s6.merge(coal_v6);
                let earliest = min_instant_pair(floor_v4, floor_v6);
                match earliest {
                  Some(defer_to) if defer_to > now => {
                    self.rescue_deferred_response = true;
                    self.response_deadline = Some(match self.response_deadline {
                      Some(prev) if prev >= defer_to => prev,
                      _ => defer_to,
                    });
                  }
                  _ => self.clear_response_cycle(),
                }
              } else {
                self.clear_response_cycle();
              }
              continue;
            }
            let any_deferred = def_v4 || def_v6;
            if any_deferred
              || in_split_cycle
              || !(ready_v4.same_set(&full_set) && ready_v6.same_set(&full_set))
            {
              let (subset, target, other_ready_now) =
                match (!ready_v4.is_empty(), !ready_v6.is_empty()) {
                  (true, true) if ready_v4.same_set(&ready_v6) => (ready_v4, [true, true], false),
                  (true, true) => {
                    if ready_v4.rrset_count() >= ready_v6.rrset_count() {
                      (ready_v4, [true, false], true)
                    } else {
                      (ready_v6, [false, true], true)
                    }
                  }
                  (true, false) => (ready_v4, [true, false], false),
                  (false, true) => (ready_v6, [false, true], false),
                  (false, false) => {
                    self.clear_response_cycle();
                    continue;
                  }
                };
              out_target_families = target;
              if !subset.same_set(&full_set) {
                let (re_len, re_emitted) = respond::write_rescue(
                  &self.records,
                  buf,
                  subset.ptr,
                  subset.srv,
                  subset.txt,
                  &subset.subtypes,
                  subset.a,
                  subset.aaaa,
                  subset.nsec,
                )
                .map_err(|_| {
                  TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
                    buf.len(),
                    buf.len(),
                  ))
                })?;
                if re_emitted.is_empty() {
                  self.clear_response_cycle();
                  continue;
                }
                out_len = re_len;
                resp_emitted = re_emitted;
              }
              if other_ready_now || any_deferred {
                let [t4, t6] = target;
                let [ref mut s4, ref mut s6] = self.response_cycle_sent;
                s4.merge(coal_v4);
                s6.merge(coal_v6);
                if t4 {
                  s4.merge(subset.clone());
                }
                if t6 {
                  s6.merge(subset);
                }
                if other_ready_now
                  && let Some(next_tick) = now.checked_add_duration(Duration::from_millis(1))
                {
                  self.split_response_active = true;
                  keep_response_cycle = true;
                  self.response_deadline = Some(match self.response_deadline {
                    Some(prev) if prev <= next_tick => prev,
                    _ => next_tick,
                  });
                } else if any_deferred
                  && let Some(defer_to) =
                    min_instant_pair(floor_v4, floor_v6).filter(|&t| t > now)
                {
                  self.split_response_active = true;
                  self.rescue_deferred_response = true;
                  keep_response_cycle = true;
                  self.response_deadline = Some(match self.response_deadline {
                    Some(prev) if prev <= defer_to => prev,
                    _ => defer_to,
                  });
                }
              }
            }
          }
          if !keep_response_cycle {
            // KAS state is per-response-cycle — clear the hint ring and
            // questioner set now that this Response consumed it.
            self.clear_response_cycle();
          }
          // Partial suppression: carry the suppressed count in the
          // AwaitingConfirm token and defer the answers_suppressed_kas bump to
          // note_transmit_outcome so a socket failure does NOT inflate the
          // counter. responses_tx is also deferred there.
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          let partial_suppressed = kas_suppressed;
          #[cfg(not(all(feature = "stats", any(feature = "alloc", feature = "std"))))]
          let partial_suppressed = 0u64;
          // Latch goodbye ownership only for the concrete records actually
          // emitted.
          Some(AwaitingConfirm::Response(
            resp_emitted,
            partial_suppressed,
            SendClass::Multicast,
          ))
        }
        None => None,
      };
      // Multicast response — serves QM and QU (§5.4) group members. Legacy
      // unicast queriers are handled separately via `pending_legacy`.
      return Ok(Some(
        Transmit::new(
          respond::multicast_dst(),
          None,
          out_len,
          self.stamped_obligation(),
          self.stamped_min_family_gap(),
        )
        .with_target_families(out_target_families),
      ));
    }
    // Targeted RFC 6762 §10.1 goodbye rescue reassertion: drained once due
    // (after any already-due ordinary transmits so those coalesce first)
    // unless a conflict classification is waiting to be adjudicated.
    if !self.conflict_classified_unresolved()
      && let Some(ref rescue) = self.pending_rescue
      && now >= rescue.due
    {
      if rescue.is_empty() {
        self.pending_rescue = None;
      } else {
        let recent = |ts: Option<I>| {
          ts.is_some_and(|at| {
            now
              .checked_duration_since(at)
              .is_none_or(|age| age < Duration::from_secs(1))
          })
        };
        let (chosen, earliest_blocked_floor) = self.select_ready_rescue_packet(rescue, now);
        let Some((selected, target_families)) = chosen else {
          // Every pending RRset on every wanted transport is still inside
          // RFC 6762 §6's 1-second post-handoff floor: re-arm to the earliest
          // floor within `rescue.until` or retire if past ceiling.
          let until = rescue.until;
          match earliest_blocked_floor.filter(|&f| f <= until) {
            Some(next_due) => {
              if let Some(ref mut r) = self.pending_rescue {
                r.due = next_due;
              }
            }
            None => self.pending_rescue = None,
          }
          return Ok(None);
        };
        let (n, emitted) = respond::write_rescue(
          &self.records,
          buf,
          selected.ptr,
          selected.srv,
          selected.txt,
          &selected.subtypes,
          selected.a,
          selected.aaaa,
          selected.nsec,
        )
        .map_err(|_| {
          TransmitError::BufferTooSmall(crate::error::BufferTooSmallDetail::new(
            buf.len(),
            buf.len(),
          ))
        })?;
        if emitted.is_empty() {
          self.pending_rescue = None;
          return Ok(None);
        }
        // Every transport enabled in `target_families` has ALREADY cleared its
        // 1-second post-handoff §6 floor for every record in `selected`, while
        // transports marked `false` are withheld by the driver without sending.
        // Whenever an enabled transport sent a DISJOINT multicast packet within
        // the last second (e.g. a compact NSEC follow-up or a KAS-filtered
        // ordinary response), stamp `Duration::ZERO` so the driver's
        // per-service `FamilyWireGate` does not block the disjoint RRset on
        // that recovered transport; otherwise stamp RFC 6762 §6's 1-second gap.
        let [t4, t6] = target_families;
        let [any4, any6] = self.last_any_mcast_spaced;
        let enabled_has_recent_disjoint = (t4 && recent(any4)) || (t6 && recent(any6));
        let min_gap = if selected.is_nsec_only() || enabled_has_recent_disjoint {
          Duration::ZERO
        } else {
          Duration::from_secs(1)
        };
        self.mcast_sub_kind = MulticastSubKind::Rescue {
          min_gap,
          attempted: target_families,
        };
        self.awaiting_confirm = Some(AwaitingConfirm::Response(
          emitted,
          0,
          SendClass::Multicast,
        ));
        return Ok(Some(
          Transmit::new(
            respond::multicast_dst(),
            None,
            n,
            TransmitObligation::OneShot,
            min_gap,
          )
          .with_target_families(target_families),
        ));
      }
    }
    Ok(None)
  }
}
}

#[cfg(test)]
#[cfg(all(any(feature = "alloc", feature = "std"), feature = "slab"))]
mod tests;
