//! RFC 6762 §8.1 probing, generation resets, and 15-in-10 conflict flood backoff.

use super::*;

impl<I, TQ, EV> Service<I, TQ, EV>
where
  I: Instant,
  TQ: Pool<Transmit>,
  EV: Pool<ServiceUpdate>,
{
  /// Is this service's RFC 6762 §8 startup sequence PARKED — nothing armed,
  /// nothing queued, and nothing in flight?
  ///
  /// The one way to reach it is a clock that cannot represent a wait the
  /// protocol mandates: §8.1's five-second flood floor, or the ordinary probe
  /// interval at the very end of a bounded clock. Failing closed is the required
  /// answer there — every instant such a clock can name is sooner than the wait —
  /// so being stuck is what compliance looks like, and the whole of what is left
  /// is to say so rather than to look idle.
  ///
  /// It is DERIVED and not latched. Every conjunct is a fact about the service's
  /// own fields at the instant it is asked, so a flag would have to be spent at
  /// each of the several places a deadline is armed and could go stale at any of
  /// them — and the failure mode of a stale one is a service that reports itself
  /// parked forever, which is the very stall this exists to report.
  ///
  /// `Announcing`, `Established` and `Conflicting` are excluded because none of
  /// them owes a probe: a terminal state has nothing to schedule, and a service
  /// past its probe sequence re-arms from its own confirms. A pending transmit or
  /// a live commit token means there is work the driver has still to draw, so the
  /// service is not silent whatever its deadline says.
  pub(super) fn startup_parked(&self) -> bool {
    self.lifecycle_deadline.is_none()
      && self.pending_transmits.iter().all(Option::is_none)
      && self.awaiting_confirm.is_none()
      && !self.probe_on_wire
      && matches!(
        self.state,
        ServiceState::Init | ServiceState::Probing(_)
      )
  }

  /// THE one way this service re-enters RFC 6762 §8's startup steps.
  ///
  /// Three rules send it back there: §9's revert-to-probe, §8.2's one-second
  /// deferral, and §8.1's rename. Each REPLACES the current generation, and
  /// "replaced" is a conjunction of a dozen facts rather than a state name — so
  /// while each site spelled the conjunction out for itself, each site could
  /// omit a different conjunct, and they did. The §8.2 deferral alone was found
  /// incomplete three separate times: once for not clearing the response cycle,
  /// once for not staling the live commit token, once for a queued probe that
  /// outran it.
  ///
  /// An assertion over the conjuncts was the first fix and is kept — as this
  /// function's single exit check — but it is not the fix. It catches a missing
  /// conjunct in a test that happens to drive the path; this makes a conjunct
  /// impossible to miss, because a caller has none to spell. A FOURTH regress
  /// path added later gets the whole set by construction.
  ///
  /// It is also where RFC 6762 §8.1's flood limit is APPLIED, for the same
  /// reason: all three rules are conflict-driven probe attempts, this is where
  /// each one gets its start time, and a fourth added later inherits the limit
  /// without knowing it exists. The limit is not COUNTED here — the endpoint
  /// counted the conflict at receipt, in the same borrow that classified it, so
  /// by the time a regress runs the verdict is already final. See
  /// [`ConflictFlood`] and [`CONFLICT_BURST_LEN`].
  ///
  /// What every caller passes, and nothing else:
  ///
  /// * `now` — the instant the conflict is being RESOLVED at. It becomes this
  ///   sequence's `sequence_started_at` and anchors the deadline arithmetic,
  ///   including §8.1's five-second floor.
  /// * `deadline` — when the fresh §8.1 sequence may begin, IF the flood limit
  ///   is not in force; when it is, the later of this and
  ///   [`Service::backoff_floor`]. §9 and a rename pass the randomized
  ///   `probe_deadline`; §8.2's loser passes `now + TIEBREAK_DEFER_WAIT`, which
  ///   is the one second it "defers to the winning host by waiting".
  /// * `renamed_from` — `Some(old records)` ONLY when the name is changing, so a
  ///   parked datagram's confirm latches ownership under the name it actually
  ///   advertised. `None` for the two SAME-name regressions, where ownership
  ///   latches exactly as it would have without the regression.
  ///
  /// Callers keep only what is genuinely their own: §9 also stamps
  /// `last_conflict_reprobe` (its own rate limit), and a rename also calls
  /// `set_instance` and `reset_advertised_name_state` (per-advertised-NAME state,
  /// which a same-name regression must NOT reset — see `fully_announced`).
  /// Returns `Err(HandleTimeoutError::Overflow)` when the clock could not
  /// represent the wait §8.1 owes and the sequence was therefore parked with no
  /// deadline — the fail-closed outcome, reported rather than left to look like
  /// ordinary idleness. See [`Service::apply_backoff_floor`].
  pub(super) fn restart_probe_cycle(
    &mut self,
    now: I,
    deadline: Option<I>,
    renamed_from: Option<ServiceRecords>,
    flood: &ConflictFlood<I>,
  ) -> Result<(), HandleTimeoutError> {
    // A parked datagram belongs to the generation this regress replaces, so its
    // confirm must not advance the fresh §8.1 sequence: `Init → Probing(0)` costs
    // no datagram, so an old probe confirming into it would claim the name after
    // TWO probes on the wire where §8.1 requires three. Taken FIRST, while
    // `self.records` still names the generation being replaced — by confirm time
    // nothing else says which name its records went out under.
    self.stale_live_commit_token(renamed_from);
    self.state = ServiceState::Init;
    self.probe_count = 0;
    self.announce_count = 0;
    // §8.1's window is SHUT again. Its rule is scoped to "the first probe packet"
    // of the sequence it introduces, not to the first one this name ever sent, so
    // a conflicting response arriving before the restarted sequence reaches the
    // wire is one §8.1 requires be ignored.
    self.probe_on_wire = false;
    // Both classifications are spent by definition: this regress IS their
    // resolution, and leaving one live would re-fire it against the fresh
    // sequence — and keep `poll_transmit` withholding forever.
    //
    // Today's two callers have already spent them before arriving here
    // (`handle_timeout` takes them to decide WHICH regress this is; §9's arm is
    // only reachable when neither is set), so this pair is the one conjunct no
    // mutation probe can currently observe. It stays anyway, and that is the
    // whole argument for a single regress operation: a caller added later
    // inherits the complete post-state without having to know it must spend a
    // latch first. `assert_generation_replaced` is what holds the line.
    self.probe_defeated = false;
    self.tiebreak_lost = false;
    // This generation has advertised nothing, however loudly the one it replaces
    // did. `goodbye` deliberately still owns what reached peer caches; these are
    // different questions (see `generation_advertised`).
    self.generation_advertised = false;
    self.pending_transmits = [None, None];
    self.response_deadline = None;
    // A fresh §8.1 sequence: patience already spent waiting for a lagging link
    // must not excuse a probe of the sequence that replaces it.
    self.partial_rounds = [FamilyPatience::default(); 2];
    // …and we must not ANSWER for a name that is back under verification.
    // `pending_legacy` is drained by `poll_transmit` ahead of every state check,
    // so a §6.7 reply queued while announcing would otherwise put the full
    // positive-TTL record set on the wire during the regress.
    self.clear_response_cycle_state();
    // A fresh §8 sequence starts HERE, so §8.1's five-second floor is anchored
    // here: "If fifteen conflicts occur within any ten-second period, then the
    // host MUST wait at least five seconds before each successive additional
    // probe attempt." The caller's schedule is a FLOOR away from, never a
    // ceiling on, what it asked for — §8.2's one-second deferral is still owed
    // in full, it is simply not enough on its own once the limit is in force.
    self.sequence_started_at = now;
    self.lifecycle_deadline = self.apply_backoff_floor(now, deadline, flood);
    #[cfg(debug_assertions)]
    self.assert_generation_replaced(now, flood);
    if self.lifecycle_deadline.is_none() {
      return Err(HandleTimeoutError::Overflow);
    }
    Ok(())
  }

  /// The instant RFC 6762 §8.1's five-second wait expires for this service's
  /// current probe sequence, or `None` when this clock cannot represent it.
  ///
  /// # Two anchors, and the LATER one wins
  ///
  /// §8.1 owes its wait "before each successive additional probe attempt" from
  /// the moment fifteen conflicts have fallen inside ten seconds, so the wait is
  /// measured from the LATCH — while the sequence's own start is what keeps the
  /// floor from moving once a sequence is already waiting. Taking the maximum
  /// honours both: a sequence that started after the latch waits five seconds
  /// from its own start, and one that started long before it waits five seconds
  /// from the latch instead of clearing a floor already in the past. Anchoring
  /// on `sequence_started_at` alone was the defect — fourteen conflicts, a
  /// registration, then the fifteenth conflict six seconds later, and the
  /// service's floor had expired before the limit even engaged.
  ///
  /// Both anchors are instants already past, never `now`, so the floor is
  /// ABSOLUTE: it is the same answer at every read within one latch episode and
  /// the schedule converges on it, where a floor re-derived from `now` would
  /// push the probe five seconds further out at every poll and a service under a
  /// persistent flood would never probe at all. See
  /// [`ConflictFlood::latch_epoch`] for why the epoch itself cannot be pushed.
  ///
  /// With the limit NOT in force the sequence's own start is the anchor, which
  /// is the arithmetic the ordinary schedule already uses; the callers that
  /// enforce the floor all gate on the verdict first, and the one caller that
  /// does not is asking only whether the floor is REPRESENTABLE.
  pub(super) fn backoff_floor(&self, now: I, flood: &ConflictFlood<I>) -> Option<I> {
    let anchor = match flood.latch_epoch(now) {
      Some(epoch) if epoch > self.sequence_started_at => epoch,
      _ => self.sequence_started_at,
    };
    anchor.checked_add_duration(CONFLICT_BACKOFF_MIN_WAIT)
  }

  /// Raise a sequence's start time to RFC 6762 §8.1's five-second floor when the
  /// endpoint's flood limit is in force — and arm NOTHING when the clock cannot
  /// represent that floor.
  ///
  /// # An ABSOLUTE floor
  ///
  /// The floor is [`Service::backoff_floor`] — the later of this sequence's
  /// start and the instant the limit engaged, plus
  /// [`CONFLICT_BACKOFF_MIN_WAIT`] — and never `now + …`, because this is
  /// consulted at more than one instant in one sequence: the regress that starts
  /// it, and again at the commit point where the first probe would go out. A
  /// relative floor re-evaluated at the second point would push the probe five
  /// seconds further out every time it was consulted, so a service whose flood
  /// never quite stops would never probe at all. An absolute one converges —
  /// once `now` has reached it the wait is served and the deadline passes
  /// through untouched — which bounds the deferral to one re-arm per arm.
  ///
  /// # Failing closed is the whole of the overflow rule
  ///
  /// [`crate::Instant`] returns `Option` from `checked_add_duration`, so a
  /// BOUNDED clock is part of the contract this crate publishes, not a
  /// pathological case — a wrapping millisecond counter is an ordinary choice
  /// for a bare-metal driver, and a bare-metal driver is where an unthrottled
  /// flood costs the most. When the floor does not exist on that clock, every
  /// instant the clock CAN express is sooner than the wait §8.1 mandates. There
  /// is therefore no deadline this may legally arm, and `None` — do not
  /// schedule, do not transmit — is the only answer that is never sooner than
  /// the floor.
  ///
  /// What it must NOT do is retain the caller's deadline as a consolation. That
  /// is at most 250 ms out on the rename and §9 paths and about a second on
  /// §8.2, so it discarded the MUST at exactly the moment the limiter existed to
  /// hold one back.
  ///
  /// Saturating to the furthest representable instant is not the fix either, and
  /// was considered: at the end of the clock that instant can be `now` itself,
  /// which schedules the probe immediately — the flood, arriving by the door
  /// meant to stop it.
  ///
  /// Read-only in every sense: the ring belongs to the endpoint and this only
  /// reads its verdict, and the verdict is re-derived per read, so a quiet
  /// window that has already released the latch is never observed as in force.
  ///
  /// This never DEFERS a sequence the limit is not holding: with the limit off
  /// the caller's deadline is returned untouched, overflow and all.
  pub(super) fn apply_backoff_floor(
    &self,
    now: I,
    deadline: Option<I>,
    flood: &ConflictFlood<I>,
  ) -> Option<I> {
    if !flood.in_force(now) {
      return deadline;
    }
    let floor = self.backoff_floor(now, flood)?;
    Some(match deadline {
      Some(d) => d.max(floor),
      // Unreachable while every caller's own wait is shorter than the floor —
      // a clock that cannot express `start + 1 s` cannot express `start + 5 s`
      // either — and correct if one ever is not.
      None => floor,
    })
  }

  /// May a conflict carried by `datagram` be COUNTED against RFC 6762 §8.1's
  /// flood limit? Decided once per datagram, at the first conflict it produces,
  /// and re-read for every later record of it.
  ///
  /// See [`Service::flood_eligibility`] for why the answer belongs to the
  /// datagram rather than to each record.
  pub(super) fn flood_eligible(&mut self, datagram: DatagramId) -> bool {
    match self.flood_eligibility {
      Some((seen, eligible)) if seen == datagram => eligible,
      _ => {
        let eligible = self.probe_on_wire;
        self.flood_eligibility = Some((datagram, eligible));
        eligible
      }
    }
  }

  /// RFC 6762 §8.1's five-second floor, applied at the WIRE COMMIT BOUNDARY —
  /// the last point a queued first probe can still be held back.
  ///
  /// # Why a third application, and why this one is final
  ///
  /// The floor is applied where a fresh sequence is SCHEDULED
  /// ([`Service::apply_backoff_floor`]) and again where a probe is ENQUEUED
  /// ([`Service::handle_timeout`]'s commit-point check). Neither is the wire. A
  /// probe enqueued while the limit was off survives the `Endpoint::handle` that
  /// folds in the fifteenth conflict of a burst — a conflict about some OTHER
  /// record set, since §8.1 counts for the whole host — and the latch that
  /// engages there is one the queued datagram was never tested against. The
  /// probe would then leave inside the five seconds §8.1 mandates while breaking
  /// no documented contract, which is what the endpoint-wide limit's "exact, not
  /// best-effort" claim rules out.
  ///
  /// `Endpoint::poll_service_transmit` is where the datagram is handed to the
  /// caller for sending, so it is where the last test belongs; there is no later
  /// point, and this check does not move again.
  ///
  /// # First probes only, and the floor stays ABSOLUTE
  ///
  /// Only while `!probe_on_wire`: §8.1 spaces the START of each successive probe
  /// SEQUENCE, not the packets inside one already committed to. The floor is
  /// [`Service::backoff_floor`] — instants already past, never `now + …` —
  /// because this point is reached repeatedly while the limit holds: a relative
  /// floor re-derived here would push the probe five seconds further out at
  /// every poll and a service under a persistent flood would never probe at all.
  /// An absolute one converges: once `now` has reached it the wait is served and
  /// the probe goes out.
  ///
  /// # It cannot strand the commit token
  ///
  /// This runs BEFORE [`Service::poll_transmit`] stamps anything and refuses to
  /// act while a token is live, so the deferral never leaves the single commit
  /// slot outstanding and the documented poll → confirm → poll ordering is
  /// untouched. The queued probe is DROPPED rather than parked at the head of
  /// the queue: every datagram this crate emits is re-encoded from live state on
  /// the next poll, so re-arming costs only the re-encode, while a probe left in
  /// slot 0 would also block the entry behind it.
  ///
  /// # A clock that cannot represent the floor PARKS the sequence
  ///
  /// The probe is dropped and no deadline is armed, which is the required
  /// fail-closed outcome: every instant such a clock can name is sooner than the
  /// wait §8.1 mandates. What that must not be is SILENT. This method returns no
  /// error, so the report is left to the two methods that can make one —
  /// [`Service::poll_timeout`], which reports a parked sequence as due
  /// immediately so the caller keeps coming back, and
  /// [`Service::handle_timeout`], which re-evaluates the floor and returns
  /// [`HandleTimeoutError::Overflow`] for as long as it cannot be armed.
  ///
  /// Leaving the existing deadline alone is not enough on its own, and that was
  /// the defect: the enqueue arm queues the probe FIRST and only then assigns
  /// `probe_deadline(..)`, which is itself `None` at the end of a bounded clock.
  /// Dropping the probe then removed the service's only pending work from a
  /// `Probing` state with no deadline behind it, and nothing woke the caller
  /// again — not even after the flood expired. See [`Service::startup_parked`],
  /// which is the state this leaves and the state both reports read.
  pub(crate) fn defer_first_probe_under_flood(&mut self, now: I, flood: &ConflictFlood<I>) {
    if self.awaiting_confirm.is_some()
      || self.probe_on_wire
      || !matches!(self.peek_pending(), Some(PendingTransmitKind::Probe))
      || !flood.in_force(now)
    {
      return;
    }
    match self.backoff_floor(now, flood) {
      Some(floor) if floor > now => {
        let _ = self.pop_pending();
        self.lifecycle_deadline = Some(floor);
        debug!(
          target: "mdns_proto::service",
          handle = self.handle.raw(),
          "service: §8.1 flood limit latched after this probe was queued — \
           dropping it and re-arming to the five-second floor"
        );
      }
      // The wait has been served: the probe goes out on this poll.
      Some(_) => {}
      None => {
        let _ = self.pop_pending();
      }
    }
  }

  /// The post-state [`Service::restart_probe_cycle`] owes, checked as a SET on
  /// the way out of it.
  ///
  /// Kept after the callers were unified, because it is what makes the
  /// unification self-checking: the conjuncts are established in one place, and
  /// this asserts that place established all of them. It is the guard against
  /// the NEXT edit to that function, not against its callers — they can no
  /// longer omit anything.
  ///
  /// 1. the lifecycle is back at the start — `Init`, no probes or announcements
  ///    counted;
  /// 2. §8.1's window is SHUT;
  /// 3. no classification is left live — both latches spent, or this transition
  ///    would immediately re-fire and `poll_transmit` would withhold forever;
  /// 4. the transmit queue is empty, so nothing the replaced generation
  ///    scheduled can still be drained;
  /// 5. no response is scheduled for a name that is back under verification;
  /// 6. this generation has advertised nothing;
  /// 7. any datagram still awaiting a confirm has been STALED, so its confirm
  ///    lands as a wire fact and never as a lifecycle advance of the fresh
  ///    sequence — except a `MetaResponse`, which never had a lifecycle meaning
  ///    to void: the RFC 6763 §9 meta-PTR is shared, claims nothing about this
  ///    instance, and its confirm only counts `responses_tx`;
  /// 8. the service is still on a clock — a regress that armed no deadline would
  ///    strand it — UNLESS the clock cannot represent the wait §8.1's flood
  ///    limit owes, in which case arming nothing is the REQUIRED outcome and
  ///    being stranded is what failing closed looks like. The disjunct is the
  ///    rule, not a hole in it: without it, a bounded clock reaching its end
  ///    turns network input into a debug-build panic. See
  ///    [`Service::apply_backoff_floor`].
  ///
  /// Debug-only: these are internal consistency facts and a release build pays
  /// nothing for them. `cargo test` builds with debug assertions on, so every
  /// test that drives any regress path checks the whole set.
  #[cfg(debug_assertions)]
  pub(super) fn assert_generation_replaced(&self, now: I, flood: &ConflictFlood<I>) {
    debug_assert_eq!(self.state, ServiceState::Init, "regress: state");
    debug_assert_eq!(self.probe_count, 0, "regress: probe_count");
    debug_assert_eq!(self.announce_count, 0, "regress: announce_count");
    debug_assert!(!self.probe_on_wire, "regress: probe_on_wire");
    debug_assert!(
      !self.conflict_classified_unresolved(),
      "regress: a classification is still live"
    );
    debug_assert!(
      self.pending_transmits.iter().all(Option::is_none),
      "regress: queued transmit"
    );
    debug_assert!(
      self.response_deadline.is_none(),
      "regress: scheduled response"
    );
    debug_assert!(
      !self.generation_advertised,
      "regress: the replaced generation's claim is still latched"
    );
    debug_assert!(
      self.awaiting_confirm.as_ref().is_none_or(|c| matches!(
        c,
        AwaitingConfirm::Stale { .. } | AwaitingConfirm::MetaResponse
      )),
      "regress: a live commit token still carries lifecycle meaning"
    );
    debug_assert!(
      self.lifecycle_deadline.is_some() || self.backoff_floor(now, flood).is_none(),
      "regress: no lifecycle deadline"
    );
  }
}
