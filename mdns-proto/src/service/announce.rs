//! RFC 6762 §8.3 announcement scheduling, transmit confirmation settlement, and partial-delivery ladders.

use super::*;

impl<I, TQ, EV> Service<I, TQ, EV>
where
  I: Instant,
  TQ: Pool<Transmit>,
  EV: Pool<ServiceUpdate>,
{
  /// Report what each address family's transport did with the datagram most
  /// recently produced by [`Self::poll_transmit`] (the confirm-on-send
  /// chokepoint), and take back the two conclusions the core draws from it.
  ///
  /// The driver reports I/O-world facts only — see [`FamilyAttempt`], which also
  /// states plainly that this is a TRUST boundary rather than a proof. Every
  /// protocol meaning below is read into them HERE: the presence trichotomy, the
  /// confirm anchor, and whether the producer can ever carry these bytes.
  ///
  /// # The anchor
  ///
  /// `now` is used only as the FALLBACK for a round no family accepted. When some
  /// family did, the confirm is anchored at the EARLIEST acceptance across
  /// families. Earliest is the only safe fold: it can only understate how fresh a
  /// family's peers are, so the next transmission lands sooner than strictly
  /// needed, whereas the latest — or the driver's own post-fan-out reading —
  /// would backdate every family by however long the slowest one took and push a
  /// healthy family's next send past its records' TTL.
  ///
  /// # Contract
  ///
  /// Must be called before ANY other state-mutating entry point for this service
  /// — see [`Self::poll_transmit`], which documents the ordering and why a
  /// datagram the transport refuses is dropped and confirmed rather than parked.
  ///
  /// This is the SOLE place service lifecycle state advances and the SOLE place
  /// goodbye ownership latches. `poll_transmit` only encodes bytes and stamps a
  /// commit token (`awaiting_confirm`); the driver then reports how the fan-out
  /// went. Two invariants key every arm below:
  ///
  /// * **Goodbye ownership latches iff SOME obligated family accepted it** —
  ///   peers reachable over any link that accepted the datagram may hold the
  ///   records it carried (RFC 6762 §10.1), whether or not every link did. This
  ///   is the fact handed back as [`TransmitConfirm::any_delivered`].
  /// * **Phase takes full credit iff EVERY obligated family accepted it** — a
  ///   link that never saw the probe has not been asked (§8.1) and one that
  ///   never saw the announcement has not been told (§8.3). The phase can also
  ///   advance WITHOUT that credit, via the two bounded escapes described below.
  ///
  /// Behaviour per commit token:
  ///
  /// * **Probe, all delivered** — advance the §8.1 probe sequence (next probe,
  ///   or enter `Announcing(0)` after the third). A name is therefore claimed
  ///   only once its probe reached every obligated link.
  /// * **Probe, otherwise** — re-arm the SAME probe without advancing. A probe
  ///   is a question: it advertises nothing, so a partial probe latches nothing
  ///   either. Probes are exempt from the doubling ladders — §8.1's own 250 ms
  ///   cadence governs them, and §6's one-second rule explicitly carves probing
  ///   out.
  /// * **Announcement, all delivered** — latch goodbye ownership for the records
  ///   it emitted, mark [`Self::has_fully_announced`], and advance the §8.3
  ///   phase, reaching `Established` after the second.
  /// * **Announcement, partially delivered** — latch ownership (the served
  ///   family heard it) but do NOT advance; re-arm on the composed rule in
  ///   `arm_announcement`, since every such retry puts another real datagram on
  ///   that family's wire and some family is now falling behind on its TTL.
  /// * **Announcement, none delivered** — nothing reached any wire: latch
  ///   nothing, advance nothing, retry flat at the §8.3 one-second interval.
  /// * **Response / meta-response** — exposure is an any-delivered fact and no
  ///   phase exists, so partial and full delivery behave identically.
  /// * **Stale** — the datagram belongs to a generation a regression to
  ///   [`ServiceState::Init`] replaced. It still counts its wire fact, and its
  ///   records still latch somewhere they can be withdrawn from, but it advances
  ///   no phase, moves no deadline, and touches no counter of the generation that
  ///   replaced it.
  /// * **Nothing pending** — no-op.
  ///
  /// # Who drains the rename goodbye handoff
  ///
  /// The ENDPOINT does, and it is the only thing that can: this method and
  /// [`Self::take_rename_goodbye_handoff`] are both `pub(crate)`, so no driver
  /// reaches either. A confirm that resolves a datagram parked across a §9
  /// conflict rename can INSTALL a handoff — the old name's records really are
  /// in peer caches and something must withdraw them — and by then the rename
  /// that would otherwise have drained it is long past, so nothing else will
  /// ever look. `Endpoint::note_service_transmit_outcome` therefore drains at
  /// the end of EVERY confirm, which is one of the three drain points: the
  /// rename itself (`Endpoint::handle_service_timeout`), this confirm, and the
  /// teardown snapshot (`Endpoint::unregister_service`). Draining a confirm
  /// that installed nothing is one `.take()` of a `None`, which is what every
  /// transport that cannot park produces.
  ///
  /// # Advancing without a fully-delivered round
  ///
  /// A partially-delivered datagram is re-armed LOSSLESSLY — the same probe
  /// index, the same announcement content — so the phase has two further ways to
  /// move, and neither is a delivery:
  ///
  /// * **Covered.** Every obligated family has carried this datagram at some
  ///   point since the phase last advanced. Under a capacity-one transport the
  ///   families take turns, so no single round ever reaches both while both are
  ///   in fact being served; without this the producer would sit in `Probing(0)`
  ///   forever, because a family's patience resets on its own delivery and
  ///   neither could ever spend it.
  /// * **Excused.** Every family still owed the datagram has spent
  ///   `MAX_PARTIAL_ROUNDS` re-arms on it, or spent them on an earlier phase and
  ///   not delivered since. The phase advances from exactly where it stood,
  ///   without that family, and the family stops driving the per-family refresh
  ///   schedule until it delivers again — at which point it is owed the whole
  ///   bound afresh.
  ///
  /// Neither takes any of the credit a delivery earns, and that is the whole of
  /// the distinction:
  ///
  /// * [`Self::has_fully_announced`] stays shut — no ONE announcement was
  ///   confirmed by every obligated family, so a renamed-away name's §10.1
  ///   goodbye must keep going;
  /// * the §8.3 doubling ladder is preserved, and the re-arm is never EARLIER
  ///   than the rung the served family already earned;
  /// * `probes_tx` / `announcements_tx` do not count it — those counters mean
  ///   "confirmed delivered by every obligated link", so such a round is visible
  ///   as an advance the counters never recorded.
  ///
  /// Goodbye ownership is unaffected either way: both are still `any_delivered`,
  /// so the records they put on a wire stay owned and retractable.
  ///
  /// An all-miss round reaches none of this: it leaves every family's patience
  /// untouched, which is what keeps a phase from ever advancing out of silence.
  ///
  /// # Retirement
  ///
  /// [`TransmitConfirm::retire_producer`] is `true` when no transport can ever
  /// carry these bytes AND the datagram is one the core keeps re-arming — a §8.1
  /// probe or a §8.3 announcement. Such a service would otherwise probe or
  /// announce forever with nothing on any wire and never reach `Established`, and
  /// no patience bound rescues it: the core's patience excuses a MISSING family,
  /// not a round that can succeed on none of them. A §6 / §6.7 / RFC 6763 §9
  /// reply never retires anything.
  /// Additionally returns any multicast [`respond::EmittedRecords`] confirmed
  /// for the current name in THIS call together with each family's acceptance
  /// timestamp so the endpoint can retire superseded records on detached
  /// goodbyes per record and per family.
  pub(crate) fn note_transmit_outcome(
    &mut self,
    now: I,
    v4: FamilyAttempt<I>,
    v6: FamilyAttempt<I>,
  ) -> (TransmitConfirm, Option<ConfirmedMulticast<I>>) {
    let kind = match self.awaiting_confirm.take() {
      Some(k) => k,
      None => return (TransmitConfirm::NOTHING, None),
    };
    let post_now = now;
    let accepted_at = [
      match v4 {
        FamilyAttempt::Accepted { at } => Some(at),
        _ => None,
      },
      match v6 {
        FamilyAttempt::Accepted { at } => Some(at),
        _ => None,
      },
    ];
    let spaced_at = [
      match v4 {
        FamilyAttempt::Accepted { at } => Some(at.max(post_now)),
        _ => None,
      },
      match v6 {
        FamilyAttempt::Accepted { at } => Some(at.max(post_now)),
        _ => None,
      },
    ];
    let delivery = FamilyAttempt::project(v4, v6);
    // THE anchor, folded here rather than by the driver: earliest acceptance
    // across families, falling back to the driver's own instant for a round that
    // reached no wire. See [`FamilyAttempt::anchor`].
    let now = FamilyAttempt::anchor(v4, v6, now);
    // A datagram no transport can ever carry retires the producer only if the
    // core will offer it again. Probes and announcements are `Sustained`;
    // responses are `OneShot` and cost exactly one unanswered question. A stale
    // datagram is judged by the same obligation its own generation carried: the
    // replacement generation re-encodes the same records, so the bytes that were
    // impossible stay impossible.
    let sustained = matches!(
      kind,
      AwaitingConfirm::Probe
        | AwaitingConfirm::Announcement(_)
        | AwaitingConfirm::Stale {
          fact: StaleWireFact::Probe | StaleWireFact::Announcement,
          ..
        }
    );
    let confirm = TransmitConfirm::new(
      delivery.any_delivered(),
      sustained && FamilyAttempt::undeliverable(v4, v6),
    );
    let any_gate_shut =
      matches!(v4, FamilyAttempt::GateShut) || matches!(v6, FamilyAttempt::GateShut);
    let no_socket = [
      matches!(v4, FamilyAttempt::NoSocket),
      matches!(v6, FamilyAttempt::NoSocket),
    ];
    let is_multicast_fanout = matches!(
      kind,
      AwaitingConfirm::Probe
        | AwaitingConfirm::Announcement(_)
        | AwaitingConfirm::Response(_, _, SendClass::Multicast)
        | AwaitingConfirm::MetaResponse
    );
    if is_multicast_fanout {
      let [ref mut fns4, ref mut fns6] = self.family_has_no_socket;
      match v4 {
        FamilyAttempt::NoSocket => *fns4 = true,
        FamilyAttempt::GateShut => {}
        _ => *fns4 = false,
      }
      match v6 {
        FamilyAttempt::NoSocket => *fns6 = true,
        FamilyAttempt::GateShut => {}
        _ => *fns6 = false,
      }
    }
    let mcast_emitted = self.settle_confirm(
      now,
      post_now,
      kind,
      delivery,
      accepted_at,
      spaced_at,
      any_gate_shut,
      no_socket,
    );
    (
      confirm,
      mcast_emitted.map(|(emitted, was_rescue)| ConfirmedMulticast {
        emitted,
        accepted_at,
        spaced_at,
        was_rescue,
      }),
    )
  }

  /// Test-only: confirm from a projected delivery SHAPE, discarding the verdict.
  ///
  /// The lifecycle tests are about what the core does with an all / partial /
  /// none round, not about how an I/O outcome projects onto one, and naming the
  /// shape is what keeps them readable. The projection, the anchor fold and the
  /// retirement decision have their own tests, which build attempts explicitly
  /// and read the [`TransmitConfirm`] this one drops.
  ///
  /// Gated to match `service/tests.rs`, its only consumer, whose `mod tests;`
  /// declaration carries this same predicate. A bare `#[cfg(test)]` compiles it
  /// dead in any `test` build below that tier, where the paired
  /// `#[allow(dead_code)]` — not the gate — was what kept `-D warnings` quiet.
  #[cfg(all(test, any(feature = "alloc", feature = "std"), feature = "slab"))]
  pub(crate) fn note_delivery(&mut self, now: I, delivery: TransmitDelivery) {
    let (v4, v6) = delivery.as_attempts(now);
    let _ = self.note_transmit_outcome(now, v4, v6);
  }

  /// The body of [`Self::note_transmit_outcome`], once the commit token is spent
  /// and the attempts are projected. Split out so the projection, the anchor fold
  /// and the retirement decision read as one block above the lifecycle arms they
  /// feed.
  #[allow(clippy::too_many_arguments)]
  pub(super) fn settle_confirm(
    &mut self,
    now: I,
    post_now: I,
    kind: AwaitingConfirm,
    delivery: TransmitDelivery,
    accepted_at: [Option<I>; 2],
    spaced_at: [Option<I>; 2],
    any_gate_shut: bool,
    no_socket: [bool; 2],
  ) -> Option<(respond::EmittedRecords, bool)> {
    match kind {
      AwaitingConfirm::Probe => {
        // §8.1's conflict window opens at the FIRST probe packet that is sent,
        // and only a family that accepted the datagram sent one. Latched before
        // the phase check below because the window is a fact about the wire, not
        // about which phase the confirm found us in.
        if delivery.any_delivered() {
          self.probe_on_wire = true;
        }
        if let ServiceState::Probing(n) = self.state {
          let advance = classify_advance(&mut self.partial_rounds, delivery);
          if matches!(advance, PhaseAdvance::Partial | PhaseAdvance::Failed) {
            // §8.1: the probe did not reach every obligated link — do NOT
            // advance the sequence. Re-arm the SAME probe from post-send time so
            // it retries, rather than the service progressing toward Announcing
            // while a link that has never been asked might already hold the name.
            //
            // A RETRY, not an initial schedule: `probe_deadline(now, 0, ..)` would
            // hand probe 0 §8.1's random 0–250 ms *initial* delay, so a
            // partially-delivered probe 0 could go back on the wire less than
            // 250 ms after the copy that was delivered. The spacing is about
            // transmissions, so every re-arm owes `PROBE_INTERVAL` regardless of
            // index — see `probe_retry_deadline`.
            self.lifecycle_deadline = probe_retry_deadline(now);
          } else {
            // Only a genuine delivery counts: `probes_tx` means "reached every
            // obligated link", so an excused advance must not inflate it.
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            if matches!(advance, PhaseAdvance::Delivered)
              && let Some(s) = self.stat()
            {
              s.probes_tx(1);
            }
            if n >= 2 {
              // Third probe confirmed (§8.1: exactly three) — but probing is NOT
              // over. §8.1 keeps the conflict window open for 250 ms past it:
              // "If, by 250 ms after the third probe, no conflicting Multicast
              // DNS responses have been received, the host may move to the next
              // step, announcing", and the deferral rule it states just above
              // runs "from the time the first probe packet is sent until 250 ms
              // after the third probe".
              //
              // `Probing(3)` is that settling window. Both conflict arms match
              // `Probing(_)`, so a peer's tentative probe still reaches the §8.2
              // tiebreak and a conflicting response still latches the §8.1
              // deferral — where flipping straight to `Announcing` sent the
              // first through the "we own this, defend it" return and the second
              // through §9's revert, and let two contenders whose third probes
              // are a few ms apart both announce.
              self.state = ServiceState::Probing(3);
              self.probe_count = 3;
              self.lifecycle_deadline = announce_deadline(now, 0);
              match advance {
                // A fresh §8.3 announcement sequence starts from the bottom rung.
                PhaseAdvance::Delivered => self.partial_announce_streak = 0,
                // An excused advance earns no reset: the served link is still on
                // whatever rung it climbed to, and §8.3 forbids the next
                // unsolicited response from coming sooner than the last one did.
                // The rung itself does not move — a probe is a question, not an
                // unsolicited response, so it is not a step on that ladder.
                _ => self.arm_on_partial_ladder(now),
              }
              // Whatever §8.3 scheduling chose above, it may not bring the
              // announcement forward of §8.1's window — `FIRST_ANNOUNCE_DELAY`
              // is zero, so without this the settling state would end the moment
              // it began. A ladder rung further out than 250 ms already
              // satisfies §8.1 and is left alone.
              if let Some(settled) = now.checked_add_duration(schedule::rfc::PROBE_INTERVAL) {
                self.lifecycle_deadline = match self.lifecycle_deadline {
                  Some(d) if d > settled => Some(d),
                  _ => Some(settled),
                };
              }
            } else {
              // Probe confirmed → schedule the next one PROBE_INTERVAL later.
              // Probes stay off the ladders whether or not this one was excused:
              // §8.1's own 250 ms cadence governs them and §6's one-second rule
              // explicitly carves probing out.
              let new_n = n.saturating_add(1);
              self.state = ServiceState::Probing(new_n);
              self.probe_count = new_n;
              self.lifecycle_deadline = probe_deadline(now, new_n, &mut self.rng);
            }
          }
        }
      }
      AwaitingConfirm::Announcement(emitted) => {
        let advance = self.classify_announcement(now, delivery);
        if matches!(advance, PhaseAdvance::Failed) {
          // The announcement never reached ANY link — re-arm without advancing
          // and latch nothing. Retry at the §8.3 inter-announce interval,
          // anchored to post-send time. This MUST also cover the periodic
          // `Established` re-announce — otherwise a single transient send failure
          // leaves the next attempt a full re-announce interval (~80% of TTL)
          // away, during which peers expire the records and the service silently
          // disappears. A short 1 s retry keeps the records alive.
          //
          // The §8.3 doubling ladder deliberately does NOT apply here: nothing
          // hit any wire, so §8.3 counts no unsolicited response to space out,
          // and the streak is neither used nor advanced. The delay a failed round
          // adds is pure extra spacing on top of whatever rung the ladder is on.
          if matches!(
            self.state,
            ServiceState::Announcing(_) | ServiceState::Established
          ) {
            self.lifecycle_deadline = announce_deadline(now, 1);
          }
          self.settle_pending_rescue_after_all_miss(post_now, no_socket, any_gate_shut, None);
          return None;
        }
        // At least one obligated link accepted it → peers reachable over THAT
        // link may now hold these records, so latch goodbye ownership for
        // exactly what the encoder reported it emitted (a full announcement
        // carries all of PTR/SRV/TXT plus every host address), ON EXACTLY THE
        // FAMILIES THAT ACCEPTED IT. This is the ANY-delivered half of the
        // invariant pair and happens BEFORE the all-delivered phase check below:
        // partial delivery owns what it exposed even though it advances nothing
        // — and owns it only where it exposed it.
        self
          .goodbye
          // §8.3's unsolicited announcement is §6 multicast by construction.
          .record_emitted(&emitted, delivery.delivered_on(), SendClass::Multicast);
        self.mcast_freshness.record(&emitted, accepted_at);
        self.mcast_spacing.record(&emitted, spaced_at);
        withdraw::merge_family_times(&mut self.last_any_mcast_spaced, spaced_at);
        self.settle_pending_probe_defense_after_mcast(
          post_now,
          &emitted,
          delivery.delivered_on(),
          no_socket,
          None,
        );
        self.settle_pending_rescue_after_mcast(
          post_now,
          &emitted,
          delivery.delivered_on(),
          no_socket,
          None,
        );
        // …and this generation has now claimed the name, which is what the
        // conflict rules key on. Ownership and CLAIM are different questions
        // over the same report — see `EmittedRecords::claims_instance_name` and
        // `generation_advertised`. (A full announcement always carries SRV and
        // TXT, so this is unconditional here in practice; it is written as the
        // shared predicate so the rule has one definition, not two.)
        self.generation_advertised |= emitted.claims_instance_name();
        if matches!(advance, PhaseAdvance::Partial) {
          // §8.3 phase does NOT advance — some obligated family has not been told.
          // The re-arm is lossless: `announce_count` and the state are untouched,
          // so the first all-delivered confirm resumes from here.
          self.arm_announcement(now, advance);
          self.partial_announce_streak = self.partial_announce_streak.saturating_add(1);
          return Some((emitted, false));
        }
        // The phase advances. Only a genuine delivery earns the credit that goes
        // with it: `announcements_tx` counts datagrams confirmed by every
        // obligated family, and the reclaim-cancel gate asserts that ONE complete
        // announcement reached all of them — neither of which a covered or an
        // excused round produced.
        if matches!(advance, PhaseAdvance::Delivered) {
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          if let Some(s) = self.stat() {
            s.announcements_tx(1);
          }
          // The ladder resets — the next partial streak starts from the bottom
          // rung.
          self.partial_announce_streak = 0;
          // THE reclaim-cancel gate (see `has_fully_announced`): a complete
          // announcement of the current name has now reached every obligated link.
          self.fully_announced = true;
        }
        if let ServiceState::Announcing(n) = self.state {
          if n >= 1 {
            // Second announcement confirmed → the §8.3 startup sequence is
            // complete: become Established and notify the caller exactly once.
            self.state = ServiceState::Established;
            self.announce_count = 2;
            // Ownership of the current name is established; clear any
            // unresolved rename-streak exhaustion state so a future §9
            // conflict starts a fresh suffix search.
            self.rename_streak_wrap_end = None;
            self.rename_wrapped = false;
            self.push_non_terminal_update(ServiceUpdate::Established);
            self.lifecycle_deadline = re_announce_deadline(now, self.records.ttl_secs());
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              "service: Announcing → Established"
            );
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            if let Some(s) = self.stat() {
              s.services_established(1);
            }
          } else {
            // First announcement confirmed → schedule the second one (§8.3: ≥1 s
            // later).
            let new_n = n.saturating_add(1);
            self.state = ServiceState::Announcing(new_n);
            self.announce_count = new_n;
            self.lifecycle_deadline = announce_deadline(now, new_n);
            debug!(
              target: "mdns_proto::service",
              handle = self.handle.raw(),
              announce_n = new_n,
              "service: Announcing — first announcement confirmed, scheduling second"
            );
          }
        }
        self.arm_announcement(now, advance);
        if advance.advances_without_delivery() {
          // §8.3: the round still put a real unsolicited response on the served
          // family's wire, so the ladder is CARRIED ACROSS the advance point
          // rather than reset by it.
          self.partial_announce_streak = self.partial_announce_streak.saturating_add(1);
        }
        return Some((emitted, false));
      }
      AwaitingConfirm::Response(emitted, _kas_suppressed_count, class) => {
        let sub_kind = core::mem::replace(&mut self.mcast_sub_kind, MulticastSubKind::Ordinary);
        let rescue_attempted = match sub_kind {
          MulticastSubKind::Rescue { attempted, .. } => Some(attempted),
          _ => None,
        };
        let probe_attempted = match sub_kind {
          MulticastSubKind::ProbeDefense { attempted } => Some(attempted),
          _ => None,
        };
        let was_rescue = rescue_attempted.is_some();
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        let kas_suppressed_count = _kas_suppressed_count;
        // a DELIVERED response (multicast question reply or §6.7
        // legacy unicast reply) put our positive-TTL records on the wire, so
        // peers may now cache them — even before the first §8.3 announcement is
        // confirmed (a query can arrive during `Announcing(0)`). Latch the
        // goodbye-ownership guards so a later unregister/conflict actually
        // withdraws those records.
        //
        // latch ONLY the concrete records this response actually
        // emitted. Known-answer suppression (§7.1) can trim any subset — down to
        // individual PTR/SRV/TXT and individual addresses — so latching a whole
        // group would let a later TTL=0 goodbye withdraw records this service
        // never put on the wire, potentially cache-flushing a peer's matching
        // shared record. NOT a lifecycle PHASE change.
        //
        // answers_suppressed_kas (partial suppression) is also deferred here:
        // a socket failure must not inflate the suppression counter — the
        // records were encoded but never left the host, so from the network's
        // perspective they were NOT suppressed.
        //
        // Exposure is an ANY-delivered fact and a response carries no lifecycle
        // phase, so a partial delivery is handled exactly like a full one: one
        // link's peers heard the records, and that is the whole question here.
        if delivery.any_delivered() {
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          if let Some(s) = self.stat() {
            s.responses_tx(1);
            if kas_suppressed_count > 0 {
              s.answers_suppressed_kas(kas_suppressed_count);
            }
          }
          self
            .goodbye
            .record_emitted(&emitted, delivery.delivered_on(), class);
          // …and this generation has claimed the name only if a record the
          // INSTANCE owns reached the wire. The two lines above and below are
          // deliberately different questions over the same report: goodbye
          // ownership counts every record a peer may now cache from us, INCLUDING
          // the shared service-type and subtype PTRs, while the §8 conflict rules
          // key on whether this name was claimed — which a shared PTR does not do.
          //
          // A §7.1 known-answer-filtered response CAN emit the shared PTRs alone
          // (a querier that already holds our SRV and TXT), and it is reachable
          // in `Announcing(0)` after a failed announcement. Counting that closed
          // `is_preauthoritative`'s window with no instance-owned record anywhere
          // on the link, and the next winning `ProbeProposal` was then dropped
          // unadjudicated — a §8.2 loss silently not taken.
          self.generation_advertised |= emitted.claims_instance_name();
          if matches!(class, SendClass::Multicast) {
            self.mcast_freshness.record(&emitted, accepted_at);
            self.mcast_spacing.record(&emitted, spaced_at);
            withdraw::merge_family_times(&mut self.last_any_mcast_spaced, spaced_at);
            let is_paced_reply = was_rescue || probe_attempted.is_some();
            if is_paced_reply {
              self.rescue_mcast_spacing.record(&emitted, spaced_at);
              self.note_rescue_activity(spaced_at);
            }
            self.settle_pending_probe_defense_after_mcast(
              post_now,
              &emitted,
              delivery.delivered_on(),
              no_socket,
              probe_attempted,
            );
            self.settle_pending_rescue_after_mcast(
              post_now,
              &emitted,
              delivery.delivered_on(),
              no_socket,
              rescue_attempted,
            );
            return Some((emitted, is_paced_reply));
          }
        } else if matches!(class, SendClass::Multicast) {
          self.settle_pending_probe_defense_after_all_miss(post_now, no_socket, probe_attempted);
          self.settle_pending_rescue_after_all_miss(
            post_now,
            no_socket,
            any_gate_shut,
            rescue_attempted,
          );
        }
      }
      AwaitingConfirm::MetaResponse => {
        // A §9 meta-response (multicast or legacy) put a shared meta-PTR on the
        // wire.  No instance-owned records were emitted, so goodbye ownership is
        // NOT touched.  Any delivery bumps responses_tx so the *_tx counters
        // reflect every datagram that left the host; there is no phase here, so
        // partial and full delivery are the same event.
        if delivery.any_delivered() {
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          if let Some(s) = self.stat() {
            s.responses_tx(1);
          }
        }
      }
      AwaitingConfirm::Stale {
        fact: _fact,
        records,
      } => {
        // A regression to `Init` voided this datagram's place in the lifecycle,
        // not the fact that it left the host. So the WIRE facts still count —
        // `responses_tx` reflects every datagram that left the host, and
        // `answers_suppressed_kas` is deferred to delivery precisely so it counts
        // encode-facts that reached the wire — while every LIFECYCLE fact is left
        // alone: no phase moves, no deadline is re-armed, and neither
        // `partial_rounds` nor `partial_announce_streak` is read or written,
        // because both now describe the generation that replaced this one.
        // `classify_advance` is deliberately not called here for that reason.
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        if let Some(s) = self.stat() {
          match _fact {
            // `probes_tx` / `announcements_tx` mean "confirmed delivered by every
            // obligated link", so they hold to that bar here too.
            StaleWireFact::Probe if delivery.all_delivered() => s.probes_tx(1),
            StaleWireFact::Announcement if delivery.all_delivered() => s.announcements_tx(1),
            StaleWireFact::Response(kas) if delivery.any_delivered() => {
              s.responses_tx(1);
              if kas > 0 {
                s.answers_suppressed_kas(kas);
              }
            }
            _ => {}
          }
        }
        if !delivery.any_delivered() {
          return None;
        }
        match records {
          // A probe is a QUESTION (§8.1): it advertised nothing, so there is
          // nothing to withdraw — and the sequence it was a step of no longer
          // exists, so it must not advance the fresh one either. That advance is
          // the §8.1 violation this arm removes: `Init → Probing(0)` costs no
          // datagram, so a parked old-generation probe confirming into it would
          // claim the name after TWO probes on the wire instead of three.
          StaleRecords::None => {}
          // The name did not change (§9 same-name revert-to-probe): peers hold
          // these records under the very name this service still owns, so
          // ownership latches exactly as it would have without the regression.
          // Discarding it would trade a false withdrawal for a MISSING one at
          // unregister, which is the worse of the two.
          // Ownership only. A stale confirm belongs to the generation this
          // revert replaced, so it does NOT set `generation_advertised`: those
          // records are in peer caches (hence the latch) but the generation now
          // probing has claimed nothing, and §9 puts it back through §8's
          // startup steps regardless.
          StaleRecords::SameName { emitted, class } => {
            self
              .goodbye
              .record_emitted(&emitted, delivery.delivered_on(), class);
            if matches!(class, SendClass::Multicast) {
              self.mcast_freshness.record(&emitted, accepted_at);
              self.mcast_spacing.record(&emitted, spaced_at);
              withdraw::merge_family_times(&mut self.last_any_mcast_spaced, spaced_at);
            }
          }
          StaleRecords::OldName {
            records,
            emitted,
            class,
          } => {
            // The host name is invariant across an instance rename, so the
            // addresses this datagram carried are cached under a name the service
            // still holds: they latch into the live goodbye as usual.
            self
              .goodbye
              .record_host_emitted(&emitted, delivery.delivered_on(), class);
            if matches!(class, SendClass::Multicast) {
              self.mcast_freshness.record_host(&emitted, accepted_at);
              self.mcast_spacing.record_host(&emitted, spaced_at);
              withdraw::merge_family_times(&mut self.last_any_mcast_spaced, spaced_at);
            }
            // The instance records are not. `self.records` names the NEW
            // instance, so `withdrawal_snapshot` would encode them under a name
            // that never carried them — they belong to the OLD name's detached
            // §10.1 goodbye instead.
            let instance = respond::EmittedRecords::with_emitted_subtypes(
              emitted.ptr(),
              emitted.srv(),
              emitted.txt(),
              std::vec::Vec::new(),
              std::vec::Vec::new(),
              emitted.emitted_subtypes().clone(),
              // The §6.1 NSEC is owned by the OLD instance name too, so it
              // travels with the instance half rather than with the addresses.
              emitted.nsec(),
            );
            if instance.is_empty() {
              // §7.1 trimmed every instance record: the old name put nothing in
              // any peer cache, so it has nothing to withdraw.
              return None;
            }
            // The old name's exposure is per family for the same reason the
            // live latch is: only the families that ACCEPTED this datagram put
            // these instance records in a peer cache, so only they owe the old
            // name's §10.1 goodbye and only they can hold an echo of it.
            let instance = withdraw::per_family_instance(&instance, delivery.delivered_on());
            // …and its MULTICAST half is the same projection over a datagram
            // that actually went to the group, or nothing at all. A §6.7 legacy
            // reply parked across a rename put the old name's records in one
            // resolver's cache — so the detached goodbye still owes them — and
            // put no copy of them on the group, so no echo of them exists.
            let instance_multicast = match class {
              SendClass::Multicast => instance.clone(),
              SendClass::Unicast => [
                respond::EmittedRecords::default(),
                respond::EmittedRecords::default(),
              ],
            };
            match &mut self.rename_goodbye_handoff {
              Some(h) => {
                for (held, new) in h.owned.iter_mut().zip(&instance) {
                  held.merge_instance(new);
                }
                for (held, new) in h.multicast.iter_mut().zip(&instance_multicast) {
                  held.merge_instance(new);
                }
              }
              // The endpoint drains the handoff at the rename itself, and a
              // parked confirm lands after that by construction, so installing
              // a fresh one is the ordinary case rather than the exception. The
              // endpoint drains again at the end of this confirm — see the
              // drain section on `note_transmit_outcome` — so the fresh handoff
              // is enqueued here rather than waiting for the next timeout.
              None => {
                self.rename_goodbye_handoff = Some(RenameGoodbyeHandoff {
                  records,
                  owned: instance,
                  multicast: instance_multicast,
                });
              }
            }
          }
        }
      }
    }
    None
  }

  /// Update `pending_probe_defense` after any delivered multicast transmit.
  fn settle_pending_probe_defense_after_mcast(
    &mut self,
    now: I,
    emitted: &respond::EmittedRecords,
    delivered_on: [bool; 2],
    no_socket: [bool; 2],
    attempted: Option<[bool; 2]>,
  ) {
    let was_defense = attempted.is_some();
    let (shrank, defense_copy) = {
      let Some(ref mut defense) = self.pending_probe_defense else {
        return;
      };
      let [d4, d6] = delivered_on;
      let [ns4, ns6] = no_socket;
      let [ref mut f4, ref mut f6] = defense.failed_at;
      match attempted {
        Some([a4, a6]) => {
          if d4 || ns4 {
            *f4 = None;
          } else if a4 {
            *f4 = Some(now);
          }
          if d6 || ns6 {
            *f6 = None;
          } else if a6 {
            *f6 = Some(now);
          }
        }
        None => {
          if d4 || ns4 {
            *f4 = None;
          }
          if d6 || ns6 {
            *f6 = None;
          }
        }
      }
      let [p4, p6] = &mut defense.per_family;
      let s4 = if ns4 && !p4.is_empty() {
        *p4 = withdraw::ProbeDefenseRecords::default();
        true
      } else if d4 {
        p4.subtract_emitted(&self.records, emitted)
      } else {
        false
      };
      let s6 = if ns6 && !p6.is_empty() {
        *p6 = withdraw::ProbeDefenseRecords::default();
        true
      } else if d6 {
        p6.subtract_emitted(&self.records, emitted)
      } else {
        false
      };
      if defense.is_empty() {
        self.pending_probe_defense = None;
        return;
      }
      if !was_defense && defense.due > now {
        return;
      }
      if was_defense && !(s4 || s6) {
        defense.prefer_v6 = !defense.prefer_v6;
      }
      (s4 || s6, *defense)
    };
    let [d4, d6] = delivered_on;
    let [f4, f6] = defense_copy.failed_at;
    let [allow_v4, allow_v6] = match attempted {
      Some([a4, a6]) => [(d4 || !a4) && f4 != Some(now), (d6 || !a6) && f6 != Some(now)],
      None => [f4 != Some(now), f6 != Some(now)],
    };
    let [p4, p6] = defense_copy.per_family;
    let imm_v4 = allow_v4
      && !p4.is_empty()
      && !self
        .mcast_spacing
        .filter_probe_defense_for_family(
          &self.records,
          p4,
          crate::transmit::Family::V4,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          now,
        )
        .0
        .is_empty();
    let imm_v6 = allow_v6
      && !p6.is_empty()
      && !self
        .mcast_spacing
        .filter_probe_defense_for_family(
          &self.records,
          p6,
          crate::transmit::Family::V6,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          now,
        )
        .0
        .is_empty();
    let until = defense_copy.until;
    if (shrank || !was_defense) && (imm_v4 || imm_v6) {
      if let Some(ref mut d) = self.pending_probe_defense {
        d.due = now;
        if imm_v4 && !imm_v6 {
          d.prefer_v6 = false;
        } else if imm_v6 && !imm_v4 {
          d.prefer_v6 = true;
        }
      }
      return;
    }
    let (any_ready, earliest_floor) = self.probe_defense_schedule_bounds(&defense_copy, now);
    let next_due = if !any_ready {
      earliest_floor.filter(|&f| f <= until)
    } else {
      next_strict_deadline(now, Duration::from_millis(50), until)
    };
    match next_due {
      Some(due) => {
        if let Some(ref mut d) = self.pending_probe_defense {
          d.due = due;
        }
      }
      None => self.pending_probe_defense = None,
    }
  }

  /// Update `pending_probe_defense` after a multicast all-miss. Unrelated
  /// misses clear absent-socket buckets only and never consume or discard a
  /// pending probe defense.
  fn settle_pending_probe_defense_after_all_miss(
    &mut self,
    now: I,
    no_socket: [bool; 2],
    attempted: Option<[bool; 2]>,
  ) {
    let (a4, a6, defense_copy) = {
      let Some(ref mut defense) = self.pending_probe_defense else {
        return;
      };
      let [ns4, ns6] = no_socket;
      let [p4, p6] = &mut defense.per_family;
      if ns4 {
        *p4 = withdraw::ProbeDefenseRecords::default();
      }
      if ns6 {
        *p6 = withdraw::ProbeDefenseRecords::default();
      }
      if defense.is_empty() {
        self.pending_probe_defense = None;
        return;
      }
      let Some([a4, a6]) = attempted else {
        return;
      };
      let [ref mut f4, ref mut f6] = defense.failed_at;
      if a4 && !ns4 {
        *f4 = Some(now);
      }
      if a6 && !ns6 {
        *f6 = Some(now);
      }
      defense.prefer_v6 = !defense.prefer_v6;
      (a4, a6, *defense)
    };
    let [ns4, ns6] = no_socket;
    let [f4, f6] = defense_copy.failed_at;
    let [p4, p6] = defense_copy.per_family;
    let alt_v4 = !a4
      && !ns4
      && f4 != Some(now)
      && !p4.is_empty()
      && !self
        .mcast_spacing
        .filter_probe_defense_for_family(
          &self.records,
          p4,
          crate::transmit::Family::V4,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          now,
        )
        .0
        .is_empty();
    let alt_v6 = !a6
      && !ns6
      && f6 != Some(now)
      && !p6.is_empty()
      && !self
        .mcast_spacing
        .filter_probe_defense_for_family(
          &self.records,
          p6,
          crate::transmit::Family::V6,
          self.sibling_host_a_spaced,
          self.sibling_host_aaaa_spaced,
          now,
        )
        .0
        .is_empty();
    if alt_v4 || alt_v6 {
      if let Some(ref mut d) = self.pending_probe_defense {
        d.due = now;
        d.prefer_v6 = !alt_v4;
        if now > d.until {
          d.until = now;
        }
      }
      return;
    }
    let until = defense_copy.until;
    match next_strict_deadline(now, Duration::from_millis(50), until) {
      Some(due) => {
        if let Some(ref mut d) = self.pending_probe_defense {
          d.due = due;
        }
      }
      None => self.pending_probe_defense = None,
    }
  }

  /// Update `pending_rescue` after any delivered multicast transmit
  /// (announcement, ordinary response, probe defense, or rescue), keeping
  /// bucket selection and RFC 6762 §6 post-handoff pacing aligned per RRset
  /// and per family so a blocked family's or RRset's floor never strands an
  /// already-eligible follow-up.
  fn settle_pending_rescue_after_mcast(
    &mut self,
    now: I,
    emitted: &respond::EmittedRecords,
    delivered_on: [bool; 2],
    no_socket: [bool; 2],
    attempted: Option<[bool; 2]>,
  ) {
    let was_rescue = attempted.is_some();
    let (shrank, should_repace, rescue_copy) = {
      let Some(ref mut rescue) = self.pending_rescue else {
        return;
      };
      let [any_shrank, p4_shrank, p6_shrank] =
        rescue.subtract(&self.records, emitted, delivered_on, no_socket);
      let [d4, d6] = delivered_on;
      let [ns4, ns6] = no_socket;
      let [ref mut f4, ref mut f6] = rescue.failed_at;
      match attempted {
        Some([a4, a6]) => {
          if d4 || ns4 {
            *f4 = None;
          } else if a4 {
            *f4 = Some(now);
          }
          if d6 || ns6 {
            *f6 = None;
          } else if a6 {
            *f6 = Some(now);
          }
        }
        None => {
          if d4 || ns4 {
            *f4 = None;
          }
          if d6 || ns6 {
            *f6 = None;
          }
        }
      }
      if rescue.is_empty() {
        self.pending_rescue = None;
        return;
      }
      let shrank = any_shrank || p4_shrank || p6_shrank;
      let [ref p4, ref p6] = rescue.per_family;
      if shrank {
        if p4_shrank && !p4.is_empty() {
          rescue.bucket_cursor = 0;
        } else if p6_shrank && !p6.is_empty() {
          rescue.bucket_cursor = 1;
        } else if any_shrank && !rescue.any_family.is_empty() {
          rescue.bucket_cursor = 2;
        }
      } else if was_rescue {
        rescue.bucket_cursor = match rescue.bucket_cursor {
          0 => 1,
          1 => 2,
          _ => 0,
        };
      }
      let should_repace = was_rescue || rescue.due <= now;
      (shrank, should_repace, rescue.clone())
    };
    if !should_repace {
      return;
    }
    let [d4, d6] = delivered_on;
    let [f4, f6] = rescue_copy.failed_at;
    let [can_v4, can_v6] = match attempted {
      Some([a4, a6]) => [(d4 || !a4) && f4 != Some(now), (d6 || !a6) && f6 != Some(now)],
      None => [f4 != Some(now), f6 != Some(now)],
    };
    let imm4 = can_v4 && self.rescue_has_ready_on(&rescue_copy, now, [true, false]);
    let imm6 = can_v6 && self.rescue_has_ready_on(&rescue_copy, now, [false, true]);
    if (shrank || !was_rescue) && (imm4 || imm6) {
      if let Some(ref mut rescue) = self.pending_rescue {
        rescue.due = now;
        if imm4 && !imm6 {
          rescue.bucket_cursor = 0;
        } else if imm6 && !imm4 {
          rescue.bucket_cursor = 1;
        }
      }
      return;
    }
    let until = rescue_copy.until;
    let (any_ready_now, earliest_floor, _) = self.rescue_schedule_bounds(&rescue_copy, now);
    let next_due = if !any_ready_now {
      earliest_floor.filter(|&f| f <= until)
    } else {
      next_strict_deadline(now, Duration::from_millis(100), until)
    };
    match next_due {
      Some(due) => {
        if let Some(ref mut rescue) = self.pending_rescue {
          rescue.due = due;
        }
      }
      None => self.pending_rescue = None,
    }
  }

  /// Update `pending_rescue` after a multicast all-miss (`!any_delivered()`),
  /// rotating across diverged buckets and advancing strictly past `now` up to
  /// `rescue.until` so coarse clocks can never spin. Unrelated misses clear
  /// absent-socket buckets only and never consume or discard a due rescue.
  fn settle_pending_rescue_after_all_miss(
    &mut self,
    now: I,
    no_socket: [bool; 2],
    any_gate_shut: bool,
    attempted: Option<[bool; 2]>,
  ) {
    let (a4, a6, rescue_copy) = {
      let Some(ref mut rescue) = self.pending_rescue else {
        return;
      };
      let [ns4, ns6] = no_socket;
      let [p4, p6] = &mut rescue.per_family;
      if ns4 {
        *p4 = RescueRecords::default();
      }
      if ns6 {
        *p6 = RescueRecords::default();
      }
      if rescue.is_empty() {
        self.pending_rescue = None;
        return;
      }
      let Some([a4, a6]) = attempted else {
        return;
      };
      let [ref mut f4, ref mut f6] = rescue.failed_at;
      if a4 && !ns4 {
        *f4 = Some(now);
      }
      if a6 && !ns6 {
        *f6 = Some(now);
      }
      rescue.bucket_cursor = match rescue.bucket_cursor {
        0 => 1,
        1 => 2,
        _ => 0,
      };
      (a4, a6, rescue.clone())
    };
    let [ns4, ns6] = no_socket;
    let [f4, f6] = rescue_copy.failed_at;
    let alt_v4 =
      !a4 && !ns4 && f4 != Some(now) && self.rescue_has_ready_on(&rescue_copy, now, [true, false]);
    let alt_v6 =
      !a6 && !ns6 && f6 != Some(now) && self.rescue_has_ready_on(&rescue_copy, now, [false, true]);
    if alt_v4 || alt_v6 {
      if let Some(ref mut rescue) = self.pending_rescue {
        rescue.due = now;
        rescue.bucket_cursor = if alt_v4 { 0 } else { 1 };
        if now > rescue.until {
          rescue.until = now;
        }
      }
      return;
    }
    let until = rescue_copy.until;
    let gate_floor = if any_gate_shut {
      let (any_ready_now, earliest_floor, _) = self.rescue_schedule_bounds(&rescue_copy, now);
      if any_ready_now {
        None
      } else {
        earliest_floor.filter(|&f| f > now && f <= until)
      }
    } else {
      None
    };
    let next_due =
      gate_floor.or_else(|| next_strict_deadline(now, Duration::from_millis(100), until));
    match next_due {
      Some(due) => {
        if let Some(ref mut rescue) = self.pending_rescue {
          rescue.due = due;
        }
      }
      None => self.pending_rescue = None,
    }
  }

  /// Void the LIFECYCLE meaning of a live commit token at a regression to
  /// [`ServiceState::Init`], capturing WHOSE records the parked datagram put on
  /// the wire.
  ///
  /// The capture has to happen HERE, at the regression, because the fact does not
  /// survive to confirm time: by then `records` names the new instance,
  /// `goodbye` has been reset, and `rename_goodbye_handoff` has very likely
  /// already been drained — the endpoint takes it at the rename, while a parked
  /// confirm lands later by construction. A token that only knew it was stale
  /// could tell that it must not advance, but not whose records it exposed,
  /// which is the one fact that decides between withdrawing them and stranding
  /// them in every peer cache on the link.
  ///
  /// The token is REWRITTEN, never dropped. The single-token slot is what matches
  /// one confirm to one datagram by ordering: clearing it would let
  /// `poll_transmit` stamp a fresh token that the parked datagram's confirm then
  /// resolves against the wrong send.
  ///
  /// `renamed_from` is the OLD instance name's records when the regression
  /// RENAMES (cloned before `ServiceRecords::set_instance`), and `None` when the
  /// name is unchanged.
  ///
  /// # Two regressions in a row
  ///
  /// Safe by construction: `poll_transmit` returns `Ok(None)` while a token is
  /// live, so between two regressions no datagram is produced and no confirm can
  /// arrive. The second regression therefore finds exactly the token the first
  /// rewrote, over an unchanged `goodbye` — in particular a rename that follows a
  /// rename finds `goodbye.any_instance()` still `false` from the first, installs
  /// no competing handoff, and leaves the older name's capture intact. Only a
  /// SAME-name capture needs updating when a rename follows it, since the name it
  /// referred to has just been left behind.
  pub(super) fn stale_live_commit_token(&mut self, renamed_from: Option<ServiceRecords>) {
    self.mcast_sub_kind = MulticastSubKind::Ordinary;
    let (fact, emitted) = match self.awaiting_confirm.take() {
      None => return,
      Some(AwaitingConfirm::Probe) => (StaleWireFact::Probe, None),
      Some(AwaitingConfirm::Announcement(e)) => (
        StaleWireFact::Announcement,
        // An unsolicited announcement is §6 multicast by construction.
        Some((e, SendClass::Multicast)),
      ),
      Some(AwaitingConfirm::Response(e, kas, class)) => (StaleWireFact::Response(kas), Some((e, class))),
      // The §9 meta-PTR names the SERVICE TYPE, which no instance rename or
      // same-name revert touches, and it latches no ownership at all. Nothing
      // about it can go stale, so it is put back exactly as it was.
      Some(token @ AwaitingConfirm::MetaResponse) => {
        self.awaiting_confirm = Some(token);
        return;
      }
      // Already voided by an earlier regression. Its wire fact is unchanged; only
      // a rename moves its records, and only if they were attributed to the name
      // being renamed away from.
      Some(AwaitingConfirm::Stale { fact, records }) => {
        let records = match (records, renamed_from) {
          (StaleRecords::SameName { emitted, class }, Some(records)) => StaleRecords::OldName {
            records,
            emitted,
            class,
          },
          (records, _) => records,
        };
        self.awaiting_confirm = Some(AwaitingConfirm::Stale { fact, records });
        return;
      }
    };
    let records = match (emitted, renamed_from) {
      (None, _) => StaleRecords::None,
      (Some((emitted, class)), None) => StaleRecords::SameName { emitted, class },
      (Some((emitted, class)), Some(records)) => StaleRecords::OldName {
        records,
        emitted,
        class,
      },
    };
    self.awaiting_confirm = Some(AwaitingConfirm::Stale { fact, records });
  }

  /// Re-arm `lifecycle_deadline` on the rung the RFC 6762 §8.3 partial ladder has
  /// already earned, DISCARDING whatever schedule the phase change pre-armed.
  ///
  /// Only an EXCUSED advance OUT OF PROBING needs this. The phase moves without
  /// the family that kept missing and re-arms on the fresh phase's own schedule —
  /// `announce_deadline`'s flat 1 s — while the served family has been climbing the
  /// doubling ladder all along. §8.3 forbids the next unsolicited response from
  /// coming sooner than the last one did, so the flat interval is the wrong one and
  /// the earned rung replaces it.
  ///
  /// A streak of zero means the ladder is not engaged (the patience bound was
  /// spent on probes, which are questions and take no rung), so the advance's own
  /// deadline stands unchanged.
  pub(super) fn arm_on_partial_ladder(&mut self, now: I) {
    if self.partial_announce_streak == 0 {
      return;
    }
    self.lifecycle_deadline =
      partial_announce_deadline(now, self.partial_announce_streak, self.records.ttl_secs());
  }

  /// Apply the core's per-family patience to one ANNOUNCEMENT confirm and record
  /// what each family did with it.
  ///
  /// The anchors are maintained here, beside the counter they are read with, so
  /// the two can never describe different rounds. Their rules are the presence
  /// trichotomy, one clause each:
  ///
  /// * **Delivered** — this family's peers have a fresh copy of the records, so
  ///   its TTL race restarts now.
  /// * **Missed** — the anchor stands, and the growing gap is precisely what pulls
  ///   the next announcement in. An UNANCHORED family is anchored here instead:
  ///   that is the runtime `Unobligated` → obligated transition (a socket that
  ///   just appeared), and it is owed its first refresh within one interval, not
  ///   immediately and not never.
  /// * **Unobligated** — no socket, so nothing is owed and nothing may be stale.
  ///   Clearing it is also what makes the transition above detectable.
  pub(super) fn classify_announcement(&mut self, now: I, delivery: TransmitDelivery) -> PhaseAdvance {
    let advance = classify_advance(&mut self.partial_rounds, delivery);
    for (anchor, family) in self
      .last_delivered
      .iter_mut()
      .zip(delivery.families().iter())
    {
      match family {
        FamilyDelivery::Delivered => *anchor = Some(now),
        FamilyDelivery::Missed => {
          if anchor.is_none() {
            *anchor = Some(now);
          }
        }
        FamilyDelivery::Unobligated => *anchor = None,
      }
    }
    advance
  }

  /// Install the deadline for the next §8.3 unsolicited response after a confirm
  /// that reached at least one family.
  ///
  /// ONE composed rule covers every such confirm: **the phase's own schedule,
  /// pulled in to whenever the stalest obligated family in good standing is next
  /// owed a refresh, and never sooner than §8.3's one-second minimum.**
  ///
  /// The phase's own schedule is the §8.3 spacing — the doubling ladder while
  /// announcing, the periodic refresh once `Established` — and the per-family
  /// term is the TTL bound. Composing them subsumes the two separate re-arms
  /// this would otherwise need, each of which is wrong on its own:
  ///
  /// * an honest-partial re-arm that climbs the ladder to keep the served
  ///   family's spacing legal, but measures staleness per ROUND, so alternating
  ///   families each fall a full interval behind;
  /// * an excused re-arm that REPLACES `Established`'s pre-armed periodic
  ///   deadline with the earned rung so the missing family is not stranded a
  ///   whole refresh interval away. Under the composed rule a family in good
  ///   standing pulls the deadline in by itself, and one that has spent the
  ///   core's patience is deliberately not chased — chasing it is what floods
  ///   the healthy family at the one-second floor.
  ///
  /// `Established` is where the ladder retires: the announcement burst is over,
  /// the periodic refresh is the rate limit, and the ladder's cap was that same
  /// rate all along.
  pub(super) fn arm_announcement(&mut self, now: I, advance: PhaseAdvance) {
    let ttl_secs = self.records.ttl_secs();
    let base = match self.state {
      ServiceState::Established => {
        // A non-announcing responder's §8.3 startup burst is its LAST
        // unsolicited traffic: peers' copies of the records are left to expire
        // at the TTL, after which the service is findable only by explicit
        // query.  No deadline means the lifecycle never fires again.
        if !self.re_announce {
          self.lifecycle_deadline = None;
          return;
        }
        re_announce_deadline(now, ttl_secs)
      }
      ServiceState::Announcing(_) => match advance {
        PhaseAdvance::Partial => {
          partial_announce_deadline(now, self.partial_announce_streak, ttl_secs)
        }
        PhaseAdvance::Covered | PhaseAdvance::Excused if self.partial_announce_streak > 0 => {
          partial_announce_deadline(now, self.partial_announce_streak, ttl_secs)
        }
        // A delivery, or an excusal off the bottom rung, keeps the schedule the
        // phase change itself just armed.
        _ => self.lifecycle_deadline,
      },
      _ => return,
    };
    let due = stalest_refresh_due(&self.last_delivered, &self.partial_rounds, ttl_secs);
    self.lifecycle_deadline = compose_announce_deadline(now, base, due);
  }

  /// The [`TransmitObligation`] of the datagram whose commit token is currently
  /// stamped — the tag [`Self::poll_transmit`] hands the driver.
  ///
  /// A pure function of the token, so the tag always describes what
  /// [`Self::note_transmit_outcome`] will actually do with the confirm. A
  /// datagram that stamped NO token obligates nothing at all (the confirm is a
  /// no-op), so it reports `OneShot`.
  #[inline]
  pub(super) fn stamped_obligation(&self) -> TransmitObligation {
    match &self.awaiting_confirm {
      Some(token) => token.obligation(),
      None => TransmitObligation::OneShot,
    }
  }

  /// The per-family minimum gap of the datagram whose commit token is
  /// currently stamped — the value [`Self::poll_transmit`] hands the driver on
  /// [`Transmit::min_family_gap`].
  ///
  /// A pure function of the token, for the same reason [`Self::stamped_obligation`]
  /// is. A datagram that stamped NO token is fire-and-forget and ungated.
  #[inline]
  pub(super) fn stamped_min_family_gap(&self) -> Duration {
    match self.mcast_sub_kind {
      MulticastSubKind::Rescue { min_gap, .. } => return min_gap,
      MulticastSubKind::ProbeDefense { .. } => return Duration::ZERO,
      MulticastSubKind::Ordinary => {}
    }
    match &self.awaiting_confirm {
      Some(token) => token.min_family_gap(),
      None => Duration::ZERO,
    }
  }
}
