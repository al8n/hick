//! Service withdrawal (TTL=0 goodbye) lifecycle.

use super::*;

impl<I, R, P> Endpoint<I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  cfg_heap! {
    /// Mint the next monotonic [`WithdrawalToken`]. Never reused.
    pub(crate) fn mint_withdrawal_token(&mut self) -> WithdrawalToken {
      let t = WithdrawalToken(self.next_withdrawal_token);
      self.next_withdrawal_token = self.next_withdrawal_token.saturating_add(1);
      t
    }

    /// Begin terminal withdrawal for `handle`.
    ///
    /// Enqueues ONE route-attached withdrawal item for the current (live /
    /// re-announced) name. The OLD instance name of an in-flight §9 rename is NOT
    /// handled here — a rename hands its old-name goodbye off the instant it
    /// happens (the driver calls [`Self::enqueue_rename_withdrawal`] after
    /// the tick that renamed), so it is already its own INDEPENDENT
    /// detached item. A teardown DURING the rename window is therefore simply two
    /// independent single-name items — that earlier detached old-name one plus this
    /// route-attached current-name one: the two never share a
    /// schedule or a datagram, so the old-name goodbye can never be starved by the
    /// current one nor dropped because their combined message overflowed `scratch`.
    ///
    /// # Route retention
    ///
    /// The route is **kept** in `self.services`: the name guard continues to
    /// reject a same-name re-registration while the route-attached item is in
    /// flight.  `services_active` is **not** decremented here — that happens in
    /// [`Self::drain_completed_withdrawals`] when that item completes.
    ///
    /// # Timing
    ///
    /// The item's `next_at` is set to `now` so its first goodbye fires
    /// immediately. `ceiling_at` is `now + WITHDRAWAL_CEILING` (2 s) — if a
    /// sequence has not completed by then it is force-finished to avoid pinning the
    /// name slot indefinitely.
    ///
    /// # Idempotency
    ///
    /// If a route-attached item already exists for `handle` (`route ==
    /// Some(handle)`) the call is a no-op: a driver may retire the same service
    /// more than once (e.g. an encode-failure escalation on an already-cancelled
    /// service) and must not enqueue a duplicate. If `handle` has no registered
    /// route the call is likewise a silent no-op.
    ///
    /// # Contract
    ///
    /// `snapshot` must be taken with no datagram outstanding — i.e. after the
    /// service's last [`Self::poll_service_transmit`] was confirmed. A snapshot
    /// taken mid-flight omits the records that datagram is about to place in
    /// peer caches, and this goodbye can only withdraw what the snapshot names.
    pub(crate) fn begin_withdrawal(
      &mut self,
      handle: ServiceHandle,
      snapshot: crate::service::WithdrawalSnapshot,
      now: I,
    ) {
      // Locate the route.
      let route_key = self
        .services
        .iter()
        .find(|(_, route)| route.handle() == handle)
        .map(|(k, _)| k);
      let Some(key) = route_key else { return };

      // Idempotency: a route-attached item already exists for this handle → do not
      // enqueue a second (a driver may retire the same service more than once).
      if self
        .withdrawals
        .iter()
        .any(|(_, w)| w.route == Some(handle))
      {
        return;
      }

      let Some(route) = self.services.get_mut(key) else {
        return;
      };
      route.withdrawing = true;
      // Positive-TTL work still queued on the state machine is DISCARDED, not
      // merely left unreachable. The snapshot taken a moment ago names what
      // peers hold, so anything emitted after it — a queued first announcement,
      // a §6.7 legacy reply, a periodic re-announce — would put records in peer
      // caches that this goodbye cannot mention and nothing else will retract.
      // See `Endpoint::unregister_service` for the whole rule and the accessors
      // it closes.
      route.proto.quiesce_for_withdrawal();
      // Transfer any pending shared-host (A / AAAA) rescue obligation to a
      // surviving eligible same-host sibling before retiring this route so
      // unregistering the selected sender cannot discard another sibling's
      // live address rescue.
      self.drain_host_rescue_handoff(key);

      // next_at = now (first send fires immediately); ceiling_at = now +
      // WITHDRAWAL_CEILING (hard anti-pin deadline).
      let ceiling_at = now.checked_add_duration(WITHDRAWAL_CEILING).unwrap_or(now);
      let grace_until = now.checked_add_duration(CACHE_FLUSH_GRACE);

      // Route-attached item: the CURRENT (live / re-announced) name.
      // A family owes a goodbye iff IT actually advertised an instance record or
      // a host address; otherwise `0`, so the next `drain_completed_withdrawals`
      // frees the name at once with no spurious goodbye and no 2 s ceiling wait.
      //
      // PER FAMILY, not per item. A fan-out is two sends and either may be
      // refused, so an announcement IPv6 never carried put nothing in an IPv6
      // peer's cache — and a TTL=0 goodbye sent there would retract records this
      // endpoint never advertised on that family, which can cache-flush a peer's
      // matching shared record. That is the same over-withdrawal class the
      // per-record `EmittedRecords` granularity closes, one dimension over.
      let current_owed = owed_per_family(&snapshot.owned);

      let crate::service::WithdrawalSnapshot {
        records,
        owned,
        multicast,
      } = snapshot;

      let token = self.mint_withdrawal_token();
      self.withdrawals.push((
        token,
        WithdrawalItem {
          records,
          owned,
          multicast,
          owed: current_owed,
          next_at: [now, now],
          ceiling_at,
          grace_until,
          final_attempt: [false, false],
          offered: [false, false],
          nsec_owed: [0, 0],
          nsec_next_at: [now, now],
          nsec_final_attempt: [false, false],
          nsec_offered: [false, false],
          route: Some(handle),
          // Route-attached: already holds its name via the route table (the
          // duplicate-name scan in `try_register_service`), so the detached-only
          // name hold does not apply.
          holds_name: false,
        },
      ));

      debug!(
        target: "mdns_proto::endpoint",
        handle = handle.raw(),
        "begin_withdrawal: route held, goodbye schedule queued"
      );
    }

    /// Enqueue a DETACHED withdrawal item for the OLD instance name of a §9
    /// conflict rename (the renamed-away old name's TTL=0 goodbye).
    ///
    /// Called from [`Self::handle_service_timeout`] and
    /// [`Self::unregister_service`] with the handoff the renaming `Service` left
    /// behind (the old name's records + the per-record ownership of what it
    /// advertised).
    /// This models the old-name goodbye as an INDEPENDENT single-name withdrawal
    /// item — its own per-family debt, schedule, ceiling, and loss-resilience
    /// resends — exactly like a teardown's detached item. A teardown DURING the
    /// rename window is therefore simply two independent items (this detached
    /// old-name one, plus the route-attached current-name one from
    /// [`Self::begin_withdrawal`]); neither can starve the other nor be dropped
    /// because their combined message overflowed `scratch`.
    ///
    /// The item holds NO route (it frees nothing and is reported to nobody on
    /// completion) and NO host addresses (a rename never withdraws host A/AAAA —
    /// the host name is invariant across an instance rename). It is a **no-op when
    /// the handoff owned nothing** (the old name never advertised an instance
    /// record, so there is nothing for peers to evict).
    ///
    /// # It also RELINQUISHES the old name's record set
    ///
    /// A §9 rename is one of the two points at which this endpoint stops
    /// publishing a set it recently put on the wire, so the old name's records
    /// are retained here — at the rename, not when this
    /// item finishes — for
    /// [`EndpointConfig::relinquished_retention`](crate::EndpointConfig::relinquished_retention),
    /// so a delayed echo of them cannot be adjudicated against whatever takes
    /// the vacated name. The item's own residency is not enough on its own: a
    /// SURVIVING rename's detached goodbye is reclaim-cancelled by
    /// [`Self::note_service_transmit_outcome`] the moment a service fully announces
    /// that same name, which is precisely the moment a replacement has taken it
    /// and the evidence is most needed.
    pub(crate) fn enqueue_rename_withdrawal(
      &mut self,
      handoff: crate::service::RenameGoodbyeHandoff,
      now: I,
      holds_name: bool,
    ) {
      let crate::service::RenameGoodbyeHandoff {
        records,
        owned,
        multicast,
      } = handoff;
      // RETAIN FIRST, and independently of whether an item is owed. The two
      // questions differ: a goodbye retracts what peers CACHE, the screen
      // disowns what we TRANSMITTED, and the §6.1 instance NSEC is transmitted
      // without being retractable. A §7.1-filtered response that emitted only
      // host addresses put the old name's NSEC on the wire and nothing this
      // goodbye can withdraw, so keying the retention on `owned.is_empty()`
      // would drop exactly that echo's evidence.
      //
      // NO HOST ADDRESSES: a rename replaces the INSTANCE name and the host name
      // is invariant, so the live service still publishes its addresses and
      // `Service::classify_host_rdata` recognises their echoes itself. Retaining
      // them here would screen a GENUINE peer's A/AAAA conflict at a host name
      // this endpoint still holds. The handoff carries none, so the exposure
      // pair goes across whole.
      //
      // THE SCREEN'S HALF, not the goodbye's. `owned` says which records a peer
      // may hold from us and therefore what this goodbye must retract; only
      // `multicast` says which bytes could still be echoing back, and only that
      // question is the retention list's.
      self.retain_relinquished(records.clone(), multicast.clone(), now);
      // Nothing for peers to evict on either family → no item.
      let owed = owed_per_family(&owned);
      if owed == [0, 0] {
        return;
      }
      let ceiling_at = now.checked_add_duration(WITHDRAWAL_CEILING).unwrap_or(now);
      let grace_until = now.checked_add_duration(CACHE_FLUSH_GRACE);
      let token = self.mint_withdrawal_token();
      self.withdrawals.push((
        token,
        WithdrawalItem {
          records,
          owned,
          multicast,
          owed,
          next_at: [now, now],
          ceiling_at,
          grace_until,
          final_attempt: [false, false],
          offered: [false, false],
          nsec_owed: [0, 0],
          nsec_next_at: [now, now],
          nsec_final_attempt: [false, false],
          nsec_offered: [false, false],
          route: None,
          // A rename-COLLISION teardown's old name must be retracted before reuse
          // (the dead service has no live re-announcer); a SURVIVING rename's old
          // name stays reclaimable.
          holds_name,
        },
      ));
      debug!(
        target: "mdns_proto::endpoint",
        "enqueue_rename_withdrawal: detached old-name goodbye queued"
      );
    }

    /// Pump one due withdrawal datagram.  Mirrors [`Self::poll_query_transmit`]:
    /// the driver sends the returned datagram (fanned to every bound family) and
    /// then confirms it via [`Self::note_withdrawal_result`].
    ///
    /// Encodes a SINGLE `WithdrawalItem`'s TTL=0 goodbye per call. For a
    /// route-attached item (`route == Some`) a host address is withdrawn ONLY if no
    /// OTHER live route still advertises it — same-host sibling retention is
    /// recomputed FRESH each call from the route table, so siblings joining or
    /// leaving during the multi-round window are always honoured. A detached item
    /// (`route == None`) holds no host addresses, so retention does not apply and
    /// its goodbye is purely instance-only (the renamed-away old name).
    ///
    /// # Independent single-name items
    ///
    /// A teardown DURING a still-draining §9 rename owes goodbyes for TWO names —
    /// but each is its OWN item with its OWN per-family debt and schedule, so they
    /// are emitted as SEPARATE datagrams chosen independently by this scan. That
    /// fixes two bugs at the root:
    ///   * a rename-ONLY teardown still emits the old name (it is a separate
    ///     detached item that owes a full budget, never folded into an empty
    ///     current item); and
    ///   * neither datagram can be "combined too large" — each carries one name, so
    ///     two names that each fit `scratch` individually are BOTH emitted even when
    ///     their combined message would not, and an unencodable item never starves
    ///     the other.
    ///
    /// # Retained-only / empty items do not head-of-line block
    ///
    /// A route-attached item can have NOTHING left to put on the wire — it owns no
    /// instance records and every host address it advertised is still retained by
    /// a LIVE same-host sibling.  Such an item is COMPLETED in place
    /// (`owed = [0, 0]`, freed by the next [`Self::drain_completed_withdrawals`])
    /// and the scan CONTINUES, rather than returning `None`.  Completing it at once
    /// is correct: a live sibling legitimately still advertises those addresses, and
    /// when that sibling later leaves ITS own item withdraws them.  Returning `None`
    /// here would (a) leave the item due forever — re-waking `poll_timeout` until its
    /// 2 s ceiling — and (b) stop the driver's `while let Some(..)` pump loop,
    /// starving any later same-time item that genuinely needs a TTL=0 goodbye.
    ///
    /// # An encode failure ADVANCES the item rather than blocking
    ///
    /// If the goodbye encoder returns an error for the chosen item (e.g. its
    /// goodbye does not fit `scratch`), this does NOT return
    /// `None` — that would leave the failing item first-due at this `now`
    /// and stop the driver pump loop before later due items are reached.
    /// Instead the failing item's `next_at` is pushed past `now`
    /// (`now + WITHDRAWAL_RETRY_BACKOFF`, its debt budget intact) and the scan
    /// CONTINUES, so another item that genuinely has an emittable goodbye is still
    /// served this pass.  The 2 s ceiling remains the backstop for an item
    /// whose goodbye can never be encoded.  The loop still terminates: every
    /// iteration either returns a datagram, completes an item, or pushes one
    /// past `now`.
    ///
    /// # The round names the families it is FOR
    ///
    /// An item stays selectable while EITHER family still owes, so a round chosen
    /// for one family's sake is not a round the other one needs.
    /// [`WithdrawalTransmit::debt`] is what says which is which, and a driver must
    /// offer the datagram only to the families it names: a paid family's peers
    /// have already dropped the records, so another copy retracts nothing. §10.1
    /// permits the repeats, but with one family paid and the other retrying on the
    /// short backoff they arrive at that backoff's cadence rather than the §10.1
    /// interval, for as long as the item lives.
    ///
    /// Whatever a driver reports for a family this names as owing nothing is
    /// discarded — see [`Self::note_withdrawal_result`].
    ///
    /// Returns the [`WithdrawalTransmit`] describing the first due item that
    /// actually has records to emit, or `None` when no due item has anything to
    /// send (the empty/retained-only ones having been marked complete; the
    /// encode-failing ones having been pushed past `now`).
    pub fn poll_withdrawal_transmit(
      &mut self,
      now: I,
      scratch: &mut [u8],
    ) -> Option<WithdrawalTransmit> {
      loop {
        // Select the due item + lane with the earliest outstanding `next_at`
        // across its due family(ies) (first index, Primary before NsecOnly,
        // breaks ties deterministically), so an item or family repeatedly
        // hitting short backoff never starves an earlier-due sibling, family,
        // or separated NSEC lane when polling periodically.
        struct DueCandidate<I> {
          idx: usize,
          token: WithdrawalToken,
          route: Option<ServiceHandle>,
          lane: WithdrawalLane,
          due_v4: Option<bool>,
          due_v6: Option<bool>,
          next_v4: I,
          next_v6: I,
          earliest: I,
        }
        let mut best: Option<DueCandidate<I>> = None;
        for (idx, (tok, w)) in self.withdrawals.iter().enumerate() {
          for (lane, owed, next_at, final_attempt) in [
            (WithdrawalLane::Primary, w.owed, w.next_at, w.final_attempt),
            (
              WithdrawalLane::NsecOnly,
              w.nsec_owed,
              w.nsec_next_at,
              w.nsec_final_attempt,
            ),
          ] {
            let [o4, o6] = owed;
            let [n4, n6] = next_at;
            let [f4, f6] = final_attempt;
            let d4 = family_due(o4, n4, f4, w.ceiling_at, now);
            let d6 = family_due(o6, n6, f6, w.ceiling_at, now);
            let earliest = match (d4, d6) {
              (Some(_), Some(_)) => n4.min(n6),
              (Some(_), None) => n4,
              (None, Some(_)) => n6,
              (None, None) => continue,
            };
            if best.as_ref().is_none_or(|b| earliest < b.earliest) {
              best = Some(DueCandidate {
                idx,
                token: *tok,
                route: w.route,
                lane,
                due_v4: d4,
                due_v6: d6,
                next_v4: n4,
                next_v6: n6,
                earliest,
              });
            }
          }
        }
        let DueCandidate {
          idx,
          token,
          route,
          lane,
          due_v4,
          due_v6,
          next_v4,
          next_v6,
          ..
        } = best?;

        if lane == WithdrawalLane::NsecOnly {
          let offer = [due_v4.is_some(), due_v6.is_some()];
          let is_final = [due_v4 == Some(true), due_v6 == Some(true)];
          let (debt, encoded, snapshot) = {
            let Self {
              services,
              withdrawals,
              ..
            } = self;
            let (_, w) = withdrawals.get(idx)?;
            let [no4, no6] = w.nsec_owed;
            let [off4, off6] = offer;
            let debt = FamilyDebt::new([if off4 { no4 } else { 0 }, if off6 { no6 } else { 0 }]);
            // Clear cache-flush on TTL=0 NSEC whenever another live route owns
            // this instance name (e.g. a same-name replacement publishing a
            // different NSEC bitmap), so no peer can flush the live route's
            // distinct NSEC under RFC 6762 §10.2.
            let flush_nsec = !services.iter().any(|(_, r)| {
              !r.withdrawing
                && Some(r.handle()) != route
                && r.name().same_owner(w.records.instance())
            });
            let encoded = crate::service::write_goodbye(
              &w.records,
              scratch,
              false,
              false,
              false,
              &crate::service::EmittedSubtypes::None,
              true,
              core::iter::empty(),
              core::iter::empty(),
              true,
              true,
              flush_nsec,
            );
            let snap = encoded.is_ok().then(|| OutstandingWithdrawalOffer {
              route: w.route,
              records: w.records.clone(),
              lane: WithdrawalLane::NsecOnly,
              offer,
              emitted: crate::service::EmittedRecords::new(
                false,
                false,
                false,
                std::vec::Vec::new(),
                std::vec::Vec::new(),
                false,
                true,
              ),
              retracted_a: std::vec::Vec::new(),
              retracted_aaaa: std::vec::Vec::new(),
              ceiling_at: w.ceiling_at,
            });
            (debt, encoded, snap)
          };
          match encoded {
            Ok(len) => {
              if let Some((_, w)) = self.withdrawals.get_mut(idx) {
                w.offered = [false, false];
                w.nsec_offered = offer;
                let [fin4, fin6] = is_final;
                let [wnf4, wnf6] = &mut w.nsec_final_attempt;
                *wnf4 |= fin4;
                *wnf6 |= fin6;
              }
              if let Some(snap) = snapshot {
                self.record_outstanding_withdrawal_offer(token, snap);
              }
              return Some(WithdrawalTransmit::new(
                crate::service::multicast_dst(),
                len,
                token,
                debt,
              ));
            }
            Err(_) => {
              self.advance_lane_after_encode_failure(
                idx,
                now,
                WithdrawalLane::NsecOnly,
                offer,
                is_final,
              );
              continue;
            }
          }
        }

        // Sibling-retained host addresses, recomputed per transport family each
        // round into owned Vecs (releasing the `self.services` borrow before we
        // read the item + write `scratch`). An address some OTHER live
        // same-host route confirmed-advertised on family F must NOT be
        // withdrawn on family F, while remaining retractable on the other
        // family if no sibling advertised it there. ONLY a route-attached item
        // withdraws host addresses; a detached item has empty host lists.
        let [retained_v4, retained_v6] = match route {
          Some(handle) => self.sibling_retained_addrs_by_family(handle),
          None => [std::vec::Vec::new(), std::vec::Vec::new()],
        };

        // Check per-family retractable content under a scoped borrow, zeroing
        // any due family whose entire remaining exposure is retained by a live
        // same-family sibling so nothing empty is ever emitted.
        let (has_v4, has_v6, same_payload) = {
          let (_, w) = self.withdrawals.get(idx)?;
          let [ref owned_v4, ref owned_v6] = w.owned;
          let hv4 = due_v4.is_some() && family_has_retractable(owned_v4, &retained_v4);
          let hv6 = due_v6.is_some() && family_has_retractable(owned_v6, &retained_v6);
          let same = hv4
            && hv6
            && same_goodbye_payload(&w.records, owned_v4, &retained_v4, owned_v6, &retained_v6);
          (hv4, hv6, same)
        };

        if (due_v4.is_some() && !has_v4) || (due_v6.is_some() && !has_v6) {
          if let Some((_, w)) = self.withdrawals.get_mut(idx) {
            if due_v4.is_some() && !has_v4 {
              let [o4, _] = &mut w.owed;
              *o4 = 0;
              let [off4, _] = &mut w.offered;
              *off4 = false;
            }
            if due_v6.is_some() && !has_v6 {
              let [_, o6] = &mut w.owed;
              *o6 = 0;
              let [_, off6] = &mut w.offered;
              *off6 = false;
            }
            if w.owed == [0, 0] {
              w.next_at = [now, now];
              if w.nsec_owed == [0, 0] {
                w.nsec_next_at = [now, now];
              }
            }
          }
          // Rescan after clearing a retained-only family's debt so its earlier
          // `next_at` cannot carry the other family ahead of an earlier-due
          // sibling item.
          continue;
        }

        // Choose which families receive this encoded datagram:
        // - Both due with identical effective payloads -> one shared dual-stack
        //   datagram (`offer = [true, true]`).
        // - Both due with distinct payloads -> select the family with the
        //   earliest `next_at` (IPv4 breaks ties deterministically) so periodic
        //   retries on one family cannot starve the other until the ceiling.
        // - Only one due -> emit for that family alone.
        let offer = if same_payload {
          [true, true]
        } else if has_v4 && has_v6 {
          if next_v4 <= next_v6 {
            [true, false]
          } else {
            [false, true]
          }
        } else if has_v4 {
          [true, false]
        } else {
          [false, true]
        };
        let is_final = [
          offer.first().copied().unwrap_or(false) && due_v4 == Some(true),
          offer.get(1).copied().unwrap_or(false) && due_v6 == Some(true),
        ];

        let (debt, encoded, snapshot) = {
          let Self {
            services,
            withdrawals,
            ..
          } = self;
          let (_, w) = withdrawals.get(idx)?;
          let [o4, o6] = w.owed;
          let [off4, off6] = offer;
          let [ref owned_v4, ref owned_v6] = w.owned;
          let debt = FamilyDebt::new([if off4 { o4 } else { 0 }, if off6 { o6 } else { 0 }]);
          let (target, retained_for_target) = if off4 {
            (owned_v4, &retained_v4)
          } else {
            (owned_v6, &retained_v6)
          };
          // Clear cache-flush on host A/AAAA whenever a live sibling retains
          // any address of that RRtype on this family, so RFC 6762 §10.2 does
          // not evict the sibling's surviving address.
          let flush_a = !retained_for_target.iter().any(core::net::IpAddr::is_ipv4);
          let flush_aaaa = !retained_for_target.iter().any(core::net::IpAddr::is_ipv6);
          // Clear cache-flush on TTL=0 unique instance records (SRV, TXT, NSEC)
          // whenever another live route owns this instance name (e.g. a
          // same-name replacement publishing changed RDATA inside RFC 6762
          // §10.2's 1-second grace window), so peers evict only the stale old
          // identity without flushing the live replacement's records.
          let flush_instance = !services.iter().any(|(_, r)| {
            !r.withdrawing && Some(r.handle()) != route && r.name().same_owner(w.records.instance())
          });
          let encoded = crate::service::write_goodbye(
            &w.records,
            scratch,
            target.ptr(),
            target.srv(),
            target.txt(),
            target.emitted_subtypes(),
            target.nsec(),
            target
              .a_slice()
              .iter()
              .copied()
              .filter(|ip| !retained_for_target.contains(&core::net::IpAddr::V4(*ip))),
            target
              .aaaa_slice()
              .iter()
              .copied()
              .filter(|ip| !retained_for_target.contains(&core::net::IpAddr::V6(*ip))),
            flush_a,
            flush_aaaa,
            flush_instance,
          );
          let snap = encoded.is_ok().then(|| {
            let retracted_a = target
              .a_slice()
              .iter()
              .copied()
              .filter(|ip| !retained_for_target.contains(&core::net::IpAddr::V4(*ip)))
              .collect();
            let retracted_aaaa = target
              .aaaa_slice()
              .iter()
              .copied()
              .filter(|ip| !retained_for_target.contains(&core::net::IpAddr::V6(*ip)))
              .collect();
            OutstandingWithdrawalOffer {
              route: w.route,
              records: w.records.clone(),
              lane: WithdrawalLane::Primary,
              offer,
              emitted: target.clone(),
              retracted_a,
              retracted_aaaa,
              ceiling_at: w.ceiling_at,
            }
          });
          (debt, encoded, snap)
        };
        match encoded {
          Ok(len) => {
            if let Some((_, w)) = self.withdrawals.get_mut(idx) {
              w.nsec_offered = [false, false];
              w.offered = offer;
              let [fin4, fin6] = is_final;
              let [wf4, wf6] = &mut w.final_attempt;
              *wf4 |= fin4;
              *wf6 |= fin6;
            }
            if let Some(snap) = snapshot {
              self.record_outstanding_withdrawal_offer(token, snap);
            }
            return Some(WithdrawalTransmit::new(
              crate::service::multicast_dst(),
              len,
              token,
              debt,
            ));
          }
          Err(crate::error::EncodeError::BufferTooSmall(_)) => {
            // If the combined goodbye (positive records + trailing NSEC)
            // overflowed `scratch`, split NSEC into its independent withdrawal
            // lane so neither positive records nor the TTL=0 NSEC are discarded
            // when a prior announcement + KAS-filtered response unioned them.
            let mut split_any = false;
            if let Some((_, w)) = self.withdrawals.get_mut(idx) {
              let [off4, off6] = offer;
              let [owned4, owned6] = &mut w.owned;
              let [o4, o6] = w.owed;
              let [n4, n6] = w.next_at;
              let [f4, f6] = w.final_attempt;
              let [no4, no6] = &mut w.nsec_owed;
              let [nn4, nn6] = &mut w.nsec_next_at;
              let [nf4, nf6] = &mut w.nsec_final_attempt;
              if off4 && owned4.nsec() && family_has_positive(owned4, &retained_v4) {
                owned4.clear_nsec();
                *no4 = (*no4).max(o4);
                *nn4 = n4;
                *nf4 = f4;
                split_any = true;
              }
              if off6 && owned6.nsec() && family_has_positive(owned6, &retained_v6) {
                owned6.clear_nsec();
                *no6 = (*no6).max(o6);
                *nn6 = n6;
                *nf6 = f6;
                split_any = true;
              }
            }
            if split_any {
              continue;
            }
            self.advance_after_encode_failure(idx, now, offer, is_final);
            continue;
          }
          Err(_) => {
            self.advance_after_encode_failure(idx, now, offer, is_final);
            continue;
          }
        }
      }
    }

    /// Encode-failure scan-progress for the primary lane of one withdrawal item.
    pub(crate) fn advance_after_encode_failure(
      &mut self,
      idx: usize,
      now: I,
      offer: [bool; 2],
      is_final: [bool; 2],
    ) {
      self.advance_lane_after_encode_failure(idx, now, WithdrawalLane::Primary, offer, is_final);
    }

    /// Encode-failure scan-progress for one withdrawal item lane.
    ///
    /// Pushes only the families attempted in `offer` past `now` (or marks their
    /// `final_attempt` flag when past ceiling) so an unencodable goodbye cannot
    /// head-of-line block other items, the other lane, or the other family's
    /// distinct payload.
    fn advance_lane_after_encode_failure(
      &mut self,
      idx: usize,
      now: I,
      lane: WithdrawalLane,
      offer: [bool; 2],
      is_final: [bool; 2],
    ) {
      let Some((_, w)) = self.withdrawals.get_mut(idx) else {
        return;
      };
      w.offered = [false, false];
      w.nsec_offered = [false, false];
      let [off4, off6] = offer;
      let [fin4, fin6] = is_final;
      let ([n4, n6], [f4, f6]) = match lane {
        WithdrawalLane::Primary => (&mut w.next_at, &mut w.final_attempt),
        WithdrawalLane::NsecOnly => (&mut w.nsec_next_at, &mut w.nsec_final_attempt),
      };
      let next_due = next_schedule_after(now, WITHDRAWAL_RETRY_BACKOFF, w.ceiling_at);
      for (offered, final_flag, next_at, final_attempt) in
        [(off4, fin4, n4, f4), (off6, fin6, n6, f6)]
      {
        if !offered {
          continue;
        }
        if final_flag {
          *final_attempt = true;
          continue;
        }
        if let Some(due) = next_due {
          *next_at = due;
        } else {
          *next_at = w.ceiling_at;
          *final_attempt = true;
        }
      }
    }


    /// Test-only: install what a confirmed service transmit would have mirrored
    /// into the route, without driving a real send.
    ///
    /// [`Self::note_service_transmit_outcome`] does this from a live confirm, and
    /// is where the shipped path is exercised. The rules these fixtures are about
    /// — sibling host-address retention, and the reclaim-cancel of a superseded
    /// detached goodbye — turn on the route state, not on how it got there, and
    /// reaching it through a real confirm would mean driving a whole §8.3
    /// announcement just to set two vectors and a flag.
    ///
    /// `fully_announced` is the ALL-delivered fact, exactly as
    /// [`Service::has_fully_announced`](crate::service::Service::has_fully_announced)
    /// reports it: only that gates the reclaim, because only for a link the
    /// announcement actually reached does §10.2's cache-flush supersede the stale
    /// records the goodbye exists to retract.
    /// Gated to match its only callers in `endpoint/tests.rs`, whose `mod tests;`
    /// declaration carries this same predicate.
    #[cfg(all(test, feature = "std", feature = "slab"))]
    pub(crate) fn note_service_announced_for_test(
      &mut self,
      handle: ServiceHandle,
      fully_announced: bool,
      a: &[Ipv4Addr],
      aaaa: &[Ipv6Addr],
    ) {
      let (name, has_subtypes) = {
        let Some((_, route)) = self.services.iter_mut().find(|(_, r)| r.handle() == handle) else {
          return;
        };
        for slot in &mut route.advertised_a {
          slot.clear();
          slot.extend_from_slice(a);
        }
        for slot in &mut route.advertised_aaaa {
          slot.clear();
          slot.extend_from_slice(aaaa);
        }
        (route.name().clone(), !route.subtypes.is_empty())
      };
      if fully_announced {
        let full = crate::service::EmittedRecords::new(
          true,
          true,
          true,
          std::vec::Vec::new(),
          std::vec::Vec::new(),
          has_subtypes,
          true,
        );
        self.reclaim_detached_goodbyes(handle, &name, &full, [None, None], true);
      }
    }

    /// Retire everything a fully-announced replacement at `name` SUPERSEDES of
    /// the reclaimable detached goodbyes still draining for that name — and keep
    /// what it does not.
    ///
    /// # An announcement retracts nothing it does not itself carry
    ///
    /// Deleting the whole item would rest on the reasoning that a complete
    /// §10.2 announcement of the same name leaves the old goodbye nothing to do.
    /// That holds for some of its records and not others:
    ///
    /// * the SRV and the TXT are UNIQUE at the instance name and the replacement
    ///   announces them with the cache-flush bit, so its own answer supersedes
    ///   the stale one — nothing left to retract;
    /// * the service-type PTR is SHARED, but the replacement asserts the
    ///   IDENTICAL record (same browse owner, and rdata is the instance name the
    ///   two share), so the cached entry is not stale at all — retracting it
    ///   would delete a record the replacement is currently publishing;
    /// * a REMOVED SUBTYPE PTR is neither. It is shared, so it carries no
    ///   cache-flush bit and nothing supersedes it implicitly; it is owned by a
    ///   `<sub>._sub.<type>` browse name the replacement does not publish, so no
    ///   answer of the replacement's carries it at all. RFC 6762 §10.1's TTL=0
    ///   goodbye is the ONLY way it is ever retracted. Deleting the item while it
    ///   still owes a family leaves that family's peers listing the instance
    ///   under a subtype it no longer has, for the full positive TTL.
    ///
    /// So the item is NARROWED to the shared PTRs the replacement's own record
    /// set does not assert, and drains its remaining per-family debt for those
    /// alone. When nothing survives the narrowing — the ordinary case, since
    /// most renames keep their subtypes and most services have none — the item is
    /// removed outright.
    ///
    /// # What the narrowing costs the relinquished screen: nothing
    ///
    /// A narrowed item stops answering [`Self::relinquished_asserts`] for the
    /// SRV / TXT / NSEC identities, since those are read out of the same
    /// exposure. That is not a loss:
    /// [`Self::enqueue_rename_withdrawal`] retains the old name's whole record
    /// set at the RENAME — up front, unconditionally, and for the full
    /// [`EndpointConfig::relinquished_retention`](crate::EndpointConfig::relinquished_retention)
    /// — precisely because a surviving rename's goodbye can be reclaimed long
    /// before that. The alternative, deleting the item, answers for nothing at
    /// all, so this direction cannot be the worse one.
    ///
    /// A no-op unless something is actually draining for `name`: the common
    /// announce confirm never reads the replacement's record set.
    pub(crate) fn reclaim_detached_goodbyes(
      &mut self,
      handle: ServiceHandle,
      name: &Name,
      emitted: &crate::service::EmittedRecords,
      accepted_at: [Option<I>; 2],
      past_grace_override: bool,
    ) {
      if accepted_at.iter().all(Option::is_none) && !past_grace_override {
        return;
      }
      if !self
        .withdrawals
        .iter()
        .any(|(_, item)| reclaimable_for(item, name))
      {
        return;
      }
      // WHAT THE REPLACEMENT ITSELF ASSERTS — its service type, subtype browse
      // names, SRV, TXT, and §6.1 instance NSEC bitmap. The route was resolved a
      // moment ago by the caller, so this cannot miss; if it ever did,
      // cancelling nothing is the safe answer.
      let Some((_, route)) = self.services.iter().find(|(_, r)| r.handle() == handle) else {
        return;
      };
      let repl_records = route.proto.records().clone();
      let emitted_subtypes = resolved_subtypes(&repl_records, emitted.emitted_subtypes());
      self.withdrawals.retain_mut(|(_, item)| {
        if !reclaimable_for(item, name) {
          return true;
        }
        let same_type_ptr = item
          .records
          .service_type()
          .same_owner(repl_records.service_type());
        let same_srv = crate::service::respond::same_srv_rdata(&item.records, &repl_records);
        let same_txt = crate::service::respond::same_txt_rdata(&item.records, &repl_records);
        let same_nsec = crate::service::respond::same_nsec_bitmap(&item.records, &repl_records);
        let configured_subtypes = item.records.subtype_names();
        for ((((half, mcast), (debt, offered)), (nsec_debt, nsec_off)), fam_at) in item
          .owned
          .iter_mut()
          .zip(item.multicast.iter_mut())
          .zip(item.owed.iter_mut().zip(item.offered.iter_mut()))
          .zip(item.nsec_owed.iter_mut().zip(item.nsec_offered.iter_mut()))
          .zip(accepted_at)
        {
          if !past_grace_override && fam_at.is_none() {
            continue;
          }
          // Identical RDATA records are retired immediately on the delivered
          // family so the predecessor goodbye never deletes the live
          // replacement's records. Changed unique identities (SRV, TXT, NSEC)
          // are protected from cache-flush during RFC 6762 §10.2's 1-second
          // grace window, so they keep draining explicitly with TTL=0
          // (cache-flush=false) until a confirmed multicast send emits that
          // RRtype at or after `grace_until`.
          let past_grace = past_grace_override
            || fam_at.is_some_and(|at| item.grace_until.is_some_and(|g| at >= g));
          let clear_ptr = emitted.ptr() && same_type_ptr;
          let clear_srv = emitted.srv() && (same_srv || past_grace);
          let clear_txt = emitted.txt() && (same_txt || past_grace);
          let clear_nsec = emitted.nsec() && (same_nsec || past_grace);
          half.clear_superseded(
            clear_ptr,
            clear_srv,
            clear_txt,
            configured_subtypes,
            emitted_subtypes,
            clear_nsec,
          );
          mcast.clear_superseded(
            clear_ptr,
            clear_srv,
            clear_txt,
            configured_subtypes,
            emitted_subtypes,
            clear_nsec,
          );
          // A family left with nothing to retract owes no further round, and
          // must not be sent one: it would carry the OTHER family's surviving
          // PTR or NSEC as a TTL=0 record this family never advertised, which
          // is the over-withdrawal `owed_per_family` closes at the item's
          // birth.
          if half.is_empty() {
            *debt = 0;
            *offered = false;
          }
          if clear_nsec {
            *nsec_debt = 0;
            *nsec_off = false;
          }
        }
        // Kept only while some family still owes a record the replacement's
        // confirmed multicast traffic has not superseded.
        item.owed != [0, 0] || item.nsec_owed != [0, 0]
      });
    }

    /// Host addresses that a LIVE same-host SIBLING route (any non-withdrawing
    /// route other than `handle`'s) still ADVERTISES — these must be RETAINED (not
    /// withdrawn) by `handle`'s goodbye, since another live service still owns
    /// them in peer caches.  This is the per-driver `retained_host_addrs` scan,
    /// centralised here where the endpoint holds every route's advertised set.
    ///
    /// Two exclusions matter for correctness:
    ///   * `route.withdrawing` siblings are SKIPPED — a sibling that is itself
    ///     leaving owns nothing to retain (e.g. a simultaneous same-host shutdown:
    ///     neither service must pin the shared address for the other).
    ///   * the CONFIRMED-ADVERTISED set (`advertised_a`/`advertised_aaaa`) is used,
    ///     NOT the configured `a_addrs`/`aaaa_addrs` — a registered-but-never-
    ///     announced sibling has configured addresses but advertised none, so it
    ///     retains nothing.
    pub(crate) fn sibling_retained_addrs_by_family(
      &self,
      handle: ServiceHandle,
    ) -> [std::vec::Vec<core::net::IpAddr>; 2] {
      let Some(host) = self
        .services
        .iter()
        .find_map(|(_, r)| (r.handle() == handle).then(|| r.host().clone()))
      else {
        return [std::vec::Vec::new(), std::vec::Vec::new()];
      };
      let mut retained_v4 = std::vec::Vec::new();
      let mut retained_v6 = std::vec::Vec::new();
      for (_, route) in self.services.iter() {
        if route.handle() != handle && !route.withdrawing && route.host().same_owner(&host) {
          let [a_v4, a_v6] = route.advertised_a();
          retained_v4.extend(a_v4.iter().copied().map(core::net::IpAddr::V4));
          retained_v6.extend(a_v6.iter().copied().map(core::net::IpAddr::V4));
          let [aaaa_v4, aaaa_v6] = route.advertised_aaaa();
          retained_v4.extend(aaaa_v4.iter().copied().map(core::net::IpAddr::V6));
          retained_v6.extend(aaaa_v6.iter().copied().map(core::net::IpAddr::V6));
        }
      }
      [retained_v4, retained_v6]
    }

    #[cfg(all(test, feature = "std", feature = "slab"))]
    pub(crate) fn sibling_retained_addrs(
      &self,
      handle: ServiceHandle,
    ) -> std::vec::Vec<core::net::IpAddr> {
      let [mut v4, v6] = self.sibling_retained_addrs_by_family(handle);
      for ip in v6 {
        if !v4.contains(&ip) {
          v4.push(ip);
        }
      }
      v4
    }

    /// Confirm the datagram most recently produced by
    /// [`Self::poll_withdrawal_transmit`] for `token`, reporting what EACH address
    /// family's transport did with it ([`FamilyAttempt`]) so withdrawal debt is
    /// tracked PER FAMILY. The token names exactly one `WithdrawalItem`, so no
    /// in-flight-part disambiguation is needed.
    ///
    /// The driver reports I/O-world facts; the core owns the spend / keep /
    /// write-off table they project onto — see `WithdrawalSend::project`, and note
    /// in particular that a PERMANENTLY-refused goodbye KEEPS its debt. Only an
    /// absent socket writes one off.
    ///
    /// `now` is the driver's own instant for this round, and unlike a positive-TTL
    /// confirm it is not folded from the attempts: what it re-arms is a §10.1
    /// resend SCHEDULE, a real-time spacing bound on one family's egress path, so
    /// it must be at or
    /// AFTER the round's last syscall rather than at the earliest acceptance. The
    /// two anchors are wrong in opposite directions and are not interchangeable.
    ///
    /// # A family that owed nothing is MASKED
    ///
    /// A driver offers the round only to the families
    /// [`WithdrawalTransmit::debt`] named, so it must invent SOME report for a
    /// family it withheld — no honest I/O fact describes "you told me it owed
    /// nothing". Whatever it invents is discarded here: a family whose debt was
    /// already zero when the round was handed out has its outcome ignored
    /// outright, so no laundering can cost a debt, spend a round, or count as
    /// progress. The mask is one-sided by construction — a driver that withholds a
    /// family which DID still owe loses that family one round, which the next
    /// schedule offers again.
    ///
    /// `next_at` re-arms at the full `WITHDRAWAL_INTERVAL` when a family made REAL
    /// progress this round — a `Sent` for a family that still OWED a goodbye
    /// (`owed[f] > 0` before this round). A `Sent` for an already-paid family
    /// (`owed[f] == 0`) is a redundant fan-out and is NOT progress: otherwise a
    /// paid v4 echoing `Sent` every round would keep re-arming at the full interval
    /// and starve a still-busy v6 of its short-backoff retry (risking a missed
    /// last-interval v6 recovery before the ceiling).  When no family made real
    /// progress (both `Retry`, or `Retry`+`WriteOff`, or only an already-paid family
    /// `Sent` while the other is busy) it re-arms at the short
    /// `WITHDRAWAL_RETRY_BACKOFF` so the still-owed family is retried soon rather
    /// than delayed a full interval.  Completion (every family's debt cleared, or the
    /// ceiling) is observed via `drain_completed_withdrawals`.
    ///
    /// An item therefore frees its route (route-attached) only once EVERY reachable
    /// family has withdrawn its records: v4-success while v6 stays busy does NOT
    /// complete it, so if v6 recovers before the 2 s ceiling its peers still receive
    /// the TTL=0 goodbye.
    ///
    /// No-op for an unknown token.
    pub fn note_withdrawal_result(
      &mut self,
      token: WithdrawalToken,
      now: I,
      v4: FamilyAttempt<I>,
      v6: FamilyAttempt<I>,
    ) {
      let taken_offer = self
        .outstanding_withdrawal_offers
        .iter()
        .position(|(t, _)| *t == token)
        .map(|pos| self.outstanding_withdrawal_offers.remove(pos).1);

      if let Some((_, w)) = self.withdrawals.iter_mut().find(|(t, _)| *t == token) {
        let offered_primary = core::mem::take(&mut w.offered);
        let offered_nsec = core::mem::take(&mut w.nsec_offered);
        let active = if offered_primary != [false, false] {
          Some((offered_primary, &mut w.owed, &mut w.next_at))
        } else if offered_nsec != [false, false] {
          Some((offered_nsec, &mut w.nsec_owed, &mut w.nsec_next_at))
        } else {
          None
        };
        if let Some((offered, lane_owed, lane_next_at)) = active {
          let mut progressed = false;
          // Apply outcomes only to families that were actually offered this
          // round AND still owe debt, preserving independent per-family retry
          // schedules when tailored single-family payloads or a separated NSEC
          // lane were emitted.
          for ((debt, attempt), was_offered) in lane_owed.iter_mut().zip([v4, v6]).zip(offered) {
            if !was_offered || *debt == 0 {
              continue;
            }
            match WithdrawalSend::project(attempt) {
              WithdrawalSend::Sent => {
                *debt = debt.saturating_sub(1);
                progressed = true;
              }
              WithdrawalSend::Retry => {}
              WithdrawalSend::WriteOff => *debt = 0,
            }
          }
          if *lane_owed == [0, 0] {
            // Every family's debt on this lane is settled: expose an immediate
            // deadline so a deadline-driven caller drains and frees the route
            // once both lanes settle without waiting another resend interval or
            // ceiling.
            *lane_next_at = [now, now];
            if w.owed == [0, 0] && w.nsec_owed == [0, 0] {
              w.next_at = [now, now];
              w.nsec_next_at = [now, now];
            }
          } else {
            let gap = if progressed {
              WITHDRAWAL_INTERVAL
            } else {
              WITHDRAWAL_RETRY_BACKOFF
            };
            let next_due = next_schedule_after(now, gap, w.ceiling_at).unwrap_or(w.ceiling_at);
            let [off4, off6] = offered;
            let [n4, n6] = lane_next_at;
            for (was_offered, next_at) in [(off4, n4), (off6, n6)] {
              if was_offered {
                *next_at = next_due;
              }
            }
          }
        }
      }

      if let Some(offer) = taken_offer {
        let [off4, off6] = offer.offer;
        let sent_on = [
          off4 && matches!(WithdrawalSend::project(v4), WithdrawalSend::Sent),
          off6 && matches!(WithdrawalSend::project(v6), WithdrawalSend::Sent),
        ];
        if sent_on != [false, false] {
          self.schedule_goodbye_rescues_for_offer(&offer, sent_on, now);
        }
      }
    }

    fn record_outstanding_withdrawal_offer(
      &mut self,
      token: WithdrawalToken,
      offer: OutstandingWithdrawalOffer<I>,
    ) {
      if let Some((_, slot)) = self
        .outstanding_withdrawal_offers
        .iter_mut()
        .find(|(t, _)| *t == token)
      {
        *slot = offer;
      } else {
        self.outstanding_withdrawal_offers.push((token, offer));
      }
    }

    /// Schedule targeted, RFC 6762 §6-paced §10.1 goodbye rescue reassertions
    /// for any live route holding unexpired multicast exposure of an identical
    /// record that `offer` just transmitted with TTL=0.
    ///
    /// Records whose unexpired exposure sits on the OPPOSITE transport from the
    /// goodbye enter the `any_family` bucket (rescuing dual-stack shared-cache
    /// peers), while records whose unexpired exposure sits on the SAME
    /// transport as the goodbye (intervening-reclaim race between
    /// `poll_withdrawal_transmit` and `note_withdrawal_result`) enter that
    /// transport's `per_family` bucket so each record is cleared only once
    /// confirmed on that transport.
    fn schedule_goodbye_rescues_for_offer(
      &mut self,
      offer: &OutstandingWithdrawalOffer<I>,
      sent_on: [bool; 2],
      now: I,
    ) {
      let [sent_v4, sent_v6] = sent_on;
      let classify = |fresh: [bool; 2]| -> (bool, bool, bool) {
        let [f4, f6] = fresh;
        let need_v4 = sent_v4 && f4;
        let need_v6 = sent_v6 && f6;
        let need_any = (sent_v4 && f6) || (sent_v6 && f4);
        (need_any, need_v4, need_v6)
      };
      let merge_times = |dst: &mut [Option<I>; 2], src: [Option<I>; 2]| {
        let [d4, d6] = dst;
        let [s4, s6] = src;
        if let Some(c) = s4 {
          *d4 = Some(match *d4 {
            Some(prev) if prev >= c => prev,
            _ => c,
          });
        }
        if let Some(c) = s6 {
          *d6 = Some(match *d6 {
            Some(prev) if prev >= c => prev,
            _ => c,
          });
        }
      };

      match offer.route {
        Some(handle) => {
          if offer.lane != WithdrawalLane::Primary {
            return;
          }
          // Shared-host A rescue: aggregate unexpired multicast exposure across
          // ALL live same-host siblings BEFORE classifying required transports
          // so one sibling's cross-family obligation can never shadow another
          // sibling's same-family requirement, then pick one deterministic
          // authoritative sender to rescue the COMPLETE distinct A RRset
          // (RFC 6762 §10.2) paced against every other sibling's latest send.
          if !offer.retracted_a.is_empty() {
            let mut fresh_v4 = false;
            let mut fresh_v6 = false;
            let mut chosen_key: Option<usize> = None;
            let mut chosen_has_rescue = false;
            let mut chosen_exposed = false;
            let mut chosen_raw = u32::MAX;
            for (key, r) in self.services.iter() {
              if r.withdrawing
                || r.handle() == handle
                || !r.host().same_owner(offer.records.host())
                || r.proto.records().a_addrs_slice().is_empty()
              {
                continue;
              }
              let mut sib_exposed = false;
              for ip in &offer.retracted_a {
                let [f4, f6] = r.proto.unexpired_multicast_a(*ip, now);
                fresh_v4 |= f4;
                fresh_v6 |= f6;
                sib_exposed |= f4 || f6;
              }
              if !r.proto.can_send_goodbye_rescue() {
                continue;
              }
              let has_rescue = r.proto.has_pending_rescue();
              let raw = r.handle().raw();
              let better = chosen_key.is_none()
                || (has_rescue && !chosen_has_rescue)
                || (has_rescue == chosen_has_rescue && sib_exposed && !chosen_exposed)
                || (has_rescue == chosen_has_rescue
                  && sib_exposed == chosen_exposed
                  && raw < chosen_raw);
              if better {
                chosen_key = Some(key);
                chosen_has_rescue = has_rescue;
                chosen_exposed = sib_exposed;
                chosen_raw = raw;
              }
            }
            let (need_any, need_v4, need_v6) = classify([fresh_v4, fresh_v6]);
            if (need_any || need_v4 || need_v6)
              && let Some(key) = chosen_key
            {
              let mut peer_sent = [None, None];
              for (k, r) in self.services.iter() {
                if k == key
                  || r.withdrawing
                  || r.handle() == handle
                  || !r.host().same_owner(offer.records.host())
                  || r.proto.records().a_addrs_slice().is_empty()
                {
                  continue;
                }
                merge_times(&mut peer_sent, r.proto.latest_multicast_a_spacing());
              }
              if let Some(r) = self.services.get_mut(key) {
                let mut any_rec = crate::service::RescueRecords::default();
                let mut v4_rec = crate::service::RescueRecords::default();
                let mut v6_rec = crate::service::RescueRecords::default();
                any_rec.a = need_any;
                v4_rec.a = need_v4;
                v6_rec.a = need_v6;
                r.proto.schedule_goodbye_rescue(
                  now,
                  any_rec,
                  [v4_rec, v6_rec],
                  peer_sent,
                  [None, None],
                );
              }
            }
          }
          // Shared-host AAAA rescue: symmetric complete-RRset aggregation.
          if !offer.retracted_aaaa.is_empty() {
            let mut fresh_v4 = false;
            let mut fresh_v6 = false;
            let mut chosen_key: Option<usize> = None;
            let mut chosen_has_rescue = false;
            let mut chosen_exposed = false;
            let mut chosen_raw = u32::MAX;
            for (key, r) in self.services.iter() {
              if r.withdrawing
                || r.handle() == handle
                || !r.host().same_owner(offer.records.host())
                || r.proto.records().aaaa_addrs_slice().is_empty()
              {
                continue;
              }
              let mut sib_exposed = false;
              for ip in &offer.retracted_aaaa {
                let [f4, f6] = r.proto.unexpired_multicast_aaaa(*ip, now);
                fresh_v4 |= f4;
                fresh_v6 |= f6;
                sib_exposed |= f4 || f6;
              }
              if !r.proto.can_send_goodbye_rescue() {
                continue;
              }
              let has_rescue = r.proto.has_pending_rescue();
              let raw = r.handle().raw();
              let better = chosen_key.is_none()
                || (has_rescue && !chosen_has_rescue)
                || (has_rescue == chosen_has_rescue && sib_exposed && !chosen_exposed)
                || (has_rescue == chosen_has_rescue
                  && sib_exposed == chosen_exposed
                  && raw < chosen_raw);
              if better {
                chosen_key = Some(key);
                chosen_has_rescue = has_rescue;
                chosen_exposed = sib_exposed;
                chosen_raw = raw;
              }
            }
            let (need_any, need_v4, need_v6) = classify([fresh_v4, fresh_v6]);
            if (need_any || need_v4 || need_v6)
              && let Some(key) = chosen_key
            {
              let mut peer_sent = [None, None];
              for (k, r) in self.services.iter() {
                if k == key
                  || r.withdrawing
                  || r.handle() == handle
                  || !r.host().same_owner(offer.records.host())
                  || r.proto.records().aaaa_addrs_slice().is_empty()
                {
                  continue;
                }
                merge_times(&mut peer_sent, r.proto.latest_multicast_aaaa_spacing());
              }
              if let Some(r) = self.services.get_mut(key) {
                let mut any_rec = crate::service::RescueRecords::default();
                let mut v4_rec = crate::service::RescueRecords::default();
                let mut v6_rec = crate::service::RescueRecords::default();
                any_rec.aaaa = need_any;
                v4_rec.aaaa = need_v4;
                v6_rec.aaaa = need_v6;
                r.proto.schedule_goodbye_rescue(
                  now,
                  any_rec,
                  [v4_rec, v6_rec],
                  [None, None],
                  peer_sent,
                );
              }
            }
          }
        }
        None => {
          for (_, r) in self.services.iter_mut() {
            if r.withdrawing || !r.name().same_owner(offer.records.instance()) {
              continue;
            }
            let (any_rec, v4_rec, v6_rec) = {
              let repl_rec = r.proto.records();
              let mut any_rec = crate::service::RescueRecords::default();
              let mut v4_rec = crate::service::RescueRecords::default();
              let mut v6_rec = crate::service::RescueRecords::default();
              match offer.lane {
                WithdrawalLane::NsecOnly => {
                  if crate::service::respond::same_nsec_bitmap(&offer.records, repl_rec) {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_nsec(now));
                    any_rec.nsec |= a;
                    v4_rec.nsec |= f4;
                    v6_rec.nsec |= f6;
                  }
                }
                WithdrawalLane::Primary => {
                  if offer.emitted.ptr()
                    && offer
                      .records
                      .service_type()
                      .same_owner(repl_rec.service_type())
                  {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_ptr(now));
                    any_rec.ptr |= a;
                    v4_rec.ptr |= f4;
                    v6_rec.ptr |= f6;
                  }
                  if offer.emitted.srv()
                    && crate::service::respond::same_srv_rdata(&offer.records, repl_rec)
                  {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_srv(now));
                    any_rec.srv |= a;
                    v4_rec.srv |= f4;
                    v6_rec.srv |= f6;
                  }
                  if offer.emitted.txt()
                    && crate::service::respond::same_txt_rdata(&offer.records, repl_rec)
                  {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_txt(now));
                    any_rec.txt |= a;
                    v4_rec.txt |= f4;
                    v6_rec.txt |= f6;
                  }
                  if offer.emitted.nsec()
                    && crate::service::respond::same_nsec_bitmap(&offer.records, repl_rec)
                  {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_nsec(now));
                    any_rec.nsec |= a;
                    v4_rec.nsec |= f4;
                    v6_rec.nsec |= f6;
                  }
                  for sub in resolved_subtypes(&offer.records, offer.emitted.emitted_subtypes()) {
                    let (a, f4, f6) = classify(r.proto.unexpired_multicast_subtype(sub, now));
                    if a && !any_rec.subtypes.iter().any(|s| s.same_owner(sub)) {
                      any_rec.subtypes.push(sub.clone());
                    }
                    if f4 && !v4_rec.subtypes.iter().any(|s| s.same_owner(sub)) {
                      v4_rec.subtypes.push(sub.clone());
                    }
                    if f6 && !v6_rec.subtypes.iter().any(|s| s.same_owner(sub)) {
                      v6_rec.subtypes.push(sub.clone());
                    }
                  }
                }
              }
              (any_rec, v4_rec, v6_rec)
            };
            if !any_rec.is_empty() || !v4_rec.is_empty() || !v6_rec.is_empty() {
              r.proto.schedule_goodbye_rescue(
                now,
                any_rec,
                [v4_rec, v6_rec],
                [None, None],
                [None, None],
              );
            }
          }
        }
      }
    }

    /// Drain any pending shared-host (A / AAAA) rescue handoff stashed by the
    /// service at `key` (after withdrawal quiescing, rename, or conflict
    /// revert) and transfer it to a surviving eligible same-host sibling.
    pub(crate) fn drain_host_rescue_handoff(&mut self, key: usize) {
      let Some((host, handoff, a_spaced, aaaa_spaced)) =
        self.services.get_mut(key).and_then(|route| {
          route.proto.take_host_rescue_handoff().map(|h| {
            (
              route.host().clone(),
              h,
              route.proto.latest_multicast_a_spacing(),
              route.proto.latest_multicast_aaaa_spacing(),
            )
          })
        })
      else {
        return;
      };
      self.transfer_host_rescue_handoff(Some(key), &host, handoff, a_spaced, aaaa_spaced);
    }

    /// Transfer a [`crate::service::HostRescueHandoff`] to the best eligible
    /// surviving same-host sibling(s), preserving the original `due`, `until`,
    /// per-family masks, and post-handoff §6 spacing across all siblings.
    pub(crate) fn transfer_host_rescue_handoff(
      &mut self,
      exclude_key: Option<usize>,
      host: &Name,
      handoff: crate::service::HostRescueHandoff<I>,
      retiring_a_spaced: [Option<I>; 2],
      retiring_aaaa_spaced: [Option<I>; 2],
    ) {
      let merge_times = |dst: &mut [Option<I>; 2], src: [Option<I>; 2]| {
        let [d4, d6] = dst;
        let [s4, s6] = src;
        if let Some(c) = s4 {
          *d4 = Some(match *d4 {
            Some(prev) if prev >= c => prev,
            _ => c,
          });
        }
        if let Some(c) = s6 {
          *d6 = Some(match *d6 {
            Some(prev) if prev >= c => prev,
            _ => c,
          });
        }
      };
      if handoff.has_a() {
        let mut chosen_key: Option<usize> = None;
        let mut chosen_has_rescue = false;
        let mut chosen_raw = u32::MAX;
        for (k, r) in self.services.iter() {
          if Some(k) == exclude_key
            || r.withdrawing
            || !r.host().same_owner(host)
            || r.proto.records().a_addrs_slice().is_empty()
            || !r.proto.can_send_goodbye_rescue()
          {
            continue;
          }
          let has_rescue = r.proto.has_pending_rescue();
          let raw = r.handle().raw();
          let better = chosen_key.is_none()
            || (has_rescue && !chosen_has_rescue)
            || (has_rescue == chosen_has_rescue && raw < chosen_raw);
          if better {
            chosen_key = Some(k);
            chosen_has_rescue = has_rescue;
            chosen_raw = raw;
          }
        }
        if let Some(key) = chosen_key {
          let mut peer_a = retiring_a_spaced;
          for (k, r) in self.services.iter() {
            if k == key
              || Some(k) == exclude_key
              || r.withdrawing
              || !r.host().same_owner(host)
              || r.proto.records().a_addrs_slice().is_empty()
            {
              continue;
            }
            merge_times(&mut peer_a, r.proto.latest_multicast_a_spacing());
          }
          if let Some(r) = self.services.get_mut(key) {
            r.proto.adopt_host_rescue_handoff(
              handoff.any_a,
              handoff.v4_a,
              handoff.v6_a,
              false,
              false,
              false,
              handoff.due,
              handoff.until,
              peer_a,
              [None, None],
            );
          }
        }
      }
      if handoff.has_aaaa() {
        let mut chosen_key: Option<usize> = None;
        let mut chosen_has_rescue = false;
        let mut chosen_raw = u32::MAX;
        for (k, r) in self.services.iter() {
          if Some(k) == exclude_key
            || r.withdrawing
            || !r.host().same_owner(host)
            || r.proto.records().aaaa_addrs_slice().is_empty()
            || !r.proto.can_send_goodbye_rescue()
          {
            continue;
          }
          let has_rescue = r.proto.has_pending_rescue();
          let raw = r.handle().raw();
          let better = chosen_key.is_none()
            || (has_rescue && !chosen_has_rescue)
            || (has_rescue == chosen_has_rescue && raw < chosen_raw);
          if better {
            chosen_key = Some(k);
            chosen_has_rescue = has_rescue;
            chosen_raw = raw;
          }
        }
        if let Some(key) = chosen_key {
          let mut peer_aaaa = retiring_aaaa_spaced;
          for (k, r) in self.services.iter() {
            if k == key
              || Some(k) == exclude_key
              || r.withdrawing
              || !r.host().same_owner(host)
              || r.proto.records().aaaa_addrs_slice().is_empty()
            {
              continue;
            }
            merge_times(&mut peer_aaaa, r.proto.latest_multicast_aaaa_spacing());
          }
          if let Some(r) = self.services.get_mut(key) {
            r.proto.adopt_host_rescue_handoff(
              false,
              false,
              false,
              handoff.any_aaaa,
              handoff.v4_aaaa,
              handoff.v6_aaaa,
              handoff.due,
              handoff.until,
              [None, None],
              peer_aaaa,
            );
          }
        }
      }
    }

    /// Remove every withdrawal ITEM that has COMPLETED — either every family's
    /// resend budget is spent or written off (`owed == [0, 0]`), OR it has passed
    /// its anti-pin ceiling (`now >= ceiling_at`) AND its one final ceiling attempt
    /// has been made (`final_attempt`).
    ///
    /// For each completed item:
    ///   * a ROUTE-attached item (`route == Some(handle)`) frees its proto route —
    ///     releasing the name for re-registration and decrementing
    ///     `services_active` — and pushes `handle` into `out` so the driver can GC
    ///     its driver-side slot;
    ///   * a DETACHED item (`route == None`, a renamed-away old name) is simply
    ///     removed: it owns no route, holds no name, and is reported to NOBODY (push
    ///     nothing into `out`).
    ///
    /// Either way the item's record set is RETAINED as relinquished for
    /// [`EndpointConfig::relinquished_retention`](crate::EndpointConfig::relinquished_retention)
    /// first. This item was the last resident description of a set this endpoint
    /// put on the wire, and a route-attached one is about to release its owner
    /// names for re-registration — so without that hand-off a delayed
    /// positive-TTL echo of it would be adjudicated against its own successor.
    ///
    /// Call once per pump, after draining withdrawal transmits.
    ///
    /// The ceiling guarantees that an item whose families are permanently
    /// unreachable still completes (and a route-attached one releases its name) — a
    /// down family has no reachable peers to evict, so force-completing it is
    /// benign.
    ///
    /// The `final_attempt` conjunct gives an owed family ONE last
    /// goodbye AT the ceiling before the item is removed: an item that is past
    /// `ceiling_at` but still owes a family AND has not yet been final-attempted is
    /// NOT completed here — it is left for the very next `poll_withdrawal_transmit`,
    /// whose past-ceiling branch emits that final goodbye and sets `final_attempt`,
    /// after which this method removes it. The drivers always pump
    /// `poll_withdrawal_transmit` (then `note_withdrawal_result`) before this call,
    /// so the final attempt and the free happen within the same pump cycle. An
    /// unencodable / nothing-to-emit goodbye sets `final_attempt` (or zeroes `owed`)
    /// in `poll_withdrawal_transmit` too, so a route can never be pinned past the
    /// ceiling waiting for a final attempt that can't be made.
    pub fn drain_completed_withdrawals<E: Extend<ServiceHandle>>(&mut self, now: I, out: &mut E) {
      // Collect completed tokens first so the route/withdrawal removals below do
      // not fight the iteration borrow.
      let completed: std::vec::Vec<WithdrawalToken> = self
        .withdrawals
        .iter()
        .filter(|(_, w)| {
          let lane_done = |owed: [u8; 2], fin: [bool; 2]| {
            let [o4, o6] = owed;
            let [f4, f6] = fin;
            owed == [0, 0] || (now >= w.ceiling_at && (o4 == 0 || f4) && (o6 == 0 || f6))
          };
          lane_done(w.owed, w.final_attempt) && lane_done(w.nsec_owed, w.nsec_final_attempt)
        })
        .map(|(t, _)| *t)
        .collect();
      for token in completed {
        // Take the item out; a route-attached one frees its route + reports the
        // handle, a detached one just vanishes.
        let Some(pos) = self.withdrawals.iter().position(|(t, _)| *t == token) else {
          continue;
        };
        let (_, item) = self.withdrawals.remove(pos);
        if item.offered == [false, false] && item.nsec_offered == [false, false] {
          self
            .outstanding_withdrawal_offers
            .retain(|(t, _)| *t != token);
        }
        let route = item.route;
        // This item was the last resident copy of a record set this endpoint
        // asserted, and a route-attached one is about to release its owner names
        // for re-registration. Move the set into the relinquished list so a
        // delayed positive-TTL echo of it is still recognised as OURS by the
        // conflict fan-out — the successor at those names cannot recognise it.
        //
        // The item's own EXPOSURE goes with it, and the whole of it: these are
        // the sets `Service::withdrawal_snapshot` reported as confirmed-emitted,
        // so the row disowns exactly the records that were transmitted. A
        // never-announced service's item carries none, and `retain_relinquished`
        // then retains nothing at all rather than screening its whole configured
        // record set.
        self.retain_relinquished(item.records, item.multicast, now);
        let Some(handle) = route else {
          // Detached (renamed-away old name): no route, no name, report to nobody.
          continue;
        };
        // Free the proto route: releases the name and decrements services_active.
        let key = self
          .services
          .iter()
          .find(|(_, route)| route.handle() == handle)
          .map(|(k, _)| k);
        if let Some(k) = key {
          let removed = self.services.try_remove(k).is_some();
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          if removed {
            self.stats.decr_services_active(1);
          }
          #[cfg(not(all(feature = "stats", any(feature = "alloc", feature = "std"))))]
          let _ = removed;
        }
        out.extend(core::iter::once(handle));
      }
      // Sweep any abandoned unconfirmed withdrawal offers well past their
      // anti-pin ceiling so memory stays bounded if a caller never confirms.
      self.outstanding_withdrawal_offers.retain(|(_, offer)| {
        offer
          .ceiling_at
          .checked_add_duration(WITHDRAWAL_CEILING)
          .is_none_or(|expire_at| now < expire_at)
      });
    }
  }

  /// Test-only: the opaque token of the ROUTE-attached withdrawal item for
  /// `handle`, so a test can confirm/round-trip exactly that item's send. `None`
  /// if no route-attached item exists for `handle`.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn route_withdrawal_token(&self, handle: ServiceHandle) -> Option<WithdrawalToken> {
    self
      .withdrawals
      .iter()
      .find(|(_, w)| w.route == Some(handle))
      .map(|(t, _)| *t)
  }

  /// Test-only: confirm a round by the DEBT EFFECT it should have, rather than by
  /// the I/O outcome that projects onto it. The debt tests are about spend / keep
  /// / write-off; the projection has its own tests, which build attempts
  /// explicitly.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn note_withdrawal_sends(
    &mut self,
    token: WithdrawalToken,
    now: I,
    v4: WithdrawalSend,
    v6: WithdrawalSend,
  ) {
    // Unit tests that exercise the debt-table transitions directly (without a
    // preceding `poll_withdrawal_transmit`) have `w.offered == [false, false]`;
    // synthesize the pending-debt offer mask in this test-only helper so
    // production `note_withdrawal_result` strictly consumes recorded offers.
    if let Some((_, w)) = self.withdrawals.iter_mut().find(|(t, _)| *t == token)
      && w.offered == [false, false]
      && w.nsec_offered == [false, false]
    {
      let [o4, o6] = w.owed;
      if w.owed != [0, 0] {
        w.offered = [o4 > 0, o6 > 0];
      } else {
        let [no4, no6] = w.nsec_owed;
        w.nsec_offered = [no4 > 0, no6 > 0];
      }
    }
    self.note_withdrawal_result(token, now, v4.as_attempt(now), v6.as_attempt(now));
  }

  /// Test-only: confirm a send for the ROUTE-attached item of `handle` by looking
  /// up its token internally (a no-op if the item is gone). Lets handle-oriented
  /// tests spend a route withdrawal's debt without threading the token through.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn note_route_withdrawal_result(
    &mut self,
    handle: ServiceHandle,
    now: I,
    v4: WithdrawalSend,
    v6: WithdrawalSend,
  ) {
    if let Some(tok) = self.route_withdrawal_token(handle) {
      self.note_withdrawal_sends(tok, now, v4, v6);
    }
  }

  /// Test-only: the PER-FAMILY resend budget (`[v4, v6]`) of the ROUTE-attached
  /// withdrawal item for `handle` (the current-name goodbye), or `None` if no
  /// such item exists.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn route_withdrawal_owed(&self, handle: ServiceHandle) -> Option<[u8; 2]> {
    self
      .withdrawals
      .iter()
      .find(|(_, w)| w.route == Some(handle))
      .map(|(_, w)| {
        let [o4, o6] = w.owed;
        let [no4, no6] = w.nsec_owed;
        [o4.max(no4), o6.max(no6)]
      })
  }

  /// Test-only: the PER-FAMILY resend budget (`[v4, v6]`) of the DETACHED
  /// withdrawal item whose records name `instance` (the renamed-away old-name
  /// goodbye), or `None` if no such item exists.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn detached_withdrawal_owed_for(&self, instance: &Name) -> Option<[u8; 2]> {
    self
      .withdrawals
      .iter()
      .find(|(_, w)| {
        w.route.is_none()
          && w
            .records
            .instance()
            .as_str()
            .eq_ignore_ascii_case(instance.as_str())
      })
      .map(|(_, w)| {
        let [o4, o6] = w.owed;
        let [no4, no6] = w.nsec_owed;
        [o4.max(no4), o6.max(no6)]
      })
  }

  /// Test-only: the next scheduled send time of the ROUTE-attached withdrawal
  /// item for `handle`.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn route_withdrawal_next_at(&self, handle: ServiceHandle) -> Option<I> {
    self
      .withdrawals
      .iter()
      .find(|(_, w)| w.route == Some(handle))
      .map(|(_, w)| {
        let [o4, o6] = w.owed;
        let [n4, n6] = w.next_at;
        let [no4, no6] = w.nsec_owed;
        let [nn4, nn6] = w.nsec_next_at;
        let mut earliest: Option<I> = None;
        for (owed, next) in [(o4, n4), (o6, n6), (no4, nn4), (no6, nn6)] {
          if owed > 0 {
            earliest = Some(match earliest {
              Some(prev) if prev <= next => prev,
              _ => next,
            });
          }
        }
        earliest.unwrap_or_else(|| n4.min(n6).min(nn4).min(nn6))
      })
  }
}

cfg_heap! {
  /// Is `item` a RECLAIMABLE detached goodbye for `name` — a SURVIVING §9
  /// rename's renamed-away old name, which a replacement at that name may
  /// reclaim?
  ///
  /// The three conjuncts are the whole of the reclaim scope. A route-attached
  /// item belongs to a live route and is freed by its own drain; a `holds_name`
  /// item is a rename-COLLISION teardown's, whose dead service's records must be
  /// retracted BEFORE the name is reused and which is therefore never cancelled;
  /// and the name is matched by DNS-name equality, not string equality, since a
  /// spelling differing only in the trailing root dot is the same owner on the
  /// wire.
  fn reclaimable_for<I>(item: &WithdrawalItem<I>, name: &Name) -> bool {
    item.route.is_none() && !item.holds_name && item.records.instance().same_owner(name)
  }

  fn family_due<I: Instant>(
    owed: u8,
    next_at: I,
    final_attempt: bool,
    ceiling_at: I,
    now: I,
  ) -> Option<bool> {
    if owed == 0 {
      return None;
    }
    if next_at <= now && now < ceiling_at {
      Some(false)
    } else if now >= ceiling_at && !final_attempt {
      Some(true)
    } else {
      None
    }
  }

  /// Compute the next strictly-advancing schedule instant after `now`, clamped
  /// to `ceiling_at`. Returns `None` only when `ceiling_at <= now` (so no
  /// strictly later instant exists before the item's ceiling).
  fn next_schedule_after<I: Instant>(
    now: I,
    gap: core::time::Duration,
    ceiling_at: I,
  ) -> Option<I> {
    if let Some(t) = now.checked_add_duration(gap) {
      let clamped = t.min(ceiling_at);
      if clamped > now {
        return Some(clamped);
      }
    }
    if ceiling_at > now {
      Some(ceiling_at)
    } else {
      None
    }
  }

  fn family_has_positive(
    owned: &crate::service::EmittedRecords,
    retained: &[core::net::IpAddr],
  ) -> bool {
    owned.ptr()
      || owned.srv()
      || owned.txt()
      || owned.subtypes()
      || owned
        .a_slice()
        .iter()
        .any(|ip| !retained.contains(&core::net::IpAddr::V4(*ip)))
      || owned
        .aaaa_slice()
        .iter()
        .any(|ip| !retained.contains(&core::net::IpAddr::V6(*ip)))
  }

  fn family_has_retractable(
    owned: &crate::service::EmittedRecords,
    retained: &[core::net::IpAddr],
  ) -> bool {
    owned.nsec() || family_has_positive(owned, retained)
  }

  fn resolved_subtypes<'a>(
    records: &'a crate::records::ServiceRecords,
    subtypes: &'a crate::service::EmittedSubtypes,
  ) -> &'a [Name] {
    match subtypes {
      crate::service::EmittedSubtypes::None => &[],
      crate::service::EmittedSubtypes::All => records.subtype_names(),
      crate::service::EmittedSubtypes::Subset(names) => names.as_slice(),
    }
  }

  fn same_goodbye_payload(
    records: &crate::records::ServiceRecords,
    v4: &crate::service::EmittedRecords,
    retained_v4: &[core::net::IpAddr],
    v6: &crate::service::EmittedRecords,
    retained_v6: &[core::net::IpAddr],
  ) -> bool {
    if v4.ptr() != v6.ptr()
      || v4.srv() != v6.srv()
      || v4.txt() != v6.txt()
      || v4.nsec() != v6.nsec()
    {
      return false;
    }
    let subs4 = resolved_subtypes(records, v4.emitted_subtypes());
    let subs6 = resolved_subtypes(records, v6.emitted_subtypes());
    if !subs4.iter().all(|a| subs6.iter().any(|b| a.same_owner(b)))
      || !subs6.iter().all(|b| subs4.iter().any(|a| b.same_owner(a)))
    {
      return false;
    }
    let v4_emits_a = |ip: &Ipv4Addr| {
      v4.a_slice().contains(ip) && !retained_v4.contains(&core::net::IpAddr::V4(*ip))
    };
    let v6_emits_a = |ip: &Ipv4Addr| {
      v6.a_slice().contains(ip) && !retained_v6.contains(&core::net::IpAddr::V4(*ip))
    };
    let mut v4_has_a = false;
    for ip in v4.a_slice().iter().filter(|ip| v4_emits_a(ip)) {
      v4_has_a = true;
      if !v6_emits_a(ip) {
        return false;
      }
    }
    if !v6.a_slice().iter().filter(|ip| v6_emits_a(ip)).all(v4_emits_a) {
      return false;
    }
    let flush_a_v4 = !retained_v4.iter().any(core::net::IpAddr::is_ipv4);
    let flush_a_v6 = !retained_v6.iter().any(core::net::IpAddr::is_ipv4);
    if v4_has_a && flush_a_v4 != flush_a_v6 {
      return false;
    }
    let v4_emits_aaaa = |ip: &Ipv6Addr| {
      v4.aaaa_slice().contains(ip) && !retained_v4.contains(&core::net::IpAddr::V6(*ip))
    };
    let v6_emits_aaaa = |ip: &Ipv6Addr| {
      v6.aaaa_slice().contains(ip) && !retained_v6.contains(&core::net::IpAddr::V6(*ip))
    };
    let mut v4_has_aaaa = false;
    for ip in v4.aaaa_slice().iter().filter(|ip| v4_emits_aaaa(ip)) {
      v4_has_aaaa = true;
      if !v6_emits_aaaa(ip) {
        return false;
      }
    }
    if !v6
      .aaaa_slice()
      .iter()
      .filter(|ip| v6_emits_aaaa(ip))
      .all(v4_emits_aaaa)
    {
      return false;
    }
    let flush_aaaa_v4 = !retained_v4.iter().any(core::net::IpAddr::is_ipv6);
    let flush_aaaa_v6 = !retained_v6.iter().any(core::net::IpAddr::is_ipv6);
    !(v4_has_aaaa && flush_aaaa_v4 != flush_aaaa_v6)
  }

  /// The RFC 6762 §10.1 goodbye budget each family owes for `owned`.
  ///
  /// `WITHDRAWAL_SENDS` for a family that actually put a retractable record in
  /// its peers' caches, `0` for one that did not. A family with nothing cached
  /// from us has nothing to retract, and a TTL=0 goodbye it never earned can
  /// cache-flush a peer's matching shared record — the same over-withdrawal
  /// class `EmittedRecords`' per-record granularity closes, one dimension over.
  ///
  /// [`EmittedRecords::is_empty`](crate::service::EmittedRecords::is_empty) is
  /// the right test: a goodbye also retracts any emitted §6.1 instance NSEC
  /// with TTL=0 (#146), so an NSEC-only exposure still owes withdrawal rounds.
  pub(crate) fn owed_per_family(owned: &[crate::service::EmittedRecords; 2]) -> [u8; 2] {
    let [v4, v6] = owned;
    let budget = |e: &crate::service::EmittedRecords| {
      if e.is_empty() { 0 } else { WITHDRAWAL_SENDS }
    };
    [budget(v4), budget(v6)]
  }
}
