//! RFC 6762 §10.1 goodbye ownership, record exposure tracking, and withdrawal snapshots.

use super::*;

/// Goodbye ownership: which CONCRETE records peers may have cached FROM US, and
/// therefore what a graceful goodbye (TTL=0) must withdraw. The granularity is
/// per record — each instance-owned record (PTR/SRV/TXT) independently, and each
/// host-owned address (A/AAAA) independently — matching what the endpoint's
/// withdrawal (built from [`Service::withdrawal_snapshot`]) withdraws (host
/// addresses are further filtered against sibling-retained addresses).
///
/// INVARIANT: a record becomes "advertised" ONLY through a CONFIRMED send that
/// actually emitted THAT record ([`Self::record_emitted`], driven by the
/// encoder's per-record report via `note_transmit_outcome`). A send that never
/// reaches the link — or whose record was known-answer-suppressed (§7.1) —
/// advertises nothing, so a later goodbye never withdraws a record we did not
/// put on the wire (which could otherwise flush a peer's matching shared
/// record). Per-record (not per-group) granularity closes the over-withdrawal
/// class where §7.1 trims a subset of a group or a legacy reply emits a whole
/// group the per-group latch mis-attributed.
///
/// # …and PER FAMILY, for the same reason
///
/// Every latch here is a `[v4, v6]` mask rather than a bool, because delivery
/// is per family and "peers may hold this record from us" is therefore a
/// per-family fact. A fan-out is two sends and either may be refused, so an
/// announcement IPv6 never carried put nothing in any IPv6 peer's cache. Two
/// things go wrong the moment the pair is collapsed into one bit:
///
/// * the §10.1 goodbye withdraws records on a family that never heard them,
///   which can cache-flush a peer's matching shared record — the very class
///   the per-record granularity above exists to close, one level down;
/// * `Endpoint::relinquished_asserts` disowns an IPv6 arrival as an echo of an
///   IPv4-only transmission. It cannot be one — a loopback copy comes back
///   over a socket that carried the datagram out — so the screen would be
///   silencing a GENUINE peer's §8.1 or §9 conflict.
///
/// # …and TWICE, because the two readers ask different questions
///
/// See [`GoodbyeOwnership`]. This type is one destination class's answer; the
/// wrapper holds two of them.
#[derive(Debug, Default, Clone)]
pub(super) struct RecordExposure {
  /// Which families the instance PTR (service-type → instance) has been
  /// advertised on. RESET on a conflict rename (the new instance name has not
  /// been advertised).
  pub(super) ptr: [bool; 2],
  /// Which families the instance SRV has been advertised on. Reset on rename.
  pub(super) srv: [bool; 2],
  /// Which families the instance TXT has been advertised on. Reset on rename.
  pub(super) txt: [bool; 2],
  /// Which families every configured RFC 6763 §7.1 subtype PTR has been
  /// advertised on. Instance-associated (target = instance), so reset on
  /// rename and withdrawn with the instance records.
  pub(super) subtypes_all: [bool; 2],
  /// Individual subtype PTR owners advertised on a subset of families (for
  /// example, by a 512-byte truncated legacy unicast reply). Reset on rename.
  pub(super) subtypes_each: std::vec::Vec<crate::Name>,
  /// Which families carried `subtypes_each[i]`, index for index.
  pub(super) subtypes_each_on: std::vec::Vec<[bool; 2]>,
  /// Host A addresses advertised FROM US, tracked per address — the UNION over
  /// families, which is what [`Service::advertised_a_addrs`] reports for the
  /// endpoint's sibling-address retention (a union question: an address ANY
  /// live sibling still advertises must not be withdrawn). SURVIVES a conflict
  /// rename: the host name is invariant across instance renames, so peers keep
  /// caching the host records.
  pub(super) a: std::vec::Vec<core::net::Ipv4Addr>,
  /// Which families carried `a[i]`, index for index. Only [`Self::latch_addr`]
  /// writes either vector, so the two cannot desync; [`Self::project`] reads
  /// them through `zip`, which stops at the shorter one, so a missing mask
  /// reads as "no family carried it" — the direction that withdraws less and
  /// screens less.
  pub(super) a_on: std::vec::Vec<[bool; 2]>,
  /// Host AAAA addresses advertised FROM US, tracked per address. Survives rename.
  pub(super) aaaa: std::vec::Vec<core::net::Ipv6Addr>,
  /// Which families carried `aaaa[i]`, index for index. See [`Self::a_on`].
  pub(super) aaaa_on: std::vec::Vec<[bool; 2]>,
  /// Which families the RFC 6762 §6.1 instance NSEC has gone out on. Reset on
  /// rename (the NSEC is owned by the INSTANCE name).
  ///
  /// Not part of [`Self::any_instance`], and no goodbye withdraws it: this
  /// latch is the record set's EXPOSURE, and the NSEC is exposed without being
  /// retractable. `Endpoint::relinquished_asserts` is what reads it — a
  /// relinquished set must disown an echo of every identity it transmitted,
  /// and an instance NSEC is one of the three
  /// [`respond::canonical_rdata_forms`] can name.
  pub(super) nsec: [bool; 2],
}

/// Newly confirmed (or forced by an intervening goodbye) multicast exposure
/// transition produced in-place by [`Service::note_transmit_outcome_with_transition`].
///
/// Allocates nothing when no multicast exposure transitions (probes,
/// meta-responses, failed sends, unicast replies, and steady-state refreshes).
#[derive(Debug, Default)]
pub(crate) struct ExposureTransition {
  /// Newly confirmed (or forced) multicast host A addresses per family `[v4, v6]`.
  pub(crate) a: [std::vec::Vec<core::net::Ipv4Addr>; 2],
  /// Newly confirmed (or forced) multicast host AAAA addresses per family `[v4, v6]`.
  pub(crate) aaaa: [std::vec::Vec<core::net::Ipv6Addr>; 2],
  /// Newly confirmed (or forced) multicast instance PTR per family `[v4, v6]`.
  pub(crate) ptr: [bool; 2],
  /// Newly confirmed (or forced) multicast instance SRV per family `[v4, v6]`.
  pub(crate) srv: [bool; 2],
  /// Newly confirmed (or forced) multicast instance TXT per family `[v4, v6]`.
  pub(crate) txt: [bool; 2],
  /// Newly confirmed (or forced) multicast subtype PTR owners per family `[v4, v6]`.
  pub(crate) subtypes: [std::vec::Vec<crate::Name>; 2],
  /// Families on which a complete unsolicited multicast announcement was
  /// confirmed in this outcome (advances per-route `last_delta_goodbye_seq`).
  pub(crate) multicast_announcement_on: [bool; 2],
}

/// Snapshot of a service's actual confirmed multicast instance exposure across
/// `[v4, v6]`, used when a reclaiming replacement supersedes a detached
/// old-name goodbye so unpublished families stay untouched.
#[derive(Debug, Default)]
pub(crate) struct ConfirmedInstanceExposure {
  /// Confirmed multicast service-type PTR per family `[v4, v6]`.
  pub(crate) ptr: [bool; 2],
  /// Confirmed multicast SRV per family `[v4, v6]`.
  pub(crate) srv: [bool; 2],
  /// Confirmed multicast TXT per family `[v4, v6]`.
  pub(crate) txt: [bool; 2],
  /// Confirmed multicast subtype PTR owners per family `[v4, v6]`.
  pub(crate) subtypes: [std::vec::Vec<crate::Name>; 2],
}

impl RecordExposure {
  /// Latch the concrete records a confirmed send actually emitted, on the
  /// families that actually accepted it — the SOLE way ownership is gained
  /// (besides being reset to none on rename).
  ///
  /// `on` comes from [`TransmitDelivery::delivered_on`], never from
  /// `any_delivered`: a family that missed the datagram put nothing in its
  /// peers' caches and must not be recorded as having done so.
  pub(super) fn record_emitted(&mut self, e: &respond::EmittedRecords, on: [bool; 2]) {
    or_on(&mut self.ptr, e.ptr(), on);
    or_on(&mut self.srv, e.srv(), on);
    or_on(&mut self.txt, e.txt(), on);
    match e.emitted_subtypes() {
      respond::EmittedSubtypes::None => {}
      respond::EmittedSubtypes::All => or_on(&mut self.subtypes_all, true, on),
      respond::EmittedSubtypes::Subset(names) => {
        if any_family(on) {
          for name in names {
            Self::latch_name(
              &mut self.subtypes_each,
              &mut self.subtypes_each_on,
              name,
              on,
            );
          }
        }
      }
    }
    or_on(&mut self.nsec, e.nsec(), on);
    self.record_host_emitted(e, on);
  }
  /// Latch ONLY the host-owned addresses of a confirmed send, on the families
  /// that accepted it.
  ///
  /// Used when the send's INSTANCE records belong to a name the service has
  /// since renamed away from: the host name is invariant across an instance
  /// rename, so those addresses really are cached under a name this service
  /// still holds and stay its to withdraw, while the instance records go to the
  /// detached old-name goodbye instead.
  fn record_host_emitted(&mut self, e: &respond::EmittedRecords, on: [bool; 2]) {
    if !any_family(on) {
      // No family carried it, so nothing was exposed. Returning early keeps
      // the ADDRESS LIST — the union `Service::advertised_a_addrs` reports —
      // free of addresses whose mask says no family carried them, which would
      // otherwise make a sibling retain an address no peer ever heard.
      return;
    }
    for ip in e.a_slice() {
      Self::latch_addr(&mut self.a, &mut self.a_on, *ip, on);
    }
    for ip in e.aaaa_slice() {
      Self::latch_addr(&mut self.aaaa, &mut self.aaaa_on, *ip, on);
    }
  }
  /// Latch the concrete records a confirmed send actually emitted, on the
  /// families that actually accepted it, recording into `out` any record that
  /// transitioned from unconfirmed to confirmed (or was emitted on a family
  /// listed in `force_families`). Allocates nothing when `out` receives no
  /// new entries.
  pub(super) fn record_emitted_with_transition(
    &mut self,
    e: &respond::EmittedRecords,
    on: [bool; 2],
    configured_subtypes: &[crate::Name],
    force_families: [bool; 2],
    out: &mut ExposureTransition,
  ) {
    if !any_family(on) {
      return;
    }
    latch_flag_with_transition(&mut self.ptr, e.ptr(), on, force_families, &mut out.ptr);
    latch_flag_with_transition(&mut self.srv, e.srv(), on, force_families, &mut out.srv);
    latch_flag_with_transition(&mut self.txt, e.txt(), on, force_families, &mut out.txt);
    match e.emitted_subtypes() {
      respond::EmittedSubtypes::None => {}
      respond::EmittedSubtypes::All => {
        for (family_idx, (&delivered, &forced)) in on.iter().zip(force_families.iter()).enumerate() {
          if !delivered {
            continue;
          }
          let Some(slot) = self.subtypes_all.get_mut(family_idx) else {
            continue;
          };
          let was_all = *slot;
          *slot = true;
          if (!was_all || forced)
            && let Some(out_subs) = out.subtypes.get_mut(family_idx)
          {
            for sub in configured_subtypes {
              let was_each = !forced
                && self
                  .subtypes_each
                  .iter()
                  .zip(self.subtypes_each_on.iter())
                  .any(|(n, mask)| {
                    n.same_owner(sub) && mask.get(family_idx).copied().unwrap_or(false)
                  });
              if !was_each && !out_subs.iter().any(|existing| existing.same_owner(sub)) {
                out_subs.push(sub.clone());
              }
            }
          }
        }
      }
      respond::EmittedSubtypes::Subset(names) => {
        for name in names {
          let prev = Self::latch_name_returning_prev(
            &mut self.subtypes_each,
            &mut self.subtypes_each_on,
            name,
            on,
          );
          for (family_idx, (&delivered, &forced)) in
            on.iter().zip(force_families.iter()).enumerate()
          {
            if !delivered {
              continue;
            }
            let was = self.subtypes_all.get(family_idx).copied().unwrap_or(false)
              || prev.get(family_idx).copied().unwrap_or(false);
            if (!was || forced)
              && let Some(out_subs) = out.subtypes.get_mut(family_idx)
              && !out_subs.iter().any(|existing| existing.same_owner(name))
            {
              out_subs.push(name.clone());
            }
          }
        }
      }
    }
    or_on(&mut self.nsec, e.nsec(), on);
    self.record_host_emitted_with_transition(e, on, force_families, out);
  }
  /// Latch ONLY the host-owned addresses of a confirmed send, recording any
  /// newly confirmed (or forced) per-family addresses into `out`.
  fn record_host_emitted_with_transition(
    &mut self,
    e: &respond::EmittedRecords,
    on: [bool; 2],
    force_families: [bool; 2],
    out: &mut ExposureTransition,
  ) {
    if !any_family(on) {
      return;
    }
    let [on4, on6] = on;
    let [force4, force6] = force_families;
    for &ip in e.a_slice() {
      let [prev4, prev6] = Self::latch_addr_returning_prev(&mut self.a, &mut self.a_on, ip, on);
      let [out4, out6] = &mut out.a;
      if on4 && (!prev4 || force4) && !out4.contains(&ip) {
        out4.push(ip);
      }
      if on6 && (!prev6 || force6) && !out6.contains(&ip) {
        out6.push(ip);
      }
    }
    for &ip in e.aaaa_slice() {
      let [prev4, prev6] =
        Self::latch_addr_returning_prev(&mut self.aaaa, &mut self.aaaa_on, ip, on);
      let [out4, out6] = &mut out.aaaa;
      if on4 && (!prev4 || force4) && !out4.contains(&ip) {
        out4.push(ip);
      }
      if on6 && (!prev6 || force6) && !out6.contains(&ip) {
        out6.push(ip);
      }
    }
  }
  /// Push or update one address and its family mask, keeping the two vectors
  /// index for index. The ONLY writer of either.
  fn latch_addr<T: Copy + PartialEq>(
    addrs: &mut std::vec::Vec<T>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    ip: T,
    on: [bool; 2],
  ) {
    let _ = Self::latch_addr_returning_prev(addrs, masks, ip, on);
  }
  /// Push or update one address and its family mask, returning the previous
  /// family mask (or `[false, false]` when newly inserted).
  fn latch_addr_returning_prev<T: Copy + PartialEq>(
    addrs: &mut std::vec::Vec<T>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    ip: T,
    on: [bool; 2],
  ) -> [bool; 2] {
    if let Some(i) = addrs.iter().position(|x| *x == ip) {
      if let Some(mask) = masks.get_mut(i) {
        let prev = *mask;
        or_on(mask, true, on);
        return prev;
      }
      return [false, false];
    }
    addrs.push(ip);
    masks.push(on);
    [false, false]
  }
  /// Push or update one subtype owner name and its family mask, keeping the
  /// two vectors index for index.
  fn latch_name(
    names: &mut std::vec::Vec<crate::Name>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    name: &crate::Name,
    on: [bool; 2],
  ) {
    let _ = Self::latch_name_returning_prev(names, masks, name, on);
  }
  /// Push or update one subtype owner name and its family mask, returning the
  /// previous family mask (or `[false, false]` when newly inserted).
  fn latch_name_returning_prev(
    names: &mut std::vec::Vec<crate::Name>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    name: &crate::Name,
    on: [bool; 2],
  ) -> [bool; 2] {
    if let Some(i) = names.iter().position(|x| x.same_owner(name)) {
      if let Some(mask) = masks.get_mut(i) {
        let prev = *mask;
        or_on(mask, true, on);
        return prev;
      }
      return [false, false];
    }
    names.push(name.clone());
    masks.push(on);
    [false, false]
  }
  /// Snapshot the concrete instance records actually confirmed in this exposure
  /// per transport family `[v4, v6]`.
  pub(super) fn confirmed_instance_exposure(
    &self,
    configured_subtypes: &[crate::Name],
  ) -> ConfirmedInstanceExposure {
    let mut subtypes: [std::vec::Vec<crate::Name>; 2] =
      [std::vec::Vec::new(), std::vec::Vec::new()];
    for (family_idx, out_subs) in subtypes.iter_mut().enumerate() {
      if self.subtypes_all.get(family_idx).copied().unwrap_or(false) {
        for sub in configured_subtypes {
          if !out_subs.iter().any(|existing| existing.same_owner(sub)) {
            out_subs.push(sub.clone());
          }
        }
      } else {
        for (name, mask) in self.subtypes_each.iter().zip(self.subtypes_each_on.iter()) {
          if mask.get(family_idx).copied().unwrap_or(false)
            && !out_subs.iter().any(|existing| existing.same_owner(name))
          {
            out_subs.push(name.clone());
          }
        }
      }
    }
    ConfirmedInstanceExposure {
      ptr: self.ptr,
      srv: self.srv,
      txt: self.txt,
      subtypes,
    }
  }
  /// Drop INSTANCE ownership (PTR/SRV/TXT) on a conflict rename; host A/AAAA
  /// ownership persists (the host name does not change on an instance rename).
  #[inline]
  pub(super) fn reset_instance(&mut self) {
    self.ptr = [false; 2];
    self.srv = [false; 2];
    self.txt = [false; 2];
    self.subtypes_all = [false; 2];
    self.subtypes_each.clear();
    self.subtypes_each_on.clear();
    // The §6.1 NSEC is owned by the instance name, so it goes with them: the
    // NEW name has put no NSEC on the wire, and the OLD name's is carried away
    // by the rename handoff.
    self.nsec = [false; 2];
  }
  /// Whether ANY instance-owned record (PTR/SRV/TXT or a subtype PTR) has been
  /// advertised, on any family.
  #[inline]
  pub(super) fn any_instance(&self) -> bool {
    any_family(self.ptr)
      || any_family(self.srv)
      || any_family(self.txt)
      || any_family(self.subtypes_all)
      || !self.subtypes_each.is_empty()
  }
  /// Whether ANY host-owned address (A/AAAA) has been advertised, on any family.
  #[inline]
  fn any_host(&self) -> bool {
    !self.a.is_empty() || !self.aaaa.is_empty()
  }
  /// What ONE family carried, as the same [`respond::EmittedRecords`] the
  /// encoders report.
  ///
  /// This projection is what keeps the family dimension cheap everywhere else:
  /// a withdrawal snapshot, a rename handoff, a withdrawal item and a
  /// relinquished row all carry `[EmittedRecords; 2]`, so every consumer reads
  /// its own family's half — with no new
  /// vocabulary, and with no way to read the wrong half, because the pair is
  /// only ever taken apart through
  /// [`Family::pick_ref`](crate::transmit::Family::pick_ref).
  pub(super) fn project(&self, family: crate::transmit::Family) -> respond::EmittedRecords {
    let subtypes = if family.pick(self.subtypes_all) {
      respond::EmittedSubtypes::All
    } else {
      let mut subset = std::vec::Vec::new();
      for (name, mask) in self.subtypes_each.iter().zip(self.subtypes_each_on.iter()) {
        if family.pick(*mask) {
          subset.push(name.clone());
        }
      }
      if subset.is_empty() {
        respond::EmittedSubtypes::None
      } else {
        respond::EmittedSubtypes::Subset(subset)
      }
    };
    respond::EmittedRecords::with_emitted_subtypes(
      family.pick(self.ptr),
      family.pick(self.srv),
      family.pick(self.txt),
      family_addrs(&self.a, &self.a_on, family),
      family_addrs(&self.aaaa, &self.aaaa_on, family),
      subtypes,
      family.pick(self.nsec),
    )
  }
  /// This latch as the `[v4, v6]` exposure pair every relinquishment,
  /// withdrawal snapshot and rename handoff carries.
  fn per_family(&self) -> [respond::EmittedRecords; 2] {
    [
      self.project(crate::transmit::Family::V4),
      self.project(crate::transmit::Family::V6),
    ]
  }
}

/// WHERE a confirmed positive send actually went, kept because the answer
/// decides whether a delayed ECHO of those bytes can exist at all.
///
/// It is a fact about the DATAGRAM, so it is captured where every other such
/// fact is — on the commit token [`Service::poll_transmit`] stamps — rather
/// than reconstructed at confirm time, when the destination is gone.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum SendClass {
  /// The RFC 6762 §6 multicast group. A copy comes back over a socket that
  /// carried the datagram out — kernel loopback, or the 802.11 base-station
  /// re-broadcast §8.2 names — so these bytes can arrive again as a MULTICAST
  /// datagram, which is the only kind this endpoint adjudicates.
  Multicast,
  /// A §6.7 legacy reply, addressed to ONE resolver's ephemeral port. Nothing
  /// puts it on the group, so no multicast copy of these bytes ever existed.
  Unicast,
}

/// The two exposure questions, kept apart because their answers differ and
/// only one of them may ever be read as multicast-echo provenance.
///
/// Both are "which records did a confirmed send emit, on which family", and
/// for a long time one latch answered both. It cannot: an RFC 6762 §6.7 legacy
/// reply is a positive-TTL send of the FULL record set, and it goes to one
/// off-group resolver's ephemeral port.
///
/// * WHAT MAY BE IN A PEER'S CACHE FROM US, and therefore what a §10.1 goodbye
///   owes a retraction for, is [`Self::all`]. The legacy querier's cache holds
///   those records exactly as a multicast listener's would, so the unicast
///   send counts here, and so does everything else this latch feeds:
///   `advertises_instance` (row B′'s "the previous generation advertised"),
///   `advertises_host`, and the sibling-retained address union.
/// * WHAT COULD STILL BE ECHOING BACK AT US is [`Self::multicast`], and it is
///   strictly narrower. `Endpoint::relinquished_asserts` screens a MULTICAST
///   arrival, and a datagram that was never on the group cannot produce one —
///   so a set whose only positive send was a legacy reply must disown nothing.
///   Answering `all` there labelled a GENUINE peer's multicast A/AAAA as this
///   endpoint's own relinquished history and suppressed the host conflict for
///   the whole retention window, on the strength of bytes no multicast socket
///   ever carried.
///
/// One type with two halves rather than two fields on `Service`, so a mutator
/// cannot be applied to one and forgotten on the other: every writer here
/// takes the [`SendClass`] and updates both by the same rule.
#[derive(Debug, Default, Clone)]
pub(super) struct GoodbyeOwnership {
  /// Every confirmed positive send, whatever its destination class.
  pub(super) all: RecordExposure,
  /// The MULTICAST subset of [`Self::all`] — never larger, and the only half
  /// the relinquished-history screen may read.
  pub(super) multicast: RecordExposure,
}

impl GoodbyeOwnership {
  /// Latch what a confirmed send emitted into `all`, and into `multicast` only
  /// when the datagram was actually multicast.
  pub(super) fn record_emitted(&mut self, e: &respond::EmittedRecords, on: [bool; 2], class: SendClass) {
    self.all.record_emitted(e, on);
    if matches!(class, SendClass::Multicast) {
      self.multicast.record_emitted(e, on);
    }
  }
  /// The host-only counterpart of [`Self::record_emitted`], for a send whose
  /// INSTANCE records belong to a name the service has since renamed away
  /// from.
  pub(super) fn record_host_emitted(
    &mut self,
    e: &respond::EmittedRecords,
    on: [bool; 2],
    class: SendClass,
  ) {
    self.all.record_host_emitted(e, on);
    if matches!(class, SendClass::Multicast) {
      self.multicast.record_host_emitted(e, on);
    }
  }
  /// Latch what a confirmed send emitted into `all`, and into `multicast` only
  /// when the datagram was actually multicast, recording any multicast
  /// transition (or forced family) into `out`.
  pub(super) fn record_emitted_with_transition(
    &mut self,
    e: &respond::EmittedRecords,
    on: [bool; 2],
    class: SendClass,
    configured_subtypes: &[crate::Name],
    force_families: [bool; 2],
    out: &mut ExposureTransition,
  ) {
    self.all.record_emitted(e, on);
    if matches!(class, SendClass::Multicast) {
      self.multicast.record_emitted_with_transition(
        e,
        on,
        configured_subtypes,
        force_families,
        out,
      );
    }
  }
  /// The host-only counterpart of [`Self::record_emitted_with_transition`], for
  /// a send whose INSTANCE records belong to a name the service has since
  /// renamed away from.
  pub(super) fn record_host_emitted_with_transition(
    &mut self,
    e: &respond::EmittedRecords,
    on: [bool; 2],
    class: SendClass,
    force_families: [bool; 2],
    out: &mut ExposureTransition,
  ) {
    self.all.record_host_emitted(e, on);
    if matches!(class, SendClass::Multicast) {
      self
        .multicast
        .record_host_emitted_with_transition(e, on, force_families, out);
    }
  }
  /// Snapshot the instance records confirmed via multicast per family `[v4, v6]`.
  pub(super) fn confirmed_multicast_instance_exposure(
    &self,
    configured_subtypes: &[crate::Name],
  ) -> ConfirmedInstanceExposure {
    self.multicast.confirmed_instance_exposure(configured_subtypes)
  }
  /// Drop INSTANCE ownership on a conflict rename — in BOTH halves, since the
  /// new name has put nothing on any wire by any means.
  #[inline]
  pub(super) fn reset_instance(&mut self) {
    self.all.reset_instance();
    self.multicast.reset_instance();
  }
  /// Whether ANY instance-owned record has been advertised, on any family, BY
  /// ANY MEANS. A legacy querier that cached our SRV holds this name's records
  /// as surely as a multicast listener does.
  #[inline]
  pub(super) fn any_instance(&self) -> bool {
    self.all.any_instance()
  }
  /// Whether ANY host-owned address has been advertised, by any means.
  #[inline]
  pub(super) fn any_host(&self) -> bool {
    self.all.any_host()
  }
  /// The `[v4, v6]` exposure pair a §10.1 goodbye is owed for.
  pub(super) fn per_family(&self) -> [respond::EmittedRecords; 2] {
    self.all.per_family()
  }
  /// The `[v4, v6]` exposure pair the relinquished-history screen may read —
  /// multicast-positive emissions only. See [`Self::multicast`].
  pub(super) fn per_family_multicast(&self) -> [respond::EmittedRecords; 2] {
    self.multicast.per_family()
  }
}

/// OR `on` into `mask` when `emitted`, recording into `out` any family that
/// transitioned `false -> true` or was forced via `force_families`.
#[inline]
fn latch_flag_with_transition(
  mask: &mut [bool; 2],
  emitted: bool,
  on: [bool; 2],
  force_families: [bool; 2],
  out: &mut [bool; 2],
) {
  if !emitted {
    return;
  }
  let [m4, m6] = mask;
  let [on4, on6] = on;
  let [f4, f6] = force_families;
  let [o4, o6] = out;
  if on4 {
    if !*m4 || f4 {
      *o4 = true;
    }
    *m4 = true;
  }
  if on6 {
    if !*m6 || f6 {
      *o6 = true;
    }
    *m6 = true;
  }
}

/// OR `on` into `mask` when `emitted`, leaving it untouched otherwise.
///
/// A helper rather than five copies of the same two-element loop, and a
/// deliberate one: the mistake it exists to make hard is ORing a delivery mask
/// into a record the message did not carry.
#[inline]
fn or_on(mask: &mut [bool; 2], emitted: bool, on: [bool; 2]) {
  if !emitted {
    return;
  }
  for (slot, delivered) in mask.iter_mut().zip(on) {
    *slot |= delivered;
  }
}

/// Whether either half of a family mask is set.
#[inline]
pub(super) const fn any_family(mask: [bool; 2]) -> bool {
  let [v4, v6] = mask;
  v4 || v6
}

/// Split one message's INSTANCE-only report into the `[v4, v6]` exposure pair,
/// crediting each family only with what it actually accepted.
///
/// The rename handoff's own projection: the live latch has already been reset
/// for the new name, so the old name's exposure cannot be read back off it and
/// has to be built from the confirm that carried it.
pub(super) fn per_family_instance(
  instance: &respond::EmittedRecords,
  on: [bool; 2],
) -> [respond::EmittedRecords; 2] {
  let credit = |carried: bool| {
    if carried {
      instance.clone()
    } else {
      respond::EmittedRecords::default()
    }
  };
  let [v4, v6] = on;
  [credit(v4), credit(v6)]
}

/// The addresses of `addrs` whose parallel mask names `family`.
///
/// `zip` stops at the shorter vector, so an address with no mask contributes
/// nothing — it reads as "no family carried this", which under-withdraws and
/// under-screens rather than the reverse.
fn family_addrs<T: Copy>(
  addrs: &[T],
  masks: &[[bool; 2]],
  family: crate::transmit::Family,
) -> std::vec::Vec<T> {
  addrs
    .iter()
    .zip(masks)
    .filter(|(_, mask)| family.pick(**mask))
    .map(|(ip, _)| *ip)
    .collect()
}

/// A point-in-time snapshot of everything the [`crate::Endpoint`] needs to re-encode
/// the TTL=0 goodbye for a service being withdrawn.
///
/// Produced by [`Service::withdrawal_snapshot`] and consumed by the endpoint's
/// withdrawal state machine. Each resend round calls the
/// encoder with the same snapshot so the goodbye is idempotent over multiple
/// attempts (RFC 6762 §10.1 recommends at least two sends for loss resilience).
///
/// The `#[cfg]` gate matches the goodbye code it supports — the goodbye path is
/// only compiled when heap allocation is available.
#[derive(Debug, Clone)]
pub(crate) struct WithdrawalSnapshot {
  /// The service records (names, port, TXT) for this withdrawal. Carried so
  /// the encoder can re-encode PTR/SRV/TXT at TTL=0 without a live `Service`.
  pub records: crate::records::ServiceRecords,
  /// What this service actually put on each family's wire — `[v4, v6]`, per
  /// record and per host address, mirroring the [`GoodbyeOwnership`] latch it
  /// is projected from. Only records that reached a peer cache need to be
  /// withdrawn, and only from the family whose peers cached them.
  ///
  /// A PAIR rather than one report, because delivery is per family: a fan-out
  /// is two sends and either may be refused, so an announcement IPv6 never
  /// carried left nothing in any IPv6 peer's cache. The endpoint seeds each
  /// family's §10.1 goodbye debt from its own half, and
  /// `Endpoint::relinquished_asserts` screens an arrival against the half its
  /// own family transmitted.
  ///
  /// `pub(crate)` because `EmittedRecords` is a crate-internal type; the
  /// endpoint (same crate) reads this directly, and the snapshot itself never
  /// leaves the crate.
  pub(crate) owned: [respond::EmittedRecords; 2],
  /// The MULTICAST subset of [`Self::owned`], and the ONLY half
  /// `Endpoint::relinquished_asserts` may read.
  ///
  /// A §6.7 legacy reply is a positive-TTL send of the full record set to one
  /// resolver's ephemeral port. Its records are in that resolver's cache, so
  /// they are `owned` and the §10.1 goodbye owes them a retraction — but no
  /// multicast copy of those bytes ever existed, so a MULTICAST arrival
  /// matching them cannot be an echo of ours. Answering `owned` there labelled
  /// a genuine peer's record as this endpoint's own relinquished history and
  /// suppressed the host conflict for the whole retention window. See
  /// `GoodbyeOwnership`.
  pub(crate) multicast: [respond::EmittedRecords; 2],
}

impl WithdrawalSnapshot {
  /// Test-only: a snapshot whose WHOLE exposure was multicast.
  ///
  /// It is what "this service announced" means — RFC 6762 §8.3's unsolicited
  /// response is a §6 multicast by construction — so it is the shape almost
  /// every fixture wants, and naming it once keeps the assumption visible.
  /// A fixture that is ABOUT the split states both halves itself.
  ///
  /// Gated to match its only caller: every call site lives in
  /// `endpoint/tests.rs`, whose `mod tests;` declaration itself requires
  /// `all(test, feature = "std", feature = "slab")`, a strict subset of the
  /// heap tier this `cfg_heap!` block grants. A bare `#[cfg(test)]` left this
  /// compiled — and, under `-D warnings`, "never used" — in any `test` build
  /// that reached the heap tier via `alloc` or `no-atomic` alone, or via
  /// `std` without `slab`.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn announced(
    records: crate::records::ServiceRecords,
    owned: [respond::EmittedRecords; 2],
  ) -> Self {
    Self {
      records,
      multicast: owned.clone(),
      owned,
    }
  }
}

/// The one-shot §9 conflict-rename goodbye handoff: the OLD instance name's
/// records plus the per-record ownership of what that name actually advertised.
///
/// Installed by the `Service` at the conflict rename, taken by the ENDPOINT
/// via [`Service::take_rename_goodbye_handoff`], and handed straight to
/// [`Endpoint::enqueue_rename_withdrawal`](crate::Endpoint::enqueue_rename_withdrawal),
/// which turns it into an independent DETACHED withdrawal item (the renamed-away
/// old name's TTL=0 goodbye). It never leaves the crate: the type and both its
/// fields are crate-internal (`EmittedRecords` is `pub(crate)`), and the whole
/// value only ever moves between those two calls, exactly like
/// [`WithdrawalSnapshot`]. A rename never withdraws host A/AAAA (the host name is
/// invariant), so this carries no host addresses.
///
/// The `#[cfg]` gate matches the goodbye code it supports.
#[derive(Debug, Clone)]
pub(crate) struct RenameGoodbyeHandoff {
  /// The OLD instance name's records (names, port, TXT), captured BEFORE the
  /// rename mutated the instance name. `pub(crate)`: the endpoint (same crate)
  /// reads it directly.
  pub(crate) records: crate::records::ServiceRecords,
  /// Which instance records (PTR/SRV/TXT/subtypes) the OLD name actually put on
  /// EACH family's wire — `[v4, v6]`, only these are withdrawn (§7.1 KAS can
  /// suppress a subset, and a fan-out's two sends can differ in what each
  /// family accepted). The address lists are always empty (a rename never
  /// withdraws host A/AAAA). `pub(crate)`: `EmittedRecords` is a crate-internal
  /// type.
  pub(crate) owned: [respond::EmittedRecords; 2],
  /// The MULTICAST subset of [`Self::owned`] — see
  /// [`WithdrawalSnapshot::multicast`] for why the two are not one field.
  pub(crate) multicast: [respond::EmittedRecords; 2],
}

impl RenameGoodbyeHandoff {
  /// Test-only: a handoff whose WHOLE exposure was multicast. See
  /// [`WithdrawalSnapshot::announced`], including for why the gate below is
  /// narrower than a bare `#[cfg(test)]`.
  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(crate) fn announced(
    records: crate::records::ServiceRecords,
    owned: [respond::EmittedRecords; 2],
  ) -> Self {
    Self {
      records,
      multicast: owned.clone(),
      owned,
    }
  }
}

impl<I, TQ, EV> Service<I, TQ, EV>
where
  I: Instant,
  TQ: Pool<Transmit>,
  EV: Pool<ServiceUpdate>,
{
  /// Capture everything the endpoint needs to re-encode a TTL=0 goodbye for
  /// this service without holding the [`Service`] alive.
  ///
  /// **Always captures the CURRENT confirmed-emitted state:** the current
  /// `ServiceRecords`, which instance record kinds (PTR/SRV/TXT/subtypes) were
  /// actually put on the wire, and which host A/AAAA addresses were
  /// confirmed-emitted. The endpoint further filters host addresses against
  /// same-host siblings before encoding the actual goodbye datagram.
  ///
  /// The OLD instance name of an in-flight §9 conflict rename is NOT carried
  /// here. A rename hands its old-name goodbye off via
  /// [`Self::take_rename_goodbye_handoff`], and the ENDPOINT enqueues it as an
  /// INDEPENDENT detached withdrawal item
  /// ([`crate::Endpoint::enqueue_rename_withdrawal`]). A teardown during that
  /// window is therefore simply two independent items — the detached old-name
  /// item already enqueued, plus the route-attached current-name item this
  /// snapshot produces — with no `snapshot.rename` inheritance.
  ///
  /// # Contract
  ///
  /// Must NOT be called while a datagram from [`Self::poll_transmit`] is still
  /// awaiting its [`Self::note_transmit_outcome`]. This snapshot reports only
  /// what a confirm has already latched, so an outstanding datagram's records are
  /// missing from it: peers would cache records the goodbye never withdraws, and
  /// their TTLs would only start at that late transmission — an exposure the
  /// teardown does not bound. See [`Self::poll_transmit`] for the full contract.
  ///
  /// Debug builds assert it HERE, at the teardown itself, because this is the one
  /// place the violation is otherwise silent: the goodbye is simply built short,
  /// and no later step can tell that it was.
  pub(crate) fn withdrawal_snapshot(&mut self) -> WithdrawalSnapshot {
    self.assert_no_live_commit_token("Service::withdrawal_snapshot");
    // Snapshot the CURRENT goodbye-ownership latch (the live name's records).
    // After a rename the current name is the freshly re-announced one, and its
    // confirmed instance + host records still need withdrawing; the OLD name is
    // handled separately as its own detached item.
    WithdrawalSnapshot {
      records: self.records.clone(),
      // Per family, and whole: each half carries that family's instance records
      // AND that family's host addresses, so the endpoint's goodbye debt and the
      // relinquished-RRset screen both read one exposure rather than reassembling
      // two.
      owned: self.goodbye.per_family(),
      // The screen's half, narrowed to what actually went to the group.
      multicast: self.goodbye.per_family_multicast(),
    }
  }

  /// Take the one-shot §9 rename goodbye handoff, if a conflict rename installed
  /// one (the OLD instance name advertised ≥1 instance record and so still needs
  /// a TTL=0 withdrawal so peers evict it).
  ///
  /// Returns the OLD name's `ServiceRecords` plus the per-record ownership
  /// (`EmittedRecords` with the instance bits the old name actually put on the
  /// wire; host A/AAAA empty — a rename never withdraws host addresses).
  ///
  /// The ENDPOINT is the sole caller — this is `pub(crate)` — and it hands the
  /// result to [`crate::Endpoint::enqueue_rename_withdrawal`], which models the
  /// old-name goodbye as an independent detached withdrawal item. It calls at
  /// all three points a handoff can be outstanding, because two of them install
  /// one and the third must not tear down around one:
  ///
  /// * `Endpoint::handle_service_timeout`, right after the rename that installs
  ///   the handoff;
  /// * `Endpoint::note_service_transmit_outcome`, because a confirm resolving a
  ///   datagram parked across the rename installs a FRESH handoff after that
  ///   point — see [`Self::note_transmit_outcome`];
  /// * `Endpoint::unregister_service`, before the teardown snapshot, since the
  ///   old name's goodbye is a different name's and independent of the
  ///   teardown's.
  ///
  /// The field is consumed (`.take()`) so the handoff happens exactly once, and
  /// a call with nothing installed returns `None` — which is also the answer
  /// when the renamed name had never advertised an instance record.
  pub(crate) fn take_rename_goodbye_handoff(&mut self) -> Option<RenameGoodbyeHandoff> {
    self.rename_goodbye_handoff.take()
  }

  /// Make this service INERT for the RFC 6762 §10.1 withdrawal about to begin:
  /// discard every queued positive-TTL datagram and every deadline that could
  /// produce one.
  ///
  /// The goodbye is the endpoint's own withdrawal item, not this queue, and it
  /// is the only thing this name may still put on a link. Anything left here is
  /// a positive-TTL claim to a name whose goodbye SNAPSHOT has already been
  /// taken, so transmitting it would place records in peer caches that no
  /// goodbye can ever retract — they would sit there until their own TTL ran
  /// out. The §6.7 legacy queue goes too: a legacy reply is the FULL positive
  /// record set, as much a claim to the name as an announcement.
  ///
  /// Called from `Endpoint::begin_withdrawal`, where `withdrawing` is set. From
  /// that point the endpoint's own accessors refuse to drive this service at all,
  /// so this leaves no state that is merely unreachable — it leaves none.
  pub(crate) fn quiesce_for_withdrawal(&mut self) {
    self.pending_transmits = [None, None];
    self.lifecycle_deadline = None;
    self.response_deadline = None;
    // `pending_legacy`, the KAS ring, the questioner sets and the §9 meta-reply
    // deadline, in the one place that owns clearing them.
    self.clear_response_cycle_state();
  }
}
