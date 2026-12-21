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
  /// Not part of [`Self::any_instance`] (which tracks positive PTR/SRV/TXT/
  /// subtype records), while both `write_goodbye` (TTL=0 NSEC withdrawal, #146)
  /// and `Endpoint::relinquished_asserts` (echo screening) read it.
  pub(super) nsec: [bool; 2],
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
  /// Push or update one address and its family mask, keeping the two vectors
  /// index for index. The ONLY writer of either.
  fn latch_addr<T: Copy + PartialEq>(
    addrs: &mut std::vec::Vec<T>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    ip: T,
    on: [bool; 2],
  ) {
    if let Some(i) = addrs.iter().position(|x| *x == ip) {
      if let Some(mask) = masks.get_mut(i) {
        or_on(mask, true, on);
      }
      return;
    }
    addrs.push(ip);
    masks.push(on);
  }
  /// Push or update one subtype owner name and its family mask, keeping the
  /// two vectors index for index.
  fn latch_name(
    names: &mut std::vec::Vec<crate::Name>,
    masks: &mut std::vec::Vec<[bool; 2]>,
    name: &crate::Name,
    on: [bool; 2],
  ) {
    if let Some(i) = names.iter().position(|x| x.same_owner(name)) {
      if let Some(mask) = masks.get_mut(i) {
        or_on(mask, true, on);
      }
      return;
    }
    names.push(name.clone());
    masks.push(on);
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

/// Records requiring an RFC 6762 §10.1 goodbye rescue reassertion on one live
/// service.
///
/// Host `a` and `aaaa` are whole-RRset booleans: RFC 6762 §10.2 requires
/// asserting the complete distinct unique A / AAAA RRset with cache-flush set
/// rather than a partial subset that would leave peers with an incomplete
/// address list.
#[derive(Debug, Default, Clone)]
pub(crate) struct RescueRecords {
  pub(crate) ptr: bool,
  pub(crate) srv: bool,
  pub(crate) txt: bool,
  pub(crate) subtypes: std::vec::Vec<crate::Name>,
  pub(crate) a: bool,
  pub(crate) aaaa: bool,
  pub(crate) nsec: bool,
}

impl RescueRecords {
  pub(crate) fn is_empty(&self) -> bool {
    !self.ptr
      && !self.srv
      && !self.txt
      && self.subtypes.is_empty()
      && !self.a
      && !self.aaaa
      && !self.nsec
  }

  pub(crate) fn is_nsec_only(&self) -> bool {
    self.nsec
      && !self.ptr
      && !self.srv
      && !self.txt
      && self.subtypes.is_empty()
      && !self.a
      && !self.aaaa
  }

  pub(crate) fn same_set(&self, other: &Self) -> bool {
    self.ptr == other.ptr
      && self.srv == other.srv
      && self.txt == other.txt
      && self.a == other.a
      && self.aaaa == other.aaaa
      && self.nsec == other.nsec
      && self.subtypes.len() == other.subtypes.len()
      && self
        .subtypes
        .iter()
        .all(|a| other.subtypes.iter().any(|b| a.same_owner(b)))
  }

  /// Whether every RRset requested by `self` is also present in `other`.
  pub(crate) fn is_subset_of(&self, other: &Self) -> bool {
    (!self.ptr || other.ptr)
      && (!self.srv || other.srv)
      && (!self.txt || other.txt)
      && (!self.a || other.a)
      && (!self.aaaa || other.aaaa)
      && (!self.nsec || other.nsec)
      && self
        .subtypes
        .iter()
        .all(|a| other.subtypes.iter().any(|b| a.same_owner(b)))
  }

  /// Number of distinct RRset slots set in this rescue obligation.
  pub(crate) fn rrset_count(&self) -> usize {
    usize::from(self.ptr)
      .saturating_add(usize::from(self.srv))
      .saturating_add(usize::from(self.txt))
      .saturating_add(usize::from(self.a))
      .saturating_add(usize::from(self.aaaa))
      .saturating_add(usize::from(self.nsec))
      .saturating_add(self.subtypes.len())
  }

  /// Build a [`RescueRecords`] describing every concrete record present in an
  /// [`respond::EmittedRecords`] report.
  pub(crate) fn from_emitted(records: &ServiceRecords, emitted: &respond::EmittedRecords) -> Self {
    let subtypes = match emitted.emitted_subtypes() {
      respond::EmittedSubtypes::None => std::vec::Vec::new(),
      respond::EmittedSubtypes::All => records.subtype_names().to_vec(),
      respond::EmittedSubtypes::Subset(names) => names.clone(),
    };
    Self {
      ptr: emitted.ptr(),
      srv: emitted.srv(),
      txt: emitted.txt(),
      subtypes,
      a: !emitted.a_slice().is_empty(),
      aaaa: !emitted.aaaa_slice().is_empty(),
      nsec: emitted.nsec(),
    }
  }

  pub(crate) fn merge(&mut self, other: Self) {
    self.ptr |= other.ptr;
    self.srv |= other.srv;
    self.txt |= other.txt;
    self.a |= other.a;
    self.aaaa |= other.aaaa;
    self.nsec |= other.nsec;
    for sub in other.subtypes {
      if !self.subtypes.iter().any(|s| s.same_owner(&sub)) {
        self.subtypes.push(sub);
      }
    }
  }

  /// Remove every RRset present in `other` from `self`.
  pub(crate) fn subtract_set(&mut self, other: &Self) {
    if other.ptr {
      self.ptr = false;
    }
    if other.srv {
      self.srv = false;
    }
    if other.txt {
      self.txt = false;
    }
    if other.a {
      self.a = false;
    }
    if other.aaaa {
      self.aaaa = false;
    }
    if other.nsec {
      self.nsec = false;
    }
    if !other.subtypes.is_empty() {
      self
        .subtypes
        .retain(|s| !other.subtypes.iter().any(|o| s.same_owner(o)));
    }
  }

  /// Remove every record present in `emitted` from this rescue obligation,
  /// returning whether at least one pending record was satisfied.
  pub(crate) fn subtract_emitted(
    &mut self,
    records: &ServiceRecords,
    emitted: &respond::EmittedRecords,
  ) -> bool {
    let mut shrank = false;
    if emitted.ptr() && self.ptr {
      self.ptr = false;
      shrank = true;
    }
    if emitted.srv() && self.srv {
      self.srv = false;
      shrank = true;
    }
    if emitted.txt() && self.txt {
      self.txt = false;
      shrank = true;
    }
    if emitted.nsec() && self.nsec {
      self.nsec = false;
      shrank = true;
    }
    let before_sub = self.subtypes.len();
    match emitted.emitted_subtypes() {
      respond::EmittedSubtypes::None => {}
      respond::EmittedSubtypes::All => {
        let configured = records.subtype_names();
        self
          .subtypes
          .retain(|s| !configured.iter().any(|c| c.same_owner(s)));
      }
      respond::EmittedSubtypes::Subset(names) => {
        self
          .subtypes
          .retain(|s| !names.iter().any(|e| e.same_owner(s)));
      }
    }
    if self.subtypes.len() < before_sub {
      shrank = true;
    }
    if self.a {
      let all_a = records.a_addrs_slice();
      if all_a.is_empty() || all_a.iter().all(|ip| emitted.a_slice().contains(ip)) {
        self.a = false;
        shrank = true;
      }
    }
    if self.aaaa {
      let all_aaaa = records.aaaa_addrs_slice();
      if all_aaaa.is_empty() || all_aaaa.iter().all(|ip| emitted.aaaa_slice().contains(ip)) {
        self.aaaa = false;
        shrank = true;
      }
    }
    shrank
  }
}

/// Unique RRsets challenged by an incoming RFC 6762 §8.1 / §8.2 probe for a
/// name owned by this service.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub(super) struct ProbeDefenseRecords {
  pub(super) srv: bool,
  pub(super) txt: bool,
  pub(super) a: bool,
  pub(super) aaaa: bool,
  pub(super) nsec: bool,
}

impl ProbeDefenseRecords {
  #[inline]
  pub(super) const fn is_empty(self) -> bool {
    !self.srv && !self.txt && !self.a && !self.aaaa && !self.nsec
  }

  #[inline]
  pub(super) const fn is_subset_of(self, other: Self) -> bool {
    (!self.srv || other.srv)
      && (!self.txt || other.txt)
      && (!self.a || other.a)
      && (!self.aaaa || other.aaaa)
      && (!self.nsec || other.nsec)
  }

  #[inline]
  pub(super) fn merge(&mut self, other: Self) {
    self.srv |= other.srv;
    self.txt |= other.txt;
    self.a |= other.a;
    self.aaaa |= other.aaaa;
    self.nsec |= other.nsec;
  }

  pub(super) fn subtract_emitted(
    &mut self,
    records: &ServiceRecords,
    emitted: &respond::EmittedRecords,
  ) -> bool {
    let mut shrank = false;
    if emitted.srv() && self.srv {
      self.srv = false;
      shrank = true;
    }
    if emitted.txt() && self.txt {
      self.txt = false;
      shrank = true;
    }
    if emitted.nsec() && self.nsec {
      self.nsec = false;
      shrank = true;
    }
    if self.a {
      let all_a = records.a_addrs_slice();
      if all_a.is_empty() || all_a.iter().all(|ip| emitted.a_slice().contains(ip)) {
        self.a = false;
        shrank = true;
      }
    }
    if self.aaaa {
      let all_aaaa = records.aaaa_addrs_slice();
      if all_aaaa.is_empty() || all_aaaa.iter().all(|ip| emitted.aaaa_slice().contains(ip)) {
        self.aaaa = false;
        shrank = true;
      }
    }
    shrank
  }
}

/// Pending shared-host (A / AAAA) rescue obligations extracted when a selected
/// sender retires or leaves an authoritative state so the endpoint can transfer
/// them to a surviving eligible same-host sibling without losing the original
/// deadline or per-family obligations.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HostRescueHandoff<I> {
  pub(crate) any_a: bool,
  pub(crate) any_aaaa: bool,
  pub(crate) v4_a: bool,
  pub(crate) v4_aaaa: bool,
  pub(crate) v6_a: bool,
  pub(crate) v6_aaaa: bool,
  pub(crate) due: I,
  pub(crate) until: I,
}

impl<I: Instant> HostRescueHandoff<I> {
  #[inline]
  pub(crate) const fn has_a(&self) -> bool {
    self.any_a || self.v4_a || self.v6_a
  }

  #[inline]
  pub(crate) const fn has_aaaa(&self) -> bool {
    self.any_aaaa || self.v4_aaaa || self.v6_aaaa
  }

  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    !self.has_a() && !self.has_aaaa()
  }

  pub(crate) fn merge(&mut self, other: Self) {
    self.any_a |= other.any_a;
    self.any_aaaa |= other.any_aaaa;
    self.v4_a |= other.v4_a;
    self.v4_aaaa |= other.v4_aaaa;
    self.v6_a |= other.v6_a;
    self.v6_aaaa |= other.v6_aaaa;
    if other.due < self.due {
      self.due = other.due;
    }
    if other.until > self.until {
      self.until = other.until;
    }
  }
}

/// Whether a candidate ordinary multicast transmit overlaps a rescue sent
/// inside RFC 6762 §6's 1-second per-interface floor.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum RescueOverlap<I> {
  /// No emitted record was multicast by a rescue within the last second.
  None,
  /// At least one emitted record was multicast by a rescue within the last
  /// second; `floor` is the earliest instant at which every overlapping
  /// record's 1-second floor expires (`None` only on clock saturation).
  Recent { floor: Option<I> },
}

/// Per-family `[v4, v6]` timestamps of the most recent confirmed multicast
/// emission for each record, used for RFC 6762 §10.1 rescue eligibility (TTL
/// freshness) and RFC 6762 §6 per-record 1-second multicast pacing.
#[derive(Debug, Clone)]
pub(super) struct MulticastFreshness<I> {
  ptr: [Option<I>; 2],
  srv: [Option<I>; 2],
  txt: [Option<I>; 2],
  nsec: [Option<I>; 2],
  subtypes_all: [Option<I>; 2],
  subtypes_each: std::vec::Vec<(crate::Name, [Option<I>; 2])>,
  a: std::vec::Vec<(core::net::Ipv4Addr, [Option<I>; 2])>,
  aaaa: std::vec::Vec<(core::net::Ipv6Addr, [Option<I>; 2])>,
}

impl<I> Default for MulticastFreshness<I> {
  fn default() -> Self {
    Self {
      ptr: [None, None],
      srv: [None, None],
      txt: [None, None],
      nsec: [None, None],
      subtypes_all: [None, None],
      subtypes_each: std::vec::Vec::new(),
      a: std::vec::Vec::new(),
      aaaa: std::vec::Vec::new(),
    }
  }
}

pub(super) fn max_instant_opt<I: Instant>(slot: &mut Option<I>, candidate: Option<I>) {
  if let Some(c) = candidate {
    *slot = Some(match *slot {
      Some(prev) if prev >= c => prev,
      _ => c,
    });
  }
}

pub(super) fn merge_family_times<I: Instant>(dst: &mut [Option<I>; 2], src: [Option<I>; 2]) {
  let [d4, d6] = dst;
  let [s4, s6] = src;
  max_instant_opt(d4, s4);
  max_instant_opt(d6, s6);
}

fn per_family_unexpired<I: Instant>(times: [Option<I>; 2], now: I, ttl: Duration) -> [bool; 2] {
  let [t4, t6] = times;
  let fresh = |ts: Option<I>| {
    ts.is_some_and(|at| {
      now
        .checked_duration_since(at)
        .is_some_and(|age| age < ttl)
    })
  };
  [fresh(t4), fresh(t6)]
}

impl<I: Instant> MulticastFreshness<I> {
  pub(super) fn reset_instance(&mut self) {
    self.ptr = [None, None];
    self.srv = [None, None];
    self.txt = [None, None];
    self.nsec = [None, None];
    self.subtypes_all = [None, None];
    self.subtypes_each.clear();
  }

  pub(super) fn record(&mut self, emitted: &respond::EmittedRecords, accepted_at: [Option<I>; 2]) {
    if emitted.ptr() {
      merge_family_times(&mut self.ptr, accepted_at);
    }
    if emitted.srv() {
      merge_family_times(&mut self.srv, accepted_at);
    }
    if emitted.txt() {
      merge_family_times(&mut self.txt, accepted_at);
    }
    if emitted.nsec() {
      merge_family_times(&mut self.nsec, accepted_at);
    }
    match emitted.emitted_subtypes() {
      respond::EmittedSubtypes::None => {}
      respond::EmittedSubtypes::All => merge_family_times(&mut self.subtypes_all, accepted_at),
      respond::EmittedSubtypes::Subset(names) => {
        for name in names {
          if let Some((_, slot)) = self
            .subtypes_each
            .iter_mut()
            .find(|(n, _)| n.same_owner(name))
          {
            merge_family_times(slot, accepted_at);
          } else {
            self.subtypes_each.push((name.clone(), accepted_at));
          }
        }
      }
    }
    self.record_host(emitted, accepted_at);
  }

  pub(super) fn record_host(
    &mut self,
    emitted: &respond::EmittedRecords,
    accepted_at: [Option<I>; 2],
  ) {
    for ip in emitted.a_slice() {
      if let Some((_, slot)) = self.a.iter_mut().find(|(x, _)| x == ip) {
        merge_family_times(slot, accepted_at);
      } else {
        self.a.push((*ip, accepted_at));
      }
    }
    for ip in emitted.aaaa_slice() {
      if let Some((_, slot)) = self.aaaa.iter_mut().find(|(x, _)| x == ip) {
        merge_family_times(slot, accepted_at);
      } else {
        self.aaaa.push((*ip, accepted_at));
      }
    }
  }

  pub(super) fn unexpired_ptr_by_family(&self, now: I, ttl: Duration) -> [bool; 2] {
    per_family_unexpired(self.ptr, now, ttl)
  }

  pub(super) fn unexpired_srv_by_family(&self, now: I, ttl: Duration) -> [bool; 2] {
    per_family_unexpired(self.srv, now, ttl)
  }

  pub(super) fn unexpired_txt_by_family(&self, now: I, ttl: Duration) -> [bool; 2] {
    per_family_unexpired(self.txt, now, ttl)
  }

  pub(super) fn unexpired_nsec_by_family(&self, now: I, ttl: Duration) -> [bool; 2] {
    per_family_unexpired(self.nsec, now, ttl)
  }

  pub(super) fn unexpired_subtype_by_family(
    &self,
    configured: &[crate::Name],
    sub: &crate::Name,
    now: I,
    ttl: Duration,
  ) -> [bool; 2] {
    if !configured.iter().any(|c| c.same_owner(sub)) {
      return [false, false];
    }
    let mut times = self.subtypes_all;
    if let Some((_, each)) = self.subtypes_each.iter().find(|(n, _)| n.same_owner(sub)) {
      merge_family_times(&mut times, *each);
    }
    per_family_unexpired(times, now, ttl)
  }

  pub(super) fn unexpired_a_by_family(
    &self,
    ip: core::net::Ipv4Addr,
    now: I,
    ttl: Duration,
  ) -> [bool; 2] {
    self
      .a
      .iter()
      .find(|(x, _)| *x == ip)
      .map_or([false, false], |(_, times)| {
        per_family_unexpired(*times, now, ttl)
      })
  }

  pub(super) fn unexpired_aaaa_by_family(
    &self,
    ip: core::net::Ipv6Addr,
    now: I,
    ttl: Duration,
  ) -> [bool; 2] {
    self
      .aaaa
      .iter()
      .find(|(x, _)| *x == ip)
      .map_or([false, false], |(_, times)| {
        per_family_unexpired(*times, now, ttl)
      })
  }

  /// Latest confirmed multicast timestamp on `[v4, v6]` across the complete
  /// configured host A RRset.
  pub(super) fn latest_a_rrset(&self, addrs: &[core::net::Ipv4Addr]) -> [Option<I>; 2] {
    let mut latest = [None, None];
    for ip in addrs {
      if let Some((_, times)) = self.a.iter().find(|(x, _)| x == ip) {
        merge_family_times(&mut latest, *times);
      }
    }
    latest
  }

  /// Latest confirmed multicast timestamp on `[v4, v6]` across the complete
  /// configured host AAAA RRset.
  pub(super) fn latest_aaaa_rrset(&self, addrs: &[core::net::Ipv6Addr]) -> [Option<I>; 2] {
    let mut latest = [None, None];
    for ip in addrs {
      if let Some((_, times)) = self.aaaa.iter().find(|(x, _)| x == ip) {
        merge_family_times(&mut latest, *times);
      }
    }
    latest
  }

  /// Latest confirmed multicast timestamp for one subtype PTR on `[v4, v6]`.
  fn latest_subtype(&self, sub: &crate::Name) -> [Option<I>; 2] {
    let mut times = self.subtypes_all;
    if let Some((_, each)) = self.subtypes_each.iter().find(|(n, _)| n.same_owner(sub)) {
      merge_family_times(&mut times, *each);
    }
    times
  }

  /// Latest confirmed multicast timestamp for host A on `family`, combining
  /// this service's complete configured A RRset with `sibling_a`.
  fn family_a_ts(
    &self,
    records: &ServiceRecords,
    family: crate::transmit::Family,
    sibling_a: [Option<I>; 2],
  ) -> Option<I> {
    let mut pair = self.latest_a_rrset(records.a_addrs_slice());
    if !records.a_addrs_slice().is_empty() {
      merge_family_times(&mut pair, sibling_a);
    }
    family.pick(pair)
  }

  /// Latest confirmed multicast timestamp for host AAAA on `family`, combining
  /// this service's complete configured AAAA RRset with `sibling_aaaa`.
  fn family_aaaa_ts(
    &self,
    records: &ServiceRecords,
    family: crate::transmit::Family,
    sibling_aaaa: [Option<I>; 2],
  ) -> Option<I> {
    let mut pair = self.latest_aaaa_rrset(records.aaaa_addrs_slice());
    if !records.aaaa_addrs_slice().is_empty() {
      merge_family_times(&mut pair, sibling_aaaa);
    }
    family.pick(pair)
  }

  /// Partition `need` on `family` at `now` against `min_gap` per RRset,
  /// returning `(ready_subset, earliest_blocked_floor, latest_blocked_floor)`.
  ///
  /// Each RRset is evaluated independently so a newly merged obligation with a
  /// later spacing floor can never postpone an already-eligible RRset, while
  /// host A and AAAA are always evaluated as complete distinct RRsets.
  #[allow(clippy::too_many_arguments)]
  pub(super) fn filter_ready_for_family(
    &self,
    records: &ServiceRecords,
    need: &RescueRecords,
    family: crate::transmit::Family,
    sibling_a: [Option<I>; 2],
    sibling_aaaa: [Option<I>; 2],
    min_gap: Duration,
    now: I,
  ) -> (RescueRecords, Option<I>, Option<I>) {
    let mut ready = RescueRecords::default();
    let mut earliest_floor: Option<I> = None;
    let mut latest_floor: Option<I> = None;
    let mut eval = |ts: Option<I>| -> bool {
      let Some(sent_at) = ts else {
        return true;
      };
      let is_recent = now
        .checked_duration_since(sent_at)
        .is_none_or(|age| age < min_gap);
      if !is_recent {
        return true;
      }
      if let Some(floor) = sent_at.checked_add_duration(min_gap) {
        if floor > now {
          earliest_floor = Some(match earliest_floor {
            Some(prev) if prev <= floor => prev,
            _ => floor,
          });
        }
        max_instant_opt(&mut latest_floor, Some(floor));
      }
      false
    };
    if need.ptr && eval(family.pick(self.ptr)) {
      ready.ptr = true;
    }
    if need.srv && eval(family.pick(self.srv)) {
      ready.srv = true;
    }
    if need.txt && eval(family.pick(self.txt)) {
      ready.txt = true;
    }
    if need.nsec && eval(family.pick(self.nsec)) {
      ready.nsec = true;
    }
    for sub in &need.subtypes {
      if eval(family.pick(self.latest_subtype(sub))) {
        ready.subtypes.push(sub.clone());
      }
    }
    if need.a
      && !records.a_addrs_slice().is_empty()
      && eval(self.family_a_ts(records, family, sibling_a))
    {
      ready.a = true;
    }
    if need.aaaa
      && !records.aaaa_addrs_slice().is_empty()
      && eval(self.family_aaaa_ts(records, family, sibling_aaaa))
    {
      ready.aaaa = true;
    }
    (ready, earliest_floor, latest_floor)
  }

  /// Compute per-RRset RFC 6762 §6 scheduling bounds `(earliest_due,
  /// latest_floor)` for `need` over the wanted families (`[v4, v6]`).
  ///
  /// Each RRset is evaluated independently: for a dual-stack RRset
  /// (`want == [true, true]`), if both families' 1-second floors fit inside
  /// `clamp_margin`, that RRset coalesces onto the later floor so one packet
  /// serves both families; if the slower family's floor exceeds `clamp_margin`,
  /// that RRset falls back to the earlier family's floor so it rescues before
  /// cache expiry. Across distinct RRsets in `need`, the earliest per-RRset due
  /// wins so a newly merged later-floored RRset never delays an earlier one.
  #[allow(clippy::too_many_arguments)]
  pub(super) fn per_rrset_due_bounds(
    &self,
    records: &ServiceRecords,
    need: &RescueRecords,
    want: [bool; 2],
    sibling_a: [Option<I>; 2],
    sibling_aaaa: [Option<I>; 2],
    jittered: I,
    clamp_margin: I,
  ) -> (Option<I>, Option<I>) {
    let [want_v4, want_v6] = want;
    let mut earliest_due: Option<I> = None;
    let mut latest_floor: Option<I> = None;
    let mut eval_rrset = |times: [Option<I>; 2]| {
      let [t4, t6] = times;
      let f4 = if want_v4 {
        t4.map(|t| t.checked_add_duration(Duration::from_secs(1)).unwrap_or(t))
      } else {
        None
      };
      let f6 = if want_v6 {
        t6.map(|t| t.checked_add_duration(Duration::from_secs(1)).unwrap_or(t))
      } else {
        None
      };
      let (due, pace_floor) = match (want_v4, want_v6) {
        (true, false) => (f4.map_or(jittered, |f| f.max(jittered)), f4),
        (false, true) => (f6.map_or(jittered, |f| f.max(jittered)), f6),
        (true, true) => {
          let max_f = max_instant_pair(f4, f6);
          let min_f = match (f4, f6) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
          };
          let due = match max_f {
            None => jittered,
            Some(f) if f <= jittered => jittered,
            Some(f) if f <= clamp_margin => f,
            Some(_) => min_f.map_or(jittered, |e| e.max(jittered)),
          };
          (due, max_f)
        }
        (false, false) => return,
      };
      earliest_due = Some(match earliest_due {
        Some(prev) if prev <= due => prev,
        _ => due,
      });
      max_instant_opt(&mut latest_floor, pace_floor);
    };
    if need.ptr {
      eval_rrset(self.ptr);
    }
    if need.srv {
      eval_rrset(self.srv);
    }
    if need.txt {
      eval_rrset(self.txt);
    }
    if need.nsec {
      eval_rrset(self.nsec);
    }
    for sub in &need.subtypes {
      eval_rrset(self.latest_subtype(sub));
    }
    if need.a && !records.a_addrs_slice().is_empty() {
      let mut pair = self.latest_a_rrset(records.a_addrs_slice());
      merge_family_times(&mut pair, sibling_a);
      eval_rrset(pair);
    }
    if need.aaaa && !records.aaaa_addrs_slice().is_empty() {
      let mut pair = self.latest_aaaa_rrset(records.aaaa_addrs_slice());
      merge_family_times(&mut pair, sibling_aaaa);
      eval_rrset(pair);
    }
    (earliest_due, latest_floor)
  }

  /// Evaluate a queued ordinary response's `emitted` records on `family` at
  /// `now` against RFC 6762 §6's 1-second floor:
  /// - Any RRset already multicast on `family` within the last second AND at or
  ///   after `query_at` (for example, by a just-confirmed announcement or probe
  ///   reply) is coalesced (omitted without deferring).
  /// - Any RRset multicast within the last second BEFORE `query_at` marks the
  ///   response as having deferred records and lowers `earliest_defer_floor`
  ///   toward `ts + 1s`.
  /// - Every other RRset in `desired` is returned in `ready_uncovered`.
  #[allow(clippy::too_many_arguments)]
  pub(super) fn filter_response_for_family(
    &self,
    records: &ServiceRecords,
    desired: &RescueRecords,
    family: crate::transmit::Family,
    sibling_a: [Option<I>; 2],
    sibling_aaaa: [Option<I>; 2],
    query_at: Option<I>,
    now: I,
  ) -> (RescueRecords, RescueRecords, bool, Option<I>) {
    let mut ready = RescueRecords::default();
    let mut coalesced = RescueRecords::default();
    let mut any_deferred = false;
    let mut earliest_floor: Option<I> = None;
    let mut classify = |ts: Option<I>| -> u8 {
      // 0 = ready, 1 = coalesced (>= query_at), 2 = deferred (< query_at)
      let Some(sent_at) = ts else {
        return 0;
      };
      let is_recent = now
        .checked_duration_since(sent_at)
        .is_none_or(|age| age < Duration::from_secs(1));
      if !is_recent {
        return 0;
      }
      // Confirmed multicast at or after the latest query in this cycle already
      // answered the question on this family: coalesce without deferring.
      if query_at.is_some_and(|q| sent_at >= q) {
        return 1;
      }
      any_deferred = true;
      if let Some(floor) = sent_at.checked_add_duration(Duration::from_secs(1)) {
        earliest_floor = Some(match earliest_floor {
          Some(prev) if prev <= floor => prev,
          _ => floor,
        });
      }
      2
    };
    if desired.ptr {
      match classify(family.pick(self.ptr)) {
        0 => ready.ptr = true,
        1 => coalesced.ptr = true,
        _ => {}
      }
    }
    if desired.srv {
      match classify(family.pick(self.srv)) {
        0 => ready.srv = true,
        1 => coalesced.srv = true,
        _ => {}
      }
    }
    if desired.txt {
      match classify(family.pick(self.txt)) {
        0 => ready.txt = true,
        1 => coalesced.txt = true,
        _ => {}
      }
    }
    if desired.nsec {
      match classify(family.pick(self.nsec)) {
        0 => ready.nsec = true,
        1 => coalesced.nsec = true,
        _ => {}
      }
    }
    for sub in &desired.subtypes {
      match classify(family.pick(self.latest_subtype(sub))) {
        0 => ready.subtypes.push(sub.clone()),
        1 => coalesced.subtypes.push(sub.clone()),
        _ => {}
      }
    }
    if desired.a && !records.a_addrs_slice().is_empty() {
      match classify(self.family_a_ts(records, family, sibling_a)) {
        0 => ready.a = true,
        1 => coalesced.a = true,
        _ => {}
      }
    }
    if desired.aaaa && !records.aaaa_addrs_slice().is_empty() {
      match classify(self.family_aaaa_ts(records, family, sibling_aaaa)) {
        0 => ready.aaaa = true,
        1 => coalesced.aaaa = true,
        _ => {}
      }
    }
    (ready, coalesced, any_deferred, earliest_floor)
  }

  /// Return the subset of `need` whose RRsets have NOT been multicast on
  /// `family` within one quarter of their TTL (RFC 6762 §5.4 per-RRset
  /// multicast-refresh criterion for QU questions).
  pub(super) fn probe_defense_stale_multicast_subset(
    &self,
    records: &ServiceRecords,
    need: ProbeDefenseRecords,
    family: crate::transmit::Family,
    sibling_a: [Option<I>; 2],
    sibling_aaaa: [Option<I>; 2],
    now: I,
  ) -> ProbeDefenseRecords {
    let quarter_ttl = Duration::from_millis(u64::from(records.ttl_secs()).saturating_mul(250));
    let stale = |ts: Option<I>| -> bool {
      match ts {
        None => true,
        Some(sent_at) => now
          .checked_duration_since(sent_at)
          .is_some_and(|age| age >= quarter_ttl),
      }
    };
    ProbeDefenseRecords {
      srv: need.srv && stale(family.pick(self.srv)),
      txt: need.txt && stale(family.pick(self.txt)),
      nsec: need.nsec && stale(family.pick(self.nsec)),
      a: need.a
        && !records.a_addrs_slice().is_empty()
        && stale(self.family_a_ts(records, family, sibling_a)),
      aaaa: need.aaaa
        && !records.aaaa_addrs_slice().is_empty()
        && stale(self.family_aaaa_ts(records, family, sibling_aaaa)),
    }
  }

  /// Filter a [`ProbeDefenseRecords`] on `family` at `now` against RFC 6762
  /// §6's 250 ms probe-defense minimum interval, returning
  /// `(ready_subset, earliest_blocked_floor)`.
  pub(super) fn filter_probe_defense_for_family(
    &self,
    records: &ServiceRecords,
    need: ProbeDefenseRecords,
    family: crate::transmit::Family,
    sibling_a: [Option<I>; 2],
    sibling_aaaa: [Option<I>; 2],
    now: I,
  ) -> (ProbeDefenseRecords, Option<I>) {
    let min_gap = schedule::rfc::PROBE_INTERVAL;
    let mut ready = ProbeDefenseRecords::default();
    let mut earliest_floor: Option<I> = None;
    let mut eval = |ts: Option<I>| -> bool {
      let Some(sent_at) = ts else {
        return true;
      };
      let is_recent = now
        .checked_duration_since(sent_at)
        .is_none_or(|age| age < min_gap);
      if !is_recent {
        return true;
      }
      if let Some(floor) = sent_at.checked_add_duration(min_gap)
        && floor > now
      {
        earliest_floor = Some(match earliest_floor {
          Some(prev) if prev <= floor => prev,
          _ => floor,
        });
      }
      false
    };
    if need.srv && eval(family.pick(self.srv)) {
      ready.srv = true;
    }
    if need.txt && eval(family.pick(self.txt)) {
      ready.txt = true;
    }
    if need.nsec && eval(family.pick(self.nsec)) {
      ready.nsec = true;
    }
    if need.a
      && !records.a_addrs_slice().is_empty()
      && eval(self.family_a_ts(records, family, sibling_a))
    {
      ready.a = true;
    }
    if need.aaaa
      && !records.aaaa_addrs_slice().is_empty()
      && eval(self.family_aaaa_ts(records, family, sibling_aaaa))
    {
      ready.aaaa = true;
    }
    (ready, earliest_floor)
  }

  /// Check whether any record present in `emitted` was recorded inside RFC
  /// 6762 §6's 1-second per-interface floor at `now`, returning the latest
  /// expiry floor across all overlapping records.
  pub(super) fn overlap_floor(
    &self,
    records: &ServiceRecords,
    emitted: &respond::EmittedRecords,
    now: I,
  ) -> RescueOverlap<I> {
    let mut any_recent = false;
    let mut max_floor: Option<I> = None;
    let mut check = |times: [Option<I>; 2]| {
      let [t4, t6] = times;
      for ts in [t4, t6].into_iter().flatten() {
        let is_recent = now
          .checked_duration_since(ts)
          .is_none_or(|age| age < Duration::from_secs(1));
        if is_recent {
          any_recent = true;
          max_instant_opt(&mut max_floor, ts.checked_add_duration(Duration::from_secs(1)));
        }
      }
    };
    if emitted.ptr() {
      check(self.ptr);
    }
    if emitted.srv() {
      check(self.srv);
    }
    if emitted.txt() {
      check(self.txt);
    }
    if emitted.nsec() {
      check(self.nsec);
    }
    match emitted.emitted_subtypes() {
      respond::EmittedSubtypes::None => {}
      respond::EmittedSubtypes::All => {
        check(self.subtypes_all);
        for sub in records.subtype_names() {
          if let Some((_, times)) = self.subtypes_each.iter().find(|(n, _)| n.same_owner(sub)) {
            check(*times);
          }
        }
      }
      respond::EmittedSubtypes::Subset(names) => {
        check(self.subtypes_all);
        for sub in names {
          if let Some((_, times)) = self.subtypes_each.iter().find(|(n, _)| n.same_owner(sub)) {
            check(*times);
          }
        }
      }
    }
    for ip in emitted.a_slice() {
      if let Some((_, times)) = self.a.iter().find(|(x, _)| x == ip) {
        check(*times);
      }
    }
    for ip in emitted.aaaa_slice() {
      if let Some((_, times)) = self.aaaa.iter().find(|(x, _)| x == ip) {
        check(*times);
      }
    }
    if any_recent {
      RescueOverlap::Recent { floor: max_floor }
    } else {
      RescueOverlap::None
    }
  }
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
