//! Inbound datagram demux (`handle`) + transmit / timeout polling.

use super::*;

/// Sentinel bucket index for [`FlushTracker`].
const FLUSH_NONE: u32 = u32::MAX;

/// Minimum power-of-two bucket count for [`FlushTracker`].
const MIN_FLUSH_BUCKETS: usize = 16;

/// Upper bound on retained per-packet cache-flush marker entries on [`Endpoint`].
/// Covers normal mDNS datagrams without reallocating while releasing oversized
/// burst scratch after a packet finishes.
const MAX_RETAINED_FLUSH_MARKERS: usize = 64;

/// Upper bound on retained bucket slots in [`FlushTracker`].
const MAX_RETAINED_FLUSH_BUCKETS: usize = 128;

/// Upper bound on retained canonical owner-name bytes backing [`FlushTracker`].
const MAX_RETAINED_FLUSH_NAME_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct FlushMarker {
  hash: u64,
  start: usize,
  end: usize,
  rtype: ResourceType,
  rclass: ResourceClass,
  next: u32,
}

/// Hash-bucketed per-packet `(name, rtype, rclass)` cache-flush deduplication
/// tracker with `O(1)` lookup/insert, steady-state capacity reuse, and bounded
/// post-packet retention caps.
pub(super) struct FlushTracker {
  buckets: std::vec::Vec<u32>,
  markers: std::vec::Vec<FlushMarker>,
  names: std::vec::Vec<u8>,
}

impl FlushTracker {
  pub(super) const fn new() -> Self {
    Self {
      buckets: std::vec::Vec::new(),
      markers: std::vec::Vec::new(),
      names: std::vec::Vec::new(),
    }
  }

  #[inline]
  fn bucket_of(hash: u64, mask: usize) -> usize {
    #[allow(clippy::cast_possible_truncation)]
    let raw = hash as usize;
    raw & mask
  }

  fn contains(&self, hash: u64, name: &str, rtype: ResourceType, rclass: ResourceClass) -> bool {
    let cap = self.buckets.len();
    if cap == 0 || self.markers.is_empty() {
      return false;
    }
    let mask = cap.wrapping_sub(1);
    let mut cur = self
      .buckets
      .get(Self::bucket_of(hash, mask))
      .copied()
      .unwrap_or(FLUSH_NONE);
    let name_bytes = name.as_bytes();
    for _ in 0..self.markers.len() {
      if cur == FLUSH_NONE {
        return false;
      }
      let Ok(idx) = usize::try_from(cur) else {
        return false;
      };
      let Some(marker) = self.markers.get(idx) else {
        return false;
      };
      if marker.hash == hash
        && marker.rtype == rtype
        && marker.rclass == rclass
        && self.names.get(marker.start..marker.end) == Some(name_bytes)
      {
        return true;
      }
      cur = marker.next;
    }
    false
  }

  fn insert(&mut self, hash: u64, name: &str, rtype: ResourceType, rclass: ResourceClass) {
    let Ok(marker_idx) = u32::try_from(self.markers.len()) else {
      return;
    };
    if marker_idx == FLUSH_NONE {
      return;
    }
    let cap = self.buckets.len();
    let next_len = self.markers.len().saturating_add(1);
    if cap == 0 || next_len.saturating_mul(4) > cap.saturating_mul(3) {
      let target = if cap == 0 {
        MIN_FLUSH_BUCKETS
      } else {
        cap.saturating_mul(2)
      };
      if let Some(new_cap) = target.max(MIN_FLUSH_BUCKETS).checked_next_power_of_two() {
        self.buckets.resize(new_cap, FLUSH_NONE);
        self.buckets.fill(FLUSH_NONE);
        let mask = new_cap.wrapping_sub(1);
        for (idx, marker) in self.markers.iter_mut().enumerate() {
          let Ok(i) = u32::try_from(idx) else {
            break;
          };
          let b = Self::bucket_of(marker.hash, mask);
          let old_head = self.buckets.get(b).copied().unwrap_or(FLUSH_NONE);
          marker.next = old_head;
          if let Some(head) = self.buckets.get_mut(b) {
            *head = i;
          }
        }
      }
    }
    let cap = self.buckets.len();
    if cap == 0 {
      return;
    }
    let mask = cap.wrapping_sub(1);
    let b = Self::bucket_of(hash, mask);
    let old_head = self.buckets.get(b).copied().unwrap_or(FLUSH_NONE);
    let start = self.names.len();
    self.names.extend_from_slice(name.as_bytes());
    let end = self.names.len();
    self.markers.push(FlushMarker {
      hash,
      start,
      end,
      rtype,
      rclass,
      next: old_head,
    });
    if let Some(head) = self.buckets.get_mut(b) {
      *head = marker_idx;
    }
  }

  fn reset_and_cap(&mut self) {
    if self.markers.is_empty() {
      return;
    }
    if self.buckets.len() > MAX_RETAINED_FLUSH_BUCKETS
      || self.buckets.capacity() > MAX_RETAINED_FLUSH_BUCKETS
    {
      self.buckets.clear();
      self.buckets.shrink_to(MAX_RETAINED_FLUSH_BUCKETS);
    } else if !self.buckets.is_empty() {
      let cap = self.buckets.len();
      if self.markers.len().saturating_mul(4) <= cap {
        let mask = cap.wrapping_sub(1);
        for marker in &self.markers {
          if let Some(slot) = self.buckets.get_mut(Self::bucket_of(marker.hash, mask)) {
            *slot = FLUSH_NONE;
          }
        }
      } else {
        self.buckets.fill(FLUSH_NONE);
      }
    }
    self.markers.clear();
    self.names.clear();
    if self.markers.capacity() > MAX_RETAINED_FLUSH_MARKERS {
      self.markers.shrink_to(MAX_RETAINED_FLUSH_MARKERS);
    }
    if self.names.capacity() > MAX_RETAINED_FLUSH_NAME_BYTES {
      self.names.shrink_to(MAX_RETAINED_FLUSH_NAME_BYTES);
    }
  }

  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(super) fn is_empty(&self) -> bool {
    self.markers.is_empty() && self.names.is_empty()
  }

  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(super) fn markers_capacity(&self) -> usize {
    self.markers.capacity()
  }

  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(super) fn buckets_capacity(&self) -> usize {
    self.buckets.capacity()
  }

  #[cfg(all(test, feature = "std", feature = "slab"))]
  pub(super) fn names_capacity(&self) -> usize {
    self.names.capacity()
  }
}

impl<I, R, P> Endpoint<I, R, P>
where
  I: Instant,
  R: Rng,
  P: EndpointPools<I>,
{
  /// Is `addr` advertised by any registered service?  Used by `handle` to
  /// detect multicast-loopback datagrams whose source address matches an
  /// IP we are publishing.  Linear scan over routes;
  /// bounded by the number of registered services + their per-route
  /// address slice.
  ///
  /// `interface_index` is the receiving interface index (from PKTINFO),
  /// used for IPv6 link-local scope matching: without it, the
  /// same `fe80::*` advertised on a different interface would falsely
  /// classify a peer packet as self.  For IPv4 and for non-link-local
  /// IPv6 the scope check is bypassed.
  pub(crate) fn src_matches_advertised(&self, addr: IpAddr, interface_index: u32) -> bool {
    match addr {
      IpAddr::V4(v4) => self
        .services
        .iter()
        .any(|(_, route)| route.a_addrs().contains(&v4)),
      IpAddr::V6(v6) => {
        // Link-local IPv6 addresses (fe80::/10) are scoped per interface;
        // global / unique-local addresses are not.
        let is_link_local = matches!(v6.segments()[0], 0xfe80..=0xfebf);
        self.services.iter().any(|(_, route)| {
          let addrs = route.aaaa_addrs();
          let scopes = route.aaaa_scopes();
          // Defensive: `aaaa_scopes` is the parallel scope slice, but if a
          // future code path produces an unbalanced length we degrade to
          // the bare-address match rather than mismatch-and-panic.
          for (i, a) in addrs.iter().enumerate() {
            if *a != v6 {
              continue;
            }
            if !is_link_local {
              return true;
            }
            let scope = scopes.get(i).copied().unwrap_or(0);
            if scope == 0 || scope == interface_index {
              return true;
            }
          }
          false
        })
      }
    }
  }

  /// Process an incoming datagram. Returns an iterator over routing
  /// decisions; the iterator borrows from `rx`'s payload and from `self`.
  ///
  /// # Contract
  ///
  /// This APPLIES what it routes: a service event is dispatched to the addressed
  /// service inside the iteration, and a query answer was applied eagerly here.
  /// So the confirm-before-anything contract reaches the receive path too — do
  /// not drive this loop while a datagram from
  /// [`Self::poll_service_transmit`] or [`Self::poll_query_transmit`] is still
  /// awaiting its confirm. A driver that sends and confirms as one step
  /// satisfies this by construction.
  ///
  /// The iterator must be driven to exhaustion. What it yields is informational;
  /// what it DOES — dispatching each service event at this `now`, which is what
  /// dates RFC 6762 §8.1's conflict history — happens as it advances.
  ///
  /// `now` is the instant this datagram is PROCESSED at, and every effect it has
  /// is anchored to that one reading: cached records expire from it, an active
  /// query whose `QuerySpec::with_timeout` window has already shut as of `now`
  /// collects nothing from this datagram and suppresses no RFC 6762 §7.3 retry
  /// slot for it, and the returned iterator withholds that query's (informational)
  /// answer routing on the same comparison. A caller that defers `handle`
  /// therefore defers the whole datagram, rather than having part of it land in
  /// one epoch and part in another.
  ///
  /// So `now` carries a bound the CALLER holds, not only schedules this crate
  /// owns, and a driver that samples it once for a whole receive drain hands the
  /// last datagram of that drain a reading from before the first. Under a query's
  /// `max_answers` cap that is not laxity in the caller's favour: an answer
  /// admitted past the window EVICTS one collected inside it. Read the clock per
  /// datagram, adjacent to this call.
  ///
  /// `rx` carries the datagram itself together with what the caller can say
  /// about it — its source, its [`Provenance`], and optionally the receiving
  /// interface and that interface's own address. See [`Received`] for why the
  /// bytes and their provenance arrive as one value.
  ///
  /// [`Received::with_local_ip`] is TRACE-ONLY, and the name is the only reason
  /// it looks like a self signal. A source IP equal to it suppresses nothing:
  /// PKTINFO's local receive address is host/interface level, so every same-host
  /// mDNS sender egresses from the same interface IP, and treating `src ==
  /// local_ip` as self would suppress legitimate co-resident peers and hide
  /// same-host name conflicts. The self question is answered by
  /// [`Received::provenance`], and — for callers that keep no send log — by the
  /// interface-scoped advertised-source guess behind
  /// [`EndpointConfig::with_trust_advertised_src_as_self`].
  ///
  /// [`EndpointConfig::with_trust_advertised_src_as_self`]: crate::EndpointConfig::with_trust_advertised_src_as_self
  pub fn handle<'a, 'e>(
    &'e mut self,
    now: I,
    rx: Received<'a>,
  ) -> Result<RouteEvents<'a, 'e, I, R, P>, HandleError> {
    let Received {
      src,
      data,
      provenance,
      local_ip,
      interface_index,
    } = rx;
    // `None` and `0` are the same instruction to `src_matches_advertised` —
    // "no receiving interface known, so match only scope-0 AAAA entries" — and
    // the `Option` exists so a caller states which one it means.
    let interface_index = interface_index.unwrap_or(0);
    #[cfg(feature = "tracing")]
    let _span = trace_span!("handle", src = %src, len = data.len()).entered();
    #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
    {
      self.stats.packets_rx(1);
      // Datagram length fits in `u64` on every target <= 64-bit.
      #[allow(clippy::cast_possible_truncation)]
      self.stats.bytes_rx(data.len() as u64);
    }

    let header = Header::try_parse(data).map_err(|e| {
      warn!(
        target: "mdns_proto::endpoint",
        src = %src,
        "handle: failed to parse incoming datagram header"
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      self.stats.parse_errors(1);
      HandleError::Parse(e)
    })?;
    if header.flags().opcode() != Opcode::Query {
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      self.stats.packets_dropped(1);
      return Err(HandleError::InvalidOpcode(header.flags().opcode()));
    }
    let header_rcode = header.flags().response_code();
    let is_response = header.flags().is_response();
    // Self-loopback detection. The AUTHORITATIVE per-Endpoint self signal is the
    // caller's [`Provenance`]. The driver computes it by content-matching the
    // datagram against packets it recently sent, ordered by the kernel receive
    // timestamp — facilities that live naturally in the std I/O layer, not in
    // this `no_std` protocol core. Routing our own multicast loopback as a peer
    // packet would cause false ProbeConflicts (self-rename), false
    // HostConflicts, spurious KAS suppression, and double cache writes, so a
    // datagram the caller claims as its own is suppressed as far as its tier
    // warrants: entirely for `OwnEcho`, and for `OwnEchoLikely` only in §10
    // cache population and §7.1/§7.3 quieting — that tier still adjudicates and
    // still answers an §8.1 defence. `Admits::for_datagram` is where the split
    // and its reasons live.
    //
    // `local_ip` is NOT consulted, deliberately. PKTINFO's local receive address
    // is HOST/interface-level — every same-host mDNS sender egresses from the
    // same interface IP, so `src == local_ip` would suppress legitimate
    // co-resident peers and hide same-host name conflicts. It is carried for
    // tracing; `interface_index` is real input, but only to the opt-in
    // advertised-source check below, which is interface-scoped for IPv6
    // link-local.
    //
    // `src_matches_advertised` is that OPT-IN fallback
    // (`EndpointConfig::trust_advertised_src_as_self`, default off) for
    // single-process / sync callers whose provenance is `Unknown`.
    let matched_advertised = self.config.trust_advertised_src_as_self()
      && self.src_matches_advertised(src.ip(), interface_index);
    // RFC 6762 — a Multicast DNS RESPONSE (QR=1) is only
    // trustworthy when it originates from UDP source port 5353. A response
    // from an ephemeral port is an off-path/legacy-unicast artifact that must
    // not be allowed to populate the cache, answer active queries, or drive
    // service conflicts. QUERIES (QR=0) are exempt — legacy unicast queriers
    // legitimately use ephemeral source ports (RFC 6762 §6.7) and we must
    // still respond to them. It is a claim about the SOURCE PORT, not about who
    // sent the datagram, so it is a second axis ANDed into the permissions
    // rather than another `Provenance`.
    let untrusted_response = is_response && src.port() != crate::constants::MDNS_PORT;
    // THE decision, taken once. Every gate below — and every arm of the routing
    // iterator, which carries this value — reads it rather than recomputing a
    // condition that could drift.
    let admits = Admits::for_datagram(
      provenance,
      matched_advertised,
      self.config.answer_questions(),
      untrusted_response,
    );
    // A datagram nothing may act on.
    let inert = admits.all_denied();

    trace!(
      target: "mdns_proto::endpoint",
      src = %src,
      local_ip = ?local_ip,
      interface_index,
      is_response,
      matched_advertised,
      provenance = ?provenance,
      admits = ?admits,
      data_len = data.len(),
      "handle: routing inbound packet"
    );
    if inert {
      debug!(
        target: "mdns_proto::endpoint",
        src = %src,
        provenance = ?provenance,
        matched_advertised,
        untrusted_response,
        "handle: dropped a datagram nothing admits"
      );
      // Whole-datagram suppression takes precedence over section parse errors
      // so `packets_dropped` and `parse_errors` remain mutually exclusive per
      // received datagram; skip section parsing entirely for inert packets.
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      self.stats.packets_dropped(1);
      if header_rcode != ResponseCode::NoError {
        return Err(HandleError::InvalidResponseCode(header_rcode));
      }
      self.datagram_seq = self.datagram_seq.wrapping_add(1);
      return Ok(RouteEvents {
        src,
        reader: None,
        now,
        is_response,
        datagram: crate::event::DatagramId::new(self.datagram_seq),
        proposal_service_cursor: None,
        question_idx: 0,
        service_cursor: 0,
        answer_idx: 0,
        authority_idx: 0,
        pending_query: None,
        answer_query_cursor: None,
        answer_service_cursor: None,
        answer_service_done: false,
        authority_service_cursor: None,
        additional_idx: 0,
        additional_service_cursor: None,
        additional_service_done: false,
        additional_query_cursor: None,
        relinquished_screen: None,
        admits,
        section: Section::Done,
        endpoint: self,
      });
    }

    // Single-pass parse of all four sections (questions, answers, authority,
    // additional). Malformed section framing fails upfront with exactly one
    // `parse_errors(1)` increment, and subsequent section iterators run in O(1).
    let reader = MessageReader::try_parse(data).map_err(|e| {
      warn!(
        target: "mdns_proto::endpoint",
        src = %src,
        "handle: failed to parse incoming datagram sections"
      );
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      self.stats.parse_errors(1);
      HandleError::Parse(e)
    })?;
    // RFC 6891 §6.1.1-§6.1.3: validate EDNS0 OPT placement, EDNS version,
    // option TLV framing, and the full 12-bit extended RCODE before applying
    // any observation or routing effects. Placement and option-TLV violations
    // are parse errors; unsupported EDNS versions and nonzero extended codes
    // (e.g. BADVERS, BADKEY) are whole-datagram drops, keeping `parse_errors`
    // and `packets_dropped` mutually exclusive per datagram.
    let extended_rcode = match reader.edns() {
      Ok(Some(opt)) => {
        let rcode = ResponseCode::from_parts(header_rcode.header_low4(), opt.extended_rcode_upper());
        if opt.version() != 0 {
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          self.stats.packets_dropped(1);
          return Err(HandleError::InvalidResponseCode(
            if rcode != ResponseCode::NoError {
              rcode
            } else {
              ResponseCode::BadVers
            },
          ));
        }
        for option in opt.options() {
          if let Err(e) = option {
            warn!(
              target: "mdns_proto::endpoint",
              src = %src,
              "handle: failed to parse incoming EDNS OPT option"
            );
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            self.stats.parse_errors(1);
            return Err(HandleError::Parse(e));
          }
        }
        rcode
      }
      Ok(None) => header_rcode,
      Err(e) => {
        warn!(
          target: "mdns_proto::endpoint",
          src = %src,
          "handle: failed to validate incoming EDNS OPT record"
        );
        #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
        self.stats.parse_errors(1);
        return Err(HandleError::Parse(e));
      }
    };
    if extended_rcode != ResponseCode::NoError {
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      self.stats.packets_dropped(1);
      return Err(HandleError::InvalidResponseCode(extended_rcode));
    }
    // + cache population: walk the answer section ONCE, eagerly
    // applying side effects so that dropping the returned `RouteEvents`
    // iterator early cannot lose state:
    //   1. populate the passive-observation cache (RFC 6762 §10);
    //   2. for response packets (QR=1), apply `QueryEvent::Answer` to
    //      every name/type-compatible owned `Query` state machine.
    //
    // Iterating answers a single time and dispatching both side effects
    // here keeps the receive path allocation-free w.r.t. fan-out
    // bookkeeping (no Vec of matching keys — `Pool::iter_mut` lets us
    // mutate matching queries in-place).
    //
    // Both are RFC 6762 §10 OBSERVATION: believing what this datagram says about
    // the link. `RouteEvents`' `ToQuery` fan-out reports what happened here, so
    // it reads the same permission — the two must not disagree, or the caller is
    // told about a collection that did not occur.
    if admits.observation() {
      let populate_cache = self.config.populate_cache() && !self.cache.is_zero_capacity();
      // per-packet tracking of `(name, rtype)` pairs that have
      // already had their cache-flush eviction applied.  RFC 6762 §10.2
      // says that on cache-flush the receiver should consider all OTHER
      // cached records for the same `(name, rtype)` to be expired —
      // crucially, "other" excludes the records arriving in the same
      // datagram.  The previous implementation evicted on every
      // cache-flush record, so a multi-A announcement for one host
      // (all A records share `(name, rtype)` and the cache-flush bit)
      // saw the 2nd record evict the 1st, the 3rd evict the 2nd, etc.
      // — only the last A survived.
      //
      // Track which `(name, rtype)` pairs have been flushed in this
      // packet; for subsequent records of the same RRSet, insert with
      // cache_flush=false so they all land together.
      // per-packet flush marker keys on (name, rtype, rclass).
      // Class is part of the cache identity, so the dedup
      // tracker must include it too — otherwise a non-IN cache_flush
      // record in the same packet would consume the marker and the
      // subsequent IN cache_flush would be downgraded to non-flush,
      // leaving stale IN siblings alive past the §10.2 grace window.
      // Reuse per-packet cache-flush tracking scratch across datagrams so
      // steady-state receives perform zero heap allocation.
      self.flushed.reset_and_cap();
      // process the ANSWER section AND the ADDITIONAL section
      // together. Standard DNS-SD responders carry the SRV/TXT/A/AAAA that
      // accompany a PTR answer in the Additional section (RFC 6763 §12); a
      // querier must cache them and apply them to active queries, exactly like
      // answer records. They share the per-packet cache-flush tracker. (QR=0
      // additionals are skipped below by the same is_response gates as QR=0
      // answers — additionals are never known-answer hints.)
      for r in reader.answers().chain(reader.additional()) {
        // RFC 6891 §6.1.1: OPT is a message-level EDNS0 pseudo-RR whose CLASS
        // encodes UDP payload size and whose TTL encodes extended
        // RCODE/version/flags. Consume OPT exclusively through `MessageReader`'s
        // EDNS accessors, never as an answer or cached RR.
        if r.rtype() == ResourceType::Opt {
          continue;
        }

        // eager query state update.  Apply this answer to every
        // matching owned Query in a single mutable pass.  iter_mut is
        // O(N_queries) per record, total O(N_answers × N_queries) —
        // identical to the previous lazy approach, but unconditional
        // (no longer depends on the caller draining the iterator).
        //
        // skip queries that have already delivered their
        // terminal `QueryUpdate` to the caller.  Such queries are
        // retained in the pool ONLY so the caller can drain
        // `collected_answers` — they MUST be frozen: late matching
        // responses that arrive between `poll_query` returning terminal
        // and the caller's eventual `cancel_query` must not mutate
        // collected_answers or trigger FIFO eviction of pre-terminal
        // results.
        if is_response {
          // answers_rx counts only actual QR=1 response records, not
          // QR=0 known-answer hints which should not inflate the counter.
          #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
          self.stats.answers_rx(1);
          for (_, q) in self.queries.iter_mut() {
            // skip on `is_done` AND `terminal_emitted`, not
            // just the latter.  `handle_query_timeout` flips
            // `done = true` BEFORE `poll_query` flips
            // `terminal_emitted` — without the `is_done` arm, an
            // answer arriving in that gap would still mutate
            // `collected_answers`.
            if q.is_done() || q.terminal_emitted() {
              continue;
            }
            if names_match_record(q.qname(), &r) && qry_query_accepts(q, &r) {
              // `now` is this datagram's processing instant, and every effect it
              // has is anchored to it — the cache entry inserted below expires
              // from the same reading. A query whose `QuerySpec::with_timeout`
              // window has shut as of `now` refuses the answer (see
              // `Query::handle_event`), which is what keeps the result set from
              // depending on whether this drain runs before or after the
              // caller's timer pump.
              q.handle_event(QueryEvent::Answer(r), now);
            }
          }
        }

        // gate passive cache population on QR=1.  RFC 6762
        // answer-section records in QUERY packets (QR=0) are
        // known-answer hints, NOT authoritative records — they
        // suppress redundant responses but must not feed the cache.
        // Without this gate a hostile querier could:
        //   * insert forged rdata into the cache (positive-TTL QR=0
        //     answer), or
        //   * delete cached records via TTL=0 QR=0 answers, or
        //   * clamp legitimate cached siblings via QR=0 cache_flush.
        if !populate_cache || !is_response {
          continue;
        }
        // Format the canonical lowercase FQDN directly on the stack. Bails
        // (drops the record) on a malformed label, non-UTF-8 bytes — DNS-SD
        // names are UTF-8 (RFC 6763 §4.1) — or a length violation. Owned `Name`
        // storage is allocated only on a cache miss inside `try_insert_ref`.
        let mut name_buf = [0u8; crate::constants::MAX_NAME_BYTES];
        let Some(name_str) = Name::format_wire_labels_into(r.name().labels(), &mut name_buf) else {
          continue;
        };
        let ttl = core::time::Duration::from_secs(u64::from(r.ttl()));
        let rtype = r.rtype();
        // Split the wire CLASS field via `mdns_class()` so bit 15 (RFC 6762
        // §10.2 cache-flush) is separated from the base 15-bit RR class.
        let mc = r.mdns_class();
        let rclass = mc.class();

        // cache rdata in canonical, case-FOLDED, decompressed wire form on the
        // stack so steady-state dedup refreshes, TTL=0 goodbyes, and cache-flush
        // clamps allocate zero bytes on the heap. A malformed / over-length
        // name-bearing record is dropped, not cached.
        let _ = crate::wire::with_canonical_rdata(
          &r,
          crate::wire::CanonicalRdataForm::MDNS_FOLDED,
          |rdata| {
            // dedup cache-flush within this packet in O(1).  Only the FIRST
            // positive-TTL record per `(name, rtype, rclass)` with the
            // cache-flush bit triggers eviction of pre-existing entries;
            // subsequent records of the same RRSet insert with
            // cache_flush=false so they land alongside the first. TTL=0
            // records must NOT consume the per-packet flush marker.
            let flush_hash = if mc.high_bit() && r.ttl() != 0 {
              let h = crate::cache::hash_rrset(name_str, rtype, rclass);
              (!self.flushed.contains(h, name_str, rtype, rclass)).then_some(h)
            } else {
              None
            };
            let _ = self.cache.try_insert_ref(
              name_str,
              rtype,
              rclass,
              rdata,
              ttl,
              now,
              flush_hash.is_some(),
            );
            if let Some(h) = flush_hash {
              self.flushed.insert(h, name_str, rtype, rclass);
            }
          },
        );
      }
      // Clear and cap retained scratch so a single burst datagram with many
      // compressed names does not pin large heap buffers permanently.
      self.flushed.reset_and_cap();
    }

    // RFC 6762 §7.3 duplicate-question suppression (querier side). When another
    // host multicasts the SAME QM question this endpoint has an active query
    // for — and that query carries NO known answers (empty Answer section, TC
    // clear, so it cannot be suppressing records we still need) — treat our own
    // planned query as already sent and defer its next (re)transmit. The peer's
    // query elicits the same multicast answers, which we receive too, so we
    // avoid adding a redundant query to the link. It is one of the two ways
    // another host's traffic QUIETS ours, so the suppression below reads that
    // permission — deferring our own query's retransmit on our own echo is one
    // of the two places where believing a peer is the more harmful error.
    //
    // questions_rx is bumped for EVERY question in any QR=0 query from port 5353
    // (multicast querier), regardless of whether the answer section is empty.
    // Queries that carry a known-answer section (TC=0, answer_count>0) are still
    // genuine queries whose questions deserve to be counted; only the
    // duplicate-suppression side effect is gated on answer_count==0.
    //
    // The COUNT reads `observation`, the permission that also gates `answers_rx`
    // in the eager pass above: both tally what this endpoint took as a report
    // about the link, so a datagram it does not believe should inflate neither.
    if admits.observation() && !is_response && src.port() == crate::constants::MDNS_PORT {
      #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
      {
        let qcount = reader.header().question_count();
        if qcount > 0 {
          self.stats.questions_rx(u64::from(qcount));
        }
      }
    }

    // only a query from UDP source port 5353 counts. A query from an
    // ephemeral port is a legacy/one-shot resolver (RFC 6762 §6.7) whose request
    // may be answered by UNICAST straight to it — answers we would never see —
    // so suppressing our own multicast query on its behalf could silently lose
    // us the response.
    if admits.quieting()
      && !is_response
      && src.port() == crate::constants::MDNS_PORT
      && reader.header().answer_count() == 0
      && !reader.header().flags().is_truncated()
    {
      for q in reader.questions() {
        // A QU (unicast-response) question is answered unicast to the asker, so
        // it does NOT elicit the multicast answers our query needs — only a
        // shared QM question is a genuine duplicate of ours. Class-gate to IN.
        let qmc = q.mdns_class();
        if qmc.high_bit() || qmc.class() != ResourceClass::In {
          continue;
        }
        for (_, query) in self.queries.iter_mut() {
          if query.is_done() {
            continue;
          }
          // Same question: identical qtype + qclass and a case-insensitive
          // qname match (an ANY query is only a duplicate of another ANY).
          if query.qtype() == q.qtype()
            && query.qclass() == qmc.class()
            && names_match(query.qname(), &q.qname())
          {
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            let suppressed = query.note_duplicate_question(now);
            #[cfg(not(all(feature = "stats", any(feature = "alloc", feature = "std"))))]
            let _suppressed = query.note_duplicate_question(now);
            #[cfg(all(feature = "stats", any(feature = "alloc", feature = "std")))]
            if suppressed {
              self.stats.duplicate_questions_suppressed(1);
            }
          }
        }
      }
    }

    // One datagram, one §8.2 proposal. Bumped per accepted datagram so a
    // service can tell a peer's retransmission from a second proposal by the
    // same peer; see `DatagramId`.
    self.datagram_seq = self.datagram_seq.wrapping_add(1);
    Ok(RouteEvents {
      src,
      reader: Some(reader),
      now,
      is_response,
      datagram: crate::event::DatagramId::new(self.datagram_seq),
      proposal_service_cursor: None,
      question_idx: 0,
      service_cursor: 0,
      answer_idx: 0,
      authority_idx: 0,
      pending_query: None,
      answer_query_cursor: None,
      answer_service_cursor: None,
      answer_service_done: false,
      authority_service_cursor: None,
      additional_idx: 0,
      additional_service_cursor: None,
      additional_service_done: false,
      additional_query_cursor: None,
      relinquished_screen: None,
      admits,
      section: Section::Questions,
      endpoint: self,
    })
  }

  /// Drain endpoint-level transmits. mDNS-side most transmits come from
  /// Service/Query — Endpoint rarely emits anything itself.
  pub fn poll_transmit(
    &mut self,
    _now: I,
    _buf: &mut [u8],
  ) -> Result<Option<Transmit>, TransmitError> {
    Ok(None)
  }

  /// Next deadline (next cache expiration), if any.
  pub fn poll_timeout(&self) -> Option<I> {
    let cache = self.cache.next_expiration();
    // Endpoint-owned withdrawals have no driver-side `Service` to report their
    // deadlines, so the endpoint surfaces the earliest time a withdrawal needs
    // to be pumped (`next_at`) or force-completed (`ceiling_at`) — otherwise the
    // driver could park past a due goodbye round.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    let withdrawal = self.next_withdrawal_deadline();
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    let withdrawal: Option<I> = None;
    match (cache, withdrawal) {
      (Some(c), Some(w)) => Some(c.min(w)),
      (Some(c), None) => Some(c),
      (None, w) => w,
    }
  }

  cfg_heap! {
    /// The earliest time an in-flight withdrawal needs to be pumped (`next_at`) or
    /// force-completed (`ceiling_at`), or `None` when no withdrawal is pending.
    ///
    /// Unlike [`Self::poll_timeout`] this EXCLUDES cache and query deadlines, so a
    /// last-handle shutdown flush can sleep precisely on the next withdrawal action
    /// — and exit as soon as none remain — instead of parking on unrelated cache
    /// expiry (or the driver's wall-clock backstop) after every goodbye is sent.
    pub fn next_withdrawal_deadline(&self) -> Option<I> {
      self
        .withdrawals
        .iter()
        .map(|(_, w)| {
          let [o4, o6] = w.owed;
          let [n4, n6] = w.next_at;
          let [f4, f6] = w.final_attempt;
          let [no4, no6] = w.nsec_owed;
          let [nn4, nn6] = w.nsec_next_at;
          let [nf4, nf6] = w.nsec_final_attempt;
          if o4 == 0 && o6 == 0 && no4 == 0 && no6 == 0 {
            // Already complete (never-announced, sibling-retained-only, or
            // fully paid across both lanes): expose an immediate deadline so a
            // deadline-driven caller drains and releases the route without
            // waiting for the anti-pin ceiling.
            return n4.min(n6).min(nn4).min(nn6).min(w.ceiling_at);
          }
          let mut earliest: Option<I> = None;
          for (owed, next, done_final) in [
            (o4, n4, f4),
            (o6, n6, f6),
            (no4, nn4, nf4),
            (no6, nn6, nf6),
          ] {
            if owed > 0 && !done_final {
              let cand = next.min(w.ceiling_at);
              earliest = Some(match earliest {
                Some(prev) if prev <= cand => prev,
                _ => cand,
              });
            }
          }
          earliest.unwrap_or(w.ceiling_at)
        })
        .min()
    }

    /// Whether any endpoint-owned withdrawal is still in flight (its TTL=0 goodbye
    /// not yet fully sent or force-completed). A shutdown flush loops until this is
    /// `false`, rather than on the aggregate driver deadline.
    pub fn has_pending_withdrawals(&self) -> bool {
      !self.withdrawals.is_empty()
    }
  }

  /// Drive timer-based work (cache TTL sweep, and reclaiming lapsed
  /// relinquished record sets).
  pub fn handle_timeout(&mut self, now: I) -> Result<(), HandleTimeoutError> {
    // Hygiene only: a lapsed row already screens nothing (see
    // `Endpoint::relinquished_asserts`), so this reclaims memory rather than
    // deciding anything. It is here and not on `poll_timeout` for that reason —
    // nothing needs waking for it.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    self.sweep_relinquished(now);
    let n = self.cache.sweep_expired(now);
    if n > 0 {
      let _ = self
        .pending_events
        .insert(EndpointEventEntry(EndpointEvent::CacheExpired));
    }
    Ok(())
  }

  /// Drain a pending endpoint-level event.
  pub fn poll(&mut self) -> Option<EndpointEvent> {
    let key = self.pending_events.iter().next().map(|(k, _)| k)?;
    self.pending_events.try_remove(key).map(|e| e.0)
  }
}
