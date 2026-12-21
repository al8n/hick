//! Assemble outgoing probes, announcements, and responses.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{
  constants::{MDNS_IPV4_GROUP, MDNS_PORT},
  error::EncodeError,
  records::ServiceRecords,
  wire::{DEFAULT_COMPRESSION_TABLE, Header, MessageBuilder, ResourceClass, ResourceType},
};

/// Append the canonical wire form of a TXT record's rdata to `out`: each
/// segment as a length-octet followed by its bytes, in order.
///
/// RFC 6763 §6.1: a TXT record MUST contain at least one string, so when there
/// are NO segments the canonical form is a single zero-length string (one 0x00
/// byte). This MUST match the wire encoding produced by
/// `MessageBuilder::push_txt_answer` / `push_txt_authority`, so the local TXT
/// canonical used for §8.2 tiebreak, §9 conflict comparison, and KAS-hint
/// matching stays byte-symmetric with what a peer actually receives (a peer's
/// compliant empty TXT — a single 0x00 — canonicalizes to the same bytes under
/// [`CanonicalRdataForm::MDNS_FOLDED`](crate::wire::CanonicalRdataForm::MDNS_FOLDED)).
// `'a` reads as single-use, but it cannot be elided at our 1.91 MSRV:
// anonymous lifetimes in `impl Trait` are unstable before they stabilized
// (rustc E0658), so the lifetime must stay named.
#[allow(single_use_lifetimes)]
pub(crate) fn write_canonical_txt<'a>(
  segments: impl Iterator<Item = &'a [u8]>,
  out: &mut std::vec::Vec<u8>,
) {
  let mut wrote_any = false;
  for seg in segments {
    if seg.len() <= u8::MAX as usize {
      // Checked `<= u8::MAX` on the line above.
      #[allow(clippy::cast_possible_truncation)]
      out.push(seg.len() as u8);
      out.extend_from_slice(seg);
      wrote_any = true;
    }
  }
  if !wrote_any {
    out.push(0);
  }
}

/// The DOMAIN of [`canonical_rdata_forms`] — every rrtype it can name a form
/// for at the INSTANCE name.
///
/// A caller that must ENUMERATE the instance identities of a record set (rather
/// than ask about one rtype it already holds) has no other way to reach them,
/// and the endpoint's relinquished-RRset screen is such a caller: it decomposes
/// a set it has given up into the identities that set transmitted. Stating the
/// domain here keeps it in the same file as the rule, and
/// `instance_rtype_exposure_mirrors_the_canonical_forms` walks EVERY rtype and
/// pins all three spellings — this list, `canonical_rdata_forms`'s arms, and
/// [`instance_rtype_exposed`]'s — to each other, so a type added to one without
/// the others fails a test rather than silently losing the screen.
pub(crate) const INSTANCE_CANONICAL_RTYPES: [ResourceType; 3] = [
  ResourceType::Srv,
  ResourceType::Txt,
  ResourceType::Nsec,
];

/// Stack scratch size covering every SRV (<= 261 B) and NSEC (<= 319 B)
/// canonical identity form without heap allocation.
const CANONICAL_FORM_STACK_CAP: usize = 512;

/// Writes a DNS name in canonical lowercase wire form (length-prefixed labels
/// plus `0x00` root terminator) into `out`, returning the number of bytes
/// written or `None` if `out` is too small.
fn write_canonical_wire_name_into(name_str: &str, out: &mut [u8]) -> Option<usize> {
  let trimmed = match name_str.strip_suffix('.') {
    Some(t) => t,
    None => name_str,
  };
  let mut cursor = 0usize;
  if trimmed.is_empty() {
    *out.get_mut(0)? = 0;
    return Some(1);
  }
  for label in trimmed.split('.') {
    if label.is_empty() {
      continue;
    }
    let len = label.len().min(63);
    // Clamped to <= 63 above, so truncation to `u8` is impossible.
    #[allow(clippy::cast_possible_truncation)]
    {
      *out.get_mut(cursor)? = len as u8;
    }
    cursor = cursor.checked_add(1)?;
    let end = cursor.checked_add(len)?;
    let dst = out.get_mut(cursor..end)?;
    let src = label.as_bytes().get(..len)?;
    dst.copy_from_slice(src);
    dst.make_ascii_lowercase();
    cursor = end;
  }
  *out.get_mut(cursor)? = 0;
  cursor.checked_add(1)
}

/// Whether `rtype` belongs to [`INSTANCE_CANONICAL_RTYPES`] — i.e., whether a
/// service emits any canonical instance-owned RRset of this type.
pub(crate) const fn has_instance_canonical_form(rtype: ResourceType) -> bool {
  matches!(
    rtype,
    ResourceType::Srv | ResourceType::Txt | ResourceType::Nsec
  )
}

fn matches_srv_form(records: &ServiceRecords, peer: &[u8]) -> bool {
  let mut buf = [0u8; CANONICAL_FORM_STACK_CAP];
  let Some(hdr) = buf.get_mut(..6) else {
    return false;
  };
  let [p0, p1] = records.priority().to_be_bytes();
  let [w0, w1] = records.weight().to_be_bytes();
  let [port0, port1] = records.port().to_be_bytes();
  hdr.copy_from_slice(&[p0, p1, w0, w1, port0, port1]);
  let Some(rest) = buf.get_mut(6..) else {
    return false;
  };
  let Some(name_len) = write_canonical_wire_name_into(records.host().as_str(), rest) else {
    return false;
  };
  let Some(total) = 6usize.checked_add(name_len) else {
    return false;
  };
  buf.get(..total) == Some(peer)
}

fn matches_txt_form(records: &ServiceRecords, peer: &[u8]) -> bool {
  let mut rest = peer;
  let mut wrote_any = false;
  for seg in records.txt_segments() {
    if seg.len() > usize::from(u8::MAX) {
      continue;
    }
    let Some((&wire_len, after_len)) = rest.split_first() else {
      return false;
    };
    if usize::from(wire_len) != seg.len() {
      return false;
    }
    let Some((wire_seg, tail)) = after_len.split_at_checked(seg.len()) else {
      return false;
    };
    if wire_seg != seg {
      return false;
    }
    rest = tail;
    wrote_any = true;
  }
  if !wrote_any {
    return peer == [0u8];
  }
  rest.is_empty()
}

fn matches_nsec_form(records: &ServiceRecords, types: &[ResourceType], peer: &[u8]) -> bool {
  let mut buf = [0u8; CANONICAL_FORM_STACK_CAP];
  let Some(name_len) = write_canonical_wire_name_into(records.instance().as_str(), &mut buf) else {
    return false;
  };
  let Some(bm_dst) = buf.get_mut(name_len..) else {
    return false;
  };
  let bm_len = crate::wire::TypeBitmap::encode_into(types, bm_dst).unwrap_or(0);
  let Some(total) = name_len.checked_add(bm_len) else {
    return false;
  };
  buf.get(..total) == Some(peer)
}

/// Zero-allocation predicate equivalent to
/// `canonical_rdata_forms(records, rtype).iter().any(|f| f.as_slice() == peer)`.
pub(crate) fn matches_canonical_rdata_form(
  records: &ServiceRecords,
  rtype: ResourceType,
  peer: &[u8],
) -> bool {
  match rtype {
    ResourceType::Srv => matches_srv_form(records, peer),
    ResourceType::Txt => matches_txt_form(records, peer),
    ResourceType::Nsec => {
      if matches_nsec_form(records, &INSTANCE_NSEC_TYPES, peer) {
        return true;
      }
      let (types, len) = instance_rrset_types_array(records);
      let published = types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES);
      matches_nsec_form(records, published, peer)
    }
    _ => false,
  }
}

/// Zero-allocation predicate equivalent to
/// `transmitted_rdata_forms(records, rtype).iter().any(|f| f.as_slice() == peer)`.
pub(crate) fn matches_transmitted_rdata_form(
  records: &ServiceRecords,
  rtype: ResourceType,
  peer: &[u8],
) -> bool {
  match rtype {
    ResourceType::Srv => matches_srv_form(records, peer),
    ResourceType::Txt => matches_txt_form(records, peer),
    ResourceType::Nsec => {
      let (types, len) = instance_rrset_types_array(records);
      let emitted = types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES);
      matches_nsec_form(records, emitted, peer)
    }
    _ => false,
  }
}

/// The canonical rdata forms `records` puts at its INSTANCE name for `rtype`, in
/// the SAME byte format [`CanonicalRdataForm::MDNS_FOLDED`](crate::wire::CanonicalRdataForm::MDNS_FOLDED)
/// produces for a peer record — so a §9 conflict check can tell identical
/// (consistent) rdata from a real conflict. SRV → priority+weight+port (BE) +
/// lowercased wire-form host; TXT → length-prefixed segments; NSEC → see
/// [`our_nsec_identities`].
///
/// The arms are EXACTLY the record types a service emits under its instance
/// name, because that is what "identical to these records" can be true of. A
/// type not emitted yields NO forms, and no peer record equals none of them: a
/// peer record canonicalizes to at least one byte for every type, so an empty
/// answer is "this set asserts no record of this type at this name" rather than
/// "it asserts a zero-length one".
///
/// A LIST, because one rtype can have more than one indistinguishable spelling:
/// §9's rule is about proxies and fault-tolerance twins, which are required to
/// be correct rather than to be this crate, and NSEC is a type where the two
/// currently differ. See [`our_nsec_identities`].
///
/// # It takes the RECORDS, not a `Service`
///
/// Two screens ask this question of two different record sets, and both must get
/// the same answer or the second is a second copy of the rule. `Service` asks it
/// of the set it still publishes ([`Service::classify_instance_rdata`]);
/// `Endpoint` asks it of a set it has RELINQUISHED — a withdrawing route's, or
/// one in its retention list — which no live `Service` holds at all. Keeping one
/// function over `&ServiceRecords` is what stops the endpoint's copy going stale
/// the way the pre-screen list did when conflict routing widened past SRV/TXT.
///
/// [`Service::classify_instance_rdata`]: crate::service::Service
pub(crate) fn canonical_rdata_forms(
  records: &ServiceRecords,
  rtype: ResourceType,
) -> std::vec::Vec<std::vec::Vec<u8>> {
  let mut out = std::vec::Vec::new();
  match rtype {
    ResourceType::Srv => {
      let mut srv = std::vec::Vec::new();
      srv.extend_from_slice(&records.priority().to_be_bytes());
      srv.extend_from_slice(&records.weight().to_be_bytes());
      srv.extend_from_slice(&records.port().to_be_bytes());
      super::proposal::write_canonical_wire_name(records.host().as_str(), &mut srv);
      out.push(srv);
    }
    ResourceType::Txt => {
      // empty TXT → single zero-length string (one 0x00), matching both our wire
      // form and a peer's compliant empty TXT canonicalization.
      let mut txt = std::vec::Vec::new();
      write_canonical_txt(records.txt_segments(), &mut txt);
      out.push(txt);
    }
    ResourceType::Nsec => out = our_nsec_identities(records),
    _ => {}
  }
  out
}

/// Did `emitted` put a record of `rtype` on the wire under the INSTANCE name?
///
/// The exposure half of [`canonical_rdata_forms`], and its arms MIRROR that
/// function's — one says which types a record set CAN assert at its instance
/// name, this says which of them a given generation actually did assert. The
/// endpoint's relinquished-RRset screen needs both: a set it retains only
/// disowns an echo of a record that was genuinely transmitted, since a record
/// never transmitted has no echo to disown and screening for it would suppress a
/// GENUINE peer conflict instead.
///
/// A type this record set asserts no form of answers `false` here too, which is
/// why the `_` arm is safe: the two functions are read together and a type
/// absent from one is absent from the other. `instance_rtype_forms_are_tracked`
/// in the tests pins them to each other, because a type added to
/// `canonical_rdata_forms` without a row here would silently lose its screen.
pub(crate) fn instance_rtype_exposed(emitted: &EmittedRecords, rtype: ResourceType) -> bool {
  match rtype {
    ResourceType::Srv => emitted.srv(),
    ResourceType::Txt => emitted.txt(),
    ResourceType::Nsec => emitted.nsec(),
    _ => false,
  }
}

/// Write a probe message per RFC 6762 §8.1: an ANY question for the instance
/// name (with unicast-response bit set) and the proposed unique records in the
/// authority section.
///
/// * Question section: `instance` ANY IN, unicast-response bit set (§5.4).
/// * Authority section: SRV + TXT + A records + AAAA records — the "I propose
///   to own these" claims that allow simultaneous probers to detect conflicts
///   and run the tiebreak algorithm.
pub(crate) fn write_probe(records: &ServiceRecords, out: &mut [u8]) -> Result<usize, EncodeError> {
  let header = Header::new(); // QR=0, opcode=Query
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
  // Question: ANY for instance name, unicast-response bit set (RFC §5.4).
  b.push_question(
    records.instance(),
    ResourceType::Any,
    ResourceClass::In,
    true,
  )?;
  // Authority section: proposed unique RR set.
  b.push_srv_authority(
    records.instance(),
    records.ttl_secs(),
    records.priority(),
    records.weight(),
    records.port(),
    records.host(),
  )?;
  b.push_txt_authority(
    records.instance(),
    records.ttl_secs(),
    records.txt_segments(),
  )?;
  for a in records.a_addrs_slice() {
    b.push_a_authority(records.host(), records.ttl_secs(), *a)?;
  }
  for a in records.aaaa_addrs_slice() {
    b.push_aaaa_authority(records.host(), records.ttl_secs(), *a)?;
  }
  b.finish()
}

/// RFC 6762 §6.1 ("negative responses"): append an NSEC record for the service
/// INSTANCE name to the Additional section, asserting the record types this
/// record set publishes there. A querier asking that name for another type then
/// receives a "no such record" answer instead of waiting out a retransmission
/// timeout. The NSEC "Next Domain Name" is the owner name itself
/// (§6.1), and the cache-flush bit is set (the records it describes are unique,
/// §10.2).
///
/// WHAT it asserts is [`emitted_nsec_types`], the one home of that rule. This
/// function only encodes the answer, so it cannot disagree with the recognition
/// side about what our own NSEC says.
///
/// Only the instance NSEC is ever emitted, never a host NSEC: `write_probe`
/// claims the instance name with an rrtype-ANY probe and §9 renames a duplicate,
/// whereas a host name is never probed and may legitimately be shared. Where the
/// two names COINCIDE the instance NSEC IS a host NSEC, and its bitmap names the
/// address records this record set puts at that name — read
/// [`emitted_nsec_types`] for what that bitmap can and cannot vouch for.
///
/// Best-effort: it rides the Additional section, so if it does not fit the
/// remaining buffer the builder is rolled back to before it and the positive
/// answers already written are sent unchanged — adding the record must never
/// turn a deliverable response into a dropped one.
///
/// Returns whether the NSEC actually made it into the message. The rollback is
/// why that answer must be REPORTED rather than assumed: exposure tracking asks
/// "did this record reach the wire", and a rolled-back record did not. See
/// [`EmittedRecords::nsec`].
fn push_service_nsec_required<const COMP_N: usize>(
  b: &mut MessageBuilder<'_, COMP_N>,
  records: &ServiceRecords,
) -> Result<(), EncodeError> {
  let (types, len) = instance_rrset_types_array(records);
  let types = types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES);
  b.push_nsec_additional(records.instance(), records.ttl_secs(), types, true)
}

fn push_service_nsec<const COMP_N: usize>(
  b: &mut MessageBuilder<'_, COMP_N>,
  records: &ServiceRecords,
) -> bool {
  let (types, len) = instance_rrset_types_array(records);
  let types = types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES);
  b.try_with_checkpoint(|scope| {
    scope.push_nsec_additional(records.instance(), records.ttl_secs(), types, true)
  })
  .is_ok()
}

/// Returns `true` when `records` publishes an RRset of `rtype` directly at
/// `records.instance()`. Shares [`instance_rrset_types_array`] with
/// [`push_service_nsec`] so the absent-type query check and the emitted NSEC
/// bitmap can never disagree.
pub(crate) fn instance_publishes_type(records: &ServiceRecords, rtype: ResourceType) -> bool {
  let (types, len) = instance_rrset_types_array(records);
  types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES).contains(&rtype)
}

/// The types a service instance name owns IN ITS OWN RIGHT: `{SRV, TXT}`
/// (RFC 6763 §4).
///
/// The SEED of [`instance_rrset_types`], and only that. An instance name does
/// not always hold just these two, so nothing may treat this constant as the
/// answer to "what is at that name" — ask [`instance_rrset_types`] for what this
/// record set puts there, and [`emitted_nsec_types`] for how far that may be
/// asserted.
pub(crate) const INSTANCE_NSEC_TYPES: [ResourceType; 2] =
  [ResourceType::Srv, ResourceType::Txt];

/// Every RRTYPE THIS RECORD SET puts at its INSTANCE name — this record set's
/// view of that name, which is not the same thing as the name's contents; see
/// [`emitted_nsec_types`] for the limits of what it may be used to assert.
///
/// [`INSTANCE_NSEC_TYPES`] — plus A and/or AAAA when the HOST name IS the
/// instance name and the corresponding address slice is non-empty, because then
/// [`write_announce_with_nsec`] emits those address records at this very name (it writes
/// them at `records.host()`, and the two names are one).
///
/// ONE home for that union, because two sides read it and they used to keep a
/// copy each: emission reaches it through [`emitted_nsec_types`] and recognition
/// through [`our_nsec_identities`]. While they were separate, the emitted NSEC
/// asserted `{SRV, TXT}` at a name the same datagram was putting addresses at —
/// a §6.1 negative answer denying records its own announcement carried.
fn instance_rrset_types_array(records: &ServiceRecords) -> ([ResourceType; 4], usize) {
  let mut types = [
    ResourceType::Srv,
    ResourceType::Txt,
    ResourceType::A,
    ResourceType::Aaaa,
  ];
  let mut len = 2usize;
  if records.instance().same_owner(records.host()) {
    if !records.a_addrs_slice().is_empty()
      && let Some(slot) = types.get_mut(len)
    {
      *slot = ResourceType::A;
      len = len.saturating_add(1);
    }
    if !records.aaaa_addrs_slice().is_empty()
      && let Some(slot) = types.get_mut(len)
    {
      *slot = ResourceType::Aaaa;
      len = len.saturating_add(1);
    }
  }
  (types, len)
}

fn instance_rrset_types(records: &ServiceRecords) -> std::vec::Vec<ResourceType> {
  let (types, len) = instance_rrset_types_array(records);
  types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES).to_vec()
}

/// The RFC 6762 §6.1 type bitmap this crate asserts at `records`' instance name:
/// [`instance_rrset_types`], every time.
///
/// # What one record set can vouch for, and what it cannot
///
/// The bitmap is what THIS RECORD SET publishes at that name, and that is the
/// whole of its warrant. It is NOT a statement that the name holds nothing else
/// on the link, because a `ServiceRecords` cannot see another route's records
/// and the endpoint admits routes that can publish at this very name:
///
/// * a sibling sharing the HOST name, which `Endpoint::host_addresses_disagree`
///   admits whenever the two publish disjoint address families — where that host
///   name is also this instance name, the sibling's family is denied here
///   (#147);
/// * a route whose HOST name is this INSTANCE name: registration compares
///   instance names to instance names and host names to host names, and never
///   across the two roles (#147);
/// * a PTR record at an instance name, which this bitmap never names — the
///   DNS-SD meta PTR, or another route's service-type or subtype name (#145);
/// * an NSEC outliving the owner that emitted it (#146).
///
/// What this bitmap DOES buy is the filed defect and only it: the §6.1 negative
/// answer no longer denies records the SAME record set publishes at that name. A
/// fixed `{SRV, TXT}` denied the A and AAAA records sitting in its own datagram
/// every time the host name was the instance name — cache-flush bit set, so a
/// querier stopped asking for addresses it had just been handed. The cross-route
/// cases above are left to the endpoint-wide owner state the proto layer is not
/// handed; #144 through #147 all wait on it. A reader must not take this bitmap
/// as authoritative for the whole link.
///
/// # Why the answer is not to withhold the record
///
/// Because withholding removes a real negative response rather than a
/// decoration. `endpoint::route` matches a question against a route's own unique
/// names and, with answering enabled, routes it on THE NAME ALONE — there is no
/// qtype filter. A query for an ABSENT type at an owned name therefore reaches
/// the service, [`write_announce_filtered`] answers it with the record set, and
/// the NSEC riding along is the only thing that tells the querier the type it
/// asked for is not there. §6.1 asks a responder to *"respond asserting the
/// nonexistence of that record using a DNS NSEC record"* and says nothing about
/// which section carries it.
///
/// Withholding does not reach the residuals it would be traded for, either. They
/// turn on what a SECOND route publishes, and
/// `records.instance().same_owner(records.host())` — the only test one record
/// set can run — cannot see one: the route whose HOST name is our INSTANCE name
/// is invisible to that test, at a name this encoder writes at either way. So
/// withholding suppresses accurate negatives where nothing is shared, and leaves
/// the cross-route false negatives standing.
///
/// Of the two bitmaps available at a shared name, this is also the narrower
/// denial: `{SRV, TXT, A}` denies one address family where `{SRV, TXT}` denied
/// both.
pub(crate) fn emitted_nsec_types(records: &ServiceRecords) -> std::vec::Vec<ResourceType> {
  instance_rrset_types(records)
}

/// Every instance-NSEC rdata that is INDISTINGUISHABLE FROM OURS, in the
/// identity form [`CanonicalRdataForm::MDNS_FOLDED`](crate::wire::CanonicalRdataForm::MDNS_FOLDED) yields
/// for a peer's record: `next_name` — the owner name itself (§6.1) — in
/// case-folded wire form, then the RFC 4034 §4.1.2 type bitmap.
///
/// # Why a SET, when we emit at most one
///
/// RFC 6762 §9's "resource records with identical rdata are never considered
/// inconsistent" exists for "proxies and other fault-tolerance mechanisms",
/// which means the twin at the other end is not required to be this crate. It is
/// required to be CORRECT — and where the two differ, both spellings have to be
/// recognised as ours or the twin renames us.
///
/// They differ in exactly one configuration. When the host name IS the instance
/// name, this service publishes its A/AAAA records at the instance name too (see
/// `write_probe` and `proposal::our_proposal`, which counts them for the same
/// reason), so [`instance_rrset_types`] is wider than `{SRV, TXT}` there — and
/// the wider set is the one [`push_service_nsec`] writes.
///
/// RECOGNITION MAY NOT FOLLOW EMISSION. An NSEC arriving at a name we are
/// probing is adjudicated whether or not we would have written that exact
/// bitmap, so both spellings must read as identical rdata — otherwise a twin's
/// record is inconsistent rdata at a name we are probing, which is an RFC 6762
/// §8.1 defeat. Both are kept for that reason: the bare `{SRV, TXT}` is what a
/// twin treating the name as an ordinary instance name sends, the wider set is
/// what one that notices the addresses sends, and neither is a conflict. The two
/// coincide — one entry — in every configuration where the host is a separate
/// name.
///
/// LENIENCE IS THE SAFE DIRECTION HERE, and the opposite of what HISTORY may
/// claim about the same rrtype: see [`transmitted_rdata_forms`].
pub(crate) fn our_nsec_identities(records: &ServiceRecords) -> std::vec::Vec<std::vec::Vec<u8>> {
  let mut forms = std::vec::Vec::new();
  forms.push(nsec_identity(records, &INSTANCE_NSEC_TYPES));
  let published = nsec_identity(records, &instance_rrset_types(records));
  if !forms.contains(&published) {
    forms.push(published);
  }
  forms
}

/// The instance-NSEC identity for one type bitmap: `next_name` — the owner name
/// itself (§6.1) — in case-folded wire form, then the RFC 4034 §4.1.2 bitmap.
fn nsec_identity(records: &ServiceRecords, types: &[ResourceType]) -> std::vec::Vec<u8> {
  let mut out = std::vec::Vec::new();
  super::proposal::write_canonical_wire_name(records.instance().as_str(), &mut out);
  let mut bm_buf = [0u8; 64];
  if let Ok(n) = crate::wire::TypeBitmap::encode_into(types, &mut bm_buf) {
    out.extend_from_slice(bm_buf.get(..n).unwrap_or(&[]));
  }
  out
}

/// Writes [`emitted_nsec_identity`] into `out` without allocating a fresh
/// buffer.
fn write_emitted_nsec_identity(records: &ServiceRecords, out: &mut std::vec::Vec<u8>) {
  let (types, len) = instance_rrset_types_array(records);
  let types = types.get(..len).unwrap_or(&INSTANCE_NSEC_TYPES);
  super::proposal::write_canonical_wire_name(records.instance().as_str(), out);
  let mut bm_buf = [0u8; 64];
  if let Ok(n) = crate::wire::TypeBitmap::encode_into(types, &mut bm_buf) {
    out.extend_from_slice(bm_buf.get(..n).unwrap_or(&[]));
  }
}

/// The instance-NSEC rdata THIS ENCODER PUTS ON THE WIRE for `records` — the one
/// form [`push_service_nsec`] writes, and the only NSEC bytes any echo of ours
/// can carry.
///
/// It agrees with the encoder BY CONSTRUCTION rather than by coincidence, which
/// is the whole point of naming it: both read [`emitted_nsec_types`], so neither
/// can drift from the bitmap the other means. It is also an entry of
/// [`our_nsec_identities`] — the two callers want opposite things from that list
/// and only one of them may have the whole of it. See
/// [`transmitted_rdata_forms`].
pub(crate) fn emitted_nsec_identity(records: &ServiceRecords) -> std::vec::Vec<u8> {
  nsec_identity(records, &emitted_nsec_types(records))
}

/// The canonical rdata forms `records` ACTUALLY TRANSMITS at its instance name
/// for `rtype` — the HISTORY half of [`canonical_rdata_forms`], and never wider
/// than it.
///
/// # Why history may not use the classifier's list
///
/// [`canonical_rdata_forms`] answers *"could a record set indistinguishable from
/// ours have sent this?"*. That leniency is correct where it is asked: a
/// conforming RFC 6762 §9 fault-tolerance twin publishing the ACCURATE NSEC
/// bitmap at a name that really does hold all four types is a legitimate twin,
/// and §9's identical-rdata rule protects it from our rename.
///
/// The endpoint's relinquished-RRset screen asks something narrower and purely
/// factual: *"did these exact bytes leave this endpoint, on this family, in this
/// generation?"* — and a form this crate never encodes did not. Answering that
/// one from the classifier's list converts semantic compatibility into false
/// wire provenance: a GENUINE peer's conforming NSEC reads as an old self-echo,
/// and the decisive §8.1 / §9 conflict against a successor is withheld for the
/// whole retention window. See `crate::endpoint::relinquished::asserts`.
///
/// # The arms
///
/// SRV and TXT DELEGATE, because each yields exactly one form there and that
/// form IS the encoded one — `push_srv_answer` and `push_txt_answer` write the
/// same bytes [`canonical_rdata_forms`] builds, which is what makes the §8.2
/// byte-symmetry invariant hold. NSEC is the one rtype whose classifier list can
/// be WIDER than what the encoder emits: where the instance name is also the
/// host name it also accepts a twin's bare `{SRV, TXT}` spelling, which this
/// crate does not write there, so history keeps the emitted bitmap alone.
///
/// A type absent from every arm yields NOTHING, and that is the direction to
/// fail in: retaining too little re-opens a stale echo for the identities
/// dropped, while retaining too much suppresses a genuine peer's conflict — the
/// terminal outcome from the other side. `transmitted_forms_never_widen_the_
/// canonical_ones` walks [`INSTANCE_CANONICAL_RTYPES`] and pins both halves.
pub(crate) fn transmitted_rdata_forms(
  records: &ServiceRecords,
  rtype: ResourceType,
) -> std::vec::Vec<std::vec::Vec<u8>> {
  match rtype {
    ResourceType::Srv | ResourceType::Txt => canonical_rdata_forms(records, rtype),
    ResourceType::Nsec => std::vec![emitted_nsec_identity(records)],
    _ => std::vec::Vec::new(),
  }
}

/// WHICH SECTION of a message a record sits in — the arriving half of the
/// qualifier [`transmitted_envelope`] states the transmitted half of.
///
/// Three variants because the QR=1 conflict fan-out walks three sections. The
/// question section carries no records at all, and the iterator's
/// `AuthorityProposals` phase is a second pass over the SAME authority records
/// rather than a fourth section, so it needs no variant of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecordSection {
  /// The answer section — where every positive multicast record this crate
  /// encodes goes EXCEPT the RFC 6762 §6.1 instance NSEC.
  Answer,
  /// The authority section. QR=0 it carries a peer's §8.2 proposal; QR=1 it is
  /// classed with the responses. [`write_probe`] is the only encoder here that
  /// writes one, and a probe latches no exposure — see [`transmitted_envelope`].
  Authority,
  /// The additional section — where [`push_service_nsec`] puts the §6.1
  /// instance NSEC, and where a CONFORMING responder routinely puts the
  /// addresses this crate keeps in the answer section.
  Additional,
}

/// Could a record of `rtype` arriving in `section` with this `cache_flush` bit
/// be an ECHO of something this crate put on the MULTICAST group?
///
/// The WIRE ENVELOPE half of the same question [`transmitted_rdata_forms`]
/// answers for rdata, and it lives beside that function for the same reason:
/// "what this endpoint transmitted" gets ONE description, so the endpoint's
/// relinquished-history screen cannot drift from the encoders it is describing.
/// Both of this crate's positive multicast encoders — [`write_announce_with_nsec`] and
/// [`write_announce_filtered`] — write:
///
/// * the unique instance SRV / TXT and the host A / AAAA in the ANSWER section,
///   each with the RFC 6762 §10.2 cache-flush bit SET;
/// * the §6.1 instance NSEC in the ADDITIONAL section, through the single
///   [`push_service_nsec`] call site, also cache-flushed;
/// * nothing whatever in the AUTHORITY section. [`write_probe`] writes one, but
///   a probe is QR=0 and latches no exposure (`AwaitingConfirm::Probe` records
///   none), so no identity this screen can answer for has ever been in a QR=1
///   authority section.
///
/// # Why both qualifiers are exact for a real echo, and what a mismatch means
///
/// An echo is a RE-DELIVERY of a datagram — kernel loopback, or the 802.11
/// base-station re-broadcast RFC 6762 §8.2 names — not a re-encoding of it.
/// The UDP payload is the same bytes, so the header counts that place a record
/// in its section are ours, and the cache-flush bit, which is bit 15 of the
/// record's own CLASS field, is ours. A genuine echo therefore arrives in the
/// section we wrote it in with the bit we set, and NEITHER qualifier can reject
/// one.
///
/// So a mismatch says the datagram is not our echo, and the two readings of
/// that agree: either a conforming peer put an address in ADDITIONAL beside its
/// SRV (RFC 6763 §12's own advice, and an ordinary browse response), or
/// something re-encoded our bytes — which is a §9 fault-tolerance twin or a
/// replaying peer, and this cell's whole premise is that neither may be
/// disowned. Both point the same way: deliver the conflict.
///
/// # The direction it fails in
///
/// `false` for anything it does not recognise, exactly as
/// [`transmitted_rdata_forms`] yields no form for a type it does not encode.
/// Claiming an envelope this crate never wrote would suppress a GENUINE peer's
/// terminal `HostConflict` — a conforming responder's Additional-section
/// address is reachable with ordinary traffic, no crafted case required — while
/// failing to claim one it did write can only re-open a stale self-echo, which
/// the §8.2 deferral and §9's reversible same-name reset already bound.
///
/// # The cache-flush bit is per rrtype, not a flat conjunct
///
/// Because it would be WRONG for a shared record. The service-type and RFC 6763
/// §7.1 subtype PTRs go out with the bit clear, and they are outside every arm
/// here for the same reason [`instance_rtype_exposed`] has no PTR row: their
/// owner is neither the instance name nor the host name, so the screen never
/// answers for them. A PTR arm added here would need its own `!cache_flush`
/// rule, not this one.
pub(crate) const fn transmitted_envelope(
  rtype: ResourceType,
  section: RecordSection,
  cache_flush: bool,
) -> bool {
  match rtype {
    // The unique instance and host records, every one of them an answer.
    ResourceType::Srv | ResourceType::Txt | ResourceType::A | ResourceType::Aaaa => {
      matches!(section, RecordSection::Answer) && cache_flush
    }
    // The §6.1 negative response, and the only thing this crate ever writes
    // into the additional section.
    ResourceType::Nsec => matches!(section, RecordSection::Additional) && cache_flush,
    _ => false,
  }
}

/// WHICH OF OUR OWNER NAMES a record of `rtype` sits at, or `None` for a type
/// these encoders never write.
///
/// The ONE statement of the record-to-owner rule, and it lives beside the
/// encoders because they are what make it true: [`write_announce_with_nsec`] and
/// [`write_announce_filtered`] push the service-type PTR at
/// `records.service_type()`, the SRV and TXT at `records.instance()`, every
/// A / AAAA at `records.host()`, and [`push_service_nsec`] the §6.1 NSEC at
/// `records.instance()`. `the_owner_name_rule_is_the_one_the_encoders_write_at`
/// walks a real message and puts every record it emits to this answer, so an
/// encoder that moves a record to another owner fails a test rather than
/// silently splitting the rule in two.
///
/// # Both halves of §7.1 known-answer suppression read it
///
/// RFC 6762 §7.1 identifies an RRset by (name, type, class, rdata), so a
/// known-answer may suppress one of our records only when it names the very
/// owner that record sits at. A same-rtype, same-rdata answer under a DIFFERENT
/// owner name is a DIFFERENT RRset and must not silence us — otherwise a
/// querier could quiet our `host.local A x` by sending `_svc._tcp.local A x`.
///
/// Ingest binds a hint by asking this for the ARRIVING record's rtype and
/// requiring that record's name to match; the emit-side filter then needs no
/// owner test of its own, because a stored hint of the same rtype is by
/// construction a hint at the same owner name. The two used to answer the
/// question separately — ingest by walking our names in a precedence order,
/// emission by matching on rtype — and where a service's instance name IS its
/// host name they disagreed: an inbound A known-answer took the instance arm
/// because that name matched first, while the A candidate was owned by the host,
/// so `hint.owner == owner` could never hold and §7.1 suppression for host
/// addresses silently never fired.
///
/// # What is deliberately outside it
///
/// The RFC 6763 §7.1 SUBTYPE PTRs, which [`write_announce_filtered`] does not
/// KAS-filter: no candidate is ever offered under a `_sub` name, so a
/// known-answer at one has nothing to suppress and this answers for the
/// service-type PTR alone. And a type these encoders do not write at all, which
/// gets `None` — the direction that can only fail to suppress.
pub(crate) fn emitted_owner_name(
  records: &ServiceRecords,
  rtype: ResourceType,
) -> Option<&crate::Name> {
  match rtype {
    ResourceType::Ptr => Some(records.service_type()),
    ResourceType::Srv | ResourceType::Txt | ResourceType::Nsec => Some(records.instance()),
    ResourceType::A | ResourceType::Aaaa => Some(records.host()),
    _ => None,
  }
}

/// Write an unsolicited announcement: SRV, TXT, A, AAAA records.
///
/// Returns the encoded length and whether the RFC 6762 §6.1 instance NSEC rode
/// with it — best-effort, so it can be rolled back when the buffer is full, and
/// the caller latches exposure for what actually went out.
#[cfg(all(test, any(feature = "alloc", feature = "std")))]
pub(crate) fn write_announce(
  records: &ServiceRecords,
  out: &mut [u8],
) -> Result<(usize, bool), EncodeError> {
  write_announce_with_nsec(records, out, true)
}

/// Encode an unsolicited announcement, optionally omitting the RFC 6762 §6.1
/// instance NSEC when `include_nsec` is `false` (for example, when another
/// route on the same endpoint publishes records at `records.instance()`).
pub(crate) fn write_announce_with_nsec(
  records: &ServiceRecords,
  out: &mut [u8],
  include_nsec: bool,
) -> Result<(usize, bool), EncodeError> {
  let header = Header::new().with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
  // PTR: service-type → instance (RFC 6763 §4.1, required for DNS-SD browsers)
  b.push_ptr_answer(
    records.service_type(),
    records.ttl_secs(),
    records.instance(),
  )?;
  // RFC 6763 §7.1 subtype PTRs: <sub>._sub.<type> → instance. Shared records
  // (like the main service-type PTR), so NO cache-flush bit.
  for sub in records.subtype_names() {
    b.push_ptr_answer(sub, records.ttl_secs(), records.instance())?;
  }
  // SRV — unique record: set cache-flush bit (RFC 6762 §10.2).
  b.push_srv_answer(
    records.instance(),
    records.ttl_secs(),
    records.priority(),
    records.weight(),
    records.port(),
    records.host(),
    true,
  )?;
  // TXT — unique record: set cache-flush bit.
  b.push_txt_answer(
    records.instance(),
    records.ttl_secs(),
    records.txt_segments(),
    true,
  )?;
  // A records (one per address) — unique: set cache-flush bit.
  for a in records.a_addrs_slice() {
    b.push_a_answer(records.host(), records.ttl_secs(), *a, true)?;
  }
  // AAAA records — unique: set cache-flush bit.
  for a in records.aaaa_addrs_slice() {
    b.push_aaaa_answer(records.host(), records.ttl_secs(), *a, true)?;
  }
  // RFC 6762 §6.1 negative responses (Additional section).
  let nsec = if include_nsec {
    push_service_nsec(&mut b, records)
  } else {
    false
  };
  Ok((b.finish()?, nsec))
}

/// Write an RFC 6763 §9 meta-query answer: a single shared PTR
/// `_services._dns-sd._udp.<domain>. -> <service_type>`. Shared (many responders
/// on the link advertise the same type), so NO cache-flush bit. `meta_name` is
/// the meta-query owner name the caller has validated.
pub(crate) fn write_meta_response(
  records: &ServiceRecords,
  meta_name: &crate::Name,
  out: &mut [u8],
) -> Result<usize, EncodeError> {
  let header = Header::new().with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
  b.push_ptr_answer(meta_name, records.ttl_secs(), records.service_type())?;
  b.finish()
}

/// RFC 1035 §4.2.1: maximum UDP DNS payload size for conventional non-EDNS
/// legacy unicast replies (RFC 6762 §6.7).
pub(crate) const LEGACY_UNICAST_MAX_UDP_BYTES: usize = 512;

/// Write a legacy unicast RFC 6763 §9 meta reply: echoes the query ID +
/// meta question, then the single shared meta-PTR `<meta> -> service_type` at
/// the §6.7-capped TTL with the cache-flush bit cleared. A non-mDNS resolver is
/// not on the multicast group, so its service-type enumeration must be answered
/// by a unicast echo — this is the §9 analogue of [`write_legacy_response`].
///
/// Caps output at [`LEGACY_UNICAST_MAX_UDP_BYTES`] (512 bytes, RFC 1035 §4.2.1);
/// if the meta-PTR does not fit after the echoed question, rolls it back and
/// sets `TC=1`.
pub(crate) fn write_legacy_meta_response(
  records: &ServiceRecords,
  query_id: u16,
  meta_name: &crate::Name,
  qtype: ResourceType,
  qclass: ResourceClass,
  out: &mut [u8],
) -> Result<usize, EncodeError> {
  let cap = out.len().min(LEGACY_UNICAST_MAX_UDP_BYTES);
  let out = out.get_mut(..cap).unwrap_or_default();
  let header = Header::new().with_id(query_id).with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(out, header)?.with_compression_mode(crate::wire::CompressionMode::Unicast);
  b.push_question(meta_name, qtype, qclass, false)?;
  let ttl = records.ttl_secs().min(LEGACY_UNICAST_MAX_TTL_SECS);
  if matches!(qclass, ResourceClass::In | ResourceClass::Any)
    && matches!(qtype, ResourceType::Ptr | ResourceType::Any)
  {
    match b
      .try_with_checkpoint(|scope| scope.push_ptr_answer(meta_name, ttl, records.service_type()))
    {
      Ok(()) => {}
      Err(EncodeError::BufferTooSmall(_)) => {
        b.header_mut().flags_mut().set_truncated(true);
      }
      Err(e) => return Err(e),
    }
  }
  b.finish()
}

/// RFC 6762 §6.7: cap on the TTL of records in a legacy unicast response, so a
/// non-mDNS resolver (which doesn't run mDNS cache maintenance) doesn't hold
/// our records longer than a few seconds.
pub(crate) const LEGACY_UNICAST_MAX_TTL_SECS: u32 = 10;

/// Write a legacy unicast response (RFC 6762 §6.7) for a querier that is not
/// an mDNS participant (it sent a one-shot query from an ephemeral port).
///
/// Unlike a multicast response it: (a) echoes the original query ID, (b) repeats
/// the question (so a conventional DNS resolver can match the reply), (c) caps
/// record TTLs at [`LEGACY_UNICAST_MAX_TTL_SECS`], (d) clears the cache-flush
/// bit (the resolver doesn't implement §10.2 semantics), (e) uses standard
/// unicast DNS compression (`CompressionMode::Unicast`, leaving `SRV` targets
/// uncompressed per RFC 3597 §4 and RFC 6762 §18.14), and (f) caps the UDP
/// payload at [`LEGACY_UNICAST_MAX_UDP_BYTES`] (512 bytes, RFC 1035 §4.2.1),
/// rolling back any complete RRset that does not fit, setting `TC=1`, and
/// reporting only the records actually emitted.
pub(crate) fn write_legacy_response(
  records: &ServiceRecords,
  query_id: u16,
  qname: &crate::Name,
  qtype: ResourceType,
  qclass: ResourceClass,
  out: &mut [u8],
) -> Result<(usize, EmittedRecords), EncodeError> {
  let cap = out.len().min(LEGACY_UNICAST_MAX_UDP_BYTES);
  let out = out.get_mut(..cap).unwrap_or_default();
  let header = Header::new().with_id(query_id).with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
    MessageBuilder::try_new(out, header)?.with_compression_mode(crate::wire::CompressionMode::Unicast);
  // Echo the question (no QU bit in a response). If the buffer cannot even hold
  // the header plus echoed question, fail upfront rather than sending a torn packet.
  b.push_question(qname, qtype, qclass, false)?;
  let ttl = records.ttl_secs().min(LEGACY_UNICAST_MAX_TTL_SECS);

  let class_matches_in = matches!(qclass, ResourceClass::In | ResourceClass::Any);
  let mut emitted = EmittedRecords::default();
  if !class_matches_in {
    return Ok((b.finish()?, emitted));
  }

  let is_direct = |owner: &crate::Name, rtype: ResourceType| -> bool {
    class_matches_in && owner.same_owner(qname) && (qtype == ResourceType::Any || qtype == rtype)
  };

  let subtypes = records.subtype_names();
  let mut emitted_subtypes: std::vec::Vec<crate::Name> = std::vec::Vec::new();
  let mut truncated = false;

  // Two-pass emission: pass 0 (`want_direct = true`) emits every RRset directly
  // matching both `qname` and `qtype` (even when a host name overlaps a subtype
  // or service-type owner); pass 1 (`want_direct = false`) emits the remaining
  // supplementary RRsets. Each RRset uses an independent transactional
  // checkpoint so overflow rolls back cleanly to only complete RRsets.
  // Per RFC 2181 §9 and RFC 6762 §18.5, set `TC=1` ONLY when a required
  // (directly matching) RRset fails to fit; supplementary-only overflows roll
  // back while leaving `TC=0`.
  for want_direct in [true, false] {
    if is_direct(records.service_type(), ResourceType::Ptr) == want_direct {
      match b.try_with_checkpoint(|scope| {
        scope.push_ptr_answer(records.service_type(), ttl, records.instance())
      }) {
        Ok(()) => emitted.ptr = true,
        Err(EncodeError::BufferTooSmall(_)) => truncated |= want_direct,
        Err(e) => return Err(e),
      }
    }

    if want_direct {
      // Directly queried subtype PTRs belong ahead of supplementary records.
      // Deduplicate against `emitted_subtypes` (bounded by the 512-byte cap).
      for sub in subtypes {
        if !is_direct(sub, ResourceType::Ptr)
          || emitted_subtypes.iter().any(|seen| seen.same_owner(sub))
        {
          continue;
        }
        match b.try_with_checkpoint(|scope| scope.push_ptr_answer(sub, ttl, records.instance())) {
          Ok(()) => emitted_subtypes.push(sub.clone()),
          Err(EncodeError::BufferTooSmall(_)) => {
            truncated = true;
            break;
          }
          Err(e) => return Err(e),
        }
      }
    }

    if is_direct(records.instance(), ResourceType::Srv) == want_direct {
      match b.try_with_checkpoint(|scope| {
        scope.push_srv_answer(
          records.instance(),
          ttl,
          records.priority(),
          records.weight(),
          records.port(),
          records.host(),
          false,
        )
      }) {
        Ok(()) => emitted.srv = true,
        Err(EncodeError::BufferTooSmall(_)) => truncated |= want_direct,
        Err(e) => return Err(e),
      }
    }

    if is_direct(records.instance(), ResourceType::Txt) == want_direct {
      match b.try_with_checkpoint(|scope| {
        scope.push_txt_answer(records.instance(), ttl, records.txt_segments(), false)
      }) {
        Ok(()) => emitted.txt = true,
        Err(EncodeError::BufferTooSmall(_)) => truncated |= want_direct,
        Err(e) => return Err(e),
      }
    }

    let a_addrs = records.a_addrs_slice();
    if !a_addrs.is_empty() && is_direct(records.host(), ResourceType::A) == want_direct {
      // Emit the complete distinct A RRset atomically (RFC 2181 §9),
      // deduplicating repeated addresses against the 512B-bounded committed set.
      let mut committed_a: std::vec::Vec<Ipv4Addr> = std::vec::Vec::new();
      match b.try_with_checkpoint(|scope| {
        for a in a_addrs {
          if committed_a.contains(a) {
            continue;
          }
          scope.push_a_answer(records.host(), ttl, *a, false)?;
          committed_a.push(*a);
        }
        Ok(())
      }) {
        Ok(()) => emitted.a = committed_a,
        Err(EncodeError::BufferTooSmall(_)) => truncated |= want_direct,
        Err(e) => return Err(e),
      }
    }

    let aaaa_addrs = records.aaaa_addrs_slice();
    if !aaaa_addrs.is_empty() && is_direct(records.host(), ResourceType::Aaaa) == want_direct {
      // Emit the complete distinct AAAA RRset atomically (RFC 2181 §9),
      // deduplicating repeated addresses (e.g. same link-local across multiple
      // interface scopes) against the 512B-bounded committed set while
      // preserving original scoped entries on `ServiceRecords`.
      let mut committed_aaaa: std::vec::Vec<Ipv6Addr> = std::vec::Vec::new();
      match b.try_with_checkpoint(|scope| {
        for a in aaaa_addrs {
          if committed_aaaa.contains(a) {
            continue;
          }
          scope.push_aaaa_answer(records.host(), ttl, *a, false)?;
          committed_aaaa.push(*a);
        }
        Ok(())
      }) {
        Ok(()) => emitted.aaaa = committed_aaaa,
        Err(EncodeError::BufferTooSmall(_)) => truncated |= want_direct,
        Err(e) => return Err(e),
      }
    }

    if !want_direct {
      // Supplementary subtype PTRs come after core resolution records so many
      // unrelated subtypes cannot starve SRV/TXT/A/AAAA under the 512-byte cap.
      for sub in subtypes {
        if is_direct(sub, ResourceType::Ptr)
          || emitted_subtypes.iter().any(|seen| seen.same_owner(sub))
        {
          continue;
        }
        match b.try_with_checkpoint(|scope| scope.push_ptr_answer(sub, ttl, records.instance())) {
          Ok(()) => emitted_subtypes.push(sub.clone()),
          Err(EncodeError::BufferTooSmall(_)) => {}
          Err(e) => return Err(e),
        }
      }
    }
  }

  emitted.subtypes = if emitted_subtypes.is_empty() {
    EmittedSubtypes::None
  } else if emitted_subtypes.len() == subtypes.len() {
    EmittedSubtypes::All
  } else {
    EmittedSubtypes::Subset(emitted_subtypes)
  };

  if truncated {
    b.header_mut().flags_mut().set_truncated(true);
  }
  Ok((b.finish()?, emitted))
}

/// Write a goodbye (RFC 6762 §10.1): TTL-0 copies of the announced records,
/// telling receivers the service is withdrawn. The instance records and the
/// host A/AAAA are selected independently — they are owned by DIFFERENT names
/// and have independent lifecycles:
///
/// * `include_ptr` / `include_srv` / `include_txt` — the instance-owned records
///   (owned by the service instance name), withdrawn independently. Withdraw
///   each only if the current instance actually emitted it (§7.1 KAS can have
///   suppressed a subset).
/// * `a_addrs` / `aaaa_addrs` — the host A/AAAA to withdraw (owned by the host
///   name, which is invariant across instance renames). The caller passes the
///   exact addresses to retract — per-address, since same-host services may
///   advertise different address sets, withdrawing an address another local
///   service still advertises would wrongly evict it from peer caches.
///   All A/AAAA use `records.host()` as the owner name.
///
/// TTL=0 triggers RFC 6762 §10.1 one-second deletion for each listed record.
/// For host A/AAAA, `flush_a` / `flush_aaaa` clear the RFC 6762 §10.2
/// cache-flush bit whenever a live same-host sibling retains another address of
/// that RRtype on the target family, so a partial host goodbye never evicts the
/// sibling's surviving address.
// Per-record include flags + the host-address withdraw lists are all distinct
// inputs an unregister/rename goodbye must select independently;
// grouping them would just shuffle the same data into a one-use struct.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_goodbye(
  records: &ServiceRecords,
  out: &mut [u8],
  include_ptr: bool,
  include_srv: bool,
  include_txt: bool,
  subtypes: &EmittedSubtypes,
  a_addrs: impl Iterator<Item = Ipv4Addr>,
  aaaa_addrs: impl Iterator<Item = Ipv6Addr>,
  flush_a: bool,
  flush_aaaa: bool,
) -> Result<usize, EncodeError> {
  let header = Header::new().with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
  push_goodbye_records(
    &mut b,
    records,
    include_ptr,
    include_srv,
    include_txt,
    subtypes,
    a_addrs,
    aaaa_addrs,
    flush_a,
    flush_aaaa,
  )?;
  b.finish()
}

/// Append one service's TTL=0 goodbye records (selected per-record) into an
/// EXISTING [`MessageBuilder`]. Factored out of [`write_goodbye`] so the
/// per-record goodbye selection (PTR/SRV/TXT/subtypes + host A/AAAA) lives in
/// one place.
// Internal helper mirroring `write_goodbye`'s independent record-selection flags.
#[allow(clippy::too_many_arguments)]
fn push_goodbye_records<const COMP_N: usize>(
  b: &mut MessageBuilder<'_, COMP_N>,
  records: &ServiceRecords,
  include_ptr: bool,
  include_srv: bool,
  include_txt: bool,
  subtypes: &EmittedSubtypes,
  a_addrs: impl Iterator<Item = Ipv4Addr>,
  aaaa_addrs: impl Iterator<Item = Ipv6Addr>,
  flush_a: bool,
  flush_aaaa: bool,
) -> Result<(), EncodeError> {
  // the instance-owned PTR/SRV/TXT are withdrawn INDEPENDENTLY — §7.1
  // known-answer suppression can put only a subset of them on the wire, and a
  // goodbye must retract exactly the records this responder transmitted.
  if include_ptr {
    b.push_ptr_answer(records.service_type(), 0, records.instance())?;
  }
  if include_srv {
    b.push_srv_answer(
      records.instance(),
      0,
      records.priority(),
      records.weight(),
      records.port(),
      records.host(),
      true,
    )?;
  }
  if include_txt {
    // Pass the TXT segments straight through: push_txt_answer takes an iterator of
    // `AsRef<[u8]>`, so no per-segment `Vec` clone is needed on this path.
    b.push_txt_answer(records.instance(), 0, records.txt_segments(), true)?;
  }
  // RFC 6763 §7.1 subtype PTRs are instance-associated (target = instance), so
  // they are withdrawn with the instance records (TTL 0, shared → no flush bit).
  // Deduplicate by owner name so repeated configured subtypes under `All`
  // encode identically to a deduplicated `Subset` and fit in a 512B buffer.
  let sub_slice: &[crate::Name] = match subtypes {
    EmittedSubtypes::None => &[],
    EmittedSubtypes::All => records.subtype_names(),
    EmittedSubtypes::Subset(names) => names.as_slice(),
  };
  let mut emitted_subtypes: std::vec::Vec<&crate::Name> = std::vec::Vec::new();
  for sub in sub_slice {
    if emitted_subtypes.iter().any(|seen| seen.same_owner(sub)) {
      continue;
    }
    b.push_ptr_answer(sub, 0, records.instance())?;
    emitted_subtypes.push(sub);
  }
  for a in a_addrs {
    b.push_a_answer(records.host(), 0, a, flush_a)?;
  }
  for a in aaaa_addrs {
    b.push_aaaa_answer(records.host(), 0, a, flush_aaaa)?;
  }
  Ok(())
}

/// Which RFC 6763 §7.1 subtype PTRs were actually emitted.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum EmittedSubtypes {
  /// No subtype PTRs were emitted.
  #[default]
  None,
  /// Every subtype configured on `ServiceRecords` was emitted.
  All,
  /// Only these specific subtype owner names were emitted (for example, a
  /// 512-byte truncated legacy unicast reply).
  Subset(std::vec::Vec<crate::Name>),
}

impl EmittedSubtypes {
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    matches!(self, Self::None)
  }

  #[inline]
  pub(crate) const fn any(&self) -> bool {
    !self.is_empty()
  }

  pub(crate) fn merge(&mut self, other: &Self) {
    match (&mut *self, other) {
      (Self::All, _) | (_, Self::None) => {}
      (_, Self::All) => *self = Self::All,
      (Self::None, Self::Subset(names)) => {
        if !names.is_empty() {
          *self = Self::Subset(names.clone());
        }
      }
      (Self::Subset(existing), Self::Subset(names)) => {
        for name in names {
          if !existing.iter().any(|cur| cur.same_owner(name)) {
            existing.push(name.clone());
          }
        }
      }
    }
  }

  pub(crate) fn keep_excluding(&mut self, all_survives: bool, superseded: &[crate::Name]) {
    match self {
      Self::None => {}
      Self::All => {
        if !all_survives {
          *self = Self::None;
        }
      }
      Self::Subset(names) => {
        names.retain(|sub| !superseded.iter().any(|kept| kept.same_owner(sub)));
        if names.is_empty() {
          *self = Self::None;
        }
      }
    }
  }
}

/// Which CONCRETE records a filtered/legacy response actually put on the wire
///. Known-answer suppression (§7.1) can omit ANY subset
/// — individual PTR/SRV/TXT and individual A/AAAA addresses — so the caller must
/// NOT assume a delivered response advertised a whole owner group. Goodbye
/// ownership latches per record reported here, so a later TTL=0 goodbye
/// withdraws ONLY records this responder truly transmitted (withdrawing one it
/// never sent could cache-flush a peer's matching shared record).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct EmittedRecords {
  /// The instance PTR (service-type → instance) was emitted.
  ptr: bool,
  /// The instance SRV was emitted.
  srv: bool,
  /// The instance TXT was emitted.
  txt: bool,
  /// The host A addresses actually emitted (KAS may suppress a subset).
  a: std::vec::Vec<Ipv4Addr>,
  /// The host AAAA addresses actually emitted.
  aaaa: std::vec::Vec<Ipv6Addr>,
  /// Which RFC 6763 §7.1 subtype PTRs were emitted (none, all configured, or an
  /// exact subset of subtype owner names).
  subtypes: EmittedSubtypes,
  /// The RFC 6762 §6.1 instance NSEC rode in the Additional section.
  ///
  /// Tracked rather than derived, because the three encoders differ: an
  /// announcement always carries it, a §7.1-filtered response carries it only
  /// when some positive answer survived, a §6.7 legacy unicast reply never
  /// carries it — and [`push_service_nsec`] rolls it back when the buffer is
  /// full. It is not a goodbye-able record (a §10.1 goodbye emits no NSEC), so
  /// it is deliberately outside [`Self::is_empty`] and
  /// `GoodbyeOwnership::any_instance`; what reads it is the endpoint's
  /// relinquished-RRset screen, which must know which record IDENTITIES this
  /// endpoint actually put on the wire.
  nsec: bool,
}

impl EmittedRecords {
  /// True when nothing positive-TTL reached the wire (every withdrawable record
  /// was §7.1 suppressed).
  ///
  /// [`Self::nsec`] is deliberately excluded: an NSEC is not a withdrawable
  /// positive record (a §10.1 goodbye emits no NSEC), so withdrawal scheduling
  /// keys on this predicate. For deciding whether a response carries ANY wire
  /// record (including a standalone §6.1 negative NSEC), use
  /// [`Self::has_wire_records`].
  pub fn is_empty(&self) -> bool {
    !self.ptr
      && !self.srv
      && !self.txt
      && self.subtypes.is_empty()
      && self.a.is_empty()
      && self.aaaa.is_empty()
  }

  /// True when at least one record reached the wire — either a positive record
  /// or the RFC 6762 §6.1 instance NSEC.
  pub(crate) fn has_wire_records(&self) -> bool {
    !self.is_empty() || self.nsec
  }

  /// True when this send put a record the INSTANCE NAME uniquely owns on the
  /// wire — the SRV, the TXT, or the cache-flushed §6.1 instance NSEC
  /// (RFC 6763 §4, RFC 6762 §6.1).
  ///
  /// This is what "this generation has claimed the name" means, and it is a
  /// narrower fact than "something was emitted". The PTRs are the difference:
  /// the service-type PTR and the RFC 6763 §7.1 subtype PTRs are owned by SHARED
  /// names that any number of responders answer for, so emitting one asserts
  /// nothing about who owns this instance. A §7.1 known-answer-filtered response
  /// can emit exactly those and nothing else — reachable in `Announcing(0)`,
  /// after a failed announcement, from a querier that already holds our SRV and
  /// TXT — and counting it closed `Service::is_preauthoritative`'s window with no
  /// instance-owned record anywhere on the link. A winning `ProbeProposal`
  /// arriving after that was then silently not adjudicated.
  ///
  /// Goodbye ownership is a DIFFERENT question and keeps counting the PTRs: a
  /// shared PTR we emitted is one a peer now caches from us, and it has to be
  /// withdrawn whether or not it claimed anything. See
  /// `Service::generation_advertised`.
  pub(crate) const fn claims_instance_name(&self) -> bool {
    self.srv || self.txt || self.nsec
  }

  /// Construct from an explicit record set (used by callers in other modules
  /// that latch goodbye ownership without going through the encoders).
  pub(crate) fn new(
    ptr: bool,
    srv: bool,
    txt: bool,
    a: std::vec::Vec<Ipv4Addr>,
    aaaa: std::vec::Vec<Ipv6Addr>,
    subtypes: bool,
    nsec: bool,
  ) -> Self {
    Self::with_emitted_subtypes(
      ptr,
      srv,
      txt,
      a,
      aaaa,
      if subtypes {
        EmittedSubtypes::All
      } else {
        EmittedSubtypes::None
      },
      nsec,
    )
  }

  /// Construct from an explicit record set carrying exact subtype ownership.
  pub(crate) fn with_emitted_subtypes(
    ptr: bool,
    srv: bool,
    txt: bool,
    a: std::vec::Vec<Ipv4Addr>,
    aaaa: std::vec::Vec<Ipv6Addr>,
    subtypes: EmittedSubtypes,
    nsec: bool,
  ) -> Self {
    let subtypes = match subtypes {
      EmittedSubtypes::Subset(v) if v.is_empty() => EmittedSubtypes::None,
      other => other,
    };
    Self {
      ptr,
      srv,
      txt,
      a,
      aaaa,
      subtypes,
      nsec,
    }
  }

  /// OR another report's INSTANCE records (PTR/SRV/TXT/subtypes, and the
  /// instance NSEC) into this one.
  ///
  /// Ownership is a union of what reached the wire, so merging two reports for
  /// the SAME name is the same operation the goodbye latch performs. Host
  /// addresses are deliberately not merged: the only caller is the RFC 6763 §9
  /// rename handoff, which withdraws instance records exclusively (the host name
  /// is invariant across an instance rename). The NSEC is an INSTANCE-owned
  /// identity, so it merges with them.
  pub(crate) fn merge_instance(&mut self, other: &Self) {
    self.ptr |= other.ptr;
    self.srv |= other.srv;
    self.txt |= other.txt;
    self.subtypes.merge(&other.subtypes);
    self.nsec |= other.nsec;
  }

  /// Narrow this report to the SHARED PTRs a caller says are still owed a
  /// retraction, dropping everything else it recorded.
  ///
  /// The one caller is the reclaim-cancel in
  /// [`Endpoint::note_service_transmit_outcome`](crate::Endpoint::note_service_transmit_outcome),
  /// and the asymmetry it needs is RFC 6762's own. A same-name replacement's
  /// §10.2 announcement carries the SRV and TXT with the cache-flush bit, so it
  /// SUPERSEDES the stale unique records at that instance name and the goodbye
  /// for them has nothing left to do. It supersedes no SHARED record it does not
  /// itself carry: a PTR is owned by a browse name, arrives with no cache-flush
  /// bit, and is retracted only by its own §10.1 TTL=0 goodbye. So which shared
  /// PTRs survive is a question about the REPLACEMENT'S record set, which only
  /// the endpoint can answer — hence the two flags rather than a rule here.
  ///
  /// The §6.1 NSEC goes with the superseded records: a goodbye never emits one,
  /// so keeping it could only ever hold an item open with nothing to send.
  pub(crate) fn keep_only_shared_ptrs(
    &mut self,
    type_ptr: bool,
    subtypes_left: bool,
    superseded_subtypes: &[crate::Name],
  ) {
    let mut kept_subtypes = core::mem::take(&mut self.subtypes);
    kept_subtypes.keep_excluding(subtypes_left, superseded_subtypes);
    *self = Self {
      ptr: self.ptr && type_ptr,
      subtypes: kept_subtypes,
      ..Self::default()
    };
  }

  /// Whether the instance PTR was emitted.
  #[inline]
  pub(crate) const fn ptr(&self) -> bool {
    self.ptr
  }

  /// Whether the instance SRV was emitted.
  #[inline]
  pub(crate) const fn srv(&self) -> bool {
    self.srv
  }

  /// Whether the instance TXT was emitted.
  #[inline]
  pub(crate) const fn txt(&self) -> bool {
    self.txt
  }

  /// Whether any RFC 6763 §7.1 subtype PTRs were emitted.
  #[inline]
  pub(crate) const fn subtypes(&self) -> bool {
    self.subtypes.any()
  }

  /// Exact set of emitted RFC 6763 §7.1 subtype PTR owners.
  #[inline]
  pub(crate) const fn emitted_subtypes(&self) -> &EmittedSubtypes {
    &self.subtypes
  }

  /// Whether the RFC 6762 §6.1 instance NSEC was emitted. See the field.
  #[inline]
  pub(crate) const fn nsec(&self) -> bool {
    self.nsec
  }

  /// The host A addresses actually emitted.
  #[inline]
  pub(crate) const fn a_slice(&self) -> &[Ipv4Addr] {
    self.a.as_slice()
  }

  /// The host AAAA addresses actually emitted.
  #[inline]
  pub(crate) const fn aaaa_slice(&self) -> &[Ipv6Addr] {
    self.aaaa.as_slice()
  }
}

/// Controls negative-answer requirements for [`write_announce_filtered`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResponseOptions {
  /// At least one multicast question in this response cycle queried
  /// `records.instance()` for an absent RRtype (not published at the instance
  /// name, and not `ANY`) or explicitly for `NSEC`, so RFC 6762 §6.1 requires
  /// emitting the synthesized instance NSEC even when §7.1 KAS suppresses every
  /// positive record.
  pub(crate) require_instance_nsec: bool,
  /// Whether at least one multicast question in this cycle asked for something
  /// other than an absent RRtype or `NSEC` at `records.instance()` (e.g. PTR,
  /// SRV, TXT, host A/AAAA, or ANY). When `false` and `require_instance_nsec`
  /// is `true`, a fresh matching NSEC known-answer suppresses the whole
  /// response up front, and a tight buffer that cannot fit both supplementary
  /// positives and the required NSEC falls back to encoding the required NSEC
  /// alone.
  pub(crate) positives_requested: bool,
  /// Omit the synthesized instance NSEC completely — used when another route on
  /// the same endpoint publishes records at `records.instance()` (so this
  /// service's NSEC bitmap would falsely deny the sibling's live RRtypes) or
  /// when an identical multicast NSEC was already confirmed on every obligated
  /// link for this overlapping response cycle.
  pub(crate) suppress_instance_nsec: bool,
}

/// Encode a standalone RFC 6762 §6.1 instance NSEC response (Additional
/// section, cache-flush set). Used both as the tight-buffer fallback for
/// absent-only queries and for the immediate follow-up datagram deferred from
/// a tight-buffer mixed response.
pub(super) fn write_lone_service_nsec(
  records: &ServiceRecords,
  out: &mut [u8],
) -> Result<(usize, EmittedRecords), EncodeError> {
  let header = crate::wire::Header::new().with_flags(
    crate::wire::Flags::new()
      .with_response(true)
      .with_authoritative(true),
  );
  let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
  push_service_nsec_required(&mut b, records)?;
  let n = b.finish()?;
  Ok((
    n,
    EmittedRecords {
      nsec: true,
      ..EmittedRecords::default()
    },
  ))
}

/// Write an announcement, suppressing records matching fresh KAS hints.
///
/// `hint_matches(rtype, rdata)` is called for each candidate record; return
/// `true` to suppress that record from the outgoing message. Returns:
/// `(encoded_len, emitted_records, kas_suppressed_count, nsec_deferred)`.
///
/// `nsec_deferred` is `true` only for a mixed cycle (`require_instance_nsec`
/// and `positives_requested`) where positive answers filled `out` and the
/// mandatory §6.1 NSEC did not fit in the remaining space; the caller records
/// the deferred NSEC and emits it via [`write_lone_service_nsec`] in an
/// immediate follow-up datagram.
pub(crate) fn write_announce_filtered<F>(
  records: &ServiceRecords,
  out: &mut [u8],
  options: ResponseOptions,
  mut hint_matches: F,
) -> Result<(usize, EmittedRecords, u64, bool), EncodeError>
where
  F: FnMut(ResourceType, &[u8]) -> bool,
{
  let mut scratch: std::vec::Vec<u8> = std::vec::Vec::new();
  let mut kas_suppressed = 0u64;
  let mut nsec_checked_not_suppressed = false;
  let require_nsec = options.require_instance_nsec && !options.suppress_instance_nsec;
  let absent_only = require_nsec && !options.positives_requested;

  // For absent-only / explicit-NSEC cycles, check §7.1 NSEC known-answer
  // suppression up front before touching supplementary positive records: if
  // the querier already holds our fresh matching NSEC, the only requested
  // answer is known and suppression is independent of `out.len()`.
  if absent_only {
    scratch.clear();
    write_emitted_nsec_identity(records, &mut scratch);
    if hint_matches(ResourceType::Nsec, &scratch) {
      let header = crate::wire::Header::new().with_flags(
        crate::wire::Flags::new()
          .with_response(true)
          .with_authoritative(true),
      );
      let b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> =
        MessageBuilder::try_new(out, header)?;
      let n = b.finish()?;
      return Ok((n, EmittedRecords::default(), 1, false));
    }
    nsec_checked_not_suppressed = true;
  }

  let primary = (|| -> Result<(usize, EmittedRecords, bool), EncodeError> {
    let header = crate::wire::Header::new().with_flags(
      crate::wire::Flags::new()
        .with_response(true)
        .with_authoritative(true),
    );
    let mut b: MessageBuilder<'_, DEFAULT_COMPRESSION_TABLE> = MessageBuilder::try_new(out, header)?;
    let mut emitted = EmittedRecords::default();
    let mut nsec_deferred = false;

    // PTR — canonical: the target name in case-folded WIRE form (length-octet +
    // label bytes …, root 0x00), which is what the one decoder yields for an
    // inbound PTR under `RdataForm::FOLDED`. Dot-joined bytes with no length
    // prefixes would not match the decoder, and are ambiguous besides: labels
    // `["a.b"]` and `["a", "b"]` join to the same string.
    {
      scratch.clear();
      super::proposal::write_canonical_wire_name(records.instance().as_str(), &mut scratch);
      if hint_matches(ResourceType::Ptr, &scratch) {
        kas_suppressed = kas_suppressed.saturating_add(1);
      } else {
        b.push_ptr_answer(
          records.service_type(),
          records.ttl_secs(),
          records.instance(),
        )?;
        emitted.ptr = true;
      }
    }

    // RFC 6763 §7.1 subtype PTRs: <sub>._sub.<type> → instance. Shared records,
    // NOT KAS-filtered.
    for sub in records.subtype_names() {
      b.push_ptr_answer(sub, records.ttl_secs(), records.instance())?;
      emitted.subtypes = EmittedSubtypes::All;
    }

    // SRV — canonical: priority (2 BE) + weight (2 BE) + port (2 BE) +
    // wire-form target name (length-octet + label bytes, root 0x00 terminator).
    // MUST use the same wire-form encoding the one decoder yields for an inbound
    // SRV under `RdataForm::FOLDED`. Using dot-joined plain bytes here while the
    // decoder uses wire-form means SRV KAS hints never match — the hashes diverge.
    {
      scratch.clear();
      scratch.extend_from_slice(&records.priority().to_be_bytes());
      scratch.extend_from_slice(&records.weight().to_be_bytes());
      scratch.extend_from_slice(&records.port().to_be_bytes());
      super::proposal::write_canonical_wire_name(records.host().as_str(), &mut scratch);
      if hint_matches(ResourceType::Srv, &scratch) {
        kas_suppressed = kas_suppressed.saturating_add(1);
      } else {
        // SRV — unique record: set cache-flush bit (RFC 6762 §10.2).
        b.push_srv_answer(
          records.instance(),
          records.ttl_secs(),
          records.priority(),
          records.weight(),
          records.port(),
          records.host(),
          true,
        )?;
        emitted.srv = true;
      }
    }

    // TXT — canonical: length-prefixed segments verbatim (matches wire form,
    // including the §6.1 single-empty-string form when there are no segments).
    {
      scratch.clear();
      write_canonical_txt(records.txt_segments(), &mut scratch);
      if hint_matches(ResourceType::Txt, &scratch) {
        kas_suppressed = kas_suppressed.saturating_add(1);
      } else {
        // TXT — unique record: set cache-flush bit.
        b.push_txt_answer(
          records.instance(),
          records.ttl_secs(),
          records.txt_segments(),
          true,
        )?;
        emitted.txt = true;
      }
    }

    // A records (unique RRset — RFC 6762 §10.2): suppress ONLY when every A
    // address in the RRset is covered by a known-answer hint; otherwise emit the
    // complete A RRset with cache-flush set so partial suppression never causes
    // peers to expire surviving addresses.
    let a_addrs = records.a_addrs_slice();
    if !a_addrs.is_empty() {
      if a_addrs
        .iter()
        .all(|a| hint_matches(ResourceType::A, &a.octets()))
      {
        kas_suppressed =
          kas_suppressed.saturating_add(u64::try_from(a_addrs.len()).unwrap_or(u64::MAX));
      } else {
        for a in a_addrs {
          b.push_a_answer(records.host(), records.ttl_secs(), *a, true)?;
          emitted.a.push(*a);
        }
      }
    }

    // AAAA records (unique RRset — RFC 6762 §10.2): suppress ONLY when every
    // AAAA address in the RRset is covered by a known-answer hint; otherwise emit
    // the complete AAAA RRset with cache-flush set.
    let aaaa_addrs = records.aaaa_addrs_slice();
    if !aaaa_addrs.is_empty() {
      if aaaa_addrs
        .iter()
        .all(|a| hint_matches(ResourceType::Aaaa, &a.octets()))
      {
        kas_suppressed =
          kas_suppressed.saturating_add(u64::try_from(aaaa_addrs.len()).unwrap_or(u64::MAX));
      } else {
        for a in aaaa_addrs {
          b.push_aaaa_answer(records.host(), records.ttl_secs(), *a, true)?;
          emitted.aaaa.push(*a);
        }
      }
    }

    // RFC 6762 §6.1 negative responses (Additional section). Ride along when
    // any positive answer survived §7.1 suppression, OR standalone when an
    // absent-type query at `records.instance()` requires a negative answer
    // (`require_nsec`), unless a fresh §7.1 NSEC known-answer hint already
    // suppresses it or `options.suppress_instance_nsec` withholds it.
    if !options.suppress_instance_nsec && (!emitted.is_empty() || require_nsec) {
      let nsec_suppressed = if nsec_checked_not_suppressed {
        false
      } else {
        scratch.clear();
        write_emitted_nsec_identity(records, &mut scratch);
        hint_matches(ResourceType::Nsec, &scratch)
      };
      if nsec_suppressed {
        kas_suppressed = kas_suppressed.saturating_add(1);
      } else if emitted.is_empty() {
        push_service_nsec_required(&mut b, records)?;
        emitted.nsec = true;
      } else if push_service_nsec(&mut b, records) {
        emitted.nsec = true;
      } else if absent_only {
        // Every question in this cycle asked `records.instance()` for an absent
        // type, and the supplementary positives filled `out` before the
        // required NSEC could fit. Signal the fallback below to roll back those
        // positives and emit the required NSEC alone.
        return Err(EncodeError::BufferTooSmall(
          crate::error::BufferTooSmallDetail::new(out.len().saturating_add(1), out.len()),
        ));
      } else if require_nsec {
        // Mixed cycle: requested positive answers fit in `out`, while the
        // mandatory §6.1 NSEC did not fit in the remaining bytes. Emit the
        // positive datagram now and signal the caller to send the required NSEC
        // in an immediate follow-up datagram.
        nsec_deferred = true;
      }
    }

    let n = b.finish()?;
    Ok((n, emitted, nsec_deferred))
  })();

  match primary {
    Ok((n, emitted, nsec_deferred)) => Ok((n, emitted, kas_suppressed, nsec_deferred)),
    Err(EncodeError::BufferTooSmall(_)) if absent_only => {
      let (n, emitted) = write_lone_service_nsec(records, out)?;
      Ok((n, emitted, 0, false))
    }
    Err(e) => Err(e),
  }
}

/// Multicast destination for outgoing service traffic (IPv4 group + port 5353).
pub(crate) fn multicast_dst() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(MDNS_IPV4_GROUP), MDNS_PORT)
}

#[cfg(test)]
#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(
  clippy::unwrap_used,
  clippy::indexing_slicing,
  clippy::panic,
  clippy::arithmetic_side_effects,
  clippy::integer_division
)]
mod tests;
