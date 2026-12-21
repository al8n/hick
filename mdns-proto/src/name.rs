//! Owned, canonical DNS name.
//!
//! [`Name`] stores names in **canonical lowercase form** (mDNS is
//! case-insensitive per RFC 6762 §16) with a feature-conditional backing:
//! [`smol_str::SmolStr`] under `alloc`/`std`, or `portable_atomic_util::Arc<str>`
//! under `no-atomic` (cores without native atomic CAS).
//!
//! Under bare `--no-default-features` (none of `alloc`/`std`/`no-atomic`) the
//! owned `Name` type is absent — parse names as the borrowed `NameRef`
//! instead, then enable a backing feature to own them.

use crate::constants::{MAX_LABEL_BYTES, MAX_NAME_BYTES};
use derive_more::{Display, IsVariant, TryUnwrap, Unwrap};

/// Detail payload for [`NameError::LabelTooLong`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Display, thiserror::Error)]
#[display("label of {len} bytes exceeds max {MAX_LABEL_BYTES}")]
pub struct LabelTooLongDetail {
  len: usize,
}

impl LabelTooLongDetail {
  cfg_heap! {
  #[inline]
  pub(crate) const fn new(len: usize) -> Self {
    Self { len }
  }
  }

  /// Bytes in the rejected label.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `true` if the rejected label had zero bytes (always false in
  /// practice — a zero-length label produces [`NameError::EmptyLabel`]).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
}

/// Detail payload for [`NameError::NameTooLong`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Display, thiserror::Error)]
#[display("name of {len} bytes exceeds max {MAX_NAME_BYTES}")]
pub struct NameTooLongDetail {
  len: usize,
}

impl NameTooLongDetail {
  cfg_heap! {
  #[inline]
  pub(crate) const fn new(len: usize) -> Self {
    Self { len }
  }
  }

  /// Bytes in the rejected name.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `true` if the rejected name had zero bytes (always false in
  /// practice — empty names pass validation).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
}

/// Reasons a string cannot be accepted as a [`Name`].
#[derive(
  Debug, Clone, Copy, Eq, PartialEq, Hash, IsVariant, Unwrap, TryUnwrap, thiserror::Error,
)]
#[unwrap(ref)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum NameError {
  /// A single label exceeded [`MAX_LABEL_BYTES`].
  #[error(transparent)]
  LabelTooLong(LabelTooLongDetail),

  /// The complete name exceeded [`MAX_NAME_BYTES`].
  #[error(transparent)]
  NameTooLong(NameTooLongDetail),

  /// The input contained an empty label (e.g. consecutive dots).
  #[error("name contains an empty label")]
  EmptyLabel,
}

cfg_heap! {
/// Validates that `s` is a syntactically acceptable DNS name (per-label and
/// total length, no empty internal labels). Both `""` and `"."` denote the
/// canonical DNS root; a single trailing `.` (FQDN form) is permitted on
/// non-root names.
fn validate_name(s: &str) -> Result<(), NameError> {
  if s.len() > MAX_NAME_BYTES {
    return Err(NameError::NameTooLong(NameTooLongDetail::new(s.len())));
  }
  if s.is_empty() || s == "." {
    return Ok(());
  }
  let trimmed = match s.strip_suffix('.') {
    Some(rest) => rest,
    None => s,
  };
  // RFC 1035 §3.1 / §2.3.4: the 255-octet limit is on the WIRE form — each
  // label contributes one length octet plus its bytes, terminated by the root
  // (one octet). A presentation string of N bytes encodes to N+2 octets, so a
  // string-length check alone (s.len() <= 255) would wrongly accept names whose
  // wire form is 256–257 octets. Accumulate the wire length and enforce it.
  let mut wire_len: usize = 1; // terminating root label
  for label in trimmed.split('.') {
    if label.is_empty() {
      return Err(NameError::EmptyLabel);
    }
    let len = label.len();
    if len > usize::from(MAX_LABEL_BYTES) {
      return Err(NameError::LabelTooLong(LabelTooLongDetail::new(len)));
    }
    wire_len = wire_len.saturating_add(1).saturating_add(len);
  }
  if wire_len > MAX_NAME_BYTES {
    return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_len)));
  }
  Ok(())
}
}

// ── Backing-type selection ────────────────────────────────────────────
// Exactly one of these `cfg` arms is active in any valid build. Under
// `--no-default-features` with none of `alloc`/`std`/`no-atomic`, **none** are
// active and `Name` itself is absent.

#[cfg(any(feature = "alloc", feature = "std"))]
type NameInner = smol_str::SmolStr;

// No-atomic alloc tier: a portable-atomic `Arc<str>` (cheap clone without native
// atomic CAS). Same heap-string shape as `SmolStr` minus the small-string
// optimization; built through the same `NameInner::from` path.
#[cfg(all(feature = "no-atomic", not(any(feature = "alloc", feature = "std"))))]
type NameInner = portable_atomic_util::Arc<str>;

cfg_heap! {
/// Owned, canonical DNS name (lowercased on construction).
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct Name(NameInner);

impl Name {
  /// Returns the canonical lowercase form of this name.
  #[inline]
  pub fn as_str(&self) -> &str {
    // `as_ref` (not `as_str`) so the same body compiles whether `NameInner` is
    // `SmolStr` (alloc/std) or the no-atomic `Arc<str>` (which has no inherent
    // `as_str`).
    self.0.as_ref()
  }

  /// Returns the length in bytes.
  #[inline]
  pub fn len(&self) -> usize {
    self.as_str().len()
  }

  /// Returns `true` if this name is empty.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.as_str().is_empty()
  }

  /// Do `self` and `other` name the same DNS owner?
  ///
  /// Both [`Self::try_from_str`] and [`Self::from_wire_labels`] canonicalize
  /// case (ASCII lowercase, RFC 4343) and trailing root dot (every non-empty
  /// name ends with `.`; the DNS root is `""`), so `PartialEq`, `Hash`,
  /// [`Self::as_str`], and `same_owner` agree unconditionally.
  pub fn same_owner(&self, other: &Self) -> bool {
    self == other
  }

  /// Is `self` the immediate PARENT label sequence of `other` — does `other`
  /// consist of exactly one label followed by `self`?
  ///
  /// This is RFC 6763 §4.1's Service Instance Name structure,
  /// `<Instance> . <Service> . <Domain>`: §4.1.1 stores `<Instance>` "directly
  /// in the DNS as a single DNS label", so a well-formed instance name always
  /// has EXACTLY one label more than its `<Service>.<Domain>` service type —
  /// never zero (that would make them the same owner) and never two or more
  /// (that would need a multi-label `<Instance>`, which §4.1.1 does not
  /// allow). `self.is_parent_of(other)` asks exactly that: drop `other`'s
  /// first label, and ask whether what remains is the same owner as `self`.
  ///
  /// The DNS ROOT — the empty [`Name`] — is the one owner with no label to
  /// drop. It can never itself be a valid CHILD: `X.is_parent_of(root)` is
  /// `false` for every `X`, including `root`, because there is no label to
  /// strip and so no shorter owner to compare against `X`. But the root
  /// genuinely IS the immediate parent of every SINGLE-label name — dropping
  /// that name's one label leaves exactly the root — so
  /// `root.is_parent_of(single_label)` is `true`. An empty `other` and a
  /// single-label `other` both leave no dot after trimming, but only the
  /// former has no label to drop; the two must not be conflated.
  ///
  /// Case-insensitive per label and blind to the optional trailing root dot on
  /// either side, extending [`Self::same_owner`]'s rule from whole-name
  /// equality to this one-label-shorter suffix relation rather than
  /// duplicating it.
  ///
  /// `pub(crate)`: a single-purpose structural check for
  /// [`Endpoint::try_register_service`](crate::endpoint::Endpoint::try_register_service),
  /// not a general-purpose DNS predicate — it has exactly one caller, and this
  /// crate keeps public surface to demonstrated need.
  pub(crate) fn is_parent_of(&self, other: &Self) -> bool {
    fn trim(s: &str) -> &str {
      match s.strip_suffix('.') {
        Some(rest) => rest,
        None => s,
      }
    }
    let other_trimmed = trim(other.as_str());
    match other_trimmed.split_once('.') {
      // `rest` is everything after `other`'s first label — for `self` to be
      // the immediate parent, that must be exactly `self`.
      Some((_first_label, rest)) => trim(self.as_str()).eq_ignore_ascii_case(rest),
      // `other` has at most one label left after trimming its optional
      // trailing dot. An EMPTY `other` is the root itself: it has no label to
      // drop, so nothing is its parent. A NON-EMPTY `other` is exactly one
      // label, and dropping it leaves the root — so `self` qualifies only
      // when `self` IS the root.
      None => !other_trimmed.is_empty() && trim(self.as_str()).is_empty(),
    }
  }

  /// Returns `true` if `self` is a structurally valid RFC 6763 §4.1.2
  /// `<Service>.<Domain>` service type: `_<app>._tcp.<domain>` or
  /// `_<app>._udp.<domain>`, with a non-empty `<Domain>` suffix (at least one
  /// label) and an underscore-prefixed ASCII service label (`[A-Za-z0-9-]`, at
  /// least one ASCII letter, no leading, trailing, or consecutive hyphens).
  ///
  /// The DNS 63-octet per-label cap is enforced by [`Name`] itself; IANA's
  /// 15-octet public registration limit (RFC 6335 §5.1) is intentionally not
  /// enforced so private and test service types remain valid.
  pub(crate) fn is_valid_service_type(&self) -> bool {
    let trimmed = match self.as_str().strip_suffix('.') {
      Some(rest) => rest,
      None => self.as_str(),
    };
    if trimmed.is_empty() {
      return false;
    }
    let mut labels = trimmed.split('.');
    let Some(app) = labels.next() else {
      return false;
    };
    let Some(proto) = labels.next() else {
      return false;
    };
    // Require at least one `<Domain>` label after `_<app>._<proto>`.
    if labels.next().is_none() {
      return false;
    }
    if !proto.eq_ignore_ascii_case("_tcp") && !proto.eq_ignore_ascii_case("_udp") {
      return false;
    }
    let Some(rest) = app.strip_prefix('_') else {
      return false;
    };
    if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
      return false;
    }
    let mut has_letter = false;
    for b in rest.bytes() {
      if b.is_ascii_alphabetic() {
        has_letter = true;
      } else if !b.is_ascii_digit() && b != b'-' {
        return false;
      }
    }
    has_letter
  }
}

impl core::fmt::Display for Name {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

impl dns_proto::WireName for Name {
  #[inline]
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; dns_proto::MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; dns_proto::MAX_LABELS],
  ) -> Result<usize, crate::error::EncodeError> {
    let s = self.as_str();
    if !s.as_bytes().contains(&b'\\') {
      return s.collect_labels(scratch, out_labels);
    }
    crate::wire::collect_dotted_labels(s, out_labels)
  }
}
}

// Heap-backed construction: active for the `SmolStr` (alloc/std) and the
// no-atomic `Arc<str>` backings. Both implement `From<&str>`, so a stack
// `[u8; MAX_NAME_BYTES]` fast path serves both with zero temporary `String`.
cfg_heap! {
impl Name {
  /// Constructs a [`Name`] from a string, validating label lengths and total
  /// length, normalizing to canonical lowercase FQDN form (a trailing `.` is
  /// ensured for every non-empty name; both `""` and `"."` normalize to the
  /// canonical DNS root `""`).
  pub fn try_from_str(s: &str) -> Result<Self, NameError> {
    validate_name(s)?;
    if s.is_empty() || s == "." {
      return Ok(Self(NameInner::from("")));
    }
    let has_trailing_dot = s.ends_with('.');
    if has_trailing_dot && s.bytes().all(|b| !b.is_ascii_uppercase()) {
      return Ok(Self(NameInner::from(s)));
    }
    // `validate_name` guarantees the wire form is <= `MAX_NAME_BYTES` (255),
    // so the canonical dotted form (`wire_len - 1`) is at most 254 bytes and
    // always fits on the stack without allocating a temporary `String`.
    let mut buf = [0u8; MAX_NAME_BYTES];
    let src = s.as_bytes();
    let mut len = src.len();
    let total = if has_trailing_dot {
      len
    } else {
      len.saturating_add(1)
    };
    let dest = buf
      .get_mut(..len)
      .ok_or_else(|| NameError::NameTooLong(NameTooLongDetail::new(total)))?;
    dest.copy_from_slice(src);
    // ASCII case-folding (RFC 4343) only mutates bytes in `b'A'..=b'Z'`, so
    // multi-byte UTF-8 sequences (RFC 6763 §4.1) stay intact and valid UTF-8.
    dest.make_ascii_lowercase();
    if !has_trailing_dot {
      if let Some(dot_slot) = buf.get_mut(len) {
        *dot_slot = b'.';
        len = total;
      } else {
        return Err(NameError::NameTooLong(NameTooLongDetail::new(total)));
      }
    }
    let written = buf
      .get(..len)
      .ok_or_else(|| NameError::NameTooLong(NameTooLongDetail::new(len)))?;
    let canonical = core::str::from_utf8(written).map_err(|_| NameError::EmptyLabel)?;
    Ok(Self(NameInner::from(canonical)))
  }

  /// Wraps an already-validated canonical lowercase FQDN string (produced by
  /// [`Self::format_wire_labels_into`]) without re-validating or copying into
  /// an intermediate buffer.
  #[inline]
  pub(crate) fn from_canonical_str(canonical: &str) -> Self {
    Self(NameInner::from(canonical))
  }

  /// Formats a sequence of raw wire labels into `buf` as a canonical lowercase
  /// FQDN string (`"a.b.local."`, or `""` for the empty root), returning the
  /// populated UTF-8 prefix without allocating on the heap.
  ///
  /// Returns `None` on a malformed label (`Err` item), an empty label, a label
  /// containing the `.` separator byte, non-UTF-8 bytes, or a label/total
  /// length violation.
  pub(crate) fn format_wire_labels_into<'a, 'b, E, I>(
    labels: I,
    buf: &'b mut [u8; MAX_NAME_BYTES],
  ) -> Option<&'b str>
  where
    I: IntoIterator<Item = Result<&'a [u8], E>>,
  {
    // Every valid non-empty wire name (<= 255 wire octets, RFC 1035 §3.1) has
    // canonical dotted length `wire_len - 1 <= 254`, so `[u8; MAX_NAME_BYTES]`
    // always suffices with zero temporary heap allocation.
    let mut len: usize = 0;
    let mut wire_len: usize = 1; // terminating root label (RFC 1035 §3.1)
    for label in labels {
      let label = label.ok()?;
      if label.is_empty() || label.len() > usize::from(MAX_LABEL_BYTES) {
        return None;
      }
      wire_len = wire_len.saturating_add(1).saturating_add(label.len());
      if wire_len > MAX_NAME_BYTES {
        return None;
      }
      // A wire label may legally carry a literal '.' byte, but `Name` joins
      // labels with '.' as the separator — so a dot-bearing label would alias
      // a different label sequence to the same string (["a.b","local"] would
      // equal ["a","b","local"]) and poison cache identity (insert / TTL=0
      // removal / cache-flush clamp all key on this `Name`). Reject it — the
      // same contract the discovery layer enforces, since `Name` cannot
      // represent a dot-bearing label faithfully.
      if label.contains(&b'.') {
        return None;
      }
      core::str::from_utf8(label).ok()?;
      let label_end = len.checked_add(label.len())?;
      let dest = buf.get_mut(len..label_end)?;
      dest.copy_from_slice(label);
      dest.make_ascii_lowercase();
      let dot_slot = buf.get_mut(label_end)?;
      *dot_slot = b'.';
      len = label_end.saturating_add(1);
    }
    let written = buf.get(..len)?;
    core::str::from_utf8(written).ok()
  }

  /// Builds a canonical [`Name`] directly from a sequence of raw wire labels
  /// (each the decompressed bytes of one DNS label, no length prefix),
  /// joining them with `.` plus a trailing `.` (or `""` for the empty root).
  /// Labels are ASCII case-folded (RFC 4343); non-ASCII bytes are preserved,
  /// and the assembled name must be valid UTF-8 — DNS-SD names are UTF-8
  /// (RFC 6763 §4.1). Returns `None` on a malformed label (`Err` item), an
  /// empty label, a label containing the `.` separator byte, non-UTF-8 bytes,
  /// or a label/total length violation.
  ///
  /// Assembles into a fixed `[u8; MAX_NAME_BYTES]` stack buffer and constructs
  /// the backing storage directly (zero heap allocation for inline names).
  /// Length limits are checked incrementally before copying each label so an
  /// oversized iterator is rejected without unbounded work.
  pub fn from_wire_labels<'a, E, I>(labels: I) -> Option<Self>
  where
    I: IntoIterator<Item = Result<&'a [u8], E>>,
  {
    let mut buf = [0u8; MAX_NAME_BYTES];
    let canonical = Self::format_wire_labels_into(labels, &mut buf)?;
    Some(Self::from_canonical_str(canonical))
  }
}
}

#[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
