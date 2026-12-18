//! DNS header (RFC 1035 §4.1.1) — 12 bytes, fixed layout.

use super::Flags;
use crate::error::{BufferTooShortDetail, BufferTooSmallDetail, EncodeError, ParseError};

/// Size of the DNS header in bytes.
pub const HEADER_SIZE: usize = 12;

/// DNS message header.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub struct Header {
  id: u16,
  flags: Flags,
  question_count: u16,
  answer_count: u16,
  authority_count: u16,
  additional_count: u16,
}

impl Header {
  /// Constructs a zero-initialized header.
  #[inline(always)]
  pub const fn new() -> Self {
    Self {
      id: 0,
      flags: Flags::new(),
      question_count: 0,
      answer_count: 0,
      authority_count: 0,
      additional_count: 0,
    }
  }

  // Getters — projected, const where possible.

  /// Returns the transaction ID.
  #[inline(always)]
  pub const fn id(&self) -> u16 {
    self.id
  }
  /// Returns the flags.
  #[inline(always)]
  pub const fn flags(&self) -> Flags {
    self.flags
  }
  /// Returns a mutable reference to the flags for in-place modification.
  #[inline(always)]
  pub fn flags_mut(&mut self) -> &mut Flags {
    &mut self.flags
  }
  /// Returns the number of questions.
  #[inline(always)]
  pub const fn question_count(&self) -> u16 {
    self.question_count
  }
  /// Returns the number of answer records.
  #[inline(always)]
  pub const fn answer_count(&self) -> u16 {
    self.answer_count
  }
  /// Returns the number of authority records.
  #[inline(always)]
  pub const fn authority_count(&self) -> u16 {
    self.authority_count
  }
  /// Returns the number of additional records.
  #[inline(always)]
  pub const fn additional_count(&self) -> u16 {
    self.additional_count
  }

  // Setters (return &mut Self for chaining; no must_use).

  /// Sets the transaction ID.
  #[inline(always)]
  pub const fn set_id(&mut self, v: u16) -> &mut Self {
    self.id = v;
    self
  }
  /// Sets the flags.
  #[inline(always)]
  pub const fn set_flags(&mut self, v: Flags) -> &mut Self {
    self.flags = v;
    self
  }
  /// Sets the number of questions.
  #[inline(always)]
  pub const fn set_question_count(&mut self, v: u16) -> &mut Self {
    self.question_count = v;
    self
  }
  /// Sets the number of answer records.
  #[inline(always)]
  pub const fn set_answer_count(&mut self, v: u16) -> &mut Self {
    self.answer_count = v;
    self
  }
  /// Sets the number of authority records.
  #[inline(always)]
  pub const fn set_authority_count(&mut self, v: u16) -> &mut Self {
    self.authority_count = v;
    self
  }
  /// Sets the number of additional records.
  #[inline(always)]
  pub const fn set_additional_count(&mut self, v: u16) -> &mut Self {
    self.additional_count = v;
    self
  }

  // Builders (consuming, #[must_use]).

  /// Returns a header with the transaction ID set.
  #[must_use]
  #[inline(always)]
  pub const fn with_id(mut self, v: u16) -> Self {
    self.id = v;
    self
  }
  /// Returns a header with the flags set.
  #[must_use]
  #[inline(always)]
  pub const fn with_flags(mut self, v: Flags) -> Self {
    self.flags = v;
    self
  }
  /// Returns a header with the number of questions set.
  #[must_use]
  #[inline(always)]
  pub const fn with_question_count(mut self, v: u16) -> Self {
    self.question_count = v;
    self
  }
  /// Returns a header with the number of answer records set.
  #[must_use]
  #[inline(always)]
  pub const fn with_answer_count(mut self, v: u16) -> Self {
    self.answer_count = v;
    self
  }
  /// Returns a header with the number of authority records set.
  #[must_use]
  #[inline(always)]
  pub const fn with_authority_count(mut self, v: u16) -> Self {
    self.authority_count = v;
    self
  }
  /// Returns a header with the number of additional records set.
  #[must_use]
  #[inline(always)]
  pub const fn with_additional_count(mut self, v: u16) -> Self {
    self.additional_count = v;
    self
  }

  /// Parse a 12-byte DNS header from the start of `buf`. Returns the header
  /// and a slice of the bytes following it.
  pub fn try_parse(buf: &[u8]) -> Result<(Self, &[u8]), ParseError> {
    let (head, rest) = buf.split_first_chunk::<HEADER_SIZE>().ok_or_else(|| {
      ParseError::BufferTooShort(BufferTooShortDetail::new(HEADER_SIZE, 0, buf.len()))
    })?;
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] = *head;
    Ok((
      Self {
        id: u16::from_be_bytes([b0, b1]),
        flags: Flags::from_u16(u16::from_be_bytes([b2, b3])),
        question_count: u16::from_be_bytes([b4, b5]),
        answer_count: u16::from_be_bytes([b6, b7]),
        authority_count: u16::from_be_bytes([b8, b9]),
        additional_count: u16::from_be_bytes([b10, b11]),
      },
      rest,
    ))
  }

  /// Write a 12-byte DNS header into the start of `out`. Returns the number
  /// of bytes written (always [`HEADER_SIZE`] on success).
  pub fn write(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
    let out_len = out.len();
    let head = out.first_chunk_mut::<HEADER_SIZE>().ok_or_else(|| {
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(HEADER_SIZE, out_len))
    })?;
    let [id0, id1] = self.id.to_be_bytes();
    let [fl0, fl1] = self.flags.to_u16().to_be_bytes();
    let [qd0, qd1] = self.question_count.to_be_bytes();
    let [an0, an1] = self.answer_count.to_be_bytes();
    let [ns0, ns1] = self.authority_count.to_be_bytes();
    let [ar0, ar1] = self.additional_count.to_be_bytes();
    *head = [id0, id1, fl0, fl1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1];
    Ok(HEADER_SIZE)
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
