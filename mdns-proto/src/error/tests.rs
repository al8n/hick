use super::{
  BufferTooShortDetail, BufferTooSmallDetail, PointerForwardDetail, RdlengthOverrunDetail,
};
#[cfg(feature = "std")]
use super::{ParseError, TransmitError};

#[test]
fn detail_struct_accessors() {
  let d = BufferTooShortDetail::new(4, 12, 1);
  assert_eq!(d.needed(), 4);
  assert_eq!(d.at(), 12);
  assert_eq!(d.have(), 1);

  let s = BufferTooSmallDetail::new(100, 32);
  assert_eq!(s.needed(), 100);
  assert_eq!(s.have(), 32);

  let p = PointerForwardDetail::new(10, 5);
  assert_eq!(p.target(), 10);
  assert_eq!(p.at(), 5);

  let r = RdlengthOverrunDetail::new(20, 12, 4);
  assert_eq!(r.rdlen(), 20);
  assert_eq!(r.at(), 12);
  assert_eq!(r.rem(), 4);
}

#[cfg(feature = "std")]
#[test]
fn parse_and_transmit_error_display() {
  let e = ParseError::BufferTooShort(BufferTooShortDetail::new(4, 12, 1));
  assert_eq!(
    std::format!("{e}"),
    "buffer too short at offset 12: needed 4 bytes, have 1"
  );

  let t = TransmitError::BufferTooSmall(BufferTooSmallDetail::new(100, 32));
  assert_eq!(
    std::format!("{t}"),
    "output buffer too small: needed 100 bytes, have 32"
  );
}
