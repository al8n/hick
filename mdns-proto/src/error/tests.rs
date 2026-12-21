use super::{
  BufferTooShortDetail, BufferTooSmallDetail, HandleError, HandleTimeoutError, ParseError,
  PointerForwardDetail, RdlengthOverrunDetail, StartQueryError, StorageFullError, TransmitError,
};
use crate::wire::{Opcode, ResponseCode};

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

#[test]
fn top_level_error_enums_implement_eq() {
  assert_eq!(HandleTimeoutError::Overflow, HandleTimeoutError::Overflow);

  let t1 = TransmitError::BufferTooSmall(BufferTooSmallDetail::new(100, 32));
  let t2 = TransmitError::BufferTooSmall(BufferTooSmallDetail::new(100, 32));
  let t3 = TransmitError::BufferTooSmall(BufferTooSmallDetail::new(128, 32));
  assert_eq!(t1, t2);
  assert_ne!(t1, t3);

  let h1 = HandleError::InvalidOpcode(Opcode::Update);
  let h2 = HandleError::InvalidOpcode(Opcode::Update);
  let h3 = HandleError::InvalidResponseCode(ResponseCode::FormErr);
  let h4 = HandleError::Parse(ParseError::BufferTooShort(BufferTooShortDetail::new(
    4, 12, 1,
  )));
  assert_eq!(h1, h2);
  assert_ne!(h1, h3);
  assert_ne!(h1, h4);

  assert_eq!(
    StartQueryError::StorageFull(StorageFullError),
    StartQueryError::StorageFull(StorageFullError)
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn heap_error_enums_implement_eq() {
  use super::{
    CancelQueryError, NameRole, NameRoleTakenDetail, RegisterServiceError,
    ServiceTypeNotParentDetail,
  };
  use crate::{Name, QueryHandle};

  let stype = Name::try_from_str("_http._tcp.local.").unwrap();
  let inst = Name::try_from_str("web._http._tcp.local.").unwrap();
  assert_eq!(
    RegisterServiceError::TtlTooSmall(1),
    RegisterServiceError::TtlTooSmall(1)
  );
  assert_ne!(
    RegisterServiceError::TtlTooSmall(1),
    RegisterServiceError::StorageFull(StorageFullError)
  );
  assert_eq!(
    RegisterServiceError::ServiceTypeNotParent(ServiceTypeNotParentDetail::new(
      stype.clone(),
      inst.clone(),
    )),
    RegisterServiceError::ServiceTypeNotParent(ServiceTypeNotParentDetail::new(
      stype.clone(),
      inst.clone(),
    ))
  );
  assert_eq!(
    RegisterServiceError::NameRoleTaken(NameRoleTakenDetail::new(inst.clone(), NameRole::Instance)),
    RegisterServiceError::NameRoleTaken(NameRoleTakenDetail::new(inst.clone(), NameRole::Instance))
  );
  assert_ne!(
    RegisterServiceError::NameRoleTaken(NameRoleTakenDetail::new(inst, NameRole::Instance)),
    RegisterServiceError::NameRoleTaken(NameRoleTakenDetail::new(stype, NameRole::PtrOwner))
  );

  let c1 = CancelQueryError::QueryNotFound(QueryHandle::from_raw(7));
  let c2 = CancelQueryError::QueryNotFound(QueryHandle::from_raw(7));
  let c3 = CancelQueryError::QueryNotFound(QueryHandle::from_raw(8));
  assert_eq!(c1, c2);
  assert_ne!(c1, c3);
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
