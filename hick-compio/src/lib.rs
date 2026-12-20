#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

pub(crate) mod driver;
pub(crate) mod socket;

pub mod discovery;
pub mod endpoint;
pub mod error;
pub mod options;
pub mod query;
pub mod service;
#[cfg(all(test, feature = "tracing", not(miri)))]
mod trace_cov;

pub use discovery::{DEFAULT_MAX_ENTRIES, Lookup, QueryParam, ServiceEntry};
pub use endpoint::Endpoint;
pub use error::{CancelError, RegisterError, ServerError, StartQueryError};
pub use options::ServerOptions;
pub use query::{Query, QueryEvent};
pub use service::Service;

// Re-export the `mdns-proto` types the public surface uses, mirroring
// `hick-reactor`.
pub use mdns_proto::{
  CollectedAnswer, Name, QueryHandle, QuerySpec, QueryUpdate, ServiceHandle, ServiceRecords,
  ServiceSpec, ServiceUpdate, wire,
};

/// Internal cmsg-decoder forwarder for fuzz targets.
///
/// Hidden from the documented surface and exempt from semver.
#[cfg(all(unix, fuzzing))]
#[doc(hidden)]
pub mod __fuzz_internals {
  /// Decodes arbitrary ancillary bytes through the Unix cmsg decoder.
  pub fn decode_unix_cmsgs(ctrl: &[u8], truncated: bool) {
    crate::socket::fuzz_decode_unix_cmsgs(ctrl, truncated);
  }
}
