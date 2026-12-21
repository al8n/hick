//! Shared integration-test support.
//!
//! Installs a minimal always-enabled subscriber as the process-wide default
//! before the test binary runs. The driver run loops are only exercised by
//! these loopback integration tests (real multicast I/O), and their
//! `trace!`/`debug!`/`warn!` call sites evaluate their field expressions only
//! when a subscriber reports them enabled — so without this the run-loop
//! instrumentation never earns coverage. The subscriber discards everything;
//! it exists purely so the fields are evaluated.
//!
//! # Endpoint construction, and why every skip here is corroborated
//!
//! [`loopback_v4_endpoint`] / [`try_endpoint`] are shared by both
//! `tests/loopback_endpoint.rs` and `tests/loopback.rs`. Every skip is
//! corroborated through `hick_test_support`, requiring an independent control
//! socket outside `hick_compio` to fail with the exact same `io::ErrorKind`.

// Each test binary uses a subset of these helpers.
#![allow(dead_code)]

use hick_compio::{Endpoint, ServerError, ServerOptions};
use hick_test_support::{bind_error_kind, is_environmental, join_error_kind};
pub use hick_test_support::{
  loopback_index, only_a_corroborated_environment_may_skip, only_an_absent_loopback_may_skip,
};
use tracing_core::{
  Dispatch, Event, LevelFilter, Metadata, Subscriber, dispatcher,
  span::{Attributes, Current, Id, Record},
};

struct AlwaysOn;

impl Subscriber for AlwaysOn {
  fn enabled(&self, _meta: &Metadata<'_>) -> bool {
    true
  }
  fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
    Id::from_u64(1)
  }
  fn record(&self, _span: &Id, _values: &Record<'_>) {}
  fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
  fn event(&self, _event: &Event<'_>) {}
  fn enter(&self, _span: &Id) {}
  fn exit(&self, _span: &Id) {}
  fn max_level_hint(&self) -> Option<LevelFilter> {
    Some(LevelFilter::TRACE)
  }
  fn current_span(&self) -> Current {
    Current::none()
  }
}

#[ctor::ctor(unsafe)]
fn install() {
  let _ = dispatcher::set_global_default(Dispatch::new(AlwaysOn));
}

/// Resolve the loopback interface and hand the outcome to the corroboration
/// gates, or return `Some(idx)` to use.
pub async fn resolved_loopback_index() -> Option<u32> {
  match loopback_index() {
    Ok(Some(idx)) => Some(idx),
    Ok(None) => {
      only_an_absent_loopback_may_skip(
        "interface enumeration succeeded and found no UP loopback interface",
      );
      None
    }
    Err(e) => {
      let kind = e.kind();
      only_a_corroborated_environment_may_skip(
        &format!("interface enumeration failed: {e:?}"),
        is_environmental(kind).then_some(kind),
      );
      None
    }
  }
}

/// Construct an endpoint, or hand the failure to
/// [`only_a_corroborated_environment_may_skip`], which fails the test unless an
/// independent control socket was refused the same way.
///
/// It used to fold every error into `None` uncorroborated, and every caller
/// returned successfully on `None` — see the module doc above for what that
/// cost.
pub async fn try_endpoint(opts: ServerOptions) -> Option<Endpoint> {
  match Endpoint::server(opts).await {
    Ok(ep) => Some(ep),
    Err(e) => {
      let kind = server_error_kind(&e);
      only_a_corroborated_environment_may_skip(
        &format!("endpoint construction failed: {e:?}"),
        kind,
      );
      None
    }
  }
}

/// Bind a v4-only endpoint pinned to loopback, or `None` — after a corroborated
/// skip, or a panic if nothing corroborates it.
pub async fn loopback_v4_endpoint() -> Option<Endpoint> {
  let idx = resolved_loopback_index().await?;
  let opts = ServerOptions::default()
    .with_interface_index(Some(idx))
    .with_ipv6(false);
  try_endpoint(opts).await
}

/// The `io::ErrorKind` behind a [`ServerError`], where one exists and the
/// environment could have produced it. `None` is a hard failure.
fn server_error_kind(e: &ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    ServerError::BindV4(b) | ServerError::BindV6(b) => bind_error_kind(b)?,
    ServerError::JoinV4(j) | ServerError::JoinV6(j) => join_error_kind(j)?,
    ServerError::WrapSocket(io) | ServerError::Io(io) => io.kind(),
    // `NoFamilyEnabled` is a caller choosing both families off, which this
    // fixture never does when it wants an endpoint. Anything added to this
    // `#[non_exhaustive]` enum later must be classified deliberately rather
    // than inherited as "environment".
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}
