//! End-to-end driver tests over a real loopback multicast socket.
//!
//! These bind actual UDP sockets on the loopback interface and spin the tokio
//! driver task, exercising the bind → spawn → select → send/recv → shutdown
//! paths that the in-process unit tests (which pass `v4: None, v6: None`)
//! cannot reach.
//!
//! Every skip is corroborated through `hick_test_support`: an independent
//! control socket outside `hick_reactor` must fail with the exact same
//! `io::ErrorKind`, or the failure panics loudly.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{net::Ipv4Addr, time::Duration};

use hick_reactor::{
  Endpoint, Name, QueryEvent, QuerySpec, ServerError, ServerOptions, ServiceRecords, ServiceSpec,
  ServiceUpdate, wire::ResourceType,
};
use hick_test_support::{
  bind_error_kind, is_environmental, loopback_index, only_a_corroborated_environment_may_skip,
  only_an_absent_loopback_may_skip,
};

/// A `_http._tcp` service advertised on 127.0.0.1.
fn http_service(instance: &str) -> ServiceSpec {
  let mut recs = ServiceRecords::new(
    Name::try_from_str("_http._tcp.local.").unwrap(),
    Name::try_from_str(&format!("{instance}._http._tcp.local.")).unwrap(),
    Name::try_from_str(&format!("{instance}.local.")).unwrap(),
    80,
    120,
  );
  recs.add_a(Ipv4Addr::new(127, 0, 0, 1));
  ServiceSpec::new(recs)
}

/// Resolve the loopback interface and hand the outcome to the corroboration
/// gates, or return `Some(idx)` to use.
async fn resolved_loopback_index() -> Option<u32> {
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

/// Bind a v4-only endpoint pinned to loopback, or `None` — after a corroborated
/// skip, or a panic if nothing corroborates it — when the environment refuses
/// the multicast bind.
async fn loopback_v4_endpoint() -> Option<Endpoint> {
  let idx = resolved_loopback_index().await?;
  let opts = ServerOptions::default()
    .with_interface_index(Some(idx))
    .with_ipv6(false);
  match hick_reactor::tokio::server(opts).await {
    Ok(ep) => Some(ep),
    Err(e) => {
      let kind = server_error_kind(&e);
      only_a_corroborated_environment_may_skip(
        &format!("loopback multicast bind unavailable: {e:?}"),
        kind,
      );
      None
    }
  }
}

/// A registered service must complete probing and reach `Established`, or
/// report `Renamed` if a looped-back probe is treated as a simultaneous-probe
/// tiebreak.
///
/// `Renamed` does NOT mean the service is advertised — it is emitted at the
/// rename DECISION, which sends the service back to `Init` to probe the new
/// label from scratch (`mdns-proto`'s
/// `renamed_update_means_probing_restarted_not_advertised` pins that). It is
/// accepted here only as evidence that the lifecycle ran, and nothing below
/// depends on the service actually being advertised. A caller that needs
/// "advertised" must wait for `Established`, the way
/// `hick-mio/tests/loopback.rs`'s `advertise` helper does.
///
/// Probing is timer-driven, so this resolves without depending on cross-socket
/// delivery.
#[tokio::test]
async fn registered_service_reaches_advertised_state() {
  let Some(ep) = loopback_v4_endpoint().await else {
    return;
  };
  let svc = ep.register_service(http_service("alpha")).await.unwrap();

  match tokio::time::timeout(Duration::from_secs(10), svc.next()).await {
    Ok(Some(ServiceUpdate::Established)) => {}
    Ok(Some(ServiceUpdate::Renamed(_))) => {}
    Ok(Some(other)) => panic!("service failed to advertise: {other:?}"),
    Ok(None) => panic!("service update channel closed before the service advertised"),
    Err(_) => panic!("timed out waiting for the service to finish probing"),
  }
}

/// Two endpoints on the loopback group: one advertises a service, the other
/// browses for it. Cross-socket multicast delivery on loopback is environment
/// dependent, so a missed answer is tolerated — but the full send path on the
/// server and the full recv/parse path on the client are driven either way.
#[tokio::test]
async fn browse_drives_both_run_loops() {
  let Some(server) = loopback_v4_endpoint().await else {
    return;
  };
  let Some(client) = loopback_v4_endpoint().await else {
    return;
  };

  let _svc = server.register_service(http_service("beta")).await.unwrap();
  let mut query = client
    .start_query(QuerySpec::new(
      Name::try_from_str("_http._tcp.local.").unwrap(),
      ResourceType::Ptr,
    ))
    .await
    .unwrap();

  match tokio::time::timeout(Duration::from_secs(8), query.next()).await {
    Ok(Some(QueryEvent::Answer(a))) => {
      // If the datagram crossed, it must be a well-formed PTR answer.
      assert_eq!(a.rtype(), ResourceType::Ptr);
    }
    Ok(Some(QueryEvent::Terminal(_))) | Ok(None) | Err(_) => {
      eprintln!("no cross-socket loopback delivery here; run loops still exercised");
    }
  }
  // The browse query buffered no answers beyond the backlog cap.
  assert_eq!(query.dropped_answers(), 0);
}

/// Drive the explicit teardown paths: `Query::cancel` and `Service::unregister`
/// both round-trip a command to the live driver, and the trailing `Drop` impls
/// fire a second (tolerated) teardown command on scope exit.
#[tokio::test]
async fn cancel_query_and_unregister_service() {
  let Some(ep) = loopback_v4_endpoint().await else {
    return;
  };

  let query = ep
    .start_query(QuerySpec::new(
      Name::try_from_str("_absent._tcp.local.").unwrap(),
      ResourceType::Ptr,
    ))
    .await
    .unwrap();
  query.cancel().await.expect("driver still running");

  let svc = ep.register_service(http_service("gamma")).await.unwrap();
  svc.unregister().await.expect("driver still running");
}

/// `server` with neither family enabled must fail fast with `NoFamilyEnabled`,
/// before any socket bind is attempted.
#[tokio::test]
async fn server_rejects_no_family_enabled() {
  let opts = ServerOptions::default().with_ipv4(false).with_ipv6(false);
  match hick_reactor::tokio::server(opts).await {
    Err(hick_reactor::ServerError::NoFamilyEnabled) => {}
    Err(e) => panic!("expected NoFamilyEnabled, got {e:?}"),
    Ok(_) => panic!("expected NoFamilyEnabled, but server() succeeded"),
  }
}

/// A dual-stack endpoint pinned to loopback drives the IPv6 setup path: either
/// the dual bind succeeds, or v6 multicast on loopback is unsupported here and
/// the v6 leg surfaces a `BindV6` error (reactor folds join failures into it).
/// Either outcome exercises the v6 bind/join code the v4-only tests skip.
#[tokio::test]
async fn dual_stack_loopback_exercises_v6_setup() {
  let Some(idx) = resolved_loopback_index().await else {
    return;
  };
  let opts = ServerOptions::default().with_interface_index(Some(idx));
  match hick_reactor::tokio::server(opts).await {
    Ok(_ep) => {}
    Err(hick_reactor::ServerError::BindV6(_)) => {}
    Err(e) => panic!("unexpected dual-stack setup error: {e:?}"),
  }
}

/// The `io::ErrorKind` behind a [`ServerError`], where one exists and the
/// environment could have produced it. `None` is a hard failure.
fn server_error_kind(e: &ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    ServerError::BindV4(b) | ServerError::BindV6(b) => bind_error_kind(b)?,
    ServerError::WrapSocket(io) | ServerError::Io(io) => io.kind(),
    // `NoFamilyEnabled` is a caller choosing both families off, which this file
    // never does when it wants an endpoint. Anything added to this
    // `#[non_exhaustive]` enum later must be classified deliberately rather than
    // inherited as "environment".
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}
