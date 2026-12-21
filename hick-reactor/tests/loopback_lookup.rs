//! End-to-end loopback tests for the tokio driver: a server advertises a
//! service and a client looks it up over loopback, with per-record-type
//! coverage (PTR / SRV / A / AAAA / TXT).
//!
//! ## Self-loopback handling
//!
//! Two Endpoints on the same host see each other's multicast packets AND
//! their own packets coming back via the OS loopback. The proto-layer
//! sent-packet hash cache disambiguates the two: every outgoing
//! datagram is recorded via `Endpoint::observe_send`, so the inbound
//! loopback copy is identified by content match and dropped, while the
//! peer's packets (which happen to share the same src IP on loopback)
//! are processed normally.
//!
//! That signal works regardless of advertised addresses, so these tests
//! advertise the real loopback `127.0.0.1`.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  time::Duration,
};

use hick_reactor::{
  CollectedAnswer, Name, QueryEvent, QueryParam, QuerySpec, ServerError, ServerOptions, Service,
  ServiceRecords, ServiceSpec, ServiceUpdate, tokio as tokio_drv, wire::ResourceType,
};
use hick_test_support::{
  LoopbackVerdict, apply_control_multicast_options, bind_error_kind, control_delivery,
  is_environmental, loopback_index_with_ipv4, loopback_verdict,
  only_a_corroborated_environment_may_skip, only_an_absent_loopback_may_skip,
  only_an_unproven_link_may_skip,
};

const SERVICE_PORT: u16 = 12345;
const ADVERTISED_V4: [u8; 4] = [127, 0, 0, 1];
const ADVERTISED_V6: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1);

fn loopback_opts(idx: u32) -> ServerOptions {
  ServerOptions::new()
    .with_ipv6(false)
    .with_interface_index(Some(idx))
}

/// Construct an endpoint, or hand the failure — with its own `io::ErrorKind`,
/// via [`server_error_kind`] — to
/// [`only_a_corroborated_environment_may_skip`], which fails the test unless an
/// independent control socket was refused the same way.
///
/// It used to fold every error into `None`, and every caller returned
/// successfully on `None`; then it read every error as an environment. See the
/// control block below for what each of those cost.
async fn try_endpoint(opts: ServerOptions) -> Option<tokio_drv::Endpoint> {
  match tokio_drv::server(opts).await {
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

/// Owned bundle returned from [`build_pair`]. The caller must keep this
/// alive for the full test duration — dropping the [`Service`] would
/// unregister the responder service mid-test, and dropping either
/// [`tokio_drv::Endpoint`] would tear down its driver task.
struct LoopbackPair {
  /// Held to keep the responder driver task alive for the test duration.
  _responder: tokio_drv::Endpoint,
  querier: tokio_drv::Endpoint,
  // An explicit owned guard replaces the prior
  // `mem::forget(service)` so the test actually exercises Drop / cleanup
  // paths rather than masking lifecycle bugs.
  _service: Service,
}

/// Hard cap on the responder's RFC 6762 §8.1 probe sequence plus §8.3 startup
/// announcements, used by [`announcements_finished`].
///
/// Deliberately far above the sequence's own schedule — up to 250 ms of §8.1
/// initial jitter, two 250 ms probe intervals, then the two announcements at
/// least 1 s apart, so ~1.75 s — because it is a CAP and not a wait anything is
/// tuned to. Nine responders in this file probe and announce concurrently on one
/// loopback link, and a cap that a loaded runner could reach would turn this
/// file's own scheduling into test failures. Nothing waits it out on the happy
/// path: the wait ends on the `Established` update, whenever that arrives.
const ESTABLISH_BUDGET: Duration = Duration::from_secs(15);

/// Wait for `svc` to reach [`ServiceUpdate::Established`] — the proto layer's
/// own signal that RFC 6762 §8.3's two startup announcements have both been
/// confirmed (`mdns_proto::service` steps `Announcing(1)` → `Established`
/// there and nowhere else) — so the caller may open a querier that has heard
/// none of them.
///
/// `false` means the sequence did not finish inside [`ESTABLISH_BUDGET`], or the
/// update stream ended first (a `Conflict` / `HostConflict` retirement, or a
/// dead driver task). The caller must then treat it the way this file treats
/// every other absence: ask the independent witness whether this host's loopback
/// carries multicast at all, and skip only if it does not.
async fn announcements_finished(svc: &Service, instance: &str) -> bool {
  tokio::time::timeout(ESTABLISH_BUDGET, async {
    while let Some(update) = svc.next().await {
      // `Renamed` is a §9 conflict over a name this file hands to exactly one
      // responder, so it is a fact worth printing rather than skipping past:
      // `Established` still follows it, but the querier below would then be
      // looking up a name this responder no longer holds.
      eprintln!("{instance}: responder update {update:?}");
      if matches!(update, ServiceUpdate::Established) {
        return true;
      }
    }
    false
  })
  .await
  .unwrap_or(false)
}

/// Build a [responder, querier] pair on the loopback interface, with the
/// responder publishing a service under the caller-chosen `service` type,
/// `instance`, and `host` names. The querier is opened LAST, only once the
/// responder has finished announcing.
///
/// # Why the querier is opened after `Established`, and not on a timer
///
/// A querier that already holds the answer never has to ask for it, and these
/// tests are named for the asking. A responder's §8.3 unsolicited announcements
/// are multicast to the whole group and carry the WHOLE record set — PTR, SRV,
/// TXT, A and AAAA, regardless of socket family — so any querier listening while
/// they go out caches all of it, and every per-record-type assertion below is
/// then satisfied from cache by traffic the test never sent.
///
/// A fixed sleep before opening the querier put it squarely in that window. §8.1
/// probing takes up to 750 ms and the two §8.3 announcements follow at ~750 ms
/// and ~1750 ms, so the 1300 ms this function used to sleep opened the querier
/// BETWEEN them and handed it the second one. Measured, not reasoned: with
/// `DriverState::drain_query_transmits` stubbed to return without sending — the
/// querier transmits nothing at all — a full workspace test run still left eight
/// of this file's nine query tests GREEN, and only
/// `loopback_browse_resolves_service_entry` (whose `Lookup` chains further
/// queries of its own) failed. A regression that stopped query transmission
/// outright was caught by exactly one test here.
///
/// Waiting for the responder's own `Service` handle to report
/// [`ServiceUpdate::Established`] is what closes that, and it closes it with a
/// fact rather than a longer sleep: the proto layer emits that update exactly
/// when the SECOND announcement is confirmed, and the next unsolicited response
/// after it is a periodic refresh at ~80 % of the record TTL — 96 s for the
/// 120 s TTL used here, past any budget in this file. So the querier is
/// constructed with a cache that is empty of this responder's records and stays
/// that way, and the only route from the responder's records to an assertion
/// below is this test's own query going out and being answered. That keeps the
/// coverage end-to-end: nothing here asserts on a transmit counter or any other
/// driver internal.
///
/// # Why the names are per-test
///
/// `service`/`instance`/`host` are mandatory, not defaulted, because cargo runs
/// every test in this file concurrently on the same loopback link, and a shared
/// name reopens the same hole from the side the wait above cannot reach — a
/// SIBLING test's announcements for the same name land in this test's querier
/// whenever that sibling happens to be announcing. It also makes two responders
/// probe the same name, which is a genuine §8.2 conflict, triggers a §9 rename,
/// and leaves the loser's own querier looking up a name it no longer holds.
///
/// Every call site must therefore pick a triple that is unique across this file,
/// so no two responders ever contend for the same probe and no test's records
/// can stand in for another's.
async fn build_pair(service: &str, instance: &str, host: &str) -> Option<LoopbackPair> {
  let outcome = loopback_index_with_ipv4();
  let idx = match loopback_verdict(&outcome) {
    LoopbackVerdict::Use(idx) => idx,
    LoopbackVerdict::CorroborateAbsence => {
      only_an_absent_loopback_may_skip(
        "interface enumeration succeeded and found no UP loopback with an IPv4 address",
      );
      return None;
    }
    LoopbackVerdict::CorroborateKind(kind) => {
      only_a_corroborated_environment_may_skip(
        &format!("interface enumeration failed: {outcome:?}"),
        Some(kind),
      );
      return None;
    }
    LoopbackVerdict::Fail(kind) => panic!(
      "interface enumeration failed with {kind:?} ({outcome:?}), which is not a failure any \
       environment produces"
    ),
  };

  let responder = try_endpoint(loopback_opts(idx)).await?;
  let stype = Name::try_from_str(service).unwrap();
  let instance_name = Name::try_from_str(instance).unwrap();
  let host_name = Name::try_from_str(host).unwrap();
  let mut recs = ServiceRecords::new(stype, instance_name, host_name, SERVICE_PORT, 120);
  recs.add_a(ADVERTISED_V4.into());
  recs.add_aaaa(ADVERTISED_V6);
  recs.add_txt_segment(b"Local web server".to_vec());

  let svc = match responder.register_service(ServiceSpec::new(recs)).await {
    Ok(s) => s,
    Err(e) => {
      // `RegisterError` has no environmental variant — a full pool, a duplicate
      // name and a dead driver are all this crate's — so `None` makes every one
      // of them a hard failure.
      only_a_corroborated_environment_may_skip(
        &format!("register_service failed for {instance}: {e:?}"),
        None,
      );
      return None;
    }
  };

  if !announcements_finished(&svc, instance).await {
    only_an_unproven_link_may_skip(&format!(
      "the responder for {instance} never reached Established within {ESTABLISH_BUDGET:?}"
    ));
    return None;
  }

  let querier = try_endpoint(loopback_opts(idx)).await?;
  Some(LoopbackPair {
    _responder: responder,
    querier,
    _service: svc,
  })
}

/// Issue `spec` against `querier` and collect up to `Terminal`.
async fn run_query(
  querier: &tokio_drv::Endpoint,
  spec: QuerySpec,
  hard_timeout: Duration,
) -> Vec<CollectedAnswer> {
  let mut q = match querier.start_query(spec).await {
    Ok(q) => q,
    Err(e) => {
      // `StartQueryError` is `StorageFull` or `DriverGone`; neither is a host.
      only_a_corroborated_environment_may_skip(&format!("start_query failed: {e:?}"), None);
      return Vec::new();
    }
  };
  tokio::time::timeout(hard_timeout, async {
    let mut got = Vec::new();
    while let Some(ev) = q.next().await {
      match ev {
        QueryEvent::Answer(a) => got.push(a),
        QueryEvent::Terminal(_) => break,
      }
    }
    got
  })
  .await
  .unwrap_or_default()
}

// ── crate-specific error classification & FreeBSD control ABI evidence ─────
//
// The corroborated-skip policy and independent control sockets live in
// `hick_test_support`. This file retains the `hick_reactor::ServerError`
// classifier and the two `control_abi_*` tests that CI's native FreeBSD job
// executes directly against `hick_test_support::apply_control_multicast_options`
// and `hick_test_support::control_delivery`.

/// The `io::ErrorKind` behind a [`ServerError`], where one exists and the
/// environment could have produced it. `None` is a hard failure.
fn server_error_kind(e: &ServerError) -> Option<std::io::ErrorKind> {
  let kind = match e {
    ServerError::BindV4(b) | ServerError::BindV6(b) => bind_error_kind(b)?,
    ServerError::WrapSocket(io) | ServerError::Io(io) => io.kind(),
    // `NoFamilyEnabled` is this file choosing both families off, which it never
    // does. Anything added to this `#[non_exhaustive]` enum later has to be
    // classified deliberately rather than inherited as "environment".
    _ => return None,
  };
  is_environmental(kind).then_some(kind)
}

/// Printed as the LAST statement of a test whose answer only a native BSD
/// kernel can give, so `ci.yml`'s `freebsd` job can require that the test
/// CONCLUDED rather than merely returned.
///
/// The leading newline is load-bearing, for the reason `hick-udp`'s twin
/// records: under `--nocapture` libtest writes `test <name> ... ` without a
/// newline, so a marker printed into that gap lands mid-line and no whole-line
/// match finds it.
fn evidence_complete(test: &str) {
  println!();
  println!("hick-reactor-evidence-complete: {test}");
}

/// The delivery control's own option application, executed on a real socket of
/// this kernel's.
///
/// Named with the `control_abi_` prefix because `ci.yml`'s `freebsd` job selects
/// both of these by that substring; the completion marker is what catches a
/// rename out of it.
#[test]
fn control_abi_applies_ip_multicast_loop_at_this_target_s_width() {
  let sock = match std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
    Ok(s) => s,
    Err(e) if is_environmental(e.kind()) => {
      eprintln!("skipping: this host would not open a UDP socket at all ({e})");
      return;
    }
    Err(e) => {
      panic!("binding an ephemeral UDP socket failed with {e:?}, which is this test's own bug")
    }
  };
  if let Err((stage, e)) = apply_control_multicast_options(&sock) {
    panic!(
      "the delivery control could not {stage} on this kernel ({e}). EINVAL here is the \
       four-byte-value defect: IP_MULTICAST_LOOP is a one-byte u_char on FreeBSD, DragonFly, \
       OpenBSD and NetBSD, so whatever applies it is not sizing it per target — check that it \
       is std and not socket2 or a hand-rolled setsockopt."
    );
  }
  assert!(
    sock
      .multicast_loop_v4()
      .expect("reading IP_MULTICAST_LOOP back must succeed"),
    "the kernel accepted the enable and then reported the option off"
  );
  evidence_complete("control_abi_applies_ip_multicast_loop_at_this_target_s_width");
}

/// [`control_delivery`] itself, run end to end on this kernel.
#[test]
fn control_abi_delivery_stage_runs_end_to_end_on_this_kernel() {
  let carried = control_delivery();
  eprintln!("control_delivery() -> {carried}");
  evidence_complete("control_abi_delivery_stage_runs_end_to_end_on_this_kernel");
}

#[tokio::test]
async fn loopback_ptr_query_returns_instance() {
  const SVC: &str = "_hick-ptr-v06._tcp.local.";
  const INST: &str = "TestPtr._hick-ptr-v06._tcp.local.";
  const HOST: &str = "test-ptr-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let spec = QuerySpec::new(Name::try_from_str(SVC).unwrap(), ResourceType::Ptr)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  let saw_ptr = answers.iter().any(|a| a.rtype() == ResourceType::Ptr);
  eprintln!(
    "PTR query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  if !saw_ptr {
    only_an_unproven_link_may_skip(&format!(
      "the querier's PTR query drew no PTR answer; {} answers arrived",
      answers.len()
    ));
    return;
  }
}

#[tokio::test]
async fn loopback_srv_query_returns_target() {
  const SVC: &str = "_hick-srv-v06._tcp.local.";
  const INST: &str = "TestSrv._hick-srv-v06._tcp.local.";
  const HOST: &str = "test-srv-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let spec = QuerySpec::new(Name::try_from_str(INST).unwrap(), ResourceType::Srv)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  eprintln!(
    "SRV query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  let saw_srv = answers.iter().any(|a| a.rtype() == ResourceType::Srv);
  if !saw_srv {
    only_an_unproven_link_may_skip(&format!(
      "the querier's SRV query drew no SRV answer; {} answers arrived",
      answers.len()
    ));
    return;
  }
}

#[tokio::test]
async fn loopback_a_query_returns_address() {
  const SVC: &str = "_hick-a-v06._tcp.local.";
  const INST: &str = "TestA._hick-a-v06._tcp.local.";
  const HOST: &str = "test-a-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let spec = QuerySpec::new(Name::try_from_str(HOST).unwrap(), ResourceType::A)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  eprintln!(
    "A query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  let saw_a = answers.iter().any(|a| a.rtype() == ResourceType::A);
  if !saw_a {
    only_an_unproven_link_may_skip(&format!(
      "the querier's A query drew no A answer; {} answers arrived",
      answers.len()
    ));
    return;
  }
  let a_rdata = answers
    .iter()
    .find(|a| a.rtype() == ResourceType::A)
    .map(|a| a.rdata_slice().to_vec())
    .unwrap();
  assert_eq!(a_rdata, ADVERTISED_V4, "wrong A rdata: {a_rdata:?}");
}

#[tokio::test]
async fn loopback_aaaa_query_returns_address() {
  const SVC: &str = "_hick-aaaa-v06._tcp.local.";
  const INST: &str = "TestAaaa._hick-aaaa-v06._tcp.local.";
  const HOST: &str = "test-aaaa-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let spec = QuerySpec::new(Name::try_from_str(HOST).unwrap(), ResourceType::Aaaa)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  eprintln!(
    "AAAA query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  // AAAA over an IPv4-only loopback socket only works if the responder answers
  // an AAAA question with the AAAA record it holds for the host, regardless of
  // which family carried the question. It does, and this test is now the thing
  // that proves it: the querier is opened after `Established` (see
  // `build_pair`), so the announcement that used to supply this record is long
  // gone and the only source left is the response to the query below.
  let saw_aaaa = answers.iter().any(|a| a.rtype() == ResourceType::Aaaa);
  if !saw_aaaa {
    only_an_unproven_link_may_skip(&format!(
      "the querier's AAAA query drew no AAAA answer; {} answers arrived",
      answers.len()
    ));
    return;
  }
}

#[tokio::test]
async fn loopback_txt_query_returns_payload() {
  const SVC: &str = "_hick-txt-v06._tcp.local.";
  const INST: &str = "TestTxt._hick-txt-v06._tcp.local.";
  const HOST: &str = "test-txt-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let spec = QuerySpec::new(Name::try_from_str(INST).unwrap(), ResourceType::Txt)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  eprintln!(
    "TXT query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  let saw_txt = answers.iter().any(|a| a.rtype() == ResourceType::Txt);
  if !saw_txt {
    only_an_unproven_link_may_skip(&format!(
      "the querier's TXT query drew no TXT answer; {} answers arrived",
      answers.len()
    ));
    return;
  }
}

#[tokio::test]
async fn loopback_any_query_returns_full_record_set() {
  const SVC: &str = "_hick-any-v06._tcp.local.";
  const INST: &str = "TestAny._hick-any-v06._tcp.local.";
  const HOST: &str = "test-any-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  // ANY query against the service-type owner only collects records whose
  // OWNER name equals the qname (PTR). SRV/A/AAAA/TXT have different owners
  // (instance / host). To collect everything in one query, ANY-on-instance
  // gives SRV + TXT (both owned by the instance name).
  let spec = QuerySpec::new(Name::try_from_str(INST).unwrap(), ResourceType::Any)
    .with_timeout(Duration::from_secs(2));
  let answers = run_query(&pair.querier, spec, Duration::from_secs(4)).await;
  eprintln!(
    "ANY-instance query: {} answers, types {:?}",
    answers.len(),
    answers.iter().map(|a| a.rtype()).collect::<Vec<_>>()
  );
  let saw_srv = answers.iter().any(|a| a.rtype() == ResourceType::Srv);
  let saw_txt = answers.iter().any(|a| a.rtype() == ResourceType::Txt);
  if !(saw_srv && saw_txt) {
    only_an_unproven_link_may_skip(&format!(
      "the querier's ANY query drew no SRV+TXT pair; got {answers:?}"
    ));
    return;
  }
}

/// End-to-end DNS-SD discovery: browse the service type and resolve the
/// published instance into a fully-populated `ServiceEntry` (PTR → SRV/TXT →
/// A/AAAA chained by the `Lookup`).
#[tokio::test]
async fn loopback_browse_resolves_service_entry() {
  const SVC: &str = "_hick-brw-v06._tcp.local.";
  const INST: &str = "TestBrowse._hick-brw-v06._tcp.local.";
  const HOST: &str = "test-browse-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let param =
    QueryParam::new(Name::try_from_str(SVC).unwrap()).with_timeout(Duration::from_secs(2));
  let mut lookup = match pair.querier.browse(param).await {
    Ok(l) => l,
    Err(e) => {
      only_a_corroborated_environment_may_skip(&format!("browse failed: {e:?}"), None);
      return;
    }
  };

  // Resolve until our instance appears (or a hard cap). Breaking on the first
  // match keeps the test fast — the entry resolves long before the per-query
  // timeouts elapse. Every test in this file publishes under its own private
  // service/instance/host triple (see `build_pair`), so no concurrent test can
  // rename this responder or leak an entry into this browse; we still match on
  // the lowercased type suffix rather than full instance equality because
  // responders lowercase names on the wire.
  let suffix = SVC.to_ascii_lowercase();
  let entry = tokio::time::timeout(Duration::from_secs(5), async {
    while let Some(e) = lookup.next().await {
      eprintln!(
        "browse entry: {} host={} port={} v4={:?}",
        e.instance_name(),
        e.host(),
        e.port(),
        e.ipv4_addresses()
      );
      // Wait for an instance of our type whose A address has resolved. On
      // loopback the responder emits both A (127.0.0.1) and AAAA (::1) over
      // IPv4, so the first emission for an instance may be AAAA-only; a later
      // re-emission carries the A address.
      if e
        .instance_name()
        .as_str()
        .to_ascii_lowercase()
        .ends_with(&suffix)
        && e.ipv4_addresses().contains(&ADVERTISED_V4.into())
      {
        return Some(e);
      }
    }
    None
  })
  .await
  .ok()
  .flatten();

  let Some(entry) = entry else {
    only_an_unproven_link_may_skip(&format!("browse did not resolve any instance of {SVC}"));
    return;
  };
  assert_eq!(entry.port(), SERVICE_PORT, "wrong port");
  assert!(
    entry.host().as_str().eq_ignore_ascii_case(HOST),
    "wrong host: {}",
    entry.host()
  );
  assert!(
    entry.ipv4_addresses().contains(&ADVERTISED_V4.into()),
    "expected {ADVERTISED_V4:?} in {:?}",
    entry.ipv4_addresses()
  );
  assert!(
    entry.txt().iter().any(|t| &t[..] == b"Local web server"),
    "expected TXT 'Local web server' in {:?}",
    entry.txt()
  );
}

/// `resolve_host`: plain mDNS hostname resolution (A/AAAA), no DNS-SD chain.
#[tokio::test]
async fn loopback_resolve_host_returns_addresses() {
  const SVC: &str = "_hick-rhost-v06._tcp.local.";
  const INST: &str = "TestResolveHost._hick-rhost-v06._tcp.local.";
  const HOST: &str = "test-resolvehost-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let addrs = match pair
    .querier
    .resolve_host(Name::try_from_str(HOST).unwrap(), Duration::from_secs(2))
    .await
  {
    Ok(a) => a,
    Err(e) => {
      only_a_corroborated_environment_may_skip(&format!("resolve_host failed: {e:?}"), None);
      return;
    }
  };
  eprintln!("resolve_host: {addrs:?}");
  if !addrs.contains(&IpAddr::V4(ADVERTISED_V4.into())) {
    only_an_unproven_link_may_skip(&format!(
      "resolve_host did not return {ADVERTISED_V4:?}; got {addrs:?}"
    ));
    return;
  }
}

/// `resolve_instance`: resolve a *known* instance directly (SRV/TXT + A/AAAA),
/// skipping the PTR browse.
#[tokio::test]
async fn loopback_resolve_instance_returns_entry() {
  const SVC: &str = "_hick-res-v06._tcp.local.";
  const INST: &str = "ResolveOne._hick-res-v06._tcp.local.";
  const HOST: &str = "resolve-one-host.local.";
  let pair = match build_pair(SVC, INST, HOST).await {
    Some(p) => p,
    None => return,
  };
  let resolved = tokio::time::timeout(
    Duration::from_secs(6),
    pair
      .querier
      .resolve_instance(Name::try_from_str(INST).unwrap(), Duration::from_secs(2)),
  )
  .await;
  let entry = match resolved {
    Ok(Ok(Some(e))) => e,
    other => {
      only_an_unproven_link_may_skip(&format!(
        "resolve_instance did not resolve {INST}: {other:?}"
      ));
      return;
    }
  };
  eprintln!(
    "resolve_instance: host={} port={} v4={:?} v6={:?}",
    entry.host(),
    entry.port(),
    entry.ipv4_addresses(),
    entry.ipv6_addresses()
  );
  assert_eq!(entry.port(), SERVICE_PORT, "wrong port");
  assert!(
    entry.host().as_str().eq_ignore_ascii_case(HOST),
    "wrong host: {}",
    entry.host()
  );
  // First complete resolution carries >= 1 address; family/order isn't fixed on
  // loopback, so assert presence + that every address is one we advertised.
  assert!(
    entry.addresses().next().is_some(),
    "expected at least one address"
  );
  for a in entry.addresses() {
    assert!(
      a == IpAddr::V4(ADVERTISED_V4.into()) || a == IpAddr::V6(ADVERTISED_V6),
      "unexpected address {a}"
    );
  }
  assert!(
    entry.txt().iter().any(|t| &t[..] == b"Local web server"),
    "expected TXT 'Local web server' in {:?}",
    entry.txt()
  );
}
