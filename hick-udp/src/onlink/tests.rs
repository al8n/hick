use core::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
  num::NonZeroU32,
};
use std::io::{self, ErrorKind};

use crate::multicast::InterfaceLookup;

use super::{
  Admit, DestinationWitness, FamilyEnumeration, IfaceWitness, LocalAddrs, Refuse, Verdict,
  admits_ingress, bound_link_from_snapshot, collect_local_subnets, is_loopback_interface,
  reports_rx_interface, resolve_family_subnets, resolve_is_loopback, resolve_local_subnets,
  try_collect_local_subnets, try_is_loopback_interface,
};

/// `ip` as a port-5353 peer. IPv6 peers built this way carry scope id `0`, the
/// "no zone" a global source has.
fn peer(ip: IpAddr) -> SocketAddr {
  SocketAddr::new(ip, 5353)
}

#[test]
fn collect_local_subnets_enumerates_nothing_for_a_zero_index() {
  // Index 0 names no interface. The §11 fallback is scoped to the BOUND
  // interface, so a zero must NOT collapse into "every NIC on this host" —
  // which would let another link's prefix admit a global source. An empty list
  // is a refusal, and a refusal is the right answer here.
  assert!(collect_local_subnets(0).is_empty());
}

#[test]
fn is_loopback_interface_refuses_what_it_cannot_prove() {
  // Index 0 names no interface, and an index nothing can resolve is not evidence
  // of anything. The loopback exception is a widening, so both must answer
  // "no" — the flag is only ever granted on a positive read.
  assert!(!is_loopback_interface(0));
  assert!(!is_loopback_interface(u32::MAX));
}

/// Capability belongs to the RECEIVE PATH, not to the platform, so this crate
/// answers only for its OWN `recv_with_meta` — and answers per family, because
/// the sockets are `IPV6_V6ONLY` and a peer's family is always the receiving
/// socket's.
///
/// That the RULE takes the answer as a parameter rather than reading a cfg is
/// asserted in `hick-onlink`, by
/// `admits_ingress_uses_the_capability_its_caller_states`. This is the other
/// half: that the answer handed to it is this path's own.
#[test]
fn reports_rx_interface_answers_for_this_crates_own_receive_path() {
  assert_eq!(
    reports_rx_interface(peer(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)))),
    crate::reports_rx_interface_v4()
  );
  let global_v6 = peer(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
  assert_eq!(
    reports_rx_interface(global_v6),
    crate::reports_rx_interface_v6()
  );
  // IPv6 is provable on every supported target through that path, so a zero
  // index there is always a failed proof and never silence.
  assert!(crate::reports_rx_interface_v6());
}

#[test]
fn try_collect_local_subnets_propagates_lookup_states_honestly() {
  assert!(matches!(
    try_collect_local_subnets(0),
    Err(e) if e.kind() == ErrorKind::InvalidInput
  ));
  assert!(matches!(
    try_collect_local_subnets(u32::MAX),
    Err(e) if e.kind() == ErrorKind::NotFound
  ));

  let sample = vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24)];
  assert!(matches!(
    resolve_local_subnets(3, InterfaceLookup::Found(sample.clone())),
    Ok(got) if got == sample
  ));
  assert!(matches!(
    resolve_local_subnets(3, InterfaceLookup::Addressless),
    Ok(got) if got.is_empty()
  ));
  assert!(matches!(
    resolve_local_subnets(3, InterfaceLookup::NoSuchInterface),
    Err(e) if e.kind() == ErrorKind::NotFound
  ));
  assert!(matches!(
    resolve_local_subnets(
      3,
      InterfaceLookup::LookupFailed(io::Error::new(ErrorKind::Interrupted, "EINTR"))
    ),
    Err(e) if e.kind() == ErrorKind::Interrupted
  ));
}

#[test]
fn try_is_loopback_interface_propagates_lookup_states_honestly() {
  assert!(matches!(
    try_is_loopback_interface(0),
    Err(e) if e.kind() == ErrorKind::InvalidInput
  ));
  assert!(matches!(
    try_is_loopback_interface(u32::MAX),
    Err(e) if e.kind() == ErrorKind::NotFound
  ));
  assert!(matches!(
    resolve_is_loopback(3, InterfaceLookup::Found(true)),
    Ok(true)
  ));
  assert!(matches!(
    resolve_is_loopback(3, InterfaceLookup::Found(false)),
    Ok(false)
  ));
  assert!(matches!(
    resolve_is_loopback(3, InterfaceLookup::Addressless),
    Ok(false)
  ));
  assert!(matches!(
    resolve_is_loopback(3, InterfaceLookup::NoSuchInterface),
    Err(e) if e.kind() == ErrorKind::NotFound
  ));
  assert!(matches!(
    resolve_is_loopback(
      3,
      InterfaceLookup::LookupFailed(io::Error::new(ErrorKind::Interrupted, "EINTR"))
    ),
    Err(e) if e.kind() == ErrorKind::Interrupted
  ));
}

#[test]
fn bound_link_from_snapshot_distinguishes_confirmed_empty_from_unenumerated() {
  let Some(iface) = NonZeroU32::new(3) else {
    return;
  };
  let src = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    5353,
    0,
    3,
  ));
  let dst = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));

  let confirmed_empty = bound_link_from_snapshot(3, false, &[], FamilyEnumeration::both(true));
  assert_eq!(confirmed_empty.local_addrs_state(), LocalAddrs::known(&[]));
  assert_eq!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(dst),
      None,
      confirmed_empty,
      IfaceWitness::Witnessed(iface),
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld)
  );

  let unenumerated = bound_link_from_snapshot(3, false, &[], FamilyEnumeration::both(false));
  assert_eq!(unenumerated.local_addrs_state(), LocalAddrs::unenumerated());
  assert_eq!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(dst),
      None,
      unenumerated,
      IfaceWitness::Witnessed(iface),
    ),
    Verdict::Admit(Admit::UnenumeratedDestination)
  );
}

#[test]
fn resolve_family_subnets_preserves_each_family_independently() {
  let Some(iface) = NonZeroU32::new(3) else {
    return;
  };
  let our_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
  let peer_v4 = peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)));
  let our_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
  let other_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
  let peer_v6 = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3),
    5353,
    0,
    3,
  ));

  // IPv4 succeeded while IPv6 returned Interrupted: IPv4 unicast reply stays admitted.
  let (subnets, status) = resolve_family_subnets(
    3,
    InterfaceLookup::Found((
      Ok(vec![(our_v4, 24)]),
      Err(io::Error::new(ErrorKind::Interrupted, "EINTR")),
    )),
  );
  assert_eq!(subnets, vec![(our_v4, 24)]);
  assert_eq!(status, FamilyEnumeration::new(true, false));
  let link = bound_link_from_snapshot(3, false, &subnets, status);
  assert_eq!(
    admits_ingress(
      peer_v4,
      DestinationWitness::Witnessed(our_v4),
      None,
      link,
      IfaceWitness::Witnessed(iface),
    ),
    Verdict::Admit(Admit::HeldDestination)
  );

  // IPv4 returned Interrupted while IPv6 succeeded: unheld IPv6 stays refused.
  let (subnets, status) = resolve_family_subnets(
    3,
    InterfaceLookup::Found((
      Err(io::Error::new(ErrorKind::Interrupted, "EINTR")),
      Ok(vec![(our_v6, 64)]),
    )),
  );
  assert_eq!(subnets, vec![(our_v6, 64)]);
  assert_eq!(status, FamilyEnumeration::new(false, true));
  let link = bound_link_from_snapshot(3, false, &subnets, status);
  assert_eq!(
    admits_ingress(
      peer_v6,
      DestinationWitness::Witnessed(other_v6),
      None,
      link,
      IfaceWitness::Witnessed(iface),
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld)
  );
  assert_eq!(
    admits_ingress(
      peer_v6,
      DestinationWitness::Witnessed(our_v6),
      None,
      link,
      IfaceWitness::Witnessed(iface),
    ),
    Verdict::Admit(Admit::HeldDestination)
  );

  // Addressless, NoSuchInterface, LookupFailed, and both-family errors.
  let (subnets, status) = resolve_family_subnets(3, InterfaceLookup::Addressless);
  assert!(subnets.is_empty());
  assert_eq!(status, FamilyEnumeration::both(true));

  let (subnets, status) = resolve_family_subnets(3, InterfaceLookup::NoSuchInterface);
  assert!(subnets.is_empty());
  assert_eq!(status, FamilyEnumeration::both(false));

  let (subnets, status) = resolve_family_subnets(0, InterfaceLookup::NoSuchInterface);
  assert!(subnets.is_empty());
  assert_eq!(status, FamilyEnumeration::both(false));

  let (subnets, status) = resolve_family_subnets(
    0,
    InterfaceLookup::LookupFailed(io::Error::new(ErrorKind::Interrupted, "EINTR")),
  );
  assert!(subnets.is_empty());
  assert_eq!(status, FamilyEnumeration::both(false));

  let (subnets, status) = resolve_family_subnets(
    3,
    InterfaceLookup::Found((
      Err(io::Error::new(ErrorKind::Interrupted, "v4")),
      Err(io::Error::new(ErrorKind::Interrupted, "v6")),
    )),
  );
  assert!(subnets.is_empty());
  assert_eq!(status, FamilyEnumeration::both(false));
  assert!(!status.v4());
  assert!(!status.v6());

  assert!(collect_local_subnets(u32::MAX).is_empty());
  assert_eq!(
    super::collect_local_subnets_checked(0),
    (Vec::new(), FamilyEnumeration::both(false))
  );
}

#[cfg(feature = "test-support")]
#[test]
fn refresh_subnet_snapshot_distinguishes_empty_success_from_eintr_error() {
  use std::time::{Duration, Instant};

  let now = Instant::now();
  let mut subnets = vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 24)];
  let mut known = FamilyEnumeration::both(true);
  let mut refreshed_at = now;

  // Fresh snapshot does not re-enumerate before SUBNET_REFRESH_INTERVAL.
  assert!(!super::refresh_subnet_snapshot_if_stale_at(
    3,
    &mut subnets,
    &mut known,
    &mut refreshed_at,
    now,
  ));

  // Forced confirmed-empty enumeration keeps both families enumerated.
  super::force_enumeration_for_test(Some((3, Vec::new())));
  let Some(later) = now.checked_add(Duration::from_secs(2)) else {
    super::force_enumeration_for_test(None);
    return;
  };
  assert!(super::refresh_subnet_snapshot_if_stale_at(
    3,
    &mut subnets,
    &mut known,
    &mut refreshed_at,
    later,
  ));
  assert!(subnets.is_empty());
  assert_eq!(known, FamilyEnumeration::both(true));
  assert_eq!(super::last_enumerated_interface_for_test(), Some(3));
  // Different interface index returns empty via both checked and fallible APIs.
  assert_eq!(
    super::collect_local_subnets_checked(4),
    (Vec::new(), FamilyEnumeration::both(true))
  );
  assert!(matches!(try_collect_local_subnets(4), Ok(v) if v.is_empty()));

  // Forced mixed-family failure preserves IPv4 while marking IPv6 unenumerated.
  let v4_entry = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24);
  let v6_entry = (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 64);
  super::force_family_enumeration_for_test(Some((
    3,
    Ok(vec![v4_entry]),
    Err(ErrorKind::Interrupted),
  )));
  assert!(matches!(
    try_collect_local_subnets(3),
    Err(e) if e.kind() == ErrorKind::Interrupted
  ));
  let Some(mixed_t) = later.checked_add(Duration::from_secs(2)) else {
    super::force_enumeration_for_test(None);
    return;
  };
  assert!(super::refresh_subnet_snapshot_if_stale_at(
    3,
    &mut subnets,
    &mut known,
    &mut refreshed_at,
    mixed_t,
  ));
  assert_eq!(subnets, vec![v4_entry]);
  assert_eq!(known, FamilyEnumeration::new(true, false));

  // Forced mixed-family both-ok exercises try_collect_local_subnets merging.
  super::force_family_enumeration_for_test(Some((3, Ok(vec![v4_entry]), Ok(vec![v6_entry]))));
  assert!(matches!(
    try_collect_local_subnets(3),
    Ok(v) if v == vec![v4_entry, v6_entry]
  ));
  // Forced IPv4 error propagates through try_collect_local_subnets too.
  super::force_family_enumeration_for_test(Some((
    3,
    Err(ErrorKind::PermissionDenied),
    Ok(vec![v6_entry]),
  )));
  assert!(matches!(
    try_collect_local_subnets(3),
    Err(e) if e.kind() == ErrorKind::PermissionDenied
  ));

  // Forced whole-interface EINTR flips both families unenumerated.
  super::force_enumeration_error_for_test(Some((3, ErrorKind::Interrupted)));
  assert!(matches!(
    try_collect_local_subnets(3),
    Err(e) if e.kind() == ErrorKind::Interrupted
  ));
  let Some(even_later) = mixed_t.checked_add(Duration::from_secs(2)) else {
    super::force_enumeration_for_test(None);
    return;
  };
  assert!(super::refresh_subnet_snapshot_if_stale_at(
    3,
    &mut subnets,
    &mut known,
    &mut refreshed_at,
    even_later,
  ));
  assert!(subnets.is_empty());
  assert_eq!(known, FamilyEnumeration::both(false));

  super::force_enumeration_for_test(None);
}

#[test]
fn admits_ingress_witness_and_delivery_contract_is_falsifiable() {
  use crate::constants::MDNS_IPV4_GROUP;

  let Some(bound) = NonZeroU32::new(3) else {
    return;
  };
  let Some(other) = NonZeroU32::new(4) else {
    return;
  };
  let our_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
  let on_link_src = peer(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));
  let off_link_src = peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
  let foreign_group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252));
  let subnets = [(our_ip, 24u8)];
  let link = bound_link_from_snapshot(3, false, &subnets, FamilyEnumeration::both(true));
  let on_bound_if = IfaceWitness::Witnessed(bound);

  // 1. Witnessed destination: mDNS group admitted regardless of source; held
  // unicast checks source prefix; foreign group refused; foreign link refused.
  assert_eq!(
    admits_ingress(
      off_link_src,
      DestinationWitness::Witnessed(IpAddr::V4(MDNS_IPV4_GROUP)),
      None,
      link,
      on_bound_if,
    ),
    Verdict::Admit(Admit::MdnsGroup)
  );
  assert_eq!(
    admits_ingress(
      on_link_src,
      DestinationWitness::Witnessed(our_ip),
      None,
      link,
      on_bound_if,
    ),
    Verdict::Admit(Admit::HeldDestination)
  );
  assert_eq!(
    admits_ingress(
      on_link_src,
      DestinationWitness::Witnessed(foreign_group),
      None,
      link,
      on_bound_if,
    ),
    Verdict::Refuse(Refuse::ForeignGroup)
  );
  assert_eq!(
    admits_ingress(
      on_link_src,
      DestinationWitness::Witnessed(IpAddr::V4(MDNS_IPV4_GROUP)),
      None,
      link,
      IfaceWitness::Witnessed(other),
    ),
    Verdict::Refuse(Refuse::ForeignLink)
  );

  // 2. Lost destination or interface witness fails closed.
  assert_eq!(
    admits_ingress(
      on_link_src,
      DestinationWitness::Lost,
      None,
      link,
      on_bound_if,
    ),
    Verdict::Refuse(Refuse::DestinationWitnessLost)
  );
  assert_eq!(
    admits_ingress(
      on_link_src,
      DestinationWitness::Witnessed(IpAddr::V4(MDNS_IPV4_GROUP)),
      None,
      link,
      IfaceWitness::Lost,
    ),
    Verdict::Refuse(Refuse::LinkWitnessLost)
  );

  // 3 & 4. Declined and Blind destination witnesses follow the exact
  // LinkDelivery table (Broadcast -> refuse, Multicast -> BlindMulticastDelivery,
  // Unicast/None -> source prefix arm).
  for dst_witness in [DestinationWitness::Declined, DestinationWitness::Blind] {
    assert_eq!(
      admits_ingress(
        on_link_src,
        dst_witness,
        Some(super::LinkDelivery::Broadcast),
        link,
        on_bound_if,
      ),
      Verdict::Refuse(Refuse::BroadcastDelivery)
    );
    assert_eq!(
      admits_ingress(
        off_link_src,
        dst_witness,
        Some(super::LinkDelivery::Multicast),
        link,
        on_bound_if,
      ),
      Verdict::Admit(Admit::BlindMulticastDelivery)
    );
    for delivery in [Some(super::LinkDelivery::Unicast), None] {
      assert_eq!(
        admits_ingress(on_link_src, dst_witness, delivery, link, on_bound_if),
        Verdict::Admit(Admit::BlindSourceOnLink)
      );
      assert_eq!(
        admits_ingress(off_link_src, dst_witness, delivery, link, on_bound_if),
        Verdict::Refuse(Refuse::SourceOffLink)
      );
    }
  }

  // Declined and Blind interface witnesses withhold arm one's unconditional
  // group exemption for an off-link source when no multicast delivery bit exists.
  for iface_witness in [IfaceWitness::Declined, IfaceWitness::Blind] {
    assert_eq!(
      admits_ingress(
        off_link_src,
        DestinationWitness::Witnessed(IpAddr::V4(MDNS_IPV4_GROUP)),
        None,
        link,
        iface_witness,
      ),
      Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink)
    );
  }
}
