use core::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
  num::NonZeroU32,
};

use super::{
  Admit, BoundLink, DestinationWitness, IfaceWitness, LinkDelivery, LinkProvenance, LocalAddrs,
  Refuse, Verdict, addr_in_subnet, admits_ingress, arrived_on_bound_interface, is_mdns_group,
  src_on_local_link,
};

/// `n` as a WITNESSED interface index.
///
/// Spelled with a `match` rather than `unwrap`: this crate denies
/// `clippy::unwrap_used` everywhere, tests included. A zero would be a fixture
/// bug, and [`IfaceWitness::Lost`] is the value that cannot silently widen the
/// gate if one ever appeared.
fn witnessed(n: u32) -> IfaceWitness {
  match NonZeroU32::new(n) {
    Some(idx) => IfaceWitness::Witnessed(idx),
    None => IfaceWitness::Lost,
  }
}

/// The pre-witness `(pkt_iface, iface_reported)` pair, as the witness a receive
/// path of that shape mints — `(n, _) => Witnessed(n)`, `(0, true) => Lost`,
/// `(0, false) => Blind`.
///
/// It exists so the cases written before the witnesses existed keep asserting
/// EXACTLY what they asserted: `(0, true)` was the pair that refused, and `Lost`
/// is the witness that refuses. Nothing here maps onto
/// [`IfaceWitness::Declined`], which is a state the old pair could not express —
/// the enumeration covers that one from its own literals.
fn ifw(pkt_iface: u32, iface_reported: bool) -> IfaceWitness {
  match (NonZeroU32::new(pkt_iface), iface_reported) {
    (Some(idx), _) => IfaceWitness::Witnessed(idx),
    (None, true) => IfaceWitness::Lost,
    (None, false) => IfaceWitness::Blind,
  }
}

/// The pre-witness `Option<IpAddr>` destination, as the witness a receive path
/// mints for it: a recovered address is `Witnessed`, and `None` is the path that
/// recovers none by construction.
///
/// As with [`ifw`], `None` maps to the state the old value BEHAVED as — a
/// structurally blind square — so no case written under it changes meaning.
fn dstw(destination: Option<IpAddr>) -> DestinationWitness {
  match destination {
    Some(dst) => DestinationWitness::Witnessed(dst),
    None => DestinationWitness::Blind,
  }
}

/// The interface this fixture's endpoint is pinned to.
const BOUND: u32 = 5;
/// Some other NIC on the same host.
const OTHER: u32 = 9;
/// A routable source inside [`SUBNETS`], so nothing below turns on the §11
/// fallback's own subnet rule.
const ON_SUBNET_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7));

/// The addresses the bound interface HOLDS, one per family.
///
/// `collect_local_subnets` stores `getifs`' `n.addr()` — the assigned address —
/// next to `n.prefix_len()`, so an entry is an ADDRESS and a mask, never a
/// masked network. Both of §11's arms read this one fixture: the source arm as
/// address+mask, and the destination test as the address alone.
const OUR_V4_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
const OUR_V6_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2));
/// The bound interface's configuration: the two addresses above and their masks.
static SUBNETS: [(IpAddr, u8); 2] = [(OUR_V4_ADDR, 24u8), (OUR_V6_ADDR, 64u8)];

/// The addresses an interface holding only link-local ones reports — `fe80::/64`
/// for IPv6, `169.254/16` for IPv4 APIPA. §11's second arm is the only thing
/// that admits a link-local source, so a fixture that means "this link-local
/// peer is on our link" has to say so the way a real interface does.
const OUR_V6_LL_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
const OUR_V4_LL_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 0, 2));
static LL_PREFIXES: [(IpAddr, u8); 2] = [(OUR_V6_LL_ADDR, 64u8), (OUR_V4_LL_ADDR, 16u8)];

/// An interface with IPv4 APIPA and nothing else — the infrastructure-less link
/// where mDNS matters most, and where §11's second arm is the whole rule.
static APIPA: [(IpAddr, u8); 1] = [(OUR_V4_LL_ADDR, 16u8)];

/// An interface holding a global IPv6 address and nothing else.
const V6_PREFIX_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xbeef, 0, 0, 0, 0, 2));
static V6_PREFIX: [(IpAddr, u8); 1] = [(V6_PREFIX_ADDR, 64u8)];

/// A **unicast** destination, per family: the arm of §11 that does consult the
/// source prefix. Every pre-existing case below passes one of these, because a
/// unicast destination is the condition they were all implicitly written under.
///
/// It is one of [`SUBNETS`]' own addresses, because that is what §11 means by a
/// response *"received via unicast"* — addressed to this host. A destination
/// this interface does NOT hold reaches no §11 arm at all, so passing one here
/// would refuse at the destination test and leave the source arm unprobed. The
/// [`LL_PREFIXES`] link holds different addresses and so has its own pair.
const UNICAST_V4_DST: IpAddr = OUR_V4_ADDR;
const UNICAST_V6_DST: IpAddr = OUR_V6_ADDR;
const LL_UNICAST_V4_DST: IpAddr = OUR_V4_LL_ADDR;
const LL_UNICAST_V6_DST: IpAddr = OUR_V6_LL_ADDR;

/// Multicast groups that are NOT ours: LLMNR's, in each family. §11 has no arm
/// for them, and they are the nearest neighbours in the same link-local blocks —
/// so if anything is going to fall through to the unicast arm by accident, it is
/// these.
const FOREIGN_V4_GROUP: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252));
const FOREIGN_V6_GROUP: IpAddr = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3));

/// The IPv4 broadcast destinations, which are neither multicast nor an address
/// this interface holds and so have no §11 arm either.
///
/// All three are LITERALS, and [`NON_DEFAULT_BROADCAST`] is why that matters.
/// `192.168.1.255` is the all-ones host address of [`SUBNETS`]' `/24` — the one
/// a computation finds. `192.168.1.200` is the one an operator can configure
/// instead (`ip addr add 192.168.1.5/24 broadcast 192.168.1.200` is legal), and
/// no arithmetic over `addr/prefix` finds it. Neither is an address the
/// interface holds, which is the only fact any assertion below uses: nothing
/// here knows what a broadcast IS.
const LIMITED_BROADCAST: IpAddr = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255));
const DIRECTED_BROADCAST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255));
const NON_DEFAULT_BROADCAST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200));

/// An interface configured the way RFC 6762 §11's destination test must survive:
/// a `/24` whose broadcast address is NOT its all-ones host address. The address
/// it holds is `192.168.1.5`; [`NON_DEFAULT_BROADCAST`] is the broadcast an
/// operator gave it, and [`DIRECTED_BROADCAST`] is the one arithmetic would have
/// derived. Every host on the link receives both.
const NON_DEFAULT_BROADCAST_HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
static NON_DEFAULT_BROADCAST_LINK: [(IpAddr, u8); 1] = [(NON_DEFAULT_BROADCAST_HOST, 24u8)];

/// A host address on our own subnet that is NOT ours, and its IPv6 twin. A
/// datagram addressed to a neighbour is not one §11 calls *"received via
/// unicast"* — not by us — and it looks exactly like a legitimate destination to
/// any test that only asks "is this a unicast address".
const NEIGHBOUR_V4_DST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9));
const NEIGHBOUR_V6_DST: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 9));

/// A martian: reserved by RFC 1112 §4 and deliverable to nothing. It is neither
/// multicast nor broadcast nor unspecified, so every partition this file has
/// carried before this one sent it to the source-prefix arm.
const MARTIAN_V4_DST: IpAddr = IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1));

/// A loopback-bound endpoint's own configuration, and three addresses RFC 1122
/// §3.2.1.3 makes this host's own that `getifs` does not report.
///
/// The interface is configured with `127.0.0.1` and `::1`, which is what an
/// enumeration returns. `127.0.0.2` and `127.255.255.255` are equally inside the
/// `127.0.0.0/8` block that section assigns to internal host loopback, so a
/// locally looped datagram may legitimately carry either as its destination —
/// and neither is a broadcast, a martian or a neighbour's address.
///
/// [`LOOPBACK_BLOCK`] is the literal list of enumerated destinations inside the
/// block. The invariants read THAT and never `IpAddr::is_loopback`, so the
/// oracle states which addresses the rule must cover rather than asking
/// production the same question production answers.
const LOOPBACK_V4_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOOPBACK_V6_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const LOOPBACK_ALT_V4_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const LOOPBACK_BROADCAST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255));
static LOOPBACK_LINK: [(IpAddr, u8); 2] = [(LOOPBACK_V4_ADDR, 8u8), (LOOPBACK_V6_ADDR, 128u8)];
const LOOPBACK_BLOCK: [IpAddr; 4] = [
  LOOPBACK_V4_ADDR,
  LOOPBACK_V6_ADDR,
  LOOPBACK_ALT_V4_ADDR,
  LOOPBACK_BROADCAST,
];

/// The unspecified address, per family: never a destination a datagram was
/// delivered to, and so no §11 arm for it either.
///
/// It is NOT what a target with no PKTINFO parser degrades to — that is
/// `destination == None`, kept distinct precisely because the two lead to
/// opposite §11 decisions (see `hick-udp`'s `RecvMeta::destination_witness`). So
/// refusing it
/// takes nothing off the air; it closes a value only a corrupt cmsg or a
/// hand-rolled receive path can produce.
const UNSPECIFIED_V4_DST: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const UNSPECIFIED_V6_DST: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// The two mDNS groups, the destinations §11 says establish local-link origin
/// on their own.
const V4_GROUP: IpAddr = IpAddr::V4(super::MDNS_IPV4_GROUP);
const V6_GROUP: IpAddr = IpAddr::V6(super::MDNS_IPV6_GROUP);

/// The IPv4 mDNS group wearing an IPv4-MAPPED IPv6 address: `::ffff:224.0.0.251`.
///
/// It is neither of the two groups above — `V6_GROUP` is `ff02::fb` — and
/// `Ipv6Addr::is_multicast` answers **false** for it, because `::ffff:0:0/96` is
/// not `ff00::/8`. So a partition that sorted IPv6 destinations into "group" and
/// "everything else" would put an mDNS group into "everything else" without ever
/// naming it, which is the exact shape four review rounds kept finding.
///
/// It is unreachable on this workspace's sockets: `IPV6_V6ONLY` is set at bind
/// on Unix (`platform/unix.rs`) and on Windows (`platform/windows.rs`), so no
/// v4-mapped datagram is delivered to them. That is a reason to CLASSIFY it —
/// the rule must not depend on a sockopt three files away for its partition to
/// be exhaustive — and not a reason to leave it in a terminal bucket.
const V4_MAPPED_GROUP_DST: IpAddr =
  IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xe000, 0x00fb));

/// Routable sources on prefixes the bound interface does NOT have configured:
/// the overlaid-subnet host §11 names, which the source-prefix arm cannot admit
/// and must not be asked to.
const OFF_SUBNET_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 4, 4, 4));
const OFF_SUBNET_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xbeef, 0, 0, 0, 0, 1));

/// [`ON_SUBNET_IP`] as the peer the receive path actually hands the boundary.
fn on_subnet() -> SocketAddr {
  peer(ON_SUBNET_IP)
}

/// `ip` as a port-5353 peer. IPv6 peers built this way carry scope id `0`, the
/// "no zone" a global source has.
fn peer(ip: IpAddr) -> SocketAddr {
  SocketAddr::new(ip, 5353)
}

/// An IPv6 peer inside its zone: the address plus the scope id the kernel
/// attaches to a link-local source, which is the second witness of the link a
/// datagram came from.
fn scoped(ip: Ipv6Addr, scope: u32) -> SocketAddr {
  SocketAddr::V6(SocketAddrV6::new(ip, 5353, 0, scope))
}

/// A link-local IPv6 source, the family of address a scope id is really about.
const LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// Inside `fe80::/10` and OUTSIDE `fe80::/64`: the address the seeded link-local
/// prefix must NOT admit, and the whole of the difference between the two
/// candidate seed lengths.
///
/// RFC 4291 §2.4's table names the link-local unicast type `FE80::/10`, but
/// §2.5.6 gives the address a format — ten prefix bits, then **54 zero bits**,
/// then a 64-bit interface identifier — so a conforming link-local address has
/// its first 64 bits fixed and lives in `fe80::/64`. RFC 4862 §5.3 forms them
/// the same way. Nothing can autoconfigure or assign this address, so admitting
/// it would be 54 bits of on-link claim the subnet model never makes.
const MALFORMED_LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0x1234, 0, 0, 0, 0, 0, 1);

/// An interface an operator configured `fe80:1234::2/64` on by hand, and the
/// address it holds. The only way [`MALFORMED_LINK_LOCAL`] is on-link anywhere:
/// through the COLLECTED list, which still governs every prefix the seed does
/// not name.
const MALFORMED_LL_HOST: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0x1234, 0, 0, 0, 0, 0, 2));
static MALFORMED_LL_LINK: [(IpAddr, u8); 1] = [(MALFORMED_LL_HOST, 64u8)];

/// A NIC-bound endpoint on `bound` carrying `subnets`: the shape every case
/// below was written under, and never the loopback interface.
fn nic(bound: u32, subnets: &[(IpAddr, u8)]) -> BoundLink<'_> {
  BoundLink::new(bound, false, subnets)
}

/// An endpoint pinned to the loopback interface, the only configuration that
/// opens the §11 loopback exception.
fn lo(bound: u32, subnets: &[(IpAddr, u8)]) -> BoundLink<'_> {
  BoundLink::new(bound, true, subnets)
}

/// [`admits_ingress`] for a NIC-bound endpoint whose receive path DOES report an
/// interface — the capability every supported target has for IPv6 and every
/// non-BSD one has for IPv4, and the condition each case below is written under.
///
/// The two axes this pins are exercised on their own, against
/// [`admits_ingress`] directly: see
/// `admits_ingress_uses_the_capability_its_caller_states`,
/// `a_conforming_hop_limit_does_not_decide_an_unwitnessed_link` and
/// `a_loopback_source_is_admitted_only_by_a_loopback_bound_endpoint`.
fn admits(
  src: SocketAddr,
  destination: Option<IpAddr>,
  delivery: Option<LinkDelivery>,
  subnets: &[(IpAddr, u8)],
  bound: u32,
  pkt_iface: u32,
) -> bool {
  admits_ingress(
    src,
    dstw(destination),
    delivery,
    nic(bound, subnets),
    ifw(pkt_iface, true),
  )
  .is_admit()
}

/// [`arrived_on_bound_interface`] for a NIC-bound endpoint.
fn arrived(src: SocketAddr, bound: u32, pkt_iface: u32, iface_reported: bool) -> bool {
  arrived_on_bound_interface(src, nic(bound, &[]), ifw(pkt_iface, iface_reported)).is_ok()
}

/// [`src_on_local_link`] as [`admits_ingress`] reaches it: with the
/// [`LinkProvenance`] stage 1 actually produced for these inputs, never a value
/// a case chose for itself.
///
/// The seed gate reads that value, so a fixture that supplied its own would be
/// asserting about a state the boundary may never put the function in. A stage-1
/// REFUSAL produces no provenance at all — production never reaches this stage
/// then — so the arm is evaluated at its NARROWEST,
/// [`LinkProvenance::Unproven`], which is the value that cannot make the seed
/// answer. Every case below is about the arm in isolation; the boundary's own
/// verdict for those inputs is asserted through [`admits_ingress`] beside them.
///
/// The gate itself is pinned separately, against explicit literals, in
/// `the_link_local_seed_needs_the_link_to_have_been_established` — so nothing
/// here has to derive what it is testing.
fn arm_two(src: SocketAddr, link: BoundLink<'_>, iface: IfaceWitness) -> bool {
  let provenance = arrived_on_bound_interface(src, link, iface).unwrap_or(LinkProvenance::Unproven);
  src_on_local_link(src, link, iface, provenance)
}

/// [`arm_two`] for a NIC-bound endpoint.
fn on_local_link(
  src: SocketAddr,
  subnets: &[(IpAddr, u8)],
  bound: u32,
  pkt_iface: u32,
  iface_reported: bool,
) -> bool {
  arm_two(src, nic(bound, subnets), ifw(pkt_iface, iface_reported))
}

#[test]
fn addr_in_subnet_v4_boundaries() {
  let net = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0));
  assert!(addr_in_subnet(
    net,
    24,
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
  ));
  assert!(addr_in_subnet(
    net,
    24,
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255))
  ));
  assert!(!addr_in_subnet(
    net,
    24,
    IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))
  ));
}

#[test]
fn prefix_zero_matches_everything_and_full_prefix_matches_exactly() {
  let net = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
  assert!(addr_in_subnet(
    net,
    0,
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
  ));
  assert!(addr_in_subnet(
    net,
    32,
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))
  ));
  assert!(!addr_in_subnet(
    net,
    32,
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
  ));
}

#[test]
fn mismatched_families_never_match() {
  let net = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0));
  assert!(!addr_in_subnet(net, 24, IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn addr_in_subnet_v6_byte_aligned_prefix() {
  let net = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0));
  // Same upper 64 bits, arbitrary lower 64 bits -> on-link at /64.
  assert!(addr_in_subnet(
    net,
    64,
    IpAddr::V6(Ipv6Addr::new(
      0x2001, 0x0db8, 0, 0, 0x1234, 0x5678, 0x9abc, 0xdef0
    ))
  ));
  // Upper 64 bits differ -> off-link.
  assert!(!addr_in_subnet(
    net,
    64,
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 0))
  ));
}

#[test]
fn addr_in_subnet_v6_partial_byte_prefix() {
  // /60 lands mid-byte (full = 7, rem = 4): the first 7 bytes must match
  // exactly, and only the top nibble of the 8th byte is significant.
  let net = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0x00a0, 0, 0, 0, 0));
  // Top nibble of the 8th byte matches (0xa_); the bottom nibble is free.
  assert!(addr_in_subnet(
    net,
    60,
    IpAddr::V6(Ipv6Addr::new(
      0x2001, 0x0db8, 0, 0x00af, 0x1234, 0x5678, 0x9abc, 0xdef0
    ))
  ));
  // Top nibble of the 8th byte differs (0x5_ vs 0xa_) -> off-link.
  assert!(!addr_in_subnet(
    net,
    60,
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0x0050, 0, 0, 0, 0))
  ));
}

#[test]
fn addr_in_subnet_v4_partial_byte_prefix_rem4() {
  // /20 lands mid-byte (full = 2, rem = 4): the first 2 bytes must match
  // exactly, and only the top nibble of the 3rd byte (0x50 -> 0x5_) is
  // significant.
  let net = IpAddr::V4(Ipv4Addr::new(10, 1, 0x50, 0));
  assert!(addr_in_subnet(
    net,
    20,
    IpAddr::V4(Ipv4Addr::new(10, 1, 0x5f, 222))
  ));
  assert!(!addr_in_subnet(
    net,
    20,
    IpAddr::V4(Ipv4Addr::new(10, 1, 0x60, 0))
  ));
}

#[test]
fn addr_in_subnet_v4_partial_byte_prefix_rem7() {
  // /31 lands mid-byte (full = 3, rem = 7): a classic point-to-point pair
  // where only the least-significant bit of the last byte is free.
  let net = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 4));
  assert!(addr_in_subnet(
    net,
    31,
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))
  ));
  assert!(!addr_in_subnet(
    net,
    31,
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 6))
  ));
}

#[test]
fn prefix_beyond_address_width_is_rejected_not_clamped() {
  // A prefix wider than the address (33 on IPv4) is rejected outright rather
  // than clamped to 32 the way hick-reactor's `.min(32)`/`.min(128)` does.
  // This is a deliberate fail-closed choice for a trust boundary: an
  // out-of-range prefix here can only come from a corrupt or hostile
  // `local_subnets` entry, never from a well-formed OS-reported interface
  // prefix, so refusing to match anything is safer than silently widening
  // the match via clamping. `addr == net` here on purpose: even an
  // identical address is rejected, which shows the rejection is driven by
  // the prefix, not by an address mismatch.
  let net = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
  assert!(!addr_in_subnet(net, 33, net));
}

#[test]
fn link_local_v6_requires_matching_interface() {
  let src = peer(IpAddr::V6(LINK_LOCAL));
  // Inside a prefix the interface treats as on-link: §11's second arm admits it.
  // It reads the same whether the interface reported `fe80::<iid>/64` itself or
  // reported nothing of the sort, because `fe80::/64` is on the on-link list
  // unconditionally — RFC 5942 §3, RFC 4861's Prefix List.
  assert!(on_local_link(src, &LL_PREFIXES, BOUND, BOUND, true));
  assert!(on_local_link(src, &SUBNETS, BOUND, BOUND, true));
  assert!(on_local_link(src, &[], BOUND, BOUND, true));
  // The seed is a PREFIX and not a family: an address inside `fe80::/10` but
  // outside `fe80::/64` matches nothing, on any of the same links.
  let malformed = peer(IpAddr::V6(MALFORMED_LINK_LOCAL));
  assert!(!on_local_link(malformed, &LL_PREFIXES, BOUND, BOUND, true));
  assert!(!on_local_link(malformed, &SUBNETS, BOUND, BOUND, true));
  assert!(!on_local_link(malformed, &[], BOUND, BOUND, true));
  // A foreign witness is stage 1's refusal, not this arm's — §11's second arm
  // asks only about the prefix, and the seed did not give the source arm a link
  // opinion. Asserted where the question is decided, and with a destination this
  // interface HOLDS, so nothing but stage 1 can refuse.
  for subnets in [&LL_PREFIXES[..], &SUBNETS[..], &[][..]] {
    assert!(
      !admits_ingress(
        src,
        DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
        None,
        nic(BOUND, subnets),
        witnessed(OTHER)
      )
      .is_admit(),
      "the link gate decides link membership, seeded prefix or not"
    );
  }
  // No witness at all -> REFUSED, whatever the platform can report, and the
  // seed does not change that. A link-local address names some link and never
  // ours: `fe80::/64` is on EVERY interface, so matching it proves the sender is
  // on a link and not that it is on this one. Absent provenance is absent
  // membership, and the seed is gated on provenance precisely so that stays
  // true — see `the_link_local_seed_needs_the_link_to_have_been_established`.
  assert!(!on_local_link(src, &[], BOUND, 0, false));
  assert!(!on_local_link(src, &[], BOUND, 0, true));
}

#[test]
fn an_unwitnessed_ipv4_link_local_source_is_refused() {
  // The bypass this closes: with no interface to give, `169.254/16` from a
  // neighbouring NIC used to reach the cache and §8.2 conflict handling on the
  // strength of its own address — no shared prefix, no spoofing, hop limit 255
  // or none at all. That is any driver reading its datagrams with `recvfrom`
  // (`hick-compio` on Windows), and any datagram whose interface cmsg the kernel
  // declined. IPv4 on the four BSDs used to be a permanent member of that set
  // and no longer is: both receive paths witness the interface there now, so it
  // reaches this state only per-datagram.
  let v4_ll = peer(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)));
  for reported in [true, false] {
    assert!(!on_local_link(v4_ll, &[], BOUND, 0, reported));
    assert!(
      !admits_ingress(
        v4_ll,
        DestinationWitness::Blind,
        None,
        nic(BOUND, &SUBNETS),
        ifw(0, reported)
      )
      .is_admit(),
      "an unwitnessed link-local source outside every configured prefix has \
       nothing left to be admitted on"
    );
  }
  // An index that names our own interface is the witness it was missing, so the
  // arm is intact rather than merely unreachable.
  assert!(on_local_link(v4_ll, &LL_PREFIXES, BOUND, BOUND, true));
  // IPv6 is where the two families diverge, and this is the only place they do.
  // `fe80::/64` is one of the "on-link IPv6 prefixes" §11 points at on EVERY
  // interface — RFC 5942 §3, RFC 4861's Prefix List — so the same arm admits a
  // link-local peer there whether or not the interface reported a link-local
  // address of its own. IPv4 has no such default, which is why every assertion
  // above still refuses.
  assert!(on_local_link(
    scoped(LINK_LOCAL, BOUND),
    &LL_PREFIXES,
    BOUND,
    0,
    false
  ));
  assert!(on_local_link(
    scoped(LINK_LOCAL, BOUND),
    &[],
    BOUND,
    0,
    false
  ));
  // A contradicting scope refuses at stage 1, prefix or not.
  assert!(
    !admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Blind,
      None,
      nic(BOUND, &LL_PREFIXES),
      IfaceWitness::Blind
    )
    .is_admit()
  );
}

#[test]
fn a_link_local_source_must_also_match_on_its_scope_id() {
  // The scope id is a witness, and a witness is stage 1's business: it settles
  // which LINK a datagram arrived on. It is deliberately NOT asserted through
  // §11's second arm, which asks only whether the source sits in a prefix this
  // interface carries — a witnessed link-local source used to return true there
  // on the witness alone, which was a third arm the RFC does not have.
  let foreign_zone = scoped(LINK_LOCAL, OTHER);
  for reported in [true, false] {
    for pkt_iface in [0, BOUND] {
      assert!(
        !admits_ingress(
          foreign_zone,
          DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
          None,
          nic(BOUND, &LL_PREFIXES),
          ifw(pkt_iface, reported)
        )
        .is_admit()
      );
    }
  }
  // Our own zone passes stage 1 whether or not an index backs it up, and the
  // prefix then admits.
  for pkt_iface in [0, BOUND] {
    assert!(
      admits_ingress(
        scoped(LINK_LOCAL, BOUND),
        DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
        None,
        nic(BOUND, &LL_PREFIXES),
        witnessed(pkt_iface)
      )
      .is_admit()
    );
  }
  // ... and with no link-local prefix ENUMERATED it is admitted anyway, because
  // `fe80::/64` is on the interface's on-link list by the subnet model rather
  // than by the enumeration. The destination is one this interface DOES hold, so
  // the destination test is not what decides it either way.
  assert!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // The witness is still not an admission ground of its own, which is what this
  // case is named for: swap the source for one the seed does not cover — same
  // scope, same index, same held destination — and it is refused. So the scope
  // id proves WHICH link and never on-link membership, seed or no seed.
  assert!(
    !admits_ingress(
      scoped(MALFORMED_LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

#[test]
fn loopback_is_on_link_for_a_loopback_bound_endpoint_and_nobody_else() {
  // Loopback short-circuits BEFORE the interface check — the loopback
  // integration tests depend on this — but only for the endpoint whose link it
  // actually is. A source address is not a link.
  for ip in [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
  ] {
    // Matching witness, loopback-bound: our own traffic.
    assert!(arm_two(peer(ip), lo(BOUND, &[]), witnessed(BOUND)));
    // No witness at all, loopback-bound: the exception, and its whole extent.
    assert!(arm_two(peer(ip), lo(BOUND, &[]), IfaceWitness::Lost));
    // A REPORTED foreign interface outranks the source address, even for the
    // endpoint the exception exists for.
    assert!(!arm_two(peer(ip), lo(BOUND, &[]), witnessed(OTHER)));
    // And a NIC-bound endpoint has no loopback traffic to protect at all.
    assert!(!arm_two(peer(ip), nic(BOUND, &[]), witnessed(BOUND)));
    assert!(!arm_two(peer(ip), nic(BOUND, &[]), IfaceWitness::Blind));
  }
}

#[test]
fn a_global_source_with_no_known_subnets_fails_closed() {
  // §11: no positive on-link evidence for a routable source -> drop.
  assert!(!on_local_link(
    peer(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
    &[],
    BOUND,
    BOUND,
    true
  ));
}

#[test]
fn global_src_matches_only_a_local_subnet() {
  assert!(on_local_link(on_subnet(), &SUBNETS, BOUND, BOUND, true));
  assert!(!on_local_link(
    peer(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 7))),
    &SUBNETS,
    BOUND,
    BOUND,
    true
  ));
}

// ── the ingress interface gate ──────────────────────────────────────────────
//
// Both mDNS sockets are wildcard bound, so on a multi-homed host every NIC's
// port-5353 traffic is delivered to them. A hop limit of 255 proves only that a
// datagram crossed no router; it says nothing about WHICH link it did not cross,
// and this endpoint serves exactly one interface. Two things can name that link
// — the PKTINFO interface index and an IPv6 source's scope id — and every one of
// them that is present has to agree.

#[test]
fn a_conforming_hop_limit_does_not_excuse_a_foreign_interface() {
  // The defect this gate closes: hop limit 255 used to be decisive on its own,
  // and the interface index was consulted only on the fallback branch. A
  // neighbouring network's unicast port-5353 traffic then reached the cache and
  // the RFC 6762 §8.2 conflict handling.
  assert!(!admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    OTHER
  ));
  // And the same datagram on the interface we bound is still admitted.
  assert!(admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn a_conforming_hop_limit_does_not_excuse_a_conflicting_scope() {
  // The reported bypass, in one assertion. A wildcard-bound socket on a
  // multi-homed host is handed the neighbouring link's port-5353 traffic with a
  // perfectly conforming hop limit of 255; the source address's own zone says
  // it came from somewhere else, and the driver used to throw that zone away by
  // passing only `peer().ip()`. Hop limit 255 answered "did this cross a
  // router", nothing answered "whose link is this", and the datagram was
  // admitted.
  let foreign_zone = scoped(LINK_LOCAL, OTHER);
  assert!(!admits(
    foreign_zone,
    Some(UNICAST_V6_DST),
    None,
    &SUBNETS,
    BOUND,
    0
  ));
  assert!(!admits(
    foreign_zone,
    Some(UNICAST_V6_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  // Our own zone, with the interface carrying the matching prefix: admitted, so
  // the rejection above is the scope and not the address family. The prefix is
  // required as well — a witness is not an admission ground of its own.
  assert!(admits(
    scoped(LINK_LOCAL, BOUND),
    Some(LL_UNICAST_V6_DST),
    None,
    &LL_PREFIXES,
    BOUND,
    BOUND
  ));
}

#[test]
fn a_foreign_interface_is_rejected_with_no_hop_metadata_either() {
  // The fallback branch, on a platform that delivers no TTL cmsg. Its own
  // interface check only ever covered a LINK-LOCAL source; a routable source
  // inside the bound interface's subnet passed it on any interface at all.
  assert!(!admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    OTHER
  ));
  assert!(admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  // And the scope witness reaches the fallback branch too.
  assert!(!admits(
    scoped(LINK_LOCAL, OTHER),
    Some(UNICAST_V6_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn a_matching_scope_is_a_witness_in_its_own_right() {
  // The scope id alone is enough to place a datagram on our link, which is what
  // makes IPv6 provable on the targets that report no IPv4 interface index. It
  // holds whether or not an index corroborates it.
  for pkt_iface in [0, BOUND] {
    assert!(arrived(scoped(LINK_LOCAL, BOUND), BOUND, pkt_iface, true));
  }
}

#[test]
fn a_conflicting_scope_rejects_whatever_the_index_says() {
  // Every nonzero witness must match, so a foreign zone is decisive on its own
  // (index 0), against a corroborating foreign index, and — the case a
  // "majority wins" rule would get wrong — against an index that says our own
  // interface. A datagram that contradicts itself has already failed to prove
  // it is ours.
  for pkt_iface in [0, BOUND, OTHER] {
    assert!(!arrived(scoped(LINK_LOCAL, OTHER), BOUND, pkt_iface, true));
    // The platform's capability cannot rescue it either: a present witness is
    // decisive whether or not absent ones would have failed open.
    assert!(!arrived(scoped(LINK_LOCAL, OTHER), BOUND, pkt_iface, false));
  }
}

#[test]
fn an_unreported_interface_is_absent_evidence_and_a_reported_zero_is_a_failed_proof() {
  // With no witness at all, the answer is entirely the platform's capability.
  // On a target that never reports a receive interface — IPv4 on the BSDs —
  // rejecting the zero would take IPv4 mDNS off the air there, so it degrades
  // rather than take mDNS off the air on a path that cannot answer.
  assert!(arrived(on_subnet(), BOUND, 0, false));
  // On a target that does report one, that same zero is not silence: the kernel
  // was asked and did not place the datagram, and `try_bind_v4`/`try_bind_v6`
  // fail the bind rather than leave PKTINFO quietly disabled. Fail closed.
  assert!(!arrived(on_subnet(), BOUND, 0, true));
  // A scopeless IPv6 peer — a global source, no zone — has exactly the same two
  // outcomes: the scope contributes no witness rather than a zero one.
  let global_v6 = peer(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
  assert!(arrived(global_v6, BOUND, 0, false));
  assert!(!arrived(global_v6, BOUND, 0, true));
}

#[test]
fn admits_ingress_uses_the_capability_its_caller_states() {
  // Capability is a parameter, not a constant read inside the rule, because it
  // belongs to the RECEIVE PATH and not to the platform: a driver reading its
  // datagrams with `recvfrom` recovers no interface on a target whose `recvmsg`
  // would have supplied one, and resolving it here would fail every one of that
  // driver's datagrams closed and leave it silently deaf.
  //
  // Same datagram, same target, both answers — decided entirely by what the
  // caller said its own path can report.
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Lost
    )
    .is_admit(),
    "a path that DOES report an interface handed us a zero: a failed proof"
  );
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind
    )
    .is_admit(),
    "a path with no interface to give is silent, not contradicted — and the \
     source is inside the bound interface's own subnet"
  );
  // Which witness `hick-udp`'s own receive path can mint for a given peer is
  // that crate's question, and it is asserted there — see
  // `reports_rx_interface_answers_for_this_crates_own_receive_path`.
  let global_v6 = peer(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
  assert!(!admits(
    global_v6,
    Some(UNICAST_V6_DST),
    None,
    &SUBNETS,
    BOUND,
    0
  ));
}

#[test]
fn a_bound_interface_of_zero_proves_nothing_and_so_forbids_nothing() {
  // An endpoint that does not know its own link cannot prove anything about a
  // datagram's. Production never reaches this: a driver's bind resolves an index
  // and fails if it names no interface. Kept, and tested, because the
  // alternative is a silent total-deafness mode if that ever changes.
  //
  // It forbids nothing AT STAGE 1. §11's own arms still decide after it — an
  // unbound endpoint is not an open door.
  assert!(arrived_on_bound_interface(on_subnet(), nic(0, &[]), witnessed(OTHER)).is_ok());
  assert!(
    arrived_on_bound_interface(scoped(LINK_LOCAL, OTHER), nic(0, &[]), witnessed(OTHER)).is_ok()
  );
  assert!(admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    0,
    OTHER
  ));
  // Off-prefix unicast is still refused there, by the unicast arm.
  assert!(!admits(
    peer(OFF_SUBNET_V4),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    0,
    OTHER
  ));
  // And a group destination is admitted, as §11 requires.
  assert!(admits(
    peer(OFF_SUBNET_V4),
    Some(V4_GROUP),
    None,
    &[],
    0,
    OTHER
  ));
  // **But it proves nothing to the SEED**, which is the half a zero cannot
  // supply. "Nothing here can be foreign" is what the group arm above needs and
  // an unbound endpoint satisfies it vacuously; "this datagram arrived on OUR
  // link" is what `fe80::/64` needs, and there is no our-link for it to be
  // about. So the same link-local source that a NAMED binding admits on the seed
  // is refused here, and is refused for the same reason it was before the seed
  // existed: no prefix this endpoint reported covers it.
  assert_eq!(
    admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(0, &SUBNETS),
      IfaceWitness::Blind
    ),
    Verdict::Refuse(Refuse::SourceOffLink),
    "a bound interface of zero forbids nothing and proves nothing; the seed \
     needs the second half"
  );
  // The contrast that makes it the BINDING and not the source: name the
  // interface the scope id already names, and the seed answers.
  assert!(
    admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(OTHER, &SUBNETS),
      IfaceWitness::Blind
    )
    .is_admit()
  );
}

#[test]
fn a_loopback_source_is_admitted_only_by_a_loopback_bound_endpoint() {
  // Explicit, not incidental: a loopback-pinned endpoint's own suppression
  // depends on receiving its own multicast back, and every loopback fixture in
  // this workspace — and any caller pinned to that interface — runs on traffic
  // sourced from 127.0.0.1 / ::1. The exception is stated rather than left to
  // fall out of the index comparison, so a platform that places the echo on NO
  // interface still delivers it.
  //
  // Its extent is exactly that: absent provenance. It never overrules a witness
  // — see `a_reported_foreign_interface_outranks_a_loopback_source`.
  for src in [
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
  ] {
    assert!(arrived_on_bound_interface(src, lo(BOUND, &[]), IfaceWitness::Lost).is_ok());
    assert!(arrived_on_bound_interface(src, lo(BOUND, &[]), witnessed(BOUND)).is_ok());
  }
  assert!(
    admits_ingress(
      peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      lo(BOUND, &[]),
      IfaceWitness::Lost
    )
    .is_admit()
  );
  // The exception is the SOURCE's, not the destination's: it still holds on the
  // unicast arm, with no group destination and no hop limit to carry it.
  assert!(
    admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      lo(BOUND, &[]),
      IfaceWitness::Lost
    )
    .is_admit()
  );
}

#[test]
fn a_reported_foreign_interface_outranks_a_loopback_source() {
  // The witnesses are read FIRST and no exception may override them. A source
  // ADDRESS is a claim the sender wrote; a nonzero interface index is evidence
  // the kernel attached. These sockets are wildcard bound, so wherever an
  // operator has stopped treating `127/8` as martian — Linux's `route_localnet`
  // — a physical-interface unicast can carry a loopback source right to
  // port 5353, and a loopback-bound endpoint must still refuse it.
  for src in [
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    scoped(Ipv6Addr::LOCALHOST, OTHER),
  ] {
    assert!(!arrived_on_bound_interface(src, lo(BOUND, &[]), witnessed(OTHER)).is_ok());
    assert!(
      !admits_ingress(
        src,
        DestinationWitness::Witnessed(UNICAST_V6_DST),
        None,
        lo(BOUND, &[]),
        witnessed(OTHER)
      )
      .is_admit()
    );
  }
  // A contradicting SCOPE is a witness too, with no index to back it up.
  assert!(
    !arrived_on_bound_interface(
      scoped(Ipv6Addr::LOCALHOST, OTHER),
      lo(BOUND, &[]),
      IfaceWitness::Lost
    )
    .is_ok()
  );
}

#[test]
fn a_spoofed_loopback_source_is_rejected_on_a_foreign_interface() {
  // The exception must not be granted by the source ADDRESS. "A kernel does not
  // deliver a martian loopback source arriving on a real NIC" is not an
  // invariant: Linux's `route_localnet` exists precisely to stop treating 127/8
  // as martian, and with suitable routing an adjacent sender can put
  // 127.0.0.1:5353 at hop limit 255 onto a NIC this endpoint did not bind. An
  // address-only exemption would hand it the whole boundary, hop-limit branch
  // and all.
  for src in [
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    scoped(Ipv6Addr::LOCALHOST, OTHER),
  ] {
    assert!(!arrived_on_bound_interface(src, nic(BOUND, &SUBNETS), witnessed(OTHER)).is_ok());
    assert!(
      !admits_ingress(
        src,
        DestinationWitness::Witnessed(UNICAST_V4_DST),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(OTHER)
      )
      .is_admit(),
      "a NIC-bound endpoint has no loopback traffic to protect, so a loopback \
       source from another link is just a spoofed source"
    );
  }
  // Nor at stage 1 with NO witness at all. The three cases above all carry a
  // contradicting index, which refuses on the witness before the exception is
  // ever reached — so they cannot tell whether the exception is scoped to a
  // loopback-BOUND endpoint or granted to any loopback source. This one can:
  // the path could have named the link and did not, which is a failed proof,
  // and a NIC-bound endpoint has no loopback traffic the exception exists for.
  assert!(
    !arrived_on_bound_interface(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      nic(BOUND, &SUBNETS),
      IfaceWitness::Lost
    )
    .is_ok(),
    "the loopback exception is the loopback-BOUND endpoint's; a loopback \
     SOURCE must not open it at stage 1"
  );
  // Nor by way of the source arm, where the same short-circuit used to sit: a
  // loopback source now answers to exactly the link evidence every other source
  // does, so a reported zero is a failed proof there too.
  assert!(!arm_two(
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    nic(BOUND, &SUBNETS),
    IfaceWitness::Lost
  ));
  // And it does NOT degrade open on a path with no interface to give: a
  // loopback source is this endpoint's own traffic or it is nothing, and a
  // NIC-bound endpoint has none. Absent provenance is not membership.
  assert!(!arm_two(
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    nic(BOUND, &SUBNETS),
    IfaceWitness::Blind
  ));
}

// ── §11's two arms, selected by DESTINATION ─────────────────────────────────
//
// §11 gives the local-link test two forms and the IP header's destination picks
// between them: a datagram addressed to 224.0.0.251 or FF02::FB is "necessarily
// deemed to have originated on the local link, regardless of source IP address",
// and only a UNICAST destination puts the source address to the subnet check.
// This crate had the unicast form alone and applied it to both.

#[test]
fn a_group_destination_establishes_local_link_origin_with_no_hop_limit() {
  // The defect, in the shape Windows actually produces: `set_recv_ttl_v4` and
  // `set_recv_hoplimit_v6` are no-ops there, so every datagram reaches the
  // fallback with no hop limit at all — and a host on an overlaid subnet, or one
  // simply misconfigured onto an unrelated prefix, sources from outside
  // `SUBNETS`. §11 calls admitting it "essential ... in unusual configurations,
  // such as multiple logical IP subnets overlayed on a single link". It was
  // silently dropped.
  assert!(admits(
    peer(OFF_SUBNET_V4),
    Some(V4_GROUP),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  assert!(admits(
    peer(OFF_SUBNET_V6),
    Some(V6_GROUP),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  // An empty subnet list is the same case with the evidence gone entirely: the
  // group destination is the whole proof, so it must not depend on `subnets`.
  assert!(admits(
    peer(OFF_SUBNET_V4),
    Some(V4_GROUP),
    None,
    &[],
    BOUND,
    BOUND
  ));
}

#[test]
fn a_unicast_destination_still_answers_to_the_source_prefix_rule() {
  // §11's other arm, reserved rather than deleted. Same source, same missing hop
  // limit, same interface as the case above — only the destination differs, and
  // with a unicast one the source address is the only evidence there is.
  assert!(!admits(
    peer(OFF_SUBNET_V4),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  assert!(!admits(
    peer(OFF_SUBNET_V6),
    Some(UNICAST_V6_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  // And it still ADMITS on a matching prefix, so the arm is intact in both
  // directions rather than merely unreachable.
  assert!(admits(
    on_subnet(),
    Some(UNICAST_V4_DST),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn a_group_destination_does_not_excuse_a_foreign_interface_or_scope() {
  // The interface check runs FIRST and gates both arms. A group destination
  // proves a datagram was link-local to SOME link, never that it was ours, and a
  // wildcard-bound socket on a multi-homed host is handed every NIC's copy.
  assert!(!admits(
    peer(OFF_SUBNET_V4),
    Some(V4_GROUP),
    None,
    &SUBNETS,
    BOUND,
    OTHER
  ));
  assert!(!admits(
    peer(OFF_SUBNET_V6),
    Some(V6_GROUP),
    None,
    &SUBNETS,
    BOUND,
    OTHER
  ));
  // The scope witness too: an index naming our own interface does not rescue a
  // source whose zone names another link, group destination or not.
  assert!(!admits(
    scoped(LINK_LOCAL, OTHER),
    Some(V6_GROUP),
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

// ── The fallback's third reading: no destination at all ─────────────────────
//
// A datagram reaches this reading wherever the receive path recovered no IP
// header destination: a path that witnesses none at all (`hick-compio` on
// Windows), or any receive whose destination cmsg the kernel declined or our own
// buffer truncated. §11 selects its arm by destination, so that needs an answer
// of its own, and on OpenBSD/NetBSD the kernel's `MSG_MCAST` is the one signal
// there is. IPv4 on the four BSDs was once permanently here and is not now —
// both receive paths witness the destination there — but `Declined` still
// arrives per datagram under mbuf pressure, which is exactly what these cases
// cover.

#[test]
fn no_destination_but_a_kernel_multicast_flag_takes_the_group_arm() {
  // The netbsdlike square with the destination cmsg DECLINED: no destination to
  // partition on, no IP_RECVTTL binding (so no hop limit either), and a source on
  // a prefix the bound interface does not have configured — the overlaid subnet
  // §11 calls it "essential" to admit. Before the flag was consulted, the
  // source-prefix arm decided this and dropped it.
  assert!(admits(
    peer(OFF_SUBNET_V4),
    None,
    Some(LinkDelivery::Multicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
  // Not a subnet question at all: an empty list changes nothing, because the
  // multicast delivery is the whole proof.
  assert!(admits(
    peer(OFF_SUBNET_V4),
    None,
    Some(LinkDelivery::Multicast),
    &[],
    BOUND,
    BOUND
  ));
  assert!(admits(
    peer(OFF_SUBNET_V6),
    None,
    Some(LinkDelivery::Multicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn no_destination_and_no_flag_still_answers_to_the_source_prefix_rule() {
  // `None` flag is "this target has no such flag", which is every target but
  // OpenBSD/NetBSD. The rule there is exactly what it was before: the source
  // address is the only evidence, so an off-prefix source is dropped and an
  // on-prefix one is admitted.
  assert!(!admits(
    peer(OFF_SUBNET_V4),
    None,
    None,
    &SUBNETS,
    BOUND,
    BOUND
  ));
  assert!(admits(on_subnet(), None, None, &SUBNETS, BOUND, BOUND));
  // A flag that is present and says "not multicast" is the same answer by a
  // different route: the datagram was addressed to this host, which is the arm
  // the source prefix is for.
  assert!(!admits(
    peer(OFF_SUBNET_V4),
    None,
    Some(LinkDelivery::Unicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
  assert!(admits(
    on_subnet(),
    None,
    Some(LinkDelivery::Unicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn a_recovered_destination_outranks_the_multicast_flag() {
  // The flag is the coarser signal and never overrules the finer one. A target
  // that reports both — OpenBSD/NetBSD IPv6 — must decide on the address the
  // sender actually wrote, whichever way the link-layer flag went.
  assert!(!admits(
    peer(OFF_SUBNET_V6),
    Some(UNICAST_V6_DST),
    Some(LinkDelivery::Multicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
  assert!(admits(
    peer(OFF_SUBNET_V6),
    Some(V6_GROUP),
    Some(LinkDelivery::Unicast),
    &SUBNETS,
    BOUND,
    BOUND
  ));
}

#[test]
fn the_multicast_flag_does_not_excuse_a_foreign_link() {
  // Same order of gates as the group destination gets: the interface check runs
  // first. A multicast delivery proves the datagram was addressed to SOME
  // group, never that it arrived on our link.
  assert!(
    !admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Blind,
      Some(LinkDelivery::Multicast),
      nic(BOUND, &SUBNETS),
      witnessed(OTHER)
    )
    .is_admit()
  );
  assert!(
    !admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Blind,
      Some(LinkDelivery::Multicast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

#[test]
fn only_the_two_mdns_groups_establish_local_link_origin() {
  assert!(is_mdns_group(V4_GROUP));
  assert!(is_mdns_group(V6_GROUP));
  // The nearest neighbours in the same link-local blocks are LLMNR's groups,
  // not ours; this is a trust boundary, not a link-local scope test.
  assert!(!is_mdns_group(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252))));
  assert!(!is_mdns_group(IpAddr::V6(Ipv6Addr::new(
    0xff02, 0, 0, 0, 0, 0, 1, 3
  ))));
  assert!(!is_mdns_group(UNICAST_V4_DST));
  assert!(!is_mdns_group(UNICAST_V6_DST));
  // Neither is the unspecified address, which is not a group and is not a host
  // address either — `the_destination_classes_with_no_section_11_arm_are_refused`
  // is where its refusal is pinned. Note this is NOT what a target with no
  // PKTINFO parser degrades to: that is `destination == None`.
  assert!(!is_mdns_group(UNSPECIFIED_V4_DST));
  assert!(!is_mdns_group(UNSPECIFIED_V6_DST));
  // A broadcast is not a group either, in the one form std can recognise. §11's
  // first arm names two addresses and this is not a link-scope test.
  assert!(!is_mdns_group(LIMITED_BROADCAST));
  assert!(!is_mdns_group(DIRECTED_BROADCAST));
  // The families do not cross: a group compared against the other family's
  // address is not a match by accident of octets.
  assert!(!is_mdns_group(IpAddr::V6(Ipv6Addr::new(
    0, 0, 0, 0, 0, 0xffff, 0xe000, 0x00fb
  ))));
}

// ── a conforming hop limit decides only for a WITNESSED link ────────────────
//
// `arrived_on_bound_interface` admits an unwitnessed datagram wherever the
// caller's receive path had no witness to give. That is the absence of evidence,
// not proof, and a hop limit of 255 does not supply what is missing: it answers
// "did this cross a router", never "whose link is this". Left decisive on top of
// an unwitnessed admission it reopens the whole cross-NIC attack on exactly the
// targets that cannot see it coming.

/// §11's unicast test is the source against the interface's configured address
/// and mask, and it names no exception for IPv4 link-local.
///
/// An infrastructure-less link is where mDNS matters most and where every
/// address — ours and every peer's — is a `169.254/16` one. Diverting all of
/// them into a branch that demands a receive witness made IPv4 mDNS deaf there
/// on exactly the squares that have no witness to give.
#[test]
fn an_unwitnessed_apipa_source_answers_to_the_configured_prefix() {
  let peer_ll = peer(IpAddr::V4(Ipv4Addr::new(169, 254, 3, 9)));

  for reported in [true, false] {
    // The bound interface carries the same link-local prefix: admitted, on the
    // same evidence any other in-prefix source is admitted on.
    assert!(
      arm_two(peer_ll, nic(BOUND, &APIPA), ifw(0, reported)),
      "a link-local peer on a link-local-configured interface is on-link per §11"
    );
    // And with no matching prefix it is still refused, so the arm did not turn
    // into a blanket link-local exemption. IPv4 gets no seeded prefix: RFC 5942
    // is an IPv6 document and `169.254.0.0/16` is on-link nowhere by default, so
    // an APIPA peer is on-link only where the interface says the host is on that
    // link too.
    assert!(!arm_two(peer_ll, nic(BOUND, &SUBNETS), ifw(0, reported)));
  }

  // Through the whole boundary, on the square this is actually for: a receive
  // path with no interface to give. With `iface_reported` true a zero index is
  // a failed proof and never reaches the source arm at all — see
  // `an_unreported_interface_is_absent_evidence_and_a_reported_zero_is_a_failed_proof`.
  assert!(
    admits_ingress(
      peer_ll,
      DestinationWitness::Blind,
      None,
      nic(BOUND, &APIPA),
      IfaceWitness::Blind
    )
    .is_admit()
  );

  // A contradicting witness still refuses — at stage 1, which is where that
  // question belongs. §11's second arm asks only about the prefix.
  assert!(
    !admits_ingress(
      peer_ll,
      DestinationWitness::Blind,
      None,
      nic(BOUND, &APIPA),
      witnessed(OTHER)
    )
    .is_admit()
  );
  assert!(arm_two(peer_ll, nic(BOUND, &APIPA), witnessed(BOUND)));
  // The IPv6 twin, through the boundary: a foreign scope refuses at stage 1, and
  // a matching one is admitted on the source arm — where `fe80::/64` is on the
  // on-link list whatever this interface enumerated, so unlike the APIPA case
  // above it does not need `LL_PREFIXES` to carry it.
  assert!(
    !admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Blind,
      None,
      nic(BOUND, &LL_PREFIXES),
      IfaceWitness::Lost
    )
    .is_admit()
  );
  assert!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Blind,
      None,
      nic(BOUND, &LL_PREFIXES),
      IfaceWitness::Lost
    )
    .is_admit()
  );
}

/// The staged contract, checked exhaustively over every combination of its
/// inputs rather than at points chosen to make a claim come out.
///
/// Two dimensions collapsed when the TTL stages went: there is no `hop_limit`
/// input any more, and no stage that returns before the destination is read. The
/// space is sources x links x bound configs x receive indices x capability x
/// destinations x flags, which is small enough to enumerate whole rather than
/// sample.
///
/// What is asserted is the STAGES, each stated in terms of the raw inputs — not
/// a second implementation of the decision, which would only mirror whatever the
/// first one does. In particular **no invariant asks production what a
/// destination is**: every link below is enumerated alongside a hand-written
/// list of the addresses it HOLDS, both written from the same named literals,
/// and that list is the only thing the destination invariants consult.
///
/// # Counters are keyed by the family the invariant is ABOUT
///
/// Every invariant carries a per-family firing count and the test fails if the
/// families it needs never fired. The key is the SOURCE's family for a
/// source-or-link invariant and the DESTINATION's for a destination-class one,
/// and the distinction is load-bearing rather than tidy: this is a Cartesian
/// product, so cross-family pairs are in it. Keying a destination-class counter
/// off the source recorded an IPv6 firing for an IPv4-only class every time an
/// IPv6 source was paired with it, and a "fired for both families" check then
/// passed with the IPv4-destination coverage it existed to guarantee gone
/// entirely.
///
/// So an IPv4-only class asserts `v4 > 0 && v6 == 0`. The second half is the one
/// that catches the mis-keying, and it is worth as much as the first.
///
/// # Each destination class is counted only against an ADMITTING source
///
/// A refusal is evidence about the destination only if nothing else in the case
/// could have produced it. Every destination-class counter therefore requires
/// `source_arm_admits` — stage 1 passed AND §11's source arm would have taken
/// this source on this link — so the destination is the only thing left that can
/// refuse. Without that control the counters could be satisfied entirely by
/// pairs the source arm refuses anyway, which is the vacuity a Cartesian product
/// invites.
#[test]
fn the_staged_contract_holds_over_every_combination_of_its_inputs() {
  // Sources covering every shape stages 1 and 3 distinguish, in both families:
  // loopback, link-local with each scope value, routable in and out of prefix.
  let sources: [SocketAddr; 11] = [
    on_subnet(),
    peer(OFF_SUBNET_V4),
    peer(IpAddr::V4(Ipv4Addr::new(169, 254, 3, 9))),
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    peer(OFF_SUBNET_V6),
    peer(IpAddr::V6(Ipv6Addr::new(
      0x2001, 0xdb8, 0xbeef, 0, 0, 0, 0, 7,
    ))),
    peer(IpAddr::V6(LINK_LOCAL)),
    scoped(LINK_LOCAL, BOUND),
    scoped(LINK_LOCAL, OTHER),
    // Inside `fe80::/10` and outside `fe80::/64`: the source that separates the
    // seeded prefix from the address TYPE, over the whole space rather than at
    // the points a hand-written case chose.
    scoped(MALFORMED_LINK_LOCAL, BOUND),
  ];
  // Each enumerated link, paired with the addresses it HOLDS. Both sides name
  // the same constants, so the pairing cannot drift from the fixture — and the
  // right-hand list, never `subnets` and never a production helper, is what the
  // destination invariants below read.
  //
  // `NON_DEFAULT_BROADCAST_LINK` is the one an operator configured a broadcast
  // address for by hand, and `LOOPBACK_LINK` is the one with no broadcast
  // capability at all. Both are links whose broadcast a computation over
  // `addr/prefix` gets wrong; neither needs one here.
  let links: [EnumeratedLink; 6] = [
    (&[], &[]),
    (&SUBNETS, &[OUR_V4_ADDR, OUR_V6_ADDR]),
    (&APIPA, &[OUR_V4_LL_ADDR]),
    (&V6_PREFIX, &[V6_PREFIX_ADDR]),
    (&NON_DEFAULT_BROADCAST_LINK, &[NON_DEFAULT_BROADCAST_HOST]),
    (&LOOPBACK_LINK, &[LOOPBACK_V4_ADDR, LOOPBACK_V6_ADDR]),
  ];
  // Every destination the partition must tell apart. The first group is §11's
  // two arms: the two groups, and the addresses the links above hold. The rest
  // have no arm at all — and the list is not a taxonomy production shares, it is
  // the set of concrete addresses a wrong rule has admitted or would admit.
  //
  // Each of the last nine reached §11's source arm under some previous version
  // of this partition: a foreign group under "group or not"; the limited and
  // directed broadcasts under "multicast or not"; the operator-configured
  // broadcast, the martian and a neighbour's address under "computes to a
  // broadcast of one of our prefixes, or not".
  //
  // The last three are the ABSENCES, and they are three values rather than one
  // because they lead to different verdicts: `Lost` refuses, `Declined` and
  // `Blind` take the source arm. The old `Option<IpAddr>` axis could spell only
  // one of the three.
  let dests = [
    DestinationWitness::Witnessed(V4_GROUP),
    DestinationWitness::Witnessed(V6_GROUP),
    DestinationWitness::Witnessed(OUR_V4_ADDR),
    DestinationWitness::Witnessed(OUR_V6_ADDR),
    DestinationWitness::Witnessed(OUR_V4_LL_ADDR),
    DestinationWitness::Witnessed(V6_PREFIX_ADDR),
    DestinationWitness::Witnessed(NON_DEFAULT_BROADCAST_HOST),
    DestinationWitness::Witnessed(LOOPBACK_V4_ADDR),
    DestinationWitness::Witnessed(LOOPBACK_V6_ADDR),
    DestinationWitness::Witnessed(LOOPBACK_ALT_V4_ADDR),
    DestinationWitness::Witnessed(FOREIGN_V4_GROUP),
    DestinationWitness::Witnessed(FOREIGN_V6_GROUP),
    DestinationWitness::Witnessed(LIMITED_BROADCAST),
    DestinationWitness::Witnessed(DIRECTED_BROADCAST),
    DestinationWitness::Witnessed(NON_DEFAULT_BROADCAST),
    DestinationWitness::Witnessed(LOOPBACK_BROADCAST),
    DestinationWitness::Witnessed(UNSPECIFIED_V4_DST),
    DestinationWitness::Witnessed(UNSPECIFIED_V6_DST),
    DestinationWitness::Witnessed(MARTIAN_V4_DST),
    DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
    DestinationWitness::Witnessed(NEIGHBOUR_V6_DST),
    DestinationWitness::Witnessed(V4_MAPPED_GROUP_DST),
    DestinationWitness::Lost,
    DestinationWitness::Declined,
    DestinationWitness::Blind,
  ];
  // The three delivery classes plus "this target reports none". `Broadcast`
  // is the only value that REFUSES on its own, and only where no destination
  // was witnessed.
  let flags = [
    None,
    Some(LinkDelivery::Multicast),
    Some(LinkDelivery::Unicast),
    Some(LinkDelivery::Broadcast),
  ];
  // Every value the interface witness can take, written as literals. The old
  // axes were `pkt_iface x iface_reported` = 6 pairs, and two of those were
  // duplicates the rule could not tell apart: `iface_reported` was never read
  // when the index was nonzero, so `(BOUND, true)` and `(BOUND, false)` were the
  // same case run twice, as were `(OTHER, true)` and `(OTHER, false)`. The
  // remaining pairs are `Lost` and `Blind`; `Declined` is the state the pair
  // could not express at all.
  let ifaces = [
    witnessed(BOUND),
    witnessed(OTHER),
    IfaceWitness::Lost,
    IfaceWitness::Declined,
    IfaceWitness::Blind,
  ];
  let bounds = [(BOUND, false), (BOUND, true), (0, false)];

  // Per-family firing counts, so neither family can go unprobed. Named rather
  // than indexed: this crate denies `indexing_slicing`, and a trust boundary's
  // tests should not be the place that argues for an exception.
  //
  // The first group is keyed by the SOURCE's family, the second by the
  // DESTINATION's. Which one a counter takes is stated at each `hit`.
  let mut contradicted_fired = Fired::default();
  let mut absent_iface_fired = Fired::default();
  let mut in_prefix_fired = Fired::default();
  let mut nothing_left_fired = Fired::default();
  let mut seeded_link_local_fired = Fired::default();
  let mut unproven_is_collected_only_fired = Fired::default();
  let mut unbound_fired = Fired::default();
  let mut coarse_flag_fired = Fired::default();
  let mut broadcast_delivery_fired = Fired::default();
  let mut group_arm_fired = Fired::default();
  let mut unscoped_group_fired = Fired::default();
  let mut arm_two_fired = Fired::default();
  let mut loopback_block_fired = Fired::default();
  let mut no_arm_fired = Fired::default();
  let mut empty_snapshot_fired = Fired::default();
  let mut empty_snapshot_named_fired = Fired::default();
  let mut foreign_group_fired = Fired::default();
  let mut unspecified_dst_fired = Fired::default();
  let mut neighbour_dst_fired = Fired::default();
  let mut limited_broadcast_fired = Fired::default();
  let mut directed_broadcast_fired = Fired::default();
  let mut non_default_broadcast_fired = Fired::default();
  let mut loopback_broadcast_fired = Fired::default();
  let mut martian_fired = Fired::default();
  let mut v4_mapped_fired = Fired::default();
  let mut absent_iface_degrades_fired = Fired::default();
  let mut dst_lost_fired = Fired::default();
  let mut degraded_admit_fired = Fired::default();
  let mut residual_refusal_fired = Fired::default();
  let mut cases = 0u32;

  for &src in &sources {
    let src_v6 = src.is_ipv6();
    for &(subnets, assigned) in &links {
      for &(bound_iface, is_lo) in &bounds {
        let link = BoundLink::new(bound_iface, is_lo, subnets);
        for &iface in &ifaces {
          {
            for &dst in &dests {
              for &flag in &flags {
                cases = cases.saturating_add(1);
                let verdict = admits_ingress(src, dst, flag, link, iface);
                let got = verdict.is_admit();
                let scope = match src {
                  SocketAddr::V6(a) => a.scope_id(),
                  SocketAddr::V4(_) => 0,
                };
                // Read back out of the ENUMERATED literal, never by asking
                // production what it made of it. `witnessed_index` is a `match`
                // over the value this loop wrote, which is the same thing as
                // writing the table twice — and the reason the destination
                // classes below read `assigned` rather than `is_bound_address`.
                let pkt_iface = match iface {
                  IfaceWitness::Witnessed(idx) => idx.get(),
                  IfaceWitness::Lost | IfaceWitness::Declined | IfaceWitness::Blind => 0,
                };
                let iface_lost = matches!(iface, IfaceWitness::Lost);
                // The same reading for the destination witness: the address it
                // carries, and which of the three absences it is.
                let dst_addr = match dst {
                  DestinationWitness::Witnessed(addr) => Some(addr),
                  DestinationWitness::Lost
                  | DestinationWitness::Declined
                  | DestinationWitness::Blind => None,
                };
                let dst_lost = matches!(dst, DestinationWitness::Lost);
                let dst_absent = matches!(
                  dst,
                  DestinationWitness::Declined | DestinationWitness::Blind
                );
                let witnesses = [pkt_iface, scope];
                let contradicted =
                  bound_iface != 0 && witnesses.iter().any(|&w| w != 0 && w != bound_iface);
                let witnessed = witnesses.iter().any(|&w| w != 0);
                let loopback_own = is_lo && src.ip().is_loopback();
                let in_prefix = subnets
                  .iter()
                  .any(|&(n, pfx)| addr_in_subnet(n, pfx, src.ip()));
                // The seeded on-link prefix, written out of RFC 4291 §2.5.6's
                // format rather than read from production's constant: ten
                // prefix bits `1111111010` followed by 54 zero bits is the one
                // 64-bit value `fe80:0000:0000:0000`, so a conforming
                // link-local address is exactly one whose first four segments
                // are these. Stating it here is what makes this enumeration an
                // oracle for the seed's WIDTH and not a second reading of it.
                // The two link facts, restated here from the ENUMERATION's own
                // values rather than read back from production — and they are
                // TWO because production's two consumers need different things
                // and a bound interface of zero is where those part company. A
                // CONTRADICTING witness is not considered in either: stage 1
                // already refused it, and every assertion below is guarded by
                // `stage1`.
                //
                // §11 arm one needs "nothing here can be foreign", which an
                // endpoint that named no link satisfies vacuously.
                let exemption_available = bound_iface == 0 || witnessed || loopback_own;
                // The seeded `fe80::/64` needs "this arrived on OUR link", which
                // a zero cannot supply — there is no our-link for it to be
                // about. So the seed requires a NAMED binding and a witness that
                // agreed with it, or a loopback-bound endpoint's own traffic.
                let seed_provenance = bound_iface != 0 && (witnessed || loopback_own);
                let in_seeded_prefix = match src.ip() {
                  IpAddr::V6(a) => matches!(a.segments(), [0xfe80, 0, 0, 0, ..]),
                  IpAddr::V4(_) => false,
                };
                // The seed decides only where BOTH hold. `fe80::/64` is on every
                // interface, so membership says the sender is on some link and
                // never that it is ours; the link has to have been established by
                // something else, and that is the whole of the difference
                // between this and a collected prefix.
                let seeded_link_local = in_seeded_prefix && seed_provenance;
                let stage1 = arrived_on_bound_interface(src, link, iface).is_ok();
                // Whether §11's SOURCE arm would take this source on this link:
                // a loopback source belongs to a loopback-BOUND endpoint and
                // nobody else, and every other source answers to the prefixes
                // this interface treats as on-link — the collected ones, plus
                // the seeded link-local one that is on every interface.
                // The control every destination-class counter below requires, so
                // that a refusal there is attributable to the destination.
                let source_arm_admits = stage1
                  && if src.ip().is_loopback() {
                    is_lo
                  } else {
                    in_prefix || seeded_link_local
                  };

                // 1. A nonzero witness that disagrees refuses, and no later
                //    stage overturns it — not even a group destination.
                if contradicted {
                  contradicted_fired.hit(src_v6);
                  assert!(!got, "stage 1: {src} vs bound {bound_iface} on {pkt_iface}");
                  assert_eq!(
                    verdict,
                    Verdict::Refuse(Refuse::ForeignLink),
                    "stage 1 names the arm it refused on: {src} vs bound \
                     {bound_iface} on {pkt_iface}"
                  );
                }
                // 2. No witness at all, on a path whose control buffer was too
                //    small, is a failed proof — except a loopback-bound
                //    endpoint's own. Our buffer, our bug, so this one refuses.
                if bound_iface != 0 && !witnessed && iface_lost && !loopback_own {
                  absent_iface_fired.hit(src_v6);
                  assert!(
                    !got,
                    "stage 1: a LOST interface witness fails closed: {src}"
                  );
                  assert_eq!(
                    verdict,
                    Verdict::Refuse(Refuse::LinkWitnessLost),
                    "stage 1 names a lost witness as such: {src}"
                  );
                }
                // 2b. ... and the OTHER two absences do not. A kernel that
                //     declined to emit the cmsg, and a path that never emits
                //     one, are both silence rather than a failed proof: stage 1
                //     must pass them and leave §11's own arms to decide.
                //
                //     This is the arm the whole witness split exists for. Every
                //     BSD builds its ancillary mbufs with `M_NOWAIT` and skips
                //     the cmsg on failure with no error and no flag, so refusing
                //     `Declined` would take a responder off the air under
                //     exactly the flood that exhausted the mbufs. Asserted on
                //     `stage1` rather than on the whole verdict because §11's
                //     arms below may still refuse the datagram for their own
                //     reasons — the claim here is that STAGE 1 does not.
                if bound_iface != 0
                  && !witnessed
                  && matches!(iface, IfaceWitness::Declined | IfaceWitness::Blind)
                {
                  absent_iface_degrades_fired.hit(src_v6);
                  assert!(
                    stage1,
                    "stage 1: a declined or blind interface witness is silence, \
                     not a failed proof: {src} {iface:?}"
                  );
                }

                // The destination partition, stated where the enumeration can
                // see it, and stated POSITIVELY: `ours_group` and
                // `assigned_here` are the two things §11 gives an arm to, and
                // everything else is the third line of the rule rather than a
                // list to keep current. `assigned` is the literal table above,
                // so nothing here can agree with production by construction.
                //
                // Four rounds of review found a class that a residual defined as
                // "none of the above" had absorbed. There is no such residual to
                // write here any more, and that is the whole of what changed.
                let ours_group = dst_addr == Some(V4_GROUP) || dst_addr == Some(V6_GROUP);
                let assigned_here = matches!(dst_addr, Some(d) if assigned.contains(&d));
                let dst_v6 = matches!(dst_addr, Some(d) if d.is_ipv6());
                // RFC 1122 §3.2.1.3 makes the whole `127.0.0.0/8` block (and
                // `::1`) this host's own, so a loopback-BOUND endpoint holds
                // every address in it whether or not the enumeration named it.
                // `LOOPBACK_BLOCK` is the literal list of the enumerated
                // destinations that fall inside; the oracle reads it rather than
                // calling `is_loopback()`, which is the question production
                // asks and so cannot be the question that checks production.
                let in_loopback_block = matches!(dst_addr, Some(d) if LOOPBACK_BLOCK.contains(&d));
                let held_by_block = is_lo && in_loopback_block;
                // The loopback class is answered by the BINDING and does not
                // fall through to the snapshot — including when the snapshot
                // names `127.0.0.1` anyway, which is one `ifconfig` away and the
                // ordinary shape of a snapshot taken from a host. `assigned_here
                // || held_by_block` was the older reading and it over-counted
                // exactly that pair; it survived only because the fixture's
                // source arm refused those cases for its own reasons.
                let held_here = if in_loopback_block {
                  is_lo
                } else {
                  assigned_here
                };
                // The one exception, and it is about the SNAPSHOT rather than
                // about any destination: an empty list is a failed enumeration,
                // not a verdict, so it defers to the source arm. Invariant 7
                // pins exactly how far that can go.
                let empty_snapshot = subnets.is_empty();
                // The destination classes the ADDRESS and the BINDING settle
                // on their own, hand-written from this enumeration's literals.
                // A failed enumeration is ignorance about which addresses this
                // host HOLDS, so it cannot excuse any of these — and the
                // empty-snapshot arm therefore does not defer them.
                let snapshot_free_class = dst_addr.is_some_and(|d| {
                  d == FOREIGN_V4_GROUP
                    || d == FOREIGN_V6_GROUP
                    || d == LIMITED_BROADCAST
                    || d == UNSPECIFIED_V4_DST
                    || d == UNSPECIFIED_V6_DST
                    || d == V4_MAPPED_GROUP_DST
                    || (d.is_loopback() && !is_lo)
                });
                let no_arm = dst_addr.is_some()
                  && !ours_group
                  && !held_here
                  && !(empty_snapshot && !snapshot_free_class);
                // With NO destination witnessed, a broadcast DELIVERY refuses
                // on its own. It is the only value of the coarse signal that
                // does, and it is exact rather than approximate: §11 gives a
                // broadcast no arm, so no address is needed to decide it.
                //
                // `dst_absent` and NOT "no address": a LOST witness never
                // reaches the coarse signal at all, because it refuses first.
                let no_dst_broadcast = dst_absent && flag == Some(LinkDelivery::Broadcast);
                // What reaches §11's second arm: a destination this endpoint
                // holds, a destination on a link that enumerated nothing, or an
                // ABSENT-not-lost destination with the coarse signal saying
                // neither multicast nor broadcast.
                let host_address_arm = (dst_addr.is_some() && !ours_group && !no_arm)
                  || (dst_absent && flag != Some(LinkDelivery::Multicast) && !no_dst_broadcast);

                // 3. Past stage 1 and SCOPED to this endpoint's link, OUR group
                //    admits regardless of source — §11's "regardless of source
                //    IP address". Keyed by the DESTINATION's family: it is the
                //    destination that selects this arm.
                if stage1 && ours_group && exemption_available {
                  group_arm_fired.hit(dst_v6);
                  assert!(got, "stage 2: the group arm must admit {src}");
                  assert_eq!(
                    verdict,
                    Verdict::Admit(Admit::MdnsGroup),
                    "the group arm names itself: {src} -> {dst:?}"
                  );
                }
                // 3a. ... and UNSCOPED it is withheld: the source arm decides
                //     instead, in both directions. An equality, so this pins
                //     that withholding is not refusing — an on-prefix sender is
                //     still admitted, and it says which arm took it.
                //
                //     The exemption is the only admission in this rule that
                //     weighs nothing about the datagram's origin, so it is the
                //     only one that needs the link to have been named. Nothing
                //     here reads the destination differently: invariants 5 and
                //     5a-5h below run over these same unscoped combinations and
                //     still refuse a foreign group, a broadcast and a martian BY
                //     NAME, which is the property an earlier fix — rewriting the
                //     destination witness at the receive path — destroyed.
                if stage1 && ours_group && !exemption_available {
                  unscoped_group_fired.hit(dst_v6);
                  // The coarse flag decides here exactly as it decides for a
                  // datagram with NO destination witness, which is the
                  // monotonicity requirement: this square carries strictly more
                  // evidence than that one and must never do worse. Enumerated
                  // literally, never computed by the rule under test.
                  let want = match flag {
                    Some(LinkDelivery::Broadcast) => Verdict::Refuse(Refuse::BroadcastDelivery),
                    Some(LinkDelivery::Multicast) => Verdict::Admit(Admit::UnscopedMdnsGroup),
                    Some(LinkDelivery::Unicast) | None => {
                      if source_arm_admits {
                        Verdict::Admit(Admit::UnscopedMdnsGroup)
                      } else {
                        Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink)
                      }
                    }
                  };
                  assert_eq!(
                    verdict, want,
                    "an unscoped group takes the same arm a witness-less \
                     datagram would, and names it: {src} -> {dst:?} {flag:?}"
                  );
                  // ... and never WORSE than that datagram would have fared.
                  // The comparison is against production's own answer for the
                  // blind square, so a change that made this arm stricter than
                  // the one below it fails here whatever the table says.
                  let blind_beside_it =
                    admits_ingress(src, DestinationWitness::Declined, flag, link, iface);
                  assert!(
                    got || !blind_beside_it.is_admit(),
                    "monotonicity: more evidence must not refuse what less \
                     evidence admits: {src} -> {dst:?} {flag:?}"
                  );
                }
                // 3b. The coarse flag stands in where no destination was
                //     recovered. Keyed by the SOURCE's family — there is no
                //     destination here to key on, which is the whole point of
                //     this square.
                if stage1 && dst_absent && flag == Some(LinkDelivery::Multicast) {
                  coarse_flag_fired.hit(src_v6);
                  assert!(got, "stage 2: a multicast delivery must admit {src}");
                  assert_eq!(
                    verdict,
                    Verdict::Admit(Admit::BlindMulticastDelivery),
                    "a blind multicast admission names itself, so it can be \
                     counted apart from a witnessed group: {src}"
                  );
                }
                // 3c. A broadcast delivery with no destination is REFUSED,
                //     whatever the source, the witnesses or the prefixes say.
                //     Counted only against a source the source arm WOULD have
                //     admitted, so the refusal is attributable to the delivery
                //     class and cannot be the source's doing. Keyed by the
                //     SOURCE's family: there is no destination here to key on.
                if no_dst_broadcast {
                  assert!(
                    !got,
                    "a broadcast delivery has no §11 arm and needs no address \
                     to be refused: {src}"
                  );
                  if source_arm_admits {
                    broadcast_delivery_fired.hit(src_v6);
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::BroadcastDelivery),
                      "the delivery class is what refused, and it says so: {src}"
                    );
                  }
                }
                // 3d. A LOST destination witness refuses on its own, past stage
                //     1, whatever the source, the prefixes or the coarse flag
                //     say. It is the one absence that does — our control buffer
                //     was too small, so the kernel HAD the destination and this
                //     side dropped it. Counted only against a source the source
                //     arm WOULD have admitted, so the refusal is attributable to
                //     the witness and not to the source.
                if stage1 && dst_lost {
                  assert!(
                    !got,
                    "a lost destination witness is a failed proof, not silence: \
                     {src}"
                  );
                  if source_arm_admits {
                    dst_lost_fired.hit(src_v6);
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::DestinationWitnessLost),
                      "and it names which witness was lost: {src}"
                    );
                  }
                }
                // 4. A destination this endpoint HOLDS is what §11 means by
                //    "received via unicast", so stage 1 and the source arm are
                //    the WHOLE decision. An equality, so it pins the arm in both
                //    directions rather than only where it refuses.
                if held_here {
                  arm_two_fired.hit(dst_v6);
                  assert_eq!(
                    got, source_arm_admits,
                    "stage 2: a destination this endpoint holds decides on the \
                     source and nothing else: {src} -> {dst:?}"
                  );
                  // Both directions name the arm they took — but only once
                  // stage 1 has passed. A datagram stage 1 refused never reached
                  // §11's arms at all, and its verdict rightly names the LINK
                  // rather than the source.
                  if stage1 {
                    assert_eq!(
                      verdict,
                      if source_arm_admits {
                        Verdict::Admit(Admit::HeldDestination)
                      } else {
                        Verdict::Refuse(Refuse::SourceOffLink)
                      },
                      "a destination this endpoint holds names its arm in both \
                       directions: {src} -> {dst:?}"
                    );
                  }
                }
                // 4b. ... and the loopback BLOCK is one of the two ways to hold
                //     one. Counted separately where the block is the ONLY thing
                //     that holds it — the enumeration named `127.0.0.1` and
                //     `::1` and never `127.0.0.2` or `127.255.255.255` — so this
                //     cannot be satisfied by an address that was enumerated
                //     anyway.
                if held_by_block && !assigned_here {
                  loopback_block_fired.hit(dst_v6);
                  assert_eq!(
                    got, source_arm_admits,
                    "RFC 1122 §3.2.1.3: a loopback-bound endpoint holds the \
                     whole 127.0.0.0/8 block, not the one address enumerated: \
                     {src} -> {dst:?}"
                  );
                }
                // 4c. The same address on a NIC-bound endpoint is a martian
                //     destination and stays refused. The block widens exactly
                //     one configuration and this is where that scoping is
                //     checked, rather than left to the `no_arm` aggregate.
                if in_loopback_block && !is_lo && !empty_snapshot {
                  assert!(
                    !got,
                    "the loopback block is a loopback-BOUND endpoint's; on a \
                     NIC a 127/8 destination is a martian: {src} -> {dst:?}"
                  );
                  if source_arm_admits {
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::LoopbackDestinationOffLoopbackBinding),
                      "and the refusal names the BINDING, which is what scopes \
                       the class: {src} -> {dst:?}"
                    );
                  }
                }
                // 5. Every other destination, on a link that DID enumerate, has
                //    no §11 arm and is refused — whatever the source, the
                //    witnesses or the flag say.
                if no_arm {
                  no_arm_fired.hit(dst_v6);
                  assert!(
                    !got,
                    "a destination this link does not hold has no §11 arm: \
                     {src} -> {dst:?}"
                  );
                }
                // 5a-5h. The same refusal, per class, each counted only where
                //        the source arm WOULD have admitted — so the refusal is
                //        the destination and cannot be the source, the prefix or
                //        the interface. Guarded by `no_arm` itself, so a
                //        destination the endpoint turns out to HOLD (the
                //        loopback block) leaves its class counter alone instead
                //        of asserting a refusal that is no longer correct.
                if source_arm_admits && no_arm {
                  if matches!(dst_addr, Some(FOREIGN_V4_GROUP) | Some(FOREIGN_V6_GROUP)) {
                    foreign_group_fired.hit(dst_v6);
                    assert!(!got, "a foreign multicast group has no §11 arm: {src}");
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::ForeignGroup),
                      "and it is refused AS a group, not as a leftover: {src}"
                    );
                  }
                  if matches!(
                    dst_addr,
                    Some(UNSPECIFIED_V4_DST) | Some(UNSPECIFIED_V6_DST)
                  ) {
                    unspecified_dst_fired.hit(dst_v6);
                    assert!(!got, "an unspecified destination has no §11 arm: {src}");
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::UnspecifiedDestination),
                      "and it names itself rather than landing in the residual: {src}"
                    );
                  }
                  if matches!(dst_addr, Some(NEIGHBOUR_V4_DST) | Some(NEIGHBOUR_V6_DST)) {
                    neighbour_dst_fired.hit(dst_v6);
                    assert!(
                      !got,
                      "a neighbour's address on our own subnet was not addressed \
                       to us: {src} -> {dst:?}"
                    );
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::DestinationNotHeld),
                      "a neighbour's address IS the residual, and is counted as \
                       one: {src} -> {dst:?}"
                    );
                  }
                  if dst_addr == Some(V4_MAPPED_GROUP_DST) {
                    v4_mapped_fired.hit(dst_v6);
                    assert!(
                      !got,
                      "::ffff:224.0.0.251 has no §11 arm — it is not the IPv6 \
                       group and `Ipv6Addr::is_multicast` does not see it: {src}"
                    );
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::Ipv4MappedDestination),
                      "and it is classified rather than absorbed by the residual: \
                       {src}"
                    );
                  }
                  if dst_addr == Some(LIMITED_BROADCAST) {
                    limited_broadcast_fired.hit(dst_v6);
                    assert!(!got, "255.255.255.255 has no §11 arm: {src}");
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::BroadcastAddressed),
                      "RFC 919's limited broadcast is the one an address names by \
                       itself, so it is named: {src}"
                    );
                  }
                  if dst_addr == Some(DIRECTED_BROADCAST) {
                    directed_broadcast_fired.hit(dst_v6);
                    assert!(!got, "192.168.1.255 has no §11 arm: {src}");
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::DestinationNotHeld),
                      "a SUBNET-directed broadcast is refused as the residual and \
                       not as a broadcast: identifying one needs the prefix \
                       arithmetic this partition deliberately does not do: {src}"
                    );
                  }
                  if dst_addr == Some(NON_DEFAULT_BROADCAST) {
                    non_default_broadcast_fired.hit(dst_v6);
                    assert!(
                      !got,
                      "192.168.1.200 is a broadcast no arithmetic over \
                       192.168.1.5/24 finds, and has no §11 arm: {src}"
                    );
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::DestinationNotHeld),
                      "and the residual is what refuses it, which is the whole \
                       reason the residual must stay fail-closed: {src}"
                    );
                  }
                  if dst_addr == Some(LOOPBACK_BROADCAST) {
                    loopback_broadcast_fired.hit(dst_v6);
                    assert!(!got, "127.255.255.255 has no §11 arm: {src}");
                  }
                  if dst_addr == Some(MARTIAN_V4_DST) {
                    martian_fired.hit(dst_v6);
                    assert!(!got, "240.0.0.1 has no §11 arm: {src}");
                    assert_eq!(
                      verdict,
                      Verdict::Refuse(Refuse::DestinationNotHeld),
                      "a martian is the residual too: {src}"
                    );
                  }
                }
                // 6. Past stage 1 and on the host-address arm, an in-prefix
                //    source is admitted.
                if stage1 && host_address_arm && in_prefix && !src.ip().is_loopback() {
                  in_prefix_fired.hit(src_v6);
                  assert!(got, "stage 3: an in-prefix source must be admitted: {src}");
                }
                // 6b. ... and one with no prefix, no group and no loopback claim
                //     is refused. Nothing admits on arrival alone.
                // NO carve-out for a WITNESSED link-local source. There used
                // to be one, and it was what let a third §11 arm survive
                // unnoticed: the invariant exempted exactly the branch that
                // deviated, so the enumeration ratified the deviation instead
                // of detecting it. The two exemptions here are loopback and the
                // seeded `fe80::/64`, and both are stated over the SOURCE
                // ADDRESS alone — neither can be satisfied by a witness, so a
                // witness-driven admission still fails this assertion for every
                // source outside those two literals. `fe80:1234::1` is in this
                // space to keep that true of link-local-looking sources too.
                if stage1 && host_address_arm && !in_prefix && !loopback_own && !seeded_link_local {
                  nothing_left_fired.hit(src_v6);
                  assert!(!got, "stage 3: nothing left to admit on: {src}");
                }
                // 6c. The seed itself, over the whole space: a source inside
                //     `fe80::/64` that cleared stage 1 is admitted on the
                //     host-address arm whatever the interface enumerated,
                //     INCLUDING an interface that enumerated nothing. It is
                //     IPv6-only, so `v4 == 0` is asserted as hard as `v6 > 0`.
                if stage1 && host_address_arm && seeded_link_local {
                  seeded_link_local_fired.hit(src_v6);
                  assert!(
                    got,
                    "stage 3: `fe80::/64` is on-link on every interface: {src}"
                  );
                }
                // 6d. **PR #88's squares, restated as an equality.** Where
                //     the link is UNPROVEN the seed is not consulted at all, so
                //     this rule decides exactly as it did before that prefix
                //     existed: the COLLECTED comparison and nothing else. Every
                //     square #88 is about — an unscoped mDNS group on
                //     FreeBSD/DragonFly, the `Declined` cmsg a flood induces,
                //     the withheld-privilege square #88 routed here — is by
                //     definition one where nothing named the link, so this
                //     covers all of them at once and covers them over the whole
                //     product rather than at chosen points.
                //
                //     A loopback source is excluded because it has an arm of its
                //     own, decided by the BINDING, which this equality is not
                //     about.
                if stage1 && host_address_arm && !seed_provenance && !src.ip().is_loopback() {
                  unproven_is_collected_only_fired.hit(src_v6);
                  assert_eq!(
                    got, in_prefix,
                    "an unproven link decides on the collected prefixes alone, \
                     exactly as it did before `fe80::/64` was seeded: {src} -> \
                     {dst:?}"
                  );
                }
                // 7. The empty-snapshot decision, and its EXACT bound — in two
                //    halves, because a failed enumeration is ignorance about
                //    which addresses THIS HOST HOLDS and not about what an
                //    address IS.
                //
                //    7a. The classes the address and the binding settle on their
                //    own. A hand-written list of THIS enumeration's literals,
                //    never a call into production's classifier: these are
                //    refused whatever the snapshot did, because no snapshot was
                //    ever consulted about them.
                if empty_snapshot && dst_addr.is_some() && !ours_group && snapshot_free_class {
                  empty_snapshot_named_fired.hit(dst_v6);
                  assert!(
                    !got,
                    "an empty snapshot excuses only what the enumeration would \
                     have decided; this class is decided by the address: {src} \
                     -> {dst:?}"
                  );
                }
                //    7b. The residual — syntactically a unicast address, and
                //    whether it is ours is exactly what could not be read. This
                //    is the only class that defers, and the source arm with no
                //    COLLECTED prefixes to match then admits a loopback-BOUND
                //    endpoint's own traffic and a source in the seeded
                //    `fe80::/64` whose link stage 1 established, and nothing
                //    whatsoever else. Written as an equality, because the claim
                //    this decision rests on is that the fallback is bounded, not
                //    merely that it is not open.
                if empty_snapshot && dst_addr.is_some() && !ours_group && !snapshot_free_class {
                  empty_snapshot_fired.hit(dst_v6);
                  assert_eq!(
                    got,
                    stage1 && (loopback_own || seeded_link_local),
                    "an empty snapshot runs the source arm, which then admits \
                     a loopback-bound endpoint's own traffic and a source in \
                     the seeded `fe80::/64`, and nothing else: {src} -> {dst:?}"
                  );
                }
                // 9. Every degraded admission is NAMED as one, and every
                //    residual refusal is NAMED as one. These are the two
                //    counters the conformance gaps are measured with, so the
                //    predicates a driver reads have to agree with the arm that
                //    actually fired rather than with a second reading of it.
                if verdict.is_degraded_admit() {
                  degraded_admit_fired.hit(src_v6);
                  assert!(
                    dst_absent,
                    "only a datagram with NO destination witness can be a \
                     degraded admission: {src} -> {dst:?}"
                  );
                  assert!(got, "a degraded admission is still an admission: {src}");
                }
                if verdict.is_residual_refusal() {
                  residual_refusal_fired.hit(dst_v6);
                  assert!(
                    no_arm,
                    "the residual refusal is only ever a destination this \
                     endpoint does not hold: {src} -> {dst:?}"
                  );
                }
                // 8. An endpoint that knows no link of its own forbids nothing
                //    at stage 1.
                if bound_iface == 0 {
                  unbound_fired.hit(src_v6);
                  assert!(stage1, "an unbound endpoint must forbid nothing");
                }
              }
            }
          }
        }
      }
    }
  }

  // The size of the space, pinned. Nothing in-tree pinned it before, so a change
  // that silently dropped an axis — or collapsed one back into a flag — read as
  // a passing test over a smaller product. The arithmetic is written out because
  // that is the part a reader has to check:
  //
  //   11 sources x 6 links x 3 bounds x 5 interface witnesses
  //     x 25 destination witnesses x 4 delivery classes = 99_000
  //
  // The source axis went 10 -> 11 when `fe80::/64` became a seeded on-link
  // prefix: `fe80:1234::1` is inside the link-local address TYPE and outside the
  // seeded prefix, and without it no case in this space could tell a `/64` seed
  // from a `/10` one.
  //
  // The previous space was 95_040 = 10 x 6 x 3 x (3 pkt_ifaces x 2 reported)
  // x 22 destinations x 4. The interface axis went 6 -> 5 because two of the six
  // pairs were duplicates the rule could never distinguish and one state
  // (`Declined`) was unreachable through the pair; the destination axis went
  // 22 -> 25 because one `None` became three distinct absences and one new
  // literal (`::ffff:224.0.0.251`) was added.
  assert_eq!(
    cases, 99_000,
    "the enumerated space changed size; update the arithmetic above with it"
  );

  // Invariants whose subject exists in both families: each must have fired for
  // both, or half the rule went unprobed.
  for (fired, what) in [
    (contradicted_fired, "contradicted witness"),
    (absent_iface_fired, "a LOST interface witness"),
    (
      absent_iface_degrades_fired,
      "a declined or blind interface witness, which must NOT refuse",
    ),
    (dst_lost_fired, "a LOST destination witness"),
    (degraded_admit_fired, "a degraded admission"),
    (residual_refusal_fired, "the residual refusal"),
    (in_prefix_fired, "in-prefix source at the host-address arm"),
    (nothing_left_fired, "nothing left to admit on"),
    (
      unproven_is_collected_only_fired,
      "an unproven link deciding on the collected prefixes alone",
    ),
    (unbound_fired, "unbound endpoint"),
    (coarse_flag_fired, "no destination, coarse multicast flag"),
    (
      broadcast_delivery_fired,
      "no destination, broadcast delivery, against an admitting source",
    ),
    (
      group_arm_fired,
      "our group destination, SCOPED to the bound link",
    ),
    (
      unscoped_group_fired,
      "our group destination with nothing scoping it, which takes the source arm",
    ),
    (arm_two_fired, "a destination this endpoint holds"),
    (
      loopback_block_fired,
      "the RFC 1122 loopback block, where the enumeration did not name it",
    ),
    (no_arm_fired, "a destination this endpoint does not hold"),
    (empty_snapshot_fired, "empty-snapshot fallback"),
    (
      empty_snapshot_named_fired,
      "empty-snapshot arm refusing a class the address decides",
    ),
    (foreign_group_fired, "foreign multicast destination"),
    (unspecified_dst_fired, "unspecified destination"),
    (neighbour_dst_fired, "a neighbour's address"),
  ] {
    assert!(
      fired.both(),
      "invariant did not fire for both families over {cases} cases \
       (v4 {}, v6 {}): {what}",
      fired.v4,
      fired.v6
    );
  }
  // Classes that exist only in IPv4. `v6 == 0` is asserted as hard as `v4 > 0`:
  // a counter keyed off the SOURCE's family records a phantom IPv6 firing here
  // for every IPv6 source paired with an IPv4-only destination, and `both()`
  // then passes with no IPv4-destination coverage left at all. That is the
  // mis-keying this half exists to catch.
  for (fired, what) in [
    (limited_broadcast_fired, "255.255.255.255"),
    (directed_broadcast_fired, "192.168.1.255"),
    (non_default_broadcast_fired, "192.168.1.200"),
    (loopback_broadcast_fired, "127.255.255.255"),
    (martian_fired, "240.0.0.1"),
  ] {
    assert!(
      fired.only_v4(),
      "an IPv4-only destination class must fire for IPv4 and NEVER for IPv6 \
       over {cases} cases (v4 {}, v6 {}): {what}",
      fired.v4,
      fired.v6
    );
  }
  // An IPv4-MAPPED destination is an IPv6 address carrying an IPv4 one, so it
  // is keyed to IPv6 — and `v4 == 0` is asserted as hard as `v6 > 0` for the
  // same reason the IPv4-only list asserts the mirror: a counter that fires for
  // the other family is keyed off something other than the destination.
  assert!(
    v4_mapped_fired.only_v6(),
    "the IPv4-mapped class must fire for IPv6 and NEVER for IPv4 over {cases} \
     cases (v4 {}, v6 {})",
    v4_mapped_fired.v4,
    v4_mapped_fired.v6
  );
  // The seeded on-link prefix is IPv6's and IPv6's alone. RFC 5942 is an IPv6
  // document and IPv4's model has no default on-link prefix, so a firing keyed
  // to an IPv4 source would mean the seed had leaked into `169.254.0.0/16` —
  // which `an_unwitnessed_ipv4_link_local_source_is_refused` covers at a point
  // and this covers over the whole space.
  assert!(
    seeded_link_local_fired.only_v6(),
    "the seeded `fe80::/64` must fire for IPv6 and NEVER for IPv4 over {cases} \
     cases (v4 {}, v6 {})",
    seeded_link_local_fired.v4,
    seeded_link_local_fired.v6
  );
}

/// One link of the enumeration above: the snapshot a driver would hand
/// [`BoundLink::new`], paired with the addresses that snapshot HOLDS.
///
/// The pair is the point. The right-hand list is written from the same named
/// constants as the left, and it — never `subnets`, never `is_bound_address` —
/// is what every destination invariant reads, so an invariant cannot come to
/// agree with production by computing what production computes.
type EnumeratedLink = (&'static [(IpAddr, u8)], &'static [IpAddr]);

/// Per-family firing count for one invariant of the enumeration above.
#[derive(Default, Clone, Copy)]
struct Fired {
  v4: u32,
  v6: u32,
}

impl Fired {
  fn hit(&mut self, is_v6: bool) {
    // Saturating because this crate forbids panicking arithmetic; the counts are
    // only ever compared against zero, so a saturated value says what it needs
    // to.
    if is_v6 {
      self.v6 = self.v6.saturating_add(1);
    } else {
      self.v4 = self.v4.saturating_add(1);
    }
  }

  /// Whether the invariant's precondition was reached for BOTH families. One
  /// family alone leaves the other half of the rule unprobed, which a
  /// whole-space counter cannot tell you.
  fn both(&self) -> bool {
    self.v4 > 0 && self.v6 > 0
  }

  /// Whether an IPv4-ONLY class fired for IPv4 and for nothing else. The second
  /// half is not pedantry: a firing recorded against IPv6 for a destination that
  /// has no IPv6 form means the counter is keyed off something other than the
  /// destination, and every guarantee it was carrying is void.
  fn only_v4(&self) -> bool {
    self.v4 > 0 && self.v6 == 0
  }

  /// The mirror of [`Fired::only_v4`], for a class that exists only in the IPv6
  /// form — an IPv4-MAPPED destination is one.
  fn only_v6(&self) -> bool {
    self.v6 > 0 && self.v4 == 0
  }
}

// ── three counterexamples to a staged decision described as a table ─────────
//
// A table over "provenance" and "destination evidence" reads as though those
// two facts select a behaviour. They do not: this is a staged decision, and
// several stages return before the destination is ever examined. Each case
// below is a combination the table gets wrong, kept as a test so the prose
// cannot drift back into one.

#[test]
fn a_witnessed_datagram_still_answers_to_the_destination_and_the_prefix() {
  // What the removed hop-limit shortcut used to skip. A witnessed datagram at a
  // conforming TTL was admitted before either §11 arm was read, so a witnessed
  // OUT-OF-PREFIX unicast was admitted where §11 expects a receiver to ignore
  // it. There is no TTL input any more, and the arms decide.
  assert!(
    !admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // The same witnessed datagram addressed to the group is admitted, because §11
  // says a group destination is local-link origin regardless of source.
  assert!(
    admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Witnessed(V4_GROUP),
      None,
      nic(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // And in-prefix unicast is admitted by the unicast arm.
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

#[test]
fn an_expected_but_missing_interface_refuses_before_the_group_arm() {
  // The case a two-valued "provenance absent" hides: absence is not one
  // condition. A path that CAN report an interface and returned zero — a
  // missing or truncated PKTINFO cmsg — is a failed proof, and the boundary
  // returns at the interface stage. So a perfectly valid group response is
  // refused before §11's group arm is consulted at all.
  for dst in [Some(V4_GROUP), Some(V6_GROUP), None] {
    for flag in [None, Some(LinkDelivery::Multicast)] {
      assert!(
        !admits_ingress(
          peer(OFF_SUBNET_V4),
          dstw(dst),
          flag,
          nic(BOUND, &SUBNETS),
          IfaceWitness::Lost
        )
        .is_admit(),
        "a capable path reporting index 0 must fail closed at the interface \
         stage, whatever the destination says"
      );
    }
  }
  // The SAME datagram on a path that reports no interface is judged somewhere
  // else entirely — identical provenance value, different stage, decided by the
  // capability, which the table did not carry. `Lost` returns AT the interface
  // stage; `Blind` passes it and lets §11's own arms decide.
  //
  // Which arm is a second question and it moved. Nothing scoped this datagram to
  // the bound link, so §11 arm one's "regardless of source IP address" exemption
  // is WITHHELD and the source arm decides instead — and this source is
  // off-prefix, so it refuses. The two refusals are not the same refusal, and
  // naming both is what keeps this test's subject (the stage, not the verdict)
  // legible now that the group arm has a precondition.
  assert_eq!(
    admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Witnessed(V4_GROUP),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Lost
    ),
    Verdict::Refuse(Refuse::LinkWitnessLost),
    "a failed proof returns at the interface stage, before §11 is consulted"
  );
  assert_eq!(
    admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Witnessed(V4_GROUP),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind
    ),
    Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink),
    "an absent capability passes the interface stage and reaches §11, which \
     withholds arm one's exemption for want of link scoping and applies the \
     source arm — named apart from a plain off-link source so the availability \
     cost of the scoping is countable"
  );
  // And the same datagram from an ON-prefix source is ADMITTED there, which is
  // what makes the line above a withheld privilege rather than a refusal: the
  // interface stage let it through and §11's source arm took it.
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(V4_GROUP),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind
    ),
    Verdict::Admit(Admit::UnscopedMdnsGroup),
    "withholding arm one is not refusing: the source arm still admits"
  );
}

/// §11 arm one's *"regardless of source IP address"* exemption is granted only
/// to a datagram something SCOPED to the bound link — and withholding it costs
/// the datagram arm one and nothing else.
///
/// # What the exemption is, and why it alone needs scoping
///
/// Every other admission this rule makes weighs something: an address this
/// endpoint holds, a source inside a prefix it carries. Arm one weighs nothing
/// at all — the RFC is explicit that a group destination is *"necessarily deemed
/// to have originated on the local link, regardless of source IP address"*, and
/// calls that essential. So arm one is the one place where "did this reach us on
/// OUR link" is the entire remaining question, and this crate's scoping of the
/// RFC's "a local link" to "the link this endpoint bound" is the only thing that
/// answers it. Granted to a datagram nothing scoped, arm one admits a
/// wildcard-bound socket's copy of another NIC's group traffic straight into the
/// cache and §9 conflict handling.
///
/// # The pair, not the cmsg
///
/// The condition is a WITNESSED destination beside an unscoped link, and it
/// arises three ways: the BSD `IP_RECVDSTADDR`/`IP_RECVIF` split delivering one
/// cmsg and not the other, a Linux/Android/Apple `IP_PKTINFO` carrying a zero
/// `ipi_ifindex`, and `IPV6_PKTINFO` the same way. A rule enforced at one
/// decoder closes one of those. This one is stated in `admits_ingress`, over the
/// witnesses every receive path already hands in.
///
/// # Withholding is not refusing, and it is not erasing
///
/// The datagram takes exactly the arm it would have taken with no destination
/// witness at all: the coarse [`LinkDelivery`] where the target binds one, and
/// §11's source arm otherwise. So an on-prefix sender is still admitted, and so
/// is an off-prefix one wherever `MSG_MCAST` exists — under
/// [`Admit::UnscopedMdnsGroup`], countable apart from arm one. Sending this
/// square straight to the source arm made it REFUSE what the strictly
/// less-informed square beside it ADMITS, which is asserted against below.
///
/// And the destination is still READ. An earlier fix withheld the privilege by
/// rewriting the witness to `Declined` at one receive path, which threw away the
/// address every negative class is decided by and let a foreign group through
/// the coarse arms. **Only a destination that IS an mDNS group takes the
/// unscoped arm** — a foreign group, an IPv4 broadcast and a destination this
/// endpoint does not hold are matched by the arms below it and refused BY NAME,
/// with the coarse flag never consulted. That is asserted last, under both
/// delivery regimes, from a source the source arm would have admitted.
#[test]
fn an_unscoped_group_destination_does_not_take_arm_ones_exemption() {
  // Nothing names the link on either of these, and the endpoint HAS one bound.
  for iface in [IfaceWitness::Declined, IfaceWitness::Blind] {
    for group in [V4_GROUP, V6_GROUP] {
      // FreeBSD/DragonFly, and every target that binds no `MSG_MCAST`: the
      // unscoped group reaches §11's source arm, and an off-prefix sender is
      // REFUSED there. This is the availability residual, named so it is
      // countable rather than hidden inside `SourceOffLink`.
      assert_eq!(
        admits_ingress(
          peer(OFF_SUBNET_V4),
          DestinationWitness::Witnessed(group),
          None,
          nic(BOUND, &SUBNETS),
          iface
        ),
        Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink),
        "with no coarse flag an unscoped group takes the source arm, and this \
         source is off-prefix: {group:?} {iface:?}"
      );
      // OpenBSD/NetBSD: the same datagram is ADMITTED, because the coarse flag
      // is worth here exactly what it is worth to a datagram with no
      // destination witness at all. Sending this square to the source arm made
      // it REFUSE what the strictly less-informed square beside it ADMITS —
      // punishing partial evidence — and an attacker who can drop one cmsg can
      // drop both, so that refusal stopped nobody and taxed legitimate peers.
      // It is `UnscopedMdnsGroup`, never `MdnsGroup`: the flag does not buy
      // arm one.
      assert_eq!(
        admits_ingress(
          peer(OFF_SUBNET_V4),
          DestinationWitness::Witnessed(group),
          Some(LinkDelivery::Multicast),
          nic(BOUND, &SUBNETS),
          iface
        ),
        Verdict::Admit(Admit::UnscopedMdnsGroup),
        "the coarse multicast flag is worth the same to a witnessed group as to \
         a witness-less datagram: {group:?} {iface:?}"
      );
      // Monotonicity, stated against production's own answer for the square
      // below: an unscoped group must never fare worse than the same datagram
      // with its destination thrown away.
      for flag in [None, Some(LinkDelivery::Multicast)] {
        let more = admits_ingress(
          peer(OFF_SUBNET_V4),
          DestinationWitness::Witnessed(group),
          flag,
          nic(BOUND, &SUBNETS),
          iface,
        );
        let less = admits_ingress(
          peer(OFF_SUBNET_V4),
          DestinationWitness::Declined,
          flag,
          nic(BOUND, &SUBNETS),
          iface,
        );
        assert!(
          more.is_admit() || !less.is_admit(),
          "more evidence must not refuse what less evidence admits: \
           {group:?} {iface:?} {flag:?}"
        );
      }
      for flag in [None, Some(LinkDelivery::Multicast)] {
        // ... and on-prefix it is ADMITTED there, which is what makes the line
        // above a withheld privilege rather than a refusal. The coarse
        // multicast flag changes neither answer: a witnessed destination is
        // finer evidence than a bit that says only "some group".
        assert_eq!(
          admits_ingress(
            on_subnet(),
            DestinationWitness::Witnessed(group),
            flag,
            nic(BOUND, &SUBNETS),
            iface
          ),
          Verdict::Admit(Admit::UnscopedMdnsGroup),
          "withholding is not refusing: {group:?} {iface:?} {flag:?}"
        );
        // The SAME datagram with a witness that names our link takes arm one,
        // off-prefix source and all. The control: the source did not change,
        // the scoping did.
        assert_eq!(
          admits_ingress(
            peer(OFF_SUBNET_V4),
            DestinationWitness::Witnessed(group),
            flag,
            nic(BOUND, &SUBNETS),
            witnessed(BOUND)
          ),
          Verdict::Admit(Admit::MdnsGroup),
          "a scoped group destination still takes arm one verbatim: {group:?}"
        );
      }
      // An endpoint that bound NO interface scopes to nothing, so there is no
      // rule to have failed and the exemption is granted. `hick-smoltcp` runs
      // here permanently; withholding would take arm one from it forever in
      // exchange for no scoping at all.
      assert_eq!(
        admits_ingress(
          peer(OFF_SUBNET_V4),
          DestinationWitness::Witnessed(group),
          None,
          nic(0, &SUBNETS),
          iface
        ),
        Verdict::Admit(Admit::MdnsGroup),
        "an endpoint with no bound interface withholds nothing: {group:?}"
      );
    }

    // An IPv6 source's scope id scopes the datagram on its own, with no cmsg
    // involved — so a v6 group datagram whose PKTINFO the kernel declined still
    // takes arm one when the zone names our link, and is refused outright when
    // it names another. The exemption follows the LINK evidence, whichever
    // witness carried it.
    assert_eq!(
      admits_ingress(
        scoped(LINK_LOCAL, BOUND),
        DestinationWitness::Witnessed(V6_GROUP),
        None,
        nic(BOUND, &SUBNETS),
        iface
      ),
      Verdict::Admit(Admit::MdnsGroup),
      "a scope id is link evidence in its own right: {iface:?}"
    );
    assert_eq!(
      admits_ingress(
        scoped(LINK_LOCAL, OTHER),
        DestinationWitness::Witnessed(V6_GROUP),
        None,
        nic(BOUND, &SUBNETS),
        iface
      ),
      Verdict::Refuse(Refuse::ForeignLink),
      "and a contradicting one refuses before any arm: {iface:?}"
    );

    // THE CLASSIFICATION SURVIVES. Same unscoped square, same in-prefix source
    // the source arm would have admitted — so the refusal is attributable to the
    // destination — and every class is still named. Erasing the witness to
    // withhold the privilege is what this half exists to forbid.
    for (dst, want, what) in [
      (FOREIGN_V4_GROUP, Refuse::ForeignGroup, "LLMNR's IPv4 group"),
      (FOREIGN_V6_GROUP, Refuse::ForeignGroup, "LLMNR's IPv6 group"),
      (
        LIMITED_BROADCAST,
        Refuse::BroadcastAddressed,
        "RFC 919's limited broadcast",
      ),
      (
        NEIGHBOUR_V4_DST,
        Refuse::DestinationNotHeld,
        "a neighbour's address on our own subnet",
      ),
      (
        V4_MAPPED_GROUP_DST,
        Refuse::Ipv4MappedDestination,
        "the IPv4 group wearing a v4-mapped address",
      ),
    ] {
      for flag in [None, Some(LinkDelivery::Multicast)] {
        assert_eq!(
          admits_ingress(
            on_subnet(),
            DestinationWitness::Witnessed(dst),
            flag,
            nic(BOUND, &SUBNETS),
            iface
          ),
          Verdict::Refuse(want),
          "{what}: an unscoped datagram loses arm one and keeps every refusal \
           its destination earns: {iface:?} {flag:?}"
        );
      }
    }
  }
}
#[test]
fn a_scope_id_is_provenance_even_where_no_interface_index_is() {
  // The completion-path square, corrected. A driver whose receive path is a
  // plain `recvfrom` recovers no interface index and no destination — but the
  // peer `sockaddr_in6` it does recover carries `sin6_scope_id`, which every
  // supported platform fills from the receiving interface for a link-local
  // source, Windows included. This module counts a nonzero scope as provenance,
  // so such a path is NOT uniformly provenance-less: link-local IPv6 is
  // witnessed there and everything else is not.
  for reported in [false, true] {
    // Scope names our link: stage 1 passes on it alone, and §11's second arm
    // then admits because the interface carries the matching prefix.
    assert!(
      admits_ingress(
        scoped(LINK_LOCAL, BOUND),
        DestinationWitness::Blind,
        None,
        nic(BOUND, &LL_PREFIXES),
        ifw(0, reported)
      )
      .is_admit()
    );
    // Scope names another: refused at the interface stage, prefix or not.
    assert!(
      !admits_ingress(
        scoped(LINK_LOCAL, OTHER),
        DestinationWitness::Blind,
        None,
        nic(BOUND, &LL_PREFIXES),
        ifw(0, reported)
      )
      .is_admit()
    );
  }
  // A scopeless IPv6 source on the same path has no witness at all, so it lands
  // in the genuinely provenance-less case and answers to the source prefix.
  let global_v6 = peer(OFF_SUBNET_V6);
  assert!(
    !admits_ingress(
      global_v6,
      DestinationWitness::Blind,
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind
    )
    .is_admit()
  );
}

#[test]
fn a_matching_witness_does_not_admit_a_link_local_source_without_a_prefix() {
  // §11 has two arms and a witness is not one of them. A witness settles which
  // LINK a datagram arrived on — stage 1's question — and says nothing about
  // whether the source belongs to a prefix this interface carries.
  //
  // This is the branch that used to return true here, in both families: an
  // interface configured only for `192.168.1.0/24` admitted unicast from
  // `169.254.7.7` and from `fe80::…` purely because the receive index or scope
  // agreed.
  //
  // The IPv6 source below is `fe80:1234::1`, INSIDE `fe80::/10` and outside
  // `fe80::/64`. That is deliberate and it is what keeps this case honest now
  // that `fe80::/64` is a seeded on-link prefix: a well-formed link-local source
  // is admitted here, and it is admitted by that PREFIX rather than by the
  // witness — see `the_link_local_prefix_is_on_link_with_no_assigned_address`
  // for the seed and `a_link_local_source_must_also_match_on_its_scope_id` for
  // the pair of sources that separates the two grounds. An address the seed does
  // not cover still has nothing but the witness behind it, so this case still
  // asks the question it was written to ask.
  let v4_ll = peer(IpAddr::V4(Ipv4Addr::new(169, 254, 7, 7)));
  let v6_ll = scoped(MALFORMED_LINK_LOCAL, BOUND);
  // Each source is paired with the address of ITS OWN family that each link
  // holds, and with the link that DOES carry a prefix covering it, so every
  // assertion below reaches §11's second arm and the prefix is the only thing
  // left to decide it.
  for (src, ours, theirs, their_link, what) in [
    (
      v4_ll,
      UNICAST_V4_DST,
      LL_UNICAST_V4_DST,
      &LL_PREFIXES[..],
      "169.254/16",
    ),
    (
      v6_ll,
      UNICAST_V6_DST,
      MALFORMED_LL_HOST,
      &MALFORMED_LL_LINK[..],
      "fe80::/10 outside fe80::/64",
    ),
  ] {
    assert!(
      !arm_two(src, nic(BOUND, &SUBNETS), witnessed(BOUND)),
      "{what}: a matching witness must not stand in for §11's prefix test"
    );
    assert!(
      !admits_ingress(
        src,
        DestinationWitness::Witnessed(ours),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what}: and the whole boundary must refuse it too"
    );
    // The interface carrying the matching prefix is what admits it — §11's own
    // second arm, and the APIPA case that arm exists to serve. For the IPv6 half
    // that is a link an operator configured `fe80:1234::2/64` on by hand: the
    // COLLECTED list still governs every prefix the seed does not name, which is
    // what makes the seed an addition to this arm rather than a replacement of
    // it.
    assert!(
      admits_ingress(
        src,
        DestinationWitness::Witnessed(theirs),
        None,
        nic(BOUND, their_link),
        witnessed(BOUND)
      )
      .is_admit()
    );
    // A group destination still admits regardless of prefix, as §11 requires.
    assert!(
      admits_ingress(
        src,
        DestinationWitness::Witnessed(V6_GROUP),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
}

#[test]
fn a_multicast_destination_that_is_not_ours_has_no_arm_and_is_refused() {
  // §11 partitions by destination and offers an arm for exactly two of the
  // three kinds. Letting the third fall through to the second admitted an
  // in-prefix packet addressed to LLMNR's group on a comparison §11 scopes to
  // UNICAST destinations — and on Linux that is reachable, because
  // `IP_MULTICAST_ALL` defaults to delivering every globally-joined group to a
  // matching socket, so another process joining it is enough.
  for foreign in [FOREIGN_V4_GROUP, FOREIGN_V6_GROUP] {
    // The source is in-prefix and the witness agrees: everything the unicast
    // arm would have admitted on.
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(foreign),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{foreign} is not an mDNS group, so §11 has no arm that admits it"
    );
    // Not rescued by the coarse flag either, which is a weaker signal than the
    // destination it would be overruling.
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(foreign),
        Some(LinkDelivery::Multicast),
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
  // Ours, same everything else: admitted. So the rejection above is the group
  // and not the source or the interface.
  for ours in [V4_GROUP, V6_GROUP] {
    assert!(
      admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(ours),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
  // And a unicast destination with the same source still reaches the prefix
  // arm, so the partition did not swallow arm two.
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

#[test]
fn a_destination_this_interface_does_not_hold_has_no_section_11_arm() {
  // The whole of the partition's third line, checked against every class that
  // has ever reached §11's source arm by being left out of a list.
  //
  // Each destination is paired with a source the source arm WOULD admit —
  // `on_subnet()`, inside the bound interface's own prefix, or a loopback source
  // on the endpoint whose link the loopback interface IS — and every witness
  // agrees. So the destination is the only thing left that can refuse any of
  // them.
  //
  // Nothing in this test knows what a broadcast, a martian or a group IS. Each
  // address below is a literal, and the only fact any assertion uses is that
  // `SUBNETS` does not contain it.
  for (dst, what) in [
    (LIMITED_BROADCAST, "255.255.255.255, the limited broadcast"),
    (
      DIRECTED_BROADCAST,
      "192.168.1.255, the all-ones host address of 192.168.1.2/24",
    ),
    (
      NON_DEFAULT_BROADCAST,
      "192.168.1.200, a broadcast address only an operator can name",
    ),
    (FOREIGN_V4_GROUP, "224.0.0.252, LLMNR's IPv4 group"),
    (FOREIGN_V6_GROUP, "ff02::1:3, LLMNR's IPv6 group"),
    (UNSPECIFIED_V4_DST, "0.0.0.0"),
    (UNSPECIFIED_V6_DST, "::"),
    (MARTIAN_V4_DST, "240.0.0.1, a martian"),
    (
      NEIGHBOUR_V4_DST,
      "192.168.1.9, a neighbour on our own subnet",
    ),
    (
      NEIGHBOUR_V6_DST,
      "2001:db8:1::9, a neighbour on our own IPv6 prefix",
    ),
  ] {
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what} is not an address this interface holds, so §11 gives it no arm"
    );
    // Not rescued by the coarse flag either, in either direction: a recovered
    // destination outranks it, in all three directions — including
    // `Broadcast`, which is the one value that refuses on its own where no
    // destination was recovered and must not start deciding where one was.
    for flag in [
      Some(LinkDelivery::Multicast),
      Some(LinkDelivery::Unicast),
      Some(LinkDelivery::Broadcast),
    ] {
      assert!(
        !admits_ingress(
          on_subnet(),
          DestinationWitness::Witnessed(dst),
          flag,
          nic(BOUND, &SUBNETS),
          witnessed(BOUND)
        )
        .is_admit(),
        "{what} is refused whatever the coarse flag says"
      );
    }
    // Nor by the loopback exception, which is the SOURCE's: a destination with
    // no arm is refused before the source is consulted at all.
    assert!(
      !admits_ingress(
        peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        DestinationWitness::Witnessed(dst),
        None,
        lo(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what} is refused for a loopback-bound endpoint's own traffic too"
    );
  }
  // The loopback block is the ONE class whose answer depends on which interface
  // this endpoint bound, so it is asserted here rather than in the list above:
  // on a NIC, `127/8` and `::1` are martian destinations and refused, with the
  // same admitting source and the same witnesses. The loopback-BOUND half is
  // `a_loopback_bound_endpoint_holds_the_whole_rfc_1122_block`.
  for dst in LOOPBACK_BLOCK {
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst} is a martian destination on an interface that is not the loopback \
       one, and this endpoint does not hold it"
    );
  }
  // The controls, same everything else: the addresses this interface DOES hold
  // reach the source arm and are admitted, in both families, and so is the
  // group. So the refusals above are the destination and not the source, the
  // subnet or the interface.
  for ours in [UNICAST_V4_DST, UNICAST_V6_DST, V4_GROUP] {
    assert!(
      admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(ours),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{ours} must still be admitted, or the refusals above prove nothing"
    );
  }
}

/// R12's live leak, and the reason this partition is positive rather than
/// subtractive.
///
/// `ip addr add 192.168.1.5/24 broadcast 192.168.1.200` is legal, and the link
/// then delivers `192.168.1.200` to every host on it. A partition that DERIVES a
/// broadcast from `addr/prefix` computes `192.168.1.255`, does not recognise
/// `192.168.1.200`, and hands it to §11's source arm — which admits it, because
/// the source is genuinely inside the prefix. Every in-prefix neighbour could
/// then reach the cache and §8.2 conflict handling with one broadcast datagram.
///
/// The refusal here is provable without knowing what a broadcast is: the
/// interface holds `192.168.1.5` and nothing else, so `192.168.1.200` was not
/// addressed to it.
#[test]
fn an_operator_configured_broadcast_address_is_refused_with_no_arithmetic() {
  let src = on_subnet();
  assert!(
    !admits_ingress(
      src,
      DestinationWitness::Witnessed(NON_DEFAULT_BROADCAST),
      None,
      nic(BOUND, &NON_DEFAULT_BROADCAST_LINK),
      witnessed(BOUND)
    )
    .is_admit(),
    "192.168.1.200 is not an address 192.168.1.5/24 holds, whatever a \
     computation over that prefix would have derived"
  );
  // The derived one is refused for the SAME reason rather than by arithmetic,
  // so closing the leak did not open the case that used to be closed.
  assert!(
    !admits_ingress(
      src,
      DestinationWitness::Witnessed(DIRECTED_BROADCAST),
      None,
      nic(BOUND, &NON_DEFAULT_BROADCAST_LINK),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // The control: the one address this interface does hold, same source, same
  // witnesses — admitted. So the two refusals are the destination and not the
  // source or the link.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(NON_DEFAULT_BROADCAST_HOST),
      None,
      nic(BOUND, &NON_DEFAULT_BROADCAST_LINK),
      witnessed(BOUND)
    )
    .is_admit(),
    "192.168.1.5 IS this interface's address, so §11's second arm decides it"
  );
  // ... and the source arm really is what decides it there: an off-prefix source
  // to the same held address is refused.
  assert!(
    !admits_ingress(
      peer(OFF_SUBNET_V4),
      DestinationWitness::Witnessed(NON_DEFAULT_BROADCAST_HOST),
      None,
      nic(BOUND, &NON_DEFAULT_BROADCAST_LINK),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// A directed broadcast is refused on EVERY link now, not only on the one it
/// belongs to.
///
/// The residual this replaces was real: a directed broadcast was recognised only
/// for a subnet the bound interface carried, because that snapshot was the only
/// thing there was to compute one from, so `192.168.1.255` was a broadcast on a
/// `192.168.1.0/24` link and an ordinary host address everywhere else. A router
/// forwarding some other subnet's directed broadcast onto this link landed in
/// the second case.
///
/// Under the positive rule there is nothing to compute and so nothing that
/// depends on which subnet the link carries: `192.168.1.255` is refused on the
/// APIPA link for exactly the reason it is refused on the `192.168.1.2/24` one.
#[test]
fn a_directed_broadcast_is_refused_whatever_subnet_this_link_carries() {
  let apipa_src = peer(IpAddr::V4(Ipv4Addr::new(169, 254, 3, 9)));
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(DIRECTED_BROADCAST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "on a 192.168.1.2/24 link, 192.168.1.255 is not the address we hold"
  );
  assert!(
    !admits_ingress(
      apipa_src,
      DestinationWitness::Witnessed(DIRECTED_BROADCAST),
      None,
      nic(BOUND, &APIPA),
      witnessed(BOUND)
    )
    .is_admit(),
    "and on a 169.254.0.2/16 link it is not the address we hold either — the \
     old rule admitted this one, because it could not compute a broadcast for a \
     subnet the link does not carry"
  );
  // The control for the second case: the APIPA link's own address, same source,
  // is admitted. So the refusal above is the destination and not the source.
  assert!(
    admits_ingress(
      apipa_src,
      DestinationWitness::Witnessed(LL_UNICAST_V4_DST),
      None,
      nic(BOUND, &APIPA),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // The limited broadcast needs no subnet to be recognised and never did, so it
  // is refused on both links as it always was.
  for subnets in [&SUBNETS[..], &APIPA[..]] {
    assert!(
      !admits_ingress(
        apipa_src,
        DestinationWitness::Witnessed(LIMITED_BROADCAST),
        None,
        nic(BOUND, subnets),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
}

/// The `/31` and `/32` hazard is gone, because the arithmetic it was a hazard in
/// is gone.
///
/// Deriving a broadcast from `addr/prefix` needed `prefix >= 31` excluded, and
/// that exclusion was load-bearing: a `/32`'s all-ones host address IS the
/// interface's own unicast address, and a `/31` is RFC 3021 point-to-point with
/// no broadcast address at all. Get it wrong and a `/32`-configured interface
/// goes deaf to every unicast addressed to it.
///
/// Nothing below consults a prefix length. A `/32` and a `/31` interface admit
/// unicast to the address they hold for the same reason a `/24` one does, and
/// the `/30` case shows the derived broadcast is still refused — as one of the
/// many addresses this interface does not hold, rather than as a broadcast.
#[test]
fn a_short_prefix_needs_no_broadcast_arithmetic() {
  static HOST_32: [(IpAddr, u8); 1] = [(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 32u8)];
  static P2P_31: [(IpAddr, u8); 1] = [(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 31u8)];
  static NET_30: [(IpAddr, u8); 1] = [(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 30u8)];

  // The /32's own address: the case a naive broadcast computation would have
  // refused outright, leaving the interface deaf.
  let host = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
  assert!(
    admits_ingress(
      peer(host),
      DestinationWitness::Witnessed(host),
      None,
      nic(BOUND, &HOST_32),
      witnessed(BOUND)
    )
    .is_admit(),
    "a /32-configured interface must still hear unicast addressed to it"
  );

  // RFC 3021: .4 and .5 are both usable hosts of 198.51.100.4/31, and this
  // interface holds .4. Its peer holds .5, so a datagram addressed to .5 was
  // addressed to the peer — refused here, where the old arithmetic admitted it
  // for want of a broadcast to call it.
  assert!(
    admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
      DestinationWitness::Witnessed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4))),
      None,
      nic(BOUND, &P2P_31),
      witnessed(BOUND)
    )
    .is_admit(),
    "198.51.100.4 is the address this /31 holds, so §11's second arm decides it"
  );
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
      DestinationWitness::Witnessed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
      None,
      nic(BOUND, &P2P_31),
      witnessed(BOUND)
    )
    .is_admit(),
    "198.51.100.5 is the PEER's address on this /31, not ours"
  );

  // The same base address at /30. `.7` is what the old code computed as the
  // broadcast and `.6` is the /30's other host; both are refused now, and for
  // one reason rather than two — neither is an address this interface holds.
  for other in [6u8, 7u8] {
    assert!(
      !admits_ingress(
        peer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
        DestinationWitness::Witnessed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, other))),
        None,
        nic(BOUND, &NET_30),
        witnessed(BOUND)
      )
      .is_admit(),
      "198.51.100.{other} is not the address 198.51.100.4/30 holds"
    );
  }
  // ... and the address it does hold is admitted, so the /30 refusals are the
  // destination and not the prefix length.
  assert!(
    admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
      DestinationWitness::Witnessed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4))),
      None,
      nic(BOUND, &NET_30),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// RFC 1122 §3.2.1.3: a loopback-bound endpoint holds the whole `127.0.0.0/8`
/// block, not the one address the enumeration named.
///
/// The interface is configured with `127.0.0.1`, so that is all `getifs`
/// reports — but that section assigns the entire block as "the internal host
/// loopback address", and a stack looping a datagram back may legitimately
/// carry any of it as the destination. Exact equality refused `127.0.0.2`, which
/// is a real unicast destination for this host and not a broadcast, a martian or
/// a neighbour's address.
///
/// This is also what finally settles `127.255.255.255`, which three review
/// rounds argued over. It is an ordinary member of the block: held, and decided
/// by the source arm like every other loopback destination. The two earlier
/// answers were both wrong — deriving a broadcast from `127.0.0.1/8` invents a
/// capability a loopback interface does not have, and refusing it as "not the
/// one address enumerated" is the reading RFC 1122 rules out.
#[test]
fn a_loopback_bound_endpoint_holds_the_whole_rfc_1122_block() {
  // Every address in the block reaches §11's second arm and is admitted for
  // this endpoint's own loopback traffic — including the two the enumeration
  // never named.
  for dst in LOOPBACK_BLOCK {
    assert!(
      admits_ingress(
        peer(LOOPBACK_V4_ADDR),
        DestinationWitness::Witnessed(dst),
        None,
        lo(BOUND, &LOOPBACK_LINK),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst} is inside 127.0.0.0/8 (or is ::1), so a loopback-bound endpoint \
       holds it whether or not `getifs` reported it"
    );
  }
  // The block holds even when the enumeration named NOTHING of the sort: the
  // rule is the endpoint's binding, not the snapshot's contents.
  assert!(
    admits_ingress(
      peer(LOOPBACK_V4_ADDR),
      DestinationWitness::Witnessed(LOOPBACK_ALT_V4_ADDR),
      None,
      lo(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // Reaching the second arm is NOT admission. The block decides the
  // destination; the source still has to be this endpoint's own traffic or
  // inside a configured prefix, so an off-prefix source to the same
  // block address is refused.
  for dst in LOOPBACK_BLOCK {
    assert!(
      !admits_ingress(
        peer(OFF_SUBNET_V4),
        DestinationWitness::Witnessed(dst),
        None,
        lo(BOUND, &LOOPBACK_LINK),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst}: the block holds the destination, and the SOURCE arm still decides"
    );
  }
  // And the whole widening is scoped to a loopback-BOUND endpoint. On a real
  // NIC every one of these is a martian destination and stays refused, with an
  // admitting source and agreeing witnesses — so nothing an off-link sender can
  // reach gained an arm.
  for dst in LOOPBACK_BLOCK {
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst} on a NIC-bound endpoint is a martian destination"
    );
    // Not even when the NIC-bound endpoint's snapshot literally contains the
    // loopback addresses: `is_loopback()` is the endpoint's binding and the
    // enumeration is not a substitute for it. `127.0.0.1` and `::1` ARE in this
    // snapshot and so are held on their own; the two the block would have added
    // are not.
    if dst != LOOPBACK_V4_ADDR && dst != LOOPBACK_V6_ADDR {
      assert!(
        !admits_ingress(
          peer(LOOPBACK_V4_ADDR),
          DestinationWitness::Witnessed(dst),
          None,
          nic(BOUND, &LOOPBACK_LINK),
          witnessed(BOUND)
        )
        .is_admit(),
        "{dst}: the block is opened by the BINDING, never by the snapshot"
      );
    }
  }
}

/// A loopback destination is decided by the BINDING, and a snapshot that happens
/// to contain one does not open it.
///
/// The fence was `link.is_loopback() && dst.is_loopback()` followed by a
/// fall-through to snapshot equality — which is not "only a loopback binding
/// holds 127/8", it is that OR "the snapshot lists it". A NIC-bound endpoint
/// whose interface carries both `192.168.1.2/24` and `127.0.0.1/8` — one
/// `ifconfig` away, and the ordinary shape of a snapshot read off a host rather
/// than written in a fixture — then held `127.0.0.1` after all, and an in-prefix
/// source reached §11's source arm with a loopback destination on a real NIC.
///
/// Every earlier loopback fixture was loopback-ONLY, so the destination test
/// never got the chance to be wrong: the source-prefix arm refused those cases
/// for its own reasons and the counters passed for the wrong reason. The
/// snapshots below are MIXED for exactly that reason.
#[test]
fn a_mixed_snapshot_does_not_let_a_nic_bound_endpoint_hold_the_loopback_block() {
  // A real dual-stack NIC that also lists the loopback addresses.
  static MIXED: [(IpAddr, u8); 4] = [
    (OUR_V4_ADDR, 24u8),
    (OUR_V6_ADDR, 64u8),
    (LOOPBACK_V4_ADDR, 8u8),
    (LOOPBACK_V6_ADDR, 128u8),
  ];
  // The source is in-prefix and every witness agrees, so the source arm would
  // admit and only the destination test can refuse. `127.0.0.1` and `::1` are
  // EXACT entries of this snapshot, which is what makes this the bypass rather
  // than a repeat of the block test.
  for dst in [LOOPBACK_V4_ADDR, LOOPBACK_V6_ADDR] {
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &MIXED),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst} is in this NIC's snapshot verbatim, and a NIC-bound endpoint must \
       still not hold a loopback destination"
    );
  }
  // The rest of the block, which is not in the snapshot, is refused too — so the
  // rule is the same one for every address in it.
  for dst in [LOOPBACK_ALT_V4_ADDR, LOOPBACK_BROADCAST] {
    assert!(
      !admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &MIXED),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
  // The controls: the same snapshot's NON-loopback addresses are held and reach
  // the source arm, so the four refusals are the loopback class and not the
  // snapshot, the source or the interface.
  for dst in [OUR_V4_ADDR, OUR_V6_ADDR] {
    assert!(
      admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &MIXED),
        witnessed(BOUND)
      )
      .is_admit()
    );
  }
  // ... and the SAME mixed snapshot on a loopback-BOUND endpoint holds the whole
  // block, so the fence swings both ways on the binding alone.
  for dst in LOOPBACK_BLOCK {
    assert!(
      admits_ingress(
        peer(LOOPBACK_V4_ADDR),
        DestinationWitness::Witnessed(dst),
        None,
        lo(BOUND, &MIXED),
        witnessed(BOUND)
      )
      .is_admit(),
      "{dst}: a loopback-bound endpoint holds the block whatever else the \
       snapshot lists"
    );
  }
}

/// A broadcast DELIVERY is refused where no destination was recovered — on
/// OpenBSD/NetBSD, the only exact destination fact left once the destination
/// cmsg is gone. Those two targets witness the destination now, so this is the
/// `Declined` path rather than a permanent square; the flag rides on the message
/// header, so it survives the absence that put the datagram here.
///
/// `MSG_BCAST` says the delivery was neither unicast to an address this host
/// holds nor multicast to a group, which is precisely the class RFC 6762 §11
/// gives no arm to. It needs no address, which is why it can decide here at all.
///
/// The source is in-prefix and every witness agrees in every case below, so the
/// delivery class is the only thing that can refuse.
#[test]
fn a_broadcast_delivery_is_refused_where_no_destination_was_recovered() {
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Blind,
      Some(LinkDelivery::Broadcast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "a datagram the kernel delivered as a broadcast has no §11 arm, and the \
     source prefix must not decide it"
  );
  // The three controls that make the refusal attributable. Same source, same
  // link, same witnesses; only the delivery class differs.
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Blind,
      Some(LinkDelivery::Unicast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "a unicast delivery still takes the source arm, which admits an in-prefix \
     source"
  );
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Blind,
      Some(LinkDelivery::Multicast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "a multicast delivery still takes the group arm"
  );
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Blind,
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "and a target that reports no delivery class at all is unchanged — this is \
     the compio-Windows residual, still open, and where FreeBSD/DragonFly lands \
     for a datagram whose cmsg the kernel declined"
  );
  // It refuses regardless of the source, so it is not a source test wearing a
  // different name: a loopback-bound endpoint's own traffic is refused too.
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Blind,
      Some(LinkDelivery::Broadcast),
      lo(BOUND, &LOOPBACK_LINK),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // And a RECOVERED destination outranks it in both directions: the delivery
  // class only decides where there is no address to decide from.
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(V4_GROUP),
      Some(LinkDelivery::Broadcast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "a recovered group destination is §11's first arm whatever the coarse \
     delivery class says"
  );
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      Some(LinkDelivery::Broadcast),
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// §11's source arm treats every assigned IPv6 prefix as on-link, and assignment
/// and on-link status are INDEPENDENT.
///
/// A router advertising a prefix with **A=1, L=0** tells a host to autoconfigure
/// an address from it and explicitly does NOT put the prefix on-link: reaching
/// any other address in that /64 goes through the router. `collect_local_subnets`
/// records the assigned address with its /64, [`BoundLink::new`] hands that list
/// to the source arm as if it were the interface's on-link prefix list, and a
/// ROUTED source inside the nominal /64 then passes §11's unicast arm.
///
/// This test pins the CURRENT behaviour, which is wrong in the permissive
/// direction, so that the fix has a place to land and cannot be made silently.
/// The removed inbound-TTL check used to mask it on metadata-capable paths,
/// which is why this diff exposes it.
///
/// The other direction — an **L=1, A=0** prefix, on-link but never assigned, so
/// a genuinely on-link peer is refused — is the same root cause and is tracked
/// alongside it. [`BoundLink::with_onlink_prefixes`] is the constructor both
/// fixes use; nothing populates it yet.
///
/// **`fe80::/64` is no longer one of the two.** It is seeded as a constant, so
/// neither direction can reach it — see
/// `the_link_local_prefix_is_on_link_with_no_assigned_address`. What is pinned
/// here is the RA/route half that remains: every prefix a router advertises, and
/// every prefix a host takes an address from, still arrives at this boundary as
/// an assigned address or not at all.
#[test]
fn an_assigned_ipv6_prefix_is_treated_as_on_link_which_it_need_not_be() {
  // The shape an A=1, L=0 advertisement leaves behind: one address, and a /64
  // the host may NOT assume is on-link.
  const AUTOCONF_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xa1c, 0, 0, 0, 0, 2));
  static AUTOCONF: [(IpAddr, u8); 1] = [(AUTOCONF_ADDR, 64u8)];
  // A source elsewhere in that /64. With L=0 it is reachable only through the
  // router, so it is NOT on-link and §11's unicast arm should not admit it.
  let routed_peer = peer(IpAddr::V6(Ipv6Addr::new(
    0x2001, 0xdb8, 0xa1c, 0, 0, 0, 0, 99,
  )));
  assert!(
    admits_ingress(
      routed_peer,
      DestinationWitness::Witnessed(AUTOCONF_ADDR),
      None,
      nic(BOUND, &AUTOCONF),
      witnessed(BOUND)
    )
    .is_admit(),
    "KNOWN WRONG, pinned deliberately: assignment is being read as on-link \
     evidence. Fixing it means populating `BoundLink::with_onlink_prefixes` \
     from a real on-link source and flipping this assertion to `!`"
  );
  // What the fix changes, and what it must NOT change: with the two lists
  // supplied separately, the same source is refused while the destination test
  // is untouched — the destination is still held, so this is the source arm
  // moving and nothing else.
  static NO_ONLINK_PREFIX: [(IpAddr, u8); 0] = [];
  assert!(
    !admits_ingress(
      routed_peer,
      DestinationWitness::Witnessed(AUTOCONF_ADDR),
      None,
      BoundLink::with_onlink_prefixes(BOUND, false, &AUTOCONF, &NO_ONLINK_PREFIX),
      witnessed(BOUND)
    )
    .is_admit(),
    "with the on-link list supplied separately and empty, the routed source is \
     refused — so the split is what the fix needs and the destination side is \
     unaffected"
  );
  // The destination side really is unaffected: an address NOT in `local_addrs`
  // is still refused no matter what the on-link list says, so the two roles
  // cannot be confused by the new constructor either.
  assert!(
    !admits_ingress(
      routed_peer,
      DestinationWitness::Witnessed(NEIGHBOUR_V6_DST),
      None,
      BoundLink::with_onlink_prefixes(BOUND, false, &AUTOCONF, &AUTOCONF),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// `fe80::/64` is on-link on every interface, and no assigned address is
/// required for it — the half of RFC 5942 this crate does close.
///
/// RFC 5942 §3: *"In IPv6, by default, a host treats only the link-local prefix
/// as on-link."* RFC 4861's Prefix List definition gives it no expiry: *"The
/// link-local prefix is considered to be on the prefix list with an infinite
/// invalidation timer regardless of whether routers are advertising a prefix for
/// it."*
///
/// Before the seed, a link-local peer was admitted only because `getifs`
/// happened to report the interface's own link-local address at a `/64`, which
/// is RFC 5942 §4 rule 1's forbidden inference — *"The assignment of an IPv6
/// address … MUST NOT implicitly cause a prefix derived from that address to be
/// treated as on-link"* — landing on the right answer by luck. The three shapes
/// below are where that luck runs out, and each is an ordinary host:
///
/// * a DHCPv6 host, whose address is commonly reported as a `/128`, so the
///   derived prefix matched only the one peer holding our own address;
/// * an interface with no IPv6 link-local address of its own to derive from;
/// * an interface whose enumeration failed, which reports nothing at all.
///
/// The cost of getting this wrong is not "all IPv6 dropped" — the common mDNS
/// path is a group destination, which takes §11's first arm regardless of source
/// — but §11 unicast RESPONSES, which is what a QU query asks for, and the
/// FreeBSD/DragonFly square that PR #88 routes to the source arm when the
/// destination witness was withheld.
#[test]
fn the_link_local_prefix_is_on_link_with_no_assigned_address() {
  // A DHCPv6-style host: one global address, and its link-local one reported as
  // a /128 rather than a /64. Both are what several stacks report for an
  // address DHCPv6 handed out, and the /128 is the shape that used to make the
  // derived prefix match only the one peer holding our own address.
  static DHCPV6_128: [(IpAddr, u8); 2] = [(OUR_V6_ADDR, 128u8), (OUR_V6_LL_ADDR, 128u8)];
  // An interface with no IPv6 link-local address at all.
  static NO_LINK_LOCAL: [(IpAddr, u8); 1] = [(OUR_V6_ADDR, 64u8)];
  // And one that enumerated nothing. Its destination arm takes the
  // empty-snapshot fallback, so the destination below is chosen to be one the
  // other two links HOLD and this one cannot contradict.
  static UNENUMERATED: [(IpAddr, u8); 0] = [];

  let peer_ll = scoped(LINK_LOCAL, BOUND);
  for (subnets, what) in [
    (&DHCPV6_128[..], "a /128 link-local report"),
    (&NO_LINK_LOCAL[..], "no link-local address at all"),
    (&UNENUMERATED[..], "an enumeration that failed"),
  ] {
    assert!(
      arm_two(peer_ll, nic(BOUND, subnets), witnessed(BOUND)),
      "{what}: `fe80::/64` is on-link by the subnet model, not by assignment"
    );
    // Through the whole boundary, on §11's unicast arm: the destination is an
    // address the interface holds — except on the unenumerated link, where the
    // empty-snapshot fallback reaches the same source arm.
    assert!(
      admits_ingress(
        peer_ll,
        DestinationWitness::Witnessed(OUR_V6_ADDR),
        None,
        nic(BOUND, subnets),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what}: a §11 unicast response from a link-local peer must be admitted"
    );
    // The square PR #88 made load-bearing: FreeBSD/DragonFly withheld the
    // destination witness, so this datagram takes the source arm with no
    // destination to help it.
    assert!(
      admits_ingress(
        peer_ll,
        DestinationWitness::Declined,
        None,
        nic(BOUND, subnets),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what}: and the degraded square answers the same way"
    );
    // What the seed does NOT do: it is not a link opinion. A peer claiming a
    // different link is still refused at stage 1 on every one of these links.
    assert!(
      !admits_ingress(
        scoped(LINK_LOCAL, OTHER),
        DestinationWitness::Witnessed(OUR_V6_ADDR),
        None,
        nic(BOUND, subnets),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what}: stage 1 still decides which link, seed or no seed"
    );
    // Nor is it a family exemption: a GLOBAL IPv6 source outside every prefix
    // this link carries is refused exactly as before.
    assert!(
      !admits_ingress(
        peer(OFF_SUBNET_V6),
        DestinationWitness::Witnessed(OUR_V6_ADDR),
        None,
        nic(BOUND, subnets),
        witnessed(BOUND)
      )
      .is_admit(),
      "{what}: the seed names one prefix and not a family"
    );
  }
}

/// The seed decides only once stage 1 has ESTABLISHED the link, and where it has
/// not it falls THROUGH rather than refusing.
///
/// This is the one on-link prefix that is not specific to the bound interface.
/// `192.168.1.0/24` is a prefix that interface reports, so matching it is §11's
/// own *"apparently on a local subnet"* evidence — weak and forgeable, which the
/// RFC knows — but it is evidence about THIS link. `fe80::/64` is on every link
/// there has ever been, so matching it says the sender is on SOME link and
/// nothing whatever about whether it is ours.
///
/// Consulted without provenance it would admit a datagram that arrived on
/// another NIC of this same host on a blind or degraded path, purely for being
/// link-local. RFC 4291's *"Routers must not forward any packets with Link-Local
/// source or destination addresses to other links"* does not save that: no
/// router is involved when a datagram is delivered to the wrong interface of the
/// machine it reached.
///
/// # Fall-through, not refusal, and that is what keeps this a pure addition
///
/// On [`LinkProvenance::Unproven`] the collected comparison still runs, so an
/// unprovenanced datagram decides exactly as it did before this prefix existed —
/// including admitting a link-local peer when the interface's OWN enumerated
/// `fe80::<iid>/64` covers it, which is the same-prefix residual this boundary
/// has always carried and not the seed's doing. The gate can therefore only
/// remove admissions the seed added; it can never remove one the collected list
/// was already making.
#[test]
fn the_link_local_seed_needs_the_link_to_have_been_established() {
  let peer_ll = peer(IpAddr::V6(LINK_LOCAL));
  // The pair the whole gate is: same source, same link, same witness — only the
  // provenance differs, and it is passed as a LITERAL so nothing here derives
  // what it is testing. `SUBNETS` carries no link-local prefix, so the seed is
  // the only thing that could admit.
  assert!(
    src_on_local_link(
      peer_ll,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind,
      LinkProvenance::Established
    ),
    "with the link established, `fe80::/64` is an on-link prefix of it"
  );
  assert!(
    !src_on_local_link(
      peer_ll,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind,
      LinkProvenance::Unproven
    ),
    "a prefix that is on EVERY interface cannot stand in for knowing which \
     interface this datagram arrived on"
  );
  // And the fall-through: with the interface's own link-local prefix enumerated,
  // the unprovenanced datagram is admitted by the COLLECTED list exactly as it
  // was before the seed existed. The gate subtracts nothing.
  assert!(src_on_local_link(
    peer_ll,
    nic(BOUND, &LL_PREFIXES),
    IfaceWitness::Blind,
    LinkProvenance::Unproven
  ));
  // Through the whole boundary, on the square that produces `Unproven`: a blind
  // path and a scope-less source, so nothing named the link. The destination is
  // an address each link HOLDS, so only the source arm can decide.
  for (subnets, dst, want, what) in [
    (
      &SUBNETS[..],
      OUR_V6_ADDR,
      false,
      "no link-local prefix enumerated",
    ),
    (
      &LL_PREFIXES[..],
      LL_UNICAST_V6_DST,
      true,
      "the interface's own `fe80::/64`",
    ),
  ] {
    assert_eq!(
      admits_ingress(
        peer_ll,
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, subnets),
        IfaceWitness::Blind
      )
      .is_admit(),
      want,
      "{what}: an unprovenanced link-local source decides on the collected \
       list and on nothing else"
    );
  }
  // The same datagram with a scope id naming our link IS provenanced — that is
  // the shape every supported kernel actually produces for a link-local peer —
  // so the seed decides and the enumeration stops mattering. This is the defect
  // the seed exists for, and it survives the gate intact.
  assert!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(OUR_V6_ADDR),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Blind
    )
    .is_admit(),
    "a scope id is provenance in its own right, and the seed then answers"
  );
}

/// A bound interface of ZERO grants §11 arm one's exemption and does NOT feed
/// the seed, because those are two different facts.
///
/// This is the `iface() == 0` hole, and this branch is what made it matter: on
/// the base commit the source arm read only collected prefixes, so a zero could
/// not admit anything by itself. Give the seed the same value arm one reads and
/// it can — `BoundLink::new(0, false, <no link-local prefix>)` with a
/// `fe80::1%7` source and a held destination went from `Refuse(SourceOffLink)`
/// to `Admit(HeldDestination)`.
///
/// The distinction the type now draws:
///
/// * arm one needs *"nothing here can be foreign"*, and an endpoint that named
///   no link satisfies that vacuously — withholding it would take arm one from
///   every single-link caller forever in exchange for no scoping at all;
/// * the seed needs *"this datagram arrived on OUR link"*, and a zero cannot
///   supply it: `fe80::/64` is on every link, and a binding that names no link
///   is the second absence, not a proof.
///
/// `Unbound` is those two facts kept apart. It also covers two callers this
/// crate cannot tell apart — one structurally single-link, one that could not
/// resolve an index — and gives both the conservative answer, because "I am
/// single-link" is a guarantee no `BoundLink` can check, while "my interface is
/// 7" is one any caller can simply state.
#[test]
fn a_bound_interface_of_zero_grants_arm_one_and_never_the_seed() {
  const OURS: IpAddr = OUR_V6_ADDR;
  // No link-local prefix enumerated, so the seed is the only thing that could
  // admit this source.
  let src = scoped(LINK_LOCAL, 7);
  for iface in [IfaceWitness::Blind, IfaceWitness::Declined, witnessed(7)] {
    assert_eq!(
      admits_ingress(
        src,
        DestinationWitness::Witnessed(OURS),
        None,
        nic(0, &SUBNETS),
        iface
      ),
      Verdict::Refuse(Refuse::SourceOffLink),
      "a zero binding proves no link, so the seed must not answer for it \
       ({iface:?})"
    );
  }
  // Arm one is untouched, which is the whole reason `Unbound` is not `Unproven`:
  // a single-link caller keeps §11's group arm on every one of those squares.
  for iface in [IfaceWitness::Blind, IfaceWitness::Declined, witnessed(7)] {
    assert_eq!(
      admits_ingress(
        src,
        DestinationWitness::Witnessed(V6_GROUP),
        None,
        nic(0, &SUBNETS),
        iface
      ),
      Verdict::Admit(Admit::MdnsGroup),
      "an unbound endpoint can call no link foreign, so arm one still applies \
       ({iface:?})"
    );
  }
  // And the collected list still decides for it exactly as it did before the
  // seed existed — the same fall-through `Unproven` gets.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
      None,
      nic(0, &LL_PREFIXES),
      IfaceWitness::Blind
    )
    .is_admit(),
    "an unbound endpoint that DID enumerate `fe80::/64` admits on that prefix, \
     which is the pre-seed rule and not the seed"
  );
}

/// An unenumerated local-address snapshot paired with retained IPv4 on-link
/// prefixes refuses IPv4 residual destinations conservatively so subnet-directed
/// broadcast (`192.168.1.255`) is never admitted as protocol input.
#[test]
fn a_directed_broadcast_is_refused_under_unenumerated_snapshot_with_ipv4_prefixes() {
  static NO_LOCAL: [(IpAddr, u8); 0] = [];
  static ONLINK: [(IpAddr, u8); 1] = [(OUR_V4_ADDR, 24u8)];
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(DIRECTED_BROADCAST),
      None,
      BoundLink::with_onlink_prefixes(BOUND, false, &NO_LOCAL, &ONLINK),
      witnessed(BOUND)
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld),
    "while local_addrs is unenumerated and IPv4 on-link prefixes remain, an \
     IPv4 residual (including a subnet-directed broadcast) must be refused"
  );
  // Named classes remain classified explicitly on the same link.
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(LIMITED_BROADCAST),
      None,
      BoundLink::with_onlink_prefixes(BOUND, false, &NO_LOCAL, &ONLINK),
      witnessed(BOUND)
    ),
    Verdict::Refuse(Refuse::BroadcastAddressed),
    "the limited broadcast IS named, so an unenumerated snapshot refuses it as BroadcastAddressed"
  );
  // Group arm one is unaffected by the conservative IPv4 residual refusal.
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(V4_GROUP),
      None,
      BoundLink::with_onlink_prefixes(BOUND, false, &NO_LOCAL, &ONLINK),
      witnessed(BOUND)
    ),
    Verdict::Admit(Admit::MdnsGroup),
  );
}

/// A confirmed-empty interface (`LocalAddrs::known(&[])`) holds zero addresses
/// and must NOT take the unenumerated fallback arm, whereas a failed
/// enumeration (`LocalAddrs::unenumerated()`) still takes it for non-IPv4-prefix
/// residuals such as a link-local IPv6 peer on the proven link.
#[test]
fn confirmed_empty_local_addrs_refuses_residual_instead_of_deferring() {
  static EMPTY: [(IpAddr, u8); 0] = [];
  let ll_src = scoped(LINK_LOCAL, BOUND);

  assert_eq!(
    admits_ingress(
      ll_src,
      DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
      None,
      BoundLink::from_parts(BOUND, false, LocalAddrs::known(&EMPTY), &EMPTY),
      witnessed(BOUND),
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld),
    "confirmed-empty local addresses must refuse an unheld unicast destination \
     rather than admitting via UnenumeratedDestination"
  );
  assert_eq!(
    admits_ingress(
      ll_src,
      DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
      None,
      BoundLink::from_parts(BOUND, false, LocalAddrs::unenumerated(), &EMPTY),
      witnessed(BOUND),
    ),
    Verdict::Admit(Admit::UnenumeratedDestination),
    "failed enumeration (unenumerated) still defers the non-IPv4 residual to source_arm"
  );
  // Group arm one still admits regardless of whether local addresses are empty.
  assert_eq!(
    admits_ingress(
      ll_src,
      DestinationWitness::Witnessed(V6_GROUP),
      None,
      BoundLink::from_parts(BOUND, false, LocalAddrs::known(&EMPTY), &EMPTY),
      witnessed(BOUND),
    ),
    Verdict::Admit(Admit::MdnsGroup),
  );
}

/// Per-family enumeration status isolates IPv4 and IPv6 independently:
/// failing IPv6 enumeration never discards IPv4's held address, and failing
/// IPv4 enumeration never lets an unheld IPv6 destination slip into the
/// link-local unenumerated fallback.
#[test]
fn mixed_family_enumeration_isolates_v4_and_v6_independently() {
  static V4_ONLY: [(IpAddr, u8); 1] = [(OUR_V4_ADDR, 24u8)];
  static V6_ONLY: [(IpAddr, u8); 1] = [(OUR_V6_ADDR, 64u8)];

  // Case 1: IPv4 enumerated, IPv6 failed.
  let v4_ok_state = LocalAddrs::with_family_status(&V4_ONLY, true, false);
  assert!(v4_ok_state.v4_enumerated());
  assert!(!v4_ok_state.v6_enumerated());
  assert_eq!(v4_ok_state.as_slice(), V4_ONLY.as_slice());
  let v4_ok_v6_failed = BoundLink::from_parts(BOUND, false, v4_ok_state, &V4_ONLY);
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(OUR_V4_ADDR),
      None,
      v4_ok_v6_failed,
      witnessed(BOUND),
    ),
    Verdict::Admit(Admit::HeldDestination),
    "IPv6 enumeration failure must not discard IPv4's held destination"
  );
  assert_eq!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
      None,
      v4_ok_v6_failed,
      witnessed(BOUND),
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld),
    "IPv4 is enumerated, so an unheld IPv4 destination stays refused"
  );
  assert_eq!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
      None,
      v4_ok_v6_failed,
      witnessed(BOUND),
    ),
    Verdict::Admit(Admit::UnenumeratedDestination),
    "IPv6 failed enumeration, so its link-local residual defers to source_arm"
  );

  // Case 2: IPv4 failed, IPv6 enumerated.
  let v4_failed_v6_ok = BoundLink::from_parts(
    BOUND,
    false,
    LocalAddrs::with_family_status(&V6_ONLY, false, true),
    &V6_ONLY,
  );
  assert_eq!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(LL_UNICAST_V6_DST),
      None,
      v4_failed_v6_ok,
      witnessed(BOUND),
    ),
    Verdict::Refuse(Refuse::DestinationNotHeld),
    "IPv6 IS enumerated, so an IPv4 failure must never let an unheld IPv6 \
     destination fall into the link-local unenumerated fallback"
  );
  assert_eq!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(OUR_V6_ADDR),
      None,
      v4_failed_v6_ok,
      witnessed(BOUND),
    ),
    Verdict::Admit(Admit::HeldDestination),
    "IPv6 held destination stays admitted when IPv4 enumeration failed"
  );
}

/// §11 arm one's withheld path cannot reach the seed, which is PR #88's square
/// and the one this seed must not touch.
///
/// #88 established that the *"regardless of source IP address"* exemption is safe
/// only when something scoped the datagram to the bound link, and routed the
/// unscoped square to §11's source arm — where FreeBSD and DragonFly, which bind
/// no `MSG_MCAST`, land. A seed consulted there would hand the exemption back
/// under another name: every link-local sender would be admitted at a group
/// destination that nothing scoped.
///
/// It cannot, and by construction rather than by care: `unscoped_group_arm` is
/// selected BY [`LinkProvenance::Unproven`] and forwards that same value, so the
/// gate is closed on every path into it.
#[test]
fn the_unscoped_group_path_cannot_reach_the_seed() {
  // The FreeBSD/DragonFly square: our group witnessed, nothing scoped it, and no
  // `MSG_MCAST` to fall back on. `SUBNETS` carries no link-local prefix, so an
  // ungated seed would be the only thing that could admit — and #88's residual
  // is exactly that this refuses.
  assert_eq!(
    admits_ingress(
      peer(IpAddr::V6(LINK_LOCAL)),
      DestinationWitness::Witnessed(V6_GROUP),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Declined
    ),
    Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink),
    "the unscoped group square refuses an off-prefix sender, link-local or not \
     — this is PR #88's residual and the seed must not spend it"
  );
  // Monotonicity, which is the other half of #88: where the kernel DOES report a
  // multicast delivery (OpenBSD/NetBSD), the same square admits — on the flag,
  // as `UnscopedMdnsGroup`, and still not on the seed.
  assert_eq!(
    admits_ingress(
      peer(IpAddr::V6(LINK_LOCAL)),
      DestinationWitness::Witnessed(V6_GROUP),
      Some(LinkDelivery::Multicast),
      nic(BOUND, &SUBNETS),
      IfaceWitness::Declined
    ),
    Verdict::Admit(Admit::UnscopedMdnsGroup)
  );
  // And where something DID scope it, the datagram takes arm one itself. The
  // seed is not consulted there either: arm one weighs no source at all.
  assert_eq!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(V6_GROUP),
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Declined
    ),
    Verdict::Admit(Admit::MdnsGroup)
  );
  // The blind-delivery square below it is likewise untouched: no destination
  // witness, no flag, an unprovenanced link-local source and no link-local
  // prefix enumerated.
  assert_eq!(
    admits_ingress(
      peer(IpAddr::V6(LINK_LOCAL)),
      DestinationWitness::Declined,
      None,
      nic(BOUND, &SUBNETS),
      IfaceWitness::Declined
    ),
    Verdict::Refuse(Refuse::SourceOffLink)
  );
}

/// An empty snapshot excuses only the class the missing enumeration would have
/// decided.
///
/// `collect_local_subnets` collapses a failed read to *nothing collected*, and
/// that is ignorance about which addresses THIS HOST HOLDS. It is not ignorance
/// about what an address IS. Deferring every witnessed destination conflated the
/// two, and with a link-local source admitted by the seed the result was that a
/// transient enumeration failure turned `ff02::1` — the all-nodes group, which
/// §11 gives no arm and which no enumeration was ever consulted about — into
/// protocol input on UDP/5353.
///
/// So the destination is classified first and only the residual defers. Every
/// class below is settled by the address and the binding alone.
#[test]
fn an_empty_snapshot_refuses_the_destination_classes_it_can_still_decide() {
  static NOTHING: [(IpAddr, u8); 0] = [];
  // A source the arm WOULD admit, so nothing but the destination can refuse:
  // link-local, scoped to our link, hence provenanced and covered by the seed.
  let src = scoped(LINK_LOCAL, BOUND);
  for (dst, want, what) in [
    (FOREIGN_V6_GROUP, Refuse::ForeignGroup, "ff02::1:3"),
    (FOREIGN_V4_GROUP, Refuse::ForeignGroup, "224.0.0.252"),
    (
      IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
      Refuse::ForeignGroup,
      "ff02::1, the all-nodes group",
    ),
    (
      LIMITED_BROADCAST,
      Refuse::BroadcastAddressed,
      "255.255.255.255",
    ),
    (
      UNSPECIFIED_V4_DST,
      Refuse::UnspecifiedDestination,
      "0.0.0.0, the IPv4 unspecified address",
    ),
    (
      UNSPECIFIED_V6_DST,
      Refuse::UnspecifiedDestination,
      "the unspecified address",
    ),
    (
      V4_MAPPED_GROUP_DST,
      Refuse::Ipv4MappedDestination,
      "::ffff:224.0.0.251",
    ),
    (
      LOOPBACK_V4_ADDR,
      Refuse::LoopbackDestinationOffLoopbackBinding,
      "127.0.0.1 on a NIC-bound endpoint",
    ),
  ] {
    assert_eq!(
      admits_ingress(
        src,
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &NOTHING),
        witnessed(BOUND)
      ),
      Verdict::Refuse(want),
      "{what}: a failed enumeration is not a reason to stop knowing what an \
       address is"
    );
  }
  // The residual, which is the only class the fallback is for: a syntactically
  // unicast address whose ownership is exactly what could not be read. It still
  // defers, so the fallback that keeps a loopback-bound endpoint hearing its own
  // traffic is untouched.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(NEIGHBOUR_V6_DST),
      None,
      nic(BOUND, &NOTHING),
      witnessed(BOUND)
    )
    .is_admit(),
    "the residual class still defers to the source arm"
  );
  assert!(
    admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      lo(BOUND, &NOTHING),
      IfaceWitness::Lost
    )
    .is_admit(),
    "and a loopback-bound endpoint that could not enumerate still hears itself"
  );
  // The mDNS groups are decided one arm ABOVE this one and are untouched by it.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Witnessed(V6_GROUP),
      None,
      nic(BOUND, &NOTHING),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// The seed is `fe80::/64`, and the 54 bits between the type prefix and the
/// interface identifier are load-bearing.
///
/// RFC 4291 §2.4's table names the link-local unicast TYPE `FE80::/10`, and a
/// note that stops there would seed `/10`. §2.5.6 gives the address its format
/// and fixes what follows the type bits:
///
/// ```text
/// |   10     |
/// |  bits    |         54 bits         |          64 bits           |
/// +----------+-------------------------+----------------------------+
/// |1111111010|           0             |       interface ID         |
/// +----------+-------------------------+----------------------------+
/// ```
///
/// Ten prefix bits and 54 zero bits are one fixed 64-bit value, so a conforming
/// link-local address is exactly a member of `fe80::/64`. RFC 4862 §5.3 forms
/// them the same way: the address is *"formed by combining the well-known
/// link-local prefix FE80::0 \[RFC4291\] (of appropriate length) with an
/// interface identifier"*, and *"The bits in the address to the right of the
/// link-local prefix are set to all zeroes"* before the identifier replaces the
/// rightmost N.
///
/// So a `/10` seed would answer ON-LINK for `fe80:1234::1` — an address no
/// conforming stack autoconfigures or assigns — on 54 bits of claim the subnet
/// model never makes. `/64` is both the correct width and the narrower one,
/// which is the rare case where the two agree; this pins that the narrower one
/// is what shipped.
#[test]
fn the_link_local_seed_is_the_64_bit_prefix_and_not_the_10_bit_block() {
  let inside = scoped(LINK_LOCAL, BOUND);
  let outside = scoped(MALFORMED_LINK_LOCAL, BOUND);
  // Same scope, same witness, same link, same held destination: the ONLY
  // difference is the 54 bits §2.5.6 requires to be zero.
  assert!(arm_two(inside, nic(BOUND, &SUBNETS), witnessed(BOUND)));
  assert!(!arm_two(outside, nic(BOUND, &SUBNETS), witnessed(BOUND)));
  assert!(
    admits_ingress(
      inside,
      DestinationWitness::Witnessed(OUR_V6_ADDR),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit()
  );
  assert!(
    !admits_ingress(
      outside,
      DestinationWitness::Witnessed(OUR_V6_ADDR),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "a `/10` seed would admit this, and `fe80:1234::1` is not an address RFC \
     4291 §2.5.6's format can produce"
  );
  // The boundary of the seed, walked from both sides at the bit that decides it.
  // `fe80:0:0:1::` is the first address outside `fe80::/64` and inside
  // `fe80::/10`; `fe80::ffff:ffff:ffff:ffff` is the last one inside.
  let first_outside = scoped(Ipv6Addr::new(0xfe80, 0, 0, 1, 0, 0, 0, 0), BOUND);
  let last_inside = scoped(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0xffff, 0xffff, 0xffff, 0xffff),
    BOUND,
  );
  assert!(arm_two(last_inside, nic(BOUND, &SUBNETS), witnessed(BOUND)));
  assert!(!arm_two(
    first_outside,
    nic(BOUND, &SUBNETS),
    witnessed(BOUND)
  ));
  // And the seed does not reach the other addresses that share `fe80::`'s first
  // byte or its multicast neighbourhood: `ff02::fb` is a DESTINATION arm and
  // never a source prefix, and `fec0::` (deprecated site-local) is outside both.
  for stray in [
    Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xfe00, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb),
  ] {
    assert!(
      !arm_two(scoped(stray, BOUND), nic(BOUND, &SUBNETS), witnessed(BOUND)),
      "{stray} is not in `fe80::/64`"
    );
  }
}

/// Each of [`BoundLink`]'s two lists is read by exactly one consumer, and this
/// is the case that can tell.
///
/// Splitting the field is worth nothing if both roles still read the same one,
/// and with [`BoundLink::new`] aliasing them no ordinary fixture can detect a
/// swap: every entry is in both lists at once. So this fixture makes them
/// DISJOINT and picks a source and a destination that each match only one:
///
/// * `local_addrs` holds `192.168.1.2/24` and the destination is `192.168.1.2`;
/// * `onlink_prefixes` holds `10.9.0.1/16` and the source is `10.9.0.5`.
///
/// A correct boundary admits: the destination is one of ours, and the source is
/// inside a prefix the interface treats as on-link. Reading `onlink_prefixes`
/// for the destination refuses it, and so does reading `local_addrs` for the
/// source — so this single admit assertion pins both reads at once.
#[test]
fn each_bound_link_list_is_read_by_exactly_one_arm() {
  const ONLINK_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1));
  static LOCAL_ONLY: [(IpAddr, u8); 1] = [(OUR_V4_ADDR, 24u8)];
  static ONLINK_ONLY: [(IpAddr, u8); 1] = [(ONLINK_ADDR, 16u8)];
  let onlink_src = peer(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 5)));
  let link = BoundLink::with_onlink_prefixes(BOUND, false, &LOCAL_ONLY, &ONLINK_ONLY);

  assert!(
    admits_ingress(
      onlink_src,
      DestinationWitness::Witnessed(OUR_V4_ADDR),
      None,
      link,
      witnessed(BOUND)
    )
    .is_admit(),
    "the destination test must read `local_addrs` (which holds 192.168.1.2) \
     and the source arm must read `onlink_prefixes` (which holds 10.9.0.0/16); \
     either read taken from the other list refuses this"
  );
  // The two halves, separately, so a failure above says which read is wrong.
  // A destination in the ON-LINK list but not in `local_addrs` is not ours.
  assert!(
    !admits_ingress(
      onlink_src,
      DestinationWitness::Witnessed(ONLINK_ADDR),
      None,
      link,
      witnessed(BOUND)
    )
    .is_admit(),
    "10.9.0.1 is an on-link prefix's address, not an address we hold"
  );
  // A source in `local_addrs`' prefix but not in the on-link list is not on-link.
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(OUR_V4_ADDR),
      None,
      link,
      witnessed(BOUND)
    )
    .is_admit(),
    "192.168.1.7 is inside an address we hold, which is not the same fact as \
     being inside a prefix this interface treats as on-link"
  );
}

/// A destination the host holds but the enumeration did not report is refused,
/// and the concrete case is anycast.
///
/// Linux carries anycast under `IFA_ANYCAST`, separate from
/// `IFA_ADDRESS`/`IFA_LOCAL`; `getifs` 0.6.1 reads only the latter two, and its
/// Windows backend leaves `FirstAnycastAddress` commented out. So there is no
/// way to put such an address into the snapshot at the pinned version, and a
/// datagram locally delivered to it takes no §11 arm.
///
/// Pinned as a test rather than left in prose because it is a REFUSAL of
/// legitimate traffic: it should fail the day `getifs` grows the accessor and
/// this fixture stops modelling reality, and the assertion says which change
/// that would be.
#[test]
fn a_locally_delivered_address_absent_from_the_snapshot_is_refused() {
  // The shape of the gap: the host answers for this address, the kernel
  // delivered the datagram to us, and the enumeration never mentioned it.
  const ANYCAST_DST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 250));
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(ANYCAST_DST),
      None,
      nic(BOUND, &SUBNETS),
      witnessed(BOUND)
    )
    .is_admit(),
    "an address the host holds but `getifs` 0.6.1 cannot report takes no §11 \
     arm; closing this needs the dependency to surface IFA_ANYCAST, after which \
     it joins `collect_local_subnets` and nothing here changes"
  );
  // ... and the moment it IS in the snapshot, the same datagram is admitted.
  // That is the whole of what the fix requires, asserted so the claim above is
  // not merely an explanation.
  static WITH_ANYCAST: [(IpAddr, u8); 3] = [
    (OUR_V4_ADDR, 24u8),
    (OUR_V6_ADDR, 64u8),
    (ANYCAST_DST, 32u8),
  ];
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(ANYCAST_DST),
      None,
      nic(BOUND, &WITH_ANYCAST),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// A snapshot that enumerated one family and not the other refuses that family's
/// unicast destinations — the second residual, as a test rather than prose.
///
/// `collect_local_subnets` reads each family independently and collapses a
/// failed read to nothing collected, so a snapshot can be non-empty and still
/// have no entry for one family. That is not the EMPTY case: non-empty means an
/// enumeration succeeded, so the fallback does not apply and the missing
/// family's destinations are refused at both arms.
#[test]
fn a_snapshot_missing_one_family_fails_closed_for_that_family_only() {
  // IPv6 read succeeded, IPv4 read did not. The IPv4 destination this endpoint
  // really holds is refused ...
  static V6_ONLY: [(IpAddr, u8); 1] = [(OUR_V6_ADDR, 64u8)];
  assert!(
    !admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &V6_ONLY),
      witnessed(BOUND)
    )
    .is_admit(),
    "a non-empty snapshot is a successful enumeration, so an IPv4 destination \
     missing from it is refused rather than deferred to the source arm"
  );
  // ... and the family that WAS enumerated is unaffected, so this fails closed
  // for one family rather than for the endpoint.
  assert!(
    admits_ingress(
      peer(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 7))),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(BOUND, &V6_ONLY),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // The mirror, so neither family is the special one.
  static V4_ONLY: [(IpAddr, u8); 1] = [(OUR_V4_ADDR, 24u8)];
  assert!(
    !admits_ingress(
      peer(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 7))),
      DestinationWitness::Witnessed(UNICAST_V6_DST),
      None,
      nic(BOUND, &V4_ONLY),
      witnessed(BOUND)
    )
    .is_admit()
  );
  assert!(
    admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &V4_ONLY),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // And it is NOT the empty-snapshot fallback: an empty snapshot for a
  // loopback-bound endpoint admits its own traffic, a half-empty one does not
  // change what the enumerated family answers. Same endpoint, same destination,
  // opposite verdicts — decided by whether anything was enumerated at all.
  assert!(
    admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
      None,
      lo(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit()
  );
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
      None,
      lo(BOUND, &V6_ONLY),
      witnessed(BOUND)
    )
    .is_admit()
  );
}

/// The empty-snapshot decision, and the bound that makes it safe.
///
/// Under the positive rule an empty `subnets()` would otherwise refuse every
/// non-group destination, so a driver whose interface enumeration failed would
/// go silently deaf to all unicast. An empty list is "we could not enumerate",
/// which is not the same fact as "we enumerated and this is not one of ours", so
/// it defers to the source arm — the same reading `arrived_on_bound_interface`
/// gives a bound interface of `0`.
///
/// It is a fallback and not a fail-open, and this is the proof: with no
/// collected prefixes to match, §11's source arm admits a loopback-BOUND
/// endpoint's own traffic and an IPv6 source inside the seeded `fe80::/64`, and
/// refuses everything else — so the fallback cannot admit anything the source
/// arm would not have. A STALE snapshot gets no such treatment — non-empty means
/// the enumeration succeeded — and fails closed for at most
/// `SUBNET_REFRESH_INTERVAL`.
#[test]
fn an_empty_snapshot_defers_to_the_source_arm_which_still_fails_closed() {
  // The first of the two things the fallback admits: a loopback-bound
  // endpoint's own traffic, to a destination nothing could have vouched for.
  for dst in [UNICAST_V4_DST, UNICAST_V6_DST, NEIGHBOUR_V4_DST] {
    assert!(
      admits_ingress(
        peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        DestinationWitness::Witnessed(dst),
        None,
        lo(BOUND, &[]),
        IfaceWitness::Lost
      )
      .is_admit(),
      "an endpoint that could not enumerate its loopback interface must still \
       hear its own traffic ({dst})"
    );
  }
  // And the whole of what it refuses. Every one of these is a source the source
  // arm has nothing to admit on once the prefixes are gone — including the
  // in-prefix source that a populated snapshot admits, which is what shows the
  // fallback is running the source arm rather than skipping it.
  for src in [
    on_subnet(),
    peer(OFF_SUBNET_V4),
    peer(OFF_SUBNET_V6),
    peer(IpAddr::V4(Ipv4Addr::new(169, 254, 3, 9))),
    peer(IpAddr::V6(MALFORMED_LINK_LOCAL)),
  ] {
    assert!(
      !admits_ingress(
        src,
        DestinationWitness::Witnessed(UNICAST_V4_DST),
        None,
        nic(BOUND, &[]),
        witnessed(BOUND)
      )
      .is_admit(),
      "{src}: an empty snapshot admits nothing for a NIC-bound endpoint"
    );
  }
  // The second and last thing it admits, and it is the SEEDED prefix rather than
  // the snapshot: `fe80::/64` is on-link on every interface whether or not the
  // enumeration that failed would have said so (RFC 5942 §3, RFC 4861's Prefix
  // List). A failed enumeration is not evidence about the IPv6 subnet model, so
  // it must not take link-local peers off the air. The refusals above are what
  // keep this bound to two members — and `MALFORMED_LINK_LOCAL` is in that list
  // because the seed is `/64` and not `/10`.
  assert!(
    admits_ingress(
      scoped(LINK_LOCAL, BOUND),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit(),
    "a link-local peer is on-link by the subnet model, not by the snapshot"
  );
  // ... and stage 1 still bounds it, exactly as it bounds the loopback member:
  // the same source claiming a different link is refused before the source arm
  // is reached at all.
  assert!(
    !admits_ingress(
      scoped(LINK_LOCAL, OTHER),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // A loopback SOURCE does not open it either, for an endpoint the loopback
  // interface is not the link of.
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      nic(BOUND, &[]),
      witnessed(BOUND)
    )
    .is_admit()
  );
  // Nor does it survive stage 1: the fallback runs the source arm, and the
  // source arm asks `arrived_on_bound_interface` about a loopback source too.
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      None,
      lo(BOUND, &[]),
      witnessed(OTHER)
    )
    .is_admit()
  );
  // The contrast that makes "empty" the operative fact rather than "small": the
  // SAME destination on a link that DID enumerate — and does not hold it — is
  // refused for the loopback-bound endpoint's own traffic.
  assert!(
    !admits_ingress(
      peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
      None,
      lo(BOUND, &LOOPBACK_LINK),
      IfaceWitness::Lost
    )
    .is_admit(),
    "a non-empty snapshot that does not hold the destination is a verdict, not \
     a failed enumeration"
  );
}

// ── the two absences that are not the same absence ──────────────────────────
//
// RFC 6762 §11 has nothing to say about `MSG_CTRUNC`; these four cases are about
// the INPUT model, and they are the ones the witness split exists for.

/// A witness the KERNEL declined to emit decides exactly as a path that never
/// emits one — the whole of §2's correction, stated as an equality.
///
/// Refusing on a declined cmsg is attacker-triggerable deafness rather than a
/// safety property. Every BSD builds its ancillary mbufs with `M_NOWAIT` and,
/// when `sbcreatecontrol` returns `NULL`, skips the cmsg with no error, no
/// counter and no truncation flag while still delivering the datagram
/// (FreeBSD `kern/uipc_sockbuf.c`, NetBSD `kern/uipc_socket2.c`; XNU is the
/// counter-example and returns `ENOBUFS` instead). Mbuf exhaustion is normally
/// CAUSED by a flood, so a responder that refuses here goes silently deaf
/// exactly while it is under attack — and the fallback it refuses is not a new
/// exposure, it is the standing behaviour of every structurally blind square.
#[test]
fn a_declined_witness_decides_exactly_as_a_blind_one() {
  let sources = [
    on_subnet(),
    peer(OFF_SUBNET_V4),
    peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    peer(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    peer(OFF_SUBNET_V6),
    scoped(LINK_LOCAL, BOUND),
  ];
  let flags = [
    None,
    Some(LinkDelivery::Multicast),
    Some(LinkDelivery::Unicast),
    Some(LinkDelivery::Broadcast),
  ];
  let mut compared = 0u32;
  for src in sources {
    for subnets in [&SUBNETS[..], &LOOPBACK_LINK[..], &[][..]] {
      for link in [nic(BOUND, subnets), lo(BOUND, subnets)] {
        for flag in flags {
          // The destination witness.
          for iface in [
            witnessed(BOUND),
            IfaceWitness::Declined,
            IfaceWitness::Blind,
          ] {
            compared = compared.saturating_add(1);
            assert_eq!(
              admits_ingress(src, DestinationWitness::Declined, flag, link, iface),
              admits_ingress(src, DestinationWitness::Blind, flag, link, iface),
              "a DECLINED destination witness must take the same arm as a BLIND \
               one: {src} {flag:?} {iface:?}"
            );
          }
          // ... and the interface witness, which must split the same way. On the
          // single-PKTINFO paths that is because both halves come off one cmsg;
          // on the BSD IPv4 pair they come off two and can differ per datagram,
          // which makes the symmetry a requirement on the RULE rather than a
          // consequence of how the kernel packaged the facts.
          for dst in [
            DestinationWitness::Witnessed(UNICAST_V4_DST),
            DestinationWitness::Witnessed(V4_GROUP),
            DestinationWitness::Declined,
            DestinationWitness::Blind,
          ] {
            compared = compared.saturating_add(1);
            assert_eq!(
              admits_ingress(src, dst, flag, link, IfaceWitness::Declined),
              admits_ingress(src, dst, flag, link, IfaceWitness::Blind),
              "a DECLINED interface witness must take the same arm as a BLIND \
               one: {src} {dst:?} {flag:?}"
            );
          }
        }
      }
    }
  }
  assert!(compared > 0, "the comparison never ran");
}

/// ... and a witness OUR OWN control buffer lost refuses where a declined one
/// admits. The same datagram, the same link, the same source: only the reason
/// the fact is missing differs, and it is the whole difference.
///
/// Safe to fail closed on precisely because it is not reachable from the wire:
/// `MSG_CTRUNC` says the kernel HAD the fact and this side could not take it,
/// and `CmsgBuf` is sized at 512 bytes against a worst case of about 152.
#[test]
fn a_lost_witness_refuses_where_a_declined_one_admits() {
  let src = on_subnet();
  let link = nic(BOUND, &SUBNETS);

  // The interface half. Nothing else witnesses the link — an IPv4 peer carries
  // no scope id — so the witness is the whole of stage 1's evidence.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Blind,
      None,
      link,
      IfaceWitness::Declined
    )
    .is_admit(),
    "a declined interface witness leaves §11's source arm deciding, and an \
     in-prefix source passes it"
  );
  assert_eq!(
    admits_ingress(
      src,
      DestinationWitness::Blind,
      None,
      link,
      IfaceWitness::Lost
    ),
    Verdict::Refuse(Refuse::LinkWitnessLost),
    "a LOST interface witness fails closed on the same datagram"
  );

  // The destination half, with the link witnessed so stage 1 cannot be what
  // decides either case.
  assert!(
    admits_ingress(
      src,
      DestinationWitness::Declined,
      None,
      link,
      witnessed(BOUND)
    )
    .is_admit(),
    "a declined destination witness leaves §11's source arm deciding"
  );
  assert_eq!(
    admits_ingress(src, DestinationWitness::Lost, None, link, witnessed(BOUND)),
    Verdict::Refuse(Refuse::DestinationWitnessLost),
    "a LOST destination witness fails closed on the same datagram"
  );

  // And a lost destination witness outranks even the coarse multicast flag,
  // which would otherwise admit: `Lost` is a failed proof, and no later stage
  // overturns one.
  assert_eq!(
    admits_ingress(
      src,
      DestinationWitness::Lost,
      Some(LinkDelivery::Multicast),
      link,
      witnessed(BOUND)
    ),
    Verdict::Refuse(Refuse::DestinationWitnessLost),
    "a lost destination witness is not rescued by the delivery class"
  );
}

/// A receive path cannot spell "I do not know" as an interface, and cannot
/// declare itself blind one datagram at a time.
///
/// `Witnessed(0)` is unrepresentable — that is what [`NonZeroU32`] buys — so the
/// pair that used to pass a zero index positionally into the permissive arm has
/// no way to say it any more. And `Blind` comes only from [`IfaceWitness::blind`]
/// / [`DestinationWitness::blind`], never from a per-datagram absence, so a truncated cmsg
/// can never masquerade as a platform that reports nothing.
#[test]
fn a_reporting_path_can_never_mint_a_zero_witness_or_declare_itself_blind() {
  assert_eq!(
    IfaceWitness::from_reporting_path(BOUND, false),
    witnessed(BOUND),
    "a nonzero index is witnessed whatever the truncation flag says"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path(BOUND, true),
    witnessed(BOUND),
    "a recovered index is a recovered index: truncation only matters when it \
     cost us the fact"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path(0, true),
    IfaceWitness::Lost,
    "no index and OUR buffer truncated is a failed proof"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path(0, false),
    IfaceWitness::Declined,
    "no index and no truncation is the kernel declining, NOT a blind path: a \
     capability is declared once and cannot be inferred from one datagram"
  );
  assert_eq!(IfaceWitness::blind(), IfaceWitness::Blind);
  assert_eq!(IfaceWitness::Blind.witnessed_index(), None);
  assert_eq!(IfaceWitness::Lost.witnessed_index(), None);
  assert_eq!(IfaceWitness::Declined.witnessed_index(), None);
  assert_eq!(
    witnessed(BOUND).witnessed_index().map(NonZeroU32::get),
    Some(BOUND)
  );

  let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
  assert_eq!(
    DestinationWitness::from_reporting_path(Some(dst), false),
    DestinationWitness::Witnessed(dst)
  );
  assert_eq!(
    DestinationWitness::from_reporting_path(Some(dst), true),
    DestinationWitness::Witnessed(dst),
    "a recovered destination survives a truncation that cost us something else"
  );
  assert_eq!(
    DestinationWitness::from_reporting_path(None, true),
    DestinationWitness::Lost,
    "no destination and OUR buffer truncated is a failed proof"
  );
  assert_eq!(
    DestinationWitness::from_reporting_path(None, false),
    DestinationWitness::Declined,
    "no destination and no truncation is the kernel declining, not a blind path"
  );
  assert_eq!(DestinationWitness::blind(), DestinationWitness::Blind);
  assert_eq!(DestinationWitness::Blind.witnessed_destination(), None);
  assert_eq!(DestinationWitness::Lost.witnessed_destination(), None);
  assert_eq!(DestinationWitness::Declined.witnessed_destination(), None);
  assert_eq!(
    DestinationWitness::Witnessed(dst).witnessed_destination(),
    Some(dst),
    "and the address comes back out for a log to read"
  );
}

/// A NEGATIVE interface index is an ABSENCE on the same terms as `0`, never a
/// witness near `u32::MAX`.
///
/// The C field is `int`: the Linux uapi declares `int ipi_ifindex` and
/// `int ipi6_ifindex`, and `libc` binds the v4 one as `c_int` on Linux and
/// Android and the v6 one as `c_int` on Android. Read as `u32`, `-1` becomes
/// `4294967295` and mints `Witnessed` for an interface no host has —
/// `arrived_on_bound_interface` would then take that fabrication as the
/// kernel's positive statement, disagree with the bound index and refuse. The
/// sign test therefore lives in the constructor, so every decoder that reads
/// the field gets the same answer.
#[test]
fn a_negative_interface_index_is_an_absence_and_never_a_witness() {
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(-1, false),
    IfaceWitness::Declined,
    "a negative is the kernel naming no usable interface, exactly as `0` is"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(i32::MIN, false),
    IfaceWitness::Declined,
    "and no negative is special: the sign is the whole test"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(-1, true),
    IfaceWitness::Lost,
    "the truncation flag partitions this absence exactly as it partitions `0`"
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(-1, false).witnessed_index(),
    None,
    "so nothing downstream can read an index out of it"
  );

  // Reinterpreting the sign away is what this constructor exists to prevent:
  // the SAME bits through the unsigned door mint a witness for interface
  // 4294967295, which is the outcome the sign test removes.
  assert!(
    IfaceWitness::from_reporting_path((-1i32) as u32, false).is_witnessed(),
    "pins the misreading being avoided, so a revert cannot pass silently"
  );

  // Non-negative indices are untouched: the signed door and the unsigned door
  // agree on every value a kernel actually assigns.
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(0, false),
    IfaceWitness::Declined
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(0, true),
    IfaceWitness::Lost
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(BOUND as i32, false),
    witnessed(BOUND)
  );
  assert_eq!(
    IfaceWitness::from_reporting_path_signed(i32::MAX, false),
    IfaceWitness::from_reporting_path(i32::MAX as u32, false),
    "and the two doors agree across the whole non-negative range"
  );
}

/// An IPv4-MAPPED IPv6 destination is CLASSIFIED, not absorbed.
///
/// `::ffff:224.0.0.251` is the IPv4 mDNS group written as an IPv6 address, and
/// `Ipv6Addr::is_multicast` answers **false** for it: `::ffff:0:0/96` is not
/// `ff00::/8`. A partition that sorted IPv6 destinations into "group" and
/// "everything else" would therefore put an mDNS group into "everything else"
/// and never say so — the exact shape four review rounds kept finding.
///
/// `IPV6_V6ONLY` is set at bind on both Unix and Windows, so nothing here is
/// reachable on this workspace's sockets today. That is a reason to name the
/// class rather than to leave the partition depending on a sockopt three files
/// away for its exhaustiveness.
#[test]
fn an_ipv4_mapped_destination_is_named_rather_than_left_to_the_residual() {
  let mapped_group = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xe000, 0x00fb));
  let mapped_unicast = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0x0102));

  // The premise the classification rests on, stated rather than assumed.
  assert!(
    !matches!(mapped_group, IpAddr::V6(a) if a.is_multicast()),
    "::ffff:224.0.0.251 is not an IPv6 multicast address, which is why it needs \
     an arm of its own"
  );
  assert!(
    !is_mdns_group(mapped_group),
    "and it is not one of §11's two groups either"
  );

  for dst in [mapped_group, mapped_unicast] {
    assert_eq!(
      admits_ingress(
        on_subnet(),
        DestinationWitness::Witnessed(dst),
        None,
        nic(BOUND, &SUBNETS),
        witnessed(BOUND)
      ),
      Verdict::Refuse(Refuse::Ipv4MappedDestination),
      "an IPv4-mapped destination is refused AS one: {dst}"
    );
  }
}

/// The two counters the conformance gaps are measured with, pinned at the
/// verdicts they are supposed to count.
///
/// [`Verdict::is_degraded_admit`] is what makes a datagram admitted with no
/// destination witness visible — a `Declined` cmsg would otherwise be an
/// admission indistinguishable from a fully-witnessed one.
/// [`Verdict::is_residual_refusal`] is the size of what §11 gives no arm and
/// this partition does not name.
///
/// Two more join them here, for the scoping of §11 arm one:
/// [`Verdict::is_unscoped_group_refusal`] is its availability cost — a datagram
/// the RFC says to admit *"regardless of source IP address"*, refused because
/// nothing established which link it arrived on — and
/// [`Verdict::is_unscoped_group_admit`] is the exposure that remains when it is
/// admitted anyway. Each is pinned against the other three so a counter cannot
/// quietly start counting its neighbour's arm.
#[test]
fn the_four_gap_counters_count_exactly_their_own_arms() {
  let link = nic(BOUND, &SUBNETS);

  // A degraded admission: no destination witnessed, source in prefix.
  let degraded = admits_ingress(
    on_subnet(),
    DestinationWitness::Declined,
    None,
    link,
    witnessed(BOUND),
  );
  assert_eq!(degraded, Verdict::Admit(Admit::BlindSourceOnLink));
  assert!(
    degraded.is_degraded_admit(),
    "an admission with no destination witness is a DEGRADED one and must count \
     as such"
  );
  assert!(!degraded.is_residual_refusal());

  // So is the coarse multicast flag: it names no group, so it admits LLMNR's as
  // readily as ours.
  let coarse = admits_ingress(
    on_subnet(),
    DestinationWitness::Blind,
    Some(LinkDelivery::Multicast),
    link,
    witnessed(BOUND),
  );
  assert_eq!(coarse, Verdict::Admit(Admit::BlindMulticastDelivery));
  assert!(
    coarse.is_degraded_admit(),
    "a group admitted on a flag that cannot say WHICH group is degraded too"
  );

  // A fully witnessed admission is NOT degraded, in either arm.
  for (dst, arm) in [
    (DestinationWitness::Witnessed(V4_GROUP), Admit::MdnsGroup),
    (
      DestinationWitness::Witnessed(UNICAST_V4_DST),
      Admit::HeldDestination,
    ),
  ] {
    let full = admits_ingress(on_subnet(), dst, None, link, witnessed(BOUND));
    assert_eq!(full, Verdict::Admit(arm));
    assert!(
      !full.is_degraded_admit(),
      "a witnessed destination is not a degraded admission: {dst:?}"
    );
  }

  // The residual: a destination this endpoint does not hold and that no named
  // class describes.
  let residual = admits_ingress(
    on_subnet(),
    DestinationWitness::Witnessed(NEIGHBOUR_V4_DST),
    None,
    link,
    witnessed(BOUND),
  );
  assert_eq!(residual, Verdict::Refuse(Refuse::DestinationNotHeld));
  assert!(
    residual.is_residual_refusal(),
    "a neighbour's address is the residual, and the counter must see it"
  );
  assert!(!residual.is_degraded_admit());

  // ── the two UNSCOPED-GROUP counters ────────────────────────────────────
  //
  // The availability cost of scoping §11 arm one, and the residual exposure of
  // having a fallback for it at all. Both had to become counters for the same
  // reason the two above did: without them the trade is an argument rather than
  // an observation, and the refusal in particular is what an operator alerts on.
  let unscoped_refused = admits_ingress(
    peer(OFF_SUBNET_V4),
    DestinationWitness::Witnessed(V4_GROUP),
    None,
    link,
    IfaceWitness::Declined,
  );
  assert_eq!(
    unscoped_refused,
    Verdict::Refuse(Refuse::UnscopedGroupSourceOffLink)
  );
  assert!(
    unscoped_refused.is_unscoped_group_refusal(),
    "a group datagram §11 says to admit, refused for want of link scoping, is \
     the availability cost and must be countable"
  );
  // It is NOT the residual refusal: that counter's subject is a destination no
  // named class describes, and this destination is an mDNS group.
  assert!(!unscoped_refused.is_residual_refusal());
  assert!(!unscoped_refused.is_unscoped_group_admit());

  for (flag, why) in [
    (None, "admitted on §11's source arm"),
    (
      Some(LinkDelivery::Multicast),
      "admitted on the coarse multicast flag",
    ),
  ] {
    let unscoped_admitted = admits_ingress(
      on_subnet(),
      DestinationWitness::Witnessed(V4_GROUP),
      flag,
      link,
      IfaceWitness::Declined,
    );
    assert_eq!(unscoped_admitted, Verdict::Admit(Admit::UnscopedMdnsGroup));
    assert!(
      unscoped_admitted.is_unscoped_group_admit(),
      "{why}: an admission with nothing scoping it to the bound link is the \
       residual exposure and must be countable"
    );
    // And NOT a degraded admit: that counter's subject is an admission with no
    // DESTINATION witness, and this destination is witnessed and is ours.
    assert!(
      !unscoped_admitted.is_degraded_admit(),
      "{why}: the destination is witnessed, so this is not a degraded admission"
    );
    assert!(!unscoped_admitted.is_unscoped_group_refusal());
  }

  // Arm one proper is neither: it was scoped, so nothing about it is unscoped.
  let scoped = admits_ingress(
    peer(OFF_SUBNET_V4),
    DestinationWitness::Witnessed(V4_GROUP),
    None,
    link,
    witnessed(BOUND),
  );
  assert_eq!(scoped, Verdict::Admit(Admit::MdnsGroup));
  assert!(!scoped.is_unscoped_group_admit());
  assert!(!scoped.is_unscoped_group_refusal());
  assert!(!scoped.is_degraded_admit());

  // A NAMED refusal is not the residual, however much it looks like one.
  for (dst, reason) in [
    (
      DestinationWitness::Witnessed(FOREIGN_V4_GROUP),
      Refuse::ForeignGroup,
    ),
    (
      DestinationWitness::Witnessed(LIMITED_BROADCAST),
      Refuse::BroadcastAddressed,
    ),
    (
      DestinationWitness::Witnessed(UNSPECIFIED_V4_DST),
      Refuse::UnspecifiedDestination,
    ),
    (
      DestinationWitness::Witnessed(LOOPBACK_V4_ADDR),
      Refuse::LoopbackDestinationOffLoopbackBinding,
    ),
  ] {
    let named = admits_ingress(on_subnet(), dst, None, link, witnessed(BOUND));
    assert_eq!(named, Verdict::Refuse(reason), "{dst:?}");
    assert!(
      !named.is_residual_refusal(),
      "a class with a name of its own must not inflate the residual's count: \
       {dst:?}"
    );
  }
}
