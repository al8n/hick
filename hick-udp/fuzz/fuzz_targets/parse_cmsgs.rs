#![no_main]
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let peer_v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 5353));
  let peer_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 5353));
  let _ = hick_udp::parse_pktinfo_v4(data, 64, peer_v4);
  let _ = hick_udp::parse_pktinfo_v6(data, 64, peer_v6);
});
