#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![deny(missing_docs)]

#[macro_use]
mod macros;

#[cfg(not(any(linux_like, bsd_like, windows)))]
compile_error!(
  "getifs supports Linux, Android, Apple platforms, FreeBSD, NetBSD, OpenBSD, DragonFly, and Windows"
);

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use default_interfaces::*;
pub use gateway::*;
pub use hardware::HardwareAddr;
pub use hardware_address::{
  Eui64Addr, InfiniBandAddr, MacAddr, ParseEui64AddrError, ParseInfiniBandAddrError,
  ParseMacAddrError,
};
pub use idx_to_name::ifindex_to_name;
pub use ifaddr::*;
pub use ifnet::*;
pub use interface_name::InterfaceName;
pub use interface_query::*;
pub use interfaces::*;
pub use ip_math::*;
/// The `ipnet` crate, which provides the network types wrapped by [`IfNet`],
/// [`Ifv4Net`], and [`Ifv6Net`].
pub use ipnet;
/// Known RFCs for IP addresses, for classifying addresses in the
/// `*_by_filter` queries.
#[doc(inline)]
pub use iprfc as rfc;
/// IP protocol probing: whether the host supports IPv4, IPv6, and
/// IPv4-mapped IPv6.
#[doc(inline)]
pub use iprobe as probe;
pub use local_addrs::*;
pub use mtu::*;
pub use name_to_idx::ifname_to_index;
pub use name_to_iface::{ifname_to_iface, ifname_to_v4_iface, ifname_to_v6_iface};
pub use os::Flags;
/// Compact inline-backed byte and UTF-8 string handles used by [`InterfaceName`].
pub use packvec::{self, Utf8Bytes};
pub use preferred_ip_addrs::*;
pub use private_ip_addrs::*;
pub use public_ip_addrs::*;
pub use route::*;
/// Compact collections returned by the interface, address, gateway, and route
/// queries.
pub use smallvec_wrapper::{SmallVec, TinyVec};

mod default_interfaces;
mod gateway;
mod hardware;
mod idx_to_name;
mod ifaddr;
mod ifnet;
mod interface_name;
mod interface_query;
mod interfaces;
mod ip_math;
mod local_addrs;
mod mtu;
mod name_to_idx;
mod name_to_iface;
mod preferred_ip_addrs;
mod private_ip_addrs;
mod public_ip_addrs;
mod route;
mod utils;

#[cfg(linux_like)]
#[path = "linux.rs"]
mod os;

#[cfg(bsd_like)]
#[path = "bsd_like.rs"]
mod os;

#[cfg(windows)]
#[path = "windows.rs"]
mod os;

#[cfg(all(fuzzing, any(linux_like, bsd_like)))]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod __fuzzing {
  #[cfg(linux_like)]
  pub fn fuzz_netlink_dump(data: &[u8]) {
    super::os::fuzz_netlink_dump(data);
  }

  #[cfg(bsd_like)]
  pub fn fuzz_bsd_parsers(data: &[u8]) {
    super::os::fuzz_bsd_parsers(data);
  }
}

#[cfg(all(test, not(windows)))]
mod tests;

#[allow(dead_code)]
trait Address: Sized {
  fn try_from(index: u32, addr: IpAddr) -> Option<Self>;

  fn try_from_with_filter<F>(index: u32, addr: IpAddr, mut f: F) -> Option<Self>
  where
    F: FnMut(&IpAddr) -> bool,
  {
    if !f(&addr) {
      return None;
    }

    <Self as Address>::try_from(index, addr)
  }

  fn addr(&self) -> IpAddr;

  fn index(&self) -> u32;
}

impl Address for IfAddr {
  #[inline]
  fn try_from(index: u32, addr: IpAddr) -> Option<Self> {
    Some(IfAddr::new(index, addr))
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

impl Address for Ifv4Addr {
  #[inline]
  fn try_from(index: u32, addr: IpAddr) -> Option<Self> {
    match addr {
      IpAddr::V4(ip) => Some(Ifv4Addr::new(index, ip)),
      _ => None,
    }
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr().into()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

impl Address for Ifv6Addr {
  #[inline]
  fn try_from(index: u32, addr: IpAddr) -> Option<Self> {
    match addr {
      IpAddr::V6(ip) => Some(Ifv6Addr::new(index, ip)),
      _ => None,
    }
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr().into()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

#[allow(dead_code)]
trait Net: Sized {
  /// Returns `None` for an address of the wrong family or a prefix length
  /// beyond the family's maximum. The prefix comes from the OS, which can
  /// report an illegal value (Windows uses 255 in `OnLinkPrefixLength`).
  fn try_from(index: u32, addr: IpAddr, prefix: u8) -> Option<Self>;

  fn try_from_with_filter<F>(index: u32, addr: IpAddr, prefix: u8, mut f: F) -> Option<Self>
  where
    F: FnMut(&IpAddr) -> bool,
  {
    if !f(&addr) {
      return None;
    }

    <Self as Net>::try_from(index, addr, prefix)
  }

  fn addr(&self) -> IpAddr;

  fn index(&self) -> u32;
}

impl Net for IfNet {
  #[inline]
  fn try_from(index: u32, addr: IpAddr, prefix: u8) -> Option<Self> {
    IfNet::with_prefix_len(index, addr, prefix).ok()
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

impl Net for Ifv4Net {
  #[inline]
  fn try_from(index: u32, addr: IpAddr, prefix: u8) -> Option<Self> {
    match addr {
      IpAddr::V4(ip) => Ifv4Net::with_prefix_len(index, ip, prefix).ok(),
      _ => None,
    }
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr().into()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

impl Net for Ifv6Net {
  #[inline]
  fn try_from(index: u32, addr: IpAddr, prefix: u8) -> Option<Self> {
    match addr {
      IpAddr::V6(ip) => Ifv6Net::with_prefix_len(index, ip, prefix).ok(),
      _ => None,
    }
  }

  #[inline]
  fn addr(&self) -> IpAddr {
    self.addr().into()
  }

  #[inline]
  fn index(&self) -> u32 {
    self.index()
  }
}

#[allow(dead_code)]
trait Ipv6AddrExt {
  fn is_unicast_link_local(&self) -> bool;

  fn is_unique_local(&self) -> bool;
}

impl Ipv6AddrExt for Ipv6Addr {
  #[inline]
  fn is_unicast_link_local(&self) -> bool {
    (self.segments()[0] & 0xffc0) == 0xfe80
  }

  #[inline]
  fn is_unique_local(&self) -> bool {
    (self.segments()[0] & 0xfe00) == 0xfc00
  }
}

#[inline]
fn ipv4_filter_to_ip_filter<F>(mut f: F) -> impl FnMut(&IpAddr) -> bool
where
  F: FnMut(&Ipv4Addr) -> bool,
{
  move |addr: &IpAddr| match addr {
    IpAddr::V4(ip) => f(ip),
    _ => false,
  }
}

#[inline]
fn ipv6_filter_to_ip_filter<F>(mut f: F) -> impl FnMut(&IpAddr) -> bool
where
  F: FnMut(&Ipv6Addr) -> bool,
{
  move |addr: &IpAddr| match addr {
    IpAddr::V6(ip) => f(ip),
    _ => false,
  }
}

#[inline]
fn local_ip_filter(addr: &IpAddr) -> bool {
  match addr {
    IpAddr::V4(addr) => !(addr.is_loopback() || addr.is_link_local()),
    IpAddr::V6(addr) => !(addr.is_loopback() || Ipv6AddrExt::is_unicast_link_local(addr)),
  }
}

#[allow(dead_code)]
#[inline]
fn is_ipv6_unspecified(addr: [u8; 16]) -> bool {
  u128::from_be_bytes(addr) == u128::from_be_bytes(Ipv6Addr::UNSPECIFIED.octets())
}

// Coverage tests for the `Address` / `Net` trait impls. The wrong-
// family arms of `try_from`, the simple `addr()` / `index()`
// delegations, and the filter / unspecified-address helpers all live
// in this file but are only ever invoked through deeply layered
// platform code paths, so live coverage runs miss them. These
// trivial unit tests give us a direct hit on each arm without
// requiring a particular host network configuration.
#[cfg(test)]
mod address_trait_tests {
  use super::*;
  use ipnet::{Ipv4Net, Ipv6Net};

  fn v4(addr: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(addr))
  }
  fn v6(addr: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(addr))
  }

  #[test]
  fn ifaddr_address_trait() {
    let a = IfAddr::new(7, v4([10, 0, 0, 1]));
    assert_eq!(<IfAddr as Address>::index(&a), 7);
    assert_eq!(<IfAddr as Address>::addr(&a), v4([10, 0, 0, 1]));
    assert!(<IfAddr as Address>::try_from(7, v4([10, 0, 0, 1])).is_some());
    assert!(<IfAddr as Address>::try_from(7, v6([0; 16])).is_some());
  }

  #[test]
  fn ifv4addr_address_trait() {
    let a = Ifv4Addr::new(3, Ipv4Addr::LOCALHOST);
    assert_eq!(<Ifv4Addr as Address>::index(&a), 3);
    assert_eq!(<Ifv4Addr as Address>::addr(&a), v4([127, 0, 0, 1]));
    let made = <Ifv4Addr as Address>::try_from(3, v4([10, 0, 0, 1]));
    assert!(made.is_some());
    // Wrong-family input → None (the `_ => None` arm of the
    // `IpAddr` match in `Address::try_from`).
    let wrong = <Ifv4Addr as Address>::try_from(3, v6([0u8; 16]));
    assert!(wrong.is_none());
  }

  #[test]
  fn ifv6addr_address_trait() {
    let a = Ifv6Addr::new(5, Ipv6Addr::LOCALHOST);
    assert_eq!(<Ifv6Addr as Address>::index(&a), 5);
    assert!(matches!(<Ifv6Addr as Address>::addr(&a), IpAddr::V6(_)));
    let made = <Ifv6Addr as Address>::try_from(5, v6([0u8; 16]));
    assert!(made.is_some());
    // Wrong-family input → None (the `_ => None` arm).
    let wrong = <Ifv6Addr as Address>::try_from(5, v4([10, 0, 0, 1]));
    assert!(wrong.is_none());
  }

  #[test]
  fn ifnet_net_trait() {
    let n = IfNet::with_prefix_len_assert(7, v4([10, 0, 0, 0]), 24);
    assert_eq!(<IfNet as Net>::index(&n), 7);
    assert_eq!(<IfNet as Net>::addr(&n), v4([10, 0, 0, 0]));
    let made = <IfNet as Net>::try_from(7, v4([10, 0, 0, 0]), 24);
    assert!(made.is_some());
  }

  #[test]
  fn ifv4net_net_trait() {
    let net = Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap();
    let n = Ifv4Net::new(1, net);
    assert_eq!(<Ifv4Net as Net>::index(&n), 1);
    assert_eq!(<Ifv4Net as Net>::addr(&n), v4([192, 168, 0, 0]));
    let made = <Ifv4Net as Net>::try_from(1, v4([192, 168, 0, 0]), 16);
    assert!(made.is_some());
    // Wrong-family input → None.
    let wrong = <Ifv4Net as Net>::try_from(1, v6([0u8; 16]), 64);
    assert!(wrong.is_none());
  }

  #[test]
  fn ifv6net_net_trait() {
    let net = Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).unwrap();
    let n = Ifv6Net::new(2, net);
    assert_eq!(<Ifv6Net as Net>::index(&n), 2);
    assert!(matches!(<Ifv6Net as Net>::addr(&n), IpAddr::V6(_)));
    let made = <Ifv6Net as Net>::try_from(2, v6([0u8; 16]), 0);
    assert!(made.is_some());
    // Wrong-family input → None.
    let wrong = <Ifv6Net as Net>::try_from(2, v4([10, 0, 0, 0]), 8);
    assert!(wrong.is_none());
  }

  // OS-reported prefix lengths are untrusted (Windows uses 255 in
  // `OnLinkPrefixLength` for an illegal value): an out-of-range prefix must
  // skip the address rather than panic, while the family maximum stays valid.
  #[test]
  fn ifnet_net_rejects_out_of_range_prefix() {
    assert!(<IfNet as Net>::try_from(1, v4([10, 0, 0, 1]), 33).is_none());
    assert!(<IfNet as Net>::try_from(1, v4([10, 0, 0, 1]), 255).is_none());
    assert!(<IfNet as Net>::try_from(1, v6([0u8; 16]), 129).is_none());
    assert!(<IfNet as Net>::try_from(1, v6([0u8; 16]), 255).is_none());
    let v4_max = <IfNet as Net>::try_from(1, v4([10, 0, 0, 1]), 32).unwrap();
    assert_eq!(v4_max.prefix_len(), 32);
    let v6_max = <IfNet as Net>::try_from(1, v6([0u8; 16]), 128).unwrap();
    assert_eq!(v6_max.prefix_len(), 128);
  }

  #[test]
  fn ifv4net_net_rejects_out_of_range_prefix() {
    assert!(<Ifv4Net as Net>::try_from(1, v4([10, 0, 0, 1]), 33).is_none());
    assert!(<Ifv4Net as Net>::try_from(1, v4([10, 0, 0, 1]), 255).is_none());
    let max = <Ifv4Net as Net>::try_from(1, v4([10, 0, 0, 1]), 32).unwrap();
    assert_eq!(max.prefix_len(), 32);
  }

  #[test]
  fn ifv6net_net_rejects_out_of_range_prefix() {
    assert!(<Ifv6Net as Net>::try_from(1, v6([0u8; 16]), 129).is_none());
    assert!(<Ifv6Net as Net>::try_from(1, v6([0u8; 16]), 255).is_none());
    let max = <Ifv6Net as Net>::try_from(1, v6([0u8; 16]), 128).unwrap();
    assert_eq!(max.prefix_len(), 128);
  }

  #[test]
  fn ipv6addr_ext_classification() {
    // Use UFCS so the calls resolve to the crate's `Ipv6AddrExt`
    // trait impl unambiguously — without this, a future Rust
    // release that stabilises identically-named inherent methods
    // on `Ipv6Addr` would silently shadow our trait and the test
    // would stop covering the crate code it's meant to exercise.
    let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let ula = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1);
    assert!(Ipv6AddrExt::is_unicast_link_local(&ll));
    assert!(Ipv6AddrExt::is_unique_local(&ula));
    assert!(!Ipv6AddrExt::is_unicast_link_local(&Ipv6Addr::LOCALHOST));
    assert!(!Ipv6AddrExt::is_unique_local(&Ipv6Addr::LOCALHOST));
  }

  #[test]
  fn ipvx_filter_to_ip_filter_wrong_family() {
    let mut v4_only = ipv4_filter_to_ip_filter(|_: &Ipv4Addr| true);
    assert!(v4_only(&v4([1, 2, 3, 4])));
    // Wrong family → false (the `_ => false` arm).
    assert!(!v4_only(&v6([0u8; 16])));

    let mut v6_only = ipv6_filter_to_ip_filter(|_: &Ipv6Addr| true);
    assert!(v6_only(&v6([0u8; 16])));
    assert!(!v6_only(&v4([1, 2, 3, 4])));
  }

  #[test]
  fn local_filter_classifies_addresses() {
    // Loopback / link-local are excluded from `local` (the filter is
    // for "interface-local-non-loopback / non-link-local"
    // addresses).
    assert!(!local_ip_filter(&v4([127, 0, 0, 1])));
    assert!(!local_ip_filter(&v6(Ipv6Addr::LOCALHOST.octets())));
    assert!(!local_ip_filter(&v4([169, 254, 1, 1])));
    let mut ll = [0u8; 16];
    ll[0] = 0xfe;
    ll[1] = 0x80;
    assert!(!local_ip_filter(&v6(ll)));
    // Ordinary unicast → kept.
    assert!(local_ip_filter(&v4([10, 0, 0, 1])));
    let mut ula = [0u8; 16];
    ula[0] = 0xfd;
    assert!(local_ip_filter(&v6(ula)));
  }

  #[test]
  fn is_ipv6_unspecified_helper() {
    assert!(is_ipv6_unspecified([0u8; 16]));
    let mut not_unspec = [0u8; 16];
    not_unspec[15] = 1;
    assert!(!is_ipv6_unspecified(not_unspec));
  }
}
