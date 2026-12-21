//! Android interface-enumeration fallback.
//!
//! Android 11+ denies `RTM_GETLINK` to untrusted apps: it requires the
//! SELinux `nlmsg_readpriv` permission, neverallowed for apps targeting
//! API >= 30 (on top of the `bind` denial, b/155595000). The netlink
//! interface dump used on every other Linux target therefore fails with
//! `PermissionDenied`. `RTM_GETADDR` stays permitted, as do the `SIOCGIF*`
//! ioctls on a datagram socket — the same combination bionic's `getifaddrs`
//! and Go's `net` package fall back to.
//!
//! We take the interface indices from the address dump, then fill
//! name / MTU / flags via raw `struct ifreq` ioctls (preserving non-UTF-8
//! interface names losslessly). MAC addresses are privacy-restricted on
//! Android (apps read all-zero), so `mac_addr` is left `None`.
//!
//! Limitation: because the index list comes from the address dump,
//! enumerating *all* interfaces (`interface_table(0)`, i.e. `interfaces()`)
//! on this denied path omits any interface that currently has no address
//! (e.g. a down or freshly-created tunnel interface). There is no permitted
//! alternative for an untrusted app — `/sys/class/net` and `if_nameindex`
//! (which itself uses `RTM_GETLINK`) are equally restricted, and `getifaddrs`
//! is deliberately not used. Looking an interface up by a known index or name
//! (`interface_table(idx)`) goes straight to the ioctl path, so
//! `interface_by_index` / `interface_by_name` are unaffected.
//!
//! Reached only as a fallback from [`super::interface_table`] when the
//! netlink path is denied; Android versions / app domains that still allow
//! `RTM_GETLINK` keep the richer netlink result (including the MAC address).
//!
//! Permission note: the `SIOCGIF*` ioctls are issued on an `AF_INET` datagram
//! socket, and Android gates inet-socket creation on
//! `android.permission.INTERNET`, so this path requires that permission. The
//! device ioctls themselves work on any socket, but moving to a non-INET
//! family would trade the INTERNET requirement for less certain netlink /
//! SELinux-`ioctl` behaviour that can't be verified off-device; any app
//! enumerating interfaces realistically already holds INTERNET, so the
//! `AF_INET` handle is kept and the requirement documented.

use std::{collections::BTreeSet, io};

use rustix::{
  fd::{AsFd, BorrowedFd},
  net::{socket_with, AddressFamily, SocketFlags, SocketType},
};
use smallvec_wrapper::TinyVec;

use super::{
  ifreq::{index_to_name_raw, interface_flags, interface_mtu, name_to_index_raw},
  netlink::{netlink_addr, FilterMode},
};
use crate::{IfNet, Interface};

pub(super) fn interface_table(index: u32) -> io::Result<TinyVec<Interface>> {
  // Datagram socket used purely as an ioctl handle; SIOCGIF* on it is
  // permitted for untrusted_app (unlike RTM_GETLINK). AF_INET creation
  // requires android.permission.INTERNET — see the module-level permission
  // note.
  let sock = socket_with(
    AddressFamily::INET,
    SocketType::DGRAM,
    SocketFlags::CLOEXEC,
    None,
  )?;

  let mut out = TinyVec::new();

  if index != 0 {
    if let Some(ifi) = build_interface(sock.as_fd(), index)? {
      out.push(ifi);
    }
    return Ok(out);
  }

  // `RTM_GETADDR` is permitted even when `RTM_GETLINK` is not; use it to
  // discover the interface indices that currently have an address.
  let addrs = netlink_addr::<IfNet, _>(AddressFamily::UNSPEC, 0, |_| true, FilterMode::Pure)?;
  let mut seen = BTreeSet::new();
  for net in &addrs {
    let idx = net.index();
    if idx != 0 && seen.insert(idx) {
      if let Some(ifi) = build_interface(sock.as_fd(), idx)? {
        out.push(ifi);
      }
    }
  }
  Ok(out)
}

/// Build one [`Interface`] from its index via `SIOCGIFNAME` + `SIOCGIFMTU` +
/// `SIOCGIFFLAGS`.
///
/// Returns `Ok(None)` *only* when the interface vanished between the address
/// dump and these calls (`ENODEV`/`ENXIO`). Any other ioctl failure — a
/// permission denial, a bad opcode, an unsupported call, a transient kernel
/// error — is propagated rather than masked as a zeroed or missing
/// interface, so a real problem can't pass as a successful-but-wrong result.
fn build_interface(sock: BorrowedFd<'_>, index: u32) -> io::Result<Option<Interface>> {
  let name = match index_to_name_raw(sock, index) {
    Ok(n) => n,
    Err(e) if vanished(&e) => return Ok(None),
    Err(e) => return Err(e),
  };

  let mtu = match interface_mtu(sock, name.as_bytes()) {
    Ok(mtu) => mtu,
    Err(e) if vanished(&e) => return Ok(None),
    Err(e) => return Err(e),
  };

  let flags = match interface_flags(sock, name.as_bytes()) {
    Ok(flags) => flags,
    Err(e) if vanished(&e) => return Ok(None),
    Err(e) => return Err(e),
  };

  // Guard against a name being reassigned between the index->name resolution
  // and the by-name SIOCGIF* ioctls (TOCTOU): the ioctls operate by name, so
  // if `index` was deleted and another interface took its name, the MTU/flags
  // just read would belong to that other device. Re-resolve the raw name and
  // require it still maps to the requested index; on mismatch (or a vanished
  // name) treat this index as gone.
  match name_to_index_raw(sock, name.as_bytes()) {
    Ok(i) if i == index => {}
    Ok(_) => return Ok(None),
    Err(e) if vanished(&e) => return Ok(None),
    Err(e) => return Err(e),
  }

  Ok(Some(Interface {
    index,
    mtu,
    name,
    // MAC is privacy-restricted on Android (apps read all-zero), so we do
    // not attempt SIOCGIFHWADDR.
    hardware_addr: None,
    flags,
  }))
}

/// An interface can disappear between the address dump and these per-index
/// lookups (DHCP renewal, VPN connect/disconnect). The kernel reports that
/// as `ENODEV` / `ENXIO`; only those are treated as "skip this index". Every
/// other errno is a real failure that must propagate.
fn vanished(e: &io::Error) -> bool {
  e.raw_os_error()
    .is_some_and(crate::interfaces::is_missing_interface_errno)
}
