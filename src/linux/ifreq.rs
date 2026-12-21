//! Raw Linux/Android `struct ifreq` ioctl helpers.
//!
//! `rustix::net::netdevice` validates interface names as UTF-8 and fails with
//! `Errno::ILSEQ` for valid Linux interfaces whose names contain non-UTF-8
//! bytes. Driving `SIOCGIFNAME`, `SIOCGIFINDEX`, and the Android fallback
//! `SIOCGIFMTU` / `SIOCGIFFLAGS` ioctls directly against `linux_raw_sys::net::ifreq`
//! preserves raw kernel bytes losslessly across every Linux and Android ABI.

use std::io;

use linux_raw_sys::{
  ctypes::{c_char, c_int},
  net::{ifreq, IFNAMSIZ},
};
use rustix::{
  fd::BorrowedFd,
  ioctl::{self, Opcode, Updater},
};

#[cfg(target_os = "android")]
use super::Flags;
use crate::InterfaceName;

const IF_NAMESIZE: usize = IFNAMSIZ as usize;

// Stable Linux UAPI opcodes (include/uapi/linux/sockios.h). Identical across
// every Linux architecture supported by `linux-raw-sys`.
const SIOCGIFNAME: Opcode = 0x8910;
#[cfg(target_os = "android")]
const SIOCGIFFLAGS: Opcode = 0x8913;
#[cfg(target_os = "android")]
const SIOCGIFMTU: Opcode = 0x8921;
const SIOCGIFINDEX: Opcode = 0x8933;

#[inline]
fn zeroed_ifreq() -> ifreq {
  // SAFETY: `linux_raw_sys::net::ifreq` is a C ABI struct of integer, byte,
  // and union fields for which all-zero bytes are a valid bit pattern.
  // Zeroing the whole struct guarantees no uninitialized union padding crosses
  // the kernel ioctl boundary.
  unsafe { core::mem::zeroed() }
}

fn ifreq_for_name(name: &[u8]) -> io::Result<ifreq> {
  if name.contains(&0) {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "interface name contains interior NUL byte",
    ));
  }
  if name.is_empty() || name.len() >= IF_NAMESIZE {
    return Err(rustix::io::Errno::NODEV.into());
  }

  let mut req = zeroed_ifreq();
  // SAFETY: `req` is zero-initialized, `ifr_ifrn.ifrn_name` has length
  // `IF_NAMESIZE`, and `name.len() < IF_NAMESIZE` preserves the trailing NUL.
  unsafe {
    for (dst, &src) in req.ifr_ifrn.ifrn_name.iter_mut().zip(name.iter()) {
      *dst = src as c_char;
    }
  }
  Ok(req)
}

fn decode_ifrn_name(raw: &[c_char; IF_NAMESIZE]) -> Result<InterfaceName, rustix::io::Errno> {
  let nul = raw
    .iter()
    .position(|&ch| ch == 0)
    .ok_or(rustix::io::Errno::INVAL)?;
  let mut bytes = [0u8; IF_NAMESIZE];
  for (dst, &src) in bytes[..nul].iter_mut().zip(raw[..nul].iter()) {
    *dst = src as u8;
  }
  Ok(InterfaceName::from_bytes(&bytes[..nul]))
}

/// Resolves an interface index to its exact raw operating-system name via
/// `SIOCGIFNAME`.
pub(crate) fn index_to_name_raw(sock: BorrowedFd<'_>, index: u32) -> io::Result<InterfaceName> {
  let Ok(ifindex) = c_int::try_from(index) else {
    return Err(rustix::io::Errno::NODEV.into());
  };

  let mut req = zeroed_ifreq();
  req.ifr_ifru.ifru_ivalue = ifindex;

  // SAFETY: `SIOCGIFNAME` is a read/write ioctl expecting `struct ifreq` with
  // `ifr_ifru.ifru_ivalue` set to the interface index; the kernel writes a
  // NUL-terminated name into `ifr_ifrn.ifrn_name`.
  unsafe { ioctl::ioctl(sock, Updater::<SIOCGIFNAME, ifreq>::new(&mut req)) }?;

  // SAFETY: `SIOCGIFNAME` populated `ifr_ifrn.ifrn_name` on success.
  let raw = unsafe { req.ifr_ifrn.ifrn_name };
  decode_ifrn_name(&raw).map_err(Into::into)
}

/// Resolves a raw operating-system interface name to its index via
/// `SIOCGIFINDEX`.
pub(crate) fn name_to_index_raw(sock: BorrowedFd<'_>, name: &[u8]) -> io::Result<u32> {
  let mut req = ifreq_for_name(name)?;

  // SAFETY: `SIOCGIFINDEX` is a read/write ioctl expecting `struct ifreq` with
  // a NUL-terminated `ifr_ifrn.ifrn_name`; the kernel writes the index into
  // `ifr_ifru.ifru_ivalue`.
  unsafe { ioctl::ioctl(sock, Updater::<SIOCGIFINDEX, ifreq>::new(&mut req)) }?;

  // SAFETY: `SIOCGIFINDEX` populated `ifr_ifru.ifru_ivalue` on success.
  let idx = unsafe { req.ifr_ifru.ifru_ivalue };
  u32::try_from(idx).map_err(|_| io::Error::from(rustix::io::Errno::INVAL))
}

/// Reads an interface's link MTU by raw name via `SIOCGIFMTU`.
#[cfg(target_os = "android")]
pub(crate) fn interface_mtu(sock: BorrowedFd<'_>, name: &[u8]) -> io::Result<u32> {
  let mut req = ifreq_for_name(name)?;

  // SAFETY: `SIOCGIFMTU` expects `struct ifreq` with a NUL-terminated
  // `ifr_ifrn.ifrn_name` and writes the MTU `c_int` into `ifr_ifru.ifru_mtu`.
  unsafe { ioctl::ioctl(sock, Updater::<SIOCGIFMTU, ifreq>::new(&mut req)) }?;

  // SAFETY: `SIOCGIFMTU` populated `ifr_ifru.ifru_mtu` on success.
  let mtu = unsafe { req.ifr_ifru.ifru_mtu };
  Ok(u32::try_from(mtu).unwrap_or(0))
}

/// Reads an interface's flags by raw name via `SIOCGIFFLAGS`.
#[cfg(target_os = "android")]
pub(crate) fn interface_flags(sock: BorrowedFd<'_>, name: &[u8]) -> io::Result<Flags> {
  let mut req = ifreq_for_name(name)?;

  // SAFETY: `SIOCGIFFLAGS` expects `struct ifreq` with a NUL-terminated
  // `ifr_ifrn.ifrn_name` and writes the flag bits into `ifr_ifru.ifru_flags`.
  unsafe { ioctl::ioctl(sock, Updater::<SIOCGIFFLAGS, ifreq>::new(&mut req)) }?;

  // SAFETY: `SIOCGIFFLAGS` populated `ifr_ifru.ifru_flags` on success.
  let raw = unsafe { req.ifr_ifru.ifru_flags } as u16;
  Ok(Flags::from_bits_retain(raw as u32))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ifreq_for_name_validates_bounds_and_preserves_non_utf8_bytes() {
    let err = ifreq_for_name(b"").err().unwrap();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NODEV.raw_os_error())
    );

    let err = ifreq_for_name(&[b'a'; IF_NAMESIZE]).err().unwrap();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NODEV.raw_os_error())
    );

    let err = ifreq_for_name(b"eth\0bad").err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let req = ifreq_for_name(b"eth\xff\xfe").unwrap();
    let raw = unsafe { req.ifr_ifrn.ifrn_name };
    let decoded = decode_ifrn_name(&raw).unwrap();
    assert_eq!(decoded.as_str(), None);
    assert_eq!(decoded.as_bytes(), b"eth\xff\xfe");
  }

  #[test]
  fn decode_ifrn_name_rejects_unterminated_buffer() {
    let raw = [b'a' as c_char; IF_NAMESIZE];
    assert_eq!(
      decode_ifrn_name(&raw).unwrap_err(),
      rustix::io::Errno::INVAL
    );
  }
}
