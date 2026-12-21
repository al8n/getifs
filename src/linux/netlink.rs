use linux_raw_sys::{
  if_arp,
  netlink::{self, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST},
};
use rustix::net::{
  getsockname, netlink::SocketAddrNetlink, recvfrom, sendto, socket_with, AddressFamily, RecvFlags,
  SendFlags, SocketFlags, SocketType,
};

use smallvec_wrapper::{SmallVec, TinyVec};
#[cfg(any(test, fuzzing))]
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use std::{collections::HashSet, io, mem, net::IpAddr, os::fd::OwnedFd};

use crate::local_ip_filter;

use super::{
  super::{Address, HardwareAddr},
  Flags, Interface, Net,
};

const NLMSG_HDRLEN: usize = mem::size_of::<MessageHeader>();
const NLMSG_ALIGNTO: u32 = netlink::NLMSG_ALIGNTO;
const NLMSG_DONE: u32 = netlink::NLMSG_DONE;
const NLMSG_ERROR: u32 = netlink::NLMSG_ERROR;
const NLMSG_OVERRUN: u32 = netlink::NLMSG_OVERRUN;

const RTM_GETLINK: u32 = netlink::RTM_GETLINK as u32;
const RTM_GETADDR: u32 = netlink::RTM_GETADDR as u32;
const RTM_GETROUTE: u32 = netlink::RTM_GETROUTE as u32;
const RTM_NEWLINK: u32 = netlink::RTM_NEWLINK as u32;
const RTM_NEWADDR: u32 = netlink::RTM_NEWADDR as u32;
const RTM_NEWROUTE: u32 = netlink::RTM_NEWROUTE as u32;
// Nexthop subsystem (Linux 5.3+). Used to resolve RTA_NH_ID on route
// entries that reference an `ip nexthop`-managed indirection.
const RTM_GETNEXTHOP: u32 = netlink::RTM_GETNEXTHOP as u32;
const RTM_NEWNEXTHOP: u32 = netlink::RTM_NEWNEXTHOP as u32;

// `enum` from <linux/nexthop.h> (stable kernel UAPI). linux-raw-sys
// 0.12 doesn't expose these as named constants yet, so spell them out.
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;

const RTA_DST: u16 = netlink::rtattr_type_t::RTA_DST as u16;
const RTA_GATEWAY: u16 = netlink::rtattr_type_t::RTA_GATEWAY as u16;
const RTA_OIF: u16 = netlink::rtattr_type_t::RTA_OIF as u16;
const RTA_PRIORITY: u16 = netlink::rtattr_type_t::RTA_PRIORITY as u16;
const RTA_MULTIPATH: u16 = netlink::rtattr_type_t::RTA_MULTIPATH as u16;
const RTA_SRC: u16 = netlink::rtattr_type_t::RTA_SRC as u16;
// RTA_TABLE carries the full 32-bit table id when it doesn't fit in the
// 8-bit `rtm_table` field (table > 255). Without parsing it we'd treat
// custom policy tables as if they were the main table.
const RTA_TABLE: u16 = netlink::rtattr_type_t::RTA_TABLE as u16;
// RTA_NH_ID indicates the route is installed via an `ip nexthop`
// nexthop-object (resolved by a separate netlink subsystem). Such a
// route carries no inline `RTA_OIF` / `RTA_GATEWAY`, so the walkers
// defer it and resolve the id against an `RTM_GETNEXTHOP` dump (see
// `resolve_nh_id`) rather than letting it fall through the
// `oif == 0` guard.
const RTA_NH_ID: u16 = netlink::rtattr_type_t::RTA_NH_ID as u16;
// RTA_VIA carries a cross-family gateway: an `__kernel_sa_family_t`
// followed by the address payload, used when the nexthop's family
// differs from the route's family (e.g. an IPv4 route via an IPv6
// link-local nexthop). `IpRoute` only models same-family gateways
// (`Ipv4Route::gateway: Option<Ipv4Addr>`, etc.), so we can't faithfully
// represent these — the walker treats RTA_VIA's presence as a marker
// to skip the route, rather than emitting it as a directly-connected
// route (which is what reading only `RTA_GATEWAY` would do).
const RTA_VIA: u16 = netlink::rtattr_type_t::RTA_VIA as u16;
// `RTA_PREF` carries the RFC 4191 router-preference flag (`high` /
// `medium` / `low`) that an IPv6 default route picks up when it's
// installed by an RA. The kernel's IPv6 route selection uses this as
// a tie-breaker between equal-metric defaults — without it, two
// equal-metric defaults (the common dual-router IPv6 setup) are reported
// together, including a backup router the kernel itself would not
// choose for outbound traffic. IPv4 routes never carry the
// attribute; absence falls back to MEDIUM, the documented default,
// so v4 selection is unchanged.
const RTA_PREF: u16 = netlink::rtattr_type_t::RTA_PREF as u16;

// `RTNH_F_*` nexthop flag bits from <linux/rtnetlink.h>. They appear in
// each `struct rtnexthop` of an `RTA_MULTIPATH` list, in the low byte of
// a single-path route's `rtm_flags`, and in a nexthop object's
// `nh_flags`. A nexthop with any of these set is not currently usable:
// the multipath walkers skip such a leg, the default-route walk skips
// such a route, and the nexthop dump marks such an object filtered,
// rather than treat it as live.
const RTNH_F_DEAD: u8 = 1;
const RTNH_F_LINKDOWN: u8 = 16;
const RTNH_F_UNRESOLVED: u8 = 32;

// rtm_type values from <linux/rtnetlink.h> (stable kernel UAPI).
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_THROW: u8 = 9;

// `RTA_CACHEINFO` carries a `struct rta_cacheinfo`. The default-route walk
// reads only its `rta_expires` field (see `rta_expired`).
const RTA_CACHEINFO: u16 = netlink::rtattr_type_t::RTA_CACHEINFO as u16;

const RT_TABLE_MAIN: u16 = netlink::rt_class_t::RT_TABLE_MAIN as u16;
// `route_table` only emits routes from the kernel's standard RPDB
// tables — `local` (255), `main` (254), and `default` (253). These
// are the three the IPv4 default rule chain `0: lookup local; 32766:
// lookup main; 32767: lookup default` consults for every outbound
// packet on a host without custom `ip rule` policy (the IPv6 chain
// stops at `main`), so they reflect "what would the kernel actually
// do for this destination".
//
// Custom policy tables (selected via `ip rule` with fwmark, iif,
// uid, etc.) carry constraints that aren't representable in
// `IpRoute`, so surfacing them would mislead callers — the route
// would look generally usable when the kernel only consults it for
// matching policy rules.
const RT_TABLE_LOCAL: u32 = netlink::rt_class_t::RT_TABLE_LOCAL as u32;
// `RT_TABLE_DEFAULT` (253) is the kernel's last-resort table —
// queried by the IPv4 default rule `32767: from all lookup default`. A
// host with a fallback default route installed there
// (`ip route add default via X table default`) has the kernel route
// real traffic via that entry, so the route walker must include it
// or `route_table()` and best-local selection will silently miss
// the route the kernel would actually use. IPv6 has no such built-in
// rule, so default-route selection admits this table only for IPv4
// (see `builtin_table_rank`).
const RT_TABLE_DEFAULT: u32 = netlink::rt_class_t::RT_TABLE_DEFAULT as u32;

/// Position of `table_id` in the built-in rule chain of `rtm_family`, or
/// `None` for a table no built-in rule consults. The kernel consults the
/// tables in this order, and the first one whose lookup decides wins
/// regardless of metric.
///
/// IPv4 consults `local`, `main`, then `default` (`fib_default_rules_init`);
/// IPv6 consults only `local` and `main` (`fib6_rules_net_init`), so an
/// IPv6 route in `default` is reachable only through a custom `ip rule`,
/// which is not modeled.
#[inline]
fn builtin_table_rank(rtm_family: u8, table_id: u32) -> Option<u8> {
  if table_id == RT_TABLE_LOCAL {
    Some(0)
  } else if table_id == RT_TABLE_MAIN as u32 {
    Some(1)
  } else if table_id == RT_TABLE_DEFAULT
    && AddressFamily::from_raw(u16::from(rtm_family)) == AddressFamily::INET
  {
    Some(2)
  } else {
    None
  }
}

/// RFC 4191 router-preference rank for IPv6 default routes, lex-ready
/// (smaller wins). The wire values from
/// `include/uapi/linux/icmpv6.h` are non-monotonic
/// (`HIGH = 0x1`, `MEDIUM = 0x0`, `LOW = 0x3`, plus the reserved
/// `INVALID = 0x2`), which we can't sort directly — remap to a clean
/// `HIGH < MEDIUM < LOW` order so the in-table `(metric, pref_rank)`
/// lex-compare matches the kernel's static ordering of equal-metric
/// IPv6 defaults. The kernel's router reachability check, which can
/// exclude or demote a default per lookup, is not modeled.
///
/// Absence of `RTA_PREF` and reserved/unknown values both fold to
/// MEDIUM — that's the kernel's default and the value applied to
/// every IPv4 route (no preference attribute), so v4 selection is
/// unaffected by introducing this tier.
#[inline]
fn pref_rank_for(pref: u8) -> u8 {
  // Constants from `include/uapi/linux/icmpv6.h`
  // (`enum icmpv6_router_pref`). MEDIUM (0x0) and INVALID (0x2) are
  // covered by the fall-through arm, so they don't need named
  // constants here.
  const ICMPV6_ROUTER_PREF_HIGH: u8 = 0x1;
  const ICMPV6_ROUTER_PREF_LOW: u8 = 0x3;
  match pref {
    ICMPV6_ROUTER_PREF_HIGH => 0,
    ICMPV6_ROUTER_PREF_LOW => 2,
    // MEDIUM (0x0) and INVALID (0x2) / unknown / absent all land
    // here. The kernel uses MEDIUM as the default; treating
    // unknown as MEDIUM is conservative — it can't downgrade a
    // valid route below LOW or upgrade it above HIGH.
    _ => 1,
  }
}

const IFA_LOCAL: u32 = netlink::IFA_LOCAL as u32;
const IFA_ADDRESS: u32 = netlink::IFA_ADDRESS as u32;

const IFLA_MTU: u32 = if_arp::IFLA_MTU as u32;
const IFLA_IFNAME: u32 = if_arp::IFLA_IFNAME as u32;
const IFLA_ADDRESS: u32 = if_arp::IFLA_ADDRESS as u32;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MessageHeader {
  nlmsg_len: u32,
  nlmsg_type: u16,
  nlmsg_flags: u16,
  nlmsg_seq: u32,
  nlmsg_pid: u32,
}

/// One netlink socket that carries a single dump: the request goes out with
/// `send`, and each `recv` returns one reply datagram.
trait DumpSocket {
  fn send(&self, bytes: &[u8]) -> io::Result<()>;

  /// The port id the replies are addressed to; every reply message must
  /// carry it in `nlmsg_pid`.
  fn pid(&self) -> io::Result<u32>;

  /// Receives one whole datagram into `dst` and returns its length.
  ///
  /// `dst` is cleared first, and its capacity is the largest datagram
  /// accepted: a longer one is consumed and reported as `ENOBUFS`. The
  /// capacity must be non-zero, because `rustix::buffer::spare_capacity`
  /// asserts it in debug builds. On `Ok(n)`, `dst.len() == n`; on `Err`, the
  /// contents of `dst` are unspecified.
  fn recv(&self, dst: &mut Vec<u8>) -> io::Result<usize>;
}

/// Opens the socket for each dump. A walker opens one per attempt, and its
/// nexthop and per-interface address lookups open their own.
trait Transport {
  type Socket: DumpSocket;

  fn open(&mut self) -> io::Result<Self::Socket>;
}

/// The kernel's rtnetlink. Every dump gets a new socket, so the unread
/// replies of an abandoned dump go away with its socket.
struct Kernel;

impl Transport for Kernel {
  type Socket = Handle;

  fn open(&mut self) -> io::Result<Handle> {
    Handle::new()
  }
}

struct Handle {
  fd: OwnedFd,
  sa: SocketAddrNetlink,
}

impl Handle {
  fn new() -> io::Result<Self> {
    // Create the netlink socket. We deliberately do NOT bind() it.
    //
    // The kernel auto-binds a unique portid on the first sendto()
    // (netlink_autobind), and that path does not pass through the SELinux
    // `bind` permission check that an explicit bind() triggers. Android's
    // `untrusted_app` domain denies `bind` on netlink_route_socket
    // (b/155595000) but allows the autobind-on-send that getifaddrs() and
    // Go's net package rely on — so skipping the explicit bind is what lets
    // this crate run inside an Android app. Skipping the bind makes no
    // difference on other platforms: the socket ends up with the same
    // kernel-assigned portid either way, and every entry point sends
    // before calling getsockname(), so the portid is set before the
    // nlmsg_pid filter reads it.
    let sock = socket_with(
      AddressFamily::NETLINK,
      SocketType::RAW,
      SocketFlags::CLOEXEC,
      None,
    )?;
    let sa = SocketAddrNetlink::new(0, 0);
    Ok(Self { fd: sock, sa })
  }

  fn sock(&self) -> io::Result<SocketAddrNetlink> {
    getsockname(&self.fd)
      .and_then(|addr| addr.try_into())
      .map_err(Into::into)
  }
}

impl DumpSocket for Handle {
  fn send(&self, bytes: &[u8]) -> io::Result<()> {
    sendto(&self.fd, bytes, SendFlags::empty(), &self.sa)?;
    Ok(())
  }

  fn pid(&self) -> io::Result<u32> {
    Ok(self.sock()?.pid())
  }

  fn recv(&self, dst: &mut Vec<u8>) -> io::Result<usize> {
    // `spare_capacity` receives after the current length, so an empty `dst`
    // makes its whole capacity the receive buffer.
    dst.clear();
    let capacity = dst.capacity();
    // A signal interrupts the receive before it consumes any data, and the
    // dump's progress lives on the socket, so re-issuing only the receive is
    // correct and keeps a signal from costing a whole-dump attempt.
    let (copied, actual, sender) = loop {
      match recvfrom(
        &self.fd,
        rustix::buffer::spare_capacity(dst),
        RecvFlags::TRUNC,
      ) {
        Err(error) if error == rustix::io::Errno::INTR => {}
        result => break result?,
      }
    };
    if actual > capacity {
      return Err(rustix::io::Errno::NOBUFS.into());
    }
    let sender = sender
      .ok_or(rustix::io::Errno::INVAL)?
      .try_into()
      .map_err(|_| rustix::io::Errno::INVAL)?;

    validate_recv(copied, actual, capacity, sender)
  }
}

#[inline]
fn validate_recv(
  copied: usize,
  actual: usize,
  capacity: usize,
  sender: SocketAddrNetlink,
) -> io::Result<usize> {
  if actual > capacity {
    return Err(rustix::io::Errno::NOBUFS.into());
  }
  if copied != actual || copied < NLMSG_HDRLEN {
    return Err(rustix::io::Errno::INVAL.into());
  }
  if sender.pid() != 0 || sender.groups() != 0 {
    return Err(rustix::io::Errno::INVAL.into());
  }
  Ok(copied)
}

/// Replays recorded kernel datagrams in place of [`Kernel`].
///
/// Every socket it opens reads from one shared queue, so a dump that opens
/// another socket (the nexthop and per-interface address lookups) or a
/// retried dump continues with the next unread datagram. Requests are
/// discarded, and the replies are addressed to the `nlmsg_pid` of the first
/// message of the first datagram.
#[cfg(any(test, fuzzing))]
struct Replay {
  datagrams: Rc<RefCell<VecDeque<Vec<u8>>>>,
  pid: u32,
}

#[cfg(any(test, fuzzing))]
impl Replay {
  fn new(datagrams: Vec<Vec<u8>>) -> Self {
    let pid = datagrams
      .first()
      .filter(|datagram| datagram.len() >= NLMSG_HDRLEN)
      .map_or(0, |datagram| decode_nlmsghdr(datagram).nlmsg_pid);
    Self {
      datagrams: Rc::new(RefCell::new(datagrams.into())),
      pid,
    }
  }

  /// Splits fuzz input into datagrams, each prefixed by its length as a
  /// little-endian `u32`. A truncated final datagram ends the list.
  fn from_fuzz_input(mut input: &[u8]) -> Self {
    let mut datagrams = Vec::new();
    while let Some((len, rest)) = input.split_first_chunk::<4>() {
      let Some(datagram) = rest.get(..u32::from_le_bytes(*len) as usize) else {
        break;
      };
      datagrams.push(datagram.to_vec());
      input = &rest[datagram.len()..];
    }
    Self::new(datagrams)
  }
}

#[cfg(any(test, fuzzing))]
impl Transport for Replay {
  type Socket = ReplaySocket;

  fn open(&mut self) -> io::Result<ReplaySocket> {
    Ok(ReplaySocket {
      datagrams: Rc::clone(&self.datagrams),
      pid: self.pid,
    })
  }
}

#[cfg(any(test, fuzzing))]
struct ReplaySocket {
  datagrams: Rc<RefCell<VecDeque<Vec<u8>>>>,
  pid: u32,
}

#[cfg(any(test, fuzzing))]
impl DumpSocket for ReplaySocket {
  fn send(&self, _bytes: &[u8]) -> io::Result<()> {
    Ok(())
  }

  fn pid(&self) -> io::Result<u32> {
    Ok(self.pid)
  }

  fn recv(&self, dst: &mut Vec<u8>) -> io::Result<usize> {
    dst.clear();
    let datagram = self
      .datagrams
      .borrow_mut()
      .pop_front()
      .ok_or(io::ErrorKind::UnexpectedEof)?;
    // As with `Handle`, a datagram larger than the buffer is consumed and
    // reported as `ENOBUFS`.
    if datagram.len() > dst.capacity() {
      return Err(rustix::io::Errno::NOBUFS.into());
    }
    dst.extend_from_slice(&datagram);
    Ok(datagram.len())
  }
}

enum DumpMessage<'a> {
  Message(MessageHeader, &'a [u8]),
  Error(NlmsgErrOutcome),
  Done,
}

/// Iterates one complete netlink datagram after validating the framing and
/// dump-wide control messages common to every dump walker.
struct DumpMessages<'a> {
  received: &'a [u8],
  seq: u32,
  pid: u32,
}

impl<'a> DumpMessages<'a> {
  #[inline]
  fn new(received: &'a [u8], seq: u32, pid: u32) -> Self {
    Self { received, seq, pid }
  }
}

impl<'a> Iterator for DumpMessages<'a> {
  type Item = io::Result<DumpMessage<'a>>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.received.is_empty() {
      return None;
    }
    if self.received.len() < NLMSG_HDRLEN {
      self.received = &[];
      return Some(Err(rustix::io::Errno::INVAL.into()));
    }

    let header = decode_nlmsghdr(self.received);
    let len = header.nlmsg_len as usize;
    let aligned_len = match nlm_align_of(len) {
      Some(len) => len,
      None => {
        self.received = &[];
        return Some(Err(rustix::io::Errno::INVAL.into()));
      }
    };
    if len < NLMSG_HDRLEN
      || aligned_len < len
      || aligned_len > self.received.len()
      || header.nlmsg_seq != self.seq
      || header.nlmsg_pid != self.pid
    {
      self.received = &[];
      return Some(Err(rustix::io::Errno::INVAL.into()));
    }

    let message = &self.received[..len];
    self.received = &self.received[aligned_len..];

    if header.nlmsg_flags as u32 & NLM_F_DUMP_INTR != 0 {
      return Some(Err(rustix::io::Errno::INTR.into()));
    }
    if header.nlmsg_type as u32 == NLMSG_OVERRUN {
      return Some(Err(rustix::io::Errno::NOBUFS.into()));
    }
    if header.nlmsg_type as u32 == NLMSG_ERROR {
      return Some(decode_nlmsgerr(message, len).map(DumpMessage::Error));
    }
    if header.nlmsg_type as u32 == NLMSG_DONE {
      return Some(decode_nlmsg_done(&message[NLMSG_HDRLEN..]).map(|()| DumpMessage::Done));
    }

    Some(Ok(DumpMessage::Message(header, message)))
  }
}

fn decode_nlmsg_done(body: &[u8]) -> io::Result<()> {
  if body.is_empty() {
    return Ok(());
  }
  if body.len() < mem::size_of::<i32>() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "truncated NLMSG_DONE error",
    ));
  }

  let error = i32::from_ne_bytes(body[..mem::size_of::<i32>()].try_into().unwrap());
  if error == 0 {
    return Ok(());
  }
  let raw = error
    .checked_neg()
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid NLMSG_DONE error"))?;
  if raw <= 0 {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "invalid NLMSG_DONE error",
    ));
  }
  Err(io::Error::from_raw_os_error(raw))
}

/// Receive-buffer size for the link, route, nexthop and gateway dumps. An
/// address dump receives [`addr_dump_recv_buf_size`] bytes instead.
///
/// The kernel's `netlink_dump` (net/netlink/af_netlink.c) expects the reader
/// to provide a buffer as large as max(`min_dump_alloc`, 32 KiB); a smaller
/// buffer truncates any datagram that exceeds it. Single messages can exceed
/// a 4 KiB page: `RTM_NEWLINK` grows with each alternative interface name,
/// `RTM_NEWROUTE` with large ECMP `RTA_MULTIPATH` lists, and `RTM_NEWNEXTHOP`
/// with deep `NHA_GROUP` payloads (8 bytes per member). `Handle::recv` uses
/// `MSG_TRUNC` and returns `ENOBUFS` when a datagram is larger than this
/// buffer, rather than parsing a partial message.
///
/// The buffer is received into without zero-filling, and the kernel touches
/// only the bytes it writes, so its size adds no user-space cost beyond the
/// allocation.
///
/// `iproute2` uses 32 KiB for the same dumps.
const DUMP_RECV_BUF_SIZE: usize = 32 * 1024;

/// Receive capacity for an `RTM_GETADDR` dump: one page, capped at
/// [`DUMP_RECV_BUF_SIZE`] because the kernel never sends an address-dump
/// datagram larger than `SKB_WITH_OVERHEAD(32768)`.
///
/// `RTM_GETADDR` sets no `min_dump_alloc`, so the kernel's `netlink_dump`
/// (net/netlink/af_netlink.c) sizes each reply skb as max(`NLMSG_GOODSIZE`,
/// `max_recvmsg_len`) and trims it to that size. `NLMSG_GOODSIZE` is at most
/// one page, and at most `SKB_WITH_OVERHEAD(8192)` on larger pages.
/// `max_recvmsg_len` is the largest buffer the reader has passed to
/// `recvmsg`, capped at `SKB_WITH_OVERHEAD(32768)`, so this capacity covers
/// every skb allocated after the first `recvmsg`. The first skb is allocated
/// while the kernel handles the request, before any `recvmsg` has set
/// `max_recvmsg_len`, so it is `NLMSG_GOODSIZE`, which this capacity also
/// covers. A larger buffer only makes the kernel allocate larger skbs for a
/// dump that never needs them. A datagram that still did not fit would make
/// `Handle::recv` fail with `ENOBUFS`, through `MSG_TRUNC`, rather than parse
/// a partial message.
fn addr_dump_recv_buf_size() -> usize {
  rustix::param::page_size().min(DUMP_RECV_BUF_SIZE)
}

/// How a netlink dump ended.
enum DumpEnd {
  /// `NLMSG_DONE`.
  Done,
  /// An `NLMSG_ERROR` that decodes to [`NlmsgErrOutcome::FamilyUnavailable`].
  FamilyUnavailable,
}

/// Runs one netlink dump on a new socket from `transport`: sends `request`,
/// then hands each data message of the reply to `on_message` until
/// `NLMSG_DONE` or a family-unavailable `NLMSG_ERROR` ends the dump.
///
/// `capacity` is the receive buffer size, so the largest datagram the dump
/// accepts: a longer one fails it with `ENOBUFS`. It must be non-zero.
///
/// `request` must carry sequence number 1. [`DumpMessages`] checks every
/// reply message against it and the socket's port id, along with the framing
/// and the dump-wide control messages. That includes messages after the
/// terminal one in the same datagram, which are not delivered. Acks are
/// skipped, and an error from `on_message` ends the dump.
fn run_dump<T: Transport>(
  transport: &mut T,
  request: &[u8],
  capacity: usize,
  mut on_message: impl FnMut(MessageHeader, &[u8]) -> io::Result<()>,
) -> io::Result<DumpEnd> {
  let handle = transport.open()?;
  handle.send(request)?;
  let pid = handle.pid()?;
  let mut rb = Vec::with_capacity(capacity);

  loop {
    let nr = handle.recv(&mut rb)?;
    let mut end = None;

    for message in DumpMessages::new(&rb[..nr], 1, pid) {
      let message = message?;
      if end.is_some() {
        continue;
      }
      match message {
        DumpMessage::Done => end = Some(DumpEnd::Done),
        DumpMessage::Error(NlmsgErrOutcome::Ack) => {}
        DumpMessage::Error(NlmsgErrOutcome::FamilyUnavailable) => {
          end = Some(DumpEnd::FamilyUnavailable);
        }
        DumpMessage::Message(h, message) => on_message(h, message)?,
      }
    }
    if let Some(end) = end {
      return Ok(end);
    }
  }
}

/// Total attempts for a netlink dump that the kernel reports as interrupted.
///
/// The rtnetlink dumpers call `nl_dump_check_consistent(cb, nlmsg_hdr(skb))`
/// once per batch, and `nlmsg_hdr` is the batch's first message. That call
/// sets `NLM_F_DUMP_INTR` on the message when the table generation changed
/// since the previous batch, and it updates `prev_seq` on every call, so
/// `NLMSG_DONE` almost never carries the flag. `DumpMessages` therefore
/// checks every message, and a flagged dump is retried from the start.
const MAX_DUMP_ATTEMPTS: usize = 3;

#[inline]
fn is_interrupted(error: &io::Error) -> bool {
  error.raw_os_error() == Some(rustix::io::Errno::INTR.raw_os_error())
}

/// Runs `dump` until it returns anything other than `EINTR`, making at most
/// `MAX_DUMP_ATTEMPTS` attempts, and returns the last `EINTR` once they are
/// exhausted. Every attempt must issue a fresh dump and must not leave an
/// interrupted attempt's output visible to the caller.
fn retry_interrupted<T>(mut dump: impl FnMut() -> io::Result<T>) -> io::Result<T> {
  let mut attempt = 1;
  loop {
    match dump() {
      Err(error) if is_interrupted(&error) && attempt < MAX_DUMP_ATTEMPTS => attempt += 1,
      result => return result,
    }
  }
}

/// The most converted candidates a dump with a caller's filter holds back
/// from the filter: about 640 KiB of `IpRoute`.
///
/// It is 4·2^12, so a `SmallVec` growing by doubling from its four inline
/// slots reaches exactly this capacity.
pub(super) const FILTER_DEFER_LIMIT: usize = 16384;

/// How a filtered dump walker calls its filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FilterMode {
  /// For a filter without side effects that a Linux call site supplies
  /// itself, such as `local_ip_filter`. The filter runs as each candidate
  /// arrives, and an interrupted dump is always rerun, because calling such a
  /// filter again is unobservable.
  Pure,
  /// For a caller's filter, which may keep state or have side effects, so it
  /// must see each entry once and never the entries of an attempt that is
  /// rerun.
  ///
  /// Candidates wait unfiltered until the dump completes or this many are
  /// pending. The filter then sees each pending candidate once, in order, and
  /// every later candidate as it arrives. An interrupted dump is rerun only
  /// while the filter has not been called, and fails with `EINTR` after that.
  Deferred(usize),
}

/// Receives the candidates of one filtered dump attempt in `out[start..]` and
/// calls the filter as [`FilterMode`] directs. Walkers only push to it: an
/// entry the filter may have accepted is dropped only with a failed attempt,
/// by [`run_filtered`], which owns the sink across attempts.
struct FilterSink<'a, T, F> {
  out: &'a mut SmallVec<T>,
  start: usize,
  filter: F,
  mode: FilterMode,
  /// Whether a `Deferred` attempt has called the filter. A `Pure` attempt
  /// never commits.
  committed: bool,
}

impl<T, F> FilterSink<'_, T, F>
where
  F: FnMut(&T) -> bool,
{
  fn push(&mut self, item: T) {
    match self.mode {
      FilterMode::Deferred(limit) if !self.committed => {
        self.out.push(item);
        if self.out.len() - self.start >= limit {
          self.filter_pending();
          // The rejected candidates may have grown `out` far beyond what the
          // accepted ones need.
          self.out.shrink_to_fit();
          self.committed = true;
        }
      }
      _ => {
        if (self.filter)(&item) {
          self.out.push(item);
        }
      }
    }
  }

  /// Completes a successful attempt.
  fn finish(&mut self) {
    if matches!(self.mode, FilterMode::Deferred(_)) && !self.committed {
      self.filter_pending();
    }
  }

  /// Calls the filter once for each pending candidate, in order, and keeps
  /// the accepted ones in order. Swapping instead of moving out keeps every
  /// entry owned by `out`, so a panicking filter leaves it well-formed.
  fn filter_pending(&mut self) {
    let mut kept = self.start;
    for index in self.start..self.out.len() {
      if (self.filter)(&self.out[index]) {
        self.out.swap(kept, index);
        kept += 1;
      }
    }
    self.out.truncate(kept);
  }
}

/// Runs a filtered dump: `attempt` performs one dump and pushes its
/// candidates into the sink, which applies `filter` as `mode` directs.
///
/// An attempt that fails with `EINTR` is rerun, up to `MAX_DUMP_ATTEMPTS`
/// attempts in all, unless it committed. Every failed attempt is discarded
/// first, so on `Err` the length of `out` is what it was on entry.
fn run_filtered<T, F>(
  out: &mut SmallVec<T>,
  filter: F,
  mode: FilterMode,
  mut attempt: impl FnMut(&mut FilterSink<'_, T, F>) -> io::Result<()>,
) -> io::Result<()>
where
  F: FnMut(&T) -> bool,
{
  let start = out.len();
  let mut sink = FilterSink {
    out,
    start,
    filter,
    mode,
    committed: false,
  };
  let mut attempts = 1;
  loop {
    match attempt(&mut sink) {
      Ok(()) => {
        sink.finish();
        return Ok(());
      }
      Err(error) => {
        // A failed attempt leaves no entries behind, committed or not.
        sink.out.truncate(sink.start);
        // A committed attempt has shown the filter its entries, and a rerun
        // would show them again.
        if sink.committed || !is_interrupted(&error) || attempts >= MAX_DUMP_ATTEMPTS {
          return Err(error);
        }
        attempts += 1;
      }
    }
  }
}

#[inline]
fn hardware_addr_from_attr(data: &[u8]) -> Option<HardwareAddr> {
  HardwareAddr::from_bytes(data)
}

#[inline]
fn interface_name_from_attr(data: &[u8]) -> crate::InterfaceName {
  let nul = data
    .iter()
    .position(|&byte| byte == 0)
    .unwrap_or(data.len());
  crate::InterfaceName::from_bytes(&data[..nul])
}

pub(super) fn netlink_interface(family: AddressFamily, ifi: u32) -> io::Result<TinyVec<Interface>> {
  netlink_interface_with(&mut Kernel, family, ifi)
}

fn netlink_interface_with<T: Transport>(
  transport: &mut T,
  family: AddressFamily,
  ifi: u32,
) -> io::Result<TinyVec<Interface>> {
  retry_interrupted(|| netlink_interface_once(transport, family, ifi))
}

fn netlink_interface_once<T: Transport>(
  transport: &mut T,
  family: AddressFamily,
  ifi: u32,
) -> io::Result<TinyVec<Interface>> {
  let req = NetlinkRouteRequest::new(RTM_GETLINK as u16, 1, family.as_raw() as u8, ifi);

  let mut interfaces = TinyVec::new();

  let request = req.as_bytes();
  run_dump(transport, request, DUMP_RECV_BUF_SIZE, |h, message| {
    match h.nlmsg_type as u32 {
      val if val == RTM_NEWLINK => {
        // Bound the per-message slice to the netlink message rather than
        // the rest of the datagram. Netlink dumps routinely pack multiple
        // messages into one receive.
        let msg_buf = &message[NLMSG_HDRLEN..];
        let info_hdr = IfInfoMessageHeader::parse(msg_buf)?;
        let mut info_data = &msg_buf[IfInfoMessageHeader::SIZE..];
        if ifi != 0 && ifi != info_hdr.index as u32 {
          return Ok(());
        }

        let mut interface = Interface::new(
          info_hdr.index as u32,
          Flags::from_bits_retain(info_hdr.flags),
        );
        while info_data.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(info_data[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(info_data[2..4].try_into().unwrap()),
          };
          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > info_data.len() {
            return Err(rustix::io::Errno::INVAL.into());
          }

          // Payload excludes the header and excludes any trailing
          // padding (the padding is counted by `alen` for iterator
          // advance but is not part of the attribute value).
          let data = &info_data[RtAttr::SIZE..attrlen];
          // Aligned length is used to walk to the next attribute,
          // but must not be allowed to exceed the buffer — a
          // malformed last attribute could otherwise make the
          // slice below panic.
          let alen = rta_align_of(attrlen).min(info_data.len());

          match attr.ty as u32 {
            IFLA_MTU if data.len() >= 4 => {
              interface.mtu = u32::from_ne_bytes(data[..4].try_into().unwrap());
            }
            IFLA_IFNAME => {
              // Kernel-emitted IFLA_IFNAME is null-terminated, but bound
              // the read to this attribute in case of malformed input.
              // Linux permits arbitrary non-NUL bytes, so preserve raw
              // non-UTF-8 bytes rather than dropping the interface.
              interface.name = interface_name_from_attr(data);
            }
            IFLA_ADDRESS => interface.hardware_addr = hardware_addr_from_attr(data),
            _ => {}
          }

          info_data = &info_data[alen..];
        }
        interfaces.push(interface);
      }
      _ => {}
    }
    Ok(())
  })?;

  Ok(interfaces)
}

pub(super) fn netlink_addr<N, F>(
  family: AddressFamily,
  ifi: u32,
  f: F,
  mode: FilterMode,
) -> io::Result<SmallVec<N>>
where
  N: Net,
  F: FnMut(&IpAddr) -> bool,
{
  let mut out = SmallVec::new();
  netlink_addr_into(family, ifi, f, mode, &mut out)?;
  Ok(out)
}

/// Same as `netlink_addr` but pushes results into the caller's buffer
/// instead of allocating a fresh one. On error, `addrs` is truncated back to
/// its length on entry.
pub(super) fn netlink_addr_into<N, F>(
  family: AddressFamily,
  ifi: u32,
  f: F,
  mode: FilterMode,
  addrs: &mut SmallVec<N>,
) -> io::Result<()>
where
  N: Net,
  F: FnMut(&IpAddr) -> bool,
{
  netlink_addr_into_with(&mut Kernel, family, ifi, f, mode, addrs)
}

fn netlink_addr_into_with<T, N, F>(
  transport: &mut T,
  family: AddressFamily,
  ifi: u32,
  mut f: F,
  mode: FilterMode,
  addrs: &mut SmallVec<N>,
) -> io::Result<()>
where
  T: Transport,
  N: Net,
  F: FnMut(&IpAddr) -> bool,
{
  run_filtered(
    addrs,
    |addr: &N| f(&addr.addr()),
    mode,
    |addrs| netlink_addr_into_once(transport, family, ifi, addrs),
  )
}

fn netlink_addr_into_once<T, N, F>(
  transport: &mut T,
  family: AddressFamily,
  ifi: u32,
  addrs: &mut FilterSink<'_, N, F>,
) -> io::Result<()>
where
  T: Transport,
  N: Net,
  F: FnMut(&N) -> bool,
{
  let req = NetlinkRouteRequest::new(RTM_GETADDR as u16, 1, family.as_raw() as u8, ifi);

  let request = req.as_bytes();
  let capacity = addr_dump_recv_buf_size();
  run_dump(transport, request, capacity, |h, message| {
    match h.nlmsg_type as u32 {
      val if val == RTM_NEWADDR => {
        // See `netlink_interface_once` for why this is bounded to the
        // current message rather than the rest of the datagram.
        let msg_buf = &message[NLMSG_HDRLEN..];
        let ifam = IfNetMessageHeader::parse(msg_buf)?;
        let mut ifa_msg_data = &msg_buf[IfNetMessageHeader::SIZE..];
        let mut point_to_point = false;
        let mut attrs = SmallVec::new();
        while ifa_msg_data.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(ifa_msg_data[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(ifa_msg_data[2..4].try_into().unwrap()),
          };
          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > ifa_msg_data.len() {
            return Err(rustix::io::Errno::INVAL.into());
          }
          // `data` excludes trailing padding; `alen` (aligned) is
          // used only to advance to the next attribute, and is
          // clamped so a malformed last attribute cannot panic.
          let data = &ifa_msg_data[RtAttr::SIZE..attrlen];
          let alen = rta_align_of(attrlen).min(ifa_msg_data.len());

          if ifi == 0 || ifi == ifam.index {
            attrs.push((attr, data));
          }
          ifa_msg_data = &ifa_msg_data[alen..];
        }

        for (attr, _) in attrs.iter() {
          if attr.ty == IFA_LOCAL as u16 {
            point_to_point = true;
            break;
          }
        }

        for (attr, data) in attrs.iter() {
          if point_to_point && attr.ty == IFA_ADDRESS as u16 {
            continue;
          }

          match AddressFamily::from_raw(ifam.family as u16) {
            AddressFamily::INET if data.len() >= 4 => {
              let ip: [u8; 4] = data[..4].try_into().unwrap();
              if attr.ty == IFA_ADDRESS as u16 || attr.ty == IFA_LOCAL as u16 {
                if let Some(addr) = <N as Net>::try_from(ifam.index, ip.into(), ifam.prefix_len) {
                  addrs.push(addr);
                }
              }
            }
            AddressFamily::INET6 if data.len() >= 16 => {
              let ip: [u8; 16] = data[..16].try_into().unwrap();
              if attr.ty == IFA_ADDRESS as u16 || attr.ty == IFA_LOCAL as u16 {
                if let Some(addr) = <N as Net>::try_from(ifam.index, ip.into(), ifam.prefix_len) {
                  addrs.push(addr);
                }
              }
            }
            _ => {}
          }
        }
      }
      _ => {}
    }
    Ok(())
  })?;

  Ok(())
}

pub fn netlink_best_local_addrs<N>(family: AddressFamily) -> io::Result<SmallVec<N>>
where
  N: Net,
{
  let mut out = SmallVec::new();
  netlink_best_local_addrs_into(family, &mut out)?;
  Ok(out)
}

/// Returns every interface tied at the best usable default route for `family`,
/// following the family's built-in rule chain (see `select_default_oifs`).
///
/// The route-ranking and interruption-retry rules are shared with
/// [`netlink_best_local_addrs_into`]. This selector deliberately does not
/// fetch interface addresses. A malformed default route, or a malformed
/// nexthop object it references, fails with `EINVAL` rather than yielding
/// a partial interface set.
pub(super) fn netlink_default_route_interface_indices(
  family: AddressFamily,
) -> io::Result<SmallVec<u32>> {
  netlink_default_route_interface_indices_with(&mut Kernel, family)
}

fn netlink_default_route_interface_indices_with<T>(
  transport: &mut T,
  family: AddressFamily,
) -> io::Result<SmallVec<u32>>
where
  T: Transport,
{
  retry_interrupted(|| netlink_default_route_interface_indices_once(transport, family))
}

/// Variant of [`netlink_best_local_addrs`] that pushes into the
/// caller's buffer. Lets the union `best_local_addrs()` walk both
/// families without allocating intermediate per-family `SmallVec`s.
/// On error, `out` is truncated back to its length on entry.
pub fn netlink_best_local_addrs_into<N>(
  family: AddressFamily,
  out: &mut SmallVec<N>,
) -> io::Result<()>
where
  N: Net,
{
  netlink_best_local_addrs_into_with(&mut Kernel, family, out)
}

fn netlink_best_local_addrs_into_with<T, N>(
  transport: &mut T,
  family: AddressFamily,
  out: &mut SmallVec<N>,
) -> io::Result<()>
where
  T: Transport,
  N: Net,
{
  // A retried dump starts over, so drop what an interrupted attempt appended,
  // and a failure leaves nothing behind.
  let start = out.len();
  let result = retry_interrupted(|| {
    out.truncate(start);
    let indices = netlink_default_route_interface_indices_once(transport, family)?;
    for idx in indices {
      netlink_addr_into_with(
        transport,
        family,
        idx,
        local_ip_filter,
        FilterMode::Pure,
        out,
      )?;
    }
    Ok(())
  });
  if result.is_err() {
    out.truncate(start);
  }
  result
}

fn netlink_default_route_interface_indices_once<T>(
  transport: &mut T,
  family: AddressFamily,
) -> io::Result<SmallVec<u32>>
where
  T: Transport,
{
  // Every default route of the built-in tables, collected during the
  // walk and ranked by `select_default_oifs` once the dump completes.
  // Routes through nexthop objects stay unresolved until then, so the
  // `RTM_GETNEXTHOP` round-trip is paid only when such a route can
  // decide the result. Most Linux hosts have no `ip nexthop`-managed
  // routes (Linux 5.3+ opt-in feature); on those hosts `best_local_*`
  // cannot fail on an unrelated nexthop dump returning `EINTR` /
  // `NLM_F_DUMP_INTR` from concurrent nexthop-subsystem churn.
  // `netlink_routes_into` and `rt_generic_addrs` defer nexthop objects
  // the same way.
  let mut candidates: SmallVec<DefaultCandidate> = SmallVec::new();

  let req = NetlinkRouteRequest::new(RTM_GETROUTE as u16, 1, family.as_raw() as u8, 0);

  let request = req.as_bytes();
  let end = run_dump(transport, request, DUMP_RECV_BUF_SIZE, |h, received| {
    let hlen = received.len();

    match h.nlmsg_type as u32 {
      val if val == RTM_NEWROUTE => {
        // See `netlink_interface_once` for why this is bounded to `hlen`.
        let rtm = &received[NLMSG_HDRLEN..hlen];
        let rtm_header = RtmMessageHeader::parse(rtm)?;

        // What a route does when it wins its table's lookup depends on
        // its type: `RTN_UNICAST` / `RTN_LOCAL` deliver through an egress
        // interface, and `RTN_THROW` hands the lookup to the next rule.
        // Every other type (`RTN_BLACKHOLE`, `RTN_UNREACHABLE`,
        // `RTN_PROHIBIT`, and others such as `RTN_NAT` or
        // `RTN_BROADCAST`, including types this code does not know)
        // decides the lookup without a unicast egress interface to
        // report, so it is a terminal candidate. Skipping such a route
        // instead would expose a shadowed default the kernel never uses,
        // such as the fallback behind a low-metric fail-closed
        // `blackhole default`.
        let deliverable = matches!(rtm_header.rtm_type, RTN_UNICAST | RTN_LOCAL);

        // A TOS-conditional (`rtm_tos != 0`) or source-prefix-
        // constrained (`rtm_src_len != 0`) route matches only packets
        // with that TOS or source, never an ordinary lookup. The
        // `RTA_TABLE` override (for table id > 255) and `RTA_SRC` are
        // applied after the attribute walk below.
        if rtm_header.rtm_tos != 0 || rtm_header.rtm_src_len != 0 {
          return Ok(());
        }

        // We're hunting for the *default route*, not any gateway-
        // bearing entry. A specific route like
        // `10.0.0.0/8 via 10.0.0.1 dev eth1` would otherwise be
        // treated as eligible here — combined with the
        // metric-zero fallback below it could beat the actual
        // default route on a different interface, so
        // `best_local_ipv4_addrs()` would hand back addresses
        // for an interface the kernel doesn't use for ordinary
        // outbound traffic.
        //
        // The default route's defining property in rtnetlink is
        // `rtm_dst_len == 0`. We do NOT additionally check
        // `rtm_flags & RTF_UP`: `RTF_UP` belongs to the BSD/legacy
        // SIOCADDRT `RTF_*` set, which rtnetlink does not use, and a
        // live Linux default usually has `rtm_flags == 0`, so testing
        // that bit would skip it. Deliverability comes from the route
        // type above, the nexthop state below, the table-id, source
        // and expiry checks after the attribute walk, and the per-leg
        // state of multipath and nexthop-object routes.
        if rtm_header.rtm_dst_len != 0 {
          return Ok(());
        }

        // `rtm_flags` carries `RTM_F_*` route flags above its low byte.
        // For a single-path route the kernel copies the nexthop's
        // `RTNH_F_*` bits into that low byte (`fib_nexthop_info`, called
        // from `fib_dump_info` for IPv4 and `rt6_fill_node` for IPv6),
        // also for a route through a nexthop object when nexthop compat
        // mode reports it inline. A dead, link-down, or unresolved
        // nexthop, such as a static default on a NIC that lost carrier,
        // is well-formed but unusable. The state is applied after the
        // attribute walk, once it is known whether the route goes through
        // a nexthop object (see `DefaultKind::NexthopMiss`). A terminal or
        // throw route acts on the lookup through its type, not a nexthop,
        // so the state matters for deliverable routes only.
        //
        // A multipath route reports its per-leg flags in `RTA_MULTIPATH`.
        // For IPv4 its low byte is the route-level `fib_flags`, which the
        // kernel sets to DEAD or LINKDOWN only when every leg is, clears
        // when any leg revives, and never accepts from user space; IPv6
        // never ORs nexthop flags into a multipath route. So this state
        // cannot drop a usable leg.
        let unusable = u32::from(RTNH_F_DEAD | RTNH_F_LINKDOWN | RTNH_F_UNRESOLVED);
        let nexthop_down = deliverable && rtm_header.rtm_flags & unusable != 0;

        let mut rtattr_buf = &rtm[RtmMessageHeader::SIZE..];
        let mut current_metric = None;
        // Output interfaces from a top-level `RTA_OIF`.
        let mut current_oifs: SmallVec<u32> = SmallVec::new();
        // Track whether we found a top-level `RTA_OIF` so the
        // post-walk multipath / nh_id resolution doesn't override
        // an explicit oif.
        let mut have_top_oif = false;
        // `RTA_MULTIPATH` (ECMP) and `RTA_NH_ID` (nexthop-object)
        // routes don't carry a top-level `RTA_OIF`. We capture the
        // payload / id here and resolve them after the attribute
        // walk so the best-interface selection covers the same
        // route encodings `netlink_routes_into` does — otherwise
        // `best_local_*` returns empty on hosts whose only default
        // is ECMP or `ip nexthop`-based.
        let mut multipath: Option<&[u8]> = None;
        let mut nh_id: Option<u32> = None;
        // Effective table id (RTA_TABLE override for > 255) and
        // source-constraint detection — shared with
        // `netlink_routes_into`.
        let mut table_id: u32 = rtm_header.rtm_table as u32;
        let mut has_src_constraint = false;
        // RFC 4191 router preference for IPv6 RA-installed
        // defaults. Kernel default (and the value applied to
        // every IPv4 route, which never carries the attribute)
        // is `MEDIUM = 0x0`. See `pref_rank_for`.
        let mut current_pref: u8 = 0;
        let mut expired = false;

        // Every attribute this walk reads must decode completely. A
        // malformed one fails the attempt with `EINVAL`: skipping the
        // route or substituting a fallback value would let corrupted
        // kernel output drop an interface from the set or misrank the
        // route.
        while rtattr_buf.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(rtattr_buf[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(rtattr_buf[2..4].try_into().unwrap()),
          };

          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > rtattr_buf.len() {
            // A malformed attribute must not be silently used to
            // select the best interface: if we `break`ed here and
            // then applied partial `current_metric` / `current_oifs`,
            // corrupted kernel output could steer us to the wrong
            // interface. Bail out in the same way the interface
            // and address parsers above do.
            return Err(rustix::io::Errno::INVAL.into());
          }
          let data = &rtattr_buf[RtAttr::SIZE..attrlen];
          let alen = rta_align_of(attrlen).min(rtattr_buf.len());

          match attr.ty {
            RTA_PRIORITY => {
              current_metric = Some(rta_u32(data)?);
            }
            RTA_OIF => {
              let idx = rta_u32(data)?;
              if idx != 0 {
                current_oifs.push(idx);
              }
              have_top_oif = true;
            }
            // The outer guard already required `rtm_dst_len == 0`, so
            // a well-formed default route either omits RTA_DST or
            // carries 0.0.0.0 / ::. An undecodable payload, or a
            // specific address such as 192.0.2.1, is malformed.
            RTA_DST => match parse_rta_ipaddr(rtm_header.rtm_family, data) {
              Some(addr) if addr.is_unspecified() => {}
              _ => return Err(rustix::io::Errno::INVAL.into()),
            },
            RTA_MULTIPATH => {
              multipath = Some(data);
            }
            RTA_NH_ID => {
              nh_id = Some(rta_u32(data)?);
            }
            RTA_TABLE => {
              table_id = rta_u32(data)?;
            }
            RTA_SRC => {
              // Source constraint via attribute (rtm_src_len was
              // zero but kernel still emitted RTA_SRC) — defence
              // in depth.
              has_src_constraint = true;
            }
            RTA_PREF => {
              current_pref = *data.first().ok_or(rustix::io::Errno::INVAL)?;
            }
            RTA_CACHEINFO => {
              expired = rta_expired(data)?;
            }
            _ => {}
          }

          rtattr_buf = &rtattr_buf[alen..];
        }

        // The kernel pads every attribute to `RTA_ALIGNTO`, so a
        // well-formed message leaves nothing after its last attribute,
        // and an unpadded final attribute is consumed whole above. A
        // shorter remainder is a truncated attribute.
        if !rtattr_buf.is_empty() {
          return Err(rustix::io::Errno::INVAL.into());
        }

        // Drop source-constrained routes and tables no built-in rule
        // consults. An expired route stays in the dump until garbage
        // collection, but the kernel's lookup passes over it
        // (`fib6_check_expired`) whatever its type.
        if has_src_constraint {
          return Ok(());
        }
        let Some(table_rank) = builtin_table_rank(rtm_header.rtm_family, table_id) else {
          return Ok(());
        };
        if expired {
          return Ok(());
        }

        // A multipath list is decoded strictly whatever the route type;
        // a malformed one fails the attempt with `EINVAL` (see
        // `multipath_oifs_into`).
        let mut multipath_oifs: SmallVec<u32> = SmallVec::new();
        if let Some(mp) = multipath {
          multipath_oifs_into(mp, &mut multipath_oifs)?;
        }

        // A missing `RTA_PRIORITY` is the kernel's convention for
        // "metric 0", so a metric-less default ranks with explicit
        // metric 0 regardless of dump order.
        let key = (current_metric.unwrap_or(0), pref_rank_for(current_pref));
        let kind = if !deliverable {
          if rtm_header.rtm_type == RTN_THROW {
            DefaultKind::Throw
          } else {
            DefaultKind::Terminal
          }
        } else {
          // The usable output interfaces the dump reports inline, or
          // `None` when they are left to a nexthop object.
          let inline_oifs = if nexthop_down {
            Some(SmallVec::new())
          } else if have_top_oif {
            Some(current_oifs)
          } else if multipath.is_some() {
            Some(multipath_oifs)
          } else {
            None
          };
          match (inline_oifs, nh_id) {
            (Some(oifs), _) if !oifs.is_empty() => DefaultKind::Deliverable(oifs),
            (Some(_), Some(_)) => DefaultKind::NexthopMiss,
            (None, Some(id)) => DefaultKind::Deferred(id),
            // A route without a usable nexthop of its own does not take
            // part: the kernel's lookup moves on to the next route.
            _ => return Ok(()),
          }
        };
        candidates.push(DefaultCandidate {
          table_rank,
          key,
          kind,
        });
      }
      _ => {}
    }
    Ok(())
  })?;

  if matches!(end, DumpEnd::FamilyUnavailable) {
    return Ok(SmallVec::new());
  }

  select_default_oifs(transport, family, &mut candidates)
}

/// A default route that takes part in the built-in rule chain: the
/// position of its table in the chain, its in-table key
/// `(metric, router-preference rank)`, and what it does when it wins its
/// table's lookup.
struct DefaultCandidate {
  table_rank: u8,
  key: (u32, u8),
  kind: DefaultKind,
}

/// What a default route does when it wins its table's lookup.
enum DefaultKind {
  /// `RTN_UNICAST` / `RTN_LOCAL`: traffic leaves through these usable
  /// output interfaces.
  Deliverable(SmallVec<u32>),
  /// `RTN_UNICAST` / `RTN_LOCAL` through this nexthop object, resolved
  /// only when its tier is reached.
  Deferred(u32),
  /// `RTN_UNICAST` / `RTN_LOCAL` through a nexthop object that the dump
  /// reports inline (nexthop compat mode) without a usable leg. It acts
  /// as a [`DefaultKind::Deferred`] route that resolves to no usable leg.
  NexthopMiss,
  /// Any type other than `RTN_UNICAST`, `RTN_LOCAL` and `RTN_THROW`, such
  /// as `RTN_BLACKHOLE`: the lookup ends without an egress interface to
  /// report.
  Terminal,
  /// `RTN_THROW`: the lookup continues with the next built-in table.
  Throw,
}

/// Applies the built-in rule chain of `family` to the default-route
/// `candidates` of one dump and returns the selected output interfaces,
/// sorted and deduplicated.
///
/// Tables are consulted in rule order. In the first table with a
/// candidate, the best tier by `(metric, router-preference rank)`
/// decides. If the tier holds a deliverable route, the result is the
/// union of the tier's interfaces, even when a terminal or throw route
/// ties with them (equal-best routes are reported whole). Otherwise a
/// terminal route makes the result empty, as the kernel's lookup fails.
/// Otherwise a throw route hands the lookup to the next table.
///
/// A tier left with only nexthop-object routes that have no usable leg
/// follows the family. IPv4 hands the lookup to the next table, as at a
/// throw route, because `fib_table_lookup` ends the table's lookup with
/// a miss at such a route. IPv6 moves on to the next route of the same
/// table, so the next tier decides. (A route with nexthops of its own
/// and none usable yields to the next route in both families, so it
/// never becomes a candidate.) A route whose nexthop object is a
/// blackhole is a terminal route instead (see `is_blackhole_nexthop`).
///
/// The candidates are sorted once by `(table rank, key)`, keeping dump
/// order within a tier, so every tier is one contiguous run and the walk
/// is a single forward pass. The nexthop objects are dumped at most once,
/// and only when a reached tier references one. A referenced nexthop (or
/// group member) that came from a malformed message fails the attempt
/// with `EINVAL`, because resolving it could silently drop a leg. An id
/// absent from the nexthop dump means the kernel state changed between
/// the two dumps; the attempt fails with `EINTR` so the caller can retry
/// rather than silently lose the route.
fn select_default_oifs<T: Transport>(
  transport: &mut T,
  family: AddressFamily,
  candidates: &mut [DefaultCandidate],
) -> io::Result<SmallVec<u32>> {
  candidates.sort_by_key(|c| (c.table_rank, c.key));

  let mut nexthops = std::collections::HashMap::new();
  let mut nexthops_dumped = false;
  // A table whose lookup has been handed to the next table.
  let mut passed_table = None;

  let mut rest: &[DefaultCandidate] = candidates;
  while let Some(first) = rest.first() {
    let (table_rank, key) = (first.table_rank, first.key);
    let tier_len = rest
      .iter()
      .take_while(|c| c.table_rank == table_rank && c.key == key)
      .count();
    let (tier, tail) = rest.split_at(tier_len);
    rest = tail;
    if passed_table == Some(table_rank) {
      continue;
    }

    if !nexthops_dumped
      && tier
        .iter()
        .any(|c| matches!(c.kind, DefaultKind::Deferred(_)))
    {
      nexthops = dump_nexthops(transport)?;
      nexthops_dumped = true;
    }

    let mut oifs: SmallVec<u32> = SmallVec::new();
    let mut deliverable = false;
    let mut terminal = false;
    let mut throw = false;
    let mut nexthop_miss = false;
    for candidate in tier {
      match &candidate.kind {
        DefaultKind::Deliverable(route_oifs) => {
          deliverable = true;
          oifs.extend(route_oifs.iter().copied());
        }
        DefaultKind::Deferred(id) => {
          if references_malformed_nexthop(&nexthops, *id) {
            return Err(rustix::io::Errno::INVAL.into());
          }
          let resolved = resolve_nh_id(&nexthops, *id).ok_or(rustix::io::Errno::INTR)?;
          let before = oifs.len();
          oifs.extend(resolved.iter().map(|(oif, _)| *oif).filter(|&oif| oif != 0));
          if oifs.len() > before {
            deliverable = true;
          } else if is_blackhole_nexthop(&nexthops, *id) {
            // In a consistent dump the kernel reports a route through a
            // blackhole nexthop as `RTN_BLACKHOLE`, which the type
            // classification already makes terminal. This covers a
            // nexthop that became a blackhole between the two dumps.
            terminal = true;
          } else {
            nexthop_miss = true;
          }
        }
        DefaultKind::NexthopMiss => nexthop_miss = true,
        DefaultKind::Terminal => terminal = true,
        DefaultKind::Throw => throw = true,
      }
    }

    if deliverable {
      // Sort + dedup so a multipath route that lists the same
      // interface twice (or two separate routes that share an
      // interface) doesn't make us walk the address dump twice
      // for the same ifindex.
      oifs.sort_unstable();
      oifs.dedup();
      return Ok(oifs);
    }
    if terminal {
      return Ok(SmallVec::new());
    }
    if throw || (nexthop_miss && family == AddressFamily::INET) {
      passed_table = Some(table_rank);
    }
  }

  Ok(SmallVec::new())
}

/// One nexthop-object entry from a `RTM_GETNEXTHOP` dump. Either a
/// "leaf" (single `oif` + optional gateway) or a `group` of member ids
/// (each member resolves recursively against the same map).
///
/// Filtered nexthops (`NHA_BLACKHOLE` or `nh_flags` carrying
/// `RTNH_F_DEAD` / `RTNH_F_LINKDOWN` / `RTNH_F_UNRESOLVED`) are still
/// inserted into the map with `filtered = true`. The route walker
/// needs that signal to tell "id present but unusable" (skip silently,
/// no retry) apart from "id genuinely absent" (the attempt fails with
/// EINTR). Without that distinction, one blackhole route would fail
/// `route_table()` for the whole host.
#[derive(Debug, Clone)]
struct NexthopInfo {
  oif: u32,
  gw: Option<IpAddr>,
  /// `Some(member_ids)` for `NHA_GROUP`. Empty list means a malformed
  /// group; we treat those as unusable. Single-leaf nexthops carry
  /// `None`.
  group: Option<SmallVec<u32>>,
  /// Kernel-side "this nexthop won't deliver traffic" marker.
  filtered: bool,
  /// The message carries `NHA_BLACKHOLE`: a lookup that selects this
  /// nexthop is rejected. Such a nexthop is also `filtered`.
  blackhole: bool,
  /// The message did not decode completely: its attribute stream is
  /// broken or ends in a fragment, its `NHA_GATEWAY` or `NHA_OIF` payload
  /// is malformed, its `NHA_BLACKHOLE` flag carries a payload, or its
  /// `NHA_GROUP` payload is empty or not a whole number of
  /// `struct nexthop_grp` entries. The route and gateway walkers
  /// keep their best-effort reading of such a nexthop; the default-route
  /// walk fails instead of reporting a partial interface set.
  malformed: bool,
}

/// Build the wire bytes for `RTM_GETNEXTHOP` + `NLM_F_DUMP`. The body
/// is `struct nhmsg` (all-zero); zero `nh_family` is `AF_UNSPEC`, which
/// returns leaf nexthops of every family AND nexthop *group* objects
/// (containers carrying `NHA_GROUP`). The kernel filters group objects
/// out of any dump with a nonzero `nh_family`, because a group is
/// family-agnostic and doesn't satisfy a per-family filter — so the
/// only safe family to ask for is `AF_UNSPEC`. Even routes belonging
/// to a single family may reference a group via `RTA_NH_ID`, so we
/// must dump unfiltered.
fn build_nh_dump_request(seq: u32) -> [u8; 24] {
  let mut bytes = [0u8; 24];
  // nlmsghdr (16 bytes)
  bytes[0..4].copy_from_slice(&24u32.to_ne_bytes());
  bytes[4..6].copy_from_slice(&(RTM_GETNEXTHOP as u16).to_ne_bytes());
  bytes[6..8].copy_from_slice(&((NLM_F_DUMP | NLM_F_REQUEST) as u16).to_ne_bytes());
  bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
  bytes[12..16].copy_from_slice(&std::process::id().to_ne_bytes());
  // nhmsg body (8 bytes) left zero: family=AF_UNSPEC, scope=0,
  // protocol=0, resvd=0, flags=0.
  bytes
}

/// Dump every `RTM_NEWNEXTHOP` entry the kernel knows about and return
/// them as a map keyed by nexthop id. Always dumps with
/// `nh_family = AF_UNSPEC` — see `build_nh_dump_request` for why
/// per-family dumps are unsafe (they drop group objects). Used by
/// `netlink_routes_into`, `netlink_best_local_addrs_into` and
/// `rt_generic_addrs` to resolve routes that arrive with an
/// `RTA_NH_ID` reference rather than an inline `RTA_OIF` / `RTA_GATEWAY`.
fn dump_nexthops<T: Transport>(
  transport: &mut T,
) -> io::Result<std::collections::HashMap<u32, NexthopInfo>> {
  use std::collections::HashMap;

  let req = build_nh_dump_request(1);

  let mut map: HashMap<u32, NexthopInfo> = HashMap::new();

  run_dump(transport, &req, DUMP_RECV_BUF_SIZE, |h, received| {
    let hlen = received.len();

    match h.nlmsg_type as u32 {
      val if val == RTM_NEWNEXTHOP => {
        // nhmsg occupies the first 8 bytes after the netlink
        // header: family (u8), scope (u8), protocol (u8), resvd
        // (u8), flags (u32). The flags field uses the same
        // RTNH_F_* bits as `struct rtnexthop` — we use it to skip
        // dead / linkdown / unresolved nexthops, matching the
        // multipath walker's behaviour. Without this filter, a
        // route pointing at a downed nexthop would be reported as
        // live by `route_table()`.
        if hlen < NLMSG_HDRLEN + 8 {
          return Ok(());
        }
        let nh_family = received[NLMSG_HDRLEN];
        let nh_flags = u32::from_ne_bytes(
          received[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8]
            .try_into()
            .unwrap(),
        );
        let unusable = (RTNH_F_DEAD | RTNH_F_LINKDOWN | RTNH_F_UNRESOLVED) as u32;
        let nh_unusable = nh_flags & unusable != 0;
        let mut attr_buf = &received[NLMSG_HDRLEN + 8..hlen];

        let mut id: u32 = 0;
        let mut oif: u32 = 0;
        let mut gw: Option<IpAddr> = None;
        // Track presence + parse outcome of `NHA_GATEWAY`. Without
        // this, a malformed gateway (truncated payload, wrong
        // family) leaves `gw = None`, and `resolve_nh_id` then
        // hands `(oif, None)` to the caller, which builds a
        // directly-connected on-link route — the very output mode
        // we use for "no gateway, send straight to oif". Treating
        // a corrupted nexthop as on-link can route via no gateway
        // when the kernel actually meant a (broken) indirect
        // hop. Mirror the route walker's `gw_malformed` guard:
        // mark such nexthops `filtered` so `resolve_nh_id` skips
        // them silently rather than emitting a synthetic on-link
        // entry.
        let mut gw_malformed = false;
        let mut group: Option<SmallVec<u32>> = None;
        let mut blackhole = false;
        // A malformed attribute length means the rest of this
        // nexthop's attribute stream is unrecoverable: we may
        // have already parsed `NHA_ID` and `NHA_OIF`, while a
        // truncated `NHA_GATEWAY` / `NHA_GROUP` we never got to
        // would have changed the result. Don't trust the partial
        // parse: mark the nexthop filtered so `resolve_nh_id`
        // skips it instead of emitting a synthetic on-link
        // entry. (We still record the id — the route walker's
        // "id present but unusable" path is the safe place to
        // land here, vs. "id absent → potential race → EINTR".)
        let mut attr_malformed = false;
        // A short `NHA_OIF`, an `NHA_BLACKHOLE` with a payload, or an
        // `NHA_GROUP` that is empty or ends in a partial entry. Only
        // `NexthopInfo::malformed` records these.
        let mut payload_malformed = false;

        while attr_buf.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(attr_buf[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(attr_buf[2..4].try_into().unwrap()),
          };
          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > attr_buf.len() {
            attr_malformed = true;
            break;
          }
          let data = &attr_buf[RtAttr::SIZE..attrlen];
          let alen = rta_align_of(attrlen).min(attr_buf.len());

          match attr.ty {
            NHA_ID if data.len() >= 4 => {
              id = u32::from_ne_bytes(data[..4].try_into().unwrap());
            }
            NHA_OIF if data.len() >= 4 => {
              oif = u32::from_ne_bytes(data[..4].try_into().unwrap());
            }
            NHA_OIF => {
              payload_malformed = true;
            }
            NHA_GATEWAY => {
              gw = parse_rta_ipaddr(nh_family, data);
              if gw.is_none() {
                gw_malformed = true;
              }
            }
            NHA_GROUP => {
              // Payload is an array of `struct nexthop_grp`:
              // `{ u32 id; u8 weight; u8 weight_high/resvd1;
              //    u16 resvd2 }` = 8 bytes per member. We only
              // need the `id` field; weights and reserved bytes
              // are ignored.
              let mut members: SmallVec<u32> = SmallVec::new();
              let mut p = data;
              while p.len() >= 8 {
                members.push(u32::from_ne_bytes(p[..4].try_into().unwrap()));
                p = &p[8..];
              }
              if data.is_empty() || !p.is_empty() {
                payload_malformed = true;
              }
              group = Some(members);
            }
            NHA_BLACKHOLE => {
              blackhole = true;
              // A flag attribute: the kernel's policy rejects any payload.
              if !data.is_empty() {
                payload_malformed = true;
              }
            }
            _ => {}
          }
          attr_buf = &attr_buf[alen..];
        }

        // The kernel pads every attribute, so bytes left after the walk
        // are a fragment shorter than an attribute header, or the rest of
        // a broken attribute stream. Only `NexthopInfo::malformed`
        // records a fragment.
        let trailing_bytes = !attr_buf.is_empty();

        // Always insert known ids — even unusable ones. The route
        // walker needs to tell `id absent from map` (potential
        // race, retry / EINTR) apart from `id present but
        // unusable` (skip the route silently). The `filtered`
        // flag captures the latter without losing the
        // "kernel-knows-this-id" signal.
        if id != 0 {
          let filtered = blackhole || nh_unusable || gw_malformed || attr_malformed;
          let malformed = attr_malformed || gw_malformed || payload_malformed || trailing_bytes;
          map.insert(
            id,
            NexthopInfo {
              oif,
              gw,
              group,
              filtered,
              blackhole,
              malformed,
            },
          );
        }
      }
      _ => {}
    }
    Ok(())
  })?;

  Ok(map)
}

/// Resolve an `RTA_NH_ID` reference.
///
/// Return value distinguishes three cases the caller has to handle
/// differently:
///
/// - `None`: a referenced id is **not** in the map. This is the
///   "stale snapshot / race" case — either the top-level id, or a
///   member id inside a group, likely changed between the route dump
///   and our nexthop dump. The route and best-local walkers fail the
///   attempt with `EINTR`. Same return for both missing-top-level and
///   missing-group-member so a partial group can't silently lose a
///   leg.
/// - `Some(empty)`: the id **is** in the map but the kernel marked
///   it unusable (`NHA_BLACKHOLE`, `RTNH_F_DEAD`, `RTNH_F_LINKDOWN`,
///   `RTNH_F_UNRESOLVED`), or it's a group whose members are all
///   filtered or nested-groups. Every member is present; nothing
///   usable. The route can't deliver traffic; skip it silently —
///   no retry, no error.
/// - `Some(non-empty)`: one or more `(oif, gw)` pairs to emit.
///
/// Conflating the bottom two cases (as a `SmallVec`-only return
/// would) makes `route_table()` fail with `EINTR` whenever any single
/// route points at a downed nexthop.
fn resolve_nh_id(
  map: &std::collections::HashMap<u32, NexthopInfo>,
  id: u32,
) -> Option<SmallVec<(u32, Option<IpAddr>)>> {
  let nh = map.get(&id)?;
  let mut out: SmallVec<(u32, Option<IpAddr>)> = SmallVec::new();
  if nh.filtered {
    return Some(out);
  }
  if let Some(members) = &nh.group {
    for member_id in members {
      match map.get(member_id) {
        Some(member) => {
          // Skip nested groups — keep the depth bounded.
          // Skip filtered members — kernel marked them unusable.
          if member.group.is_none() && !member.filtered && member.oif != 0 {
            out.push((member.oif, member.gw));
          }
        }
        None => {
          // Missing group member: the route dump told us this group
          // contains `member_id`, but our nexthop snapshot doesn't.
          // Treating that as `Some(out)` would silently drop a leg of
          // the group — callers turn `Some(empty)` into "skip this
          // route" and `Some(non-empty)` into "emit what we got",
          // both of which lose the missing leg without any retry
          // signal. Mirror the top-level missing-id path (`None`
          // here), which the route and best-local walkers report as
          // an interrupted attempt (`EINTR`).
          return None;
        }
      }
    }
  } else if nh.oif != 0 {
    out.push((nh.oif, nh.gw));
  }
  Some(out)
}

/// Whether nexthop `id` or, for a group, one of its members present in
/// `map` came from a malformed message (see [`NexthopInfo::malformed`]).
fn references_malformed_nexthop(
  map: &std::collections::HashMap<u32, NexthopInfo>,
  id: u32,
) -> bool {
  map.get(&id).is_some_and(|nh| {
    nh.malformed
      || nh.group.as_ref().is_some_and(|members| {
        members
          .iter()
          .any(|member| map.get(member).is_some_and(|member| member.malformed))
      })
  })
}

/// Whether nexthop `id` in `map` is a blackhole, as the kernel's
/// `nexthop_is_blackhole` decides: a single nexthop by its own
/// `NHA_BLACKHOLE`, and a group only when it has exactly one member and
/// that member is a blackhole. An id or member absent from `map` is not a
/// blackhole here; resolving it fails the attempt with `EINTR` instead.
fn is_blackhole_nexthop(map: &std::collections::HashMap<u32, NexthopInfo>, id: u32) -> bool {
  map.get(&id).is_some_and(|nh| match &nh.group {
    None => nh.blackhole,
    Some(members) => match members.as_slice() {
      [member] => map.get(member).is_some_and(|member| member.blackhole),
      _ => false,
    },
  })
}

/// Dumps the `family` routing table into `out`. Every usable route, one per
/// nexthop, goes to `convert` as `(family, oif, dst_len, dst, gateway)`, and
/// each route it returns is a candidate for `filter`, applied as `mode`
/// directs. On error, `out` is truncated back to its length on entry.
///
/// `dst` is `None` when the kernel omits `RTA_DST` (default route).
/// `gateway` is `None` when there is no `RTA_GATEWAY` (a directly attached /
/// link-scope route). The rest of the conversion is up to `convert`, which
/// lets `route_table` / `route_ipv4_table` / `route_ipv6_table` build
/// different concrete types from the same walk.
pub(super) fn netlink_routes_into<R, C, F>(
  family: AddressFamily,
  convert: C,
  filter: F,
  mode: FilterMode,
  out: &mut SmallVec<R>,
) -> io::Result<()>
where
  C: FnMut(u8, u32, u8, Option<IpAddr>, Option<IpAddr>) -> Option<R>,
  F: FnMut(&R) -> bool,
{
  netlink_routes_into_with(&mut Kernel, family, convert, filter, mode, out)
}

fn netlink_routes_into_with<T, R, C, F>(
  transport: &mut T,
  family: AddressFamily,
  mut convert: C,
  filter: F,
  mode: FilterMode,
  out: &mut SmallVec<R>,
) -> io::Result<()>
where
  T: Transport,
  C: FnMut(u8, u32, u8, Option<IpAddr>, Option<IpAddr>) -> Option<R>,
  F: FnMut(&R) -> bool,
{
  run_filtered(out, filter, mode, |routes| {
    netlink_routes_into_once(transport, family, &mut convert, routes)
  })
}

fn netlink_routes_into_once<T, R, C, F>(
  transport: &mut T,
  family: AddressFamily,
  mut convert: C,
  routes: &mut FilterSink<'_, R, F>,
) -> io::Result<()>
where
  T: Transport,
  C: FnMut(u8, u32, u8, Option<IpAddr>, Option<IpAddr>) -> Option<R>,
  F: FnMut(&R) -> bool,
{
  let mut on_route = |rtm_family, oif, dst_len, dst, gw| {
    if let Some(route) = convert(rtm_family, oif, dst_len, dst, gw) {
      routes.push(route);
    }
  };

  // Lazy nexthop-dump: we collect every `RTA_NH_ID` route we see
  // during the route walk and resolve them in a single post-walk
  // dump. This avoids paying the `RTM_GETNEXTHOP` round-trip when
  // no route uses nexthop objects (the typical Linux host today,
  // since `ip nexthop`-managed routes are a 5.3+ opt-in feature).
  // It also decouples ordinary route enumeration from nexthop-
  // subsystem availability — a transient `NLM_F_DUMP_INTR` or
  // unrelated nexthop churn during an upfront dump would fail
  // `route_table()` even on hosts whose route table contains no
  // `RTA_NH_ID` references.
  //
  // `rt_generic_addrs` (the gateway walker) and
  // `netlink_best_local_addrs_into` use the same pattern; keep the
  // three consistent.
  let mut deferred_nh: Vec<(u8, u8, Option<IpAddr>, u32)> = Vec::new();

  let req = NetlinkRouteRequest::new(RTM_GETROUTE as u16, 1, family.as_raw() as u8, 0);

  let request = req.as_bytes();
  let end = run_dump(transport, request, DUMP_RECV_BUF_SIZE, |h, received| {
    let hlen = received.len();

    match h.nlmsg_type as u32 {
      val if val == RTM_NEWROUTE => {
        // Bound the per-message slice to `hlen` rather than the
        // rest of the recv buffer. Netlink dumps routinely pack
        // multiple `RTM_NEWROUTE` messages into one recv(); an
        // unbounded slice would let the attribute walker below
        // run into the next message's header, mixing fields
        // across routes (or returning EINVAL on healthy kernel
        // output).
        let rtm = &received[NLMSG_HDRLEN..hlen];
        let rtm_header = RtmMessageHeader::parse(rtm)?;

        // The `IpRoute` model (destination + single gateway + single
        // output interface) only meaningfully represents
        // RTN_UNICAST and RTN_LOCAL routes. Skip everything else
        // — broadcast, multicast, blackhole, unreachable, prohibit,
        // nat, etc. don't have a usable single (oif, gw) tuple,
        // and emitting them as if they did would mislead callers.
        if rtm_header.rtm_type != RTN_UNICAST && rtm_header.rtm_type != RTN_LOCAL {
          return Ok(());
        }

        // Source-constrained policy routes (`rtm_src_len != 0` or
        // an `RTA_SRC` attribute present) only apply when the
        // packet's source matches that prefix. The current
        // `IpRoute` model has no field for the source constraint,
        // so emitting these rows would make a constrained route
        // look generally usable. Skip until the model carries
        // source prefixes (the `RTA_SRC` check happens during the
        // attribute walk below — flagged via `has_src_constraint`
        // and applied before the final on_route call).
        if rtm_header.rtm_src_len != 0 {
          return Ok(());
        }

        // TOS-specific routes only apply to packets whose IP ToS
        // byte matches `rtm_tos`. Emitting them as ordinary routes
        // would make a TOS-conditional route look usable for any
        // traffic. `IpRoute` has no TOS field, so skip.
        if rtm_header.rtm_tos != 0 {
          return Ok(());
        }

        let mut rtattr_buf = &rtm[RtmMessageHeader::SIZE..];
        let mut oif: u32 = 0;
        let mut dst: Option<IpAddr> = None;
        let mut gw: Option<IpAddr> = None;
        let mut has_src_constraint = false;
        // Track present-but-malformed for RTA_DST / RTA_GATEWAY.
        // The parsed `Option` is `None` for either "the
        // attribute had a wrong-family / too-short payload" *or*
        // "the attribute wasn't there." Keeping a separate
        // flag lets us reject a malformed attribute
        // outright without conflating it with the legitimate
        // "default-route" / "on-link" encodings (`dst` absent
        // with `rtm_dst_len == 0`, `gw` absent for direct
        // routes). Without this, a kernel emitting a wrong-sized
        // RTA_DST alongside `rtm_dst_len = 24` would surface as
        // `0.0.0.0/24`.
        let mut dst_present = false;
        let mut dst_malformed = false;
        let mut gw_malformed = false;
        // Set true when the route carries a cross-family
        // `RTA_VIA`. See the constant's doc comment for why we
        // skip these — the route walker can't represent a
        // mismatched-family gateway with `IpRoute`.
        let mut has_via = false;
        // Linux returns the full table id either inline in
        // `rtm_table` (values 0..=255) or via an RTA_TABLE
        // attribute when the id exceeds 255 — the kernel sets
        // `rtm_table = RT_TABLE_UNSPEC (0)` in that case. Track
        // the effective id so we can drop custom policy tables.
        let mut table_id: u32 = rtm_header.rtm_table as u32;
        // Routes installed via `ip nexthop` carry only an
        // RTA_NH_ID and no top-level RTA_OIF / RTA_MULTIPATH. We
        // capture the id and resolve it against the post-walk
        // RTM_GETNEXTHOP dump (`nh_map`) — this lets `route_table`
        // surface default routes installed through nexthop objects
        // (Linux 5.3+) that would otherwise be silently dropped by
        // the `oif == 0` guard.
        let mut nh_id: Option<u32> = None;
        // ECMP routes carry their nexthops inside RTA_MULTIPATH
        // (one or more `struct rtnexthop` each with sub-attrs).
        // We accumulate them and emit them after walking the
        // top-level attribute list, so we know `dst` / `dst_len`
        // before fanning out per-nexthop.
        let mut multipath: Option<&[u8]> = None;

        while rtattr_buf.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(rtattr_buf[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(rtattr_buf[2..4].try_into().unwrap()),
          };
          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > rtattr_buf.len() {
            return Err(rustix::io::Errno::INVAL.into());
          }
          let data = &rtattr_buf[RtAttr::SIZE..attrlen];
          let alen = rta_align_of(attrlen).min(rtattr_buf.len());

          match attr.ty {
            RTA_OIF if data.len() >= 4 => {
              oif = u32::from_ne_bytes(data[..4].try_into().unwrap());
            }
            RTA_DST => {
              dst_present = true;
              dst = parse_rta_ipaddr(rtm_header.rtm_family, data);
              if dst.is_none() {
                dst_malformed = true;
              }
            }
            RTA_GATEWAY => {
              gw = parse_rta_ipaddr(rtm_header.rtm_family, data);
              if gw.is_none() {
                gw_malformed = true;
              }
            }
            RTA_VIA => {
              // Cross-family gateway. `IpRoute` can't represent
              // an IPv4 route with an IPv6 next-hop or vice
              // versa, and treating the route as on-link
              // (`gw = None`) would silently misroute. Mark and
              // skip after the walk.
              has_via = true;
            }
            RTA_MULTIPATH => {
              multipath = Some(data);
            }
            RTA_SRC => {
              // Source constraint present even though `rtm_src_len`
              // was zero — defence-in-depth flag.
              has_src_constraint = true;
            }
            RTA_TABLE if data.len() >= 4 => {
              table_id = u32::from_ne_bytes(data[..4].try_into().unwrap());
            }
            RTA_NH_ID if data.len() >= 4 => {
              nh_id = Some(u32::from_ne_bytes(data[..4].try_into().unwrap()));
            }
            _ => {}
          }

          rtattr_buf = &rtattr_buf[alen..];
        }

        // Reject malformed routes before any further processing:
        //   - RTA_DST present but unparseable (wrong family / too
        //     short).
        //   - RTA_DST absent but `rtm_dst_len != 0`. The "default
        //     route" encoding is `dst absent + dst_len == 0`;
        //     anything else means the kernel claimed a non-zero
        //     prefix length without supplying the address, which
        //     would synthesize a fake `0.0.0.0/N` / `::/N`.
        //   - RTA_GATEWAY present but unparseable. Treating a
        //     malformed gateway as `None` would silently
        //     downgrade the route to "on-link", which is a
        //     different routing decision.
        if dst_malformed
          || gw_malformed
          || has_via
          || (dst.is_none() && rtm_header.rtm_dst_len != 0)
        {
          return Ok(());
        }
        // Suppress the "unused" warning for the present flag —
        // `dst_malformed` already encodes the real branch we care
        // about.
        let _ = dst_present;

        if has_src_constraint {
          return Ok(());
        }

        // Drop routes from custom policy tables. The three
        // standard RPDB tables consulted by the default rule
        // chain are `local` (255), `main` (254), and `default`
        // (253); together they describe what the kernel would
        // actually do for any outbound packet on a host without
        // custom `ip rule` policy. Anything outside that set is
        // a custom policy table selected by `ip rule` with
        // fwmark / iif / uid / etc., whose constraints aren't
        // representable in `IpRoute`.
        if table_id != RT_TABLE_MAIN as u32
          && table_id != RT_TABLE_LOCAL
          && table_id != RT_TABLE_DEFAULT
        {
          return Ok(());
        }

        // Resolve nexthop-object references. The route had only an
        // RTA_NH_ID — look up the nexthop in the dump map. Single
        // leaves emit one route; groups fan out to one route per
        // member (similar to RTA_MULTIPATH).
        //
        // Lazy resolution: defer every `RTA_NH_ID` route to the
        // post-walk pass. The pass dumps `RTM_GETNEXTHOP` once
        // and resolves the entire batch, and the dump is skipped
        // when no route uses nexthop objects.
        //
        // `resolve_nh_id` outcomes (handled by the post-walk
        // block):
        //   - `None`: id absent from the dump. Surface as
        //     `EINTR` so the caller can retry — kernel state
        //     was changing during enumeration.
        //   - `Some(empty)`: id present but unusable
        //     (blackhole / dead / linkdown / unresolved, or a
        //     group whose members are all filtered). Skip the
        //     route silently.
        //   - `Some(non-empty)`: emit one route per resolved
        //     `(oif, gw)`.
        if let Some(id) = nh_id {
          deferred_nh.push((rtm_header.rtm_family, rtm_header.rtm_dst_len, dst, id));
          return Ok(());
        }

        // For ECMP routes, decode `RTA_MULTIPATH` and emit one
        // route per nexthop. The wire format of each nexthop is
        // `struct rtnexthop { u16 rtnh_len; u8 rtnh_flags; u8
        // rtnh_hops; s32 rtnh_ifindex; }` followed by RTA-encoded
        // sub-attributes (typically RTA_GATEWAY). Skipping ECMP
        // routes would make `route_table_by_filter(|r|
        // r.is_default())` return *no* default route on a
        // multi-WAN host where the kernel installs only `default
        // nexthop via A dev e0 nexthop via B dev e1`.
        if let Some(mp) = multipath {
          walk_multipath(
            rtm_header.rtm_family,
            rtm_header.rtm_dst_len,
            dst,
            mp,
            &mut on_route,
          );
          return Ok(());
        }

        // Skip routes that arrived without RTA_OIF and weren't
        // ECMP — emitting `oif=0` would mislead callers into
        // thinking the route was usable on interface 0.
        if oif == 0 {
          return Ok(());
        }

        on_route(rtm_header.rtm_family, oif, rtm_header.rtm_dst_len, dst, gw);
      }
      _ => {}
    }
    Ok(())
  })?;

  if matches!(end, DumpEnd::FamilyUnavailable) {
    return Ok(());
  }

  // Resolve any deferred `RTA_NH_ID` references in a single batch.
  // Skipping this block when nothing was deferred is the whole
  // point of the lazy-dump optimization — a host with no
  // nexthop-object routes never pays the `RTM_GETNEXTHOP`
  // round-trip. `None` from `resolve_nh_id` means the id wasn't
  // in the dump (kernel state changed during enumeration); we
  // surface that as `EINTR` so the caller can retry rather than
  // silently lose the route. `Some(empty)` means the nexthop is
  // present but unusable (blackhole / down) — skip silently.
  // `Some(non-empty)` emits one route per resolved leaf.
  if !deferred_nh.is_empty() {
    let nh_map = dump_nexthops(transport)?;
    for (rfamily, dst_len, dst, id) in deferred_nh {
      match resolve_nh_id(&nh_map, id) {
        None => return Err(rustix::io::Errno::INTR.into()),
        Some(resolved) => {
          for (nh_oif, nh_gw) in resolved {
            on_route(rfamily, nh_oif, dst_len, dst, nh_gw);
          }
        }
      }
    }
  }

  Ok(())
}

/// Walk the contents of an `RTA_MULTIPATH` attribute payload and call
/// `on_route(family, oif, dst_len, dst, gw)` for each nexthop. Each
/// nexthop is a `struct rtnexthop` followed by RTA-encoded sub-attrs
/// (typically `RTA_GATEWAY`). Aligns advance pointers like the kernel
/// (4-byte `RTA_ALIGNTO`).
fn walk_multipath<F>(
  rtm_family: u8,
  dst_len: u8,
  dst: Option<IpAddr>,
  mut buf: &[u8],
  on_route: &mut F,
) where
  F: FnMut(u8, u32, u8, Option<IpAddr>, Option<IpAddr>),
{
  // sizeof(struct rtnexthop) = 8 (u16 + u8 + u8 + i32).
  const RTNH_SIZE: usize = 8;

  while buf.len() >= RTNH_SIZE {
    let nh_len = u16::from_ne_bytes(buf[..2].try_into().unwrap()) as usize;
    if nh_len < RTNH_SIZE || nh_len > buf.len() {
      // Malformed nexthop; stop rather than risk reading off the end.
      break;
    }
    let nh_flags = buf[2];
    // byte 3 is `rtnh_hops` (weight), not used here.
    let nh_ifindex = i32::from_ne_bytes(buf[4..8].try_into().unwrap()) as u32;

    // Skip nexthops the kernel keeps in the dump but marks unusable
    // (`RTNH_F_DEAD` / `RTNH_F_LINKDOWN` / `RTNH_F_UNRESOLVED`).
    // Surfacing those as ordinary `IpRoute` entries would lie about
    // reachability: e.g. an ECMP default with one nexthop's carrier
    // dropped would still appear as two live routes.
    let unusable = RTNH_F_DEAD | RTNH_F_LINKDOWN | RTNH_F_UNRESOLVED;
    if nh_flags & unusable != 0 {
      let nh_aligned = rta_align_of(nh_len).min(buf.len());
      if nh_aligned == 0 {
        break;
      }
      buf = &buf[nh_aligned..];
      continue;
    }

    // Decode sub-attributes. We track the gateway and three skip flags:
    //   - `nh_gw = Some(addr)`: parsed RTA_GATEWAY → emit with this gw.
    //   - `nh_gw = None`, no skip flag set: no gateway sub-attr at
    //     all → on-link nexthop, emit with `gw = None`.
    //   - `nh_gw_malformed = true`: RTA_GATEWAY sub-attr was present
    //     but parse_rta_ipaddr returned None → skip (treating
    //     malformed as on-link would silently downgrade the route
    //     to direct).
    //   - `nh_has_via = true`: the nexthop carries an `RTA_VIA`
    //     cross-family gateway, which `IpRoute` can't represent →
    //     skip (matches the top-level RTA_VIA rule).
    //   - `nh_truncated = true`: the sub-attribute walk encountered
    //     a length that wouldn't fit the remaining buffer (i.e. the
    //     nexthop's claimed size was inconsistent with its
    //     contents). Without this guard, breaking out of the walk
    //     mid-stream and falling through to `on_route` with whatever
    //     state we'd parsed so far could turn a truncated gateway
    //     into a fake on-link route — strictly worse than a clean
    //     skip, since callers can't distinguish corrupted ECMP data
    //     from a real direct nexthop.
    let mut nh_gw: Option<IpAddr> = None;
    let mut nh_gw_malformed = false;
    let mut nh_has_via = false;
    let mut nh_truncated = false;
    let mut sub = &buf[RTNH_SIZE..nh_len];
    while sub.len() >= RtAttr::SIZE {
      let attr_len = u16::from_ne_bytes(sub[..2].try_into().unwrap()) as usize;
      let attr_ty = u16::from_ne_bytes(sub[2..4].try_into().unwrap());
      if attr_len < RtAttr::SIZE || attr_len > sub.len() {
        nh_truncated = true;
        break;
      }
      if attr_ty == RTA_GATEWAY {
        nh_gw = parse_rta_ipaddr(rtm_family, &sub[RtAttr::SIZE..attr_len]);
        if nh_gw.is_none() {
          nh_gw_malformed = true;
        }
      } else if attr_ty == RTA_VIA {
        nh_has_via = true;
      }
      let alen = rta_align_of(attr_len).min(sub.len());
      sub = &sub[alen..];
    }

    if nh_ifindex != 0 && !nh_gw_malformed && !nh_has_via && !nh_truncated {
      on_route(rtm_family, nh_ifindex, dst_len, dst, nh_gw);
    }

    // Advance to the next nexthop, RTA-aligned.
    let nh_aligned = rta_align_of(nh_len).min(buf.len());
    if nh_aligned == 0 {
      break;
    }
    buf = &buf[nh_aligned..];
  }
}

/// What to do with a netlink `NLMSG_ERROR` reply.
#[derive(Debug)]
enum NlmsgErrOutcome {
  /// `errno == 0`: a plain ack the kernel emitted unsolicited; the
  /// caller should keep iterating.
  Ack,
  /// `errno` indicates the requested address family or subsystem
  /// isn't installed on this host (`EOPNOTSUPP`, `EPROTONOSUPPORT`,
  /// `EAFNOSUPPORT`). The caller should short-circuit and return an
  /// empty result for this dump rather than fail. Keeps single-stack
  /// hosts from turning a populated v4 result into `Err` when the v6
  /// dump fails because there is no v6 stack.
  FamilyUnavailable,
}

/// Decode the `nlmsgerr` body of an `NLMSG_ERROR` reply. The wire
/// format is a 4-byte signed errno (negative on failure, 0 on ack)
/// followed by a copy of the offending request header. Real syscall
/// errors propagate as `Err`; family-unavailable errnos are surfaced
/// to the caller via [`NlmsgErrOutcome::FamilyUnavailable`] so each
/// walker can decide how to represent "this family is empty".
///
/// The "family-unavailable" set (`EOPNOTSUPP`, `EPROTONOSUPPORT`,
/// `EAFNOSUPPORT`) is read from `rustix::io::Errno`. The numeric
/// values for these errnos differ across Linux architectures — x86 /
/// arm have 95 / 93 / 97, MIPS uses 122 / 120 / 124, SPARC uses 45 /
/// 43 / 47 — so a hardcoded literal whitelist would silently fail
/// the recovery path on those targets.
fn decode_nlmsgerr(received: &[u8], hlen: usize) -> io::Result<NlmsgErrOutcome> {
  use rustix::io::Errno;

  if hlen < NLMSG_HDRLEN + 4 {
    return Err(Errno::INVAL.into());
  }
  let errno = i32::from_ne_bytes(received[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap());
  if errno == 0 {
    return Ok(NlmsgErrOutcome::Ack);
  }
  // The kernel reports negative errno values in `nlmsgerr.error`.
  let raw = errno
    .checked_neg()
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid NLMSG_ERROR errno"))?;
  if raw <= 0 {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "invalid NLMSG_ERROR errno",
    ));
  }
  if raw == Errno::OPNOTSUPP.raw_os_error()
    || raw == Errno::PROTONOSUPPORT.raw_os_error()
    || raw == Errno::AFNOSUPPORT.raw_os_error()
  {
    return Ok(NlmsgErrOutcome::FamilyUnavailable);
  }
  Err(io::Error::from_raw_os_error(raw))
}

/// Push every usable nexthop's `oif` from an `RTA_MULTIPATH`
/// attribute payload into `out`. Same skip-rules as `walk_multipath`
/// (`RTNH_F_DEAD` / `RTNH_F_LINKDOWN` / `RTNH_F_UNRESOLVED`, and
/// `oif == 0`) but only collects interface indices — the default-route
/// walk doesn't need to decode gateway sub-attrs.
///
/// Used by the default-route walk so an ECMP default with N usable
/// nexthops contributes all N interfaces, not just the first one the
/// kernel listed.
///
/// Unlike `walk_multipath`, a malformed list fails with `EINVAL` rather
/// than ending the walk early, which would report a partial interface
/// set. The list is malformed when a nonempty remainder is shorter than a
/// `struct rtnexthop`, or when an `rtnh_len` is shorter than that header
/// or overruns the payload; only the final entry may omit its alignment
/// padding. On error, `out` may already hold some of the list's
/// interfaces.
fn multipath_oifs_into(mut buf: &[u8], out: &mut SmallVec<u32>) -> io::Result<()> {
  const RTNH_SIZE: usize = 8;
  let unusable = RTNH_F_DEAD | RTNH_F_LINKDOWN | RTNH_F_UNRESOLVED;
  while !buf.is_empty() {
    if buf.len() < RTNH_SIZE {
      return Err(rustix::io::Errno::INVAL.into());
    }
    let nh_len = u16::from_ne_bytes(buf[..2].try_into().unwrap()) as usize;
    if nh_len < RTNH_SIZE || nh_len > buf.len() {
      return Err(rustix::io::Errno::INVAL.into());
    }
    let nh_flags = buf[2];
    let nh_ifindex = i32::from_ne_bytes(buf[4..8].try_into().unwrap()) as u32;
    if nh_flags & unusable == 0 && nh_ifindex != 0 {
      out.push(nh_ifindex);
    }
    // `nh_len >= RTNH_SIZE`, so every entry advances the walk.
    buf = &buf[rta_align_of(nh_len).min(buf.len())..];
  }
  Ok(())
}

/// Decode the native-endian `u32` payload of a fixed-size attribute such
/// as `RTA_OIF`. The kernel emits four bytes; a shorter payload is
/// malformed and fails with `EINVAL`.
#[inline]
fn rta_u32(data: &[u8]) -> io::Result<u32> {
  match data.get(..4) {
    Some(bytes) => Ok(u32::from_ne_bytes(bytes.try_into().unwrap())),
    None => Err(rustix::io::Errno::INVAL.into()),
  }
}

/// Whether an `RTA_CACHEINFO` payload marks its route expired.
///
/// The kernel reports the remaining lifetime in `rta_expires`, a
/// native-endian `i32` at offset 8 of `struct rta_cacheinfo`, and keeps an
/// expired route in the dump with a negative value until garbage
/// collection (`rtnl_put_cacheinfo`). Zero means no expiry. The kernel
/// emits the whole 32-byte struct; a payload that ends before
/// `rta_expires` is malformed and fails with `EINVAL`.
#[inline]
fn rta_expired(data: &[u8]) -> io::Result<bool> {
  match data.get(8..12) {
    Some(bytes) => Ok(i32::from_ne_bytes(bytes.try_into().unwrap()) < 0),
    None => Err(rustix::io::Errno::INVAL.into()),
  }
}

/// Decode an `RTA_DST` / `RTA_GATEWAY` attribute payload as the IP family
/// declared by `rtm_family`. Netlink RTA address payloads are in network
/// byte order regardless of host endianness.
#[inline]
fn parse_rta_ipaddr(rtm_family: u8, data: &[u8]) -> Option<IpAddr> {
  match AddressFamily::from_raw(rtm_family as u16) {
    AddressFamily::INET if data.len() >= 4 => {
      let bytes: [u8; 4] = data[..4].try_into().unwrap();
      Some(IpAddr::V4(bytes.into()))
    }
    AddressFamily::INET6 if data.len() >= 16 => {
      let bytes: [u8; 16] = data[..16].try_into().unwrap();
      Some(IpAddr::V6(bytes.into()))
    }
    _ => None,
  }
}

pub(super) fn rt_generic_addrs<A, F>(
  family: AddressFamily,
  rta: u16,
  rtn: Option<u8>,
  f: F,
  mode: FilterMode,
) -> io::Result<SmallVec<A>>
where
  A: Address + Eq,
  F: FnMut(&IpAddr) -> bool,
{
  rt_generic_addrs_with(&mut Kernel, family, rta, rtn, f, mode)
}

fn rt_generic_addrs_with<T, A, F>(
  transport: &mut T,
  family: AddressFamily,
  rta: u16,
  rtn: Option<u8>,
  mut f: F,
  mode: FilterMode,
) -> io::Result<SmallVec<A>>
where
  T: Transport,
  A: Address + Eq,
  F: FnMut(&IpAddr) -> bool,
{
  let mut gateways = SmallVec::new();
  run_filtered(
    &mut gateways,
    |gateway: &A| f(&gateway.addr()),
    mode,
    |gateways| rt_generic_addrs_once(transport, family, rta, rtn, gateways),
  )?;
  Ok(gateways)
}

fn rt_generic_addrs_once<T, A, F>(
  transport: &mut T,
  family: AddressFamily,
  rta: u16,
  rtn: Option<u8>,
  gateways: &mut FilterSink<'_, A, F>,
) -> io::Result<()>
where
  T: Transport,
  A: Address + Eq,
  F: FnMut(&A) -> bool,
{
  // Lazy nexthop-dump: don't pay the `RTM_GETNEXTHOP` round-trip
  // unless the route walk actually encounters an `RTA_NH_ID`
  // attribute. The vast majority of Linux hosts have no `ip
  // nexthop`-managed routes, so skipping the dump makes a typical
  // `gateway_addrs()` call ~12 µs faster (benchmarked).
  // Routes that *do* reference a nexthop object collect into
  // `deferred_nh` here and resolve in a single post-walk pass.
  let mut deferred_nh: SmallVec<u32> = SmallVec::new();

  let req = NetlinkRouteRequest::new(RTM_GETROUTE as u16, 1, family.as_raw() as u8, 0);

  // Policy-routing tables and multipath/ECMP entries can surface the
  // same gateway on multiple route messages. Dedup via a HashSet
  // keyed by `(index, IpAddr)`, matching the pattern already used in
  // `src/bsd_like/rt_generic.rs` and `src/windows/gateway.rs`. The
  // dedup runs before the filter, which sees each gateway once per
  // interface.
  let mut seen: HashSet<(u32, IpAddr)> = HashSet::new();

  let request = req.as_bytes();
  let end = run_dump(transport, request, DUMP_RECV_BUF_SIZE, |h, received| {
    let hlen = received.len();

    match h.nlmsg_type as u32 {
      val if val == RTM_NEWROUTE => {
        // See `netlink_interface_once` for why this is bounded to `hlen`.
        let rtm = &received[NLMSG_HDRLEN..hlen];
        let rtm_header = RtmMessageHeader::parse(rtm)?;

        if let Some(rtn) = rtn {
          if rtm_header.rtm_type != rtn {
            return Ok(());
          }
        }

        let mut rtattr_buf = &rtm[RtmMessageHeader::SIZE..];
        // Top-level `rta` matches all share `current_ifi` from
        // RTA_OIF, so we only need to remember the address — the
        // ifindex is back-filled at emit time. Stays at the
        // smaller `IpAddr` element size (17 bytes vs 24 for the
        // (u32, IpAddr) pair) so the inline buffer doesn't bloat
        // on the hot path. Per-nexthop entries from RTA_MULTIPATH
        // and RTA_NH_ID carry their own ifindex and are emitted
        // straight into `gateways`, bypassing this vec.
        let mut tmp_addrs: SmallVec<IpAddr> = SmallVec::new();
        let mut current_ifi = 0;
        let mut multipath: Option<&[u8]> = None;
        let mut nh_id: Option<u32> = None;
        while rtattr_buf.len() >= RtAttr::SIZE {
          let attr = RtAttr {
            len: u16::from_ne_bytes(rtattr_buf[..2].try_into().unwrap()),
            ty: u16::from_ne_bytes(rtattr_buf[2..4].try_into().unwrap()),
          };

          let attrlen = attr.len as usize;
          if attrlen < RtAttr::SIZE || attrlen > rtattr_buf.len() {
            // Same rationale as in `netlink_default_route_interface_indices_once`:
            // a partially-parsed route could emit a bogus address
            // into `gateways`. Fail the whole call instead.
            return Err(rustix::io::Errno::INVAL.into());
          }

          let data = &rtattr_buf[RtAttr::SIZE..attrlen];
          let alen = rta_align_of(attrlen).min(rtattr_buf.len());

          match attr.ty {
            val if val == rta => match (
              family,
              AddressFamily::from_raw(rtm_header.rtm_family as u16),
            ) {
              (AddressFamily::INET, AddressFamily::INET)
              | (AddressFamily::UNSPEC, AddressFamily::INET)
                if data.len() >= 4 =>
              {
                // Netlink address payloads are already in network
                // byte order; `Ipv4Addr::from([u8; 4])` is
                // network-order-by-contract and host-endian-
                // independent. A `u32::from_ne_bytes(...).swap_bytes()`
                // decode is only right on little-endian and would
                // byte-reverse the address on big-endian Linux.
                // Match the canonical `parse_rta_ipaddr` shape.
                let bytes: [u8; 4] = data[..4].try_into().unwrap();
                tmp_addrs.push(IpAddr::V4(bytes.into()));
              }
              (AddressFamily::INET6, AddressFamily::INET6)
              | (AddressFamily::UNSPEC, AddressFamily::INET6)
                if data.len() >= 16 =>
              {
                // `Ipv6Addr::from([u8; 16])` is also
                // network-order-by-contract — same rationale as
                // the v4 branch above — and keeps both arms
                // uniform with `parse_rta_ipaddr`.
                let bytes: [u8; 16] = data[..16].try_into().unwrap();
                tmp_addrs.push(IpAddr::V6(bytes.into()));
              }
              _ => {}
            },
            RTA_OIF => {
              if data.len() >= 4 {
                let idx = u32::from_ne_bytes(data[..4].try_into().unwrap());
                current_ifi = idx;
              }
            }
            RTA_MULTIPATH => {
              multipath = Some(data);
            }
            RTA_NH_ID if data.len() >= 4 => {
              nh_id = Some(u32::from_ne_bytes(data[..4].try_into().unwrap()));
            }
            _ => {}
          }

          rtattr_buf = &rtattr_buf[alen..];
        }

        // Inline closure for the dedup + try_from + push step.
        // Avoids duplicate copies across the top-level and
        // multipath paths and keeps the per-path code tight.
        //
        // It's a normal local closure — no boxing — so the borrow
        // checker requires we drop the `gateways` / `seen`
        // borrows before the next path runs. Each emit block is
        // a separate statement, which is enough.
        let mut emit = |idx: u32, raw: IpAddr| {
          if let Some(addr) = A::try_from(idx, raw) {
            if seen.insert((addr.index(), addr.addr())) {
              gateways.push(addr);
            }
          }
        };

        // Top-level matches share `current_ifi`.
        for raw in tmp_addrs.drain(..) {
          emit(current_ifi, raw);
        }

        // ECMP: each `struct rtnexthop` carries its own oif and
        // sub-attrs. Pull the gateway sub-attr per nexthop —
        // important on multi-WAN hosts where the only gateway
        // information lives inside RTA_MULTIPATH and the
        // top-level lookup picks up nothing. Per-nexthop entries
        // emit straight into `gateways` via `emit`, bypassing
        // `tmp_addrs` so we don't pay the size growth of a
        // (u32, IpAddr) inline buffer for them either.
        if rta == RTA_GATEWAY {
          if let Some(mp) = multipath {
            multipath_gateways_into(rtm_header.rtm_family, mp, &mut emit);
          }

          // Nexthop-object: defer to the post-walk resolution
          // pass. We collect the bare `nh_id`s here and dump the
          // nexthop map once at the end if any were seen — most
          // hosts have none, in which case we skip the dump
          // entirely.
          if let Some(id) = nh_id {
            deferred_nh.push(id);
          }
        }
      }
      _ => {}
    }
    Ok(())
  })?;

  // Keep the gateways collected so far, as the route walker keeps its
  // routes: a deferred filter may already have accepted them.
  if matches!(end, DumpEnd::FamilyUnavailable) {
    return Ok(());
  }

  // Resolve any deferred `RTA_NH_ID` references in a single batch.
  // Skipping this block when nothing was deferred is the whole
  // point of the lazy-dump optimization.
  if !deferred_nh.is_empty() {
    let nh_map = dump_nexthops(transport)?;
    for id in deferred_nh {
      if let Some(resolved) = resolve_nh_id(&nh_map, id) {
        for (oif, maybe_gw) in resolved {
          if let Some(gw) = maybe_gw {
            if let Some(addr) = A::try_from(oif, gw) {
              if seen.insert((addr.index(), addr.addr())) {
                gateways.push(addr);
              }
            }
          }
        }
      }
      // `None` (id absent from snapshot) is silently skipped —
      // gateway enumeration is best-effort by design (matches the
      // historical contract of returning `Ok([])` rather than
      // `Err` on transient races), so unlike the route walker it
      // does not treat the miss as an interrupted dump.
    }
  }

  Ok(())
}

/// Walk an `RTA_MULTIPATH` payload and call `sink(oif, gateway)` for
/// each usable nexthop that has an `RTA_GATEWAY` sub-attribute.
/// Skips nexthops with `RTNH_F_DEAD / RTNH_F_LINKDOWN /
/// RTNH_F_UNRESOLVED`, an `oif` of zero, or no gateway sub-attr.
fn multipath_gateways_into<F>(rtm_family: u8, mut buf: &[u8], sink: &mut F)
where
  F: FnMut(u32, IpAddr),
{
  const RTNH_SIZE: usize = 8;
  let unusable = RTNH_F_DEAD | RTNH_F_LINKDOWN | RTNH_F_UNRESOLVED;
  while buf.len() >= RTNH_SIZE {
    let nh_len = u16::from_ne_bytes(buf[..2].try_into().unwrap()) as usize;
    if nh_len < RTNH_SIZE || nh_len > buf.len() {
      break;
    }
    let nh_flags = buf[2];
    let nh_ifindex = i32::from_ne_bytes(buf[4..8].try_into().unwrap()) as u32;

    if nh_flags & unusable == 0 && nh_ifindex != 0 {
      // Walk sub-attributes for RTA_GATEWAY.
      let mut sub = &buf[RTNH_SIZE..nh_len];
      while sub.len() >= RtAttr::SIZE {
        let attr_len = u16::from_ne_bytes(sub[..2].try_into().unwrap()) as usize;
        let attr_ty = u16::from_ne_bytes(sub[2..4].try_into().unwrap());
        if attr_len < RtAttr::SIZE || attr_len > sub.len() {
          break;
        }
        if attr_ty == RTA_GATEWAY {
          if let Some(gw) = parse_rta_ipaddr(rtm_family, &sub[RtAttr::SIZE..attr_len]) {
            sink(nh_ifindex, gw);
          }
        }
        let alen = rta_align_of(attr_len).min(sub.len());
        sub = &sub[alen..];
      }
    }

    let nh_aligned = rta_align_of(nh_len).min(buf.len());
    if nh_aligned == 0 {
      break;
    }
    buf = &buf[nh_aligned..];
  }
}

#[repr(C)]
#[derive(Debug)]
struct RtmMessageHeader {
  rtm_family: u8,
  rtm_dst_len: u8,
  rtm_src_len: u8,
  rtm_tos: u8,
  rtm_table: u8,
  rtm_protocol: u8,
  rtm_scope: u8,
  rtm_type: u8,
  rtm_flags: u32,
}

impl RtmMessageHeader {
  const SIZE: usize = std::mem::size_of::<Self>();

  #[inline]
  fn parse(src: &[u8]) -> io::Result<Self> {
    if src.len() < Self::SIZE {
      return Err(rustix::io::Errno::INVAL.into());
    }

    Ok(Self {
      rtm_family: src[0],
      rtm_dst_len: src[1],
      rtm_src_len: src[2],
      rtm_tos: src[3],
      rtm_table: src[4],
      rtm_protocol: src[5],
      rtm_scope: src[6],
      rtm_type: src[7],
      rtm_flags: u32::from_ne_bytes(src[8..12].try_into().unwrap()),
    })
  }
}

// Round the length of a netlink message up to align it properly.
#[inline]
const fn nlm_align_of(msg_len: usize) -> Option<usize> {
  let align = NLMSG_ALIGNTO as usize;
  match msg_len.checked_add(align - 1) {
    Some(len) => Some(len & !(align - 1)),
    None => None,
  }
}

// Round the length of a netlink route attribute up to align it
// properly.
#[inline]
const fn rta_align_of(attrlen: usize) -> usize {
  const RTA_ALIGNTO: usize = 0x4;
  (attrlen + RTA_ALIGNTO - 1) & !(RTA_ALIGNTO - 1)
}

/// A pre-serialized RTM_GET* dump request. Stored as a byte array
/// (rather than a `repr(C)` struct with a 16-byte `nlmsghdr` + 1-byte
/// `rtgenmsg`) on purpose: the typed form has 3 trailing padding bytes
/// after `family` for u32 alignment, and reading those padding bytes
/// out via `as_bytes()` is UB by Rust's rules — typed field writes
/// and by-value moves are allowed to leave padding uninitialized even
/// if it was initially zeroed. With a `[u8; N]` body the padding
/// concept doesn't exist; every byte we send is one we explicitly
/// wrote.
struct NetlinkRouteRequest {
  bytes: [u8; Self::SIZE],
}

impl NetlinkRouteRequest {
  /// `nlmsghdr` (16 bytes) + `rtgenmsg` (1 byte) rounded up to
  /// `NLMSG_ALIGNTO` (4 bytes) = 20, the size a `repr(C)` struct of
  /// the same fields serializes to.
  const SIZE: usize = (mem::size_of::<MessageHeader>()
    + mem::size_of::<u8>() // rtgenmsg::family
    + (NLMSG_ALIGNTO as usize - 1))
    & !(NLMSG_ALIGNTO as usize - 1);

  #[inline]
  fn new(proto: u16, seq: u32, family: u8, _ifi: u32) -> Self {
    // TODO(al8n): do not dump when ifi is not 0
    let mut bytes = [0u8; Self::SIZE];
    // `nlmsghdr` (offsets per the C layout):
    //   bytes 0..4   nlmsg_len  : u32
    //   bytes 4..6   nlmsg_type : u16
    //   bytes 6..8   nlmsg_flags: u16
    //   bytes 8..12  nlmsg_seq  : u32
    //   bytes 12..16 nlmsg_pid  : u32
    bytes[0..4].copy_from_slice(&(Self::SIZE as u32).to_ne_bytes());
    bytes[4..6].copy_from_slice(&proto.to_ne_bytes());
    bytes[6..8].copy_from_slice(&((NLM_F_DUMP | NLM_F_REQUEST) as u16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
    bytes[12..16].copy_from_slice(&std::process::id().to_ne_bytes());
    // `rtgenmsg` body: a single u8 at offset 16. Bytes 17..20 are the
    // NLMSG_ALIGNTO trailer; they were zeroed by the array
    // initializer above and the kernel ignores them past the message
    // body.
    bytes[16] = family;
    Self { bytes }
  }

  #[inline]
  fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

#[repr(C)]
#[derive(Debug)]
struct IfInfoMessageHeader {
  family: u8,
  x_ifi_pad: u8,
  ty: u16,
  index: i32,
  flags: u32,
  change: u32,
}

impl IfInfoMessageHeader {
  const SIZE: usize = mem::size_of::<Self>();

  #[inline]
  fn parse(src: &[u8]) -> io::Result<Self> {
    if src.len() < Self::SIZE {
      return Err(rustix::io::Errno::INVAL.into());
    }

    Ok(Self {
      family: src[0],
      x_ifi_pad: src[1],
      ty: u16::from_ne_bytes(src[2..4].try_into().unwrap()),
      index: i32::from_ne_bytes(src[4..8].try_into().unwrap()),
      flags: u32::from_ne_bytes(src[8..12].try_into().unwrap()),
      change: u32::from_ne_bytes(src[12..16].try_into().unwrap()),
    })
  }
}

#[repr(C)]
struct RtAttr {
  len: u16,
  ty: u16,
}

impl RtAttr {
  const SIZE: usize = mem::size_of::<Self>();
}

#[repr(C)]
#[derive(Debug)]
struct IfNetMessageHeader {
  family: u8,
  prefix_len: u8,
  flags: u8,
  scope: u8,
  index: u32,
}

impl IfNetMessageHeader {
  const SIZE: usize = mem::size_of::<Self>();

  /// Decode an `ifaddrmsg` header from the start of the netlink
  /// message body. Returns `EINVAL` for short buffers — a malformed
  /// `RTM_NEWADDR` with `nlmsg_len == NLMSG_HDRLEN` would otherwise
  /// reach the field reads with an empty `msg_buf` and panic on the
  /// raw index.
  #[inline]
  fn parse(src: &[u8]) -> io::Result<Self> {
    if src.len() < Self::SIZE {
      return Err(rustix::io::Errno::INVAL.into());
    }
    let family = AddressFamily::from_raw(src[0] as u16);
    let prefix_len = src[1];
    if (family == AddressFamily::INET && prefix_len > 32)
      || (family == AddressFamily::INET6 && prefix_len > 128)
    {
      return Err(rustix::io::Errno::INVAL.into());
    }
    Ok(Self {
      family: src[0],
      prefix_len,
      flags: src[2],
      scope: src[3],
      index: u32::from_ne_bytes(src[4..8].try_into().unwrap()),
    })
  }
}

#[inline]
fn decode_nlmsghdr(src: &[u8]) -> MessageHeader {
  let hlen = u32::from_ne_bytes(src[..4].try_into().unwrap());
  let hty = u16::from_ne_bytes(src[4..6].try_into().unwrap());
  let hflags = u16::from_ne_bytes(src[6..8].try_into().unwrap());
  let hseq = u32::from_ne_bytes(src[8..12].try_into().unwrap());
  let hpid = u32::from_ne_bytes(src[12..16].try_into().unwrap());
  MessageHeader {
    nlmsg_len: hlen,
    nlmsg_type: hty,
    nlmsg_flags: hflags,
    nlmsg_seq: hseq,
    nlmsg_pid: hpid,
  }
}

/// Runs every netlink dump walker over the datagrams in `data`, each walker
/// with a replay of its own; see [`Replay::from_fuzz_input`] for the framing.
///
/// This hook exists only in cargo-fuzz builds and is not part of the normal
/// crate API. Walker errors are expected for arbitrary input; the invariant
/// is that no input may panic or hang.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_netlink_dump(data: &[u8]) {
  let replay = || Replay::from_fuzz_input(data);
  let family = AddressFamily::UNSPEC;

  let _ = netlink_interface_with(&mut replay(), family, 0);
  let mut best = SmallVec::<crate::IfNet>::new();
  let _ = netlink_best_local_addrs_into_with(&mut replay(), family, &mut best);
  let _ = dump_nexthops(&mut replay());

  // A small deferral limit lets short inputs reach a commit, and the filters
  // reject some entries so that the compaction runs.
  for mode in [FilterMode::Pure, FilterMode::Deferred(2)] {
    let mut addrs = SmallVec::<crate::IfNet>::new();
    let _ = netlink_addr_into_with(&mut replay(), family, 0, IpAddr::is_ipv4, mode, &mut addrs);
    let mut routes = SmallVec::new();
    let _ = netlink_routes_into_with(
      &mut replay(),
      family,
      |rtm_family, oif, dst_len, dst, gw| Some((rtm_family, oif, dst_len, dst, gw)),
      |&(_, oif, ..)| oif % 2 == 0,
      mode,
      &mut routes,
    );
    let _: io::Result<SmallVec<crate::IfAddr>> = rt_generic_addrs_with(
      &mut replay(),
      family,
      RTA_GATEWAY,
      None,
      IpAddr::is_ipv4,
      mode,
    );
  }
}

#[cfg(test)]
mod netlink_tests {
  use super::*;
  use crate::{IfAddr, IfNet};

  const TEST_SEQ: u32 = 1;
  const TEST_PID: u32 = 42;

  fn frame(ty: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + body.len();
    let aligned = nlm_align_of(len).unwrap();
    let mut frame = vec![0; aligned];
    frame[..4].copy_from_slice(&(len as u32).to_ne_bytes());
    frame[4..6].copy_from_slice(&ty.to_ne_bytes());
    frame[6..8].copy_from_slice(&flags.to_ne_bytes());
    frame[8..12].copy_from_slice(&TEST_SEQ.to_ne_bytes());
    frame[12..16].copy_from_slice(&TEST_PID.to_ne_bytes());
    frame[NLMSG_HDRLEN..len].copy_from_slice(body);
    frame
  }

  fn parse_dump(data: &[u8]) -> io::Result<(Vec<u16>, usize)> {
    let mut types = Vec::new();
    let mut done = 0;
    for message in DumpMessages::new(data, TEST_SEQ, TEST_PID) {
      match message? {
        DumpMessage::Message(header, _) => types.push(header.nlmsg_type),
        DumpMessage::Error(_) => {}
        DumpMessage::Done => done += 1,
      }
    }
    Ok((types, done))
  }

  fn rtattr(ty: u16, payload: &[u8]) -> Vec<u8> {
    let len = RtAttr::SIZE + payload.len();
    let mut attr = vec![0; rta_align_of(len)];
    attr[..2].copy_from_slice(&(len as u16).to_ne_bytes());
    attr[2..4].copy_from_slice(&ty.to_ne_bytes());
    attr[RtAttr::SIZE..len].copy_from_slice(payload);
    attr
  }

  #[test]
  fn ifaddr_header_rejects_oversize_prefixes() {
    for (family, max_prefix) in [(AddressFamily::INET, 32), (AddressFamily::INET6, 128)] {
      let mut body = [0; IfNetMessageHeader::SIZE];
      body[0] = family.as_raw() as u8;
      body[1] = max_prefix;
      assert!(IfNetMessageHeader::parse(&body).is_ok());

      body[1] = max_prefix + 1;
      assert!(IfNetMessageHeader::parse(&body).is_err());
    }
  }

  #[test]
  fn dump_messages_accept_a_well_formed_multipart_dump() {
    let mut data = frame(RTM_NEWLINK as u16, 0, &[]);
    data.extend(frame(NLMSG_DONE as u16, 0, &[]));

    assert_eq!(parse_dump(&data).unwrap(), (vec![RTM_NEWLINK as u16], 1));
  }

  #[test]
  fn dump_messages_reject_malformed_framing_and_trailing_bytes() {
    let mut malformed = frame(RTM_NEWLINK as u16, 0, &[]);
    malformed[..4].copy_from_slice(&((NLMSG_HDRLEN - 1) as u32).to_ne_bytes());
    assert!(parse_dump(&malformed).is_err());

    let mut unaligned = frame(RTM_NEWLINK as u16, 0, &[0]);
    unaligned.pop();
    assert!(parse_dump(&unaligned).is_err());

    let mut trailing = frame(NLMSG_DONE as u16, 0, &[]);
    trailing.extend([0, 0, 0]);
    assert!(parse_dump(&trailing).is_err());
  }

  #[test]
  fn dump_messages_reject_interruption_and_overrun_from_any_message() {
    let interrupted = frame(RTM_NEWLINK as u16, NLM_F_DUMP_INTR as u16, &[]);
    let err = parse_dump(&interrupted).unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::INTR.raw_os_error())
    );

    let overrun = frame(NLMSG_OVERRUN as u16, 0, &[]);
    let err = parse_dump(&overrun).unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOBUFS.raw_os_error())
    );
  }

  #[test]
  fn retry_interrupted_reruns_an_interrupted_dump() {
    let mut calls = 0;
    let result = retry_interrupted(|| {
      calls += 1;
      if calls == 1 {
        Err(rustix::io::Errno::INTR.into())
      } else {
        Ok(calls)
      }
    });
    assert_eq!(result.unwrap(), 2);
    assert_eq!(calls, 2);
  }

  #[test]
  fn retry_interrupted_returns_eintr_after_the_last_attempt() {
    let mut calls = 0;
    let err = retry_interrupted(|| {
      calls += 1;
      Err::<(), _>(rustix::io::Errno::INTR.into())
    })
    .unwrap_err();
    assert!(is_interrupted(&err));
    assert_eq!(calls, MAX_DUMP_ATTEMPTS);
  }

  #[test]
  fn retry_interrupted_returns_other_errors_immediately() {
    let mut calls = 0;
    let err = retry_interrupted(|| {
      calls += 1;
      Err::<(), _>(rustix::io::Errno::ACCESS.into())
    })
    .unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::ACCESS.raw_os_error())
    );
    assert_eq!(calls, 1);
  }

  /// An `RTM_NEWLINK` body: an `ifinfomsg` for interface `index` and an
  /// `IFLA_IFNAME` attribute holding the raw `name` payload.
  fn link(index: i32, name: &[u8]) -> Vec<u8> {
    let mut body = vec![0; IfInfoMessageHeader::SIZE];
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    body.extend(rtattr(IFLA_IFNAME as u16, name));
    body
  }

  /// A one-link dump in a single datagram, with `flags` on the link message.
  fn link_dump(flags: u16, index: i32, name: &[u8]) -> Vec<u8> {
    let mut datagram = frame(RTM_NEWLINK as u16, flags, &link(index, name));
    datagram.extend(frame(NLMSG_DONE as u16, 0, &[]));
    datagram
  }

  /// A replay that counts the dumps a walker opens.
  struct CountingReplay {
    replay: Replay,
    opens: usize,
  }

  impl CountingReplay {
    fn new(datagrams: Vec<Vec<u8>>) -> Self {
      Self {
        replay: Replay::new(datagrams),
        opens: 0,
      }
    }
  }

  impl Transport for CountingReplay {
    type Socket = ReplaySocket;

    fn open(&mut self) -> io::Result<ReplaySocket> {
      self.opens += 1;
      self.replay.open()
    }
  }

  #[test]
  fn replay_splits_length_prefixed_fuzz_input() {
    let done = frame(NLMSG_DONE as u16, 0, &[]);
    let mut input = (done.len() as u32).to_le_bytes().to_vec();
    input.extend(&done);
    input.extend(0u32.to_le_bytes());
    // A truncated final datagram is dropped.
    input.extend(8u32.to_le_bytes());
    input.extend([0; 3]);

    let socket = Replay::from_fuzz_input(&input).open().unwrap();
    assert_eq!(socket.pid().unwrap(), TEST_PID);
    let mut buf = Vec::with_capacity(64);
    assert_eq!(socket.recv(&mut buf).unwrap(), done.len());
    assert_eq!(buf, done);
    assert_eq!(socket.recv(&mut buf).unwrap(), 0);
    let err = socket.recv(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let socket = Replay::new(vec![done]).open().unwrap();
    let err = socket
      .recv(&mut Vec::with_capacity(NLMSG_HDRLEN - 1))
      .unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOBUFS.raw_os_error())
    );
  }

  #[test]
  fn replay_consumes_a_datagram_longer_than_the_buffer() {
    let done = frame(NLMSG_DONE as u16, 0, &[]);
    let long = frame(RTM_NEWLINK as u16, 0, &[0; 4]);
    let socket = Replay::new(vec![long, done.clone()]).open().unwrap();

    // The buffer holds `done` exactly and is too small for `long`.
    let mut buf = Vec::with_capacity(done.len());
    let err = socket.recv(&mut buf).unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOBUFS.raw_os_error())
    );
    assert_eq!(socket.recv(&mut buf).unwrap(), done.len());
    assert_eq!(buf, done);
  }

  // The walker abandons a dump at its flagged message, and the sockets of a
  // replay share one queue, so the interrupted dump is a single datagram and
  // the retry starts at the clean dump.
  #[test]
  fn interrupted_link_dump_is_retried_on_a_fresh_dump() {
    let mut transport = CountingReplay::new(vec![
      link_dump(NLM_F_DUMP_INTR as u16, 1, b"stale0\0"),
      link_dump(0, 2, b"eth0\0"),
    ]);

    let interfaces = netlink_interface_with(&mut transport, AddressFamily::UNSPEC, 0).unwrap();
    let mut expected = Interface::new(2, Flags::empty());
    expected.name = "eth0".into();
    assert_eq!(interfaces.as_slice(), &[expected]);
    assert_eq!(transport.opens, 2);
  }

  #[test]
  fn persistently_interrupted_dump_fails_after_three_opens() {
    let interrupted = || link_dump(NLM_F_DUMP_INTR as u16, 1, b"eth0\0");
    // A clean dump that only a fourth attempt would reach.
    let mut transport = CountingReplay::new(vec![
      interrupted(),
      interrupted(),
      interrupted(),
      link_dump(0, 1, b"eth0\0"),
    ]);

    let err = netlink_interface_with(&mut transport, AddressFamily::UNSPEC, 0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert_eq!(transport.opens, MAX_DUMP_ATTEMPTS);
  }

  #[test]
  fn link_dump_preserves_link_with_a_non_utf8_name() {
    let mut dump = frame(RTM_NEWLINK as u16, 0, &link(1, b"eth\xff\xfe\0"));
    dump.extend(frame(RTM_NEWLINK as u16, 0, &link(2, b"eth0\0")));
    dump.extend(frame(NLMSG_DONE as u16, 0, &[]));

    let mut replay = Replay::new(vec![dump.clone()]);
    let interfaces = netlink_interface_with(&mut replay, AddressFamily::UNSPEC, 0).unwrap();
    assert_eq!(interfaces.len(), 2);
    assert_eq!(interfaces[0].index(), 1);
    assert_eq!(interfaces[0].name().as_str(), None);
    assert_eq!(interfaces[0].name().as_bytes(), b"eth\xff\xfe");
    assert_eq!(interfaces[1].index(), 2);
    assert_eq!(interfaces[1].name(), "eth0");

    // Numeric lookup must return the non-UTF-8 interface directly as well.
    let mut single = Replay::new(vec![dump]);
    let found = netlink_interface_with(&mut single, AddressFamily::UNSPEC, 1).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].index(), 1);
    assert_eq!(found[0].name().as_bytes(), b"eth\xff\xfe");
  }

  #[test]
  fn route_dump_reports_a_plain_route_once() {
    let inet = AddressFamily::INET.as_raw() as u8;
    // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
    let mut route = vec![inet, 24, 0, 0, RT_TABLE_MAIN as u8, 0, 0, RTN_UNICAST];
    route.extend(0u32.to_ne_bytes());
    route.extend(rtattr(RTA_DST, &[198, 51, 100, 0]));
    route.extend(rtattr(RTA_GATEWAY, &[192, 0, 2, 1]));
    route.extend(rtattr(RTA_OIF, &3u32.to_ne_bytes()));
    let mut dump = frame(RTM_NEWROUTE as u16, 0, &route);
    dump.extend(frame(NLMSG_DONE as u16, 0, &[]));

    let mut routes = SmallVec::new();
    netlink_routes_into_with(
      &mut Replay::new(vec![dump]),
      AddressFamily::INET,
      raw_route,
      |_| true,
      FilterMode::Pure,
      &mut routes,
    )
    .unwrap();
    assert_eq!(
      routes.as_slice(),
      [(
        inet,
        3,
        24,
        Some(IpAddr::from([198, 51, 100, 0])),
        Some(IpAddr::from([192, 0, 2, 1])),
      )]
    );
  }

  #[test]
  fn done_errno_is_decoded_without_partial_success() {
    assert!(parse_dump(&frame(NLMSG_DONE as u16, 0, &0i32.to_ne_bytes())).is_ok());

    let enomem = -rustix::io::Errno::NOMEM.raw_os_error();
    let err = parse_dump(&frame(NLMSG_DONE as u16, 0, &enomem.to_ne_bytes())).unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOMEM.raw_os_error())
    );

    for body in [1i32.to_ne_bytes().to_vec(), i32::MIN.to_ne_bytes().to_vec()] {
      let err = parse_dump(&frame(NLMSG_DONE as u16, 0, &body)).unwrap_err();
      assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    for len in 1..mem::size_of::<i32>() {
      let err = parse_dump(&frame(NLMSG_DONE as u16, 0, &vec![0; len])).unwrap_err();
      assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
  }

  #[test]
  fn receive_validation_uses_actual_datagram_length_and_kernel_sender() {
    let kernel = SocketAddrNetlink::new(0, 0);
    assert_eq!(
      validate_recv(NLMSG_HDRLEN, NLMSG_HDRLEN, NLMSG_HDRLEN, kernel).unwrap(),
      NLMSG_HDRLEN
    );

    let err = validate_recv(NLMSG_HDRLEN, NLMSG_HDRLEN + 1, NLMSG_HDRLEN, kernel).unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOBUFS.raw_os_error())
    );
    assert!(validate_recv(
      NLMSG_HDRLEN,
      NLMSG_HDRLEN,
      NLMSG_HDRLEN,
      SocketAddrNetlink::new(1, 0)
    )
    .is_err());
    assert!(validate_recv(
      NLMSG_HDRLEN,
      NLMSG_HDRLEN,
      NLMSG_HDRLEN,
      SocketAddrNetlink::new(0, 1)
    )
    .is_err());
  }

  #[test]
  fn hardware_and_name_attributes_preserve_complete_representations() {
    assert!(hardware_addr_from_attr(&[]).is_none());
    assert!(matches!(
      hardware_addr_from_attr(&[1; 5]),
      Some(HardwareAddr::Raw(_))
    ));
    assert!(matches!(
      hardware_addr_from_attr(&[1; 6]),
      Some(HardwareAddr::Mac(_))
    ));
    assert!(hardware_addr_from_attr(&[0; 6]).is_none());
    assert!(matches!(
      hardware_addr_from_attr(&[1; 8]),
      Some(HardwareAddr::Eui64(_))
    ));
    assert!(matches!(
      hardware_addr_from_attr(&[1; 20]),
      Some(HardwareAddr::InfiniBand(_))
    ));

    assert_eq!(interface_name_from_attr(b"eth0\0ignored"), "eth0");
    let non_utf8 = interface_name_from_attr(&[b'e', 0xff, 0]);
    assert_eq!(non_utf8.as_str(), None);
    assert_eq!(non_utf8.as_bytes(), &[b'e', 0xff]);
  }

  // Regression guard for Android support (issue #4). `Handle::new()`
  // intentionally does NOT bind(): the kernel autobinds a portid on the
  // first send(), and that path bypasses the SELinux `bind` check that
  // Android's untrusted_app domain denies on netlink_route_socket
  // (b/155595000). This pins the invariant the per-message nlmsg_pid
  // filter depends on:
  //   * before the first send the socket is unbound (portid 0), and
  //   * the kernel assigns a non-zero portid on send.
  // If someone reintroduces an eager bind, the first assertion fails
  // (the socket would already be bound before the send).
  #[test]
  fn autobind_assigns_portid_on_send() {
    let handle = Handle::new().expect("create netlink handle");

    let before = handle.sock().expect("getsockname before send");
    assert_eq!(before.pid(), 0, "socket must be unbound before first send");

    let req = NetlinkRouteRequest::new(
      RTM_GETLINK as u16,
      1,
      AddressFamily::UNSPEC.as_raw() as u8,
      0,
    );
    handle.send(req.as_bytes()).expect("send RTM_GETLINK");

    let after = handle.sock().expect("getsockname after send");
    assert_ne!(
      after.pid(),
      0,
      "kernel must autobind a portid on first send"
    );
  }

  // An in-band RTM_GETLINK denial arrives as NLMSG_ERROR(-EACCES/-EPERM).
  // `decode_nlmsgerr` must surface the real errno as PermissionDenied (not
  // flatten it to EINVAL) so the Android ioctl fallback in
  // `super::interface_table` actually engages.
  #[test]
  fn nlmsgerr_decodes_eacces_as_permission_denied() {
    use std::io::ErrorKind;

    let eacces = rustix::io::Errno::ACCESS.raw_os_error();
    // The `nlmsgerr` body is a 4-byte signed (negative) errno following the
    // netlink header.
    let mut buf = vec![0u8; NLMSG_HDRLEN + 4];
    buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].copy_from_slice(&(-eacces).to_ne_bytes());

    let err =
      decode_nlmsgerr(&buf, NLMSG_HDRLEN + 4).expect_err("a negative errno must be an error");
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].copy_from_slice(&i32::MIN.to_ne_bytes());
    let err =
      decode_nlmsgerr(&buf, NLMSG_HDRLEN + 4).expect_err("i32::MIN is not a valid netlink errno");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
  }

  /// An attribute carrying a native-endian `u32`, such as `RTA_OIF`.
  fn u32_attr(ty: u16, value: u32) -> Vec<u8> {
    rtattr(ty, &value.to_ne_bytes())
  }

  /// An attribute of type `ty` whose length runs past the end of its message.
  fn overlong(ty: u16) -> Vec<u8> {
    let mut attr = rtattr(ty, &[0; 4]);
    attr[..2].copy_from_slice(&u16::MAX.to_ne_bytes());
    attr
  }

  fn done() -> Vec<u8> {
    frame(NLMSG_DONE as u16, 0, &[])
  }

  /// An `NLMSG_ERROR` reply carrying `errno`.
  fn nlmsgerr(errno: rustix::io::Errno) -> Vec<u8> {
    frame(
      NLMSG_ERROR as u16,
      0,
      &(-errno.raw_os_error()).to_ne_bytes(),
    )
  }

  /// An `RTM_NEWADDR` body: an `ifaddrmsg` for a `family` address with a
  /// `prefix_len`-bit prefix on interface `index`, then `attrs`.
  fn ifaddr(family: AddressFamily, prefix_len: u8, index: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![family.as_raw() as u8, prefix_len, 0, 0];
    body.extend(index.to_ne_bytes());
    body.extend(attrs.concat());
    body
  }

  /// An `RTM_NEWADDR` message for one IPv4 address on interface `index`.
  fn ipv4_addr(index: u32, addr: [u8; 4], prefix_len: u8) -> Vec<u8> {
    let attrs = [rtattr(IFA_ADDRESS as u16, &addr)];
    frame(
      RTM_NEWADDR as u16,
      0,
      &ifaddr(AddressFamily::INET, prefix_len, index, &attrs),
    )
  }

  /// An `RTM_NEWROUTE` message: an `rtmsg` for an IPv4 unicast route in the
  /// main table with a `dst_len`-bit destination, then `attrs`.
  fn route(dst_len: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    flagged_route(dst_len, 0, attrs)
  }

  /// [`route`] with `rtm_flags` set to `flags`.
  fn flagged_route(dst_len: u8, flags: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
    typed_route(
      AddressFamily::INET,
      RT_TABLE_MAIN as u8,
      RTN_UNICAST,
      flags,
      dst_len,
      attrs,
    )
  }

  /// An `RTM_NEWROUTE` message: an `rtmsg` for a `family` route of
  /// `rtm_type` in `table`, with `flags` and a `dst_len`-bit destination,
  /// then `attrs`.
  fn typed_route(
    family: AddressFamily,
    table: u8,
    rtm_type: u8,
    flags: u32,
    dst_len: u8,
    attrs: &[Vec<u8>],
  ) -> Vec<u8> {
    // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
    let mut body = vec![family.as_raw() as u8, dst_len, 0, 0, table, 0, 0, rtm_type];
    body.extend(flags.to_ne_bytes());
    body.extend(attrs.concat());
    frame(RTM_NEWROUTE as u16, 0, &body)
  }

  /// A `struct rtnexthop` for an `RTA_MULTIPATH` payload: interface `oif`
  /// with an `RTA_GATEWAY` sub-attribute.
  fn rtnexthop(oif: i32, gateway: [u8; 4]) -> Vec<u8> {
    let gateway = rtattr(RTA_GATEWAY, &gateway);
    // rtnexthop: len, flags, hops, ifindex
    let mut entry = ((8 + gateway.len()) as u16).to_ne_bytes().to_vec();
    entry.extend([0, 0]);
    entry.extend(oif.to_ne_bytes());
    entry.extend(gateway);
    entry
  }

  /// An `RTM_NEWNEXTHOP` message: an IPv4 `nhmsg` without flags, then `attrs`.
  fn nexthop(attrs: &[Vec<u8>]) -> Vec<u8> {
    flagged_nexthop(0, attrs)
  }

  /// [`nexthop`] with `nh_flags` set to `flags`.
  fn flagged_nexthop(flags: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
    // nhmsg: family, scope, protocol, resvd, flags
    let mut body = vec![AddressFamily::INET.as_raw() as u8, 0, 0, 0];
    body.extend(flags.to_ne_bytes());
    body.extend(attrs.concat());
    frame(RTM_NEWNEXTHOP as u16, 0, &body)
  }

  /// An `RTM_NEWNEXTHOP` message for nexthop `id` through `gateway` on `oif`.
  fn nexthop_via(id: u32, oif: u32, gateway: [u8; 4]) -> Vec<u8> {
    nexthop(&[
      u32_attr(NHA_ID, id),
      u32_attr(NHA_OIF, oif),
      rtattr(NHA_GATEWAY, &gateway),
    ])
  }

  /// An `RTM_NEWNEXTHOP` message for group `id` of the `members` nexthops.
  fn nexthop_group(id: u32, members: &[u32]) -> Vec<u8> {
    // One `struct nexthop_grp` per member: id, weight, weight_high, resvd2.
    let group: Vec<u8> = members
      .iter()
      .flat_map(|member| [member.to_ne_bytes(), [0; 4]].concat())
      .collect();
    nexthop(&[u32_attr(NHA_ID, id), rtattr(NHA_GROUP, &group)])
  }

  fn interface(index: u32, name: &str) -> Interface {
    let mut interface = Interface::new(index, Flags::empty());
    interface.name = name.into();
    interface
  }

  fn net(index: u32, addr: impl Into<IpAddr>, prefix_len: u8) -> IfNet {
    IfNet::with_prefix_len(index, addr.into(), prefix_len).unwrap()
  }

  /// A route as the route walker hands it to `convert`: family, oif, dst_len,
  /// dst, gateway.
  type Route = (u8, u32, u8, Option<IpAddr>, Option<IpAddr>);
  /// A nexthop map entry: id, oif, gateway, group members, filtered.
  type Nexthop = (u32, u32, Option<IpAddr>, Option<Vec<u32>>, bool);

  /// The `convert` of a route walk that keeps each route as it was decoded.
  fn raw_route(
    family: u8,
    oif: u32,
    dst_len: u8,
    dst: Option<IpAddr>,
    gw: Option<IpAddr>,
  ) -> Option<Route> {
    Some((family, oif, dst_len, dst, gw))
  }

  // Each `replay_*` runs one walker over `datagrams` and also returns the
  // number of dumps it opened. A filtered walker accepts everything, in the
  // mode of its unfiltered public API.

  fn replay_links(datagrams: Vec<Vec<u8>>) -> (io::Result<TinyVec<Interface>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let links = netlink_interface_with(&mut transport, AddressFamily::UNSPEC, 0);
    (links, transport.opens)
  }

  fn replay_addrs(datagrams: Vec<Vec<u8>>) -> (io::Result<SmallVec<IfNet>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let mut addrs = SmallVec::new();
    let result = netlink_addr_into_with(
      &mut transport,
      AddressFamily::UNSPEC,
      0,
      |_| true,
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
      &mut addrs,
    );
    (result.map(|()| addrs), transport.opens)
  }

  fn replay_best_local(datagrams: Vec<Vec<u8>>) -> (io::Result<SmallVec<IfNet>>, usize) {
    replay_best_local_in(AddressFamily::INET, datagrams)
  }

  fn replay_best_local_in(
    family: AddressFamily,
    datagrams: Vec<Vec<u8>>,
  ) -> (io::Result<SmallVec<IfNet>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let mut addrs = SmallVec::new();
    let result = netlink_best_local_addrs_into_with(&mut transport, family, &mut addrs);
    (result.map(|()| addrs), transport.opens)
  }

  fn replay_default_indices(datagrams: Vec<Vec<u8>>) -> (io::Result<SmallVec<u32>>, usize) {
    replay_default_indices_in(AddressFamily::INET, datagrams)
  }

  fn replay_default_indices_in(
    family: AddressFamily,
    datagrams: Vec<Vec<u8>>,
  ) -> (io::Result<SmallVec<u32>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let indices = netlink_default_route_interface_indices_with(&mut transport, family);
    (indices, transport.opens)
  }

  fn replay_nexthops(datagrams: Vec<Vec<u8>>) -> (io::Result<Vec<Nexthop>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let nexthops = dump_nexthops(&mut transport).map(|map| {
      let mut nexthops: Vec<Nexthop> = map
        .into_iter()
        .map(|(id, nh)| {
          (
            id,
            nh.oif,
            nh.gw,
            nh.group.map(SmallVec::into_vec),
            nh.filtered,
          )
        })
        .collect();
      nexthops.sort_unstable_by_key(|nexthop| nexthop.0);
      nexthops
    });
    (nexthops, transport.opens)
  }

  fn replay_routes(datagrams: Vec<Vec<u8>>) -> (io::Result<Vec<Route>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let mut routes = SmallVec::new();
    let result = netlink_routes_into_with(
      &mut transport,
      AddressFamily::INET,
      raw_route,
      |_| true,
      FilterMode::Pure,
      &mut routes,
    );
    (result.map(|()| routes.into_vec()), transport.opens)
  }

  fn replay_gateways(datagrams: Vec<Vec<u8>>) -> (io::Result<SmallVec<IfAddr>>, usize) {
    let mut transport = CountingReplay::new(datagrams);
    let gateways = rt_generic_addrs_with(
      &mut transport,
      AddressFamily::INET,
      RTA_GATEWAY,
      None,
      |_| true,
      FilterMode::Pure,
    );
    (gateways, transport.opens)
  }

  /// The gateway of every route and nexthop in [`one_of_each`].
  const GATEWAY: [u8; 4] = [192, 0, 2, 1];

  /// One message for every walker, all on interface 1: link `eth0`, address
  /// 192.0.2.10/24, nexthop 7 through [`GATEWAY`], a default route through
  /// [`GATEWAY`], and a default route through nexthop 7.
  fn one_of_each() -> Vec<u8> {
    [
      frame(RTM_NEWLINK as u16, 0, &link(1, b"eth0\0")),
      ipv4_addr(1, [192, 0, 2, 10], 24),
      nexthop_via(7, 1, GATEWAY),
      route(0, &[rtattr(RTA_GATEWAY, &GATEWAY), u32_attr(RTA_OIF, 1)]),
      route(0, &[u32_attr(RTA_NH_ID, 7)]),
    ]
    .concat()
  }

  #[test]
  fn addr_dump_applies_the_index_filter_before_the_caller_filter() {
    let v6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
    let dump = [
      ipv4_addr(1, [127, 0, 0, 1], 8),
      ipv4_addr(2, [192, 0, 2, 10], 24),
      ipv4_addr(2, [192, 0, 2, 20], 24),
      frame(
        RTM_NEWADDR as u16,
        0,
        &ifaddr(
          AddressFamily::INET6,
          64,
          2,
          &[rtattr(IFA_ADDRESS as u16, &v6.octets())],
        ),
      ),
      // With IFA_LOCAL present, IFA_ADDRESS (the peer of a point-to-point
      // link) is not reported.
      frame(
        RTM_NEWADDR as u16,
        0,
        &ifaddr(
          AddressFamily::INET,
          32,
          2,
          &[
            rtattr(IFA_ADDRESS as u16, &[10, 0, 0, 2]),
            rtattr(IFA_LOCAL as u16, &[10, 0, 0, 1]),
          ],
        ),
      ),
      done(),
    ];

    let mut seen = Vec::new();
    let mut addrs = SmallVec::<IfNet>::new();
    netlink_addr_into_with(
      &mut Replay::new(vec![dump.concat()]),
      AddressFamily::UNSPEC,
      2,
      |addr| {
        seen.push(*addr);
        *addr != IpAddr::from([192, 0, 2, 20])
      },
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
      &mut addrs,
    )
    .unwrap();

    assert_eq!(
      seen,
      [
        IpAddr::from([192, 0, 2, 10]),
        IpAddr::from([192, 0, 2, 20]),
        IpAddr::from(v6),
        IpAddr::from([10, 0, 0, 1]),
      ]
    );
    assert_eq!(
      addrs.as_slice(),
      &[
        net(2, [192, 0, 2, 10], 24),
        net(2, v6, 64),
        net(2, [10, 0, 0, 1], 32),
      ]
    );
  }

  #[test]
  fn best_local_reports_the_addresses_behind_the_best_default_routes() {
    let default_via = |gateway: [u8; 4], oif, metric| {
      route(
        0,
        &[
          rtattr(RTA_GATEWAY, &gateway),
          u32_attr(RTA_OIF, oif),
          u32_attr(RTA_PRIORITY, metric),
        ],
      )
    };
    let routes = [
      default_via([192, 0, 2, 1], 2, 100),
      default_via([198, 51, 100, 1], 3, 50),
      default_via([203, 0, 113, 1], 5, 50),
      // Not a default route, so its lower metric does not compete.
      route(24, &[rtattr(RTA_DST, &[10, 0, 0, 0]), u32_attr(RTA_OIF, 4)]),
      done(),
    ];
    // One address dump per selected interface, in index order.
    let addrs_of_3 = [
      ipv4_addr(2, [192, 0, 2, 10], 24),
      ipv4_addr(3, [198, 51, 100, 10], 24),
      // Link-local, so not a local address for best-local.
      ipv4_addr(3, [169, 254, 1, 1], 16),
      done(),
    ];
    let addrs_of_5 = [ipv4_addr(5, [203, 0, 113, 10], 24), done()];

    let (indices, opens) = replay_default_indices(vec![routes.concat()]);
    assert_eq!(indices.unwrap().as_slice(), &[3, 5]);
    assert_eq!(opens, 1);

    let (addrs, opens) = replay_best_local(vec![
      routes.concat(),
      addrs_of_3.concat(),
      addrs_of_5.concat(),
    ]);
    assert_eq!(
      addrs.unwrap().as_slice(),
      &[
        net(3, [198, 51, 100, 10], 24),
        net(5, [203, 0, 113, 10], 24),
      ]
    );
    assert_eq!(opens, 3);
  }

  #[test]
  fn best_local_resolves_a_nexthop_object_default_route() {
    let routes = [route(0, &[u32_attr(RTA_NH_ID, 7)]), done()];
    let nexthops = [nexthop_via(7, 2, GATEWAY), done()];
    let addrs_of_2 = [ipv4_addr(2, [192, 0, 2, 10], 24), done()];

    let (addrs, opens) = replay_best_local(vec![
      routes.concat(),
      nexthops.concat(),
      addrs_of_2.concat(),
    ]);
    assert_eq!(addrs.unwrap().as_slice(), &[net(2, [192, 0, 2, 10], 24)]);
    assert_eq!(opens, 3);
  }

  #[test]
  fn route_dump_resolves_nexthop_objects_in_one_later_dump() {
    let routes = [
      route(
        24,
        &[rtattr(RTA_DST, &[198, 51, 100, 0]), u32_attr(RTA_NH_ID, 7)],
      ),
      route(0, &[u32_attr(RTA_NH_ID, 9)]),
      done(),
    ];
    let nexthops = [
      nexthop_via(7, 2, [192, 0, 2, 1]),
      nexthop_via(8, 3, [192, 0, 2, 2]),
      nexthop_group(9, &[7, 8]),
      done(),
    ];

    let (routes, opens) = replay_routes(vec![routes.concat(), nexthops.concat()]);
    let inet = AddressFamily::INET.as_raw() as u8;
    let gateway = |last| Some(IpAddr::from([192, 0, 2, last]));
    assert_eq!(
      routes.unwrap(),
      [
        (
          inet,
          2,
          24,
          Some(IpAddr::from([198, 51, 100, 0])),
          gateway(1)
        ),
        (inet, 2, 0, None, gateway(1)),
        (inet, 3, 0, None, gateway(2)),
      ]
    );
    assert_eq!(opens, 2);
  }

  #[test]
  fn gateway_dump_reports_each_gateway_once_per_interface() {
    let gateway = |last| [192, 0, 2, last];
    let multipath = [rtnexthop(2, gateway(1)), rtnexthop(4, gateway(4))].concat();
    let routes = [
      route(0, &[rtattr(RTA_GATEWAY, &gateway(1)), u32_attr(RTA_OIF, 2)]),
      // The same gateway on the same interface.
      route(
        8,
        &[
          rtattr(RTA_DST, &[10, 0, 0, 0]),
          rtattr(RTA_GATEWAY, &gateway(1)),
          u32_attr(RTA_OIF, 2),
        ],
      ),
      // The same gateway on another interface.
      route(
        12,
        &[
          rtattr(RTA_DST, &[172, 16, 0, 0]),
          rtattr(RTA_GATEWAY, &gateway(1)),
          u32_attr(RTA_OIF, 3),
        ],
      ),
      route(
        24,
        &[
          rtattr(RTA_DST, &[198, 51, 100, 0]),
          rtattr(RTA_MULTIPATH, &multipath),
        ],
      ),
      route(
        24,
        &[rtattr(RTA_DST, &[203, 0, 113, 0]), u32_attr(RTA_NH_ID, 9)],
      ),
      done(),
    ];
    let nexthops = [
      nexthop_via(7, 3, gateway(1)),
      nexthop_via(8, 5, gateway(5)),
      nexthop_group(9, &[7, 8]),
      done(),
    ];

    let (gateways, opens) = replay_gateways(vec![routes.concat(), nexthops.concat()]);
    let expected = |index, last| IfAddr::new(index, IpAddr::from(gateway(last)));
    assert_eq!(
      gateways.unwrap().as_slice(),
      &[
        expected(2, 1),
        expected(3, 1),
        expected(4, 4),
        expected(5, 5),
      ]
    );
    assert_eq!(opens, 2);
  }

  #[test]
  fn family_unavailable_reply_is_an_empty_dump_for_every_walker() {
    use rustix::io::Errno;

    for errno in [Errno::AFNOSUPPORT, Errno::OPNOTSUPP, Errno::PROTONOSUPPORT] {
      let reply = || vec![nlmsgerr(errno)];
      assert!(replay_links(reply()).0.unwrap().is_empty());
      assert!(replay_addrs(reply()).0.unwrap().is_empty());
      assert!(replay_best_local(reply()).0.unwrap().is_empty());
      assert!(replay_default_indices(reply()).0.unwrap().is_empty());
      assert!(replay_nexthops(reply()).0.unwrap().is_empty());
      assert!(replay_routes(reply()).0.unwrap().is_empty());
      assert!(replay_gateways(reply()).0.unwrap().is_empty());
    }
  }

  #[test]
  fn default_interface_selector_handles_no_route_and_malformed_error() {
    let (indices, opens) = replay_default_indices(vec![done()]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 1);

    let (error, opens) = replay_default_indices(vec![nlmsgerr(rustix::io::Errno::INVAL)]);
    assert_eq!(
      error.unwrap_err().raw_os_error(),
      Some(rustix::io::Errno::INVAL.raw_os_error())
    );
    assert_eq!(opens, 1);
  }

  /// A one-datagram route dump holding a default route with `attrs`.
  fn default_route_dump(attrs: &[Vec<u8>]) -> Vec<u8> {
    [route(0, attrs), done()].concat()
  }

  #[test]
  fn default_selector_reports_every_leg_of_a_multipath_default() {
    let multipath = [rtnexthop(2, [192, 0, 2, 1]), rtnexthop(4, [192, 0, 2, 4])].concat();
    let dump = default_route_dump(&[rtattr(RTA_MULTIPATH, &multipath)]);
    let (indices, opens) = replay_default_indices(vec![dump]);
    assert_eq!(indices.unwrap().as_slice(), &[2, 4]);
    assert_eq!(opens, 1);

    // The final entry may omit its alignment padding: this one declares
    // nine bytes and the payload ends there.
    let mut unpadded = rtnexthop(2, [192, 0, 2, 1]);
    unpadded.extend(9u16.to_ne_bytes());
    unpadded.extend([0, 0]);
    unpadded.extend(4i32.to_ne_bytes());
    unpadded.push(0);
    let dump = default_route_dump(&[rtattr(RTA_MULTIPATH, &unpadded)]);
    let (indices, _) = replay_default_indices(vec![dump]);
    assert_eq!(indices.unwrap().as_slice(), &[2, 4]);
  }

  #[test]
  fn default_selector_rejects_a_malformed_multipath_default() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let leg = rtnexthop(2, [192, 0, 2, 1]);
    let with_len = |len: usize| {
      let mut entry = leg.clone();
      entry[..2].copy_from_slice(&(len as u16).to_ne_bytes());
      entry
    };
    let malformed = [
      // A nonempty remainder shorter than a `struct rtnexthop`.
      vec![0; 4],
      [leg.clone(), vec![0; 4]].concat(),
      // An `rtnh_len` shorter than the header.
      with_len(4),
      // An `rtnh_len` past the end of the payload, including after a
      // well-formed leg that must not be reported on its own.
      with_len(leg.len() + 4),
      [leg.clone(), with_len(leg.len() + 1)].concat(),
    ];

    for multipath in malformed {
      let dump = default_route_dump(&[rtattr(RTA_MULTIPATH, &multipath)]);
      let (indices, opens) = replay_default_indices(vec![dump.clone()]);
      assert_eq!(indices.unwrap_err().raw_os_error(), einval, "{multipath:?}");
      assert_eq!(opens, 1);

      let (addrs, opens) = replay_best_local(vec![dump]);
      assert_eq!(addrs.unwrap_err().raw_os_error(), einval, "{multipath:?}");
      assert_eq!(opens, 1);
    }
  }

  #[test]
  fn default_selector_rejects_malformed_default_route_attributes() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let oif = u32_attr(RTA_OIF, 2);
    let malformed = [
      // Fixed-size attributes shorter than their type.
      vec![rtattr(RTA_OIF, &[2, 0])],
      vec![oif.clone(), rtattr(RTA_PRIORITY, &[1])],
      vec![oif.clone(), rtattr(RTA_TABLE, &[RT_TABLE_MAIN as u8])],
      vec![rtattr(RTA_NH_ID, &[7, 0, 0])],
      vec![oif.clone(), rtattr(RTA_PREF, &[])],
      // A destination that does not decode, and a specific destination
      // on a zero-length prefix.
      vec![oif.clone(), rtattr(RTA_DST, &[0, 0, 0])],
      vec![oif.clone(), rtattr(RTA_DST, &[192, 0, 2, 1])],
    ];

    for attrs in malformed {
      let (indices, opens) = replay_default_indices(vec![default_route_dump(&attrs)]);
      assert_eq!(indices.unwrap_err().raw_os_error(), einval, "{attrs:?}");
      assert_eq!(opens, 1);
    }

    // A dead nexthop does not exempt the route's attributes from decoding.
    let dead = typed_route(
      AddressFamily::INET,
      RT_TABLE_MAIN as u8,
      RTN_UNICAST,
      u32::from(RTNH_F_DEAD),
      0,
      &[oif.clone(), rtattr(RTA_PRIORITY, &[1])],
    );
    let (indices, opens) = replay_default_indices(vec![[dead, done()].concat()]);
    assert_eq!(indices.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 1);

    // An unspecified destination is a well-formed default route.
    let dump = default_route_dump(&[rtattr(RTA_DST, &[0, 0, 0, 0]), oif]);
    let (indices, _) = replay_default_indices(vec![dump]);
    assert_eq!(indices.unwrap().as_slice(), &[2]);
  }

  #[test]
  fn default_selector_rejects_a_malformed_nexthop_object() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let routes = default_route_dump(&[u32_attr(RTA_NH_ID, 9)]);
    let group_entry = |member: u32| [member.to_ne_bytes(), [0; 4]].concat();
    let leg_7 = || nexthop_via(7, 2, GATEWAY);
    let group_9 = || nexthop_group(9, &[7, 8]);

    let nexthops = [leg_7(), nexthop_via(8, 3, GATEWAY), group_9(), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes.clone(), nexthops]);
    assert_eq!(indices.unwrap().as_slice(), &[2, 3]);
    assert_eq!(opens, 2);

    let partial_group = [group_entry(7), group_entry(8)[..4].to_vec()].concat();
    let malformed = [
      // A group ending in a partial `struct nexthop_grp`.
      vec![
        leg_7(),
        nexthop_via(8, 3, GATEWAY),
        nexthop(&[u32_attr(NHA_ID, 9), rtattr(NHA_GROUP, &partial_group)]),
      ],
      // An empty group.
      vec![nexthop(&[u32_attr(NHA_ID, 9), rtattr(NHA_GROUP, &[])])],
      // A member whose attribute stream is broken.
      vec![
        leg_7(),
        nexthop(&[u32_attr(NHA_ID, 8), overlong(NHA_OIF)]),
        group_9(),
      ],
      // A member with an `NHA_OIF` shorter than its type.
      vec![
        leg_7(),
        nexthop(&[u32_attr(NHA_ID, 8), rtattr(NHA_OIF, &[3, 0])]),
        group_9(),
      ],
      // A member whose `NHA_GATEWAY` does not decode.
      vec![
        leg_7(),
        nexthop(&[
          u32_attr(NHA_ID, 8),
          u32_attr(NHA_OIF, 3),
          rtattr(NHA_GATEWAY, &[192, 0, 2]),
        ]),
        group_9(),
      ],
    ];

    for messages in malformed {
      let nexthops = [messages.concat(), done()].concat();
      let (indices, opens) = replay_default_indices(vec![routes.clone(), nexthops.clone()]);
      assert_eq!(indices.unwrap_err().raw_os_error(), einval, "{messages:?}");
      assert_eq!(opens, 2);

      // The route walker keeps its best-effort reading of the same dumps.
      let (result, _) = replay_routes(vec![routes.clone(), nexthops]);
      assert!(result.is_ok(), "{messages:?}");
    }
  }

  #[test]
  fn default_selector_skips_a_single_path_default_whose_nexthop_is_unusable() {
    let default_via = |oif, metric, flags| {
      flagged_route(
        0,
        flags,
        &[
          rtattr(RTA_GATEWAY, &GATEWAY),
          u32_attr(RTA_OIF, oif),
          u32_attr(RTA_PRIORITY, metric),
        ],
      )
    };
    let addrs_of = |index| [ipv4_addr(index, [192, 0, 2, 10], 24), done()].concat();
    let live = default_via(3, 100, 0);

    // A lower-metric default whose nexthop is link-down or dead loses to
    // the live one.
    for unusable in [RTNH_F_LINKDOWN, RTNH_F_DEAD] {
      let down = default_via(2, 50, u32::from(unusable));
      let routes = [down, live.clone(), done()].concat();
      let (indices, opens) = replay_default_indices(vec![routes.clone()]);
      assert_eq!(indices.unwrap().as_slice(), &[3], "{unusable:#x}");
      assert_eq!(opens, 1);

      let (addrs, opens) = replay_best_local(vec![routes, addrs_of(3)]);
      assert_eq!(addrs.unwrap().as_slice(), &[net(3, [192, 0, 2, 10], 24)]);
      assert_eq!(opens, 2);
    }

    // With only unusable defaults there is no default interface.
    let routes = [
      default_via(2, 50, u32::from(RTNH_F_DEAD | RTNH_F_LINKDOWN)),
      default_via(4, 100, u32::from(RTNH_F_UNRESOLVED)),
      done(),
    ]
    .concat();
    let (indices, _) = replay_default_indices(vec![routes.clone()]);
    assert!(indices.unwrap().is_empty());
    let (addrs, opens) = replay_best_local(vec![routes]);
    assert!(addrs.unwrap().is_empty());
    assert_eq!(opens, 1);

    // `RTM_F_*` route flags above the low byte, and nexthop flags outside
    // the unusable set, do not disqualify a route.
    for flags in [
      netlink::RTM_F_OFFLOAD,
      netlink::RTM_F_TRAP,
      netlink::RTNH_F_ONLINK,
    ] {
      let routes = [default_via(2, 50, flags), live.clone(), done()].concat();
      let (indices, _) = replay_default_indices(vec![routes.clone()]);
      assert_eq!(indices.unwrap().as_slice(), &[2], "{flags:#x}");

      let (addrs, opens) = replay_best_local(vec![routes, addrs_of(2)]);
      assert_eq!(addrs.unwrap().as_slice(), &[net(2, [192, 0, 2, 10], 24)]);
      assert_eq!(opens, 2);
    }
  }

  #[test]
  fn default_selector_rejects_a_trailing_attribute_fragment() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    for tail in 1..RtAttr::SIZE {
      let dump = default_route_dump(&[u32_attr(RTA_OIF, 2), vec![0; tail]]);
      let (indices, opens) = replay_default_indices(vec![dump.clone()]);
      assert_eq!(indices.unwrap_err().raw_os_error(), einval, "{tail}");
      assert_eq!(opens, 1);

      let (addrs, opens) = replay_best_local(vec![dump]);
      assert_eq!(addrs.unwrap_err().raw_os_error(), einval, "{tail}");
      assert_eq!(opens, 1);
    }

    // A final attribute without its alignment padding is still whole.
    let unpadded_pref = rtattr(RTA_PREF, &[0])[..RtAttr::SIZE + 1].to_vec();
    let dump = default_route_dump(&[u32_attr(RTA_OIF, 2), unpadded_pref]);
    let (indices, _) = replay_default_indices(vec![dump]);
    assert_eq!(indices.unwrap().as_slice(), &[2]);
  }

  #[test]
  fn default_selector_rejects_a_trailing_fragment_in_a_nexthop_object() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let with_tail = |id, oif, tail: usize| {
      nexthop(&[
        u32_attr(NHA_ID, id),
        u32_attr(NHA_OIF, oif),
        rtattr(NHA_GATEWAY, &GATEWAY),
        vec![0; tail],
      ])
    };

    for tail in 1..RtAttr::SIZE {
      // The referenced nexthop itself, then a member of the referenced
      // group.
      let cases = [
        (
          default_route_dump(&[u32_attr(RTA_NH_ID, 7)]),
          vec![with_tail(7, 2, tail)],
        ),
        (
          default_route_dump(&[u32_attr(RTA_NH_ID, 9)]),
          vec![
            nexthop_via(7, 2, GATEWAY),
            with_tail(8, 3, tail),
            nexthop_group(9, &[7, 8]),
          ],
        ),
      ];

      for (routes, messages) in cases {
        let nexthops = [messages.concat(), done()].concat();
        let (indices, opens) = replay_default_indices(vec![routes.clone(), nexthops.clone()]);
        assert_eq!(indices.unwrap_err().raw_os_error(), einval, "{tail}");
        assert_eq!(opens, 2);

        // The route walker keeps its best-effort reading of the same dumps.
        let (result, _) = replay_routes(vec![routes, nexthops]);
        assert!(result.is_ok(), "{tail}");
      }
    }
  }

  const MAIN: u8 = RT_TABLE_MAIN as u8;
  const DEFAULT: u8 = RT_TABLE_DEFAULT as u8;

  // `rtm_type` values from <linux/rtnetlink.h> that the default-route walk
  // treats as terminal.
  const RTN_BROADCAST: u8 = 3;
  const RTN_ANYCAST: u8 = 4;
  const RTN_MULTICAST: u8 = 5;
  const RTN_BLACKHOLE: u8 = 6;
  const RTN_UNREACHABLE: u8 = 7;
  const RTN_PROHIBIT: u8 = 8;
  const RTN_NAT: u8 = 10;
  const RTN_XRESOLVE: u8 = 11;

  /// A default route of `rtm_type` in `table` for `family`, then `attrs`.
  fn default_route(family: AddressFamily, table: u8, rtm_type: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    typed_route(family, table, rtm_type, 0, 0, attrs)
  }

  /// An `RTA_CACHEINFO` attribute whose `rta_expires` is `expires`.
  fn cacheinfo(expires: i32) -> Vec<u8> {
    // struct rta_cacheinfo: clntref, lastuse, expires, error, used, id, ts,
    // tsage.
    let mut info = [0u8; 32];
    info[8..12].copy_from_slice(&expires.to_ne_bytes());
    rtattr(RTA_CACHEINFO, &info)
  }

  #[test]
  fn default_selector_stops_at_a_winning_terminal_default() {
    let inet = AddressFamily::INET;
    let unicast = default_route(
      inet,
      MAIN,
      RTN_UNICAST,
      &[u32_attr(RTA_OIF, 3), u32_attr(RTA_PRIORITY, 100)],
    );
    let terminal =
      |rtm_type, metric| default_route(inet, MAIN, rtm_type, &[u32_attr(RTA_PRIORITY, metric)]);
    let addrs_of_3 = [ipv4_addr(3, [192, 0, 2, 10], 24), done()].concat();

    for rtm_type in [RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT] {
      // A lower-metric terminal default fails every lookup.
      let routes = [terminal(rtm_type, 50), unicast.clone(), done()].concat();
      let (indices, opens) = replay_default_indices(vec![routes.clone()]);
      assert!(indices.unwrap().is_empty(), "{rtm_type}");
      assert_eq!(opens, 1);
      let (addrs, opens) = replay_best_local(vec![routes]);
      assert!(addrs.unwrap().is_empty(), "{rtm_type}");
      assert_eq!(opens, 1);

      // A higher-metric terminal default, and one tied with the unicast
      // default, leave the unicast interface selected.
      for metric in [200, 100] {
        let routes = [terminal(rtm_type, metric), unicast.clone(), done()].concat();
        let (indices, _) = replay_default_indices(vec![routes.clone()]);
        assert_eq!(indices.unwrap().as_slice(), &[3], "{rtm_type} {metric}");
        let (addrs, opens) = replay_best_local(vec![routes, addrs_of_3.clone()]);
        assert_eq!(addrs.unwrap().as_slice(), &[net(3, [192, 0, 2, 10], 24)]);
        assert_eq!(opens, 2);
      }
    }
  }

  #[test]
  fn default_selector_follows_the_ipv4_rule_chain_across_tables() {
    let inet = AddressFamily::INET;
    let fallback = default_route(inet, DEFAULT, RTN_UNICAST, &[u32_attr(RTA_OIF, 4)]);
    let addrs_of_4 = [ipv4_addr(4, [192, 0, 2, 40], 24), done()].concat();

    // A terminal default in `main` ends the lookup before `default`.
    for rtm_type in [RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT] {
      let terminal = default_route(inet, MAIN, rtm_type, &[]);
      let routes = [terminal, fallback.clone(), done()].concat();
      let (indices, _) = replay_default_indices(vec![routes.clone()]);
      assert!(indices.unwrap().is_empty(), "{rtm_type}");
      let (addrs, opens) = replay_best_local(vec![routes]);
      assert!(addrs.unwrap().is_empty(), "{rtm_type}");
      assert_eq!(opens, 1);
    }

    // A `throw` default in `main` hands the lookup to `default`, even past
    // a higher-metric unicast default in `main`.
    let throw = default_route(inet, MAIN, RTN_THROW, &[u32_attr(RTA_PRIORITY, 10)]);
    let shadowed = default_route(
      inet,
      MAIN,
      RTN_UNICAST,
      &[u32_attr(RTA_OIF, 2), u32_attr(RTA_PRIORITY, 100)],
    );
    for routes in [
      [throw.clone(), fallback.clone(), done()].concat(),
      [throw.clone(), shadowed, fallback, done()].concat(),
    ] {
      let (indices, _) = replay_default_indices(vec![routes.clone()]);
      assert_eq!(indices.unwrap().as_slice(), &[4]);
      let (addrs, opens) = replay_best_local(vec![routes, addrs_of_4.clone()]);
      assert_eq!(addrs.unwrap().as_slice(), &[net(4, [192, 0, 2, 40], 24)]);
      assert_eq!(opens, 2);
    }

    // With nothing after the `throw`, no table selects an interface.
    let routes = [throw, done()].concat();
    let (indices, _) = replay_default_indices(vec![routes.clone()]);
    assert!(indices.unwrap().is_empty());
    let (addrs, opens) = replay_best_local(vec![routes]);
    assert!(addrs.unwrap().is_empty());
    assert_eq!(opens, 1);
  }

  #[test]
  fn default_selector_follows_the_ipv6_rule_chain() {
    let inet6 = AddressFamily::INET6;
    let in_default = default_route(
      inet6,
      DEFAULT,
      RTN_UNICAST,
      &[u32_attr(RTA_OIF, 4), u32_attr(RTA_PRIORITY, 1)],
    );
    let in_main = default_route(
      inet6,
      MAIN,
      RTN_UNICAST,
      &[u32_attr(RTA_OIF, 2), u32_attr(RTA_PRIORITY, 1024)],
    );
    let v6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
    let addrs_of_2 = [
      frame(
        RTM_NEWADDR as u16,
        0,
        &ifaddr(inet6, 64, 2, &[rtattr(IFA_ADDRESS as u16, &v6.octets())]),
      ),
      done(),
    ]
    .concat();

    // No IPv6 built-in rule consults table 253.
    let routes = [in_default.clone(), done()].concat();
    let (indices, _) = replay_default_indices_in(inet6, vec![routes.clone()]);
    assert!(indices.unwrap().is_empty());
    let (addrs, opens) = replay_best_local_in(inet6, vec![routes]);
    assert!(addrs.unwrap().is_empty());
    assert_eq!(opens, 1);

    let routes = [in_default.clone(), in_main, done()].concat();
    let (indices, _) = replay_default_indices_in(inet6, vec![routes.clone()]);
    assert_eq!(indices.unwrap().as_slice(), &[2]);
    let (addrs, opens) = replay_best_local_in(inet6, vec![routes, addrs_of_2]);
    assert_eq!(addrs.unwrap().as_slice(), &[net(2, v6, 64)]);
    assert_eq!(opens, 2);

    // A `throw` in `main` has no later IPv6 table to fall through to.
    let throw = default_route(inet6, MAIN, RTN_THROW, &[]);
    let routes = [throw, in_default, done()].concat();
    let (indices, _) = replay_default_indices_in(inet6, vec![routes]);
    assert!(indices.unwrap().is_empty());
  }

  #[test]
  fn default_selector_skips_an_expired_default() {
    for family in [AddressFamily::INET, AddressFamily::INET6] {
      let default_via = |oif, metric, expires| {
        default_route(
          family,
          MAIN,
          RTN_UNICAST,
          &[
            u32_attr(RTA_OIF, oif),
            u32_attr(RTA_PRIORITY, metric),
            cacheinfo(expires),
          ],
        )
      };
      let live = default_via(3, 100, 0);

      // An expired lower-metric default gives way to the live fallback.
      let routes = [default_via(2, 50, -1), live.clone(), done()].concat();
      let (indices, _) = replay_default_indices_in(family, vec![routes]);
      assert_eq!(indices.unwrap().as_slice(), &[3], "{family:?}");

      // No expiry, or a remaining lifetime, keeps the route eligible.
      for expires in [0, 1800] {
        let routes = [default_via(2, 50, expires), live.clone(), done()].concat();
        let (indices, _) = replay_default_indices_in(family, vec![routes]);
        assert_eq!(indices.unwrap().as_slice(), &[2], "{family:?} {expires}");
      }
    }

    // A payload that ends before `rta_expires` is malformed.
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let short = rtattr(RTA_CACHEINFO, &[0; 11]);
    let dump = default_route_dump(&[u32_attr(RTA_OIF, 2), short]);
    let (indices, opens) = replay_default_indices(vec![dump.clone()]);
    assert_eq!(indices.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 1);
    let (addrs, opens) = replay_best_local(vec![dump]);
    assert_eq!(addrs.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 1);
  }

  #[test]
  fn default_selector_resolves_a_nexthop_object_only_when_its_tier_decides() {
    let inet = AddressFamily::INET;
    let via_nexthop = |metric| {
      default_route(
        inet,
        MAIN,
        RTN_UNICAST,
        &[u32_attr(RTA_NH_ID, 7), u32_attr(RTA_PRIORITY, metric)],
      )
    };
    let blackhole =
      |metric| default_route(inet, MAIN, RTN_BLACKHOLE, &[u32_attr(RTA_PRIORITY, metric)]);
    let leg = [
      u32_attr(NHA_ID, 7),
      u32_attr(NHA_OIF, 2),
      rtattr(NHA_GATEWAY, &GATEWAY),
    ];
    let nexthops = [nexthop(&leg), done()].concat();

    // A better terminal default decides first, so the nexthop objects are
    // never dumped.
    let routes = [via_nexthop(100), blackhole(50), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 1);

    // Tied with a terminal default, the resolved nexthop object is reported.
    let routes = [via_nexthop(100), blackhole(100), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes, nexthops]);
    assert_eq!(indices.unwrap().as_slice(), &[2]);
    assert_eq!(opens, 2);
  }

  /// A default route through interface `oif` with `metric`.
  fn unicast_default(family: AddressFamily, table: u8, oif: u32, metric: u32) -> Vec<u8> {
    default_route(
      family,
      table,
      RTN_UNICAST,
      &[u32_attr(RTA_OIF, oif), u32_attr(RTA_PRIORITY, metric)],
    )
  }

  /// A default route through nexthop object `id` with `metric`, without
  /// inline nexthop attributes.
  fn nexthop_default(family: AddressFamily, table: u8, id: u32, metric: u32) -> Vec<u8> {
    default_route(
      family,
      table,
      RTN_UNICAST,
      &[u32_attr(RTA_NH_ID, id), u32_attr(RTA_PRIORITY, metric)],
    )
  }

  /// A nexthop dump holding nexthop `id` on `oif` with `flags`.
  fn nexthop_dump(id: u32, oif: u32, flags: u32) -> Vec<u8> {
    let leg = [
      u32_attr(NHA_ID, id),
      u32_attr(NHA_OIF, oif),
      rtattr(NHA_GATEWAY, &GATEWAY),
    ];
    [flagged_nexthop(flags, &leg), done()].concat()
  }

  #[test]
  fn default_selector_treats_every_other_route_type_as_terminal() {
    let inet = AddressFamily::INET;
    let unicast = unicast_default(inet, MAIN, 3, 100);
    let fallback = unicast_default(inet, DEFAULT, 4, 100);
    let addrs_of_3 = [ipv4_addr(3, [192, 0, 2, 10], 24), done()].concat();
    let typed = |rtm_type, metric| {
      default_route(
        inet,
        MAIN,
        rtm_type,
        &[u32_attr(RTA_OIF, 5), u32_attr(RTA_PRIORITY, metric)],
      )
    };

    for rtm_type in [
      RTN_NAT,
      RTN_XRESOLVE,
      RTN_BROADCAST,
      RTN_ANYCAST,
      RTN_MULTICAST,
      200,
    ] {
      // A lower-metric default of the type shadows the unicast default,
      // and stops the chain before the table-253 fallback.
      for routes in [
        [typed(rtm_type, 50), unicast.clone(), done()].concat(),
        [typed(rtm_type, 50), fallback.clone(), done()].concat(),
      ] {
        let (indices, opens) = replay_default_indices(vec![routes.clone()]);
        assert!(indices.unwrap().is_empty(), "{rtm_type}");
        assert_eq!(opens, 1);
        let (addrs, opens) = replay_best_local(vec![routes]);
        assert!(addrs.unwrap().is_empty(), "{rtm_type}");
        assert_eq!(opens, 1);
      }

      // A higher-metric one leaves the unicast interface.
      let routes = [typed(rtm_type, 200), unicast.clone(), done()].concat();
      let (indices, _) = replay_default_indices(vec![routes.clone()]);
      assert_eq!(indices.unwrap().as_slice(), &[3], "{rtm_type}");
      let (addrs, opens) = replay_best_local(vec![routes, addrs_of_3.clone()]);
      assert_eq!(addrs.unwrap().as_slice(), &[net(3, [192, 0, 2, 10], 24)]);
      assert_eq!(opens, 2);
    }
  }

  #[test]
  fn default_selector_ignores_the_output_interface_of_a_terminal_default() {
    // An IPv6 reject default dumps as `blackhole default dev lo`.
    let inet6 = AddressFamily::INET6;
    let blackhole = default_route(
      inet6,
      MAIN,
      RTN_BLACKHOLE,
      &[u32_attr(RTA_OIF, 1), u32_attr(RTA_PRIORITY, 50)],
    );
    let routes = [blackhole, unicast_default(inet6, MAIN, 2, 100), done()].concat();
    let (indices, opens) = replay_default_indices_in(inet6, vec![routes]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 1);
  }

  #[test]
  fn default_selector_passes_a_nexthop_object_without_a_usable_leg_by_family() {
    let dead = u32::from(RTNH_F_DEAD);
    let inet = AddressFamily::INET;
    let inet6 = AddressFamily::INET6;

    // IPv4 misses the whole table at the nexthop-object route, so the
    // table-253 default decides, or with none there nothing does.
    let main = [
      nexthop_default(inet, MAIN, 7, 50),
      unicast_default(inet, MAIN, 3, 100),
    ]
    .concat();
    let routes = [main.clone(), unicast_default(inet, DEFAULT, 4, 100), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes, nexthop_dump(7, 2, dead)]);
    assert_eq!(indices.unwrap().as_slice(), &[4]);
    assert_eq!(opens, 2);
    let routes = [main, done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes, nexthop_dump(7, 2, dead)]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 2);

    // The same holds when nexthop compat mode reports the nexthop object
    // inline: a single nexthop with the dead low byte, or a group whose
    // `RTA_MULTIPATH` legs are all dead. No nexthop dump is needed then.
    let compat = |family, flags, nexthops| {
      typed_route(
        family,
        MAIN,
        RTN_UNICAST,
        flags,
        0,
        &[u32_attr(RTA_NH_ID, 7), nexthops, u32_attr(RTA_PRIORITY, 50)],
      )
    };
    let dead_leg = |oif| {
      let mut leg = rtnexthop(oif, GATEWAY);
      leg[2] = RTNH_F_DEAD;
      leg
    };
    let multipath = [dead_leg(2), dead_leg(5)].concat();
    for (flags, nexthops) in [
      (dead, u32_attr(RTA_OIF, 2)),
      (0, rtattr(RTA_MULTIPATH, &multipath)),
    ] {
      let routes = [
        compat(inet, flags, nexthops),
        unicast_default(inet, MAIN, 3, 100),
        unicast_default(inet, DEFAULT, 4, 100),
        done(),
      ]
      .concat();
      let (indices, opens) = replay_default_indices(vec![routes]);
      assert_eq!(indices.unwrap().as_slice(), &[4], "{flags:#x}");
      assert_eq!(opens, 1);
    }

    // IPv6 moves on to the next route of the table, whether the nexthop
    // object comes from the nexthop dump or is reported inline.
    let routes = [
      nexthop_default(inet6, MAIN, 7, 50),
      unicast_default(inet6, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices_in(inet6, vec![routes, nexthop_dump(7, 2, dead)]);
    assert_eq!(indices.unwrap().as_slice(), &[3]);
    assert_eq!(opens, 2);

    let routes = [
      compat(inet6, dead, u32_attr(RTA_OIF, 2)),
      unicast_default(inet6, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices_in(inet6, vec![routes]);
    assert_eq!(indices.unwrap().as_slice(), &[3]);
    assert_eq!(opens, 1);
  }

  #[test]
  fn default_selector_stops_at_a_nexthop_object_that_became_a_blackhole() {
    let inet = AddressFamily::INET;
    let inet6 = AddressFamily::INET6;
    let blackhole = |id| nexthop(&[u32_attr(NHA_ID, id), rtattr(NHA_BLACKHOLE, &[])]);
    let blackhole_7 = [blackhole(7), done()].concat();

    // The route dump still reports the route as unicast, so its nexthop
    // object turned into a blackhole after the route dump. Neither the
    // next route of `main` nor the table-253 fallback is exposed.
    let routes = [
      nexthop_default(inet, MAIN, 7, 50),
      unicast_default(inet, MAIN, 3, 100),
      unicast_default(inet, DEFAULT, 4, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices(vec![routes, blackhole_7.clone()]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 2);

    let routes = [
      nexthop_default(inet6, MAIN, 7, 50),
      unicast_default(inet6, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices_in(inet6, vec![routes, blackhole_7.clone()]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 2);

    // A group whose only member is a blackhole is a blackhole too.
    let routes = [
      nexthop_default(inet, MAIN, 9, 50),
      unicast_default(inet, MAIN, 3, 100),
      unicast_default(inet, DEFAULT, 4, 100),
      done(),
    ]
    .concat();
    let nexthops = [blackhole(7), nexthop_group(9, &[7]), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes, nexthops]);
    assert!(indices.unwrap().is_empty());
    assert_eq!(opens, 2);

    // Tied with a deliverable default, the blackhole leaves it selected.
    let routes = [
      nexthop_default(inet, MAIN, 7, 100),
      unicast_default(inet, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices(vec![routes, blackhole_7]);
    assert_eq!(indices.unwrap().as_slice(), &[3]);
    assert_eq!(opens, 2);
  }

  #[test]
  fn default_selector_rejects_a_blackhole_flag_that_carries_a_payload() {
    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    let inet = AddressFamily::INET;
    let inet6 = AddressFamily::INET6;
    // The kernel emits `NHA_BLACKHOLE` as a flag without a payload.
    let blackhole_with_payload = |id| nexthop(&[u32_attr(NHA_ID, id), u32_attr(NHA_BLACKHOLE, 1)]);

    // A referenced leaf nexthop.
    let routes = [
      nexthop_default(inet, MAIN, 7, 50),
      unicast_default(inet, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let nexthops = [blackhole_with_payload(7), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes.clone(), nexthops.clone()]);
    assert_eq!(indices.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 2);

    // The nexthop stays filtered, and the route walker keeps its
    // best-effort reading of the same dumps.
    let (dumped, _) = replay_nexthops(vec![nexthops.clone()]);
    assert_eq!(dumped.unwrap(), [(7, 0, None, None, true)]);
    let (result, _) = replay_routes(vec![routes, nexthops.clone()]);
    assert!(result.is_ok());

    let routes = [
      nexthop_default(inet6, MAIN, 7, 50),
      unicast_default(inet6, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices_in(inet6, vec![routes, nexthops]);
    assert_eq!(indices.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 2);

    // The only member of a referenced group.
    let routes = [
      nexthop_default(inet, MAIN, 9, 50),
      unicast_default(inet, MAIN, 3, 100),
      done(),
    ]
    .concat();
    let nexthops = [blackhole_with_payload(7), nexthop_group(9, &[7]), done()].concat();
    let (indices, opens) = replay_default_indices(vec![routes.clone(), nexthops.clone()]);
    assert_eq!(indices.unwrap_err().raw_os_error(), einval);
    assert_eq!(opens, 2);

    let (result, _) = replay_routes(vec![routes, nexthops]);
    assert!(result.is_ok());
  }

  #[test]
  fn default_selector_resolves_nexthop_objects_lazily_and_jointly() {
    let inet = AddressFamily::INET;

    // A better plain default decides before the nexthop objects matter.
    let routes = [
      unicast_default(inet, MAIN, 3, 50),
      nexthop_default(inet, MAIN, 7, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices(vec![routes]);
    assert_eq!(indices.unwrap().as_slice(), &[3]);
    assert_eq!(opens, 1);

    // A nexthop object tied with a plain default joins its interfaces.
    let routes = [
      unicast_default(inet, MAIN, 3, 100),
      nexthop_default(inet, MAIN, 7, 100),
      done(),
    ]
    .concat();
    let (indices, opens) = replay_default_indices(vec![routes, nexthop_dump(7, 2, 0)]);
    assert_eq!(indices.unwrap().as_slice(), &[2, 3]);
    assert_eq!(opens, 2);

    // A reached nexthop object absent from the nexthop dump interrupts
    // every attempt.
    let routes = [nexthop_default(inet, MAIN, 7, 100), done()].concat();
    let attempt = [routes, nexthop_dump(8, 2, 0)];
    let datagrams = (0..MAX_DUMP_ATTEMPTS)
      .flat_map(|_| attempt.clone())
      .collect();
    let (indices, opens) = replay_default_indices(datagrams);
    assert_eq!(indices.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert_eq!(opens, 2 * MAX_DUMP_ATTEMPTS);
  }

  #[test]
  fn default_selector_ranks_ipv4_built_in_tables_before_metric() {
    let inet = AddressFamily::INET;

    // `main` precedes `default` whatever the metrics.
    let routes = [
      unicast_default(inet, MAIN, 2, 100),
      unicast_default(inet, DEFAULT, 4, 10),
      done(),
    ]
    .concat();
    let (indices, _) = replay_default_indices(vec![routes]);
    assert_eq!(indices.unwrap().as_slice(), &[2]);

    // `local` precedes `main`.
    let local = default_route(
      inet,
      RT_TABLE_LOCAL as u8,
      RTN_LOCAL,
      &[u32_attr(RTA_OIF, 1), u32_attr(RTA_PRIORITY, 100)],
    );
    let routes = [unicast_default(inet, MAIN, 2, 10), local, done()].concat();
    let (indices, _) = replay_default_indices(vec![routes]);
    assert_eq!(indices.unwrap().as_slice(), &[1]);
  }

  // Thousands of routes take Miri over a minute to walk.
  #[test]
  #[cfg_attr(miri, ignore)]
  fn default_selector_walks_many_unusable_tiers_in_one_pass() {
    // IPv6 passes over each nexthop-object tier without a usable leg, so
    // every one of them is resolved before the usable default decides.
    let inet6 = AddressFamily::INET6;
    let unusable: Vec<Vec<u8>> = (0..2000)
      .map(|metric| nexthop_default(inet6, MAIN, 7, metric))
      .collect();
    let mut datagrams: Vec<Vec<u8>> = unusable.chunks(500).map(|chunk| chunk.concat()).collect();
    datagrams.push([unicast_default(inet6, MAIN, 3, 2000), done()].concat());
    datagrams.push(nexthop_dump(7, 2, u32::from(RTNH_F_DEAD)));

    let (indices, opens) = replay_default_indices_in(inet6, datagrams);
    assert_eq!(indices.unwrap().as_slice(), &[3]);
    assert_eq!(opens, 2);
  }

  #[test]
  fn family_unavailable_after_messages_ends_every_walker_without_error() {
    let mut datagram = one_of_each();
    datagram.extend(nlmsgerr(rustix::io::Errno::AFNOSUPPORT));
    let replay = || vec![datagram.clone()];
    let gateway = IpAddr::from(GATEWAY);

    // The link, address and nexthop dumps keep the messages before it.
    let links = replay_links(replay()).0.unwrap();
    assert_eq!(links.as_slice(), &[interface(1, "eth0")]);
    let addrs = replay_addrs(replay()).0.unwrap();
    assert_eq!(addrs.as_slice(), &[net(1, [192, 0, 2, 10], 24)]);
    let nexthops = replay_nexthops(replay()).0.unwrap();
    assert_eq!(nexthops, [(7, 1, Some(gateway), None, false)]);

    // The route walk has reported its plain route, but neither it nor
    // best-local opens another dump for nexthop 7 or for addresses.
    let (routes, opens) = replay_routes(replay());
    let inet = AddressFamily::INET.as_raw() as u8;
    assert_eq!(routes.unwrap(), [(inet, 1, 0, None, Some(gateway))]);
    assert_eq!(opens, 1);
    let (addrs, opens) = replay_best_local(replay());
    assert!(addrs.unwrap().is_empty());
    assert_eq!(opens, 1);

    // The gateway walk likewise keeps the gateway it had collected and opens
    // no dump for nexthop 7.
    let (gateways, opens) = replay_gateways(replay());
    assert_eq!(gateways.unwrap().as_slice(), &[IfAddr::new(1, gateway)]);
    assert_eq!(opens, 1);
  }

  // A family-unavailable reply ends a dump without error, so the result holds
  // what the filter accepted: with a limit of one the filter has seen each
  // entry as it arrived, and with the default limit it sees the pending
  // entries when the dump ends.
  #[test]
  fn family_unavailable_reply_keeps_what_the_deferred_filter_accepted() {
    let unavailable = nlmsgerr(rustix::io::Errno::AFNOSUPPORT);
    let via = |last, oif| {
      route(
        0,
        &[
          rtattr(RTA_GATEWAY, &[192, 0, 2, last]),
          u32_attr(RTA_OIF, oif),
        ],
      )
    };
    let route_to = |dst: [u8; 4]| route(24, &[rtattr(RTA_DST, &dst), u32_attr(RTA_OIF, 1)]);
    let inet = AddressFamily::INET.as_raw() as u8;
    let kept_route = (inet, 1, 24, Some(IpAddr::from([198, 51, 100, 0])), None);
    let rejected_route = (inet, 1, 24, Some(IpAddr::from([203, 0, 113, 0])), None);

    for mode in [
      FilterMode::Deferred(1),
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
    ] {
      let datagram = [via(1, 2), via(4, 4), unavailable.clone()].concat();
      let mut transport = CountingReplay::new(vec![datagram]);
      let mut calls = Vec::new();
      let gateways: SmallVec<IfAddr> = rt_generic_addrs_with(
        &mut transport,
        AddressFamily::INET,
        RTA_GATEWAY,
        None,
        |addr| {
          calls.push(*addr);
          *addr != ip(4)
        },
        mode,
      )
      .unwrap();
      assert_eq!(gateways.as_slice(), &[IfAddr::new(2, ip(1))], "{mode:?}");
      assert_eq!(calls, [ip(1), ip(4)], "{mode:?}");
      assert_eq!(transport.opens, 1, "{mode:?}");

      let datagram = [
        route_to([198, 51, 100, 0]),
        route_to([203, 0, 113, 0]),
        unavailable.clone(),
      ]
      .concat();
      let mut transport = CountingReplay::new(vec![datagram]);
      let mut calls = Vec::new();
      let mut routes = SmallVec::new();
      netlink_routes_into_with(
        &mut transport,
        AddressFamily::INET,
        raw_route,
        |entry| {
          calls.push(*entry);
          *entry != rejected_route
        },
        mode,
        &mut routes,
      )
      .unwrap();
      assert_eq!(routes.as_slice(), [kept_route], "{mode:?}");
      assert_eq!(calls, [kept_route, rejected_route], "{mode:?}");
      assert_eq!(transport.opens, 1, "{mode:?}");

      let datagram = [addr_message(1), addr_message(2), unavailable.clone()].concat();
      let mut transport = CountingReplay::new(vec![datagram]);
      let mut calls = Vec::new();
      let mut addrs = SmallVec::<IfNet>::new();
      netlink_addr_into_with(
        &mut transport,
        AddressFamily::INET,
        0,
        |addr| {
          calls.push(*addr);
          *addr != ip(2)
        },
        mode,
        &mut addrs,
      )
      .unwrap();
      assert_eq!(addrs.as_slice(), &[net(1, ip(1), 24)], "{mode:?}");
      assert_eq!(calls, [ip(1), ip(2)], "{mode:?}");
      assert_eq!(transport.opens, 1, "{mode:?}");
    }
  }

  #[test]
  fn every_walker_validates_messages_after_done() {
    let mut datagram = one_of_each();
    datagram.extend(done());
    // A trailing message addressed to another socket.
    let mut stray = frame(RTM_NEWLINK as u16, 0, &link(2, b"eth1\0"));
    stray[12..16].copy_from_slice(&(TEST_PID + 1).to_ne_bytes());
    datagram.extend(stray);
    let replay = || vec![datagram.clone()];

    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    assert_eq!(replay_links(replay()).0.unwrap_err().raw_os_error(), einval);
    assert_eq!(replay_addrs(replay()).0.unwrap_err().raw_os_error(), einval);
    assert_eq!(
      replay_best_local(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    assert_eq!(
      replay_nexthops(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    assert_eq!(
      replay_routes(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    assert_eq!(
      replay_gateways(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
  }

  #[test]
  fn link_dump_does_not_deliver_a_message_after_done() {
    let datagram = [
      frame(RTM_NEWLINK as u16, 0, &link(1, b"eth0\0")),
      done(),
      frame(RTM_NEWLINK as u16, 0, &link(2, b"eth1\0")),
    ];

    let (links, opens) = replay_links(vec![datagram.concat()]);
    assert_eq!(links.unwrap().as_slice(), &[interface(1, "eth0")]);
    assert_eq!(opens, 1);
  }

  #[test]
  fn link_dump_continues_across_datagrams_until_done() {
    let first = frame(RTM_NEWLINK as u16, 0, &link(1, b"eth0\0"));
    let last = [frame(RTM_NEWLINK as u16, 0, &link(2, b"eth1\0")), done()].concat();

    let (links, opens) = replay_links(vec![first, last]);
    assert_eq!(
      links.unwrap().as_slice(),
      &[interface(1, "eth0"), interface(2, "eth1")]
    );
    assert_eq!(opens, 1);
  }

  // An address dump receives `addr_dump_recv_buf_size()` bytes and a link dump
  // `DUMP_RECV_BUF_SIZE`, so a datagram between the two sizes overflows only
  // the address dump.
  #[test]
  fn datagram_over_the_address_buffer_fails_the_address_dump_but_not_the_link_dump() {
    let capacity = addr_dump_recv_buf_size();
    assert_eq!(capacity, rustix::param::page_size().min(DUMP_RECV_BUF_SIZE));

    // A link message grown past the address buffer, as by many alternative
    // names.
    let mut body = link(1, b"eth0\0");
    body.extend(rtattr(if_arp::IFLA_PROP_LIST as u16, &vec![0; capacity]));
    let datagram = [frame(RTM_NEWLINK as u16, 0, &body), done()].concat();
    assert!(datagram.len() > capacity);

    let err = replay_addrs(vec![datagram.clone()]).0.unwrap_err();
    assert_eq!(
      err.raw_os_error(),
      Some(rustix::io::Errno::NOBUFS.raw_os_error())
    );

    // Where pages reach `DUMP_RECV_BUF_SIZE` the two buffers are equal, so no
    // datagram fits one but not the other.
    if datagram.len() <= DUMP_RECV_BUF_SIZE {
      let links = replay_links(vec![datagram]).0.unwrap();
      assert_eq!(links.as_slice(), &[interface(1, "eth0")]);
    }
  }

  // The Android interface fallback engages only on `PermissionDenied`, which
  // an `RTM_GETLINK` denial reports in-band as `NLMSG_ERROR(-EACCES)`.
  #[test]
  fn link_dump_reports_an_eacces_reply_as_permission_denied() {
    let datagram = [
      frame(RTM_NEWLINK as u16, 0, &link(1, b"eth0\0")),
      nlmsgerr(rustix::io::Errno::ACCESS),
    ];

    let err = replay_links(vec![datagram.concat()]).0.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
  }

  #[test]
  fn ack_does_not_end_a_dump() {
    let datagram = [
      frame(RTM_NEWLINK as u16, 0, &link(1, b"eth0\0")),
      frame(NLMSG_ERROR as u16, 0, &0i32.to_ne_bytes()),
      frame(RTM_NEWLINK as u16, 0, &link(2, b"eth1\0")),
      done(),
    ];

    let links = replay_links(vec![datagram.concat()]).0.unwrap();
    assert_eq!(
      links.as_slice(),
      &[interface(1, "eth0"), interface(2, "eth1")]
    );
  }

  #[test]
  fn malformed_attribute_fails_every_walker_but_the_nexthop_dump() {
    let mut link_body = vec![0; IfInfoMessageHeader::SIZE];
    link_body[4..8].copy_from_slice(&1i32.to_ne_bytes());
    link_body.extend(overlong(IFLA_MTU as u16));
    let addr_body = ifaddr(AddressFamily::INET, 24, 1, &[overlong(IFA_ADDRESS as u16)]);
    let datagram = [
      frame(RTM_NEWLINK as u16, 0, &link_body),
      frame(RTM_NEWADDR as u16, 0, &addr_body),
      nexthop(&[u32_attr(NHA_ID, 7), overlong(NHA_OIF)]),
      route(0, &[overlong(RTA_OIF)]),
      done(),
    ];
    let replay = || vec![datagram.concat()];

    let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
    assert_eq!(replay_links(replay()).0.unwrap_err().raw_os_error(), einval);
    assert_eq!(replay_addrs(replay()).0.unwrap_err().raw_os_error(), einval);
    assert_eq!(
      replay_best_local(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    assert_eq!(
      replay_routes(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    assert_eq!(
      replay_gateways(replay()).0.unwrap_err().raw_os_error(),
      einval
    );
    // The nexthop dump keeps the id it had read, marked unusable.
    let nexthops = replay_nexthops(replay()).0.unwrap();
    assert_eq!(nexthops, [(7, 0, None, None, true)]);
  }

  /// `message` with `NLM_F_DUMP_INTR` set, as the kernel flags the first
  /// message of the batch emitted after the dumped table changed.
  fn interrupted(mut message: Vec<u8>) -> Vec<u8> {
    let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap()) | NLM_F_DUMP_INTR as u16;
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    message
  }

  /// 192.0.2.`last`.
  fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
  }

  /// An `RTM_NEWADDR` message for [`ip`]`(last)`/24 on interface 1.
  fn addr_message(last: u8) -> Vec<u8> {
    ipv4_addr(1, [192, 0, 2, last], 24)
  }

  /// An address dump that reports 192.0.2.1 and 192.0.2.2 and is then
  /// interrupted, and the dump of the rerun, which reports 192.0.2.1 and
  /// 192.0.2.3. The first datagram has no `NLMSG_DONE`, so the walker reads on
  /// and abandons the dump at the flagged message of the second.
  fn interrupted_then_clean_addr_dumps() -> Vec<Vec<u8>> {
    vec![
      [addr_message(1), addr_message(2)].concat(),
      [interrupted(addr_message(4)), done()].concat(),
      [addr_message(1), addr_message(3), done()].concat(),
    ]
  }

  #[test]
  fn deferred_address_filter_sees_only_the_completed_dump() {
    let mut transport = CountingReplay::new(interrupted_then_clean_addr_dumps());
    let mut calls = Vec::new();
    let mut addrs = SmallVec::<IfNet>::new();
    netlink_addr_into_with(
      &mut transport,
      AddressFamily::INET,
      0,
      |addr| {
        calls.push(*addr);
        true
      },
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
      &mut addrs,
    )
    .unwrap();

    assert_eq!(calls, [ip(1), ip(3)]);
    assert_eq!(addrs.as_slice(), &[net(1, ip(1), 24), net(1, ip(3), 24)]);
    assert_eq!(transport.opens, 2);
  }

  #[test]
  fn pure_address_dump_is_rerun_after_an_interruption() {
    let mut transport = CountingReplay::new(interrupted_then_clean_addr_dumps());
    let mut addrs = SmallVec::<IfNet>::new();
    netlink_addr_into_with(
      &mut transport,
      AddressFamily::INET,
      0,
      local_ip_filter,
      FilterMode::Pure,
      &mut addrs,
    )
    .unwrap();

    assert_eq!(addrs.as_slice(), &[net(1, ip(1), 24), net(1, ip(3), 24)]);
    assert_eq!(transport.opens, 2);
  }

  // The filter deduplicates by address alone, so had it seen the abandoned
  // attempt, it would reject 192.0.2.1 on interface 2 from the completed one.
  #[test]
  fn deferred_gateway_filter_sees_only_the_completed_dump() {
    let via = |last, oif| {
      route(
        0,
        &[
          rtattr(RTA_GATEWAY, &[192, 0, 2, last]),
          u32_attr(RTA_OIF, oif),
        ],
      )
    };
    let datagrams = vec![
      [via(1, 2), via(1, 3)].concat(),
      [interrupted(via(9, 9)), done()].concat(),
      // The walker reports 192.0.2.1 on interface 2 once, so the filter sees
      // it once there and once on interface 3.
      [via(1, 2), via(1, 2), via(1, 3), via(4, 4), done()].concat(),
    ];

    let mut transport = CountingReplay::new(datagrams);
    let mut calls = Vec::new();
    let mut unique = HashSet::new();
    let gateways: SmallVec<IfAddr> = rt_generic_addrs_with(
      &mut transport,
      AddressFamily::INET,
      RTA_GATEWAY,
      None,
      |addr| {
        calls.push(*addr);
        unique.insert(*addr)
      },
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
    )
    .unwrap();

    assert_eq!(calls, [ip(1), ip(1), ip(4)]);
    assert_eq!(
      gateways.as_slice(),
      &[IfAddr::new(2, ip(1)), IfAddr::new(4, ip(4))]
    );
    assert_eq!(transport.opens, 2);
  }

  #[test]
  fn deferred_route_filter_sees_only_the_completed_dump() {
    let via = |dst: [u8; 4], oif| {
      route(
        24,
        &[
          rtattr(RTA_DST, &dst),
          rtattr(RTA_GATEWAY, &GATEWAY),
          u32_attr(RTA_OIF, oif),
        ],
      )
    };
    let multipath = [rtnexthop(2, [192, 0, 2, 2]), rtnexthop(3, [192, 0, 2, 3])].concat();
    let datagrams = vec![
      [via([198, 51, 100, 0], 1), via([203, 0, 113, 0], 1)].concat(),
      [interrupted(via([10, 0, 0, 0], 1)), done()].concat(),
      [
        via([198, 51, 100, 0], 1),
        route(
          24,
          &[
            rtattr(RTA_DST, &[10, 1, 1, 0]),
            rtattr(RTA_MULTIPATH, &multipath),
          ],
        ),
        done(),
      ]
      .concat(),
    ];

    let mut transport = CountingReplay::new(datagrams);
    let mut calls = Vec::new();
    let mut routes = SmallVec::new();
    netlink_routes_into_with(
      &mut transport,
      AddressFamily::INET,
      raw_route,
      |entry| {
        calls.push(*entry);
        true
      },
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
      &mut routes,
    )
    .unwrap();

    let inet = AddressFamily::INET.as_raw() as u8;
    let dst = |addr: [u8; 4]| Some(IpAddr::from(addr));
    let expected = [
      (inet, 1, 24, dst([198, 51, 100, 0]), Some(ip(1))),
      (inet, 2, 24, dst([10, 1, 1, 0]), Some(ip(2))),
      (inet, 3, 24, dst([10, 1, 1, 0]), Some(ip(3))),
    ];
    assert_eq!(calls, expected);
    assert_eq!(routes.as_slice(), expected);
    assert_eq!(transport.opens, 2);
  }

  // With a limit of three, the third address makes the filter run, so the
  // interruption after the fourth cannot be retried without showing the
  // filter those addresses again.
  #[test]
  fn interruption_after_the_deferred_filter_ran_is_final() {
    let datagrams = vec![
      (1..=4).map(addr_message).collect::<Vec<_>>().concat(),
      [interrupted(addr_message(5)), done()].concat(),
      // The clean dump a rerun would read.
      [addr_message(1), done()].concat(),
    ];
    let existing = net(9, [10, 0, 0, 1], 8);

    let mut transport = CountingReplay::new(datagrams);
    let mut calls = Vec::new();
    let mut addrs = SmallVec::from(existing);
    let err = netlink_addr_into_with(
      &mut transport,
      AddressFamily::INET,
      0,
      |addr| {
        calls.push(*addr);
        true
      },
      FilterMode::Deferred(3),
      &mut addrs,
    )
    .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert_eq!(transport.opens, 1);
    assert_eq!(calls, (1..=4).map(ip).collect::<Vec<_>>());
    assert_eq!(addrs.as_slice(), &[existing]);
  }

  // With a limit of three, the filter sees the first three addresses as soon
  // as the third arrives, before the second datagram is read, and the other
  // two as they arrive. It rejects one of each group.
  #[test]
  fn deferred_filter_runs_at_its_limit_and_then_inline() {
    let mut replay = Replay::new(vec![
      [addr_message(1), addr_message(2), addr_message(3)].concat(),
      [addr_message(4), addr_message(5), done()].concat(),
    ]);
    let unread = Rc::clone(&replay.datagrams);
    let existing = net(9, [10, 0, 0, 1], 8);

    let mut calls = Vec::new();
    let mut addrs = SmallVec::from(existing);
    netlink_addr_into_with(
      &mut replay,
      AddressFamily::INET,
      0,
      |addr| {
        calls.push((*addr, unread.borrow().len()));
        *addr != ip(2) && *addr != ip(5)
      },
      FilterMode::Deferred(3),
      &mut addrs,
    )
    .unwrap();

    assert_eq!(
      calls,
      [(ip(1), 1), (ip(2), 1), (ip(3), 1), (ip(4), 0), (ip(5), 0)]
    );
    assert_eq!(
      addrs.as_slice(),
      &[
        existing,
        net(1, ip(1), 24),
        net(1, ip(3), 24),
        net(1, ip(4), 24),
      ]
    );
  }

  #[test]
  fn failed_dump_leaves_the_caller_buffer_as_it_was() {
    use rustix::io::Errno;

    let existing = net(9, [10, 0, 0, 1], 8);
    let mut malformed = done();
    malformed[..4].copy_from_slice(&((NLMSG_HDRLEN - 1) as u32).to_ne_bytes());

    // Each address dump fails after it has reported an address: on malformed
    // framing, or on the last of its interrupted attempts.
    let interrupted_dump = [addr_message(1), interrupted(addr_message(2)), done()].concat();
    let failures = [
      (vec![addr_message(1), malformed.clone()], Errno::INVAL),
      (vec![interrupted_dump; MAX_DUMP_ATTEMPTS], Errno::INTR),
    ];
    for mode in [
      FilterMode::Pure,
      FilterMode::Deferred(FILTER_DEFER_LIMIT),
      FilterMode::Deferred(1),
    ] {
      for (datagrams, errno) in failures.clone() {
        let mut addrs = SmallVec::from(existing);
        let err = netlink_addr_into_with(
          &mut Replay::new(datagrams),
          AddressFamily::INET,
          0,
          |_| true,
          mode,
          &mut addrs,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(errno.raw_os_error()));
        assert_eq!(addrs.as_slice(), &[existing], "{mode:?}");
      }
    }

    // Best-local selects interfaces 2 and 3, and the address dump of 3 fails
    // after the one of 2 has reported an address.
    let default_via = |oif| route(0, &[rtattr(RTA_GATEWAY, &GATEWAY), u32_attr(RTA_OIF, oif)]);
    let datagrams = vec![
      [default_via(2), default_via(3), done()].concat(),
      [ipv4_addr(2, [192, 0, 2, 10], 24), done()].concat(),
      malformed,
    ];
    let mut addrs = SmallVec::from(existing);
    let err = netlink_best_local_addrs_into_with(
      &mut Replay::new(datagrams),
      AddressFamily::INET,
      &mut addrs,
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(Errno::INVAL.raw_os_error()));
    assert_eq!(addrs.as_slice(), &[existing]);
  }

  #[test]
  fn pure_route_dump_is_rerun_until_the_attempts_run_out() {
    let replay = |datagrams| {
      let mut transport = CountingReplay::new(datagrams);
      let mut routes = SmallVec::new();
      let result = netlink_routes_into_with(
        &mut transport,
        AddressFamily::INET,
        raw_route,
        |_| true,
        FilterMode::Pure,
        &mut routes,
      );
      (result.map(|()| routes.into_vec()), transport.opens)
    };
    let route_to = |dst: [u8; 4]| route(24, &[rtattr(RTA_DST, &dst), u32_attr(RTA_OIF, 1)]);
    let interrupted_dump = [
      route_to([198, 51, 100, 0]),
      route_to([203, 0, 113, 0]),
      route_to([10, 0, 0, 0]),
      interrupted(route_to([10, 1, 0, 0])),
      done(),
    ]
    .concat();
    let clean = [route_to([198, 51, 100, 0]), done()].concat();
    let inet = AddressFamily::INET.as_raw() as u8;

    let (routes, opens) = replay(vec![interrupted_dump.clone(), clean.clone()]);
    assert_eq!(
      routes.unwrap(),
      [(inet, 1, 24, Some(IpAddr::from([198, 51, 100, 0])), None)]
    );
    assert_eq!(opens, 2);

    // A clean dump that only a fourth attempt would reach.
    let mut datagrams = vec![interrupted_dump; MAX_DUMP_ATTEMPTS];
    datagrams.push(clean);
    let (routes, opens) = replay(datagrams);
    assert_eq!(routes.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert_eq!(opens, MAX_DUMP_ATTEMPTS);

    // A nexthop id missing from the nexthop dump interrupts the attempt too.
    let via_nexthop = [route(0, &[u32_attr(RTA_NH_ID, 7)]), done()].concat();
    let (routes, opens) = replay(vec![
      via_nexthop.clone(),
      [nexthop_via(8, 2, GATEWAY), done()].concat(),
      via_nexthop,
      [nexthop_via(7, 2, GATEWAY), done()].concat(),
    ]);
    assert_eq!(
      routes.unwrap(),
      [(inet, 2, 0, None, Some(IpAddr::from(GATEWAY)))]
    );
    assert_eq!(opens, 4);
  }
}
