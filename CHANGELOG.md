# UNRELEASED

### Breaking changes (0.9.0)

- Replace `smol_str` with `packvec` (`0.1.2`) and bump MSRV to Rust 1.95.0;
  re-export `packvec` and `Utf8Bytes` in place of `SmolStr`.
- Introduce `InterfaceName` to preserve operating-system interface names
  losslessly across Linux, Android (including the API 30+ `SIOCGIF*` fallback),
  BSD/macOS, and Windows instead of dropping interfaces with non-UTF-8 Unix
  names or unpaired Windows UTF-16 surrogates.
  - Valid UTF-8 names are stored inline via `packvec::Utf8Bytes` (up to 31
    bytes on 64-bit / 15 bytes on 32-bit, zero heap allocation for POSIX
    `IFNAMSIZ`); non-UTF-8 Unix names are stored inline via `packvec::Bytes`
    and ill-formed Windows UTF-16 names retain their exact native `OsStr`
    (`as_str() -> Option<&str>`, `as_os_str() -> &OsStr`, Unix `as_bytes()`,
    Windows `encode_wide()`, `to_string_lossy()`).
  - `Interface::name()`, `InterfaceAddress::name()`, `ifindex_to_name()`, and
    the `name()` accessors on `IfAddr`/`Ifv4Addr`/`Ifv6Addr`,
    `IfNet`/`Ifv4Net`/`Ifv6Net`, and `IpRoute`/`Ipv4Route`/`Ipv6Route` now
    return `InterfaceName` (or `&InterfaceName`).
  - `predicate::name` now takes `Fn(&InterfaceName) -> bool`.
  - `ifname_to_index`, `interface_by_name`, `ifname_to_v4_iface`,
    `ifname_to_v6_iface`, and `ifname_to_iface` now accept `impl AsRef<OsStr>`,
    allowing `&str`, `&InterfaceName`, and `&OsStr` lookups to round-trip
    losslessly.

# RELEASED

## 0.8.0 (October 29th, 2026)

### Rust-pattern address APIs

- Add `InterfaceSnapshot` and borrowed `InterfaceAddress` records for
  repeated pure filtering and ranking without additional OS calls. Typed
  `predicate` and `order` constructors compose with ordinary Rust closures;
  stable slice and iterator helpers preserve the first captured record on a
  complete comparison tie.
- Add public/private `preferred_*_addr` selectors and `_by` variants. Every
  preferred candidate must be administratively `UP` and forwardable before
  ranking; default-route membership is only a family-aware preference.
- Add `DefaultInterfaces` and `default_interfaces()`. It retains every
  equal-best default-route interface separately for IPv4 and IPv6 and joins
  route indices to an unfiltered interface capture.

### Default-route selection changes

Default-route selection changed on several platforms. Each platform shares
one default-route walk among `default_interfaces()`, the default-route
preference of the `preferred_*_addr` selectors, and the existing
`best_local_*` functions, so these changes apply to all of them. Selection
reads only the routing table: it honours a route's own state but never
consults the neighbor table, so it reproduces neither IPv6 router
reachability checks on non-forwarding Linux hosts nor IPv4 dead-gateway
detection among equal-metric defaults. The result is a static snapshot that
reports equal-best routes whole where the kernel picks one per lookup, and
that can rank an IPv6 default whose router is unreachable first.

- Apple: interface-scoped default routes (`RTF_IFSCOPE`, the `/0` entries
  macOS installs for each non-primary interface) are ignored; only the
  unscoped default route is a candidate.
- BSD: a default route must have a `/0` netmask, as on Linux and Windows.
  Split-default halves such as `0.0.0.0/1` and `::/1`, and routes with a
  non-contiguous netmask, are no longer default routes.
- Windows: interfaces that set `DisableDefaultRoutes` are skipped, like
  disconnected interfaces.
- Linux: selection follows the built-in rule chain of each family (IPv4
  `local`, `main`, `default`; IPv6 `local`, `main`, so IPv6 routes in table
  253 no longer count). A winning default route of any type other than
  `unicast`, `local`, or `throw` (`blackhole`, `unreachable`, `prohibit`, and
  others such as `nat` or `broadcast`) now means no default interface instead
  of exposing a shadowed fallback, and `throw` falls through to the next
  built-in table. Expired routes and single-path default routes whose nexthop
  is dead, link-down, or unresolved are skipped, as such multipath legs
  already were; an IPv4 route through a nexthop object with no usable leg
  instead ends its table's lookup, so the next built-in table decides, while
  IPv6 moves on to the next route. Malformed default routes now return an
  `EINVAL` error instead of a partial interface set. This covers a malformed
  `RTA_MULTIPATH` nexthop list, a truncated fixed-size attribute, a trailing
  attribute fragment, an undecodable or specific `RTA_DST`, and a referenced
  nexthop object or group member with malformed attributes.

### Hardware-address and IP-math changes

- Add `HardwareAddr`, including typed EUI-48, EUI-64, and InfiniBand forms
  plus exact raw-byte fallback. Equality and hashing use the complete byte
  sequence rather than the enum variant. `Interface::hardware_addr()` exposes
  it while `Interface::mac_addr()` remains a const-compatible EUI-48 helper.
- Canonicalize every all-zero hardware address to `None`, regardless of its
  declared length. Linux already had this behavior; on Windows and BSD this is
  an intentional 0.8 behavior change from returning an all-zero `MacAddr`.
  Interface equality and hashing now include all captured hardware bytes.
- Add checked address and `ipnet` arithmetic traits, including usable-host
  accessors and individual-address or whole-subnet offsets that preserve
  prefixes and original host bits without wrapping.

## 0.7.0 (October 9th, 2026)

The planned 0.6.2 release was never published. Its rustix build fix and
coverage-tool migration are included in this release.

### Upgrading from 0.6.1

This pre-1.0 minor release includes breaking API and behavior changes:

- The public `MacAddr`/`ParseMacAddrError` types, `rfc` re-export, and `probe`
  re-export now come from `hardware-address` 1.x, `iprfc` 1.x, and `iprobe`
  1.x, respectively. Update code that depends on the older dependency APIs,
  and allow for the non-exhaustive parse error.
- `IpRoute` is non-exhaustive; downstream matches need a wildcard arm.
  Interface equality and hashing describe a captured snapshot, not stable
  interface identity. Names, indices, and flags can change between reads.
- IP-only MTU queries can return `NotFound` or `InvalidInput` for missing or
  ambiguous local addresses. Prefer an interface index or scoped `IfAddr`
  when needed. Windows reports link MTU, not a per-family IP MTU override.
- Handle absent interfaces separately from backend errors, and handle
  `Unsupported` multicast queries on platforms without that capability.
  Non-UTF-8 names can be skipped, and native flag bits are target-specific.
- Public/private classification follows the IANA snapshot in the resolved
  compatible `iprfc` 1.x release. Review the classification changes below;
  it is not a fixed snapshot tied to a getifs version.
- Rust 1.85 remains supported with the documented MSRV-aware resolver or
  `smol_str` 0.3.2 resolution. A default fresh resolution can select a later
  `smol_str` requiring Rust 1.89; see the README's maintenance notes.

### API contract changes

- Add exact local-MTU queries: `get_interface_mtu(index)` and
  `get_ifaddr_mtu(addr)`, which read the interface through the same per-index
  lookup as `interface_by_index`. IP-only MTU lookups now return `NotFound`
  when no local interface owns the address, `InvalidInput` when distinct
  interfaces own it, and propagate address-enumeration errors instead of
  retrying with a partial fallback.
- `interface_by_index` and `interface_by_name` return `Ok(None)` when the
  index or name is absent from the interface enumeration (including an
  interface skipped for an unrepresentable name) or the OS reports a known
  missing-interface status; permission, parse, and other errors remain errors.
  The historic `ifname_to_v6_iface` and tuple helper retain their existing
  `Option` semantics.
- On Windows, `ifname_to_index` reports a name that matches no interface as
  `ERROR_FILE_NOT_FOUND` (`ErrorKind::NotFound`) instead of
  `ERROR_INVALID_PARAMETER`, so `interface_by_name` returns `Ok(None)` for it
  as on the other platforms.
- Multicast APIs are present on every supported target. NetBSD and OpenBSD
  explicitly return `ErrorKind::Unsupported` where multicast enumeration is
  unavailable.
- Mark `IpRoute` `#[non_exhaustive]` and explicitly document the intentional
  same-family destination/gateway model and omission of Linux `RTA_VIA` rows.
- Explicitly re-export `SmallVec` and `TinyVec`; `ipnet`, `rfc`, `probe`, and
  `SmolStr` remain supported public re-exports.
- The `rfc` re-export is now `iprfc` 1.0, so this is part of the release's
  breaking changes: `rfc` is now the 1.0 API, whose `RFC6890` and
  `FORWARDING_BLACKLIST` constants are generated from IANA special-purpose
  registry snapshots instead of the RFC 6890 table.
- Preserve unknown native interface-flag bits on Linux and BSD, and align
  `Flags` ordering traits on Windows without remapping target-specific bits.
- Linux and Windows report `mac_addr` only for a 6-byte (EUI-48) link-layer
  address and return `None` for any other length. Previously both copied up to
  6 bytes, truncating longer addresses (such as 20-byte InfiniBand or 8-byte
  EUI-64) and zero-padding shorter ones.

### Backend hardening

- Decode compact `AF_UNSPEC` BSD netmasks using the destination, gateway,
  or interface-address family so IPv6 network-prefix routes are not silently
  omitted. Retain declared sockaddr bounds and IPv4 compatibility.
- Windows lists interfaces from the IP Helper interface table
  (`GetIfTable2Ex` without per-interface statistics, or `GetIfEntry2` for a
  lookup by index or name) instead of `GetAdaptersAddresses`:
  - Every NDIS interface except filter modules is listed (filter modules are
    the QoS and WFP lightweight filters and Hyper-V switch extensions, which
    repeat their adapter's MAC). Adapters not bound to IPv4 or IPv6, WAN
    miniports and tunnel pseudo-interfaces are therefore listed too.
  - `UP` follows the administrative status and `RUNNING` the operational
    status, so an enabled adapter without a link is `UP` but not `RUNNING`.
  - `Interface::mtu` is the link MTU, so the loopback interface reports 1500
    where 0.6 reported 0, and a lower per-family IP MTU set with `netsh` is
    no longer reflected.
  - Address queries still request only IP-bound adapters.
- Linux netlink validates multipart framing, terminal messages, and attributes
  before decoding interface, address, route, and MAC data.
- Linux netlink checks every dump message for `NLM_F_DUMP_INTR`: the
  rtnetlink dumpers flag the first message of the batch emitted after a
  table-generation change, so `NLMSG_DONE` almost never carries the flag. A
  flagged dump is attempted up to three times before `ErrorKind::Interrupted`
  is returned, and a receive interrupted by a signal is re-issued. A filter
  sees each entry of a successful dump once and never sees the entries of an
  attempt that is retried: entries wait for the filter until the dump
  completes or 16384 of them are pending, and a dump interrupted after that
  point returns `ErrorKind::Interrupted` instead of being retried.
- Linux netlink link dumps receive into a 32 KiB buffer, as the kernel
  expects for dumps, so a large `RTM_NEWLINK` message (for example one
  carrying many alternative names) no longer fails the dump.
- Linux netlink dumps are received without zero-filling the buffer, and
  address dumps use a page-sized buffer, so they are no slower than in 0.6.
- Linux and Android create every netlink and `SIOCGIF*` ioctl socket with
  `SOCK_CLOEXEC`, so the descriptors are not inherited across `exec`.
- Linux decodes `/proc/net/igmp` group addresses in host byte order, so IPv4
  multicast groups are no longer byte-reversed on big-endian targets.
- BSD parsing handles compact sockaddrs and KAME-scoped IPv6 safely; NetBSD
  sysctl snapshots handle bounded `ENOMEM` retries and zero-sized results
  without weakening genuine malformed-data or permission errors.
- BSD gateway, route, and best-local walks accept a compact `AF_INET` or
  `AF_INET6` gateway or destination sockaddr whose declared length still
  holds the whole address (such as a `sockaddr_in` with `sin_len = 8`)
  instead of failing the whole call. A shorter one is never zero-extended:
  `gateway_addrs()` skips it, and route and best-local walks keep reporting
  it as malformed. Netmask short forms are unchanged.
- Windows validates FFI buffer lengths and alignment before walking adapter
  records, and interface-name conversion skips unrepresentable Unicode names
  instead of poisoning a complete enumeration.
- Windows IP Helper tables (`GetIpForwardTable2`, `GetIpInterfaceTable`, and
  `GetUnicastIpAddressTable`) are owned by one guard that frees them on every
  status, including Wine's allocate-then-fail path, where they previously
  leaked. Their rows are read with whole-allocation provenance instead of
  through a reference to the SDK's one-element `Table` array, which was
  undefined behavior for every row after the first.
- Skip an address whose OS-reported prefix length exceeds 32 (IPv4) or 128
  (IPv6) instead of panicking; Windows uses 255 in `OnLinkPrefixLength` for an
  illegal value.
- Restore NetBSD runtime address and route coverage now that the ABI and
  bounded-snapshot handling are in place.

### Compatibility and packaging

- Require `iprfc` 1.0; lock the public/private RFC 6890 classification with
  pure tests, including global IPv6, documentation, RFC1918, CGNAT, ULA,
  loopback, and link-local addresses. Public/private classification now follows
  iprfc 1.0's IANA special-purpose registry snapshot:
  - Newly listed blocks are no longer public: the AS112 and AMT prefixes,
    `64:ff9b:1::/48`, `100:0:0:1::/64`, `3fff::/20` and `5f00::/16`.
  - Private classification uses each block's most specific Forwardable value.
  - So the forwardable new blocks are now private: the AS112 and AMT prefixes,
    `64:ff9b:1::/48` and `5f00::/16`. The deprecated ORCHID block
    `2001:10::/28`, which the registry leaves without a Forwardable value, is
    also private now. So are `192.0.0.0/29`, `192.0.0.9` and `192.0.0.10`.
  - Most of `2001::/23` outside its forwardable rows is no longer private.
- Require `smol_str` 0.3.2 or a later 0.3 release. `smol_str` 0.3.4 and later
  require Rust 1.89, so Rust 1.85–1.88 users should enable Cargo's MSRV-aware
  resolver (`resolver.incompatible-rust-versions = "fallback"` or
  `package.resolver = "3"`) or run `cargo update -p smol_str --precise 0.3.2`.
  Pin the `criterion` dev-dependency to 0.7.0 for Rust 1.85 test builds.
- Replace the direct unmaintained `paste` dependency with the
  `pastey` 0.2.3 compatibility alias; RUSTSEC-2024-0436 is an unmaintained
  advisory, not a known vulnerability, and transitive `paste` remains outside
  this crate's control. Remove the unused `triomphe` dependency and inactive
  serde scaffolding.
- Require `hardware-address` 1.0. `MacAddr` and `ParseMacAddrError` are
  re-exported, and `MacAddr` is returned by `Interface::mac_addr()`, so this
  is part of the release's breaking changes: `MacAddr` is now the 1.0 type,
  and `ParseMacAddrError` is `#[non_exhaustive]` with a new
  `UnsupportedAddressSize` variant. `hardware-address` 1.0 and `iprfc` 1.0 use
  `pastey`, so the unmaintained `paste` now enters only through
  `smallvec-wrapper`.
- The `probe` re-export is now `iprobe` 1.0, so downstream users of
  `getifs::probe` should review the 1.x API.
- Restrict the Linux backend cfg to Linux and Android. Other unsupported
  targets now fail with a clear compile-time error instead of compiling a
  meaningless Linux path.
- Document snapshot, ordering, deduplication, UTF-8-name, flags, value-order,
  and platform-capability contracts in the README. Add deterministic
  Linux/BSD parser fuzz targets and PR, scheduled, and manual CI gates.
- The BSD fuzz target also drives the production sysctl message walkers for
  interfaces, addresses, multicast groups, gateways, routes, and best-local
  route selection, which now parse a buffer separately from fetching it. Miri
  runs fixtures for each of them under strict provenance.
- The netlink fuzz target drives the production dump walkers over replayed
  multi-datagram kernel replies, including interrupted-dump retries, nexthop
  resolution, and best-local address lookups, instead of a fuzz-only
  attribute walker. Unit tests cover the same walkers through the replay.
- Report security vulnerabilities privately through GitHub's private
  vulnerability reporting instead of the public issue tracker; see
  `SECURITY.md`.

### Included unpublished 0.6.2 work

- Explicitly enable rustix's `time` feature to fix the non-Windows
  build regression from rustix 1.1.5's `timespec` feature gate.
- Replace cargo-tarpaulin with cargo-llvm-cov while retaining Cobertura
  reports for the nightly host matrix, Linux musl, and FreeBSD coverage
  jobs.

## 0.6.2 (Never published; superseded by 0.7.0)

This version was prepared in the repository but was not published to crates.io.
Its changes are included in 0.7.0 above; there is no separate 0.6.2 release.

## 0.6.1 (May 26th, 2026)

Adds Android as a supported platform. The autobind change in the
netlink-socket setup applies to every Linux target as well — the
socket's end state is identical and one syscall is saved per call — and
two netlink-error-handling fixes in `netlink_interface` / `netlink_addr`
benefit all Linux callers. The public API is unchanged on every
platform, so this is a patch bump.

### Android — new platform support

Apps in Android's `untrusted_app` SELinux domain face two restrictions
that previously kept `getifs` from running there. Both are handled
transparently:

- **`bind()` on `netlink_route_socket` is denied** (Android bug
  [b/155595000](https://issuetracker.google.com/issues/155595000)).
  `Handle::new()` no longer issues an explicit `bind` — the kernel
  auto-binds a unique port id on the first `sendto()`, and that path
  bypasses the SELinux `bind` hook (the same path `getifaddrs()` and
  Go's `net` package rely on). The change is unconditional (Linux too);
  the socket's end state is identical, one syscall is saved per call,
  and Linux behaviour is unchanged.
- **`RTM_GETLINK` is denied for apps targeting API level 30+** (it
  requires the `nlmsg_readpriv` SELinux permission, neverallowed for
  `untrusted_app`). On Android the interface table falls back, on
  `PermissionDenied`, to discovering interface indices via
  `RTM_GETADDR` (which stays permitted) and reading name / MTU /
  flags with `SIOCGIFNAME` / `SIOCGIFMTU` / `SIOCGIFFLAGS` /
  `SIOCGIFINDEX` ioctls on a datagram socket —
  bionic-`getifaddrs`-style. The fallback uses `rustix` end-to-end
  (no `libc`, no `getifaddrs`). Older Android / app domains that
  still permit `RTM_GETLINK` keep the richer netlink result
  (including the MAC address).

Documented caveats on Android 11+ (API level 30+):

- `interfaces()` lists only interfaces that currently have an address
  — there is no app-permitted way to enumerate address-less ones
  without `getifaddrs`. `interface_by_index()` /
  `interface_by_name()` go straight to the ioctl path and are
  unaffected.
- `Interface::mac_addr()` is `None` (Android restricts the hardware
  address for apps).
- Interfaces with a non-UTF-8 name are skipped — one bad name no
  longer aborts the whole enumeration.
- `interface_multicast_*` returns `ErrorKind::Unsupported` —
  `/proc/net` is not readable by apps on Android 10+ (mirrors the
  existing DragonFly multicast stub).
- The ioctl socket requires `android.permission.INTERNET` (which any
  networking app already holds).

### Fixes — Linux netlink (also benefit the Android path)

- **`NLMSG_ERROR` decoded.** `netlink_interface` and `netlink_addr`
  used to flatten every `NLMSG_ERROR` reply to `EINVAL`. They now
  use the same `decode_nlmsgerr` helper as the route walkers and
  propagate the real errno — so an in-band `RTM_GETLINK` denial that
  arrives as `NLMSG_ERROR(-EACCES)` surfaces as `PermissionDenied`
  (which the Android fallback keys on), and callers anywhere can
  pattern-match `ErrorKind` instead of seeing `InvalidInput`.
- **`NLM_F_DUMP_INTR` honoured.** Both walkers now return `EINTR`
  when the kernel marks a dump interrupted (table changed mid-walk —
  DHCP renewal, VPN connect/disconnect, interface flap) instead of
  silently returning a truncated list. Matches the existing
  route-walker behaviour.
- **Multicast surface compiles on Android.** `cfg_multicast!` (and
  the matching `IfAddr` import gate in `interfaces.rs`) now includes
  `target_os = "android"`, so the cross-platform multicast public
  API exists on Android — and returns `Unsupported` as described
  above.

### CI / chore

- **Android in the `cross` matrix** — `ci.yml`'s compile-check
  matrix now covers `aarch64-linux-android` and
  `x86_64-linux-android` alongside the other Linux / BSD / Windows
  targets (`cargo check`, no NDK required).
- **Instrumented-APK emulator test.** A new `test-android` job in
  `ci.yml` builds a minimal JNI shim crate (`ci/android/harness`)
  with `cargo-ndk`, packages it into an `androidTest` APK, and runs
  `connectedAndroidTest` on an x86_64 emulator via
  `reactivecircus/android-emulator-runner`. The test asserts that
  `interfaces()`, `interface_by_index()`, `interface_addrs()`, and
  `gateway_addrs()` all return `Ok` inside a real `untrusted_app`
  process, plus semantic checks (non-empty enumeration, non-zero MTU
  somewhere, index round-trip). Running the same code via
  `adb shell` runs in the `shell` SELinux domain, which can bind
  netlink sockets, so it wouldn't reproduce the app-sandbox
  restrictions — the instrumented APK is the only context that does.
- **`x86_64-unknown-linux-musl` coverage** in `coverage.yml` — the
  pure-Rust / static-musl target. Tarpaulin (Tests + Lib) runs on
  the ubuntu coverage runner with `musl-tools` for linking, and the
  report is merged into the codecov upload alongside the other
  platforms.
- **Coverage artifact uploads tolerate transient flakes** — every
  `actions/upload-artifact` step in `coverage.yml` is
  `continue-on-error: true`, so a one-off GitHub artifact-service
  hiccup can no longer redden the coverage workflow. The
  coverage-generation step remains the real pass/fail signal, and
  `upload-codecov` already merges whatever artifacts actually made
  it.
- **README** documents the Android platform support and per-platform
  caveats in a dedicated `### Android` subsection; the OS / approach
  table now includes the Android row.
- **Published crate excludes `/ci` and `/docs`** (via
  `[package] exclude`) so the harness scaffolding and local planning
  artifacts are not shipped to crates.io.

## 0.6.0 (May 6th, 2026)

Post-`0.5.0` review pass. The crate's public surface stays
source-compatible — every fix below tightens existing semantics
(correctness, performance, robustness against kernel edge cases)
without breaking the API. The minor bump rather than a patch reflects
the breadth of behavioral changes (Linux RPDB-aware best-local
selection, lazy nexthop dump, BSD source-route filtering, Windows
forwarding-table walk, etc.) that callers exercising edge cases may
notice.

### Fixes — Linux

- **Lazy `RTM_GETNEXTHOP` dump** in `netlink_walk_routes`,
  `netlink_best_local_addrs_into`, and `rt_generic_addrs` (the gateway
  walker). The dump only runs if the route walk actually encounters an
  `RTA_NH_ID` reference. Hosts without `ip nexthop`-managed routes (the
  common case) skip the round-trip entirely; transient `EINTR` /
  `NLM_F_DUMP_INTR` from unrelated nexthop-subsystem churn no longer
  fails ordinary `route_table()` / `best_local_*()` /
  `gateway_addrs*()` calls.
- **Per-family route walk** — `route_table_by_filter` issues separate
  `AF_INET` and `AF_INET6` dumps instead of a single `AF_UNSPEC`
  request. Some kernel versions return only IPv4 for `AF_UNSPEC` route
  dumps; the per-family walk avoids silent IPv6 loss on dual-stack
  hosts.
- **`RT_TABLE_DEFAULT` (253) accepted** alongside `RT_TABLE_MAIN` (254)
  and `RT_TABLE_LOCAL` (255). Hosts with a fallback default route
  installed via `ip route add default ... table default` now surface it
  correctly.
- **RPDB precedence in best-local selection** — candidate key is now
  `(table_rank, metric, pref_rank)` lexicographic. Lower table rank
  wins regardless of metric (matching the kernel's rule chain
  `local < main < default`); within a table, lower metric wins; RFC
  4191 router preference (`RTA_PREF`) breaks equal-metric IPv6 ties
  with `HIGH < MEDIUM < LOW`.
- **ECMP correctness** — equal-key default candidates now extend
  `best_oifs` instead of replacing it, so addresses from every winning
  interface surface in `best_local_*`.
- **`RTA_VIA` cross-family gateways are dropped, documented** —
  `IpRoute` only models same-family `(dest, gateway)` pairs, so a route
  whose next-hop family differs from the destination family used to
  silently emit as `gateway = None` (on-link). They now skip cleanly;
  the omission is noted in `route_table`'s rustdoc.
- **Source-prefix and policy-table filtering** — routes with
  `rtm_src_len != 0` or `RTA_SRC` set, plus routes from custom policy
  tables, are filtered out. `route_table` / `best_local_*` rustdoc
  carries a "best-effort" caveat for policy-routed hosts.
- **Nexthop-group missing-member handling** — `resolve_nh_id` now
  returns `None` when a group leaf is missing from the nexthop
  snapshot (triggering the deferred-retry → `EINTR` path), instead of
  silently dropping the leg.
- **Malformed-attribute defence** — `dump_nexthops` filters nexthops
  with malformed `NHA_GATEWAY` payloads instead of emitting them as
  `gw = None`. Same defence for `RTA_DST` in best-local selection.
- **Receive-buffer size** — route / nexthop walkers now use a 32 KiB
  buffer (matching `iproute2`) instead of one OS page. Routes with
  large `RTA_MULTIPATH` ECMP lists or deep `NHA_GROUP` payloads no
  longer silently truncate.
- **`NLM_F_DUMP_INTR` / family-unavailable handling in `rt_generic_addrs`**
  — the gateway walker now mirrors the route walker. Interrupted
  snapshots return `EINTR`; unsupported-family errors collapse to an
  empty result.
- **Big-endian byte order** — `rt_generic_addrs`'s IPv4 gateway decode
  uses `Ipv4Addr::from([u8; 4])` instead of
  `u32::from_ne_bytes(...).swap_bytes()`. The previous form happened to
  work on little-endian Linux but produced byte-reversed addresses on
  big-endian targets (powerpc64, riscv64gc, etc.) that recently joined
  the cross-target CI matrix.

### Fixes — BSD (macOS, FreeBSD, NetBSD, OpenBSD, DragonFly)

- **`fetch()` truncation fix** — the `sysctl(NET_RT_*)` wrapper
  truncates the buffer to the kernel-written length before parsing.
  NetBSD and OpenBSD `NET_RT_IFLIST` dumps no longer surface as
  `Err(InvalidData "invalid message")` on the trailing zero-padding.
- **Source-specific routes filtered** — NetBSD's `RTF_SRC` flag and
  OpenBSD's `RTAX_SRC` / `RTAX_SRCMASK` slot bits are respected.
- **OpenBSD `rtm_priority` for best-local** — used as the
  best-default selection key. Other BSDs have no documented per-route
  priority; on those targets every default route ties and addresses
  from all default-route interfaces are returned (documented as
  best-effort).
- **Per-family union APIs** — `best_local_addrs` /
  `route_table_by_filter` walk `AF_INET` and `AF_INET6` separately so
  single-stack hosts don't lose the populated family on
  `EAFNOSUPPORT` / `EPROTONOSUPPORT` / `EOPNOTSUPP`.
- **End-of-stream sentinel** — `walk_route_table`,
  `best_local_addrs_in`, and `rt_generic_addrs_in` treat a zero-length
  record header as end-of-stream padding instead of an error.
- **Defensive netmask parsing** — `interface_addr_table_into` skips
  individual addresses with non-canonical `RTAX_NETMASK` instead of
  failing the whole walk (helps point-to-point / tunnel interfaces
  that emit peer-address bytes in the mask slot).
- **Big-endian IPv4 gateway fix** — same `swap_bytes()` byte-order
  bug as the Linux walker, fixed identically.
- **`compat::RtMsghdr` / `RtMetrics` layout assertions** — every BSD
  `RtMsghdr` and per-platform `rt_metrics` struct now has compile-time
  `size_of` and `offset_of!` checks against the kernel ABI for every
  field we read. Catches version-skew silently breaking selection on
  a future libc bump.
- **DragonFly multicast** — `multicast_addrs()` returns
  `Err(ErrorKind::Unsupported)` instead of pretending success with an
  empty list (the DragonFly kernel has no `NET_RT_IFMALIST`).

### Fixes — Windows

- **`route_table()` support** — `route_table_by_filter` walks
  `GetIpForwardTable2` and emits `IpRoute` entries. Filters expired
  rows (`ValidLifetime == 0`), multicast / broadcast destinations,
  loopback rows, and per-subnet directed-broadcast `/32` housekeeping
  rows.
- **Interface-keyed broadcast filter** — directed-broadcast suppression
  set is `HashSet<(InterfaceIndex, Ipv4Addr)>` derived from
  `GetUnicastIpAddressTable`. Multihomed hosts with a legitimate `/32`
  host route to an address coincidentally equal to another adapter's
  directed broadcast no longer get dropped. RFC 3021 `/31` prefixes
  excluded; suppression only applies to
  `PrefixLength == 32 && gw.is_none()` rows.
- **`best_local_*` via documented forwarding-table walk** — replaces
  the prior undocumented `GetBestRoute2(NULL, 0, ...)` /
  `GetBestInterfaceEx(unspec)` calls. Walks `GetIpForwardTable2` for
  `PrefixLength == 0 && ValidLifetime > 0 && !Loopback` rows, joins
  per-interface `Connected` + `Metric` from `GetIpInterfaceTable`,
  picks smallest *effective* metric (route metric + interface metric).
- **Equal-cost defaults preserved** — `best_default_route_interface`
  returns `SmallVec<u32>` instead of `Option<u32>`. Multi-homed hosts
  with equal-cost defaults across two adapters now surface addresses
  from every winning interface (matching Linux/BSD).
- **`Connected = FALSE` filter** — stale defaults pinned to a
  disconnected VPN / unplugged NIC can no longer win the metric race.

### Fixes — MTU lookup

- **Bulk path with per-interface fallback** — `get_ip_mtu` /
  `get_ipv4_mtu` / `get_ipv6_mtu` first try a single
  `interface_addrs()` dump, then fall back to per-interface iteration
  if the bulk dump fails. One unrelated malformed kernel message no
  longer aborts the whole lookup.

### Performance

- New `route` benchmark suite (`benches/route.rs`) covering
  `route_ipv4_table`, `route_ipv6_table`, `route_table`, and
  `route_table_by_filter(default_only)` on Linux / macOS / Windows.
- Linux gateway operations regained their pre-branch latency after
  the lazy nexthop fix:
  - `gateway_ipv4_addrs`: 19.9 µs (was 30.4 µs mid-branch, 18.4 µs at
    `0.5.0`)
  - `gateway_ipv6_addrs`: 16.1 µs (was 26.7 µs mid-branch, 14.3 µs at
    `0.5.0`)
  - `gateway_addrs`: 24.1 µs (was 34.4 µs mid-branch, 22.4 µs at
    `0.5.0`)

### CI / chore

- **Cross-target compile matrix** now covers Linux glibc/musl across
  aarch64 / i686 / powerpc64 / riscv64gc, FreeBSD x86_64 / i686, NetBSD
  x86_64, and Windows MinGW / MSVC i686 / x86_64.
- **Runtime BSD VMs** — `test-freebsd`, `test-netbsd`, `test-openbsd`,
  `test-dragonflybsd` jobs run inside `vmactions/*-vm@v1`. NetBSD and
  DragonFly use `cargo test --lib` (doctests + integration tests
  skipped); per-test cfg-gates in `tests/interfaces.rs` and
  `tests/filter_variants.rs` document the platform-specific gaps.
- **Coverage on all four BSDs** — `coverage-freebsd`, `coverage-netbsd`,
  `coverage-openbsd`, `coverage-dragonflybsd` use cargo-tarpaulin
  inside vmactions VMs (replacing the prior cargo-llvm-cov plumbing).
- **Dedicated MSRV CI job removed** — `rust-version = "1.85.0"` is the
  declared contract; users on Rust 1.85 follow the documented
  `cargo update -p smol_str --precise 0.3.2` /
  `cargo update -p criterion --precise 0.7.0` workaround. The DragonFly
  CI job uses these pins because pkg-shipped Rust there is 1.85.1.
- **`criterion` dev-dep range** relaxed from `^0.8` to `>=0.7, <0.9`
  so the DragonFly CI's `cargo update --precise 0.7.0` satisfies the
  constraint while normal users still resolve to the latest 0.8.x.

## 0.5.0 (April 15th, 2026)

### Fixes

- Fix the inverted `ConvertInterfaceLuidToIndex` check on Windows
  that caused the crate to discard the LUID-derived interface index
  and return `Ipv6IfIndex` on success (or `0` on failure) instead.
  Affected `interface_table`, `interface_addr_table`,
  `interface_multiaddr_table`, and `best_local_addrs_in`.
- Harden the Linux netlink attribute parser so malformed kernel
  messages can no longer panic: IPv4 `IFA_ADDRESS` payload length
  guard, `IFLA_MTU` empty-payload guard, safe bounded read for
  `IFLA_IFNAME` (replaces `CStr::from_ptr` which scanned past the
  attribute on a non-null-terminated value), and clamp of
  `rta_align_of()` against the remaining buffer so an unaligned last
  attribute cannot overflow. Added the missing bounds check in the
  `RTM_NEWROUTE` metric/oif parser.
- Fix FreeBSD build
  ([#32](https://github.com/al8n/getifs/issues/32)): `libc` does not
  expose `rt_msghdr`, `ifa_msghdr`, or `NET_RT_IFLIST2` on non-Apple
  BSDs. `getifs` now ships a `bsd_like::compat` module with local
  `#[repr(C)]` definitions for FreeBSD, DragonFly, NetBSD, and
  OpenBSD, and gates `NET_RT_IFLIST2` / `if_msghdr2` /
  `ifma_msghdr2` to Apple only.
- Fix NetBSD build: `IfaMsghdr` compat for NetBSD/OpenBSD (whose
  layouts differ from FreeBSD), and cast `if_data.ifi_mtu` to `u32`
  since NetBSD defines it as `uint64_t`.

### Performance

- Windows: `Information` no longer materializes a
  `SmallVec<IP_ADAPTER_ADDRESSES_LH>` of ~400-byte struct copies. A
  zero-copy `AdapterIter<'_>` walks the kernel's linked list in place.
- BSD routing: replace the O(n²) `results.contains(&addr)` dedup with
  an O(1) `HashSet<(index, IpAddr)>` so large routing tables scale
  linearly.
- Linux: drop the per-line `MediumVec<&str>` allocation in
  `/proc/net/igmp` and `/proc/net/igmp6` parsing — walk the
  whitespace-separated iterator directly.
- Linux: switch `ifindex_to_name` to
  `rustix::net::netdevice::index_to_name_inlined` (rustix 1.1). The
  returned stack-allocated `InlinedName` combined with `SmolStr`'s
  inline-up-to-23-bytes optimization makes the call allocation-free
  on the happy path.
- Extract a shared `adapter_index` helper on Windows, deduplicating
  three copies of the LUID→index resolution block.

### Chore

- MSRV bumped from 1.63.0 to 1.64.0.
- Bump `rustix` requirement from 1 to 1.1 (required for
  `index_to_name_inlined`).
- Bump `smallvec-wrapper` requirement from 0.3 to 0.4.
- Bump `criterion` dev-dependency from 0.7 to 0.8.
- Drop the unused `either` dependency (was declared both at the
  top level and under the Linux-specific target).

## 0.4.0 (November 4th, 2025)

- Refresh the crate description.
- Add a benchmark CI workflow with Criterion benches for
  `interfaces`, `local_ip_address`, and `gateway`.
- Bump `windows-sys` requirement from 0.60 to 0.61.
- Bump `linux-raw-sys`, `which`, and `criterion` dev-dependency
  versions.

## 0.3.4 (Jul 1st, 2025)

- Bump up versions

## 0.3.3 (May 4th, 2025)

- Fix [#8](https://github.com/al8n/getifs/issues/8)

## 0.3.2 (May 3rd, 2025)

- Fix [#6](https://github.com/al8n/getifs/issues/6)

## 0.3.1 (March 16th, 2025)

- Add `ifname_to_v6_iface`, `ifname_to_v4_iface`, and `ifname_to_iface`.

## 0.3.0 (March 7th, 2025)

- Remove `libc` on Linux platform, implement netlink by using `rustix`

## 0.2.0 (January 19th, 2025)

- Refactor `IfNet` and add `Ifv4Net`, `Ifv6Net`, `IfAddr`, `Ifv4Addr` and `Ifv6Addr`
- Add `interface_addrs`, `interface_ipv4_addrs`, `interface_ipv6_addrs`, `interface_addrs_by_filter`, `interface_ipv4_addrs_by_filter`, and `interface_ipv6_addrs_by_filter`
- Add `interface_multicast_addrs`, `interface_multicast_ipv4_addrs`, `interface_multicast_ipv6_addrs`, `interface_multicast_addrs_by_filter`, `interface_multcast_ipv4_addrs_by_filter` and `interface_multcast_ipv6_addrs_by_filter`
- Add `gateway_addrs`, `gateway_ipv4_addrs`, `gateway_ipv6_addrs`, `gateway_addrs_by_filter`, `gateway_ipv4_addrs_by_filter` and `gateway_ipv6_addrs_by_filter`
- Add `local_addrs`, `local_ipv4_addrs`, `local_ipv6_addrs`, `local_addrs_by_filter`, `local_ipv4_addrs_by_filter` and `local_ipv6_addrs_by_filter`
- Add `private_addrs`, `private_ipv4_addrs`, `private_ipv6_addrs`, `private_addrs_by_filter`, `private_ipv4_addrs_by_filter`, `private_ipv6_addrs_by_filter`
- Add `public_addrs`, `public_ipv4_addrs`, `public_ipv6_addrs`, `public_addrs_by_filter`, `public_ipv4_addrs_by_filter`, and `public_ipv6_addrs_by_filter`
- Add `ifindex_to_name` and `ifname_to_index`
