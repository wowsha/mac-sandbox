# Known issues and limitations

macsandbox is an early-stage research sandbox. This file lists what does not
work yet and what to expect when trying real macOS software.

## Security and memory isolation

- Guest memory is enforced by a sandbox-owned **4 KiB page table with
  read/write/execute permissions**. Every JIT load/store/exclusive
  access/instruction fetch, kernel copyin/copyout, shared-cache mapping and
  LSE/PAC fallback access validates against it and faults outside guest-owned
  pages. Guest `mmap`/`mprotect`/`munmap`/Mach VM operations only modify
  guest allocations and never host memory outside them.
- Regression tests first reproduced host-memory escapes (JIT read/write/exec
  of a host variable, syscall copyout to read-only pages crashing the host,
  MAP_FIXED/mprotect/munmap touching host addresses) and now verify they
  fault. X/W permission changes on guest pages and shared-cache mappings are
  honored. This is still a young research prototype without an independent
  third-party security audit — review the code before trusting it with
  hostile binaries.
- Unaligned FEAT_LSE2 1/2/4/8-byte atomics within one 16-byte block are
  supported (via 16-byte atomic RMW); crossing a 16-byte block boundary or
  unaligned `CASP`/exclusive accesses fault. Unaligned `LDAPR` within a block
  works on read-only pages.
- Sandbox policy (capability toggles and shared folders) restricts the guest
  filesystem/network surface at the kernel layer, but it is not a substitute
  for host OS isolation; a future supervisor sandbox (Job Objects / restricted
  tokens; Linux namespaces later) will add host-level confinement.

## Platform and host

- **Windows x86-64 only** for now. The JIT backend, shared-cache COW section
  and host atomics target Windows/x86-64; Linux is planned next and currently
  falls back to private per-worker cache mappings.
- Guest memory is mapped one-to-one with host memory (guest address == host
  address). There is no host fault handling or ASLR/slide yet; the dyld shared
  cache is pre-mapped unslid at a fixed address.
- Because guest mappings are identity-mapped, Windows' randomized host thread
  stacks/heap can occasionally land on an address the guest needs (main image
  at 4 GiB, the shared cache at 6 GiB, or libmalloc's pointer-range arena at
  `0x7180000000`). `GuestMemory` reports that as a host address-space collision
  and the CLI transparently restarts itself in a fresh host layout
  (`MACSANDBOX_RELAYOUT_ATTEMPTS`, default 16); a run may therefore take one
  extra startup when the host ASLR layout collides.
- **Shared-cache COW commit charge (Windows):** workers share physical clean
  cache pages through a named copy-on-write pagefile-backed section populated
  once per top-level process tree, so workers copy zero cache bytes. Windows
  still charges a view-size commit reservation for each COW view (~7.2 GiB for
  the current macOS 27.3 cache); many concurrent workers can still approach
  the host commit limit even though physical RAM is shared. The first top-level
  process in a tree still reads/populates the cache files once.
  `MACSANDBOX_SHARED_CACHE=0` restores private per-worker cache copies.
  Writable sealed cache runs (~220 MiB in this cache) are still carried in fork
  snapshots.
- Every JIT instance allocates a 128 MiB code cache; each guest thread creates
  its own executor (and the main executor is reused across in-place exec).
  Multi-threaded guests share one exclusive monitor and cross-invalidate code
  caches on page-table generation changes. JIT construction/cache mapping is
  slow under heavy host load.

## Runtime and process model

- **Guest threads and waits:** the runtime schedules real guest threads with
  per-thread executors and parks blocked threads on a condvar/epoch scheduler
  that polls kernel wait deadlines, process-host events, TTY input and IOKit
  events. Supported blocking waits include semaphores,
  `__semwait_signal[_nocancel]`, `sigsuspend`/`sigwait`, Mach messages and
  semaphores, kqueue/kevent timers, poll/select, TTY reads, pipe/broker-fd
  reads and workqueue returns. Blocking waits are enabled by the runtime
  scheduler; direct single-threaded kernel tests keep the historical
  non-blocking behavior.
- Workloop `NOTE_WL_THREAD_REQUEST` spawns real libpthread `_pthread_wqthread`
  workers using the register/stack/event-list ABI, with worker returns parked
  in `WorkqPark`. Workloop event delivery copies ready MachPort messages into
  the worker stack data area (`EVFILT_MACHPORT` events report the data pointer,
  message length and trailer metadata; `kev->data` is 0 on success), a
  returned changelist is applied and the same worker can resume with the next
  ready eventlist, and a watchdog re-arms workloops for asynchronous events.
  Real dispatch workloops can still hit untested QoS/coalescing edge cases.
- External event polling while all guest threads are blocked uses a short
  polling interval (5 ms) for TTY/process-host events; TTY host input on
  Windows is only attached when stdin/stdout are real consoles.
- **Fork/exec:** `fork`/`vfork` spawn a separate host worker initialized from a
  full guest CPU/memory/object snapshot. There is no copy-on-write guest memory
  and snapshots are capped (1 GiB); `vfork` currently behaves as `fork` without
  suspending the parent. Fork restores the XNU arm64 child ABI
  (`x0 = child pid`, `x1 = 1`) and snapshots small sealed read-only cache runtime pages (for example dyld's
  per-process `__TPRO_CONST` state), writable sealed cache data,
  VFS/broker handles, broker-backed pipes/sockets/shm, Mach bootstrap and the
  launchd registered-port stash gids. Arbitrary Mach port rights created
  before fork are not snapshotted into the child, and `SCM_RIGHTS` applies only
  to broker-backed descriptors. Cross-worker directory listing/metadata does
  not merge remote socket bindings.
- `posix_spawn` file actions/attributes (including guarded open and open-path
  offsets), in-place `execve`, `SETEXEC`, broker fd inheritance, CLOEXEC
  handling and environment/argv transfer work for the tested paths; exec
  clears pthread/workqueue registration state and supports shebang and
  flattened-symlink execution. LaunchDaemon activation still depends on the
  launchd job dictionary/remaining spawn attributes described below.
- `wait4`/`waitid` park (blocking waits enabled by the runtime scheduler) until
  a matching child event or signal arrives; `WNOHANG` and callers without
  blocking waits keep the legacy immediate `0`/`ECHILD` behavior. Stop,
  continue, `WUNTRACED`/`WCONTINUED`/`WNOWAIT` and `siginfo` delivery are
  reported when events are present. Remote orphans reparent to PID 1 in their
  own/published records, but PID 1's local `wait4` cannot reap remote orphans
  it did not spawn.
- Kernel job control models sessions/process groups and cross-worker
  `kill`/`killpg`/signal routing through the VFS broker, TTY/PTY-generated
  signals, stop/continue transitions and parent control-channel EOF handling.
  TTY/PTY objects themselves are per-worker (a child cannot operate the
  parent's parent-created PTY object), and remote signal delivery covers
  published process records with permission checks.
- **Bootstrap/XPC:** a synthetic cross-worker bootstrap name registry and
  notification center exist, and a guarded macOS 27.3 libxpc patch routes
  direct bootstrap lookups to synthetic MIG handling. Launchd publishes its
  root bootstrap port into the broker, and separate top-level `launchctl`
  invocations share it: `launchctl version`, `list`, `print` and `help` talk to
  launchd through the XPC bootstrap control plane and Mach receive/ool
  copyout. Real launchd job CheckIn replies are minimal (full job dictionaries
  are not exported), `codesign -dv` still blocks waiting on an unimplemented
  Mach/XPC reply after its security/csops probes, and real XPC service
  activation/MachServices handoff remains incomplete. XPC-domain wire messages
  without synthetic handlers fail cleanly/queue-bounded.
- **Mach IPC:** cross-worker messages support inline/guarded port descriptors,
  receive trailers (sender seqno/security/context/MAC + canonical audit
  tokens), normalized receiver dispositions (`ipc_object_copyin_type`),
  freshly materialized reply/voucher rights, send/receive dispositions, port
  sets/dead names, OOL memory (shared-backed zero-copy object transfer on
  Windows; eager copy + 16 MiB cap for non-shared OOL, receiver-side mapping,
  `MACH_RCV_LARGE` requeue) and OOL port arrays across workers, plus reply
  ports, node death cleanup and `MACH_NOTIFY_DEAD_NAME`/`NO_SENDERS`
  notifications (`PORT_DESTROYED` notification delivery is not implemented).
  Dynamic port names preserve XNU's `3 mod 4` low-bit generation invariant.
  `MACH_SEND_TRAILER` is accepted but ignored; sender security tokens are the
  synthetic constant `{0,1}` (audit tokens carry synthetic pid/uid/audit
  state); scatter/vector auxiliary payloads are not implemented. Broker frames
  are capped at 64 MiB; eager OOL payloads remain capped at 16 MiB.
- **Cross-process shared memory:** on Windows, broker-allocated named sections
  (`Local\macsandbox-shm-v1-<id>`) back `mach_make_memory_entry_64`/4817 and
  `mach_vm_map`/4811. Export promotes/copies the initial source pages into a
  shared backing and remaps the source range; mappings in other workers share
  live pages with permissions/bounds/offset checks and cleanup on unmap/worker
  death. `mach_make_memory_entry_64`/4817 validates XNU `VM_PROT`/`MAP_MEM_*`
  flags instead of masking unknown bits: `MAP_MEM_VM_SHARE`/`NAMED_REUSE` share
  the live source, `MAP_MEM_VM_COPY` snapshots into an independent object
  without promoting the source, `MAP_MEM_NAMED_CREATE` creates a fresh zeroed
  object, `MAP_MEM_ONLY` and unsupported purgable/data-address combinations
  fail with the XNU errno, and `VM_PROT_IS_MASK` applies the requested
  permission mask. Shared-backed OOL memory messages pass the shared object
  rather than bytes. `IOSurfaceRoot` surfaces receive shared backing sized from
  geometry/`IOSurfaceAllocSize`, expose `GET_MEMORY_ENTRY` (selector 9, also
  aliased `CREATE_MACH_PORT`) as a memory-entry port, and share
  `SET_VALUE`/`GET_VALUE` through the broker; `crates/gpu` provides validated
  host views and software scanout/cursor/presentation over these sections.
  Limitations: Linux backend is not implemented (returns unsupported); fixed
  `mach_vm_map` with nonzero object offset requires `(guest_addr - (offset %
  64 KiB))` 64 KiB alignment; compressed/plane/lookup-by-name and post-create
  geometry changes on IOSurface return `kIOReturnUnsupported`; no real
  GPU/WindowServer pixel consumer or Metal/IOGPU command translation yet.
- **launchd:** `launchd --init` starts as guest PID 1/root, runs blocking boot
  tasks to completion (missing `fsck_apfs`/`mount_apfs` helpers resolve to
  `/usr/bin/true` while real root files take precedence), completes early boot
  and exits bootstrap/on-demand modes in the probe root, scans LaunchDaemons,
  launches `xpcproxy` and shell/daemon jobs through SETEXEC and the shared
  bootstrap/XPC control plane, forwards `launch_msg("CheckIn")` to launchd,
  and answers `launchctl version`/`list`/`print`/`kickstart`/`help` from
  separate top-level invocations sharing a `--data-dir`. Cross-process
  `csops_audittoken` returns remote DER entitlement blobs (read-only queries;
  writes return `ENOTSUP`). Child processes spawned by workers allocate guest
  PIDs through a broker-wide sequence (skipping published PIDs), preventing
  the cross-worker child PID reuse seen during daemon scans. Remaining gaps:
  full system boot is slow under heavy probe-root daemon scans, top-level
  invocations still use a default guest PID unless `--pid` is given,
  `xpcproxy` can log `could not exec: 0` even when its job runs, many probe-root
  services lack executables, and some LaunchDaemon spawn
  attributes/LaunchAgents/GUI activation are unverified.
  Some configurations still hit the guest breakpoint `objc_bp_assist_cfg_np: 1`
  (`JIT exception kind 8`).
- **Networking:** loopback `127.0.0.1`/`::1` TCP and UDP are implemented and
  shared across host workers through the VFS broker (top-level invocations
  sharing a Data root join the same broker). Synthetic ICMP/ICMPv6 ping and
  raw loopback sockets, interface ioctls, `NET_RT_IFLIST*` and
  `net.inet.{tcp,udp}.pcblist*` sysctls are present. There is no host/external
  network, DNS resolver/daemon, NECP, routing sockets, `PF_SYSTEM` control
  sockets or real interface hardware. The synthetic TCP stack is simplified
  (in-memory flow control/EOF/half-close; no sequence numbers, retransmission
  or TIME_WAIT); broker-attached sockets use synchronous broker RPC and
  `net.inet.{tcp,udp}.pcblist_n` returns an empty valid snapshot. Blocking
  socket servers (`accept`/blocking `recv`) rely on the scheduler wait engine.
- **TTY/PTY:** kernel TTY/termios/line discipline and multi-PTY (`/dev/ptmx`,
  `/dev/pts/N`, `/dev/ttysNNN`, master/slave queues, job-control signals,
  TIOCPKT basic packet mode, Windows console backend) work for interactive zsh
  and tests, but PTY state is per-worker (not a broker object), `/dev/pts`
  enumeration is static rather than dynamic, and packet-mode/termios coverage
  is not exhaustive.
- **Timers/events:** `mk_timer` expiry and some scheduler waits are poll-driven;
  the runtime poll loop caps sleep at 5 ms while external event sources need
  polling. Workqueue/kqueue behavior covers tested paths but not every
  libdispatch QoS/coalescing edge case.

## Filesystem

- **Base tree vs Data overlay:** the supplied OS tree is read-only (mutations
  return `EROFS`). A persistent writable Data-root overlay (selected with
  `--data-dir`/config) stores guest scratch/system paths under a host Data
  directory with metadata sidecars for mode/owner/flags/atime/mtime/ctime/birth
  time and xattrs (including `com.apple.FinderInfo`). Data-root firmlinks map
  `/Users`, `/Applications`, `/Library`, `/opt`, `/cores`, `/mnt` and
  `/usr/local` in addition to `/private/{var,etc,tmp}`; base-tree files in
  firmlink roots are readable and copy up into the Data root on write.
  `/Library` (including `/Library/GPUBundles`) and
  `/System/Library/Extensions` also resolve through the Data overlay with
  base-tree fallback, so user-supplied plug-in bundles can be placed under
  `<data>/Library/GPUBundles/<name>.bundle` or
  `<data>/System/Library/Extensions/<name>.bundle` without modifying the OS
  tree. Without
  a Data root the scratch overlay is ephemeral.
- Virtual files provide `/System/Library/CoreServices/SystemVersion.plist`,
  `SystemVersionCompat.plist`, `/System/Library/xpc/WorkloadProperties.plist`,
  FeatureFlags `Profiles`/`Global`/`Unified` plists (exposing the synthetic
  `DevelopmentPhase` schema), `/etc/sysctl.conf`, BSD `/etc/master.passwd`
  and read-only `/etc/{passwd,group,hosts,services,protocols}` fallbacks
  (base-tree files shadow them), placeholder `.keep` entries for
  `/private/tmp`, `/private/var/{tmp,empty,root}`, the root per-user temp
  directory `/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/{,T,C}`,
  and `/tmp` aliases, virtual `/usr/share/file/magic` + `magic.mgc` and
  `/usr/share/terminfo/*` entries (original source texts in
  `crates/vfs/assets/`, compiled by `file` 5.41 and ncurses `tic`
  6.6.20251230; see `crates/vfs/assets/THIRD_PARTY_NOTICES` and
  `build-assets.ps1`), plus `/dev/fd`, `/dev/stdin|out|err`,
  `/dev/console`, `/dev/tty` and PTY nodes. `statfs`/`getattrlist` report
  Data-overlay paths under `/private/{var,etc,tmp}` on the writable
  `/System/Volumes/Data` volume (`/dev/disk3s5`) rather than the read-only
  root.
- **Metadata/xattrs:** `getattrlist`/`getattrlistbulk` cover common
  `ATTR_CMN_*`/`ATTR_DIR_*`/`ATTR_FILE_*` fields; `setattrlist` mutations cover
  access mask, owner/group, flags, timestamps and FinderInfo; xattrs support
  get/set/list/remove from the overlay. Hard links copy metadata/xattrs to the
  new name instead of sharing live metadata; ACL/UUID/BKUPTIME/ADDEDTIME/
  script/data-protect attrs are validated/ignored on overlay;
  `fchmod_extended` returns `ENOSYS`; base-tree mutations stay `EROFS`;
  `realpath /tmp` resolves lexically rather than through a synthetic symlink;
  `AT_RESOLVE_BENEATH` is implemented only for relative `dirfd` paths.
- `copyfile`/`clonefile`/`fclonefileat` use copy semantics (not APFS COW) and
  copy data/mode/owner/flags/times/xattrs with overwrite/ignore-mode/nofollow
  handling. `sendfile` and file-backed `MAP_SHARED` mmap have limited support.
- **Disks/volumes/mounts:** `/dev` provides synthetic read-only block `disk*`
  nodes and raw character `rdisk*` aliases (`disk0`, `disk0s1`, `disk0s1s1`,
  `disk3`, `disk3s1`, `disk3s1s1`, `disk3s5`) with zero-filled reads, `EROFS`
  writes, and `DKIOC*` metadata ioctls. A shared synthetic volume table gives
  the APFS system root (`/dev/disk3s1s1`), writable Data volume
  (`/dev/disk3s5`) and devfs distinct UUIDs/roles/capabilities/capacity/fsids,
  matching the IOKit `Volume UUID`/role/size properties and `DiskInfo`.
  `statfs`/`getattrlist` report volume-aware attributes; `df`, `/sbin/mount`
  and `getfsstat` list root, `/System/Volumes/Data` (journaled, `nobrowse`) and
  `/dev` in order. `/System/Volumes` is a synthetic directory listing `Data`,
  and `/System/Volumes/Data` is a distinct mount point with mount-boundary
  `..`/relative-path semantics (`readlink` returns `EINVAL`). `mount`/`unmount`/
  `funmount` remain fixed-table operations with sane errno handling; there is
  no dynamic mount table or real APFS content (synthetic block media is
  zero-filled, so real `fsck_apfs` would see invalid media). When APFS
  filesystem bundle helpers (`fsck_apfs`/`mount_apfs` and related paths) are
  absent, their guest paths/inodes are preserved with a no-op fallback image;
  synthetic volumes are treated as clean/pre-mounted read-only in that case.
  Some probe roots ship a tiny `/sbin/mount` bootstrap stub that faults before
  `_start`; use a real extracted binary for mount testing.
- Extended `fcntl` commands, POSIX/OFD/flock locks, `statfs`/`fstatfs`/
  `getfsstat64`, rename flags and Darwin errno ordering are implemented or
  validated; many features remain limited stubs on the read-only tree.
- Guest paths resolve inside `<os-root>` + Data root + synthetic/shared mounts
  only; `..` traversal is clamped and host paths are never exposed.

## Services and synthetic subsystems

- **Notification center (`notifyd`):** synthetic cross-worker state machine
  for `com.apple.system.notification_center` handles register
  (plain/check/signal/file/Mach-port/dispatch), check, post, set/get state,
  suspend/resume, cancel and handshake/introspection aliases with per-client
  token namespaces and node cleanup. `notify_register_check` uses the
  non-shared-memory fallback (`shm_size = -1`); signal/file registrations are
  tracked but Mach-port/dispatch notifications are the delivered transport.
  Real `notifyutil -1`/`-M` dispatch-wait modes can still hit libdispatch/
  kevent_qos limitations; protocol/delivery is covered by kernel/broker tests.
- **IOKit:** shared broker hosts registry/MIG state across workers with
  platform profiles (`VirtualMac2,1` default; `MacBookAir10,1` alternate).
  Expanded synthetic IOPlatformExpertDevice/IODeviceTree/arm-io nodes
  (pmgr/sep/aop/smc/uart/etc), ApplePMGR, AppleSMC keys/sensors, AppleARMCPU,
  IOPMrootDomain, IOMedia entries mirroring `/dev/disk*`, battery/AC/backlight,
  IOPlatformControl/IOInterruptController and RootDomain user-client selectors
  are present. Async interest/matching notifications now deliver real
  `kOSNotificationMessageID` Mach messages across workers with provider port
  descriptors and cleanup; power/clamshell/AC/battery/thermal/CPU-load events
  are synthetic on-demand broker APIs plus a 30-second periodic root-domain
  tick. A synthetic IOGPU accelerator contract is present: a
  `MacSandboxGPU`/`IOGPUDeviceUserClient` service with `MetalPluginName`
  properties, config/name/event-machine/device-info/new-queue/new-resource
  selectors, shared resource and read-only stamp mappings, event expectations,
  stamp signaling and a bounded synthetic submission/completion ledger. No
  real Metal driver plug-in is loaded (that needs an arm64e Objective-C bundle
  build/signing/trust path and the full Metal SPI device implementation), and
  no GPU command execution occurs. Also no real hardware drivers/framebuffers,
  HID/IOMobileFramebuffer methods, real power source, or host GPU/Metal
  sidecar; power-change allow/cancel requests do not gate a real sleep
  transition; async IOConnect notification ports do not yet receive separate
  async completion messages; registry is static unless `notify_new_service` is
  called.
- **Code signing / AMFI / policy:** Mach-O embedded signatures are parsed
  (CodeDirectory/alternates, hash type, identifier, team id, flags/platform,
  XML entitlements, raw blobs; DER entitlements parsed/stored but not
  advertised). Plugin-bundle Mach-Os found under the Data overlay's
  `/Library/GPUBundles` and `/System/Library/Extensions` are scanned by the
  runtime and registered in a scoped synthetic trust set (AMFI privilege
  check + `CSR_ALLOW_UNRESTRICTED_FS` reported only while such a plugin is
  present; the base OS root is not scanned). Unmodified guest dyld can already
  load unsigned/ad-hoc signed arm64/arm64e `MH_BUNDLE`/`MH_DYLIB` fixtures
  from Data plugin paths with chained fixups, exports and `libSystem` imports;
  a real Objective-C `NSPrincipalClass` Metal plug-in still requires an
  external macOS/Xcode build/signing pipeline and remains unverified. `csops`/`csops_audittoken` expose status, cdhash types,
  identity/team id, XML entitlements merged with synthetic keys
  (`MACSANDBOX_ENTITLEMENTS`) and raw signature blob; `task_for_pid` honors
  `get-task-allow` plus debug toggles; `csrctl` uses a configurable synthetic
  active CSR configuration; `__mac_syscall` AMFI/Sandbox/Quarantine handling is
  permissive. `CS_OPS_DER_ENTITLEMENTS_BLOB` intentionally reports no blob
  (zero header) to avoid a macOS 27 startup XPC/dyld-introspection loop when no
  launchd server exists. No real AMFI enforcement, trust cache, signing keys
  or DER advertisement; unsigned images use deterministic synthetic platform
  metadata; fork workers without an exec keep synthetic defaults until their
  exec reloads metadata.
- **Audit/credentials:** `getauid`/`setauid`, `audit`/`auditon`/`getaudit`/
  `setaudit` (legacy 24-byte records accepted permissively), and
  `getaudit_addr`/`setaudit_addr` (`AU_ASSIGN_ASID` writeback, non-root mask
  hiding) are implemented. Persona/coalition/memorystatus tables and
  `csrctl`/AMFI policy are simplified synthetic state.
- **Sysctls/identity:** most sysctls used by libSystem/Foundation/launchd are
  implemented (timebase fields, boot strings, `kern.initproc_spawned`,
  `kern.roots_installed`, `kern.safeboot`, `kern.dyld_flags` for PID1,
  `kern.minimalboot`, `hw.mempath`, userspace reboot state, `kern.proc.*`).
  Some names are absent (for example `hw.jetsam_properties_product_type`),
  unimplemented features report 0, and write permission/state semantics are
  simplified. Default guest environment variables and synthetic
  uid/gid/passwd/group entries are provided.
- **Synthetic logging (`syslog`/`os_log`):** `com.apple.system.logger` /
  `com.apple.logd` resolve to a broker-shared synthetic logger. `syslog(3)`
  text firehose rings (256 KiB slots allocated via `mach_make_memory_entry_64`
  and registered with Mach message id 11600) are scanned on exit and
  periodically; `/var/run/syslog`/`/var/run/log`/`/dev/log` datagrams and
  `__os_log_simple_send` packets are decoded into a broker-shared ring with
  optional host sinks (`MACSANDBOX_LOG_FILE` append and
  `MACSANDBOX_LOG_STDERR=1`; read by the root broker process at startup). Log
  history is in-memory per broker lifetime unless a file sink is enabled.
  Limitations: oversized/multi-slot or non-text os_log payloads, structured
  subsystem/category metadata, binary data, real ASL query/database APIs, and
  `/usr/bin/log show/stream` against logd are not implemented; firehose slots
  can wrap between the 128-syscall/exit scans; synthetic firehose registration
  does not consume descriptor rights; legacy bootstrap XPC-pipe service
  discovery (`0x40000324` path) fails fast so clients fall back rather than
  block.
- **Synthetic cfprefsd:** opt-in `--cfprefsd` omits
  `CFPREFERENCES_AVOID_DAEMON`/`__CFPREFERENCES_AVOID_DAEMON` and handles
  `com.apple.cfprefsd.{agent,daemon,xpc.agent,xpc.daemon,system,user}`
  lookups, XPC connection check-in (`0x77303074`/`0x77494e74`),
  reads/writes/deletes/synchronize, global/ByHost/any-user domains, and
  common property-list types. Preferences persist as XML plists under the
  Data root (`<home>/Library/Preferences`, `ByHost` keyed by synthetic
  `IOPlatformUUID`, `/Library/Preferences` for any-user; volatile in-memory
  fallback without a Data root). Direct `/usr/bin/defaults write/read` with a
  fresh `--data-dir` also persists via Foundation's direct-file fallback
  (root `--uid 0 --gid 0`); non-root direct writes can select an unavailable
  app-container path under `/var/empty/Library/Containers/...`. Limitations:
  replies use XML `CFPreferencesPropertyList` data rather than cfprefsd's
  shared-memory (`CFPreferencesShmemName`/`Index`/`State`) or
  `PlistFD`/`PlistDiff` protocols, and missing domains return an empty plist
  rather than macOS's exact domain-not-found wording.
- **Bootstrap/XPC service stack:** the clean-room `CPX@` XPC codec
  (`kernel/src/xpc_wire.rs`) and synthetic bootstrap handlers
  (`kernel/src/xpc_service.rs`) answer modern libxpc `launch_msg("CheckIn")`
  (`0x40000064`) with a minimal response dictionary (forwarded to real launchd
  when it publishes the root bootstrap port),
  `bootstrap_check_in3` (`0x400000ce`) with a caller-namespace receive-right
  reply plus instance UUID, and `bootstrap_look_up3` (`0x400000cf`/`0xd1`)
  with broker-range lookup and a `MOVE_SEND` port reply; launchd's root
  bootstrap port is published to the broker and launchd-served control-plane
  routines answer `launchctl`. Check-in/registration cleans up on port/node
  death and malformed envelopes fail without blocking. CheckIn replies
  intentionally omit full launchd job-export dictionaries, so daemons needing
  job configuration receive defaults; dynamic
  `bootstrap_register2`/`create_service` (`0xcb`/`0xcc`) and remaining launchd
  control-plane routines are not handled.
- **Synthetic OpenDirectory/libinfo and SecurityServer:** the broker serves
  `opendirectoryd.libinfo` (and legacy DirectoryService/membership aliases)
  lookups and RPCs for `getpw*`/`getgr*`/`getgrouplist`/membership and basic
  host lookup from a seeded user/group/host database matching the virtual
  `/etc` files; `opendirectoryd.api` is registered with synthetic host/status
  handlers. `com.apple.SecurityServer` and related securityd names route to a
  minimal safe synthetic service that handles bootstrap registration/check-in,
  returns safe XPC status dictionaries and generic MIG failure statuses.
  Limitations: `com.apple.system.opendirectoryd.api` query/node semantics are
  not implemented (`dscl . -list /Users` can stall or return no records), host
  RPCs do not replace DNS/mDNS, and SecurityServer does not implement keychain
  storage, authorization policy/rights, ACLs, authd sessions or real securityd
  XPC/MIG contracts; `/usr/bin/security` currently hits a guest memory fault
  during initialization before reaching SecurityServer.
  Standalone probing with `--standalone-bootstrap --uid 0 --gid 0` shows
  `syslogd`, `notifyd`, `distnoted`, `securityd`, `opendirectoryd`,
  `diskarbitrationd`, `configd` and `logd` can start and stay resident
  (`mDNSResponder` stays alive at uid/gid 65 and intentionally exits 255 as
  root), with `syslogd`/`notifyd` passing bootstrap CheckIn,
  `opendirectoryd`/`securityd` serving libinfo requests, and configd using its
  synthetic SCDynamicStore/session service. Known daemon gaps include
  intermittent `notifyd` faults and libdispatch/FeatureFlags issues in some
  early daemons; missing
  VFS files still commonly probed include `/etc/localtime`,
  `/var/db/timezone/zoneinfo/{UTC,posixrules}`, `/etc/asl.conf`,
  `/etc/asl/.noquota`, `/var/db/os_variant_override`, logging subsystem
  plists and `/var/run/syslog` unless a syslogd process is running.
  `runningboardd`/`configd` expect root credentials (`iopolicysys` low-space
  policy otherwise fails); `xpcproxy` requires launchd-provided serialized
  argv/env and a bootstrap port leading to PID 1. FeatureFlags virtual plists
  and the Data-volume/statfs compatibility needed by `defaults`/`csrutil` are
  now in place, but some Foundation/plist edge cases remain.
- **Real-tool gaps:** `/usr/bin/plutil -lint`/`-p`/`-convert`, `csrutil status`,
  `defaults write/read` (root with `--data-dir`), `id`/`groups`/`whoami`,
  `dscacheutil -q user/group`, `file`/`file --version`, `clear`/`tput`/`infocmp`
  with the virtual terminfo database, `nohup` (via synthetic XPC routine
  `0x338` vprocmgr detach), direct `#!` scripts and `w` load averages work on
  the current tree; `pipe2` supports CLOEXEC/CLOFORK/NONBLOCK and `curl` now
  reaches the connect path instead of failing resolver-thread startup. Remaining
  gaps include `/usr/bin/security` faulting during guest initialization, `dscl`
  stalling in OpenDirectory/com.apple.system.opendirectoryd.api initialization,
  `otool`/`nm`/`strings` requiring Xcode developer tools, `shasum` missing the
  absent libperl runtime, DNS/BIND and external hostname resolution, and
  occasional libdispatch/libxpc BRK faults (stale bootstrap-port handling was
  hardened; capture a trace if it recurs); `pgrep`/tools using Mach semaphores/
  XPC can still fail or hang and `sysctl`/`lsof` may be absent from a minimal
  probe root.

## TTY, job control and tools

- Interactive `zsh -f -i` works with ZLE on Windows when both stdin and stdout
  are attached consoles; redirected/piped invocations use the synthetic
  non-tty console (`isatty` false). `/dev/console`, `/dev/tty`, `/dev/ptmx`,
  `/dev/pts/N` and `/dev/ttysNNN` are synthetic and per-worker.
- External commands in zsh now fork/exec correctly (including pipelines and
  `$(...)`), with blocking pipe reads, sealed-cache TPRO preservation and JIT
  halt clearing on exec. Under heavy host load or many concurrent workers,
  cache-view commit/startup overhead still makes external commands slow.
- Background jobs/pipelines with complex libSystem `fork` paths are covered by
  fork fixtures and basic zsh/job-control tests; full interactive shell job
  control (`fg`/`bg`, stop/continue TTY pgrp handoff across workers) is still
  limited by per-worker PTY state and non-blocking `wait4`/shell polling.
- `launchctl help`, `version`, `list` and basic `print` work against a running
  `launchd --init` sharing a `--data-dir`; service-specific `print`/`kickstart`
  paths can still fail with broken pipe, and full daemon activation depends on
  remaining launchd/early-service contracts. `notifyutil` state/post works;
  dispatch-wait modes partially work. `nohup` works via the synthetic vproc
  detach routine; `clear`/`tput` work with the virtual terminfo entries.

## Sandbox rules and launcher

- Launcher has Sandbox rules settings and wizard step; `crates/policy`
  validates shared folders (rejects drive roots, system dirs, home dir,
  credential dirs, overlap, invalid names) and the VFS mounts them read-only at
  `/Volumes/Shared/<name>`. Writable shared folders, clipboard, audio, USB,
  camera, notifications, network bridge and GPU sharing are settings flags
  only — no host bridges are implemented; the policy gate currently covers
  network syscall denial and read-only shared folders.
- Shared folders are always mounted read-only in this milestone.
- Config lives at `%APPDATA%\macsandbox\config.toml`; unknown/newer fields in
  the `[sandbox]` section use defaults.

## Real-binary status

Verified on the current merged tree (macOS 27.3 arm64 userland + dyld cache):

- `/bin/ls -l /` — exit 0, full root listing.
- `/bin/date` — exit 0.
- `zsh -f -c 'echo hi'` — exit 0, prints `hi`.
- Interactive `zsh -f -i` — ZLE loads and prompt/line editing work once
  `/usr/lib/zsh/5.9/zsh/*.so` is present.
- `zsh -f -c '/bin/echo child-ok; echo after'` — real fork+exec prints both
  lines; `bash -c 'exec /usr/bin/uname -a'` restarts image correctly.
- `/usr/bin/uname -a`, `/usr/bin/sw_vers`, `/usr/bin/id`, `/usr/bin/groups`,
  `/usr/bin/whoami`, `/usr/bin/env`, `/bin/pwd`, `/bin/ps -ax` — exit 0 with
  synthetic identity/environment and process listing.
- `/bin/wc`, `/bin/head`, `/bin/tail`, `/bin/sort`, `/usr/bin/grep`,
  `/usr/bin/sed`, `/usr/bin/awk` — validated individually with quoted args.
- `/bin/df -h` — synthetic APFS root/devfs table; real `/sbin/mount` prints
  the mounting table; `/sbin/fsck -n` locates `/dev/disk3s1s1` and
  `/dev/rdisk3s1s1` but needs APFS filesystem helper resources to proceed.
- `/bin/launchctl help` — exit 0.
- `/usr/bin/defaults --cfprefsd` - write/read/delete, whole-domain,
  `-globalDomain`, `-currentHost` ByHost, and int/float/bool/data/array/dict/date
  values work against the synthetic preference store. Direct `defaults write`/
  `read` (root, fresh `--data-dir`) also persists a plist through Foundation's
  direct-file path.
- `plutil -lint /System/Library/CoreServices/SystemVersion.plist` - OK;
  `plutil -p`/`-convert json` produce expected output.
- `dscacheutil -q user` / `-q group`, `id`, `groups`, `whoami` - exit 0 with
  synthetic OpenDirectory/libinfo records (`root`/`daemon`/`nobody`/`user` and
  seeded groups).
- `file /etc/hosts /usr/bin/curl` - `ASCII text`/`Mach-O universal binary`;
  `clear`/`tput cols`/`infocmp` with virtual terminfo - exit 0; `nohup
  /bin/echo hi` - prints `hi`, exit 0; `w` reports `0.00` load averages;
  `curl -sS -m 5 http://1.2.3.4/` reaches the connect path (no resolver-thread
  pipe2 failure).
- `notifyutil -v -s com.example.test 42 -g ... -p ...` — exit 0, prints state.
- `/usr/bin/logger hello` with `MACSANDBOX_LOG_FILE` set — record captured in
  the broker log ring/file (`[os_log] ... hello`); `/usr/bin/log help` exits
  with usage instead of hanging (`log show/stream` not implemented).
- Standalone daemon harness (`--standalone-bootstrap --uid 0 --gid 0`):
  `syslogd`, `notifyd`, `diskarbitrationd`, `configd`, `logd`, `distnoted`,
  `securityd`, `opendirectoryd`, `runningboardd`, `mDNSResponder`, `powerd`,
  `launchservicesd`, `aslmanager` and `lsd` start in short probes;
  `syslogd`/`notifyd` pass synthetic bootstrap CheckIn, `logd`/`notifyd`/
  `diskarbitrationd`/`configd` stay alive, `mDNSResponder` stays alive at
  uid/gid 65 (exits 255 as root by design), and `opendirectoryd`/`securityd`
  stay resident with libinfo requests served. Intermittent `notifyd` faults
  and configd/libdispatch/FeatureFlags issues remain, and `xpcproxy` exits 66
  when run directly because it must be launched by launchd with job argv/env
  and a bootstrap port leading to PID 1.
- `codesign -dv --verbose=4 /bin/ls` — loads real embedded signature/XML
  entitlements, passes csrctl/csops/Sandbox/AMFI probes, then blocks waiting
  for a Mach/XPC reply.
- `csrutil status` - exit 0, prints `System Integrity Protection status:
  enabled.` after loading the real signature and completing security probes.
- WindowServer (`--standalone-bootstrap -daemon`, minimal probe root) - reaches
  its dispatcher event loop with no unimplemented syscall/MIG reports and no
  guest exception after labeled synthetic stubs: `com.apple.bsd.dirhelper`/
  `0xb872` reply; effective-root `set*gid` checks; `mach_port_get_attributes`
  trap and kobject MIG `3218` set-attributes (qlimit 256); OSData
  `device_type`/`compatible` plus a `display-subsystem` child on
  `IODeviceTree:/arm-io`; real XNU `MAP_MEM_*`/`VM_PROT_IS_MASK` flag handling
  in `mach_make_memory_entry_64` (4817, shared backing); and `psynch_cvwait`
  packed-generation/prepost handling. `crates/gpu` adds a host-side software
  display/IOSurface presentation and display-pipe slice over the shared
  backing; the broker-hosted display sidecar (`runtime/src/display_sidecar.rs`)
  consumes IOSurface metadata/live shared pixels, maintains display/pipe state,
  bounds/captures frames and can write opt-in `--display-capture` PPM/PNG output.
  Remaining WindowServer contracts: launchd/MachServices handoff for
  its plist services, `com.apple.timesync.expositor`/`hidpreferenceshelper`/
  `iohideventsystem`, real display/timing/IOMobileFramebuffer user-client
  methods, and IOSurface/GPU/Metal/compositor requests (not reached); the
  synthetic IOMobileFramebuffer/display-pipe methods are not yet wired to the
  display sidecar. The synthetic helper group (`com.apple.timesync.expositor`,
  `com.apple.hidpreferenceshelper`, `com.apple.iohideventsystem`, BackBoard HID)
  now resolves to broker-listed synthetic endpoints that accept XPC peer
  check-ins and return safe default dictionaries; real display-timing and HID
  semantics remain stubs. The synthetic IOGPU accelerator user client is in
  place. `kobject_mig#3228` (`mach_port_get_context`) now returns receive-port
  contexts with XNU guard/strict-guard semantics, synthetic logd serves the
  firehose `push_and_wait`/`should_send_strings`/`get_logging_prefs` MIG reply
  shapes, and `psynch_mutexdrop` accepts firstfit unlock drops without an
  owner-mismatch EPERM. In a 35 s standalone probe WindowServer stays alive
  without the prior libdispatch BUG / pthread wake abort, though libxpc debug
  assertions and the lack of a Metal device remain; Snapintosh reports that
  WindowServer waits 30 s for a Metal device and aborts without one, so full
  bring-up still needs those services plus a Metal device/plug-in path.
- `launchd --init` (probe root, fresh data dir) - starts as PID 1, runs early
  boot tasks to `Early boot complete`, exits bootstrap/on-demand modes, launches
  a LaunchDaemon via `xpcproxy` (marker written) and answers separate
  `launchctl print system/<job>` and `launchctl kickstart -k system/<job>`
  over the shared bootstrap/XPC control plane; `launchctl version`/`list`/`help`
  also work. Full system boot remains slow, and several optional probe-root
  helpers/services are unavailable (see Runtime section above).

Longer-term gaps:

- Top-level guest PID reservation, `xpcproxy`/remaining extended spawn
  attributes, full job-export CheckIn dictionaries, MachServices check-in/
  lookup/handoff for GUI services, KeepAlive/on-demand lifecycle, boot-speed
  cleanup for large probe-root job scans, and remaining `launchctl load`
  service operations.
- System service stack: deeper OpenDirectory/local directory queries,
  SecurityServer/keychain/authorization policies, task-events/distributed
  notification details, DNS/mDNS and disk arbitration/IOKit media semantics as
  needed by early daemons.
- Real daemon binaries are not included in the repository; a minimal probe root
  may omit many `/sbin`/`/usr/libexec` helpers and plist-referenced resources.
- GUI/desktop stack (WindowServer clients/compositor, CoreGraphics/CoreAnimation,
  IOMobileFramebuffer/display-pipe user clients, timesync/HID/backboard,
  Metal/IOGPU) and host integration bridges (clipboard, audio, USB, camera,
  shared folders write) remain future work beyond the current host software
  display slice.

## Build and Dynarmic

- Dynarmic (Eden fork, 0BSD) is vendored in `third_party/dynarmic` along with
  its bundled permissive dependencies. A mismatch between the built libraries
  and the shim shows up as link errors; see `README.md` for the expected
  `target/work/dynarmic-eden-build` layout and environment overrides.
- Building Dynarmic with `DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=ON` faults while
  constructing the JIT on Windows; keep it `OFF`.
- MSVC toolsets without their x64 libraries fail to link (`LIBCMT.lib` etc.);
  use a complete toolset (14.44 tested).
- Rust 1.100 is what CI runs; `Cargo.lock` is checked with `--locked`.
- The JIT code cache is 128 MiB per instance; running many tests in parallel
  can be memory-hungry. Each guest worker also creates a large shared-cache COW
  commit view; heavy parallel guest tests can exhaust host commit even with
  physical pages shared.
- Some instructions are handled by our runtime fallback because Dynarmic's
  decoder does not cover them (LSE atomics, PAC/BTI/LDRAA, LDAPR/LDAPUR/STLUR,
  SETF8/16, SB, DC CVADP, CNTVCT_EL0). Unsupported instructions stop the guest
  with an "unsupported guest instruction" error.
- LSE atomics support FEAT_LSE2 unaligned 1/2/4/8-byte accesses within one
  16-byte block; accesses crossing a 16-byte block boundary and unaligned
  `CASP`/exclusive accesses fault.

## Reporting issues

Include the guest binary and arguments, the last ~30 lines with `--trace`
enabled, host OS/CPU details, and how you obtained the macOS userland. Do
**not** attach Apple binaries, IPSW images, or dyld cache contents.
