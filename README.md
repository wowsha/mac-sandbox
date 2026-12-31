# macsandbox

Run real **arm64 macOS userland** on an x86-64 host — without a VM.

macsandbox executes unmodified Apple Mach-O binaries and the dyld shared cache
on a user-mode AArch64 JIT (the Eden fork of Dynarmic), while our own Rust
kernel layer answers Mach traps, BSD syscalls, and the virtual filesystem.
There is no XNU, no hypervisor and no Apple code in this repository: macOS
binaries, shared caches, and disk images are supplied by you (the launcher can
download the IPSW from Apple with your consent).

> **Status: early work in progress.** Real dyld boots from the shared cache;
> command-line tools, an interactive zsh (TTY/ZLE), real guest threads,
> fork/vfork/execve/posix_spawn, cross-process IPC brokers, a shared loopback
> network stack, synthetic IOKit/notifyd/codesign services, launchd PID 1
> bring-up and LaunchDaemon control plane are implemented. Release launchd
> boot previously reached `Early boot complete` in roughly 3.5–4 minutes in
> the probe root (boot performance still needs work); a short launchd check
> after the workloop fixes passed `dirs_cleaner` into `init-exclavekit`
> without an exception, with the trial-factors gap still remaining.
> WindowServer passes the synthetic helper checks/RBS handshake, passes the
> 30 s Metal wait with the clean-room `MacSandboxMetal` plugin, and now
> completes IOMFB display swap transactions end-to-end: probe102's
> `ws-probe102-capture` contains `latest.ppm`, `frame-000001.ppm` and
> `frame-000002.ppm` (2,764,816 bytes each, P6 1280x720), with sidecar log
> `swap_end id=1 surfaces=[4,0,0,0]` and `refresh seq=1` files. Frames are
> currently black because the synthetic Metal/IOGPU accepts command encoding
> but performs no GPU rasterization. Under launchd, real `runningboardd`
> stays alive in its run loop with a scratch MachServices plist, while
> WindowServer still hits BackBoard/SpatialConnect MachServices activation
> `EPERM` and a libxpc assertion. Full system boot, real rendered GPU pixels
> and a usable desktop remain in progress. See [Known issues](#known-issues)
> and [KNOWN_ISSUES.md](KNOWN_ISSUES.md).
>
> **Security model:** guest memory is enforced by a sandbox-owned 4 KiB page
> table with read/write/execute permissions. JIT loads, stores, exclusive
> accesses and instruction fetches, kernel copyin/copyout, shared-cache
> mappings and LSE/PAC fallback accesses all validate against it and fault
> outside guest-owned pages; guest `mmap`/`mprotect`/`munmap`/Mach VM
> operations never modify host memory outside guest allocations. Unaligned
> FEAT_LSE2 atomics within a 16-byte block are supported (cross-block and
> unaligned CASP/exclusive accesses fault). Escape/protection regression tests
> cover host read/write/execute attempts. This is still a young research
> prototype — review the code before trusting it with hostile binaries.

## What works today

- **Loader / dyld cache:** arm64 Mach-O and fat/arm64e slices, segments,
  chained fixups, export trie, symbol table; pre-mapped unslid dyld shared
  cache, commpage, synthetic `KernelArgs`/`apple[]` startup frame,
  `executable_file=` identity; embedded code-signature blobs are parsed for
  cdhash, identifier/team-id, CodeDirectory flags/platform and XML
  entitlements.
- **Guest execution:** real multi-threaded guest runtime with per-thread
  executors and shared exclusive monitors; fork/vfork snapshots; in-place
  `execve` image replacement; pthread/workqueue/workloop workers
  (`_pthread_wqthread` ABI); scheduler-parked blocking waits for semaphores,
  `__semwait_signal[_nocancel]`, `sigsuspend`/`sigwait`, Mach messages and
  semaphores, kqueue/kevent timers, poll/select, TTY reads, pipe/broker-fd
  reads and workqueue returns.
- **Processes and IPC:** supervisor-hosted host worker processes with
  fork/vfork/execve/posix_spawn/wait, cross-worker VFS/process broker
  (AF_UNIX sockets and path namespace, pipes, socketpairs, POSIX shm,
  `SCM_RIGHTS` for broker-backed fds, inherited descriptors, process records,
  signals and job control), and a cross-worker Mach IPC broker (global port
  gids, rights/dispositions/port sets/dead names, bootstrap registry,
  receive trailers with sender audit tokens, OOL memory and OOL port arrays,
  reply ports, voucher/reply materialization, synthetic bootstrap MIG and
  libxpc direct-bootstrap path). Broker-registered Windows shared-memory
  sections back Mach memory entries (`mach_make_memory_entry_64`/MIG 4817,
  `mach_vm_map`/MIG 4811) so mappings in different host workers share live
  pages without copy/writeback; shared-backed OOL memory messages transfer
  the object instead of copying and bypass the eager 16 MiB cap. IOSurface
  objects receive shared backing and a memory-entry selector for direct
  cross-worker surface mapping. launchd's bootstrap/XPC control plane works
  across top-level workers: PID 1 publishes its root bootstrap port, launchd
  answers `launchctl` list/version/print/help over XPC, scans LaunchDaemons
  and spawns `xpcproxy`/daemons through the SETEXEC spawn path, with dynamic
  port names and workloop event delivery/return-changelist handling.
- **TTY/PTY:** kernel TTY with termios/line discipline, `/dev/console`,
  `/dev/tty`, `/dev/ptmx` and `/dev/pts/N`/`/dev/ttysNNN`, master/slave PTY
  pairs, job-control signal generation, and a Windows console backend (attached
  only when both stdin and stdout are real consoles; redirected runs keep a
  synthetic non-tty console).
- **Networking:** loopback-only IPv4/IPv6 TCP and UDP stack shared across
  host workers through the VFS broker, plus synthetic ICMP/ICMPv6 ping
  sockets (`SOCK_DGRAM`/`SOCK_RAW`), raw loopback sockets, `ifconfig`-style
  interface ioctls, `NET_RT_IFLIST*` and `net.inet.{tcp,udp}.pcblist*`
  sysctls, and read-only `/etc/{hosts,services,protocols}` fallbacks. No
  external/host network interfaces are exposed. The sandbox `network` policy
  gate still applies.
- **Kernel layer:** Mach ports/rights/messages/vouchers/trailers/audit
  tokens/OOL descriptors, BSD file/process/credential syscalls,
  `getattrlist`/`getattrlistbulk`, `fsgetpath`, `proc_info`, sysctl/identity,
  code-signing/AMFI/audit compatibility (`csops`, `csrctl`, `task_for_pid`,
  `getauid`/`setauid`, audit records, entitlement parsing),
  threads/workqueue + ulock/psynch/semaphores/kqueue/kevent/timer and signal
  state machines, IOKit registry/MIG services, and sandbox policy primitives.
  psynch blocking waits use the actual current kernel thread (the mutexwait
  `tid` argument is only an owner hint), wait for real prepost/mutexdrop wakes
  in blocking mode, and perform internal mutexdrop semantics in
  `psynch_cvwait` with cv signal/broadcast wait scans. Workloop `SYNC_WAIT`
  lost-wake handling, libdispatch cleanup regression handling and ulock waits
  are fixed (covered by `tests_foundationfix.rs`). Vector-mode `mach_msg2`
  preserves packed headers, up to two vector entries and aux-vector messages
  (fixing firehose/libdispatch header failures); `madvise(MADV_ZERO)` zeros
  page-aligned ranges (or returns `ENOTSUP` for the guest's `bzero` fallback);
  local bootstrap combined send+receive and kobject MIG `3419`
  (`semaphore_destroy`) are implemented. An opt-in diagnostic state
  dump (`MACSANDBOX_DUMP_STATE_AT_MS`/`MACSANDBOX_DUMP_STATE_PID`) snapshots
  threads, processes, waits, ulocks, psynch, workqueue, kqueues, ports and
  synthetic XPC/IOKit state; `MACSANDBOX_DUMP_STACKS` appends frame-pointer
  stack words to diagnostic thread lines.
- **VFS:** read-only OS tree plus persistent writable Data-root overlay with
  metadata sidecars (mode/owner/flags/times/xattrs including
  `com.apple.FinderInfo`), `setattrlist` mutations, `utimensat`/`futimens`,
  `copyfile`/`clonefile` copy semantics, `fchflagsat`, permission/access
  checks, relative `AT_RESOLVE_BENEATH`, synthetic `/dev` including
  console/tty/ptmx/pts, `/dev/fd`, `/dev/stdin|out|err` and read-only block
  `disk*`/raw `rdisk*` nodes with `DKIOC*` metadata ioctls, synthetic APFS
  root + `/System/Volumes/Data` + devfs `statfs` (Data-overlay paths report
  the writable Data volume in `statfs`/`getattrlist`), and fixed-table
  `mount`/`unmount` syscalls. Virtual assets include BSD `/etc/master.passwd`
  (10-field), `/etc/{passwd,group,hosts,services,protocols}`, FeatureFlags
  `Profiles`/`Global`/`Unified` plists and the root per-user temp directory
  skeleton under `/private/var/folders/zz/...`. Standard synthetic Data-root
  directories become writable when a Data overlay is attached (including
  `/private/var/tmp/windowserver`). Optional read-only
  `/Volumes/Shared/<name>` shared folders are validated by policy.
- **Synthetic services:** cross-worker shared IOKit broker with platform
  profiles (`VirtualMac2,1` default; `MacBookAir10,1` alternate), expanded
  IOPlatformExpertDevice/IODeviceTree/PMGR/AppleSMC/IOPMrootDomain/AppleARMCPU/
  IOMedia surface, IOConnect/RootDomain user-client methods and asynchronous
  interest/matching notifications with on-demand power/clamshell/AC/battery/
  thermal events; synthetic notification center (`notifyd`) for
  `com.apple.system.notification_center`; broker-shared synthetic logging
  capturing `syslog(3)`/`os_log`/`NSLog`-shim traffic (firehose ring slots,
  `/var/run/syslog` datagrams and `__os_log_simple` packets) via
  `com.apple.system.logger`/`com.apple.logd` (optional host sink via
  `MACSANDBOX_LOG_FILE` or `MACSANDBOX_LOG_STDERR=1`); clean-room `CPX@` XPC
  wire codec and synthetic bootstrap XPC handlers for libxpc
  `launch_msg("CheckIn")` (`0x40000064`), `bootstrap_check_in3` (`0x400000ce`),
  `bootstrap_look_up3` (`0x400000cf`/`0xd1`), bootstrap create-service/
  register2 (`0xcb`/`0xcc`) and `0x325` listener check-in forwarding to a
  published launchd root, backed by the shared Mach broker service registry
  with receive-right pinning across guest release and schema-valid error
  replies for unhandled standalone routines; broker-hosted synthetic `cfprefsd`
  (`com.apple.cfprefsd.{agent,daemon,xpc.*,system,user}`, opt-in `--cfprefsd`)
  for CFPreferences read/write/delete/synchronize with plist storage under the
  Data root; synthetic launchd bootstrap registry, root bootstrap publication
  and direct MIG 439 path. Synthetic OpenDirectory/libinfo serves
  `getpw*`/`getgr*`/`getgrouplist`/membership and basic host lookups from the
  same seeded database as the virtual `/etc` files (including
  `opendirectoryd.libinfo`, legacy DirectoryService aliases and
  `opendirectoryd.api` registration); synthetic SecurityServer answers
  bootstrap registration/check-in, safe status XPC dictionaries and generic
  MIG failure statuses for `com.apple.SecurityServer`/securityd aliases without
  claiming real keychain or authorization support.
- **Display / WindowServer services:** a shared MIT `gpu-core` display model
  (fixed 1280x720 BGRA scanout, cursor, presentation, display-pipe
  transactions, plus RGhA 64-bit half-float IOSurface geometry and conversion
  to BGRA8 composition) is re-exported by `crates/gpu`; the synthetic
  `IOMobileFramebuffer` user client mirrors mode/panel-power/scanout/cursor/
  transaction/refresh events through the broker into the host
  `DisplaySidecar` (`--display-capture` PPM/PNG). Synthetic
  `AppleDisplayManager` (single 1280x720 display; capabilities, allocation,
  mapping, display-wall, reconfig/rearrange selectors) and an expanded
  `IOGPUDeviceUserClient` contract (device shmem, notification queues,
  fences/events, queue binding/submission bookkeeping, resource ABI layout
  including real requested size at offset `0x48`, and IOSurface/backing
  selectors) are present. A clean-room generated arm64e
  `MacSandboxMetal.bundle` fixture (`mkfixture --metal-bundle`; initializer
  creates an Objective-C `MacSandboxMTLDevice` subclass of `IOGPUMetalDevice`
  via public libobjc APIs, ad-hoc signed, trusted only from Data-overlay
  plugin paths, plus clean-room Metal command-buffer/encoder classes with
  synchronous completion) lets standalone WindowServer pass the 30 s Metal
  wait; without it probes 63/64 confirm the SkyLight Metal timeout abort.
  Probe79 stayed alive through 180 s state dumps and reached Metal
  command-queue setup after `MADV_ZERO` (probe67's `0x4e414141` crash was a
  stale xzone heap chunk from no-op `madvise(MADV_ZERO)`). Opened
  prerequisites include scalar FP16 `FCMP`/`FCMPE` JIT translation and a
  synthetic QuartzCore `default.metallib` placeholder. **Probe102 verifies
  display swap + PPM capture end-to-end:** `ws-probe102-capture` has
  `latest.ppm`, `frame-000001.ppm` and `frame-000002.ppm` (2,764,816 bytes
  each, P6 1280x720); sidecar log shows `swap_end id=1 surfaces=[4,0,0,0]`,
  display submit `token=1 surface=Some(4) -> Ok`, `refresh seq=1` files, then
  swap `id=2` cycling. Captured frames are black because the synthetic
  Metal/IOGPU accepts command encoding/commit but performs no GPU
  rasterization; rendering real compositor pixels remains open. Standalone
  WindowServer reaches the synthetic helper services
  (`com.apple.timesync.expositor`, `hidpreferenceshelper`, `analyticsd`,
  `systemstatus`), completes the RBS check-in/handshake (reply confirmed
  consumed in probe58), and RBS returns empty-dict void replies/async
  no-replies; BSService domain table/BKSHIDServices/remote-view-events and
  BSXPC peer classification are present; helper services remain schema-shaped
  synthetic stubs. Under launchd, real `runningboardd` with a scratch
  MachServices plist declaring `com.apple.runningboard` and
  `com.apple.runningboard.resource_notify` has `0x325` listener forwarding
  succeed, no `0x44e` assertions, and stays alive in its run loop at
  300/345 s dumps (real RBS traffic is still synthetic because the live
  listener is not preferred/routed yet). WindowServer under launchd hits
  launchd activation `EPERM` for `com.apple.backboard.hid-services.xpc`
  (BackBoard/SpatialConnect MachServices completeness), then libxpc
  `0x44e`/SIGABRT; still no capture under launchd.
- **Performance:** on Windows, the populated dyld shared cache is created once
  per process tree in a named copy-on-write section and reused by every
  worker/fork child mapping a COW view (`MACSANDBOX_SHARED_CACHE=0` forces
  private copies); in-place `execve` preserves the sealed cache mapping and
  refreshes COW views instead of remapping the cache.
- **JIT:** AArch64 JIT with fallback emulation for ARMv8.1 LSE atomics (host
  `LOCK` operations + `cmpxchg16b`), scalar FP16 `FCMP`/`FCMPE` translation,
  pointer authentication with arm64e top-byte-ignore masking for data/PAC
  fallback memory accesses, ordered loads/stores and other optional
  instructions; 24 MHz counter/timebase reporting.
- **Launcher/tools:** egui launcher (setup wizard, storage/cache/CPU settings,
  **Sandbox rules** tab with capability toggles and shared folders), Apple
  catalog acquisition (IPSW download/verification) and DMG/APFS extraction
  tools.
- **Launchers/CLI:** `macsandbox-run` supports `--userland`, `--cache-dir`,
  `--data-dir`, `--network on|off`, `--config`, `--init`/`--pid`/`--ppid`/
  `--uid`/`--gid`, `--trace`, automatic host-address relayout retries, and
  opt-in display capture `--display-capture <dir>` /
  `--display-capture-format ppm|png` / `--display-capture-keep <n>`.
  `MACSANDBOX_DUMP_STATE_AT_MS=<ms,...>` runs an opt-in runtime watchdog that
  prints a kernel diagnostic state dump (threads, processes, waits, ulocks,
  psynch, workqueue, kqueues, ports, synthetic XPC/IOKit) to stderr at the
  requested offsets; `MACSANDBOX_DUMP_STATE_PID=<pid>` filters to one guest
  pid and `MACSANDBOX_DUMP_STACKS` appends frame-pointer stack words to
  diagnostic thread lines. `MACSANDBOX_TRACE_IOKIT=1` enables opt-in
  synthetic IOKit tracing (also `MACSANDBOX_TRACE_SYNTHETIC=1`).

Status/report from probe-gated runs against the current tree with an extracted
macOS 27.3 arm64 system image and dyld cache: `/bin/ls -l /`, `/bin/date`,
`zsh -f -c 'echo hi'`, interactive `zsh -f -i` with ZLE, real
fork+exec of external commands, `/usr/bin/sw_vers`, `id`/`groups`/`whoami`,
`env`, `ps -ax`, `df -h`, real `/sbin/mount` listing, `notifyutil` state/post,
`launchctl help`, `defaults write`/`read` persistence with a `--data-dir`,
`plutil -lint`, `csrutil status`, `dscacheutil -q user/group`.
`launchd --init` PID 1 startup previously reached `Early boot complete`
(~3.5–4 min in the probe root) and passed `dirs_cleaner` to `init-exclavekit`
without an exception in a short check after the workloop fixes
(`init-exclavekit` trial-factors gap remains), plus LaunchDaemon/xpcproxy
activation, and separate `launchctl
version`/`list`/`print`/`kickstart` control-plane calls. Standalone
WindowServer reaches the synthetic helper services and RBS check-in/handshake
(reply confirmed consumed in probe58); vector `mach_msg2` header/aux handling
fixed the earlier firehose/libdispatch header failures, and with the
clean-room `MacSandboxMetal` plugin standalone WindowServer passes the 30 s
Metal wait, stays alive through 180 s dumps (probe79) and reaches Metal
command-queue setup after `MADV_ZERO` fixed the stale-xzone-heap crash
(probe67). **Probe102 verifies IOMFB display swap and PPM capture:**
`ws-probe102-capture` contains `latest.ppm`, `frame-000001.ppm` and
`frame-000002.ppm` (2,764,816 bytes each, P6 1280x720), with sidecar log
`swap_end id=1 surfaces=[4,0,0,0]`, display submit `token=1
surface=Some(4) -> Ok`, `refresh seq=1` files, and second swap `id=2`
cycling. Frames are black because synthetic Metal/IOGPU accepts command
encoding but executes no GPU rasterization. Under launchd, real `runningboardd`
with a scratch MachServices plist stays alive in its run loop at 300/345 s
dumps (`0x325` listener forwarding succeeds, no `0x44e` assertions; real RBS
traffic is still synthetic), while WindowServer under launchd hits
BackBoard/SpatialConnect MachServices activation `EPERM` for
`com.apple.backboard.hid-services.xpc` and libxpc `0x44e`/SIGABRT. Full system
boot, GPU-rendered pixels, WindowServer/display manager session completeness
and remaining system services remain in progress - see
[KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Requirements

- **Host:** Windows 10/11 x86-64 for now (Linux x86-64 is planned); a CPU with
  `CMPXCHG16B` (any modern x86-64 CPU).
- **Rust:** stable toolchain (developed/tested with Rust 1.100.1; MSRV 1.98).
- **C++ build tools:** Visual Studio 2022 with the x64 C++ toolset, plus CMake
  and Ninja (Ninja ships inside Visual Studio).
- **Dynarmic build dependencies:** the Eden Dynarmic fork (0BSD) is vendored at
  `third_party/dynarmic` together with its submodules. Boost headers 1.57+
  (1.93 tested) are still needed to compile it; they can be placed under
  `target/work/boost/boost-1.93.0` (or passed to CMake directly).
- **macOS userland:** your own extracted arm64 macOS OS tree and dyld shared
  cache (or the launcher's downloader can fetch the IPSW from Apple).

## Building

### 1. Build Dynarmic (once)

Dynarmic's source (the Eden fork, 0BSD, plus its bundled permissive-licensed
dependencies) is vendored in `third_party/dynarmic`, with any local patches in
the same tree. You only need to compile its static libraries once:

Extract Boost headers (for example `boost-1.93.0-b2-nodocs`) to
`target/work/boost/boost-1.93.0` (header-only use).

From a Visual Studio x64 developer prompt (use a toolset that has its x64
libraries installed; 14.44 was used during development):

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" -vcvars_ver=14.44.35207
cmake -S third_party\dynarmic -B target\work\dynarmic-eden-build -G Ninja ^
  -DCMAKE_MAKE_PROGRAM="...\ninja.exe" ^
  -DCMAKE_BUILD_TYPE=Release ^
  -DDYNARMIC_TESTS=OFF ^
  -DDYNARMIC_USE_BUNDLED_EXTERNALS=ON ^
  -DDYNARMIC_FRONTENDS=A64 ^
  -DDYNARMIC_WARNINGS_AS_ERRORS=OFF ^
  -DDYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=OFF ^
  -DBoost_NO_BOOST_CMAKE=ON -DBoost_NO_SYSTEM_PATHS=ON ^
  -DBOOST_ROOT=target\work\boost\boost-1.93.0 ^
  -DBoost_INCLUDE_DIR=target\work\boost\boost-1.93.0
cmake --build target\work\dynarmic-eden-build --parallel
```

Keep `DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=OFF`: with it `ON`, Dynarmic's Windows
exception handler faults while a `Jit` instance is being constructed.

`crates/arch/build.rs` uses the headers in `third_party/dynarmic/src` and
the static libraries in `target\work\dynarmic-eden-build`. Overrides:

- `MACSANDBOX_DYNARMIC_BUILD` — CMake build directory with `dynarmic.lib` and
  the dependency libraries (`fmt`, `mcl`, `Zydis`, `Zycore`)
- `MACSANDBOX_DYNARMIC_SRC` — alternate include root containing `dynarmic/`
  (only needed if you replace the vendored tree)

### 2. Build macsandbox

```sh
cargo build --release -p macsandbox-cli --offline --locked
cargo build --release -p macsandbox-cli -p macsandbox-launcher --offline --locked
cargo build --release -p macsandbox-unpack -p macsandbox-acquisition --offline --locked
```

(`--offline` uses the populated local crate cache; keep `--locked` so
`Cargo.lock` is not rewritten.)

Binaries land in `target/release/`:

| Binary | Purpose |
| --- | --- |
| `macsandbox-run` | headless command-line runner for a guest image |
| `macsandbox-launcher` | egui setup wizard and sandbox launcher |
| `macsandbox-unpack` | inspect/extract APFS volumes from decrypted DMG/raw images |
| `macsandbox-acquire` | download and verify an IPSW from Apple's catalog |

Run tests with `cargo test -p <crate> --offline --locked` while iterating, and
`cargo test --workspace --offline --locked` for the full suite (kernel/VFS/
runtime suites plus CLI fork/worker/broker smoke tests). Set `TEMP` and `TMP`
to an existing, short, writable directory with free space (for example
`D:\macos-wt\tmp-main`) before running tests.

## Getting a macOS userland

macsandbox ships **no Apple software and no binaries**. You need:

1. **An OS tree** — an extracted arm64 macOS system volume containing `bin/`,
   `usr/`, `System/`, etc.
2. **The dyld shared cache** — the cache directory extracted from the same
   macOS build (for example under `System/Library/dyld/`).

You can obtain these from an IPSW you download from Apple:

- Use the launcher's **Download** step (it fetches Apple's catalog, downloads
  the IPSW, and verifies hashes; storage location and cache limits are
  configurable), or
- Use `macsandbox-acquire` and `macsandbox-unpack` manually:

```sh
macsandbox-acquire --help
macsandbox-unpack info <decrypted.dmg>
macsandbox-unpack extract <decrypted.dmg> --volume system --out <os-root> --prefix / --stats
```

Use only macOS software you are legally entitled to use. Nothing from Apple is
redistributed by this project.

## Using the launcher

```sh
cargo run --release -p macsandbox-launcher
```

or run `target\release\macsandbox-launcher.exe`.

- The first-run **wizard** walks through storage location, disk/cache budgets,
  CPU limits for guest threads/caches, **Sandbox rules** (network/Wi-Fi,
  clipboard, host file import, audio, USB, camera, notifications, GPU, shared
  folders) and the macOS download.
- The main window has tabs for **Sandboxes**, **Storage & caches**, **Download**,
  **Sandbox rules** and **About**. Shared folders are exposed read-only to the
  guest under `/Volumes/Shared/<name>` and validated before being accepted.
- Settings are saved to `%APPDATA%\macsandbox\config.toml` (Linux/other hosts:
  `~/.config/macsandbox/config.toml`).
- The default data folder is under `%LOCALAPPDATA%\macsandbox\storage` and can
  be changed to any drive/folder with enough space. The guest only ever sees
  the sandbox data tree: host user files are never exposed to guest paths.

## Using the command-line runner

```sh
# Run a real macOS binary with the dyld shared cache
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\ls -l /

# Other verified examples
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\date
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\zsh -f -c "echo hi"
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\zsh -f -i
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\launchctl help

# PID 1 launchd bring-up (see KNOWN_ISSUES.md)
macsandbox-run --init --userland <os-root> --cache-dir <dyld-dir> <os-root>\sbin\launchd

# Standalone Mach-O (hello fixture)
cargo run -p macsandbox-fixture --bin mkfixture -- target/hello.macho
macsandbox-run target/hello.macho
```

Notes:

- `<os-root>` and `<dyld-dir>` are host directories. `<main>` is the host path
  to the Mach-O to run; the guest path is derived relative to `--userland`.
- Guest arguments after `<main>` are never parsed as runner options.
- `--data-dir <dir>` selects the persistent guest Data root (scratch `/tmp`,
  `/private/var`, `/private/etc` overlays, etc.). Separate top-level
  invocations sharing a Data root discover and join the same VFS/Mach brokers
  through `.macsandbox-broker` / `.macsandbox-mach-broker` files there.
- `--init` configures the process as guest PID 1/root with the launchd-style
  synthetic identity. `--pid`, `--ppid`, `--uid`, `--gid` override identity.
- `--cfprefsd` enables the synthetic CFPreferences daemon: it omits
  `CFPREFERENCES_AVOID_DAEMON`/`__CFPREFERENCES_AVOID_DAEMON` and routes
  Foundation/CoreFoundation and `/usr/bin/defaults` preference XPC traffic
  through the broker-hosted store under the Data root (`Library/Preferences`,
  `ByHost`, global/any-user). Without the flag, preference clients keep the
  direct-file fallback environment.
- `--standalone-bootstrap` (opt-in daemon harness) installs a process-local
  synthetic task bootstrap port and publishes it as slot 0 of the
  `mach_ports_lookup3` stash (what launchd sets up before exec). System daemons
  tested this way generally also need `--uid 0 --gid 0`.
- `--config <config.toml>` loads the launcher's `[sandbox]` rules (capability
  toggles and shared folders); `--network on|off` overrides the network rule
  for this run. When network is disabled, socket syscalls fail with `EPERM`.
- `--trace` prints syscalls and Mach traps the guest makes. Diagnostics can be
  widened with `MACSANDBOX_TRACE_DETAIL=1` and capped with
  `MACSANDBOX_TRACE_MAX=<lines>`; avoid piping `--trace` into a slow reader.
- `MACSANDBOX_DUMP_STATE_AT_MS=1000,5000,15000` dumps a full kernel
  diagnostic snapshot to stderr at those wall-clock offsets (milliseconds
  from runtime start); `MACSANDBOX_DUMP_STATE_PID=<pid>` restricts dumps to
  one guest pid. The dump is verbose and formats while holding the kernel
  lock, so use it for stuck-process/WindowServer probes rather than normal
  runs.
- Guest paths are resolved inside `<os-root>` plus the Data root overlay,
  synthetic files and shared-folder mounts only; `..` traversal is clamped at
  the guest root and writes to the base system tree return `EROFS`.
- `MACSANDBOX_SHARED_CACHE=0` disables Windows COW shared-cache sharing
  (private cache copy per worker). `MACSANDBOX_ENTITLEMENTS=<comma-list>` adds
  synthetic boolean entitlements. `MACSANDBOX_LOG_FILE=<path>` appends captured
  guest syslog/os_log records to a host file (read at broker startup);
  `MACSANDBOX_LOG_STDERR=1` mirrors them to stderr.
  `MACSANDBOX_RELAYOUT_ATTEMPTS=<n>` controls host address-layout restart
  attempts; `MACSANDBOX_TIMING=1` prints cache map/copy timings.

## How it works

| Crate | Role |
| --- | --- |
| `crates/arch` | `GuestState`/`Executor` wrapping the Eden Dynarmic A64 JIT via a C ABI shim (`cpp/`); shared exclusive monitor and cross-thread cache/halt control |
| `crates/runtime` | image/cache mapping (including Windows shared COW cache section), startup/commpage, multi-thread scheduler, fork-state restore, in-process exec rebuild, cross-worker VFS/process/Mach brokers and workqueue workers |
| `crates/loader` | Mach-O 64/fat parser: segments, chained fixups, export trie, symbol table, shared-cache parsing, embedded code-signature parsing |
| `crates/kernel` | Darwin-compatible kernel layer: Mach ports/messages/vouchers/trailers/OOL, BSD syscalls, process/thread/workqueue/sync/signal state, wait engine, TTY/PTY, IOKit wiring, code-signing/audit, sandbox policy gates, timers, memory, diagnostic state dump |
| `crates/vfs` | sandboxed guest filesystem over host directories: read-only OS tree, Data-root overlay metadata, virtual system files, synthetic `/dev` and disk/volume/mount layer, shared folders, cross-worker VFS broker |
| `crates/iokit` | registry, MIG service dispatch, OSSerialize plist parser, platform-identity profiles, synthetic power/platform/IOMedia/IOGPU/IOMobileFramebuffer/async notification state |
| `crates/gpu-core` | dependency-free shared display model: fixed 1280x720 BGRA display/scanout, cursor, display-pipe transactions, presenter and surface views |
| `crates/gpu` | host software display/GPU slice re-exporting `gpu-core`: shared IOSurface views, frame capture ring, PPM/PNG encoders |
| `crates/policy` | sandbox capability rules, shared-folder validation, denial log |
| `crates/cli` | `macsandbox-run` CLI (`--config`, `--data-dir`, `--network`, `--init`, `--trace`, ...) |
| `crates/launcher` | egui launcher, settings wizard and Sandbox rules tab |
| `crates/acquisition` | Apple catalog client + resumable IPSW downloader/verifier |
| `crates/unpack` | UDIF/APFS inspector and extractor |
| `crates/fixture` | builds tiny arm64 Mach-O fixtures for tests |

Guest addresses are mapped identity-style (`guest address == host address`)
above 4 GiB; the dyld shared cache is mapped unslid; guest atomics execute as
native host atomics directly on guest memory. Multiple guest processes are
host worker processes supervised by `macsandbox-run`; top-level workers
coordinate through loopback TCP brokers (VFS/process broker and Mach broker)
with discovery files under the Data root. On Windows the populated cache is
stored in a named pagefile-backed section and mapped as COW views by workers;
in-place `execve` preserves the sealed mapping and rebuilds only the image,
stack, commpage and bootstrap state.

## Known issues

See [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for the full list and current
limitations. Highlights:

- Windows x86-64 host only; no Linux/macOS host support yet.
- `launchd --init` completes early boot in the probe root; release boot
  previously reached `Early boot complete` in about 3.5–4 minutes (boot
  performance is still slow), exits on-demand mode, launches
  LaunchDaemon/xpcproxy jobs and answers `launchctl print/kickstart` over the
  shared bootstrap/XPC plane. A short launchd check after the workloop fixes
  passed `dirs_cleaner` to `init-exclavekit` with no exception; the
  trial-factors gap after `init-exclavekit` remains. Standalone extracted
  `runningboardd` exits 0; under launchd with a scratch MachServices plist it
  stays alive in its run loop (`0x325` listener forwarding works, no `0x44e`
  assertions), though real RBS traffic is still synthetic. WindowServer under
  launchd hits BackBoard/SpatialConnect MachServices activation `EPERM` for
  `com.apple.backboard.hid-services.xpc` and libxpc `0x44e`/SIGABRT. Full
  system boot, top-level PID reservation, MachServices handoff for GUI
  services and some LaunchDaemon spawn attributes remain in progress.
- Bootstrap/XPC services are synthetic and only partially implemented; many
  tools/daemons that require Apple system services or Foundation feature-flag
  data can block or crash.
- Networking is loopback-only (shared across workers via the broker); there
  is no host/external network, DNS resolver service, routing/NECP/control
  sockets or real interface hardware.
- IOKit/GPU: synthetic registry/platform/power services, shared-backing
  IOSurface objects, expanded synthetic IOGPU accelerator user-client contract,
  synthetic AppleDisplayManager and IOMobileFramebuffer/display-pipe user
  clients wired through the broker to the host software display sidecar
  (`crates/gpu-core` + `crates/gpu`), and Data-overlay plugin bundle
  loading/trust preparation (`/Library/GPUBundles` and
  `/System/Library/Extensions`). A clean-room generated arm64e
  `MacSandboxMetal` plugin bundle fixture with synchronous command-buffer/
  encoder completion lets standalone WindowServer pass the 30 s Metal wait and
  reach Metal command-queue setup; **probe102 verifies IOMFB display swap and
  PPM capture** (`latest.ppm`/`frame-000001.ppm`/`frame-000002.ppm`,
  2,764,816 bytes each, P6 1280x720; sidecar `swap_end id=1
  surfaces=[4,0,0,0]`, display submit `token=1 surface=Some(4) -> Ok`,
  `refresh seq=1`). Captured frames are black because the synthetic
  Metal/IOGPU accepts command encoding/commit but performs no GPU
  rasterization. Open blockers include GPU command execution/rasterization
  for real pixels, WindowServer/display manager session completeness, launchd
  BackBoard/SpatialConnect MachServices/completeness, routing live
  `runningboardd` RBS traffic instead of synthetic replies, IOGPU
  `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue completion and port wakeups
  plus resource client-shared mappings, BSXPC completeness and
  session/DisplayManager. No real drivers, framebuffers, real HID/display
  timing implementation, WindowServer compositor pixels or host GPU sidecar.
- Filesystem: the base OS tree is read-only and a persistent writable Data
  overlay backs `/System/Volumes/Data` and firmlink roots (`/Users`,
  `/Applications`, `/Library`, `/private/{var,etc,tmp}`, ...); synthetic APFS
  volume/media metadata, mount table and xattr/ACL handling are modeled, but
  there is no real APFS volume content and many advanced VFS operations are
  copies or validation stubs.
- Code signing/AMFI/audit and sandbox policy are synthetic/permissive; no
  enforcement, trust cache or signing-key state.
- Guest memory isolation is still being hardened/audited (see security warning
  above). Windows COW shared-cache views share physical pages but still charge
  a per-view commit reservation; many concurrent workers can exhaust commit.
- CPU feature reporting matches what the JIT/runtime fallback executes
  (LSE/LSE2, PAuth, AES/SHA/CRC32/DotProd/FlagM/LRCPC2/... report 1;
  unimplemented extensions report 0), and the guest clock uses Apple
  Silicon's 24 MHz counter (`timebase` 125/3, `CNTFRQ_EL0`/`CNTPCT_EL0`/
  `CNTVCT_EL0`).

## Troubleshooting

- **`cannot read ...` when starting `macsandbox-run`:** `<main>` must be a host
  path to the Mach-O (for example `<os-root>\bin\ls`), not `/bin/ls`.
- **Dynarmic link/build errors:** verify `target/work/dynarmic-eden-build`
  contains `dynarmic.lib` plus `externals/*/*.lib`, Boost headers are at the
  configured path, and `DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=OFF`.
- **`ls` exits early or stalls:** run with `--trace` (to a file, with
  `MACSANDBOX_TRACE_MAX`) to see the last syscall or Mach trap; tools needing
  bootstrap/XPC or unsupported syscalls will stop there. `ls -l` is known to
  work; `launchctl list`/`codesign -dv` may block on launchd/XPC replies while
  that work is incomplete.
- **`zsh` reports missing `zsh/zle`:** the userland extraction must include
  `/usr/lib/zsh/5.9/zsh/*.so` (the arch modules, especially `zle.so`); the base
  OS tree extraction may omit `/usr/lib`.
- **External commands are slow under load:** every worker maps a large shared
  cache COW view; many concurrent workers can approach Windows commit limits
  even though physical cache pages are shared. Set
  `MACSANDBOX_SHARED_CACHE=0` only to compare against the old private-copy
  behavior.
- **Windows Defender / long builds:** JIT code cache allocation is 128 MiB per
  JIT; builds under `target/` need several GB of disk space.

## License

- Repository code, including the `crates/gpu-core` display model, the
  `crates/gpu` software display/capture slice and the clean-room generated
  `MacSandboxMetal` plugin-bundle fixture (with its command-buffer/encoder
  classes and `default.metallib` placeholder), is MIT-licensed (see `LICENSE`)
  except where a third-party vendored file carries its own license. The
  fixture is original code/content generated by our fixture crate and uses
  only public Objective-C runtime APIs; no Apple code or binary content is
  included.
- `third_party/dynarmic` vendors the Eden fork of Dynarmic (0BSD, see
  `third_party/dynarmic/LICENSE.txt`) together with its bundled dependencies:
  fmt (MIT), mcl (MIT), unordered_dense (MIT), xbyak (MIT), Zydis + Zycore
  (MIT), biscuit (MIT) and oaknut (MIT). Each keeps its own license file in
  its directory; local macsandbox patches are part of the same vendored tree.
- See `THIRD_PARTY_NOTICES.md` for the third-party notice summary.
- macOS, IPSW images, and Apple binaries remain the property of Apple and are
  never distributed here.
