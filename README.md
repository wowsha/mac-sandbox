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
> network stack, synthetic IOKit/notifyd/codesign services and launchd PID 1
> bring-up are implemented, but this is not yet a usable macOS desktop and
> full launchd/LaunchDaemon boot is still being completed. See
> [Known issues](#known-issues) and [KNOWN_ISSUES.md](KNOWN_ISSUES.md).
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
  skeleton under `/private/var/folders/zz/...`. Optional read-only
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
  `launch_msg("CheckIn")` (`0x40000064`), `bootstrap_check_in3` (`0x400000ce`)
  and `bootstrap_look_up3` (`0x400000cf`/`0xd1`) backed by the shared Mach
  broker service registry; broker-hosted synthetic `cfprefsd`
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
- **Performance:** on Windows, the populated dyld shared cache is created once
  per process tree in a named copy-on-write section and reused by every
  worker/fork child mapping a COW view (`MACSANDBOX_SHARED_CACHE=0` forces
  private copies); in-place `execve` preserves the sealed cache mapping and
  refreshes COW views instead of remapping the cache.
- **JIT:** AArch64 JIT with fallback emulation for ARMv8.1 LSE atomics (host
  `LOCK` operations + `cmpxchg16b`), pointer authentication with arm64e
  top-byte-ignore masking for data/PAC fallback memory accesses, ordered
  loads/stores and other optional instructions; 24 MHz counter/timebase
  reporting.
- **Launcher/tools:** egui launcher (setup wizard, storage/cache/CPU settings,
  **Sandbox rules** tab with capability toggles and shared folders), Apple
  catalog acquisition (IPSW download/verification) and DMG/APFS extraction
  tools.
- **Launchers/CLI:** `macsandbox-run` supports `--userland`, `--cache-dir`,
  `--data-dir`, `--network on|off`, `--config`, `--init`/`--pid`/`--ppid`/
  `--uid`/`--gid`, `--trace`, automatic host-address relayout retries, and
  opt-in display capture `--display-capture <dir>` /
  `--display-capture-format ppm|png` / `--display-capture-keep <n>`.

Verified on the current merged kernel with an extracted macOS 27.3 arm64
system image and dyld cache: `/bin/ls -l /`, `/bin/date`,
`zsh -f -c 'echo hi'`, interactive `zsh -f -i` with ZLE, real
fork+exec of external commands, `/usr/bin/sw_vers`, `id`/`groups`/`whoami`,
`env`, `ps -ax`, `df -h`, real `/sbin/mount` listing, `notifyutil` state/post,
`launchctl help`, `defaults write`/`read` persistence with a `--data-dir`,
`plutil -lint`, `csrutil status`, `dscacheutil -q user/group`,
`launchd --init` PID 1 startup with early-boot completion, LaunchDaemon/xpcproxy
activation in the probe root, and separate `launchctl version`/`list`/`print`/
`kickstart` control-plane calls. Full system boot, GUI/WindowServer services and
remaining system services remain in progress - see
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
cargo build --release -p macsandbox-cli -p macsandbox-launcher
cargo build --release -p macsandbox-unpack -p macsandbox-acquisition
```

Binaries land in `target/release/`:

| Binary | Purpose |
| --- | --- |
| `macsandbox-run` | headless command-line runner for a guest image |
| `macsandbox-launcher` | egui setup wizard and sandbox launcher |
| `macsandbox-unpack` | inspect/extract APFS volumes from decrypted DMG/raw images |
| `macsandbox-acquire` | download and verify an IPSW from Apple's catalog |

Run the test suite with `cargo test` (kernel/VFS/runtime suites plus CLI
fork/worker/broker smoke tests).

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
| `crates/kernel` | Darwin-compatible kernel layer: Mach ports/messages/vouchers/trailers/OOL, BSD syscalls, process/thread/workqueue/sync/signal state, wait engine, TTY/PTY, IOKit wiring, code-signing/audit, sandbox policy gates, timers, memory |
| `crates/vfs` | sandboxed guest filesystem over host directories: read-only OS tree, Data-root overlay metadata, virtual system files, synthetic `/dev` and disk/volume/mount layer, shared folders, cross-worker VFS broker |
| `crates/iokit` | registry, MIG service dispatch, OSSerialize plist parser, platform-identity profiles, synthetic power/platform/IOMedia/IOGPU/async notification state |
| `crates/gpu` | host software display/IOSurface slice: display modes/scanout policy, BGRA surface views, cursor conversion, display-pipe transactions and software presentation |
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
- `launchd --init` now completes early boot in the probe root (including
  synthetic helper fallback for missing media helpers), exits on-demand mode,
  launches LaunchDaemon/xpcproxy jobs and answers `launchctl print/kickstart`
  over the shared bootstrap/XPC plane; spawned workers use a broker-wide guest
  PID allocator. Full system boot, top-level PID reservation, MachServices
  handoff for every GUI service and some LaunchDaemon spawn attributes remain
  in progress.
- Bootstrap/XPC services are synthetic and only partially implemented; many
  tools/daemons that require Apple system services or Foundation feature-flag
  data can block or crash.
- Networking is loopback-only (shared across workers via the broker); there
  is no host/external network, DNS resolver service, routing/NECP/control
  sockets or real interface hardware.
- IOKit/GPU: synthetic registry/platform/power services, shared-backing
  IOSurface objects, a synthetic IOGPU accelerator user-client contract, a
  host software display/IOSurface presentation slice in `crates/gpu`, and
  Data-overlay plugin bundle loading/trust preparation (`/Library/GPUBundles`
  and `/System/Library/Extensions`); no real drivers, framebuffers, HID/display
  timing implementation, WindowServer compositor, actual Metal ObjC driver
  plug-in or host GPU/Metal sidecar.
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

- Repository code is MIT-licensed (see `LICENSE`) except where a file/package
  explicitly carries another license.
- `crates/gpu/src/display.rs` is derived from reims-vgpu under
  LGPL-3.0-or-later; `macsandbox-gpu` is `MIT AND LGPL-3.0-or-later`, with
  notices and full license texts under `third_party/reims-vgpu/` and the root
  `THIRD_PARTY_NOTICES.md`.
- `third_party/dynarmic` vendors the Eden fork of Dynarmic (0BSD, see
  `third_party/dynarmic/LICENSE.txt`) together with its bundled dependencies:
  fmt (MIT), mcl (MIT), unordered_dense (MIT), xbyak (MIT), Zydis + Zycore
  (MIT), biscuit (MIT) and oaknut (MIT). Each keeps its own license file in
  its directory; local macsandbox patches are part of the same vendored tree.
- The planned full GPU sidecar will be a separate LGPL-3.0-or-later process;
  the current `crates/gpu` software display slice is in-process and follows the
  per-file LGPL marking above.
- macOS, IPSW images, and Apple binaries remain the property of Apple and are
  never distributed here.
