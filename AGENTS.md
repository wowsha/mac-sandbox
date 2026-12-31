# AGENTS.md

Guidance for coding agents working on **macsandbox** (this repository). Read
[README.md](README.md) and [KNOWN_ISSUES.md](KNOWN_ISSUES.md) first; see
[HANDOFF.md](HANDOFF.md) for the current session handoff and remaining work.

## Purpose and architecture

macsandbox runs unmodified **arm64 macOS userland** (Mach-O binaries and the
dyld shared cache) on **Windows x86-64** (Linux host is planned/incomplete) on
a user-mode AArch64 JIT — the vendored Eden fork of Dynarmic (0BSD). There is
no VM, no XNU and no Apple code in the repository: our Rust "kernel" answers
Mach traps, BSD syscalls, IOKit MIG, and serves a virtual filesystem.

- Guest addresses are identity-mapped (`guest VA == host VA`) above 4 GiB; the
  dyld cache is mapped unslid. Guest memory is enforced by a sandbox-owned
  4 KiB page table with R/W/X permissions; all JIT/kernel accesses validate
  against it.
- Multiple guest processes are host worker processes supervised by
  `macsandbox-run`. Top-level workers coordinate through loopback TCP brokers
  (VFS/process broker + Mach broker) discovered via `.macsandbox-broker` /
  `.macsandbox-mach-broker` files in the shared `--data-dir`. On Windows the
  populated dyld cache is kept once per process tree in a named COW section.
- Synthetic services (bootstrap/XPC, launchd control plane, notifyd, syslog,
  IOKit, OpenDirectory, SecurityServer, GPU/display, WindowServer helpers,
  RunningBoard) are partial models, not complete macOS implementations.
  Status is an early research prototype; review
  [KNOWN_ISSUES.md](KNOWN_ISSUES.md) before assuming a subsystem works.

## Workspace / module map

Workspace members (`Cargo.toml`, edition 2024, resolver 3, version 0.0.1):

| Crate (`crates/...`) | Role / key modules |
| --- | --- |
| `arch` | `GuestState`, `Executor`, `SharedMonitor`; Dynarmic A64 JIT wrapped via C ABI shim `cpp/`; `build.rs` compiles the shim and links prebuilt static libs; executor memory validator. |
| `loader` | Mach-O 64/fat/arm64e parser (`lib.rs`), `fat`, `fixups` (chained fixups), `exports`, `symtab`, `dyld_cache`, `codesign`; inspection examples under `examples/`. |
| `kernel` | Darwin-compatible kernel layer: `syscalls/` dispatch (`mod.rs`) and families (`bsd`, `mach`, `fs`/`fs*`, `ipc`, `proc`, `process`, `signal`, `thread`, `time`, `vm`, `tty`, `unixsock`, `sysctl`, `codesign`, `policy`, `ext_abi`, …); `memory`, `ports` (+ `ports/fork_snapshot`), `signals`, `thread`/`threads`/`thread_mig`/`thread_syscalls`, `sync/` (ulock, psynch, semaphore, kqueue, eventlink, timer), `wait`, `process`, `net/`, `tty`, `notify`, `bootstrap`, `cfprefs`, `configd`, `dirhelper`, `directory`, `identity`, `security_server`, `window_services` (synthetic WindowServer helper/RunningBoard handlers), `xpc_wire`, `xpc_service`, `syslog`, `iokit_notify`, `iogpu`, `sharedmem`, `mach_bridge`, `limits`, `abi`, `timebase`, `diagnostics` (diagnostic state dump); unit tests live in `src/tests*.rs` (including `tests_waits.rs`, `tests_diagnostics.rs`) and module tests. |
| `iokit` | Clean-room IOKit registry and MIG subsystem (routine ids 2800–2890): `registry`, `mig` (IOSurface, IOGPU, IOMobileFramebuffer, AppleDisplayManager dispatch), `plist` (OSerialize/CF binary/XML subset), `profile` (`VirtualMac2,1` default, `MacBookAir10,1` alt), `events` (interest/async notifications), `iogpu` expanded synthetic accelerator command/resource contract, `iomfb` synthetic IOMobileFramebuffer/display-pipe user client, `AppleDisplayManager` single-display model in `mig`. |
| `gpu-core` | Dependency-free display model shared by iokit and gpu (MIT): `display` (fixed 1280x720 BGRA mode, scanout, cursor), `surface` (BGRA8 + 64-bit half-float RGhA validation/conversion), `presenter` (BGRA8 composition), `pipe` (display-pipe transaction queue). |
| `gpu` | Host software display/GPU slice: re-exports `gpu-core`; `shared` read-only views of cross-worker IOSurface shared sections; `capture` bounded frame ring + dependency-free PPM/PNG encoders. |
| `runtime` | Execution orchestration: `lib.rs`, `shared_cache` (Windows COW cache section), `threads` (per-thread executors/scheduler, optional state-dump watchdog), `exec`, `process_host` (worker supervisor), `mach_broker` (Mach/IPC/IOKit/display broker, IOMFB event mirroring), `display_sidecar` (IOSurface discovery, presentation, frame capture), `commpage`, `startup`, `counter`, `pac`, `lse_atomics`; synthetic service implementations `cfprefs`, `opendirectory`, `security_server`, `codesign`. |
| `vfs` | Host-backed read-only OS tree + persistent Data overlay (`data`, `meta`, `xattr`), virtual files/assets (`virtual_files`, `virtual_assets`, `assets/`), synthetic `/dev`, disks/volumes/mounts (`disk`, `volume`, `statfs`), loopback TCP/UDP stack (`net`, `net_stack`), `socket`, `ipc`, `poll`, `locks`, `broker`, Darwin ABI layouts (`abi`), `opendirectory_schema`. |
| `policy` | Sandbox capability rules, shared-folder validation, denial log. |
| `cli` | `macsandbox-run` binary; arg parsing, launch setup, broker start/join, guest env; tests in `src/tests_*.rs` and `tests/`. |
| `launcher` | egui launcher/setup wizard and Sandbox rules UI (`app`, `model`, `settings`, `sys`). |
| `acquisition` | Apple catalog client, IPSW download/verify, zip/plist parsing. |
| `unpack` | UDIF/raw APFS inspector and extractor (`udif_reader`, `image`, `volume`, `extract`, `manifest`, `sanitize`). |
| `fixture` | Builds small arm64 Mach-O test images in pure Rust; `mkfixture` binary including `--metal-bundle` clean-room arm64e ObjC `MacSandboxMetal` plugin bundle fixture with clean-room Metal command-buffer/encoder classes and synchronous completion. |

There is no top-level `scripts/` directory. `crates/vfs/assets/build-assets.ps1`
rebuilds the virtual `file`/terminfo assets from their own source texts (needs
a built runner plus extracted userland/cache; see its header and
`crates/vfs/assets/THIRD_PARTY_NOTICES`).

## Build, test and clippy

- **Toolchain:** Rust stable is used by CI (unpinned `stable` in the workflow);
  development here is tested with Rust 1.100.1; `Cargo.toml` MSRV is 1.98.
  Build with `--locked`. `Cargo.lock` changes belong with `Cargo.toml` changes.
- **Dynarmic (one-time native build):** vendored at `third_party/dynarmic`
  (Eden fork, 0BSD + bundled permissive deps). Needs MSVC x64 toolset, CMake,
  Ninja and Boost headers (e.g. `target/work/boost/boost-1.93.0`; CI downloads
  1.86 into `target/work/boost`). Configure/build `third_party/dynarmic` into
  `target/work/dynarmic-eden-build` per README (or [docs/BUILDING.md] for the
  older layout); keep `-DDYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=OFF` (ON faults
  during JIT construction on Windows). `crates/arch/build.rs` can use
  `MACSANDBOX_DYNARMIC_BUILD` / `MACSANDBOX_DYNARMIC_SRC`, and in a git worktree
  falls back to the main checkout's `target/work`.
- **Build commands (from README/CI; local offline cache):**
  ```sh
  cargo build --release -p macsandbox-cli --offline --locked
  cargo build --release -p macsandbox-cli -p macsandbox-launcher --offline --locked
  cargo build --release -p macsandbox-unpack -p macsandbox-acquisition --offline --locked
  ```
- **Tests:** CI runs `cargo test --workspace --locked`. Target a crate while
  iterating, e.g. `cargo test -p macsandbox-kernel --offline --locked`,
  `cargo test -p macsandbox-runtime --offline --locked`, `cargo test -p
  macsandbox-cli --offline --locked` with `TEMP`/`TMP` set to
  `D:\macos-wt\tmp-main`; then run the workspace suite before handing off.
  `#[ignore]` tests need real images/network:
  - `cargo test -p macsandbox-unpack --release --test real_images -- --ignored --nocapture`
    (uses `MACSANDBOX_UNPACK_REAL_DIR` or the storage images; skips if absent)
  - `cargo test -p macsandbox-acquisition --test live -- --ignored --nocapture`
    (hits Apple network endpoints; do not run offline)
- **Clippy (CI, must be clean):**
  ```sh
  cargo clippy -p macsandbox-arch -p macsandbox-kernel -p macsandbox-vfs -p macsandbox-runtime --all-targets --locked -- -D warnings
  ```
  Keep other crates clippy-clean too, e.g.
  `cargo clippy -p <crate> --all-targets --locked -- -D warnings`.
- **Offline cargo:** the crate cache/target are populated and `cargo metadata
  --offline --locked` works here. Add `--offline` to cargo commands when the
  network is unavailable/undesired; keep `--locked`. Do not let cargo silently
  rewrite `Cargo.lock`.
- **Resources:** every JIT instance allocates a 128 MiB code cache (per guest
  thread/executor; `MACSANDBOX_WORKER_CACHE_MIB` clamps 8..=128), and every
  worker maps a large shared-cache COW view (~7.2 GiB commit reservation for
  macOS 27.3). Heavy parallel test/guest runs can exhaust host memory/commit;
  run large suites serially when needed.
- **TEMP/TMP:** tests create per-process temp roots via `std::env::temp_dir()`
  (honors `TEMP`/`TMP` on Windows) and remove them on `Drop`. Set `TEMP` and
  `TMP` to an existing, writable, reasonably short path with free space before
  tests/probes — use `D:\macos-wt\tmp-main` here (the host default is
  `C:\Users\fruny\AppData\Local\Temp`). Keep manual probe roots/data/captures
  outside the repo under `D:\macos-wt\tmp-main\...` rather than inside the
  repo or CWD.

## Host data, extracted images and probe roots

`storage/`, `docs/` and `target/` are gitignored and must never be tracked (CI
guard rejects them, plus `ref/` and binary extensions). On this machine the
extracted/ignored inputs live under `D:\macos\storage` (default storage root
per `docs/ARCHITECTURE.md`):

- OS tree: `D:\macos\storage\system\macos-27.3-26C62\os`
- dyld shared cache directory:
  `D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld`
- sibling extracted/raw inputs: `...\macos-27.3-26C62\appos`,
  `...\storage\downloads\macOS-27.3-26C62` (IPSW), `...\storage\work\macos-27.3-26C62`
- launchd probe root used by tests/docs:
  `D:\macos\storage\work\launchd-probe\root` (plus traces under
  `D:\macos\storage\work\launchd-probe`)

Scratch WindowServer/probe roots and captures are created per investigation
under `D:\macos-wt\tmp-main` (e.g. `ws-root`, `ws-*-data`, `ws-*-capture`) and
stay out of the repo. CLI/runtime tests hardcode the `D:\macos\storage\...`
probe paths and skip themselves (printing `skipping: ...`) when those paths or
the dyld cache are absent.

## Running `macsandbox-run`, WindowServer probes and capture

Use a host path to the Mach-O as `<main>` (not `/bin/ls`); arguments after
`<main>` are guest args and are never parsed as runner options.

```sh
# Basic run (build debug or release first)
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\ls -l /

# Standalone shell
macsandbox-run --userland <os-root> --cache-dir <dyld-dir> <os-root>\bin\zsh -f -i

# launchd PID 1 / control plane (use a data dir; tests use the probe root)
macsandbox-run --init --userland <probe-root> --cache-dir <dyld-dir> --data-dir <scratch-data> <probe-root>\sbin\launchd

# Standalone daemon/WindowServer probe (scratch root and data under D:\macos-wt\tmp-main)
macsandbox-run --userland <probe-root> --cache-dir <dyld-dir> --data-dir <scratch-data> \
  --uid 0 --gid 0 --standalone-bootstrap \
  --display-capture <scratch-capture> --display-capture-format ppm --display-capture-keep 2 \
  <probe-root>\System\Library\PrivateFrameworks\SkyLight.framework\Versions\A\Resources\WindowServer -daemon
```

`--display-capture <dir>` (with `--display-capture-format ppm|png`,
`--display-capture-keep <n>`) installs a `FrameOutput` on the broker-hosted
`DisplaySidecar`; it writes `latest.ppm|png` atomically and, if `keep > 0`,
numbered `frame-NNNNNN.ext` files pruning older ones. It only applies when the
invoked process is the one hosting the Mach broker; if it joins an
already-running broker sharing `--data-dir`, it warns and ignores capture.
Synthetic IOMobileFramebuffer events (mode/panel power/scanout/cursor/
transaction/refresh) are mirrored through the broker into the sidecar;
**probe102 verifies display swap + PPM capture** (`latest.ppm`/
`frame-000001.ppm`/`frame-000002.ppm`, 2,764,816 bytes each, P6 1280x720),
though frames are black because there is no GPU rasterization yet.
`--cfprefsd`
opts into synthetic CFPreferences; `--config <toml>` / `--network on|off` apply
policy; `--standalone-bootstrap` installs a local task bootstrap port (daemons
generally need `--uid 0 --gid 0`).

### Trace and diagnostic environment

- `--trace` prints every syscall/Mach trap to **stderr**; each line is flushed
  individually (`eprintln!` + `flush`) and `MACSANDBOX_TRACE_FRAMES=1` adds a
  stack walk (up to 24 frames) per entry. **Full tracing / `TRACE_FRAMES` is
  extremely slow**; redirect stderr to a file, cap with
  `MACSANDBOX_TRACE_MAX=<lines>` (process exits 99 at the cap), and never pipe
  it into a slow reader. Leave it off for normal tests/runs.
- `MACSANDBOX_DUMP_STATE_AT_MS=<ms,ms,...>`: runtime host watchdog that, at
  each wall-clock offset from runtime start, locks the kernel and prints
  `Kernel::diagnostic_state_dump` to stderr. `MACSANDBOX_DUMP_STATE_PID=<pid>`
  optionally restricts dumps to one guest pid; `MACSANDBOX_DUMP_STACKS`
  appends frame-pointer stack words to diagnostic thread lines. The dump
  includes threads, processes, waits, ulocks, psynch mutexes/cvs/rwlocks +
  recent events, workqueue, kqueues/workloops/knotes, ports/pending Mach
  messages, synthetic XPC reply state and IOKit summary. Covered by
  `kernel::tests_diagnostics::diagnostic_state_dump_includes_all_subsystems`.
  Use sparingly (it holds the kernel lock while formatting and is verbose).
- `MACSANDBOX_TRACE_DETAIL=1`: extra `[detail]` lines (resolved sysctls,
  guest paths, ...).
- `MACSANDBOX_TRACE_FRAMES=1`: `[frames]` stack lines alongside trace (slow).
- `MACSANDBOX_TRACE_SYNTHETIC=1`: diagnostics from synthetic XPC/Mach/IOKit/
  syslog/mach-broker paths (some also require `TRACE_FRAMES`);
  `MACSANDBOX_TRACE_IOKIT=1` enables opt-in synthetic IOKit tracing (capped
  by `MACSANDBOX_TRACE_MAX`).
- `MACSANDBOX_TEST_TRACE=1`: enables tracing inside CLI/runtime test harnesses.
- `MACSANDBOX_SHARED_CACHE=0`: disable Windows COW cache sharing (private
  copies); `MACSANDBOX_TIMING=1` / `MACSANDBOX_DEBUG_CACHE=1`: cache timings/
  diagnostics; `MACSANDBOX_WORKER_CACHE_MIB=<8..128>`: per-worker JIT cache.
- `MACSANDBOX_LOG_FILE=<path>` appends captured guest syslog/os_log records to
  a host file; `MACSANDBOX_LOG_STDERR=1` mirrors them to stderr (read at broker
  startup).
- `MACSANDBOX_ENTITLEMENTS=<comma/space-list>`: synthetic boolean entitlements.
- `MACSANDBOX_RELAYOUT_ATTEMPTS=<n>` (default 16, max 32) and
  `MACSANDBOX_DEBUG_RELAYOUT=1`: host address-space collision retry control.
- Internal supervisor vars (`MACSANDBOX_WORKER_ADDR/TOKEN`,
  `MACSANDBOX_MACH_BROKER_ADDR/TOKEN`, `MACSANDBOX_LSE_SHM_*` test child):
  set by the runtime/tests, not for manual use.
- Build/test vars: `MACSANDBOX_DYNARMIC_BUILD`, `MACSANDBOX_DYNARMIC_SRC`,
  `MACSANDBOX_UNPACK_REAL_DIR`, `MACSANDBOX_ASSET_USERLAND`,
  `MACSANDBOX_ASSET_CACHE`.

## Test conventions

- Unit/module tests live next to code: `src/tests.rs` plus topic files
  (`kernel/src/tests_*.rs`, `vfs/src/tests_*.rs`, `runtime/src/tests_*.rs`)
  registered under `#[cfg(test)] mod ...;` in the crate `lib.rs`. Integration
  tests live in `<crate>/tests/tests_<area>.rs` (and `hello.rs`, `startup.rs`,
  etc.); Windows-specific shared-memory/worker tests use `#![cfg(windows)]`.
- **Kernel/services tests:** call `Kernel::handle_syscall` / trap helpers with
  `GuestState` (see `kernel/src/tests.rs` helpers `call_bsd`, `call_mach`,
  `map_scratch`), or exercise broker/synthetic services through
  `MachBridge`/`MachBroker` client helpers. Blocking-wait/psynch tests live in
  `kernel/src/tests_waits.rs`; diagnostic dump coverage lives in
  `kernel/src/tests_diagnostics.rs`; workloop sync-wait/ulock/libdispatch
  cleanup regression coverage lives in `kernel/src/tests_foundationfix.rs`;
  bootstrap/XPC service-stack tests live in `kernel/src/tests_servicestack.rs`
  (also `tests_daemonfix.rs`, `tests_launchdboot.rs`); IOGPU contract tests in
  `iokit/tests/tests_iogpu.rs`; clean-room Metal plugin bundle/trust tests in
  `cli/tests/tests_plugin_bundle.rs` and `runtime/src/tests_codesign.rs`.
  Use unique temp roots
  (`std::env::temp_dir()` + pid/counter/tag) and clean them up in `Drop` or at
  test end. Cross-worker/broker tests belong in `runtime/tests/` or
  `cli/tests/`, using `RuntimeProcessHost` / `MachBroker` and
  `env!("CARGO_BIN_EXE_macsandbox-run")` where a real worker is needed.
- **CLI tests:** pure parser tests are in `cli/src/tests_*.rs` (e.g.
  `tests_display_capture.rs` checks opt-in defaults and guest-arg
  preservation). Process/fork/spawn tests use `macsandbox-fixture` builders
  (`hello_macho`, `fork_*_macho`, plugin fixtures, etc.) instead of Apple
  binaries; `mkfixture` can write `target/hello.macho`.
- **Display sidecar tests:** pure sidecar/unit tests live in
  `runtime/src/display_sidecar.rs` and `gpu-core`/`gpu` unit tests; end-to-end
  broker tests live in `runtime/tests/tests_display_sidecar.rs` (Windows) using
  `MachBroker::start_with_display_capture(None, Some(FrameOutput::new(...)))`,
  creating IOSurfaces via IOKit MIG and verifying `latest.ppm`/PNG, sequence
  numbers and bounded ring contents. Add a test there when changing IOMFB
  selectors, sidecar presentation or capture files.
- Do not assert exact timing/wall-clock; guest clock is synthetic 24 MHz
  (`timebase 125/3`). Avoid relying on real `launchd`/Apple images in unit
  tests; probe-dependent tests must skip cleanly when paths are unavailable.
- Keep tests clippy-clean (`--all-targets`) and avoid leaving large temp data
  or traced runs behind.

## Clean-room and licensing constraints

- Repository code, including the synthetic display slice and `gpu-core`, is
  **MIT** (`LICENSE`). Third-party vendored code keeps its own licenses:
  `third_party/dynarmic` (Eden fork, 0BSD) plus bundled permissive deps
  (fmt/mcl/unordered_dense/xbyak/Zydis/Zycore/biscuit/oaknut); see
  `THIRD_PARTY_NOTICES.md` and license files. Some crates use permissive crates
  (`tempfile`, `egui`, `apfs`, etc. — see crate manifests and
  `docs/ACQUISITION.md`, `docs/UNPACK.md`, `docs/LAUNCHER.md`). Do not
  introduce GPL/LGPL code into these MIT crates; any future GPU sidecar using
  LGPL components must remain a separate process (per `docs/ARCHITECTURE.md`).
- **No Apple binaries, frameworks, plists, dylib/dyld-cache contents, OS trees,
  IPSW/DMG or extracted artifacts may be committed.** CI guard rejects tracked
  `docs/`, `storage/`, `target/`, `ref/` and files ending in
  `.ipsw/.dmg/.dylib/.dll/.exe/.lib/.pdb/.o/.obj`. (The deliberately generated
  small VFS compatibility assets under `crates/vfs/assets` are original-source
  generated files with notices; do not add system magic/terminfo copies.)
- **Clean-room:** do not copy code or data derived from Apple/XNU/Apple
  frameworks or from upstream reference implementations into the repo. In
  particular, recent GPU work replaced previously derived display code with a
  minimal clean fixed-1280x720 implementation — **do not reintroduce upstream
  derived display code**. The `MacSandboxMetal` plugin bundle fixture
  (including command-buffer/encoder classes and the synthetic
  `default.metallib` placeholder) is original clean-room generated
  code/content using public Objective-C runtime APIs; never substitute Apple
  binaries/headers/framework contents for it.
  External reference checkouts such as
  `D:\macos-wt\ref-reims-vgpu` and `ref-snapintosh` (if present outside the
  repo) are for behavior/ABI study only; never copy their code or assets in.
  ABI constants/layout facts and independently written models are fine.
- **Docs clean-room:** describe only calls/results/architecture and our own
  code. Never paste Apple binary contents, extracted strings/dumps, copied code,
  or disassembly into docs, comments, tests, or handoff notes.
- Keep scratch scripts, probes, traces, probe roots, captures and extracted
  images **outside the repo** (e.g. under `D:\macos-wt\tmp-main`). Do not add
  internal planning/research docs to tracked paths (`docs/` is ignored and
  forbidden in commits). `README.md` and `KNOWN_ISSUES.md` are the only
  public-facing docs; `AGENTS.md`/`HANDOFF.md`/`CLAUDE.md` are agent docs.

## Known architectural stubs / limits (verified)

- Synthetic services are partial: bootstrap/XPC handles CheckIn/check-in3/
  look-up3, create-service/register2 (`0xcb`/`0xcc`), standalone unhandled
  routine error replies, receive-right pinning and `0x325` listener
  forwarding; no full job export, live RBS routing, complete BSService/BSXPC
  semantics, or GUI MachServices handoff. `cfprefsd`
  (opt-in) uses XML plist replies, not shared-memory/PlistFD protocols.
  OpenDirectory/libinfo and SecurityServer are minimal (no keychain/
  authorization); notifyd is synthetic; syslog/logd firehose handles text
  slots/packets only (no ASL database, structured/binary logs, `log show`).
- IOKit registry/MIG is a static synthetic model plus platform profiles
  (IOPlatformExpert/DeviceTree/PMGR/SMC/ARMCPU/root-domain/IOMedia/IOGPU/
  IOMobileFramebuffer/AppleDisplayManager). No real hardware drivers,
  HID/timing, full real GPU/Metal driver or GPU command execution. IOGPU is an
  expanded bounded synthetic user-client contract (device shmem, notification
  queues, fences/events, queue binding/submission bookkeeping, resource
  layout/selectors) with remaining gaps around `RESOURCE_CREATE_IOSURFACE`/
  VNIO completion, IODataQueue completion/port wakeups and resource
  client-shared mappings.
- Display/WindowServer: `gpu-core`/`gpu` implement fixed 1280x720 BGRA software
  scanout, IOSurface views, cursor, display-pipe transactions and PPM/PNG
  capture over shared sections. `iokit::iomfb` models the
  IOMobileFramebuffer user client over that model and the broker mirrors
  mode/panel power/scanout/cursor/transactions/refresh into
  `runtime::display_sidecar`. IOMFB **mode select and display swap/PPM capture
  are verified** (probe102: `ws-probe102-capture` has
  `latest.ppm`/`frame-000001.ppm`/`frame-000002.ppm`,
  2,764,816 bytes each, P6 1280x720; sidecar `swap_end id=1
  surfaces=[4,0,0,0]`, display submit `token=1 surface=Some(4) -> Ok`,
  `refresh seq=1`, swap `id=2` cycling). Frames are **black** because the
  synthetic Metal/IOGPU accepts command encoding/commit but performs no GPU
  rasterization. Standalone WindowServer passes synthetic helper checks
  (`timesync.expositor`, `hidpreferenceshelper`, `analyticsd`, `systemstatus`)
  and the RunningBoard (RBS) check-in/handshake (probe58 confirmed reply
  consumed). Vector `mach_msg2` header/aux handling (`6c1a12f`) fixed the
  WindowServer libdispatch `8110`/`0x10000010` failure; probes 63/64 confirmed
  the 30 s SkyLight Metal timeout abort without the plugin; with the clean-room
  `MacSandboxMetal` plugin from the Data overlay WindowServer passes the 30 s
  wait, probe79 stayed alive through 180 s dumps and reached Metal
  command-queue setup after `MADV_ZERO` fixed probe67's stale-xzone-heap crash
  (`0x4e414141`), and probe102 completes display swap/capture after `35bb6a5`
  (RGhA half-float → BGRA8 composition), `282357f` (FP16 `FCMP`/`FCMPE`) and
  `ae139b4` (Metal command-buffer/encoder synchronous completion, IOGPU
  resource size `0x48`, opt-in IOKit trace, `default.metallib` placeholder).
  RBS returns empty-dict `void_*` replies and async no-replies; BSService
  domain table/BKSHIDServices/remote-view-events and BSXPC peer classification
  are present; window helper services remain safe/default stubs. Under
  launchd, real `runningboardd` with a scratch MachServices plist stays alive
  in its run loop at 300/345 s dumps (`0x325` listener forwarding succeeds, no
  `0x44e` assertions; real RBS traffic is still synthetic because the live
  listener is not preferred/routed). WindowServer under launchd hits
  activation `EPERM` for `com.apple.backboard.hid-services.xpc` (scratch plist
  lacks that MachServices declaration) then libxpc `0x44e`/SIGABRT; still no
  launchd capture. Open blockers: GPU command execution/rasterization for real
  pixels, WindowServer/display manager session completeness, IOGPU
  `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue wakeups and resource
  client-shared mappings, WindowServer launchd BackBoard/SpatialConnect
  MachServices/completeness, live runningboardd vs synthetic RBS routing,
  BSXPC completeness, session/DisplayManager. There is still no real display
  controller, WindowServer compositor pixels, complete Metal device/command
  execution, or GUI stack.
- launchd/full boot: `launchd --init` early boot/LaunchDaemon control plane is
  implemented; release boot previously reached `Early boot complete` in
  ~3.5–4 minutes (boot perf still slow), and a short launchd check after the
  workloop fixes passed `dirs_cleaner` to `init-exclavekit` with no exception.
  A **trial-factors gap remains after `init-exclavekit`**. Top-level PID
  reservation, full CheckIn job-export dictionaries, KeepAlive/on-demand,
  LaunchAgents/GUI activation, and MachServices handoff (including WindowServer
  BackBoard) remain incomplete.
- VFS: read-only base tree + Data overlay (firmlinks, metadata/xattr sidecars);
  synthetic `/dev`, disks/volumes/mounts and APFS statfs; no real APFS content,
  fixed mount table, copy-not-COW `copyfile`/`clonefile`, many validation
  stubs. Networking is loopback-only shared via broker with a simplified TCP
  (no external network/DNS/routing hardware). Fork snapshots are full copies
  (no guest COW; capped 1 GiB); PTY state per-worker. Code signing/AMFI/audit/
  sandbox policy are synthetic/permissive. Linux host shared-memory/COW
  backend is not implemented (falls back to private cache mappings).
- Guest memory isolation is young and unaudited; do not weaken page-table/
  permission checks. See [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for the full list.

## Verified pitfalls

- **psynch owner hint vs waiter id.** `psynch_mutexwait(mutex, mgen, ugen,
  tid, flags)`'s `tid` is an owner hint observed by libpthread, not the calling
  thread. Use the actual current kernel thread as waiter/owner identity;
  treating the hint as the caller made unrelated waiters look recursive and
  produced synthetic `EDEADLK`/retry spins. In blocking mode, mutexwait must
  wait for a real prepost or `psynch_mutexdrop` wake rather than synthesizing
  a free grant/`EDEADLK`; preserve the legacy non-blocking behavior only for
  single-threaded kernel tests. `psynch_cvwait` performs internal mutexdrop
  semantics (release cached owner, bump `ugen`/drop counters, wake next mutex
  waiter or prepost, scan waits); cv signal/broadcast wake/prepost waiters and
  scan waits. Tests: `kernel/src/tests_waits.rs`.
- **Diagnostic dumps:** `MACSANDBOX_DUMP_STATE_AT_MS` / `_PID` watchdog runs
  only when `AT_MS` is set; the dump formats while holding the kernel lock and
  prints to stderr. Keep it opt-in and avoid adding default stderr noise in
  tests/probes. Committed in `a315d63`.
- **xpcproxy/SETEXEC and `NOTE_EXEC`:** the `SETEXEC` syscall did not return
  `EPERM`; real `runningboardd` previously exited 1 because
  `/private/var/tmp/windowserver` was missing (fixed in VFS) and launchd
  missed `EVFILT_PROC` `NOTE_EXEC` across workers (fixed in runtime/kernel
  propagation). Standalone `runningboardd` exits 0; under launchd with a
  scratch MachServices plist (`com.apple.runningboard`,
  `com.apple.runningboard.resource_notify`) it stays alive in its run loop at
  300/345 s dumps (`0x325` listener forwarding succeeds, no `0x44e`
  assertions). Real RBS traffic is still synthetic because the live
  `runningboardd` listener is not preferred/routed yet. WindowServer under
  launchd hits activation `EPERM` for `com.apple.backboard.hid-services.xpc`
  (scratch plist lacks that MachServices declaration; BackBoard/SpatialConnect
  MachServices completeness remains open), then libxpc `0x44e`/SIGABRT.
- **`mach_msg2` vectors and `MADV_ZERO`:** vector-mode sends preserve the
  packed header in registers, up to two `mach_msg_vector_t` entries (size from
  `vec[0].msgv_send_size`, receive sizes/pointers from vector 0) and
  aux-vector zero-memory-size messages; this fixed the runningboardd firehose
  BUG `518` and WindowServer libdispatch BUG `8110`/`0x10000010`. `madvise`
  `MADV_ZERO` must actually zero page-aligned ranges (or return `ENOTSUP` for
  the guest's `bzero` fallback) — no-op success left stale xzone heap chunks
  (probe67 crash at `0x4e414141`).
- **Bootstrap XPC lifetime/listeners:** `0xcb`/`0xcc` create-service/register2
  are handled; successful check-ins pin the service receive right across
  immediate guest release (persisted in fork snapshots); standalone unhandled
  two-way routines return `BOOTSTRAP_NOT_SUPPORTED` CPX replies (one-way
  accepted); `0x325` listener check-ins forward to a published launchd root,
  preserving standalone unknown-service replies.
- **WindowServer/Metal state and probe102 capture:** standalone WindowServer
  passes synthetic helper checks + RBS handshake (probe58 confirmed reply
  consumed), and with the clean-room `MacSandboxMetal` plugin from the Data
  overlay passes the 30 s Metal wait (probes 63/64 confirm timeout abort
  without it). Probe79 stayed alive through 180 s dumps and reached Metal
  command-queue setup (`+[MTLCommandQueueDescriptor allocWithZone:]`) after
  the `MADV_ZERO` fix. Probe102 verifies IOMFB display swap + PPM capture:
  `ws-probe102-capture` contains `latest.ppm`, `frame-000001.ppm`,
  `frame-000002.ppm` (2,764,816 bytes each, P6 1280x720), sidecar
  `swap_end id=1 surfaces=[4,0,0,0]`, display submit `token=1
  surface=Some(4) -> Ok`, `refresh seq=1` files, second swap `id=2` cycling.
  Captured frames are **black** because synthetic Metal/IOGPU accepts command
  encoding/commit but does no GPU rasterization. RGhA 64-bit half-float
  IOSurfaces convert/compose to BGRA8 (`35bb6a5`); scalar FP16
  `FCMP`/`FCMPE` is translated (`282357f`); synthetic `default.metallib`
  placeholder exists under virtual QuartzCore framework resources (`ae139b4`).
  Plugin trust only covers Data-overlay plugin paths (`Library/GPUBundles`,
  `/System/Library/Extensions`).
- **IOKit plist types matter.** `iokit::plist::Value` is a limited subset
  (`Null/Bool/Integer/Real/Date/String/Data/Array/Dictionary`; parser handles
  OSerialize `d3 00 00 00`, CF `bplist00`, and XML; no UIDs/sets/keyed
  archives). Registry `canvas-width`/`canvas-height` on `arm-io` are
  little-endian u32 **`Value::Data`** (guest reads via `CFDataGetBytes`), not
  integers; `device_type`/`compatible` on IODeviceTree entries are `Data`
  bytes (NUL-separated lists in places). IOMobileFramebuffer service properties
  use `Value::Integer` for canvas dimensions. Don't change a property's plist
  type without checking guest consumers/tests.
- **Firehose head positions:** in the synthetic syslog firehose buffer, the
  producer heads at offsets `0x140`/`0x180` are **16-bit wrapping ring
  positions**; the bank's monotonic acknowledged/flushed counters at
  `0x1d0`/`0x1e8` are 64-bit. Extend wrapped deltas onto those 64-bit
  counters (see `tests_syslog.rs::kernel_firehose_positions_acknowledge_ring_heads`);
  slots begin at `0x1000` with `0x1000`-byte slots and buffers are at least
  two slots. Do not treat heads as byte offsets or overwrite the 64-bit bank
  counters.
- **WebKit:** `thread_selfusage` returns synthetic non-zero timebase ticks
  because WebKit asserts on zero; don't "simplify" it to 0.
- **Tracing is slow:** per-line flushed stderr + optional frame walk; always
  redirect and cap when debugging, and never run full trace in tests by
  default.
- **Capture host:** `--display-capture` is only honored by the process that
  starts/hosts the Mach broker; joining an existing data-dir broker warns and
  ignores it. `--display-capture-keep 0` keeps no numbered frames (only
  `latest.*`).
- **Host paths:** `<main>` must be a host path (e.g. `<root>\bin\ls`), not a
  guest path; guest args after `<main>` are opaque. Probe tests hardcode
  `D:\macos\storage\...` and skip if absent (see above); don't assume they ran
  just because a test binary passed.

## Git, staging, cherry-pick and audit rules

- Treat the repo as shared work: never `reset --hard`, `clean -fd`, discard
  staged/unstaged changes, or amend/rewrite others' commits unless explicitly
  asked. Inspect `git status` / `git diff` / `git diff --cached` before editing
  overlapping files (many `tests_*.rs` and lib registrations are shared).
- Stage explicit paths only (`git add <files>`), not `git add -A`; before
  committing, run the CI guard equivalent:
  `git ls-files | grep -E '^(docs/|storage/|target/)|(^|/)ref/|\.(ipsw|dmg|dylib|dll|exe|lib|pdb|o|obj)$'`
  and confirm no Apple binaries/plists/extracted artifacts/scratch files or
  generated `*.macho` are staged. `docs/`, `storage/`, `target/` are ignored;
  keep internal notes out of commits.
- Keep changes narrow and consistent with surrounding style; include tests
  for behavior changes and keep `Cargo.lock` in sync when manifests change.
  Do not commit build outputs or scratch probes; put scratch under
  `D:\macos-wt\tmp-main` or host temp.
- **Cherry-picks/ports:** cherry-pick or re-apply commits cleanly against the
  current tree rather than reverting newer work; resolve conflicts by
  combining both intents, re-register any `mod tests_*;` entries in `lib.rs`,
  and re-run the affected crate tests + clippy after resolving. Never
  cherry-pick binary/extracted/storage content; check the resulting diff
  against the guard and clean-room rules.
- **Audit before handoff:** review `git diff --cached`/`git diff` for license
  headers, no upstream-derived code, no Apple artifacts or hard-coded
  personal/host paths in tracked files (test probe paths under `D:\macos\...`
  exist already; avoid adding new host-specific dependencies), and run
  `cargo test --workspace --locked` plus the CI clippy command when feasible.
  Report any skipped/probe-gated tests and unresolved failures honestly.

## Current repo state (2026-12-31)

- Local `main` is at `4421dca` (`kernel: add opt-in diagnostic stack walking`),
  with new local commits after `11404ad`: `35bb6a5` (gpu-core RGhA half-float
  surfaces + BGRA8 composition), `282357f` (Dynarmic scalar FP16
  FCMP/FCMPE), `ae139b4` (Metal command-buffer/encoder synchronous completion,
  IOGPU real requested resource size `0x48`, opt-in IOKit trace, VFS
  synthetic `default.metallib` placeholder → swap capture), `4421dca`
  (`MACSANDBOX_DUMP_STACKS`). Earlier chain through `11404ad` includes
  `6c1a12f` (vector `mach_msg2` headers/aux), `0b82af0` (standalone XPC error
  replies), `72c57ca` (VFS writable synthetic dirs), `207005b`/`ccd9812`/
  `810621b`/`e73e542`/`c88046e`/`f23ec7d`/`ae1dc0d`/`2ca3b1e`/`d381573`, plus
  `a315d63` and earlier chain.
- The working tree has pending documentation edits (`README.md`,
  `KNOWN_ISSUES.md`, plus untracked `AGENTS.md`/`CLAUDE.md`/`HANDOFF.md`) and
  temporary trace instrumentation in `crates/cli/src/main.rs` and
  `crates/kernel/src/syscalls/time.rs`; no Metal/IOGPU/MADV/display code
  remains uncommitted. Final full workspace tests and CI clippy on `4421dca`
  passed (one unrelated acquisition timing test was rerun and passed). Check
  `git status`/`git diff` and preserve unrelated user changes.
- `README.md` and `KNOWN_ISSUES.md` are the public-facing docs; `HANDOFF.md`
  tracks finished work, remaining blockers (GPU command execution/
  rasterization for real pixels, WindowServer/display manager session
  completeness, launchd BackBoard/SpatialConnect MachServices/completeness,
  live runningboardd vs synthetic RBS routing, IOGPU RESOURCE_CREATE_IOSURFACE/
  VNIO/IODataQueue wakeups and client-shared mappings, BSXPC completeness,
  full workspace tests/clippy) and TODO. Display swap + PPM capture is verified
  (probe102; black frames).

## Navigation quick-start

1. [README.md](README.md) — purpose, requirements, Dynarmic + workspace build,
   CLI flags/env, verified commands, crate table.
2. [KNOWN_ISSUES.md](KNOWN_ISSUES.md) — security model, runtime/process/IPC
   limits, VFS, synthetic services, real-binary status, build notes.
3. [HANDOFF.md](HANDOFF.md) — current status, finished work, remaining
   full-macOS-boot gaps, prioritized TODO, probe commands.
4. `crates/kernel/src/lib.rs` + `syscalls/mod.rs` — syscall dispatch and ABI;
   `ports.rs`, `memory.rs`, `wait.rs`, `sync/`, `signals.rs`, `diagnostics.rs`.
5. `crates/runtime/src/lib.rs` → `display_sidecar.rs`, `mach_broker.rs`,
   `process_host.rs`, `shared_cache.rs`, `threads.rs` for worker/broker/display
   behavior and the state-dump watchdog.
6. `crates/iokit/src/` (`registry`, `mig`, `iomfb`, `iogpu`, `plist`) and
   `crates/gpu-core`/`crates/gpu` for IOKit/GPU/display.
7. `crates/cli/src/main.rs` — `macsandbox-run` flags, env, broker discovery,
   worker setup; tests in `crates/cli/src/tests_*.rs` and `crates/cli/tests/`.
8. `.github/workflows/ci.yml` — authoritative guard, test and clippy gates.
9. `crates/vfs/src/` — data overlay, virtual files, disks/volumes, net stack,
   broker.
10. Internal (ignored, local only) docs: `docs/ARCHITECTURE.md`,
    `docs/BUILDING.md`, `docs/LAUNCHER.md`, `docs/ACQUISITION.md`,
    `docs/UNPACK.md`, `docs/OPEN_ITEMS.md` — useful background but partially
    stale relative to README.
