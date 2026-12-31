# macsandbox — HANDOFF

> **Clean-room note:** this document describes only our own code/architecture,
> host commands, and observed guest call/result facts. It contains no Apple
> binary contents, copied code, or disassembly.
>
> Status date: 2026-12-31.

## 0. TL;DR (current)

- **Baseline:** can boot real arm64 macOS CLI/daemon binaries, launchd PID 1
  early boot/LaunchDaemon control plane, synthetic IOKit/IOGPU/notifyd/
  OpenDirectory/SecurityServer services, and a host software display sidecar
  with `--display-capture` PPM/PNG output.
- **Display swap + PPM capture milestone (probe102):** WindowServer now issues
  IOMFB swap transactions end-to-end. `ws-probe102-capture` contains
  `latest.ppm` and `frame-000001.ppm` (and `frame-000002.ppm`), each
  **2,764,816 bytes**, **P6 1280x720**. Sidecar log:
  `swap_end id=1 surfaces=[4,0,0,0]`, display submit
  `token=1 surface=Some(4) -> Ok`, `refresh seq=1` files, then a second swap
  `id=2` cycling. Frames are currently **black** because the synthetic
  Metal/IOGPU accepts command encoding but performs no GPU rasterization; the
  display pipeline from `SWAP_BEGIN`/`SWAP_END` through the sidecar to PPM
  capture works.
- **Latest commits in local `main` (after `11404ad`, HEAD `4421dca`):**
  - `35bb6a5` `gpu-core`: RGhA 64-bit half-float IOSurface geometry/validation
    and half-float → BGRA8 row/scanout composition with tests
  - `282357f` Dynarmic: scalar FP16 `FCMP`/`FCMPE` translation
  - `ae139b4` synthetic Metal/display completion: clean-room Metal command
    buffer/encoder classes with synchronous completion handlers, IOGPU real
    new-resource requested size at offset `0x48` (legacy `0x18` fallback),
    opt-in synthetic IOKit tracing, VFS synthetic `default.metallib`
    placeholder — enables WindowServer display swaps and PPM capture
  - `4421dca` kernel diagnostics: opt-in `MACSANDBOX_DUMP_STACKS`
    frame-pointer stack words on diagnostic thread lines
  - Final full workspace tests (`cargo test --workspace --offline --locked`)
    and CI clippy on `4421dca` passed (the first parallel run hit one
    unrelated acquisition timing flake; the single rerun and full rerun both
    passed).
- **Earlier committed baseline:** `16619b3` (psynch), `e7011ac`
  (display/`gpu-core`/IOMFB), `be5a55c` (ulock/workloop/`mk_timer`/ports),
  `fae1e3c` (launchd `NOTE_EXEC`/VFS WindowServer temp dir), `7400e55`
  (runtime IOKit bridge/synthetic WindowServer services/BSBService/RBS),
  `a315d63` (diagnostics), and the `a315d63..11404ad` chain:
  - `72c57ca` VFS writable synthetic Data-root directories
  - `207005b` clean-room `MacSandboxMetal` bundle layout/trust test
  - `ccd9812` `AppleDisplayManager` user-client model
  - `6c1a12f` packed `mach_msg2` vector header/aux-vector preservation
  - `0b82af0` standalone unhandled bootstrap XPC error replies
  - `810621b` XPC bootstrap create-service/register2 (`0xcb`/`0xcc`)
  - `e73e542` bootstrap service receive-right pinning across guest release
  - `c88046e` timesync nil sync-entity reply shape test
  - `f23ec7d` forward `0x325` listener check-ins to published launchd root
  - `ae1dc0d` clean-room ObjC `MacSandboxMetal` plugin bundle +
    `semaphore_destroy` kobject MIG 3419
  - `2ca3b1e` clippy fix in XPC listener test
  - `d381573` expanded IOGPU user-client command/resource contract
  - `11404ad` `MADV_ZERO` implementation + local bootstrap combined send+receive
- **WindowServer history:** `6c1a12f` fixed the runningboardd firehose BUG
  `518` and WindowServer libdispatch BUG `8110`/`0x10000010`. With the
  clean-room `MacSandboxMetal` plugin standalone WindowServer passed the 30 s
  Metal wait (probes 63/64 confirm the SkyLight Metal timeout abort without
  it); probe79 stayed alive through 180 s dumps and reached Metal
  command-queue setup. Probe67's `0x4e414141` crash was a stale xzone heap
  chunk from no-op `madvise(MADV_ZERO)`, fixed by `11404ad`. Probe102 now
  completes swap/capture (black frames; no rasterization yet).
- **RunningBoard / launchd:** with a scratch plist whose MachServices declare
  `com.apple.runningboard` and `com.apple.runningboard.resource_notify`, real
  `runningboardd` under launchd has `0x325` listener check-in forwarding
  succeed, no `0x44e` assertions, and stays alive in its run loop at 300/345 s
  dumps. Real RBS traffic is still synthetic (the live `runningboardd`
  listener is not preferred/routed yet). WindowServer under launchd still
  hits launchd activation `EPERM` for `com.apple.backboard.hid-services.xpc`
  (scratch WindowServer plist lacks a MachServices declaration), followed by
  libxpc `0x44e`/SIGABRT. Release launchd boot previously reached `Early boot
  complete` in ~3.5–4 minutes with a trial-factors gap after
  `init-exclavekit`; a short check after the workloop fix passed
  `dirs_cleaner` to `init-exclavekit` with no exception.
- **Remaining top work:** GPU command execution/rasterization to render actual
  pixels (frames are black); WindowServer/display manager session
  completeness; launchd BackBoard/SpatialConnect MachServices/completeness;
  live `runningboardd` vs synthetic RBS routing; IOGPU
  `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue wakeups/client-shared
  mappings; BSXPC completeness; full workspace tests/clippy.
- **Repo state:** code commits through `4421dca` are in local `main`;
  documentation edits (`README.md`, `KNOWN_ISSUES.md`, plus untracked
  `AGENTS.md`/`CLAUDE.md`/`HANDOFF.md`) are pending commit. The only other
  working-tree changes are temporary trace instrumentation in
  `crates/cli/src/main.rs` and `crates/kernel/src/syscalls/time.rs` (clean
  before finalizing). See §1.

## 1. Repo / branch / worktree state (verified 2026-12-31)

- Working copy: `D:\macos`, branch `main`, HEAD `4421dca`
  `kernel: add opt-in diagnostic stack walking`. The latest commits
  `35bb6a5` → `282357f` → `ae139b4` → `4421dca` are in local `main` after
  `11404ad`; the earlier chain through `11404ad` is listed in §0/§2.
- Working tree: modified `README.md`, `KNOWN_ISSUES.md`; untracked `AGENTS.md`,
  `CLAUDE.md`, `HANDOFF.md` (documentation edits pending commit). Also
  modified `crates/cli/src/main.rs` and `crates/kernel/src/syscalls/time.rs`
  for temporary trace instrumentation (not for commit as-is). No display/
  Metal/IOGPU/MADV code remains uncommitted. Re-check `git status`/
  `git diff` before relying on this note.
- Two stashes exist (`launchd hardening wip`; stray notifyd edits). Many
  older worktrees exist under `D:\macos-wt\...` and the OpenCode worktree
  path, including `D:\macos-wt\launchdfullboot` (`launchd-full-boot` @
  `d4aadc4`) and `D:\macos-wt\windowserver-display` (`windowserver-display` @
  `775bf17`); verify whether older branch work is already present before
  reusing it.

## 2. What is finished / committed

### 2.1 Committed baseline on `main` (documented in README/KNOWN_ISSUES)

- Loader/JIT/runtime: arm64 Mach-O + fat/arm64e, dyld shared cache unslid
  mapping, COW shared cache on Windows, multi-threaded guest runtime,
  fork/vfork/exec/posix_spawn/wait, scheduler-parked waits, signals/job
  control/TTY/PTY, JIT memory isolation (4 KiB page table), LSE/LSE2/PAC/
  timebase fallbacks.
- Cross-worker brokers: VFS/process broker, Mach IPC broker (rights,
  dispositions, port sets, trailers/audit tokens, OOL memory/ports,
  vouchers/reply ports, shared-memory entries and IOSurface backings),
  loopback IPv4/IPv6 TCP/UDP + ICMP/raw/interface sysctls.
- Kernel/VFS: BSD filesystem/process/credential calls, Data-root overlay,
  APFS synthetic volumes/mount table, `/dev`/disks/statfs/xattrs/ACLs stubs,
  virtual `/etc`, FeatureFlags plists, terminfo/file magic assets, shared
  folders read-only.
- Synthetic services: IOKit registry/platform/power/IOGPU user client,
  notifyd, syslog/os_log capture (firehose ring + host log sink),
  cfprefsd opt-in (`--cfprefsd`), bootstrap/XPC control plane, launchd PID 1
  early boot/LaunchDaemon activation + `launchctl` control plane,
  OpenDirectory/libinfo, SecurityServer stubs, synthetic dirhelper etc.
- Launcher/CLI: `macsandbox-run` flags including `--display-capture <dir>`,
  `--display-capture-format ppm|png`, `--display-capture-keep <n>`,
  `--standalone-bootstrap`, `--data-dir`, `--init`, `--cfprefsd`, `--config`,
  `--network`, `--trace`; host display sidecar
  (`runtime/src/display_sidecar.rs`) over shared IOSurface backing with fixed
  1280x720 BGRA software presentation and PPM/PNG capture; `crates/gpu-core`
  split out of `crates/gpu` as the shared clean-room display model (MIT).

### 2.2 psynch blocking-wait fixes (committed `16619b3`)

Files: `crates/kernel/src/sync/psynch.rs`, tests in
`crates/kernel/src/tests_waits.rs`.

- **`psynch_mutexwait`:** the `tid` argument is an owner hint observed by
  libpthread, not the calling thread id. The kernel uses the actual current
  thread for waiter identity/ownership; treating the hint as the waiter made
  unrelated waiters look recursive and caused synthetic `EDEADLK`/retry spins.
- **Blocking mode:** waits for a real prepost or `psynch_mutexdrop` wake
  instead of synthetically granting a free mutex or returning `EDEADLK`.
  Legacy non-blocking behavior is retained for single-threaded kernel tests.
- **`psynch_cvwait`:** performs internal mutexdrop semantics
  (`release_mutex_for_cv`) — clears cached owner, increments `ugen`/drop
  counters, wakes the next mutex waiter or records a preposted unlock, and
  scans waits. `psynch_cvsignal`/`psynch_cvbroad` wake/prepost waiters and
  scan waits.
- **Tests:** `psynch_mutex_and_cv_waits_block_and_wake`,
  `psynch_mutexwait_owner_hint_is_not_waiter_identity`,
  `psynch_cvwait_releases_mutex_and_wakes_mutex_waiter`.

### 2.3 Kernel ulock/workloop/`mk_timer`/port fixes (committed `be5a55c`)

Files: `crates/kernel/src/sync/ulock.rs`, `sync/kqueue.rs`,
`sync/timer.rs`, `ports.rs`, `wait.rs`, `tests_foundationfix.rs` (plus tests
in `tests.rs`/`tests_waits.rs`).

- **Workloop `SYNC_WAIT` lost-wake fix** and **libdispatch cleanup regression
  fix** landed; workloop tests in `tests_foundationfix.rs`.
- **ulock fixes:** wait ownership/refresh and wake handling updated.
- **`mk_timer` waits** and **guarded-port lifetime** fixes landed.
- Earlier worker verification: kernel test suite passed **488 tests**.

### 2.4 Runtime/kernel diagnostic state dump (committed `a315d63`; stacks `4421dca`)

Files: `crates/kernel/src/diagnostics.rs`, `crates/runtime/src/threads.rs`,
`crates/kernel/src/tests_diagnostics.rs`.

- `RuntimeShared::spawn_state_dump_watchdog` reads
  `MACSANDBOX_DUMP_STATE_AT_MS` (comma-separated wall-clock offsets in ms from
  runtime start) and spawns a host watchdog thread that locks the kernel and
  prints `Kernel::diagnostic_state_dump("watchdog <ms>ms")` to stderr at each
  offset. `MACSANDBOX_DUMP_STATE_PID` optionally restricts dumping to one
  guest pid.
- `Kernel::diagnostic_state_dump(label)` is a plain-text snapshot covering:
  `THREADS`, `PROCESSES`, `WAITS`, `ULOCKS`, `PSYNCH` (mutexes, cvs,
  rwlocks, recent events), `WORKQUEUE` (workers + pending requests),
  `KQUEUES` (fd/workloop/workq queues, workloop state, knotes), `PORTS`
  (pending Mach messages/ports), `SYNTHETIC XPC` (reply ports/deferred
  replies) and `IOKIT` summary.
- `4421dca`: `MACSANDBOX_DUMP_STACKS` appends frame-pointer stack words to
  diagnostic thread lines (`[stack] tid=... <pc> <- ...`).
- Test: `diagnostic_state_dump_includes_all_subsystems` asserts the section
  headers and main thread record.

### 2.5 Display / Metal / IOKit work (committed)

Files/commits: `e7011ac` (display stack), `7400e55` (runtime bridge +
synthetic services), `ccd9812` (`AppleDisplayManager`), `207005b`/`ae1dc0d`
(clean-room Metal plugin bundle + loader/trust tests), `d381573` (IOGPU),
`72c57ca` (writable synthetic Data-root dirs), `35bb6a5` (RGhA half-float →
BGRA), `282357f` (scalar FP16 compares), `ae139b4` (command path to swap
capture).

- `crates/gpu-core`: `display` (fixed 1280x720 BGRA mode, scanout, cursor),
  `pipe` (display-pipe transaction queue), `presenter`, `surface`;
  re-exported by `crates/gpu`.
- `35bb6a5`: `surface`/`presenter` validate 64-bit half-float RGhA IOSurface
  geometry (8 bytes/pixel), convert half-float rows/pixels to BGRA8 and
  compose into the fixed BGRA8 scanout; tests cover half-float geometry,
  pixel conversion and composition.
- `crates/iokit/src/iomfb.rs` + `mig.rs`: synthetic
  `IOMobileFramebufferUserClient` state, observed selectors + synthetic
  extensions, mode/timing/scanout/cursor/brightness/power/canvas/memory-entry
  state, per-type notifications and async completion notifications (msg id
  53, type 150), `FramebufferEvent` emission in request order.
- `ccd9812`: synthetic `AppleDisplayManager` user-client model — single
  1280x720 display state with open/capabilities/allocation/mapping/
  display-wall/reconfig/rearrange selectors, bounded buffer parsing and error
  handling.
- `207005b`/`ae1dc0d`/`ae139b4`: clean-room `MacSandboxMetal.bundle` fixture
  (`mkfixture --metal-bundle`): generated ad-hoc signed arm64e `MH_BUNDLE`
  whose initializer creates Objective-C `MacSandboxMTLDevice` (subclass of
  `IOGPUMetalDevice` via public libobjc APIs, `featureProfile` 10,
  `conformsToProtocol:` true) plus clean-room Metal command-buffer/encoder
  classes with synchronous completion handlers, device/queue/resource/event
  handling. No Apple binary content or headers are used.
- `d381573`: expanded synthetic `IOGPUDeviceUserClient` contract — device
  config/shared-memory fields, device shmem create/destroy, notification
  queues create/destroy, fences/events (including late-eval), queue
  finalize/binding/QoS/background priority, batch submission bookkeeping,
  resource ABI layout and resource create/IOSurface/backing replace/group
  update/device assertion selectors, trace/config controls and fast-trap
  submission counters.
- `ae139b4`: IOGPU `NEW_RESOURCE` reads the real requested resource size at
  offset `0x48` (legacy `0x18` fallback); opt-in synthetic IOKit tracing via
  `MACSANDBOX_TRACE_SYNTHETIC`/`MACSANDBOX_TRACE_IOKIT` (capped by
  `MACSANDBOX_TRACE_MAX`); VFS provides synthetic QuartzCore
  `default.metallib` placeholder paths so CoreAnimation/Metal setup proceeds
  on stripped probe roots.
- `282357f`: vendored Dynarmic scalar FP16 `FCMP`/`FCMPE` translation
  (converts half operands to single precision for the compare) needed by
  WindowServer/Metal display setup.
- `72c57ca`: VFS materializes standard writable synthetic Data-root
  directories (including `/private/var/tmp/windowserver`) and treats virtual
  Data-volume directories as writable when an overlay is attached.
- `crates/runtime/src/mach_broker.rs`: bridges IOKit traps and drains IOMFB
  events into `DisplaySidecar` (`set_mode`, `set_panel_power`, `set_scanout`,
  `set_cursor_image`, `move_cursor`, transactions, `refresh`); prefers real
  checked-in helper providers before synthetic fallback for the helper set.
- `crates/kernel/src/window_services.rs`: synthetic helper services
  (`com.apple.timesync.expositor`, `com.apple.hidpreferenceshelper`,
  `com.apple.iohideventsystem`/backboard HID fallback, `com.apple.analyticsd`,
  `com.apple.systemstatus`, `com.apple.runningboard`) with schema-shaped XPC/
  NSXPC replies; RBS `void_*` returns empty dictionaries and async messages
  get no reply; BSService domain table/BKSHIDServices/remote-view-events and
  BSXPC peer classification added; timesync keeps its schema-valid nil
  sync-entity reply shape (`c88046e`).
- **Current WindowServer status (probe102):** WindowServer issues IOMFB swap
  transactions; `ws-probe102-capture` contains `latest.ppm`,
  `frame-000001.ppm` and `frame-000002.ppm` (2,764,816 bytes each, P6
  1280x720). Sidecar log: `swap_end id=1 surfaces=[4,0,0,0]`, display submit
  `token=1 surface=Some(4) -> Ok`, `refresh seq=1` files, then swap `id=2`
  cycling. Frames are black because the synthetic Metal/IOGPU accepts command
  encoding but does no GPU rasterization; the display pipeline from
  `SWAP_BEGIN`/`SWAP_END` through the sidecar to PPM capture is working
  end-to-end.

### 2.6 Mach / VM / bootstrap-XPC fixes (committed)

Commits `6c1a12f`, `0b82af0`, `810621b`, `e73e542`, `f23ec7d`, `ae1dc0d`,
`2ca3b1e`, `11404ad`.

- **`6c1a12f` vector `mach_msg2`:** vector-mode sends carry up to two
  `mach_msg_vector_t` entries; the packed header stays in registers and
  `msgh_size` comes from `vec[0].msgv_send_size`; receive sizes/pointers from
  vector 0 and aux-vector zero-memory-size messages are handled. Fixed the
  runningboardd firehose BUG `518` (`MACH_SEND_INVALID_HEADER`) and the
  WindowServer libdispatch BUG `8110`/`0x10000010`.
- **`0b82af0` standalone XPC:** unhandled two-way bootstrap routines return a
  schema-valid `BOOTSTRAP_NOT_SUPPORTED` CPX error reply instead of
  `MACH_SEND_INVALID_DEST`; one-way routines are accepted (avoids poisoning
  libxpc's shared pipe).
- **`810621b` create-service/register2:** handles `0xcb`/`0xcc` with request
  port parsing, `bootstrap_parent` port shape, deterministic instance UUIDs,
  duplicate-service errors and schema-valid check-in error replies.
- **`e73e542` receive-right pinning:** successful bootstrap check-ins pin the
  service receive right so an immediate guest receive-right release does not
  tear down the provider/emit `port_died`; flag persists in fork snapshots.
- **`f23ec7d` listener check-in forwarding:** routine `0x325` listener
  check-ins (for example `com.apple.runningboard`/`resource_notify`) forward
  to launchd when a real root bootstrap is published, preserving standalone
  unknown-service replies.
- **`ae1dc0d` kobject MIG 3419:** `semaphore_destroy` implemented so SkyLight
  cleanup succeeds after Metal discovery.
- **`11404ad` `MADV_ZERO` + local bootstrap:** page-aligned `MADV_ZERO`
  ranges are zeroed (or `ENOTSUP` so xzone uses its `bzero` fallback) instead
  of no-op success that left stale freed heap data; local-bootstrap combined
  send+receive path fixed with regression coverage.

### 2.7 launchd / xpcproxy / `runningboardd` status

Commits `fae1e3c` (VFS temp dir, `NOTE_EXEC` reporting, probe logs),
`7400e55` (runtime/kernel propagation + services), `72c57ca`, `f23ec7d`.

- **xpcproxy / SETEXEC diagnosis (earlier):** the `SETEXEC` syscall did
  **not** return `EPERM`. Real extracted `runningboardd` previously exited 1
  because `/private/var/tmp/windowserver` was missing (fixed in
  `crates/vfs/src/virtual_files.rs`/`72c57ca`) and launchd missed
  `EVFILT_PROC` `NOTE_EXEC` across workers (fixed in runtime/kernel
  `process_host.rs`/`process.rs`/`syscalls/process.rs` with
  `tests_process.rs`). Standalone extracted `runningboardd` exits 0.
- **Under launchd (current):** with a scratch plist whose MachServices declare
  `com.apple.runningboard` and `com.apple.runningboard.resource_notify`,
  `0x325` listener check-in forwarding succeeds, there are no `0x44e`
  assertions, and `runningboardd` stays alive in its run loop at 300/345 s
  state dumps. Real RBS traffic is still handled by the synthetic RBS handler
  (the live `runningboardd` listener is not preferred/routed yet).
- **WindowServer under launchd:** hits launchd activation `EPERM` for
  `com.apple.backboard.hid-services.xpc` because the scratch WindowServer
  plist lacks that MachServices declaration, then libxpc `0x44e`/SIGABRT;
  still no swap/capture under launchd. BackBoard/SpatialConnect MachServices
  activation/completeness remains open.
- **launchd early boot:** release boot previously reached
  `Early boot complete` in roughly **3.5–4 minutes** (boot performance still
  slow), with a trial-factors gap after `init-exclavekit`. A short launchd
  check after the workloop fix passed `dirs_cleaner` to `init-exclavekit`
  with no exception. Full early-boot re-verification after the latest fixes is
  still pending.

## 3. Verification state & evidence

### 3.1 What is currently established

- **Committed/in local main:** full chain through `4421dca` (latest four
  commits `35bb6a5`, `282357f`, `ae139b4`, `4421dca` in local `main` after
  `11404ad`). See §0/§1.
- **Tests:** earlier kernel suite worker check passed **488 tests**; final
  `cargo test --workspace --offline --locked` and CI clippy on `4421dca`
  passed (one parallel acquisition timing test was rerun and passed).
- **Display swap + capture (probe102, verified):**
  - WindowServer issues IOMFB swap transactions.
  - `ws-probe102-capture`: `latest.ppm`, `frame-000001.ppm`,
    `frame-000002.ppm` each 2,764,816 bytes, P6 1280x720.
  - Sidecar log: `swap_end id=1 surfaces=[4,0,0,0]`, display submit
    `token=1 surface=Some(4) -> Ok`, `refresh seq=1` files, second swap
    `id=2` cycling.
  - Frames are black: synthetic Metal/IOGPU accepts command encoding but
    executes no GPU rasterization; the display pipeline from
    `SWAP_BEGIN`/`SWAP_END` through the sidecar to PPM files works.
- **WindowServer / Metal history:** `6c1a12f` fixed runningboardd firehose
  BUG `518` and WindowServer libdispatch BUG `8110`/`0x10000010`. Probes 63/64
  confirmed the 30 s SkyLight Metal timeout without the plugin; with the
  clean-room `MacSandboxMetal` plugin standalone WindowServer passes the 30 s
  wait. Probe67's `0x4e414141` crash was a stale xzone heap chunk from no-op
  `MADV_ZERO` (fixed `11404ad`). Probe79 stayed alive through 180 s dumps and
  reached Metal command-queue setup (`+[MTLCommandQueueDescriptor
  allocWithZone:]`). Probe102 reached swap capture after `35bb6a5`,
  `282357f`, `ae139b4`.
- **RunningBoard / launchd probes:** real `runningboardd` under launchd with
  the scratch MachServices plist has `0x325` listener forwarding succeed, no
  `0x44e` assertions, and stays alive in the run loop at 300/345 s dumps.
  WindowServer under launchd hits activation `EPERM` for
  `com.apple.backboard.hid-services.xpc` and libxpc `0x44e`/SIGABRT. Real RBS
  traffic remains synthetic (live listener not preferred/routed yet).
- **launchd early boot:** previously reached `Early boot complete` in
  ~3.5–4 min; trial-factors gap remains after `init-exclavekit`; short check
  after workloop fix passed `dirs_cleaner` to `init-exclavekit` without an
  exception.
- **Not yet verified / still pending:**
  - GPU command execution/rasterization; captured frames are black (no
    compositor/GPU pixels yet).
  - WindowServer/display manager session completeness; WindowServer under
    launchd BackBoard/SpatialConnect MachServices activation/completeness.
  - Live `runningboardd` RBS routing vs synthetic replies; BSXPC completeness.
  - IOGPU `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue completion/port
    wakeups and resource client-shared mappings.
  - Documentation commit (working tree); the stat-only `cli/main.rs` and
    `syscalls/time.rs` entries have no content diff.

### 3.2 Finalization checklist

- [x] Record psynch/workloop/diagnostics/display/launchd/XPC/IOGPU/MADV
      commits through `11404ad`.
- [x] Record latest local-main commits `35bb6a5` (RGhA half-float → BGRA
      composition), `282357f` (FP16 `FCMP`/`FCMPE`), `ae139b4` (Metal
      command-buffer/encoder synchronous completion, IOGPU size `0x48`, IOKit
      trace, `default.metallib` placeholder), `4421dca`
      (`MACSANDBOX_DUMP_STACKS`).
- [x] Record probe102 display swap/capture milestone: `ws-probe102-capture`
      `latest.ppm`/`frame-000001.ppm`/`frame-000002.ppm` 2,764,816 bytes P6
      1280x720; `swap_end id=1 surfaces=[4,0,0,0]`, display submit
      `token=1 surface=Some(4) -> Ok`, `refresh seq=1`, second swap `id=2`;
      black frames due to no GPU rasterization.
- [x] Record runningboardd under launchd staying alive with scratch
      MachServices plist (`0x325` forwarding, no `0x44e`, 300/345 s dumps) and
      WindowServer under launchd BackBoard activation `EPERM`/`0x44e` SIGABRT.
- [x] Update `README.md`/`KNOWN_ISSUES.md`/`AGENTS.md`/`HANDOFF.md` from the
      verified state (docs pending commit).
- [ ] GPU command execution/rasterization to render non-black/compositor
      pixels; keep display swap/PPM capture working.
- [ ] WindowServer/display manager session completeness; launchd
      BackBoard/SpatialConnect MachServices activation/completeness.
- [ ] Route live `runningboardd` RBS traffic instead of synthetic replies;
      complete BSService/BSXPC semantics.
- [ ] IOGPU `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue completion/port
      wakeups and resource client-shared mappings.
- [x] Run full workspace tests and CI clippy with `--offline --locked` and
      `TEMP`/`TMP=D:\macos-wt\tmp-main`; commit docs coherently.
- [ ] Re-verify full release launchd early boot/`init-exclavekit` trial
      factors after the latest fixes.

## 4. Known blockers / remaining work toward full boot + GUI

### 4.1 WindowServer / display / GPU / Metal

- **Display swap + capture is verified (probe102).** Remaining pixel blocker:
  **GPU command execution/rasterization** — the synthetic Metal/IOGPU accepts
  command encoding/commit and completes synchronously, but performs no GPU
  rasterization, so PPM frames are black (no compositor/GPU pixels yet).
- **WindowServer/display manager session completeness:** WindowServer and
  display-manager session state/services still need completion beyond the
  probe102 swap path (single-display `AppleDisplayManager` model exists, plus
  `35bb6a5`/`282357f`/`ae139b4` prerequisites).
- **IOGPU gaps:** `RESOURCE_CREATE_IOSURFACE`/VNIO completion/port wakeups
  (IODataQueue completion/port wakeups) and resource client-shared mappings
  remain incomplete relative to what WindowServer/Metal expects.
- **WindowServer under launchd:** launchd activation returns `EPERM` for
  `com.apple.backboard.hid-services.xpc` because the scratch WindowServer plist
  lacks that MachServices declaration, followed by libxpc `0x44e`/SIGABRT;
  BackBoard/SpatialConnect MachServices activation/completeness remains open
  and there is no launchd swap/capture yet.
- **Live RBS routing:** real RBS traffic is still synthetic; the live
  `runningboardd` listener is not preferred/routed yet even though
  `runningboardd` stays alive under launchd and `0x325` forwarding works.
- **BSService/BSXPC completeness:** BSService domain table/BKSHIDServices/
  remote-view-events and BSXPC peer classification exist, but full BSService/
  BSXPC semantics remain incomplete.
- **Session / DisplayManager:** session setup and broader DisplayManager
  services remain open.
- **Synthetic helpers:** `com.apple.timesync.expositor`,
  `hidpreferenceshelper`, `iohideventsystem`, BackBoard HID, `analyticsd`,
  `systemstatus`, `runningboard` remain stubs with schema-shaped safe
  replies; timesync has schema-valid nil sync-entity replies. Real display
  timing/HID/backboard semantics are absent.
- **WindowServer contracts still open:** launchd/MachServices handoff for its
  plist services (including BackBoard), real display timing/IOMFB user-client
  behavior, IOSurface/GPU/Metal/compositor requests, libxpc debug assertions,
  occasional `objc_bp_assist_cfg_np: 1`.

### 4.2 launchd / runningboardd / full system boot

- **Under launchd, real `runningboardd`** stays alive in its run loop at
  300/345 s dumps with the scratch MachServices plist (`com.apple.runningboard`,
  `com.apple.runningboard.resource_notify`); `0x325` listener check-in
  forwarding succeeds and there are no `0x44e` assertions. Standalone exits 0.
  Next: route real RBS traffic to the live listener instead of synthetic RBS.
- **WindowServer under launchd:** BackBoard MachServices activation `EPERM`
  (`com.apple.backboard.hid-services.xpc`) then libxpc `0x44e`/SIGABRT;
  BackBoard/SpatialConnect MachServices/completeness still open.
- Release boot previously reached `Early boot complete` in ~3.5–4 min; boot
  perf still slow. Trial-factors gap remains after `init-exclavekit`; short
  check after workloop fix passed `dirs_cleaner` to `init-exclavekit` with no
  exception. Re-run the full early-boot path after the latest fixes.
- Still missing/pending elsewhere:
  - top-level invocations default guest PID unless `--pid`; top-level PID
    reservation;
  - full CheckIn job-export dictionaries and remaining launchd control-plane
    routines (create-service/register2 now handled);
  - KeepAlive/on-demand lifecycle, LaunchAgents/GUI activation, MachServices
    check-in/lookup/handoff, `launchctl load` operations;
  - many probe-root services lack executables; `xpcproxy` can log
    `could not exec: 0` in some paths;
  - intermittent `objc_bp_assist_cfg_np: 1` (JIT exception kind 8).

### 4.3 System services / tools / root image gaps

- Synthetic services remain partial: OpenDirectory/libinfo (`dscl` can stall),
  SecurityServer/keychain/auth/ACLs not implemented (`/usr/bin/security`
  faults during init), cfprefsd XML-only, notifyd intermittent faults,
  logging `log show/stream` missing, configd/runningboardd credential and
  FeatureFlags/libdispatch edge cases, diskarbitration/IOKit media semantics.
- Missing VFS/resources commonly probed: `/etc/localtime`,
  `/var/db/timezone/zoneinfo/{UTC,posixrules}`, `/etc/asl.conf`,
  `/etc/asl/.noquota`, `/var/db/os_variant_override`, logging plists,
  `/var/run/syslog` unless syslogd runs; probe root may omit many `/sbin`/
  `/usr/libexec` helpers and `/usr/lib` (zsh modules).
- Networking loopback-only (no DNS/mDNS, external interfaces, NECP/routing/
  control sockets); tools needing Xcode/libperl absent.
- VFS/APFS/media: synthetic disk nodes, fixed mount table, copy-not-COW
  clonefile, no real APFS content/fsck; fork snapshot caps/no guest COW;
  PTY per-worker; Windows COW commit charge per worker; host address-space
  collisions. Linux host shared-memory/COW backend is not implemented.
- No Linux host support yet; Windows x86-64 only.

### 4.4 Docs / cleanup

- Documentation edits (`README.md`, `KNOWN_ISSUES.md`, `AGENTS.md`,
  `CLAUDE.md`, `HANDOFF.md`) are pending commit.
- Clean/gate temporary trace instrumentation in `crates/cli/src/main.rs` and
  `crates/kernel/src/syscalls/time.rs` (do not commit as-is).
- Remaining internal ignored docs (`docs/ARCHITECTURE.md`,
  `docs/OPEN_ITEMS.md`, `docs/BUILDING.md`) are older/historical and not
  committed; treat them as background only.
- Clean-room reminder: no Apple binary contents/copied code/disassembly in
  tracked docs or repo; describe calls/results/architecture only. The
  `MacSandboxMetal` bundle, command buffer/encoder classes and
  `default.metallib` placeholder are generated clean-room by our own fixture
  code using public libobjc APIs.

## 5. Prioritized TODO

### P0 — Pixels, session/services, verification

1. Implement GPU command execution/rasterization so WindowServer produces
   real compositor pixels (captured PPM frames are currently black; display
   swap/capture pipeline works through probe102).
2. Advance WindowServer/display manager session completeness now that swaps
   are captured.
3. Fix WindowServer under launchd BackBoard/SpatialConnect MachServices
   activation/completeness (avoid `com.apple.backboard.hid-services.xpc`
   `EPERM` and libxpc `0x44e`/SIGABRT).
4. Route real `runningboardd` RBS traffic to the live listener instead of
   synthetic RBS; complete BSService/BSXPC semantics.
5. Fill IOGPU gaps: `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue
   completion/port wakeups and resource client-shared mappings.
6. Full workspace tests + CI clippy passed on `4421dca`; commit documentation
   edits.

### P1 — WindowServer / GUI / Metal polish

7. Build out Metal/IOGPU command completion and display-manager/GPU pixel
   behavior beyond the clean-room `MacSandboxMetal` command/encoder path; keep
   the display swap → sidecar → PPM capture working.
8. Implement/verify launchd MachServices check-in/lookup/handoff for
   WindowServer plist services; replace synthetic helper stubs as needed
   (timesync/HID/backboard/RunningBoard).
9. Bring WindowServer to a stable session with synthetic IOMFB + helpers and
   real rendered pixels; verify selector/notification/sidecar event coverage.

### P2 — Full macOS boot / services

10. Finish launchd job lifecycle: CheckIn job export, spawn attributes,
    KeepAlive/on-demand, LaunchAgents/GUI activation, PID reservation,
    `launchctl load`.
11. Unblock startup daemons: OpenDirectory, SecurityServer, configd/
    runningboardd credentials, FeatureFlags/libdispatch, missing VFS files,
    logging, diskarbitration.
12. Recheck `objc_bp_assist_cfg_np: 1` / JIT exception kind 8 when it recurs.
13. Update docs and finish hardening items (guest memory audit, supervisor
    confinement, Linux cache backend).

## 6. Verification / probe commands (concise)

Host paths used (see AGENTS/README):
- OS root: `D:\macos\storage\system\macos-27.3-26C62\os`
- dyld cache dir: `D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld`
- launchd probe root: `D:\macos\storage\work\launchd-probe\root`
- Scratch roots/data/captures and test TEMP/TMP:
  `D:\macos-wt\tmp-main\...` (keep out of repo).

```powershell
# tests use a short writable TEMP/TMP
$env:TEMP = "D:\macos-wt\tmp-main"; $env:TMP = "D:\macos-wt\tmp-main"

# targeted tests (offline cache + locked)
cargo test -p macsandbox-kernel --offline --locked
cargo test -p macsandbox-kernel tests_servicestack --offline --locked
cargo test -p macsandbox-kernel tests_diagnostics --offline --locked
cargo test -p macsandbox-kernel tests_foundationfix --offline --locked
cargo test -p macsandbox-kernel tests_daemonfix --offline --locked
cargo test -p macsandbox-iokit --offline --locked
cargo test -p macsandbox-gpu-core --offline --locked
cargo test -p macsandbox-fixture --offline --locked
cargo test -p macsandbox-cli --test tests_plugin_bundle --offline --locked
cargo test -p macsandbox-runtime --offline --locked --test tests_display_sidecar
cargo test -p macsandbox-runtime --offline --locked --test tests_servestack
cargo test -p macsandbox-runtime --offline --locked --test tests_shared_memory
cargo test -p macsandbox-runtime --offline --locked --test tests_mach_bridge

# full workspace + CI clippy (AGENTS.md)
cargo test --workspace --offline --locked
cargo clippy -p macsandbox-arch -p macsandbox-kernel -p macsandbox-vfs -p macsandbox-runtime --all-targets --locked -- -D warnings
cargo clippy -p macsandbox-iokit -p macsandbox-gpu-core -p macsandbox-gpu --all-targets --locked -- -D warnings

# release build
cargo build --release -p macsandbox-cli --offline --locked

# standalone WindowServer probe with capture (fresh data dir)
D:\macos\target\release\macsandbox-run.exe --userland "D:\macos-wt\tmp-main\ws-root" --cache-dir "D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld" --data-dir "D:\macos-wt\tmp-main\ws-probe-data" --uid 0 --gid 0 --standalone-bootstrap --display-capture "D:\macos-wt\tmp-main\ws-probe-capture" --display-capture-format ppm --display-capture-keep 2 "D:\macos-wt\tmp-main\ws-root\System\Library\PrivateFrameworks\SkyLight.framework\Versions\A\Resources\WindowServer" -daemon

# launchd PID 1 probe (fresh data dir)
D:\macos\target\release\macsandbox-run.exe --init --userland "D:\macos\storage\work\launchd-probe\root" --cache-dir "D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld" --data-dir "D:\macos-wt\tmp-main\launchd-data" "D:\macos\storage\work\launchd-probe\root\sbin\launchd"
```

Useful env: `MACSANDBOX_DUMP_STATE_AT_MS=1000,5000,15000` (and optional
`MACSANDBOX_DUMP_STATE_PID=<pid>`) for state dumps; `MACSANDBOX_DUMP_STACKS=1`
appends frame-pointer stack words to diagnostic thread lines;
`MACSANDBOX_TRACE_SYNTHETIC=1`, `MACSANDBOX_TRACE_IOKIT=1`,
`MACSANDBOX_TRACE_DETAIL=1`, `MACSANDBOX_TRACE_FRAMES=1` (slow),
`MACSANDBOX_TRACE_MAX=<lines>`, `MACSANDBOX_LOG_FILE=<path>`,
`MACSANDBOX_LOG_STDERR=1`, `MACSANDBOX_SHARED_CACHE=0` (compare only),
`MACSANDBOX_RELAYOUT_ATTEMPTS=<n>`.

Capture note: `--display-capture` only applies to the process hosting the Mach
broker; use a fresh data dir for capture probes. Probe102 wrote
`ws-probe102-capture/latest.ppm`, `frame-000001.ppm` and
`frame-000002.ppm` (2,764,816 bytes each, P6 1280x720; black pixels until GPU
rasterization exists). The Metal plugin bundle is generated by
`macsandbox-fixture` (`mkfixture --metal-bundle`) under the Data root's
`Library/GPUBundles/MacSandboxMetal.bundle`; clean-room trust scanning only
covers Data-overlay plugin paths. Synthetic `default.metallib` placeholders
exist under the virtual QuartzCore framework resources.

## 7. Key file map for current work

- `crates/gpu-core/{Cargo.toml,src/{lib,display,pipe,presenter,surface}.rs}`
  — shared display model (`e7011ac`), including RGhA half-float geometry and
  BGRA8 composition (`35bb6a5`); re-exported by `crates/gpu/src/lib.rs`.
- `third_party/dynarmic/src/dynarmic/frontend/A64/translate/impl/floating_point_compare.cpp`
  — scalar FP16 `FCMP`/`FCMPE` translation (`282357f`).
- `crates/iokit/src/{iomfb.rs,mig.rs,events.rs,registry.rs,iogpu.rs}` —
  synthetic IOMFB, `AppleDisplayManager` model, notifications/events,
  registry props, expanded IOGPU contract, opt-in synthetic IOKit tracing and
  `NEW_RESOURCE` size `0x48` (`ae139b4`).
- `crates/fixture/src/{lib.rs,bin/mkfixture.rs}` — clean-room
  `MacSandboxMetal` plugin bundle/loader fixtures (`mkfixture --metal-bundle`),
  clean-room Metal command-buffer/encoder classes with synchronous completion
  (`ae139b4`).
- `crates/vfs/src/{lib.rs,virtual_files.rs}` — writable synthetic Data-root
  dirs, `/private/var/tmp/windowserver`, synthetic QuartzCore
  `default.metallib` placeholder paths (`ae139b4`).
- `crates/kernel/src/diagnostics.rs`, `crates/runtime/src/threads.rs` —
  kernel state dump, `MACSANDBOX_DUMP_STACKS` stack words (`4421dca`), runtime
  watchdog (`a315d63`); `tests_diagnostics.rs`.
- `crates/kernel/src/sync/psynch.rs` — psynch mutex/cv fixes (`16619b3`);
  tests in `tests_waits.rs`.
- `crates/kernel/src/sync/{ulock.rs,kqueue.rs,timer.rs}`, `ports.rs`,
  `wait.rs` — workloop `SYNC_WAIT` lost-wake, libdispatch cleanup, ulock and
  timer/guarded-port fixes (`be5a55c`); tests in `tests_foundationfix.rs`.
- `crates/kernel/src/window_services.rs`, `xpc_service.rs`, `xpc_wire.rs`,
  `bootstrap.rs` — synthetic helper services (timesync/RBS/BSService/
  BKSHIDServices), XPC create-service/register2 (`0xcb`/`0xcc`), standalone
  error replies, `0x325` listener forwarding, receive-right pinning.
- `crates/kernel/src/syscalls/{mach.rs,vm.rs}` — packed vector `mach_msg2`
  headers/aux vectors, `MADV_ZERO`, local bootstrap send+receive, kobject MIG
  3419 `semaphore_destroy`.
- `crates/runtime/src/mach_broker.rs`, `display_sidecar.rs` — IOKit trap
  bridge, IOMFB events → sidecar, broker lookup precedence, swap/refresh
  capture.
- `crates/kernel/src/{process.rs,syscalls/process.rs}`,
  `crates/runtime/src/process_host.rs` — `SETEXEC`/`NOTE_EXEC` propagation.
- `crates/kernel/src/syslog.rs`, `crates/kernel/src/syscalls/mach.rs` —
  firehose/Mach fixes.
- Tests: `crates/kernel/src/tests*.rs` (including `tests_waits.rs`,
  `tests_diagnostics.rs`, `tests_foundationfix.rs`, `tests_daemonfix.rs`,
  `tests_launchdboot.rs`, `tests_process.rs`, `tests_servicestack.rs`),
  `crates/iokit/tests/tests_iogpu.rs`, `crates/gpu-core` tests,
  `crates/cli/tests/tests_plugin_bundle.rs`,
  `crates/runtime/src/tests_codesign.rs`, `crates/runtime/tests/*`,
  `crates/vfs/src/tests_data.rs`.
- Public docs: `README.md`, `KNOWN_ISSUES.md`. Agent docs: `AGENTS.md`,
  `HANDOFF.md`, `CLAUDE.md`.

## 8. Update log (append as work completes)

- 2026-12-31 (survey): Draft created from read-only inspection of repo,
  worktrees, docs, and probe logs. No repo files modified. Capture/notification
  work still in flight; latest recorded blocker then was WindowServer probe37
  `IOMobileFramebufferOpen` `getEDTProperty` NSNumber-length exception; no
  frame files in any `ws-*-capture` dir at that survey.
- 2026-12-31 (revision 2): Incorporated psynch blocking-wait fixes +
  `tests_waits.rs` tests; `MACSANDBOX_DUMP_STATE_AT_MS`/`_PID` watchdog +
  kernel diagnostic dump + test; WindowServer reaching synthetic RunningBoard
  handler/queued reply; IOMFB mode select (swap/PPM capture later verified in
  revision 5); launchd release boot
  `Early boot complete` ~3.5–4 min with trial-factors gap after
  `init-exclavekit`; real extracted `runningboardd` xpcproxy failure and
  standalone exit 1. No Apple binary content/code/disassembly included.
- 2026-12-31 (finalized): Landed as `HANDOFF.md` in the repo. Recorded psynch
  fixes committed/pushed in `16619b3`, diagnostics in the working tree.
- 2026-12-31 (revision 3): Synced to verified `origin/main` through
  `a315d63` (includes `e7011ac` display/`gpu-core`, `be5a55c`
  ulock/workloop/`mk_timer`/ports, `fae1e3c` launchd `NOTE_EXEC`/VFS
  windowserver dir + probe logs, `7400e55` runtime IOKit bridge/synthetic
  WindowServer services/BSBService/RBS, `a315d63` diagnostics). Diagnostics
  committed; workloop `SYNC_WAIT` lost-wake/libdispatch cleanup and ulock
  fixes landed; kernel suite passed 488 tests in worker check. Recorded
  probe58 RBS handshake reply accepted/consumed and probe60 progressing past
  RBS then crashing before display manager/Metal/swap (guest breakpoint pc in
  loaded image; libdispatch `8110` `0x10000010` BUG in guest log; later fixed
  by `6c1a12f`, and swap/PPM capture later verified in revision 5). Recorded
  xpcproxy/SETEXEC diagnosis (not
  `EPERM`; missing `/private/var/tmp/windowserver` + missed cross-worker
  `NOTE_EXEC` fixed), standalone `runningboardd` exit 0, launchd
  `RBDaemon _start`/`RBProcessManager` start then firehose/logd registration
  assertion, and short launchd check passing `dirs_cleaner` to
  `init-exclavekit` with no exception. Updated `README.md`,
  `KNOWN_ISSUES.md`, `AGENTS.md`, `CLAUDE.md`, `HANDOFF.md` (docs pending
  commit). No Apple binary content/code/disassembly included.
- 2026-12-31 (revision 4): Synced to verified `origin/main` through
  `11404ad`. Recorded pushed commits `6c1a12f`, `0b82af0`, `72c57ca`,
  `207005b`, `ccd9812`, `810621b`, `e73e542`, `c88046e`, `f23ec7d`,
  `ae1dc0d`, `2ca3b1e`, `d381573`, `11404ad` (vector `mach_msg2` headers/aux
  fixing runningboardd firehose BUG 518 and WindowServer libdispatch BUG
  8110/`0x10000010`; standalone XPC error replies; writable synthetic
  Data-root dirs; clean-room `MacSandboxMetal` bundle/trust; display-manager
  model; XPC create-service/register2; receive-right pinning; timesync nil
  reply shape; `0x325` listener forwarding; ObjC plugin bundle +
  `semaphore_destroy` MIG 3419; clippy fix; IOGPU contract; `MADV_ZERO` +
  local bootstrap send+receive). Recorded standalone WindowServer with plugin
  passing 30 s Metal wait, probe63/64 timeout without plugin, probe67
  `0x4e414141` stale xzone heap chunk from no-op `MADV_ZERO`, probe79 alive
  through 180 s dumps reaching Metal command-queue setup (swap/PPM capture
  later verified in revision 5). Recorded real `runningboardd` under launchd alive
  at 300/345 s dumps with scratch MachServices plist, `0x325` forwarding
  succeeding, no `0x44e`; WindowServer under launchd BackBoard activation
  `EPERM` then libxpc `0x44e`/SIGABRT; real RBS traffic still synthetic.
  Updated `README.md`, `KNOWN_ISSUES.md`, `AGENTS.md`, `HANDOFF.md` (docs
  pending commit). No Apple binary content/code/disassembly included.
- 2026-12-31 (revision 5, final wrap-up): Local `main` at `4421dca` with new
  commits `35bb6a5` (`gpu-core` RGhA half-float surfaces + BGRA composition),
  `282357f` (Dynarmic scalar FP16 FCMP/FCMPE), `ae139b4` (clean-room Metal
  command-buffer/encoder synchronous completion, IOGPU real requested size at
  `0x48`, opt-in IOKit trace, VFS synthetic `default.metallib` placeholder →
  swap capture), `4421dca` (`MACSANDBOX_DUMP_STACKS`). Recorded probe102
  display-swap/capture milestone: `ws-probe102-capture` has `latest.ppm`,
  `frame-000001.ppm`, `frame-000002.ppm` (2,764,816 bytes each, P6 1280x720);
  sidecar log `swap_end id=1 surfaces=[4,0,0,0]`, display submit
  `token=1 surface=Some(4) -> Ok`, `refresh seq=1` files, second swap `id=2`
  cycling. Frames are black because synthetic Metal/IOGPU accepts command
  encoding but performs no GPU rasterization; display pipeline
  `SWAP_BEGIN`/`SWAP_END` → sidecar → PPM is verified end-to-end. Remaining
  top work: GPU command execution/rasterization for real pixels,
  WindowServer/display manager session completeness, launchd BackBoard/
  SpatialConnect MachServices/completeness, live runningboardd vs synthetic
  RBS routing, IOGPU `RESOURCE_CREATE_IOSURFACE`/VNIO/IODataQueue wakeups/
  client-shared mappings, BSXPC completeness, full workspace tests/clippy
  (targeted tests/clippy reported clean). Updated `README.md`,
  `KNOWN_ISSUES.md`, `AGENTS.md`, `HANDOFF.md` (docs pending commit). No Apple
  binary content/code/disassembly included.
