# Known issues and limitations

macsandbox is at an early stage. This file lists what does not work yet and
what to expect when trying real macOS software.

## Security and memory isolation

- **Not safe for untrusted software yet.** Guest memory is still identity-mapped
  and a complete guest-only page table (R/W/X permissions on every JIT
  load/store/fetch/exclusive, kernel copy, and fallback instruction) is not
  enforced/audited yet. Without that, untrusted guest code can potentially
  read/write host memory or crash the emulator.
- Misaligned LSE atomics currently fault; Apple Silicon (FEAT_LSE2) allows
  unaligned atomics within a 16-byte block where it is supported.
- `read_bytes_mut` and similar current helpers do not yet reflect page
  protection (read-only/PROT_NONE pages).

## Platform and host

- **Windows x86-64 only** for now. The JIT backend and host atomics target
  x86-64; Linux is planned next.
- Guest memory is mapped one-to-one with host memory (guest address == host
  address). There is no host fault handling yet; invalid guest addresses are
  reported by the JIT rather than delivered as guest page faults.
- The dyld shared cache is pre-mapped unslid at a fixed address. Binaries are
  not slid and there is no ASLR in the guest yet.
- Every guest process currently uses one JIT instance; constructing a JIT takes
  noticeable time on a busy machine.

## Kernel surface gaps

- **Processes:** single guest process only. `fork`, `vfork`, `posix_spawn`,
  `execve`, `wait4`, `exit` of other processes, and `ps`-style inspection do
  not work yet. There are no real guest threads yet (no `bsdthread_create` /
  workqueue scheduling); only the main thread runs.
- **Synchronisation / eventing:** `ulock`, `psynch_*`, `kqueue`/`kevent`,
  semaphores, and workloops are not implemented in `main`; `select`/`poll` are
  minimal/absent, and blocking waits are not supported by the single execution
  loop.
- **Signals:** asynchronous signal delivery into the guest runtime is not
  wired up. `SIGPIPE` / `SIGXFSZ` / `SIGCHLD` behavior beyond simple syscall
  returns is incomplete.
- **Bootstrap / XPC:** libdispatch and many system libraries look up bootstrap
  services through Mach messages; nothing answers those lookups yet, so tools
  that depend on XPC/libdispatch can stall waiting for a reply or exit early.
  `ls -l /`, `date`, and simple `zsh` commands work despite this.
- **Networking:** no TCP/IP stack, no sockets beyond very small stubs/pipe
  plumbing, no DNS resolver, no NECP, no `PF_SYSTEM`/routing sockets.
- **IOKit:** no IOKit registry or user-client MIG implementation yet, so
  `ioreg`, graphics/audio/IOKit-backed devices, and Apple service queries fail
  or return empty results.
- **GPU / desktop:** no Metal, no WindowServer, no launchd/loginwindow, no GPU
  sidecar. A software-rendered desktop is a long-term goal; the planned
  reims-vGPU relay will live in a separate LGPL process.
- **Time/clock:** the guest clock uses Apple Silicon's 24 MHz counter:
  `mach_timebase_info` = {125, 3}, `hw.tbfrequency` = 24,000,000,
  `mach_absolute_time`/continuous/approximate and `thread_selfusage`/
  `thread_selfcounts` are 24 MHz ticks, `CNTFRQ_EL0` reads 24,000,000, and
  `CNTPCT_EL0`/`CNTVCT_EL0` advance at 24 MHz consistently with the kernel
  clock. Suspend time is not modelled (`mach_continuous_time` == absolute);
  tick conversions round down to whole ticks.
- **CPU feature reporting:** the `hw.optional.arm.FEAT_*` / `armv8_*` table
  now mirrors what the JIT plus our runtime fallback actually execute:
  LSE, PAuth (+PACIMP/SB), AES, PMULL, SHA1/256/512/3, SM3/SM4, CRC32,
  DotProd, FCMA, FlagM/FlagM2, LRCPC/LRCPC2 and DPB/DPB2 report 1;
  unimplemented extensions (FP16 arithmetic, RDM, FHM, JSCVT, FRINTTS, BF16,
  I8MM, MTE, CSV2/3, SVE/SME, LSE2 until unaligned atomics are enabled)
  report 0. A few hint-space PAC/BTI forms rely on the opaque-signature model
  and are treated as NOPs.
- **AMFI / code signing:** `csops` and related policy calls are permissive
  stubs; `__mac_syscall("AMFI", ...)` currently returns `ENOPOLICY`. Some
  callers may treat that as a hard failure; expected behavior is being
  verified.
- **Sandbox rules / policy settings:** network allow/deny toggles and shared
  folder policy are not in `main` yet (the current VFS simply exposes the
  read-only OS tree and synthetic `/dev`).

## Filesystem

- The guest filesystem is read-only in `main`: the OS tree cannot be modified
  and writes return `EROFS`. A writable `/tmp` overlay is not merged yet.
- No writable guest `/private/var` or persistent per-sandbox home yet.
- Advanced `fcntl` commands (including `F_GETPATH` beyond basics, record locks,
  preallocate hints), full `statfs`/`getfsstat64`, xattr storage, and most
  metadata mutations (rename/chmod/chown/utimes) are stubs returning
  errors (`ENOTSUP`/`EROFS`/`EPERM`).
- Only the sealed system tree extracted from the image is visible; the macOS
  Data volume (`/private`, `/Users`, `/Library` firmlinks, etc.) is not
  mounted.
- Host paths outside the configured userland root and sandbox data directory
  are never visible to the guest; symlinks and `..` are clamped inside the
  guest root.

## Real-binary status

Tested and passing on the current `main` with an extracted macOS 27.3 arm64
system image and dyld cache:

- `/bin/ls -l /` — exit 0
- `/bin/date` — exit 0
- `zsh -f -c 'echo hi'` — exit 0, prints `hi`

Most other system binaries have not been exercised yet. Expect failures until
the missing syscalls above are implemented. Longer-term known rough edges seen
during development:

- `zsh` redirection to files in `/tmp` needs a writable overlay plus console
  fd handling (`F_DUPFD` on fds 0–2).
- Shell pipelines need `fork`/`exec`, real pipes with EOF/EPIPE and `SIGPIPE`
  delivery.
- Tools that query process lists (`ps`, `top`), IOKit (`ioreg`), or launchd
  services will fail or hang until the corresponding subsystems exist.

## Build and Dynarmic

- Dynarmic is vendored in `third_party/dynarmic`. A mismatch between the
  built libraries and the shim shows up as link errors; see `README.md` for the
  expected `target/work/dynarmic-eden-build` layout and environment overrides.
- Building Dynarmic with `DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT=ON` faults while
  constructing the JIT on Windows; keep it `OFF`.
- MSVC toolsets without their x64 libraries fail to link (`LIBCMT.lib` etc.);
  select a complete toolset (14.44 tested).
- The JIT code cache is 128 MiB per instance; running many tests in parallel
  can be memory-hungry, and JIT creation is slow under heavy load.
- Some emulated instructions (LSE atomics, pointer authentication/`BTI`,
  `LDRAA`/`LDRAB`) are handled by our runtime fallback because Dynarmic's
  decoder does not cover them. Unsupported instructions stop the guest with an
  "unsupported guest instruction" error (use `--trace`).
- LSE atomics require naturally aligned addresses; misaligned LSE operations
  fault like real hardware.

## Getting help / reporting issues

When reporting a problem, include:

- The guest binary and arguments you ran.
- The last ~30 lines with `--trace` enabled.
- Host OS/CPU, and whether you built your own macOS userland or used the
  launcher's download.
- Do **not** attach Apple binaries, IPSW images, or dyld cache contents.
