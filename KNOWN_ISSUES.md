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

- **Windows x86-64 only** for now. The JIT backend and host atomics target
  x86-64; Linux is planned next.
- Guest memory is mapped one-to-one with host memory (guest address == host
  address). There is no host fault handling or ASLR/slide yet; the dyld shared
  cache is pre-mapped unslid at a fixed address.
- Because guest mappings are identity-mapped, Windows' randomized host thread
  stacks/heap can occasionally land on an address the guest needs (main image
  at 4 GiB, the shared cache at 6 GiB, or libmalloc's pointer-range arena at
  `0x7180000000`). `GuestMemory` reports that as a host address-space collision
  and the CLI transparently restarts itself in a fresh host layout (up to 32
  attempts); a run may therefore take one extra startup when the host ASLR
  layout collides.
- Every JIT instance allocates a 128 MiB code cache and its own
  single-processor exclusive monitor. Multi-threaded guest execution still
  needs shared monitors with per-thread processor IDs and coordinated code
  caches/invalidation.
- JIT construction is slow under heavy machine load.

## Runtime and process model

- **Single guest process and single guest execution context.** There is no
  `fork`/`vfork`/`execve`/`posix_spawn`/`wait4`, no child process reaping, no
  supervisor-per-process isolation yet. `launchd` also requires running as
  guest PID 1/root (the default synthetic process is pid 1000/uid 501), which
  is not set up in the CLI yet.
- **No real guest multi-threading yet.** The kernel implements thread records,
  `bsdthread_*`, workqueue state machines, thread Mach ports and Mach thread
  MIG services, `ulock`, `psynch_*`, semaphores/eventlink/`mk_timer`,
  `kqueue`/`kevent`/workloops, signals (actions/masks/frames/sigreturn),
  SIGPIPE/EPIPE and minimal exception-port storage. However the runtime still
  runs one guest thread and does not switch guest threads, park/wake workers,
  block syscalls, or deliver asynchronous signals into guest state.
- In this single-threaded runtime, blocking primitives never truly block:
  ulock/psynch return `EAGAIN`/`EINTR`/`ETIMEDOUT`, Mach semaphores/eventlink
  return `KERN_OPERATION_TIMED_OUT`/`KERN_ABORTED`, `kevent` rechecks readiness
  and returns immediately, and `sigsuspend`/`sigwait` return `EINTR`/`EAGAIN`.
  Real blocking/parking semantics arrive with the runtime scheduler.
- **Bootstrap/XPC:** a bootstrap name registry module exists, but nothing runs
  a bootstrap server yet. Task special-port lookups from libdispatch/libSystem
  time out, so tools that depend on XPC/bootstrap can stall or exit early.
  `launchd` itself is not bootable yet (also needs `fork`/`exec`/`posix_spawn`,
  writable `/private/var`, and the runtime multithread/signal work).
- **Networking:** no TCP/IP stack, no sockets beyond AF_UNIX socketpairs and
  pipes; no bind/listen/accept/connect, DNS/resolver, NECP, routing sockets or
  `PF_SYSTEM` control sockets. The sandbox `network` gate exists in the policy
  layer and denies socket syscalls with `EPERM` when disabled.
- **IOKit:** registry, MIG service/user-client dispatch, plist parser and
  platform identity profiles (`VirtualMac2,1` default; `MacBookAir10,1`
  alternate) exist and are tested, but there are no real hardware drivers,
  framebuffers, HID, IOSurface, power management or GPU sidecar. Queries return
  stub data.
- **Code signing / AMFI / policy:** `csops` flavours (status, hashes, blobs,
  entitlements plist, superblob, identity/team id) are permissive synthetic
  implementations; audit/persona/coalition/memorystatus tables are minimal.
  `__mac_syscall` implements the known AMFI operations used by
  dyld/libsystem_trace (90/91 policy flags → 0, 95 trust-cache lookup → not
  found, 96 bootarg state, 97–105 validation/stubs; invalid pointers →
  `EFAULT`), while unknown AMFI calls and other policy names return
  `ENOPOLICY`; Sandbox/Quarantine are permissive. `csops` exposes XML
  entitlements, cdhash, identity/team and superblob data, but
  `CS_OPS_DER_ENTITLEMENTS_BLOB` reports no blob (zero header) because
  advertising one sends macOS 27 startup into an XPC/dyld-introspection loop
  when no bootstrap server is running. There is no real AMFI enforcement,
  trust cache or signing-key state.
- **Sysctls / identity:** most macOS sysctls used by libSystem/Foundation and
  launchd are implemented (including 24 MHz timebase fields, launchd boot
  strings, `kern.initproc_spawned`, `kern.roots_installed`,
  `hw.mempath`, userspace reboot state). Some names are absent (for example
  `hw.jetsam_properties_product_type`), unimplemented features report 0, and
  write permission/state semantics are simplified.
- **Timers/events:** `mk_timer` expiry is lazy-polled; workloop/kqueue timeouts
  do not sleep; no background watchdog runs outside syscall entry.

## Filesystem

- The OS tree is read-only: namespace and metadata mutations on it return
  `EROFS`. Writable scratch overlays exist for `/tmp`, `/private/tmp` and
  `/private/var/tmp` only (removed when the sandbox drops); there is no
  persistent `/private/var`, `/private/etc`, Data volume or firmlink layer yet.
  `launchd` needs those (plists, databases, logs, sockets) plus `/dev/console`.
- Extended `fcntl` commands, POSIX/OFD/flock locks, `statfs`/`fstatfs`/
  `getfsstat64`, statfs on synthetic APFS/devfs mounts, xattr validation,
  renameatx flags (`RENAME_SWAP/EXCL/NOFOLLOW_ANY`) and Darwin errno ordering
  are implemented or validated on the kernel side, but many are stubs on the
  read-only tree (mutations `EROFS`; xattr storage not persisted; synthetic
  space figures). `openbyid_np`/clonefile/copyfile/sendfile are mostly
  validation or limited copies (`MAP_SHARED` file mmap is unsupported).
- `/dev` is synthetic: `null`, `zero`, `random`, console/tty handling are
  minimal; `/dev/fd`, ptys, `fsevents`, block devices and `/dev/console` for
  launchd are not implemented.
- Guest paths are resolved inside the configured userland root and sandbox
  scratch/shared-folder mounts only; `..` traversal is clamped and host paths
  outside those directories are not exposed (subject to the memory-isolation
  audit above).

## Sandbox rules and launcher

- Launcher has Sandbox rules settings and wizard step; `crates/policy`
  validates shared folders (rejects drive roots, system dirs, home dir,
  credential dirs, overlap, invalid names) and the VFS mounts them read-only at
  `/Volumes/Shared/<name>`. Writable shared folders, clipboard, audio, USB,
  camera, notifications and GPU sharing are settings flags only — no host
  bridges are implemented; the policy gate currently covers network syscall
  denial.
- Shared folders are always mounted read-only in this milestone.
- Config lives at `%APPDATA%\macsandbox\config.toml`; unknown/newer fields in
  the `[sandbox]` section use defaults.

## Real-binary status

Verified on the current merged kernel (macOS 27.3 arm64 userland + dyld cache):

- `/bin/ls -l /` — exit 0, full root listing.
- `/bin/date` — exit 0.
- `zsh -f -c 'echo hi'` — exit 0, prints `hi`.

Note: `CS_OPS_DER_ENTITLEMENTS_BLOB` intentionally reports no attached blob.
Advertising the minimal DER entitlements blob instead makes macOS 27 startup
enter an XPC/dyld introspection path that spins without a bootstrap server,
although XML entitlements remain available via `CS_OPS_ENTITLEMENTS_BLOB`.

Longer-term gaps seen during development:

- Tools needing bootstrap/XPC services (`ls -l` works, but XPC activation and
  launchd services do not) stall waiting for replies.
- `zsh` redirection needs a persistent writable filesystem plus console fd
  handling; shell pipelines need `fork`/`exec`, real pipes and `SIGPIPE`
  delivery.
- `ps`, `top`, `ioreg`, `launchctl`, and other system tools need process/fork,
  IOKit device drivers, sockets and launchd services.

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
  can be memory-hungry.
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
