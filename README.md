# macsandbox

Run real **arm64 macOS userland** on an x86-64 host — without a VM.

macsandbox executes unmodified Apple Mach-O binaries and the dyld shared cache
on a user-mode AArch64 JIT (the Eden fork of Dynarmic), while our own Rust
kernel layer answers Mach traps, BSD syscalls, and the virtual filesystem.
There is no XNU, no hypervisor and no Apple code in this repository: macOS
binaries, shared caches, and disk images are supplied by you (the launcher can
download the IPSW from Apple with your consent).

> **Status: early work in progress.** Real dyld boots from the shared cache and
> basic command-line tools run (`/bin/ls`, `/bin/date`, `zsh -c ...`), but this
> is not yet a usable macOS desktop. See [Known issues](#known-issues) and
> [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for the current gaps.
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

- Arm64 Mach-O loader: fat/arm64e slices, segments, chained fixups, export
  trie, symbol table.
- Dyld shared cache support: pre-mapped unslid cache, commpage, synthetic
  `KernelArgs`/`apple[]` startup frame, `executable_file=` identity.
- Our own kernel layer: Mach ports/rights/messages/vouchers, BSD file and
  process syscalls, `getattrlist`/`getattrlistbulk`, `fsgetpath`, `proc_info`,
  sysctl/identity/code-signing surface, extended fcntl/locks/statfs/xattr
  validation, pipes/AF_UNIX socketpairs/shm/select/poll/file-backed mmap,
  threads/workqueue + ulock/psynch/semaphores/kqueue/kevent/timer and signal
  state machines, IOKit registry + MIG services, and sandbox policy primitives.
- VFS: read-only OS tree with writable scratch `/tmp` and `/private/var/tmp`
  overlays, synthetic `/dev`, optional read-only `/Volumes/Shared/<name>`.
- AArch64 JIT with fallback emulation for ARMv8.1 LSE atomics (host `LOCK`
  operations + `cmpxchg16b`), pointer authentication, ordered loads/stores and
  other optional instructions; 24 MHz counter/timebase reporting.
- Launcher GUI (setup wizard, storage/cache/CPU settings, **Sandbox rules**
  tab with capability toggles and shared folders), Apple catalog acquisition
  (IPSW download/verification) and DMG/APFS extraction tools.
- Verified on the current merged kernel with an extracted macOS 27.3 arm64
  system image and dyld cache: `/bin/ls -l /`, `/bin/date`, and
  `zsh -f -c 'echo hi'` all exit 0.

The kernel-side thread, workqueue, kqueue/ulock/psynch and signal primitives
are implemented and tested, but the runtime still executes **one guest thread
in one guest process**: it does not yet schedule guest threads/workers, wire the
signal-delivery loop, or implement `fork`/`exec`/`posix_spawn`. See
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

Run the test suite with `cargo test` (the runtime tests include Atomically
ordered LSE stress tests, a JIT `LDXR`/`STXR` mixing test, and a two-process
shared-memory atomics test).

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

# Standalone Mach-O (hello fixture)
cargo run -p macsandbox-fixture --bin mkfixture -- target/hello.macho
macsandbox-run target/hello.macho
```

Notes:

- `<os-root>` and `<dyld-dir>` are host directories. `<main>` is the host path
  to the Mach-O to run; the guest path is derived relative to `--userland`.
- `--config <config.toml>` loads the launcher's `[sandbox]` rules (capability
  toggles and shared folders); `--network on|off` overrides the network rule
  for this run. When network is disabled, socket syscalls fail with `EPERM`.
- `--trace` prints syscalls and Mach traps the guest makes, which is useful
  when a binary exits early or looks stuck.
- Guest paths are resolved inside `<os-root>` (plus scratch `/tmp` and
  shared-folder mounts) only; `..` traversal is clamped at the guest root and
  writes to the system tree return `EROFS`.

## How it works

| Crate | Role |
| --- | --- |
| `crates/arch` | `GuestState`/`Executor` wrapping the Eden Dynarmic A64 JIT via a C ABI shim (`cpp/`); host-atomic exclusive-store callbacks |
| `crates/runtime` | maps images and the dyld shared cache, sets up the commpage/startup stack, runs the JIT loop, emulates fallback instructions (LSE atomics, PAC/BTI) |
| `crates/loader` | Mach-O 64/fat parser: segments, chained fixups, export trie, symbol table, shared-cache parsing |
| `crates/kernel` | our Darwin-compatible kernel layer: Mach ports/messages/vouchers, BSD syscalls, process/thread/workqueue/sync/signal state, IOKit wiring, boot policy gates, timers, memory |
| `crates/vfs` | sandboxed guest filesystem built over host directories (read-only OS tree, writable scratch `/tmp`, synthetic `/dev`, shared folders) |
| `crates/iokit` | registry, MIG service dispatch, plist parser and platform-identity profiles |
| `crates/policy` | sandbox capability rules, shared-folder validation, denial log |
| `crates/cli` | `macsandbox-run` CLI (`--config`, `--network`, `--trace`, ...) |
| `crates/launcher` | egui launcher, settings wizard and Sandbox rules tab |
| `crates/acquisition` | Apple catalog client + resumable IPSW downloader/verifier |
| `crates/unpack` | UDIF/APFS inspector and extractor |
| `crates/fixture` | builds a tiny arm64 Mach-O hello fixture for tests |

Guest addresses are mapped identity-style (`guest address == host address`)
above 4 GiB; the dyld shared cache is mapped unslid; guest atomics are executed
as native host atomics directly on guest memory.

## Known issues

See [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for the full list and current
limitations. Highlights:

- Windows x86-64 host only; no Linux/macOS host support yet.
- Single guest process and a single guest execution context: `fork`, `exec`,
  `posix_spawn`, `wait4`, real guest thread scheduling, workqueue workers and
  asynchronous signal delivery are not wired into the runtime yet.
- Bootstrap/XPC service lookups time out, so libdispatch-dependent tools can
  stall or exit early; there is no launchd/WindowServer boot yet.
- Networking is not implemented (sockets beyond basic AF_UNIX socketpairs;
  sandbox policy gate is in place), and IOKit is a registry/MIG stub with no
  real device drivers or GPU/Metal sidecar.
- Filesystem mutations outside the writable `/tmp` + `/private/var/tmp`
  scratch overlays return `EROFS`; there is no persistent `/private/var`/Data
  volume yet. Many advanced fcntl/xattr/statfs calls are validated stubs.
- Guest memory isolation is still being hardened/audited (see security warning
  above): full page-table R/W/X enforcement is not yet complete.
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
- **`ls` exits early or stalls:** run with `--trace` to see the last syscall or
  Mach trap; tools needing bootstrap/XPC or unsupported syscalls will stop there.
- **Windows Defender / long builds:** JIT code cache allocation is 128 MiB per
  JIT; builds under `target/` need several GB of disk space.

## License

- Everything in this repository is MIT-licensed (see `LICENSE`).
- `third_party/dynarmic` vendors the Eden fork of Dynarmic (0BSD, see
  `third_party/dynarmic/LICENSE.txt`) together with its bundled dependencies:
  fmt (MIT), mcl (MIT), unordered_dense (MIT), xbyak (MIT), Zydis + Zycore
  (MIT), biscuit (MIT) and oaknut (MIT). Each keeps its own license file in
  its directory; local macsandbox patches are part of the same vendored tree.
- The planned GPU sidecar will be a separate LGPL-3.0-or-later process.
- macOS, IPSW images, and Apple binaries remain the property of Apple and are
  never distributed here.
