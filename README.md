# macsandbox

A user-mode sandbox that runs arm64 macOS userland on Windows (first) and Linux
(second), without a VM. Our own Rust kernel layer answers Mach traps and BSD
syscalls, and guest ARM64 code runs on the Eden Dynarmic A64 JIT (0BSD) through
a small C++ shim.

This is an early work in progress. M1 is done: a static arm64 Mach-O hello
world runs on the Dynarmic JIT and exits through Darwin `write` / `exit`
syscalls.

## Workspace

| Crate | Role |
| --- | --- |
| `crates/arch` | `GuestState` and `Executor`, wrapping Eden Dynarmic through a C ABI shim (`cpp/`) |
| `crates/loader` | Mach-O 64 / fat parser: segments, sections, load commands, chained fixups, export trie, symtab |
| `crates/kernel` | Guest memory and the Darwin arm64 Mach trap + BSD syscall layer |
| `crates/runtime` | Maps a Mach-O, runs Dynarmic, dispatches `svc` exits to the kernel |
| `crates/cli` | `macsandbox-run` command-line runner |
| `crates/fixture` | Builds the arm64 Mach-O hello test fixture (no clang needed) |

## Build and run M1

Dynarmic is built separately (see `docs/BUILDING.md`) and found under
`target/work/` unless `MACSANDBOX_DYNARMIC_SRC` / `MACSANDBOX_DYNARMIC_BUILD`
point elsewhere.

```sh
cargo test
cargo run -p macsandbox-fixture --bin mkfixture -- target/hello.macho
cargo run -p macsandbox-cli -- target/hello.macho
```

Expected output:

```
hello from arm64 mach-o
```

## Current limits

- Windows x86-64 host only for now. Guest memory is mapped one-to-one (guest
  address == host address) and Dynarmic's memory callbacks dereference it
  directly; there is no host fault handling yet.
- No dyld, libSystem or shared cache yet: only self-contained static Mach-O
  images making Darwin syscalls directly run.
- The kernel layer covers the M2 foundation syscalls; VFS, Mach IPC, threads,
  signal delivery and page-fault handling are not implemented yet.

## Licensing

- Everything of ours is MIT (`LICENSE`).
- Dynarmic (Eden fork) is 0BSD; see `third_party/dynarmic/LICENSE.txt`.
- The future GPU sidecar will be a separate LGPL-3.0-or-later process. macOS
  images are downloaded from Apple by the user and never shipped.
