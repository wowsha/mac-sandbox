# macsandbox

A user-mode sandbox that runs arm64 macOS userland on Windows (first) and Linux
(second), without a VM. Our own Rust kernel layer answers Mach traps and BSD
syscalls, and our own ARM64-to-x86-64 JIT executes the guest code.

This is an early work in progress. The first milestone is a static arm64
Mach-O "hello world" that prints through a Darwin `write` syscall and exits.

## Workspace

| Crate | Role |
| --- | --- |
| `crates/arch` | ARM64 decoder, x86-64 JIT backend, guest CPU state |
| `crates/loader` | Mach-O 64 parser |
| `crates/kernel` | Guest memory and the minimal Darwin syscall layer |
| `crates/runtime` | Loads a Mach-O, maps it, runs translated blocks, handles syscalls |
| `crates/cli` | `macsandbox-run` command-line runner |
| `crates/fixture` | Builds the arm64 Mach-O hello test fixture (no clang needed) |

Everything in this repository is MIT licensed. The future GPU sidecar will be a
separate LGPL-3.0-or-later process using reims-vgpu's host library and
metal2vulkan; none of it is linked here.

## Build and run M1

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

- Windows x86-64 host only for executable memory and fixed guest mappings.
- Integer subset of A64 only; no FP/NEON, no dyld, no libSystem yet.
- `write`, `exit`, `mmap`, `munmap`, and `mprotect` syscalls only.
- No exception/signal translation yet: an invalid guest memory access faults
  the host process.
