//! User-mode loopback IP stack (`AF_INET` / basic `AF_INET6`).
//!
//! The shared state machine lives in `macsandbox_vfs::net_stack` so both the
//! per-Kernel local stack (no broker attached) and the cross-process loopback
//! broker (shared namespace across host workers) use the same implementation.
//! This module keeps the kernel-specific interface configuration ioctls and
//! sysctls plus the BSD syscall surface.

pub(crate) mod config;
pub(crate) mod syscalls;

pub(crate) use macsandbox_vfs::net_stack::{NetCore, NetSocket, NetStack, unspecified};
pub(crate) use syscalls::NetWaitCtx;
