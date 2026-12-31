// SPDX-License-Identifier: MIT
//
//! Host-side software display/GPU slice for macsandbox.
//!
//! macsandbox already provides synthetic `IOSurfaceRoot` metadata, shared
//! backing sections across workers, `IOMobileFramebuffer`/display device-tree
//! nodes and a WindowServer stub that reaches its event loop. This crate adds
//! the next portable host-side layer:
//!
//! - [`display`]: the fixed 1280x720 BGRA display mode, scanout geometry and
//!   cursor image conversion;
//! - [`surface`]: validated BGRA8 surface geometry and pixel views;
//! - [`shared`]: read-only host views of the existing cross-process IOSurface
//!   shared-memory sections (`SharedSection` -> `MappedSection`);
//! - [`presenter`]: a software display state machine that composes scanouts
//!   or presented surfaces into host frames with scaling, cursor overlay and
//!   panel-power handling;
//! - [`pipe`]: the display-pipe transaction/completion queue a synthetic
//!   compositor user client and the host presenter share;
//! - [`capture`]: bounded host frame ring plus dependency-free PPM/PNG
//!   encoders for headless frame capture.
//!
//! The display model itself lives in the dependency-free
//! `macsandbox-gpu-core` crate so the synthetic IOMobileFramebuffer user client
//! in `macsandbox-iokit` uses the same mode/pipe/presenter logic. The crate is
//! deliberately independent of QEMU, Vulkan/Metal, and guest kernel
//! extensions; it is a small software display slice over the existing
//! macsandbox shared memory.

pub use macsandbox_gpu_core::{display, pipe, presenter, surface};
pub mod capture;
pub mod shared;

pub use capture::{CaptureFormat, CapturedFrame, FrameRing, encode_frame, encode_png, encode_ppm};
pub use display::{
    CursorImage, FIXED_MODE_1280X720_BGRA, Mode, SCANOUT_BYTES_PER_PIXEL, SCANOUT_SPAN, Scanout,
    straight_rgba,
};
pub use pipe::{Completion, DisplayPipe, MAX_OUTSTANDING, PipeError, Transaction};
pub use presenter::{CursorState, Display, HostFrame, PresentError};
pub use shared::{SharedSurface, SharedSurfaceError};
pub use surface::{
    BYTES_PER_PIXEL, IOSURFACE_PIXEL_FORMAT_BGRA, SurfaceError, SurfaceGeometry, SurfaceView,
};
