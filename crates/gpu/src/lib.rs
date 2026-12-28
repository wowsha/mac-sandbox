// SPDX-License-Identifier: MIT
//
//! Host-side software display/GPU slice for macsandbox.
//!
//! macsandbox already provides synthetic `IOSurfaceRoot` metadata, shared
//! backing sections across workers, `IOMobileFramebuffer`/display device-tree
//! nodes and a WindowServer stub that reaches its event loop. This crate adds
//! the next portable host-side layer:
//!
//! - [`display`]: display mode policy, scanout-room geometry and cursor image
//!   conversion derived from reims-vgpu under LGPL-3.0-or-later (see that
//!   file's header and `third_party/reims-vgpu/NOTICE.md`);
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
//! The crate is deliberately independent of QEMU, Vulkan/Metal, and guest
//! kernel extensions: reims-vgpu's own PCI device, guest kext/Metal bundle and
//! metal2vulkan runtime are not usable by this userland-only sandbox, but its
//! display policy and existing macsandbox shared memory are.

pub mod capture;
pub mod display;
pub mod pipe;
pub mod presenter;
pub mod shared;
pub mod surface;

pub use capture::{CaptureFormat, CapturedFrame, FrameRing, encode_frame, encode_png, encode_ppm};
pub use display::{
    CursorImage, DISPLAYS_MAX, Mode, SCANOUT_BYTES_PER_PIXEL, SCANOUT_SPAN, Scanout, ScanoutRoom,
    straight_rgba,
};
pub use pipe::{Completion, DisplayPipe, MAX_OUTSTANDING, PipeError, Transaction};
pub use presenter::{CursorState, Display, HostFrame, PresentError};
pub use shared::{SharedSurface, SharedSurfaceError};
pub use surface::{
    BYTES_PER_PIXEL, IOSURFACE_PIXEL_FORMAT_BGRA, SurfaceError, SurfaceGeometry, SurfaceView,
};
