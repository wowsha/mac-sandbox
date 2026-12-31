// SPDX-License-Identifier: MIT
//
//! Dependency-free display model shared by the synthetic IOMobileFramebuffer
//! user client (`macsandbox-iokit`) and the host-side GPU slice
//! (`macsandbox-gpu`).
//!
//! - [`display`]: fixed 1280x720 BGRA display mode, scanout geometry and
//!   cursor image conversion;
//! - [`surface`]: validated BGRA8 surface geometry and pixel views;
//! - [`presenter`]: a software display state machine that composes scanouts
//!   or presented surfaces into host frames with nearest scaling, cursor
//!   overlay and panel-power handling;
//! - [`pipe`]: the display-pipe transaction/completion queue a synthetic
//!   compositor user client and the host presenter share.

pub mod display;
pub mod pipe;
pub mod presenter;
pub mod surface;

pub use display::{
    CursorImage, FIXED_MODE_1280X720_BGRA, Mode, SCANOUT_BYTES_PER_PIXEL, SCANOUT_SPAN, Scanout,
    straight_rgba,
};
pub use pipe::{Completion, DisplayPipe, MAX_OUTSTANDING, PipeError, Transaction};
pub use presenter::{CursorState, Display, HostFrame, PresentError};
pub use surface::{
    BYTES_PER_PIXEL, IOSURFACE_PIXEL_FORMAT_BGRA, SurfaceError, SurfaceGeometry, SurfaceView,
};
