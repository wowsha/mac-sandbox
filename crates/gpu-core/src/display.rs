// SPDX-License-Identifier: MIT
//
//! Minimal display geometry for macsandbox's software display slice.
//!
//! The sandbox exposes one fixed display mode: 1280x720 at 60 Hz, 1x scale,
//! with BGRA8 pixels. This module also defines the small scanout descriptor
//! and cursor image conversion used by the software presenter and the host
//! display sidecar.

/// Bytes per BGRA8 pixel in a scanout.
pub const SCANOUT_BYTES_PER_PIXEL: u32 = 4;

/// Width of the fixed display mode.
pub const FIXED_MODE_WIDTH: u32 = 1280;
/// Height of the fixed display mode.
pub const FIXED_MODE_HEIGHT: u32 = 720;

/// Row stride alignment used when sizing synthetic scanout surfaces.
pub const SCANOUT_STRIDE_ALIGN: u32 = 256;

/// Total byte span of one fixed 1280x720 BGRA8 frame.
pub const SCANOUT_SPAN: u64 = FIXED_MODE_WIDTH as u64 * FIXED_MODE_HEIGHT as u64 * SCANOUT_BYTES_PER_PIXEL as u64;

/// The fixed 1280x720 BGRA8 display mode (60 Hz, 1x scale).
pub const FIXED_MODE_1280X720_BGRA: Mode = Mode {
    width: FIXED_MODE_WIDTH,
    height: FIXED_MODE_HEIGHT,
    refresh_mhz: 60_000,
    scale_120ths: 120,
};

/// A display mode descriptor.
///
/// [`FIXED_MODE_1280X720_BGRA`] is the mode exposed by the virtual display;
/// the fields remain available so the presenter and tests can describe
/// small host-side composition targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    /// Refresh rate in thousandths of a hertz (60 Hz = 60_000).
    pub refresh_mhz: u32,
    /// Scale in 120ths (1x = 120).
    pub scale_120ths: u32,
}

impl Mode {
    /// Frame refresh period in nanoseconds (`0` when the rate is zero).
    pub fn period_ns(&self) -> u64 {
        if self.refresh_mhz == 0 {
            0
        } else {
            1_000_000_000_000 / u64::from(self.refresh_mhz)
        }
    }
}

/// A BGRA8 scanout rectangle inside a larger scanout region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scanout {
    pub width: u32,
    pub height: u32,
    /// Row stride in bytes.
    pub stride: u32,
    /// Byte offset of the first row in the scanout region.
    pub offset: u64,
}

impl Scanout {
    /// Bytes from `offset` through the last valid pixel of the final row.
    ///
    /// Empty scanouts have zero span.
    pub fn span(&self) -> u64 {
        if self.width == 0 || self.height == 0 {
            return 0;
        }
        u64::from(self.stride)
            .saturating_mul(u64::from(self.height - 1))
            .saturating_add(u64::from(self.width) * u64::from(SCANOUT_BYTES_PER_PIXEL))
    }
}

/// A cursor image with straight-alpha RGBA pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorImage {
    pub width: u32,
    pub height: u32,
    /// Hot-spot offset in display pixels.
    pub hot_spot: (u32, u32),
    /// Straight-alpha RGBA8 pixels, `width * height * 4` bytes.
    pub rgba: Vec<u8>,
}

/// Converts premultiplied-alpha BGRA8 pixels to straight-alpha RGBA8.
///
/// Fully transparent pixels become all zero; opaque pixels are reordered;
/// partially transparent channels are unpremultiplied and clamped to 255.
pub fn straight_rgba(bgra_premultiplied: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra_premultiplied.len());
    let (pixels, _remainder) = bgra_premultiplied.as_chunks::<4>();
    for pixel in pixels {
        let [b, g, r, a] = *pixel;
        match a {
            0 => out.extend_from_slice(&[0, 0, 0, 0]),
            255 => out.extend_from_slice(&[r, g, b, 255]),
            _ => {
                let alpha = u32::from(a);
                let unpremultiply = |channel: u8| -> u8 {
                    ((u32::from(channel) * 255 + alpha / 2) / alpha).min(255) as u8
                };
                out.extend_from_slice(&[
                    unpremultiply(r),
                    unpremultiply(g),
                    unpremultiply(b),
                    a,
                ]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_mode_is_1280x720_60hz_bgra() {
        assert_eq!(FIXED_MODE_1280X720_BGRA.width, 1280);
        assert_eq!(FIXED_MODE_1280X720_BGRA.height, 720);
        assert_eq!(FIXED_MODE_1280X720_BGRA.refresh_mhz, 60_000);
        assert_eq!(FIXED_MODE_1280X720_BGRA.scale_120ths, 120);
        assert_eq!(SCANOUT_BYTES_PER_PIXEL, 4);
        assert_eq!(SCANOUT_SPAN, 1280 * 720 * 4);
        assert_eq!(FIXED_MODE_1280X720_BGRA.period_ns(), 16_666_666);
    }

    #[test]
    fn scanout_span_uses_stride_and_handles_empty_ranges() {
        let tight = Scanout {
            width: 2,
            height: 2,
            stride: 8,
            offset: 64,
        };
        assert_eq!(tight.span(), 16);
        let padded = Scanout {
            width: 2,
            height: 3,
            stride: 16,
            offset: 0,
        };
        assert_eq!(padded.span(), 40);
        let empty = Scanout {
            width: 0,
            height: 4,
            stride: 16,
            offset: 0,
        };
        assert_eq!(empty.span(), 0);
    }

    #[test]
    fn straight_rgba_converts_premultiplied_bgra() {
        // Opaque BGRA (B=30, G=20, R=10) -> RGBA (10, 20, 30, 255).
        assert_eq!(straight_rgba(&[30, 20, 10, 255]), vec![10, 20, 30, 255]);
        // Fully transparent pixels have no RGB contribution.
        assert_eq!(straight_rgba(&[30, 20, 10, 0]), vec![0, 0, 0, 0]);
        // Half-alpha red (premultiplied R=128, A=128) -> straight R=255.
        assert_eq!(straight_rgba(&[0, 0, 128, 128]), vec![255, 0, 0, 128]);
        // One source pixel per four input bytes; preserves order of pixels.
        assert_eq!(
            straight_rgba(&[1, 2, 3, 255, 4, 5, 6, 0]),
            vec![3, 2, 1, 255, 0, 0, 0, 0]
        );
    }
}
