// SPDX-License-Identifier: MIT
//
//! Surface geometry shared by IOSurface backings and host composition.
//!
//! The guest-facing surface metadata comes from macsandbox's synthetic
//! `IOSurfaceRoot` user client; the pixel bytes come from the cross-worker
//! shared-memory backing already allocated by the Mach broker. BGRA8 and
//! 64-bit half-float RGBA surfaces are validated and exposed through a typed
//! pixel view that converts to BGRA8.

use std::fmt;

/// `IOSurface`/`CoreVideo` 32-bit BGRA pixel format (`'BGRA'`).
pub const IOSURFACE_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241;
/// `IOSurface`/`CoreVideo` 64-bit half-float RGBA pixel format (`'RGhA'`).
pub const IOSURFACE_PIXEL_FORMAT_RGBA_HALF: u32 = 0x5247_6841;

/// Bytes per pixel for packed 32-bit BGRA surfaces.
pub const BYTES_PER_PIXEL: u32 = 4;
/// Bytes per pixel for 64-bit half-float RGBA surfaces.
pub const BYTES_PER_PIXEL_RGBA_HALF: u32 = 8;

/// Bytes per pixel for a supported IOSurface pixel format.
pub fn bytes_per_pixel_for_format(pixel_format: u32) -> Option<u32> {
    match pixel_format {
        IOSURFACE_PIXEL_FORMAT_BGRA => Some(BYTES_PER_PIXEL),
        IOSURFACE_PIXEL_FORMAT_RGBA_HALF => Some(BYTES_PER_PIXEL_RGBA_HALF),
        _ => None,
    }
}

/// Why a surface geometry or view is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceError {
    /// Width or height is zero.
    Empty,
    /// Only BGRA8 and half-float RGBA are understood by the software presenter.
    UnsupportedPixelFormat(u32),
    /// `bytes_per_row` is smaller than `width * bytes_per_pixel`.
    RowTooSmall {
        /// `bytes_per_row` supplied by the caller.
        bytes_per_row: u32,
        /// Minimum row size (`width * 4`).
        minimum: u64,
    },
    /// Stride times height overflows or exceeds the byte slice.
    OutOfBounds {
        /// Required bytes.
        needed: u64,
        /// Available bytes.
        available: u64,
    },
}

impl fmt::Display for SurfaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SurfaceError::Empty => write!(f, "surface has a zero width or height"),
            SurfaceError::UnsupportedPixelFormat(format) => {
                write!(f, "unsupported IOSurface pixel format {format:#x}")
            }
            SurfaceError::RowTooSmall {
                bytes_per_row,
                minimum,
            } => write!(
                f,
                "bytes_per_row {bytes_per_row} is smaller than {minimum} for a surface row"
            ),
            SurfaceError::OutOfBounds { needed, available } => write!(
                f,
                "surface needs {needed} bytes but the backing holds {available}"
            ),
        }
    }
}

impl std::error::Error for SurfaceError {}

/// Geometry of one surface plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceGeometry {
    /// Pixels per row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// Bytes between the start of consecutive rows.
    pub bytes_per_row: u32,
    /// IOSurface pixel format (`'BGRA'` or 64-bit half-float `'RGhA'`).
    pub pixel_format: u32,
}

impl SurfaceGeometry {
    /// Geometry for a tightly packed BGRA8 surface.
    pub fn bgra8(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            bytes_per_row: width.saturating_mul(BYTES_PER_PIXEL),
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
        }
    }

    /// Builds geometry from the public IOSurface metadata fields.
    pub fn from_parts(
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: u32,
    ) -> Self {
        Self {
            width,
            height,
            bytes_per_row,
            pixel_format,
        }
    }

    /// Minimum bytes a row must hold for `width` pixels.
    pub fn bytes_per_pixel(&self) -> Option<u32> {
        bytes_per_pixel_for_format(self.pixel_format)
    }

    /// Minimum bytes a row must hold for `width` pixels.
    pub fn minimum_row_bytes(&self) -> u64 {
        let bpp = self.bytes_per_pixel().unwrap_or(BYTES_PER_PIXEL);
        u64::from(self.width) * u64::from(bpp)
    }

    /// Bytes from the first row start to the end of the last row's stride.
    pub fn byte_len(&self) -> Option<u64> {
        u64::from(self.bytes_per_row).checked_mul(u64::from(self.height))
    }

    /// Bytes actually touched by pixel reads: every row up to the last uses
    /// its full stride, and the last row only needs `width * 4` bytes (its
    /// trailing stride padding need not exist).
    pub fn required_len(&self) -> Option<u64> {
        if self.height == 0 {
            return Some(0);
        }
        u64::from(self.bytes_per_row)
            .checked_mul(u64::from(self.height - 1))
            .and_then(|rows| rows.checked_add(self.minimum_row_bytes()))
    }

    /// Checks that the geometry is non-empty, in a supported format and
    /// consistently strided.
    pub fn validate(&self) -> Result<(), SurfaceError> {
        if self.width == 0 || self.height == 0 {
            return Err(SurfaceError::Empty);
        }
        if self.bytes_per_pixel().is_none() {
            return Err(SurfaceError::UnsupportedPixelFormat(self.pixel_format));
        }
        let minimum = self.minimum_row_bytes();
        if u64::from(self.bytes_per_row) < minimum {
            return Err(SurfaceError::RowTooSmall {
                bytes_per_row: self.bytes_per_row,
                minimum,
            });
        }
        Ok(())
    }

    /// Validates the geometry and that `available` bytes cover the whole plane.
    pub fn validate_against_len(&self, available: u64) -> Result<(), SurfaceError> {
        self.validate()?;
        let needed = self.required_len().ok_or(SurfaceError::OutOfBounds {
            needed: u64::MAX,
            available,
        })?;
        if needed > available {
            return Err(SurfaceError::OutOfBounds { needed, available });
        }
        Ok(())
    }
}

/// A validated borrowed BGRA8 surface plane.
#[derive(Debug, Clone, Copy)]
pub struct SurfaceView<'a> {
    geometry: SurfaceGeometry,
    pixels: &'a [u8],
}

impl<'a> SurfaceView<'a> {
    /// Wraps `pixels` after checking `geometry` against their length.
    pub fn new(geometry: SurfaceGeometry, pixels: &'a [u8]) -> Result<Self, SurfaceError> {
        geometry.validate_against_len(pixels.len() as u64)?;
        Ok(Self { geometry, pixels })
    }

    /// Validated geometry.
    pub fn geometry(&self) -> SurfaceGeometry {
        self.geometry
    }

    /// Width in pixels.
    pub fn width(&self) -> u32 {
        self.geometry.width
    }

    /// Height in pixels.
    pub fn height(&self) -> u32 {
        self.geometry.height
    }

    /// Full backing slice including any row padding.
    pub fn bytes(&self) -> &'a [u8] {
        self.pixels
    }

    /// One row's pixel bytes (`width * bytes_per_pixel`, without stride
    /// padding).
    pub fn row(&self, y: u32) -> Option<&'a [u8]> {
        if y >= self.geometry.height {
            return None;
        }
        let start = u64::from(y) * u64::from(self.geometry.bytes_per_row);
        let row_bytes = self.geometry.minimum_row_bytes();
        let end = start.checked_add(row_bytes)?;
        let start = usize::try_from(start).ok()?;
        let end = usize::try_from(end).ok()?;
        self.pixels.get(start..end)
    }

    /// One pixel converted to `[b, g, r, a]`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.geometry.width {
            return None;
        }
        let row = self.row(y)?;
        let bpp = self.geometry.bytes_per_pixel()? as usize;
        let offset = (x as usize).checked_mul(bpp)?;
        let pixel = row.get(offset..offset + bpp)?;
        match self.geometry.pixel_format {
            IOSURFACE_PIXEL_FORMAT_BGRA => Some([pixel[0], pixel[1], pixel[2], pixel[3]]),
            IOSURFACE_PIXEL_FORMAT_RGBA_HALF => {
                let r = half_to_u8(u16::from_le_bytes([pixel[0], pixel[1]]));
                let g = half_to_u8(u16::from_le_bytes([pixel[2], pixel[3]]));
                let b = half_to_u8(u16::from_le_bytes([pixel[4], pixel[5]]));
                let a = half_to_u8(u16::from_le_bytes([pixel[6], pixel[7]]));
                Some([b, g, r, a])
            }
            _ => None,
        }
    }

    /// Writes row `y` converted to packed BGRA8 into `dst`.
    pub fn write_bgra8_row(&self, y: u32, dst: &mut [u8]) -> bool {
        let Some(row) = self.row(y) else {
            return false;
        };
        let width = self.geometry.width as usize;
        let Some(out) = dst.get_mut(..width * 4) else {
            return false;
        };
        match self.geometry.pixel_format {
            IOSURFACE_PIXEL_FORMAT_BGRA => {
                out.copy_from_slice(row);
                true
            }
            IOSURFACE_PIXEL_FORMAT_RGBA_HALF => {
                for (x, pixel) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    let offset = x * 8;
                    let Some(p) = row.get(offset..offset + 8) else {
                        return false;
                    };
                    let r = half_to_u8(u16::from_le_bytes([p[0], p[1]]));
                    let g = half_to_u8(u16::from_le_bytes([p[2], p[3]]));
                    let b = half_to_u8(u16::from_le_bytes([p[4], p[5]]));
                    let a = half_to_u8(u16::from_le_bytes([p[6], p[7]]));
                    *pixel = [b, g, r, a];
                }
                true
            }
            _ => false,
        }
    }
}

fn half_to_f32(half: u16) -> f32 {
    let sign = u32::from((half >> 15) & 1);
    let exp = u32::from((half >> 10) & 0x1f);
    let frac = u32::from(half & 0x03ff);
    let bits = if exp == 0 {
        if frac == 0 {
            sign << 31
        } else {
            let mut exp32 = 127 - 15 + 1;
            let mut frac32 = frac;
            while frac32 & 0x400 == 0 {
                frac32 <<= 1;
                exp32 -= 1;
            }
            frac32 &= 0x3ff;
            (sign << 31) | (exp32 << 23) | (frac32 << 13)
        }
    } else if exp == 0x1f {
        (sign << 31) | 0x7f80_0000 | (frac << 13)
    } else {
        (sign << 31) | ((exp + 127 - 15) << 23) | (frac << 13)
    };
    f32::from_bits(bits)
}

fn half_to_u8(half: u16) -> u8 {
    let value = half_to_f32(half);
    if value.is_nan() {
        return 0;
    }
    let scaled = (value.clamp(0.0, 1.0) * 255.0 + 0.5).floor();
    scaled as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_validates_bgra_rows_and_bounds() {
        let mut geometry = SurfaceGeometry::bgra8(4, 3);
        assert_eq!(geometry.bytes_per_row, 16);
        assert_eq!(geometry.byte_len(), Some(48));
        assert!(geometry.validate().is_ok());
        assert!(geometry.validate_against_len(48).is_ok());
        assert_eq!(
            geometry.validate_against_len(47),
            Err(SurfaceError::OutOfBounds {
                needed: 48,
                available: 47
            })
        );

        geometry.bytes_per_row = 12;
        assert_eq!(
            geometry.validate(),
            Err(SurfaceError::RowTooSmall {
                bytes_per_row: 12,
                minimum: 16
            })
        );

        let mut wrong_format = SurfaceGeometry::bgra8(4, 3);
        wrong_format.pixel_format = 0x4247_5234;
        assert_eq!(
            wrong_format.validate(),
            Err(SurfaceError::UnsupportedPixelFormat(0x4247_5234))
        );

        let mut empty = SurfaceGeometry::bgra8(4, 3);
        empty.height = 0;
        assert_eq!(empty.validate(), Err(SurfaceError::Empty));
    }

    #[test]
    fn view_reads_padded_rows_without_leaking_padding() {
        // 2x2 BGRA with 12-byte stride: rows have 4 bytes of padding.
        let mut bytes = vec![0u8; 24];
        bytes[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        bytes[12..20].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
        let geometry = SurfaceGeometry {
            width: 2,
            height: 2,
            bytes_per_row: 12,
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
        };
        let view = SurfaceView::new(geometry, &bytes).expect("valid view");
        assert_eq!(view.pixel(0, 0), Some([1, 2, 3, 4]));
        assert_eq!(view.pixel(1, 0), Some([5, 6, 7, 8]));
        assert_eq!(view.pixel(0, 1), Some([9, 10, 11, 12]));
        assert_eq!(view.pixel(1, 1), Some([13, 14, 15, 16]));
        assert_eq!(view.pixel(2, 0), None);
        assert_eq!(view.pixel(0, 2), None);
        assert_eq!(view.row(0).unwrap().len(), 8);
    }

    #[test]
    fn surface_metadata_converts_to_geometry() {
        let geometry =
            SurfaceGeometry::from_parts(64, 32, 256, IOSURFACE_PIXEL_FORMAT_BGRA);
        assert_eq!(geometry, SurfaceGeometry::bgra8(64, 32));
    }

    #[test]
    fn half_float_rgba_geometry_and_pixel_conversion() {
        let geometry =
            SurfaceGeometry::from_parts(2, 1, 16, IOSURFACE_PIXEL_FORMAT_RGBA_HALF);
        assert_eq!(geometry.bytes_per_pixel(), Some(8));
        assert_eq!(geometry.minimum_row_bytes(), 16);
        assert!(geometry.validate().is_ok());
        assert!(geometry.validate_against_len(16).is_ok());

        // Pixel 0: R=1.0, G=0.5, B=0.0, A=1.0.
        // Pixel 1: R=0.0, G=0.25, B=1.0, A=0.5.
        let mut bytes = vec![0u8; 16];
        for (index, half) in [
            0x3c00u16, 0x3800, 0x0000, 0x3c00, 0x0000, 0x3400, 0x3c00, 0x3800,
        ]
        .iter()
        .enumerate()
        {
            bytes[index * 2..index * 2 + 2].copy_from_slice(&half.to_le_bytes());
        }
        let view = SurfaceView::new(geometry, &bytes).expect("view");
        assert_eq!(view.row(0).unwrap().len(), 16);
        assert_eq!(view.pixel(0, 0), Some([0, 128, 255, 255]));
        assert_eq!(view.pixel(1, 0), Some([255, 64, 0, 128]));
        let mut dst = vec![0u8; 8];
        assert!(view.write_bgra8_row(0, &mut dst));
        assert_eq!(dst, vec![0, 128, 255, 255, 255, 64, 0, 128]);
    }
}
