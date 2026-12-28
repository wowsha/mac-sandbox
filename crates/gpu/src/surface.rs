// SPDX-License-Identifier: MIT
//
//! BGRA8 surface geometry shared by IOSurface backings and host composition.
//!
//! The guest-facing surface metadata comes from macsandbox's synthetic
//! `IOSurfaceRoot` user client; the pixel bytes come from the cross-worker
//! shared-memory backing already allocated by the Mach broker. This module
//! only validates those two and offers a typed pixel view.

use std::fmt;

use macsandbox_iokit::mig::Surface;

/// `IOSurface`/`CoreVideo` 32-bit BGRA pixel format (`'BGRA'`).
pub const IOSURFACE_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241;

/// Bytes per pixel for every surface format supported by this slice.
pub const BYTES_PER_PIXEL: u32 = 4;

/// Why a surface geometry or view is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceError {
    /// Width or height is zero.
    Empty,
    /// Only 32-bit BGRA is understood by the software presenter.
    UnsupportedPixelFormat(u32),
    /// `bytes_per_row` is smaller than `width * 4`.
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
                "bytes_per_row {bytes_per_row} is smaller than {minimum} for a BGRA8 row"
            ),
            SurfaceError::OutOfBounds { needed, available } => write!(
                f,
                "surface needs {needed} bytes but the backing holds {available}"
            ),
        }
    }
}

impl std::error::Error for SurfaceError {}

/// Geometry of one BGRA8 surface plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceGeometry {
    /// Pixels per row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// Bytes between the start of consecutive rows.
    pub bytes_per_row: u32,
    /// IOSurface pixel format (`'BGRA'` = `0x42475241`).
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

    /// Reads geometry from a synthetic IOKit surface's public metadata.
    pub fn from_iokit(surface: &Surface) -> Self {
        Self {
            width: surface.width,
            height: surface.height,
            bytes_per_row: surface.bytes_per_row,
            pixel_format: surface.pixel_format,
        }
    }

    /// Minimum bytes a row must hold for `width` BGRA8 pixels.
    pub fn minimum_row_bytes(&self) -> u64 {
        u64::from(self.width) * u64::from(BYTES_PER_PIXEL)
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

    /// Checks that the geometry is non-empty, BGRA8 and consistently strided.
    pub fn validate(&self) -> Result<(), SurfaceError> {
        if self.width == 0 || self.height == 0 {
            return Err(SurfaceError::Empty);
        }
        if self.pixel_format != IOSURFACE_PIXEL_FORMAT_BGRA {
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

    /// One row's pixel bytes (`width * 4` bytes, without stride padding).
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

    /// One pixel as `[b, g, r, a]`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.geometry.width {
            return None;
        }
        let row = self.row(y)?;
        let offset = (x as usize).checked_mul(BYTES_PER_PIXEL as usize)?;
        let pixel = row.get(offset..offset + 4)?;
        Some([pixel[0], pixel[1], pixel[2], pixel[3]])
    }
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
    fn iokit_surface_metadata_converts_to_geometry() {
        let surface = Surface {
            id: 7,
            width: 64,
            height: 32,
            bytes_per_row: 256,
            bytes_per_element: 4,
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
            alloc_size: 8192,
            seed: 1,
            lock_count: 0,
            use_count: 1,
            values: Default::default(),
            shm_id: 3,
            shm_size: 8192,
            shm_backing_size: 65536,
        };
        let geometry = SurfaceGeometry::from_iokit(&surface);
        assert_eq!(geometry, SurfaceGeometry::bgra8(64, 32));
    }
}
