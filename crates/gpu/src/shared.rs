// SPDX-License-Identifier: MIT
//
//! Host read views of macsandbox IOSurface shared backings.
//!
//! The synthetic `IOSurfaceRoot` user client owns surface metadata and the
//! Mach broker allocates a named cross-process section for each surface's
//! pixels. A host display/GPU sidecar receives the surface id and metadata
//! (out of band through the broker/IOKit state) and maps the same section
//! through [`macsandbox_kernel::sharedmem::MappedSection`], so writes from
//! guest workers appear live without copying.

use std::fmt;

use macsandbox_iokit::mig::Surface;
use macsandbox_kernel::sharedmem::{MappedSection, SharedMemError};

use crate::surface::{SurfaceError, SurfaceGeometry, SurfaceView};

/// Why a shared surface could not be mapped or validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedSurfaceError {
    /// The IOKit surface has no backing object yet (`shm_id`/`shm_size` unset).
    NotReady,
    /// The requested mapping size does not fit a host address space usize.
    TooLarge(u64),
    /// The surface geometry and the backing length disagree.
    InvalidGeometry(SurfaceError),
    /// Opening or mapping the host shared section failed.
    Mapping(SharedMemError),
}

impl fmt::Display for SharedSurfaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SharedSurfaceError::NotReady => {
                write!(f, "IOSurface has no shared backing allocated yet")
            }
            SharedSurfaceError::TooLarge(size) => {
                write!(f, "shared surface size {size} exceeds host usize")
            }
            SharedSurfaceError::InvalidGeometry(err) => err.fmt(f),
            SharedSurfaceError::Mapping(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SharedSurfaceError {}

impl From<SurfaceError> for SharedSurfaceError {
    fn from(value: SurfaceError) -> Self {
        SharedSurfaceError::InvalidGeometry(value)
    }
}

impl From<SharedMemError> for SharedSurfaceError {
    fn from(value: SharedMemError) -> Self {
        SharedSurfaceError::Mapping(value)
    }
}

/// A live read-only mapping of an IOSurface backing.
#[derive(Debug)]
pub struct SharedSurface {
    mapping: MappedSection,
    geometry: SurfaceGeometry,
}

impl SharedSurface {
    /// Opens an existing shared object `surface_id` and maps `map_size` bytes
    /// read-only after checking it holds `geometry`.
    pub fn open(
        surface_id: u64,
        geometry: SurfaceGeometry,
        map_size: u64,
    ) -> Result<Self, SharedSurfaceError> {
        if surface_id == 0 || map_size == 0 {
            return Err(SharedSurfaceError::NotReady);
        }
        geometry.validate_against_len(map_size)?;
        let map_size =
            usize::try_from(map_size).map_err(|_| SharedSurfaceError::TooLarge(map_size))?;
        let mapping = MappedSection::open_read_only(surface_id, map_size)?;
        Ok(Self { mapping, geometry })
    }

    /// Opens the shared backing attached to a synthetic IOKit surface.
    pub fn from_iokit(surface: &Surface) -> Result<Self, SharedSurfaceError> {
        if surface.shm_id == 0 || surface.shm_size == 0 {
            return Err(SharedSurfaceError::NotReady);
        }
        let geometry = SurfaceGeometry::from_parts(
            surface.width,
            surface.height,
            surface.bytes_per_row,
            surface.pixel_format,
        );
        let map_size = if surface.shm_size != 0 {
            surface.shm_size
        } else {
            surface.shm_backing_size
        };
        Self::open(surface.shm_id, geometry, map_size)
    }

    /// Surface geometry validated at open time.
    pub fn geometry(&self) -> SurfaceGeometry {
        self.geometry
    }

    /// Shared object id backing this surface.
    pub fn object_id(&self) -> u64 {
        self.mapping.id()
    }

    /// Borrow the live pixels as a validated surface view.
    pub fn view(&self) -> Result<SurfaceView<'_>, SurfaceError> {
        SurfaceView::new(self.geometry, self.mapping.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::IOSURFACE_PIXEL_FORMAT_BGRA;
    use macsandbox_kernel::sharedmem::{SHARED_SECTION_GRANULARITY, SharedSection};

    fn test_surface(shm_id: u64, width: u32, height: u32) -> Surface {
        let bytes_per_row = width * 4;
        Surface {
            id: 1,
            width,
            height,
            bytes_per_row,
            bytes_per_element: 4,
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
            alloc_size: u64::from(bytes_per_row) * u64::from(height),
            seed: 1,
            lock_count: 0,
            use_count: 1,
            values: Default::default(),
            shm_id,
            shm_size: SHARED_SECTION_GRANULARITY,
            shm_backing_size: SHARED_SECTION_GRANULARITY,
            element_width: 1,
            element_height: 1,
            protection_options: 0,
        }
    }

    #[test]
    fn unallocated_iokit_surface_is_not_ready() {
        let surface = test_surface(0, 4, 4);
        assert_eq!(
            SharedSurface::from_iokit(&surface).unwrap_err(),
            SharedSurfaceError::NotReady
        );
    }

    #[test]
    fn invalid_geometry_is_refused_before_mapping() {
        let mut surface = test_surface(1, 0, 4);
        surface.shm_size = SHARED_SECTION_GRANULARITY;
        assert_eq!(
            SharedSurface::from_iokit(&surface).unwrap_err(),
            SharedSurfaceError::InvalidGeometry(SurfaceError::Empty)
        );
        let mut geometry = SurfaceGeometry::bgra8(1024, 1024);
        geometry.pixel_format = 0;
        assert!(matches!(
            SharedSurface::open(1, geometry, SHARED_SECTION_GRANULARITY),
            Err(SharedSurfaceError::InvalidGeometry(
                SurfaceError::UnsupportedPixelFormat(0)
            ))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn shared_surface_reads_live_pixels_from_iosurface_section() {
        let id = macsandbox_kernel::sharedmem::allocate_local_id();
        let _section =
            SharedSection::create(id, SHARED_SECTION_GRANULARITY).expect("create section");
        let mut writer = MappedSection::open_read_write(id, SHARED_SECTION_GRANULARITY as usize)
            .expect("map rw");
        writer.as_slice_mut()[..8].copy_from_slice(&[0, 0, 255, 255, 255, 255, 0, 128]);

        let mut surface = test_surface(id, 2, 2);
        surface.bytes_per_row = 8;
        surface.alloc_size = 32;
        let shared = SharedSurface::from_iokit(&surface).expect("open shared surface");
        assert_eq!(shared.object_id(), id);
        assert_eq!(shared.geometry(), SurfaceGeometry::bgra8(2, 2));

        let view = shared.view().expect("view");
        assert_eq!(view.pixel(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(view.pixel(1, 0), Some([255, 255, 0, 128]));

        // The guest-side mapping writes live to the same section pages.
        writer.as_slice_mut()[8..12].copy_from_slice(&[1, 2, 3, 4]);
        let view = shared.view().expect("view again");
        assert_eq!(view.pixel(0, 1), Some([1, 2, 3, 4]));
    }

    #[cfg(windows)]
    #[test]
    fn shared_surface_refuses_undersized_backing() {
        let geometry = SurfaceGeometry::bgra8(64, 64);
        assert!(matches!(
            SharedSurface::open(1, geometry, 1024),
            Err(SharedSurfaceError::InvalidGeometry(
                SurfaceError::OutOfBounds { .. }
            ))
        ));
    }
}
