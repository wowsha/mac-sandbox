// SPDX-License-Identifier: MIT
//
//! Software display state and host-frame composition.
//!
//! [`Display`] mirrors the display state a virtual GPU/display device holds:
//! the current [`Mode`], the guest's scanout into a bounded region, cursor
//! image/position/visibility and panel power. [`Display::render_scanout`] and
//! [`Display::render_surface`] compose a BGRA8 host [`HostFrame`] on the CPU,
//! scaling to the requested host output size and drawing the cursor with
//! straight-alpha source-over blending. This is the portable fallback behind
//! the future Vulkan/Metal presenter and gives the WindowServer path a
//! testable framebuffer contract today.

use std::fmt;

use crate::display::{CursorImage, Mode, SCANOUT_BYTES_PER_PIXEL, Scanout};
use crate::surface::{IOSURFACE_PIXEL_FORMAT_BGRA, SurfaceError, SurfaceGeometry, SurfaceView};

/// A packed BGRA8 host frame (`stride == width * 4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFrame {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl HostFrame {
    /// Allocates a zeroed `width` x `height` BGRA8 frame. Returns `None` for
    /// zero/oversized dimensions.
    pub fn new(width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        let len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        Some(Self {
            width,
            height,
            pixels: vec![0; len],
        })
    }

    /// Allocates an opaque-black `width` x `height` frame.
    pub fn black(width: u32, height: u32) -> Option<Self> {
        let mut frame = Self::new(width, height)?;
        for pixel in frame.pixels.as_chunks_mut::<4>().0 {
            pixel[3] = 255;
        }
        Some(frame)
    }

    /// Frame width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Frame height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Row stride in bytes (always `width * 4`).
    pub fn stride(&self) -> u32 {
        self.width * 4
    }

    /// Packed BGRA8 bytes, rows top to bottom.
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Mutable packed BGRA8 bytes for a host window/presenter upload.
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    /// Pixel at `(x, y)` as `[b, g, r, a]`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let offset = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let px = self.pixels.get(offset..offset + 4)?;
        Some([px[0], px[1], px[2], px[3]])
    }
}

/// A validated cursor state ready for composition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorState {
    /// Cursor glyph, straight-alpha RGBA.
    pub image: CursorImage,
    /// Hot-spot position in display pixels.
    pub x: i32,
    /// Hot-spot position in display pixels.
    pub y: i32,
    /// Whether the cursor is drawn.
    pub visible: bool,
}

/// Why a host frame could not be composed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentError {
    /// Output dimensions were zero or could not be allocated.
    InvalidOutputSize {
        /// Requested width.
        width: u32,
        /// Requested height.
        height: u32,
    },
    /// The scanout descriptor has a zero side or a short stride.
    InvalidScanout {
        /// Scanout width.
        width: u32,
        /// Scanout height.
        height: u32,
        /// Scanout stride.
        stride: u32,
    },
    /// The scanout range extends past the supplied scanout region bytes.
    ScanoutOutOfBounds {
        /// Scanout offset in the region.
        offset: u64,
        /// Bytes from offset to the last row's end.
        span: u64,
        /// Region length supplied by the caller.
        region_len: u64,
    },
    /// The cursor image's RGBA payload does not match its dimensions.
    InvalidCursorImage {
        /// Cursor width.
        width: u32,
        /// Cursor height.
        height: u32,
        /// Payload bytes supplied.
        len: usize,
    },
    /// A source surface failed validation.
    Surface(SurfaceError),
}

impl fmt::Display for PresentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PresentError::InvalidOutputSize { width, height } => {
                write!(f, "invalid output size {width}x{height}")
            }
            PresentError::InvalidScanout {
                width,
                height,
                stride,
            } => write!(f, "invalid scanout {width}x{height} stride {stride}"),
            PresentError::ScanoutOutOfBounds {
                offset,
                span,
                region_len,
            } => write!(
                f,
                "scanout {span} bytes at offset {offset} exceeds region of {region_len} bytes"
            ),
            PresentError::InvalidCursorImage { width, height, len } => write!(
                f,
                "cursor {width}x{height} needs {} RGBA bytes, got {len}",
                u64::from(*width) * u64::from(*height) * 4
            ),
            PresentError::Surface(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PresentError {}

impl From<SurfaceError> for PresentError {
    fn from(value: SurfaceError) -> Self {
        PresentError::Surface(value)
    }
}

/// Display state and CPU frame composer.
#[derive(Clone, Debug)]
pub struct Display {
    mode: Mode,
    panel_on: bool,
    scanout: Option<Scanout>,
    cursor_image: Option<CursorImage>,
    cursor_pos: (i32, i32),
    cursor_visible: bool,
    revision: u64,
}

impl Display {
    /// Creates a powered-on display with no scanout or cursor.
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            panel_on: true,
            scanout: None,
            cursor_image: None,
            cursor_pos: (0, 0),
            cursor_visible: false,
            revision: 0,
        }
    }

    /// Current display mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Sets the display mode, bumping the revision if it changed.
    pub fn set_mode(&mut self, mode: Mode) {
        if self.mode != mode {
            self.mode = mode;
            self.bump();
        }
    }

    /// Whether the panel is powered on.
    pub fn panel_on(&self) -> bool {
        self.panel_on
    }

    /// Sets panel power (`false` shows black with no cursor until on again).
    pub fn set_panel_power(&mut self, on: bool) {
        if self.panel_on != on {
            self.panel_on = on;
            self.bump();
        }
    }

    /// Current scanout descriptor, if the guest set one.
    pub fn scanout(&self) -> Option<Scanout> {
        self.scanout
    }

    /// Sets or clears the guest scanout, bumping the revision on change.
    pub fn set_scanout(&mut self, scanout: Option<Scanout>) {
        if self.scanout != scanout {
            self.scanout = scanout;
            self.bump();
        }
    }

    /// Sets or removes the cursor image. `None` removes it; `Some` validates
    /// that `width * height * 4` equals `rgba.len()`.
    pub fn set_cursor_image(&mut self, image: Option<CursorImage>) -> Result<(), PresentError> {
        if let Some(image) = &image {
            let needed = u64::from(image.width)
                .checked_mul(u64::from(image.height))
                .and_then(|v| v.checked_mul(4));
            if image.width == 0 || image.height == 0 || needed != Some(image.rgba.len() as u64) {
                return Err(PresentError::InvalidCursorImage {
                    width: image.width,
                    height: image.height,
                    len: image.rgba.len(),
                });
            }
        }
        if self.cursor_image != image {
            self.cursor_image = image;
            self.bump();
        }
        Ok(())
    }

    /// Moves the cursor hot spot in display pixels and sets visibility.
    pub fn move_cursor(&mut self, x: i32, y: i32, visible: bool) {
        if self.cursor_pos != (x, y) || self.cursor_visible != visible {
            self.cursor_pos = (x, y);
            self.cursor_visible = visible;
            self.bump();
        }
    }

    /// Current cursor image/position/visibility when both an image exists and
    /// the cursor is visible.
    pub fn cursor(&self) -> Option<CursorState> {
        let image = self.cursor_image.clone()?;
        if !self.cursor_visible {
            return None;
        }
        Some(CursorState {
            image,
            x: self.cursor_pos.0,
            y: self.cursor_pos.1,
            visible: true,
        })
    }

    /// Monotonic state revision, bumped whenever visible display state changes.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Composes the guest scanout from `region` (the bounded scanout room).
    /// `output` defaults to the scanout size, or the mode size when no scanout
    /// is active. An off panel or blank scanout yields an opaque-black frame.
    pub fn render_scanout(
        &self,
        region: &[u8],
        output: Option<(u32, u32)>,
    ) -> Result<HostFrame, PresentError> {
        let fallback = match self.scanout {
            Some(scanout) => (scanout.width, scanout.height),
            None => (self.mode.width, self.mode.height),
        };
        let output = resolve_output(output, fallback)?;
        if !self.panel_on {
            return black(output);
        }
        let Some(scanout) = self.scanout else {
            return black(output);
        };
        let min_stride = scanout.width.saturating_mul(SCANOUT_BYTES_PER_PIXEL);
        if scanout.width == 0 || scanout.height == 0 || scanout.stride < min_stride {
            return Err(PresentError::InvalidScanout {
                width: scanout.width,
                height: scanout.height,
                stride: scanout.stride,
            });
        }
        let span = scanout.span();
        let end = scanout
            .offset
            .checked_add(span)
            .ok_or(PresentError::ScanoutOutOfBounds {
                offset: scanout.offset,
                span,
                region_len: region.len() as u64,
            })?;
        if end > region.len() as u64 {
            return Err(PresentError::ScanoutOutOfBounds {
                offset: scanout.offset,
                span,
                region_len: region.len() as u64,
            });
        }
        let start =
            usize::try_from(scanout.offset).map_err(|_| PresentError::ScanoutOutOfBounds {
                offset: scanout.offset,
                span,
                region_len: region.len() as u64,
            })?;
        let end = usize::try_from(end).map_err(|_| PresentError::ScanoutOutOfBounds {
            offset: scanout.offset,
            span,
            region_len: region.len() as u64,
        })?;
        let geometry = SurfaceGeometry {
            width: scanout.width,
            height: scanout.height,
            bytes_per_row: scanout.stride,
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
        };
        let view = SurfaceView::new(geometry, &region[start..end])?;
        self.compose_view(&view, output)
    }

    /// Composes a presented surface (for example a mapped IOSurface) into a
    /// host frame. `output` defaults to the display mode size, or the surface
    /// size if the mode is empty. An off panel yields an opaque-black frame.
    pub fn render_surface(
        &self,
        surface: &SurfaceView<'_>,
        output: Option<(u32, u32)>,
    ) -> Result<HostFrame, PresentError> {
        let mode_size = (self.mode.width, self.mode.height);
        let fallback = if mode_size.0 > 0 && mode_size.1 > 0 {
            mode_size
        } else {
            (surface.width(), surface.height())
        };
        let output = resolve_output(output, fallback)?;
        if !self.panel_on {
            return black(output);
        }
        self.compose_view(surface, output)
    }

    fn bump(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    fn compose_view(
        &self,
        source: &SurfaceView<'_>,
        output: (u32, u32),
    ) -> Result<HostFrame, PresentError> {
        let mut src = HostFrame::new(source.width(), source.height()).ok_or(
            PresentError::InvalidOutputSize {
                width: source.width(),
                height: source.height(),
            },
        )?;
        let row_bytes = (source.width() as usize) * 4;
        for y in 0..source.height() {
            let dst_start = (y as usize) * row_bytes;
            let dst = &mut src.pixels[dst_start..dst_start + row_bytes];
            source.write_bgra8_row(y, dst);
        }
        self.overlay_cursor(&mut src);
        if (src.width, src.height) == output {
            return Ok(src);
        }
        let mut dst =
            HostFrame::new(output.0, output.1).ok_or(PresentError::InvalidOutputSize {
                width: output.0,
                height: output.1,
            })?;
        for y in 0..dst.height {
            let sy = ((u64::from(y) * u64::from(src.height)) / u64::from(dst.height)) as u32;
            for x in 0..dst.width {
                let sx = ((u64::from(x) * u64::from(src.width)) / u64::from(dst.width)) as u32;
                let src_off = ((sy as usize) * (src.width as usize) + sx as usize) * 4;
                let dst_off = ((y as usize) * (dst.width as usize) + x as usize) * 4;
                dst.pixels[dst_off..dst_off + 4].copy_from_slice(&src.pixels[src_off..src_off + 4]);
            }
        }
        Ok(dst)
    }

    fn overlay_cursor(&self, frame: &mut HostFrame) {
        let Some(cursor) = self.cursor() else {
            return;
        };
        let image = &cursor.image;
        let origin_x = i64::from(cursor.x) - i64::from(image.hot_spot.0);
        let origin_y = i64::from(cursor.y) - i64::from(image.hot_spot.1);
        for cy in 0..image.height {
            let dy = origin_y + i64::from(cy);
            if dy < 0 || dy >= i64::from(frame.height) {
                continue;
            }
            for cx in 0..image.width {
                let dx = origin_x + i64::from(cx);
                if dx < 0 || dx >= i64::from(frame.width) {
                    continue;
                }
                let src_off = ((cy as usize) * (image.width as usize) + cx as usize) * 4;
                let Some([r, g, b, a]) = image
                    .rgba
                    .get(src_off..src_off + 4)
                    .map(|p| [p[0], p[1], p[2], p[3]])
                else {
                    continue;
                };
                if a == 0 {
                    continue;
                }
                let dst_off = ((dy as usize) * (frame.width as usize) + dx as usize) * 4;
                if a == 255 {
                    frame.pixels[dst_off..dst_off + 4].copy_from_slice(&[b, g, r, 255]);
                    continue;
                }
                let sa = u32::from(a);
                let inv = 255 - sa;
                let blend = |src: u8, dst: u8| -> u8 {
                    let value = (u32::from(src) * sa + u32::from(dst) * inv + 127) / 255;
                    u8::try_from(value).unwrap_or(255)
                };
                let dst = &mut frame.pixels[dst_off..dst_off + 4];
                dst[0] = blend(b, dst[0]);
                dst[1] = blend(g, dst[1]);
                dst[2] = blend(r, dst[2]);
                dst[3] = 255;
            }
        }
    }
}

fn resolve_output(
    output: Option<(u32, u32)>,
    fallback: (u32, u32),
) -> Result<(u32, u32), PresentError> {
    let (width, height) = output.unwrap_or(fallback);
    if width == 0 || height == 0 {
        return Err(PresentError::InvalidOutputSize { width, height });
    }
    Ok((width, height))
}

fn black((width, height): (u32, u32)) -> Result<HostFrame, PresentError> {
    HostFrame::black(width, height).ok_or(PresentError::InvalidOutputSize { width, height })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(width: u32, height: u32) -> Mode {
        Mode {
            width,
            height,
            refresh_mhz: 60_000,
            scale_120ths: 120,
        }
    }

    fn cursor_image() -> CursorImage {
        CursorImage {
            width: 2,
            height: 1,
            hot_spot: (0, 0),
            // Pixel 0 opaque red; pixel 1 half-alpha white.
            rgba: vec![255, 0, 0, 255, 255, 255, 255, 128],
        }
    }

    #[test]
    fn scanout_composition_reads_offset_stride_and_blanks_when_clear() {
        let mut display = Display::new(mode(2, 2));
        let mut region = vec![0xAAu8; 16 + 16];
        region[16..24].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        region[24..32].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
        display.set_scanout(Some(Scanout {
            width: 2,
            height: 2,
            stride: 8,
            offset: 16,
        }));
        let frame = display.render_scanout(&region, None).expect("render");
        assert_eq!(frame.pixel(0, 0), Some([1, 2, 3, 4]));
        assert_eq!(frame.pixel(1, 0), Some([5, 6, 7, 8]));
        assert_eq!(frame.pixel(0, 1), Some([9, 10, 11, 12]));
        assert_eq!(frame.pixel(1, 1), Some([13, 14, 15, 16]));

        display.set_scanout(None);
        let frame = display
            .render_scanout(&region, Some((2, 2)))
            .expect("blank");
        assert_eq!(frame.pixel(0, 0), Some([0, 0, 0, 255]));

        display.set_scanout(Some(Scanout {
            width: 2,
            height: 2,
            stride: 8,
            offset: 16,
        }));
        assert!(matches!(
            display.render_scanout(&region[..20], None),
            Err(PresentError::ScanoutOutOfBounds { .. })
        ));
        let mut bad = display.clone();
        bad.set_scanout(Some(Scanout {
            width: 2,
            height: 2,
            stride: 4,
            offset: 0,
        }));
        assert!(matches!(
            bad.render_scanout(&region, None),
            Err(PresentError::InvalidScanout { .. })
        ));
    }

    #[test]
    fn surface_render_scales_nearest_and_panel_off_blank() {
        let mut source = vec![0u8; 2 * 2 * 4];
        source[0..4].copy_from_slice(&[1, 0, 0, 255]);
        source[4..8].copy_from_slice(&[2, 0, 0, 255]);
        source[8..12].copy_from_slice(&[3, 0, 0, 255]);
        source[12..16].copy_from_slice(&[4, 0, 0, 255]);
        let geometry = SurfaceGeometry::bgra8(2, 2);
        let view = SurfaceView::new(geometry, &source).expect("view");
        let mut display = Display::new(mode(4, 4));
        let frame = display.render_surface(&view, None).expect("scaled");
        assert_eq!(frame.width(), 4);
        assert_eq!(frame.pixel(0, 0), Some([1, 0, 0, 255]));
        assert_eq!(frame.pixel(1, 1), Some([1, 0, 0, 255]));
        assert_eq!(frame.pixel(2, 2), Some([4, 0, 0, 255]));
        assert_eq!(frame.pixel(3, 0), Some([2, 0, 0, 255]));

        display.set_panel_power(false);
        let frame = display.render_surface(&view, Some((2, 2))).expect("off");
        assert_eq!(frame.pixel(0, 0), Some([0, 0, 0, 255]));
        let frame = display
            .render_scanout(&[0u8; 4], Some((1, 1)))
            .expect("off");
        assert_eq!(frame.pixel(0, 0), Some([0, 0, 0, 255]));
    }

    #[test]
    fn cursor_overlays_straight_rgba_and_clips_to_frame() {
        let mut display = Display::new(mode(2, 1));
        let mut source = vec![0u8; 2 * 4];
        source.copy_from_slice(&[10, 20, 30, 255, 100, 100, 100, 255]);
        let view = SurfaceView::new(SurfaceGeometry::bgra8(2, 1), &source).expect("view");
        display
            .set_cursor_image(Some(cursor_image()))
            .expect("cursor");
        display.move_cursor(0, 0, true);
        let frame = display.render_surface(&view, None).expect("render");
        assert_eq!(frame.pixel(0, 0), Some([0, 0, 255, 255]));
        let blended = frame.pixel(1, 0).expect("pixel");
        // Half-alpha white over BGRA (100,100,100):
        // (255*128 + 100*127 + 127) / 255 = 178.
        assert_eq!(blended, [178, 178, 178, 255]);

        // Move right by one: the second cursor pixel is clipped away.
        display.move_cursor(1, 0, true);
        let frame = display.render_surface(&view, None).expect("render");
        assert_eq!(frame.pixel(0, 0), Some([10, 20, 30, 255]));
        assert_eq!(frame.pixel(1, 0), Some([0, 0, 255, 255]));

        display.move_cursor(0, -1, true);
        let frame = display.render_surface(&view, None).expect("render");
        assert_eq!(frame.pixel(0, 0), Some([10, 20, 30, 255]));
    }

    #[test]
    fn half_float_surface_composes_to_bgra8() {
        let mut bytes = vec![0u8; 8];
        // R=1.0, G=0.5, B=0.25, A=1.0 as little-endian IEEE half floats.
        for (index, half) in [0x3c00u16, 0x3800, 0x3400, 0x3c00].iter().enumerate() {
            bytes[index * 2..index * 2 + 2].copy_from_slice(&half.to_le_bytes());
        }
        let geometry = SurfaceGeometry::from_parts(
            1,
            1,
            8,
            crate::surface::IOSURFACE_PIXEL_FORMAT_RGBA_HALF,
        );
        let view = SurfaceView::new(geometry, &bytes).expect("view");
        let display = Display::new(mode(2, 2));
        let frame = display.render_surface(&view, None).expect("compose");
        assert_eq!(frame.pixel(0, 0), Some([64, 128, 255, 255]));
        assert_eq!(frame.pixel(1, 1), Some([64, 128, 255, 255]));
    }

    #[test]
    fn invalid_cursor_image_and_revision_tracking() {
        let mut display = Display::new(mode(8, 8));
        let mut bad = cursor_image();
        bad.rgba.pop();
        assert!(matches!(
            display.set_cursor_image(Some(bad)),
            Err(PresentError::InvalidCursorImage { .. })
        ));
        assert_eq!(display.revision(), 0);
        display.set_mode(mode(8, 8));
        assert_eq!(display.revision(), 0);
        display.set_mode(mode(16, 8));
        assert_eq!(display.revision(), 1);
        display.set_scanout(Some(Scanout {
            width: 1,
            height: 1,
            stride: 4,
            offset: 0,
        }));
        assert_eq!(display.revision(), 2);
        display.set_panel_power(false);
        assert_eq!(display.revision(), 3);
    }
}
