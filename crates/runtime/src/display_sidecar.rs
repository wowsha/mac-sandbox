//! Host display sidecar: IOSurface metadata discovery, live shared-pixel
//! mapping, display-pipe state and host frame capture.
//!
//! # Synthetic boundary and integration protocol
//!
//! `STUB(windowserver)` today a synthetic WindowServer reaches its event loop
//! but does not yet drive a real display-pipe user client. `STUB(display-sidecar)`
//! is the host-side consumer that a future synthetic display-pipe user client
//! (in `crates/iokit`/`crates/kernel`) should feed:
//!
//! 1. Metadata: IOSurfaces created through the broker-hosted `IOSurfaceRoot`
//!    user client are discovered with [`DisplaySidecar::sync_surfaces`] from
//!    any [`SurfaceSource`] (including [`crate::mach_broker::MachBroker`]) or
//!    fed directly with [`DisplaySidecar::register_surface`]. The sidecar opens
//!    each presented surface's shared section read-only through
//!    [`macsandbox_gpu::SharedSurface`] and revalidates geometry on render.
//! 2. Display state: [`DisplaySidecar::set_mode`],
//!    [`DisplaySidecar::set_panel_power`], cursor image/position helpers and
//!    optional scanout state mirror the synthetic display device.
//! 3. Display pipe: the synthetic display-pipe user client forwards `begin`,
//!    `submit` and `refresh` calls to
//!    [`DisplaySidecar::begin_transaction`],
//!    [`DisplaySidecar::submit_transaction`] and
//!    [`DisplaySidecar::refresh`]. `refresh` completes pending transactions via
//!    [`macsandbox_gpu::DisplayPipe`], composes the currently presented
//!    IOSurface (or a blank frame) with [`macsandbox_gpu::Display`], records it
//!    in the bounded frame ring and, when opted in, writes PPM/PNG capture
//!    files.
//!
//! The broker hosts one [`DisplaySidecar`] and exposes small delegating
//! methods on [`crate::mach_broker::MachBroker`] so kernel/IOKit wiring can
//! call it from the same supervisor process. Capture output is inert unless a
//! [`FrameOutput`] is explicitly installed.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub use macsandbox_gpu::{CaptureFormat, CursorImage, CursorState, Mode, Scanout};
use macsandbox_gpu::{
    Completion, Display, DisplayPipe, FrameRing, HostFrame, PipeError, PresentError, SharedSurface,
    SharedSurfaceError, SurfaceError,
};
use macsandbox_iokit::Surface;

/// Default display mode used when a sidecar starts before the guest selects
/// one: the fixed 1280x720 BGRA mode at 60 Hz, 1x scale.
pub const DEFAULT_DISPLAY_MODE: Mode = macsandbox_gpu::FIXED_MODE_1280X720_BGRA;

/// Default bounded in-memory host frame ring capacity.
pub const DEFAULT_FRAME_RING_CAPACITY: usize = 4;

/// Source of synthetic IOSurface metadata and shared-section ids.
///
/// Implemented by [`crate::mach_broker::MachBroker`] (live broker-hosted
/// `IOSurfaceRoot` state) and by the in-memory [`SurfaceTable`] for direct
/// kernel/sidecar wiring and tests.
pub trait SurfaceSource {
    /// Every known surface's metadata snapshot, in surface-id order.
    fn surface_metadata(&self) -> Vec<Surface>;
    /// Metadata for one surface id, if present.
    fn surface(&self, id: u64) -> Option<Surface>;
}

/// Simple in-memory [`SurfaceSource`] for direct metadata feed and tests.
#[derive(Clone, Debug, Default)]
pub struct SurfaceTable {
    surfaces: BTreeMap<u64, Surface>,
}

impl SurfaceTable {
    /// Creates an empty surface table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a surface's metadata by its `id`.
    pub fn insert(&mut self, surface: Surface) {
        self.surfaces.insert(surface.id, surface);
    }

    /// Removes a surface by id.
    pub fn remove(&mut self, id: u64) -> Option<Surface> {
        self.surfaces.remove(&id)
    }

    /// Looks up a surface by id.
    pub fn get(&self, id: u64) -> Option<&Surface> {
        self.surfaces.get(&id)
    }

    /// Number of tracked surfaces.
    pub fn len(&self) -> usize {
        self.surfaces.len()
    }

    /// Whether no surfaces are tracked.
    pub fn is_empty(&self) -> bool {
        self.surfaces.is_empty()
    }

    /// Iterates tracked surfaces in id order.
    pub fn iter(&self) -> impl Iterator<Item = &Surface> {
        self.surfaces.values()
    }
}

impl SurfaceSource for SurfaceTable {
    fn surface_metadata(&self) -> Vec<Surface> {
        self.surfaces.values().cloned().collect()
    }

    fn surface(&self, id: u64) -> Option<Surface> {
        self.surfaces.get(&id).cloned()
    }
}

impl SurfaceSource for crate::mach_broker::MachBroker {
    fn surface_metadata(&self) -> Vec<Surface> {
        self.iokit_surfaces()
    }

    fn surface(&self, id: u64) -> Option<Surface> {
        self.iokit_surface(id)
    }
}

/// Why a sidecar operation failed.
#[derive(Debug)]
pub enum SidecarError {
    /// A display-pipe submission named a surface the sidecar has no metadata
    /// for.
    UnknownSurface(u64),
    /// Opening or mapping a surface's shared section failed.
    Shared(SharedSurfaceError),
    /// A mapped surface view failed geometry validation.
    Surface(SurfaceError),
    /// Host frame composition failed.
    Present(PresentError),
    /// The display-pipe transaction state machine refused an operation.
    Pipe(PipeError),
    /// Writing a captured frame file failed.
    Capture { path: PathBuf, message: String },
    /// The broker-hosted sidecar state is temporarily unavailable (poisoned
    /// lock).
    Unavailable,
}

impl fmt::Display for SidecarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SidecarError::UnknownSurface(id) => {
                write!(f, "display sidecar has no metadata for IOSurface {id}")
            }
            SidecarError::Shared(err) => err.fmt(f),
            SidecarError::Surface(err) => err.fmt(f),
            SidecarError::Present(err) => err.fmt(f),
            SidecarError::Pipe(err) => write!(f, "display pipe refused transaction: {err:?}"),
            SidecarError::Capture { path, message } => {
                write!(
                    f,
                    "could not write captured frame {}: {message}",
                    path.display()
                )
            }
            SidecarError::Unavailable => {
                write!(f, "broker-hosted display sidecar state is unavailable")
            }
        }
    }
}

impl std::error::Error for SidecarError {}

impl From<SharedSurfaceError> for SidecarError {
    fn from(value: SharedSurfaceError) -> Self {
        SidecarError::Shared(value)
    }
}

impl From<SurfaceError> for SidecarError {
    fn from(value: SurfaceError) -> Self {
        SidecarError::Surface(value)
    }
}

impl From<PresentError> for SidecarError {
    fn from(value: PresentError) -> Self {
        SidecarError::Present(value)
    }
}

impl From<PipeError> for SidecarError {
    fn from(value: PipeError) -> Self {
        SidecarError::Pipe(value)
    }
}

/// Opt-in host frame output: writes the latest frame on every presentation and
/// optionally a bounded sequence of numbered frame files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameOutput {
    /// Directory receiving `latest.<ext>` and optional `frame-NNNNNN.<ext>`.
    /// Created on first capture if absent.
    pub directory: PathBuf,
    /// PPM or PNG encoding.
    pub format: CaptureFormat,
    /// If `Some(n)` with `n > 0`, also keep the most recent `n` numbered frame
    /// files (`frame-000001.<ext>`, ...) and prune older ones.
    pub kept_frames: Option<usize>,
}

impl FrameOutput {
    /// Creates a latest-frame-only output configuration.
    pub fn new(directory: impl Into<PathBuf>, format: CaptureFormat) -> Self {
        Self {
            directory: directory.into(),
            format,
            kept_frames: None,
        }
    }

    /// Additionally keeps up to `keep` numbered frames.
    pub fn with_kept_frames(mut self, keep: usize) -> Self {
        self.kept_frames = Some(keep);
        self
    }

    /// Path of the always-overwritten latest frame.
    pub fn latest_path(&self) -> PathBuf {
        self.directory
            .join(format!("latest.{}", self.format.extension()))
    }

    /// Path of the numbered frame for `sequence`.
    pub fn frame_path(&self, sequence: u64) -> PathBuf {
        self.directory
            .join(format!("frame-{sequence:06}.{}", self.format.extension()))
    }

    fn write(&self, sequence: u64, frame: &HostFrame) -> Result<Vec<PathBuf>, SidecarError> {
        fs::create_dir_all(&self.directory).map_err(|err| SidecarError::Capture {
            path: self.directory.clone(),
            message: err.to_string(),
        })?;
        let bytes = macsandbox_gpu::encode_frame(frame, self.format);
        let mut written = Vec::with_capacity(2);
        let latest = self.latest_path();
        write_atomic(&latest, &bytes)?;
        written.push(latest);
        if let Some(keep) = self.kept_frames.filter(|&keep| keep > 0) {
            let numbered = self.frame_path(sequence);
            write_atomic(&numbered, &bytes)?;
            written.push(numbered);
            if sequence > keep as u64 {
                let old = self.frame_path(sequence - keep as u64);
                let _ = fs::remove_file(old);
            }
        }
        Ok(written)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SidecarError> {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "frame".to_string());
    let tmp = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|err| SidecarError::Capture {
        path: tmp.clone(),
        message: err.to_string(),
    })?;
    if fs::rename(&tmp, path).is_err() {
        // Windows rename does not always replace an existing destination; fall
        // back to remove + rename while keeping the temp file as the source.
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            SidecarError::Capture {
                path: path.to_path_buf(),
                message: err.to_string(),
            }
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SurfaceKey {
    width: u32,
    height: u32,
    bytes_per_row: u32,
    pixel_format: u32,
    shm_id: u64,
    shm_size: u64,
}

impl SurfaceKey {
    fn from_surface(surface: &Surface) -> Self {
        Self {
            width: surface.width,
            height: surface.height,
            bytes_per_row: surface.bytes_per_row,
            pixel_format: surface.pixel_format,
            shm_id: surface.shm_id,
            shm_size: surface.shm_size,
        }
    }
}

struct MappedSurface {
    key: SurfaceKey,
    shared: SharedSurface,
}

// SAFETY: `SharedSurface` owns a read-only host mapping (`MappedSection`) whose
// pages can be read from any host thread and whose handle is only closed when
// the owner drops. The sidecar keeps it behind the broker mutex, so moving the
// owner between host threads does not alias mutable access.
unsafe impl Send for MappedSurface {}

/// Host-side display presenter/consumer for a synthetic display pipe.
pub struct DisplaySidecar {
    display: Display,
    pipe: DisplayPipe,
    surfaces: BTreeMap<u64, Surface>,
    mapped: BTreeMap<u64, MappedSurface>,
    ring: FrameRing,
    output: Option<FrameOutput>,
    sequence: u64,
}

impl DisplaySidecar {
    /// Creates a sidecar with `mode`, a powered-on panel, no presented surface
    /// and no frame output configured.
    pub fn new(mode: Mode) -> Self {
        Self {
            display: Display::new(mode),
            pipe: DisplayPipe::new(),
            surfaces: BTreeMap::new(),
            mapped: BTreeMap::new(),
            ring: FrameRing::new(DEFAULT_FRAME_RING_CAPACITY),
            output: None,
            sequence: 0,
        }
    }

    /// Sets the bounded in-memory frame ring capacity.
    pub fn with_frame_ring_capacity(mut self, capacity: usize) -> Self {
        self.ring = FrameRing::new(capacity);
        self
    }

    /// Opts into writing presented frames to `output`.
    pub fn with_output(mut self, output: FrameOutput) -> Self {
        self.output = Some(output);
        self
    }

    /// Installs or removes opt-in frame file output.
    pub fn set_output(&mut self, output: Option<FrameOutput>) {
        self.output = output;
    }

    /// Current opt-in frame output configuration, if any.
    pub fn output(&self) -> Option<&FrameOutput> {
        self.output.as_ref()
    }

    // -- Surface discovery / metadata ---------------------------------------

    /// Replaces the sidecar's surface metadata table from `source` and drops
    /// cached mappings whose backing identity changed. Returns the surface
    /// count.
    pub fn sync_surfaces(&mut self, source: &dyn SurfaceSource) -> usize {
        self.replace_surfaces(source.surface_metadata())
    }

    /// Replaces the metadata table from an owned snapshot, preserving cache
    /// entries whose geometry/backing are unchanged.
    pub fn replace_surfaces(&mut self, surfaces: impl IntoIterator<Item = Surface>) -> usize {
        let mut next = BTreeMap::new();
        for surface in surfaces {
            next.insert(surface.id, surface);
        }
        self.mapped.retain(|id, entry| {
            next.get(id)
                .is_some_and(|surface| SurfaceKey::from_surface(surface) == entry.key)
        });
        let count = next.len();
        self.surfaces = next;
        count
    }

    /// Feeds or refreshes one surface's metadata.
    pub fn register_surface(&mut self, surface: Surface) {
        let id = surface.id;
        let key = SurfaceKey::from_surface(&surface);
        if self.mapped.get(&id).is_some_and(|entry| entry.key != key) {
            self.mapped.remove(&id);
        }
        self.surfaces.insert(id, surface);
    }

    /// Forgets a surface's metadata and cached mapping.
    pub fn remove_surface(&mut self, id: u64) -> Option<Surface> {
        self.mapped.remove(&id);
        self.surfaces.remove(&id)
    }

    /// Metadata for one known surface.
    pub fn surface(&self, id: u64) -> Option<&Surface> {
        self.surfaces.get(&id)
    }

    /// Known surface metadata in id order.
    pub fn surfaces(&self) -> impl Iterator<Item = &Surface> {
        self.surfaces.values()
    }

    /// Number of live read-only surface mappings currently cached.
    pub fn mapped_surface_count(&self) -> usize {
        self.mapped.len()
    }

    fn ensure_mapped(&mut self, id: u64) -> Result<(), SidecarError> {
        let Some(meta) = self.surfaces.get(&id).cloned() else {
            return Err(SidecarError::UnknownSurface(id));
        };
        let key = SurfaceKey::from_surface(&meta);
        if self.mapped.get(&id).is_some_and(|entry| entry.key == key) {
            return Ok(());
        }
        let shared = SharedSurface::from_iokit(&meta)?;
        self.mapped.insert(id, MappedSurface { key, shared });
        Ok(())
    }

    // -- Display state ------------------------------------------------------

    /// Current display mode.
    pub fn mode(&self) -> Mode {
        self.display.mode()
    }

    /// Changes the display mode.
    pub fn set_mode(&mut self, mode: Mode) {
        self.display.set_mode(mode);
    }

    /// Whether the panel is powered on.
    pub fn panel_on(&self) -> bool {
        self.display.panel_on()
    }

    /// Sets panel power (`false` presents opaque black without cursor).
    pub fn set_panel_power(&mut self, on: bool) {
        self.display.set_panel_power(on);
    }

    /// Current optional guest scanout descriptor.
    pub fn scanout(&self) -> Option<Scanout> {
        self.display.scanout()
    }

    /// Sets or clears the guest scanout descriptor.
    pub fn set_scanout(&mut self, scanout: Option<Scanout>) {
        self.display.set_scanout(scanout);
    }

    /// Sets or removes the cursor image (validated straight-alpha RGBA).
    pub fn set_cursor_image(&mut self, image: Option<CursorImage>) -> Result<(), SidecarError> {
        self.display.set_cursor_image(image)?;
        Ok(())
    }

    /// Converts a premultiplied BGRA cursor image to straight-alpha RGBA and
    /// installs it.
    pub fn set_cursor_bgra(
        &mut self,
        width: u32,
        height: u32,
        hot_spot: (u32, u32),
        bgra_premultiplied: &[u8],
    ) -> Result<(), SidecarError> {
        let expected = u64::from(width)
            .checked_mul(u64::from(height))
            .and_then(|v| v.checked_mul(4));
        if expected != Some(bgra_premultiplied.len() as u64) {
            return Err(SidecarError::Present(PresentError::InvalidCursorImage {
                width,
                height,
                len: bgra_premultiplied.len(),
            }));
        }
        let rgba = macsandbox_gpu::straight_rgba(bgra_premultiplied);
        self.set_cursor_image(Some(CursorImage {
            width,
            height,
            hot_spot,
            rgba,
        }))
    }

    /// Moves the cursor hot spot in display pixels and sets visibility.
    pub fn move_cursor(&mut self, x: i32, y: i32, visible: bool) {
        self.display.move_cursor(x, y, visible);
    }

    /// Cursor state currently eligible for composition, if any.
    pub fn cursor(&self) -> Option<CursorState> {
        self.display.cursor()
    }

    /// Monotonic display state revision.
    pub fn revision(&self) -> u64 {
        self.display.revision()
    }

    // -- Display pipe -------------------------------------------------------

    /// Begins a new display-pipe transaction and returns its id.
    pub fn begin_transaction(&mut self) -> u32 {
        self.pipe.begin()
    }

    /// Submits the open transaction `id` naming `surface` (or `None` to keep
    /// the current surface) and guest `cookie`.
    pub fn submit_transaction(
        &mut self,
        id: u32,
        surface: Option<u64>,
        cookie: u64,
    ) -> Result<(), SidecarError> {
        self.pipe.submit(id, surface, cookie).map_err(Into::into)
    }

    /// The display-pipe transaction state machine.
    pub fn pipe(&self) -> &DisplayPipe {
        &self.pipe
    }

    /// Advances one refresh, returning pending transaction completions. Does
    /// not compose or capture a frame; see [`Self::refresh`] for the combined
    /// presenter path.
    pub fn complete_transactions(&mut self) -> Vec<Completion> {
        self.pipe.refresh()
    }

    // -- Frame composition / presentation ----------------------------------

    /// Composes the currently presented surface (or an opaque-black blank
    /// frame when none is presented) into a host frame.
    pub fn compose_presented(
        &mut self,
        output: Option<(u32, u32)>,
    ) -> Result<HostFrame, SidecarError> {
        let Some(id) = self.pipe.presented_surface() else {
            let (width, height) = output.unwrap_or_else(|| {
                let mode = self.display.mode();
                (mode.width, mode.height)
            });
            return HostFrame::black(width, height).ok_or(SidecarError::Present(
                PresentError::InvalidOutputSize { width, height },
            ));
        };
        self.ensure_mapped(id)?;
        let entry = self
            .mapped
            .get(&id)
            .ok_or(SidecarError::UnknownSurface(id))?;
        let view = entry.shared.view()?;
        self.display
            .render_surface(&view, output)
            .map_err(Into::into)
    }

    /// Composes an explicit scanout region through the software display.
    pub fn compose_scanout(
        &self,
        region: &[u8],
        output: Option<(u32, u32)>,
    ) -> Result<HostFrame, SidecarError> {
        self.display
            .render_scanout(region, output)
            .map_err(Into::into)
    }

    /// Composes the presented surface, records it in the bounded frame ring
    /// and writes the configured capture output.
    pub fn present(&mut self, output: Option<(u32, u32)>) -> Result<PresentResult, SidecarError> {
        let frame = self.compose_presented(output)?;
        self.record_frame(frame)
    }

    /// Composes an explicit scanout region and records/captures the result.
    pub fn present_scanout(
        &mut self,
        region: &[u8],
        output: Option<(u32, u32)>,
    ) -> Result<PresentResult, SidecarError> {
        let frame = self.compose_scanout(region, output)?;
        self.record_frame(frame)
    }

    /// Advances one display refresh: completes pending display-pipe
    /// transactions, composes/captures the presented frame and returns both.
    pub fn refresh(&mut self, output: Option<(u32, u32)>) -> Result<RefreshOutcome, SidecarError> {
        let completions = self.complete_transactions();
        let presented = self.present(output)?;
        Ok(RefreshOutcome {
            completions,
            presented,
        })
    }

    fn record_frame(&mut self, frame: HostFrame) -> Result<PresentResult, SidecarError> {
        self.sequence = self.sequence.saturating_add(1);
        let sequence = self.sequence;
        self.ring.push(sequence, frame.clone());
        let files = match &self.output {
            Some(output) => output.write(sequence, &frame)?,
            None => Vec::new(),
        };
        Ok(PresentResult {
            frame,
            sequence,
            files,
        })
    }

    /// Most recently presented frame, if any.
    pub fn last_frame(&self) -> Option<&HostFrame> {
        self.ring.latest().map(|captured| &captured.frame)
    }

    /// Bounded in-memory frame ring.
    pub fn frame_ring(&self) -> &FrameRing {
        &self.ring
    }

    /// Sequence number of the most recent presented frame (0 before first).
    pub fn frame_sequence(&self) -> u64 {
        self.sequence
    }
}

/// Result of presenting one composed frame to the host sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentResult {
    /// Composed BGRA8 host frame.
    pub frame: HostFrame,
    /// Monotonic presentation sequence number (starts at 1).
    pub sequence: u64,
    /// Capture files written for this frame (empty unless output is enabled).
    pub files: Vec<PathBuf>,
}

/// Result of one display refresh: transaction completions plus the presented
/// host frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Pending display-pipe transactions completed at this refresh.
    pub completions: Vec<Completion>,
    /// Frame composed, retained and optionally captured at this refresh.
    pub presented: PresentResult,
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_gpu::IOSURFACE_PIXEL_FORMAT_BGRA;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "macsandbox-display-sidecar-{name}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn mode(width: u32, height: u32) -> Mode {
        Mode {
            width,
            height,
            refresh_mhz: 60_000,
            scale_120ths: 120,
        }
    }

    fn unbacked_surface(id: u64, width: u32, height: u32) -> Surface {
        Surface {
            id,
            width,
            height,
            bytes_per_row: width * 4,
            bytes_per_element: 4,
            pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
            alloc_size: u64::from(width) * u64::from(height) * 4,
            seed: 1,
            lock_count: 0,
            use_count: 1,
            values: Default::default(),
            shm_id: 0,
            shm_size: 0,
            shm_backing_size: 0,
            element_width: 1,
            element_height: 1,
            protection_options: 0,
        }
    }

    #[test]
    fn mode_panel_and_cursor_state_drive_blank_and_cursor_frames() {
        let mut sidecar = DisplaySidecar::new(mode(2, 1));
        assert_eq!(sidecar.mode(), mode(2, 1));
        assert!(sidecar.panel_on());
        let rev0 = sidecar.revision();
        sidecar.set_mode(mode(4, 2));
        assert!(sidecar.revision() > rev0);

        // No presented surface: a blank opaque-black frame at mode size.
        let first = sidecar.present(None).expect("blank present");
        assert_eq!(first.sequence, 1);
        assert_eq!(first.frame.width(), 4);
        assert_eq!(first.frame.height(), 2);
        assert_eq!(first.frame.pixel(0, 0), Some([0, 0, 0, 255]));
        assert!(first.files.is_empty(), "capture is opt-in");

        // Cursor is installed/visible and panel off blanks through scanout.
        sidecar
            .set_cursor_bgra(1, 1, (0, 0), &[0, 0, 255, 255])
            .expect("cursor");
        sidecar.move_cursor(0, 0, true);
        let cursor = sidecar.cursor().expect("visible cursor");
        assert_eq!(cursor.x, 0);
        assert_eq!(cursor.y, 0);
        assert!(sidecar.set_cursor_image(None).is_ok());
        assert!(sidecar.cursor().is_none());

        sidecar.set_panel_power(false);
        let reg = [
            0u8, 0, 255, 255, 0, 0, 0, 0, // 2x2 red scanout (BGRA), stride 8
            0, 255, 0, 255, 255, 255, 255, 255,
        ];
        sidecar.set_scanout(Some(Scanout {
            width: 2,
            height: 2,
            stride: 8,
            offset: 0,
        }));
        let off = sidecar
            .present_scanout(&reg, Some((2, 2)))
            .expect("panel off");
        assert_eq!(off.frame.pixel(0, 0), Some([0, 0, 0, 255]));
        sidecar.set_panel_power(true);
        let on = sidecar
            .present_scanout(&reg, Some((2, 2)))
            .expect("panel on");
        assert_eq!(on.frame.pixel(0, 0), Some([0, 0, 255, 255]));
    }

    #[test]
    fn transactions_complete_in_order_and_refresh_records_frames() {
        let mut sidecar = DisplaySidecar::new(mode(2, 2)).with_frame_ring_capacity(2);
        let first = sidecar.begin_transaction();
        assert_eq!(first, 1);
        // Unbacked surface metadata exists; submit accepts id without mapping.
        sidecar.register_surface(unbacked_surface(7, 2, 2));
        sidecar
            .submit_transaction(first, Some(7), 0xAA)
            .expect("submit first");
        let second = sidecar.begin_transaction();
        sidecar
            .submit_transaction(second, Some(7), 0xBB)
            .expect("submit second");
        let third = sidecar.begin_transaction();
        assert!(matches!(
            sidecar.submit_transaction(third, Some(7), 0xCC),
            Err(SidecarError::Pipe(PipeError::TooManyOutstanding))
        ));

        // Refresh needs to map surface 7; metadata has no backing yet, so the
        // failure is reported after the pipe has completed its transactions.
        let err = sidecar.refresh(None).expect_err("unbacked surface");
        assert!(matches!(
            err,
            SidecarError::Shared(SharedSurfaceError::NotReady)
        ));
        assert_eq!(sidecar.pipe().pending_count(), 0);
        assert_eq!(sidecar.pipe().presented_surface(), Some(7));

        // Pure transaction completion behavior stays usable independently.
        let next = sidecar.begin_transaction();
        sidecar
            .submit_transaction(next, None, 9)
            .expect("keep surface");
        let completions = sidecar.complete_transactions();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].transaction, next);
        assert_eq!(completions[0].surface, None);
        assert_eq!(completions[0].shown_surface, Some(7));
        assert_eq!(completions[0].cookie, 9);
        assert_eq!(completions[0].refresh, 2);

        // Reset to a blank/presentable sidecar path to exercise ring bound.
        let mut blank = DisplaySidecar::new(mode(1, 1)).with_frame_ring_capacity(2);
        for expected in 1..=3 {
            let out = blank.refresh(None).expect("blank refresh");
            assert_eq!(out.presented.sequence, expected);
            assert!(out.completions.is_empty());
        }
        let sequences: Vec<u64> = blank
            .frame_ring()
            .iter()
            .map(|captured| captured.sequence)
            .collect();
        assert_eq!(sequences, vec![2, 3]);
        assert_eq!(blank.frame_sequence(), 3);
    }

    #[test]
    fn file_output_is_opt_in_and_writes_ppm_or_png_in_bounded_ring() {
        let temp = TempDir::new("output");
        for (format, extension) in [(CaptureFormat::Ppm, "ppm"), (CaptureFormat::Png, "png")] {
            let dir = temp.path.join(extension);
            let output = FrameOutput::new(&dir, format).with_kept_frames(2);
            let mut sidecar = DisplaySidecar::new(mode(2, 1)).with_output(output);
            let mut last_files = Vec::new();
            for _ in 1..=3 {
                let out = sidecar.refresh(None).expect("refresh");
                last_files = out.presented.files;
            }
            assert_eq!(
                last_files,
                vec![
                    dir.join(format!("latest.{extension}")),
                    dir.join(format!("frame-000003.{extension}")),
                ]
            );
            let latest = fs::read(dir.join(format!("latest.{extension}"))).expect("latest");
            let old = dir.join(format!("frame-000001.{extension}"));
            assert!(!old.exists(), "bounded numbered frames prune oldest");
            assert!(dir.join(format!("frame-000002.{extension}")).exists());
            if format == CaptureFormat::Ppm {
                assert_eq!(&latest[..11], b"P6\n2 1\n255\n");
                assert_eq!(&latest[11..], &[0, 0, 0, 0, 0, 0]);
            } else {
                assert_eq!(&latest[..8], b"\x89PNG\r\n\x1a\n");
            }
        }
    }
}
