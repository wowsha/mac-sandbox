//! STUB(windowserver): synthetic IOMobileFramebuffer / display-pipe user
//! client state.
//!
//! `IOMobileFramebufferUserClient` is the kernel-side surface that
//! WindowServer/QuartzCore drives for mode selection, scans, swaps, cursor
//! planes and panel brightness. macsandbox has no display controller, so this
//! module models the user-client contract over the host-side software display
//! slice in `macsandbox-gpu-core` (which `crates/gpu` also re-exports):
//!
//! * the display exposes one fixed 1280x720 BGRA mode and the published
//!   8-bit SDR color/timing pair;
//! * swap records feed a `DisplayPipe` transaction queue and retire on
//!   simulated refresh/VBL ticks;
//! * cursor images are converted from premultiplied BGRA to straight RGBA and
//!   composed by `Display`;
//! * brightness is updated from swap records and the `SetParameter` method;
//! * framebuffer/IOSurface memory-entry requests return synthetic Mach
//!   memory-entry ports backed by the existing shared-memory IOSurface engine.
//!
//! The selector numbers follow the IOMobileFramebuffer user-client contract
//! observed from guest calls; the `selector::SYNTHETIC_*` values are
//! macsandbox extensions for tests and host tooling.

use std::collections::BTreeSet;

pub use macsandbox_gpu_core::BYTES_PER_PIXEL;
use macsandbox_gpu_core::display::{FIXED_MODE_HEIGHT, FIXED_MODE_WIDTH};
use macsandbox_gpu_core::{
    Completion, CursorImage, Display, DisplayPipe, FIXED_MODE_1280X720_BGRA, Mode, PipeError,
    Scanout, SurfaceGeometry, straight_rgba,
};

/// Row alignment used when sizing the synthetic framebuffer scanout surface.
pub const SCANOUT_STRIDE_ALIGN: u32 = macsandbox_gpu_core::display::SCANOUT_STRIDE_ALIGN;

use crate::mig::{KIORETURN_BAD_ARGUMENT, KIORETURN_BUSY, KIORETURN_NOT_FOUND};
use crate::plist::{Dictionary, Value};

/// IOMobileFramebuffer user-client external method selectors.
pub mod selector {
    // Methods observed from WindowServer/QuartzCore's IOMobileFramebuffer
    // client (and the historical kFBMethod* selector table).
    pub const GET_LAYER_DEFAULT_SURFACE: u32 = 3;
    pub const SWAP_BEGIN: u32 = 4;
    pub const SWAP_END: u32 = 5;
    pub const SWAP_WAIT: u32 = 6;
    pub const GET_ID: u32 = 7;
    pub const GET_DISPLAY_SIZE: u32 = 8;
    pub const REQUEST_POWER_CHANGE: u32 = 12;
    pub const SET_DEBUG_FLAGS: u32 = 15;
    pub const SWAP_SIGNAL: u32 = 20;
    pub const SET_DISPLAY_DEVICE: u32 = 22;
    pub const SET_DIGITAL_OUT_MODE: u32 = 23;
    pub const GET_DIGITAL_OUT_STATE: u32 = 25;
    pub const GET_DOT_PITCH: u32 = 28;
    pub const GET_DISPLAY_AREA: u32 = 29;
    pub const ENABLE_DISABLE_VIDEO_POWER_SAVINGS: u32 = 33;
    pub const SURFACE_IS_REPLACEABLE: u32 = 49;
    pub const SET_BRIGHTNESS_CORRECTION: u32 = 50;
    pub const SET_COLOR_REMAP_MODE: u32 = 51;
    pub const SWAP_CANCEL: u32 = 52;
    pub const SET_CANVAS_SIZE: u32 = 53;
    pub const GET_COLOR_REMAP_MODE: u32 = 57;
    pub const SET_PARAMETER: u32 = 68;
    pub const NOTIFICATIONS: u32 = 72;
    pub const CHANGE_FRAME_INFO: u32 = 73;
    pub const SUPPORTED_FRAME_INFO: u32 = 74;
    pub const GET_CURRENT_ABSOLUTE_TIME: u32 = 77;
    pub const SET_BLOCK: u32 = 78;
    pub const GET_BLOCK: u32 = 79;
    pub const SWAP_CANCEL_ALL: u32 = 81;
    pub const GET_PROTECTION_OPTIONS: u32 = 82;
    pub const DISPLAYED_FB_SURFACE: u32 = 83;
    pub const COPY_LAYER_DISPLAYED_SURFACE: u32 = 83;
    pub const SET_CONTRAST: u32 = 84;
    pub const GAIN_ENCODER_FINISH: u32 = 86;
    pub const OPEN_BY_NAME: u32 = 88;
    pub const SWAP_GET_CURRENT: u32 = 91;
    pub const SWAP_CANCEL_ALL_GET_CURRENT: u32 = 92;
    pub const GET_BLOCK_SIZE: u32 = 96;

    // macsandbox synthetic extensions for mode enumeration, timings, cursor
    // images, brightness and memory entries.
    pub const SYNTHETIC_GET_MODES: u32 = 0x100;
    pub const SYNTHETIC_GET_TIMING: u32 = 0x101;
    pub const SYNTHETIC_SET_SCANOUT: u32 = 0x102;
    pub const SYNTHETIC_GET_SCANOUT: u32 = 0x103;
    pub const SYNTHETIC_SET_CURSOR_IMAGE: u32 = 0x104;
    pub const SYNTHETIC_MOVE_CURSOR: u32 = 0x105;
    pub const SYNTHETIC_SET_BRIGHTNESS: u32 = 0x106;
    pub const SYNTHETIC_GET_BRIGHTNESS: u32 = 0x107;
    pub const SYNTHETIC_REFRESH: u32 = 0x108;
    pub const SYNTHETIC_GET_COMPLETIONS: u32 = 0x109;
    pub const SYNTHETIC_GET_FRAMEBUFFER_MEMORY_ENTRY: u32 = 0x10a;
    pub const SYNTHETIC_GET_SURFACE_MEMORY_ENTRY: u32 = 0x10b;
}

/// IOMobileFramebuffer notification types registered with selector 72 and
/// `IOConnectSetNotificationPort`.
pub mod notify {
    pub const HOTPLUG_DETECT: u32 = 0;
    pub const POWER: u32 = 1;
    pub const HDCP: u32 = 2;
    pub const FRAME_INFO: u32 = 3;
    pub const CRC: u32 = 4;
    pub const VSYNC: u32 = 5;
    pub const NEED_SWAP: u32 = 6;
    pub const RELBUF_INFO: u32 = 7;
    pub const PROX_SENSING: u32 = 8;
    pub const REQ_DCP_RESET: u32 = 9;
    pub const APT_QUANTA_SWITCH: u32 = 10;
    pub const GENLOCK_ERROR: u32 = 11;
}

/// Published 8-bit SDR color element id.
pub const COLOR_ID_SDR8: u32 = 100;
/// First published timing element id (mode index added).
pub const TIMING_ID_BASE: u32 = 1000;
/// Fixed synthetic panel mode.
pub const DEFAULT_WIDTH: u32 = FIXED_MODE_WIDTH;
pub const DEFAULT_HEIGHT: u32 = FIXED_MODE_HEIGHT;
pub const DEFAULT_REFRESH_MHZ: u32 = 60_000;
pub const DEFAULT_SCALE_120THS: u32 = 120;

/// The 0x830-byte swap record submitted by macOS 27.x
/// IOMobileFramebuffer's SwapEnd.
pub const SWAP_RECORD_SIZE: usize = 0x830;
/// Legacy 0x6e0-byte swap record layout kept for compatibility/tests.
pub const LEGACY_SWAP_RECORD_SIZE: usize = 0x6e0;
/// Offsets inside the macOS 27.x swap record layout.
pub mod swap_record {
    pub const ID: usize = 0xd8;
    pub const LAYER_SURFACES: usize = 0xdc;
    pub const SRC_RECTS: usize = 0xec;
    pub const LAYER_FLAGS_A: usize = 0x12c;
    pub const LAYER_FLAGS_B: usize = 0x13c;
    pub const DST_RECTS: usize = 0x14c;
    pub const LAYERS_SET: usize = 0x18c;
    pub const LAYERS_CLEARED: usize = 0x190;
    pub const BACKGROUND_COLOR: usize = 0x194;
    pub const LAYER_TYPES: usize = 0x19c;
    pub const BRIGHTNESS_PRESENT: usize = 0x3b4;
    pub const BRIGHTNESS_NITS: usize = 0x3be;
    pub const LAYERS: usize = 4;
}

/// Offsets inside the legacy 0x6e0-byte swap record layout.
pub mod legacy_swap_record {
    pub const ID: usize = 0x50;
    pub const LAYER_SURFACES: usize = 0x54;
    pub const SRC_RECTS: usize = 0x64;
    pub const LAYER_ENABLED: usize = 0xa4;
    pub const DST_RECTS: usize = 0xc4;
    pub const LAYERS_SET: usize = 0x104;
    pub const LAYERS_CLEARED: usize = 0x108;
    pub const BRIGHTNESS_PRESENT: usize = 0x354;
    pub const BRIGHTNESS_NITS: usize = 0x35e;
    pub const LAYERS: usize = 4;
}

/// `GET_BLOCK` type returning the active digital-out mode block.
pub const BLOCK_DIGITAL_OUT_MODE: u64 = 0x41;
/// Legacy digital-out mode block id accepted for older callers/tests.
pub const BLOCK_DIGITAL_OUT_MODE_LEGACY: u64 = 0x40;
/// Size of the digital-out mode block.
pub const DIGITAL_OUT_MODE_BLOCK_SIZE: usize = 0x2c;

/// The fixed synthetic display mode.
pub fn default_mode() -> Mode {
    FIXED_MODE_1280X720_BGRA
}

const SIXTY_HZ_FIXED: i64 = 60 << 16; // 16.16 fixed-point 60 Hz

fn color_element(id: u32) -> Value {
    let mut d = Dictionary::new();
    d.insert("ID".into(), Value::Integer(i64::from(id)));
    d.insert("PixelEncoding".into(), Value::Integer(0)); // RGB
    d.insert("Depth".into(), Value::Integer(8));
    d.insert("Colorimetry".into(), Value::Integer(0)); // SDR RGB
    d.insert("EOTF".into(), Value::Integer(0)); // SDR
    d.insert("DynamicRange".into(), Value::Integer(0)); // SDR
    d.insert("IsVirtual".into(), Value::Bool(false));
    Value::Dictionary(d)
}

fn timing_element(id: u32, width: i64, height: i64, preferred: bool) -> Value {
    let mut horizontal = Dictionary::new();
    horizontal.insert("Active".into(), Value::Integer(width));
    horizontal.insert("PreciseSyncRate".into(), Value::Integer(SIXTY_HZ_FIXED));
    horizontal.insert("PixelRepetition".into(), Value::Integer(0));

    let mut vertical = Dictionary::new();
    vertical.insert("Active".into(), Value::Integer(height));
    vertical.insert("PreciseSyncRate".into(), Value::Integer(SIXTY_HZ_FIXED));
    vertical.insert("SyncRate".into(), Value::Integer(SIXTY_HZ_FIXED));
    vertical.insert("PixelRepetition".into(), Value::Integer(0));

    let mut d = Dictionary::new();
    d.insert("ID".into(), Value::Integer(i64::from(id)));
    d.insert("IsVirtual".into(), Value::Bool(false));
    d.insert("IsOverscanned".into(), Value::Bool(false));
    d.insert("Score".into(), Value::Integer(1));
    d.insert("IsPreferred".into(), Value::Bool(preferred));
    d.insert("preferredUIScale".into(), Value::Integer(1));
    d.insert("HorizontalPipeCount".into(), Value::Integer(1));
    d.insert("VerticalPipeCount".into(), Value::Integer(1));
    d.insert("MaximumVariableRefreshRate".into(), Value::Integer(0));
    d.insert(
        "ColorModes".into(),
        Value::Array(vec![color_element(COLOR_ID_SDR8)]),
    );
    d.insert("HorizontalAttributes".into(), Value::Dictionary(horizontal));
    d.insert("VerticalAttributes".into(), Value::Dictionary(vertical));
    Value::Dictionary(d)
}

fn skipped_timing_placeholder(id: u32) -> Value {
    let mut d = Dictionary::new();
    d.insert("ID".into(), Value::Integer(i64::from(id)));
    Value::Dictionary(d)
}

/// One rectangle in a swap record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Parsed view of a submitted swap record.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSwap {
    pub swap_id: u32,
    pub layers: u8,
    pub layers_cleared: u8,
    pub surfaces: [u64; swap_record::LAYERS],
    pub src_rects: [Rect; swap_record::LAYERS],
    pub dst_rects: [Rect; swap_record::LAYERS],
    pub brightness_nits: Option<f64>,
}

impl ParsedSwap {
    /// True when a layer is explicitly set, not cleared, and names a surface.
    pub fn layer_present(&self, layer: usize) -> bool {
        layer < swap_record::LAYERS
            && self.layers & (1 << layer) != 0
            && self.layers_cleared & (1 << layer) == 0
            && self.surfaces[layer] != 0
    }
}

fn u32_le(record: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(record[off..off + 4].try_into().unwrap())
}

fn rect_at(record: &[u8], off: usize) -> Rect {
    let i32_at = |o: usize| i32::from_le_bytes(record[o..o + 4].try_into().unwrap());
    Rect {
        x: i32_at(off),
        y: i32_at(off + 4),
        w: i32_at(off + 8),
        h: i32_at(off + 12),
    }
}

#[derive(Clone, Copy)]
struct SwapLayout {
    id: usize,
    layer_surfaces: usize,
    src_rects: usize,
    dst_rects: usize,
    layers_set: usize,
    layers_cleared: usize,
    brightness_present: usize,
    brightness_nits: usize,
    legacy_enabled: Option<usize>,
}

const MODERN_SWAP_LAYOUT: SwapLayout = SwapLayout {
    id: swap_record::ID,
    layer_surfaces: swap_record::LAYER_SURFACES,
    src_rects: swap_record::SRC_RECTS,
    dst_rects: swap_record::DST_RECTS,
    layers_set: swap_record::LAYERS_SET,
    layers_cleared: swap_record::LAYERS_CLEARED,
    brightness_present: swap_record::BRIGHTNESS_PRESENT,
    brightness_nits: swap_record::BRIGHTNESS_NITS,
    legacy_enabled: None,
};

const LEGACY_SWAP_LAYOUT: SwapLayout = SwapLayout {
    id: legacy_swap_record::ID,
    layer_surfaces: legacy_swap_record::LAYER_SURFACES,
    src_rects: legacy_swap_record::SRC_RECTS,
    dst_rects: legacy_swap_record::DST_RECTS,
    layers_set: legacy_swap_record::LAYERS_SET,
    layers_cleared: legacy_swap_record::LAYERS_CLEARED,
    brightness_present: legacy_swap_record::BRIGHTNESS_PRESENT,
    brightness_nits: legacy_swap_record::BRIGHTNESS_NITS,
    legacy_enabled: Some(legacy_swap_record::LAYER_ENABLED),
};

fn parse_swap_layout(record: &[u8], layout: &SwapLayout) -> ParsedSwap {
    let swap_id = u32_le(record, layout.id);
    let mut surfaces = [0u64; swap_record::LAYERS];
    let mut src_rects = [Rect::default(); swap_record::LAYERS];
    let mut dst_rects = [Rect::default(); swap_record::LAYERS];
    for layer in 0..swap_record::LAYERS {
        surfaces[layer] = u64::from(u32_le(record, layout.layer_surfaces + layer * 4));
        src_rects[layer] = rect_at(record, layout.src_rects + layer * 16);
        dst_rects[layer] = rect_at(record, layout.dst_rects + layer * 16);
    }
    let mut layers_mask = u32_le(record, layout.layers_set) & 0xf;
    if layers_mask == 0
        && let Some(enabled) = layout.legacy_enabled
    {
        for layer in 0..swap_record::LAYERS {
            if u32_le(record, enabled + layer * 4) != 0 {
                layers_mask |= 1 << layer;
            }
        }
    }
    let layers_cleared = u32_le(record, layout.layers_cleared) & 0xf;
    let brightness_nits = if record[layout.brightness_present] != 0 {
        let bits = u64::from_le_bytes(
            record[layout.brightness_nits..layout.brightness_nits + 8]
                .try_into()
                .unwrap(),
        );
        let nits = f64::from_bits(bits);
        (nits.is_finite() && nits >= 0.0).then_some(nits)
    } else {
        None
    };
    ParsedSwap {
        swap_id,
        layers: layers_mask as u8,
        layers_cleared: layers_cleared as u8,
        surfaces,
        src_rects,
        dst_rects,
        brightness_nits,
    }
}

/// Parses either the macOS 27.x 0x830-byte swap record or the legacy
/// 0x6e0-byte synthetic layout into the same semantic form.
pub fn parse_swap_record(record: &[u8]) -> Result<ParsedSwap, u32> {
    match record.len() {
        SWAP_RECORD_SIZE => Ok(parse_swap_layout(record, &MODERN_SWAP_LAYOUT)),
        LEGACY_SWAP_RECORD_SIZE => Ok(parse_swap_layout(record, &LEGACY_SWAP_LAYOUT)),
        _ => Err(KIORETURN_BAD_ARGUMENT),
    }
}

/// Result of submitting a swap record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapApplied {
    pub transaction: u32,
    pub surface: Option<u64>,
    pub cursor_surface: Option<u64>,
}

/// Side effects of a synthetic IOMobileFramebuffer user-client call that the
/// broker mirrors into the host `DisplaySidecar` so live frames are presented
/// and captured. Events are emitted in request order.
#[derive(Debug, Clone, PartialEq)]
pub enum FramebufferEvent {
    Mode(Mode),
    PanelPower(bool),
    Scanout(Option<Scanout>),
    CursorImage(Option<CursorImage>),
    CursorMove {
        x: i32,
        y: i32,
        visible: bool,
    },
    BeginTransaction,
    SubmitTransaction {
        surface: Option<u64>,
        cookie: u64,
    },
    Refresh,
}

/// Per-IOMobileFramebuffer-service synthetic display state.
#[derive(Debug, Clone)]
pub struct FramebufferState {
    display: Display,
    pipe: DisplayPipe,
    modes: Vec<Mode>,
    color_id: u32,
    timing_id: u32,
    canvas: Option<(u32, u32)>,
    brightness: u32,
    brightness_nits: f64,
    scanout_surface_id: Option<u64>,
    cursor_surface: Option<u64>,
    clock_ns: u64,
    completions: Vec<Completion>,
    completed_tokens: BTreeSet<u32>,
    display_device: u32,
    last_swap_id: u32,
}

impl Default for FramebufferState {
    fn default() -> Self {
        Self::new()
    }
}

impl FramebufferState {
    /// Creates a display with the fixed 1280x720 BGRA mode and a 60 Hz
    /// refresh clock.
    pub fn new() -> Self {
        let first = default_mode();
        let modes = vec![first];
        let timing_id = TIMING_ID_BASE;
        Self {
            display: Display::new(first),
            pipe: DisplayPipe::new(),
            modes,
            color_id: COLOR_ID_SDR8,
            timing_id,
            canvas: None,
            brightness: 65_536,
            brightness_nits: 500.0,
            scanout_surface_id: None,
            cursor_surface: None,
            clock_ns: 0,
            completions: Vec::new(),
            completed_tokens: BTreeSet::new(),
            display_device: 0,
            last_swap_id: 0,
        }
    }

    pub fn modes(&self) -> &[Mode] {
        &self.modes
    }

    pub fn display(&self) -> &Display {
        &self.display
    }

    pub fn pipe(&self) -> &DisplayPipe {
        &self.pipe
    }

    pub fn brightness(&self) -> u32 {
        self.brightness
    }

    pub fn brightness_nits(&self) -> f64 {
        self.brightness_nits
    }

    pub fn completions(&self) -> &[Completion] {
        &self.completions
    }

    pub fn clock_ns(&self) -> u64 {
        self.clock_ns
    }

    pub fn canvas(&self) -> Option<(u32, u32)> {
        self.canvas
    }

    pub fn scanout_surface_id(&self) -> Option<u64> {
        self.scanout_surface_id
    }

    pub fn cursor_surface(&self) -> Option<u64> {
        self.cursor_surface
    }

    pub fn display_device(&self) -> u32 {
        self.display_device
    }

    pub fn last_swap_id(&self) -> u32 {
        self.last_swap_id
    }

    pub fn mode_index(&self) -> usize {
        self.modes
            .iter()
            .position(|m| *m == self.display.mode())
            .unwrap_or(0)
    }

    pub fn current_timing_id(&self) -> u32 {
        TIMING_ID_BASE + self.mode_index() as u32
    }

    pub fn current_color_id(&self) -> u32 {
        self.color_id
    }

    pub fn set_scanout_surface_id(&mut self, id: u64) {
        self.scanout_surface_id = Some(id);
    }

    /// Selects the display mode identified by `(color_id, timing_id)`.
    pub fn set_digital_out_mode(&mut self, first: u32, second: u32) -> Result<(), u32> {
        // Apple's SetDigitalOutMode passes color first and timing second; be
        // tolerant of the legacy reversed ordering.
        let (color, timing) = if first == COLOR_ID_SDR8 {
            (first, second)
        } else if second == COLOR_ID_SDR8 {
            (second, first)
        } else {
            return Err(KIORETURN_NOT_FOUND);
        };
        let Some(index) = timing.checked_sub(TIMING_ID_BASE).map(|v| v as usize) else {
            return Err(KIORETURN_NOT_FOUND);
        };
        let Some(mode) = self.modes.get(index).copied() else {
            return Err(KIORETURN_NOT_FOUND);
        };
        self.display.set_mode(mode);
        self.color_id = color;
        self.timing_id = timing;
        Ok(())
    }

    pub fn set_mode_index(&mut self, index: usize) -> Result<(), u32> {
        let Some(mode) = self.modes.get(index).copied() else {
            return Err(KIORETURN_NOT_FOUND);
        };
        self.display.set_mode(mode);
        self.timing_id = TIMING_ID_BASE + index as u32;
        Ok(())
    }

    pub fn set_canvas_size(&mut self, width: u32, height: u32) {
        self.canvas = Some((width, height));
    }

    pub fn set_display_device(&mut self, device: u32) {
        self.display_device = device;
    }

    pub fn set_power_savings(&mut self, enabled: bool) {
        self.display.set_panel_power(!enabled);
    }

    pub fn set_panel_power(&mut self, on: bool) {
        self.display.set_panel_power(on);
    }

    /// Sets panel brightness from a 0..=65536 level.
    pub fn set_brightness(&mut self, level: u32) {
        self.brightness = level.min(65_536);
        self.brightness_nits = f64::from(self.brightness) * 500.0 / 65_536.0;
    }

    /// Sets panel brightness from physical nits (swap/parameter path).
    pub fn set_brightness_nits(&mut self, nits: f64) {
        if nits.is_finite() && nits >= 0.0 {
            self.brightness_nits = nits;
            self.brightness = (nits * 65_536.0 / 500.0).round().clamp(0.0, 65_536.0) as u32;
        }
    }

    /// Installs a cursor image from premultiplied BGRA pixels, converting to
    /// straight-alpha RGBA via the shared display helper.
    pub fn set_cursor_image(
        &mut self,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        bgra_premultiplied: &[u8],
    ) -> Result<(), u32> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|v| v.checked_mul(4))
            .ok_or(KIORETURN_BAD_ARGUMENT)?;
        if width == 0 || height == 0 || bgra_premultiplied.len() != expected {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let image = CursorImage {
            width,
            height,
            hot_spot: (hot_x, hot_y),
            rgba: straight_rgba(bgra_premultiplied),
        };
        self.display
            .set_cursor_image(Some(image))
            .map_err(|_| KIORETURN_BAD_ARGUMENT)
    }

    pub fn move_cursor(&mut self, x: i32, y: i32, visible: bool) {
        self.display.move_cursor(x, y, visible);
    }

    /// Synthesizes a legacy scanout descriptor and shows it on the display.
    pub fn set_scanout(&mut self, width: u32, height: u32, stride: u32, offset: u64) {
        self.display.set_scanout(Some(Scanout {
            width,
            height,
            stride,
            offset,
        }));
    }

    /// Derives a scanout descriptor from a BGRA8 surface's IOSurface metadata.
    pub fn set_scanout_from_surface(&mut self, width: u32, height: u32, stride: u32) {
        let geometry = SurfaceGeometry::from_parts(width, height, stride, 0x4247_5241);
        let stride = geometry
            .bytes_per_row
            .max(width.saturating_mul(4))
            .next_multiple_of(256);
        self.set_scanout(width, height, stride, 0);
    }

    /// Starts a swap transaction and returns its transaction id.
    pub fn swap_begin(&mut self) -> u32 {
        let token = self.pipe.begin();
        self.last_swap_id = token;
        token
    }

    /// Submits a swap record to the display pipe and applies cursor/brightness
    /// side effects.
    pub fn swap_end(&mut self, record: &[u8]) -> Result<SwapApplied, u32> {
        let parsed = parse_swap_record(record)?;
        let transaction = match self.pipe.open_transaction() {
            Some(open) => {
                if parsed.swap_id != 0 && parsed.swap_id != open {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                open
            }
            None => self.pipe.begin(),
        };
        self.last_swap_id = transaction;
        let layer0 = parsed
            .layer_present(0)
            .then_some(parsed.surfaces[0]);
        // With GPLite disabled the synthetic cursor layer is layer 1.
        let cursor_layer = 1usize;
        let rect = parsed.dst_rects[cursor_layer];
        if parsed.layers & (1 << cursor_layer) != 0
            || parsed.layers_cleared & (1 << cursor_layer) != 0
        {
            if parsed.layer_present(cursor_layer) {
                self.cursor_surface = Some(parsed.surfaces[cursor_layer]);
                self.display.move_cursor(rect.x, rect.y, true);
            } else {
                self.cursor_surface = None;
                self.display.move_cursor(rect.x, rect.y, false);
            }
        }
        if let Some(nits) = parsed.brightness_nits {
            self.set_brightness_nits(nits);
        }
        let cookie = u64::from(parsed.swap_id);
        if let Err(err) = self.pipe.submit(transaction, layer0, cookie) {
            return Err(match err {
                PipeError::TooManyOutstanding => KIORETURN_BUSY,
                PipeError::NotBegun(_) => KIORETURN_BAD_ARGUMENT,
            });
        }
        Ok(SwapApplied {
            transaction,
            surface: layer0,
            cursor_surface: self.cursor_surface,
        })
    }

    /// Advances one display refresh, completing pending swap transactions.
    pub fn refresh(&mut self) -> Vec<Completion> {
        let period = self.display.mode().period_ns();
        let done = self.pipe.refresh();
        self.clock_ns = self.clock_ns.saturating_add(period);
        for completion in &done {
            self.completed_tokens.insert(completion.transaction);
        }
        self.completions = done.clone();
        done
    }

    /// Waits for a swap token, advancing one refresh if still pending.
    /// Returns true when a refresh was performed.
    pub fn swap_wait(&mut self, token: u32) -> Result<bool, u32> {
        if token != 0 && self.completed_tokens.contains(&token) {
            return Ok(false);
        }
        if self.pipe.pending_count() > 0 {
            self.refresh();
            return Ok(true);
        }
        // Completed/retired tokens and empty pipes both succeed immediately.
        let _ = token;
        Ok(false)
    }

    /// Cancels the currently open (unsubmitted) swap.
    pub fn swap_cancel(&mut self) {
        self.pipe.cancel();
    }

    /// Tracks a new panel brightness parameter (`SetParameter` name 1).
    pub fn set_parameter(&mut self, name: u64, first_value: u64) -> Result<(), u32> {
        match name {
            1 => {
                // 16.16 nits as delivered by CoreAnimation's IOMFB parameter.
                let nits = (first_value as u32) as f64 / 65_536.0;
                if nits.is_finite() && nits >= 0.0 {
                    self.set_brightness_nits(nits);
                }
                Ok(())
            }
            0 | 2..=24 => Ok(()),
            _ => Err(KIORETURN_BAD_ARGUMENT),
        }
    }

    /// Properties published on the synthetic IOMobileFramebuffer service.
    pub fn service_properties() -> Dictionary {
        let mut dict = Dictionary::new();
        dict.insert("CursorPlane".into(), Value::Integer(1));
        dict.insert("external".into(), Value::Bool(false));
        dict.insert("dfr".into(), Value::Bool(false));
        dict.insert("AppleTV".into(), Value::Bool(false));
        dict.insert("primary".into(), Value::Bool(false));
        dict.insert("IOMFBIntDcpUsedForExtWhenLidClose".into(), Value::Bool(false));
        dict.insert(
            "IOMFBNumLayers".into(),
            Value::Dictionary({
                let mut d = Dictionary::new();
                d.insert("MaxNumLayers".into(), Value::Integer(4));
                d.insert("FullFrameRequired".into(), Value::Integer(0));
                d
            }),
        );
        dict.insert("GainMapVersion".into(), Value::Integer(0));
        dict.insert("IOMFBMaxSrcPixels".into(), Value::Dictionary({
            let mut d = Dictionary::new();
            d.insert("MaxSrcBufferWidth".into(), Value::Integer(16_384));
            d.insert("MaxSrcBufferHeight".into(), Value::Integer(16_384));
            d.insert("MaxSrcRectWidth".into(), Value::Integer(16_384));
            d.insert("MaxSrcRectTotal".into(), Value::Integer(0));
            d.insert("IOMFBMaxCompressedSizeInBytes".into(), Value::Integer(0));
            d
        }));
        dict.insert("IOMFBScalingLimits".into(), Value::Dictionary({
            let mut d = Dictionary::new();
            d.insert("RGBLayer_MinScaleFraction".into(), Value::Integer(4));
            d.insert("RGBLayer_MaxScale".into(), Value::Integer(4));
            d.insert("YUVLayer_MinScaleFraction".into(), Value::Integer(4));
            d.insert("YUVLayer_MaxScale".into(), Value::Integer(4));
            d
        }));
        dict.insert("DisplayAttributes".into(), Value::Dictionary({
            let mut d = Dictionary::new();
            d.insert(
                "NativeFormatHorizontalPixels".into(),
                Value::Integer(i64::from(DEFAULT_WIDTH)),
            );
            d.insert(
                "NativeFormatVerticalPixels".into(),
                Value::Integer(i64::from(DEFAULT_HEIGHT)),
            );
            d.insert("ContinuousFrequencySupport".into(), Value::Integer(3));
            d.insert("DefaultColorSpaceIsSRGB".into(), Value::Bool(true));
            d.insert("SupportsStandby".into(), Value::Bool(true));
            d.insert("SupportsPQEOTF".into(), Value::Bool(false));
            d.insert("SupportsVariableRefreshRate".into(), Value::Bool(false));
            d
        }));
        dict.insert("Transport".into(), Value::Dictionary({
            let mut d = Dictionary::new();
            d.insert("Upstream".into(), Value::String("Other".into()));
            d.insert("Downstream".into(), Value::String("Other".into()));
            d
        }));
        dict.insert(
            "IOMFBUUID".into(),
            Value::String("00000000-0000-0000-0000-000000000001".into()),
        );
        dict.insert(
            "canvas-width".into(),
            Value::Data(DEFAULT_WIDTH.to_le_bytes().to_vec()),
        );
        dict.insert(
            "canvas-height".into(),
            Value::Data(DEFAULT_HEIGHT.to_le_bytes().to_vec()),
        );
        // Digital-out mode enumeration requires both color and timing arrays;
        // at least two total entries are needed to pass QuartzCore's guard.
        dict.insert(
            "ColorElements".into(),
            Value::Array(vec![color_element(COLOR_ID_SDR8)]),
        );
        dict.insert(
            "TimingElements".into(),
            Value::Array(vec![
                timing_element(
                    TIMING_ID_BASE,
                    i64::from(DEFAULT_WIDTH),
                    i64::from(DEFAULT_HEIGHT),
                    true,
                ),
                skipped_timing_placeholder(TIMING_ID_BASE + 1),
            ]),
        );
        dict.insert(
            "PreferredTimingElements".into(),
            Value::Array(vec![timing_element(
                TIMING_ID_BASE,
                i64::from(DEFAULT_WIDTH),
                i64::from(DEFAULT_HEIGHT),
                true,
            )]),
        );
        dict.insert("IOMFBAsyncSwapDisabledKey".into(), Value::Bool(true));
        for key in [
            "IOMFBSupportsVerificationOnlyKey",
            "IOMFBSupportsSecureIndicator",
            "IOMFBSupportHWSecureAnimation",
            "IOMFBSupportsLFC",
            "IOMFBSupportsGPLite",
            "IOMFBRGBMultiPlaneSupportKey",
            "IOMFBYUVSupportKey",
            "IOMFBYUVPackedUnSupported",
            "IOMFBYUV420UnSupported",
            "IOMFBSupportsICC",
            "IOMFBSupportsRotation",
            "IOMFBDisableFlip",
            "IOMFBBlendDisabledKey",
            "IOMFBRGBSupportsCursorOnSCLregionKey",
            "IOMFBSwapAppleLookSupported",
            "PCCCabalEnable",
            "edrScaleinGP",
            "IOMFBIsHiloDevice",
            "SupportsRotation",
        ] {
            dict.insert(key.into(), Value::Bool(false));
        }
        dict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_mode_and_timing_ids() {
        let state = FramebufferState::new();
        assert_eq!(state.display().mode(), default_mode());
        assert_eq!(state.modes(), &[FIXED_MODE_1280X720_BGRA]);
        assert_eq!(state.display().mode().width, 1280);
        assert_eq!(state.display().mode().height, 720);
        assert_eq!(state.current_timing_id(), TIMING_ID_BASE);
        assert_eq!(state.current_color_id(), COLOR_ID_SDR8);
        assert_eq!(state.modes()[0].period_ns(), 16_666_666);
    }

    #[test]
    fn digital_out_mode_selects_fixed_timing_pair() {
        let mut state = FramebufferState::new();
        assert_eq!(
            state.set_digital_out_mode(COLOR_ID_SDR8, TIMING_ID_BASE),
            Ok(())
        );
        assert_eq!(state.display().mode(), FIXED_MODE_1280X720_BGRA);
        // Reversed argument order is accepted too.
        state
            .set_digital_out_mode(TIMING_ID_BASE, COLOR_ID_SDR8)
            .expect("reversed pair");
        assert_eq!(state.display().mode(), default_mode());
        assert_eq!(
            state.set_digital_out_mode(COLOR_ID_SDR8, TIMING_ID_BASE + 1),
            Err(KIORETURN_NOT_FOUND)
        );
        assert_eq!(
            state.set_digital_out_mode(999, TIMING_ID_BASE),
            Err(KIORETURN_NOT_FOUND)
        );
    }

    #[test]
    fn service_properties_publish_digital_out_mode_schema() {
        let props = FramebufferState::service_properties();
        let Some(Value::Array(colors)) = props.get("ColorElements") else {
            panic!("ColorElements array");
        };
        assert!(!colors.is_empty());
        let Some(Value::Dictionary(color)) = colors.first() else {
            panic!("color entry dict");
        };
        assert_eq!(color.get("ID"), Some(&Value::Integer(i64::from(COLOR_ID_SDR8))));
        assert_eq!(color.get("PixelEncoding"), Some(&Value::Integer(0)));
        assert_eq!(color.get("Depth"), Some(&Value::Integer(8)));
        assert_eq!(color.get("DynamicRange"), Some(&Value::Integer(0)));

        let Some(Value::Array(timings)) = props.get("TimingElements") else {
            panic!("TimingElements array");
        };
        assert!(
            colors.len() > 1 || timings.len() >= 2,
            "QuartzCore count gate requires >1 color or >=2 timing entries"
        );
        let Some(Value::Dictionary(timing)) = timings.first() else {
            panic!("timing entry dict");
        };
        assert_eq!(timing.get("ID"), Some(&Value::Integer(i64::from(TIMING_ID_BASE))));
        let Some(Value::Dictionary(h)) = timing.get("HorizontalAttributes") else {
            panic!("horizontal attributes");
        };
        assert_eq!(h.get("Active"), Some(&Value::Integer(i64::from(DEFAULT_WIDTH))));
        assert_eq!(h.get("PreciseSyncRate"), Some(&Value::Integer(SIXTY_HZ_FIXED)));
        let Some(Value::Dictionary(v)) = timing.get("VerticalAttributes") else {
            panic!("vertical attributes");
        };
        assert_eq!(v.get("Active"), Some(&Value::Integer(i64::from(DEFAULT_HEIGHT))));
        assert_eq!(v.get("PreciseSyncRate"), Some(&Value::Integer(SIXTY_HZ_FIXED)));

        let Some(Value::Array(preferred)) = props.get("PreferredTimingElements") else {
            panic!("PreferredTimingElements array");
        };
        assert_eq!(preferred.len(), 1);

        let Some(Value::Dictionary(layers)) = props.get("IOMFBNumLayers") else {
            panic!("IOMFBNumLayers dictionary");
        };
        assert_eq!(layers.get("MaxNumLayers"), Some(&Value::Integer(4)));

        assert_eq!(
            props.get("canvas-width"),
            Some(&Value::Data(DEFAULT_WIDTH.to_le_bytes().to_vec()))
        );
        assert_eq!(props.get("primary"), Some(&Value::Bool(false)));
    }

    #[test]
    fn parse_swap_record_modern_and_legacy_layouts() {
        let mut modern = vec![0u8; SWAP_RECORD_SIZE];
        modern[swap_record::ID..swap_record::ID + 4].copy_from_slice(&7u32.to_le_bytes());
        modern[swap_record::LAYER_SURFACES..swap_record::LAYER_SURFACES + 4]
            .copy_from_slice(&55u32.to_le_bytes());
        modern[swap_record::LAYER_SURFACES + 4..swap_record::LAYER_SURFACES + 8]
            .copy_from_slice(&66u32.to_le_bytes());
        for (i, value) in [1i32, 2, 3, 4].into_iter().enumerate() {
            modern[swap_record::SRC_RECTS + i * 4..swap_record::SRC_RECTS + i * 4 + 4]
                .copy_from_slice(&value.to_le_bytes());
        }
        for (i, value) in [5i32, 6, 7, 8].into_iter().enumerate() {
            modern[swap_record::DST_RECTS + 16 + i * 4..swap_record::DST_RECTS + 16 + i * 4 + 4]
                .copy_from_slice(&value.to_le_bytes());
        }
        modern[swap_record::LAYERS_SET..swap_record::LAYERS_SET + 4]
            .copy_from_slice(&3u32.to_le_bytes());
        modern[swap_record::LAYERS_CLEARED..swap_record::LAYERS_CLEARED + 4]
            .copy_from_slice(&2u32.to_le_bytes());
        modern[swap_record::BRIGHTNESS_PRESENT] = 1;
        modern[swap_record::BRIGHTNESS_NITS..swap_record::BRIGHTNESS_NITS + 8]
            .copy_from_slice(&123.5f64.to_le_bytes());
        let parsed = parse_swap_record(&modern).expect("modern record");
        assert_eq!(parsed.swap_id, 7);
        assert_eq!(parsed.surfaces[0], 55);
        assert_eq!(parsed.surfaces[1], 66);
        assert_eq!(parsed.layers_cleared, 2);
        assert!(parsed.layer_present(0));
        assert!(!parsed.layer_present(1));
        assert_eq!(parsed.dst_rects[1], Rect { x: 5, y: 6, w: 7, h: 8 });
        assert_eq!(parsed.brightness_nits, Some(123.5));

        let mut legacy = vec![0u8; LEGACY_SWAP_RECORD_SIZE];
        legacy[legacy_swap_record::ID..legacy_swap_record::ID + 4]
            .copy_from_slice(&9u32.to_le_bytes());
        legacy[legacy_swap_record::LAYER_SURFACES..legacy_swap_record::LAYER_SURFACES + 4]
            .copy_from_slice(&77u32.to_le_bytes());
        legacy[legacy_swap_record::LAYERS_SET..legacy_swap_record::LAYERS_SET + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        let parsed = parse_swap_record(&legacy).expect("legacy record");
        assert_eq!(parsed.swap_id, 9);
        assert_eq!(parsed.surfaces[0], 77);
        assert!(parsed.layer_present(0));
        assert_eq!(
            parse_swap_record(&[0u8; 100]),
            Err(KIORETURN_BAD_ARGUMENT)
        );
    }
}
