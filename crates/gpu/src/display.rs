// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Derived from reims-vgpu (GPL-2.0-or-later OR LGPL-3.0-or-later; used here
// under LGPL-3.0-or-later):
//   https://github.com/steelbrain/reims-vgpu
//   crates/reims-vgpu-graphics/src/display.rs
//   crates/reims-vgpu-graphics/src/wire.rs (scanout/display constants)
//   upstream commit 8abce8289e41201347511572fa63ef368322b628
// Modifications for macsandbox: BAR-5 connected-display layout and the
// reims-graphics `Screen`/device callback trait are removed; the constants the
// mode policy needs are defined here; zero-height scanout spans are guarded;
// tests are rewritten for this crate.
//
//! Display mode enumeration, scanout geometry and cursor conversion for a
//! virtual display.
//!
//! The mode policy is the one reims-vgpu measured against macOS displays:
//! a first (preferred) mode, smaller modes of its ratio at Mac steps, other
//! rates below the first, and HiDPI-sized modes on dense screens. A scanout is
//! BGRA8 pixels inside a bounded scanout room; cursor images arrive
//! premultiplied BGRA8 and are converted to straight-alpha RGBA for the host
//! compositor.

/// A scanout's room is sized in multiples of this many bytes.
pub const SCANOUT_ROOM_ALIGN: u64 = 0x1_0000;

/// Bytes per scanout pixel: 32-bit BGRA8 (`kIO32BGRAPixelFormat`).
pub const SCANOUT_BYTES_PER_PIXEL: u32 = 4;

/// The row alignment display modes are sized for: `256` bytes, so typical
/// guest scanouts have rows aligned for scanout rooms.
pub const SCANOUT_STRIDE_ALIGN: u32 = 256;

/// The default total scanout span (128 MiB, one 8K BGRA8 frame with aligned
/// rows); a single display owns the whole span.
pub const SCANOUT_SPAN: u64 = 0x800_0000;

/// The most displays a device has.
pub const DISPLAYS_MAX: u32 = 4;

/// A display's scanout room: where it starts in the region's offsets, how many
/// bytes it holds, and whether the display's first mode is fitted to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutRoom {
    /// Its first byte's region offset.
    pub start: u64,
    /// Its bytes.
    pub bytes: u64,
    /// The display's first mode is fitted to it.
    pub fitted: bool,
}

impl ScanoutRoom {
    /// Display `display`'s room on a device of `count` displays: the scanout
    /// span split evenly, rounded down to [`SCANOUT_ROOM_ALIGN`], fitted where
    /// there are two or more displays.
    pub fn split(display: u32, count: u32) -> ScanoutRoom {
        ScanoutRoom {
            start: scanout_room_at(display, count),
            bytes: scanout_room(count),
            fitted: count > 1,
        }
    }

    /// Whether `len` bytes at `offset` lie in the room.
    pub fn holds(&self, offset: u64, len: u64) -> bool {
        offset >= self.start && len <= self.bytes && offset - self.start <= self.bytes - len
    }
}

/// The bytes of each display's scanout room on a device of `count` displays:
/// [`SCANOUT_SPAN`] / `count`, rounded down to a multiple of
/// [`SCANOUT_ROOM_ALIGN`]. The whole span for one display (and for a `count`
/// of 0).
pub fn scanout_room(count: u32) -> u64 {
    let room = SCANOUT_SPAN / u64::from(count.max(1));
    room - room % SCANOUT_ROOM_ALIGN
}

/// Where display `display`'s scanout room starts in the region on a device of
/// `count` displays.
pub fn scanout_room_at(display: u32, count: u32) -> u64 {
    u64::from(display) * scanout_room(count)
}

/// The bytes a scanout of `width` x `height` takes in a room: `height` rows
/// of `width` BGRA8 pixels, each row rounded up to a multiple of
/// [`SCANOUT_STRIDE_ALIGN`] bytes.
pub fn laid_out(width: u32, height: u32) -> u64 {
    let row = u64::from(width) * u64::from(SCANOUT_BYTES_PER_PIXEL);
    row.next_multiple_of(u64::from(SCANOUT_STRIDE_ALIGN)) * u64::from(height)
}

/// The mode a display of `room` whose screen offers `mode` offers its guest:
/// `mode` itself where the room is not fitted, or its scanout fits; otherwise
/// the largest mode of `mode`'s ratio whose scanout fits, a multiple of 16
/// pixels wide and an even number high, at `mode`'s rate and scale.
pub fn offered_in(mode: Mode, room: ScanoutRoom) -> Mode {
    offered_in_shaped(mode, room, None)
}

/// [`offered_in`] for a display whose window keeps a shape of `step` pixels
/// (width, then height): `mode`, a whole number of steps, itself where it
/// fits, else the largest whole number of steps whose scanout fits (at least
/// one step).
pub fn offered_in_shaped(mode: Mode, room: ScanoutRoom, step: Option<(u32, u32)>) -> Mode {
    let (fitted, room) = (room.fitted, room.bytes);
    if !fitted || laid_out(mode.width, mode.height) <= room {
        return mode;
    }
    if let Some((sw, sh)) = step.filter(|&(sw, sh)| sw > 0 && sh > 0) {
        let fits = |steps: u32| laid_out(sw * steps, sh * steps) <= room;
        let mut steps = mode.width / sw;
        while steps > 1 && !fits(steps) {
            steps -= 1;
        }
        let steps = steps.max(1);
        return Mode {
            width: sw * steps,
            height: sh * steps,
            ..mode
        };
    }
    let (w, h) = (u64::from(mode.width.max(1)), u64::from(mode.height.max(1)));
    // The height of a mode `width` wide at `mode`'s ratio, rounded down to even.
    let height_of = |width: u64| (width * h / w) & !1;
    let fits = |width: u64| {
        let height = height_of(width);
        let (Ok(width), Ok(height)) = (u32::try_from(width), u32::try_from(height)) else {
            return false;
        };
        laid_out(width, height) <= room
    };
    // Every width from `mode`'s down, in steps of 16: the first that fits is
    // the largest.
    let mut width = w & !15;
    while width > 16 && !fits(width) {
        width -= 16;
    }
    let width = width.max(16);
    let clamp = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    Mode {
        width: clamp(width),
        height: clamp(height_of(width).max(2)),
        ..mode
    }
}

/// The steps of a display's smaller modes, largest first: each a fraction of
/// its first mode's width, from the mode lists measured on MacBook panels and
/// external displays.
const SMALLER_MODE_STEPS: [(u64, u64); 6] = [(7, 8), (47, 60), (3, 4), (2, 3), (1, 2), (3, 8)];

/// The smallest smaller mode a display offers, its longer side then its
/// shorter: the smallest a Mac takes for its desktop.
const SMALLER_MODE_FLOOR: (u32, u32) = (800, 600);

/// The most modes a display offers, its first among them.
pub const MODES_MAX: usize = 64;

/// The most modes a display's first size and its smaller ones make at all
/// their rates.
const RATED_MODES_MAX: usize = 24;

// The first mode and one for each step fit, at three rates; and the larger
// mode at every rate, at most as many modes as those, fits beside them.
const _: () = assert!((SMALLER_MODE_STEPS.len() + 1) * 3 <= RATED_MODES_MAX);
const _: () = assert!(RATED_MODES_MAX * 2 <= MODES_MAX);

/// The step of the larger mode a display offers on every screen above 1x to a
/// guest told the screen's scale: 4/3 of the first mode's width.
pub const LARGER_MODE_STEP: (u64, u64) = (4, 3);

/// The lowest scale, in 120ths, of a screen whose display offers the mode of
/// the screen's own scale: 1.1.
const SCALE_MODE_FLOOR_120THS: u32 = 132;

/// The scale, in 120ths, above which a screen is dense (above 1x) for the
/// purpose of offering the larger HiDPI modes.
const DENSE_ABOVE_120THS: u32 = 120;

/// How far apart two rates of one size a display offers are, in thousandths
/// of a hertz (more than this).
const RATES_APART_MHZ: u32 = 500;

/// The modes a display whose screen offers `mode`, and lists `rates` too,
/// offers its guest on a device of `count` displays, at most [`MODES_MAX`].
/// `scale_told` says whether the guest is told the screen's scale.
pub fn offered_modes(mode: Mode, rates: &[u32], count: u32, scale_told: bool) -> Vec<Mode> {
    offered_modes_in(mode, rates, ScanoutRoom::split(0, count), scale_told)
}

/// [`offered_modes`] for a display of `room`: its first mode as [`offered_in`]
/// gives it, and every other one whose scanout fits the room's bytes.
pub fn offered_modes_in(
    mode: Mode,
    rates: &[u32],
    room: ScanoutRoom,
    scale_told: bool,
) -> Vec<Mode> {
    offered_modes_shaped_in(mode, rates, room, scale_told, None)
}

/// [`offered_modes_in`] for a display whose host window keeps a shape of
/// `step` pixels (width, then height), where it keeps one.
pub fn offered_modes_shaped_in(
    mode: Mode,
    rates: &[u32],
    room: ScanoutRoom,
    scale_told: bool,
    step: Option<(u32, u32)>,
) -> Vec<Mode> {
    let step = step.filter(|&(sw, sh)| sw > 0 && sh > 0);
    let first = offered_in_shaped(mode, room, step);
    let mut modes = vec![first];
    let (w, h) = (u64::from(first.width), u64::from(first.height));
    if w == 0 || h == 0 {
        return modes;
    }
    let room = room.bytes;
    for (numerator, denominator) in SMALLER_MODE_STEPS {
        let Some((width, height)) = sized_at(w * numerator / denominator, first, step) else {
            continue;
        };
        let (longer, shorter) = (width.max(height), width.min(height));
        if longer < SMALLER_MODE_FLOOR.0
            || shorter < SMALLER_MODE_FLOOR.1
            || laid_out(width, height) > room
            || modes.iter().any(|m| (m.width, m.height) == (width, height))
        {
            continue;
        }
        modes.push(Mode {
            width,
            height,
            ..first
        });
    }
    let sizes = modes.clone();
    let rates = other_rates(first.refresh_mhz, rates, RATED_MODES_MAX / sizes.len() - 1);
    for &rate in &rates {
        modes.extend(sizes.iter().map(|size| Mode {
            refresh_mhz: rate,
            ..*size
        }));
    }
    let dense = scale_told && first.scale_120ths > DENSE_ABOVE_120THS;
    if dense {
        for larger in larger_modes(first, room, step) {
            if modes.len() + rates.len() < MODES_MAX {
                modes.push(larger);
                modes.extend(rates.iter().map(|&rate| Mode {
                    refresh_mhz: rate,
                    ..larger
                }));
            }
        }
    }
    modes
}

/// The size of a mode other than its first a display offers, for a width of
/// `width` pixels: shaped to the window's `step` where there is one, else
/// `width` rounded down to a multiple of 16 and `first`'s ratio of that width
/// rounded down to even. `None` where a side is past `u32`.
fn sized_at(width: u64, first: Mode, step: Option<(u32, u32)>) -> Option<(u32, u32)> {
    if let Some((sw, sh)) = step {
        let steps = u32::try_from(width / u64::from(sw)).ok()?;
        return (steps > 0).then(|| (sw.saturating_mul(steps), sh.saturating_mul(steps)));
    }
    let (w, h) = (u64::from(first.width.max(1)), u64::from(first.height));
    let width = width & !15;
    let height = (width * h / w) & !1;
    Some((u32::try_from(width).ok()?, u32::try_from(height).ok()?))
}

/// The modes larger than `first` a display offers on a dense screen, at
/// `first`'s rate and scale: the one [`LARGER_MODE_STEP`] of its width, then,
/// on a screen from [`SCALE_MODE_FLOOR_120THS`] to under 2x, the one of the
/// screen's own scale, 2/S of its width.
fn larger_modes(first: Mode, room: u64, step: Option<(u32, u32)>) -> Vec<Mode> {
    let width = u64::from(first.width);
    let mut modes: Vec<Mode> = larger_mode(
        first,
        width * LARGER_MODE_STEP.0 / LARGER_MODE_STEP.1,
        room,
        step,
    )
    .into_iter()
    .collect();
    if first.scale_120ths >= SCALE_MODE_FLOOR_120THS {
        let wide = width * 240 / u64::from(first.scale_120ths);
        let apart = step.map_or(16, |(sw, _)| sw);
        let near = |own: &Mode, m: &Mode| own.width.abs_diff(m.width) <= apart;
        let own = larger_mode(first, wide, room, step)
            .filter(|own| !near(own, &first) && !modes.iter().any(|m| near(own, m)));
        modes.extend(own);
    }
    modes
}

/// The mode `width` pixels wide, or a little less, that is larger than
/// `first`: its width rounded down to a multiple of 16 and its height
/// `first`'s ratio of that width, rounded down to even, or the largest whole
/// number of `step` steps at most that wide, at `first`'s rate and scale.
fn larger_mode(first: Mode, width: u64, room: u64, step: Option<(u32, u32)>) -> Option<Mode> {
    if first.width == 0 || first.height == 0 {
        return None;
    }
    let (width, height) = sized_at(width, first, step)?;
    (width > first.width && height > first.height && laid_out(width, height) <= room).then_some(
        Mode {
            width,
            height,
            ..first
        },
    )
}

/// The first mode of a display whose rate is set to `fixed` (thousandths of a
/// hertz), where its screen offers `mode`: `mode` at `fixed`, or at `mode`'s
/// own rate where `fixed` is above it. Returns whether `fixed` was clamped.
pub fn fixed_rate_mode(mode: Mode, fixed: u32) -> (Mode, bool) {
    let clamped = mode.refresh_mhz > 0 && fixed > mode.refresh_mhz;
    let refresh_mhz = if clamped { mode.refresh_mhz } else { fixed };
    (
        Mode {
            refresh_mhz,
            ..mode
        },
        clamped,
    )
}

/// The rates a display whose first mode runs at `current` offers besides it,
/// of the `listed` rates its screen lists at its size, in thousandths of a
/// hertz: at most `most` of them, highest first, each below `current` and
/// more than [`RATES_APART_MHZ`] below the rate kept before it.
fn other_rates(current: u32, listed: &[u32], most: usize) -> Vec<u32> {
    let mut below: Vec<u32> = listed
        .iter()
        .copied()
        .filter(|&rate| rate > 0 && current.saturating_sub(rate) > RATES_APART_MHZ)
        .collect();
    below.sort_unstable_by(|a, b| b.cmp(a));
    let mut kept: Vec<u32> = Vec::new();
    for rate in below {
        if kept.len() == most {
            break;
        }
        if kept
            .last()
            .is_none_or(|&last| last - rate > RATES_APART_MHZ)
        {
            kept.push(rate);
        }
    }
    kept
}

/// A display mode: pixels each way and a refresh rate, and the scale of the
/// host screen that shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// Pixels a row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// The refresh rate, in thousandths of a hertz.
    pub refresh_mhz: u32,
    /// The host screen's pixels a point, in 120ths: 120 at 1x, 240 at 2x; 0
    /// where no screen shows the display.
    pub scale_120ths: u32,
}

impl Mode {
    /// The time between two refreshes, in nanoseconds: 60 Hz's where the rate
    /// is 0.
    pub fn period_ns(&self) -> u64 {
        let mhz = if self.refresh_mhz == 0 {
            60_000
        } else {
            self.refresh_mhz
        };
        1_000_000_000_000 / u64::from(mhz)
    }
}

/// The pixels a display shows: `height` rows of `width` BGRA8 pixels, `stride`
/// bytes apart, from `offset` in the scanout region, every byte of them inside
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scanout {
    /// Pixels a row, above 0.
    pub width: u32,
    /// Rows, above 0.
    pub height: u32,
    /// Bytes from one row's start to the next's.
    pub stride: u32,
    /// Where the first row starts in the region.
    pub offset: u64,
}

impl Scanout {
    /// The bytes from the first row's start to the last row's end: the range
    /// the guest's writes to which are a new frame. Zero for a zero-height
    /// scanout.
    pub fn span(&self) -> u64 {
        if self.height == 0 {
            return 0;
        }
        u64::from(self.stride) * u64::from(self.height - 1)
            + u64::from(self.width) * u64::from(SCANOUT_BYTES_PER_PIXEL)
    }
}

/// A cursor image, copied from the guest's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorImage {
    /// Pixels a row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// The hot spot, in pixels from the top left.
    pub hot_spot: (u32, u32),
    /// `height` rows of `width * 4` bytes, RGBA, the alpha straight.
    pub rgba: Vec<u8>,
}

/// The guest's premultiplied BGRA8 pixels as straight-alpha RGBA: each colour
/// divided by the alpha, rounded to nearest and kept to 255, and a pixel of
/// alpha 0 all zeros.
pub fn straight_rgba(bgra_premultiplied: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra_premultiplied.len());
    for &[b, g, r, a] in bgra_premultiplied.as_chunks::<4>().0 {
        if a == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        let a16 = u16::from(a);
        let straight = |c: u8| {
            let v = (u16::from(c) * 255 + a16 / 2) / a16;
            u8::try_from(v.min(255)).unwrap_or(u8::MAX)
        };
        out.extend_from_slice(&[straight(r), straight(g), straight(b), a]);
    }
    out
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

    #[test]
    fn premultiplied_bgra_converts_to_straight_rgba() {
        let bgra = [10, 20, 30, 255, 64, 32, 0, 128, 9, 9, 9, 0, 200, 0, 0, 100];
        assert_eq!(
            straight_rgba(&bgra),
            [30, 20, 10, 255, 0, 64, 128, 128, 0, 0, 0, 0, 0, 0, 255, 100]
        );
    }

    #[test]
    fn mode_period_follows_refresh_rate() {
        let mut m = mode(1, 1);
        m.refresh_mhz = 120_000;
        assert_eq!(m.period_ns(), 8_333_333);
        m.refresh_mhz = 0;
        assert_eq!(m.period_ns(), 16_666_666);
        m.refresh_mhz = 59_940;
        assert_eq!(m.period_ns(), 16_683_350);
    }

    #[test]
    fn scanout_room_scales_with_display_count() {
        assert_eq!(scanout_room(1), SCANOUT_SPAN);
        assert_eq!(scanout_room(2), 64 << 20);
        assert_eq!(scanout_room(3), 0x2aa_0000);
        assert_eq!(scanout_room(4), 32 << 20);
        for count in 1..=DISPLAYS_MAX {
            assert_eq!(scanout_room_at(0, count), 0);
            let last = scanout_room_at(count - 1, count) + scanout_room(count);
            assert!(last <= SCANOUT_SPAN);
        }
        assert_eq!(scanout_room_at(3, 4), 96 << 20);
    }

    #[test]
    fn offered_modes_are_stepped_and_fit_their_room() {
        let first = Mode {
            width: 3840,
            height: 2160,
            refresh_mhz: 60_000,
            scale_120ths: 120,
        };
        let modes = offered_modes(first, &[], 1, false);
        assert_eq!(modes[0], first);
        assert!(modes.iter().any(|m| (m.width, m.height) == (1920, 1080)));
        assert!(modes.iter().any(|m| (m.width, m.height) == (2560, 1440)));
        assert!(modes.iter().all(|m| m.width % 16 == 0 && m.height % 2 == 0));
        assert!(
            modes
                .iter()
                .all(|m| laid_out(m.width, m.height) <= SCANOUT_SPAN)
        );
        let mut seen = std::collections::HashSet::new();
        for m in &modes {
            assert!(seen.insert((m.width, m.height, m.refresh_mhz)));
        }
    }

    #[test]
    fn dense_screen_offers_larger_hidpi_mode_when_scale_is_told() {
        let mut first = mode(1920, 1080);
        first.scale_120ths = 240;
        let without_scale = offered_modes(first, &[], 1, false);
        assert!(!without_scale.iter().any(|m| m.width > 1920));
        let with_scale = offered_modes(first, &[], 1, true);
        assert!(with_scale.iter().any(|m| m.width > 1920 && m.height > 1080));
        assert!(offered_modes(first, &[], 1, true).len() <= MODES_MAX);
    }

    #[test]
    fn fixed_rate_clamps_to_screen_rate() {
        let first = mode(1920, 1080);
        let (same, clamped) = fixed_rate_mode(first, 120_000);
        assert!(clamped);
        assert_eq!(same.refresh_mhz, 60_000);
        let (lower, clamped) = fixed_rate_mode(first, 30_000);
        assert!(!clamped);
        assert_eq!(lower.refresh_mhz, 30_000);
    }

    #[test]
    fn scanout_span_and_room_bounds() {
        let s = Scanout {
            width: 1920,
            height: 1080,
            stride: 7680,
            offset: 0,
        };
        assert_eq!(s.span(), 7680 * 1080);
        assert_eq!(
            Scanout {
                width: 16,
                height: 0,
                stride: 64,
                offset: 0
            }
            .span(),
            0
        );
        let room = ScanoutRoom::split(0, 1);
        assert!(room.holds(0, s.span()));
        assert!(!room.holds(room.bytes - 4, 8));
        let split = ScanoutRoom::split(1, 2);
        assert!(split.fitted);
        assert_eq!(split.start, 64 << 20);
        assert_eq!(split.bytes, 64 << 20);
    }
}
