// SPDX-License-Identifier: MIT
//
//! Host frame capture helpers: bounded in-memory frame ring and dependency-free
//! PPM/PNG encoders for headless display sidecars.
//!
//! The software presenter produces [`HostFrame`]s in packed BGRA8. PPM (`P6`)
//! and PNG encoders convert those pixels to RGB/RGBA for inspection or
//! automated tests without pulling in an image codec crate. PNG output uses a
//! valid zlib stream made of uncompressed DEFLATE blocks, so every PNG chunk is
//! standards-compliant even though it is intentionally not compressed.

use std::collections::VecDeque;

use crate::presenter::HostFrame;

/// File/byte encoding used for captured host frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    /// Binary Netpbm PPM (`P6`), RGB8 pixels.
    Ppm,
    /// PNG RGBA8 (uncompressed stored DEFLATE blocks).
    Png,
}

impl CaptureFormat {
    /// Lowercase file extension for this format.
    pub fn extension(self) -> &'static str {
        match self {
            CaptureFormat::Ppm => "ppm",
            CaptureFormat::Png => "png",
        }
    }
}

/// One frame retained in a [`FrameRing`], tagged with the presenter sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedFrame {
    /// Monotonic presented-frame sequence number (starts at 1).
    pub sequence: u64,
    /// Composed host frame.
    pub frame: HostFrame,
}

/// A bounded ring of the most recent captured host frames.
#[derive(Clone, Debug)]
pub struct FrameRing {
    capacity: usize,
    frames: VecDeque<CapturedFrame>,
}

impl FrameRing {
    /// Creates a ring retaining at most `capacity` frames (clamped to >= 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            frames: VecDeque::new(),
        }
    }

    /// Maximum number of retained frames.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of frames currently retained.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the ring holds no frames.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Pushes a frame, evicting the oldest if the ring is full.
    pub fn push(&mut self, sequence: u64, frame: HostFrame) {
        while self.frames.len() >= self.capacity {
            self.frames.pop_front();
        }
        self.frames.push_back(CapturedFrame { sequence, frame });
    }

    /// Most recently pushed frame.
    pub fn latest(&self) -> Option<&CapturedFrame> {
        self.frames.back()
    }

    /// Retained frames oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &CapturedFrame> {
        self.frames.iter()
    }

    /// Drops every retained frame.
    pub fn clear(&mut self) {
        self.frames.clear();
    }
}

/// Encodes `frame` in `format`.
pub fn encode_frame(frame: &HostFrame, format: CaptureFormat) -> Vec<u8> {
    match format {
        CaptureFormat::Ppm => encode_ppm(frame),
        CaptureFormat::Png => encode_png(frame),
    }
}

/// Encodes a packed BGRA8 frame as binary PPM (`P6`), converting pixels to RGB.
pub fn encode_ppm(frame: &HostFrame) -> Vec<u8> {
    let header = format!("P6\n{} {}\n255\n", frame.width(), frame.height());
    let mut out = Vec::with_capacity(header.len() + (frame.width() * frame.height() * 3) as usize);
    out.extend_from_slice(header.as_bytes());
    for &[b, g, r, _a] in frame.pixels().as_chunks::<4>().0 {
        out.extend_from_slice(&[r, g, b]);
    }
    out
}

/// Encodes a packed BGRA8 frame as an RGBA PNG with stored DEFLATE blocks.
pub fn encode_png(frame: &HostFrame) -> Vec<u8> {
    const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let width = frame.width();
    let height = frame.height();

    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((height as usize) * (row_bytes + 1));
    for y in 0..height {
        raw.push(0); // filter type: None
        let row_start = (y as usize) * row_bytes;
        for &[b, g, r, a] in frame.pixels()[row_start..row_start + row_bytes]
            .as_chunks::<4>()
            .0
        {
            raw.extend_from_slice(&[r, g, b, a]);
        }
    }

    let mut zlib = Vec::with_capacity(raw.len() + raw.len() / 65535 * 5 + 16);
    zlib.extend_from_slice(&[0x78, 0x01]); // CMF/FLG: deflate, 32 KiB window, check bits.
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let len = (raw.len() - offset).min(0xffff);
            let final_block = offset + len == raw.len();
            zlib.push(u8::from(final_block));
            let len16 = len as u16;
            zlib.extend_from_slice(&len16.to_le_bytes());
            zlib.extend_from_slice(&(!len16).to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + len]);
            offset += len;
        }
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(64 + zlib.len());
    out.extend_from_slice(&SIGNATURE);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA, standard filters.
    png_chunk(&mut out, *b"IHDR", &ihdr);
    png_chunk(&mut out, *b"IDAT", &zlib);
    png_chunk(&mut out, *b"IEND", &[]);
    out
}

fn png_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    let mut crc = Crc32::new();
    crc.update(&kind);
    crc.update(data);
    out.extend_from_slice(&crc.finish().to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

struct Crc32(u32);

impl Crc32 {
    fn new() -> Self {
        Self(0xffff_ffff)
    }

    fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.0 ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (self.0 & 1).wrapping_neg();
                self.0 = (self.0 >> 1) ^ (0xedb8_8320 & mask);
            }
        }
    }

    fn finish(self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_2x1() -> HostFrame {
        let mut frame = HostFrame::new(2, 1).expect("frame");
        // BGRA: blue-ish then green-ish with alpha.
        frame
            .pixels_mut()
            .copy_from_slice(&[10, 20, 30, 255, 40, 50, 60, 128]);
        frame
    }

    #[test]
    fn ppm_header_and_rgb_order_are_exact() {
        let ppm = encode_ppm(&frame_2x1());
        assert_eq!(
            ppm,
            vec![
                b'P', b'6', b'\n', b'2', b' ', b'1', b'\n', b'2', b'5', b'5', b'\n', 30, 20, 10,
                60, 50, 40,
            ]
        );
    }

    #[test]
    fn png_has_valid_signature_chunks_and_stored_pixels() {
        let png = encode_png(&frame_2x1());
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        // IHDR length/type and dimensions.
        assert_eq!(&png[8..12], &13u32.to_be_bytes());
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..20], &2u32.to_be_bytes());
        assert_eq!(&png[20..24], &1u32.to_be_bytes());
        assert_eq!(&png[24..29], &[8, 6, 0, 0, 0]);

        // IDAT follows IHDR (25 bytes including length/type/crc) and must
        // contain a valid stored deflate block with the raw RGBA scanline.
        let idat_len_pos = 8 + 4 + 4 + 13 + 4;
        let idat_len =
            u32::from_be_bytes(png[idat_len_pos..idat_len_pos + 4].try_into().unwrap()) as usize;
        let idat_start = idat_len_pos + 8;
        let zlib = &png[idat_start..idat_start + idat_len];
        assert_eq!(&zlib[..2], &[0x78, 0x01]);
        assert_eq!(zlib[2], 1); // BFINAL=1, BTYPE=00 stored
        let raw = [0u8, 30, 20, 10, 255, 60, 50, 40, 128];
        assert_eq!(&zlib[3..5], &(raw.len() as u16).to_le_bytes());
        assert_eq!(&zlib[5..7], &(!(raw.len() as u16)).to_le_bytes());
        assert_eq!(&zlib[7..7 + raw.len()], &raw);
        let adler = adler32(&raw).to_be_bytes();
        let tail = 7 + raw.len();
        assert_eq!(&zlib[tail..tail + 4], &adler);
        // IEND terminates the file.
        assert_eq!(&png[png.len() - 12..png.len() - 8], &0u32.to_be_bytes());
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }

    #[test]
    fn frame_ring_is_bounded_and_reports_latest() {
        let mut ring = FrameRing::new(2);
        for seq in 1..=4 {
            let mut frame = HostFrame::new(1, 1).unwrap();
            frame.pixels_mut()[0] = seq as u8;
            ring.push(seq, frame);
        }
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.capacity(), 2);
        let sequences: Vec<u64> = ring.iter().map(|c| c.sequence).collect();
        assert_eq!(sequences, vec![3, 4]);
        assert_eq!(ring.latest().unwrap().sequence, 4);
        assert_eq!(ring.latest().unwrap().frame.pixel(0, 0).unwrap()[0], 4);
        ring.clear();
        assert!(ring.is_empty());
    }
}
