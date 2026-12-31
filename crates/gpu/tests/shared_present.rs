// SPDX-License-Identifier: MIT
//
//! End-to-end host slice test: an IOSurface-like shared-memory section is
//! written from one mapping, mapped through [`SharedSurface`], composed by
//! [`Display`] and checked as a host BGRA frame.

#![cfg(windows)]

use macsandbox_gpu::{
    Display, DisplayPipe, IOSURFACE_PIXEL_FORMAT_BGRA, Mode, SCANOUT_SPAN, Scanout, SharedSurface,
    SurfaceGeometry,
};
use macsandbox_iokit::mig::Surface;
use macsandbox_kernel::sharedmem::{MappedSection, SHARED_SECTION_GRANULARITY, SharedSection};

fn mode(width: u32, height: u32) -> Mode {
    Mode {
        width,
        height,
        refresh_mhz: 60_000,
        scale_120ths: 120,
    }
}

#[test]
fn iosurface_shared_backing_presents_through_display_pipe() {
    let id = macsandbox_kernel::sharedmem::allocate_local_id();
    let _section =
        SharedSection::create(id, SHARED_SECTION_GRANULARITY).expect("create shared section");
    let mut guest =
        MappedSection::open_read_write(id, SHARED_SECTION_GRANULARITY as usize).expect("map rw");

    // Guest compositor writes a 2x2 BGRA frame into the surface backing.
    let pixels: [u8; 16] = [
        0x10, 0x20, 0x30, 0xff, 0x40, 0x50, 0x60, 0xff, 0x70, 0x80, 0x90, 0xff, 0xa0, 0xb0, 0xc0,
        0xff,
    ];
    guest.as_slice_mut()[..16].copy_from_slice(&pixels);

    let surface = Surface {
        id: 1,
        width: 2,
        height: 2,
        bytes_per_row: 8,
        bytes_per_element: 4,
        pixel_format: IOSURFACE_PIXEL_FORMAT_BGRA,
        alloc_size: 32,
        seed: 1,
        lock_count: 0,
        use_count: 1,
        values: Default::default(),
        shm_id: id,
        shm_size: SHARED_SECTION_GRANULARITY,
        shm_backing_size: SHARED_SECTION_GRANULARITY,
            element_width: 1,
            element_height: 1,
            protection_options: 0,
    };
    let shared = SharedSurface::from_iokit(&surface).expect("map surface");

    // WindowServer-like compositor presents the surface through the pipe.
    let mut pipe = DisplayPipe::new();
    let txn = pipe.begin();
    pipe.submit(txn, Some(surface.id), 0x1234).expect("submit");
    let mut display = Display::new(mode(4, 4));
    let frame = {
        let view = shared.view().expect("view");
        display.render_surface(&view, None).expect("render")
    };

    // Mode is 4x4 and the 2x2 surface is scaled nearest: each source pixel is
    // a 2x2 block in the host frame.
    assert_eq!(frame.pixel(0, 0), Some([0x10, 0x20, 0x30, 0xff]));
    assert_eq!(frame.pixel(1, 1), Some([0x10, 0x20, 0x30, 0xff]));
    assert_eq!(frame.pixel(2, 2), Some([0xa0, 0xb0, 0xc0, 0xff]));

    // Refresh completes the transaction with the presented surface and the
    // pipe still reports it as shown.
    let done = pipe.refresh();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].transaction, txn);
    assert_eq!(done[0].shown_surface, Some(surface.id));
    assert_eq!(pipe.presented_surface(), Some(1));

    // Legacy scanout path: a guest scanout in the bounded scanout room shows
    // the same pixels (offset/stride layout), and a cursor can overlay it.
    let mut room = vec![0u8; 4096];
    let scanout = Scanout {
        width: 2,
        height: 2,
        stride: 8,
        offset: 64,
    };
    room[64..80].copy_from_slice(&pixels);
    display.set_scanout(Some(scanout));
    let from_scanout = display.render_scanout(&room, None).expect("scanout");
    assert_eq!(from_scanout.pixel(0, 0), Some([0x10, 0x20, 0x30, 0xff]));
    assert_eq!(from_scanout.pixel(1, 1), Some([0xa0, 0xb0, 0xc0, 0xff]));
    assert!(scanout.span() <= SCANOUT_SPAN);

    // Guest writes to the shared backing are visible live to the host view.
    guest.as_slice_mut()[0..4].copy_from_slice(&[1, 2, 3, 4]);
    let view = shared.view().expect("view again");
    assert_eq!(view.pixel(0, 0), Some([1, 2, 3, 4]));
    let _ = SurfaceGeometry::bgra8(2, 2);
}
