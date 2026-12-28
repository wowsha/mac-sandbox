# reims-vgpu third-party notice

This repository contains a small, clearly marked subset derived from
[reims-vgpu](https://github.com/steelbrain/reims-vgpu) at upstream commit
`8abce8289e41201347511572fa63ef368322b628`.

Upstream is licensed `GPL-2.0-or-later OR LGPL-3.0-or-later`. We use the
derived parts under **LGPL-3.0-or-later**; the full LGPL-3.0-or-later and
GPL-3.0-or-later texts are in `LICENSES/` beside this notice, alongside
upstream's GPL-2.0-or-later text, and the upstream dual-license explanation is
in `LICENSE`.

Upstream's `LICENSE` text declares the license and warranty disclaimer without
a separate copyright line; copyright in the upstream work remains with
reims-vgpu's authors and contributors (project owner: steelbrain).

## Derived files

- `crates/gpu/src/display.rs`
  - Derived from `crates/reims-vgpu-graphics/src/display.rs` (display mode
    enumeration policy, scanout-room sizing, scanout geometry, cursor image
    conversion) and the scanout/display constants it imports from
    `crates/reims-vgpu-graphics/src/wire.rs`.
  - Modifications for macsandbox: the region-specific BAR-5 connected-display
    layout and the `Screen`/device callback trait were removed; the two wire
    constants needed by the mode policy are defined locally; zero-height
    scanout spans are guarded; tests were rewritten for this crate. The
    public API and behaviour of the retained mode/scanout/cursor helpers
    follow the upstream code.

No other reims-vgpu source files, guest kexts, Metal bundle sources, prebuilt
binaries, option ROMs, QEMU submodule code, wireless/Bluetooth code, fonts, or
Apple binaries/content were copied. `metal2vulkan` and its runtime are not
vendored or used by this repository.

## License obligations

The derived file carries an `LGPL-3.0-or-later` SPDX header and retains this
provenance notice. Redistribution and modification of that file must keep the
LGPL-3.0-or-later terms; the rest of this repository's original code remains
MIT-licensed.
