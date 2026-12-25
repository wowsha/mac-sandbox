//! Embedded compatibility data for synthetic guest files.
//!
//! The source texts in `assets/file/magic` and
//! `assets/terminfo/terminfo.src` are original macsandbox sources. The compiled
//! artifacts were generated from them by third-party tools (see
//! `assets/THIRD_PARTY_NOTICES`): `magic.mgc` by `file` 5.41 (`file -C -m`),
//! and the terminfo entries by ncurses `tic` 6.6.20251230 (`tic -x -o`).
//! Rebuild both with `assets/build-assets.ps1`. No Apple filesystem/terminfo/
//! magic database contents were copied.

pub(crate) const FILE_MAGIC: &[u8] = include_bytes!("../assets/file/magic");
pub(crate) const FILE_MAGIC_MGC: &[u8] = include_bytes!("../assets/file/magic.mgc");

pub(crate) const TERMINFO_ALACRITTY: &[u8] = include_bytes!("../assets/terminfo/61/alacritty");
pub(crate) const TERMINFO_ANSI: &[u8] = include_bytes!("../assets/terminfo/61/ansi");
pub(crate) const TERMINFO_DUMB: &[u8] = include_bytes!("../assets/terminfo/64/dumb");
pub(crate) const TERMINFO_LINUX: &[u8] = include_bytes!("../assets/terminfo/6c/linux");
pub(crate) const TERMINFO_SCREEN: &[u8] = include_bytes!("../assets/terminfo/73/screen");
pub(crate) const TERMINFO_SCREEN_256COLOR: &[u8] =
    include_bytes!("../assets/terminfo/73/screen-256color");
pub(crate) const TERMINFO_TMUX: &[u8] = include_bytes!("../assets/terminfo/74/tmux");
pub(crate) const TERMINFO_TMUX_256COLOR: &[u8] =
    include_bytes!("../assets/terminfo/74/tmux-256color");
pub(crate) const TERMINFO_VT100: &[u8] = include_bytes!("../assets/terminfo/76/vt100");
pub(crate) const TERMINFO_VT220: &[u8] = include_bytes!("../assets/terminfo/76/vt220");
pub(crate) const TERMINFO_XTERM: &[u8] = include_bytes!("../assets/terminfo/78/xterm");
pub(crate) const TERMINFO_XTERM_256COLOR: &[u8] =
    include_bytes!("../assets/terminfo/78/xterm-256color");
