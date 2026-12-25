//! Embedded clean-room compatibility data for synthetic guest files.
//!
//! * `/usr/share/file/magic` and its compiled `.mgc` are generated from the
//!   original magic source kept beside the assets (`assets/file/magic`) by
//!   running the guest's own `file -C` so the binary database version matches
//!   the interpreter in the probe userland.
//! * `/usr/share/terminfo/*` entries are compiled from the original capability
//!   source in `assets/terminfo/terminfo.src` with the documented terminfo
//!   format; they cover the common terminal names probed by libcurses tools.
//!
//! None of these bytes are copied from Apple's filesystem or binaries.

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
