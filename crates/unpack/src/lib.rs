//! `macsandbox-unpack`: read-only inspection and extraction of decrypted macOS
//! disk images for the macsandbox userland.
//!
//! The pipeline is:
//!
//! ```text
//! UDIF .dmg (koly + blkx chunks)  ─┐
//!                                  ├─▶ APFS container (NXSB) ─▶ volumes ─▶ catalog ─▶ host tree
//! raw APFS container image        ─┘
//! ```
//!
//! * UDIF parsing and CRC-32 verification come from the MIT [`udif`] crate.
//!   Because it only extracts whole partitions, [`udif_reader`] adds a
//!   random-access `Read + Seek` view that decodes chunks on demand through
//!   the same MIT/Apache codecs (`flate2`, `bzip2`, `lzfse_rust`, `lzma-rust2`).
//! * APFS parsing, sealed-volume verification, decmpfs decompression, extended
//!   attributes and streaming reads come from the MIT [`apfs`] crate.
//! * Path sanitization, the extraction engine and the JSONL manifest are ours.
//!
//! ```no_run
//! use macsandbox_unpack::{DiskImage, ExtractOptions};
//!
//! # fn main() -> Result<(), macsandbox_unpack::UnpackError> {
//! let image = DiskImage::open("141-78788-086.dmg")?;
//! let mut volume = image.open_volume(None)?;
//! let walk = volume.walk("/bin", None)?;
//! println!("{} entries under /bin", walk.entries.len());
//! let stats = volume
//!     .extract(&ExtractOptions::new().with_prefix("/bin/ls"), std::path::Path::new("out"))?;
//! println!("{:?}", stats.stats);
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod extract;
pub mod image;
pub mod manifest;
pub mod sanitize;
pub mod udif_reader;
pub mod volume;

pub use error::{Result, UnpackError};
pub use extract::{
    ExtractContext, ExtractError, ExtractOptions, ExtractStats, Extraction, FileSource,
    compile_pattern, extract_entries, matches_scope,
};
pub use image::{
    ApfsReader, DiskImage, DmgInfo, ImageFormat, OpenOptions, PartitionSummary, Volume,
};
pub use manifest::{MANIFEST_SCHEMA_VERSION, ManifestRecord, ManifestWriter, format_rfc3339_utc};
pub use sanitize::{
    MANIFEST_FILE_NAME, PathMapper, SanitizedPath, sanitize_apfs_path, sanitize_component,
};
pub use udif_reader::UdifPartitionReader;
pub use volume::{
    Entry, EntryError, VolumeSummary, WalkOutcome, format_uuid, normalize_prefix,
    parse_role_selector, role_name, select_volume, walk_volume,
};
