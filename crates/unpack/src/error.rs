//! Error type shared by the library and the CLI.

use thiserror::Error;

/// Errors that abort an image, volume, or extraction operation.
///
/// Per-entry extraction failures do not use this type: they are collected in
/// [`crate::ExtractError`] so one bad file does not stop the rest of the image.
#[derive(Debug, Error)]
pub enum UnpackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("UDIF error: {0}")]
    Udif(#[from] udif::DppError),
    #[error("APFS error: {0}")]
    Apfs(#[from] apfs::ApfsError),
    #[error("unsupported disk image: {0}")]
    UnsupportedImage(String),
    #[error("no APFS partition found in {0}")]
    NoApfsPartition(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("volume selection failed: {0}")]
    VolumeSelection(String),
    #[error("cannot open APFS volume #{index}: {message}")]
    VolumeOpen { index: usize, message: String },
    #[error("prefix not found in volume: {0:?}")]
    PrefixNotFound(String),
    #[error("invalid pattern: {0}")]
    Pattern(String),
    #[error("UDIF partition: {0}")]
    Partition(String),
    #[error("manifest: {0}")]
    Manifest(String),
}

/// Convenience result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, UnpackError>;
