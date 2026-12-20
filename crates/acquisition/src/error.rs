//! Error type shared by the acquisition library.

use std::fmt;
use std::path::PathBuf;

use crate::http::FetchError;
use crate::verify::VerificationReport;

/// Everything that can go wrong while discovering, downloading, or verifying an IPSW.
#[derive(Debug)]
pub enum AcquireError {
    /// A catalog document was missing, malformed, or internally inconsistent.
    Catalog(String),
    /// An IPSW URL failed validation (scheme, host, path shape, or filename).
    InvalidUrl(String),
    /// A caller-supplied pin (hash, version, build) was malformed or disagreed with Apple's data.
    InvalidPinned(String),
    /// Invalid configuration (worker count, chunk size, ...).
    Config(String),
    /// The operation was cancelled by the caller; resumable state was kept.
    Cancelled,
    /// Network or HTTP failure while talking to an Apple endpoint.
    Http { context: String, message: String },
    /// Failure of a ranged chunk transfer (after retries, or a non-retryable error).
    RangeSource(String),
    /// Local filesystem failure.
    Io {
        path: Option<PathBuf>,
        message: String,
    },
    /// The downloaded data did not match the pinned size/hashes.
    Verification(Box<VerificationReport>),
    /// A file already exists under the final archive name but failed verification.
    ExistingFileInvalid(String),
    /// ZIP structure error while indexing an IPSW.
    Zip(String),
    /// Reserved for internal invariant violations.
    Internal(String),
}

impl AcquireError {
    pub(crate) fn io(path: impl Into<PathBuf>, err: std::io::Error) -> Self {
        AcquireError::Io {
            path: Some(path.into()),
            message: err.to_string(),
        }
    }

    pub(crate) fn http(context: impl Into<String>, message: impl Into<String>) -> Self {
        AcquireError::Http {
            context: context.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for AcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcquireError::Catalog(msg) => write!(f, "catalog error: {msg}"),
            AcquireError::InvalidUrl(msg) => write!(f, "invalid IPSW URL: {msg}"),
            AcquireError::InvalidPinned(msg) => write!(f, "invalid pinned value: {msg}"),
            AcquireError::Config(msg) => write!(f, "invalid configuration: {msg}"),
            AcquireError::Cancelled => write!(
                f,
                "operation cancelled; completed chunks were kept for resume"
            ),
            AcquireError::Http { context, message } => {
                write!(f, "HTTP error ({context}): {message}")
            }
            AcquireError::RangeSource(msg) => write!(f, "range download failed: {msg}"),
            AcquireError::Io { path, message } => match path {
                Some(p) => write!(f, "I/O error at {}: {message}", p.display()),
                None => write!(f, "I/O error: {message}"),
            },
            AcquireError::Verification(report) => {
                write!(f, "verification failed: {}", report.failure_summary())
            }
            AcquireError::ExistingFileInvalid(msg) => {
                write!(f, "existing archive at the destination is not valid: {msg}")
            }
            AcquireError::Zip(msg) => write!(f, "ZIP error: {msg}"),
            AcquireError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for AcquireError {}

impl From<std::io::Error> for AcquireError {
    fn from(err: std::io::Error) -> Self {
        AcquireError::Io {
            path: None,
            message: err.to_string(),
        }
    }
}

impl From<FetchError> for AcquireError {
    fn from(err: FetchError) -> Self {
        match err {
            FetchError::Retryable(msg) | FetchError::Fatal(msg) => AcquireError::RangeSource(msg),
        }
    }
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, AcquireError>;
