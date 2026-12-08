use thiserror::Error;

use crate::types::Addr;

/// Result alias used throughout `chimera-core`.
pub type Result<T> = std::result::Result<T, ChimeraError>;

/// Top-level error type for Chimera's analysis engine.
#[derive(Debug, Error)]
pub enum ChimeraError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse binary: {0}")]
    Parse(String),

    #[error("unsupported architecture: {0}")]
    UnsupportedArch(String),

    #[error("unsupported binary format: {0}")]
    UnsupportedFormat(String),

    #[error("virtual address 0x{0:x} is not mapped")]
    UnmappedAddress(Addr),

    #[error("disassembly error at 0x{addr:x}: {message}")]
    Disassembly { addr: Addr, message: String },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("binary fingerprint mismatch: project expects {expected}, got {actual}")]
    BinaryMismatch { expected: String, actual: String },
}
