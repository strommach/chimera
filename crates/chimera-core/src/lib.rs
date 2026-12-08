//! `chimera-core` — Zero-copy binary loader, multi-architecture disassembler,
//! CFG builder, cross-reference engine, and string extractor.

pub mod error;
pub mod types;

pub use error::{ChimeraError, Result};
pub use types::{
    Addr, Arch, BinaryFormat, Endianness, Permissions, Section, Segment, Symbol, SymbolKind,
};
