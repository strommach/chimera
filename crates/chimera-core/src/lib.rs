//! `chimera-core` — Zero-copy binary loader, multi-architecture disassembler,
//! CFG builder, cross-reference engine, and string extractor.

pub mod disasm;
pub mod error;
pub mod loader;
pub mod memory;
pub mod types;

pub use disasm::{create_disassembler, Disassembler, FlowKind, Instruction, PcRelHint};
pub use error::{ChimeraError, Result};
pub use loader::{load_bytes, load_file, LoadOptions};
pub use memory::{AddressSpace, BinaryBacking, BinaryImage};
pub use types::{
    Addr, Arch, BinaryFormat, Endianness, Permissions, Section, Segment, Symbol, SymbolKind,
};
