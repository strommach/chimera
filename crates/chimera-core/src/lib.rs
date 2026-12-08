//! `chimera-core` — Zero-copy binary loader, multi-architecture disassembler,
//! CFG builder, cross-reference engine, and string extractor.

pub mod analysis;
pub mod annotations;
pub mod cfg_layout;
pub mod demangle;
pub mod disasm;
pub mod error;
pub mod export;
pub mod loader;
pub mod memory;
pub mod project;
pub mod search;
pub mod storage;
pub mod strings;
pub mod types;
pub mod unwind;

pub use analysis::{
    analyze_image, AnalysisOptions, AnalysisResult, BasicBlock, CfgEdge, EdgeKind, Function,
    JumpTable, Xref, XrefKind,
};
pub use annotations::{Annotations, ProjectEvent, ProjectMutation, UndoEntry, UndoStack};
pub use cfg_layout::{
    layout_function_cfg, CfgInsnLine, CfgLayout, CfgLayoutEdge, CfgLayoutNode, LayoutConfig,
};
pub use demangle::demangle_symbol;
pub use disasm::{create_disassembler, Disassembler, FlowKind, Instruction, PcRelHint};
pub use error::{ChimeraError, Result};
pub use export::{export_analysis_json, export_function_dot, AnalysisReport};
pub use loader::{load_bytes, load_file, LoadOptions};
pub use memory::{AddressSpace, BinaryBacking, BinaryImage};
pub use project::Project;
pub use search::{search_pattern, BytePattern, PatternMatch};
pub use storage::{
    compute_sha256, is_chimera_project_path, ProjectMeta, ProjectStore, SCHEMA_VERSION,
};
pub use strings::{extract_strings, ExtractedString, StringEncoding, StringOptions};
pub use types::{
    Addr, Arch, BinaryFormat, Endianness, Permissions, Section, Segment, Symbol, SymbolKind,
};
