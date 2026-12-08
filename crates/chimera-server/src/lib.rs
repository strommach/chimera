//! `chimera-server` — Shared session state, binary viewport encoders,
//! embedded Web UI HTTP server (`axum`), and stdio Model Context Protocol (MCP) server.

pub mod mcp;
pub mod session;
pub mod viewport;
pub mod web;

pub use mcp::{run_mcp_io, run_mcp_stdio};
pub use session::{
    ChimeraSession, FunctionPage, FunctionSummary, MutationStatus, PluginRunOutput, ProjectSummary,
    StringPage, XrefBundle, XrefItem,
};
pub use viewport::{encode_hex_frame, DisasmListingIndex, FlowTag, RowKind};
pub use web::{build_router, serve_web_ui};
