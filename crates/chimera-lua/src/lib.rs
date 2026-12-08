//! `chimera-lua` — Embedded sandboxed Luau plugin host and scripting API for Chimera.

pub mod bindings;
pub mod host;

use thiserror::Error;

pub use bindings::{
    LuaBasicBlock, LuaFunction, LuaInstruction, LuaProject, LuaString, LuaXref, SharedProject,
};
pub use host::{PluginHost, PluginRunReport, SandboxConfig};

/// Errors raised while initializing or executing Luau plugins.
#[derive(Debug, Error)]
pub enum LuaPluginError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] chimera_core::ChimeraError),

    #[error("Luau runtime error: {0}")]
    Lua(#[from] mlua::Error),

    #[error("plugin exceeded instruction limit ({0} VM steps)")]
    InstructionLimitExceeded(u64),
}

pub type Result<T> = std::result::Result<T, LuaPluginError>;
