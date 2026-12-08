//! `chimera-lua` — Embedded sandboxed Luau plugin host for Chimera.

use thiserror::Error;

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
