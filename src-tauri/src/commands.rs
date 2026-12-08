use std::sync::Arc;

use chimera_core::{Addr, CfgLayout, PatternMatch};
use chimera_ir::DecompiledFunction;
use chimera_server::{
    ChimeraSession, FunctionPage, MutationStatus, PluginRunOutput, ProjectSummary, StringPage,
    XrefBundle,
};
use tauri::ipc::Response;
use tauri::State;

type SharedSession = Arc<ChimeraSession>;

#[tauri::command]
pub async fn open_target(
    state: State<'_, SharedSession>,
    path: String,
    arch: Option<String>,
    raw: Option<bool>,
    base: Option<Addr>,
) -> Result<ProjectSummary, String> {
    let session = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || session.open_target(path, arch, raw, base))
        .await
        .map_err(|e| format!("background analysis task panicked: {e}"))?
}

#[tauri::command]
pub fn save_project(state: State<'_, SharedSession>, path: String) -> Result<String, String> {
    state.save_project(path)
}

#[tauri::command]
pub fn list_functions(
    state: State<'_, SharedSession>,
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<FunctionPage, String> {
    state.list_functions(filter, offset, limit)
}

#[tauri::command]
pub fn list_strings(
    state: State<'_, SharedSession>,
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<StringPage, String> {
    state.list_strings(filter, offset, limit)
}

#[tauri::command]
pub fn get_xrefs(state: State<'_, SharedSession>, addr: Addr) -> Result<XrefBundle, String> {
    state.get_xrefs(addr)
}

/// Raw binary IPC endpoint streaming only the visible disassembly viewport rows (`Vec<u8>`).
#[tauri::command]
pub fn read_disasm_slice(
    state: State<'_, SharedSession>,
    start_line: usize,
    count: usize,
) -> Result<Response, String> {
    Ok(Response::new(state.read_disasm_slice(start_line, count)?))
}

/// Raw binary IPC endpoint streaming raw memory bytes for the visible hex viewport (`Vec<u8>`).
#[tauri::command]
pub fn read_hex_slice(
    state: State<'_, SharedSession>,
    va: Addr,
    len: usize,
) -> Result<Response, String> {
    Ok(Response::new(state.read_hex_slice(va, len)?))
}

#[tauri::command]
pub fn line_for_address(state: State<'_, SharedSession>, addr: Addr) -> Result<Option<usize>, String> {
    state.line_for_address(addr)
}

#[tauri::command]
pub fn apply_annotation(
    state: State<'_, SharedSession>,
    kind: String,
    addr: Addr,
    value: Option<String>,
) -> Result<MutationStatus, String> {
    state.apply_annotation(&kind, addr, value)
}

#[tauri::command]
pub fn undo_annotation(state: State<'_, SharedSession>) -> Result<MutationStatus, String> {
    state.undo_annotation()
}

#[tauri::command]
pub fn redo_annotation(state: State<'_, SharedSession>) -> Result<MutationStatus, String> {
    state.redo_annotation()
}

#[tauri::command]
pub fn run_lua_script(
    state: State<'_, SharedSession>,
    path: String,
) -> Result<PluginRunOutput, String> {
    state.run_lua_script(&path)
}

#[tauri::command]
pub fn get_function_cfg(
    state: State<'_, SharedSession>,
    addr: Addr,
) -> Result<Option<CfgLayout>, String> {
    state.get_function_cfg(addr)
}

#[tauri::command]
pub fn decompile_function(
    state: State<'_, SharedSession>,
    addr: Addr,
) -> Result<Option<DecompiledFunction>, String> {
    state.decompile_function(addr)
}

#[tauri::command]
pub fn search_bytes_pattern(
    state: State<'_, SharedSession>,
    pattern: String,
    limit: Option<usize>,
) -> Result<Vec<PatternMatch>, String> {
    state.search_bytes_pattern(&pattern, limit)
}
