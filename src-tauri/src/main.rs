#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

use std::sync::Arc;

use chimera_server::ChimeraSession;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(ChimeraSession::new()))
        .invoke_handler(tauri::generate_handler![
            commands::open_target,
            commands::save_project,
            commands::list_functions,
            commands::list_strings,
            commands::get_xrefs,
            commands::read_disasm_slice,
            commands::read_hex_slice,
            commands::line_for_address,
            commands::apply_annotation,
            commands::undo_annotation,
            commands::redo_annotation,
            commands::run_lua_script,
            commands::get_function_cfg,
            commands::decompile_function,
            commands::search_bytes_pattern,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Chimera desktop application");
}
