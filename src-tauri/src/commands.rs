use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chimera_core::{
    layout_function_cfg, Addr, AnalysisOptions, Arch, CfgLayout, ExtractedString, LayoutConfig,
    LoadOptions, PatternMatch, Project, ProjectMutation, Segment, XrefKind,
};
use chimera_ir::{decompile_function as ir_decompile_function, DecompiledFunction};
use chimera_lua::{PluginHost, SandboxConfig, SharedProject};
use serde::Serialize;
use tauri::ipc::Response;
use tauri::State;

use crate::viewport::{encode_hex_frame, DisasmListingIndex};

/// Shared application state managed by Tauri.
#[derive(Default)]
pub struct AppState {
    pub project: Mutex<Option<SharedProject>>,
    pub disasm_index: Mutex<DisasmListingIndex>,
}

impl AppState {
    fn get_project(&self) -> Result<SharedProject, String> {
        let guard = self
            .project
            .lock()
            .map_err(|_| "application state lock poisoned".to_string())?;
        guard
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| "no binary or project is currently open".to_string())
    }
}

#[derive(Debug, Serialize)]
pub struct ProjectSummary {
    pub path: String,
    pub store_path: Option<String>,
    pub format: String,
    pub arch: String,
    pub endianness: String,
    pub image_base: Addr,
    pub entry_point: Option<Addr>,
    pub sha256: String,
    pub function_count: usize,
    pub xref_count: usize,
    pub string_count: usize,
    pub total_disasm_lines: usize,
    pub segments: Vec<Segment>,
    pub load_ms: f64,
    pub analyze_ms: f64,
    pub cached: bool,
    pub can_undo: bool,
    pub can_redo: bool,
}

#[derive(Debug, Serialize)]
pub struct FunctionSummary {
    pub entry: Addr,
    pub name: String,
    pub size: u64,
    pub block_count: usize,
    pub call_count: usize,
    pub insn_count: usize,
    pub color: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FunctionPage {
    pub total: usize,
    pub items: Vec<FunctionSummary>,
}

#[derive(Debug, Serialize)]
pub struct StringPage {
    pub total: usize,
    pub items: Vec<ExtractedString>,
}

#[derive(Debug, Serialize)]
pub struct XrefItem {
    pub from_addr: Addr,
    pub to_addr: Addr,
    pub from_func: Option<Addr>,
    pub kind: XrefKind,
    pub label: String,
}

#[derive(Debug, Serialize)]
pub struct XrefBundle {
    pub addr: Addr,
    pub display_name: Option<String>,
    pub comment: Option<String>,
    pub color: Option<String>,
    pub bookmark: Option<String>,
    pub incoming: Vec<XrefItem>,
    pub outgoing: Vec<XrefItem>,
}

#[derive(Debug, Serialize)]
pub struct MutationStatus {
    pub changed: bool,
    pub can_undo: bool,
    pub can_redo: bool,
    pub total_disasm_lines: usize,
}

#[derive(Debug, Serialize)]
pub struct PluginRunOutput {
    pub hooks_executed: usize,
    pub logs: Vec<String>,
    pub can_undo: bool,
    pub can_redo: bool,
    pub total_disasm_lines: usize,
}

#[tauri::command]
pub async fn open_target(
    state: State<'_, AppState>,
    path: String,
    arch: Option<String>,
    raw: Option<bool>,
    base: Option<Addr>,
) -> Result<ProjectSummary, String> {
    let arch_hint = match arch.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(a) => Some(a.parse::<Arch>().map_err(|e| e.to_string())?),
        None => None,
    };
    let load_opts = LoadOptions {
        arch_hint,
        base_addr: base.unwrap_or(0),
        force_raw: raw.unwrap_or(false),
    };
    let target_path = PathBuf::from(&path);

    let (project, index, summary) = tauri::async_runtime::spawn_blocking(move || {
        let t0 = Instant::now();
        let mut project =
            Project::open_auto(&target_path, &load_opts, None).map_err(|e| e.to_string())?;
        let load_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let cached = project.analysis.is_some();
        if !cached {
            project
                .analyze(&AnalysisOptions::default())
                .map_err(|e| e.to_string())?;
        }
        let analyze_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let index = DisasmListingIndex::build(&project);
        let analysis = project.analysis.as_ref().unwrap();
        let summary = ProjectSummary {
            path: project
                .image
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| target_path.display().to_string()),
            store_path: project.store_path().map(|p| p.display().to_string()),
            format: project.image.format.to_string(),
            arch: project.image.arch.to_string(),
            endianness: project.image.endianness.to_string(),
            image_base: project.image.image_base,
            entry_point: project.image.entry_point,
            sha256: project.meta.binary_sha256.clone(),
            function_count: analysis.functions.len(),
            xref_count: analysis.xrefs.len(),
            string_count: analysis.strings.len(),
            total_disasm_lines: index.total_lines(),
            segments: project.image.segments().to_vec(),
            load_ms,
            analyze_ms,
            cached,
            can_undo: project.can_undo(),
            can_redo: project.can_redo(),
        };

        Ok::<_, String>((Arc::new(Mutex::new(project)), index, summary))
    })
    .await
    .map_err(|e| format!("background analysis task panicked: {e}"))??;

    *state
        .project
        .lock()
        .map_err(|_| "project lock poisoned".to_string())? = Some(project);
    *state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())? = index;

    Ok(summary)
}

#[tauri::command]
pub fn save_project(state: State<'_, AppState>, path: String) -> Result<String, String> {
    let shared = state.get_project()?;
    let mut proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    proj.save_as(&path).map_err(|e| e.to_string())?;
    Ok(path)
}

#[tauri::command]
pub fn list_functions(
    state: State<'_, AppState>,
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<FunctionPage, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let Some(ref analysis) = proj.analysis else {
        return Ok(FunctionPage {
            total: 0,
            items: Vec::new(),
        });
    };

    let needle = filter
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let start = offset.unwrap_or(0);
    let max_items = limit.unwrap_or(200).min(2000);

    let mut total = 0usize;
    let mut items = Vec::new();

    for func in &analysis.functions {
        if let Some(ref q) = needle {
            let addr_hex = format!("{:x}", func.entry);
            if !func.name.to_ascii_lowercase().contains(q) && !addr_hex.contains(q) {
                continue;
            }
        }
        if total >= start && items.len() < max_items {
            items.push(FunctionSummary {
                entry: func.entry,
                name: func.name.clone(),
                size: func.size,
                block_count: func.blocks.len(),
                call_count: func.call_count(),
                insn_count: func.instruction_count(),
                color: proj.color_at(func.entry).map(str::to_string),
                comment: proj.comment_at(func.entry).map(str::to_string),
            });
        }
        total += 1;
    }

    Ok(FunctionPage { total, items })
}

#[tauri::command]
pub fn list_strings(
    state: State<'_, AppState>,
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<StringPage, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let Some(ref analysis) = proj.analysis else {
        return Ok(StringPage {
            total: 0,
            items: Vec::new(),
        });
    };

    let needle = filter
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let start = offset.unwrap_or(0);
    let max_items = limit.unwrap_or(200).min(2000);

    let mut total = 0usize;
    let mut items = Vec::new();
    for s in &analysis.strings {
        if let Some(ref q) = needle {
            if !s.value.to_ascii_lowercase().contains(q) {
                continue;
            }
        }
        if total >= start && items.len() < max_items {
            items.push(s.clone());
        }
        total += 1;
    }

    Ok(StringPage { total, items })
}

#[tauri::command]
pub fn get_xrefs(state: State<'_, AppState>, addr: Addr) -> Result<XrefBundle, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let analysis = proj
        .analysis
        .as_ref()
        .ok_or_else(|| "analysis has not been run".to_string())?;

    let incoming = analysis
        .xrefs_to(addr)
        .into_iter()
        .map(|x| {
            let label = x
                .from_func
                .and_then(|f| proj.display_name(f))
                .unwrap_or_else(|| format!("0x{:x}", x.from_addr));
            XrefItem {
                from_addr: x.from_addr,
                to_addr: x.to_addr,
                from_func: x.from_func,
                kind: x.kind,
                label,
            }
        })
        .collect();

    let outgoing = analysis
        .xrefs_from(addr)
        .into_iter()
        .map(|x| {
            let label = analysis
                .string_at(x.to_addr)
                .map(|s| format!("\"{}\"", s.value))
                .or_else(|| proj.display_name(x.to_addr))
                .unwrap_or_else(|| format!("0x{:x}", x.to_addr));
            XrefItem {
                from_addr: x.from_addr,
                to_addr: x.to_addr,
                from_func: x.from_func,
                kind: x.kind,
                label,
            }
        })
        .collect();

    Ok(XrefBundle {
        addr,
        display_name: proj.display_name(addr),
        comment: proj.comment_at(addr).map(str::to_string),
        color: proj.color_at(addr).map(str::to_string),
        bookmark: proj.bookmark_at(addr).map(str::to_string),
        incoming,
        outgoing,
    })
}

/// Raw binary IPC endpoint streaming only the visible disassembly viewport rows (`Vec<u8>`).
#[tauri::command]
pub fn read_disasm_slice(
    state: State<'_, AppState>,
    start_line: usize,
    count: usize,
) -> Result<Response, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;
    let frame = idx.encode_slice(&proj, start_line, count.min(512));
    Ok(Response::new(frame))
}

/// Raw binary IPC endpoint streaming raw memory bytes for the visible hex viewport (`Vec<u8>`).
#[tauri::command]
pub fn read_hex_slice(
    state: State<'_, AppState>,
    va: Addr,
    len: usize,
) -> Result<Response, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let frame = encode_hex_frame(&proj, va, len);
    Ok(Response::new(frame))
}

#[tauri::command]
pub fn line_for_address(state: State<'_, AppState>, addr: Addr) -> Result<Option<usize>, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;
    Ok(idx.line_for_address(&proj, addr))
}

#[tauri::command]
pub fn apply_annotation(
    state: State<'_, AppState>,
    kind: String,
    addr: Addr,
    value: Option<String>,
) -> Result<MutationStatus, String> {
    let mutation = match kind.as_str() {
        "rename" => ProjectMutation::Rename { addr, name: value },
        "comment" => ProjectMutation::SetComment {
            addr,
            comment: value,
        },
        "color" => ProjectMutation::SetColor { addr, color: value },
        "bookmark" => ProjectMutation::SetBookmark { addr, label: value },
        other => return Err(format!("unknown annotation kind '{other}'")),
    };

    let shared = state.get_project()?;
    let mut proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    proj.apply(mutation).map_err(|e| e.to_string())?;

    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;

    Ok(MutationStatus {
        changed: true,
        can_undo: proj.can_undo(),
        can_redo: proj.can_redo(),
        total_disasm_lines: idx.total_lines(),
    })
}

#[tauri::command]
pub fn undo_annotation(state: State<'_, AppState>) -> Result<MutationStatus, String> {
    let shared = state.get_project()?;
    let mut proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let changed = proj.undo().map_err(|e| e.to_string())?;
    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;
    Ok(MutationStatus {
        changed,
        can_undo: proj.can_undo(),
        can_redo: proj.can_redo(),
        total_disasm_lines: idx.total_lines(),
    })
}

#[tauri::command]
pub fn redo_annotation(state: State<'_, AppState>) -> Result<MutationStatus, String> {
    let shared = state.get_project()?;
    let mut proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let changed = proj.redo().map_err(|e| e.to_string())?;
    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;
    Ok(MutationStatus {
        changed,
        can_undo: proj.can_undo(),
        can_redo: proj.can_redo(),
        total_disasm_lines: idx.total_lines(),
    })
}

#[tauri::command]
pub fn run_lua_script(
    state: State<'_, AppState>,
    path: String,
) -> Result<PluginRunOutput, String> {
    let shared = state.get_project()?;
    let mut host = PluginHost::new(SandboxConfig::default()).map_err(|e| e.to_string())?;
    host.load_script_file(&path).map_err(|e| e.to_string())?;
    let load_report = host
        .run_on_binary_load(Arc::clone(&shared))
        .map_err(|e| e.to_string())?;
    let report = host
        .run_on_analysis_complete(Arc::clone(&shared))
        .map_err(|e| e.to_string())?;
    drop(host);

    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let idx = state
        .disasm_index
        .lock()
        .map_err(|_| "disasm index lock poisoned".to_string())?;

    let mut logs = load_report.logs;
    logs.extend(report.logs);

    Ok(PluginRunOutput {
        hooks_executed: load_report.hooks_executed + report.hooks_executed,
        logs,
        can_undo: proj.can_undo(),
        can_redo: proj.can_redo(),
        total_disasm_lines: idx.total_lines(),
    })
}

#[tauri::command]
pub fn get_function_cfg(
    state: State<'_, AppState>,
    addr: Addr,
) -> Result<Option<CfgLayout>, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let Some(ref analysis) = proj.analysis else {
        return Ok(None);
    };

    let func = analysis
        .function_at(addr)
        .or_else(|| analysis.functions.iter().find(|f| f.block_at(addr).is_some()))
        .or_else(|| {
            if addr == 0 {
                proj.image
                    .entry_point
                    .and_then(|ep| analysis.function_at(ep))
                    .or_else(|| analysis.functions.first())
            } else {
                None
            }
        });

    Ok(func.map(|f| layout_function_cfg(&proj, f, &LayoutConfig::default())))
}

#[tauri::command]
pub fn decompile_function(
    state: State<'_, AppState>,
    addr: Addr,
) -> Result<Option<DecompiledFunction>, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let Some(ref analysis) = proj.analysis else {
        return Ok(None);
    };

    let func = analysis
        .function_at(addr)
        .or_else(|| analysis.functions.iter().find(|f| f.block_at(addr).is_some()))
        .or_else(|| {
            if addr == 0 {
                proj.image
                    .entry_point
                    .and_then(|ep| analysis.function_at(ep))
                    .or_else(|| analysis.functions.first())
            } else {
                None
            }
        });

    Ok(func.map(|f| ir_decompile_function(&proj, f)))
}

#[tauri::command]
pub fn search_bytes_pattern(
    state: State<'_, AppState>,
    pattern: String,
    limit: Option<usize>,
) -> Result<Vec<PatternMatch>, String> {
    let shared = state.get_project()?;
    let proj = shared
        .lock()
        .map_err(|_| "project lock poisoned".to_string())?;
    let max_hits = limit.unwrap_or(200).min(2000);
    proj.search_pattern(&pattern, max_hits)
        .map_err(|e| e.to_string())
}
