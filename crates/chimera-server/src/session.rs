use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chimera_core::{
    create_disassembler, export_function_dot, layout_function_cfg, Addr, AnalysisOptions, Arch,
    CfgLayout, ExtractedString, LayoutConfig, LoadOptions, PatternMatch, Project, ProjectMutation,
    Segment, XrefKind,
};
use chimera_ir::{decompile_function as ir_decompile_function, DecompiledFunction};
use chimera_lua::{PluginHost, SandboxConfig, SharedProject};
use serde::Serialize;

use crate::viewport::{encode_hex_frame, DisasmListingIndex};

#[derive(Debug, Clone, Serialize)]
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

#[derive(Debug, Clone, Serialize)]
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

#[derive(Debug, Clone, Serialize)]
pub struct FunctionPage {
    pub total: usize,
    pub items: Vec<FunctionSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringPage {
    pub total: usize,
    pub items: Vec<ExtractedString>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XrefItem {
    pub from_addr: Addr,
    pub to_addr: Addr,
    pub from_func: Option<Addr>,
    pub kind: XrefKind,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct XrefBundle {
    pub addr: Addr,
    pub display_name: Option<String>,
    pub comment: Option<String>,
    pub color: Option<String>,
    pub bookmark: Option<String>,
    pub incoming: Vec<XrefItem>,
    pub outgoing: Vec<XrefItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MutationStatus {
    pub changed: bool,
    pub can_undo: bool,
    pub can_redo: bool,
    pub total_disasm_lines: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginRunOutput {
    pub hooks_executed: usize,
    pub logs: Vec<String>,
    pub can_undo: bool,
    pub can_redo: bool,
    pub total_disasm_lines: usize,
}

/// Thread-safe reverse engineering session shared across Tauri Desktop, Web UI (`axum`), and MCP.
#[derive(Default)]
pub struct ChimeraSession {
    project: Mutex<Option<SharedProject>>,
    disasm_index: Mutex<DisasmListingIndex>,
    last_summary: Mutex<Option<ProjectSummary>>,
}

impl ChimeraSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_project(&self) -> Result<SharedProject, String> {
        let guard = self
            .project
            .lock()
            .map_err(|_| "application state lock poisoned".to_string())?;
        guard
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| "no binary or project is currently open".to_string())
    }

    /// Returns an up-to-date summary of the currently open project, if any.
    pub fn current_summary(&self) -> Result<Option<ProjectSummary>, String> {
        let guard = self
            .project
            .lock()
            .map_err(|_| "application state lock poisoned".to_string())?;
        let Some(shared) = guard.as_ref() else {
            return Ok(None);
        };
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let idx = self
            .disasm_index
            .lock()
            .map_err(|_| "disasm index lock poisoned".to_string())?;
        let prev = self
            .last_summary
            .lock()
            .map_err(|_| "summary lock poisoned".to_string())?
            .clone();

        let analysis = proj
            .analysis
            .as_ref()
            .ok_or_else(|| "analysis has not been run".to_string())?;
        Ok(Some(ProjectSummary {
            path: proj
                .image
                .path()
                .map(|p| p.display().to_string())
                .or_else(|| prev.as_ref().map(|s| s.path.clone()))
                .unwrap_or_else(|| "<memory>".into()),
            store_path: proj.store_path().map(|p| p.display().to_string()),
            format: proj.image.format.to_string(),
            arch: proj.image.arch.to_string(),
            endianness: proj.image.endianness.to_string(),
            image_base: proj.image.image_base,
            entry_point: proj.image.entry_point,
            sha256: proj.meta.binary_sha256.clone(),
            function_count: analysis.functions.len(),
            xref_count: analysis.xrefs.len(),
            string_count: analysis.strings.len(),
            total_disasm_lines: idx.total_lines(),
            segments: proj.image.segments().to_vec(),
            load_ms: prev.as_ref().map(|s| s.load_ms).unwrap_or(0.0),
            analyze_ms: prev.as_ref().map(|s| s.analyze_ms).unwrap_or(0.0),
            cached: prev.as_ref().map(|s| s.cached).unwrap_or(false),
            can_undo: proj.can_undo(),
            can_redo: proj.can_redo(),
        }))
    }

    /// Loads and analyzes a binary or saved `.chimera` project synchronously.
    pub fn open_target(
        &self,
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

        *self
            .project
            .lock()
            .map_err(|_| "project lock poisoned".to_string())? = Some(Arc::new(Mutex::new(project)));
        *self
            .disasm_index
            .lock()
            .map_err(|_| "disasm index lock poisoned".to_string())? = index;
        *self
            .last_summary
            .lock()
            .map_err(|_| "summary lock poisoned".to_string())? = Some(summary.clone());

        Ok(summary)
    }

    pub fn save_project(&self, path: String) -> Result<String, String> {
        let shared = self.get_project()?;
        let mut proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        proj.save_as(&path).map_err(|e| e.to_string())?;
        Ok(path)
    }

    pub fn list_functions(
        &self,
        filter: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<FunctionPage, String> {
        let shared = self.get_project()?;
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

    pub fn list_strings(
        &self,
        filter: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<StringPage, String> {
        let shared = self.get_project()?;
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

    pub fn get_xrefs(&self, addr: Addr) -> Result<XrefBundle, String> {
        let shared = self.get_project()?;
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

    pub fn read_disasm_slice(&self, start_line: usize, count: usize) -> Result<Vec<u8>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let idx = self
            .disasm_index
            .lock()
            .map_err(|_| "disasm index lock poisoned".to_string())?;
        Ok(idx.encode_slice(&proj, start_line, count.min(512)))
    }

    pub fn read_hex_slice(&self, va: Addr, len: usize) -> Result<Vec<u8>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        Ok(encode_hex_frame(&proj, va, len))
    }

    pub fn line_for_address(&self, addr: Addr) -> Result<Option<usize>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let idx = self
            .disasm_index
            .lock()
            .map_err(|_| "disasm index lock poisoned".to_string())?;
        Ok(idx.line_for_address(&proj, addr))
    }

    pub fn apply_annotation(
        &self,
        kind: &str,
        addr: Addr,
        value: Option<String>,
    ) -> Result<MutationStatus, String> {
        let mutation = match kind {
            "rename" => ProjectMutation::Rename { addr, name: value },
            "comment" => ProjectMutation::SetComment {
                addr,
                comment: value,
            },
            "color" => ProjectMutation::SetColor { addr, color: value },
            "bookmark" => ProjectMutation::SetBookmark { addr, label: value },
            other => return Err(format!("unknown annotation kind '{other}'")),
        };

        let shared = self.get_project()?;
        let mut proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        proj.apply(mutation).map_err(|e| e.to_string())?;

        let idx = self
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

    pub fn undo_annotation(&self) -> Result<MutationStatus, String> {
        let shared = self.get_project()?;
        let mut proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let changed = proj.undo().map_err(|e| e.to_string())?;
        let idx = self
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

    pub fn redo_annotation(&self) -> Result<MutationStatus, String> {
        let shared = self.get_project()?;
        let mut proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let changed = proj.redo().map_err(|e| e.to_string())?;
        let idx = self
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

    pub fn run_lua_script(&self, path: &str) -> Result<PluginRunOutput, String> {
        let shared = self.get_project()?;
        let mut host = PluginHost::new(SandboxConfig::default()).map_err(|e| e.to_string())?;
        host.load_script_file(path).map_err(|e| e.to_string())?;
        self.execute_lua_host(host, shared)
    }

    pub fn run_lua_source(&self, name: &str, source: &str) -> Result<PluginRunOutput, String> {
        let shared = self.get_project()?;
        let mut host = PluginHost::new(SandboxConfig::default()).map_err(|e| e.to_string())?;
        host.load_script_str(name, source)
            .map_err(|e| e.to_string())?;
        self.execute_lua_host(host, shared)
    }

    fn execute_lua_host(
        &self,
        mut host: PluginHost,
        shared: SharedProject,
    ) -> Result<PluginRunOutput, String> {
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
        let idx = self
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

    pub fn get_function_cfg(&self, addr: Addr) -> Result<Option<CfgLayout>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let func = resolve_func_by_addr(&proj, addr);
        Ok(func.map(|f| layout_function_cfg(&proj, f, &LayoutConfig::default())))
    }

    pub fn decompile_function(&self, addr: Addr) -> Result<Option<DecompiledFunction>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let func = resolve_func_by_addr(&proj, addr);
        Ok(func.map(|f| ir_decompile_function(&proj, f)))
    }

    pub fn search_bytes_pattern(
        &self,
        pattern: &str,
        limit: Option<usize>,
    ) -> Result<Vec<PatternMatch>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let max_hits = limit.unwrap_or(200).min(2000);
        proj.search_pattern(pattern, max_hits)
            .map_err(|e| e.to_string())
    }

    /// Resolves a hex address (e.g. `"0x100000960"`) or function/symbol name to a virtual address.
    pub fn resolve_query(&self, query: &str) -> Result<Addr, String> {
        if let Some(addr) = parse_addr_str(query) {
            return Ok(addr);
        }
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        if let Some(ref analysis) = proj.analysis {
            if let Some(f) = analysis.function_by_name(query) {
                return Ok(f.entry);
            }
            let underscored = format!("_{query}");
            if let Some(f) = analysis.function_by_name(&underscored) {
                return Ok(f.entry);
            }
        }
        if let Some(sym) = proj.image.symbol_by_name(query) {
            return Ok(sym.addr);
        }
        Err(format!("could not resolve '{query}' to an address or symbol"))
    }

    /// Formats a function's CFG-grouped disassembly (or linear disassembly from an address) as text.
    pub fn format_disassembly(
        &self,
        target: Option<&str>,
        linear_count: Option<usize>,
    ) -> Result<String, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;

        if let Some(count) = linear_count {
            let start_addr = match target {
                Some(q) => parse_addr_str(q)
                    .or_else(|| {
                        proj.analysis
                            .as_ref()
                            .and_then(|a| a.function_by_name(q))
                            .map(|f| f.entry)
                    })
                    .ok_or_else(|| format!("could not resolve '{q}'"))?,
                None => proj
                    .image
                    .entry_point
                    .unwrap_or(proj.image.image_base),
            };
            let dis = create_disassembler(proj.image.arch).map_err(|e| e.to_string())?;
            let max_insns = count.min(512);
            let slice = proj
                .image
                .address_space
                .slice_at(start_addr, max_insns.saturating_mul(16))
                .ok_or_else(|| format!("address 0x{start_addr:x} is not mapped"))?;
            let insns = dis.decode_linear(slice, start_addr, max_insns);
            let mut out = String::new();
            for insn in insns {
                let hex: String = insn.bytes.iter().map(|b| format!("{b:02x} ")).collect();
                let _ = write!(
                    out,
                    "0x{:016x}  {:<24} {:<10} {}",
                    insn.addr,
                    hex.trim_end(),
                    insn.mnemonic,
                    insn.operands
                );
                if let Some(c) = proj.comment_at(insn.addr) {
                    let _ = write!(out, "  ; {c}");
                }
                out.push('\n');
            }
            return Ok(out);
        }

        let analysis = proj
            .analysis
            .as_ref()
            .ok_or_else(|| "analysis has not been run".to_string())?;

        let func = match target {
            Some(q) => {
                if let Some(a) = parse_addr_str(q) {
                    resolve_func_by_addr(&proj, a)
                } else {
                    analysis
                        .function_by_name(q)
                        .or_else(|| analysis.function_by_name(&format!("_{q}")))
                }
                .ok_or_else(|| format!("function '{q}' not found"))?
            }
            None => resolve_func_by_addr(&proj, 0)
                .ok_or_else(|| "no functions found in binary".to_string())?,
        };

        let mut out = String::new();
        let _ = writeln!(
            out,
            "; function {} @ 0x{:x} ({} blocks, {} insns, {} bytes)",
            func.name,
            func.entry,
            func.blocks.len(),
            func.instruction_count(),
            func.size
        );
        if let Some(comment) = proj.comment_at(func.entry) {
            let _ = writeln!(out, "; {comment}");
        }
        for block in &func.blocks {
            let _ = writeln!(out, "\nloc_{:x}:", block.start);
            for insn in &block.instructions {
                let mut notes = Vec::new();
                if let Some(c) = proj.comment_at(insn.addr) {
                    if insn.addr != func.entry {
                        notes.push(c.to_string());
                    }
                }
                if let Some(xref_note) = analysis.xrefs_from(insn.addr).into_iter().find_map(|x| {
                    if let Some(s) = analysis.string_at(x.to_addr) {
                        Some(format!("\"{}\"", s.value.replace('\n', "\\n")))
                    } else {
                        proj.display_name(x.to_addr)
                    }
                }) {
                    notes.push(xref_note);
                }
                let _ = write!(
                    out,
                    "  0x{:016x}  {:<10} {}",
                    insn.addr, insn.mnemonic, insn.operands
                );
                if !notes.is_empty() {
                    let _ = write!(out, "  ; {}", notes.join(" | "));
                }
                out.push('\n');
            }
        }
        Ok(out)
    }

    pub fn export_cfg_dot(&self, addr: Addr) -> Result<Option<String>, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let func = resolve_func_by_addr(&proj, addr);
        Ok(func.map(export_function_dot))
    }

    /// Reads up to 4096 bytes at `va` and renders a canonical 16-byte-per-row hex + ASCII dump.
    pub fn format_memory_hexdump(&self, va: Addr, len: usize) -> Result<String, String> {
        let shared = self.get_project()?;
        let proj = shared
            .lock()
            .map_err(|_| "project lock poisoned".to_string())?;
        let clamped = len.clamp(1, 4096);
        let bytes = proj
            .image
            .address_space
            .read_bytes(va, clamped)
            .map_err(|e| e.to_string())?;

        let mut out = String::new();
        for (row_idx, chunk) in bytes.chunks(16).enumerate() {
            let row_va = va.saturating_add((row_idx * 16) as u64);
            let _ = write!(out, "0x{row_va:016x}  ");
            for i in 0..16 {
                if i == 8 {
                    out.push(' ');
                }
                if let Some(&b) = chunk.get(i) {
                    let _ = write!(out, "{b:02x} ");
                } else {
                    out.push_str("   ");
                }
            }
            out.push_str(" |");
            for &b in chunk {
                let ch = if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                };
                out.push(ch);
            }
            out.push_str("|\n");
        }
        Ok(out)
    }
}

pub fn parse_addr_str(s: &str) -> Option<Addr> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn resolve_func_by_addr<'a>(
    proj: &'a Project,
    addr: Addr,
) -> Option<&'a chimera_core::Function> {
    let analysis = proj.analysis.as_ref()?;
    analysis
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
        })
}
