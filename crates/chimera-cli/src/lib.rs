use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chimera_core::{
    create_disassembler, export_analysis_json, export_function_dot, extract_strings,
    is_chimera_project_path, Addr, AnalysisOptions, Arch, LoadOptions, Project, StringOptions,
};
use chimera_ir::decompile_function;
use chimera_lua::{PluginHost, SandboxConfig};
use chimera_server::{run_mcp_stdio, serve_web_ui, ChimeraSession};
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "chimera-cli",
    version,
    about = "Chimera headless binary analysis and reverse engineering CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct TargetArgs {
    /// Path to target binary (ELF, Mach-O, PE, raw blob) or saved .chimera project database.
    target: PathBuf,

    /// Override backing binary path when opening a .chimera project whose binary moved.
    #[arg(long)]
    binary: Option<PathBuf>,

    /// Architecture hint (x86, x86_64, aarch64) — selects Fat Mach-O slice or raw arch.
    #[arg(long)]
    arch: Option<Arch>,

    /// Treat input as a flat raw binary blob.
    #[arg(long)]
    raw: bool,

    /// Base virtual address for raw binaries (hex, e.g. 0x1000).
    #[arg(long, default_value = "0x0", value_parser = parse_hex_addr)]
    base: Addr,
}

impl TargetArgs {
    fn load_options(&self) -> LoadOptions {
        LoadOptions {
            arch_hint: self.arch,
            base_addr: self.base,
            force_raw: self.raw,
        }
    }

    fn open_project(&self) -> chimera_core::Result<Project> {
        Project::open_auto(&self.target, &self.load_options(), self.binary.as_deref())
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Display container metadata, segments, sections, and symbol summary.
    Info {
        #[command(flatten)]
        target: TargetArgs,
        /// Emit metadata as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Run full parallel analysis (functions, CFGs, xrefs, strings).
    Analyze {
        #[command(flatten)]
        target: TargetArgs,
        /// Minimum string length to extract.
        #[arg(long, default_value_t = 4)]
        min_str_len: usize,
        /// Force re-analysis even when opening a cached .chimera project.
        #[arg(long)]
        force: bool,
        /// Run one or more sandboxed Luau plugin scripts after analysis completes.
        #[arg(long = "script")]
        scripts: Vec<PathBuf>,
        /// Auto-load plugins from ~/.config/chimera/plugins/.
        #[arg(long)]
        load_plugins: bool,
        /// Write output to a .chimera project database (if ending in .chimera) or JSON report.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Number of functions to display in summary table.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },

    /// Disassemble a function (by name/address) or a linear address range.
    Disasm {
        #[command(flatten)]
        target: TargetArgs,
        /// Function name or entry address (hex) to disassemble with CFG grouping.
        #[arg(short, long)]
        function: Option<String>,
        /// Linear disassembly start address (hex).
        #[arg(long, value_parser = parse_hex_addr)]
        addr: Option<Addr>,
        /// Maximum instructions for linear disassembly.
        #[arg(short = 'n', long, default_value_t = 32)]
        count: usize,
    },

    /// Extract printable ASCII and UTF-16LE strings.
    Strings {
        #[command(flatten)]
        target: TargetArgs,
        /// Minimum string length.
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        /// Only show strings containing this substring (case-insensitive).
        #[arg(long)]
        filter: Option<String>,
        /// Maximum strings to print.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Emit strings as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Inspect incoming and outgoing cross-references for an address or symbol.
    Xrefs {
        #[command(flatten)]
        target: TargetArgs,
        /// Target address (hex, e.g. 0x100003f40) or symbol/function name.
        query: String,
    },

    /// Export a function's Control Flow Graph in Graphviz DOT format.
    Cfg {
        #[command(flatten)]
        target: TargetArgs,
        /// Function name or entry address (defaults to entry point).
        #[arg(short, long)]
        function: Option<String>,
        /// Write DOT output to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Lift a function to P-Code IR and emit structured C-like pseudocode.
    Decompile {
        #[command(flatten)]
        target: TargetArgs,
        /// Function name or entry address (defaults to entry point).
        #[arg(short, long)]
        function: Option<String>,
        /// Print optimized P-Code IR instead of C pseudocode.
        #[arg(long)]
        pcode: bool,
    },

    /// Search readable segments for a masked hex byte pattern (e.g. "48 8b ?? 00").
    Search {
        #[command(flatten)]
        target: TargetArgs,
        /// Hex pattern with optional wildcards (`??`, `?`, `*`), e.g. "48 8b ?? 00".
        pattern: String,
        /// Maximum matches to return.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Emit matches as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Launch Chimera's embedded interactive Web UI over HTTP.
    Serve {
        /// Optional target binary or .chimera project to pre-open on startup.
        target: Option<PathBuf>,
        /// Architecture hint (x86, x86_64, aarch64) when pre-opening a target.
        #[arg(long)]
        arch: Option<Arch>,
        /// Treat pre-opened target as a raw flat binary blob.
        #[arg(long)]
        raw: bool,
        /// Base virtual address for pre-opened raw binary (hex, e.g. 0x1000).
        #[arg(long, default_value = "0x0", value_parser = parse_hex_addr)]
        base: Addr,
        /// Interface to bind (defaults to 127.0.0.1 for local-only access).
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port to listen on.
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        /// Automatically open the Web UI in your default browser.
        #[arg(long)]
        open: bool,
    },

    /// Start a native stdio Model Context Protocol (MCP) server for AI models.
    Mcp {
        /// Optional target binary or .chimera project to pre-open on startup.
        target: Option<PathBuf>,
        /// Architecture hint (x86, x86_64, aarch64) when pre-opening a target.
        #[arg(long)]
        arch: Option<Arch>,
        /// Treat pre-opened target as a raw flat binary blob.
        #[arg(long)]
        raw: bool,
        /// Base virtual address for pre-opened raw binary (hex, e.g. 0x1000).
        #[arg(long, default_value = "0x0", value_parser = parse_hex_addr)]
        base: Addr,
    },

    /// View or incrementally edit annotations in a saved .chimera project database.
    Annotate {
        /// Path to a saved .chimera project database.
        project: PathBuf,
        /// Override backing binary path if moved.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// List all saved annotations in the project.
        #[arg(long)]
        list: bool,
        /// Virtual address (hex) to annotate.
        #[arg(long, value_parser = parse_hex_addr)]
        addr: Option<Addr>,
        /// Set or update custom symbol/function name (pass "" to clear).
        #[arg(long)]
        rename: Option<String>,
        /// Set or update comment at address (pass "" to clear).
        #[arg(long)]
        comment: Option<String>,
        /// Set or update hex highlight color at address (pass "" to clear).
        #[arg(long)]
        color: Option<String>,
        /// Set or update bookmark label at address (pass "" to clear).
        #[arg(long)]
        bookmark: Option<String>,
    },
}

fn parse_hex_addr(s: &str) -> Result<Addr, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex address '{s}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid address '{s}': {e}"))
    }
}

pub fn run_cli() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Info { target, json } => cmd_info(target, json),
        Command::Analyze {
            target,
            min_str_len,
            force,
            scripts,
            load_plugins,
            output,
            limit,
        } => cmd_analyze(target, min_str_len, force, scripts, load_plugins, output, limit),
        Command::Disasm {
            target,
            function,
            addr,
            count,
        } => cmd_disasm(target, function, addr, count),
        Command::Strings {
            target,
            min_len,
            filter,
            limit,
            json,
        } => cmd_strings(target, min_len, filter, limit, json),
        Command::Xrefs { target, query } => cmd_xrefs(target, &query),
        Command::Cfg {
            target,
            function,
            output,
        } => cmd_cfg(target, function, output),
        Command::Decompile {
            target,
            function,
            pcode,
        } => cmd_decompile(target, function, pcode),
        Command::Search {
            target,
            pattern,
            limit,
            json,
        } => cmd_search(target, &pattern, limit, json),
        Command::Mcp {
            target,
            arch,
            raw,
            base,
        } => cmd_mcp(target, arch, raw, base),
        Command::Serve {
            target,
            arch,
            raw,
            base,
            host,
            port,
            open,
        } => cmd_serve(target, arch, raw, base, &host, port, open),
        Command::Annotate {
            project,
            binary,
            list,
            addr,
            rename,
            comment,
            color,
            bookmark,
        } => cmd_annotate(project, binary, list, addr, rename, comment, color, bookmark),
    }
}

fn ensure_analyzed(project: &mut Project, opts: &AnalysisOptions) -> chimera_core::Result<bool> {
    if project.analysis.is_some() {
        return Ok(false);
    }
    project.analyze(opts)?;
    Ok(true)
}

fn cmd_info(target: TargetArgs, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let project = target.open_project()?;
    let img = &project.image;

    if json {
        let value = serde_json::json!({
            "path": img.path(),
            "project_db": project.store_path(),
            "format": img.format,
            "arch": img.arch,
            "endianness": img.endianness,
            "image_base": img.image_base,
            "entry_point": img.entry_point,
            "sha256": project.meta.binary_sha256,
            "segments": img.segments(),
            "sections": img.sections(),
            "symbol_count": img.symbols.len(),
            "function_start_count": img.function_starts.len(),
            "cached_analysis": project.analysis.is_some(),
            "annotations": project.annotations,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    println!(
        "Binary:          {}",
        img.path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| target.target.display().to_string())
    );
    if let Some(db) = project.store_path() {
        println!("Project DB:      {}", db.display());
    }
    println!("Format:          {}", img.format);
    println!("Architecture:    {} ({}-endian)", img.arch, img.endianness);
    println!("SHA-256:         {}", project.meta.binary_sha256);
    println!("Image Base:      0x{:x}", img.image_base);
    println!(
        "Entry Point:     {}",
        img.entry_point
            .map(|e| format!("0x{e:x}"))
            .unwrap_or_else(|| "<none>".into())
    );
    println!("Symbols:         {}", img.symbols.len());
    println!("Function Starts: {}", img.function_starts.len());

    println!("\nSegments ({}):", img.segments().len());
    println!(
        "  {:<16} {:<18} {:<10} {:<10} {:<5}",
        "NAME", "VA_START", "VA_SIZE", "FILE_OFF", "PERM"
    );
    for seg in img.segments() {
        println!(
            "  {:<16} 0x{:016x} 0x{:08x} 0x{:08x} {}",
            seg.name, seg.va_start, seg.va_size, seg.file_offset, seg.permissions
        );
    }

    if !img.sections().is_empty() {
        println!("\nSections ({}):", img.sections().len());
        println!(
            "  {:<24} {:<18} {:<10} {:<5} {}",
            "NAME", "VA_START", "SIZE", "PERM", "CODE"
        );
        for sec in img.sections() {
            println!(
                "  {:<24} 0x{:016x} 0x{:08x} {:<5} {}",
                sec.name,
                sec.va_start,
                sec.size,
                sec.permissions,
                if sec.is_code { "yes" } else { "no" }
            );
        }
    }

    Ok(())
}

fn cmd_analyze(
    target: TargetArgs,
    min_str_len: usize,
    force: bool,
    scripts: Vec<PathBuf>,
    load_plugins: bool,
    output: Option<PathBuf>,
    limit: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let mut project = target.open_project()?;
    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let opts = AnalysisOptions {
        strings: StringOptions {
            min_len: min_str_len,
            ..Default::default()
        },
        ..Default::default()
    };
    let ran_fresh = if force || project.analysis.is_none() {
        project.analyze(&opts)?;
        true
    } else {
        false
    };
    let analyze_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let mut plugin_logs = Vec::new();
    let mut plugin_hooks = 0usize;
    if load_plugins || !scripts.is_empty() {
        let mut host = PluginHost::new(SandboxConfig::default())?;
        if load_plugins {
            if let Some(dir) = PluginHost::default_plugins_dir() {
                host.load_plugins_dir(dir)?;
            }
        }
        for script_path in &scripts {
            host.load_script_file(script_path)?;
        }
        let shared = Arc::new(Mutex::new(project));
        let load_report = host.run_on_binary_load(Arc::clone(&shared))?;
        let report = host.run_on_analysis_complete(Arc::clone(&shared))?;
        drop(host);
        plugin_hooks = load_report.hooks_executed + report.hooks_executed;
        plugin_logs.extend(load_report.logs);
        plugin_logs.extend(report.logs);
        project = Arc::try_unwrap(shared)
            .map_err(|_| "plugin retained unexpected project reference")?
            .into_inner()
            .map_err(|_| "project mutex poisoned")?;
    }

    let analysis = project.analysis.as_ref().unwrap();
    let total_blocks: usize = analysis.functions.iter().map(|f| f.blocks.len()).sum();
    let total_insns: usize = analysis.functions.iter().map(|f| f.instruction_count()).sum();

    if ran_fresh {
        println!(
            "Analyzed {} ({} {}) in {:.2} ms (load {:.2} ms)",
            target.target.display(),
            project.image.format,
            project.image.arch,
            analyze_ms,
            load_ms
        );
    } else {
        println!(
            "Loaded cached project {} ({} {}) in {:.2} ms",
            target.target.display(),
            project.image.format,
            project.image.arch,
            load_ms
        );
    }

    println!(
        "  Functions:    {}\n  Basic Blocks: {}\n  Instructions: {}\n  Xrefs:        {}\n  Strings:      {}",
        analysis.functions.len(),
        total_blocks,
        total_insns,
        analysis.xrefs.len(),
        analysis.strings.len()
    );

    if plugin_hooks > 0 || !plugin_logs.is_empty() {
        println!("\nPlugins ({plugin_hooks} hook(s) executed):");
        for line in &plugin_logs {
            println!("  {line}");
        }
    }

    if limit > 0 && !analysis.functions.is_empty() {
        println!("\nFunctions (showing up to {limit}):");
        println!(
            "  {:<18} {:<8} {:<8} {:<8} {}",
            "ENTRY", "SIZE", "BLOCKS", "CALLS", "NAME"
        );
        for func in analysis.functions.iter().take(limit) {
            println!(
                "  0x{:016x} {:<8} {:<8} {:<8} {}",
                func.entry,
                func.size,
                func.blocks.len(),
                func.call_count(),
                func.name
            );
        }
    }

    if let Some(out_path) = output {
        let t_save = Instant::now();
        if is_chimera_project_path(&out_path) {
            project.save_as(&out_path)?;
            println!(
                "\nSaved project database to {} in {:.2} ms",
                out_path.display(),
                t_save.elapsed().as_secs_f64() * 1000.0
            );
        } else {
            let analysis = project.analysis.as_ref().unwrap();
            let json = export_analysis_json(&project.image, analysis)?;
            fs::write(&out_path, json)?;
            println!("\nWrote JSON analysis report to {}", out_path.display());
        }
    }

    Ok(())
}

fn cmd_disasm(
    target: TargetArgs,
    function: Option<String>,
    addr: Option<Addr>,
    count: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = target.open_project()?;

    if let Some(start_addr) = addr {
        let dis = create_disassembler(project.image.arch)?;
        let max_bytes = count.saturating_mul(16);
        let slice = project
            .image
            .address_space
            .slice_at(start_addr, max_bytes)
            .ok_or_else(|| format!("address 0x{start_addr:x} is not mapped"))?;
        let insns = dis.decode_linear(slice, start_addr, count);
        for insn in insns {
            print_instruction(&insn, project.comment_at(insn.addr));
        }
        return Ok(());
    }

    ensure_analyzed(&mut project, &AnalysisOptions::default())?;
    let analysis = project.analysis.as_ref().unwrap();
    let func = resolve_function(&project, function.as_deref())?;

    print!(
        "; function {} @ 0x{:x} ({} blocks, {} insns, {} bytes)",
        func.name,
        func.entry,
        func.blocks.len(),
        func.instruction_count(),
        func.size
    );
    if let Some(color) = project.color_at(func.entry) {
        print!(" [color={color}]");
    }
    println!();

    if let Some(comment) = project.comment_at(func.entry) {
        println!("; {comment}");
    }
    let incoming = analysis.xrefs_to(func.entry);
    if !incoming.is_empty() {
        let callers: Vec<String> = incoming
            .iter()
            .take(6)
            .map(|x| format!("0x{:x}({:?})", x.from_addr, x.kind))
            .collect();
        println!("; xrefs to: {}", callers.join(", "));
    }

    for block in &func.blocks {
        println!("\nloc_{:x}:", block.start);
        for insn in &block.instructions {
            let mut notes = Vec::new();
            if let Some(user_comment) = project.comment_at(insn.addr) {
                if insn.addr != func.entry {
                    notes.push(user_comment.to_string());
                }
            }
            if let Some(xref_note) = analysis.xrefs_from(insn.addr).into_iter().find_map(|x| {
                if let Some(s) = analysis.string_at(x.to_addr) {
                    Some(format!("\"{}\"", escape_preview(&s.value)))
                } else {
                    project.display_name(x.to_addr)
                }
            }) {
                notes.push(xref_note);
            }
            let combined = (!notes.is_empty()).then(|| notes.join(" | "));
            print_instruction(insn, combined.as_deref());
        }
    }

    Ok(())
}

fn cmd_strings(
    target: TargetArgs,
    min_len: usize,
    filter: Option<String>,
    limit: usize,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let project = target.open_project()?;
    let mut strings = if let Some(ref analysis) = project.analysis {
        analysis
            .strings
            .iter()
            .filter(|s| s.value.len() >= min_len)
            .cloned()
            .collect()
    } else {
        let opts = StringOptions {
            min_len,
            ..Default::default()
        };
        extract_strings(&project.image, &opts)
    };

    if let Some(ref f) = filter {
        let needle = f.to_ascii_lowercase();
        strings.retain(|s| s.value.to_ascii_lowercase().contains(&needle));
    }
    strings.truncate(limit);

    if json {
        println!("{}", serde_json::to_string_pretty(&strings)?);
        return Ok(());
    }

    for s in strings {
        println!(
            "0x{:016x}  {:<7}  {:<12}  \"{}\"",
            s.addr,
            format!("{:?}", s.encoding).to_ascii_lowercase(),
            s.section.as_deref().unwrap_or("-"),
            escape_preview(&s.value)
        );
    }

    Ok(())
}

fn cmd_xrefs(target: TargetArgs, query: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = target.open_project()?;
    ensure_analyzed(&mut project, &AnalysisOptions::default())?;
    let analysis = project.analysis.as_ref().unwrap();

    let addr = if let Ok(a) = parse_hex_addr(query) {
        a
    } else if let Some(f) = analysis.function_by_name(query) {
        f.entry
    } else if let Some(s) = project.image.symbol_by_name(query) {
        s.addr
    } else {
        return Err(format!("could not resolve '{query}' to an address or symbol").into());
    };

    let to = analysis.xrefs_to(addr);
    let from = analysis.xrefs_from(addr);

    println!("Xrefs for 0x{addr:x}:");
    println!("  Incoming ({}):", to.len());
    for x in to {
        let caller = x
            .from_func
            .and_then(|f| project.display_name(f))
            .unwrap_or_else(|| "<unknown>".into());
        println!("    <- 0x{:016x}  [{:?}]  in {}", x.from_addr, x.kind, caller);
    }
    println!("  Outgoing ({}):", from.len());
    for x in from {
        let target_label = analysis
            .string_at(x.to_addr)
            .map(|s| format!("\"{}\"", escape_preview(&s.value)))
            .or_else(|| project.display_name(x.to_addr))
            .unwrap_or_default();
        println!(
            "    -> 0x{:016x}  [{:?}]  {}",
            x.to_addr, x.kind, target_label
        );
    }

    Ok(())
}

fn cmd_cfg(
    target: TargetArgs,
    function: Option<String>,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = target.open_project()?;
    ensure_analyzed(&mut project, &AnalysisOptions::default())?;
    let func = resolve_function(&project, function.as_deref())?;
    let dot = export_function_dot(func);

    if let Some(out_path) = output {
        fs::write(&out_path, dot)?;
        println!(
            "Wrote CFG DOT for {} ({} blocks, {} edges) to {}",
            func.name,
            func.blocks.len(),
            func.edges.len(),
            out_path.display()
        );
    } else {
        print!("{dot}");
    }

    Ok(())
}

fn cmd_decompile(
    target: TargetArgs,
    function: Option<String>,
    pcode: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = target.open_project()?;
    ensure_analyzed(&mut project, &AnalysisOptions::default())?;
    let func = resolve_function(&project, function.as_deref())?;
    let dec = decompile_function(&project, func);

    if pcode {
        print!("{}", dec.pcode);
    } else {
        println!("{}", dec.code);
    }

    Ok(())
}

fn cmd_search(
    target: TargetArgs,
    pattern: &str,
    limit: usize,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let project = target.open_project()?;
    let matches = project.search_pattern(pattern, limit)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&matches)?);
        return Ok(());
    }

    if matches.is_empty() {
        println!("No matches found for pattern \"{pattern}\".");
        return Ok(());
    }

    println!("Found {} match(es) for \"{pattern}\":", matches.len());
    for m in matches {
        let hex: Vec<String> = m.matched_bytes.iter().map(|b| format!("{b:02x}")).collect();
        println!("  0x{:016x}  {:<12}  {}", m.addr, m.segment, hex.join(" "));
    }
    Ok(())
}

fn cmd_mcp(
    target: Option<PathBuf>,
    arch: Option<Arch>,
    raw: bool,
    base: Addr,
) -> Result<(), Box<dyn std::error::Error>> {
    let session = Arc::new(ChimeraSession::new());
    if let Some(path) = target {
        let arch_str = arch.map(|a| a.to_string());
        session
            .open_target(path.display().to_string(), arch_str, Some(raw), Some(base))
            .map_err(io_err)?;
    }
    run_mcp_stdio(session)?;
    Ok(())
}

fn cmd_serve(
    target: Option<PathBuf>,
    arch: Option<Arch>,
    raw: bool,
    base: Addr,
    host: &str,
    port: u16,
    open_browser: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let session = Arc::new(ChimeraSession::new());
    if let Some(path) = target {
        let arch_str = arch.map(|a| a.to_string());
        let summary = session
            .open_target(path.display().to_string(), arch_str, Some(raw), Some(base))
            .map_err(io_err)?;
        println!(
            "Pre-loaded {} ({} {}, {} functions, {} xrefs, {} strings)",
            summary.path,
            summary.format,
            summary.arch,
            summary.function_count,
            summary.xref_count,
            summary.string_count
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(serve_web_ui(session, host, port, open_browser))?;
    Ok(())
}

fn io_err(msg: String) -> std::io::Error {
    std::io::Error::other(msg)
}

#[allow(clippy::too_many_arguments)]
fn cmd_annotate(
    project_path: PathBuf,
    binary: Option<PathBuf>,
    list: bool,
    addr: Option<Addr>,
    rename: Option<String>,
    comment: Option<String>,
    color: Option<String>,
    bookmark: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = Project::open_saved(&project_path, binary.as_deref())?;

    let has_edit = rename.is_some() || comment.is_some() || color.is_some() || bookmark.is_some();
    if has_edit {
        let target_addr =
            addr.ok_or("--addr <HEX> is required when modifying annotations")?;
        if let Some(name) = rename {
            if name.is_empty() {
                project.clear_rename(target_addr)?;
                println!("Cleared rename at 0x{target_addr:x}");
            } else {
                project.rename(target_addr, &name)?;
                println!("Renamed 0x{target_addr:x} -> {name}");
            }
        }
        if let Some(text) = comment {
            if text.is_empty() {
                project.clear_comment(target_addr)?;
                println!("Cleared comment at 0x{target_addr:x}");
            } else {
                project.set_comment(target_addr, &text)?;
                println!("Set comment at 0x{target_addr:x}");
            }
        }
        if let Some(hex) = color {
            if hex.is_empty() {
                project.clear_color(target_addr)?;
                println!("Cleared color at 0x{target_addr:x}");
            } else {
                project.set_color(target_addr, &hex)?;
                println!("Set color at 0x{target_addr:x} -> {hex}");
            }
        }
        if let Some(label) = bookmark {
            if label.is_empty() {
                project.clear_bookmark(target_addr)?;
                println!("Cleared bookmark at 0x{target_addr:x}");
            } else {
                project.set_bookmark(target_addr, &label)?;
                println!("Set bookmark at 0x{target_addr:x} -> {label}");
            }
        }
    }

    if list || !has_edit {
        let ann = &project.annotations;
        println!("Annotations in {}:", project_path.display());
        println!("  Renames ({}):", ann.renames.len());
        for (a, n) in &ann.renames {
            println!("    0x{a:016x}  {n}");
        }
        println!("  Comments ({}):", ann.comments.len());
        for (a, c) in &ann.comments {
            println!("    0x{a:016x}  {c}");
        }
        println!("  Colors ({}):", ann.colors.len());
        for (a, c) in &ann.colors {
            println!("    0x{a:016x}  {c}");
        }
        println!("  Bookmarks ({}):", ann.bookmarks.len());
        for (a, b) in &ann.bookmarks {
            println!("    0x{a:016x}  {b}");
        }
    }

    Ok(())
}

fn resolve_function<'a>(
    project: &'a Project,
    query: Option<&str>,
) -> Result<&'a chimera_core::Function, Box<dyn std::error::Error>> {
    let analysis = project
        .analysis
        .as_ref()
        .ok_or("analysis has not been run")?;

    if let Some(q) = query {
        if let Ok(addr) = parse_hex_addr(q) {
            if let Some(f) = analysis.function_at(addr) {
                return Ok(f);
            }
        }
        if let Some(f) = analysis.function_by_name(q) {
            return Ok(f);
        }
        let underscored = format!("_{q}");
        if let Some(f) = analysis.function_by_name(&underscored) {
            return Ok(f);
        }
        return Err(format!("function '{q}' not found").into());
    }

    if let Some(ep) = project.image.entry_point {
        if let Some(f) = analysis.function_at(ep) {
            return Ok(f);
        }
    }

    analysis
        .functions
        .first()
        .ok_or_else(|| "no functions discovered in binary".into())
}

fn print_instruction(insn: &chimera_core::Instruction, comment: Option<&str>) {
    let hex_bytes: String = insn
        .bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    match comment {
        Some(c) => println!(
            "  0x{:016x}  {:<24} {:<10} {:<28} ; {}",
            insn.addr, hex_bytes, insn.mnemonic, insn.operands, c
        ),
        None => println!(
            "  0x{:016x}  {:<24} {:<10} {}",
            insn.addr, hex_bytes, insn.mnemonic, insn.operands
        ),
    }
}

fn escape_preview(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    if escaped.len() > 72 {
        format!("{}...", &escaped[..72])
    } else {
        escaped
    }
}
