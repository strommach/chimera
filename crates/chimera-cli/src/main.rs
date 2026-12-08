use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use chimera_core::{
    create_disassembler, export_analysis_json, export_function_dot, extract_strings, Addr,
    AnalysisOptions, Arch, LoadOptions, Project, StringOptions,
};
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
    /// Path to target binary (ELF, Mach-O, PE, or raw blob).
    binary: PathBuf,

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
        /// Write full JSON analysis report to file.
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

fn main() -> ExitCode {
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
            output,
            limit,
        } => cmd_analyze(target, min_str_len, output, limit),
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
    }
}

fn cmd_info(target: TargetArgs, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let project = Project::open(&target.binary, &target.load_options())?;
    let img = &project.image;

    if json {
        let value = serde_json::json!({
            "path": img.path(),
            "format": img.format,
            "arch": img.arch,
            "endianness": img.endianness,
            "image_base": img.image_base,
            "entry_point": img.entry_point,
            "segments": img.segments(),
            "sections": img.sections(),
            "symbol_count": img.symbols.len(),
            "function_start_count": img.function_starts.len(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    println!("Binary:          {}", target.binary.display());
    println!("Format:          {}", img.format);
    println!("Architecture:    {} ({}-endian)", img.arch, img.endianness);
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
    output: Option<PathBuf>,
    limit: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let mut project = Project::open(&target.binary, &target.load_options())?;
    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let opts = AnalysisOptions {
        strings: StringOptions {
            min_len: min_str_len,
            ..Default::default()
        },
        ..Default::default()
    };
    project.analyze(&opts)?;
    let analyze_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let analysis = project.analysis.as_ref().unwrap();
    let total_blocks: usize = analysis.functions.iter().map(|f| f.blocks.len()).sum();
    let total_insns: usize = analysis.functions.iter().map(|f| f.instruction_count()).sum();

    println!(
        "Analyzed {} ({} {}) in {:.2} ms (load {:.2} ms)",
        target.binary.display(),
        project.image.format,
        project.image.arch,
        analyze_ms,
        load_ms
    );
    println!(
        "  Functions:    {}\n  Basic Blocks: {}\n  Instructions: {}\n  Xrefs:        {}\n  Strings:      {}",
        analysis.functions.len(),
        total_blocks,
        total_insns,
        analysis.xrefs.len(),
        analysis.strings.len()
    );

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
        let json = export_analysis_json(&project.image, analysis)?;
        fs::write(&out_path, json)?;
        println!("\nWrote JSON analysis report to {}", out_path.display());
    }

    Ok(())
}

fn cmd_disasm(
    target: TargetArgs,
    function: Option<String>,
    addr: Option<Addr>,
    count: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut project = Project::open(&target.binary, &target.load_options())?;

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
            print_instruction(&insn, None);
        }
        return Ok(());
    }

    project.analyze(&AnalysisOptions::default())?;
    let analysis = project.analysis.as_ref().unwrap();
    let func = resolve_function(&project, function.as_deref())?;

    println!(
        "; function {} @ 0x{:x} ({} blocks, {} insns, {} bytes)",
        func.name,
        func.entry,
        func.blocks.len(),
        func.instruction_count(),
        func.size
    );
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
            let annotation = analysis
                .xrefs_from(insn.addr)
                .into_iter()
                .find_map(|x| {
                    if let Some(s) = analysis.string_at(x.to_addr) {
                        Some(format!("\"{}\"", escape_preview(&s.value)))
                    } else if let Some(sym) = project.image.symbol_at(x.to_addr) {
                        Some(sym.name.clone())
                    } else {
                        None
                    }
                });
            print_instruction(insn, annotation.as_deref());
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
    let project = Project::open(&target.binary, &target.load_options())?;
    let opts = StringOptions {
        min_len,
        ..Default::default()
    };
    let mut strings = extract_strings(&project.image, &opts);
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
    let mut project = Project::open(&target.binary, &target.load_options())?;
    project.analyze(&AnalysisOptions::default())?;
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
            .and_then(|f| analysis.function_at(f))
            .map(|f| f.name.as_str())
            .unwrap_or("<unknown>");
        println!("    <- 0x{:016x}  [{:?}]  in {}", x.from_addr, x.kind, caller);
    }
    println!("  Outgoing ({}):", from.len());
    for x in from {
        let target_label = analysis
            .string_at(x.to_addr)
            .map(|s| format!("\"{}\"", escape_preview(&s.value)))
            .or_else(|| {
                project
                    .image
                    .symbol_at(x.to_addr)
                    .map(|s| s.name.clone())
            })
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
    let mut project = Project::open(&target.binary, &target.load_options())?;
    project.analyze(&AnalysisOptions::default())?;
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
        // Fallback: allow omitting leading underscore on Mach-O symbol names (`main` -> `_main`).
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
