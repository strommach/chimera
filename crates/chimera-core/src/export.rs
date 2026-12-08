use std::fmt::Write;

use serde::Serialize;

use crate::analysis::{AnalysisResult, EdgeKind, Function};
use crate::error::Result;
use crate::memory::BinaryImage;
use crate::types::{Addr, Arch, BinaryFormat, Endianness};

/// Compact JSON summary report combining binary metadata and analysis artifacts.
#[derive(Debug, Serialize)]
pub struct AnalysisReport<'a> {
    pub format: BinaryFormat,
    pub arch: Arch,
    pub endianness: Endianness,
    pub image_base: Addr,
    pub entry_point: Option<Addr>,
    pub segment_count: usize,
    pub section_count: usize,
    pub symbol_count: usize,
    pub function_count: usize,
    pub xref_count: usize,
    pub string_count: usize,
    pub analysis: &'a AnalysisResult,
}

/// Serializes an [`AnalysisResult`] and binary metadata to pretty-printed JSON.
pub fn export_analysis_json(image: &BinaryImage, analysis: &AnalysisResult) -> Result<String> {
    let report = AnalysisReport {
        format: image.format,
        arch: image.arch,
        endianness: image.endianness,
        image_base: image.image_base,
        entry_point: image.entry_point,
        segment_count: image.segments().len(),
        section_count: image.sections().len(),
        symbol_count: image.symbols.len(),
        function_count: analysis.functions.len(),
        xref_count: analysis.xrefs.len(),
        string_count: analysis.strings.len(),
        analysis,
    };
    serde_json::to_string_pretty(&report)
        .map_err(|e| crate::error::ChimeraError::Parse(e.to_string()))
}

/// Exports a single function's Control Flow Graph (CFG) in Graphviz DOT format.
pub fn export_function_dot(func: &Function) -> String {
    let mut dot = String::new();
    let _ = writeln!(dot, "digraph \"{}\" {{", escape_dot(&func.name));
    let _ = writeln!(dot, "  rankdir=TB;");
    let _ = writeln!(
        dot,
        "  node [shape=box, fontname=\"monospace\", fontsize=10, style=filled, fillcolor=\"#1e222a\", fontcolor=\"#abb2bf\", color=\"#3e4451\"];"
    );

    for block in &func.blocks {
        let mut label = format!("0x{:x}:\\l", block.start);
        for insn in &block.instructions {
            let text = if insn.operands.is_empty() {
                format!("  0x{:x}  {}", insn.addr, insn.mnemonic)
            } else {
                format!("  0x{:x}  {} {}", insn.addr, insn.mnemonic, insn.operands)
            };
            let _ = write!(label, "{}\\l", escape_dot(&text));
        }
        let _ = writeln!(dot, "  \"bb_{:x}\" [label=\"{label}\"];", block.start);
    }

    for edge in &func.edges {
        let (color, style) = match edge.kind {
            EdgeKind::ConditionalTrue => ("#98c379", "solid"),
            EdgeKind::ConditionalFalse => ("#e06c75", "solid"),
            EdgeKind::Unconditional => ("#61afef", "solid"),
            EdgeKind::Fallthrough => ("#abb2bf", "dashed"),
            EdgeKind::Switch => ("#c678dd", "solid"),
        };
        let _ = writeln!(
            dot,
            "  \"bb_{:x}\" -> \"bb_{:x}\" [color=\"{color}\", style=\"{style}\"];",
            edge.from, edge.to
        );
    }

    dot.push_str("}\n");
    dot
}

fn escape_dot(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
