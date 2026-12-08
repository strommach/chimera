use chimera_core::{Addr, FlowKind, Project};

/// Row discriminant inside a binary-encoded disassembly viewport frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    Blank = 0,
    FuncHeader = 1,
    BlockLabel = 2,
    Instruction = 3,
}

/// Compact flow classification byte for syntax highlighting & navigation in the UI.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowTag {
    Next = 0,
    UnconditionalBranch = 1,
    ConditionalBranch = 2,
    Call = 3,
    IndirectBranch = 4,
    IndirectCall = 5,
    Return = 6,
    Trap = 7,
}

impl From<FlowKind> for FlowTag {
    fn from(flow: FlowKind) -> Self {
        match flow {
            FlowKind::Next => FlowTag::Next,
            FlowKind::UnconditionalBranch(_) => FlowTag::UnconditionalBranch,
            FlowKind::ConditionalBranch(_) => FlowTag::ConditionalBranch,
            FlowKind::Call(_) => FlowTag::Call,
            FlowKind::IndirectBranch => FlowTag::IndirectBranch,
            FlowKind::IndirectCall => FlowTag::IndirectCall,
            FlowKind::Return => FlowTag::Return,
            FlowKind::Trap => FlowTag::Trap,
        }
    }
}

/// Prefix-sum range entry mapping one recovered function to its virtual line range.
#[derive(Debug, Clone, Copy)]
struct FuncLineRange {
    func_idx: usize,
    func_entry: Addr,
    start_line: usize,
    line_count: usize,
}

/// O(log F) virtualized disassembly line index.
#[derive(Debug, Default, Clone)]
pub struct DisasmListingIndex {
    ranges: Vec<FuncLineRange>,
    total_lines: usize,
}

impl DisasmListingIndex {
    pub fn build(project: &Project) -> Self {
        let Some(ref analysis) = project.analysis else {
            return Self::default();
        };

        let mut ranges = Vec::with_capacity(analysis.functions.len());
        let mut cursor = 0usize;

        for (func_idx, func) in analysis.functions.iter().enumerate() {
            // 1 header + per-block (1 label + N insns) + 1 trailing blank spacer.
            let body_lines: usize = func
                .blocks
                .iter()
                .map(|b| 1 + b.instructions.len())
                .sum();
            let line_count = 1 + body_lines + 1;
            ranges.push(FuncLineRange {
                func_idx,
                func_entry: func.entry,
                start_line: cursor,
                line_count,
            });
            cursor += line_count;
        }

        Self {
            ranges,
            total_lines: cursor,
        }
    }

    pub fn total_lines(&self) -> usize {
        self.total_lines
    }

    /// Finds the exact virtual line index for a function entry or instruction address.
    pub fn line_for_address(&self, project: &Project, target: Addr) -> Option<usize> {
        let analysis = project.analysis.as_ref()?;
        if self.ranges.is_empty() {
            return None;
        }

        // Fast path: exact function entry match via binary search.
        if let Ok(pos) = self.ranges.binary_search_by_key(&target, |r| r.func_entry) {
            return Some(self.ranges[pos].start_line);
        }

        // Fallback: check the function whose entry is <= target, plus scan if blocks are discontiguous.
        let approx = self.ranges.partition_point(|r| r.func_entry <= target);
        if approx > 0 {
            if let Some(line) = self.find_addr_in_range(analysis, self.ranges[approx - 1], target) {
                return Some(line);
            }
        }
        for &range in &self.ranges {
            if let Some(line) = self.find_addr_in_range(analysis, range, target) {
                return Some(line);
            }
        }
        None
    }

    fn find_addr_in_range(
        &self,
        analysis: &chimera_core::AnalysisResult,
        range: FuncLineRange,
        target: Addr,
    ) -> Option<usize> {
        let func = analysis.functions.get(range.func_idx)?;
        if func.entry == target {
            return Some(range.start_line);
        }
        let mut line = range.start_line + 1;
        for block in &func.blocks {
            if block.start == target {
                return Some(line);
            }
            line += 1; // label line
            if target >= block.start && target < block.end {
                for insn in &block.instructions {
                    if insn.addr == target {
                        return Some(line);
                    }
                    line += 1;
                }
                return Some(line.saturating_sub(1));
            }
            line += block.instructions.len();
        }
        None
    }

    /// Encodes `[start_line .. start_line + count)` into a compact little-endian binary frame
    /// for Tauri raw binary IPC (`Vec<u8>`).
    pub fn encode_slice(&self, project: &Project, start_line: usize, count: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(12 + count * 64);
        // Reserve header: total_lines (u32), start_line (u32), row_count (u32).
        buf.extend_from_slice(&(self.total_lines as u32).to_le_bytes());
        buf.extend_from_slice(&(start_line as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // patched at end

        let Some(ref analysis) = project.analysis else {
            return buf;
        };
        if count == 0 || start_line >= self.total_lines || self.ranges.is_empty() {
            return buf;
        }

        let end_line = (start_line + count).min(self.total_lines);
        let mut range_idx = self
            .ranges
            .partition_point(|r| r.start_line + r.line_count <= start_line);
        let mut emitted = 0u32;

        while range_idx < self.ranges.len() {
            let range = self.ranges[range_idx];
            if range.start_line >= end_line {
                break;
            }
            let func = &analysis.functions[range.func_idx];
            let mut cur_line = range.start_line;

            // Line 0: Function header.
            if cur_line >= start_line && cur_line < end_line {
                let meta = format!(
                    "{} blocks · {} insns · {} calls · {} B",
                    func.blocks.len(),
                    func.instruction_count(),
                    func.call_count(),
                    func.size
                );
                let comment = project.comment_at(func.entry).unwrap_or("");
                let color = project.color_at(func.entry).unwrap_or("");
                write_row(
                    &mut buf,
                    RowKind::FuncHeader,
                    FlowTag::Next,
                    func.entry,
                    0,
                    &[],
                    &func.name,
                    &meta,
                    comment,
                    color,
                );
                emitted += 1;
            }
            cur_line += 1;

            // Basic blocks.
            for block in &func.blocks {
                let blk_total = 1 + block.instructions.len();
                if cur_line + blk_total <= start_line {
                    cur_line += blk_total;
                    continue;
                }
                if cur_line >= end_line {
                    break;
                }

                // Block label line.
                if cur_line >= start_line && cur_line < end_line {
                    let label = format!("loc_{:x}:", block.start);
                    let preds = if block.predecessors.is_empty() {
                        String::new()
                    } else {
                        let list: Vec<String> = block
                            .predecessors
                            .iter()
                            .take(4)
                            .map(|p| format!("0x{p:x}"))
                            .collect();
                        format!("from {}", list.join(", "))
                    };
                    write_row(
                        &mut buf,
                        RowKind::BlockLabel,
                        FlowTag::Next,
                        block.start,
                        0,
                        &[],
                        &label,
                        &preds,
                        "",
                        "",
                    );
                    emitted += 1;
                }
                cur_line += 1;

                // Instruction lines.
                for insn in &block.instructions {
                    if cur_line >= end_line {
                        break;
                    }
                    if cur_line >= start_line {
                        let direct_target = match insn.flow {
                            FlowKind::Call(t)
                            | FlowKind::UnconditionalBranch(t)
                            | FlowKind::ConditionalBranch(t) => t,
                            _ => analysis
                                .xrefs_from(insn.addr)
                                .first()
                                .map(|x| x.to_addr)
                                .unwrap_or(0),
                        };

                        let mut notes = Vec::new();
                        if let Some(c) = project.comment_at(insn.addr) {
                            if insn.addr != func.entry {
                                notes.push(c.to_string());
                            }
                        }
                        if let Some(xref_note) =
                            analysis.xrefs_from(insn.addr).into_iter().find_map(|x| {
                                if let Some(s) = analysis.string_at(x.to_addr) {
                                    Some(format!("\"{}\"", truncate_preview(&s.value, 64)))
                                } else {
                                    project.display_name(x.to_addr)
                                }
                            })
                        {
                            notes.push(xref_note);
                        }
                        let comment = notes.join(" | ");
                        let color = project.color_at(insn.addr).unwrap_or("");

                        write_row(
                            &mut buf,
                            RowKind::Instruction,
                            FlowTag::from(insn.flow),
                            insn.addr,
                            direct_target,
                            &insn.bytes,
                            &insn.mnemonic,
                            &insn.operands,
                            &comment,
                            color,
                        );
                        emitted += 1;
                    }
                    cur_line += 1;
                }
            }

            // Trailing blank spacer line.
            if cur_line >= start_line && cur_line < end_line {
                write_row(
                    &mut buf,
                    RowKind::Blank,
                    FlowTag::Next,
                    0,
                    0,
                    &[],
                    "",
                    "",
                    "",
                    "",
                );
                emitted += 1;
            }

            range_idx += 1;
        }

        buf[8..12].copy_from_slice(&emitted.to_le_bytes());
        buf
    }
}

#[allow(clippy::too_many_arguments)]
fn write_row(
    buf: &mut Vec<u8>,
    kind: RowKind,
    flow: FlowTag,
    addr: Addr,
    target_addr: Addr,
    raw_bytes: &[u8],
    primary: &str,
    secondary: &str,
    comment: &str,
    color: &str,
) {
    let raw_slice = &raw_bytes[..raw_bytes.len().min(16)];
    buf.push(kind as u8);
    buf.push(flow as u8);
    buf.push(raw_slice.len() as u8);
    buf.push(0); // reserved
    buf.extend_from_slice(&addr.to_le_bytes());
    buf.extend_from_slice(&target_addr.to_le_bytes());
    buf.extend_from_slice(raw_slice);

    write_str_u16(buf, primary);
    write_str_u16(buf, secondary);
    write_str_u16(buf, comment);
    let color_bytes = color.as_bytes();
    let clen = color_bytes.len().min(u8::MAX as usize);
    buf.push(clen as u8);
    buf.extend_from_slice(&color_bytes[..clen]);
}

fn write_str_u16(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&bytes[..len]);
}

/// Encodes a raw memory viewport slice `[va .. va + actual_len)` into a compact binary frame:
/// `[va: u64][len: u32][flags: u32][bytes...]`.
pub fn encode_hex_frame(project: &Project, va: Addr, requested_len: usize) -> Vec<u8> {
    let max_len = requested_len.min(256 * 1024); // Cap single viewport fetch at 256 KiB.
    let space = &project.image.address_space;

    let data = if let Some(seg) = space.segment_at(va) {
        let avail = (seg.va_end().saturating_sub(va) as usize).min(max_len);
        space.read_bytes(va, avail).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut frame = Vec::with_capacity(16 + data.len());
    frame.extend_from_slice(&va.to_le_bytes());
    frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&data);
    frame
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let clean = s
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    if clean.chars().count() > max_chars {
        let prefix: String = clean.chars().take(max_chars).collect();
        format!("{prefix}...")
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_core::{AnalysisOptions, Arch, LoadOptions};

    #[test]
    fn disasm_index_encodes_slice_and_finds_addresses() {
        let mut proj = Project::from_bytes(
            vec![0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3],
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();

        let idx = DisasmListingIndex::build(&proj);
        // 1 header + 1 block label + 5 instructions + 1 blank spacer = 8 lines.
        assert_eq!(idx.total_lines(), 8);
        assert_eq!(idx.line_for_address(&proj, 0x1000), Some(0));
        assert_eq!(idx.line_for_address(&proj, 0x1004), Some(4));

        let frame = idx.encode_slice(&proj, 0, 8);
        let total = u32::from_le_bytes(frame[0..4].try_into().unwrap());
        let start = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        let rows = u32::from_le_bytes(frame[8..12].try_into().unwrap());
        assert_eq!((total, start, rows), (8, 0, 8));

        let hex = encode_hex_frame(&proj, 0x1000, 8);
        assert_eq!(hex.len(), 16 + 8);
        assert_eq!(&hex[16..], &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
    }
}
