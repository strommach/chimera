use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::disasm::{create_disassembler, Disassembler, FlowKind, Instruction, PcRelHint};
use crate::error::Result;
use crate::memory::BinaryImage;
use crate::strings::{extract_strings, ExtractedString, StringOptions};
use crate::types::{Addr, SymbolKind};

/// Control-flow edge classification between basic blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Fallthrough,
    ConditionalTrue,
    ConditionalFalse,
    Unconditional,
    Switch,
}

/// Recovered indirect jump table backing a multi-way switch branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    /// Address of the terminating indirect branch instruction (`jmp reg`, `br reg`, etc.).
    pub branch_addr: Addr,
    /// Virtual address of the jump table data in memory.
    pub table_addr: Addr,
    /// Ordered case target addresses (index = case value 0, 1, 2, ...).
    pub targets: Vec<Addr>,
}

/// Directed control-flow edge between two basic block start addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from: Addr,
    pub to: Addr,
    pub kind: EdgeKind,
}

/// A straight-line sequence of instructions with a single entry and exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: Addr,
    pub end: Addr,
    pub instructions: Vec<Instruction>,
    pub successors: Vec<(Addr, EdgeKind)>,
    pub predecessors: Vec<Addr>,
}

impl BasicBlock {
    pub fn byte_size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn last_instruction(&self) -> Option<&Instruction> {
        self.instructions.last()
    }
}

/// A recovered function with its intra-procedural Control Flow Graph (CFG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub entry: Addr,
    pub name: String,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
    pub callees: Vec<Addr>,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_tables: Vec<JumpTable>,
}

impl Function {
    pub fn instruction_count(&self) -> usize {
        self.blocks.iter().map(|b| b.instructions.len()).sum()
    }

    pub fn call_count(&self) -> usize {
        self.callees.len()
    }

    pub fn block_at(&self, addr: Addr) -> Option<&BasicBlock> {
        let idx = self.blocks.partition_point(|b| b.start <= addr);
        if idx == 0 {
            return None;
        }
        let blk = &self.blocks[idx - 1];
        (addr >= blk.start && addr < blk.end).then_some(blk)
    }
}

/// Kind of cross-reference between two virtual addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
    String,
}

/// A directed cross-reference from an instruction address to a target address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Xref {
    pub from_addr: Addr,
    pub to_addr: Addr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_func: Option<Addr>,
    pub kind: XrefKind,
}

/// Tuning parameters for static binary analysis.
#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    /// Maximum basic blocks decoded per function before truncating.
    pub max_blocks_per_function: usize,
    /// Maximum instructions decoded linearly in a single sweep.
    pub max_insns_per_block: usize,
    /// Maximum iterative call-target discovery rounds beyond initial seeds.
    pub max_discovery_rounds: usize,
    /// String extraction parameters.
    pub strings: StringOptions,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            max_blocks_per_function: 4096,
            max_insns_per_block: 2048,
            max_discovery_rounds: 4,
            strings: StringOptions::default(),
        }
    }
}

/// Complete output of a static analysis pass over a [`BinaryImage`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub functions: Vec<Function>,
    pub xrefs: Vec<Xref>,
    pub strings: Vec<ExtractedString>,
    #[serde(skip)]
    func_index: FxHashMap<Addr, usize>,
    #[serde(skip)]
    xrefs_to_index: FxHashMap<Addr, Vec<usize>>,
    #[serde(skip)]
    xrefs_from_index: FxHashMap<Addr, Vec<usize>>,
    #[serde(skip)]
    string_index: FxHashMap<Addr, usize>,
}

impl AnalysisResult {
    pub(crate) fn from_parts(
        mut functions: Vec<Function>,
        mut xrefs: Vec<Xref>,
        strings: Vec<ExtractedString>,
    ) -> Self {
        functions.sort_by_key(|f| f.entry);
        functions.dedup_by_key(|f| f.entry);

        xrefs.sort_by_key(|x| (x.to_addr, x.from_addr, x.kind as u8));
        xrefs.dedup();

        let mut res = Self {
            functions,
            xrefs,
            strings,
            func_index: FxHashMap::default(),
            xrefs_to_index: FxHashMap::default(),
            xrefs_from_index: FxHashMap::default(),
            string_index: FxHashMap::default(),
        };
        res.rebuild_indices();
        res
    }

    pub fn rebuild_indices(&mut self) {
        self.func_index.clear();
        for (i, f) in self.functions.iter().enumerate() {
            self.func_index.insert(f.entry, i);
        }

        self.xrefs_to_index.clear();
        self.xrefs_from_index.clear();
        for (i, x) in self.xrefs.iter().enumerate() {
            self.xrefs_to_index.entry(x.to_addr).or_default().push(i);
            self.xrefs_from_index.entry(x.from_addr).or_default().push(i);
        }

        self.string_index.clear();
        for (i, s) in self.strings.iter().enumerate() {
            self.string_index.insert(s.addr, i);
        }
    }

    pub fn function_at(&self, entry: Addr) -> Option<&Function> {
        self.func_index
            .get(&entry)
            .and_then(|&i| self.functions.get(i))
    }

    pub fn function_at_mut(&mut self, entry: Addr) -> Option<&mut Function> {
        self.func_index
            .get(&entry)
            .copied()
            .and_then(|i| self.functions.get_mut(i))
    }

    pub fn function_by_name(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn xrefs_to(&self, target: Addr) -> Vec<&Xref> {
        self.xrefs_to_index
            .get(&target)
            .map(|idxs| idxs.iter().map(|&i| &self.xrefs[i]).collect())
            .unwrap_or_default()
    }

    pub fn xrefs_from(&self, source: Addr) -> Vec<&Xref> {
        self.xrefs_from_index
            .get(&source)
            .map(|idxs| idxs.iter().map(|&i| &self.xrefs[i]).collect())
            .unwrap_or_default()
    }

    pub fn string_at(&self, addr: Addr) -> Option<&ExtractedString> {
        self.string_index
            .get(&addr)
            .and_then(|&i| self.strings.get(i))
    }
}

/// Runs parallel recursive-descent disassembly, CFG construction, xref resolution, and string extraction.
pub fn analyze_image(image: &BinaryImage, opts: &AnalysisOptions) -> Result<AnalysisResult> {
    // Validate that a disassembler can be constructed for this architecture before fanning out.
    let _ = create_disassembler(image.arch)?;

    let strings = extract_strings(image, &opts.strings);
    let string_addrs: FxHashSet<Addr> = strings.iter().map(|s| s.addr).collect();

    let mut known_funcs: FxHashSet<Addr> = collect_seed_functions(image);
    let mut analyzed: FxHashSet<Addr> = FxHashSet::default();
    let mut pending: Vec<Addr> = known_funcs.iter().copied().collect();
    pending.sort_unstable();

    let mut all_functions = Vec::new();
    let mut all_xrefs = Vec::new();
    let align = image.arch.min_instruction_align();

    for round in 0..=opts.max_discovery_rounds {
        if pending.is_empty() {
            break;
        }
        for &addr in &pending {
            analyzed.insert(addr);
        }

        let arch = image.arch;
        let round_outputs: Vec<FunctionOutput> = pending
            .par_iter()
            .map_init(
                || create_disassembler(arch).expect("validated disassembler"),
                |dis, &entry| {
                    analyze_single_function(
                        image,
                        dis.as_ref(),
                        entry,
                        &known_funcs,
                        &string_addrs,
                        opts,
                    )
                },
            )
            .flatten()
            .collect();

        let mut next_pending = Vec::new();
        for out in round_outputs {
            if round < opts.max_discovery_rounds {
                for &callee in &out.function.callees {
                    if callee % align == 0
                        && image.address_space.is_executable(callee)
                        && !analyzed.contains(&callee)
                        && known_funcs.insert(callee)
                    {
                        next_pending.push(callee);
                    }
                }
            }
            all_functions.push(out.function);
            all_xrefs.extend(out.xrefs);
        }

        next_pending.sort_unstable();
        next_pending.dedup();
        pending = next_pending;
    }

    Ok(AnalysisResult::from_parts(
        all_functions,
        all_xrefs,
        strings,
    ))
}

fn collect_seed_functions(image: &BinaryImage) -> FxHashSet<Addr> {
    let mut seeds = FxHashSet::default();
    let align = image.arch.min_instruction_align();

    let mut add_if_valid = |addr: Addr| {
        if addr != 0 && addr % align == 0 && image.address_space.is_executable(addr) {
            seeds.insert(addr);
        }
    };

    if let Some(ep) = image.entry_point {
        add_if_valid(ep);
    }
    for &addr in &image.function_starts {
        add_if_valid(addr);
    }
    for sym in &image.symbols {
        if !sym.is_external && matches!(sym.kind, SymbolKind::Function | SymbolKind::Entry) {
            add_if_valid(sym.addr);
        }
    }

    seeds
}

struct FunctionOutput {
    function: Function,
    xrefs: Vec<Xref>,
}

fn analyze_single_function(
    image: &BinaryImage,
    dis: &dyn Disassembler,
    entry: Addr,
    known_funcs: &FxHashSet<Addr>,
    string_addrs: &FxHashSet<Addr>,
    opts: &AnalysisOptions,
) -> Option<FunctionOutput> {
    let align = image.arch.min_instruction_align();
    let mut decoded: BTreeMap<Addr, Instruction> = BTreeMap::new();
    let mut leaders: BTreeSet<Addr> = BTreeSet::new();
    let mut worklist: VecDeque<Addr> = VecDeque::new();
    let mut visited_starts: FxHashSet<Addr> = FxHashSet::default();
    let mut callees: BTreeSet<Addr> = BTreeSet::new();
    let mut jump_tables: FxHashMap<Addr, JumpTable> = FxHashMap::default();

    leaders.insert(entry);
    worklist.push_back(entry);

    let max_insns_total = opts
        .max_blocks_per_function
        .saturating_mul(opts.max_insns_per_block.min(64));

    while let Some(start_pc) = worklist.pop_front() {
        if !visited_starts.insert(start_pc) {
            continue;
        }
        if decoded.len() >= max_insns_total {
            break;
        }
        if start_pc % align != 0 || !image.address_space.is_executable(start_pc) {
            continue;
        }

        let mut pc = start_pc;
        let mut steps = 0usize;

        while steps < opts.max_insns_per_block && decoded.len() < max_insns_total {
            // Stop if we ran into another known function's entry point.
            if pc != entry && known_funcs.contains(&pc) {
                break;
            }
            if decoded.contains_key(&pc) {
                break;
            }
            let Some(slice) = image.address_space.slice_at(pc, 16) else {
                break;
            };
            let Ok(insn) = dis.decode_one(slice, pc) else {
                break;
            };
            if insn.is_empty() {
                break;
            }

            let next_pc = insn.next_addr();
            let flow = insn.flow;
            decoded.insert(pc, insn);
            steps += 1;

            match flow {
                FlowKind::Next => {
                    pc = next_pc;
                }
                FlowKind::Call(target) => {
                    callees.insert(target);
                    pc = next_pc;
                }
                FlowKind::IndirectCall => {
                    pc = next_pc;
                }
                FlowKind::UnconditionalBranch(target) => {
                    let is_tail_call = target != entry && known_funcs.contains(&target);
                    if is_tail_call {
                        callees.insert(target);
                    } else if target % align == 0 && image.address_space.is_executable(target) {
                        leaders.insert(target);
                        worklist.push_back(target);
                    }
                    break;
                }
                FlowKind::ConditionalBranch(target) => {
                    if target % align == 0 && image.address_space.is_executable(target) {
                        leaders.insert(target);
                        worklist.push_back(target);
                    }
                    if next_pc % align == 0
                        && image.address_space.is_executable(next_pc)
                        && !(next_pc != entry && known_funcs.contains(&next_pc))
                    {
                        leaders.insert(next_pc);
                        worklist.push_back(next_pc);
                    }
                    break;
                }
                FlowKind::IndirectBranch => {
                    if let Some(jt) = try_recover_jump_table(
                        image,
                        entry,
                        pc,
                        &decoded,
                        known_funcs,
                    ) {
                        for &target in &jt.targets {
                            leaders.insert(target);
                            worklist.push_back(target);
                        }
                        jump_tables.insert(pc, jt);
                    }
                    break;
                }
                FlowKind::Return | FlowKind::Trap => {
                    break;
                }
            }
        }
    }

    if decoded.is_empty() {
        return None;
    }

    // Partition decoded instructions into basic blocks using `leaders` and block terminators.
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut current_insns: Vec<Instruction> = Vec::new();

    for (addr, insn) in decoded {
        if !current_insns.is_empty() {
            let prev = current_insns.last().unwrap();
            let starts_new_block = leaders.contains(&addr)
                || prev.next_addr() != addr
                || prev.flow.ends_basic_block();
            if starts_new_block {
                blocks.push(finish_block(std::mem::take(&mut current_insns)));
                if blocks.len() >= opts.max_blocks_per_function {
                    break;
                }
            }
        }
        current_insns.push(insn);
    }
    if !current_insns.is_empty() && blocks.len() < opts.max_blocks_per_function {
        blocks.push(finish_block(current_insns));
    }

    // Index block start addresses so edges only connect to decoded blocks in this function.
    let block_starts: FxHashSet<Addr> = blocks.iter().map(|b| b.start).collect();
    let mut edges: Vec<CfgEdge> = Vec::new();
    let mut pred_map: FxHashMap<Addr, Vec<Addr>> = FxHashMap::default();
    let mut xrefs: Vec<Xref> = Vec::new();

    for block in &mut blocks {
        let blk_start = block.start;
        let blk_end = block.end;

        // Intra-block xrefs and AArch64 ADRP+ADD / ADRP+LDR tracking.
        let mut adrp_pages: FxHashMap<String, Addr> = FxHashMap::default();
        for insn in &block.instructions {
            match insn.flow {
                FlowKind::Call(target) => {
                    xrefs.push(Xref {
                        from_addr: insn.addr,
                        to_addr: target,
                        from_func: Some(entry),
                        kind: XrefKind::Call,
                    });
                }
                FlowKind::UnconditionalBranch(target) => {
                    let kind = if target != entry && known_funcs.contains(&target) {
                        XrefKind::Call
                    } else {
                        XrefKind::Jump
                    };
                    xrefs.push(Xref {
                        from_addr: insn.addr,
                        to_addr: target,
                        from_func: Some(entry),
                        kind,
                    });
                }
                FlowKind::ConditionalBranch(target) => {
                    xrefs.push(Xref {
                        from_addr: insn.addr,
                        to_addr: target,
                        from_func: Some(entry),
                        kind: XrefKind::Jump,
                    });
                }
                _ => {}
            }

            for &data_ref in &insn.data_refs {
                if image.address_space.is_mapped(data_ref) {
                    let kind = if string_addrs.contains(&data_ref) {
                        XrefKind::String
                    } else {
                        XrefKind::Data
                    };
                    xrefs.push(Xref {
                        from_addr: insn.addr,
                        to_addr: data_ref,
                        from_func: Some(entry),
                        kind,
                    });
                }
            }

            if let Some(hint) = &insn.pc_rel_hint {
                match hint {
                    PcRelHint::Adrp { dst_reg, page } => {
                        adrp_pages.insert(dst_reg.clone(), *page);
                    }
                    PcRelHint::AddImm {
                        dst_reg,
                        src_reg,
                        imm,
                    } => {
                        if let Some(&page) = adrp_pages.get(src_reg) {
                            let resolved = page.wrapping_add(*imm);
                            if image.address_space.is_mapped(resolved) {
                                let kind = if string_addrs.contains(&resolved) {
                                    XrefKind::String
                                } else {
                                    XrefKind::Data
                                };
                                xrefs.push(Xref {
                                    from_addr: insn.addr,
                                    to_addr: resolved,
                                    from_func: Some(entry),
                                    kind,
                                });
                            }
                        }
                        adrp_pages.remove(dst_reg);
                    }
                    PcRelHint::MemBaseDisp { base_reg, disp } => {
                        if let Some(&page) = adrp_pages.get(base_reg) {
                            let resolved = page.wrapping_add_signed(*disp);
                            if image.address_space.is_mapped(resolved) {
                                let kind = if string_addrs.contains(&resolved) {
                                    XrefKind::String
                                } else {
                                    XrefKind::Data
                                };
                                xrefs.push(Xref {
                                    from_addr: insn.addr,
                                    to_addr: resolved,
                                    from_func: Some(entry),
                                    kind,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Connect CFG edges from the block's terminating instruction.
        if let Some((last_addr, last_flow)) =
            block.last_instruction().map(|i| (i.addr, i.flow))
        {
            match last_flow {
                FlowKind::Next | FlowKind::Call(_) | FlowKind::IndirectCall => {
                    if block_starts.contains(&blk_end) {
                        block.successors.push((blk_end, EdgeKind::Fallthrough));
                        edges.push(CfgEdge {
                            from: blk_start,
                            to: blk_end,
                            kind: EdgeKind::Fallthrough,
                        });
                        pred_map.entry(blk_end).or_default().push(blk_start);
                    }
                }
                FlowKind::UnconditionalBranch(target) => {
                    if block_starts.contains(&target) {
                        block.successors.push((target, EdgeKind::Unconditional));
                        edges.push(CfgEdge {
                            from: blk_start,
                            to: target,
                            kind: EdgeKind::Unconditional,
                        });
                        pred_map.entry(target).or_default().push(blk_start);
                    }
                }
                FlowKind::ConditionalBranch(target) => {
                    if block_starts.contains(&target) {
                        block.successors.push((target, EdgeKind::ConditionalTrue));
                        edges.push(CfgEdge {
                            from: blk_start,
                            to: target,
                            kind: EdgeKind::ConditionalTrue,
                        });
                        pred_map.entry(target).or_default().push(blk_start);
                    }
                    if block_starts.contains(&blk_end) {
                        block.successors.push((blk_end, EdgeKind::ConditionalFalse));
                        edges.push(CfgEdge {
                            from: blk_start,
                            to: blk_end,
                            kind: EdgeKind::ConditionalFalse,
                        });
                        pred_map.entry(blk_end).or_default().push(blk_start);
                    }
                }
                FlowKind::IndirectBranch => {
                    if let Some(jt) = jump_tables.get(&last_addr) {
                        if image.address_space.is_mapped(jt.table_addr) {
                            xrefs.push(Xref {
                                from_addr: last_addr,
                                to_addr: jt.table_addr,
                                from_func: Some(entry),
                                kind: XrefKind::Data,
                            });
                        }
                        let mut seen_targets = FxHashSet::default();
                        for &target in &jt.targets {
                            if seen_targets.insert(target) && block_starts.contains(&target) {
                                block.successors.push((target, EdgeKind::Switch));
                                edges.push(CfgEdge {
                                    from: blk_start,
                                    to: target,
                                    kind: EdgeKind::Switch,
                                });
                                pred_map.entry(target).or_default().push(blk_start);
                                xrefs.push(Xref {
                                    from_addr: last_addr,
                                    to_addr: target,
                                    from_func: Some(entry),
                                    kind: XrefKind::Jump,
                                });
                            }
                        }
                    }
                }
                FlowKind::Return | FlowKind::Trap => {}
            }
        }
    }

    for block in &mut blocks {
        if let Some(mut preds) = pred_map.remove(&block.start) {
            preds.sort_unstable();
            preds.dedup();
            block.predecessors = preds;
        }
    }

    let size: u64 = blocks.iter().map(BasicBlock::byte_size).sum();
    let name = resolve_function_name(image, entry);

    let mut jump_tables_vec: Vec<JumpTable> = jump_tables.into_values().collect();
    jump_tables_vec.sort_by_key(|jt| jt.branch_addr);

    Some(FunctionOutput {
        function: Function {
            entry,
            name,
            blocks,
            edges,
            callees: callees.into_iter().collect(),
            size,
            jump_tables: jump_tables_vec,
        },
        xrefs,
    })
}

/// Attempts to recover a compiler-generated switch jump table ending at `branch_addr`.
fn try_recover_jump_table(
    image: &BinaryImage,
    func_entry: Addr,
    branch_addr: Addr,
    decoded: &BTreeMap<Addr, Instruction>,
    known_funcs: &FxHashSet<Addr>,
) -> Option<JumpTable> {
    // Gather up to 16 decoded instructions up to and including `branch_addr`.
    let window: Vec<&Instruction> = decoded
        .range(..=branch_addr)
        .rev()
        .take(16)
        .map(|(_, ins)| ins)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let branch_insn = *window.last()?;

    // Look for an optional upper bound `cmp ..., #N` followed by an unsigned branch (`ja`/`jae`/`b.hi`/`b.hs`).
    let bound = detect_switch_bound(&window);
    let max_entries = bound.unwrap_or(128).min(256);
    if max_entries < 2 {
        return None;
    }

    let align = image.arch.min_instruction_align();
    // Valid jump-table targets must be aligned, executable, within a reasonable intra-function window,
    // and not another known function entry.
    let is_valid_case = |target: Addr| -> bool {
        if target == 0 || target % align != 0 || !image.address_space.is_executable(target) {
            return false;
        }
        if target != func_entry && known_funcs.contains(&target) {
            return false;
        }
        // Keep targets within [func_entry, func_entry + 1 MiB) (or within 64 KiB before branch).
        let lo = func_entry.min(branch_addr.saturating_sub(0x1_0000));
        let hi = branch_addr.saturating_add(0x10_0000);
        target >= lo && target < hi
    };

    match image.arch {
        crate::types::Arch::X86 | crate::types::Arch::X86_64 => {
            // Find the closest table address referenced in `window` (e.g., `lea reg, [rip + table]` or `jmp [idx*8 + table]`).
            let table_addr = branch_insn
                .data_refs
                .first()
                .copied()
                .or_else(|| {
                    window
                        .iter()
                        .rev()
                        .skip(1)
                        .take(8)
                        .find_map(|ins| ins.data_refs.first().copied())
                })?;

            if !image.address_space.is_mapped(table_addr) {
                return None;
            }

            // Detect whether this is a 32-bit signed PIC relative table (`movsxd ... dword ptr` + `add`)
            // or a direct pointer table (`qword ptr` / `dword ptr`).
            let has_rel32_pattern = window.iter().rev().skip(1).take(6).any(|ins| {
                matches!(ins.mnemonic.as_str(), "movsxd" | "movsx")
                    || (ins.mnemonic == "mov" && ins.operands.contains("dword ptr"))
            }) && window
                .iter()
                .rev()
                .skip(1)
                .take(4)
                .any(|ins| ins.mnemonic == "add");

            let mut targets = Vec::new();
            if has_rel32_pattern {
                for idx in 0..max_entries {
                    let entry_va = table_addr.saturating_add((idx as u64) * 4);
                    let Ok(off) = image.address_space.read_u32(entry_va) else {
                        break;
                    };
                    let target = table_addr.wrapping_add_signed(off as i32 as i64);
                    if !is_valid_case(target) {
                        break;
                    }
                    targets.push(target);
                }
            } else {
                let ptr_sz = image.arch.pointer_size() as u64;
                for idx in 0..max_entries {
                    let entry_va = table_addr.saturating_add((idx as u64) * ptr_sz);
                    let target = if ptr_sz == 8 {
                        let Ok(v) = image.address_space.read_u64(entry_va) else {
                            break;
                        };
                        v
                    } else {
                        let Ok(v) = image.address_space.read_u32(entry_va) else {
                            break;
                        };
                        v as u64
                    };
                    if !is_valid_case(target) {
                        break;
                    }
                    targets.push(target);
                }
            }

            if targets.len() >= 2 {
                Some(JumpTable {
                    branch_addr,
                    table_addr,
                    targets,
                })
            } else {
                None
            }
        }
        crate::types::Arch::AArch64 => {
            // Reconstruct ADRP+ADD table address and optional ADR base label inside the window.
            let mut adrp_pages: FxHashMap<String, Addr> = FxHashMap::default();
            let mut table_addr: Option<Addr> = None;
            let mut rel_base: Option<Addr> = None;
            let mut load_kind: Option<(&str, u32)> = None; // (mnemonic, shift)

            for ins in &window {
                if let Some(hint) = &ins.pc_rel_hint {
                    match hint {
                        PcRelHint::Adrp { dst_reg, page } => {
                            adrp_pages.insert(dst_reg.clone(), *page);
                        }
                        PcRelHint::AddImm {
                            dst_reg,
                            src_reg,
                            imm,
                        } => {
                            if let Some(&page) = adrp_pages.get(src_reg) {
                                table_addr = Some(page.wrapping_add(*imm));
                            }
                            adrp_pages.remove(dst_reg);
                        }
                        PcRelHint::MemBaseDisp { .. } => {}
                    }
                }
                if ins.mnemonic == "adr" {
                    if let Some(&target) = ins.data_refs.first() {
                        if table_addr.is_none() {
                            table_addr = Some(target);
                        } else {
                            rel_base = Some(target);
                        }
                    }
                }
                if matches!(
                    ins.mnemonic.as_str(),
                    "ldrsw" | "ldrh" | "ldrsh" | "ldrb" | "ldrsb" | "ldr"
                ) {
                    load_kind = Some((ins.mnemonic.as_str(), 0));
                }
                if ins.mnemonic == "add" && ins.operands.contains("lsl #2") {
                    if let Some((m, _)) = load_kind {
                        load_kind = Some((m, 2));
                    }
                }
            }

            let table_addr = table_addr?;
            if !image.address_space.is_mapped(table_addr) {
                return None;
            }
            let base = rel_base.unwrap_or(table_addr);
            let (ld_mnem, shift) = load_kind.unwrap_or(("ldrsw", 0));

            let mut targets = Vec::new();
            for idx in 0..max_entries {
                let target = match ld_mnem {
                    "ldrsw" => {
                        let Ok(v) = image
                            .address_space
                            .read_u32(table_addr.saturating_add((idx as u64) * 4))
                        else {
                            break;
                        };
                        let delta = (v as i32 as i64).wrapping_shl(shift);
                        base.wrapping_add_signed(delta)
                    }
                    "ldrh" => {
                        let Ok(v) = image
                            .address_space
                            .read_u16(table_addr.saturating_add((idx as u64) * 2))
                        else {
                            break;
                        };
                        base.wrapping_add((v as u64).wrapping_shl(shift))
                    }
                    "ldrsh" => {
                        let Ok(v) = image
                            .address_space
                            .read_u16(table_addr.saturating_add((idx as u64) * 2))
                        else {
                            break;
                        };
                        let delta = (v as i16 as i64).wrapping_shl(shift);
                        base.wrapping_add_signed(delta)
                    }
                    "ldrb" => {
                        let Ok(v) = image
                            .address_space
                            .read_u8(table_addr.saturating_add(idx as u64))
                        else {
                            break;
                        };
                        base.wrapping_add((v as u64).wrapping_shl(shift))
                    }
                    "ldrsb" => {
                        let Ok(v) = image
                            .address_space
                            .read_u8(table_addr.saturating_add(idx as u64))
                        else {
                            break;
                        };
                        let delta = (v as i8 as i64).wrapping_shl(shift);
                        base.wrapping_add_signed(delta)
                    }
                    _ => {
                        let Ok(v) = image
                            .address_space
                            .read_u64(table_addr.saturating_add((idx as u64) * 8))
                        else {
                            break;
                        };
                        v
                    }
                };
                if !is_valid_case(target) {
                    break;
                }
                targets.push(target);
            }

            if targets.len() >= 2 {
                Some(JumpTable {
                    branch_addr,
                    table_addr,
                    targets,
                })
            } else {
                None
            }
        }
    }
}

fn detect_switch_bound(window: &[&Instruction]) -> Option<usize> {
    for i in (0..window.len()).rev() {
        let ins = window[i];
        let is_inclusive_hi = matches!(ins.mnemonic.as_str(), "ja" | "jnbe" | "b.hi");
        let is_exclusive_hi = matches!(ins.mnemonic.as_str(), "jae" | "jnb" | "b.hs" | "b.cs");
        if !(is_inclusive_hi || is_exclusive_hi) {
            continue;
        }
        // Scan backwards up to 3 instructions for `cmp reg, imm`.
        for j in (i.saturating_sub(3)..i).rev() {
            if window[j].mnemonic == "cmp" {
                if let Some((_, rhs)) = window[j].operands.rsplit_once(',') {
                    if let Some(val) = parse_imm_u64(rhs) {
                        if val <= 512 {
                            return Some(if is_inclusive_hi {
                                (val + 1) as usize
                            } else {
                                val as usize
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_imm_u64(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn finish_block(instructions: Vec<Instruction>) -> BasicBlock {
    let start = instructions.first().map(|i| i.addr).unwrap_or(0);
    let end = instructions.last().map(Instruction::next_addr).unwrap_or(start);
    BasicBlock {
        start,
        end,
        instructions,
        successors: Vec::new(),
        predecessors: Vec::new(),
    }
}

pub(crate) fn resolve_function_name(image: &BinaryImage, entry: Addr) -> String {
    if let Some(sym) = image.symbol_at(entry) {
        return crate::demangle::demangle_symbol(&sym.name);
    }
    if image.entry_point == Some(entry) {
        return "_entry".to_string();
    }
    format!("sub_{entry:x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::LoadOptions;
    use crate::project::Project;
    use crate::types::Arch;

    #[test]
    fn builds_diamond_cfg_and_discovers_callee_x86_64() {
        // Function 1 at 0x1000:
        //   0x1000: test edi, edi        (85 ff)
        //   0x1002: je 0x100b            (74 07)
        //   0x1004: call 0x1020          (e8 17 00 00 00)
        //   0x1009: jmp 0x100d           (eb 02)
        //   0x100b: xor eax, eax         (31 c0)
        //   0x100d: ret                  (c3)
        // Padding to 0x1020
        // Function 2 at 0x1020:
        //   0x1020: mov eax, 42          (b8 2a 00 00 00)
        //   0x1025: ret                  (c3)
        let mut code = vec![
            0x85, 0xff,
            0x74, 0x07,
            0xe8, 0x17, 0x00, 0x00, 0x00,
            0xeb, 0x02,
            0x31, 0xc0,
            0xc3,
        ];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);

        let mut proj = Project::from_bytes(
            code,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();

        let analysis = proj.analyze(&AnalysisOptions::default()).unwrap();
        assert_eq!(analysis.functions.len(), 2);

        let f1 = analysis.function_at(0x1000).unwrap();
        assert_eq!(f1.blocks.len(), 4); // entry, then-branch, else-branch, merge ret
        assert_eq!(f1.callees, vec![0x1020]);

        let f2 = analysis.function_at(0x1020).unwrap();
        assert_eq!(f2.blocks.len(), 1);
        assert_eq!(f2.instruction_count(), 2);

        let xrefs_to_f2 = analysis.xrefs_to(0x1020);
        assert_eq!(xrefs_to_f2.len(), 1);
        assert_eq!(xrefs_to_f2[0].kind, XrefKind::Call);
        assert_eq!(xrefs_to_f2[0].from_addr, 0x1004);
    }

    #[test]
    fn builds_cfg_and_resolves_adrp_string_xref_aarch64() {
        // Code at 0x1000, string "chimera!" at 0x2020:
        //   0x1000: adrp x0, #0x2000     (0x90000000 with imm=1 -> immlo=1 -> 0xB0000000)
        //   0x1004: add x0, x0, #0x20    (0x91008000)
        //   0x1008: cbz x1, #0x1010      (0xb4000041)
        //   0x100c: bl #0x1020           (0x94000005)
        //   0x1010: ret                  (0xd65f03c0)
        // Function 2 at 0x1020:
        //   0x1020: ret                  (0xd65f03c0)
        let mut blob = vec![0u8; 0x1040];
        let insns: [(usize, u32); 6] = [
            (0x00, 0xb000_0000), // adrp x0, #0x2000
            (0x04, 0x9100_8000), // add x0, x0, #0x20
            (0x08, 0xb400_0041), // cbz x1, #0x1010
            (0x0c, 0x9400_0005), // bl #0x1020
            (0x10, 0xd65f_03c0), // ret
            (0x20, 0xd65f_03c0), // ret
        ];
        for (off, word) in insns {
            blob[off..off + 4].copy_from_slice(&word.to_le_bytes());
        }
        blob[0x1020..0x1029].copy_from_slice(b"chimera!\0");

        let mut proj = Project::from_bytes(
            blob,
            &LoadOptions {
                arch_hint: Some(Arch::AArch64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();

        let analysis = proj.analyze(&AnalysisOptions::default()).unwrap();
        assert_eq!(analysis.functions.len(), 2);

        let f1 = analysis.function_at(0x1000).unwrap();
        assert_eq!(f1.blocks.len(), 3);
        assert_eq!(f1.callees, vec![0x1020]);

        let string_xrefs = analysis.xrefs_to(0x2020);
        assert!(
            string_xrefs
                .iter()
                .any(|x| x.from_addr == 0x1004 && x.kind == XrefKind::String),
            "expected ADRP+ADD string xref to 0x2020, got {string_xrefs:?}"
        );
    }

    #[test]
    fn recovers_x86_64_pic_jump_table_switch_edges() {
        // 0x1000: cmp edi, 2                        (83 ff 02)
        // 0x1003: ja  0x1040                        (77 3b)
        // 0x1005: lea rdx, [rip + 0x54]             (48 8d 15 54 00 00 00) -> 0x100c + 0x54 = 0x1060
        // 0x100c: movsxd rax, dword ptr [rdx+rdi*4] (48 63 04 ba)
        // 0x1010: add rax, rdx                      (48 01 d0)
        // 0x1013: jmp rax                           (ff e0)
        // 0x1020: mov eax, 10; ret
        // 0x1030: mov eax, 20; ret
        // 0x1040: xor eax, eax; ret                 (default + case 2)
        // 0x1060: int32_t table[3] = { 0x1020 - 0x1060, 0x1030 - 0x1060, 0x1040 - 0x1060 }
        let mut blob = vec![0x90u8; 0x80];
        let entry_code: &[u8] = &[
            0x83, 0xff, 0x02,
            0x77, 0x3b,
            0x48, 0x8d, 0x15, 0x54, 0x00, 0x00, 0x00,
            0x48, 0x63, 0x04, 0xba,
            0x48, 0x01, 0xd0,
            0xff, 0xe0,
        ];
        blob[0x00..entry_code.len()].copy_from_slice(entry_code);
        blob[0x20..0x26].copy_from_slice(&[0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3]);
        blob[0x30..0x36].copy_from_slice(&[0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3]);
        blob[0x40..0x43].copy_from_slice(&[0x31, 0xc0, 0xc3]);

        let offsets: [i32; 3] = [-0x40, -0x30, -0x20];
        for (i, off) in offsets.iter().enumerate() {
            blob[0x60 + i * 4..0x64 + i * 4].copy_from_slice(&off.to_le_bytes());
        }

        let mut proj = Project::from_bytes(
            blob,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        let analysis = proj.analyze(&AnalysisOptions::default()).unwrap();
        let f = analysis.function_at(0x1000).unwrap();

        assert_eq!(f.jump_tables.len(), 1);
        assert_eq!(f.jump_tables[0].branch_addr, 0x1013);
        assert_eq!(f.jump_tables[0].table_addr, 0x1060);
        assert_eq!(f.jump_tables[0].targets, vec![0x1020, 0x1030, 0x1040]);

        assert!(f.block_at(0x1020).is_some());
        assert!(f.block_at(0x1030).is_some());
        assert!(f.block_at(0x1040).is_some());
        let switch_edges: Vec<_> = f
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Switch)
            .collect();
        assert_eq!(switch_edges.len(), 3);
    }
}
