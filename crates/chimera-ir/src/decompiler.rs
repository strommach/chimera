use std::collections::VecDeque;

use chimera_core::{Addr, EdgeKind, Function, JumpTable, Project};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::lifter::lift_function_with_cc;
use crate::pcode::{
    AddrSpace, CallingConvention, IrBlock, IrFunction, PcodeOp, PcodeOpcode, Varnode,
};
use crate::ssa::optimize_ir;

/// A single line of decompiled C-like pseudocode linked back to its originating machine address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledLine {
    pub line_no: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<Addr>,
    pub indent: usize,
    pub text: String,
}

/// Complete decompilation output for a function (both C pseudocode and optimized P-Code IR).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub func_entry: Addr,
    pub func_name: String,
    pub signature: String,
    pub lines: Vec<DecompiledLine>,
    pub code: String,
    pub pcode: String,
}

/// Runs the full decompilation pipeline (`lift -> optimize/SSA -> structure -> emit C`)
/// on a recovered [`Function`].
pub fn decompile_function(project: &Project, func: &Function) -> DecompiledFunction {
    let cc = CallingConvention::for_binary(project.image.format, project.image.arch);
    let mut ir = lift_function_with_cc(func, project.image.arch, cc);
    optimize_ir(&mut ir);
    let pcode = ir.format_pcode();

    let mut emitter = CEmitter::new(project, &ir, &func.jump_tables);
    emitter.emit_function();
    let (signature, lines, code) = emitter.finish();

    DecompiledFunction {
        func_entry: func.entry,
        func_name: func.name.clone(),
        signature,
        lines,
        code,
        pcode,
    }
}

type SsaUseKey = (AddrSpace, i64, Option<String>, Option<u32>);

fn ssa_use_key(vn: &Varnode) -> SsaUseKey {
    (vn.space, vn.offset, vn.name.clone(), vn.ssa_ver)
}

struct CEmitter<'a> {
    project: &'a Project,
    ir: &'a IrFunction,
    block_map: FxHashMap<Addr, usize>,
    jump_table_by_block: FxHashMap<Addr, &'a JumpTable>,
    used_ssa_defs: FxHashSet<SsaUseKey>,
    param_names: FxHashMap<String, String>,
    lines: Vec<DecompiledLine>,
    visited: FxHashSet<Addr>,
    goto_targets: FxHashSet<Addr>,
    signature: String,
}

impl<'a> CEmitter<'a> {
    fn new(project: &'a Project, ir: &'a IrFunction, jump_tables: &'a [JumpTable]) -> Self {
        let block_map: FxHashMap<Addr, usize> = ir
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, i))
            .collect();

        // Map each block start VA to its terminating JumpTable (if any).
        let mut jump_table_by_block: FxHashMap<Addr, &'a JumpTable> = FxHashMap::default();
        for jt in jump_tables {
            for blk in &ir.blocks {
                if jt.branch_addr >= blk.start && jt.branch_addr < blk.end {
                    jump_table_by_block.insert(blk.start, jt);
                    break;
                }
            }
        }

        // Collect all read SSA varnode versions so unused call return values omit `x0 = ...`.
        let mut used_ssa_defs: FxHashSet<SsaUseKey> = FxHashSet::default();
        for blk in &ir.blocks {
            for op in &blk.ops {
                for inp in &op.inputs {
                    if !inp.is_const() && inp.space != AddrSpace::Ram {
                        used_ssa_defs.insert(ssa_use_key(inp));
                    }
                }
            }
        }

        let mut param_names = FxHashMap::default();
        for (idx, reg) in ir.params.iter().enumerate() {
            param_names.insert(reg.clone(), format!("arg{}", idx + 1));
        }

        let params_sig = if ir.params.is_empty() {
            "void".to_string()
        } else {
            (1..=ir.params.len())
                .map(|i| format!("int64_t arg{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ret_type = if ir_returns_value(ir) {
            "int64_t"
        } else {
            "void"
        };
        let signature = format!("{ret_type} {}({params_sig})", sanitize_ident(&ir.name));

        Self {
            project,
            ir,
            block_map,
            jump_table_by_block,
            used_ssa_defs,
            param_names,
            lines: Vec::new(),
            visited: FxHashSet::default(),
            goto_targets: FxHashSet::default(),
            signature,
        }
    }

    fn emit_line(&mut self, addr: Option<Addr>, indent: usize, text: impl Into<String>) {
        let line_no = self.lines.len() + 1;
        self.lines.push(DecompiledLine {
            line_no,
            addr,
            indent,
            text: text.into(),
        });
    }

    fn emit_function(&mut self) {
        if let Some(comment) = self.project.comment_at(self.ir.entry) {
            self.emit_line(Some(self.ir.entry), 0, format!("// {comment}"));
        }
        let sig = self.signature.clone();
        self.emit_line(Some(self.ir.entry), 0, format!("{sig} {{"));

        // Declare stack locals if any survived optimization.
        if !self.ir.locals.is_empty() {
            let used_locals = collect_used_stack_names(self.ir);
            let mut declared = false;
            for local in &self.ir.locals {
                if used_locals.contains(&local.name) {
                    let ty = c_int_type(local.size);
                    self.emit_line(Some(self.ir.entry), 1, format!("{ty} {};", local.name));
                    declared = true;
                }
            }
            if declared {
                self.emit_line(None, 0, "");
            }
        }

        if let Some(entry_blk) = self.ir.blocks.first() {
            let start = entry_blk.start;
            self.emit_region(start, None, 1, 0);
        }

        // Emit any remaining unreachable / detached blocks so nothing is silently lost.
        let all_starts: Vec<Addr> = self.ir.blocks.iter().map(|b| b.start).collect();
        for addr in all_starts {
            if !self.visited.contains(&addr) {
                self.emit_region(addr, None, 1, 0);
            }
        }

        self.emit_line(None, 0, "}");
    }

    fn emit_region(
        &mut self,
        start: Addr,
        stop_at: Option<Addr>,
        indent: usize,
        depth: usize,
    ) {
        if depth > 48 {
            self.goto_targets.insert(start);
            self.emit_line(Some(start), indent, format!("goto loc_{start:x};"));
            return;
        }

        let mut cur = start;
        loop {
            if Some(cur) == stop_at {
                return;
            }
            if self.visited.contains(&cur) {
                self.goto_targets.insert(cur);
                self.emit_line(Some(cur), indent, format!("goto loc_{cur:x};"));
                return;
            }
            let Some(&blk_idx) = self.block_map.get(&cur) else {
                return;
            };

            // Check if `cur` is a self-loop (`cur -> cur` conditional back-edge).
            let blk = &self.ir.blocks[blk_idx];
            let self_loop = blk
                .successors
                .iter()
                .find(|&&(t, _)| t == cur)
                .copied();

            if let Some((_, self_kind)) = self_loop {
                self.visited.insert(cur);
                let (stmts, cond_info) = self.render_block_body(blk);
                let exit_target = blk
                    .successors
                    .iter()
                    .find(|&&(t, _)| t != cur)
                    .map(|&(t, _)| t);

                self.emit_line(Some(cur), indent, "do {");
                for (a, s) in stmts {
                    self.emit_line(a, indent + 1, s);
                }
                let cond_str = match (cond_info, self_kind) {
                    (Some((cond_expr, true_target)), _) => {
                        if true_target == cur {
                            cond_expr
                        } else {
                            negate_cond(&cond_expr)
                        }
                    }
                    (None, _) => "true".to_string(),
                };
                self.emit_line(Some(blk.end), indent, format!("}} while ({cond_str});"));

                if let Some(next) = exit_target {
                    cur = next;
                    continue;
                }
                return;
            }

            // Check for multi-block loop header where a reachable latch jumps back to `cur`.
            if self.has_back_edge_to(cur) && !self.visited.contains(&cur) {
                if let Some((true_t, false_t)) = conditional_targets(blk) {
                    let true_loops = self.reaches(true_t, cur, stop_at);
                    let false_loops = self.reaches(false_t, cur, stop_at);
                    if true_loops != false_loops {
                        self.visited.insert(cur);
                        let (stmts, cond_info) = self.render_block_body(blk);
                        for (a, s) in stmts {
                            self.emit_line(a, indent, s);
                        }
                        let (body_target, exit_target, loop_cond) = if true_loops {
                            let c = cond_info
                                .map(|(e, _)| e)
                                .unwrap_or_else(|| "true".into());
                            (true_t, false_t, c)
                        } else {
                            let c = cond_info
                                .map(|(e, _)| negate_cond(&e))
                                .unwrap_or_else(|| "true".into());
                            (false_t, true_t, c)
                        };

                        self.emit_line(Some(cur), indent, format!("while ({loop_cond}) {{"));
                        self.emit_region(body_target, Some(cur), indent + 1, depth + 1);
                        self.emit_line(Some(cur), indent, "}");
                        cur = exit_target;
                        continue;
                    }
                }
            }

            // Standard block emission.
            self.visited.insert(cur);
            let label_line_idx = self.lines.len();
            let (stmts, cond_info) = self.render_block_body(blk);
            for (a, s) in stmts {
                self.emit_line(a, indent, s);
            }

            // Handle recovered jump-table switch dispatch.
            if let Some(&jt) = self.jump_table_by_block.get(&cur) {
                // Remove the fallback tail-call comment if `render_block_body` emitted one for BranchInd.
                if self
                    .lines
                    .last()
                    .map(|l| l.text.ends_with("/* tail */"))
                    .unwrap_or(false)
                {
                    self.lines.pop();
                }

                // Group case indices by target block in first-seen target order.
                let mut grouped: Vec<(Addr, Vec<usize>)> = Vec::new();
                for (case_idx, &target) in jt.targets.iter().enumerate() {
                    if let Some((_, list)) = grouped.iter_mut().find(|(t, _)| *t == target) {
                        list.push(case_idx);
                    } else {
                        grouped.push((target, vec![case_idx]));
                    }
                }
                let unique_targets: Vec<Addr> = grouped.iter().map(|(t, _)| *t).collect();
                let merge = self.find_multi_merge_point(&unique_targets, stop_at);
                let selector = self.infer_switch_selector(blk);

                self.emit_line(Some(jt.branch_addr), indent, format!("switch ({selector}) {{"));
                for (target, case_indices) in grouped {
                    for c in case_indices {
                        self.emit_line(Some(target), indent + 1, format!("case {c}:"));
                    }
                    if Some(target) == merge {
                        self.emit_line(Some(target), indent + 2, "break;");
                    } else if self.visited.contains(&target) {
                        self.goto_targets.insert(target);
                        self.emit_line(Some(target), indent + 2, format!("goto loc_{target:x};"));
                    } else {
                        self.emit_region(target, merge.or(stop_at), indent + 2, depth + 1);
                        let ends_with_ret = self
                            .lines
                            .last()
                            .map(|l| l.text.starts_with("return") || l.text.starts_with("goto "))
                            .unwrap_or(false);
                        if !ends_with_ret {
                            self.emit_line(Some(target), indent + 2, "break;");
                        }
                    }
                }
                self.emit_line(Some(jt.branch_addr), indent, "}");

                if let Some(m) = merge {
                    cur = m;
                    continue;
                }
                return;
            }

            // Handle block terminator / successors.
            if let Some((true_t, false_t)) = conditional_targets(blk) {
                let cond_expr = cond_info
                    .map(|(e, _)| e)
                    .unwrap_or_else(|| "cond".to_string());

                // Find merge point (immediate post-dominator heuristic).
                let merge = self.find_merge_point(true_t, false_t, stop_at);

                if merge == Some(false_t) {
                    // One-sided `if (cond) { true_t }` -> fall through to `false_t`.
                    self.emit_line(Some(cur), indent, format!("if ({cond_expr}) {{"));
                    self.emit_region(true_t, Some(false_t), indent + 1, depth + 1);
                    self.emit_line(Some(cur), indent, "}");
                    cur = false_t;
                    continue;
                } else if merge == Some(true_t) {
                    // One-sided `if (!cond) { false_t }` -> fall through to `true_t`.
                    let inv = negate_cond(&cond_expr);
                    self.emit_line(Some(cur), indent, format!("if ({inv}) {{"));
                    self.emit_region(false_t, Some(true_t), indent + 1, depth + 1);
                    self.emit_line(Some(cur), indent, "}");
                    cur = true_t;
                    continue;
                } else if let Some(m) = merge {
                    // Two-sided diamond `if (cond) { ... } else { ... }` -> continue at `m`.
                    self.emit_line(Some(cur), indent, format!("if ({cond_expr}) {{"));
                    self.emit_region(true_t, Some(m), indent + 1, depth + 1);
                    self.emit_line(Some(cur), indent, "} else {");
                    self.emit_region(false_t, Some(m), indent + 1, depth + 1);
                    self.emit_line(Some(cur), indent, "}");
                    cur = m;
                    continue;
                } else {
                    // Disjoint paths (e.g., early return in one or both arms).
                    self.emit_line(Some(cur), indent, format!("if ({cond_expr}) {{"));
                    self.emit_region(true_t, stop_at, indent + 1, depth + 1);
                    self.emit_line(Some(cur), indent, "}");
                    cur = false_t;
                    continue;
                }
            }

            // Single successor (unconditional jump or fallthrough).
            if let Some(&(next, _)) = blk.successors.first() {
                if Some(next) == stop_at {
                    return;
                }
                if self.visited.contains(&next) {
                    self.goto_targets.insert(next);
                    self.emit_line(Some(cur), indent, format!("goto loc_{next:x};"));
                    return;
                }
                // Check if label insertion slot was empty; keep going smoothly.
                let _ = label_line_idx;
                cur = next;
                continue;
            }

            return;
        }
    }

    fn has_back_edge_to(&self, header: Addr) -> bool {
        let Some(&h_idx) = self.block_map.get(&header) else {
            return false;
        };
        let blk = &self.ir.blocks[h_idx];
        blk.predecessors.iter().any(|&p| p >= header)
    }

    fn reaches(&self, from: Addr, target: Addr, stop_at: Option<Addr>) -> bool {
        let mut seen = FxHashSet::default();
        let mut q = VecDeque::new();
        q.push_back(from);
        while let Some(a) = q.pop_front() {
            if a == target {
                return true;
            }
            if Some(a) == stop_at || !seen.insert(a) {
                continue;
            }
            if let Some(&idx) = self.block_map.get(&a) {
                for &(succ, _) in &self.ir.blocks[idx].successors {
                    q.push_back(succ);
                }
            }
        }
        false
    }

    fn find_merge_point(&self, a: Addr, b: Addr, stop_at: Option<Addr>) -> Option<Addr> {
        if a == b {
            return Some(a);
        }
        // BFS from `a` and `b` to find closest common reachable node.
        let dist_a = self.bfs_distances(a, stop_at);
        let dist_b = self.bfs_distances(b, stop_at);

        let mut best: Option<(usize, Addr)> = None;
        for (&node, &da) in &dist_a {
            if let Some(&db) = dist_b.get(&node) {
                let score = da + db;
                if best.map(|(s, _)| score < s).unwrap_or(true) {
                    best = Some((score, node));
                }
            }
        }
        best.map(|(_, addr)| addr)
    }

    fn find_multi_merge_point(&self, targets: &[Addr], stop_at: Option<Addr>) -> Option<Addr> {
        if targets.len() < 2 {
            return None;
        }
        let target_set: FxHashSet<Addr> = targets.iter().copied().collect();
        let dists: Vec<FxHashMap<Addr, usize>> = targets
            .iter()
            .map(|&t| self.bfs_distances(t, stop_at))
            .collect();

        let mut best: Option<(usize, Addr)> = None;
        for (&node, &d0) in &dists[0] {
            if target_set.contains(&node) && d0 == 0 {
                // Skip if it's only a direct target unless ALL other arms reach it.
                if !dists[1..].iter().all(|m| m.contains_key(&node)) {
                    continue;
                }
            }
            let mut sum = d0;
            let mut all_reach = true;
            for m in &dists[1..] {
                if let Some(&d) = m.get(&node) {
                    sum += d;
                } else {
                    all_reach = false;
                    break;
                }
            }
            if all_reach && best.map(|(s, _)| sum < s).unwrap_or(true) {
                best = Some((sum, node));
            }
        }
        best.map(|(_, addr)| addr)
    }

    fn infer_switch_selector(&self, blk: &IrBlock) -> String {
        // Heuristic: prefer an ABI parameter register (or non-temp register) read in the jump-table
        // address computation, falling back to `BranchInd`'s operand.
        let empty = FxHashMap::default();
        for op in blk.ops.iter().rev() {
            if matches!(op.opcode, PcodeOpcode::IntMult | PcodeOpcode::IntLeft) {
                if let Some(first) = op.inputs.first() {
                    if first.is_register() {
                        return self.format_vn(first, &empty);
                    }
                }
            }
        }
        for op in blk.ops.iter().rev() {
            if op.opcode == PcodeOpcode::BranchInd {
                if let Some(v) = op.inputs.first() {
                    return self.format_vn(v, &empty);
                }
            }
        }
        "selector".into()
    }

    fn bfs_distances(&self, start: Addr, stop_at: Option<Addr>) -> FxHashMap<Addr, usize> {
        let mut dist = FxHashMap::default();
        let mut q = VecDeque::new();
        dist.insert(start, 0);
        q.push_back(start);
        while let Some(cur) = q.pop_front() {
            let d = dist[&cur];
            if Some(cur) == stop_at || d > 24 {
                continue;
            }
            if let Some(&idx) = self.block_map.get(&cur) {
                for &(succ, _) in &self.ir.blocks[idx].successors {
                    if !dist.contains_key(&succ) {
                        dist.insert(succ, d + 1);
                        q.push_back(succ);
                    }
                }
            }
        }
        dist
    }

    /// Renders a block's P-Code ops into high-level C statements (with single-use temp inlining)
    /// and extracts any trailing `CBranch` condition expression.
    fn render_block_body(&self, blk: &IrBlock) -> (Vec<(Option<Addr>, String)>, Option<(String, Addr)>) {
        // Count how many times each `Unique` temp is read inside this block.
        let mut temp_uses: FxHashMap<i64, usize> = FxHashMap::default();
        for op in &blk.ops {
            for inp in &op.inputs {
                if inp.is_temp() {
                    *temp_uses.entry(inp.offset).or_insert(0) += 1;
                }
            }
        }

        let mut temp_exprs: FxHashMap<i64, String> = FxHashMap::default();
        let mut stmts: Vec<(Option<Addr>, String)> = Vec::new();
        let mut cond_info: Option<(String, Addr)> = None;

        // Track if the very last statement assigned the return register so we can fold `ret = X; return ret;` -> `return X;`.
        let mut pending_ret_assign: Option<(Option<Addr>, String, String)> = None;

        for op in &blk.ops {
            if let Some((prev_addr, prev_lhs, prev_rhs)) = pending_ret_assign.take() {
                if op.opcode == PcodeOpcode::Return
                    && op.inputs.first().map(|v| self.format_vn(v, &temp_exprs)).as_deref()
                        == Some(prev_lhs.as_str())
                {
                    stmts.push((Some(op.addr), format!("return {prev_rhs};")));
                    continue;
                } else {
                    stmts.push((prev_addr, format!("{prev_lhs} = {prev_rhs};")));
                }
            }

            match op.opcode {
                PcodeOpcode::Nop | PcodeOpcode::Branch | PcodeOpcode::Phi => {}

                PcodeOpcode::CBranch => {
                    if op.inputs.len() >= 2 {
                        let target = op.inputs[0].offset as Addr;
                        let cond = self.format_vn(&op.inputs[1], &temp_exprs);
                        cond_info = Some((cond, target));
                    }
                }

                PcodeOpcode::BranchInd => {
                    let target = op
                        .inputs
                        .first()
                        .map(|v| self.format_vn(v, &temp_exprs))
                        .unwrap_or_else(|| "target".into());
                    stmts.push((Some(op.addr), format!("((void (*)(void))({target}))(); /* tail */")));
                }

                PcodeOpcode::Return => {
                    if let Some(val) = op.inputs.first() {
                        let expr = self.format_vn(val, &temp_exprs);
                        stmts.push((Some(op.addr), format!("return {expr};")));
                    } else {
                        stmts.push((Some(op.addr), "return;".into()));
                    }
                }

                PcodeOpcode::Store => {
                    if op.inputs.len() >= 2 {
                        let ptr = self.format_vn(&op.inputs[0], &temp_exprs);
                        let val = self.format_vn(&op.inputs[1], &temp_exprs);
                        let ty = c_int_type(op.inputs[1].size);
                        stmts.push((Some(op.addr), format!("*({ty} *)({ptr}) = {val};")));
                    }
                }

                PcodeOpcode::Call | PcodeOpcode::CallInd => {
                    let callee = if op.opcode == PcodeOpcode::Call {
                        let target_addr = op.inputs.first().map(|v| v.offset as Addr).unwrap_or(0);
                        self.project
                            .display_name(target_addr)
                            .map(|n| sanitize_ident(&n))
                            .unwrap_or_else(|| format!("sub_{target_addr:x}"))
                    } else {
                        let target_expr = op
                            .inputs
                            .first()
                            .map(|v| self.format_vn(v, &temp_exprs))
                            .unwrap_or_else(|| "fn_ptr".into());
                        format!("(*{target_expr})")
                    };
                    let args: Vec<String> = op
                        .inputs
                        .iter()
                        .skip(1)
                        .map(|v| self.format_vn(v, &temp_exprs))
                        .collect();
                    let call_expr = format!("{callee}({})", args.join(", "));
                    if let Some(ref out) = op.output {
                        let is_used = self.used_ssa_defs.contains(&ssa_use_key(out));
                        if !is_used {
                            stmts.push((Some(op.addr), format!("{call_expr};")));
                        } else {
                            let lhs = self.format_lhs(out);
                            if is_return_var(out) {
                                pending_ret_assign = Some((Some(op.addr), lhs, call_expr));
                            } else {
                                stmts.push((Some(op.addr), format!("{lhs} = {call_expr};")));
                            }
                        }
                    } else {
                        stmts.push((Some(op.addr), format!("{call_expr};")));
                    }
                }

                PcodeOpcode::Unimplemented => {
                    let note = op.note.as_deref().unwrap_or("unimplemented");
                    stmts.push((Some(op.addr), format!("/* asm: {note} */")));
                }

                _ => {
                    if let Some(ref out) = op.output {
                        let rhs = self.format_rhs(op, &temp_exprs);
                        if out.is_temp() && temp_uses.get(&out.offset).copied().unwrap_or(0) <= 1 {
                            temp_exprs.insert(out.offset, rhs);
                        } else {
                            let lhs = self.format_lhs(out);
                            if is_return_var(out) {
                                pending_ret_assign = Some((Some(op.addr), lhs, rhs));
                            } else {
                                stmts.push((Some(op.addr), format!("{lhs} = {rhs};")));
                            }
                        }
                    }
                }
            }
        }

        if let Some((prev_addr, prev_lhs, prev_rhs)) = pending_ret_assign {
            stmts.push((prev_addr, format!("{prev_lhs} = {prev_rhs};")));
        }

        (stmts, cond_info)
    }

    fn format_lhs(&self, vn: &Varnode) -> String {
        match vn.space {
            AddrSpace::Stack => vn
                .name
                .clone()
                .unwrap_or_else(|| format!("var_{:x}", vn.offset.unsigned_abs())),
            AddrSpace::Register => {
                // Assignments always produce SSA version >= 1, so keep the physical register name
                // rather than clobbering `arg1`/`arg2` parameter names!
                vn.name.as_deref().unwrap_or("reg").to_string()
            }
            AddrSpace::Unique => format!("t{}", vn.offset),
            _ => vn.to_string(),
        }
    }

    fn format_vn(&self, vn: &Varnode, temp_exprs: &FxHashMap<i64, String>) -> String {
        match vn.space {
            AddrSpace::Unique => temp_exprs
                .get(&vn.offset)
                .cloned()
                .unwrap_or_else(|| format!("t{}", vn.offset)),
            AddrSpace::Const => self.format_const(vn.offset),
            AddrSpace::Register => {
                let r = vn.name.as_deref().unwrap_or("reg");
                // Only live-in SSA version 0 of an ABI argument register refers to `arg1..N`.
                if matches!(vn.ssa_ver, None | Some(0)) {
                    if let Some(param) = self.param_names.get(r) {
                        return param.clone();
                    }
                }
                r.to_string()
            }
            AddrSpace::Stack => vn
                .name
                .clone()
                .unwrap_or_else(|| format!("var_{:x}", vn.offset.unsigned_abs())),
            AddrSpace::Ram => format!("*(int64_t *)(0x{:x})", vn.offset as u64),
        }
    }

    fn format_const(&self, val: i64) -> String {
        let addr = val as u64;
        if addr >= 0x1000 {
            if let Some(ref analysis) = self.project.analysis {
                if let Some(s) = analysis.string_at(addr) {
                    return format!("\"{}\"", escape_c_str(&s.value));
                }
            }
            if let Some(sym) = self.project.display_name(addr) {
                return format!("&{}", sanitize_ident(&sym));
            }
        }
        if (-4096..=4096).contains(&val) {
            val.to_string()
        } else {
            format!("0x{addr:x}")
        }
    }

    fn format_rhs(&self, op: &PcodeOp, temp_exprs: &FxHashMap<i64, String>) -> String {
        let get = |i: usize| -> String {
            op.inputs
                .get(i)
                .map(|v| self.format_vn(v, temp_exprs))
                .unwrap_or_else(|| "0".into())
        };
        let wrap = |s: String| -> String {
            if s.contains(' ') && !(s.starts_with('(') && s.ends_with(')')) && !s.starts_with('"') {
                format!("({s})")
            } else {
                s
            }
        };

        match op.opcode {
            PcodeOpcode::Copy => get(0),
            PcodeOpcode::Load => {
                let ty = op
                    .output
                    .as_ref()
                    .map(|o| c_int_type(o.size))
                    .unwrap_or("int64_t");
                format!("*({ty} *)({})", get(0))
            }
            PcodeOpcode::IntAdd => format!("{} + {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntSub => format!("{} - {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntMult => format!("{} * {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntSDiv | PcodeOpcode::IntUDiv => {
                format!("{} / {}", wrap(get(0)), wrap(get(1)))
            }
            PcodeOpcode::IntNegate => format!("-{}", wrap(get(0))),
            PcodeOpcode::IntBitNot => format!("~{}", wrap(get(0))),
            PcodeOpcode::IntAnd => format!("{} & {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntOr => format!("{} | {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntXor => format!("{} ^ {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntLeft => format!("{} << {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntRight | PcodeOpcode::IntSRight => {
                format!("{} >> {}", wrap(get(0)), wrap(get(1)))
            }
            PcodeOpcode::IntZExt => {
                let ty = op
                    .output
                    .as_ref()
                    .map(|o| c_uint_type(o.size))
                    .unwrap_or("uint64_t");
                format!("({ty}){}", wrap(get(0)))
            }
            PcodeOpcode::IntSExt => {
                let ty = op
                    .output
                    .as_ref()
                    .map(|o| c_int_type(o.size))
                    .unwrap_or("int64_t");
                format!("({ty}){}", wrap(get(0)))
            }
            PcodeOpcode::IntEqual => format!("{} == {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntNotEqual => format!("{} != {}", wrap(get(0)), wrap(get(1))),
            PcodeOpcode::IntSLess | PcodeOpcode::IntLess => {
                format!("{} < {}", wrap(get(0)), wrap(get(1)))
            }
            PcodeOpcode::IntSLessEqual | PcodeOpcode::IntLessEqual => {
                format!("{} <= {}", wrap(get(0)), wrap(get(1)))
            }
            PcodeOpcode::BoolNegate => negate_cond(&get(0)),
            PcodeOpcode::Select => {
                format!("({}) ? {} : {}", get(0), wrap(get(1)), wrap(get(2)))
            }
            _ => format!("{:?}({})", op.opcode, get(0)),
        }
    }

    fn finish(mut self) -> (String, Vec<DecompiledLine>, String) {
        // Insert `loc_...:` labels right before the first emitted line of any goto target.
        if !self.goto_targets.is_empty() {
            let mut out = Vec::with_capacity(self.lines.len() + self.goto_targets.len());
            let mut emitted_labels = FxHashSet::default();
            for line in self.lines {
                if let Some(addr) = line.addr {
                    if self.goto_targets.contains(&addr) && emitted_labels.insert(addr) {
                        out.push(DecompiledLine {
                            line_no: 0,
                            addr: Some(addr),
                            indent: 0,
                            text: format!("loc_{addr:x}:"),
                        });
                    }
                }
                out.push(line);
            }
            for (i, line) in out.iter_mut().enumerate() {
                line.line_no = i + 1;
            }
            self.lines = out;
        }

        let code = self
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");

        (self.signature, self.lines, code)
    }
}

fn conditional_targets(blk: &IrBlock) -> Option<(Addr, Addr)> {
    let t = blk
        .successors
        .iter()
        .find(|(_, k)| *k == EdgeKind::ConditionalTrue)
        .map(|&(a, _)| a)?;
    let f = blk
        .successors
        .iter()
        .find(|(_, k)| *k == EdgeKind::ConditionalFalse)
        .map(|&(a, _)| a)?;
    Some((t, f))
}

fn negate_cond(expr: &str) -> String {
    let s = expr.trim();
    if let Some((l, r)) = s.split_once(" == ") {
        return format!("{l} != {r}");
    }
    if let Some((l, r)) = s.split_once(" != ") {
        return format!("{l} == {r}");
    }
    if let Some((l, r)) = s.split_once(" <= ") {
        return format!("{l} > {r}");
    }
    if let Some((l, r)) = s.split_once(" >= ") {
        return format!("{l} < {r}");
    }
    if let Some((l, r)) = s.split_once(" < ") {
        return format!("{l} >= {r}");
    }
    if let Some((l, r)) = s.split_once(" > ") {
        return format!("{l} <= {r}");
    }
    format!("!({s})")
}

fn is_return_var(vn: &Varnode) -> bool {
    matches!(vn.name.as_deref(), Some("rax" | "x0"))
}

fn ir_returns_value(ir: &IrFunction) -> bool {
    ir.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .any(|op| op.opcode == PcodeOpcode::Return && !op.inputs.is_empty())
}

fn collect_used_stack_names(ir: &IrFunction) -> FxHashSet<String> {
    let mut set = FxHashSet::default();
    for blk in &ir.blocks {
        for op in &blk.ops {
            if let Some(ref o) = op.output {
                if o.space == AddrSpace::Stack {
                    if let Some(ref n) = o.name {
                        set.insert(n.clone());
                    }
                }
            }
            for i in &op.inputs {
                if i.space == AddrSpace::Stack {
                    if let Some(ref n) = i.name {
                        set.insert(n.clone());
                    }
                }
            }
        }
    }
    set
}

fn c_int_type(size: u8) -> &'static str {
    match size {
        1 => "int8_t",
        2 => "int16_t",
        4 => "int32_t",
        _ => "int64_t",
    }
}

fn c_uint_type(size: u8) -> &'static str {
    match size {
        1 => "uint8_t",
        2 => "uint16_t",
        4 => "uint32_t",
        _ => "uint64_t",
    }
}

fn sanitize_ident(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if out.is_empty() {
        "sub_unknown".into()
    } else {
        out
    }
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars().take(80) {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_core::{AnalysisOptions, Arch, LoadOptions};

    #[test]
    fn decompiles_x86_64_branch_and_return_to_structured_c() {
        // if (arg1 == 0) return 0; else return 42;
        // 0x1000: test edi, edi        (85 ff)
        // 0x1002: je 0x100b            (74 07)
        // 0x1004: mov eax, 42          (b8 2a 00 00 00)
        // 0x1009: ret                  (c3)
        // 0x100a: nop                  (90)
        // 0x100b: xor eax, eax         (31 c0)
        // 0x100d: ret                  (c3)
        let code = vec![
            0x85, 0xff,
            0x74, 0x07,
            0xb8, 0x2a, 0x00, 0x00, 0x00,
            0xc3,
            0x90,
            0x31, 0xc0,
            0xc3,
        ];
        let mut proj = Project::from_bytes(
            code,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        let func = proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap();

        let dec = decompile_function(&proj, func);
        assert!(dec.signature.contains("int64_t arg1"), "sig={}", dec.signature);
        assert!(dec.code.contains("if (arg1 == 0)"), "code:\n{}", dec.code);
        assert!(dec.code.contains("return 0;"), "code:\n{}", dec.code);
        assert!(dec.code.contains("return 42;"), "code:\n{}", dec.code);
    }

    #[test]
    fn decompiles_aarch64_string_call_and_loop() {
        // 0x1000: adrp x0, #0x2000     (0xb0000000)
        // 0x1004: add x0, x0, #0x20    (0x91008000)
        // 0x1008: bl #0x1020           (0x94000006)
        // 0x100c: mov w0, #7           (0x528000e0)
        // 0x1010: ret                  (0xd65f03c0)
        // 0x1020: ret                  (0xd65f03c0)
        let mut blob = vec![0u8; 0x1040];
        let insns: [(usize, u32); 6] = [
            (0x00, 0xb000_0000),
            (0x04, 0x9100_8000),
            (0x08, 0x9400_0006),
            (0x0c, 0x5280_00e0),
            (0x10, 0xd65f_03c0),
            (0x20, 0xd65f_03c0),
        ];
        for (off, w) in insns {
            blob[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        blob[0x1020..0x102d].copy_from_slice(b"HELLO_CHIMERA");

        let mut proj = Project::from_bytes(
            blob,
            &LoadOptions {
                arch_hint: Some(Arch::AArch64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        proj.rename(0x1020, "log_banner").unwrap();
        let func = proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap();

        let dec = decompile_function(&proj, func);
        assert!(
            dec.code.contains("log_banner(\"HELLO_CHIMERA\")"),
            "code:\n{}",
            dec.code
        );
        assert!(dec.code.contains("return 7;"), "code:\n{}", dec.code);
    }

    #[test]
    fn decompiles_x86_64_pic_jump_table_to_switch_statement() {
        // 0x1000: cmp edi, 2                        (83 ff 02)
        // 0x1003: ja  0x1040                        (77 3b)
        // 0x1005: lea rdx, [rip + 0x54]             (48 8d 15 54 00 00 00) -> 0x1060
        // 0x100c: movsxd rax, dword ptr [rdx+rdi*4] (48 63 04 ba)
        // 0x1010: add rax, rdx                      (48 01 d0)
        // 0x1013: jmp rax                           (ff e0)
        // 0x1020: mov eax, 10; ret
        // 0x1030: mov eax, 20; ret
        // 0x1040: xor eax, eax; ret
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
        proj.analyze(&AnalysisOptions::default()).unwrap();
        let func = proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap();

        let dec = decompile_function(&proj, func);
        assert!(dec.code.contains("switch (arg1)"), "code:\n{}", dec.code);
        assert!(dec.code.contains("case 0:"), "code:\n{}", dec.code);
        assert!(dec.code.contains("case 1:"), "code:\n{}", dec.code);
        assert!(dec.code.contains("return 10;"), "code:\n{}", dec.code);
        assert!(dec.code.contains("return 20;"), "code:\n{}", dec.code);
    }
}
