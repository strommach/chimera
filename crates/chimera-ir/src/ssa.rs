use std::collections::VecDeque;

use chimera_core::Arch;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::pcode::{AddrSpace, IrFunction, PcodeOp, PcodeOpcode, Varnode};

/// Runs Chimera's full SSA IR optimization pipeline:
/// 1. ABI call-argument attachment
/// 2. Intra-block copy/constant propagation & algebraic folding
/// 3. Parameter discovery (ABI regs read before write)
/// 4. Dominator-tree SSA construction (Cooper-Harvey-Kennedy dominators + dominance frontiers + `Phi` nodes)
/// 5. Inter-block SSA copy/constant propagation, trivial `Phi` folding, and true SSA def-use DCE
pub fn optimize_ir(ir: &mut IrFunction) {
    attach_call_arguments(ir);
    propagate_and_fold_local(ir);
    recover_parameters(ir);
    construct_ssa(ir);
    optimize_ssa(ir);
}

pub fn abi_arg_regs(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Arch::AArch64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Arch::X86 => &[],
    }
}

/// Attaches live ABI argument registers written prior to each `Call` / `CallInd` so
/// call sites retain their arguments after dead-code elimination.
fn attach_call_arguments(ir: &mut IrFunction) {
    let args = ir.calling_conv.arg_regs();
    if args.is_empty() {
        return;
    }

    for blk in &mut ir.blocks {
        let mut written_args: FxHashMap<&str, u8> = FxHashMap::default();

        for op in &mut blk.ops {
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                let max_idx = args
                    .iter()
                    .enumerate()
                    .filter(|(_, &r)| written_args.contains_key(r))
                    .map(|(i, _)| i + 1)
                    .max()
                    .unwrap_or(0);

                for &reg in &args[..max_idx] {
                    let size = written_args.get(reg).copied().unwrap_or(8);
                    op.inputs.push(Varnode::reg(reg, size));
                }
                written_args.clear();
            } else if let Some(ref out) = op.output {
                if out.space == AddrSpace::Register {
                    if let Some(name) = out.name.as_deref() {
                        if let Some(&arg_reg) = args.iter().find(|&&a| a == name) {
                            written_args.insert(arg_reg, out.size);
                        }
                    }
                }
            }
        }
    }
}

/// Performs intra-block copy propagation, constant propagation, and algebraic simplification
/// before SSA construction (reduces noise before Phi placement).
fn propagate_and_fold_local(ir: &mut IrFunction) {
    let caller_saved = ir.calling_conv.caller_saved();

    for blk in &mut ir.blocks {
        let mut env: FxHashMap<OwnedKey, Varnode> = FxHashMap::default();

        for op in &mut blk.ops {
            let start_idx = usize::from(op.opcode == PcodeOpcode::Call);
            for inp in op.inputs.iter_mut().skip(start_idx) {
                if let Some(replacement) = resolve_env(&env, inp) {
                    *inp = replacement;
                }
            }

            simplify_op(op);

            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                for &reg in caller_saved {
                    let key = OwnedKey::reg(reg);
                    invalidate_key(&mut env, &key);
                }
                continue;
            }

            if let Some(ref out) = op.output {
                let out_key = OwnedKey::from_vn(out);
                invalidate_key(&mut env, &out_key);

                if op.opcode == PcodeOpcode::Copy && op.inputs.len() == 1 {
                    let src = &op.inputs[0];
                    if OwnedKey::from_vn(src) == out_key {
                        op.opcode = PcodeOpcode::Nop;
                        op.output = None;
                        op.inputs.clear();
                    } else if src.is_const() || src.is_temp() || src.is_register() {
                        env.insert(out_key, src.clone());
                    }
                }
            }
        }
    }
}

fn resolve_env(env: &FxHashMap<OwnedKey, Varnode>, vn: &Varnode) -> Option<Varnode> {
    if vn.is_const() || vn.space == AddrSpace::Ram {
        return None;
    }
    let mut cur = vn.clone();
    let mut changed = false;
    for _ in 0..4 {
        let key = OwnedKey::from_vn(&cur);
        match env.get(&key) {
            Some(next) if OwnedKey::from_vn(next) != key => {
                cur = next.clone();
                changed = true;
                if cur.is_const() {
                    break;
                }
            }
            _ => break,
        }
    }
    changed.then_some(cur)
}

fn invalidate_key(env: &mut FxHashMap<OwnedKey, Varnode>, key: &OwnedKey) {
    env.remove(key);
    env.retain(|_, v| OwnedKey::from_vn(v) != *key);
}

fn simplify_op(op: &mut PcodeOp) -> bool {
    if op.inputs.len() != 2 {
        return false;
    }
    let a = &op.inputs[0];
    let b = &op.inputs[1];

    // Constant folding on two constants.
    if a.is_const() && b.is_const() {
        let folded = match op.opcode {
            PcodeOpcode::IntAdd => Some(a.offset.wrapping_add(b.offset)),
            PcodeOpcode::IntSub => Some(a.offset.wrapping_sub(b.offset)),
            PcodeOpcode::IntMult => Some(a.offset.wrapping_mul(b.offset)),
            PcodeOpcode::IntAnd => Some(a.offset & b.offset),
            PcodeOpcode::IntOr => Some(a.offset | b.offset),
            PcodeOpcode::IntXor => Some(a.offset ^ b.offset),
            PcodeOpcode::IntLeft => Some(a.offset.wrapping_shl(b.offset as u32)),
            PcodeOpcode::IntRight => Some(((a.offset as u64).wrapping_shr(b.offset as u32)) as i64),
            PcodeOpcode::IntSRight => Some(a.offset.wrapping_shr(b.offset as u32)),
            _ => None,
        };
        if let Some(val) = folded {
            let sz = op.output.as_ref().map(|o| o.size).unwrap_or(a.size);
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![Varnode::constant(val, sz)];
            return true;
        }
    }

    // Algebraic identities with 0 / 1 / self.
    match op.opcode {
        PcodeOpcode::IntAdd | PcodeOpcode::IntOr | PcodeOpcode::IntXor
            if b.is_const() && b.offset == 0 =>
        {
            let lhs = a.clone();
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![lhs];
            true
        }
        PcodeOpcode::IntAdd | PcodeOpcode::IntOr | PcodeOpcode::IntXor
            if a.is_const() && a.offset == 0 =>
        {
            let rhs = b.clone();
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![rhs];
            true
        }
        PcodeOpcode::IntSub if b.is_const() && b.offset == 0 => {
            let lhs = a.clone();
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![lhs];
            true
        }
        PcodeOpcode::IntMult if b.is_const() && b.offset == 1 => {
            let lhs = a.clone();
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![lhs];
            true
        }
        PcodeOpcode::IntMult
            if (b.is_const() && b.offset == 0) || (a.is_const() && a.offset == 0) =>
        {
            let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![Varnode::constant(0, sz)];
            true
        }
        PcodeOpcode::IntAnd
            if (b.is_const() && b.offset == 0) || (a.is_const() && a.offset == 0) =>
        {
            let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![Varnode::constant(0, sz)];
            true
        }
        PcodeOpcode::IntXor | PcodeOpcode::IntSub
            if OwnedKey::from_vn(a) == OwnedKey::from_vn(b) && a.ssa_ver == b.ssa_ver =>
        {
            let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
            op.opcode = PcodeOpcode::Copy;
            op.inputs = vec![Varnode::constant(0, sz)];
            true
        }
        _ => false,
    }
}

/// Identifies ABI argument registers read before being written from function entry.
fn recover_parameters(ir: &mut IrFunction) {
    let args = ir.calling_conv.arg_regs();
    if args.is_empty() {
        return;
    }

    let mut written: FxHashSet<String> = FxHashSet::default();
    let mut live_in_args: FxHashSet<String> = FxHashSet::default();

    for blk in &ir.blocks {
        for op in &blk.ops {
            for inp in &op.inputs {
                if inp.space == AddrSpace::Register {
                    if let Some(ref name) = inp.name {
                        if args.contains(&name.as_str()) && !written.contains(name) {
                            live_in_args.insert(name.clone());
                        }
                    }
                }
            }
            if let Some(ref out) = op.output {
                if out.space == AddrSpace::Register {
                    if let Some(ref name) = out.name {
                        written.insert(name.clone());
                    }
                }
            }
        }
    }

    let max_param = args
        .iter()
        .enumerate()
        .filter(|(_, &r)| live_in_args.contains(r))
        .map(|(i, _)| i + 1)
        .max()
        .unwrap_or(0);

    ir.params = args[..max_param].iter().map(|s| (*s).to_string()).collect();
}

// ---------------------------------------------------------------------------
// Dominator-Tree SSA Construction (Cooper-Harvey-Kennedy)
// ---------------------------------------------------------------------------

struct DomInfo {
    entry: usize,
    rpo: Vec<usize>,
    preds: Vec<Vec<usize>>,
    succs: Vec<Vec<usize>>,
    dom_children: Vec<Vec<usize>>,
    frontiers: Vec<Vec<usize>>,
}

fn compute_dominators(ir: &IrFunction) -> DomInfo {
    let n = ir.blocks.len();
    let addr_to_idx: FxHashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let entry = addr_to_idx.get(&ir.entry).copied().unwrap_or(0);

    let mut succs = vec![Vec::new(); n];
    let mut preds = vec![Vec::new(); n];
    for (u, blk) in ir.blocks.iter().enumerate() {
        for &(target, _) in &blk.successors {
            if let Some(&v) = addr_to_idx.get(&target) {
                if !succs[u].contains(&v) {
                    succs[u].push(v);
                }
                if !preds[v].contains(&u) {
                    preds[v].push(u);
                }
            }
        }
    }

    // Compute Reverse Post-Order (RPO) reachable from `entry`.
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    if n > 0 {
        dfs_postorder(entry, &succs, &mut visited, &mut postorder);
    }
    postorder.reverse();
    let rpo = postorder;

    let mut rpo_num = vec![usize::MAX; n];
    for (pos, &b) in rpo.iter().enumerate() {
        rpo_num[b] = pos;
    }

    // Cooper-Harvey-Kennedy iterative dominator algorithm.
    let mut idom = vec![usize::MAX; n];
    if n > 0 {
        idom[entry] = entry;
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new_idom = usize::MAX;
            for &p in &preds[b] {
                if idom[p] != usize::MAX {
                    new_idom = if new_idom == usize::MAX {
                        p
                    } else {
                        intersect(p, new_idom, &idom, &rpo_num)
                    };
                }
            }
            if new_idom != usize::MAX && idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }

    // Build dominator tree children.
    let mut dom_children = vec![Vec::new(); n];
    for &b in rpo.iter().skip(1) {
        let parent = idom[b];
        if parent != usize::MAX && parent != b {
            dom_children[parent].push(b);
        }
    }

    // Compute dominance frontiers for join nodes.
    let mut frontiers = vec![Vec::new(); n];
    for &b in &rpo {
        let reachable_preds: Vec<usize> = preds[b]
            .iter()
            .copied()
            .filter(|&p| idom[p] != usize::MAX)
            .collect();
        if reachable_preds.len() < 2 {
            continue;
        }
        for p in reachable_preds {
            let mut runner = p;
            let mut guard = 0usize;
            while runner != idom[b] && runner != usize::MAX && guard <= n {
                if !frontiers[runner].contains(&b) {
                    frontiers[runner].push(b);
                }
                if runner == idom[runner] {
                    break;
                }
                runner = idom[runner];
                guard += 1;
            }
        }
    }

    DomInfo {
        entry,
        rpo,
        preds,
        succs,
        dom_children,
        frontiers,
    }
}

fn dfs_postorder(u: usize, succs: &[Vec<usize>], visited: &mut [bool], out: &mut Vec<usize>) {
    // Iterative DFS to avoid stack overflows on huge CFGs.
    let mut stack: Vec<(usize, usize)> = vec![(u, 0)];
    visited[u] = true;
    while let Some((node, idx)) = stack.last_mut() {
        let cur = *node;
        if *idx < succs[cur].len() {
            let next = succs[cur][*idx];
            *idx += 1;
            if !visited[next] {
                visited[next] = true;
                stack.push((next, 0));
            }
        } else {
            out.push(cur);
            stack.pop();
        }
    }
}

fn intersect(mut b1: usize, mut b2: usize, idom: &[usize], rpo_num: &[usize]) -> usize {
    while b1 != b2 {
        while rpo_num[b1] > rpo_num[b2] {
            b1 = idom[b1];
        }
        while rpo_num[b2] > rpo_num[b1] {
            b2 = idom[b2];
        }
    }
    b1
}

/// Constructs pruned/minimal SSA form by inserting `Phi` nodes on dominance frontiers
/// and renaming every definition and use along the dominator tree.
fn construct_ssa(ir: &mut IrFunction) {
    let n = ir.blocks.len();
    if n == 0 {
        return;
    }

    let dom = compute_dominators(ir);
    let reachable: FxHashSet<usize> = dom.rpo.iter().copied().collect();

    // 1. Collect defining blocks and prototype varnodes for every Register/Stack variable.
    let mut def_blocks: FxHashMap<OwnedKey, FxHashSet<usize>> = FxHashMap::default();
    let mut var_proto: FxHashMap<OwnedKey, Varnode> = FxHashMap::default();

    for &b in &dom.rpo {
        for op in &ir.blocks[b].ops {
            if let Some(ref out) = op.output {
                if is_ssa_phi_candidate(out) {
                    let key = OwnedKey::from_vn(out);
                    def_blocks.entry(key.clone()).or_default().insert(b);
                    var_proto.entry(key).or_insert_with(|| {
                        let mut p = out.clone();
                        p.ssa_ver = None;
                        p
                    });
                }
            }
        }
    }

    // 2. Insert Phi nodes along iterated dominance frontiers.
    // Record per-block list of (OwnedKey, Varnode) to prepend as Phi ops.
    let mut phi_vars: Vec<Vec<OwnedKey>> = vec![Vec::new(); n];
    for (var, defs) in &def_blocks {
        let mut has_phi: FxHashSet<usize> = FxHashSet::default();
        let mut in_worklist: FxHashSet<usize> = defs.clone();
        let mut worklist: VecDeque<usize> = defs.iter().copied().collect();

        while let Some(b) = worklist.pop_front() {
            for &y in &dom.frontiers[b] {
                if has_phi.insert(y) {
                    phi_vars[y].push(var.clone());
                    if in_worklist.insert(y) {
                        worklist.push_back(y);
                    }
                }
            }
        }
    }

    // Prepend Phi ops (one placeholder input per reachable predecessor).
    for &b in &dom.rpo {
        if phi_vars[b].is_empty() {
            continue;
        }
        // Sort deterministically by (space, offset, name) for reproducible IR output.
        phi_vars[b].sort();
        let pred_count = dom.preds[b].len();
        let blk_start = ir.blocks[b].start;
        let mut phis = Vec::with_capacity(phi_vars[b].len());
        for key in &phi_vars[b] {
            let proto = var_proto[key].clone();
            let inputs = vec![proto.clone(); pred_count];
            phis.push(PcodeOp::new(
                blk_start,
                0,
                PcodeOpcode::Phi,
                Some(proto),
                inputs,
            ));
        }
        let existing = std::mem::take(&mut ir.blocks[b].ops);
        phis.extend(existing);
        ir.blocks[b].ops = phis;
    }

    // 3. Dominator-tree SSA renaming.
    let mut next_ver: FxHashMap<OwnedKey, u32> = FxHashMap::default();
    let mut stacks: FxHashMap<OwnedKey, Vec<u32>> = FxHashMap::default();
    rename_dom_tree(dom.entry, ir, &dom, &mut next_ver, &mut stacks);

    // Also assign monotonic SSA versions to any unreachable/detached blocks so no varnode is unversioned.
    for b in 0..n {
        if reachable.contains(&b) {
            continue;
        }
        let mut local_cur: FxHashMap<OwnedKey, u32> = FxHashMap::default();
        for op in &mut ir.blocks[b].ops {
            for inp in &mut op.inputs {
                if is_versionable(inp) {
                    let key = OwnedKey::from_vn(inp);
                    let v = local_cur.get(&key).copied().unwrap_or(0);
                    inp.ssa_ver = Some(v);
                }
            }
            if let Some(ref mut out) = op.output {
                if is_versionable(out) {
                    let key = OwnedKey::from_vn(out);
                    let entry = next_ver.entry(key.clone()).or_insert(0);
                    *entry += 1;
                    out.ssa_ver = Some(*entry);
                    local_cur.insert(key, *entry);
                }
            }
        }
    }
}

fn rename_dom_tree(
    b: usize,
    ir: &mut IrFunction,
    dom: &DomInfo,
    next_ver: &mut FxHashMap<OwnedKey, u32>,
    stacks: &mut FxHashMap<OwnedKey, Vec<u32>>,
) {
    let mut pushed_keys: Vec<OwnedKey> = Vec::new();

    // Rename all ops in block `b`.
    for op in &mut ir.blocks[b].ops {
        if op.opcode != PcodeOpcode::Phi {
            for inp in &mut op.inputs {
                if is_versionable(inp) {
                    let key = OwnedKey::from_vn(inp);
                    let ver = stacks.get(&key).and_then(|s| s.last().copied()).unwrap_or(0);
                    inp.ssa_ver = Some(ver);
                }
            }
        }
        if let Some(ref mut out) = op.output {
            if is_versionable(out) {
                let key = OwnedKey::from_vn(out);
                let ver_slot = next_ver.entry(key.clone()).or_insert(0);
                *ver_slot += 1;
                let new_ver = *ver_slot;
                out.ssa_ver = Some(new_ver);
                stacks.entry(key.clone()).or_default().push(new_ver);
                pushed_keys.push(key);
            }
        }
    }

    // Fill Phi inputs in every CFG successor `succ` for the predecessor edge `b -> succ`.
    for &succ in &dom.succs[b] {
        let Some(pred_pos) = dom.preds[succ].iter().position(|&p| p == b) else {
            continue;
        };
        for op in &mut ir.blocks[succ].ops {
            if op.opcode != PcodeOpcode::Phi {
                break;
            }
            if let Some(inp) = op.inputs.get_mut(pred_pos) {
                let key = OwnedKey::from_vn(inp);
                let ver = stacks.get(&key).and_then(|s| s.last().copied()).unwrap_or(0);
                inp.ssa_ver = Some(ver);
            }
        }
    }

    // Recurse into dominator-tree children.
    for &child in &dom.dom_children[b] {
        rename_dom_tree(child, ir, dom, next_ver, stacks);
    }

    // Pop definitions made in `b`.
    for key in pushed_keys {
        if let Some(st) = stacks.get_mut(&key) {
            st.pop();
        }
    }
}

// ---------------------------------------------------------------------------
// Inter-Block SSA Optimization (Copy/Constant Prop, Trivial Phi, SSA DCE)
// ---------------------------------------------------------------------------

fn optimize_ssa(ir: &mut IrFunction) {
    for _iter in 0..8 {
        let mut changed = false;

        // 1. Fold trivial Phi nodes: `x_k = Phi(v, v, ...)` or `x_k = Phi(x_k, v)` -> `Copy(v)`.
        for blk in &mut ir.blocks {
            for op in &mut blk.ops {
                if op.opcode != PcodeOpcode::Phi {
                    continue;
                }
                let Some(ref out) = op.output else {
                    continue;
                };
                let out_ssa = SsaKey::from_vn(out);
                let mut unique: Option<Varnode> = None;
                let mut trivial = true;
                for inp in &op.inputs {
                    if !inp.is_const() && SsaKey::from_vn(inp) == out_ssa {
                        continue;
                    }
                    match &unique {
                        None => unique = Some(inp.clone()),
                        Some(prev) => {
                            let same = if prev.is_const() && inp.is_const() {
                                prev.offset == inp.offset
                            } else if !prev.is_const() && !inp.is_const() {
                                SsaKey::from_vn(prev) == SsaKey::from_vn(inp)
                            } else {
                                false
                            };
                            if !same {
                                trivial = false;
                                break;
                            }
                        }
                    }
                }
                if trivial {
                    if let Some(src) = unique {
                        op.opcode = PcodeOpcode::Copy;
                        op.inputs = vec![src];
                        changed = true;
                    } else {
                        op.opcode = PcodeOpcode::Nop;
                        op.output = None;
                        op.inputs.clear();
                        changed = true;
                    }
                }
            }
        }

        // 2. Collect global SSA copy/constant definitions across the entire function.
        let mut copy_map: FxHashMap<SsaKey, Varnode> = FxHashMap::default();
        for blk in &ir.blocks {
            for op in &blk.ops {
                if op.opcode == PcodeOpcode::Copy && op.inputs.len() == 1 {
                    if let Some(ref out) = op.output {
                        if is_versionable(out) {
                            let src = &op.inputs[0];
                            if src.is_const() || is_versionable(src) {
                                let out_k = SsaKey::from_vn(out);
                                if src.is_const() || SsaKey::from_vn(src) != out_k {
                                    copy_map.insert(out_k, src.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Propagate constants and copies inter-procedurally (across all blocks) and fold ops.
        if !copy_map.is_empty() {
            for blk in &mut ir.blocks {
                for op in &mut blk.ops {
                    let start_idx = usize::from(op.opcode == PcodeOpcode::Call);
                    for inp in op.inputs.iter_mut().skip(start_idx) {
                        if let Some(repl) = resolve_ssa_copy(&copy_map, inp) {
                            *inp = repl;
                            changed = true;
                        }
                    }
                    if simplify_op(op) {
                        changed = true;
                    }
                }
            }
        }

        // 4. Remove Nops.
        for blk in &mut ir.blocks {
            let before = blk.ops.len();
            blk.ops.retain(|op| op.opcode != PcodeOpcode::Nop);
            if blk.ops.len() != before {
                changed = true;
            }
        }

        // 5. True SSA def-use dead-code elimination (exact per-version liveness!).
        let mut used_ssa: FxHashSet<SsaKey> = FxHashSet::default();
        for blk in &ir.blocks {
            for op in &blk.ops {
                for inp in &op.inputs {
                    if is_versionable(inp) {
                        used_ssa.insert(SsaKey::from_vn(inp));
                    }
                }
            }
        }

        for blk in &mut ir.blocks {
            let before = blk.ops.len();
            blk.ops.retain(|op| {
                if op.opcode.has_side_effects() || op.opcode == PcodeOpcode::Unimplemented {
                    return true;
                }
                let Some(ref out) = op.output else {
                    return false;
                };
                if is_versionable(out) {
                    used_ssa.contains(&SsaKey::from_vn(out))
                } else {
                    true
                }
            });
            if blk.ops.len() != before {
                changed = true;
            }
        }

        if !changed {
            break;
        }
    }
}

fn resolve_ssa_copy(copy_map: &FxHashMap<SsaKey, Varnode>, vn: &Varnode) -> Option<Varnode> {
    if !is_versionable(vn) {
        return None;
    }
    let mut cur = vn.clone();
    let mut changed = false;
    for _ in 0..8 {
        if cur.is_const() || !is_versionable(&cur) {
            break;
        }
        let key = SsaKey::from_vn(&cur);
        match copy_map.get(&key) {
            Some(next) => {
                if !next.is_const() && SsaKey::from_vn(next) == key {
                    break;
                }
                cur = next.clone();
                changed = true;
            }
            None => break,
        }
    }
    changed.then_some(cur)
}

fn is_versionable(vn: &Varnode) -> bool {
    !vn.is_const() && vn.space != AddrSpace::Ram
}

fn is_ssa_phi_candidate(vn: &Varnode) -> bool {
    matches!(vn.space, AddrSpace::Register | AddrSpace::Stack)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct OwnedKey {
    space: u8,
    offset: i64,
    name: Option<String>,
}

impl OwnedKey {
    fn from_vn(vn: &Varnode) -> Self {
        Self {
            space: space_ord(vn.space),
            offset: vn.offset,
            name: vn.name.clone(),
        }
    }

    fn reg(name: &str) -> Self {
        Self {
            space: space_ord(AddrSpace::Register),
            offset: 0,
            name: Some(name.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SsaKey {
    base: OwnedKey,
    ver: Option<u32>,
}

impl SsaKey {
    fn from_vn(vn: &Varnode) -> Self {
        Self {
            base: OwnedKey::from_vn(vn),
            ver: vn.ssa_ver,
        }
    }
}

const fn space_ord(s: AddrSpace) -> u8 {
    match s {
        AddrSpace::Register => 0,
        AddrSpace::Stack => 1,
        AddrSpace::Unique => 2,
        AddrSpace::Const => 3,
        AddrSpace::Ram => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifter::{lift_function, lift_function_with_cc};
    use crate::pcode::CallingConvention;
    use chimera_core::{AnalysisOptions, LoadOptions, Project};

    #[test]
    fn folds_constants_recovers_params_and_eliminates_dead_code_x86_64() {
        // 0x1000: mov eax, edi     (89 f8)
        // 0x1002: add eax, 10      (83 c0 0a)
        // 0x1005: mov ecx, 99      (b9 63 00 00 00)  <- dead!
        // 0x100a: ret              (c3)
        let code = vec![0x89, 0xf8, 0x83, 0xc0, 0x0a, 0xb9, 0x63, 0x00, 0x00, 0x00, 0xc3];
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

        let mut ir = lift_function(func, Arch::X86_64);
        optimize_ir(&mut ir);

        assert_eq!(ir.params, vec!["rdi"]);
        // Dead `mov ecx, 99` must be eliminated.
        for op in &ir.blocks[0].ops {
            if let Some(ref out) = op.output {
                assert_ne!(out.name.as_deref(), Some("rcx"));
            }
        }
    }

    #[test]
    fn recovers_win64_calling_convention_parameters() {
        // Win64: add rcx, rdx (48 01 d1); mov rax, rcx (48 89 c8); ret (c3)
        let code = vec![0x48, 0x01, 0xd1, 0x48, 0x89, 0xc8, 0xc3];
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

        let mut ir = lift_function_with_cc(func, Arch::X86_64, CallingConvention::Win64);
        optimize_ir(&mut ir);
        assert_eq!(ir.params, vec!["rcx", "rdx"]);
    }

    #[test]
    fn inserts_phi_on_diamond_merge_and_propagates_interblock_constants() {
        // Diamond CFG where `eax` gets 10 on one branch and 20 on the other, merged at `ret`,
        // while `edx` gets constant 7 in entry and is used in merge block (`add eax, edx`).
        // 0x1000: mov edx, 7        (ba 07 00 00 00)
        // 0x1005: test edi, edi     (85 ff)
        // 0x1007: je 0x1010         (74 07)
        // 0x1009: mov eax, 10       (b8 0a 00 00 00)
        // 0x100e: jmp 0x1015        (eb 05)
        // 0x1010: mov eax, 20       (b8 14 00 00 00)
        // 0x1015: add eax, edx      (01 d0)
        // 0x1017: ret               (c3)
        let code = vec![
            0xba, 0x07, 0x00, 0x00, 0x00,
            0x85, 0xff,
            0x74, 0x07,
            0xb8, 0x0a, 0x00, 0x00, 0x00,
            0xeb, 0x05,
            0xb8, 0x14, 0x00, 0x00, 0x00,
            0x01, 0xd0,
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

        let mut ir = lift_function(func, Arch::X86_64);
        optimize_ir(&mut ir);

        let merge_blk = ir.blocks.iter().find(|b| b.start == 0x1015).unwrap();
        // A Phi node for `rax` must exist at the diamond merge block.
        assert!(
            merge_blk.ops.iter().any(|op| {
                op.opcode == PcodeOpcode::Phi
                    && op.output.as_ref().and_then(|o| o.name.as_deref()) == Some("rax")
            }),
            "expected Phi for rax in merge block:\n{}",
            ir.format_pcode()
        );
        // Inter-block constant propagation must substitute `7` into `add eax, edx` and kill dead `edx = 7`.
        let add_op = merge_blk
            .ops
            .iter()
            .find(|op| op.opcode == PcodeOpcode::IntAdd)
            .expect("expected IntAdd in merge block");
        assert!(
            add_op.inputs.iter().any(|v| v.is_const() && v.offset == 7),
            "expected inter-block constant 7 in IntAdd, got {add_op}"
        );
        assert!(
            !ir.blocks[0]
                .ops
                .iter()
                .any(|op| op.output.as_ref().and_then(|o| o.name.as_deref()) == Some("rdx")),
            "expected dead `rdx = 7` to be eliminated:\n{}",
            ir.format_pcode()
        );
    }
}
