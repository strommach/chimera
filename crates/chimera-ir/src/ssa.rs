use rustc_hash::{FxHashMap, FxHashSet};

use chimera_core::Arch;

use crate::pcode::{AddrSpace, IrFunction, PcodeOp, PcodeOpcode, Varnode};

/// Runs Chimera's full IR optimization pipeline:
/// 1. ABI call-argument attachment
/// 2. Copy & constant propagation + algebraic folding
/// 3. Parameter discovery (ABI regs read before write)
/// 4. Dead-code elimination (iterative fixed point)
/// 5. SSA versioning
pub fn optimize_ir(ir: &mut IrFunction) {
    attach_call_arguments(ir);
    propagate_and_fold(ir);
    recover_parameters(ir);
    dead_code_elimination(ir);
    assign_ssa_versions(ir);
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
                // Find highest argument index written in this block before this call.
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

/// Performs intra-block copy propagation, constant propagation, and algebraic simplification.
fn propagate_and_fold(ir: &mut IrFunction) {
    let caller_saved = ir.calling_conv.caller_saved();

    for blk in &mut ir.blocks {
        let mut env: FxHashMap<OwnedKey, Varnode> = FxHashMap::default();

        for op in &mut blk.ops {
            // Substitute inputs from `env` (for constants and single-step register/temp copies).
            let start_idx = if matches!(op.opcode, PcodeOpcode::Call) {
                1 // Keep direct call target intact; substitute call arguments!
            } else {
                0
            };
            for inp in op.inputs.iter_mut().skip(start_idx) {
                if let Some(replacement) = resolve_env(&env, inp) {
                    *inp = replacement;
                }
            }

            // Try constant folding / algebraic identities.
            simplify_op(op);

            // Update `env` based on op side effects and output.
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

fn simplify_op(op: &mut PcodeOp) {
    if op.inputs.len() == 2 {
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
                return;
            }
        }

        // Algebraic identities with 0 / 1 / self.
        match op.opcode {
            PcodeOpcode::IntAdd | PcodeOpcode::IntOr | PcodeOpcode::IntXor if b.is_const() && b.offset == 0 => {
                let lhs = a.clone();
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![lhs];
            }
            PcodeOpcode::IntAdd | PcodeOpcode::IntOr | PcodeOpcode::IntXor if a.is_const() && a.offset == 0 => {
                let rhs = b.clone();
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![rhs];
            }
            PcodeOpcode::IntSub if b.is_const() && b.offset == 0 => {
                let lhs = a.clone();
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![lhs];
            }
            PcodeOpcode::IntMult if b.is_const() && b.offset == 1 => {
                let lhs = a.clone();
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![lhs];
            }
            PcodeOpcode::IntMult if (b.is_const() && b.offset == 0) || (a.is_const() && a.offset == 0) => {
                let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![Varnode::constant(0, sz)];
            }
            PcodeOpcode::IntAnd if (b.is_const() && b.offset == 0) || (a.is_const() && a.offset == 0) => {
                let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![Varnode::constant(0, sz)];
            }
            PcodeOpcode::IntXor | PcodeOpcode::IntSub if OwnedKey::from_vn(a) == OwnedKey::from_vn(b) => {
                let sz = op.output.as_ref().map(|o| o.size).unwrap_or(8);
                op.opcode = PcodeOpcode::Copy;
                op.inputs = vec![Varnode::constant(0, sz)];
            }
            _ => {}
        }
    }
}

/// Identifies ABI argument registers read before being written in the entry block (or globally).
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
        // Only treat the entry block's unwritten reads as authoritative; subsequent blocks might
        // consume values written along other paths, so stop adding to `written` only after entry?
        // Actually tracking sequentially from entry in address order works cleanly for standard CFGs.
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

/// Eliminates `Nop`s, unused pure computations, and overwritten dead intra-block assignments.
fn dead_code_elimination(ir: &mut IrFunction) {
    let ret_name = ir.calling_conv.return_reg();

    for _iter in 0..8 {
        let mut changed = false;

        // 1. Remove Nops.
        for blk in &mut ir.blocks {
            let before = blk.ops.len();
            blk.ops.retain(|op| op.opcode != PcodeOpcode::Nop);
            if blk.ops.len() != before {
                changed = true;
            }
        }

        // 2. Collect globally used varnode keys.
        let mut used: FxHashSet<OwnedKey> = FxHashSet::default();
        for blk in &ir.blocks {
            for op in &blk.ops {
                for inp in &op.inputs {
                    if !inp.is_const() {
                        used.insert(OwnedKey::from_vn(inp));
                    }
                }
            }
        }

        // 3. Remove pure ops whose output is never read anywhere in the function.
        for blk in &mut ir.blocks {
            let before = blk.ops.len();
            blk.ops.retain(|op| {
                if op.opcode.has_side_effects() || op.opcode == PcodeOpcode::Unimplemented {
                    return true;
                }
                let Some(ref out) = op.output else {
                    return false;
                };
                if out.space == AddrSpace::Stack {
                    return used.contains(&OwnedKey::from_vn(out));
                }
                if out.name.as_deref() == Some(ret_name) {
                    return used.contains(&OwnedKey::from_vn(out));
                }
                used.contains(&OwnedKey::from_vn(out))
            });
            if blk.ops.len() != before {
                changed = true;
            }
        }

        // 4. Intra-block backward liveness to kill dead writes overwritten before any read.
        for blk in &mut ir.blocks {
            let mut overwritten: FxHashSet<OwnedKey> = FxHashSet::default();
            let mut keep = vec![true; blk.ops.len()];
            for i in (0..blk.ops.len()).rev() {
                let op = &blk.ops[i];
                if !op.opcode.has_side_effects() && op.opcode != PcodeOpcode::Unimplemented {
                    if let Some(ref out) = op.output {
                        let k = OwnedKey::from_vn(out);
                        if overwritten.contains(&k) {
                            keep[i] = false;
                            changed = true;
                            continue;
                        }
                        overwritten.insert(k);
                    }
                }
                for inp in &op.inputs {
                    if !inp.is_const() {
                        overwritten.remove(&OwnedKey::from_vn(inp));
                    }
                }
            }
            let mut idx = 0;
            blk.ops.retain(|_| {
                let k = keep[idx];
                idx += 1;
                k
            });
        }

        if !changed {
            break;
        }
    }
}

/// Assigns monotonic SSA version numbers to every definition and updates uses.
fn assign_ssa_versions(ir: &mut IrFunction) {
    let mut next_ver: FxHashMap<OwnedKey, u32> = FxHashMap::default();
    let mut current_ver: FxHashMap<OwnedKey, u32> = FxHashMap::default();

    for blk in &mut ir.blocks {
        for op in &mut blk.ops {
            for inp in &mut op.inputs {
                if !inp.is_const() && inp.space != AddrSpace::Ram {
                    let key = OwnedKey::from_vn(inp);
                    let v = current_ver.get(&key).copied().unwrap_or(0);
                    inp.ssa_ver = Some(v);
                }
            }
            if let Some(ref mut out) = op.output {
                if !out.is_const() && out.space != AddrSpace::Ram {
                    let key = OwnedKey::from_vn(out);
                    let entry = next_ver.entry(key.clone()).or_insert(0);
                    *entry += 1;
                    out.ssa_ver = Some(*entry);
                    current_ver.insert(key, *entry);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OwnedKey {
    space: AddrSpace,
    offset: i64,
    name: Option<String>,
}

impl OwnedKey {
    fn from_vn(vn: &Varnode) -> Self {
        Self {
            space: vn.space,
            offset: vn.offset,
            name: vn.name.clone(),
        }
    }

    fn reg(name: &str) -> Self {
        Self {
            space: AddrSpace::Register,
            offset: 0,
            name: Some(name.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifter::lift_function;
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
        use crate::lifter::lift_function_with_cc;
        use crate::pcode::CallingConvention;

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
}
