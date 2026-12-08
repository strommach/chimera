pub mod aarch64;
pub mod x86;

use std::collections::BTreeMap;

use chimera_core::{Arch, BinaryFormat, Function, Instruction};

use crate::pcode::{
    AddrSpace, CallingConvention, IrBlock, IrFunction, LocalVar, PcodeOp, PcodeOpcode, Varnode,
};

/// Tracks the most recent flag-producing comparison inside a basic block so conditional
/// branches (`jcc`, `b.cond`, `csel`) lift directly to high-level boolean expressions.
#[derive(Debug, Clone)]
pub enum FlagOrigin {
    /// Result of `cmp lhs, rhs` or `subs ..., lhs, rhs`.
    Compare(Varnode, Varnode),
    /// Result of `test lhs, rhs` or `tst lhs, rhs`.
    Test(Varnode, Varnode),
    /// Implicit comparison against zero (e.g., `dec reg`, `and`, `add`, `sub`).
    ZeroCheck(Varnode),
}

/// Architecture-specific machine-instruction to P-Code lifter.
pub trait Lifter {
    fn arch(&self) -> Arch;
    fn begin_block(&mut self);
    fn lift_instruction(&mut self, insn: &Instruction) -> Vec<PcodeOp>;
    fn return_reg(&self) -> Varnode;
    fn arg_regs(&self) -> &'static [&'static str];
}

pub fn create_lifter(arch: Arch) -> Box<dyn Lifter> {
    match arch {
        Arch::X86 => Box::new(x86::X86Lifter::new(Arch::X86)),
        Arch::X86_64 => Box::new(x86::X86Lifter::new(Arch::X86_64)),
        Arch::AArch64 => Box::new(aarch64::AArch64Lifter::new()),
    }
}

/// Lifts an entire [`Function`] CFG into a P-Code [`IrFunction`] using the default calling
/// convention for `arch`.
pub fn lift_function(func: &Function, arch: Arch) -> IrFunction {
    lift_function_with_cc(
        func,
        arch,
        CallingConvention::for_binary(BinaryFormat::Raw, arch),
    )
}

/// Lifts an entire [`Function`] CFG into a P-Code [`IrFunction`] with an explicit calling convention.
pub fn lift_function_with_cc(
    func: &Function,
    arch: Arch,
    calling_conv: CallingConvention,
) -> IrFunction {
    let mut lifter = create_lifter(arch);
    let mut blocks = Vec::with_capacity(func.blocks.len());
    let mut local_map: BTreeMap<i64, LocalVar> = BTreeMap::new();

    for blk in &func.blocks {
        lifter.begin_block();
        let mut ops = Vec::with_capacity(blk.instructions.len() * 2);
        for insn in &blk.instructions {
            let lifted = lifter.lift_instruction(insn);
            for op in &lifted {
                if let Some(ref out) = op.output {
                    record_stack_var(out, &mut local_map);
                }
                for inp in &op.inputs {
                    record_stack_var(inp, &mut local_map);
                }
            }
            ops.extend(lifted);
        }
        blocks.push(IrBlock {
            start: blk.start,
            end: blk.end,
            ops,
            successors: blk.successors.clone(),
            predecessors: blk.predecessors.clone(),
        });
    }

    IrFunction {
        entry: func.entry,
        name: func.name.clone(),
        arch,
        calling_conv,
        blocks,
        params: Vec::new(),
        locals: local_map.into_values().collect(),
    }
}

fn record_stack_var(vn: &Varnode, locals: &mut BTreeMap<i64, LocalVar>) {
    if vn.space == AddrSpace::Stack {
        locals.entry(vn.offset).or_insert_with(|| LocalVar {
            name: vn
                .name
                .clone()
                .unwrap_or_else(|| format!("var_{:x}", vn.offset.unsigned_abs())),
            stack_offset: vn.offset,
            size: vn.size,
        });
    }
}

/// Helper building a comparison op from a [`FlagOrigin`] and standard condition predicate.
pub(crate) fn build_condition_op(
    addr: u64,
    seq: &mut u16,
    next_temp: &mut u64,
    flag: Option<&FlagOrigin>,
    cond: CondCode,
) -> (Vec<PcodeOp>, Varnode) {
    let mut ops = Vec::new();
    let (lhs, rhs) = match flag {
        Some(FlagOrigin::Compare(l, r)) => (l.clone(), r.clone()),
        Some(FlagOrigin::Test(l, r)) => {
            if l.base_key() == r.base_key() {
                (l.clone(), Varnode::constant(0, l.size))
            } else {
                let t = alloc_temp(next_temp, l.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::IntAnd,
                    Some(t.clone()),
                    vec![l.clone(), r.clone()],
                ));
                (t, Varnode::constant(0, l.size))
            }
        }
        Some(FlagOrigin::ZeroCheck(v)) => (v.clone(), Varnode::constant(0, v.size)),
        None => (Varnode::reg("flags", 1), Varnode::constant(0, 1)),
    };

    let (opcode, a, b) = match cond {
        CondCode::Eq => (PcodeOpcode::IntEqual, lhs, rhs),
        CondCode::Ne => (PcodeOpcode::IntNotEqual, lhs, rhs),
        CondCode::SLt => (PcodeOpcode::IntSLess, lhs, rhs),
        CondCode::SLe => (PcodeOpcode::IntSLessEqual, lhs, rhs),
        CondCode::SGt => (PcodeOpcode::IntSLess, rhs, lhs),
        CondCode::SGe => (PcodeOpcode::IntSLessEqual, rhs, lhs),
        CondCode::ULt => (PcodeOpcode::IntLess, lhs, rhs),
        CondCode::ULe => (PcodeOpcode::IntLessEqual, lhs, rhs),
        CondCode::UGt => (PcodeOpcode::IntLess, rhs, lhs),
        CondCode::UGe => (PcodeOpcode::IntLessEqual, rhs, lhs),
        CondCode::Neg => (PcodeOpcode::IntSLess, lhs, Varnode::constant(0, rhs.size)),
        CondCode::NonNeg => (PcodeOpcode::IntSLessEqual, Varnode::constant(0, rhs.size), lhs),
    };

    let cond_vn = alloc_temp(next_temp, 1);
    ops.push(PcodeOp::new(
        addr,
        next_seq(seq),
        opcode,
        Some(cond_vn.clone()),
        vec![a, b],
    ));
    (ops, cond_vn)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CondCode {
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    Neg,
    NonNeg,
}

pub(crate) fn alloc_temp(next_temp: &mut u64, size: u8) -> Varnode {
    let id = *next_temp;
    *next_temp += 1;
    Varnode::temp(id, size)
}

pub(crate) fn next_seq(seq: &mut u16) -> u16 {
    let cur = *seq;
    *seq = seq.saturating_add(1);
    cur
}
