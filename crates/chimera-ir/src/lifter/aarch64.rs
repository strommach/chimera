use chimera_core::{Arch, FlowKind, Instruction, PcRelHint};
use rustc_hash::FxHashMap;

use crate::lifter::{alloc_temp, build_condition_op, next_seq, CondCode, FlagOrigin, Lifter};
use crate::pcode::{PcodeOp, PcodeOpcode, Varnode};

/// P-Code lifter for AArch64 instructions.
pub struct AArch64Lifter {
    next_temp: u64,
    last_flag: Option<FlagOrigin>,
    adrp_pages: FxHashMap<String, u64>,
}

impl AArch64Lifter {
    pub fn new() -> Self {
        Self {
            next_temp: 1,
            last_flag: None,
            adrp_pages: FxHashMap::default(),
        }
    }
}

impl Default for AArch64Lifter {
    fn default() -> Self {
        Self::new()
    }
}

impl Lifter for AArch64Lifter {
    fn arch(&self) -> Arch {
        Arch::AArch64
    }

    fn begin_block(&mut self) {
        self.last_flag = None;
        self.adrp_pages.clear();
    }

    fn return_reg(&self) -> Varnode {
        Varnode::reg("x0", 8)
    }

    fn arg_regs(&self) -> &'static [&'static str] {
        &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    }

    fn lift_instruction(&mut self, insn: &Instruction) -> Vec<PcodeOp> {
        let mut ops = Vec::new();
        let mut seq = 0u16;
        let addr = insn.addr;
        let mnem = insn.mnemonic.as_str();
        let parts = split_operands(&insn.operands);

        // Handle ADRP directly using the structured PcRelHint.
        if let Some(PcRelHint::Adrp { dst_reg, page }) = &insn.pc_rel_hint {
            self.adrp_pages.insert(dst_reg.clone(), *page);
            ops.push(PcodeOp::new(
                addr,
                next_seq(&mut seq),
                PcodeOpcode::Copy,
                Some(Varnode::reg(dst_reg.clone(), 8)),
                vec![Varnode::constant(*page as i64, 8)],
            ));
            return ops;
        }

        // Resolve ADRP + ADD into direct constant address copy.
        if let Some(PcRelHint::AddImm {
            dst_reg,
            src_reg,
            imm,
        }) = &insn.pc_rel_hint
        {
            if let Some(&page) = self.adrp_pages.get(src_reg) {
                let resolved = page.wrapping_add(*imm);
                self.adrp_pages.remove(dst_reg);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::Copy,
                    Some(Varnode::reg(dst_reg.clone(), 8)),
                    vec![Varnode::constant(resolved as i64, 8)],
                ));
                return ops;
            }
        }

        match mnem {
            "nop" | "pacibsp" | "paciasp" | "autibsp" | "autiasp" | "bti" => {}

            "mov" | "movz" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    // Elide frame pointer setup `mov x29, sp` / `mov sp, x29`.
                    if is_arm_frame_reg(&dst) && is_arm_frame_reg(&src) {
                        return ops;
                    }
                    if let Some(ref name) = dst.name {
                        self.adrp_pages.remove(name);
                    }
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Copy,
                        Some(dst),
                        vec![src],
                    ));
                }
            }

            "movn" | "mvn" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntBitNot,
                        Some(dst),
                        vec![src],
                    ));
                }
            }

            "neg" | "negs" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntNegate,
                        Some(dst.clone()),
                        vec![src],
                    ));
                    if mnem == "negs" {
                        self.last_flag = Some(FlagOrigin::ZeroCheck(dst));
                    }
                }
            }

            "adr" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let target = insn
                        .data_refs
                        .first()
                        .copied()
                        .map(|a| Varnode::constant(a as i64, 8))
                        .unwrap_or_else(|| parse_atom(parts[1]));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Copy,
                        Some(dst),
                        vec![target],
                    ));
                }
            }

            "add" | "adds" | "sub" | "subs" | "mul" | "sdiv" | "udiv" | "and" | "ands" | "orr"
            | "eor" | "lsl" | "lsr" | "asr" => {
                if parts.len() >= 3 {
                    let dst = parse_atom(parts[0]);
                    // Elide stack frame reserve/teardown `sub sp, sp, #N` / `add sp, sp, #N`.
                    if is_arm_frame_reg(&dst) && matches!(mnem, "add" | "sub") {
                        return ops;
                    }
                    let lhs = parse_atom(parts[1]);
                    let rhs = parse_shifted_operand(&parts[2..], addr, &mut seq, &mut self.next_temp, &mut ops);
                    let opcode = match mnem {
                        "add" | "adds" => PcodeOpcode::IntAdd,
                        "sub" | "subs" => PcodeOpcode::IntSub,
                        "mul" => PcodeOpcode::IntMult,
                        "sdiv" => PcodeOpcode::IntSDiv,
                        "udiv" => PcodeOpcode::IntUDiv,
                        "and" | "ands" => PcodeOpcode::IntAnd,
                        "orr" => PcodeOpcode::IntOr,
                        "eor" => PcodeOpcode::IntXor,
                        "lsl" => PcodeOpcode::IntLeft,
                        "lsr" => PcodeOpcode::IntRight,
                        "asr" => PcodeOpcode::IntSRight,
                        _ => unreachable!(),
                    };

                    if let Some(ref name) = dst.name {
                        self.adrp_pages.remove(name);
                    }

                    // If destination is `xzr` (constant 0), it's a flag-only compare (`subs xzr, a, b`).
                    if dst.is_const() && mnem == "subs" {
                        self.last_flag = Some(FlagOrigin::Compare(lhs, rhs));
                    } else if dst.is_const() && mnem == "ands" {
                        self.last_flag = Some(FlagOrigin::Test(lhs, rhs));
                    } else {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            opcode,
                            Some(dst.clone()),
                            vec![lhs.clone(), rhs.clone()],
                        ));
                        if matches!(mnem, "adds" | "subs" | "ands") {
                            self.last_flag = Some(FlagOrigin::ZeroCheck(dst));
                        }
                    }
                }
            }

            "movk" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let imm = parse_imm(parts[1]).unwrap_or(0) as u64 & 0xffff;
                    let shift = parts
                        .get(2)
                        .and_then(|s| s.trim().to_ascii_lowercase().strip_prefix("lsl ").and_then(parse_imm))
                        .unwrap_or(0) as u32;
                    let clear_mask = !(0xffffu64.wrapping_shl(shift));
                    let cleared = alloc_temp(&mut self.next_temp, dst.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntAnd,
                        Some(cleared.clone()),
                        vec![dst.clone(), Varnode::constant(clear_mask as i64, dst.size)],
                    ));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntOr,
                        Some(dst),
                        vec![
                            cleared,
                            Varnode::constant(imm.wrapping_shl(shift) as i64, 8),
                        ],
                    ));
                }
            }

            "bic" | "bics" | "orn" | "eon" => {
                if parts.len() >= 3 {
                    let dst = parse_atom(parts[0]);
                    let lhs = parse_atom(parts[1]);
                    let rhs =
                        parse_shifted_operand(&parts[2..], addr, &mut seq, &mut self.next_temp, &mut ops);
                    let inv = alloc_temp(&mut self.next_temp, rhs.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntBitNot,
                        Some(inv.clone()),
                        vec![rhs],
                    ));
                    let opcode = match mnem {
                        "bic" | "bics" => PcodeOpcode::IntAnd,
                        "orn" => PcodeOpcode::IntOr,
                        _ => PcodeOpcode::IntXor,
                    };
                    if let Some(ref name) = dst.name {
                        self.adrp_pages.remove(name);
                    }
                    if dst.is_const() && mnem == "bics" {
                        self.last_flag = Some(FlagOrigin::Test(lhs, inv));
                    } else {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            opcode,
                            Some(dst.clone()),
                            vec![lhs, inv],
                        ));
                        if mnem == "bics" {
                            self.last_flag = Some(FlagOrigin::ZeroCheck(dst));
                        }
                    }
                }
            }

            "msub" => {
                // msub rd, rn, rm, ra -> rd = ra - rn * rm
                if parts.len() >= 4 {
                    let dst = parse_atom(parts[0]);
                    let rn = parse_atom(parts[1]);
                    let rm = parse_atom(parts[2]);
                    let ra = parse_atom(parts[3]);
                    let prod = alloc_temp(&mut self.next_temp, dst.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntMult,
                        Some(prod.clone()),
                        vec![rn, rm],
                    ));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntSub,
                        Some(dst),
                        vec![ra, prod],
                    ));
                }
            }

            "ubfx" | "sbfx" => {
                // ubfx/sbfx rd, rn, #lsb, #width
                if parts.len() >= 4 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    let lsb = parse_imm(parts[2]).unwrap_or(0);
                    let width = parse_imm(parts[3]).unwrap_or(8).clamp(1, 63) as u32;
                    let shifted = if lsb != 0 {
                        let t = alloc_temp(&mut self.next_temp, src.size);
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            if mnem == "sbfx" {
                                PcodeOpcode::IntSRight
                            } else {
                                PcodeOpcode::IntRight
                            },
                            Some(t.clone()),
                            vec![src, Varnode::constant(lsb, 8)],
                        ));
                        t
                    } else {
                        src
                    };
                    let mask = ((1u64 << width) - 1) as i64;
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntAnd,
                        Some(dst),
                        vec![shifted, Varnode::constant(mask, 8)],
                    ));
                }
            }

            "madd" => {
                // madd rd, rn, rm, ra -> rd = rn * rm + ra
                if parts.len() >= 4 {
                    let dst = parse_atom(parts[0]);
                    let rn = parse_atom(parts[1]);
                    let rm = parse_atom(parts[2]);
                    let ra = parse_atom(parts[3]);
                    let prod = alloc_temp(&mut self.next_temp, dst.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntMult,
                        Some(prod.clone()),
                        vec![rn, rm],
                    ));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntAdd,
                        Some(dst),
                        vec![prod, ra],
                    ));
                }
            }

            "sxtw" | "sxth" | "sxtb" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntSExt,
                        Some(dst),
                        vec![src],
                    ));
                }
            }
            "uxtw" | "uxth" | "uxtb" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntZExt,
                        Some(dst),
                        vec![src],
                    ));
                }
            }

            "ldr" | "ldrb" | "ldrh" | "ldrsw" | "ldrsh" | "ldrsb" | "ldur" | "ldurb" | "ldurh"
            | "ldursw" | "ldursh" | "ldursb" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    if is_arm_callee_saved(&dst) && parts[1].contains("sp") {
                        return ops;
                    }
                    let mem_size = match mnem {
                        "ldrb" | "ldrsb" | "ldurb" | "ldursb" => 1,
                        "ldrh" | "ldrsh" | "ldurh" | "ldursh" => 2,
                        "ldrsw" | "ldursw" => 4,
                        _ => dst.size,
                    };
                    if let Some(PcRelHint::MemBaseDisp { base_reg, disp }) = &insn.pc_rel_hint {
                        if let Some(&page) = self.adrp_pages.get(base_reg) {
                            let resolved = page.wrapping_add_signed(*disp);
                            ops.push(PcodeOp::new(
                                addr,
                                next_seq(&mut seq),
                                PcodeOpcode::Load,
                                Some(dst),
                                vec![Varnode::constant(resolved as i64, 8)],
                            ));
                            return ops;
                        }
                    }
                    let mem_str = parts[1..].join(", ");
                    if let Some(stack_vn) = parse_arm_stack_mem(&mem_str, mem_size) {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::Copy,
                            Some(dst),
                            vec![stack_vn],
                        ));
                    } else if let Some(addr_vn) =
                        parse_arm_mem_addr(&mem_str, addr, &mut seq, &mut self.next_temp, &mut ops)
                    {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::Load,
                            Some(dst),
                            vec![addr_vn],
                        ));
                    }
                }
            }

            "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" => {
                if parts.len() >= 2 {
                    let mut src = parse_atom(parts[0]);
                    let mem_str = parts[1..].join(", ");
                    if is_arm_callee_saved(&src) && mem_str.contains("sp") {
                        return ops;
                    }
                    let mem_size = match mnem {
                        "strb" | "sturb" => 1,
                        "strh" | "sturh" => 2,
                        _ => src.size,
                    };
                    src.size = mem_size;
                    if let Some(stack_vn) = parse_arm_stack_mem(&mem_str, mem_size) {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::Copy,
                            Some(stack_vn),
                            vec![src],
                        ));
                    } else if let Some(addr_vn) =
                        parse_arm_mem_addr(&mem_str, addr, &mut seq, &mut self.next_temp, &mut ops)
                    {
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::Store,
                            None,
                            vec![addr_vn, src],
                        ));
                    }
                }
            }

            // Elide standard ARM64 prologue/epilogue callee-saved spills (`stp x29, x30, [sp, ...]`),
            // but lift non-prologue pair stores/loads (e.g., struct zeroing `stp xzr, xzr, [x21]`).
            "stp" => {
                if parts.len() >= 3 {
                    let r1 = parse_atom(parts[0]);
                    let r2 = parse_atom(parts[1]);
                    let mem_str = parts[2..].join(", ");
                    if mem_str.contains("sp") && (is_arm_callee_saved(&r1) || is_arm_callee_saved(&r2)) {
                        return ops;
                    }
                    let elem_sz = r1.size;
                    if let Some(stack1) = parse_arm_stack_mem(&mem_str, elem_sz) {
                        let stack2 = Varnode::stack(stack1.offset + elem_sz as i64, elem_sz);
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Copy, Some(stack1), vec![r1]));
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Copy, Some(stack2), vec![r2]));
                    } else if let Some(addr1) =
                        parse_arm_mem_addr(&mem_str, addr, &mut seq, &mut self.next_temp, &mut ops)
                    {
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Store, None, vec![addr1.clone(), r1]));
                        let addr2 = alloc_temp(&mut self.next_temp, 8);
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::IntAdd,
                            Some(addr2.clone()),
                            vec![addr1, Varnode::constant(elem_sz as i64, 8)],
                        ));
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Store, None, vec![addr2, r2]));
                    }
                }
            }
            "ldp" => {
                if parts.len() >= 3 {
                    let r1 = parse_atom(parts[0]);
                    let r2 = parse_atom(parts[1]);
                    let mem_str = parts[2..].join(", ");
                    if mem_str.contains("sp") && (is_arm_callee_saved(&r1) || is_arm_callee_saved(&r2)) {
                        return ops;
                    }
                    let elem_sz = r1.size;
                    if let Some(stack1) = parse_arm_stack_mem(&mem_str, elem_sz) {
                        let stack2 = Varnode::stack(stack1.offset + elem_sz as i64, elem_sz);
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Copy, Some(r1), vec![stack1]));
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Copy, Some(r2), vec![stack2]));
                    } else if let Some(addr1) =
                        parse_arm_mem_addr(&mem_str, addr, &mut seq, &mut self.next_temp, &mut ops)
                    {
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Load, Some(r1), vec![addr1.clone()]));
                        let addr2 = alloc_temp(&mut self.next_temp, 8);
                        ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::IntAdd,
                            Some(addr2.clone()),
                            vec![addr1, Varnode::constant(elem_sz as i64, 8)],
                        ));
                        ops.push(PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Load, Some(r2), vec![addr2]));
                    }
                }
            }

            "cmp" => {
                if parts.len() >= 2 {
                    let lhs = parse_atom(parts[0]);
                    let rhs = parse_atom(parts[1]);
                    self.last_flag = Some(FlagOrigin::Compare(lhs, rhs));
                }
            }
            "cmn" => {
                if parts.len() >= 2 {
                    let lhs = parse_atom(parts[0]);
                    let rhs = parse_atom(parts[1]);
                    let neg = alloc_temp(&mut self.next_temp, rhs.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntNegate,
                        Some(neg.clone()),
                        vec![rhs],
                    ));
                    self.last_flag = Some(FlagOrigin::Compare(lhs, neg));
                }
            }
            "tst" => {
                if parts.len() >= 2 {
                    let lhs = parse_atom(parts[0]);
                    let rhs = parse_atom(parts[1]);
                    self.last_flag = Some(FlagOrigin::Test(lhs, rhs));
                }
            }

            "csel" | "csinc" | "csinv" | "csneg" => {
                if parts.len() >= 4 {
                    let dst = parse_atom(parts[0]);
                    let t_val = parse_atom(parts[1]);
                    let raw_f = parse_atom(parts[2]);
                    let cond = arm64_cond(parts[3]).unwrap_or(CondCode::Ne);
                    let (cond_ops, cond_vn) = build_condition_op(
                        addr,
                        &mut seq,
                        &mut self.next_temp,
                        self.last_flag.as_ref(),
                        cond,
                    );
                    ops.extend(cond_ops);
                    let f_val = match mnem {
                        "csinc" => {
                            let t = alloc_temp(&mut self.next_temp, raw_f.size);
                            ops.push(PcodeOp::new(
                                addr,
                                next_seq(&mut seq),
                                PcodeOpcode::IntAdd,
                                Some(t.clone()),
                                vec![raw_f, Varnode::constant(1, dst.size)],
                            ));
                            t
                        }
                        "csinv" => {
                            let t = alloc_temp(&mut self.next_temp, raw_f.size);
                            ops.push(PcodeOp::new(
                                addr,
                                next_seq(&mut seq),
                                PcodeOpcode::IntBitNot,
                                Some(t.clone()),
                                vec![raw_f],
                            ));
                            t
                        }
                        "csneg" => {
                            let t = alloc_temp(&mut self.next_temp, raw_f.size);
                            ops.push(PcodeOp::new(
                                addr,
                                next_seq(&mut seq),
                                PcodeOpcode::IntNegate,
                                Some(t.clone()),
                                vec![raw_f],
                            ));
                            t
                        }
                        _ => raw_f,
                    };
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Select,
                        Some(dst),
                        vec![cond_vn, t_val, f_val],
                    ));
                }
            }

            "cinc" | "cinv" | "cneg" => {
                if parts.len() >= 3 {
                    let dst = parse_atom(parts[0]);
                    let src = parse_atom(parts[1]);
                    let cond = arm64_cond(parts[2]).unwrap_or(CondCode::Ne);
                    let (cond_ops, cond_vn) = build_condition_op(
                        addr,
                        &mut seq,
                        &mut self.next_temp,
                        self.last_flag.as_ref(),
                        cond,
                    );
                    ops.extend(cond_ops);
                    let alt = alloc_temp(&mut self.next_temp, src.size);
                    match mnem {
                        "cinc" => ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::IntAdd,
                            Some(alt.clone()),
                            vec![src.clone(), Varnode::constant(1, dst.size)],
                        )),
                        "cinv" => ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::IntBitNot,
                            Some(alt.clone()),
                            vec![src.clone()],
                        )),
                        _ => ops.push(PcodeOp::new(
                            addr,
                            next_seq(&mut seq),
                            PcodeOpcode::IntNegate,
                            Some(alt.clone()),
                            vec![src.clone()],
                        )),
                    }
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Select,
                        Some(dst),
                        vec![cond_vn, alt, src],
                    ));
                }
            }

            "cset" => {
                if parts.len() >= 2 {
                    let dst = parse_atom(parts[0]);
                    let cond = arm64_cond(parts[1]).unwrap_or(CondCode::Ne);
                    let (cond_ops, cond_vn) = build_condition_op(
                        addr,
                        &mut seq,
                        &mut self.next_temp,
                        self.last_flag.as_ref(),
                        cond,
                    );
                    ops.extend(cond_ops);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Copy,
                        Some(dst),
                        vec![cond_vn],
                    ));
                }
            }

            "cbz" | "cbnz" => {
                if let FlowKind::ConditionalBranch(target) = insn.flow {
                    let reg = parts.first().map(|s| parse_atom(s)).unwrap_or_else(|| Varnode::reg("x0", 8));
                    let opcode = if mnem == "cbz" {
                        PcodeOpcode::IntEqual
                    } else {
                        PcodeOpcode::IntNotEqual
                    };
                    let cond_vn = alloc_temp(&mut self.next_temp, 1);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        opcode,
                        Some(cond_vn.clone()),
                        vec![reg.clone(), Varnode::constant(0, reg.size)],
                    ));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(target as i64, 8), cond_vn],
                    ));
                }
            }

            "tbz" | "tbnz" => {
                if let FlowKind::ConditionalBranch(target) = insn.flow {
                    let reg = parts.first().map(|s| parse_atom(s)).unwrap_or_else(|| Varnode::reg("x0", 8));
                    let bit = parts.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
                    let mask = 1i64.wrapping_shl(bit as u32);
                    let masked = alloc_temp(&mut self.next_temp, reg.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntAnd,
                        Some(masked.clone()),
                        vec![reg.clone(), Varnode::constant(mask, reg.size)],
                    ));
                    let cond_vn = alloc_temp(&mut self.next_temp, 1);
                    let op = if mnem == "tbz" {
                        PcodeOpcode::IntEqual
                    } else {
                        PcodeOpcode::IntNotEqual
                    };
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        op,
                        Some(cond_vn.clone()),
                        vec![masked, Varnode::constant(0, reg.size)],
                    ));
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(target as i64, 8), cond_vn],
                    ));
                }
            }

            _ if mnem.starts_with("b.") => {
                if let FlowKind::ConditionalBranch(target) = insn.flow {
                    let suffix = &mnem[2..];
                    let cond = arm64_cond(suffix).unwrap_or(CondCode::Ne);
                    let (cond_ops, cond_vn) = build_condition_op(
                        addr,
                        &mut seq,
                        &mut self.next_temp,
                        self.last_flag.as_ref(),
                        cond,
                    );
                    ops.extend(cond_ops);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(target as i64, 8), cond_vn],
                    ));
                }
            }

            "b" => {
                if let FlowKind::UnconditionalBranch(target) = insn.flow {
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(target as i64, 8)],
                    ));
                }
            }

            "bl" => {
                if let FlowKind::Call(target) = insn.flow {
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Call,
                        Some(self.return_reg()),
                        vec![Varnode::constant(target as i64, 8)],
                    ));
                }
                self.last_flag = None;
                self.adrp_pages.clear();
            }

            _ if mnem.starts_with("blr") => {
                let target = parts.first().map(|s| parse_atom(s)).unwrap_or_else(|| Varnode::reg("x8", 8));
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::CallInd,
                    Some(self.return_reg()),
                    vec![target],
                ));
                self.last_flag = None;
                self.adrp_pages.clear();
            }

            "br" | "braa" | "brab" | "braaz" | "brabz" => {
                let target = parts.first().map(|s| parse_atom(s)).unwrap_or_else(|| Varnode::reg("x16", 8));
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::BranchInd,
                    None,
                    vec![target],
                ));
            }

            "ret" | "retaa" | "retab" | "eret" => {
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::Return,
                    None,
                    vec![self.return_reg()],
                ));
            }

            _ => {
                let mut op = PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::Unimplemented,
                    None,
                    vec![],
                );
                op.note = Some(format!("{} {}", insn.mnemonic, insn.operands).trim().to_string());
                ops.push(op);
            }
        }

        ops
    }
}

/// Splits Capstone operand strings while keeping bracketed `[base, #off]` expressions intact.
fn split_operands(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let tok = s[start..idx].trim();
                if !tok.is_empty() {
                    parts.push(tok);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim().trim_start_matches('#');
    if let Some(neg) = t.strip_prefix('-') {
        let mag = if let Some(hex) = neg.strip_prefix("0x").or_else(|| neg.strip_prefix("0X")) {
            i64::from_str_radix(hex, 16).ok()?
        } else {
            neg.parse::<i64>().ok()?
        };
        Some(-mag)
    } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else {
        t.parse::<i64>().ok()
    }
}

fn parse_atom(tok: &str) -> Varnode {
    let t = tok.trim();
    if let Some(val) = parse_imm(t) {
        return Varnode::constant(val, 8);
    }
    let lower = t.to_ascii_lowercase();
    match lower.as_str() {
        "xzr" => Varnode::constant(0, 8),
        "wzr" => Varnode::constant(0, 4),
        "fp" => Varnode::reg("x29", 8),
        "lr" => Varnode::reg("x30", 8),
        "sp" | "wsp" => Varnode::reg("sp", 8),
        _ => {
            if let Some(rest) = lower.strip_prefix('w') {
                if rest.chars().all(|c| c.is_ascii_digit()) && !rest.is_empty() {
                    return Varnode::reg(format!("x{rest}"), 4);
                }
            }
            Varnode::reg(lower, 8)
        }
    }
}

fn parse_shifted_operand(
    slice: &[&str],
    addr: u64,
    seq: &mut u16,
    next_temp: &mut u64,
    ops: &mut Vec<PcodeOp>,
) -> Varnode {
    let base = parse_atom(slice[0]);
    if slice.len() >= 2 {
        let shift_tok = slice[1].trim().to_ascii_lowercase();
        let (op_opt, amt_str) = if let Some(r) = shift_tok.strip_prefix("lsl ") {
            (Some(PcodeOpcode::IntLeft), r)
        } else if let Some(r) = shift_tok.strip_prefix("lsr ") {
            (Some(PcodeOpcode::IntRight), r)
        } else if let Some(r) = shift_tok.strip_prefix("asr ") {
            (Some(PcodeOpcode::IntSRight), r)
        } else {
            (None, "")
        };
        if let (Some(opcode), Some(amt)) = (op_opt, parse_imm(amt_str)) {
            if amt != 0 {
                let t = alloc_temp(next_temp, base.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    opcode,
                    Some(t.clone()),
                    vec![base, Varnode::constant(amt, 8)],
                ));
                return t;
            }
        }
    }
    base
}

fn parse_arm_stack_mem(mem: &str, size: u8) -> Option<Varnode> {
    let trimmed = mem.trim().trim_end_matches('!');
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let fields: Vec<&str> = inner.split(',').map(str::trim).collect();
    let base = fields.first()?.to_ascii_lowercase();
    if matches!(base.as_str(), "sp" | "x29" | "fp") {
        let disp = fields.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
        return Some(Varnode::stack(disp, size));
    }
    None
}

fn parse_arm_mem_addr(
    mem: &str,
    addr: u64,
    seq: &mut u16,
    next_temp: &mut u64,
    ops: &mut Vec<PcodeOp>,
) -> Option<Varnode> {
    let trimmed = mem.trim().trim_end_matches('!');
    if let Some(imm) = parse_imm(trimmed) {
        return Some(Varnode::constant(imm, 8));
    }
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let fields: Vec<&str> = inner.split(',').map(str::trim).collect();
    let base = parse_atom(fields.first()?);
    if fields.len() == 1 {
        return Some(base);
    }
    let off = parse_atom(fields[1]);
    if off.is_const() && off.offset == 0 {
        return Some(base);
    }
    let t = alloc_temp(next_temp, 8);
    ops.push(PcodeOp::new(
        addr,
        next_seq(seq),
        PcodeOpcode::IntAdd,
        Some(t.clone()),
        vec![base, off],
    ));
    Some(t)
}

fn is_arm_frame_reg(vn: &Varnode) -> bool {
    matches!(vn.name.as_deref(), Some("sp" | "x29" | "x30"))
}

fn is_arm_callee_saved(vn: &Varnode) -> bool {
    matches!(
        vn.name.as_deref(),
        Some("x19" | "x20" | "x21" | "x22" | "x23" | "x24" | "x25" | "x26" | "x27" | "x28" | "x29" | "x30")
    )
}

fn arm64_cond(c: &str) -> Option<CondCode> {
    match c.trim().to_ascii_lowercase().as_str() {
        "eq" => Some(CondCode::Eq),
        "ne" => Some(CondCode::Ne),
        "lt" => Some(CondCode::SLt),
        "le" => Some(CondCode::SLe),
        "gt" => Some(CondCode::SGt),
        "ge" => Some(CondCode::SGe),
        "lo" | "cc" => Some(CondCode::ULt),
        "ls" => Some(CondCode::ULe),
        "hi" => Some(CondCode::UGt),
        "hs" | "cs" => Some(CondCode::UGe),
        "mi" => Some(CondCode::Neg),
        "pl" => Some(CondCode::NonNeg),
        _ => None,
    }
}
