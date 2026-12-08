use chimera_core::{Arch, Instruction};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

use crate::lifter::{alloc_temp, build_condition_op, next_seq, CondCode, FlagOrigin, Lifter};
use crate::pcode::{PcodeOp, PcodeOpcode, Varnode};

/// P-Code lifter for x86 / x86_64 powered by `iced-x86` structured operand decoding.
pub struct X86Lifter {
    arch: Arch,
    bitness: u32,
    next_temp: u64,
    last_flag: Option<FlagOrigin>,
}

impl X86Lifter {
    pub fn new(arch: Arch) -> Self {
        let bitness = match arch {
            Arch::X86 => 32,
            _ => 64,
        };
        Self {
            arch,
            bitness,
            next_temp: 1,
            last_flag: None,
        }
    }

    fn ptr_size(&self) -> u8 {
        self.arch.pointer_size() as u8
    }

    fn read_operand(
        &mut self,
        insn: &iced_x86::Instruction,
        op_idx: u32,
        addr: u64,
        seq: &mut u16,
        ops: &mut Vec<PcodeOp>,
    ) -> Varnode {
        match insn.op_kind(op_idx) {
            OpKind::Register => reg_varnode(insn.op_register(op_idx)),
            OpKind::Immediate8 => Varnode::constant(insn.immediate8() as i8 as i64, 1),
            OpKind::Immediate8to16 => Varnode::constant(insn.immediate8to16() as i64, 2),
            OpKind::Immediate8to32 => Varnode::constant(insn.immediate8to32() as i64, 4),
            OpKind::Immediate8to64 => Varnode::constant(insn.immediate8to64(), 8),
            OpKind::Immediate16 => Varnode::constant(insn.immediate16() as i16 as i64, 2),
            OpKind::Immediate32 => Varnode::constant(insn.immediate32() as i32 as i64, 4),
            OpKind::Immediate32to64 => Varnode::constant(insn.immediate32to64(), 8),
            OpKind::Immediate64 => Varnode::constant(insn.immediate64() as i64, 8),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Varnode::constant(insn.near_branch_target() as i64, self.ptr_size())
            }
            OpKind::Memory => {
                let mem_size = mem_size_bytes(insn).max(1);
                if let Some(stack_vn) = self.try_stack_slot(insn, mem_size) {
                    return stack_vn;
                }
                let addr_vn = self.compute_mem_addr(insn, addr, seq, ops);
                let dst = alloc_temp(&mut self.next_temp, mem_size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::Load,
                    Some(dst.clone()),
                    vec![addr_vn],
                ));
                dst
            }
            _ => Varnode::constant(0, self.ptr_size()),
        }
    }

    fn write_operand(
        &mut self,
        insn: &iced_x86::Instruction,
        op_idx: u32,
        value: Varnode,
        addr: u64,
        seq: &mut u16,
        ops: &mut Vec<PcodeOp>,
    ) {
        match insn.op_kind(op_idx) {
            OpKind::Register => {
                let dst = reg_varnode(insn.op_register(op_idx));
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::Copy,
                    Some(dst),
                    vec![value],
                ));
            }
            OpKind::Memory => {
                let mem_size = mem_size_bytes(insn).max(1);
                if let Some(stack_vn) = self.try_stack_slot(insn, mem_size) {
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(seq),
                        PcodeOpcode::Copy,
                        Some(stack_vn),
                        vec![value],
                    ));
                    return;
                }
                let addr_vn = self.compute_mem_addr(insn, addr, seq, ops);
                let mut stored = value;
                stored.size = mem_size;
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::Store,
                    None,
                    vec![addr_vn, stored],
                ));
            }
            _ => {}
        }
    }

    fn try_stack_slot(&self, insn: &iced_x86::Instruction, size: u8) -> Option<Varnode> {
        let base = insn.memory_base();
        let index = insn.memory_index();
        if index == Register::None
            && matches!(
                base,
                Register::RBP | Register::EBP | Register::RSP | Register::ESP
            )
        {
            let disp = insn.memory_displacement64() as i64;
            return Some(Varnode::stack(disp, size));
        }
        None
    }

    fn compute_mem_addr(
        &mut self,
        insn: &iced_x86::Instruction,
        addr: u64,
        seq: &mut u16,
        ops: &mut Vec<PcodeOp>,
    ) -> Varnode {
        let psize = self.ptr_size();
        if insn.is_ip_rel_memory_operand() {
            return Varnode::constant(insn.ip_rel_memory_address() as i64, psize);
        }

        let base = insn.memory_base();
        let index = insn.memory_index();
        let scale = insn.memory_index_scale() as i64;
        let disp = insn.memory_displacement64() as i64;

        let mut acc: Option<Varnode> = if base != Register::None {
            Some(reg_varnode(base))
        } else {
            None
        };

        if index != Register::None {
            let idx_vn = reg_varnode(index);
            let scaled = if scale > 1 {
                let t = alloc_temp(&mut self.next_temp, psize);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::IntMult,
                    Some(t.clone()),
                    vec![idx_vn, Varnode::constant(scale, psize)],
                ));
                t
            } else {
                idx_vn
            };
            acc = match acc {
                Some(prev) => {
                    let t = alloc_temp(&mut self.next_temp, psize);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(seq),
                        PcodeOpcode::IntAdd,
                        Some(t.clone()),
                        vec![prev, scaled],
                    ));
                    Some(t)
                }
                None => Some(scaled),
            };
        }

        match acc {
            Some(prev) if disp != 0 => {
                let t = alloc_temp(&mut self.next_temp, psize);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(seq),
                    PcodeOpcode::IntAdd,
                    Some(t.clone()),
                    vec![prev, Varnode::constant(disp, psize)],
                ));
                t
            }
            Some(prev) => prev,
            None => Varnode::constant(disp, psize),
        }
    }

    fn lift_binary_alu(
        &mut self,
        insn: &iced_x86::Instruction,
        opcode: PcodeOpcode,
        addr: u64,
        seq: &mut u16,
        ops: &mut Vec<PcodeOp>,
    ) {
        let lhs = self.read_operand(insn, 0, addr, seq, ops);
        let rhs = self.read_operand(insn, 1, addr, seq, ops);
        let result = if opcode == PcodeOpcode::IntXor && lhs.base_key() == rhs.base_key() {
            Varnode::constant(0, lhs.size)
        } else {
            let t = alloc_temp(&mut self.next_temp, lhs.size);
            ops.push(PcodeOp::new(
                addr,
                next_seq(seq),
                opcode,
                Some(t.clone()),
                vec![lhs.clone(), rhs],
            ));
            t
        };

        self.write_operand(insn, 0, result.clone(), addr, seq, ops);
        if insn.op_kind(0) == OpKind::Register {
            let dst = reg_varnode(insn.op_register(0));
            if !is_stack_or_frame_reg(&dst) {
                self.last_flag = Some(FlagOrigin::ZeroCheck(dst));
            }
        }
    }
}

impl Lifter for X86Lifter {
    fn arch(&self) -> Arch {
        self.arch
    }

    fn begin_block(&mut self) {
        self.last_flag = None;
    }

    fn return_reg(&self) -> Varnode {
        Varnode::reg("rax", self.ptr_size())
    }

    fn arg_regs(&self) -> &'static [&'static str] {
        match self.arch {
            Arch::X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            _ => &[],
        }
    }

    fn lift_instruction(&mut self, insn: &Instruction) -> Vec<PcodeOp> {
        let mut ops = Vec::new();
        let mut seq = 0u16;
        let addr = insn.addr;

        let mut decoder = Decoder::with_ip(self.bitness, &insn.bytes, addr, DecoderOptions::NONE);
        let decoded = decoder.decode();
        if decoded.is_invalid() {
            let mut op = PcodeOp::new(addr, 0, PcodeOpcode::Unimplemented, None, vec![]);
            op.note = Some(format!("{} {}", insn.mnemonic, insn.operands));
            ops.push(op);
            return ops;
        }

        match decoded.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => {
                // Omit no-ops to keep IR crisp.
            }

            // Stack frame boilerplate: keep IR clean by eliding standard push/pop/leave noise.
            Mnemonic::Push | Mnemonic::Pop | Mnemonic::Leave => {}

            Mnemonic::Mov => {
                let src = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                // Ignore `mov rbp, rsp` / `mov rsp, rbp` frame setup noise.
                if decoded.op_kind(0) == OpKind::Register && decoded.op_kind(1) == OpKind::Register
                {
                    let d = reg_varnode(decoded.op_register(0));
                    if is_stack_or_frame_reg(&d) && is_stack_or_frame_reg(&src) {
                        return ops;
                    }
                }
                self.write_operand(&decoded, 0, src, addr, &mut seq, &mut ops);
            }

            Mnemonic::Movzx => {
                let src = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                let dst_size = op_width(&decoded, 0, self.ptr_size());
                let t = alloc_temp(&mut self.next_temp, dst_size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntZExt,
                    Some(t.clone()),
                    vec![src],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
            }

            Mnemonic::Movsx | Mnemonic::Movsxd => {
                let src = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                let dst_size = op_width(&decoded, 0, self.ptr_size());
                let t = alloc_temp(&mut self.next_temp, dst_size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntSExt,
                    Some(t.clone()),
                    vec![src],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
            }

            Mnemonic::Cdqe | Mnemonic::Cdq | Mnemonic::Cqo => {
                // Sign extension of eax->rax; value preserved in unified `rax`.
            }

            Mnemonic::Lea => {
                let eff_addr = self.compute_mem_addr(&decoded, addr, &mut seq, &mut ops);
                self.write_operand(&decoded, 0, eff_addr, addr, &mut seq, &mut ops);
            }

            Mnemonic::Add | Mnemonic::Adc => {
                // Elide `add rsp, imm` stack teardown.
                if decoded.op_kind(0) == OpKind::Register
                    && is_stack_or_frame_reg(&reg_varnode(decoded.op_register(0)))
                {
                    return ops;
                }
                self.lift_binary_alu(&decoded, PcodeOpcode::IntAdd, addr, &mut seq, &mut ops);
            }
            Mnemonic::Sub | Mnemonic::Sbb => {
                if decoded.op_kind(0) == OpKind::Register
                    && is_stack_or_frame_reg(&reg_varnode(decoded.op_register(0)))
                {
                    return ops;
                }
                self.lift_binary_alu(&decoded, PcodeOpcode::IntSub, addr, &mut seq, &mut ops);
            }
            Mnemonic::Div | Mnemonic::Idiv => {
                let divisor = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let sz = divisor.size;
                let dividend = Varnode::reg("rax", sz);
                let opcode = if decoded.mnemonic() == Mnemonic::Idiv {
                    PcodeOpcode::IntSDiv
                } else {
                    PcodeOpcode::IntUDiv
                };
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    opcode,
                    Some(Varnode::reg("rax", sz)),
                    vec![dividend, divisor],
                ));
            }
            Mnemonic::Xchg => {
                let a = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let b = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                if a.base_key() != b.base_key() {
                    let tmp = alloc_temp(&mut self.next_temp, a.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Copy,
                        Some(tmp.clone()),
                        vec![a],
                    ));
                    self.write_operand(&decoded, 0, b, addr, &mut seq, &mut ops);
                    self.write_operand(&decoded, 1, tmp, addr, &mut seq, &mut ops);
                }
            }
            Mnemonic::Bt => {
                let base = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let bit = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                let mask = alloc_temp(&mut self.next_temp, base.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntLeft,
                    Some(mask.clone()),
                    vec![Varnode::constant(1, base.size), bit],
                ));
                self.last_flag = Some(FlagOrigin::Test(base, mask));
            }
            Mnemonic::Imul => {
                if decoded.op_count() == 3 {
                    let lhs = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                    let rhs = self.read_operand(&decoded, 2, addr, &mut seq, &mut ops);
                    let t = alloc_temp(&mut self.next_temp, lhs.size);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::IntMult,
                        Some(t.clone()),
                        vec![lhs, rhs],
                    ));
                    self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
                } else if decoded.op_count() == 2 {
                    self.lift_binary_alu(&decoded, PcodeOpcode::IntMult, addr, &mut seq, &mut ops);
                }
            }
            Mnemonic::And => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntAnd, addr, &mut seq, &mut ops);
            }
            Mnemonic::Or => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntOr, addr, &mut seq, &mut ops);
            }
            Mnemonic::Xor => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntXor, addr, &mut seq, &mut ops);
            }
            Mnemonic::Shl | Mnemonic::Sal => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntLeft, addr, &mut seq, &mut ops);
            }
            Mnemonic::Shr => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntRight, addr, &mut seq, &mut ops);
            }
            Mnemonic::Sar => {
                self.lift_binary_alu(&decoded, PcodeOpcode::IntSRight, addr, &mut seq, &mut ops);
            }

            Mnemonic::Inc => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let t = alloc_temp(&mut self.next_temp, lhs.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntAdd,
                    Some(t.clone()),
                    vec![lhs.clone(), Varnode::constant(1, lhs.size)],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
                if decoded.op_kind(0) == OpKind::Register {
                    self.last_flag = Some(FlagOrigin::ZeroCheck(reg_varnode(decoded.op_register(0))));
                }
            }
            Mnemonic::Dec => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let t = alloc_temp(&mut self.next_temp, lhs.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntSub,
                    Some(t.clone()),
                    vec![lhs.clone(), Varnode::constant(1, lhs.size)],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
                if decoded.op_kind(0) == OpKind::Register {
                    self.last_flag = Some(FlagOrigin::ZeroCheck(reg_varnode(decoded.op_register(0))));
                }
            }
            Mnemonic::Neg => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let t = alloc_temp(&mut self.next_temp, lhs.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntNegate,
                    Some(t.clone()),
                    vec![lhs],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
            }
            Mnemonic::Not => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let t = alloc_temp(&mut self.next_temp, lhs.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::IntBitNot,
                    Some(t.clone()),
                    vec![lhs],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
            }

            Mnemonic::Cmp => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let rhs = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                self.last_flag = Some(FlagOrigin::Compare(lhs, rhs));
            }
            Mnemonic::Test => {
                let lhs = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let rhs = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                self.last_flag = Some(FlagOrigin::Test(lhs, rhs));
            }

            m if x86_jcc_cond(m).is_some() => {
                let cond = x86_jcc_cond(m).unwrap();
                let (cond_ops, cond_vn) = build_condition_op(
                    addr,
                    &mut seq,
                    &mut self.next_temp,
                    self.last_flag.as_ref(),
                    cond,
                );
                ops.extend(cond_ops);
                let target = Varnode::constant(decoded.near_branch_target() as i64, self.ptr_size());
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::CBranch,
                    None,
                    vec![target, cond_vn],
                ));
            }

            m if x86_cmov_cond(m).is_some() => {
                let cond = x86_cmov_cond(m).unwrap();
                let (cond_ops, cond_vn) = build_condition_op(
                    addr,
                    &mut seq,
                    &mut self.next_temp,
                    self.last_flag.as_ref(),
                    cond,
                );
                ops.extend(cond_ops);
                let cur_val = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                let src_val = self.read_operand(&decoded, 1, addr, &mut seq, &mut ops);
                let t = alloc_temp(&mut self.next_temp, cur_val.size);
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::Select,
                    Some(t.clone()),
                    vec![cond_vn, src_val, cur_val],
                ));
                self.write_operand(&decoded, 0, t, addr, &mut seq, &mut ops);
            }

            m if x86_setcc_cond(m).is_some() => {
                let cond = x86_setcc_cond(m).unwrap();
                let (cond_ops, cond_vn) = build_condition_op(
                    addr,
                    &mut seq,
                    &mut self.next_temp,
                    self.last_flag.as_ref(),
                    cond,
                );
                ops.extend(cond_ops);
                self.write_operand(&decoded, 0, cond_vn, addr, &mut seq, &mut ops);
            }

            Mnemonic::Jmp => {
                let target = decoded.near_branch_target();
                if target != 0 {
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(target as i64, self.ptr_size())],
                    ));
                } else {
                    let target_vn = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::BranchInd,
                        None,
                        vec![target_vn],
                    ));
                }
            }

            Mnemonic::Call => {
                let target = decoded.near_branch_target();
                let ret_reg = self.return_reg();
                if target != 0 {
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::Call,
                        Some(ret_reg),
                        vec![Varnode::constant(target as i64, self.ptr_size())],
                    ));
                } else {
                    let target_vn = self.read_operand(&decoded, 0, addr, &mut seq, &mut ops);
                    ops.push(PcodeOp::new(
                        addr,
                        next_seq(&mut seq),
                        PcodeOpcode::CallInd,
                        Some(ret_reg),
                        vec![target_vn],
                    ));
                }
                self.last_flag = None;
            }

            Mnemonic::Ret => {
                ops.push(PcodeOp::new(
                    addr,
                    next_seq(&mut seq),
                    PcodeOpcode::Return,
                    None,
                    vec![self.return_reg()],
                ));
            }

            _ => {
                let mut op = PcodeOp::new(addr, next_seq(&mut seq), PcodeOpcode::Unimplemented, None, vec![]);
                op.note = Some(format!("{} {}", insn.mnemonic, insn.operands).trim().to_string());
                ops.push(op);
            }
        }

        ops
    }
}

fn is_stack_or_frame_reg(vn: &Varnode) -> bool {
    matches!(vn.name.as_deref(), Some("rsp" | "rbp"))
}

fn reg_varnode(reg: Register) -> Varnode {
    let full = reg.full_register();
    let size = reg.size().clamp(1, 8) as u8;
    let name = match full {
        Register::RAX => "rax",
        Register::RBX => "rbx",
        Register::RCX => "rcx",
        Register::RDX => "rdx",
        Register::RSI => "rsi",
        Register::RDI => "rdi",
        Register::RBP => "rbp",
        Register::RSP => "rsp",
        Register::R8 => "r8",
        Register::R9 => "r9",
        Register::R10 => "r10",
        Register::R11 => "r11",
        Register::R12 => "r12",
        Register::R13 => "r13",
        Register::R14 => "r14",
        Register::R15 => "r15",
        _ => return Varnode::reg(format!("{reg:?}").to_ascii_lowercase(), size),
    };
    Varnode::reg(name, size)
}

fn op_width(insn: &iced_x86::Instruction, op_idx: u32, default: u8) -> u8 {
    match insn.op_kind(op_idx) {
        OpKind::Register => insn.op_register(op_idx).size().clamp(1, 8) as u8,
        OpKind::Memory => mem_size_bytes(insn).max(1),
        _ => default,
    }
}

fn mem_size_bytes(insn: &iced_x86::Instruction) -> u8 {
    insn.memory_size().size().clamp(1, 8) as u8
}

fn x86_jcc_cond(m: Mnemonic) -> Option<CondCode> {
    match m {
        Mnemonic::Je => Some(CondCode::Eq),
        Mnemonic::Jne => Some(CondCode::Ne),
        Mnemonic::Jl => Some(CondCode::SLt),
        Mnemonic::Jle => Some(CondCode::SLe),
        Mnemonic::Jg => Some(CondCode::SGt),
        Mnemonic::Jge => Some(CondCode::SGe),
        Mnemonic::Jb => Some(CondCode::ULt),
        Mnemonic::Jbe => Some(CondCode::ULe),
        Mnemonic::Ja => Some(CondCode::UGt),
        Mnemonic::Jae => Some(CondCode::UGe),
        Mnemonic::Js => Some(CondCode::Neg),
        Mnemonic::Jns => Some(CondCode::NonNeg),
        _ => None,
    }
}

fn x86_cmov_cond(m: Mnemonic) -> Option<CondCode> {
    match m {
        Mnemonic::Cmove => Some(CondCode::Eq),
        Mnemonic::Cmovne => Some(CondCode::Ne),
        Mnemonic::Cmovl => Some(CondCode::SLt),
        Mnemonic::Cmovle => Some(CondCode::SLe),
        Mnemonic::Cmovg => Some(CondCode::SGt),
        Mnemonic::Cmovge => Some(CondCode::SGe),
        Mnemonic::Cmovb => Some(CondCode::ULt),
        Mnemonic::Cmovbe => Some(CondCode::ULe),
        Mnemonic::Cmova => Some(CondCode::UGt),
        Mnemonic::Cmovae => Some(CondCode::UGe),
        Mnemonic::Cmovs => Some(CondCode::Neg),
        Mnemonic::Cmovns => Some(CondCode::NonNeg),
        _ => None,
    }
}

fn x86_setcc_cond(m: Mnemonic) -> Option<CondCode> {
    match m {
        Mnemonic::Sete => Some(CondCode::Eq),
        Mnemonic::Setne => Some(CondCode::Ne),
        Mnemonic::Setl => Some(CondCode::SLt),
        Mnemonic::Setle => Some(CondCode::SLe),
        Mnemonic::Setg => Some(CondCode::SGt),
        Mnemonic::Setge => Some(CondCode::SGe),
        Mnemonic::Setb => Some(CondCode::ULt),
        Mnemonic::Setbe => Some(CondCode::ULe),
        Mnemonic::Seta => Some(CondCode::UGt),
        Mnemonic::Setae => Some(CondCode::UGe),
        _ => None,
    }
}
