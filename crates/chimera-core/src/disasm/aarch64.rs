use capstone::arch::arm64::{Arm64CC, Arm64Insn, Arm64OperandType};
use capstone::arch::BuildsCapstone;
use capstone::prelude::*;

use crate::disasm::{Disassembler, FlowKind, Instruction, PcRelHint};
use crate::error::{ChimeraError, Result};
use crate::types::{Addr, Arch};

/// AArch64 disassembler powered by `capstone`.
pub struct AArch64Disassembler {
    cs: Capstone,
}

impl AArch64Disassembler {
    pub fn new() -> Result<Self> {
        let cs = Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .detail(true)
            .build()
            .map_err(|e| ChimeraError::Disassembly {
                addr: 0,
                message: format!("failed to initialize capstone arm64: {e}"),
            })?;
        Ok(Self { cs })
    }
}

impl Disassembler for AArch64Disassembler {
    fn arch(&self) -> Arch {
        Arch::AArch64
    }

    fn decode_one(&self, bytes: &[u8], addr: Addr) -> Result<Instruction> {
        if bytes.len() < 4 {
            return Err(ChimeraError::Disassembly {
                addr,
                message: "fewer than 4 bytes available for AArch64 instruction".into(),
            });
        }

        let insns = self
            .cs
            .disasm_count(&bytes[..4], addr, 1)
            .map_err(|e| ChimeraError::Disassembly {
                addr,
                message: e.to_string(),
            })?;

        let insn = insns.first().ok_or_else(|| ChimeraError::Disassembly {
            addr,
            message: "invalid AArch64 instruction".into(),
        })?;

        let mnemonic = insn.mnemonic().unwrap_or("").to_string();
        let operands = insn.op_str().unwrap_or("").to_string();
        let raw = insn.bytes().to_vec();

        let (flow, data_refs, pc_rel_hint) = self.inspect_detail(insn, &mnemonic);

        Ok(Instruction {
            addr,
            bytes: raw,
            mnemonic,
            operands,
            flow,
            data_refs,
            pc_rel_hint,
        })
    }
}

impl AArch64Disassembler {
    fn inspect_detail(
        &self,
        insn: &capstone::Insn<'_>,
        mnemonic: &str,
    ) -> (FlowKind, Vec<Addr>, Option<PcRelHint>) {
        let mut data_refs = Vec::new();
        let mut pc_rel_hint = None;

        let Ok(detail) = self.cs.insn_detail(insn) else {
            return (FlowKind::Next, data_refs, pc_rel_hint);
        };
        let arch_detail = detail.arch_detail();
        let Some(arm64) = arch_detail.arm64() else {
            return (FlowKind::Next, data_refs, pc_rel_hint);
        };

        let insn_id = insn.id().0;
        let ops: Vec<_> = arm64.operands().collect();

        let last_imm = || -> Option<Addr> {
            ops.iter().rev().find_map(|op| match op.op_type {
                Arm64OperandType::Imm(v) => Some(v as Addr),
                _ => None,
            })
        };

        let reg_name = |reg_id: capstone::RegId| -> Option<String> {
            self.cs.reg_name(reg_id).map(normalize_arm64_reg)
        };

        // Extract PC-relative data references and ADRP/ADD/LDR hints.
        if insn_id == Arm64Insn::ARM64_INS_ADRP as u32 {
            if ops.len() >= 2 {
                if let (Arm64OperandType::Reg(dst), Arm64OperandType::Imm(page)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(dst_reg) = reg_name(*dst) {
                        pc_rel_hint = Some(PcRelHint::Adrp {
                            dst_reg,
                            page: *page as Addr,
                        });
                    }
                }
            }
        } else if insn_id == Arm64Insn::ARM64_INS_ADR as u32 {
            if let Some(target) = last_imm() {
                data_refs.push(target);
            }
        } else if insn_id == Arm64Insn::ARM64_INS_ADD as u32 && ops.len() >= 3 {
            if let (
                Arm64OperandType::Reg(dst),
                Arm64OperandType::Reg(src),
                Arm64OperandType::Imm(imm),
            ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
            {
                if let (Some(dst_reg), Some(src_reg)) = (reg_name(*dst), reg_name(*src)) {
                    pc_rel_hint = Some(PcRelHint::AddImm {
                        dst_reg,
                        src_reg,
                        imm: *imm as u64,
                    });
                }
            }
        } else if matches!(
            mnemonic,
            "ldr" | "ldrb" | "ldrh" | "ldrsw" | "ldrsh" | "ldrsb" | "str" | "strb" | "strh"
        ) {
            for op in &ops {
                match &op.op_type {
                    Arm64OperandType::Imm(target) => {
                        // PC-relative literal load (`ldr x0, #0x...`).
                        data_refs.push(*target as Addr);
                    }
                    Arm64OperandType::Mem(mem) => {
                        if mem.index().0 == 0 {
                            if let Some(base_reg) = reg_name(mem.base()) {
                                pc_rel_hint = Some(PcRelHint::MemBaseDisp {
                                    base_reg,
                                    disp: mem.disp() as i64,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let flow = classify_arm64_flow(insn_id, mnemonic, arm64.cc(), last_imm);
        (flow, data_refs, pc_rel_hint)
    }
}

fn classify_arm64_flow(
    insn_id: u32,
    mnemonic: &str,
    cc: Arm64CC,
    last_imm: impl FnOnce() -> Option<Addr>,
) -> FlowKind {
    // Returns (including pointer-authenticated retaa/retab).
    if insn_id == Arm64Insn::ARM64_INS_RET as u32
        || insn_id == Arm64Insn::ARM64_INS_ERET as u32
        || matches!(mnemonic, "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab")
    {
        return FlowKind::Return;
    }

    // Traps / breakpoints / halts.
    if insn_id == Arm64Insn::ARM64_INS_BRK as u32
        || insn_id == Arm64Insn::ARM64_INS_HLT as u32
        || matches!(mnemonic, "brk" | "hlt" | "udf")
    {
        return FlowKind::Trap;
    }

    // Direct call (`bl`).
    if insn_id == Arm64Insn::ARM64_INS_BL as u32 || mnemonic == "bl" {
        return match last_imm() {
            Some(target) => FlowKind::Call(target),
            None => FlowKind::IndirectCall,
        };
    }

    // Indirect call (`blr`, `blraa`, `blrab`, `blraaz`, `blrabz`).
    if insn_id == Arm64Insn::ARM64_INS_BLR as u32 || mnemonic.starts_with("blr") {
        return FlowKind::IndirectCall;
    }

    // Indirect branch (`br`, `braa`, `brab`, `braaz`, `brabz`).
    if insn_id == Arm64Insn::ARM64_INS_BR as u32
        || matches!(mnemonic, "br" | "braa" | "brab" | "braaz" | "brabz")
    {
        return FlowKind::IndirectBranch;
    }

    // Compare/test-and-branch (`cbz`, `cbnz`, `tbz`, `tbnz`).
    if insn_id == Arm64Insn::ARM64_INS_CBZ as u32
        || insn_id == Arm64Insn::ARM64_INS_CBNZ as u32
        || insn_id == Arm64Insn::ARM64_INS_TBZ as u32
        || insn_id == Arm64Insn::ARM64_INS_TBNZ as u32
    {
        return match last_imm() {
            Some(target) => FlowKind::ConditionalBranch(target),
            None => FlowKind::IndirectBranch,
        };
    }

    // Direct branch (`b` or `b.<cond>`).
    if insn_id == Arm64Insn::ARM64_INS_B as u32 || mnemonic == "b" || mnemonic.starts_with("b.") {
        let is_unconditional = mnemonic == "b"
            || matches!(
                cc,
                Arm64CC::ARM64_CC_INVALID | Arm64CC::ARM64_CC_AL | Arm64CC::ARM64_CC_NV
            );
        return match last_imm() {
            Some(target) if is_unconditional => FlowKind::UnconditionalBranch(target),
            Some(target) => FlowKind::ConditionalBranch(target),
            None => FlowKind::IndirectBranch,
        };
    }

    FlowKind::Next
}

/// Normalizes 32-bit `wN` register aliases to `xN` for intra-block ADRP base tracking.
fn normalize_arm64_reg(name: String) -> String {
    if let Some(rest) = name.strip_prefix('w') {
        if rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("x{rest}");
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_aarch64_instructions() {
        // 0x1000: adrp x8, #0x4000         (0x90000028) -> (0x1000 & !0xfff) + (1 << 12) = 0x2000? Let's encode exact bytes:
        // adrp x8, +0x2000 (imm=2 -> immhi=0, immlo=2 -> 0xD0000008):
        //   0x1000: 08 00 00 d0 -> adrp x8, #0x3000
        //   0x1004: 08 81 00 91 -> add x8, x8, #0x20
        //   0x1008: 04 00 00 94 -> bl #0x1018
        //   0x100c: 40 00 00 b4 -> cbz x0, #0x1014
        //   0x1010: c0 03 5f d6 -> ret
        let code: Vec<u8> = [
            0xd000_0008u32, // adrp x8, #0x3000
            0x9100_8108u32, // add x8, x8, #0x20
            0x9400_0004u32, // bl #0x1018
            0xb400_0040u32, // cbz x0, #0x1014
            0xd65f_03c0u32, // ret
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();

        let dis = AArch64Disassembler::new().unwrap();
        let insns = dis.decode_linear(&code, 0x1000, 10);
        assert_eq!(insns.len(), 5);

        assert_eq!(insns[0].mnemonic, "adrp");
        assert_eq!(
            insns[0].pc_rel_hint,
            Some(PcRelHint::Adrp {
                dst_reg: "x8".into(),
                page: 0x3000
            })
        );
        assert_eq!(
            insns[1].pc_rel_hint,
            Some(PcRelHint::AddImm {
                dst_reg: "x8".into(),
                src_reg: "x8".into(),
                imm: 0x20
            })
        );
        assert_eq!(insns[2].flow, FlowKind::Call(0x1018));
        assert_eq!(insns[3].flow, FlowKind::ConditionalBranch(0x1014));
        assert_eq!(insns[4].flow, FlowKind::Return);
    }
}
