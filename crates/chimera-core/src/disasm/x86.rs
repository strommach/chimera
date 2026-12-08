use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, Mnemonic, Register,
};

use crate::disasm::{Disassembler, FlowKind, Instruction};
use crate::error::{ChimeraError, Result};
use crate::types::{Addr, Arch};

/// High-throughput x86/x86_64 disassembler powered by `iced-x86`.
pub struct X86Disassembler {
    arch: Arch,
    bitness: u32,
}

impl X86Disassembler {
    pub fn new(arch: Arch) -> Self {
        let bitness = match arch {
            Arch::X86 => 32,
            _ => 64,
        };
        Self { arch, bitness }
    }
}

impl Disassembler for X86Disassembler {
    fn arch(&self) -> Arch {
        self.arch
    }

    fn decode_one(&self, bytes: &[u8], addr: Addr) -> Result<Instruction> {
        if bytes.is_empty() {
            return Err(ChimeraError::Disassembly {
                addr,
                message: "empty input slice".into(),
            });
        }

        let mut decoder = Decoder::with_ip(self.bitness, bytes, addr, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() || insn.len() == 0 {
            return Err(ChimeraError::Disassembly {
                addr,
                message: "invalid x86 instruction".into(),
            });
        }

        let mut formatter = IntelFormatter::new();
        formatter.options_mut().set_hex_prefix("0x");
        formatter.options_mut().set_hex_suffix("");
        formatter.options_mut().set_uppercase_hex(false);
        formatter.options_mut().set_space_after_operand_separator(true);

        let mut formatted = String::with_capacity(48);
        formatter.format(&insn, &mut formatted);

        let (mnemonic, operands) = match formatted.split_once(' ') {
            Some((m, ops)) => (m.to_string(), ops.trim().to_string()),
            None => (formatted, String::new()),
        };

        let flow = classify_x86_flow(&insn);
        let mut data_refs = Vec::new();

        if insn.is_ip_rel_memory_operand() {
            let target = insn.ip_rel_memory_address();
            if target != 0 {
                data_refs.push(target);
            }
        } else if insn.memory_base() == Register::None
            && insn.memory_index() == Register::None
            && insn.memory_displacement64() != 0
            && !matches!(
                flow,
                FlowKind::Call(_)
                    | FlowKind::UnconditionalBranch(_)
                    | FlowKind::ConditionalBranch(_)
            )
        {
            data_refs.push(insn.memory_displacement64());
        }

        let raw = bytes[..insn.len().min(bytes.len())].to_vec();

        Ok(Instruction {
            addr,
            bytes: raw,
            mnemonic,
            operands,
            flow,
            data_refs,
            pc_rel_hint: None,
        })
    }
}

fn classify_x86_flow(insn: &iced_x86::Instruction) -> FlowKind {
    match insn.mnemonic() {
        Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Hlt | Mnemonic::Int3 => {
            return FlowKind::Trap;
        }
        _ => {}
    }

    match insn.flow_control() {
        FlowControl::Next => FlowKind::Next,
        FlowControl::UnconditionalBranch => {
            let target = insn.near_branch_target();
            if target != 0 {
                FlowKind::UnconditionalBranch(target)
            } else {
                FlowKind::IndirectBranch
            }
        }
        FlowControl::IndirectBranch => FlowKind::IndirectBranch,
        FlowControl::ConditionalBranch => {
            let target = insn.near_branch_target();
            if target != 0 {
                FlowKind::ConditionalBranch(target)
            } else {
                FlowKind::IndirectBranch
            }
        }
        FlowControl::Return => FlowKind::Return,
        FlowControl::Call => {
            let target = insn.near_branch_target();
            if target != 0 {
                FlowKind::Call(target)
            } else {
                FlowKind::IndirectCall
            }
        }
        FlowControl::IndirectCall => FlowKind::IndirectCall,
        FlowControl::Exception => FlowKind::Trap,
        FlowControl::Interrupt | FlowControl::XbeginXabortXend => FlowKind::Next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_x86_64_function_snippet() {
        // 0x1000: push rbp               (55)
        // 0x1001: mov rbp, rsp           (48 89 e5)
        // 0x1004: lea rax, [rip + 0x10]  (48 8d 05 10 00 00 00) -> 0x100b + 0x10 = 0x101b
        // 0x100b: call 0x1020            (e8 10 00 00 00)
        // 0x1010: test eax, eax          (85 c0)
        // 0x1012: je 0x1018              (74 04)
        // 0x1014: xor eax, eax           (31 c0)
        // 0x1016: pop rbp                (5d)
        // 0x1017: ret                    (c3)
        let code: &[u8] = &[
            0x55,
            0x48, 0x89, 0xe5,
            0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00,
            0xe8, 0x10, 0x00, 0x00, 0x00,
            0x85, 0xc0,
            0x74, 0x04,
            0x31, 0xc0,
            0x5d,
            0xc3,
        ];

        let dis = X86Disassembler::new(Arch::X86_64);
        let insns = dis.decode_linear(code, 0x1000, 16);
        assert_eq!(insns.len(), 9);
        assert_eq!(insns[0].mnemonic, "push");
        assert_eq!(insns[2].mnemonic, "lea");
        assert_eq!(insns[2].data_refs, vec![0x101b]);
        assert_eq!(insns[3].flow, FlowKind::Call(0x1020));
        assert_eq!(insns[5].flow, FlowKind::ConditionalBranch(0x1018));
        assert_eq!(insns[8].flow, FlowKind::Return);
    }
}
