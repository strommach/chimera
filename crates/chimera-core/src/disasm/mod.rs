pub mod aarch64;
pub mod x86;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::types::{Addr, Arch};

/// Control-flow effect of a single decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum FlowKind {
    /// Falls through sequentially to `addr + len`.
    Next,
    /// Direct unconditional jump/branch to `target`.
    UnconditionalBranch(Addr),
    /// Direct conditional branch to `target` (plus fallthrough to `addr + len`).
    ConditionalBranch(Addr),
    /// Direct function call to `target` (plus fallthrough to `addr + len`).
    Call(Addr),
    /// Indirect jump/branch (register/memory target).
    IndirectBranch,
    /// Indirect function call (register/memory target).
    IndirectCall,
    /// Function return.
    Return,
    /// Non-returning trap/halt/invalid breakpoint instruction (`ud2`, `hlt`, `brk`).
    Trap,
}

impl FlowKind {
    /// Returns true if this instruction terminates a basic block.
    pub const fn ends_basic_block(self) -> bool {
        !matches!(self, FlowKind::Next | FlowKind::Call(_) | FlowKind::IndirectCall)
    }

    /// Returns true if execution can fall through to `addr + len`.
    pub const fn falls_through(self) -> bool {
        matches!(
            self,
            FlowKind::Next
                | FlowKind::ConditionalBranch(_)
                | FlowKind::Call(_)
                | FlowKind::IndirectCall
        )
    }
}

/// Optional architecture hint for multi-instruction PC-relative address formation
/// (such as AArch64 `adrp xN, page` followed by `add xN, xN, #imm` or `ldr xM, [xN, #imm]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PcRelHint {
    Adrp {
        dst_reg: String,
        page: Addr,
    },
    AddImm {
        dst_reg: String,
        src_reg: String,
        imm: u64,
    },
    MemBaseDisp {
        base_reg: String,
        disp: i64,
    },
}

/// A normalized decoded machine instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub addr: Addr,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub flow: FlowKind,
    /// Direct data/memory addresses referenced by this instruction (e.g., RIP-relative or literal loads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_refs: Vec<Addr>,
    /// Optional hint used by intra-block dataflow tracking (e.g., AArch64 ADRP+ADD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_rel_hint: Option<PcRelHint>,
}

impl Instruction {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn next_addr(&self) -> Addr {
        self.addr.saturating_add(self.bytes.len() as u64)
    }
}

/// Architecture-agnostic disassembler backend.
///
/// Each worker thread in a `rayon` pool can instantiate its own backend via
/// [`create_disassembler`] inside `map_init` without lock contention.
pub trait Disassembler {
    fn arch(&self) -> Arch;

    /// Decodes a single instruction at virtual address `addr` from `bytes`.
    fn decode_one(&self, bytes: &[u8], addr: Addr) -> Result<Instruction>;

    /// Linearly decodes up to `max_insns` instructions starting at `addr`.
    fn decode_linear(&self, bytes: &[u8], mut addr: Addr, max_insns: usize) -> Vec<Instruction> {
        let mut out = Vec::with_capacity(max_insns.min(256));
        let mut offset = 0usize;
        while offset < bytes.len() && out.len() < max_insns {
            match self.decode_one(&bytes[offset..], addr) {
                Ok(insn) if !insn.is_empty() => {
                    let step = insn.len();
                    addr = addr.saturating_add(step as u64);
                    offset += step;
                    out.push(insn);
                }
                _ => {
                    // Advance by minimum instruction alignment on decode failure.
                    let step = self.arch().min_instruction_align() as usize;
                    if offset + step > bytes.len() {
                        break;
                    }
                    addr = addr.saturating_add(step as u64);
                    offset += step;
                }
            }
        }
        out
    }
}

/// Creates a disassembler backend for the given architecture.
pub fn create_disassembler(arch: Arch) -> Result<Box<dyn Disassembler>> {
    match arch {
        Arch::X86 => Ok(Box::new(x86::X86Disassembler::new(Arch::X86))),
        Arch::X86_64 => Ok(Box::new(x86::X86Disassembler::new(Arch::X86_64))),
        Arch::AArch64 => Ok(Box::new(aarch64::AArch64Disassembler::new()?)),
    }
}
