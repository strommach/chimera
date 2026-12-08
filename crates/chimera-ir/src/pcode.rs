use std::fmt;

use chimera_core::{Addr, Arch, BinaryFormat, EdgeKind};
use serde::{Deserialize, Serialize};

/// Target calling convention controlling argument, return, and caller-saved registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallingConvention {
    #[default]
    SysV64,
    Win64,
    Aapcs64,
    Cdecl32,
}

impl CallingConvention {
    pub const fn for_binary(format: BinaryFormat, arch: Arch) -> Self {
        match (format, arch) {
            (BinaryFormat::Pe, Arch::X86_64) => CallingConvention::Win64,
            (_, Arch::X86_64) => CallingConvention::SysV64,
            (_, Arch::AArch64) => CallingConvention::Aapcs64,
            (_, Arch::X86) => CallingConvention::Cdecl32,
        }
    }

    pub const fn arg_regs(self) -> &'static [&'static str] {
        match self {
            CallingConvention::SysV64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            CallingConvention::Win64 => &["rcx", "rdx", "r8", "r9"],
            CallingConvention::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            CallingConvention::Cdecl32 => &[],
        }
    }

    pub const fn caller_saved(self) -> &'static [&'static str] {
        match self {
            CallingConvention::SysV64 => {
                &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
            }
            CallingConvention::Win64 => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
            CallingConvention::Aapcs64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17",
            ],
            CallingConvention::Cdecl32 => &["rax", "rcx", "rdx"],
        }
    }

    pub const fn return_reg(self) -> &'static str {
        match self {
            CallingConvention::Aapcs64 => "x0",
            CallingConvention::SysV64 | CallingConvention::Win64 | CallingConvention::Cdecl32 => {
                "rax"
            }
        }
    }
}

/// Address space of a P-Code [`Varnode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddrSpace {
    Register,
    Const,
    Ram,
    Unique,
    Stack,
}

/// A typed storage location in P-Code IR (register, constant, stack slot, temp, or RAM).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Varnode {
    pub space: AddrSpace,
    /// Constant value (for `Const`), byte offset (for `Stack`/`Ram`), or unique temp ID.
    pub offset: i64,
    /// Width in bytes (1, 2, 4, or 8).
    pub size: u8,
    /// Human-readable register or local variable name, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional SSA version assigned during SSA construction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssa_ver: Option<u32>,
}

impl Varnode {
    pub fn reg(name: impl Into<String>, size: u8) -> Self {
        Self {
            space: AddrSpace::Register,
            offset: 0,
            size,
            name: Some(name.into()),
            ssa_ver: None,
        }
    }

    pub fn constant(value: i64, size: u8) -> Self {
        Self {
            space: AddrSpace::Const,
            offset: value,
            size,
            name: None,
            ssa_ver: None,
        }
    }

    pub fn temp(id: u64, size: u8) -> Self {
        Self {
            space: AddrSpace::Unique,
            offset: id as i64,
            size,
            name: None,
            ssa_ver: None,
        }
    }

    pub fn stack(offset: i64, size: u8) -> Self {
        let abs = offset.unsigned_abs();
        let name = if offset < 0 {
            format!("var_{abs:x}")
        } else {
            format!("stack_{abs:x}")
        };
        Self {
            space: AddrSpace::Stack,
            offset,
            size,
            name: Some(name),
            ssa_ver: None,
        }
    }

    pub fn ram(addr: Addr, size: u8) -> Self {
        Self {
            space: AddrSpace::Ram,
            offset: addr as i64,
            size,
            name: None,
            ssa_ver: None,
        }
    }

    pub fn with_ssa(mut self, ver: u32) -> Self {
        self.ssa_ver = Some(ver);
        self
    }

    pub fn base_key(&self) -> (AddrSpace, i64, Option<&str>) {
        (self.space, self.offset, self.name.as_deref())
    }

    pub fn is_const(&self) -> bool {
        self.space == AddrSpace::Const
    }

    pub fn is_temp(&self) -> bool {
        self.space == AddrSpace::Unique
    }

    pub fn is_register(&self) -> bool {
        self.space == AddrSpace::Register
    }
}

impl fmt::Display for Varnode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.space {
            AddrSpace::Const => {
                if self.offset < 0 && self.offset > -0x1000 {
                    write!(f, "{}", self.offset)
                } else if self.offset >= 0 && self.offset < 16 {
                    write!(f, "{}", self.offset)
                } else {
                    write!(f, "0x{:x}", self.offset as u64)
                }
            }
            AddrSpace::Unique => {
                write!(f, "t{}", self.offset)?;
                if let Some(v) = self.ssa_ver {
                    write!(f, "_{v}")?;
                }
                Ok(())
            }
            AddrSpace::Register | AddrSpace::Stack => {
                let label = self.name.as_deref().unwrap_or("reg");
                write!(f, "{label}")?;
                if let Some(v) = self.ssa_ver {
                    write!(f, "_{v}")?;
                }
                Ok(())
            }
            AddrSpace::Ram => write!(f, "ram[0x{:x}]:{}", self.offset as u64, self.size),
        }
    }
}

/// Ghidra-inspired P-Code operation codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PcodeOpcode {
    Copy,
    Load,
    Store,
    IntAdd,
    IntSub,
    IntMult,
    IntSDiv,
    IntUDiv,
    IntNegate,
    IntAnd,
    IntOr,
    IntXor,
    IntBitNot,
    IntLeft,
    IntRight,
    IntSRight,
    IntZExt,
    IntSExt,
    IntEqual,
    IntNotEqual,
    IntSLess,
    IntSLessEqual,
    IntLess,
    IntLessEqual,
    BoolNegate,
    Select,
    Branch,
    CBranch,
    BranchInd,
    Call,
    CallInd,
    Return,
    Phi,
    Nop,
    Unimplemented,
}

impl PcodeOpcode {
    /// Returns true if this operation has observable side effects and must not be dead-code eliminated.
    pub const fn has_side_effects(self) -> bool {
        matches!(
            self,
            PcodeOpcode::Store
                | PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::Return
        )
    }

    pub const fn is_comparison(self) -> bool {
        matches!(
            self,
            PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntSLessEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntLessEqual
        )
    }
}

/// A single P-Code IR operation lifted from a machine instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcodeOp {
    pub addr: Addr,
    pub seq: u16,
    pub opcode: PcodeOpcode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Varnode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<Varnode>,
    /// Optional human note (e.g., original mnemonic for unimplemented ops).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PcodeOp {
    pub fn new(
        addr: Addr,
        seq: u16,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> Self {
        Self {
            addr,
            seq,
            opcode,
            output,
            inputs,
            note: None,
        }
    }
}

impl fmt::Display for PcodeOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:x}.{:02}: ", self.addr, self.seq)?;
        if let Some(ref out) = self.output {
            write!(f, "{out} = ")?;
        }
        write!(f, "{:?}", self.opcode)?;
        if !self.inputs.is_empty() {
            write!(f, " ")?;
            for (i, inp) in self.inputs.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{inp}")?;
            }
        }
        if let Some(ref note) = self.note {
            write!(f, "  ; {note}")?;
        }
        Ok(())
    }
}

/// A lifted basic block containing P-Code operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrBlock {
    pub start: Addr,
    pub end: Addr,
    pub ops: Vec<PcodeOp>,
    pub successors: Vec<(Addr, EdgeKind)>,
    pub predecessors: Vec<Addr>,
}

/// A recovered stack local variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVar {
    pub name: String,
    pub stack_offset: i64,
    pub size: u8,
}

/// Complete lifted P-Code IR for a single function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrFunction {
    pub entry: Addr,
    pub name: String,
    pub arch: Arch,
    #[serde(default)]
    pub calling_conv: CallingConvention,
    pub blocks: Vec<IrBlock>,
    pub params: Vec<String>,
    pub locals: Vec<LocalVar>,
}

impl IrFunction {
    pub fn format_pcode(&self) -> String {
        let mut out = String::new();
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "; P-Code IR for {} @ 0x{:x} ({})",
            self.name, self.entry, self.arch
        );
        for blk in &self.blocks {
            let _ = writeln!(out, "\nloc_{:x}:", blk.start);
            for op in &blk.ops {
                let _ = writeln!(out, "  {op}");
            }
        }
        out
    }
}
