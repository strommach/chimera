//! `chimera-ir` — P-Code intermediate representation lifter, SSA/optimization passes,
//! control-flow structuring, and C-like decompiler pipeline.

pub mod decompiler;
pub mod lifter;
pub mod pcode;
pub mod ssa;

pub use decompiler::{decompile_function, DecompiledFunction, DecompiledLine};
pub use lifter::{create_lifter, lift_function, lift_function_with_cc, Lifter};
pub use pcode::{
    AddrSpace, CallingConvention, IrBlock, IrFunction, LocalVar, PcodeOp, PcodeOpcode, Varnode,
};
pub use ssa::{abi_arg_regs, optimize_ir};
