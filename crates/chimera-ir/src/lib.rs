//! `chimera-ir` — P-Code intermediate representation lifter, SSA/optimization passes,
//! control-flow structuring, and C-like decompiler pipeline.

pub mod pcode;

pub use pcode::{AddrSpace, IrBlock, IrFunction, LocalVar, PcodeOp, PcodeOpcode, Varnode};
