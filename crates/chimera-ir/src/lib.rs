//! `chimera-ir` — P-Code intermediate representation lifter, SSA/optimization passes,
//! control-flow structuring, and C-like decompiler pipeline.

pub mod lifter;
pub mod pcode;

pub use lifter::{create_lifter, lift_function, Lifter};
pub use pcode::{AddrSpace, IrBlock, IrFunction, LocalVar, PcodeOp, PcodeOpcode, Varnode};
