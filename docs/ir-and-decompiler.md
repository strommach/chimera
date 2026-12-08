# P-Code IR & Decompiler Pipeline (`chimera-ir`)

`chimera-ir` converts recovered `chimera-core::Function` CFGs into an architecture-neutral intermediate representation, runs optimization passes, structures control flow, and emits C-like pseudocode with line-to-address source mapping.

```text
Function CFG (chimera-core)
  │
  ▼  lift_function()
IrFunction (Ghidra-inspired P-Code IR)
  │
  ▼  optimize_ir()
Optimized IrFunction (call args, prop/fold, params, DCE, version numbers)
  │
  ▼  CEmitter::emit_function()
DecompiledFunction { signature, lines: Vec<DecompiledLine>, code, pcode }
```

---

## 1. P-Code IR Model (`pcode.rs`)

Chimera defines a custom, Ghidra-inspired P-Code representation rather than integrating Ghidra's Sleigh specification compiler.

### Address Spaces (`AddrSpace`)

- `Register`: Architectural CPU registers normalized to canonical wide names (e.g., `eax`/`al` -> `rax` with size 4/1; `w0` -> `x0` with size 4).
- `Const`: Signed 64-bit immediate constants (`offset` stores the value).
- `Ram`: Direct memory addresses.
- `Unique`: Lifter-allocated temporary varnodes (`t1`, `t2`, ...).
- `Stack`: Frame/stack-relative local slots (`var_10` for negative offsets, `stack_8` for non-negative offsets).

### Varnodes & Opcodes

A `Varnode` carries `(space, offset, size, name, ssa_ver)`. Each `PcodeOp` links back to its originating instruction via `(addr, seq)` and holds an opcode, optional `output`, `inputs`, and optional `note`.

Supported `PcodeOpcode` variants:
- **Data movement / memory**: `Copy`, `Load`, `Store`
- **Integer arithmetic**: `IntAdd`, `IntSub`, `IntMult`, `IntSDiv`, `IntUDiv`, `IntNegate`
- **Bitwise / shifts**: `IntAnd`, `IntOr`, `IntXor`, `IntBitNot`, `IntLeft`, `IntRight`, `IntSRight`
- **Extensions**: `IntZExt`, `IntSExt`
- **Comparisons / boolean**: `IntEqual`, `IntNotEqual`, `IntSLess`, `IntSLessEqual`, `IntLess`, `IntLessEqual`, `BoolNegate`, `Select`
- **Control flow**: `Branch`, `CBranch`, `BranchInd`, `Call`, `CallInd`, `Return`
- **Meta**: `Phi` (defined in enum, not yet emitted), `Nop`, `Unimplemented`

---

## 2. Hand-Written Lifters (`lifter/`)

Both lifters track an intra-block `FlagOrigin` (`Compare`, `Test`, `ZeroCheck`) so flag-setting instructions paired with conditional branches/moves emit direct high-level comparisons instead of simulating individual `ZF`/`SF`/`OF`/`CF` flag bits.

### x86 / x86_64 Lifter (`lifter/x86.rs`)

Re-decodes instruction bytes with `iced-x86` for structured operand access.

- **Lifted mnemonics**: `mov`, `movzx`, `movsx`/`movsxd`, `cdqe`/`cdq`/`cqo`, `lea`, `add`, `sub`, `imul` (2- and 3-operand), `and`, `or`, `xor` (with `xor r, r -> 0` recognition), `shl`/`sal`, `shr`, `sar`, `inc`, `dec`, `neg`, `not`, `cmp`, `test`, `jcc`, `cmovcc`, `setcc`, `jmp` (direct & indirect), `call` (direct & indirect), `ret`.
- **Prologue/epilogue elision**: Drops `nop`, `endbr64`/`endbr32`, `push`, `pop`, `leave`, `mov rbp, rsp` / `mov rsp, rbp`, and `add`/`sub` on `rsp`/`rbp`.
- **Stack slots**: `[rbp/ebp/rsp/esp + disp]` with no index register maps directly to `AddrSpace::Stack`.
- **Unimplemented fallback**: Any other mnemonic emits `PcodeOpcode::Unimplemented` with the original disassembly text preserved as `/* asm: ... */`.

### AArch64 Lifter (`lifter/aarch64.rs`)

Parses Capstone mnemonic/operand strings plus `PcRelHint` metadata attached during disassembly.

- **Lifted mnemonics**: `adrp` + `add`/`ldr` (resolved intra-block into constant addresses), `adr`, `mov`/`movz`, `movn`/`mvn`, `neg`/`negs`, `add`/`adds`, `sub`/`subs`, `mul`, `madd`, `sdiv`, `udiv`, `and`/`ands`, `orr`, `eor`, `lsl`, `lsr`, `asr` (with shifted second operand support), `sxtw`/`sxth`/`sxtb`, `uxtw`/`uxth`/`uxtb`, `ldr`/`ldrb`/`ldrh`/`ldrsw`/`ldrsh`/`ldrsb`, `str`/`strb`/`strh`, `cmp`, `cmn`, `tst`, `csel`/`csinc`/`csinv`/`csneg`, `cset`, `cbz`/`cbnz`, `tbz`/`tbnz`, `b.cond`, `b`, `bl`, `blr*`, `br*`, `ret`/`retaa`/`retab`/`eret`.
- **Prologue/epilogue elision**: Drops `nop`, PAC/BTI instructions (`pacibsp`, `autibsp`, `bti`, etc.), `mov x29, sp`, `add`/`sub` targeting `sp`/`x29`/`x30`, `stp`/`ldp`, and callee-saved `sp`-relative loads/stores.
- **Zero register**: `xzr`/`wzr` map to `Const(0)`. `subs xzr, a, b` and `ands xzr, a, b` set `FlagOrigin::Compare` / `FlagOrigin::Test`.

---

## 3. IR Optimization Pipeline (`ssa.rs`)

`optimize_ir()` runs five sequential passes:

1. **`attach_call_arguments`**: Scans each basic block for writes to ABI argument registers (`rdi..r9` on `x86_64` System V, `x0..x7` on `aarch64`) preceding `Call`/`CallInd` and appends them as call inputs so DCE preserves them.
2. **`propagate_and_fold`**: Intra-block forward copy propagation, constant propagation (up to 4 hops), constant folding (`+`, `-`, `*`, `&`, `|`, `^`, shifts), and algebraic simplifications (`x + 0`, `x * 1`, `x * 0`, `x & 0`, `x ^ x -> 0`, `x - x -> 0`). Invalidates caller-saved registers across calls.
3. **`recover_parameters`**: Marks ABI argument registers read before being written as function parameters (`arg1`, `arg2`, ...).
4. **`dead_code_elimination`**: Fixed-point loop (up to 8 iterations) removing `Nop`s, pure ops whose output varnode is never referenced anywhere in the function, and intra-block dead writes overwritten before being read.
5. **`assign_ssa_versions`**: Linearly assigns monotonic `ssa_ver` numbers across blocks for P-Code display.

---

## 4. Control-Flow Structuring & C Emission (`decompiler.rs`)

`CEmitter` walks the `IrFunction` CFG recursively from entry:

- **Self-loops** (`B -> B`): Emitted as `do { ... } while (cond);`.
- **Multi-block loops**: Detected when a block has a back-edge (`pred >= header`) and exactly one conditional arm can reach back to the header; emitted as `while (cond) { ... }`.
- **Branches**: Finds a merge point via bounded BFS (`find_merge_point`, max depth 24) to emit:
  - One-sided `if (cond) { ... }` or `if (!cond) { ... }`
  - Two-sided `if (cond) { ... } else { ... }`
  - Early-return / disjoint-path `if (cond) { ... }` followed by fallthrough
- **Fallback**: Already-visited targets or deep nesting (`depth > 48`) emit `goto loc_<hex>;` with labels inserted cleanly before target lines during `finish()`.
- **Expression Inlining**: Single-use `Unique` temporaries inside a block are inlined directly into their consumer expression; `ret = expr; return ret;` collapses to `return expr;`.
- **Symbol & String Resolution**: Constants `>= 0x1000` are checked against extracted strings (emitting `"..."`) and project symbols/renames (emitting `&name`). Call targets use `project.display_name(target)`.

---

## 5. Known Limitations

- **Not Sleigh / Not True SSA**: Lifters are hand-written for core integer ALU/branch subsets; `ssa.rs` does not build dominator trees or `Phi` nodes, and propagation is intra-block only.
- **Instruction coverage**: Floating-point/SIMD (SSE/AVX/NEON), x86 `div`/`idiv`/string ops, and some ARM64 forms (e.g., `stur`/`ldur`, `movk`, bitfield `ubfx`/`bfi`) fall back to `/* asm: ... */`. `stp`/`ldp` on AArch64 are unconditionally elided (which can hide non-prologue pair loads/stores).
- **ABI & Types**: No type inference, struct/array recovery, or Windows x64 / x86 cdecl calling conventions. Parameters and dereferenced stores default to `int64_t`.
- **Register aliasing**: Because parameter registers (`rdi`/`x0`) are aliased to `arg1` throughout the function without SSA live-range splitting, reusing `x0`/`rax` for return values or scratch prints assignments to `arg1`.
