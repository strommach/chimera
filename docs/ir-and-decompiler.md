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
- **Meta**: `Phi` (emitted on dominance frontiers during SSA construction), `Nop`, `Unimplemented`

### Calling Conventions (`CallingConvention`)

`CallingConvention::for_binary(format, arch)` selects the appropriate ABI register set:
- `SysV64` (ELF/Mach-O/Raw `x86_64`): `rdi, rsi, rdx, rcx, r8, r9`, return `rax`
- `Win64` (PE `x86_64`): `rcx, rdx, r8, r9`, return `rax`
- `Aapcs64` (`aarch64`): `x0..x7`, return `x0`
- `Cdecl32` (`x86`): stack arguments, return `rax`

---

## 2. Hand-Written Lifters (`lifter/`)

Both lifters track an intra-block `FlagOrigin` (`Compare`, `Test`, `ZeroCheck`) so flag-setting instructions paired with conditional branches/moves emit direct high-level comparisons instead of simulating individual `ZF`/`SF`/`OF`/`CF` flag bits.

### x86 / x86_64 Lifter (`lifter/x86.rs`)

Re-decodes instruction bytes with `iced-x86` for structured operand access.

- **Lifted mnemonics**: `mov`, `movzx`, `movsx`/`movsxd`, `cdqe`/`cdq`/`cqo`, `lea`, `add`/`adc`, `sub`/`sbb`, `imul` (2- and 3-operand), `div`/`idiv`, `xchg`, `bt`, `and`, `or`, `xor` (with `xor r, r -> 0` recognition), `shl`/`sal`, `shr`, `sar`, `inc`, `dec`, `neg`, `not`, `cmp`, `test`, `jcc`, `cmovcc`, `setcc`, `jmp` (direct & indirect), `call` (direct & indirect), `ret`.
- **Prologue/epilogue elision**: Drops `nop`, `endbr64`/`endbr32`, `push`, `pop`, `leave`, `mov rbp, rsp` / `mov rsp, rbp`, and `add`/`sub` on `rsp`/`rbp`.
- **Stack slots**: `[rbp/ebp/rsp/esp + disp]` with no index register maps directly to `AddrSpace::Stack`.
- **Unimplemented fallback**: Any other mnemonic emits `PcodeOpcode::Unimplemented` with the original disassembly text preserved as `/* asm: ... */`.

### AArch64 Lifter (`lifter/aarch64.rs`)

Parses Capstone mnemonic/operand strings plus `PcRelHint` metadata attached during disassembly.

- **Lifted mnemonics**: `adrp` + `add`/`ldr` (resolved intra-block into constant addresses), `adr`, `mov`/`movz`/`movk`, `movn`/`mvn`, `neg`/`negs`, `add`/`adds`, `sub`/`subs`, `mul`, `madd`, `msub`, `sdiv`, `udiv`, `and`/`ands`, `bic`/`bics`, `orr`/`orn`, `eor`/`eon`, `ubfx`/`sbfx`, `lsl`, `lsr`, `asr` (with shifted second operand support), `sxtw`/`sxth`/`sxtb`, `uxtw`/`uxth`/`uxtb`, `ldr*`/`ldur*`, `str*`/`stur*`, non-prologue `stp`/`ldp`, `cmp`, `cmn`, `tst`, `csel`/`csinc`/`csinv`/`csneg`, `cinc`/`cinv`/`cneg`, `cset`, `cbz`/`cbnz`, `tbz`/`tbnz`, `b.cond`, `b`, `bl`, `blr*`, `br*`, `ret`/`retaa`/`retab`/`eret`.
- **Prologue/epilogue elision**: Drops `nop`, PAC/BTI instructions (`pacibsp`, `autibsp`, `bti`, etc.), `mov x29, sp`, `add`/`sub` targeting `sp`/`x29`/`x30`, and callee-saved `sp`-relative `ldr`/`str`/`stp`/`ldp` spills (while lifting non-prologue `stp`/`ldp` pair memory operations).
- **Zero register**: `xzr`/`wzr` map to `Const(0)`. `subs xzr, a, b` and `ands xzr, a, b` set `FlagOrigin::Compare` / `FlagOrigin::Test`.

---

## 3. Dominator-Tree SSA & Optimization Pipeline (`ssa.rs`)

`optimize_ir()` runs five sequential stages:

1. **`attach_call_arguments`**: Scans each basic block for writes to calling-convention argument registers preceding `Call`/`CallInd` and appends them as call inputs so DCE preserves them.
2. **`propagate_and_fold_local`**: Pre-SSA intra-block copy/constant propagation, constant folding (`+`, `-`, `*`, `&`, `|`, `^`, shifts), and algebraic simplifications (`x + 0`, `x * 1`, `x * 0`, `x & 0`, `x ^ x -> 0`, `x - x -> 0`). Invalidates caller-saved registers across calls.
3. **`recover_parameters`**: Marks ABI argument registers read before being written as function parameters (`arg1`, `arg2`, ...).
4. **`construct_ssa`**:
   - Computes Reverse Post-Order, immediate dominators (Cooper-Harvey-Kennedy iterative algorithm), dominator-tree children, and dominance frontiers.
   - Inserts `PcodeOpcode::Phi` ops for `Register`/`Stack` definitions along iterated dominance frontiers.
   - Performs recursive dominator-tree renaming so live-in function parameters retain SSA version `0` while subsequent redefinitions receive monotonic versions `>= 1`.
5. **`optimize_ssa`** (fixed-point up to 8 iterations):
   - Folds trivial `Phi` nodes (`Phi(v, v)` / `Phi(x, v)` -> `Copy(v)`).
   - Performs **inter-block SSA copy & constant propagation** and algebraic folding across the entire function.
   - Runs **true SSA def-use dead-code elimination**, removing pure ops and unused `Phi` nodes whose specific `(var, ssa_ver)` is never read.

---

## 4. Control-Flow Structuring & C Emission (`decompiler.rs`)

`CEmitter` walks the `IrFunction` CFG recursively from entry:

- **Switch statements**: Recovered `JumpTable` blocks group shared case targets and emit `switch (selector) { case 0: ... break; }` with multi-way merge detection.
- **Self-loops** (`B -> B`): Emitted as `do { ... } while (cond);`.
- **Multi-block loops**: Detected when a block has a back-edge (`pred >= header`) and exactly one conditional arm can reach back to the header; emitted as `while (cond) { ... }`.
- **Branches**: Finds a merge point via bounded BFS (`find_merge_point`, max depth 24) to emit:
  - One-sided `if (cond) { ... }` or `if (!cond) { ... }`
  - Two-sided `if (cond) { ... } else { ... }`
  - Early-return / disjoint-path `if (cond) { ... }` followed by fallthrough
- **Fallback**: Already-visited targets or deep nesting (`depth > 48`) emit `goto loc_<hex>;` with labels inserted cleanly before target lines during `finish()`.
- **Clean SSA Variable Naming & Store Widths**:
  - Only live-in SSA version `0` of parameter registers maps to `arg1..N`; subsequent assignments keep physical register names (`x0`, `rax`) instead of clobbering `arg1`.
  - Unused call return values omit `x0 = ` and emit standalone `foo(...);` statements.
  - `Store` operations format pointer casts using the stored operand's exact width (`int8_t`, `int16_t`, `int32_t`, `int64_t`).
- **Expression Inlining**: Single-use `Unique` temporaries inside a block are inlined directly into their consumer expression; `ret = expr; return ret;` collapses to `return expr;`.
- **Symbol & String Resolution**: Constants `>= 0x1000` are checked against extracted strings (emitting `"..."`) and project symbols/renames (emitting `&name`). Call targets use `project.display_name(target)`.

---

## 5. Known Limitations

- **Not Sleigh**: Lifters are hand-written for core integer/branch/memory subsets; floating-point and SIMD instructions (SSE/AVX/NEON) still fall back to `/* asm: ... */`.
- **No Type Inference / Struct Recovery**: Function signatures and pointer dereferences use fixed integer widths (`int8_t`..`int64_t`) rather than inferred structs, arrays, or C prototypes.
- **Stack-Passed Arguments**: 32-bit `cdecl` stack arguments and 64-bit overflow stack arguments (> 6 SysV / > 4 Win64 / > 8 AAPCS64) are not yet attached to calls.
