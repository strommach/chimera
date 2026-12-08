# Comparison with Ghidra & Roadmap

Chimera (`v0.1.0`, ~15.7k LOC) is a clean, lightweight, Rust-native reverse engineering platform inspired by Ghidra and Binary Ninja. Comparing it candidly against **Ghidra** (20+ years of NSA/community development, >1M LOC) clarifies where Chimera already shines and where substantial engineering remains.

---

## Side-by-Side Comparison

| Dimension | Chimera (v0.1.0) | Ghidra |
|---|---|---|
| **Runtime & Startup** | Native Rust + Tauri WebView; analyzes `/bin/ls` in **~8 ms** (even in debug builds) with minimal RAM. | JVM + Swing GUI + separate C++ decompiler process; multi-second startup and multi-GB heap on large binaries. |
| **Architectures** | **3**: `x86`, `x86_64`, `aarch64` (`iced-x86` + `capstone`). | **30+ families** (ARM/Thumb, MIPS, RISC-V, PPC, AVR, SPARC, 68k, Dalvik, JVM, BPF, etc.) via declarative Sleigh `.slaspec` files. |
| **Binary Formats** | ELF, Mach-O (including Fat slices + `LC_FUNCTION_STARTS`), PE, Raw blobs (`goblin`). | ELF, Mach-O, PE, COFF, DEX, APK, dyld shared cache, kernelcaches, firmware images, archives, custom loaders. |
| **Function Discovery** | Entry point, symbols, `LC_FUNCTION_STARTS`, and 4 rounds of direct call/tail-call discovery. | Recursive descent + linear sweep + `.eh_frame`/`.pdata` unwind tables + prologue patterns + jump table analysis + fid/FLIRT-like Function ID. |
| **Imports / Thunks** | Parses import tables as symbols, but does **not** resolve PLT/GOT, Mach-O `__stubs`, or PE IAT thunks to call targets. | Full external symbol, thunk, PLT/GOT, Mach-O stub, and IAT resolution with library function signatures. |
| **IR & Lifting** | Hand-written Rust lifters emitting custom P-Code (core integer/branch subset; unlifted ops emit `/* asm: ... */`). | Full Sleigh compiler lifting almost every instruction (including FP/SIMD/system ops and exact flag semantics) into P-Code. |
| **SSA & Optimization** | Intra-block copy/constant prop, algebraic folding, simple DCE; **no** dominator tree or `Phi` nodes yet. | Full inter-procedural SSA with dominator trees, `Phi` nodes, alias/pointer analysis, dead-store elimination, and stack-frame modeling. |
| **Decompiler Quality** | Readable C for clean integer control flow (`if`/`else`, `while`, `do-while`, inline strings); everything typed `int64_t`, raw registers leak through. | Production-grade C decompiler with type propagation, struct/array/union field recovery, switch-table structuring, and interactive retyping/renaming. |
| **Type System & Debug Info** | None yet (no structs, enums, function prototypes, DWARF, PDB, or C++/Rust demangling). | Rich Data Type Manager, C header parser, DWARF/PDB loaders, built-in OS/libc type archives, and demanglers. |
| **Project Storage** | Embedded ACID `redb` `.chimera` database with instant incremental annotation writes and SHA-256 verification. | Proprietary binary database + Ghidra Server for multi-user versioned collaboration. |
| **UI & Ergonomics** | Modern, snappy Svelte 5 UI with virtualized binary-IPC disasm/hex views, 2D Canvas CFG + minimap, undo/redo. | Feature-rich but heavy Swing UI; docking windows, patch/assemble, entropy/memory maps, call trees, graph plugins. |
| **Scripting** | Sandboxed embedded **Luau** (zero deps, memory/step bounded) + native **PyO3 Python 3** (GIL-releasing). | Java + Jython (Python 2.7) + PyGhidra (Python 3 via JPype bridge). |
| **Debugging / Diffing** | None yet (static analysis only). | Built-in Debugger (GDB/LLDB/WinDbg/dbgeng), Version Tracking / BinDiff-style matching, P-Code emulator. |

---

## Where Chimera Excels Today

1. **Speed & Footprint**: Sub-10ms cold analysis on small-to-medium binaries, zero-copy `memmap2` backing, and `rayon` multi-core scaling make Chimera immediately useful for fast triage, CI pipelines, and batch Python automation.
2. **Clean Architecture**: Strictly decoupled crates (`chimera-core`, `chimera-ir`, `chimera-lua`, `chimera-py`, `chimera-cli`, `src-tauri`) with well-tested boundaries (all 29 Rust tests pass in < 1s).
3. **Modern UI Engineering**: Raw binary IPC viewport virtualization (`read_disasm_slice` / `read_hex_slice`) avoids marshaling megabytes of JSON into the webview, and Rust-side Sugiyama CFG layout keeps graph rendering smooth.
4. **Safe, Ergonomic Scripting**: Sandboxed Luau with memory and instruction-step caps is much safer for untrusted community plugins than Ghidra's unrestricted JVM scripting, and native PyO3 Python 3 avoids Jython's Python 2.7 legacy.
5. **Instant Incremental Saves**: Transactional `redb` storage persists individual renames/comments/colors/bookmarks incrementally without rewriting the project.

---

## Current Limitations to Keep in Mind

- **Stub/Thunk Name Resolution**: Calls into libc/system libraries appear as `sub_1000044c4("COLUMNS")` instead of `getenv("COLUMNS")` because Mach-O `__stubs`/`__auth_stubs`, ELF `.plt`, and PE IAT indirect jumps are not yet resolved to their imported symbol names.
- **Decompiler Maturity**:
  - Hand-written lifters lack FP/SIMD (`xmm`/`v0`), division (`idiv`/`div`), `movk`, `stur`/`ldur`, bitfield ops, and unconditionally elide AArch64 `stp`/`ldp`.
  - No true SSA (`Phi` nodes / dominance frontiers) or inter-block propagation/liveness, leading to noisy register assignments and `arg1` reuse artifacts.
  - No calling-convention selector (Windows x64 `rcx/rdx/r8/r9` and x86 `cdecl`/`stdcall` are unsupported; `x86_64` assumes System V).
- **CFG Completeness**: Indirect branches (`switch` jump tables) terminate block discovery with zero successors; stripped ELF/PE binaries without symbols miss uncalled functions (no `.eh_frame`/`.pdata` or prologue scanning).
- **Read-Only & Static-Only**: Hex view is read-only (no binary patching/assembling); no type/struct editor, no DWARF/PDB loader, no symbol demangling, no emulation or debugger.
- **64-Bit Address Precision in Scripting/UI**: JavaScript `number` (in `ui/src/lib/ipc.ts`) and Luau `number` are IEEE-754 doubles (53-bit exact integer range), which can lose low bits on kernel-space addresses (`0xffff_ffff_8000_0000`).
- **Documentation vs. Implementation Gaps (as of v0.1.0)**:
  - The top-level README mentions Sleigh lifting, WebGL CFG, hex editor, SQLite, and Lua custom loaders/instruction hooks; the current implementation uses hand-written P-Code lifters, HTML5 2D Canvas, a read-only hex viewer, `redb` only, and a single `on_analysis_complete` Luau hook.

---

## High-Impact Roadmap ("Nice Things to Have")

Prioritized by impact-to-effort ratio for reverse engineering usability:

### Tier 1 — Highest Immediate RE Value
1. **PLT / Mach-O `__stubs` / PE IAT Thunk Resolution**: Automatically name stub functions from relocation/binding/GOT/IAT tables so decompiler output shows `getenv("COLUMNS")` instead of `sub_1000044c4("COLUMNS")`.
2. **True SSA & Inter-Block Dataflow**: Compute dominator trees + dominance frontiers (Cooper-Harvey-Kennedy), insert `Phi` nodes, run inter-block copy/constant propagation and true def-use DCE, and split live ranges so parameter names (`arg1`) aren't clobbered by return values.
3. **Unwind-Table & Prologue Function Discovery**: Parse ELF `.eh_frame`, PE `.pdata` (Exception Directory), and common function prologues so stripped binaries recover full function lists.
4. **Switch / Jump-Table Recovery**: Pattern-match bounded indirect jumps (`cmp reg, N; ja default; jmp [table + reg*8]`) to recover complete CFGs and emit `switch`/`case` statements.

### Tier 2 — Core Reverse Engineering Ergonomics
5. **Type System & Struct/Prototype Editor**: Add primitive/pointer/struct/enum types, function signatures (with Windows x64, System V x64, x86 cdecl/stdcall, AAPCS64 calling conventions), and interactive retyping in the decompiler view.
6. **DWARF, PDB & Symbol Demangling**: Ingest DWARF (`gimli`) and PDB (`pdb`) debug info plus C++ (`cpp_demangle`), Rust (`rustc-demangle`), and Swift demangling.
7. **Broader Lifter Coverage or Real Sleigh Integration**: Either integrate a Rust Sleigh engine (e.g., `sleigh-rs` / `libsla`) to unlock 30+ architectures and exact flag/FP/SIMD semantics, or expand the native lifters to cover ARM32/Thumb, RISC-V, MIPS, and missing x86/ARM64 opcodes.
8. **Global Search & Navigation**: Byte pattern / masked hex search (`48 8b ?? ??`), mnemonic/text search, call-graph view, and `BigInt` address handling in the Tauri UI.

### Tier 3 — Power Features
9. **Binary Patching & Assembler**: Editable hex view, Keystone/iced-based instruction patching, and "Export Patched Binary".
10. **P-Code Micro-Emulator**: Lightweight concrete/symbolic execution over `chimera-ir` for deobfuscating strings, resolving indirect calls, and evaluating crypto routines.
11. **Expanded Plugin Hooks & UI Extensibility**: Auto-load `~/.config/chimera/plugins/` in the GUI, add `on_binary_load` / `on_function_decompile` / custom loader hooks, and allow plugins to register custom inspector panels or actions.
12. **Binary Diffing & Signature Matching**: Function hashing / CFG isomorphism diffing for patch analysis and FLIRT/Function-ID-style library recognition.
