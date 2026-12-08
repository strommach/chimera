# Comparison with Ghidra & Roadmap

Chimera (`v0.1.0`, ~15.7k LOC) is a clean, lightweight, Rust-native reverse engineering platform inspired by Ghidra and Binary Ninja. Comparing it candidly against **Ghidra** (20+ years of NSA/community development, >1M LOC) clarifies where Chimera already shines and where substantial engineering remains.

---

## Side-by-Side Comparison

| Dimension | Chimera (v0.1.0) | Ghidra |
|---|---|---|
| **Runtime & Startup** | Native Rust + Tauri WebView; analyzes `/bin/ls` in **~8 ms** (even in debug builds) with minimal RAM. | JVM + Swing GUI + separate C++ decompiler process; multi-second startup and multi-GB heap on large binaries. |
| **Architectures** | **3**: `x86`, `x86_64`, `aarch64` (`iced-x86` + `capstone`). | **30+ families** (ARM/Thumb, MIPS, RISC-V, PPC, AVR, SPARC, 68k, Dalvik, JVM, BPF, etc.) via declarative Sleigh `.slaspec` files. |
| **Binary Formats** | ELF, Mach-O (including Fat slices + `LC_FUNCTION_STARTS`), PE, Raw blobs (`goblin`). | ELF, Mach-O, PE, COFF, DEX, APK, dyld shared cache, kernelcaches, firmware images, archives, custom loaders. |
| **Function Discovery** | Entry point, symbols, Mach-O `LC_FUNCTION_STARTS`, PE `.pdata`, ELF `.eh_frame`, 4 rounds of direct call/tail-call discovery, and jump-table recovery. | Recursive descent + linear sweep + `.eh_frame`/`.pdata` unwind tables + prologue patterns + jump table analysis + fid/FLIRT-like Function ID. |
| **Imports / Thunks** | Resolves Mach-O `__stubs`/`__auth_stubs` (`LC_DYSYMTAB` + GOT fallback), ELF `.plt`/`.plt.sec` (`pltrelocs`), and PE IAT jump thunks to imported names. | Full external symbol, thunk, PLT/GOT, Mach-O stub, and IAT resolution with library function signatures. |
| **IR & Lifting** | Hand-written Rust lifters emitting custom P-Code (broad integer/branch/bitfield/pair subset; FP/SIMD emit `/* asm: ... */`). | Full Sleigh compiler lifting almost every instruction (including FP/SIMD/system ops and exact flag semantics) into P-Code. |
| **SSA & Optimization** | Cooper-Harvey-Kennedy dominator tree + dominance frontiers, `Phi` nodes, inter-block copy/constant propagation, trivial `Phi` folding, and true SSA def-use DCE. | Full inter-procedural SSA with dominator trees, `Phi` nodes, alias/pointer analysis, dead-store elimination, and stack-frame modeling. |
| **Decompiler Quality** | Clean structured C (`if`/`else`, `while`, `do-while`, `switch`/`case`, inline strings, resolved library calls, exact store widths, separated `arg1..N` live ranges) with `SysV64`/`Win64`/`AAPCS64` awareness. | Production-grade C decompiler with type propagation, struct/array/union field recovery, and interactive retyping/renaming. |
| **Type System & Debug Info** | Rust & Itanium C++ symbol demangling built in; no struct/enum editor or DWARF/PDB loader yet. | Rich Data Type Manager, C header parser, DWARF/PDB loaders, built-in OS/libc type archives, and demanglers. |
| **Project Storage** | Embedded ACID `redb` `.chimera` database with instant incremental annotation writes and SHA-256 verification. | Proprietary binary database + Ghidra Server for multi-user versioned collaboration. |
| **UI & Ergonomics** | Modern, snappy Svelte 5 UI with virtualized binary-IPC disasm/hex views, 2D Canvas CFG + minimap, undo/redo. | Feature-rich but heavy Swing UI; docking windows, patch/assemble, entropy/memory maps, call trees, graph plugins. |
| **Scripting** | Sandboxed embedded **Luau** (zero deps, memory/step bounded) + native **PyO3 Python 3** (GIL-releasing). | Java + Jython (Python 2.7) + PyGhidra (Python 3 via JPype bridge). |
| **Debugging / Diffing** | None yet (static analysis only). | Built-in Debugger (GDB/LLDB/WinDbg/dbgeng), Version Tracking / BinDiff-style matching, P-Code emulator. |

---

## Where Chimera Excels Today

1. **Speed & Footprint**: Sub-10ms cold analysis on small-to-medium binaries, zero-copy `memmap2` backing, and `rayon` multi-core scaling make Chimera immediately useful for fast triage, CI pipelines, and batch Python automation.
2. **Clean Architecture**: Strictly decoupled crates (`chimera-core`, `chimera-ir`, `chimera-lua`, `chimera-py`, `chimera-cli`, `src-tauri`) with well-tested boundaries (all 40 Rust tests pass in < 1s).
3. **Modern UI Engineering**: Raw binary IPC viewport virtualization (`read_disasm_slice` / `read_hex_slice`) avoids marshaling megabytes of JSON into the webview, and Rust-side Sugiyama CFG layout keeps graph rendering smooth.
4. **Safe, Ergonomic Scripting**: Sandboxed Luau with memory and instruction-step caps is much safer for untrusted community plugins than Ghidra's unrestricted JVM scripting, and native PyO3 Python 3 avoids Jython's Python 2.7 legacy.
5. **Instant Incremental Saves**: Transactional `redb` storage persists individual renames/comments/colors/bookmarks incrementally without rewriting the project.

---

## Current Limitations to Keep in Mind

- **Floating-Point & SIMD Coverage**: Hand-written lifters cover integer ALU/branch/bitfield/memory instructions well, but SSE/AVX/NEON floating-point and vector ops still fall back to `/* asm: ... */`.
- **No Type System / Debug Info Yet**: No user-defined structs, enums, function prototypes, or DWARF/PDB symbol & type ingestion yet (C++/Rust symbol demangling is supported).
- **Read-Only & Static-Only**: Hex view is read-only (no binary patching/assembling); no P-Code emulator, debugger, or binary diffing.
- **64-Bit Address Precision in Scripting/UI**: JavaScript `number` (in `ui/src/lib/ipc.ts`) and Luau `number` are IEEE-754 doubles (53-bit exact integer range), which can lose low bits on kernel-space addresses (`0xffff_ffff_8000_0000`).

---

## High-Impact Roadmap ("Nice Things to Have")

### Completed Milestones
- [x] **PLT / Mach-O `__stubs` / PE IAT Thunk Resolution**: Names stub functions automatically (`_getenv("COLUMNS")`, `puts`, `KERNEL32.dll!ExitProcess`).
- [x] **Dominator-Tree SSA (`Phi` Nodes) & Inter-Block Optimization**: Cooper-Harvey-Kennedy dominators, `Phi` insertion, inter-block constant/copy propagation, true def-use DCE, and clean parameter live-range naming.
- [x] **Unwind-Table Function Discovery**: PE `.pdata` and ELF `.eh_frame` FDE parsing for stripped binaries.
- [x] **Jump-Table / `switch` Recovery**: Recovers x86/x86_64 and AArch64 switch tables into `EdgeKind::Switch` CFG edges and `switch`/`case` C output.
- [x] **Multi-ABI Calling Conventions, C++/Rust Demangling & Masked Byte-Pattern Search**: `SysV64`/`Win64`/`AAPCS64`, `demangle_symbol`, and parallel `48 8b ?? 00` search across CLI, Luau, Python, and Tauri IPC.

### Next Up
1. **Type System & Struct/Prototype Editor**: Add primitive/pointer/struct/enum types, function signatures, and interactive retyping in the decompiler view.
2. **DWARF (`gimli`) & PDB (`pdb`) Debug Info Loaders**: Ingest local variable names, source line mappings, and struct definitions from debug symbols.
3. **Broader Architecture & FP/SIMD Support (or Sleigh Integration)**: Integrate a Rust Sleigh engine (`libsla`/`sleigh-rs`) or expand native lifters to cover ARM32/Thumb, RISC-V, MIPS, and SSE/AVX/NEON.
4. **UI Search Panel, Call Graph View & `BigInt` Addresses**: Wire `searchBytesPattern` into a dedicated GUI search panel, add a whole-binary call-graph view, and migrate UI addresses to `BigInt` for kernel-space binaries.
5. **Binary Patching & Assembler**: Editable hex view, instruction patching, and "Export Patched Binary".
6. **P-Code Micro-Emulator & Binary Diffing**: Concrete/symbolic P-Code execution for string deobfuscation and function-hash/CFG diffing for patch analysis.
