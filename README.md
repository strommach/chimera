# Chimera

**A fast, memory-safe, Rust-powered reverse engineering suite and binary analysis platform.**

Chimera is an open-source reverse engineering framework inspired by Ghidra and Binary Ninja. Built from the ground up with a headless Rust analysis engine, a modern Tauri desktop frontend, and a dual-tier Lua/Python scripting API, Chimera eliminates JVM startup latency and memory bloat while scaling cleanly across large binaries.


## Key Features

* **Zero-Copy Headless Analysis Core (`chimera-core`):** Memory-mapped binary loading (`memmap2`) paired with work-stealing parallel disassembly, Mach-O/ELF/PE import stub/PLT/IAT resolution, `.pdata`/`.eh_frame` unwind-table function discovery, jump-table switch recovery, C++/Rust demangling, masked hex pattern search, and cross-reference (xref) resolution via `rayon`.
* **Multi-Architecture Disassembly & Decompilation (`chimera-ir`):** Native support for PE, ELF, Mach-O (including Fat/Universal slices), and raw blobs (`goblin`), high-throughput x86/x64 decoding (`iced-x86`), AArch64 disassembly (`capstone`), and custom P-Code IR lifting with Cooper-Harvey-Kennedy dominator-tree SSA (`Phi` nodes), calling-convention awareness (`SysV64`, `Win64`, `AAPCS64`), and structured C (`if`/`else`/`while`/`do-while`/`switch`) decompilation.
* **Responsive Tauri Desktop UI (`chimera-ui`):** Lightweight native Svelte 5 shell with viewport-virtualized disassembly and hex views over raw binary IPC streaming, plus interactive 2D Canvas Control Flow Graph (CFG) rendering with minimap.
* **Instant Project Persistence:** Embedded transactional storage (`redb`) for near-instant `.chimera` project saves, SHA-256 binary integrity checks, undo/redo annotations, and incremental database updates.
* **Dual-Tier Plugin Ecosystem:**
  * **Embedded Luau (`mlua`):** Zero-dependency, memory- and step-sandboxed runtime compiled directly into the binary for analysis/load hooks (`on_binary_load`, `on_analysis_complete`) and automated annotation scripts.
  * **Python API (`PyO3`):** Full GIL-releasing bindings to Chimera's analysis objects (`Project`, `Function`, `BasicBlock`, `Instruction`, `Xref`, `DecompiledFunction`) with `.pyi` type stubs for malware triage and batch workflows.

See the [full documentation](./docs/README.md) for architecture internals, IR/decompiler details, CLI/GUI guides, scripting APIs, and a candid comparison with Ghidra.


## Architecture Overview

Chimera strictly decouples its static analysis engine from the user interface so the core can run standalone in CLI or CI/CD pipelines.

```text
chimera/
├── crates/
│   ├── chimera-core/        # Binary loaders, disassemblers, CFG builder, xrefs, & storage
│   ├── chimera-ir/          # Sleigh lifter, P-Code IR, SSA passes, & decompiler pipeline
│   ├── chimera-lua/         # Embedded Lua scripting host and sandboxed plugin API
│   ├── chimera-py/          # PyO3 bindings for external Python automation
│   └── chimera-cli/         # Headless batch analyzer and project exporter
├── src-tauri/               # Tauri backend, raw binary IPC handlers, & viewport slicing
├── ui/                      # Frontend workspace (virtualized listing, hex view, Canvas CFG)
└── plugins/                 # Official Lua & Python community plugins

```

### Design Principles

1. **Viewport Virtualization:** The frontend never loads an entire binary into memory. UI components request visible address ranges over Tauri's raw binary IPC channels (`Vec<u8>`), keeping frame rates smooth even on multi-hundred-megabyte firmware images or game binaries.
2. **Decoupled Storage:** Analysis artifacts (symbols, comments, structs, disassembly cache) live in an embedded key-value store separate from the raw input binary.


## Getting Started

### Prerequisites

* **Rust Toolchain:** `1.80+` (`rustup` with `cargo`)
* **Node.js / Package Manager:** `Node.js 20+` and `pnpm` (or `npm`)
* **Tauri System Dependencies:** Platform-specific WebView libraries (see [Tauri Prerequisites](https://tauri.app/start/prerequisites/))
* **Optional (Python Plugins):** Python `3.10+` development headers (`python3-dev`)

### Building from Source

```bash
# 1. Clone the repository
git clone https://github.com/your-username/chimera.git
cd chimera

# 2. Install frontend dependencies
cd ui && pnpm install && cd ..

# 3. Run the desktop application in development mode
cargo tauri dev

# 4. (Optional) Build the standalone headless CLI
cargo build --release -p chimera-cli

```

## Usage

### Desktop GUI

Launch the Chimera desktop client and open any PE, ELF, Mach-O, or raw binary blob:

```bash
cargo tauri run --release

```

### Headless CLI Analysis

Run automated analysis and export function graphs or JSON summaries without launching the GUI:

```bash
./target/release/chimera-cli analyze ./samples/target.bin \
  --arch x86_64 \
  --script ./plugins/find_crypto_constants.lua \
  --output ./analysis.chimera

```


## Plugin Development

### Lua Plugin Example (Embedded Runtime)

Place `.lua` scripts in `~/.config/chimera/plugins/` to load them automatically at startup:

```lua
-- plugins/highlight_calls.lua
chimera.on_analysis_complete(function(project)
    for _, func in ipairs(project:functions()) do
        if func:name():match("^sub_") and func:call_count() > 15 then
            func:set_comment("High-complexity wrapper candidate")
            func:set_color("#e06c75")
        end
    end
end)

```

### Python Scripting Example (Headless / External)

```python
import chimera

proj = chimera.open_binary("./samples/firmware.elf")
proj.analyze()

for func in proj.functions:
    for xref in func.xrefs_to:
        print(f"{func.name} referenced at {hex(xref.from_addr)}")

```

## Roadmap

* [x] Project workspace & core binary loader architecture (`goblin` + `memmap2`)
* [x] Parallel recursive-descent disassembler, xref engine, & jump-table recovery (`iced-x86` / `capstone`)
* [x] Mach-O `__stubs`/`__auth_stubs`, ELF PLT, & PE IAT thunk resolution + `.pdata`/`.eh_frame` discovery
* [x] Virtualized disassembly & hex viewer over Tauri binary IPC
* [x] Interactive 2D Canvas Control Flow Graph (CFG) viewer with minimap
* [x] P-Code IR lifting, dominator-tree SSA (`Phi` nodes), multi-ABI support, & structured C decompiler
* [x] C++/Rust symbol demangling & parallel masked hex byte-pattern search
* [x] Embedded sandboxed `mlua` (Luau) plugin host & `PyO3` Python bindings
