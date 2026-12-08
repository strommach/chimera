# Chimera

**A fast, memory-safe, Rust-powered reverse engineering suite and binary analysis platform.**

Chimera is an open-source reverse engineering framework inspired by Ghidra and Binary Ninja. Built from the ground up with a headless Rust analysis engine, a modern Tauri desktop frontend, and a dual-tier Lua/Python scripting API, Chimera eliminates JVM startup latency and memory bloat while scaling cleanly across large binaries.


## Key Features

* **Zero-Copy Headless Analysis Core (`chimera-core`):** Memory-mapped binary loading (`memmap2`) paired with work-stealing parallel disassembly and cross-reference (xref) resolution via `rayon`.
* **Multi-Architecture Disassembly & Lifting:** Native support for PE, ELF, and Mach-O formats (`goblin`), high-throughput x86/x64 decoding (`iced-x86`), multi-arch disassembly (`capstone`), and Sleigh-based P-Code lifting for intermediate representation (IR) analysis and decompilation.
* **Responsive Tauri Desktop UI (`chimera-ui`):** Lightweight native shell with viewport-virtualized disassembly/hex views, raw binary IPC streaming, and hardware-accelerated Control Flow Graph (CFG) rendering.
* **Instant Project Persistence:** Embedded transactional storage (`redb` / SQLite) for near-instant project saves, function annotations, custom types, and incremental database updates.
* **Dual-Tier Plugin Ecosystem:**
  * **Embedded Lua (`mlua`):** Zero-dependency, sandboxed runtime compiled directly into the binary for fast UI extensions, custom loaders, and hot-path instruction hooks.
  * **Python API (`PyO3`):** Full bindings to Chimera's analysis objects (`Project`, `Function`, `BasicBlock`, `Instruction`, `Xref`) for automated malware triage, symbolic execution, and batch workflows.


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
* [x] Parallel recursive-descent disassembler & xref engine (`iced-x86` / `capstone`)
* [ ] Virtualized disassembly & hex editor over Tauri binary IPC
* [ ] Canvas/WebGL interactive Control Flow Graph (CFG) viewer
* [ ] Sleigh P-Code lifting & initial C-like decompiler output
* [ ] Embedded `mlua` plugin host & API stabilization
* [ ] `PyO3` Python bindings & headless batch runner
