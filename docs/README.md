# Chimera Documentation

Welcome to the documentation for **Chimera**, a fast, memory-safe reverse engineering suite and binary analysis platform built in Rust with a Tauri + Svelte 5 desktop UI, headless CLI, embedded Luau plugin host, and PyO3 Python bindings.

## Documentation Map

| Guide | What It Covers |
|---|---|
| [Installation, Web UI, MCP & Skill](./installation-and-mcp.md) | One-command install scripts, Desktop bundles, Docker, Homebrew, `chimera serve` Web UI, `chimera mcp` server for AI models, and the `chimera-re` agent skill. |
| [Architecture Overview](./architecture.md) | Workspace crate layout, zero-copy binary loading (`memmap2` + `goblin`), parallel analysis engine, Sugiyama CFG layout, `redb` `.chimera` database schema, and Tauri/HTTP raw binary IPC wire format. |
| [P-Code IR & Decompiler](./ir-and-decompiler.md) | Custom P-Code IR model, x86/x86_64 and AArch64 lifters, optimization passes, C control-flow structuring, and current decompiler caveats. |
| [CLI & Desktop GUI Guide](./cli-and-gui.md) | Complete `chimera-cli` command reference, building and launching the Tauri desktop app, workspace views, and keyboard shortcuts. |
| [Scripting & Plugin Reference](./scripting-and-plugins.md) | Embedded sandboxed Luau plugin API (`chimera-lua`) and external PyO3 Python API (`chimera-py`), including sandbox limits and examples. |
| [Comparison with Ghidra & Roadmap](./ghidra-comparison.md) | Honest feature-by-feature comparison against Ghidra, where Chimera excels today, current limitations, and high-value future improvements. |

## Quick Start

### Prerequisites

- **Rust**: 1.80+ (`rustup` / `cargo`)
- **Node.js + pnpm**: Node 20+ and `pnpm` (for the desktop UI)
- **Tauri system dependencies**: Platform WebView libraries (WebKit2GTK on Linux, WebView2 on Windows, WKWebView on macOS)
- **Python 3.9+ & `maturin`** *(optional)*: Only needed to build the `chimera-py` Python extension

### Build & Run

```bash
# Run the Rust workspace test suite (excluding the PyO3 cdylib crate)
cargo test --workspace --exclude chimera-py

# Build the standalone headless CLI
cargo build --release -p chimera-cli

# Analyze a binary from the CLI
./target/release/chimera-cli analyze /bin/ls --output ls.chimera

# Decompile the entry point
./target/release/chimera-cli decompile ls.chimera

# Install UI dependencies and launch the desktop app in dev mode
cd ui && pnpm install && cd ..
cargo tauri dev
```

## Supported Targets (v0.1.0)

- **Binary Formats**: ELF, Mach-O (including Fat/Universal Mach-O slice selection), PE, and Raw flat blobs.
- **Architectures**: `x86` (32-bit), `x86_64` (64-bit), `aarch64` (ARM64).
- **Persistence**: Single-file transactional `.chimera` databases backed by `redb` (schema v1) with SHA-256 binary integrity checks.
