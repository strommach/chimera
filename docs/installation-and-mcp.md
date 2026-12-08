# Installation, Web UI, MCP Server & Agent Skill

Chimera ships as a **unified native binary** (`chimera` / `chimera-cli`) that runs in three modes — headless CLI, embedded HTTP Web UI, and stdio MCP server — alongside an optional native Tauri desktop application.

---

## 1. Installation Options

### Option A: One-Command Source Installer (macOS / Linux)

```bash
# Install `chimera` + `chimera-cli` (includes Web UI & MCP) into ~/.local/bin
./scripts/install.sh

# Also install the AI agent skill and build the native Desktop app (.dmg / .AppImage)
./scripts/install.sh --skill --desktop
```

Or via `Makefile`:

```bash
make install          # builds ui/dist + installs chimera & chimera-cli to ~/.local/bin
make install-skill    # installs skills/chimera-re into ~/.gemini/antigravity/skills/
make desktop          # builds native Tauri desktop bundle under target/release/bundle/
```

### Option B: `cargo install`

```bash
# Build frontend assets once (embedded into `chimera serve`)
pnpm --dir ui install && pnpm --dir ui build

# Install `chimera` and `chimera-cli` into ~/.cargo/bin
cargo install --path crates/chimera-cli
```

### Option C: Docker (Zero Local Dependencies)

```bash
docker build -t chimera .

# Serve the interactive Web UI on http://127.0.0.1:8080
docker run --rm -p 8080:8080 -v "$PWD:/work:ro" chimera serve /work/target.elf --host 0.0.0.0

# Run as a containerized stdio MCP server
docker run --rm -i -v "$PWD:/work:ro" chimera mcp /work/target.elf
```

### Option D: Prebuilt Releases & Homebrew

- **GitHub Releases** (`.github/workflows/release.yml`): Tagging `v*` builds:
  - Native desktop bundles: macOS `.dmg` (Apple Silicon & Intel), Linux `.AppImage`/`.deb`, Windows `.msi`/`.exe`.
  - Standalone `chimera` archives (`.tar.gz` / `.zip`) containing CLI + embedded Web UI + MCP server + plugins + agent skill.
- **Homebrew**: A ready-to-publish formula template lives at [`packaging/homebrew/chimera.rb`](../packaging/homebrew/chimera.rb).

---

## 2. Launching the Embedded Web UI (`chimera serve`)

`chimera serve` embeds the compiled Svelte 5 frontend directly inside the Rust binary and serves the exact same JSON and raw binary viewport endpoints (`application/octet-stream`) as the Tauri desktop app.

```bash
# Pre-load a binary and open the Web UI in your browser
chimera serve /bin/ls --port 8080 --open

# Open a saved .chimera database (e.g., annotated by an AI agent via MCP)
chimera serve analysis.chimera --open

# Remote / VM lab workflow over SSH port forwarding
ssh -L 8080:127.0.0.1:8080 analyst@malware-vm 'chimera serve /samples/payload.elf --port 8080'
# Then browse http://127.0.0.1:8080 locally
```

Flags:
- `--host <IP>` (default `127.0.0.1` — localhost-only for safety; pass `0.0.0.0` for Docker/LAN)
- `-p, --port <PORT>` (default `8080`)
- `--open` (auto-launches default browser)
- `--arch <x86|x86_64|aarch64>`, `--raw`, `--base <HEX>` (when pre-opening a target)

---

## 3. Native Stdio MCP Server (`chimera mcp`)

Chimera includes a native Model Context Protocol (JSON-RPC 2.0 over stdio) server that starts in milliseconds with zero JVM or external runtime dependencies.

### Client Configuration

Add this entry to your MCP client config (Antigravity, Claude Desktop, Claude Code, Cursor, etc. — also provided in [`skills/chimera-re/mcp-config.example.json`](../skills/chimera-re/mcp-config.example.json)):

```json
{
  "mcpServers": {
    "chimera": {
      "command": "chimera",
      "args": ["mcp"]
    }
  }
}
```

You can also pre-open a binary on startup:

```bash
chimera mcp /path/to/target.bin --arch x86_64 --raw --base 0x1000
```

### Exposed MCP Tools (14)

| Tool | Description |
|---|---|
| `chimera_open` | Open and analyze ELF, Mach-O (incl. Fat slices), PE, raw blob, or `.chimera` project |
| `chimera_info` | Return container metadata, segments, SHA-256, and analysis counts |
| `chimera_list_functions` | Paginate/filter functions by name or hex address |
| `chimera_list_strings` | Paginate/filter extracted ASCII & UTF-16LE strings |
| `chimera_disassemble` | CFG-grouped function disassembly (or linear disassembly with `linear_count`) |
| `chimera_decompile` | Structured C pseudocode (+ optional optimized SSA P-Code IR) |
| `chimera_get_xrefs` | Incoming & outgoing Call/Jump/Data/String xrefs + annotations |
| `chimera_search_pattern` | Parallel wildcard hex byte-pattern search (`"48 8b ?? 00"`) |
| `chimera_read_memory` | 16-byte/row hex + ASCII dump at any mapped virtual address |
| `chimera_annotate` | Undoable `rename`, `comment`, `color`, or `bookmark` mutation |
| `chimera_export_cfg` | Export function Control Flow Graph in Graphviz DOT format |
| `chimera_run_lua` | Execute a sandboxed Luau script file or inline Luau snippet |
| `chimera_save` | Persist analysis + annotations to a `.chimera` `redb` database |
| `chimera_demangle` | Demangle a Rust or Itanium C++ symbol name |

### Human + AI Shared `.chimera` Workflow

1. Ask your AI assistant to analyze a binary over MCP (it calls `chimera_open`, `chimera_list_strings`, `chimera_get_xrefs`, `chimera_decompile`, `chimera_annotate`, and `chimera_save`).
2. Open the saved `.chimera` file directly in **Chimera Desktop** or **`chimera serve <file>.chimera --open`** to inspect every AI rename, comment, bookmark, and color highlight interactively.

---

## 4. AI Agent Skill (`skills/chimera-re`)

The repository includes a ready-to-use agent skill at [`skills/chimera-re/SKILL.md`](../skills/chimera-re/SKILL.md) teaching AI models a structured 5-stage reverse engineering workflow (Triage -> Anchor & Pivot -> Decompile & Verify -> Iterative Rename/Color-Code -> Human Handoff).

Install locally with:

```bash
make install-skill
# or
./scripts/install.sh --skill
```
