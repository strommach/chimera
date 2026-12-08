# CLI & Desktop GUI Guide

Chimera provides both a standalone headless CLI (`chimera-cli`) for scripting/CI workflows and a native Tauri v2 desktop application (`src-tauri` + `ui`).

---

## Headless CLI (`chimera-cli`)

### Building

```bash
cargo build --release -p chimera-cli
# Binary path: ./target/release/chimera-cli
```

### Common Target Flags

Most subcommands accept a `TARGET` (an ELF, Mach-O, PE, raw blob, or saved `.chimera` project) plus:

| Flag | Description |
|---|---|
| `--binary <PATH>` | Override the backing binary path when opening a `.chimera` project whose original binary moved. |
| `--arch <ARCH>` | Architecture hint (`x86`, `x86_64`, `aarch64`) — selects a Fat Mach-O slice or sets raw blob architecture. |
| `--raw` | Skip container parsing and treat input as a flat raw binary blob. |
| `--base <HEX>` | Base virtual address for raw binaries (default `0x0`, e.g., `0x1000`). |

### Subcommands

#### `info` — Inspect Container Metadata

```bash
chimera-cli info /bin/ls
chimera-cli info /bin/ls --arch x86_64 --json
```

Displays format, architecture, endianness, SHA-256, image base, entry point, segments, sections, and symbol counts.

#### `analyze` — Run Parallel Analysis & Save/Export

```bash
# Analyze and save to a .chimera redb project database
chimera-cli analyze /bin/ls --output ls.chimera

# Run Luau plugins during analysis and export a JSON report
chimera-cli analyze ./target.bin --raw --arch x86_64 --base 0x1000 \
  --script ./plugins/find_crypto_constants.lua \
  --script ./plugins/highlight_calls.lua \
  --output report.json

# Auto-load all .lua/.luau scripts from ~/.config/chimera/plugins/
chimera-cli analyze ./target.elf --load-plugins --force --limit 50
```

Options: `--min-str-len <N>` (default `4`), `--force` (re-analyze even if cached in `.chimera`), `--script <FILE>` (repeatable), `--load-plugins`, `-o/--output <PATH>` (`.chimera` saves a database; any other extension writes JSON), `--limit <N>` (functions table rows, default `25`).

#### `disasm` — Disassemble Functions or Linear Ranges

```bash
# Disassemble the entry point with CFG block labels and xref comments
chimera-cli disasm ls.chimera

# Disassemble a specific function by name or hex entry address
chimera-cli disasm ls.chimera -f 0x10000071c
chimera-cli disasm ls.chimera -f _main

# Linear disassembly from an arbitrary virtual address
chimera-cli disasm /bin/ls --addr 0x100000700 -n 40
```

#### `strings` — Extract ASCII & UTF-16LE Strings

```bash
chimera-cli strings /bin/ls --min-len 6 --filter "color" --limit 50
chimera-cli strings ls.chimera --json
```

#### `xrefs` — Inspect Cross-References

```bash
chimera-cli xrefs ls.chimera 0x1000044c4
chimera-cli xrefs ls.chimera _entry
```

Prints both incoming (`<-`) and outgoing (`->`) `Call`, `Jump`, `Data`, and `String` xrefs.

#### `cfg` — Export Function Control Flow Graph (Graphviz DOT)

```bash
chimera-cli cfg ls.chimera -f _entry -o entry.dot
dot -Tsvg entry.dot -o entry.svg
```

#### `decompile` — Emit C Pseudocode or P-Code IR

```bash
# Structured C-like pseudocode
chimera-cli decompile ls.chimera -f _entry

# Optimized P-Code IR
chimera-cli decompile ls.chimera -f _entry --pcode
```

#### `search` — Masked Hex Byte-Pattern Search

```bash
# Search readable segments using wildcard bytes (`??`, `?`, or `*`)
chimera search /bin/ls "31 00 00 90 ?? ?? ?? 91" --limit 20
chimera search ./target.elf "48 8b ?? 00 00 00" --json
```

#### `serve` — Launch Embedded Web UI

```bash
chimera serve /bin/ls --port 8080 --open
chimera serve ls.chimera --host 127.0.0.1 --port 8080
```

#### `mcp` — Run Native Stdio MCP Server

```bash
chimera mcp
chimera mcp /bin/ls --arch aarch64
```

See [Installation, Web UI, MCP & Skill](./installation-and-mcp.md) for client configuration and tool schemas.

#### `annotate` — View or Edit `.chimera` Project Annotations

```bash
# List all saved renames, comments, colors, and bookmarks
chimera-cli annotate ls.chimera --list

# Incrementally update annotations (persisted immediately to redb)
chimera-cli annotate ls.chimera --addr 0x1000044c4 \
  --rename getenv_stub \
  --comment "Imports getenv" \
  --color "#98c379" \
  --bookmark "libc getenv"

# Clear an annotation by passing an empty string
chimera-cli annotate ls.chimera --addr 0x1000044c4 --comment ""
```

---

## Desktop GUI (`src-tauri` + `ui`)

### Running

```bash
# Install frontend dependencies once
cd ui && pnpm install && cd ..

# Development mode (hot-reloading Svelte frontend + Tauri backend)
cargo tauri dev

# Release build / run
cargo tauri build
```

### Workspace Layout

1. **Top Toolbar**:
   - **Open… / Open Path / Save `.chimera`**: Open any supported binary or `.chimera` project and save snapshots.
   - **Arch Selector**: Optional slice hint (`Auto`, `AArch64`, `x86_64`, `x86`) for Fat Mach-O binaries.
   - **Navigation**: Back (`←`), Forward (`→`), and Goto (`G`).
   - **Undo / Redo** & **Run Luau…**: Reverse/reapply annotation mutations and execute sandboxed Luau scripts on demand.
   - **View Switcher**: Switch between **Disassembly (1)**, **Hex (2)**, **Graph (3)**, and **Decompiler (4)**.
2. **Left Sidebar (`Sidebar.svelte`)**:
   - **Functions**: Searchable by name or hex address, showing custom color swatches.
   - **Strings**: Searchable list of extracted ASCII/UTF-16LE strings; clicking navigates to the string address.
   - **Segments**: Mapped virtual segments with address range, size, and `rwx` permissions.
3. **Center Viewport**:
   - **Disassembly View**: Virtualized listing fetched in slices via raw binary IPC. Click to select, double-click calls/branches/xrefs to follow targets.
   - **Hex View**: Virtualized 16-byte/row hex + ASCII viewer per segment (read-only). Automatically switches segments when jumping to a data/string address.
   - **Graph (CFG) View**: Interactive 2D Canvas Sugiyama CFG with pan/zoom, Fit/Reset/Center controls, color-coded edges (`green`=true, `red`=false, `blue`=unconditional, dashed back-edges), clickable instructions, and an interactive minimap.
   - **Decompiler View**: Toggle between syntax-highlighted **C Pseudocode** and **P-Code IR**, click lines to sync the selected address, or copy output to clipboard.
4. **Right Inspector (`InspectorPanel.svelte`)**:
   - Shows the selected address, display name, bookmark, comment, quick Rename/Comment buttons, 5-color highlight palette, clickable Incoming/Outgoing Xrefs, and the **Luau Plugin Console**.

### Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `1` / `2` / `3` / `4` | Switch to Disassembly / Hex / Graph (CFG) / Decompiler view |
| `Space` | Toggle between Disassembly and Graph (CFG) view |
| `Tab` | Toggle between Disassembly and Decompiler view |
| `G` | Open Goto Address modal (hex) |
| `N` | Rename symbol/function at selected address |
| `;` | Edit comment at selected address |
| `Esc` | Close active modal, or navigate back in history |
| `Cmd/Ctrl + Z` | Undo last annotation mutation |
| `Cmd/Ctrl + Shift + Z` | Redo annotation mutation |
