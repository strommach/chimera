---
name: chimera-re
description: Reverse engineer ELF, Mach-O, PE, and raw binaries using Chimera's native Rust MCP server and CLI — triage, xref pivoting, SSA C decompilation, masked pattern search, Luau automation, and persistent .chimera project annotation for human handoff.
---

# Chimera Reverse Engineering Skill

Use this skill whenever asked to inspect, reverse engineer, triage, or document a compiled binary (ELF, Mach-O, Universal/Fat Mach-O, PE, or raw shellcode/firmware) or a saved `.chimera` project database.

## Preferred Interface

1. **If Chimera MCP tools (`chimera_open`, `chimera_decompile`, …) are connected**: prefer them — the project stays warm in memory across calls, and annotations update decompiled caller views immediately.
2. **Otherwise, use the `chimera` CLI** (`chimera info`, `chimera analyze`, `chimera decompile`, `chimera search`, `chimera annotate`). Always save an analysis cache (`--output <name>.chimera`) on the first step so subsequent commands load in milliseconds without re-analyzing.

---

## Standard 5-Stage Reverse Engineering Playbook

### Stage 1 — Binary Triage
1. Open the target (`chimera_open` or `chimera analyze <bin> -o <bin>.chimera`).
   - For Fat/Universal Mach-O binaries, specify `arch` (`aarch64` or `x86_64`) if you need a specific slice.
   - For raw shellcode/firmware, pass `raw: true`, `arch`, and `base` (e.g., `"0x1000"`).
2. Inspect metadata (`chimera_info`): format, architecture, endianness, SHA-256, segments, entry point, function/string/xref counts.
3. Scan high-signal indicators:
   - `chimera_list_strings` (filter for URLs, paths, error messages, format strings, env vars, version banners).
   - `chimera_run_lua` with `plugins/find_crypto_constants.lua` (bookmarks AES S-boxes, SHA-256 constants, ChaCha20/Salsa20, MD5/SHA-1 and annotates referencing functions).
   - `chimera_search_pattern` for known byte signatures or prologues (supports `??` wildcards, e.g. `"48 8b ?? 00 00 00"`).

### Stage 2 — Anchor & Pivot via Xrefs
1. Pick high-signal strings, crypto constants, or imported API stubs (Mach-O `__stubs`/`__auth_stubs`, ELF `.plt`, PE IAT names like `_getenv`, `puts`, `KERNEL32.dll!CreateFileW`).
2. Call `chimera_get_xrefs` on those addresses to find the exact functions referencing them.
3. Call `chimera_list_functions` (with `filter`) to locate entry points, exports, or high-fanout dispatchers (`call_count`).

### Stage 3 — Decompile & Verify
1. Call `chimera_decompile` on the candidate function.
2. Whenever you see:
   - `/* asm: ... */` (floating-point/SIMD or unlifted instruction),
   - an ambiguous indirect call/branch, or
   - a suspicious constant/pointer dereference,
   immediately cross-check with `chimera_disassemble` (and `chimera_read_memory` for referenced globals/tables) before drawing conclusions.
3. Use `chimera_decompile` with `include_pcode: true` if you need to trace exact SSA `Phi` merges or register widths.

### Stage 4 — Iterative Rename & Annotate
Work **bottom-up** (leaves -> helpers -> callers):
1. As soon as you determine what a `sub_<hex>` function does, rename it immediately with `chimera_annotate(kind="rename", addr="0x...", value="descriptive_name")`.
2. Add a concise one-line summary comment (`kind="comment"`) and optional bookmark (`kind="bookmark"`) for key findings.
3. Apply consistent color coding (`kind="color"`) so a human opening the project sees structure at a glance:
   - `#e06c75` (red): crypto, obfuscation, suspicious/dangerous sinks, entry points
   - `#d19a66` (orange): parsers, I/O, network/protocol handlers
   - `#61afef` (blue): main dispatchers / state machines
   - `#98c379` (green): verified clean helpers / wrappers
4. Re-decompile callers after renaming callees — Chimera automatically substitutes your new names into caller pseudocode!

### Stage 5 — Human Handoff
1. Persist all work with `chimera_save(path="<target>.chimera")`.
2. Tell the user they can inspect your annotations interactively via:
   - **Web UI**: `chimera serve <target>.chimera --open`
   - **Desktop App**: open `<target>.chimera` directly in Chimera Desktop.
3. Summarize findings with **exact virtual addresses**, recovered function names, key xrefs, and any caveats (e.g., unlifted SIMD blocks or indirect calls requiring dynamic verification).

---

## MCP Tool Quick Reference

| Tool | Purpose |
|---|---|
| `chimera_open` | Load & analyze ELF/Mach-O/PE/raw binary or `.chimera` DB |
| `chimera_info` | Container metadata, segments, SHA-256, counts |
| `chimera_list_functions` | Filter/paginate functions by name or hex address |
| `chimera_list_strings` | Filter/paginate ASCII & UTF-16LE strings |
| `chimera_disassemble` | CFG-grouped function disasm or linear decode |
| `chimera_decompile` | Structured C pseudocode (+ optional SSA P-Code IR) |
| `chimera_get_xrefs` | Incoming & outgoing Call/Jump/Data/String xrefs + annotations |
| `chimera_search_pattern` | Parallel masked hex search (`"48 8b ?? 00"`) |
| `chimera_read_memory` | 16-byte/row hex + ASCII dump at any mapped VA |
| `chimera_annotate` | Undoable `rename` / `comment` / `color` / `bookmark` |
| `chimera_export_cfg` | Graphviz DOT control flow graph |
| `chimera_run_lua` | Run sandboxed Luau file or inline script |
| `chimera_save` | Persist snapshot + annotations to `.chimera` `redb` DB |
| `chimera_demangle` | Demangle Rust or Itanium C++ symbol names |

## Inline Luau Automation Tip

When you need to scan or tag dozens of functions in one step, use `chimera_run_lua` with inline `source`:

```lua
chimera.on_analysis_complete(function(project)
    for _, func in ipairs(project:functions()) do
        if func:name():match("^sub_") and func:block_count() > 20 then
            func:set_color("#61afef")
            chimera.log("Large CFG: " .. func:name() .. " (" .. tostring(func:block_count()) .. " blocks)")
        end
    end
end)
```

## MCP Client Configuration

Add Chimera as a stdio MCP server in your AI client (Antigravity, Claude Desktop, Claude Code, Cursor, etc.):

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
