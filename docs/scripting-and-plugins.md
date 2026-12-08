# Scripting & Plugin Reference

Chimera offers a two-tier automation architecture:

1. **Embedded Luau (`chimera-lua`)**: Compiled directly into the CLI and desktop GUI with zero external runtime dependencies, running inside a resource-limited sandbox.
2. **External Python (`chimera-py`)**: Native `PyO3` extension module (`import chimera`) for batch analysis, CI pipelines, and integration with the Python security ecosystem.

---

## Tier 1: Embedded Luau Plugins (`chimera-lua`)

Chimera embeds **Luau** (via `mlua` with the `luau` feature) rather than standard Lua 5.4, which supports compound operators (`+=`) and built-in sandboxing.

### Sandbox Limits (`SandboxConfig`)

By default:
- **Heap Memory Limit**: `64 MiB` (`64 * 1024 * 1024` bytes)
- **VM Interrupt Step Limit**: `500,000` VM steps per script load and per hook execution (prevents infinite loops)
- **Read Limit**: `project:read_bytes()` capped at `16 MiB` per call; `project:find_bytes()` capped at `10,000` matches
- **Isolated Environment**: `lua.sandbox(true)` freezes global tables and omits unsafe standard libraries (`io`, `os`, `dofile`, `loadfile`).

### Discovery & Execution

- **CLI**: Pass `--script path/to/plugin.lua` (repeatable) or `--load-plugins` (loads sorted `.lua`/`.luau` files from `$XDG_CONFIG_HOME/chimera/plugins/` or `~/.config/chimera/plugins/`).
- **Desktop GUI**: Click **Run Luau…** in the toolbar to pick and execute a script; output appears in the right-hand **Luau Plugin Console**.

### Global `chimera` Table

| Function / Field | Signature | Description |
|---|---|---|
| `chimera.version` | `string` | Crate version string (e.g., `"0.1.0"`). |
| `chimera.log(msg)` | `(string) -> ()` | Appends a log line to the plugin run report / GUI console. |
| `chimera.hex(addr)` | `(integer) -> string` | Formats an address as lowercase `"0x..."`. |
| `chimera.on_binary_load(fn)` | `(function(project)) -> ()` | Registers a lifecycle callback invoked when a binary is loaded. |
| `chimera.on_analysis_complete(fn)` | `(function(project)) -> ()` | Registers a lifecycle callback invoked after analysis completes. |

### `Project` Userdata Methods

- **Metadata**: `arch()`, `format()`, `entry_point()`, `image_base()`, `segments()`, `sections()`
- **Queries**: `functions()`, `function_at(addr)`, `function_by_name(name)`, `strings()`, `xrefs_to(addr)`, `xrefs_from(addr)`
- **Memory & Search**: `read_bytes(addr, len)` *(returns byte string or `nil`)*, `read_u8(addr)`, `read_u16(addr)`, `read_u32(addr)`, `read_u64(addr)`, `find_bytes(pattern)` *(exact byte string)*, `find_pattern(spec)` *(wildcard hex pattern like `"48 8b ?? 00"`)*
- **Annotations (undoable & auto-persisted if DB attached)**:
  - `rename(addr, name)`, `set_comment(addr, comment)`, `set_color(addr, hex)`, `set_bookmark(addr, label)`
  - `display_name(addr)`, `comment_at(addr)`, `color_at(addr)`, `bookmark_at(addr)`

### `Function`, `BasicBlock`, `Instruction`, `Xref`, `ExtractedString` Methods

- **`Function`**: `entry()`, `name()`, `size()`, `call_count()`, `instruction_count()`, `block_count()`, `blocks()`, `callees()`, `xrefs_to()`, `rename(name)`, `set_comment(s)`, `set_color(hex)`, `set_bookmark(s)`, `comment()`, `color()`, `bookmark()`
- **`BasicBlock`**: `start()`, `end_addr()`, `size()`, `instructions()`
- **`Instruction`**: `addr()`, `mnemonic()`, `operands()`, `len()`, `bytes()`
- **`Xref`**: `from_addr()`, `to_addr()`, `from_func()`, `kind()` (`"call" | "jump" | "data" | "string"`)
- **`ExtractedString`**: `addr()`, `value()`, `encoding()` (`"ascii" | "utf16le"`), `section()`

> **Precision Note**: Luau numbers are IEEE-754 64-bit floats, which represent integers exactly up to $2^{53} - 1$. User-space 64-bit addresses (e.g., `0x1_0000_1000`) are exact, while upper canonical kernel-space addresses (`0xffff_ffff_...`) may lose precision.

### Example Luau Plugin

```lua
-- Highlight unnamed functions with > 15 callees
chimera.on_analysis_complete(function(project)
    local flagged = 0
    for _, func in ipairs(project:functions()) do
        if func:name():match("^sub_") and func:call_count() > 15 then
            func:set_comment("High-complexity wrapper candidate")
            func:set_color("#e06c75")
            flagged += 1
        end
    end
    chimera.log("Flagged " .. tostring(flagged) .. " functions")
end)
```

See `plugins/find_crypto_constants.lua` and `plugins/highlight_calls.lua` for complete built-in examples.

---

## Tier 2: Python Bindings (`chimera-py`)

`chimera-py` exposes Chimera's Rust core and decompiler to Python 3.9+ using `PyO3` (`abi3-py39`), complete with `.pyi` type stubs (`crates/chimera-py/python/chimera/__init__.pyi`).

### Building & Testing

```bash
cd crates/chimera-py
# Build and install into the active virtualenv
maturin develop --release

# Run the Python integration test suite
python3 -m unittest discover -s tests
```

### Module Functions

| Function | Signature | Description |
|---|---|---|
| `chimera.open_binary` | `(path, arch=None, raw=False, base=0) -> Project` | Opens an ELF/Mach-O/PE/raw file or `.chimera` project automatically. |
| `chimera.open_project` | `(path, binary=None) -> Project` | Opens a saved `.chimera` `redb` database with optional backing binary override. |
| `chimera.from_bytes` | `(data, arch="x86_64", raw=True, base=0) -> Project` | Loads raw shellcode or a container binary directly from `bytes`. |
| `chimera.demangle` | `(name) -> str` | Demangles a Rust (legacy/v0) or Itanium C++ symbol name. |

### `Project` API

- **Context Manager**: Supports `with chimera.open_project("out.chimera") as proj:` (calls `proj.close()` on exit to release the `redb` file lock).
- **Properties**: `arch`, `format`, `endianness`, `image_base`, `entry_point`, `sha256`, `can_undo`, `can_redo`, `functions`, `strings`, `xrefs`, `segments`.
- **Analysis & Decompilation (GIL-releasing)**:
  - `analyze(min_string_len=4)` — releases the Python GIL while `rayon` runs across CPU cores.
  - `decompile(addr) -> DecompiledFunction` — releases the GIL and returns `.func_entry`, `.func_name`, `.signature`, `.code`, `.pcode`, `.lines`.
- **Queries & Memory**: `function_at(addr)`, `function_by_name(name)`, `xrefs_to(addr)`, `xrefs_from(addr)`, `read_bytes(addr, length)`, `read_u32(addr)`, `read_u64(addr)`, `search_pattern(pattern, limit=1000)` *(GIL-releasing masked hex search)*.
- **Annotations & Persistence**: `rename(addr, name)`, `set_comment(addr, text)`, `set_color(addr, hex)`, `set_bookmark(addr, label)`, `display_name(addr)`, `comment_at(addr)`, `color_at(addr)`, `bookmark_at(addr)`, `undo()`, `redo()`, `save(path=None)`, `close()`, `export_json()`.

### `Function` API

- **Properties**: `entry`, `name`, `size`, `call_count`, `instruction_count`, `block_count`, `callees`, `blocks`, `xrefs_to`, `comment`, `color`, `bookmark`.
- **Methods**: `rename(name)`, `set_comment(s)`, `set_color(hex)`, `set_bookmark(s)`, `decompile() -> DecompiledFunction`, `to_dot() -> str`.

### Example Python Workflow

```python
import chimera

with chimera.open_binary("/bin/ls", arch="aarch64") as proj:
    proj.analyze()
    print(f"Loaded {proj.format} ({proj.arch}): {len(proj.functions)} functions")

    for func in proj.functions:
        if func.call_count > 5:
            dec = func.decompile()
            print(dec.signature)

    proj.save("ls_arm64.chimera")
```
