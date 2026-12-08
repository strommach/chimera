# Architecture Overview

Chimera separates its static analysis engine from presentation and automation layers so the same core runs identically inside the desktop GUI, headless CLI, embedded Luau host, and Python bindings.

## Workspace Layout

```text
chimera/
├── crates/
│   ├── chimera-core/   # Loaders, AddressSpace, disassemblers, CFG/xref analysis, strings, redb storage, CFG layout, DOT/JSON export
│   ├── chimera-ir/     # P-Code IR, x86/x86_64 & AArch64 lifters, dominator-tree SSA optimizer, C pseudocode decompiler
│   ├── chimera-lua/    # Sandboxed Luau plugin host (mlua) and Project/Function/Xref userdata bindings
│   ├── chimera-py/     # PyO3 Python bindings (ABI3, Python 3.9+) with type stubs (.pyi)
│   ├── chimera-server/ # Shared ChimeraSession, binary viewport encoders, embedded Axum Web UI, and stdio MCP server
│   └── chimera-cli/    # Unified `chimera` / `chimera-cli` binary (headless CLI, `serve` Web UI, `mcp` server)
├── src-tauri/          # Thin Tauri v2 desktop wrapper delegating to `chimera-server::ChimeraSession`
├── ui/                 # Svelte 5 + TypeScript + Vite frontend (dual Tauri IPC + HTTP Web UI transport)
├── plugins/            # Built-in Luau scripts (find_crypto_constants.lua, highlight_calls.lua)
├── skills/             # AI agent reverse engineering skill (`chimera-re/SKILL.md`) and MCP config
├── packaging/          # Homebrew formula template
├── scripts/            # Source install script (`install.sh`)
└── docs/               # Project documentation
```

### Crate Dependency Graph

```text
           ┌──────────────┐
           │ chimera-core │
           └──────┬───────┘
        ┌─────────┼─────────┬──────────────┐
        ▼         ▼         ▼              │
  ┌───────────┐ ┌───────────┐              │
  │chimera-ir │ │chimera-lua│              │
  └─────┬─────┘ └─────┬─────┘              │
        ├─────────────┼──────────┐         │
        ▼             ▼          ▼         ▼
  ┌───────────┐ ┌───────────┐ ┌───────────────┐
  │chimera-py │ │chimera-cli│ │ src-tauri/ui  │
  └───────────┘ └───────────┘ └───────────────┘
```

---

## Core Engine (`chimera-core`)

### 1. Binary Loading & Virtual Memory (`loader.rs`, `memory.rs`)

- **Zero-Copy Backing**: `load_file()` maps files read-only via `memmap2::Mmap` wrapped in `Arc<BinaryBacking>`. `load_bytes()` supports owned `Vec<u8>` buffers for tests and Python byte streams.
- **Container Parsing**: `goblin::Object::parse` handles:
  - **ELF**: Maps `PT_LOAD` segments, allocated sections, `syms` + `dynsyms`, `e_entry`, parses `.eh_frame` DWARF CFI FDEs (`unwind.rs`) for stripped binaries, and resolves `.plt`/`.plt.sec`/`.plt.got` thunks via `pltrelocs`/`dynrelas`/`dynrels`.
  - **Mach-O**: Supports single-arch and Fat/Universal binaries (selecting `arch_hint` or defaulting to host arch), skips `__PAGEZERO`, extracts `__TEXT`/`__DATA` segments & sections, parses `LC_FUNCTION_STARTS` (ULEB128 delta-encoded offsets), nlist symbols, dyld exports, imports, and resolves `__stubs` / `__auth_stubs` via both `LC_DYSYMTAB` indirect symbol tables and GOT-slot thunk decoding.
  - **PE**: Maps COFF sections, exports, imports (`dll!name`), `entry`, parses `.pdata` (`RUNTIME_FUNCTION` entries for x86_64/ARM64 via `unwind.rs`), and resolves IAT indirect jump thunks to imported names.
  - **Raw**: Treats input as a single `RWX` code segment mapped at `LoadOptions.base_addr` with `arch_hint` (defaults to `x86_64`).
- **Symbol Demangling (`demangle.rs`)**: Automatically demangles Rust (legacy + v0) and C++ (Itanium ABI, including Mach-O `__Z`/`__R` prefixes) symbol names while leaving plain C names intact.
- **Masked Byte-Pattern Search (`search.rs`)**: `BytePattern` compiles wildcard hex strings (e.g., `"48 8b ?? 00 ??"`) and scans all readable segments in parallel via `rayon`.
- **`AddressSpace`**:
  - Maintains sorted `segments` and `sections` for `O(log N)` binary-search lookups (`segment_at`, `section_at`).
  - `slice_at(va, max_len)` returns a zero-copy `&[u8]` slice of file-backed bytes.
  - `read_bytes(va, len)` handles zero-filled `.bss` tails where `va_size > file_size`.
  - Typed reads (`read_u8`, `read_u16`, `read_u32`, `read_u64`) respect binary endianness.

### 2. Multi-Architecture Disassembly (`disasm/`)

All architectures implement the `Disassembler` trait (`decode_one`, `decode_linear`), allowing each `rayon` worker thread to instantiate a thread-local decoder via `map_init` with zero lock contention.

| Architecture | Backend | Flow & Data-Ref Extraction |
|---|---|---|
| `x86` / `x86_64` | `iced-x86` (Intel syntax) | Classifies branches/calls/returns/traps (`ud0`/`ud1`/`ud2`/`hlt`/`int3`); extracts RIP-relative and absolute displacement `data_refs`. |
| `aarch64` | `capstone` (ARM64 + detail) | Classifies `b`/`b.cond`/`cbz`/`cbnz`/`tbz`/`tbnz`/`bl`/`blr`/`br`/`ret`/`retaa`/`retab`/`brk`/`hlt`; emits `PcRelHint` (`Adrp`, `AddImm`, `MemBaseDisp`) for `ADRP+ADD` and `ADRP+LDR` resolution. |

### 3. Parallel Static Analysis (`analysis.rs`, `strings.rs`)

`analyze_image()` executes in four phases:

1. **Parallel String Extraction** (`extract_strings`): Scans readable non-code sections (or all segments for raw blobs) in parallel with `rayon` for printable ASCII and UTF-16LE runs (default `min_len = 4`, `max_len = 512`).
2. **Function Seeding**: Collects aligned executable entry points from `entry_point`, `function_starts` (e.g., Mach-O `LC_FUNCTION_STARTS`), and non-external `Function`/`Entry` symbols.
3. **Iterative Parallel Recursive Descent**:
   - Runs up to `max_discovery_rounds` (default `4`) rounds.
   - Each round fans out over pending function entry addresses with `rayon::par_iter`.
   - Per function, a BFS worklist decodes instructions (stopping at another known function entry, traps, returns, or `max_blocks_per_function = 4096`), recovers x86/x86_64 and AArch64 switch jump tables on indirect branches (`JumpTable` + `EdgeKind::Switch`), partitions instructions into `BasicBlock`s at leaders/terminators, builds `CfgEdge`s (`Fallthrough`, `ConditionalTrue`, `ConditionalFalse`, `Unconditional`, `Switch`), and resolves intra-block xrefs (`Call`, `Jump`, `Data`, `String`) including AArch64 `ADRP+ADD` / `ADRP+LDR` page+offset pairs.
   - Newly discovered direct call targets and tail-call targets feed into the next round.
4. **Indexing**: `AnalysisResult` builds `FxHashMap` indices for `O(1)` lookup of `function_at`, `xrefs_to`, `xrefs_from`, and `string_at`.

### 4. Annotations, Undo/Redo, and Persistence (`annotations.rs`, `storage.rs`, `project.rs`)

- **Layered Annotations**: `Annotations` stores `BTreeMap<Addr, String>` maps for `renames`, `comments`, `colors`, and `bookmarks`, kept separate from the immutable `BinaryImage`.
- **Undo/Redo**: Every `ProjectMutation` computes its exact inverse and pushes onto a bounded `UndoStack` (default depth `512`). Mutations emit `ProjectEvent`s.
- **`.chimera` Storage (`redb`)**:
  - Single-file ACID key-value store (`SCHEMA_VERSION = 1`).
  - Tables:
    - `meta` (`&str -> &[u8]`): MessagePack-encoded `project_meta`, `xrefs`, `strings`, and `has_analysis` flag.
    - `functions` (`u64 -> &[u8]`): Entry address to MessagePack-encoded `Function`.
    - `renames`, `comments`, `colors`, `bookmarks` (`u64 -> &str`): Direct address-keyed annotation tables.
  - **Incremental Writes**: Once a store is attached (`save_as` or `open_saved`), individual annotation edits call `persist_mutation()` to update only the touched annotation table entry (and function record on rename) in a single ACID transaction.
  - **Integrity Verification**: `open_saved()` computes the SHA-256 digest of the backing binary and returns `ChimeraError::BinaryMismatch` if the binary on disk changed.

### 5. CFG Layout Engine (`cfg_layout.rs`)

`layout_function_cfg()` computes deterministic world-space node rectangles and orthogonal edge polylines in Rust (keeping layout math off the UI thread):

1. DFS back-edge detection from the function entry block.
2. Longest-path layering on the resulting DAG (Kahn topological sort).
3. 3-pass top-down/bottom-up barycenter crossing reduction with directional bias (`ConditionalFalse` left, `ConditionalTrue` right).
4. Node bounding-box measurement from pre-formatted instruction lines and inline xref/string comments.
5. Centered horizontal layer positioning and orthogonal polyline routing (forward channel slots and right-hand back-edge gutters).

---

## Desktop Backend & Raw Binary IPC (`src-tauri/`)

`src-tauri` holds `AppState` (`Mutex<Option<SharedProject>>` + `Mutex<DisasmListingIndex>`).

- `open_target` runs loading, analysis, and index building on Tauri's blocking thread pool (`spawn_blocking`).
- `DisasmListingIndex` maintains a prefix-sum array of `FuncLineRange` entries so scrolling to any virtual line or jumping to an address is `O(log F)`.
- **Viewport Virtualization over Raw Binary IPC**: Instead of JSON-serializing large listings or byte arrays, `read_disasm_slice` and `read_hex_slice` return raw `tauri::ipc::Response(Vec<u8>)` frames decoded on the frontend with `DataView`.

### Disassembly Viewport Frame Format (`read_disasm_slice`)

All multi-byte integers are **little-endian**.

```text
Header (12 bytes):
  [0..4]   total_lines : u32
  [4..8]   start_line  : u32
  [8..12]  row_count   : u32

Repeated row_count times:
  kind          : u8   (0=Blank, 1=FuncHeader, 2=BlockLabel, 3=Instruction)
  flow          : u8   (0=Next, 1=Uncond, 2=Cond, 3=Call, 4=IndBranch, 5=IndCall, 6=Ret, 7=Trap)
  bytes_len     : u8   (capped at 16)
  reserved      : u8   (0)
  addr          : u64
  target_addr   : u64
  raw_bytes     : [u8; bytes_len]
  primary_len   : u16, primary_utf8   : [u8; primary_len]
  secondary_len : u16, secondary_utf8 : [u8; secondary_len]
  comment_len   : u16, comment_utf8   : [u8; comment_len]
  color_len     : u8,  color_utf8     : [u8; color_len]
```

### Hex Viewport Frame Format (`read_hex_slice`)

Capped at `256 KiB` per request.

```text
Header (16 bytes):
  [0..8]   va    : u64
  [8..12]  len   : u32
  [12..16] flags : u32 (0)
Body:
  [16..16+len] raw segment bytes (zero-filled for .bss tails)
```

---

## Frontend (`ui/`)

Built with **Svelte 5** (runes), **TypeScript**, and **Vite 6**:

- `Sidebar.svelte`: Paginated/filtered Functions, Strings, and Segments tabs.
- `DisasmView.svelte`: Virtualized scrollable listing driven by `readDisasmSlice`.
- `HexView.svelte`: Virtualized read-only hex + ASCII viewer driven by `readHexSlice` (16 bytes/row).
- `CfgView.svelte`: Interactive HTML5 2D Canvas renderer for `CfgLayout` with pan/zoom, click/double-click navigation, and an interactive minimap.
- `DecompilerView.svelte`: Syntax-highlighted C pseudocode and P-Code IR viewer with click-to-sync addresses and copy-to-clipboard.
- `InspectorPanel.svelte`: Address metadata, incoming/outgoing xrefs, quick annotation actions, 5-color highlight palette, and Luau plugin log console.
