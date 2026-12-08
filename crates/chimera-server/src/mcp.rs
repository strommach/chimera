//! Native stdio Model Context Protocol (MCP) JSON-RPC 2.0 server for Chimera.
//!
//! Speaks newline-delimited JSON-RPC over `stdin`/`stdout`, exposing Chimera's
//! reverse engineering engine (load, analyze, disassemble, decompile, xrefs,
//! pattern search, Luau scripts, annotations, and `.chimera` persistence) to AI agents.

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use chimera_core::demangle_symbol;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::session::{parse_addr_str, ChimeraSession};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Runs the MCP server loop over standard input/output until EOF.
pub fn run_mcp_stdio(session: Arc<ChimeraSession>) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_mcp_io(session, stdin.lock(), stdout.lock())
}

/// Runs the MCP server loop over arbitrary `BufRead` / `Write` streams (handy for tests).
pub fn run_mcp_io<R: BufRead, W: Write>(
    session: Arc<ChimeraSession>,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {err}")
                    }
                });
                write_json_line(&mut writer, &resp)?;
                continue;
            }
        };

        // JSON-RPC notifications omit `id` and must not receive a response.
        let Some(id) = req.id else {
            continue;
        };

        let response = handle_request(&session, id, &req.method, &req.params);
        write_json_line(&mut writer, &response)?;
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn handle_request(session: &ChimeraSession, id: Value, method: &str, params: &Value) -> Value {
    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let negotiated = match client_ver {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => client_ver,
                _ => DEFAULT_PROTOCOL_VERSION,
            };
            ok_resp(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "chimera-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Chimera native Rust reverse engineering MCP server. Call chimera_open first (unless a binary was pre-loaded), inspect functions/strings/xrefs/decompilation, annotate findings with chimera_annotate, and persist with chimera_save for human review."
                }),
            )
        }
        "ping" => ok_resp(id, json!({})),
        "tools/list" => ok_resp(id, json!({ "tools": tool_definitions() })),
        "resources/list" => ok_resp(id, json!({ "resources": [] })),
        "prompts/list" => ok_resp(id, json!({ "prompts": [] })),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return err_resp(id, -32602, "tools/call missing 'name' string");
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(session, tool_name, &args) {
                Ok(text) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                ),
                Err(err_msg) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": format!("error: {err_msg}") }],
                        "isError": true
                    }),
                ),
            }
        }
        other => err_resp(id, -32601, &format!("Method not found: {other}")),
    }
}

fn ok_resp(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn err_resp(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn dispatch_tool(session: &ChimeraSession, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "chimera_open" => {
            let path = req_str(args, "path")?.to_string();
            let arch = args.get("arch").and_then(Value::as_str).map(str::to_string);
            let raw = args.get("raw").and_then(Value::as_bool);
            let base = opt_addr(args, "base")?;
            let summary = session.open_target(path, arch, raw, base)?;
            to_pretty_json(&summary)
        }
        "chimera_info" => {
            let summary = session
                .current_summary()?
                .ok_or_else(|| "no binary or project is currently open; call chimera_open first".to_string())?;
            to_pretty_json(&summary)
        }
        "chimera_list_functions" => {
            let filter = args.get("filter").and_then(Value::as_str).map(str::to_string);
            let offset = args.get("offset").and_then(Value::as_u64).map(|v| v as usize);
            let limit = args.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            let page = session.list_functions(filter, offset, limit)?;
            to_pretty_json(&page)
        }
        "chimera_list_strings" => {
            let filter = args.get("filter").and_then(Value::as_str).map(str::to_string);
            let offset = args.get("offset").and_then(Value::as_u64).map(|v| v as usize);
            let limit = args.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            let page = session.list_strings(filter, offset, limit)?;
            to_pretty_json(&page)
        }
        "chimera_disassemble" => {
            let target = args.get("target").and_then(Value::as_str);
            let linear_count = args
                .get("linear_count")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            session.format_disassembly(target, linear_count)
        }
        "chimera_decompile" => {
            let addr = match args.get("target").and_then(Value::as_str) {
                Some(q) => session.resolve_query(q)?,
                None => 0,
            };
            let include_pcode = args
                .get("include_pcode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dec = session
                .decompile_function(addr)?
                .ok_or_else(|| format!("no function found for address 0x{addr:x}"))?;
            if include_pcode {
                Ok(format!("{}\n\n/* --- Optimized P-Code IR --- */\n{}", dec.code, dec.pcode))
            } else {
                Ok(dec.code)
            }
        }
        "chimera_get_xrefs" => {
            let q = req_str(args, "target")?;
            let addr = session.resolve_query(q)?;
            let bundle = session.get_xrefs(addr)?;
            to_pretty_json(&bundle)
        }
        "chimera_search_pattern" => {
            let pattern = req_str(args, "pattern")?;
            let limit = args.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            let hits = session.search_bytes_pattern(pattern, limit)?;
            to_pretty_json(&hits)
        }
        "chimera_read_memory" => {
            let addr_str = req_str(args, "addr")?;
            let addr = session.resolve_query(addr_str)?;
            let len = args
                .get("length")
                .and_then(Value::as_u64)
                .unwrap_or(128) as usize;
            session.format_memory_hexdump(addr, len)
        }
        "chimera_annotate" => {
            let kind = req_str(args, "kind")?;
            let target = req_str(args, "addr")?;
            let addr = session.resolve_query(target)?;
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let st = session.apply_annotation(kind, addr, value)?;
            to_pretty_json(&st)
        }
        "chimera_export_cfg" => {
            let addr = match args.get("target").and_then(Value::as_str) {
                Some(q) => session.resolve_query(q)?,
                None => 0,
            };
            session
                .export_cfg_dot(addr)?
                .ok_or_else(|| format!("no function found for address 0x{addr:x}"))
        }
        "chimera_run_lua" => {
            let out = if let Some(path) = args.get("path").and_then(Value::as_str) {
                session.run_lua_script(path)?
            } else if let Some(source) = args.get("source").and_then(Value::as_str) {
                session.run_lua_source("<mcp-inline.lua>", source)?
            } else {
                return Err("provide either 'path' or 'source' for chimera_run_lua".into());
            };
            to_pretty_json(&out)
        }
        "chimera_save" => {
            let path = req_str(args, "path")?.to_string();
            let saved = session.save_project(path)?;
            Ok(format!("Saved Chimera project database to {saved}"))
        }
        "chimera_demangle" => {
            let raw = req_str(args, "name")?;
            Ok(demangle_symbol(raw))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, String> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing required string argument '{field}'"))
}

fn opt_addr(args: &Value, field: &str) -> Result<Option<u64>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid integer address for '{field}'")),
        Some(Value::String(s)) => parse_addr_str(s)
            .map(Some)
            .ok_or_else(|| format!("invalid hex/decimal address '{s}' for '{field}'")),
        _ => Err(format!("expected hex string or integer for '{field}'")),
    }
}

fn to_pretty_json<T: serde::Serialize>(val: &T) -> Result<String, String> {
    serde_json::to_string_pretty(val).map_err(|e| e.to_string())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "chimera_open",
            "description": "Open and analyze an ELF, Mach-O (including Fat universal), PE, raw binary blob, or saved .chimera project database.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to binary or .chimera project file." },
                    "arch": { "type": "string", "enum": ["x86", "x86_64", "aarch64"], "description": "Optional architecture hint (selects Fat Mach-O slice or raw arch)." },
                    "raw": { "type": "boolean", "description": "Treat input as a flat raw binary blob." },
                    "base": { "type": "string", "description": "Base virtual address for raw blobs (hex, e.g. '0x1000')." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chimera_info",
            "description": "Return metadata, segments, SHA-256, and analysis counts for the currently open binary/project.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "chimera_list_functions",
            "description": "List or filter recovered functions (returns entry address, demangled/renamed name, size, block/call/insn counts, color, comment).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "description": "Case-insensitive substring or hex address filter." },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 100 }
                }
            }
        },
        {
            "name": "chimera_list_strings",
            "description": "List or filter extracted printable ASCII and UTF-16LE strings with their virtual addresses and sections.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "description": "Case-insensitive substring filter." },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 100 }
                }
            }
        },
        {
            "name": "chimera_disassemble",
            "description": "Disassemble a function by name or hex address (CFG-grouped with inline xref/string comments), or linearly from an address if linear_count is set.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Function name or hex virtual address (defaults to entry point)." },
                    "linear_count": { "type": "integer", "minimum": 1, "maximum": 512, "description": "If provided, linearly decode up to N instructions from target." }
                }
            }
        },
        {
            "name": "chimera_decompile",
            "description": "Lift a function to SSA P-Code IR and decompile it to structured C-like pseudocode (with resolved imports, strings, switch/if/while).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Function name or hex address (defaults to entry point)." },
                    "include_pcode": { "type": "boolean", "description": "Include optimized SSA P-Code IR alongside C output." }
                }
            }
        },
        {
            "name": "chimera_get_xrefs",
            "description": "Inspect incoming and outgoing cross-references (Call, Jump, Data, String) and saved annotations for an address or symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Hex virtual address or function/symbol name." }
                },
                "required": ["target"]
            }
        },
        {
            "name": "chimera_search_pattern",
            "description": "Parallel masked hex byte-pattern search across all readable binary segments (supports '??', '?', '*' wildcards, e.g. '48 8b ?? 00').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "description": "Hex pattern with optional wildcards." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 100 }
                },
                "required": ["pattern"]
            }
        },
        {
            "name": "chimera_read_memory",
            "description": "Read raw bytes from virtual memory at an address or symbol and return a 16-byte-per-row hex + ASCII dump.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "addr": { "type": "string", "description": "Hex virtual address or symbol name." },
                    "length": { "type": "integer", "minimum": 1, "maximum": 4096, "default": 128 }
                },
                "required": ["addr"]
            }
        },
        {
            "name": "chimera_annotate",
            "description": "Apply an undoable annotation (rename, comment, color, or bookmark) at a virtual address or symbol. Persists incrementally if a .chimera database is attached.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["rename", "comment", "color", "bookmark"] },
                    "addr": { "type": "string", "description": "Hex virtual address or current function/symbol name." },
                    "value": { "type": ["string", "null"], "description": "New value, or null/empty string to clear." }
                },
                "required": ["kind", "addr"]
            }
        },
        {
            "name": "chimera_export_cfg",
            "description": "Export a function's Control Flow Graph (CFG) in Graphviz DOT format.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Function name or hex address (defaults to entry point)." }
                }
            }
        },
        {
            "name": "chimera_run_lua",
            "description": "Execute a sandboxed Luau script file or inline Luau snippet against the open project (e.g. crypto constant scanner or custom annotator).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a .lua / .luau plugin file on disk." },
                    "source": { "type": "string", "description": "Inline Luau script source using chimera.on_analysis_complete / chimera.on_binary_load." }
                }
            }
        },
        {
            "name": "chimera_save",
            "description": "Save the current analysis and all annotations to a single-file .chimera redb database for instant reopening in Desktop/Web UI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Output path (recommended extension: .chimera)." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chimera_demangle",
            "description": "Demangle a Rust (legacy/v0) or Itanium C++ symbol name.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Mangled symbol name." }
                },
                "required": ["name"]
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lifecycle_open_decompile_annotate_search_and_demangle() {
        let tmp = std::env::temp_dir().join(format!("chimera_mcp_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let bin_path = tmp.join("sample.bin");
        let db_path = tmp.join("sample.chimera");
        // x86_64: test edi, edi; je 0x100b; mov eax, 42; ret; nop; xor eax, eax; ret
        std::fs::write(
            &bin_path,
            [0x85u8, 0xff, 0x74, 0x07, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x31, 0xc0, 0xc3],
        )
        .unwrap();

        let requests = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "chimera_open",
                "arguments": {"path": bin_path.to_str().unwrap(), "arch": "x86_64", "raw": true, "base": "0x1000"}
            }}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "chimera_annotate",
                "arguments": {"kind": "rename", "addr": "0x1000", "value": "check_value"}
            }}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                "name": "chimera_decompile",
                "arguments": {"target": "check_value"}
            }}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                "name": "chimera_search_pattern",
                "arguments": {"pattern": "b8 ?? 00 00 00 c3"}
            }}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
                "name": "chimera_demangle",
                "arguments": {"name": "_ZN3foo3barEi"}
            }}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
                "name": "chimera_save",
                "arguments": {"path": db_path.to_str().unwrap()}
            }}),
        ];

        let mut input = String::new();
        for r in &requests {
            input.push_str(&serde_json::to_string(r).unwrap());
            input.push('\n');
        }

        let session = Arc::new(ChimeraSession::new());
        let mut output = Vec::new();
        run_mcp_io(session, io::Cursor::new(input.as_bytes()), &mut output).unwrap();

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // 8 requests with `id` (notification produces no response).
        assert_eq!(lines.len(), 8);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "chimera-mcp");
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 14);
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["result"]["isError"], false);

        let dec_text = lines[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(dec_text.contains("check_value"), "dec:\n{dec_text}");
        assert!(dec_text.contains("return 42;"), "dec:\n{dec_text}");

        let search_text = lines[5]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(search_text.contains("4100"), "expected 0x1004 = 4100 in {search_text}");

        assert_eq!(lines[6]["result"]["content"][0]["text"], "foo::bar(int)");
        assert!(db_path.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
