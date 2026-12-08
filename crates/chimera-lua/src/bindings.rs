use std::sync::{Arc, Mutex};

use chimera_core::{
    Addr, BasicBlock, ExtractedString, Instruction, Project, StringEncoding, Xref, XrefKind,
};
use mlua::{Error as LuaError, Lua, Result as LuaResult, UserData, UserDataMethods};

/// Thread-safe handle to a [`Project`] shared between Rust and embedded Luau plugins.
pub type SharedProject = Arc<Mutex<Project>>;

const MAX_LUA_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_FIND_BYTES_RESULTS: usize = 10_000;

fn lock_project(proj: &SharedProject) -> LuaResult<std::sync::MutexGuard<'_, Project>> {
    proj.lock()
        .map_err(|_| LuaError::runtime("project mutex poisoned"))
}

fn core_err(err: chimera_core::ChimeraError) -> LuaError {
    LuaError::runtime(err.to_string())
}

/// Luau userdata handle wrapping a [`Project`].
#[derive(Clone)]
pub struct LuaProject(pub SharedProject);

impl UserData for LuaProject {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("arch", |_, this, ()| {
            let p = lock_project(&this.0)?;
            Ok(p.image.arch.to_string())
        });

        methods.add_method("format", |_, this, ()| {
            let p = lock_project(&this.0)?;
            Ok(p.image.format.to_string())
        });

        methods.add_method("entry_point", |_, this, ()| {
            let p = lock_project(&this.0)?;
            Ok(p.image.entry_point)
        });

        methods.add_method("image_base", |_, this, ()| {
            let p = lock_project(&this.0)?;
            Ok(p.image.image_base)
        });

        methods.add_method("functions", |_, this, ()| {
            let p = lock_project(&this.0)?;
            let Some(ref analysis) = p.analysis else {
                return Ok(Vec::new());
            };
            let out: Vec<LuaFunction> = analysis
                .functions
                .iter()
                .map(|f| LuaFunction {
                    project: Arc::clone(&this.0),
                    entry: f.entry,
                })
                .collect();
            Ok(out)
        });

        methods.add_method("function_at", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            let exists = p
                .analysis
                .as_ref()
                .and_then(|a| a.function_at(addr))
                .is_some();
            Ok(exists.then(|| LuaFunction {
                project: Arc::clone(&this.0),
                entry: addr,
            }))
        });

        methods.add_method("function_by_name", |_, this, name: String| {
            let p = lock_project(&this.0)?;
            let found = p
                .analysis
                .as_ref()
                .and_then(|a| a.function_by_name(&name))
                .map(|f| f.entry);
            Ok(found.map(|entry| LuaFunction {
                project: Arc::clone(&this.0),
                entry,
            }))
        });

        methods.add_method("strings", |_, this, ()| {
            let p = lock_project(&this.0)?;
            let out: Vec<LuaString> = p
                .analysis
                .as_ref()
                .map(|a| a.strings.iter().cloned().map(LuaString).collect())
                .unwrap_or_default();
            Ok(out)
        });

        methods.add_method("xrefs_to", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            let out: Vec<LuaXref> = p
                .analysis
                .as_ref()
                .map(|a| a.xrefs_to(addr).into_iter().copied().map(LuaXref).collect())
                .unwrap_or_default();
            Ok(out)
        });

        methods.add_method("xrefs_from", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            let out: Vec<LuaXref> = p
                .analysis
                .as_ref()
                .map(|a| a.xrefs_from(addr).into_iter().copied().map(LuaXref).collect())
                .unwrap_or_default();
            Ok(out)
        });

        methods.add_method("segments", |lua, this, ()| {
            let p = lock_project(&this.0)?;
            let list = lua.create_table()?;
            for (idx, seg) in p.image.segments().iter().enumerate() {
                let t = lua.create_table()?;
                t.set("name", seg.name.as_str())?;
                t.set("va_start", seg.va_start)?;
                t.set("va_size", seg.va_size)?;
                t.set("file_offset", seg.file_offset)?;
                t.set("file_size", seg.file_size)?;
                t.set("permissions", seg.permissions.to_string())?;
                list.set(idx + 1, t)?;
            }
            Ok(list)
        });

        methods.add_method("sections", |lua, this, ()| {
            let p = lock_project(&this.0)?;
            let list = lua.create_table()?;
            for (idx, sec) in p.image.sections().iter().enumerate() {
                let t = lua.create_table()?;
                t.set("name", sec.name.as_str())?;
                t.set("va_start", sec.va_start)?;
                t.set("size", sec.size)?;
                t.set("is_code", sec.is_code)?;
                t.set("permissions", sec.permissions.to_string())?;
                list.set(idx + 1, t)?;
            }
            Ok(list)
        });

        methods.add_method("read_bytes", |lua, this, (addr, len): (Addr, usize)| {
            if len > MAX_LUA_READ_BYTES {
                return Err(LuaError::runtime(format!(
                    "read_bytes length {len} exceeds sandbox limit ({MAX_LUA_READ_BYTES} bytes)"
                )));
            }
            let p = lock_project(&this.0)?;
            match p.image.address_space.read_bytes(addr, len) {
                Ok(bytes) => Ok(Some(lua.create_string(&bytes)?)),
                Err(_) => Ok(None),
            }
        });

        methods.add_method("read_u8", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.image.address_space.read_u8(addr).ok().map(u64::from))
        });

        methods.add_method("read_u16", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.image.address_space.read_u16(addr).ok().map(u64::from))
        });

        methods.add_method("read_u32", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.image.address_space.read_u32(addr).ok().map(u64::from))
        });

        methods.add_method("read_u64", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.image.address_space.read_u64(addr).ok())
        });

        methods.add_method("find_bytes", |_, this, pattern: mlua::String| {
            let needle = pattern.as_bytes();
            if needle.is_empty() {
                return Ok(Vec::<Addr>::new());
            }
            let p = lock_project(&this.0)?;
            let mut matches = Vec::new();
            for seg in p.image.segments() {
                if !seg.permissions.read || seg.file_size == 0 {
                    continue;
                }
                let Some(haystack) = p
                    .image
                    .address_space
                    .slice_at(seg.va_start, seg.file_size as usize)
                else {
                    continue;
                };
                if haystack.len() < needle.len() {
                    continue;
                }
                let first = needle[0];
                let mut pos = 0usize;
                while pos + needle.len() <= haystack.len() {
                    if let Some(rel) = haystack[pos..haystack.len() - needle.len() + 1]
                        .iter()
                        .position(|&b| b == first)
                    {
                        let idx = pos + rel;
                        if &haystack[idx..idx + needle.len()] == needle.as_ref() {
                            matches.push(seg.va_start.saturating_add(idx as u64));
                            if matches.len() >= MAX_FIND_BYTES_RESULTS {
                                return Ok(matches);
                            }
                        }
                        pos = idx + 1;
                    } else {
                        break;
                    }
                }
            }
            Ok(matches)
        });

        methods.add_method("find_pattern", |_, this, spec: String| {
            let p = lock_project(&this.0)?;
            let hits = p
                .search_pattern(&spec, MAX_FIND_BYTES_RESULTS)
                .map_err(core_err)?;
            Ok(hits.into_iter().map(|m| m.addr).collect::<Vec<Addr>>())
        });

        methods.add_method("rename", |_, this, (addr, name): (Addr, String)| {
            let mut p = lock_project(&this.0)?;
            p.rename(addr, name).map_err(core_err)
        });

        methods.add_method("set_comment", |_, this, (addr, comment): (Addr, String)| {
            let mut p = lock_project(&this.0)?;
            p.set_comment(addr, comment).map_err(core_err)
        });

        methods.add_method("set_color", |_, this, (addr, color): (Addr, String)| {
            let mut p = lock_project(&this.0)?;
            p.set_color(addr, color).map_err(core_err)
        });

        methods.add_method("set_bookmark", |_, this, (addr, label): (Addr, String)| {
            let mut p = lock_project(&this.0)?;
            p.set_bookmark(addr, label).map_err(core_err)
        });

        methods.add_method("display_name", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.display_name(addr))
        });

        methods.add_method("comment_at", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.comment_at(addr).map(str::to_string))
        });

        methods.add_method("color_at", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.color_at(addr).map(str::to_string))
        });

        methods.add_method("bookmark_at", |_, this, addr: Addr| {
            let p = lock_project(&this.0)?;
            Ok(p.bookmark_at(addr).map(str::to_string))
        });
    }
}

/// Luau userdata handle referencing a recovered [`chimera_core::Function`].
#[derive(Clone)]
pub struct LuaFunction {
    project: SharedProject,
    entry: Addr,
}

impl UserData for LuaFunction {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("entry", |_, this, ()| Ok(this.entry));

        methods.add_method("name", |_, this, ()| {
            let p = lock_project(&this.project)?;
            let name = p
                .analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.name.clone())
                .or_else(|| p.display_name(this.entry))
                .unwrap_or_else(|| format!("sub_{:x}", this.entry));
            Ok(name)
        });

        methods.add_method("size", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.size)
                .unwrap_or(0))
        });

        methods.add_method("call_count", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.call_count())
                .unwrap_or(0))
        });

        methods.add_method("instruction_count", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.instruction_count())
                .unwrap_or(0))
        });

        methods.add_method("block_count", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.blocks.len())
                .unwrap_or(0))
        });

        methods.add_method("blocks", |_, this, ()| {
            let p = lock_project(&this.project)?;
            let blocks: Vec<LuaBasicBlock> = p
                .analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.blocks.iter().cloned().map(LuaBasicBlock).collect())
                .unwrap_or_default();
            Ok(blocks)
        });

        methods.add_method("callees", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.analysis
                .as_ref()
                .and_then(|a| a.function_at(this.entry))
                .map(|f| f.callees.clone())
                .unwrap_or_default())
        });

        methods.add_method("xrefs_to", |_, this, ()| {
            let p = lock_project(&this.project)?;
            let xrefs: Vec<LuaXref> = p
                .analysis
                .as_ref()
                .map(|a| {
                    a.xrefs_to(this.entry)
                        .into_iter()
                        .copied()
                        .map(LuaXref)
                        .collect()
                })
                .unwrap_or_default();
            Ok(xrefs)
        });

        methods.add_method("rename", |_, this, name: String| {
            let mut p = lock_project(&this.project)?;
            p.rename(this.entry, name).map_err(core_err)
        });

        methods.add_method("set_comment", |_, this, comment: String| {
            let mut p = lock_project(&this.project)?;
            p.set_comment(this.entry, comment).map_err(core_err)
        });

        methods.add_method("set_color", |_, this, color: String| {
            let mut p = lock_project(&this.project)?;
            p.set_color(this.entry, color).map_err(core_err)
        });

        methods.add_method("set_bookmark", |_, this, label: String| {
            let mut p = lock_project(&this.project)?;
            p.set_bookmark(this.entry, label).map_err(core_err)
        });

        methods.add_method("comment", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.comment_at(this.entry).map(str::to_string))
        });

        methods.add_method("color", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.color_at(this.entry).map(str::to_string))
        });

        methods.add_method("bookmark", |_, this, ()| {
            let p = lock_project(&this.project)?;
            Ok(p.bookmark_at(this.entry).map(str::to_string))
        });
    }
}

/// Luau userdata snapshot of a [`BasicBlock`].
#[derive(Clone)]
pub struct LuaBasicBlock(BasicBlock);

impl UserData for LuaBasicBlock {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("start", |_, this, ()| Ok(this.0.start));
        methods.add_method("end_addr", |_, this, ()| Ok(this.0.end));
        methods.add_method("size", |_, this, ()| Ok(this.0.byte_size()));
        methods.add_method("instructions", |_, this, ()| {
            let out: Vec<LuaInstruction> = this
                .0
                .instructions
                .iter()
                .cloned()
                .map(LuaInstruction)
                .collect();
            Ok(out)
        });
    }
}

/// Luau userdata snapshot of an [`Instruction`].
#[derive(Clone)]
pub struct LuaInstruction(Instruction);

impl UserData for LuaInstruction {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("addr", |_, this, ()| Ok(this.0.addr));
        methods.add_method("mnemonic", |_, this, ()| Ok(this.0.mnemonic.clone()));
        methods.add_method("operands", |_, this, ()| Ok(this.0.operands.clone()));
        methods.add_method("len", |_, this, ()| Ok(this.0.len()));
        methods.add_method("bytes", |lua: &Lua, this, ()| {
            lua.create_string(&this.0.bytes)
        });
    }
}

/// Luau userdata snapshot of an [`Xref`].
#[derive(Clone)]
pub struct LuaXref(Xref);

impl UserData for LuaXref {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("from_addr", |_, this, ()| Ok(this.0.from_addr));
        methods.add_method("to_addr", |_, this, ()| Ok(this.0.to_addr));
        methods.add_method("from_func", |_, this, ()| Ok(this.0.from_func));
        methods.add_method("kind", |_, this, ()| {
            let k = match this.0.kind {
                XrefKind::Call => "call",
                XrefKind::Jump => "jump",
                XrefKind::Data => "data",
                XrefKind::String => "string",
            };
            Ok(k)
        });
    }
}

/// Luau userdata snapshot of an [`ExtractedString`].
#[derive(Clone)]
pub struct LuaString(ExtractedString);

impl UserData for LuaString {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("addr", |_, this, ()| Ok(this.0.addr));
        methods.add_method("value", |_, this, ()| Ok(this.0.value.clone()));
        methods.add_method("encoding", |_, this, ()| {
            let enc = match this.0.encoding {
                StringEncoding::Ascii => "ascii",
                StringEncoding::Utf16Le => "utf16le",
            };
            Ok(enc)
        });
        methods.add_method("section", |_, this, ()| Ok(this.0.section.clone()));
    }
}
