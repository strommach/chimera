use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use goblin::elf;
use goblin::mach;
use goblin::mach::constants::cputype;
use goblin::mach::load_command::CommandVariant;
use goblin::pe;
use goblin::Object;
use memmap2::Mmap;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::disasm::{create_disassembler, FlowKind, PcRelHint};
use crate::error::{ChimeraError, Result};
use crate::memory::{AddressSpace, BinaryBacking, BinaryImage};
use crate::types::{
    Addr, Arch, BinaryFormat, Endianness, Permissions, Section, Segment, Symbol, SymbolKind,
};
use crate::unwind::{parse_eh_frame_functions, parse_pe_pdata_functions};

/// Options controlling how a binary file or buffer is loaded.
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Preferred architecture (selects a slice in Fat Mach-O or sets the arch for raw blobs).
    pub arch_hint: Option<Arch>,
    /// Base virtual address for raw binary blobs.
    pub base_addr: Addr,
    /// Skip container parsing and treat the input as a raw flat binary blob.
    pub force_raw: bool,
}

/// Zero-copy loads a binary from disk using `memmap2`.
pub fn load_file(path: impl AsRef<Path>, opts: &LoadOptions) -> Result<BinaryImage> {
    let path = path.as_ref();
    let file = File::open(path)?;
    // SAFETY: The file is opened read-only and treated as an immutable byte backing.
    // Callers are expected not to concurrently truncate the underlying binary file.
    let mmap = unsafe { Mmap::map(&file)? };
    let backing = Arc::new(BinaryBacking::Mmap(mmap));
    parse_backing(backing, Some(path.to_path_buf()), opts)
}

/// Loads a binary from an owned byte buffer.
pub fn load_bytes(
    bytes: Vec<u8>,
    path: Option<PathBuf>,
    opts: &LoadOptions,
) -> Result<BinaryImage> {
    let backing = Arc::new(BinaryBacking::Owned(bytes));
    parse_backing(backing, path, opts)
}

fn parse_backing(
    backing: Arc<BinaryBacking>,
    path: Option<PathBuf>,
    opts: &LoadOptions,
) -> Result<BinaryImage> {
    let bytes = backing.as_bytes();
    if opts.force_raw {
        return load_raw(backing, path, opts);
    }

    match Object::parse(bytes).map_err(|e| ChimeraError::Parse(e.to_string()))? {
        Object::Elf(elf_obj) => load_elf(&elf_obj, Arc::clone(&backing), path),
        Object::Mach(mach_obj) => load_mach(mach_obj, Arc::clone(&backing), path, opts),
        Object::PE(pe_obj) => load_pe(&pe_obj, Arc::clone(&backing), path),
        Object::Archive(_) => Err(ChimeraError::UnsupportedFormat(
            "static archives (.a) are not yet supported".into(),
        )),
        Object::Unknown(magic) => Err(ChimeraError::UnsupportedFormat(format!(
            "unrecognized binary magic 0x{magic:016x} (pass --raw to load as a flat binary)"
        ))),
        _ => Err(ChimeraError::UnsupportedFormat(
            "unsupported container format".into(),
        )),
    }
}

fn load_raw(
    backing: Arc<BinaryBacking>,
    path: Option<PathBuf>,
    opts: &LoadOptions,
) -> Result<BinaryImage> {
    let arch = opts.arch_hint.unwrap_or(Arch::X86_64);
    let endianness = arch.default_endianness();
    let len = backing.as_bytes().len() as u64;
    let base = opts.base_addr;

    let seg = Segment {
        name: "RAW".into(),
        va_start: base,
        va_size: len,
        file_offset: 0,
        file_size: len,
        permissions: Permissions::RWX,
    };
    let sec = Section {
        name: ".raw".into(),
        segment_name: Some("RAW".into()),
        va_start: base,
        size: len,
        file_offset: 0,
        permissions: Permissions::RWX,
        is_code: true,
    };

    let address_space = AddressSpace::new(
        backing,
        0,
        len as usize,
        endianness,
        vec![seg],
        vec![sec],
    )?;

    Ok(BinaryImage::new(
        path,
        BinaryFormat::Raw,
        arch,
        endianness,
        (len > 0).then_some(base),
        base,
        address_space,
        Vec::new(),
        Vec::new(),
    ))
}

fn load_elf(
    elf_obj: &elf::Elf<'_>,
    backing: Arc<BinaryBacking>,
    path: Option<PathBuf>,
) -> Result<BinaryImage> {
    let arch = match elf_obj.header.e_machine {
        elf::header::EM_X86_64 => Arch::X86_64,
        elf::header::EM_386 => Arch::X86,
        elf::header::EM_AARCH64 => Arch::AArch64,
        other => {
            return Err(ChimeraError::UnsupportedArch(format!(
                "ELF e_machine={other}"
            )));
        }
    };

    let endianness = if elf_obj.little_endian {
        Endianness::Little
    } else {
        Endianness::Big
    };

    let mut segments = Vec::new();
    let mut image_base = u64::MAX;
    for (i, ph) in elf_obj.program_headers.iter().enumerate() {
        if ph.p_type != elf::program_header::PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        image_base = image_base.min(ph.p_vaddr);
        segments.push(Segment {
            name: format!("LOAD{i}"),
            va_start: ph.p_vaddr,
            va_size: ph.p_memsz,
            file_offset: ph.p_offset,
            file_size: ph.p_filesz,
            permissions: Permissions {
                read: ph.p_flags & elf::program_header::PF_R != 0,
                write: ph.p_flags & elf::program_header::PF_W != 0,
                execute: ph.p_flags & elf::program_header::PF_X != 0,
            },
        });
    }
    if image_base == u64::MAX {
        image_base = 0;
    }

    let mut sections = Vec::new();
    for sh in &elf_obj.section_headers {
        if sh.sh_addr == 0 || sh.sh_size == 0 {
            continue;
        }
        let name = elf_obj
            .shdr_strtab
            .get_at(sh.sh_name)
            .unwrap_or("")
            .to_string();
        let exec = sh.sh_flags & (elf::section_header::SHF_EXECINSTR as u64) != 0;
        let write = sh.sh_flags & (elf::section_header::SHF_WRITE as u64) != 0;
        let alloc = sh.sh_flags & (elf::section_header::SHF_ALLOC as u64) != 0;
        sections.push(Section {
            name,
            segment_name: None,
            va_start: sh.sh_addr,
            size: sh.sh_size,
            file_offset: sh.sh_offset,
            permissions: Permissions {
                read: alloc,
                write,
                execute: exec,
            },
            is_code: exec,
        });
    }

    let mut symbols = Vec::new();
    let mut function_starts = Vec::new();
    let mut collect_syms = |syms: &elf::Symtab, strtab: &goblin::strtab::Strtab<'_>| {
        for sym in syms.iter() {
            let Some(name) = strtab.get_at(sym.st_name) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let st_type = sym.st_type();
            let is_undef = sym.st_shndx == elf::section_header::SHN_UNDEF as usize;
            let kind = if is_undef {
                SymbolKind::Import
            } else {
                match st_type {
                    elf::sym::STT_FUNC => SymbolKind::Function,
                    elf::sym::STT_OBJECT => SymbolKind::Data,
                    _ => SymbolKind::Unknown,
                }
            };
            if kind == SymbolKind::Function && sym.st_value != 0 {
                function_starts.push(sym.st_value);
            }
            symbols.push(Symbol {
                name: name.to_string(),
                addr: sym.st_value,
                size: (sym.st_size > 0).then_some(sym.st_size),
                kind,
                is_external: is_undef,
            });
        }
    };
    collect_syms(&elf_obj.syms, &elf_obj.strtab);
    collect_syms(&elf_obj.dynsyms, &elf_obj.dynstrtab);

    // Collect GOT/PLT relocation slots (`pltrelocs`, `dynrelas`, `dynrels`) for PLT thunk resolution.
    let mut import_slots: FxHashMap<Addr, String> = FxHashMap::default();
    for reloc in elf_obj
        .pltrelocs
        .iter()
        .chain(elf_obj.dynrelas.iter())
        .chain(elf_obj.dynrels.iter())
    {
        if reloc.r_offset == 0 || reloc.r_sym == 0 {
            continue;
        }
        let Some(sym) = elf_obj.dynsyms.get(reloc.r_sym) else {
            continue;
        };
        let Some(name) = elf_obj.dynstrtab.get_at(sym.st_name) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if import_slots
            .entry(reloc.r_offset)
            .or_insert_with(|| name.to_string())
            == name
        {
            symbols.push(Symbol {
                name: name.to_string(),
                addr: reloc.r_offset,
                size: None,
                kind: SymbolKind::Import,
                is_external: true,
            });
        }
    }

    let len = backing.as_bytes().len();
    let address_space = AddressSpace::new(backing, 0, len, endianness, segments, sections)?;

    // Discover function starts from `.eh_frame` (essential for stripped ELF binaries).
    if let Some(eh_sec) = address_space
        .sections()
        .iter()
        .find(|s| s.name == ".eh_frame" && s.size > 0)
    {
        if let Some(eh_bytes) = address_space.slice_at(eh_sec.va_start, eh_sec.size as usize) {
            function_starts.extend(parse_eh_frame_functions(
                eh_sec.va_start,
                eh_bytes,
                arch,
                endianness,
                address_space.sections(),
            ));
        }
    }

    if !import_slots.is_empty() {
        let mut resolved_stubs = FxHashSet::default();
        resolve_code_thunks_by_slot(
            arch,
            &address_space,
            &import_slots,
            &mut resolved_stubs,
            &mut symbols,
            |sec| sec.name.starts_with(".plt"),
        );
    }

    let entry_point = (elf_obj.entry != 0).then_some(elf_obj.entry);

    Ok(BinaryImage::new(
        path,
        BinaryFormat::Elf,
        arch,
        endianness,
        entry_point,
        image_base,
        address_space,
        symbols,
        function_starts,
    ))
}

fn load_mach(
    mach_obj: mach::Mach<'_>,
    backing: Arc<BinaryBacking>,
    path: Option<PathBuf>,
    opts: &LoadOptions,
) -> Result<BinaryImage> {
    match mach_obj {
        mach::Mach::Binary(macho) => {
            let len = backing.as_bytes().len();
            load_macho_single(&macho, backing, 0, len, path)
        }
        mach::Mach::Fat(multi) => {
            let preferred = opts.arch_hint.unwrap_or_else(host_arch);
            let arches = multi
                .arches()
                .map_err(|e| ChimeraError::Parse(e.to_string()))?;

            let mut chosen_idx = None;
            for (idx, fat_arch) in arches.iter().enumerate() {
                if let Some(a) = mach_cputype_to_arch(fat_arch.cputype()) {
                    if a == preferred {
                        chosen_idx = Some(idx);
                        break;
                    }
                    if chosen_idx.is_none() {
                        chosen_idx = Some(idx);
                    }
                }
            }

            let idx = chosen_idx.ok_or_else(|| {
                ChimeraError::UnsupportedArch("no supported architecture slice in Fat Mach-O".into())
            })?;
            let fat_arch = arches[idx];
            let slice_offset = fat_arch.offset as usize;
            let slice_len = fat_arch.size as usize;
            let macho = match multi
                .get(idx)
                .map_err(|e| ChimeraError::Parse(e.to_string()))?
            {
                mach::SingleArch::MachO(m) => m,
                mach::SingleArch::Archive(_) => {
                    return Err(ChimeraError::UnsupportedFormat(
                        "Fat Mach-O contains static archive slice".into(),
                    ));
                }
            };

            load_macho_single(&macho, backing, slice_offset, slice_len, path)
        }
    }
}

fn load_macho_single(
    macho: &mach::MachO<'_>,
    backing: Arc<BinaryBacking>,
    slice_offset: usize,
    slice_len: usize,
    path: Option<PathBuf>,
) -> Result<BinaryImage> {
    let arch = mach_cputype_to_arch(macho.header.cputype()).ok_or_else(|| {
        ChimeraError::UnsupportedArch(format!("Mach-O cputype=0x{:x}", macho.header.cputype()))
    })?;
    let endianness = if macho.little_endian {
        Endianness::Little
    } else {
        Endianness::Big
    };

    let mut segments = Vec::new();
    let mut sections = Vec::new();
    let mut text_vmaddr: Option<Addr> = None;

    const VM_PROT_READ: u32 = 0x1;
    const VM_PROT_WRITE: u32 = 0x2;
    const VM_PROT_EXECUTE: u32 = 0x4;
    const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

    for seg in &macho.segments {
        let seg_name = seg.name().unwrap_or("").to_string();
        // Skip __PAGEZERO guard segment (unmapped null-pointer trap).
        if seg_name == "__PAGEZERO" || (seg.vmsize == 0) || (seg.filesize == 0 && seg.initprot == 0) {
            continue;
        }

        if seg_name == "__TEXT" {
            text_vmaddr = Some(seg.vmaddr);
        }

        let seg_perms = Permissions {
            read: seg.initprot & VM_PROT_READ != 0,
            write: seg.initprot & VM_PROT_WRITE != 0,
            execute: seg.initprot & VM_PROT_EXECUTE != 0,
        };

        segments.push(Segment {
            name: seg_name.clone(),
            va_start: seg.vmaddr,
            va_size: seg.vmsize,
            file_offset: seg.fileoff,
            file_size: seg.filesize,
            permissions: seg_perms,
        });

        if let Ok(sec_iter) = seg.sections() {
            for (sec, _) in sec_iter {
                if sec.size == 0 {
                    continue;
                }
                let sec_name = sec.name().unwrap_or("").to_string();
                let is_code = (sec.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
                    != 0
                    || sec_name == "__text"
                    || sec_name == "__stubs";
                sections.push(Section {
                    name: sec_name,
                    segment_name: Some(seg_name.clone()),
                    va_start: sec.addr,
                    size: sec.size,
                    file_offset: sec.offset as u64,
                    permissions: Permissions {
                        read: seg_perms.read,
                        write: seg_perms.write,
                        execute: seg_perms.execute && is_code,
                    },
                    is_code,
                });
            }
        }
    }

    let image_base = text_vmaddr
        .or_else(|| segments.iter().map(|s| s.va_start).min())
        .unwrap_or(0);

    // Resolve entry point: goblin sets `macho.entry` from LC_MAIN (already vmaddr + entryoff
    // in recent goblin versions, or raw offset if < image_base). Normalize safely.
    let entry_point = if macho.entry != 0 {
        if macho.entry < image_base && text_vmaddr.is_some() {
            Some(image_base.saturating_add(macho.entry))
        } else {
            Some(macho.entry)
        }
    } else {
        None
    };

    let mut symbols = Vec::new();
    let mut function_starts = Vec::new();

    // Parse LC_FUNCTION_STARTS (ULEB128 delta-encoded offsets from __TEXT vmaddr).
    let raw_slice = &backing.as_bytes()[slice_offset..slice_offset + slice_len];
    if let Some(base) = text_vmaddr {
        for lc in &macho.load_commands {
            if let CommandVariant::FunctionStarts(fs) = lc.command {
                let start = fs.dataoff as usize;
                let end = start.saturating_add(fs.datasize as usize);
                if end <= raw_slice.len() {
                    let mut cursor = &raw_slice[start..end];
                    let mut addr = base;
                    while let Some((delta, rest)) = read_uleb128(cursor) {
                        cursor = rest;
                        if delta == 0 {
                            break;
                        }
                        addr = addr.saturating_add(delta);
                        function_starts.push(addr);
                    }
                }
            }
        }
    }

    // Collect local/external symbols from nlist table, preserving exact nlist indices for LC_DYSYMTAB.
    let mut nlist_names: Vec<Option<String>> = Vec::new();
    for sym_res in macho.symbols() {
        let Ok((name, nlist)) = sym_res else {
            nlist_names.push(None);
            continue;
        };
        if name.is_empty() || nlist.is_stab() {
            nlist_names.push(None);
            continue;
        }
        nlist_names.push(Some(name.to_string()));
        let is_undef = nlist.is_undefined();
        let addr = nlist.n_value;
        let kind = if is_undef {
            SymbolKind::Import
        } else {
            // Check if address falls inside a code section.
            let in_code = sections
                .iter()
                .any(|s| s.is_code && s.contains_va(addr));
            if in_code {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            }
        };
        if kind == SymbolKind::Function && addr != 0 {
            function_starts.push(addr);
        }
        symbols.push(Symbol {
            name: name.to_string(),
            addr,
            size: None,
            kind,
            is_external: is_undef,
        });
    }

    // Collect dyld exports if available.
    if let Ok(exports) = macho.exports() {
        for exp in exports {
            if exp.name.is_empty() {
                continue;
            }
            let addr = image_base.saturating_add(exp.offset);
            let in_code = sections.iter().any(|s| s.is_code && s.contains_va(addr));
            if in_code {
                function_starts.push(addr);
            }
            if !symbols.iter().any(|s| s.addr == addr && s.name == exp.name) {
                symbols.push(Symbol {
                    name: exp.name,
                    addr,
                    size: None,
                    kind: if in_code {
                        SymbolKind::Function
                    } else {
                        SymbolKind::Export
                    },
                    is_external: false,
                });
            }
        }
    }

    // Collect imports (recording GOT/pointer slot addresses).
    let mut import_slots: FxHashMap<Addr, String> = FxHashMap::default();
    if let Ok(imports) = macho.imports() {
        for imp in imports {
            if imp.name.is_empty() {
                continue;
            }
            if imp.address != 0 {
                import_slots
                    .entry(imp.address)
                    .or_insert_with(|| imp.name.to_string());
            }
            symbols.push(Symbol {
                name: imp.name.to_string(),
                addr: imp.address,
                size: None,
                kind: SymbolKind::Import,
                is_external: true,
            });
        }
    }

    // Resolve Mach-O `__stubs` / `__auth_stubs` via LC_DYSYMTAB indirect symbol table.
    let mut resolved_stub_addrs: FxHashSet<Addr> = FxHashSet::default();
    resolve_macho_dysymtab_stubs(
        macho,
        raw_slice,
        endianness,
        &nlist_names,
        &mut symbols,
        &mut resolved_stub_addrs,
    );

    let address_space =
        AddressSpace::new(backing, slice_offset, slice_len, endianness, segments, sections)?;

    // Secondary fallback: decode stub sections targeting GOT import slots (e.g., chained fixups
    // or stripped indirect symbol tables).
    if !import_slots.is_empty() {
        resolve_code_thunks_by_slot(
            arch,
            &address_space,
            &import_slots,
            &mut resolved_stub_addrs,
            &mut symbols,
            |sec| matches!(sec.name.as_str(), "__stubs" | "__auth_stubs"),
        );
    }

    Ok(BinaryImage::new(
        path,
        BinaryFormat::MachO,
        arch,
        endianness,
        entry_point,
        image_base,
        address_space,
        symbols,
        function_starts,
    ))
}

fn load_pe(
    pe_obj: &pe::PE<'_>,
    backing: Arc<BinaryBacking>,
    path: Option<PathBuf>,
) -> Result<BinaryImage> {
    let arch = match pe_obj.header.coff_header.machine {
        pe::header::COFF_MACHINE_X86_64 => Arch::X86_64,
        pe::header::COFF_MACHINE_X86 => Arch::X86,
        pe::header::COFF_MACHINE_ARM64 => Arch::AArch64,
        other => {
            return Err(ChimeraError::UnsupportedArch(format!(
                "PE COFF machine=0x{other:x}"
            )));
        }
    };

    let endianness = Endianness::Little;
    let image_base = pe_obj.image_base as u64;

    const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    let mut segments = Vec::new();
    let mut sections = Vec::new();

    for sec in &pe_obj.sections {
        let name = sec.name().unwrap_or("").to_string();
        let va_start = image_base.saturating_add(sec.virtual_address as u64);
        let va_size = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
        if va_size == 0 {
            continue;
        }
        let perms = Permissions {
            read: sec.characteristics & IMAGE_SCN_MEM_READ != 0,
            write: sec.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            execute: sec.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
        };
        let is_code = perms.execute || (sec.characteristics & IMAGE_SCN_CNT_CODE != 0);

        segments.push(Segment {
            name: name.clone(),
            va_start,
            va_size,
            file_offset: sec.pointer_to_raw_data as u64,
            file_size: sec.size_of_raw_data as u64,
            permissions: perms,
        });
        sections.push(Section {
            name,
            segment_name: None,
            va_start,
            size: va_size,
            file_offset: sec.pointer_to_raw_data as u64,
            permissions: perms,
            is_code,
        });
    }

    let mut symbols = Vec::new();
    let mut function_starts = Vec::new();

    for exp in &pe_obj.exports {
        let addr = image_base.saturating_add(exp.rva as u64);
        let name = exp
            .name
            .map(str::to_string)
            .unwrap_or_else(|| format!("export_{addr:x}"));
        let in_code = sections.iter().any(|s| s.is_code && s.contains_va(addr));
        if in_code {
            function_starts.push(addr);
        }
        symbols.push(Symbol {
            name,
            addr,
            size: None,
            kind: if in_code {
                SymbolKind::Function
            } else {
                SymbolKind::Export
            },
            is_external: false,
        });
    }

    let mut import_slots: FxHashMap<Addr, String> = FxHashMap::default();
    for imp in &pe_obj.imports {
        let addr = image_base.saturating_add(imp.rva as u64);
        let full_name = format!("{}!{}", imp.dll, imp.name);
        if addr != 0 {
            import_slots.entry(addr).or_insert_with(|| full_name.clone());
        }
        symbols.push(Symbol {
            name: full_name,
            addr,
            size: None,
            kind: SymbolKind::Import,
            is_external: true,
        });
    }

    let entry_point = (pe_obj.entry != 0).then_some(image_base.saturating_add(pe_obj.entry as u64));
    let len = backing.as_bytes().len();
    let address_space = AddressSpace::new(backing, 0, len, endianness, segments, sections)?;

    // Discover function starts from PE `.pdata` (RUNTIME_FUNCTION unwind table).
    if let Some(pdata_sec) = address_space
        .sections()
        .iter()
        .find(|s| s.name == ".pdata" && s.size > 0)
    {
        if let Some(pdata_bytes) =
            address_space.slice_at(pdata_sec.va_start, pdata_sec.size as usize)
        {
            function_starts.extend(parse_pe_pdata_functions(
                arch,
                image_base,
                pdata_bytes,
                address_space.sections(),
            ));
        }
    }

    if !import_slots.is_empty() {
        let mut resolved_stubs = FxHashSet::default();
        resolve_code_thunks_by_slot(
            arch,
            &address_space,
            &import_slots,
            &mut resolved_stubs,
            &mut symbols,
            |sec| sec.is_code,
        );
    }

    Ok(BinaryImage::new(
        path,
        BinaryFormat::Pe,
        arch,
        endianness,
        entry_point,
        image_base,
        address_space,
        symbols,
        function_starts,
    ))
}

fn read_u32_endian(bytes: &[u8], endian: Endianness) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(match endian {
        Endianness::Little => u32::from_le_bytes(arr),
        Endianness::Big => u32::from_be_bytes(arr),
    })
}

fn read_u64_endian(bytes: &[u8], endian: Endianness) -> Option<u64> {
    let arr: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
    Some(match endian {
        Endianness::Little => u64::from_le_bytes(arr),
        Endianness::Big => u64::from_be_bytes(arr),
    })
}

/// Resolves Mach-O `S_SYMBOL_STUBS` sections (`__stubs`, `__auth_stubs`) using the
/// `LC_DYSYMTAB` indirect symbol table and raw segment section headers (`reserved1`, `reserved2`).
fn resolve_macho_dysymtab_stubs(
    macho: &mach::MachO<'_>,
    raw_slice: &[u8],
    endianness: Endianness,
    nlist_names: &[Option<String>],
    symbols: &mut Vec<Symbol>,
    resolved_stub_addrs: &mut FxHashSet<Addr>,
) {
    const SECTION_TYPE_MASK: u32 = 0x0000_00ff;
    const S_SYMBOL_STUBS: u32 = 0x8;
    const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
    const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;
    const SIZEOF_SEGMENT_64: usize = 72;
    const SIZEOF_SECTION_64: usize = 80;
    const SIZEOF_SEGMENT_32: usize = 56;
    const SIZEOF_SECTION_32: usize = 68;

    let mut dysym = None;
    for lc in &macho.load_commands {
        if let CommandVariant::Dysymtab(d) = lc.command {
            dysym = Some(d);
            break;
        }
    }
    let Some(dysym) = dysym else {
        return;
    };
    if dysym.nindirectsyms == 0 {
        return;
    }

    let ind_off = dysym.indirectsymoff as usize;
    let ind_count = dysym.nindirectsyms as usize;
    let Some(ind_end) = ind_off.checked_add(ind_count.saturating_mul(4)) else {
        return;
    };
    if ind_end > raw_slice.len() {
        return;
    }

    let mut record_stub_section = |sec_addr: Addr, sec_size: u64, flags: u32, r1: u32, r2: u32| {
        if (flags & SECTION_TYPE_MASK) != S_SYMBOL_STUBS || r2 == 0 {
            return;
        }
        let stride = r2 as u64;
        let count = (sec_size / stride) as usize;
        let start_idx = r1 as usize;
        for i in 0..count {
            let ind_idx = start_idx + i;
            if ind_idx >= ind_count {
                break;
            }
            let entry_off = ind_off + ind_idx * 4;
            let Some(sym_idx) = read_u32_endian(&raw_slice[entry_off..], endianness) else {
                break;
            };
            if (sym_idx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) != 0 {
                continue;
            }
            let Some(Some(name)) = nlist_names.get(sym_idx as usize) else {
                continue;
            };
            let stub_va = sec_addr.saturating_add((i as u64).saturating_mul(stride));
            if resolved_stub_addrs.insert(stub_va) {
                symbols.push(Symbol {
                    name: name.clone(),
                    addr: stub_va,
                    size: Some(stride),
                    kind: SymbolKind::Import,
                    is_external: false,
                });
            }
        }
    };

    for lc in &macho.load_commands {
        match lc.command {
            CommandVariant::Segment64(seg) => {
                let mut off = lc.offset + SIZEOF_SEGMENT_64;
                for _ in 0..seg.nsects {
                    if off + SIZEOF_SECTION_64 > raw_slice.len() {
                        break;
                    }
                    let sec_bytes = &raw_slice[off..off + SIZEOF_SECTION_64];
                    if let (Some(addr), Some(size), Some(flags), Some(r1), Some(r2)) = (
                        read_u64_endian(&sec_bytes[32..40], endianness),
                        read_u64_endian(&sec_bytes[40..48], endianness),
                        read_u32_endian(&sec_bytes[64..68], endianness),
                        read_u32_endian(&sec_bytes[68..72], endianness),
                        read_u32_endian(&sec_bytes[72..76], endianness),
                    ) {
                        record_stub_section(addr, size, flags, r1, r2);
                    }
                    off += SIZEOF_SECTION_64;
                }
            }
            CommandVariant::Segment32(seg) => {
                let mut off = lc.offset + SIZEOF_SEGMENT_32;
                for _ in 0..seg.nsects {
                    if off + SIZEOF_SECTION_32 > raw_slice.len() {
                        break;
                    }
                    let sec_bytes = &raw_slice[off..off + SIZEOF_SECTION_32];
                    if let (Some(addr), Some(size), Some(flags), Some(r1), Some(r2)) = (
                        read_u32_endian(&sec_bytes[32..36], endianness),
                        read_u32_endian(&sec_bytes[36..40], endianness),
                        read_u32_endian(&sec_bytes[56..60], endianness),
                        read_u32_endian(&sec_bytes[60..64], endianness),
                        read_u32_endian(&sec_bytes[64..68], endianness),
                    ) {
                        record_stub_section(addr as u64, size as u64, flags, r1, r2);
                    }
                    off += SIZEOF_SECTION_32;
                }
            }
            _ => {}
        }
    }
}

/// Decodes executable stub/thunk sections and maps indirect-jump thunks targeting known
/// GOT/IAT import slot addresses back to their imported symbol names.
pub(crate) fn resolve_code_thunks_by_slot<F>(
    arch: Arch,
    address_space: &AddressSpace,
    import_slots: &FxHashMap<Addr, String>,
    resolved_stub_addrs: &mut FxHashSet<Addr>,
    symbols: &mut Vec<Symbol>,
    mut section_pred: F,
) where
    F: FnMut(&Section) -> bool,
{
    if import_slots.is_empty() {
        return;
    }
    let Ok(dis) = create_disassembler(arch) else {
        return;
    };

    for sec in address_space.sections() {
        if !sec.is_code || sec.size == 0 || !section_pred(sec) {
            continue;
        }
        // Cap single-section thunk scan at 4 MiB to stay fast on huge code sections.
        let scan_len = (sec.size as usize).min(4 * 1024 * 1024);
        let Some(bytes) = address_space.slice_at(sec.va_start, scan_len) else {
            continue;
        };
        let max_insns = (scan_len / arch.min_instruction_align() as usize).min(250_000);
        let insns = dis.decode_linear(bytes, sec.va_start, max_insns);

        match arch {
            Arch::X86 | Arch::X86_64 => {
                for (i, insn) in insns.iter().enumerate() {
                    if insn.flow != FlowKind::IndirectBranch {
                        continue;
                    }
                    let Some(name) = insn
                        .data_refs
                        .iter()
                        .find_map(|slot| import_slots.get(slot))
                    else {
                        continue;
                    };

                    // If preceded by CET `endbr64`/`endbr32`, the stub starts at `endbr*`.
                    let mut stub_va = insn.addr;
                    let mut stub_size = insn.len() as u64;
                    if i > 0 {
                        let prev = &insns[i - 1];
                        if prev.next_addr() == insn.addr
                            && matches!(prev.mnemonic.as_str(), "endbr64" | "endbr32")
                        {
                            stub_va = prev.addr;
                            stub_size += prev.len() as u64;
                        }
                    }

                    if resolved_stub_addrs.insert(stub_va) {
                        symbols.push(Symbol {
                            name: name.clone(),
                            addr: stub_va,
                            size: Some(stub_size),
                            kind: SymbolKind::Import,
                            is_external: false,
                        });
                    }
                }
            }
            Arch::AArch64 => {
                // Track `adrp` instruction index + page per register.
                let mut adrp_origins: FxHashMap<String, (usize, Addr)> = FxHashMap::default();
                for (i, insn) in insns.iter().enumerate() {
                    let Some(hint) = &insn.pc_rel_hint else {
                        if matches!(
                            insn.flow,
                            FlowKind::IndirectBranch
                                | FlowKind::UnconditionalBranch(_)
                                | FlowKind::Return
                        ) {
                            adrp_origins.clear();
                        }
                        continue;
                    };

                    match hint {
                        PcRelHint::Adrp { dst_reg, page } => {
                            adrp_origins.insert(dst_reg.clone(), (i, *page));
                        }
                        PcRelHint::AddImm {
                            dst_reg,
                            src_reg,
                            imm,
                        } => {
                            if let Some(&(adrp_idx, page)) = adrp_origins.get(src_reg) {
                                let resolved = page.wrapping_add(*imm);
                                if let Some(name) = import_slots.get(&resolved) {
                                    if let Some(br_idx) = find_nearby_indirect_branch(&insns, i, 4)
                                    {
                                        let mut start_idx = adrp_idx;
                                        if start_idx > 0
                                            && insns[start_idx - 1].next_addr()
                                                == insns[start_idx].addr
                                            && insns[start_idx - 1].mnemonic == "bti"
                                        {
                                            start_idx -= 1;
                                        }
                                        let stub_va = insns[start_idx].addr;
                                        let stub_size =
                                            insns[br_idx].next_addr().saturating_sub(stub_va);
                                        if resolved_stub_addrs.insert(stub_va) {
                                            symbols.push(Symbol {
                                                name: name.clone(),
                                                addr: stub_va,
                                                size: Some(stub_size),
                                                kind: SymbolKind::Import,
                                                is_external: false,
                                            });
                                        }
                                    }
                                }
                            }
                            adrp_origins.remove(dst_reg);
                        }
                        PcRelHint::MemBaseDisp { base_reg, disp } => {
                            if let Some(&(adrp_idx, page)) = adrp_origins.get(base_reg) {
                                let resolved = page.wrapping_add_signed(*disp);
                                if let Some(name) = import_slots.get(&resolved) {
                                    if let Some(br_idx) = find_nearby_indirect_branch(&insns, i, 3)
                                    {
                                        let mut start_idx = adrp_idx;
                                        if start_idx > 0
                                            && insns[start_idx - 1].next_addr()
                                                == insns[start_idx].addr
                                            && insns[start_idx - 1].mnemonic == "bti"
                                        {
                                            start_idx -= 1;
                                        }
                                        let stub_va = insns[start_idx].addr;
                                        let stub_size =
                                            insns[br_idx].next_addr().saturating_sub(stub_va);
                                        if resolved_stub_addrs.insert(stub_va) {
                                            symbols.push(Symbol {
                                                name: name.clone(),
                                                addr: stub_va,
                                                size: Some(stub_size),
                                                kind: SymbolKind::Import,
                                                is_external: false,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn find_nearby_indirect_branch(
    insns: &[crate::disasm::Instruction],
    from_idx: usize,
    max_lookahead: usize,
) -> Option<usize> {
    let end = (from_idx + 1 + max_lookahead).min(insns.len());
    for j in (from_idx + 1)..end {
        if insns[j].flow == FlowKind::IndirectBranch {
            return Some(j);
        }
        if matches!(
            insns[j].flow,
            FlowKind::UnconditionalBranch(_) | FlowKind::Return | FlowKind::Trap
        ) {
            break;
        }
    }
    None
}

fn mach_cputype_to_arch(ct: cputype::CpuType) -> Option<Arch> {
    match ct {
        cputype::CPU_TYPE_X86_64 => Some(Arch::X86_64),
        cputype::CPU_TYPE_X86 => Some(Arch::X86),
        cputype::CPU_TYPE_ARM64 => Some(Arch::AArch64),
        _ => None,
    }
}

fn host_arch() -> Arch {
    #[cfg(target_arch = "aarch64")]
    {
        Arch::AArch64
    }
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        Arch::X86_64
    }
}

fn read_uleb128(data: &[u8]) -> Option<(u64, &[u8])> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for (idx, &byte) in data.iter().enumerate() {
        let low = (byte & 0x7f) as u64;
        if shift >= 64 {
            return None;
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Some((result, &data[idx + 1..]));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_blob_loading() {
        let bytes = vec![0x90, 0x90, 0xc3];
        let opts = LoadOptions {
            arch_hint: Some(Arch::X86_64),
            base_addr: 0x1000,
            force_raw: true,
        };
        let img = load_bytes(bytes, None, &opts).unwrap();
        assert_eq!(img.format, BinaryFormat::Raw);
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.entry_point, Some(0x1000));
        assert_eq!(img.address_space.slice_at(0x1000, 3), Some(&[0x90, 0x90, 0xc3][..]));
    }

    #[test]
    fn uleb128_decoding() {
        let data = [0xe5, 0x8e, 0x26, 0x00];
        let (val, rest) = read_uleb128(&data).unwrap();
        assert_eq!(val, 624_485);
        assert_eq!(rest, &[0x00]);
    }

    #[test]
    fn resolves_x86_64_plt_and_pe_iat_thunks_by_slot() {
        // 0x1000: endbr64                  (f3 0f 1e fa)
        // 0x1004: jmp qword ptr [rip+0x1f6] (ff 25 f6 01 00 00) -> 0x100a + 0x1f6 = 0x1200
        // 0x100a: nop                      (90)
        // 0x100b: jmp qword ptr [rip+0x1f7] (ff 25 f7 01 00 00) -> 0x1011 + 0x1f7 = 0x1208
        let code = vec![
            0xf3, 0x0f, 0x1e, 0xfa,
            0xff, 0x25, 0xf6, 0x01, 0x00, 0x00,
            0x90,
            0xff, 0x25, 0xf7, 0x01, 0x00, 0x00,
        ];
        let backing = Arc::new(BinaryBacking::Owned(code.clone()));
        let seg = Segment {
            name: ".plt.sec".into(),
            va_start: 0x1000,
            va_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            permissions: Permissions::RX,
        };
        let sec = Section {
            name: ".plt.sec".into(),
            segment_name: None,
            va_start: 0x1000,
            size: code.len() as u64,
            file_offset: 0,
            permissions: Permissions::RX,
            is_code: true,
        };
        let space = AddressSpace::new(
            backing,
            0,
            code.len(),
            Endianness::Little,
            vec![seg],
            vec![sec],
        )
        .unwrap();

        let mut slots = FxHashMap::default();
        slots.insert(0x1200, "puts".to_string());
        slots.insert(0x1208, "KERNEL32.dll!ExitProcess".to_string());

        let mut resolved = FxHashSet::default();
        let mut syms = Vec::new();
        resolve_code_thunks_by_slot(
            Arch::X86_64,
            &space,
            &slots,
            &mut resolved,
            &mut syms,
            |_| true,
        );

        assert!(syms.iter().any(|s| s.addr == 0x1000 && s.name == "puts"));
        assert!(syms
            .iter()
            .any(|s| s.addr == 0x100b && s.name == "KERNEL32.dll!ExitProcess"));
    }

    #[test]
    fn resolves_aarch64_plt_thunk_by_slot() {
        // 0x1000: adrp x16, #0x2000      (0xb0000010)
        // 0x1004: ldr  x17, [x16, #0x18] (0xf9400e11)
        // 0x1008: br   x17               (0xd61f0220)
        let code: Vec<u8> = [0xb000_0010u32, 0xf940_0e11u32, 0xd61f_0220u32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let backing = Arc::new(BinaryBacking::Owned(code.clone()));
        let seg = Segment {
            name: ".plt".into(),
            va_start: 0x1000,
            va_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            permissions: Permissions::RX,
        };
        let sec = Section {
            name: ".plt".into(),
            segment_name: None,
            va_start: 0x1000,
            size: code.len() as u64,
            file_offset: 0,
            permissions: Permissions::RX,
            is_code: true,
        };
        let space = AddressSpace::new(
            backing,
            0,
            code.len(),
            Endianness::Little,
            vec![seg],
            vec![sec],
        )
        .unwrap();

        let mut slots = FxHashMap::default();
        slots.insert(0x2018, "printf".to_string());
        let mut resolved = FxHashSet::default();
        let mut syms = Vec::new();
        resolve_code_thunks_by_slot(
            Arch::AArch64,
            &space,
            &slots,
            &mut resolved,
            &mut syms,
            |_| true,
        );
        assert!(syms.iter().any(|s| s.addr == 0x1000 && s.name == "printf"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn load_macos_universal_binary_both_arches() {
        let path = Path::new("/bin/ls");
        if !path.exists() {
            return;
        }
        for arch in [Arch::AArch64, Arch::X86_64] {
            let opts = LoadOptions {
                arch_hint: Some(arch),
                ..Default::default()
            };
            let img = load_file(path, &opts).unwrap();
            assert_eq!(img.format, BinaryFormat::MachO);
            assert_eq!(img.arch, arch);
            let entry = img.entry_point.expect("Mach-O entry point should exist");
            assert!(
                img.address_space.is_executable(entry),
                "entry 0x{entry:x} should be executable for {arch}"
            );
            assert!(
                !img.function_starts.is_empty(),
                "expected LC_FUNCTION_STARTS for {arch}"
            );
            assert!(img.address_space.slice_at(entry, 16).is_some());
            // Verify Mach-O __stubs / __auth_stubs resolved imported symbols onto executable stub VAs.
            let stub_syms: Vec<_> = img
                .symbols
                .iter()
                .filter(|s| {
                    s.kind == SymbolKind::Import
                        && !s.is_external
                        && img.address_space.is_executable(s.addr)
                })
                .collect();
            assert!(
                !stub_syms.is_empty(),
                "expected resolved Mach-O stub symbols for {arch}"
            );
            assert!(
                stub_syms.iter().any(|s| s.name == "_getenv"),
                "expected _getenv stub symbol in /bin/ls for {arch}"
            );
        }
    }
}
