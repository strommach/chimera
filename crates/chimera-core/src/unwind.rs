//! Unwind and exception-table function start discovery for stripped binaries:
//! - PE `.pdata` (`RUNTIME_FUNCTION` entries for x86_64 and AArch64)
//! - ELF `.eh_frame` DWARF CFI FDE `pc_begin` entries

use rustc_hash::FxHashMap;

use crate::types::{Addr, Arch, Endianness, Section};

/// Extracts function start VAs from a PE `.pdata` section (`RUNTIME_FUNCTION` table).
pub fn parse_pe_pdata_functions(
    arch: Arch,
    image_base: Addr,
    pdata_bytes: &[u8],
    sections: &[Section],
) -> Vec<Addr> {
    let mut starts = Vec::new();
    let entry_size = match arch {
        Arch::X86_64 => 12, // BeginAddress(u32), EndAddress(u32), UnwindInfoAddress(u32)
        Arch::AArch64 => 8, // BeginAddress(u32), UnwindData(u32)
        Arch::X86 => return starts,
    };

    for chunk in pdata_bytes.chunks_exact(entry_size) {
        let begin_rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if begin_rva == 0 {
            continue;
        }
        if arch == Arch::X86_64 {
            let end_rva = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            if end_rva <= begin_rva {
                continue;
            }
        }
        let va = image_base.saturating_add(begin_rva as u64);
        if va % arch.min_instruction_align() == 0
            && sections.iter().any(|s| s.is_code && s.contains_va(va))
        {
            starts.push(va);
        }
    }

    starts.sort_unstable();
    starts.dedup();
    starts
}

/// Extracts function start VAs from an ELF `.eh_frame` section by parsing DWARF CIE/FDE records.
pub fn parse_eh_frame_functions(
    eh_frame_va: Addr,
    data: &[u8],
    arch: Arch,
    endianness: Endianness,
    sections: &[Section],
) -> Vec<Addr> {
    const DW_EH_PE_ABSPTR: u8 = 0x00;
    const DW_EH_PE_OMIT: u8 = 0xff;

    let ptr_size = arch.pointer_size();
    let align = arch.min_instruction_align();
    let mut cie_fde_encodings: FxHashMap<usize, u8> = FxHashMap::default();
    let mut starts = Vec::new();
    let mut offset = 0usize;

    while offset + 4 <= data.len() {
        let record_start = offset;
        let len32 = read_u32(data, offset, endianness);
        offset += 4;
        if len32 == 0 {
            // Zero-length terminator.
            break;
        }
        let (record_len, is_64bit_dwarf) = if len32 == 0xffff_ffff {
            if offset + 8 > data.len() {
                break;
            }
            let len64 = read_u64(data, offset, endianness) as usize;
            offset += 8;
            (len64, true)
        } else {
            (len32 as usize, false)
        };

        let Some(record_end) = offset.checked_add(record_len) else {
            break;
        };
        if record_end > data.len() || record_len < 4 {
            break;
        }

        let cie_id_off = offset;
        let cie_id = read_u32(data, cie_id_off, endianness);
        offset += 4;

        if cie_id == 0 {
            // CIE record: extract FDE pointer encoding ('R') from augmentation data if present.
            let enc = parse_cie_fde_encoding(
                data,
                offset,
                record_end,
                ptr_size,
                endianness,
                is_64bit_dwarf,
            )
            .unwrap_or(DW_EH_PE_ABSPTR);
            cie_fde_encodings.insert(record_start, enc);
        } else {
            // FDE record: cie_id is the backward byte distance from `cie_id_off` to its CIE.
            let cie_pos = cie_id_off.checked_sub(cie_id as usize);
            let fde_enc = cie_pos
                .and_then(|pos| cie_fde_encodings.get(&pos).copied())
                .unwrap_or(DW_EH_PE_ABSPTR);
            if fde_enc != DW_EH_PE_OMIT {
                if let Some((pc_begin, _)) = decode_eh_pointer(
                    data,
                    offset,
                    record_end,
                    fde_enc,
                    eh_frame_va,
                    ptr_size,
                    endianness,
                ) {
                    if pc_begin != 0
                        && pc_begin % align == 0
                        && sections.iter().any(|s| s.is_code && s.contains_va(pc_begin))
                    {
                        starts.push(pc_begin);
                    }
                }
            }
        }

        offset = record_end;
    }

    starts.sort_unstable();
    starts.dedup();
    starts
}

fn parse_cie_fde_encoding(
    data: &[u8],
    mut off: usize,
    end: usize,
    ptr_size: usize,
    endianness: Endianness,
    _is_64bit: bool,
) -> Option<u8> {
    if off >= end {
        return None;
    }
    let version = data[off];
    off += 1;

    // Read NUL-terminated augmentation string.
    let aug_start = off;
    while off < end && data[off] != 0 {
        off += 1;
    }
    if off >= end {
        return None;
    }
    let aug = &data[aug_start..off];
    off += 1; // skip NUL

    if version >= 4 {
        // address_size (u8) + segment_selector_size (u8)
        off = off.checked_add(2)?;
    }

    // code_alignment_factor (ULEB128) & data_alignment_factor (SLEB128)
    let (_, next) = read_uleb128(data, off, end)?;
    off = next;
    let (_, next) = read_sleb128(data, off, end)?;
    off = next;

    // return_address_register: u8 in v1, ULEB128 in v3+
    if version == 1 {
        off = off.checked_add(1)?;
    } else {
        let (_, next) = read_uleb128(data, off, end)?;
        off = next;
    }

    if !aug.starts_with(b"z") {
        return Some(0x00);
    }

    // Augmentation data length (ULEB128)
    let (aug_len, next) = read_uleb128(data, off, end)?;
    off = next;
    let aug_end = off.checked_add(aug_len as usize)?.min(end);

    for &ch in &aug[1..] {
        if off >= aug_end {
            break;
        }
        match ch {
            b'L' => {
                // LSDA pointer encoding (1 byte)
                off += 1;
            }
            b'P' => {
                // Personality routine encoding (1 byte) + encoded pointer
                let p_enc = data[off];
                off += 1;
                let (_, next) =
                    decode_eh_pointer(data, off, aug_end, p_enc, 0, ptr_size, endianness)?;
                off = next;
            }
            b'R' => {
                // FDE pointer encoding (1 byte) — the value we need!
                return Some(data[off]);
            }
            b'S' | b'B' => {
                // Signal frame / AArch64 B-key marker (0 bytes)
            }
            _ => break,
        }
    }

    Some(0x00)
}

fn decode_eh_pointer(
    data: &[u8],
    off: usize,
    end: usize,
    enc: u8,
    section_va: Addr,
    ptr_size: usize,
    endianness: Endianness,
) -> Option<(Addr, usize)> {
    const DW_EH_PE_OMIT: u8 = 0xff;
    const DW_EH_PE_INDIRECT: u8 = 0x80;

    if enc == DW_EH_PE_OMIT {
        return None;
    }
    let clean_enc = enc & !DW_EH_PE_INDIRECT;
    let fmt = clean_enc & 0x0f;
    let app = clean_enc & 0x70;

    let (raw_signed, next_off): (i64, usize) = match fmt {
        0x00 => {
            // DW_EH_PE_absptr
            if ptr_size == 8 {
                if off + 8 > end {
                    return None;
                }
                (read_u64(data, off, endianness) as i64, off + 8)
            } else {
                if off + 4 > end {
                    return None;
                }
                (read_u32(data, off, endianness) as i64, off + 4)
            }
        }
        0x01 => {
            let (v, n) = read_uleb128(data, off, end)?;
            (v as i64, n)
        }
        0x02 => {
            if off + 2 > end {
                return None;
            }
            (read_u16(data, off, endianness) as i64, off + 2)
        }
        0x03 => {
            if off + 4 > end {
                return None;
            }
            (read_u32(data, off, endianness) as i64, off + 4)
        }
        0x04 => {
            if off + 8 > end {
                return None;
            }
            (read_u64(data, off, endianness) as i64, off + 8)
        }
        0x09 => read_sleb128(data, off, end)?,
        0x0a => {
            if off + 2 > end {
                return None;
            }
            (read_u16(data, off, endianness) as i16 as i64, off + 2)
        }
        0x0b => {
            if off + 4 > end {
                return None;
            }
            (read_u32(data, off, endianness) as i32 as i64, off + 4)
        }
        0x0c => {
            if off + 8 > end {
                return None;
            }
            (read_u64(data, off, endianness) as i64, off + 8)
        }
        _ => return None,
    };

    let addr = match app {
        0x00 => raw_signed as Addr, // DW_EH_PE_absptr
        0x10 => {
            // DW_EH_PE_pcrel: relative to the VA of the encoded pointer field itself.
            let field_va = section_va.saturating_add(off as u64);
            field_va.wrapping_add_signed(raw_signed)
        }
        0x30 => {
            // DW_EH_PE_datarel: relative to section base.
            section_va.wrapping_add_signed(raw_signed)
        }
        _ => return None,
    };

    Some((addr, next_off))
}

fn read_u16(data: &[u8], off: usize, endian: Endianness) -> u16 {
    let b = [data[off], data[off + 1]];
    match endian {
        Endianness::Little => u16::from_le_bytes(b),
        Endianness::Big => u16::from_be_bytes(b),
    }
}

fn read_u32(data: &[u8], off: usize, endian: Endianness) -> u32 {
    let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
    match endian {
        Endianness::Little => u32::from_le_bytes(b),
        Endianness::Big => u32::from_be_bytes(b),
    }
}

fn read_u64(data: &[u8], off: usize, endian: Endianness) -> u64 {
    let b = [
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ];
    match endian {
        Endianness::Little => u64::from_le_bytes(b),
        Endianness::Big => u64::from_be_bytes(b),
    }
}

fn read_uleb128(data: &[u8], mut off: usize, end: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while off < end {
        let byte = data[off];
        off += 1;
        if shift >= 64 {
            return None;
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((result, off));
        }
        shift += 7;
    }
    None
}

fn read_sleb128(data: &[u8], mut off: usize, end: usize) -> Option<(i64, usize)> {
    let mut result = 0i64;
    let mut shift = 0u32;
    while off < end {
        let byte = data[off];
        off += 1;
        if shift >= 64 {
            return None;
        }
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Some((result, off));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Permissions;

    fn code_section(va_start: Addr, size: u64) -> Vec<Section> {
        vec![Section {
            name: ".text".into(),
            segment_name: None,
            va_start,
            size,
            file_offset: 0,
            permissions: Permissions::RX,
            is_code: true,
        }]
    }

    #[test]
    fn parses_pe_pdata_x86_64_and_aarch64() {
        let secs = code_section(0x14000_1000, 0x2000);
        // Two valid x64 RUNTIME_FUNCTION entries + one invalid (end <= begin)
        let mut pdata = Vec::new();
        for (b, e, u) in [
            (0x1000u32, 0x1040u32, 0x5000u32),
            (0x1080u32, 0x1100u32, 0x5020u32),
            (0x1200u32, 0x1100u32, 0x5040u32),
        ] {
            pdata.extend_from_slice(&b.to_le_bytes());
            pdata.extend_from_slice(&e.to_le_bytes());
            pdata.extend_from_slice(&u.to_le_bytes());
        }
        let funcs = parse_pe_pdata_functions(Arch::X86_64, 0x14000_0000, &pdata, &secs);
        assert_eq!(funcs, vec![0x14000_1000, 0x14000_1080]);

        // ARM64 .pdata (8 bytes per entry)
        let mut pdata_arm = Vec::new();
        for (b, u) in [(0x1000u32, 0x1u32), (0x1002u32, 0x1u32), (0x1040u32, 0x2u32)] {
            pdata_arm.extend_from_slice(&b.to_le_bytes());
            pdata_arm.extend_from_slice(&u.to_le_bytes());
        }
        let arm_funcs = parse_pe_pdata_functions(Arch::AArch64, 0x14000_0000, &pdata_arm, &secs);
        // 0x1002 is unaligned for AArch64 and must be skipped.
        assert_eq!(arm_funcs, vec![0x14000_1000, 0x14000_1040]);
    }

    #[test]
    fn parses_elf_eh_frame_cie_and_fdes() {
        // .text at 0x401000..0x402000, .eh_frame at 0x403000
        let secs = code_section(0x401000, 0x1000);
        let eh_va = 0x403000u64;

        // Build CIE at offset 0:
        // version=1, aug="zR\0", code_align=1, data_align=-8(0x78), ret_reg=16,
        // aug_len=1, fde_enc = DW_EH_PE_pcrel | DW_EH_PE_sdata4 (0x1b)
        let cie_body: Vec<u8> = vec![
            0, 0, 0, 0, // cie_id = 0
            1,          // version
            b'z', b'R', 0, // augmentation
            1,          // code_align_factor
            0x78,       // data_align_factor (-8)
            16,         // return_addr_reg
            1,          // aug_data_len
            0x1b,       // DW_EH_PE_pcrel | DW_EH_PE_sdata4
            0, 0, 0,    // pad
        ];
        let mut eh = Vec::new();
        eh.extend_from_slice(&(cie_body.len() as u32).to_le_bytes());
        eh.extend_from_slice(&cie_body);

        // Build two FDEs referencing CIE at offset 0 for functions 0x401010 and 0x401100.
        for target_va in [0x401010u64, 0x401100u64] {
            let fde_len_off = eh.len();
            eh.extend_from_slice(&16u32.to_le_bytes()); // FDE body length = 16
            let cie_id_off = eh.len();
            eh.extend_from_slice(&(cie_id_off as u32).to_le_bytes()); // cie_pointer back to 0
            let pc_begin_off = eh.len();
            let field_va = eh_va + pc_begin_off as u64;
            let rel = (target_va as i64 - field_va as i64) as i32;
            eh.extend_from_slice(&rel.to_le_bytes());
            eh.extend_from_slice(&0x20u32.to_le_bytes()); // pc_range
            eh.extend_from_slice(&[0u8; 4]); // aug_len=0 + pad
            let _ = fde_len_off;
        }
        // Terminator
        eh.extend_from_slice(&0u32.to_le_bytes());

        let found = parse_eh_frame_functions(eh_va, &eh, Arch::X86_64, Endianness::Little, &secs);
        assert_eq!(found, vec![0x401010, 0x401100]);
    }
}
