use std::path::{Path, PathBuf};
use std::sync::Arc;

use memmap2::Mmap;
use rustc_hash::FxHashMap;

use crate::error::{ChimeraError, Result};
use crate::types::{Addr, Arch, BinaryFormat, Endianness, Section, Segment, Symbol};

/// Backing storage for a loaded binary image.
#[derive(Debug)]
pub enum BinaryBacking {
    /// Zero-copy OS memory mapping of a file on disk.
    Mmap(Mmap),
    /// In-memory owned buffer (useful for tests or streamed payloads).
    Owned(Vec<u8>),
}

impl BinaryBacking {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            BinaryBacking::Mmap(m) => m.as_ref(),
            BinaryBacking::Owned(v) => v.as_slice(),
        }
    }
}

impl AsRef<[u8]> for BinaryBacking {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Virtual address space mapping segments and sections onto a zero-copy backing slice.
#[derive(Debug, Clone)]
pub struct AddressSpace {
    backing: Arc<BinaryBacking>,
    /// Byte offset into `backing` where this binary slice starts (non-zero for Fat Mach-O slices).
    slice_offset: usize,
    /// Byte length of this binary slice within `backing`.
    slice_len: usize,
    endianness: Endianness,
    /// Sorted by `va_start`.
    segments: Vec<Segment>,
    /// Sorted by `va_start`.
    sections: Vec<Section>,
}

impl AddressSpace {
    /// Creates a new `AddressSpace` over a subslice `[slice_offset..slice_offset + slice_len]`
    /// of `backing`.
    pub fn new(
        backing: Arc<BinaryBacking>,
        slice_offset: usize,
        slice_len: usize,
        endianness: Endianness,
        mut segments: Vec<Segment>,
        mut sections: Vec<Section>,
    ) -> Result<Self> {
        let total = backing.as_bytes().len();
        let end = slice_offset
            .checked_add(slice_len)
            .ok_or_else(|| ChimeraError::Parse("binary slice range overflow".into()))?;
        if end > total {
            return Err(ChimeraError::Parse(format!(
                "binary slice [{}..{}] exceeds backing size {}",
                slice_offset, end, total
            )));
        }

        segments.sort_by_key(|s| s.va_start);
        sections.sort_by_key(|s| s.va_start);

        Ok(Self {
            backing,
            slice_offset,
            slice_len,
            endianness,
            segments,
            sections,
        })
    }

    /// Raw bytes of this binary slice.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.backing.as_bytes()[self.slice_offset..self.slice_offset + self.slice_len]
    }

    pub fn endianness(&self) -> Endianness {
        self.endianness
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Looks up the segment containing virtual address `va`.
    pub fn segment_at(&self, va: Addr) -> Option<&Segment> {
        let idx = self.segments.partition_point(|s| s.va_start <= va);
        if idx == 0 {
            return None;
        }
        let seg = &self.segments[idx - 1];
        seg.contains_va(va).then_some(seg)
    }

    /// Looks up the section containing virtual address `va`.
    pub fn section_at(&self, va: Addr) -> Option<&Section> {
        let idx = self.sections.partition_point(|s| s.va_start <= va);
        if idx == 0 {
            return None;
        }
        // Walk backwards in case of nested/overlapping zero-sized sections.
        for sec in self.sections[..idx].iter().rev() {
            if sec.contains_va(va) {
                return Some(sec);
            }
            if sec.va_end() <= va {
                break;
            }
        }
        None
    }

    pub fn is_mapped(&self, va: Addr) -> bool {
        self.segment_at(va).is_some()
    }

    pub fn is_executable(&self, va: Addr) -> bool {
        if let Some(sec) = self.section_at(va) {
            if sec.is_code || sec.permissions.execute {
                return true;
            }
        }
        self.segment_at(va)
            .map(|s| s.permissions.execute)
            .unwrap_or(false)
    }

    /// Translates a virtual address to its file offset within this binary slice, if backed by file bytes.
    pub fn va_to_file_offset(&self, va: Addr) -> Option<u64> {
        let seg = self.segment_at(va)?;
        let delta = va - seg.va_start;
        if delta < seg.file_size {
            seg.file_offset.checked_add(delta)
        } else {
            None
        }
    }

    /// Zero-copy slice of file-backed bytes starting at `va`, capped at `max_len` and segment bounds.
    pub fn slice_at(&self, va: Addr, max_len: usize) -> Option<&[u8]> {
        if max_len == 0 {
            return Some(&[]);
        }
        let seg = self.segment_at(va)?;
        let delta = va - seg.va_start;
        if delta >= seg.file_size {
            return None;
        }
        let file_start = seg.file_offset.checked_add(delta)? as usize;
        let avail_in_seg = (seg.file_size - delta) as usize;
        let raw = self.raw_bytes();
        if file_start >= raw.len() {
            return None;
        }
        let len = max_len.min(avail_in_seg).min(raw.len() - file_start);
        Some(&raw[file_start..file_start + len])
    }

    /// Reads exactly `len` bytes starting at `va`, zero-filling uninitialized `.bss` tails inside
    /// a mapped segment. Fails with `UnmappedAddress` if `va` is unmapped or extends past the segment.
    pub fn read_bytes(&self, va: Addr, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let seg = self
            .segment_at(va)
            .ok_or(ChimeraError::UnmappedAddress(va))?;
        let delta = va - seg.va_start;
        let available = (seg.va_size - delta) as usize;
        if len > available {
            return Err(ChimeraError::UnmappedAddress(
                va.saturating_add(available as u64),
            ));
        }

        let mut out = vec![0u8; len];
        if delta < seg.file_size {
            let file_start = (seg.file_offset + delta) as usize;
            let raw = self.raw_bytes();
            if file_start < raw.len() {
                let copy_len = len
                    .min((seg.file_size - delta) as usize)
                    .min(raw.len() - file_start);
                out[..copy_len].copy_from_slice(&raw[file_start..file_start + copy_len]);
            }
        }
        Ok(out)
    }

    pub fn read_u8(&self, va: Addr) -> Result<u8> {
        Ok(self.read_bytes(va, 1)?[0])
    }

    pub fn read_u16(&self, va: Addr) -> Result<u16> {
        let b: [u8; 2] = self.read_bytes(va, 2)?.try_into().unwrap();
        Ok(match self.endianness {
            Endianness::Little => u16::from_le_bytes(b),
            Endianness::Big => u16::from_be_bytes(b),
        })
    }

    pub fn read_u32(&self, va: Addr) -> Result<u32> {
        let b: [u8; 4] = self.read_bytes(va, 4)?.try_into().unwrap();
        Ok(match self.endianness {
            Endianness::Little => u32::from_le_bytes(b),
            Endianness::Big => u32::from_be_bytes(b),
        })
    }

    pub fn read_u64(&self, va: Addr) -> Result<u64> {
        let b: [u8; 8] = self.read_bytes(va, 8)?.try_into().unwrap();
        Ok(match self.endianness {
            Endianness::Little => u64::from_le_bytes(b),
            Endianness::Big => u64::from_be_bytes(b),
        })
    }

    /// Returns all executable virtual address ranges `(start, end)`.
    /// Prefers code sections if present, otherwise falls back to executable segments.
    pub fn executable_ranges(&self) -> Vec<(Addr, Addr)> {
        let code_sections: Vec<(Addr, Addr)> = self
            .sections
            .iter()
            .filter(|s| (s.is_code || s.permissions.execute) && s.size > 0)
            .map(|s| (s.va_start, s.va_end()))
            .collect();
        if !code_sections.is_empty() {
            return code_sections;
        }
        self.segments
            .iter()
            .filter(|s| s.permissions.execute && s.va_size > 0)
            .map(|s| (s.va_start, s.va_end()))
            .collect()
    }
}

/// A parsed, immutable binary image ready for analysis.
#[derive(Debug, Clone)]
pub struct BinaryImage {
    pub path: Option<PathBuf>,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub endianness: Endianness,
    pub entry_point: Option<Addr>,
    pub image_base: Addr,
    pub address_space: AddressSpace,
    pub symbols: Vec<Symbol>,
    /// Additional known function entry addresses (e.g., Mach-O `LC_FUNCTION_STARTS`).
    pub function_starts: Vec<Addr>,
    symbol_by_addr: FxHashMap<Addr, usize>,
}

impl BinaryImage {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: Option<PathBuf>,
        format: BinaryFormat,
        arch: Arch,
        endianness: Endianness,
        entry_point: Option<Addr>,
        image_base: Addr,
        address_space: AddressSpace,
        symbols: Vec<Symbol>,
        function_starts: Vec<Addr>,
    ) -> Self {
        let mut symbol_by_addr = FxHashMap::default();
        for (idx, sym) in symbols.iter().enumerate() {
            if sym.addr != 0 && !sym.is_external {
                symbol_by_addr.entry(sym.addr).or_insert(idx);
            }
        }
        // Index concrete GOT/IAT import slot addresses as fallback when no local symbol occupies them.
        for (idx, sym) in symbols.iter().enumerate() {
            if sym.addr != 0 && sym.is_external {
                symbol_by_addr.entry(sym.addr).or_insert(idx);
            }
        }

        Self {
            path,
            format,
            arch,
            endianness,
            entry_point,
            image_base,
            address_space,
            symbols,
            function_starts,
            symbol_by_addr,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn segments(&self) -> &[Segment] {
        self.address_space.segments()
    }

    pub fn sections(&self) -> &[Section] {
        self.address_space.sections()
    }

    pub fn symbol_at(&self, addr: Addr) -> Option<&Symbol> {
        self.symbol_by_addr
            .get(&addr)
            .and_then(|&idx| self.symbols.get(idx))
    }

    pub fn symbol_by_name(&self, name: &str) -> Option<&Symbol> {
        self.symbols.iter().find(|s| s.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Permissions;

    #[test]
    fn address_space_reads_and_zero_fills_bss() {
        let raw = vec![0x78, 0x56, 0x34, 0x12, 0xde, 0xad, 0xbe, 0xef];
        let backing = Arc::new(BinaryBacking::Owned(raw));
        let seg = Segment {
            name: "LOAD0".into(),
            va_start: 0x4000,
            va_size: 16,
            file_offset: 0,
            file_size: 8,
            permissions: Permissions::RW,
        };
        let space = AddressSpace::new(backing, 0, 8, Endianness::Little, vec![seg], vec![]).unwrap();

        assert!(space.is_mapped(0x4000));
        assert!(space.is_mapped(0x400f));
        assert!(!space.is_mapped(0x4010));
        assert_eq!(space.va_to_file_offset(0x4004), Some(4));
        assert_eq!(space.va_to_file_offset(0x4008), None); // BSS region
        assert_eq!(space.read_u32(0x4000).unwrap(), 0x1234_5678);
        assert_eq!(space.read_bytes(0x4006, 6).unwrap(), vec![0xbe, 0xef, 0, 0, 0, 0]);
        assert!(space.read_bytes(0x400c, 8).is_err());
    }
}
