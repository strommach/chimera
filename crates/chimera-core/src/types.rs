use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{ChimeraError, Result};

/// A 64-bit virtual address.
pub type Addr = u64;

/// Target CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86,
    X86_64,
    AArch64,
}

impl Arch {
    /// Pointer width in bytes.
    pub const fn pointer_size(self) -> usize {
        match self {
            Arch::X86 => 4,
            Arch::X86_64 | Arch::AArch64 => 8,
        }
    }

    /// Minimum valid instruction alignment in bytes.
    pub const fn min_instruction_align(self) -> u64 {
        match self {
            Arch::X86 | Arch::X86_64 => 1,
            Arch::AArch64 => 4,
        }
    }

    /// Default byte order for this architecture.
    pub const fn default_endianness(self) -> Endianness {
        match self {
            Arch::X86 | Arch::X86_64 | Arch::AArch64 => Endianness::Little,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arch::X86 => f.write_str("x86"),
            Arch::X86_64 => f.write_str("x86_64"),
            Arch::AArch64 => f.write_str("aarch64"),
        }
    }
}

impl FromStr for Arch {
    type Err = ChimeraError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86" | "i386" | "i686" | "x32" => Ok(Arch::X86),
            "x86_64" | "x86-64" | "x64" | "amd64" => Ok(Arch::X86_64),
            "aarch64" | "arm64" => Ok(Arch::AArch64),
            other => Err(ChimeraError::UnsupportedArch(other.to_string())),
        }
    }
}

/// Byte order of the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    Little,
    Big,
}

impl fmt::Display for Endianness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endianness::Little => f.write_str("little"),
            Endianness::Big => f.write_str("big"),
        }
    }
}

/// Container format of a loaded binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf,
    MachO,
    Pe,
    Raw,
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BinaryFormat::Elf => f.write_str("ELF"),
            BinaryFormat::MachO => f.write_str("Mach-O"),
            BinaryFormat::Pe => f.write_str("PE"),
            BinaryFormat::Raw => f.write_str("Raw"),
        }
    }
}

/// Memory access permissions for a segment or section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Permissions {
    pub const RX: Self = Self {
        read: true,
        write: false,
        execute: true,
    };

    pub const RW: Self = Self {
        read: true,
        write: true,
        execute: false,
    };

    pub const RO: Self = Self {
        read: true,
        write: false,
        execute: false,
    };

    pub const RWX: Self = Self {
        read: true,
        write: true,
        execute: true,
    };
}

impl fmt::Display for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.execute { 'x' } else { '-' }
        )
    }
}

/// A loadable virtual memory segment backed by a slice of the binary (plus optional zero-filled tail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub name: String,
    pub va_start: Addr,
    pub va_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub permissions: Permissions,
}

impl Segment {
    /// Exclusive virtual end address.
    pub const fn va_end(&self) -> Addr {
        self.va_start.saturating_add(self.va_size)
    }

    /// Returns true if `addr` lies within `[va_start, va_end)`.
    pub const fn contains_va(&self, addr: Addr) -> bool {
        addr >= self.va_start && addr < self.va_end()
    }
}

/// A named section inside a binary container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub segment_name: Option<String>,
    pub va_start: Addr,
    pub size: u64,
    pub file_offset: u64,
    pub permissions: Permissions,
    pub is_code: bool,
}

impl Section {
    /// Exclusive virtual end address.
    pub const fn va_end(&self) -> Addr {
        self.va_start.saturating_add(self.size)
    }

    /// Returns true if `addr` lies within `[va_start, va_end)`.
    pub const fn contains_va(&self, addr: Addr) -> bool {
        addr >= self.va_start && addr < self.va_end()
    }
}

/// Classification of a binary symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Data,
    Import,
    Export,
    Entry,
    Unknown,
}

/// A named symbol discovered in the binary's symbol/import/export tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub addr: Addr,
    pub size: Option<u64>,
    pub kind: SymbolKind,
    pub is_external: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_parsing_and_properties() {
        assert_eq!("x86_64".parse::<Arch>().unwrap(), Arch::X86_64);
        assert_eq!("amd64".parse::<Arch>().unwrap(), Arch::X86_64);
        assert_eq!("arm64".parse::<Arch>().unwrap(), Arch::AArch64);
        assert_eq!("aarch64".parse::<Arch>().unwrap(), Arch::AArch64);
        assert_eq!("i386".parse::<Arch>().unwrap(), Arch::X86);
        assert!("sparc".parse::<Arch>().is_err());

        assert_eq!(Arch::X86.pointer_size(), 4);
        assert_eq!(Arch::X86_64.pointer_size(), 8);
        assert_eq!(Arch::AArch64.pointer_size(), 8);
        assert_eq!(Arch::AArch64.min_instruction_align(), 4);
        assert_eq!(Arch::X86_64.min_instruction_align(), 1);
    }

    #[test]
    fn permissions_display() {
        assert_eq!(Permissions::RX.to_string(), "r-x");
        assert_eq!(Permissions::RW.to_string(), "rw-");
        assert_eq!(Permissions::RO.to_string(), "r--");
        assert_eq!(Permissions::RWX.to_string(), "rwx");
    }

    #[test]
    fn segment_and_section_bounds() {
        let seg = Segment {
            name: "__TEXT".into(),
            va_start: 0x1000,
            va_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            permissions: Permissions::RX,
        };
        assert_eq!(seg.va_end(), 0x1200);
        assert!(seg.contains_va(0x1000));
        assert!(seg.contains_va(0x11ff));
        assert!(!seg.contains_va(0x1200));
        assert!(!seg.contains_va(0x0fff));
    }
}
