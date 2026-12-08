use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::memory::BinaryImage;
use crate::types::{Addr, BinaryFormat};

/// Encoding of an extracted string literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

/// A printable string discovered inside a binary's readable sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    pub addr: Addr,
    pub value: String,
    pub encoding: StringEncoding,
    pub byte_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

/// Configuration for string extraction.
#[derive(Debug, Clone)]
pub struct StringOptions {
    /// Minimum number of printable characters required.
    pub min_len: usize,
    /// Maximum length per extracted string (longer runs are truncated).
    pub max_len: usize,
    /// Whether to also scan executable code sections for embedded strings.
    pub scan_executable: bool,
}

impl Default for StringOptions {
    fn default() -> Self {
        Self {
            min_len: 4,
            max_len: 512,
            scan_executable: false,
        }
    }
}

struct ScanRegion {
    va_start: Addr,
    len: usize,
    section: Option<String>,
}

/// Extracts printable ASCII and UTF-16LE strings in parallel across readable sections.
pub fn extract_strings(image: &BinaryImage, opts: &StringOptions) -> Vec<ExtractedString> {
    let min_len = opts.min_len.max(1);
    let max_len = opts.max_len.max(min_len);

    let regions = collect_scan_regions(image, opts.scan_executable);

    let mut found: Vec<ExtractedString> = regions
        .par_iter()
        .flat_map(|region| {
            let Some(bytes) = image.address_space.slice_at(region.va_start, region.len) else {
                return Vec::new();
            };
            let mut local = Vec::new();
            scan_ascii(
                bytes,
                region.va_start,
                region.section.as_deref(),
                min_len,
                max_len,
                &mut local,
            );
            scan_utf16le(
                bytes,
                region.va_start,
                region.section.as_deref(),
                min_len,
                max_len,
                &mut local,
            );
            local
        })
        .collect();

    found.sort_by_key(|s| (s.addr, s.encoding as u8));
    found.dedup_by_key(|s| s.addr);
    found
}

fn collect_scan_regions(image: &BinaryImage, scan_executable: bool) -> Vec<ScanRegion> {
    let include_exec = scan_executable || image.format == BinaryFormat::Raw;

    if !image.sections().is_empty() {
        let regions: Vec<ScanRegion> = image
            .sections()
            .iter()
            .filter(|s| s.size > 0 && s.permissions.read && (include_exec || !s.is_code))
            .map(|s| ScanRegion {
                va_start: s.va_start,
                len: s.size as usize,
                section: Some(s.name.clone()),
            })
            .collect();
        if !regions.is_empty() {
            return regions;
        }
    }

    image
        .segments()
        .iter()
        .filter(|s| s.file_size > 0 && s.permissions.read && (include_exec || !s.permissions.execute))
        .map(|s| ScanRegion {
            va_start: s.va_start,
            len: s.file_size as usize,
            section: Some(s.name.clone()),
        })
        .collect()
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn scan_ascii(
    bytes: &[u8],
    base_va: Addr,
    section: Option<&str>,
    min_len: usize,
    max_len: usize,
    out: &mut Vec<ExtractedString>,
) {
    let mut i = 0;
    while i < bytes.len() {
        if !is_printable_ascii(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_printable_ascii(bytes[i]) {
            i += 1;
        }
        let run_len = i - start;
        // Prefer null-terminated strings or longer runs inside data tables.
        let null_terminated = i < bytes.len() && bytes[i] == 0;
        if run_len >= min_len && (null_terminated || run_len >= min_len + 2) {
            let take = run_len.min(max_len);
            if let Ok(text) = std::str::from_utf8(&bytes[start..start + take]) {
                let trimmed = text.trim_matches(|c| c == '\n' || c == '\r');
                if trimmed.len() >= min_len {
                    out.push(ExtractedString {
                        addr: base_va.saturating_add(start as u64),
                        value: text.to_string(),
                        encoding: StringEncoding::Ascii,
                        byte_len: run_len + usize::from(null_terminated),
                        section: section.map(str::to_string),
                    });
                }
            }
        }
    }
}

fn scan_utf16le(
    bytes: &[u8],
    base_va: Addr,
    section: Option<&str>,
    min_len: usize,
    max_len: usize,
    out: &mut Vec<ExtractedString>,
) {
    let mut i = 0;
    while i + 1 < bytes.len() {
        if !(is_printable_ascii(bytes[i]) && bytes[i + 1] == 0) {
            i += 1;
            continue;
        }
        let start = i;
        let mut chars = String::new();
        while i + 1 < bytes.len() && is_printable_ascii(bytes[i]) && bytes[i + 1] == 0 {
            if chars.len() < max_len {
                chars.push(bytes[i] as char);
            }
            i += 2;
        }
        let char_count = (i - start) / 2;
        if char_count >= min_len {
            let null_terminated = i + 1 < bytes.len() && bytes[i] == 0 && bytes[i + 1] == 0;
            out.push(ExtractedString {
                addr: base_va.saturating_add(start as u64),
                value: chars,
                encoding: StringEncoding::Utf16Le,
                byte_len: (i - start) + if null_terminated { 2 } else { 0 },
                section: section.map(str::to_string),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{load_bytes, LoadOptions};
    use crate::types::Arch;

    #[test]
    fn extracts_ascii_and_utf16le_strings() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&[0x00, 0x01, 0x02]);
        blob.extend_from_slice(b"Hello, Chimera!\0");
        blob.extend_from_slice(&[0xff, 0xfe]);
        for ch in "WideTest".bytes() {
            blob.push(ch);
            blob.push(0);
        }
        blob.extend_from_slice(&[0, 0]);

        let opts = LoadOptions {
            arch_hint: Some(Arch::X86_64),
            base_addr: 0x2000,
            force_raw: true,
        };
        let img = load_bytes(blob, None, &opts).unwrap();
        let strings = extract_strings(&img, &StringOptions::default());

        assert!(strings.iter().any(|s| {
            s.addr == 0x2003 && s.value == "Hello, Chimera!" && s.encoding == StringEncoding::Ascii
        }));
        assert!(strings.iter().any(|s| {
            s.value == "WideTest" && s.encoding == StringEncoding::Utf16Le
        }));
    }
}
