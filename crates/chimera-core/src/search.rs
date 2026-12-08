//! Parallel masked hex byte-pattern scanning across readable binary segments.

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{ChimeraError, Result};
use crate::memory::BinaryImage;
use crate::types::Addr;

/// A compiled byte pattern supporting per-byte wildcards (e.g., `"48 8b ?? 00 ??"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytePattern {
    /// `Some(byte)` requires an exact byte match; `None` matches any byte.
    tokens: Vec<Option<u8>>,
}

impl BytePattern {
    /// Parses a whitespace/comma-separated hex pattern string supporting `??`, `?`, or `*` wildcards.
    /// Also accepts contiguous hex strings of even length (e.g., `"488b??00"`).
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ChimeraError::InvalidArgument(
                "byte pattern cannot be empty".into(),
            ));
        }

        let mut tokens = Vec::new();
        let has_separators = trimmed.contains(|c: char| c.is_whitespace() || c == ',');

        if has_separators {
            for raw_tok in trimmed.split(|c: char| c.is_whitespace() || c == ',') {
                let tok = raw_tok.trim();
                if tok.is_empty() {
                    continue;
                }
                if matches!(tok, "?" | "??" | "*" | "**" | "..") {
                    tokens.push(None);
                } else {
                    let hex = tok
                        .strip_prefix("0x")
                        .or_else(|| tok.strip_prefix("0X"))
                        .unwrap_or(tok);
                    if hex.len() != 2 {
                        return Err(ChimeraError::InvalidArgument(format!(
                            "invalid hex byte token '{tok}' in pattern"
                        )));
                    }
                    let val = u8::from_str_radix(hex, 16).map_err(|_| {
                        ChimeraError::InvalidArgument(format!(
                            "invalid hex byte token '{tok}' in pattern"
                        ))
                    })?;
                    tokens.push(Some(val));
                }
            }
        } else {
            let clean = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if clean.len() % 2 != 0 {
                return Err(ChimeraError::InvalidArgument(
                    "contiguous hex pattern must have an even number of characters".into(),
                ));
            }
            let bytes = clean.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| {
                    ChimeraError::InvalidArgument("non-ASCII hex pattern".into())
                })?;
                if matches!(pair, "??" | "**" | "..") {
                    tokens.push(None);
                } else {
                    let val = u8::from_str_radix(pair, 16).map_err(|_| {
                        ChimeraError::InvalidArgument(format!(
                            "invalid hex byte pair '{pair}' in pattern"
                        ))
                    })?;
                    tokens.push(Some(val));
                }
                i += 2;
            }
        }

        if tokens.is_empty() {
            return Err(ChimeraError::InvalidArgument(
                "byte pattern cannot be empty".into(),
            ));
        }
        if tokens.iter().all(Option::is_none) {
            return Err(ChimeraError::InvalidArgument(
                "byte pattern must contain at least one concrete byte".into(),
            ));
        }

        Ok(Self { tokens })
    }

    /// Creates an exact-match pattern from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ChimeraError::InvalidArgument(
                "byte pattern cannot be empty".into(),
            ));
        }
        Ok(Self {
            tokens: bytes.iter().copied().map(Some).collect(),
        })
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns true if `window` (of length `>= self.len()`) matches this pattern.
    #[inline]
    pub fn matches(&self, window: &[u8]) -> bool {
        if window.len() < self.tokens.len() {
            return false;
        }
        for (tok, &b) in self.tokens.iter().zip(window.iter()) {
            if let Some(expected) = tok {
                if b != *expected {
                    return false;
                }
            }
        }
        true
    }
}

/// A single byte-pattern hit inside a loaded binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternMatch {
    pub addr: Addr,
    pub segment: String,
    pub matched_bytes: Vec<u8>,
}

/// Scans all readable file-backed segments of `image` in parallel for `pattern`.
pub fn search_pattern(
    image: &BinaryImage,
    pattern: &BytePattern,
    max_results: usize,
) -> Vec<PatternMatch> {
    if pattern.is_empty() || max_results == 0 {
        return Vec::new();
    }

    // Pick first concrete anchor byte for fast scanning.
    let Some((anchor_idx, anchor_byte)) = pattern
        .tokens
        .iter()
        .enumerate()
        .find_map(|(i, t)| t.map(|b| (i, b)))
    else {
        return Vec::new();
    };
    let pat_len = pattern.len();

    let mut matches: Vec<PatternMatch> = image
        .segments()
        .par_iter()
        .filter(|seg| seg.permissions.read && seg.file_size > 0)
        .flat_map(|seg| {
            let Some(haystack) = image
                .address_space
                .slice_at(seg.va_start, seg.file_size as usize)
            else {
                return Vec::new();
            };
            if haystack.len() < pat_len {
                return Vec::new();
            }

            let mut local = Vec::new();
            let last_start = haystack.len() - pat_len;
            let mut pos = anchor_idx;
            let search_end = last_start + anchor_idx;

            while pos <= search_end {
                if let Some(rel) = haystack[pos..=search_end]
                    .iter()
                    .position(|&b| b == anchor_byte)
                {
                    let hit_anchor = pos + rel;
                    let start = hit_anchor - anchor_idx;
                    if pattern.matches(&haystack[start..start + pat_len]) {
                        local.push(PatternMatch {
                            addr: seg.va_start.saturating_add(start as u64),
                            segment: seg.name.clone(),
                            matched_bytes: haystack[start..start + pat_len].to_vec(),
                        });
                        if local.len() >= max_results {
                            break;
                        }
                    }
                    pos = hit_anchor + 1;
                } else {
                    break;
                }
            }
            local
        })
        .collect();

    matches.sort_by_key(|m| m.addr);
    matches.truncate(max_results);
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{load_bytes, LoadOptions};
    use crate::types::Arch;

    #[test]
    fn parses_and_matches_masked_hex_patterns() {
        let blob = vec![
            0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
            0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00, // mov rax, [rip+0x10]
            0x48, 0x8b, 0x3d, 0x99, 0x00, 0x00, 0x00, // mov rdi, [rip+0x99]
            0xc3,
        ];
        let img = load_bytes(
            blob,
            None,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();

        let pat = BytePattern::parse("48 8b ?? ?? 00 00 00").unwrap();
        let hits = search_pattern(&img, &pat, 100);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].addr, 0x1004);
        assert_eq!(hits[1].addr, 0x100b);

        let compact = BytePattern::parse("4889e5").unwrap();
        let hits2 = search_pattern(&img, &compact, 100);
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0].addr, 0x1001);

        assert!(BytePattern::parse("?? ??").is_err());
        assert!(BytePattern::parse("zz").is_err());
    }
}
