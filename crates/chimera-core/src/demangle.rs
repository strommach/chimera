//! Symbol demangling for Rust (legacy + v0) and C++ (Itanium ABI) mangled names.

/// Demangles Rust (legacy `_ZN...E` / v0 `_R...`) and Itanium C++ (`_Z...`) symbols,
/// handling Mach-O's extra leading underscore (`__Z...`, `__R...`).
///
/// Unmangled C symbols are returned unchanged.
pub fn demangle_symbol(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Mach-O prepends an extra `_` to C/C++/Rust symbols (e.g., `__ZN...`, `__R...`).
    let candidate = if trimmed.starts_with("__Z") || trimmed.starts_with("__R") {
        &trimmed[1..]
    } else {
        trimmed
    };

    // 1. Try Rust demangler first (handles both legacy `_ZN...17h<hash>E` and v0 `_R...`).
    if let Ok(demangled) = rustc_demangle::try_demangle(candidate) {
        let pretty = format!("{demangled:#}");
        if !pretty.is_empty() && pretty != candidate {
            return pretty;
        }
    }

    // 2. Try Itanium C++ demangler (`_Z...`).
    if candidate.starts_with("_Z") {
        if let Ok(sym) = cpp_demangle::Symbol::new(candidate) {
            if let Ok(pretty) = sym.demangle() {
                if !pretty.is_empty() && pretty != candidate {
                    return pretty;
                }
            }
        }
    }

    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_rust_cpp_macho_and_preserves_c_symbols() {
        assert_eq!(demangle_symbol("_getenv"), "_getenv");
        assert_eq!(demangle_symbol("main"), "main");

        // Itanium C++
        assert_eq!(demangle_symbol("_ZN3foo3barEi"), "foo::bar(int)");
        // Mach-O C++ with extra leading underscore
        assert_eq!(demangle_symbol("__ZN3foo3barEi"), "foo::bar(int)");

        // Rust legacy with crate hash stripped by alternate `{:#}` format
        assert_eq!(
            demangle_symbol("_ZN4core3fmt5write17h1234567890abcdefE"),
            "core::fmt::write"
        );
        assert_eq!(
            demangle_symbol("__ZN4core3fmt5write17h1234567890abcdefE"),
            "core::fmt::write"
        );
    }
}
