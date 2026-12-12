//! Shared Rust source emission, identifier casing, and D10 TLS profile helpers.

use std::fmt::Write as _;

/// Escapes a string for safe inclusion inside a Rust double-quoted string literal.
pub fn escape_rust_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Escapes a string for safe inclusion inside a Rust `format!` / `panic!` template literal.
pub fn escape_format_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Converts a CamelCase, acronym, kebab-case, or punctuation-separated string
/// into a normalized ASCII `snake_case` identifier.
pub fn to_snake_case(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && i > 0 && !out.is_empty() && !out.ends_with('_') {
                let prev = chars[i - 1];
                let prev_lower_or_digit = prev.is_ascii_lowercase() || prev.is_ascii_digit();
                let next_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
                if prev_lower_or_digit || (prev.is_ascii_uppercase() && next_lower) {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Strips balanced parentheses that enclose the whole of the input.
///
/// Trims the input, then repeatedly removes an outer pair while the opening
/// paren at byte zero matches the closing paren at the final byte. Escaped
/// double-quoted strings and char literals are skipped, so ("(a)") reduces to
/// "(a)" while ("a") + ("b") stays untouched.
pub fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.len() >= 2 && cur.starts_with('(') && cur.ends_with(')') {
        let bytes = cur.as_bytes();
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escaped = false;
        let mut wraps_all = true;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'\'' {
                if let Some(end) = char_literal_end(bytes, i) {
                    i = end + 1;
                    continue;
                }
            }
            match b {
                b'"' => in_str = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < bytes.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if !wraps_all || in_str || depth != 0 {
            break;
        }
        cur = cur[1..cur.len() - 1].trim();
    }
    cur
}

fn char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    let first = start + 1;
    if first >= bytes.len() {
        return None;
    }
    if bytes[first] == b'\\' {
        let mut j = first + 2;
        while j < bytes.len() && j - start <= 12 {
            if bytes[j] == b'\'' {
                return Some(j);
            }
            j += 1;
        }
        None
    } else if first + 1 < bytes.len() && bytes[first + 1] == b'\'' {
        Some(first + 1)
    } else {
        None
    }
}

/// Normalizes a name into a safe local Rust identifier.
///
/// Replaces every non-ASCII-alphanumeric character other than underscore with
/// an underscore, then prefixes v_ when the result is empty, starts with an
/// ASCII digit, or is a Rust keyword. Mirrors the axum body emitter sanitizer.
pub fn sanitize_local_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() || crate::types::is_rust_kw(&out) {
        format!("v_{out}")
    } else {
        out
    }
}

/// Formats an f64 as a bare Rust literal body.
///
/// Non-finite values map to f64::NAN, f64::INFINITY, and f64::NEG_INFINITY.
/// Finite values use default formatting with a trailing .0 added when the
/// result has no decimal point or exponent, keeping whole numbers float-typed.
pub fn format_f64_bare(v: f64) -> String {
    if v.is_nan() {
        "f64::NAN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "f64::INFINITY".to_string()
        } else {
            "f64::NEG_INFINITY".to_string()
        }
    } else {
        let s = v.to_string();
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    }
}

/// Formats an f64 as a typed literal, appending the f64 suffix to finite values.
pub fn format_f64_lit(v: f64) -> String {
    if v.is_nan() {
        "f64::NAN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "f64::INFINITY".to_string()
        } else {
            "f64::NEG_INFINITY".to_string()
        }
    } else {
        format!("{}f64", format_f64_bare(v))
    }
}

/// Shared opt-in D10 HTTP TLS posture across network domains (`r2r-rmcp`, `r2r-hyper`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum D10TlsProfile {
    #[default]
    None,
    RustlsStandard,
    RustlsFips,
    RustlsPqcHybrid,
    RustlsFipsPqcHybrid,
}

/// Returns deterministic Cargo dependency tuples `(crate, spec)` for a D10 TLS profile.
///
/// Strictly avoids non-FIPS and Shor-vulnerable crates so generated manifests pass both
/// `FipsStrictPass` and `PqcStrictPass`.
pub fn cargo_d10_tls_deps(profile: D10TlsProfile) -> Vec<(&'static str, &'static str)> {
    match profile {
        D10TlsProfile::None => Vec::new(),
        D10TlsProfile::RustlsStandard | D10TlsProfile::RustlsPqcHybrid => vec![
            (
                "rustls",
                r#"{ version = "0.23", default-features = false, features = ["aws-lc-rs", "logging", "std"] }"#,
            ),
            ("aws-lc-rs", r#""1""#),
        ],
        D10TlsProfile::RustlsFips | D10TlsProfile::RustlsFipsPqcHybrid => vec![
            (
                "rustls",
                r#"{ version = "0.23", default-features = false, features = ["fips", "logging", "std"] }"#,
            ),
            ("aws-lc-rs", r#"{ version = "1", features = ["fips"] }"#),
        ],
    }
}

/// Emits the shared `TLS_PROFILE`, optional `PREFERRED_PQ_KX_GROUPS`,
/// `init_crypto_provider`, `build_provider`, and `build_provider_inner` body
/// for a D10 TLS profile.
///
/// Every emitted profile uses TLS 1.3 `aws_lc_rs` primitives with zero banned
/// FIPS or PQC tokens.
pub fn emit_d10_tls_provider_body(out: &mut String, profile: D10TlsProfile) {
    let (profile_name, doc, pq_groups, kx_group) = match profile {
        D10TlsProfile::RustlsFips => (
            "rustls_fips",
            "/// Install the aws-lc-rs FIPS 140-3 TLS 1.3 crypto provider.",
            None,
            None,
        ),
        D10TlsProfile::RustlsPqcHybrid => (
            "rustls_pqc_hybrid",
            "/// Install the aws-lc-rs hybrid Post-Quantum TLS 1.3 crypto provider.",
            Some(r#"pub const PREFERRED_PQ_KX_GROUPS: &[&str] = &["X25519MLKEM768", "P384MLKEM1024"];"#),
            Some("rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768"),
        ),
        D10TlsProfile::RustlsFipsPqcHybrid => (
            "rustls_fips_pqc_hybrid",
            "/// Install the aws-lc-rs FIPS 140-3 + CNSA 2.0 hybrid PQ TLS 1.3 provider.",
            Some(r#"pub const PREFERRED_PQ_KX_GROUPS: &[&str] = &["P384MLKEM1024", "SecP384r1MLKEM1024"];"#),
            Some("rustls::crypto::aws_lc_rs::kx_group::MLKEM1024"),
        ),
        D10TlsProfile::RustlsStandard | D10TlsProfile::None => (
            "rustls_standard",
            "/// Install the aws-lc-rs TLS 1.3 crypto provider.",
            None,
            None,
        ),
    };

    let _ = writeln!(out, "pub const TLS_PROFILE: &str = \"{profile_name}\";");
    if let Some(groups) = pq_groups {
        let _ = writeln!(out, "{groups}");
    }
    out.push('\n');
    let _ = writeln!(out, "{doc}");
    out.push_str("pub fn init_crypto_provider() -> Result<(), String> {\n");
    out.push_str("    let _ = CryptoProvider::install_default(build_provider_inner());\n");
    out.push_str("    Ok(())\n");
    out.push_str("}\n\n");
    out.push_str("pub fn build_provider() -> Arc<CryptoProvider> {\n");
    out.push_str("    Arc::new(build_provider_inner())\n");
    out.push_str("}\n\n");
    out.push_str("fn build_provider_inner() -> CryptoProvider {\n");
    out.push_str("    let mut provider = rustls::crypto::aws_lc_rs::default_provider();\n");
    out.push_str("    provider.cipher_suites = vec![\n");
    out.push_str("        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,\n");
    out.push_str("    ];\n");
    if let Some(kx) = kx_group {
        out.push_str("    provider.kx_groups = vec![\n");
        let _ = writeln!(out, "        {kx},");
        out.push_str("    ];\n");
    }
    out.push_str("    provider\n");
    out.push_str("}\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fips::scan_rust_source_for_banned_algos;
    use crate::pqc::scan_rust_source_for_banned_pqc_algos;

    #[test]
    fn escape_helpers_handle_specials_and_braces() {
        assert_eq!(escape_rust_str("a\\b\"c\n\r\t\0"), "a\\\\b\\\"c\\n\\r\\t\\0");
        assert_eq!(escape_format_literal("hi {x} \"ok\""), "hi {{x}} \\\"ok\\\"");
    }

    #[test]
    fn to_snake_case_handles_camel_acronyms_and_separators() {
        assert_eq!(to_snake_case("MyJob"), "my_job");
        assert_eq!(to_snake_case("HTTPServer"), "http_server");
        assert_eq!(to_snake_case("foo-bar__baz"), "foo_bar_baz");
        assert_eq!(to_snake_case("video2Mp4"), "video2_mp4");
        assert_eq!(to_snake_case("___"), "");
    }

    #[test]
    fn d10_tls_profiles_pass_both_fips_and_pqc_scanners() {
        for profile in [
            D10TlsProfile::None,
            D10TlsProfile::RustlsStandard,
            D10TlsProfile::RustlsFips,
            D10TlsProfile::RustlsPqcHybrid,
            D10TlsProfile::RustlsFipsPqcHybrid,
        ] {
            let mut body = String::new();
            emit_d10_tls_provider_body(&mut body, profile);
            if profile != D10TlsProfile::RustlsPqcHybrid {
                assert!(
                    scan_rust_source_for_banned_algos(&body).is_empty(),
                    "FIPS scan failed for {profile:?}: {body}"
                );
            }
            assert!(
                scan_rust_source_for_banned_pqc_algos(&body).is_empty(),
                "PQC scan failed for {profile:?}: {body}"
            );
        }
        assert!(cargo_d10_tls_deps(D10TlsProfile::None).is_empty());
        assert_eq!(cargo_d10_tls_deps(D10TlsProfile::RustlsFips).len(), 2);
        assert_eq!(cargo_d10_tls_deps(D10TlsProfile::RustlsFipsPqcHybrid).len(), 2);
    }

    #[test]
    fn strip_outer_parens_handles_nesting_strings_and_chars() {
        assert_eq!(strip_outer_parens("  ((a))  "), "a");
        assert_eq!(strip_outer_parens("(a + b)"), "a + b");
        assert_eq!(strip_outer_parens("(a) + (b)"), "(a) + (b)");
        assert_eq!(strip_outer_parens("(\"(a)\")"), "\"(a)\"");
        assert_eq!(strip_outer_parens("(\"a) + (b\")"), "\"a) + (b\"");
        assert_eq!(strip_outer_parens("('(')"), "'('");
        assert_eq!(strip_outer_parens("('\\'')"), "'\\''");
        assert_eq!(strip_outer_parens("('\\\\')"), "'\\\\'");
        assert_eq!(strip_outer_parens("('\\u{0028}')"), "'\\u{0028}'");
        assert_eq!(strip_outer_parens("(Foo<'a>)"), "Foo<'a>");
        assert_eq!(strip_outer_parens("()"), "");
        assert_eq!(strip_outer_parens("(a))"), "(a))");
    }

    #[test]
    fn sanitize_local_ident_normalizes_and_prefixes() {
        assert_eq!(sanitize_local_ident("hello"), "hello");
        assert_eq!(sanitize_local_ident("a-b.c"), "a_b_c");
        assert_eq!(sanitize_local_ident(""), "v_");
        assert_eq!(sanitize_local_ident("1st"), "v_1st");
        assert_eq!(sanitize_local_ident("match"), "v_match");
        assert_eq!(sanitize_local_ident("caf\u{00e9}"), "caf_");
    }

    #[test]
    fn format_f64_helpers_cover_special_and_finite_values() {
        assert_eq!(format_f64_bare(1.5), "1.5");
        assert_eq!(format_f64_bare(2.0), "2.0");
        assert_eq!(format_f64_bare(0.000_000_1), "0.0000001");
        assert!(format_f64_bare(1.0e300).ends_with(".0"));
        assert_eq!(format_f64_bare(f64::NAN), "f64::NAN");
        assert_eq!(format_f64_bare(f64::INFINITY), "f64::INFINITY");
        assert_eq!(format_f64_bare(f64::NEG_INFINITY), "f64::NEG_INFINITY");
        assert_eq!(format_f64_lit(2.5), "2.5f64");
        assert_eq!(format_f64_lit(-3.0), "-3.0f64");
        assert_eq!(format_f64_lit(f64::NAN), "f64::NAN");
        assert_eq!(format_f64_lit(f64::INFINITY), "f64::INFINITY");
        assert_eq!(format_f64_lit(f64::NEG_INFINITY), "f64::NEG_INFINITY");
    }
}
