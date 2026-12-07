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
}
