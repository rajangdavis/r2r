use crate::ir::McpIr;
use r2r_core::body::rust_string_literal;
use std::fmt::Write as _;

/// Emit one `static __RE_BODY_N` per interned body regex literal, in deterministic order.
pub fn emit_body_regex_statics(out: &mut String, ir: &McpIr) {
    if ir.body_regexes.is_empty() {
        return;
    }
    for (ident, pattern) in &ir.body_regexes {
        let _ = writeln!(
            out,
            "static {ident}: std::sync::LazyLock<::regex::Regex> = std::sync::LazyLock::new(|| ::regex::Regex::new({}).unwrap());",
            rust_string_literal(pattern)
        );
    }
    out.push('\n');
}

/// Emit the `tests::regexes_compile` module forcing every field/template/body regex.
pub fn emit_regex_compile_tests(
    out: &mut String,
    field_regexes: &[String],
    template_regexes: &[String],
    body_regexes: &[(String, String)],
) {
    if field_regexes.is_empty() && template_regexes.is_empty() && body_regexes.is_empty() {
        return;
    }
    out.push_str("\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn regexes_compile() {\n");
    for id in field_regexes {
        let _ = writeln!(out, "        std::sync::LazyLock::force(&types::{id});");
    }
    for id in template_regexes {
        let _ = writeln!(out, "        std::sync::LazyLock::force(&{id});");
    }
    for (id, _) in body_regexes {
        let _ = writeln!(out, "        std::sync::LazyLock::force(&{id});");
    }
    out.push_str("    }\n}\n");
}
