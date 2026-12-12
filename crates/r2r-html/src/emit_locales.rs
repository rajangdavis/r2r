use crate::ir::{sanitize_ident, HtmlIr};
use crate::locales::{extract_placeholders, split_template_segments, TranslationSegment};
use std::collections::BTreeMap;

/// Converts a locale code (e.g. `"en"`, `"pt-BR"`, `"zh_CN"`) to a PascalCase Rust enum variant.
pub fn locale_variant_name(code: &str) -> String {
    let mut out = String::with_capacity(code.len() + 2);
    for part in code.split(['-', '_']) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for ch in chars {
                out.push(ch.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("L{out}")
    } else {
        out
    }
}

fn escape_html_static(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn rust_byte_slice_lit(s: &str) -> String {
    if s.bytes()
        .all(|b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        let mut out = String::with_capacity(s.len() + 3);
        out.push_str("b\"");
        for b in s.bytes() {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'"' => out.push_str("\\\""),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                _ => out.push(b as char),
            }
        }
        out.push('"');
        out
    } else {
        format!("{s:?}.as_bytes()")
    }
}

/// Returns sorted placeholder names for `resolved_key` in the default locale.
pub(crate) fn translate_placeholders(ir: &HtmlIr, resolved_key: &str) -> Vec<String> {
    let Some(dval) = ir
        .locales
        .locales
        .get(&ir.locales.default_locale)
        .and_then(|m| m.get(resolved_key))
    else {
        return Vec::new();
    };
    extract_placeholders(dval)
        .map(|s| s.into_iter().collect())
        .unwrap_or_default()
}

/// Formats a single statement writing a localized translation into a `String` buffer.
pub(crate) fn emit_translate_call_string(
    ir: &HtmlIr,
    resolved_key: &str,
    target: &str,
    locale_expr: &str,
    arg_exprs: &BTreeMap<String, String>,
) -> String {
    let ident = sanitize_ident(resolved_key);
    let phs = translate_placeholders(ir, resolved_key);
    if phs.is_empty() {
        format!("write_escaped_html(&mut {target}, t_{ident}({locale_expr}));")
    } else {
        let ordered: Vec<String> = phs
            .iter()
            .map(|p| arg_exprs.get(p).cloned().unwrap_or_else(|| "\"\"".to_string()))
            .collect();
        format!("write_t_{ident}(&mut {target}, {locale_expr}, {});", ordered.join(", "))
    }
}

/// Formats a single statement writing a localized translation into an `HtmlByteSink`.
pub(crate) fn emit_translate_call_bytes(
    ir: &HtmlIr,
    resolved_key: &str,
    target: &str,
    locale_expr: &str,
    arg_exprs: &BTreeMap<String, String>,
) -> String {
    let ident = sanitize_ident(resolved_key);
    let phs = translate_placeholders(ir, resolved_key);
    if phs.is_empty() {
        format!("write_escaped_html_bytes({target}, t_{ident}({locale_expr}));")
    } else {
        let ordered: Vec<String> = phs
            .iter()
            .map(|p| arg_exprs.get(p).cloned().unwrap_or_else(|| "\"\"".to_string()))
            .collect();
        format!("write_t_{ident}_bytes({target}, {locale_expr}, {});", ordered.join(", "))
    }
}

/// Emits zero-allocation `Locale` enum and compile-time `t_*` / `write_t_*` translation helpers.
///
/// Returns an empty string when `!ir.has_locales()` so units without locales have zero diff.
pub fn emit_locales_module(ir: &HtmlIr) -> String {
    if !ir.has_locales() || ir.locales.is_empty() {
        return String::new();
    }
    let codes: Vec<&String> = ir.locales.locales.keys().collect();
    let variants: Vec<(String, &str)> = codes
        .iter()
        .map(|c| (locale_variant_name(c), c.as_str()))
        .collect();
    let default_variant = variants
        .iter()
        .find(|(_, c)| *c == ir.locales.default_locale)
        .map(|(v, _)| v.clone())
        .unwrap_or_else(|| variants[0].0.clone());

    let mut lines = Vec::new();
    lines.push("/// Compile-time supported locale set.".to_string());
    lines.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".to_string());
    lines.push("pub enum Locale {".to_string());
    for (v, _) in &variants {
        lines.push(format!("    {v},"));
    }
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn eq_locale_tag(a: &str, b: &str) -> bool {".to_string());
    lines.push("    let ab = a.as_bytes();".to_string());
    lines.push("    let bb = b.as_bytes();".to_string());
    lines.push("    if ab.len() != bb.len() { return false; }".to_string());
    lines.push("    for i in 0..ab.len() {".to_string());
    lines.push("        let ca = if ab[i] == b'_' { b'-' } else { ab[i].to_ascii_lowercase() };".to_string());
    lines.push("        let cb = if bb[i] == b'_' { b'-' } else { bb[i].to_ascii_lowercase() };".to_string());
    lines.push("        if ca != cb { return false; }".to_string());
    lines.push("    }".to_string());
    lines.push("    true".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn parse_accept_lang_q(s: &str) -> u16 {".to_string());
    lines.push("    let b = s.as_bytes();".to_string());
    lines.push("    if b.is_empty() { return 0; }".to_string());
    lines.push("    if b[0] == b'1' {".to_string());
    lines.push("        if b.len() == 1 { return 1000; }".to_string());
    lines.push("        if b[1] == b'.' && b[2..].iter().all(|&c| c == b'0') { return 1000; }".to_string());
    lines.push("        return 0;".to_string());
    lines.push("    }".to_string());
    lines.push("    if b[0] != b'0' { return 0; }".to_string());
    lines.push("    if b.len() == 1 { return 0; }".to_string());
    lines.push("    if b[1] != b'.' { return 0; }".to_string());
    lines.push("    let mut val: u16 = 0;".to_string());
    lines.push("    let mut weight: u16 = 100;".to_string());
    lines.push("    for &c in &b[2..] {".to_string());
    lines.push("        if !c.is_ascii_digit() { return 0; }".to_string());
    lines.push("        if weight > 0 {".to_string());
    lines.push("            val += u16::from(c - b'0') * weight;".to_string());
    lines.push("            weight /= 10;".to_string());
    lines.push("        }".to_string());
    lines.push("    }".to_string());
    lines.push("    val".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    let all_items: Vec<String> = variants.iter().map(|(v, _)| format!("Self::{v}")).collect();
    lines.push("impl Locale {".to_string());
    lines.push(format!("    pub const DEFAULT: Self = Self::{default_variant};"));
    lines.push(format!("    pub const ALL: &'static [Self] = &[{}];", all_items.join(", ")));
    lines.push(String::new());
    lines.push("    pub fn as_str(self) -> &'static str {".to_string());
    lines.push("        match self {".to_string());
    for (v, c) in &variants {
        lines.push(format!("            Self::{v} => {c:?},"));
    }
    lines.push("        }".to_string());
    lines.push("    }".to_string());
    lines.push(String::new());
    lines.push("    pub fn from_str_opt(s: &str) -> Option<Self> {".to_string());
    lines.push("        let trimmed = s.trim();".to_string());
    lines.push("        if trimmed.is_empty() { return None; }".to_string());
    lines.push("        for &loc in Self::ALL {".to_string());
    lines.push("            if eq_locale_tag(trimmed, loc.as_str()) { return Some(loc); }".to_string());
    lines.push("        }".to_string());
    lines.push("        if let Some((primary, _)) = trimmed.split_once('-').or_else(|| trimmed.split_once('_')) {".to_string());
    lines.push("            for &loc in Self::ALL {".to_string());
    lines.push("                if eq_locale_tag(primary, loc.as_str()) { return Some(loc); }".to_string());
    lines.push("            }".to_string());
    lines.push("        }".to_string());
    lines.push("        None".to_string());
    lines.push("    }".to_string());
    lines.push(String::new());
    lines.push("    pub fn from_accept_language(header: &str) -> Self {".to_string());
    lines.push("        let mut best: Option<(u16, Self)> = None;".to_string());
    lines.push("        for part in header.split(',') {".to_string());
    lines.push("            let mut segs = part.split(';');".to_string());
    lines.push("            let tag = match segs.next() { Some(t) => t.trim(), None => continue };".to_string());
    lines.push("            if tag.is_empty() || tag == \"*\" { continue; }".to_string());
    lines.push("            let mut q_milli: u16 = 1000;".to_string());
    lines.push("            for param in segs {".to_string());
    lines.push("                let p = param.trim();".to_string());
    lines.push("                if let Some(qraw) = p.strip_prefix(\"q=\").or_else(|| p.strip_prefix(\"Q=\")) {".to_string());
    lines.push("                    q_milli = parse_accept_lang_q(qraw.trim());".to_string());
    lines.push("                }".to_string());
    lines.push("            }".to_string());
    lines.push("            if q_milli == 0 { continue; }".to_string());
    lines.push("            if let Some(loc) = Self::from_str_opt(tag) {".to_string());
    lines.push("                if q_milli == 1000 && best.is_none() { return loc; }".to_string());
    lines.push("                match best {".to_string());
    lines.push("                    Some((best_q, _)) if q_milli <= best_q => {}".to_string());
    lines.push("                    _ => best = Some((q_milli, loc)),".to_string());
    lines.push("                }".to_string());
    lines.push("            }".to_string());
    lines.push("        }".to_string());
    lines.push("        best.map(|(_, loc)| loc).unwrap_or(Self::DEFAULT)".to_string());
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    if let Some(default_map) = ir.locales.locales.get(&ir.locales.default_locale) {
        for (key, default_val) in default_map {
            let ident = sanitize_ident(key);
            let phs: Vec<String> = extract_placeholders(default_val)
                .map(|s| s.into_iter().collect())
                .unwrap_or_default();
            if phs.is_empty() {
                lines.push(format!("pub const fn t_{ident}(locale: Locale) -> &'static str {{"));
                lines.push("    match locale {".to_string());
                for (variant, code) in &variants {
                    let val = ir
                        .locales
                        .locales
                        .get(*code)
                        .and_then(|m| m.get(key))
                        .unwrap_or(default_val);
                    lines.push(format!("        Locale::{variant} => {val:?},"));
                }
                lines.push("    }".to_string());
                lines.push("}".to_string());
                lines.push(String::new());
            } else {
                let params_str: Vec<String> = phs.iter().map(|p| format!("{p}: &str")).collect();
                let p_tail = params_str.join(", ");
                emit_interp_fn(&mut lines, ir, key, default_val, &ident, &variants, &p_tail, false);
                emit_interp_fn(&mut lines, ir, key, default_val, &ident, &variants, &p_tail, true);
            }
        }
    }

    lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
fn emit_interp_fn(
    lines: &mut Vec<String>,
    ir: &HtmlIr,
    key: &str,
    default_val: &String,
    ident: &str,
    variants: &[(String, &str)],
    p_tail: &str,
    bytes_mode: bool,
) {
    if bytes_mode {
        lines.push(format!(
            "pub fn write_t_{ident}_bytes(__out: &mut impl HtmlByteSink, __locale: Locale, {p_tail}) {{"
        ));
    } else {
        lines.push(format!(
            "pub fn write_t_{ident}(__out: &mut String, __locale: Locale, {p_tail}) {{"
        ));
    }
    lines.push("    match __locale {".to_string());
    for (variant, code) in variants {
        let val = ir
            .locales
            .locales
            .get(*code)
            .and_then(|m| m.get(key))
            .unwrap_or(default_val);
        lines.push(format!("        Locale::{variant} => {{"));
        if let Ok(segs) = split_template_segments(val) {
            for seg in segs {
                match seg {
                    TranslationSegment::Literal(lit) if !lit.is_empty() => {
                        let esc = escape_html_static(lit);
                        if bytes_mode {
                            lines.push(format!("            __out.push_bytes({});", rust_byte_slice_lit(&esc)));
                        } else {
                            lines.push(format!("            __out.push_str({esc:?});"));
                        }
                    }
                    TranslationSegment::Literal(_) => {}
                    TranslationSegment::Placeholder(ph) => {
                        if bytes_mode {
                            lines.push(format!("            write_escaped_html_bytes(__out, {ph});"));
                        } else {
                            lines.push(format!("            write_escaped_html(__out, {ph});"));
                        }
                    }
                }
            }
        }
        lines.push("        }".to_string());
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());
}
