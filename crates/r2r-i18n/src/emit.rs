//! Domain-agnostic pure-Rust code generator for `Locale`, `t_*`, `fmt_t_*`, CLDR plurals,
//! and `I18n.l` localization helpers.

use crate::catalog::{
    extract_placeholders, sanitize_ident, split_template_segments, LocaleCatalog,
    TranslationSegment,
};
use crate::cldr::{emit_cldr_helpers, PluralCategory, PluralRuleFamily};
use crate::emit_localize::emit_localize_helpers;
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

/// Resolves the plural template for `(locale_code, base)` under Rails I18n + CLDR semantics.
///
/// When `is_zero_override` is `true`, checks `locale[base.zero]` first (falling back to
/// `default[base.zero]` only if `locale` defines no plural keys for `base` at all).
/// Otherwise resolves `locale[base.<cat>]` -> `locale[base.other]` -> `default[base.<cat>]`
/// -> `default[base.other]`.
pub fn resolve_plural_template<'a>(
    catalog: &'a LocaleCatalog,
    locale_code: &str,
    base: &str,
    cat: PluralCategory,
    is_zero_override: bool,
) -> Option<&'a str> {
    let loc_map = catalog.locales.get(locale_code);
    let def_map = catalog.locales.get(&catalog.default_locale);
    if is_zero_override {
        let zero_key = format!("{base}.zero");
        if let Some(v) = loc_map.and_then(|m| m.get(&zero_key)) {
            return Some(v.as_str());
        }
        if !catalog.has_any_plural_key(locale_code, base) {
            if let Some(v) = def_map.and_then(|m| m.get(&zero_key)) {
                return Some(v.as_str());
            }
        }
    }
    let cat_key = format!("{base}.{}", cat.as_suffix());
    let other_key = format!("{base}.other");
    loc_map
        .and_then(|m| m.get(&cat_key))
        .or_else(|| loc_map.and_then(|m| m.get(&other_key)))
        .or_else(|| def_map.and_then(|m| m.get(&cat_key)))
        .or_else(|| def_map.and_then(|m| m.get(&other_key)))
        .map(String::as_str)
}

/// Emits a `match __locale { ... }` plural dispatch block using `render_template` to format
/// each selected template string. Expects `__locale: Locale` and `__count: i64` in scope.
pub fn emit_plural_dispatch<F>(
    catalog: &LocaleCatalog,
    base: &str,
    indent: &str,
    render_template: F,
) -> Vec<String>
where
    F: Fn(&str, &str) -> Vec<String>,
{
    let variants: Vec<(String, &str)> = catalog
        .locales
        .keys()
        .map(|c| (locale_variant_name(c), c.as_str()))
        .collect();
    let mut lines = Vec::new();
    lines.push(format!("{indent}match __locale {{"));
    for (variant, code) in &variants {
        let other_tpl = resolve_plural_template(catalog, code, base, PluralCategory::Other, false)
            .unwrap_or("");
        let zero_cat = PluralRuleFamily::for_locale(code).eval(0);
        let cldr_zero_tpl =
            resolve_plural_template(catalog, code, base, zero_cat, false).unwrap_or(other_tpl);
        let zero_override_tpl =
            resolve_plural_template(catalog, code, base, zero_cat, true).unwrap_or(other_tpl);
        let has_zero_override = zero_override_tpl != cldr_zero_tpl;

        let mut distinct: BTreeMap<&str, Vec<PluralCategory>> = BTreeMap::new();
        for &cat in PluralCategory::ALL {
            if cat == PluralCategory::Other {
                continue;
            }
            let tpl = resolve_plural_template(catalog, code, base, cat, false).unwrap_or(other_tpl);
            if tpl != other_tpl {
                distinct.entry(tpl).or_default().push(cat);
            }
        }

        let arm_indent = format!("{indent}    ");
        let body_indent = format!("{indent}        ");
        lines.push(format!("{arm_indent}Locale::{variant} => {{"));
        if has_zero_override {
            lines.push(format!("{body_indent}if __count == 0 {{"));
            let inner = format!("{body_indent}    ");
            lines.extend(render_template(zero_override_tpl, &inner));
            lines.push(format!("{body_indent}}} else {{"));
            emit_cldr_match(&mut lines, &distinct, other_tpl, &inner, &render_template);
            lines.push(format!("{body_indent}}}"));
        } else {
            emit_cldr_match(&mut lines, &distinct, other_tpl, &body_indent, &render_template);
        }
        lines.push(format!("{arm_indent}}}"));
    }
    lines.push(format!("{indent}}}"));
    lines
}

fn emit_cldr_match<F>(
    lines: &mut Vec<String>,
    distinct: &BTreeMap<&str, Vec<PluralCategory>>,
    other_tpl: &str,
    indent: &str,
    render_template: &F,
) where
    F: Fn(&str, &str) -> Vec<String>,
{
    if distinct.is_empty() {
        lines.extend(render_template(other_tpl, indent));
        return;
    }
    lines.push(format!("{indent}match cldr_cardinal(__locale, __count) {{"));
    let inner = format!("{indent}        ");
    for (tpl, cats) in distinct {
        let pat: Vec<String> = cats
            .iter()
            .map(|c| format!("PluralCategory::{}", c.variant_name()))
            .collect();
        lines.push(format!("{indent}    {} => {{", pat.join(" | ")));
        lines.extend(render_template(tpl, &inner));
        lines.push(format!("{indent}    }}"));
    }
    lines.push(format!("{indent}    _ => {{"));
    lines.extend(render_template(other_tpl, &inner));
    lines.push(format!("{indent}    }}"));
    lines.push(format!("{indent}}}"));
}

/// Emits the `Locale` enum and negotiation methods (`DEFAULT`, `ALL`, `as_str`, `from_str_opt`,
/// `from_accept_language`).
pub fn emit_locale_enum(catalog: &LocaleCatalog) -> String {
    if catalog.is_empty() {
        return String::new();
    }
    let variants: Vec<(String, &str)> = catalog
        .locales
        .keys()
        .map(|c| (locale_variant_name(c), c.as_str()))
        .collect();
    let default_variant = variants
        .iter()
        .find(|(_, c)| *c == catalog.default_locale)
        .map(|(v, _)| v.clone())
        .unwrap_or_else(|| variants[0].0.clone());

    let mut lines = Vec::new();
    lines.push("/// Compile-time supported locale set.".to_string());
    lines.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".to_string());
    lines.push("#[allow(dead_code)]".to_string());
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
    lines.push("    if b[0] != b'0' || b.len() == 1 || b[1] != b'.' { return 0; }".to_string());
    lines.push("    let mut val: u16 = 0;".to_string());
    lines.push("    let mut weight: u16 = 100;".to_string());
    lines.push("    for &c in &b[2..] {".to_string());
    lines.push("        if !c.is_ascii_digit() { return 0; }".to_string());
    lines.push("        if weight > 0 { val += u16::from(c - b'0') * weight; weight /= 10; }".to_string());
    lines.push("    }".to_string());
    lines.push("    val".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    let all_items: Vec<String> = variants.iter().map(|(v, _)| format!("Self::{v}")).collect();
    lines.push("#[allow(dead_code)]".to_string());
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
    lines.push(r#"            if tag.is_empty() || tag == "*" { continue; }"#.to_string());
    lines.push("            let mut q_milli: u16 = 1000;".to_string());
    lines.push("            for param in segs {".to_string());
    lines.push("                let p = param.trim();".to_string());
    lines.push(r#"                if let Some(qraw) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {"#.to_string());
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
    lines.join("\n")
}

fn render_plain_segments(template: &str, indent: &str, is_plural: bool) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(segs) = split_template_segments(template) {
        for seg in segs {
            match seg {
                TranslationSegment::Literal(lit) if !lit.is_empty() => {
                    out.push(format!("{indent}__out.push_str({lit:?});"));
                }
                TranslationSegment::Literal(_) => {}
                TranslationSegment::Placeholder("count") if is_plural => {
                    out.push(format!("{indent}__out.push_str(&__count.to_string());"));
                }
                TranslationSegment::Placeholder(ph) => {
                    out.push(format!("{indent}__out.push_str({ph});"));
                }
            }
        }
    }
    out
}

/// Emits complete domain-agnostic i18n runtime helpers: `Locale`, CLDR pluralizer, `t_*`,
/// `fmt_t_*`, `fmt_t_*_plural`, and `I18n.l` date/time/number formatters.
pub fn emit_i18n_core(catalog: &LocaleCatalog) -> String {
    if catalog.is_empty() {
        return String::new();
    }
    let variants: Vec<(String, &str)> = catalog
        .locales
        .keys()
        .map(|c| (locale_variant_name(c), c.as_str()))
        .collect();

    let mut sections = Vec::new();
    sections.push(emit_locale_enum(catalog));
    sections.push(emit_cldr_helpers(&variants));

    let mut lines = Vec::new();
    if let Some(default_map) = catalog.locales.get(&catalog.default_locale) {
        for (key, default_val) in default_map {
            let ident = sanitize_ident(key);
            let mut ph_set = std::collections::BTreeSet::new();
            if let Ok(dphs) = extract_placeholders(default_val) {
                ph_set.extend(dphs);
            }
            for lmap in catalog.locales.values() {
                if let Some(val) = lmap.get(key) {
                    if let Ok(lphs) = extract_placeholders(val) {
                        ph_set.extend(lphs);
                    }
                }
            }
            let phs: Vec<String> = ph_set.into_iter().collect();
            if phs.is_empty() {
                lines.push("#[allow(dead_code)]".to_string());
                lines.push(format!("pub const fn t_{ident}(locale: Locale) -> &'static str {{"));
                lines.push("    match locale {".to_string());
                for (variant, code) in &variants {
                    let val = catalog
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
                let p_tail: Vec<String> = phs.iter().map(|p| format!("{p}: &str")).collect();
                lines.push("#[allow(dead_code)]".to_string());
                lines.push(format!(
                    "pub fn fmt_t_{ident}(__locale: Locale, {}) -> String {{",
                    p_tail.join(", ")
                ));
                let silencers: Vec<String> = phs.iter().map(|p| format!("&{p}")).collect();
                if silencers.len() == 1 { lines.push(format!("    let _ = {};", silencers[0])); } else { lines.push(format!("    let _ = ({});", silencers.join(", "))); }
                lines.push("    let mut __out = String::new();".to_string());
                lines.push("    match __locale {".to_string());
                for (variant, code) in &variants {
                    let val = catalog
                        .locales
                        .get(*code)
                        .and_then(|m| m.get(key))
                        .unwrap_or(default_val);
                    lines.push(format!("        Locale::{variant} => {{"));
                    lines.extend(render_plain_segments(val, "            ", false));
                    lines.push("        }".to_string());
                }
                lines.push("    }".to_string());
                lines.push("    __out".to_string());
                lines.push("}".to_string());
                lines.push(String::new());
            }
        }
    }

    for base in catalog.plural_groups().keys() {
        let base_ident = sanitize_ident(base);
        let extra = catalog.plural_extra_placeholders(base);
        let mut params = vec!["__locale: Locale".to_string(), "__count: i64".to_string()];
        for p in &extra {
            params.push(format!("{p}: &str"));
        }
        lines.push("#[allow(dead_code)]".to_string());
        lines.push(format!(
            "pub fn fmt_t_{base_ident}_plural({}) -> String {{",
            params.join(", ")
        ));
        let mut silencers = vec!["&__count".to_string()];
        for p in &extra {
            silencers.push(format!("&{p}"));
        }
        if silencers.len() == 1 { lines.push(format!("    let _ = {};", silencers[0])); } else { lines.push(format!("    let _ = ({});", silencers.join(", "))); }
        lines.push("    let mut __out = String::new();".to_string());
        lines.extend(emit_plural_dispatch(catalog, base, "    ", |tpl, ind| {
            render_plain_segments(tpl, ind, true)
        }));
        lines.push("    __out".to_string());
        lines.push("}".to_string());
        lines.push(String::new());
    }

    if !lines.is_empty() {
        sections.push(lines.join("\n"));
    }
    sections.push(emit_localize_helpers(catalog, &variants));
    sections.join("\n\n")
}
