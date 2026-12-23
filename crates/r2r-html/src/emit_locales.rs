use crate::emit_helpers::{html_escape_static, rust_byte_slice_lit};
use crate::ir::{sanitize_ident, HtmlIr, LocaleCatalog};
use crate::locales::{extract_placeholders, split_template_segments, TranslationSegment};
pub use r2r_i18n::locale_variant_name;
use std::collections::BTreeMap;

/// Returns sorted placeholder names for `resolved_key` across all loaded locales.
pub(crate) fn translate_placeholders(ir: &HtmlIr, resolved_key: &str) -> Vec<String> {
    let mut ph_set = std::collections::BTreeSet::new();
    for lmap in ir.locales.locales.values() {
        if let Some(val) = lmap.get(resolved_key) {
            if let Ok(phs) = extract_placeholders(val) {
                ph_set.extend(phs);
            }
        }
    }
    ph_set.into_iter().collect()
}

/// Formats a single statement writing a localized translation (plain or CLDR plural) into a `String`.
pub(crate) fn emit_translate_call_string(
    ir: &HtmlIr,
    resolved_key: &str,
    target: &str,
    locale_expr: &str,
    arg_exprs: &BTreeMap<String, String>,
    count_i64_expr: Option<&str>,
) -> String {
    let ident = sanitize_ident(resolved_key);
    if let Some(count_expr) = count_i64_expr {
        if ir.locales.is_plural_group(resolved_key) {
            let extra = ir.locales.plural_extra_placeholders(resolved_key);
            let mut call = vec![format!("&mut {target}"), locale_expr.to_string(), count_expr.to_string()];
            for p in &extra {
                call.push(arg_exprs.get(p).cloned().unwrap_or_else(|| "\"\"".to_string()));
            }
            return format!("write_t_{ident}_plural({});", call.join(", "));
        }
    }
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

/// Formats a single statement writing a localized translation (plain or CLDR plural) into an `HtmlByteSink`.
pub(crate) fn emit_translate_call_bytes(
    ir: &HtmlIr,
    resolved_key: &str,
    target: &str,
    locale_expr: &str,
    arg_exprs: &BTreeMap<String, String>,
    count_i64_expr: Option<&str>,
) -> String {
    let ident = sanitize_ident(resolved_key);
    if let Some(count_expr) = count_i64_expr {
        if ir.locales.is_plural_group(resolved_key) {
            let extra = ir.locales.plural_extra_placeholders(resolved_key);
            let mut call = vec![target.to_string(), locale_expr.to_string(), count_expr.to_string()];
            for p in &extra {
                call.push(arg_exprs.get(p).cloned().unwrap_or_else(|| "\"\"".to_string()));
            }
            return format!("write_t_{ident}_plural_bytes({});", call.join(", "));
        }
    }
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

/// Formats a single statement writing a localized date/time/number (`{{ l ... }}`) into a `String`.
pub(crate) fn emit_localize_call_string(target: &str, locale_expr: &str, val_expr: &str, format: &str) -> String {
    let fmt = match format {
        "short" => "LocalizeFormat::Short",
        "long" => "LocalizeFormat::Long",
        _ => "LocalizeFormat::Default",
    };
    format!("write_escaped_html(&mut {target}, &l_auto({locale_expr}, {val_expr}, {fmt}));")
}

/// Formats a single statement writing a localized date/time/number (`{{ l ... }}`) into an `HtmlByteSink`.
pub(crate) fn emit_localize_call_bytes(target: &str, locale_expr: &str, val_expr: &str, format: &str) -> String {
    let fmt = match format {
        "short" => "LocalizeFormat::Short",
        "long" => "LocalizeFormat::Long",
        _ => "LocalizeFormat::Default",
    };
    format!("write_escaped_html_bytes({target}, &l_auto({locale_expr}, {val_expr}, {fmt}));")
}

fn render_html_segments(template: &str, indent: &str, bytes_mode: bool, is_plural: bool) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(segs) = split_template_segments(template) {
        for seg in segs {
            match seg {
                TranslationSegment::Literal(lit) if !lit.is_empty() => {
                    let esc = html_escape_static(lit);
                    if bytes_mode {
                        out.push(format!("{indent}__out.push_bytes({});", rust_byte_slice_lit(&esc)));
                    } else {
                        out.push(format!("{indent}__out.push_str({esc:?});"));
                    }
                }
                TranslationSegment::Literal(_) => {}
                TranslationSegment::Placeholder("count") if is_plural => {
                    if bytes_mode {
                        out.push(format!("{indent}__out.push_bytes(__count.to_string().as_bytes());"));
                    } else {
                        out.push(format!("{indent}__out.push_str(&__count.to_string());"));
                    }
                }
                TranslationSegment::Placeholder(ph) => {
                    if bytes_mode {
                        out.push(format!("{indent}write_escaped_html_bytes(__out, {ph});"));
                    } else {
                        out.push(format!("{indent}write_escaped_html(__out, {ph});"));
                    }
                }
            }
        }
    }
    out
}

/// Emits `Locale`, CLDR pluralizer, `t_*`, `l_*`, and HTML-escaped `write_t_*` helpers.
///
/// Returns an empty string when `!ir.has_locales()` so units without locales have zero diff.
pub fn emit_locales_module(ir: &HtmlIr) -> String {
    if !ir.has_locales() {
        return String::new();
    }
    let synth: Option<LocaleCatalog> = if ir.locales.is_empty() {
        if ir.has_localize() {
            let mut locales = BTreeMap::new();
            locales.insert("en".to_string(), BTreeMap::new());
            Some(LocaleCatalog { default_locale: "en".to_string(), locales })
        } else {
            return String::new();
        }
    } else {
        None
    };
    let catalog = synth.as_ref().unwrap_or(&ir.locales);
    let variants: Vec<(String, &str)> = catalog
        .locales
        .keys()
        .map(|c| (locale_variant_name(c), c.as_str()))
        .collect();

    let mut out = r2r_i18n::emit_i18n_core(catalog);
    let mut lines = Vec::new();
    if let Some(default_map) = catalog.locales.get(&catalog.default_locale) {
        for (key, default_val) in default_map {
            let mut ph_set = extract_placeholders(default_val).unwrap_or_default();
            for (_, code) in &variants {
                if let Some(v) = catalog.locales.get(*code).and_then(|m| m.get(key)) {
                    if let Ok(extra_s) = extract_placeholders(v) { ph_set.extend(extra_s); }
                }
            }
            let phs: Vec<String> = ph_set.into_iter().collect();
            if phs.is_empty() { continue; }
            let ident = sanitize_ident(key);
            let p_tail = phs.iter().map(|p| format!("{p}: &str")).collect::<Vec<_>>().join(", ");
            emit_interp_fn(&mut lines, catalog, key, default_val, &ident, &variants, &phs, &p_tail, false);
            emit_interp_fn(&mut lines, catalog, key, default_val, &ident, &variants, &phs, &p_tail, true);
        }
    }
    for base in catalog.plural_groups().keys() {
        let base_ident = sanitize_ident(base);
        let extra = catalog.plural_extra_placeholders(base);
        emit_plural_write_fn(&mut lines, catalog, base, &base_ident, &extra, false);
        emit_plural_write_fn(&mut lines, catalog, base, &base_ident, &extra, true);
    }
    if !lines.is_empty() {
        out.push_str("\n\n");
        out.push_str(&lines.join("\n"));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_interp_fn(
    lines: &mut Vec<String>,
    catalog: &LocaleCatalog,
    key: &str,
    default_val: &String,
    ident: &str,
    variants: &[(String, &str)],
    phs: &[String],
    p_tail: &str,
    bytes_mode: bool,
) {
    lines.push("#[allow(dead_code)]".to_string());
    if bytes_mode {
        lines.push(format!("pub fn write_t_{ident}_bytes(__out: &mut impl HtmlByteSink, __locale: Locale, {p_tail}) {{"));
    } else {
        lines.push(format!("pub fn write_t_{ident}(__out: &mut String, __locale: Locale, {p_tail}) {{"));
    }
    let silencers: Vec<String> = phs.iter().map(|p| format!("&{p}")).collect();
    if silencers.len() == 1 { lines.push(format!("    let _ = {};", silencers[0])); } else { lines.push(format!("    let _ = ({});", silencers.join(", "))); }
    lines.push("    match __locale {".to_string());
    for (variant, code) in variants {
        let val = catalog.locales.get(*code).and_then(|m| m.get(key)).unwrap_or(default_val);
        lines.push(format!("        Locale::{variant} => {{"));
        lines.extend(render_html_segments(val, "            ", bytes_mode, false));
        lines.push("        }".to_string());
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());
}

fn emit_plural_write_fn(
    lines: &mut Vec<String>,
    catalog: &LocaleCatalog,
    base: &str,
    base_ident: &str,
    extra: &[String],
    bytes_mode: bool,
) {
    let mut params = vec![
        if bytes_mode { "__out: &mut impl HtmlByteSink" } else { "__out: &mut String" }.to_string(),
        "__locale: Locale".to_string(),
        "__count: i64".to_string(),
    ];
    let mut silencers = vec!["&__count".to_string()];
    for p in extra {
        params.push(format!("{p}: &str"));
        silencers.push(format!("&{p}"));
    }
    lines.push("#[allow(dead_code)]".to_string());
    let suffix = if bytes_mode { "_bytes" } else { "" };
    lines.push(format!("pub fn write_t_{base_ident}_plural{suffix}({}) {{", params.join(", ")));
    if silencers.len() == 1 { lines.push(format!("    let _ = {};", silencers[0])); } else { lines.push(format!("    let _ = ({});", silencers.join(", "))); }
    lines.extend(r2r_i18n::emit_plural_dispatch(catalog, base, "    ", |tpl, ind| {
        render_html_segments(tpl, ind, bytes_mode, true)
    }));
    lines.push("}".to_string());
    lines.push(String::new());
}
