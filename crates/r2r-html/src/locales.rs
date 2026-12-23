use crate::ir::{HtmlIr, LocaleCatalog, TemplateNode};
use crate::template::{
    is_literal_arg, is_valid_var_ident, is_valid_var_path, normalize_var_path, split_args_csv,
    tpl_err,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
pub use r2r_i18n::{
    extract_placeholders, is_valid_locale_code, resolve_translation_key, split_template_segments,
    TranslationSegment,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const HTML_LOCALE_PREFIX: &str = "E-HTML-LOCALE";

fn loc_diag(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg)
}

/// Pure zero-dependency indented-YAML parser for HTML locale catalogs.
pub fn parse_locale_yaml(
    path: &str,
    yaml: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, CompileError> {
    r2r_i18n::parse_locale_yaml_with_prefix(path, yaml, HTML_LOCALE_PREFIX)
}

/// Loads all `*.yml` / `*.yaml` locale catalogs from `locales_dir` relative to `base_dir`.
pub fn load_locales_from_dir(
    base_dir: &Path,
    locales_dir: &str,
    default_locale: Option<&str>,
) -> Result<LocaleCatalog, CompileError> {
    r2r_i18n::load_locales_from_dir_with_prefix(base_dir, locales_dir, default_locale, HTML_LOCALE_PREFIX)
}

/// Parses the inner expression after `t ` inside `{{ t "key", arg: val }}`.
pub(crate) fn parse_translate_expr(
    path: &str,
    tpl_name: &str,
    rest: &str,
    line: usize,
) -> Result<TemplateNode, CompileError> {
    let s = rest.trim();
    let Some(quote) = s.chars().next().filter(|&c| c == '"' || c == '\'') else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected quoted translation key in `t` helper in template `{tpl_name}`")));
    };
    let mut key = String::new();
    let mut chars = s[quote.len_utf8()..].char_indices();
    let mut end_byte = None;
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some((_, 'n')) => key.push('\n'),
                Some((_, 'r')) => key.push('\r'),
                Some((_, 't')) => key.push('\t'),
                Some((_, '\\')) => key.push('\\'),
                Some((_, q)) if q == quote => key.push(q),
                Some((_, other)) => { key.push('\\'); key.push(other); }
                None => break,
            }
        } else if ch == quote {
            end_byte = Some(quote.len_utf8() + idx + ch.len_utf8());
            break;
        } else {
            key.push(ch);
        }
    }
    let Some(after_idx) = end_byte else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unterminated translation key string in template `{tpl_name}`")));
    };
    if !r2r_i18n::is_valid_translation_key(&key) {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid translation key `{key}` in template `{tpl_name}`")));
    }
    let tail = s[after_idx..].trim();
    let mut args = Vec::new();
    let mut seen = BTreeSet::new();
    if !tail.is_empty() {
        let Some(raw_args) = tail.strip_prefix(',') else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `,` before translation arguments in template `{tpl_name}`")));
        };
        let items = split_args_csv(raw_args.trim())
            .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
        if items.is_empty() {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("trailing comma with no arguments in `t` helper in template `{tpl_name}`")));
        }
        for item in items {
            let Some((k_raw, v_raw)) = item.split_once(':') else {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` translation argument, found `{item}` in template `{tpl_name}`")));
            };
            let (k, v) = (k_raw.trim(), v_raw.trim());
            if !is_valid_var_ident(k) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid translation argument name `{k}` in template `{tpl_name}`")));
            }
            if !seen.insert(k.to_string()) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate translation argument `{k}` for key `{key}` in template `{tpl_name}`")));
            }
            let val = if is_literal_arg(v) {
                v.to_string()
            } else {
                let norm = normalize_var_path(v);
                if norm.is_empty() || !is_valid_var_path(&norm) {
                    return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid translation argument value `{v}` for `{k}` in template `{tpl_name}`")));
                }
                norm
            };
            args.push((k.to_string(), val));
        }
    }
    Ok(TemplateNode::Translate { key, args, line })
}

/// Parses `{{ l expr[, format: :short|:long|:default] }}` localization expressions.
pub(crate) fn parse_localize_expr(
    path: &str,
    tpl_name: &str,
    rest: &str,
    line: usize,
) -> Result<TemplateNode, CompileError> {
    let trimmed = rest.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim)
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected value expression in `l` helper in template `{tpl_name}`")));
    }
    let items = split_args_csv(inner)
        .map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
    if items.is_empty() || items.len() > 2 {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `l` helper arguments `{inner}` in template `{tpl_name}`")));
    }
    let raw_expr = items[0].trim();
    let expr = if is_literal_arg(raw_expr) {
        raw_expr.to_string()
    } else {
        let norm = normalize_var_path(raw_expr);
        if norm.is_empty() || !is_valid_var_path(&norm) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid expression `{raw_expr}` in `l` helper in template `{tpl_name}`")));
        }
        norm
    };
    let mut format = "default".to_string();
    if let Some(opt) = items.get(1) {
        let Some((k, v)) = opt.split_once(':') else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `format: :default|:short|:long` in `l` helper, found `{opt}` in template `{tpl_name}`")));
        };
        if k.trim() != "format" {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unknown option `{}` in `l` helper in template `{tpl_name}`", k.trim())));
        }
        let raw_fmt = v.trim();
        let fmt_name = raw_fmt
            .strip_prefix(':')
            .or_else(|| raw_fmt.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            .or_else(|| raw_fmt.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(raw_fmt);
        if !matches!(fmt_name, "default" | "short" | "long") {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unknown `l` format `{raw_fmt}`; expected `:default`, `:short`, or `:long` in template `{tpl_name}`")));
        }
        format = fmt_name.to_string();
    }
    Ok(TemplateNode::Localize { expr, format, line })
}

fn collect_translate_nodes<'a>(nodes: &'a [TemplateNode], out: &mut Vec<(&'a str, &'a [(String, String)], usize)>) {
    for node in nodes {
        match node {
            TemplateNode::Translate { key, args, line } => out.push((key.as_str(), args.as_slice(), *line)),
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                collect_translate_nodes(then_branch, out);
                collect_translate_nodes(else_branch, out);
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. }
            | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. }
            | TemplateNode::CacheBlock { body, .. } => collect_translate_nodes(body, out),
            _ => {}
        }
    }
}

/// Validates every `{{ t ... }}` call and every locale catalog entry at compile time.
pub fn validate_locales(path: &str, ir: &HtmlIr) -> Result<(), CompileError> {
    let mut diags = r2r_i18n::validate_catalog(path, &ir.locales, HTML_LOCALE_PREFIX);
    let default_map = ir.locales.locales.get(&ir.locales.default_locale);

    let mut scopes: Vec<(&str, &str, usize, &[TemplateNode])> = Vec::new();
    for l in &ir.layouts { scopes.push(("layout", &l.name, l.line, &l.nodes)); }
    for p in &ir.partials { scopes.push(("partial", &p.name, p.line, &p.nodes)); }
    for v in &ir.views { scopes.push(("view", &v.name, v.line, &v.nodes)); }

    for (kind, name, owner_line, nodes) in scopes {
        let mut calls = Vec::new();
        collect_translate_nodes(nodes, &mut calls);
        for (raw_key, args, tpl_line) in calls {
            let resolved = resolve_translation_key(kind, name, raw_key);
            let provided: BTreeSet<String> = args.iter().map(|(k, _)| k.clone()).collect();
            if provided.contains("count") && ir.locales.is_plural_group(&resolved) {
                let extra_req: BTreeSet<String> = ir.locales.plural_extra_placeholders(&resolved).into_iter().collect();
                let mut allowed = extra_req.clone();
                allowed.insert("count".to_string());
                for missing in extra_req.difference(&provided) {
                    diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) plural translation `{resolved}` is missing interpolation argument `{missing}`")));
                }
                for extra in provided.difference(&allowed) {
                    diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) plural translation `{resolved}` passes unexpected interpolation argument `{extra}`")));
                }
                continue;
            }
            let Some(dval) = default_map.and_then(|m| m.get(&resolved)) else {
                if ir.locales.is_plural_group(&resolved) {
                    diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) plural translation `{resolved}` requires a `count:` argument")));
                } else {
                    diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-KEY", format!("{kind} `{name}` (template line {tpl_line}) references missing translation key `{resolved}`")));
                }
                continue;
            };
            let Ok(dphs) = extract_placeholders(dval) else { continue; };
            for missing in dphs.difference(&provided) {
                diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) translation `{resolved}` is missing interpolation argument `{missing}`")));
            }
            for extra in provided.difference(&dphs) {
                diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) translation `{resolved}` passes unexpected interpolation argument `{extra}`")));
            }
            for (loc_name, lmap) in &ir.locales.locales {
                if loc_name == &ir.locales.default_locale { continue; }
                if let Some(sval) = lmap.get(&resolved) {
                    if let Ok(sphs) = extract_placeholders(sval) {
                        for missing in sphs.difference(&provided) {
                            diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-ARG", format!("{kind} `{name}` (template line {tpl_line}) translation `{resolved}` (locale `{loc_name}`) is missing interpolation argument `{missing}`")));
                        }
                    }
                }
            }
        }
    }

    if diags.is_empty() { Ok(()) } else { Err(CompileError::from_diagnostics(diags)) }
}
