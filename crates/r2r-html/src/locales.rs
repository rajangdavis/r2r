use crate::ir::{sanitize_ident, HtmlIr, LocaleCatalog, TemplateNode};
use crate::template::{
    is_literal_arg, is_valid_var_ident, is_valid_var_path, split_args_csv, tpl_err,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn loc_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(loc_diag(path, line, code, msg))
}

fn loc_diag(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg)
}

/// Returns `true` if `s` is a valid BCP-47-like locale tag (e.g. `en`, `es`, `pt-BR`, `zh_CN`).
pub fn is_valid_locale_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else { return false; };
    if !first.is_ascii_alphabetic() || matches!(bytes.last(), Some(b'-' | b'_')) {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if b == b'-' || b == b'_' {
            if prev_sep { return false; }
            prev_sep = true;
        } else if b.is_ascii_alphanumeric() {
            prev_sep = false;
        } else {
            return false;
        }
    }
    true
}

fn is_valid_key_segment(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_translation_key(key: &str) -> bool {
    let body = key.strip_prefix('.').unwrap_or(key);
    !body.is_empty() && body.split('.').all(is_valid_key_segment)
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
    if !is_valid_translation_key(&key) {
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
            if v.is_empty() || (!is_literal_arg(v) && !is_valid_var_path(v)) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid translation argument value `{v}` for `{k}` in template `{tpl_name}`")));
            }
            args.push((k.to_string(), v.to_string()));
        }
    }
    Ok(TemplateNode::Translate { key, args, line })
}

fn parse_double_quoted_yaml(path: &str, line: usize, raw: &str) -> Result<String, CompileError> {
    let mut out = String::new();
    let mut chars = raw[1..].char_indices();
    let mut closed_at = None;
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, other)) => return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", format!("unsupported escape sequence `\\{other}` in locale string"))),
                None => return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", "unterminated escape sequence in double-quoted locale string")),
            }
        } else if ch == '"' {
            closed_at = Some(1 + idx + 1);
            break;
        } else {
            out.push(ch);
        }
    }
    let Some(end) = closed_at else {
        return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", "unterminated double-quoted locale string"));
    };
    let tail = raw[end..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", format!("unexpected trailing characters `{tail}` after quoted string")));
    }
    Ok(out)
}

fn parse_single_quoted_yaml(path: &str, line: usize, raw: &str) -> Result<String, CompileError> {
    let mut out = String::new();
    let mut chars = raw[1..].char_indices().peekable();
    let mut closed_at = None;
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            if matches!(chars.peek(), Some(&(_, '\''))) {
                chars.next();
                out.push('\'');
            } else {
                closed_at = Some(1 + idx + 1);
                break;
            }
        } else {
            out.push(ch);
        }
    }
    let Some(end) = closed_at else {
        return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", "unterminated single-quoted locale string"));
    };
    let tail = raw[end..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", format!("unexpected trailing characters `{tail}` after single-quoted string")));
    }
    Ok(out)
}

fn parse_yaml_scalar(path: &str, line: usize, raw: &str) -> Result<String, CompileError> {
    if raw.starts_with('"') { return parse_double_quoted_yaml(path, line, raw); }
    if raw.starts_with('\'') { return parse_single_quoted_yaml(path, line, raw); }
    if raw.starts_with('[') || raw.starts_with('{') || raw.starts_with('|')
        || raw.starts_with('>') || raw.starts_with("- ") || raw == "-"
    {
        return Err(loc_err(path, line, "E-HTML-LOCALE-YAML", format!("unsupported non-string YAML value `{raw}`; locale entries must be string scalars")));
    }
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            end = i;
            break;
        }
    }
    Ok(raw[..end].trim_end().to_string())
}

fn split_yaml_mapping_line(trimmed: &str) -> Option<(&str, &str)> {
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' && matches!(bytes.get(i + 1).copied(), None | Some(b' ' | b'\t')) {
            return Some((trimmed[..i].trim(), trimmed[i + 1..].trim_start_matches([' ', '\t'])));
        }
    }
    None
}

fn join_key_path(prefix: &[(usize, String, Option<usize>)], leaf: &str) -> String {
    let mut parts: Vec<&str> = prefix.iter().map(|(_, k, _)| k.as_str()).collect();
    parts.push(leaf);
    parts.join(".")
}

/// Pure zero-dependency indented-YAML parser for locale catalogs.
///
/// Maps top-level locale codes (e.g. `en`, `es`, `pt-BR`) to flattened dot-joined translation
/// keys (e.g. `nav.home` -> `"Home"`). Refuses tabs for indentation, duplicate keys, and
/// non-string YAML constructs with `E-HTML-LOCALE-YAML`.
pub fn parse_locale_yaml(
    path: &str,
    yaml: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, CompileError> {
    let src = yaml.strip_prefix('\u{feff}').unwrap_or(yaml);
    let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut map_prefixes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stack: Vec<(usize, String, Option<usize>)> = Vec::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let mut indent = 0usize;
        for b in line.bytes() {
            match b {
                b' ' => indent += 1,
                b'\t' => return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", "tabs are forbidden for indentation in locale YAML files; use spaces")),
                _ => break,
            }
        }
        let trimmed = &line[indent..];
        if trimmed.is_empty() || trimmed.starts_with('#') { continue; }
        if trimmed.starts_with("- ") || trimmed == "-" {
            return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", "YAML sequences are not supported in locale files; use nested key mappings"));
        }
        while stack.last().is_some_and(|(lvl, _, _)| *lvl >= indent) { stack.pop(); }
        if stack.is_empty() {
            if indent != 0 {
                return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", "unexpected indentation at top level of locale YAML"));
            }
        } else if let Some((_, _, child_indent)) = stack.last_mut() {
            match *child_indent {
                Some(exp) if indent != exp => return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("invalid indentation: expected {exp} spaces, found {indent}"))),
                None => *child_indent = Some(indent),
                _ => {}
            }
        }
        let Some((key, rest)) = split_yaml_mapping_line(trimmed) else {
            return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("expected `key: value` mapping entry, found `{trimmed}`")));
        };
        if stack.is_empty() {
            if !is_valid_locale_code(key) {
                return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("invalid top-level locale code `{key}`")));
            }
        } else if key.is_empty() || !key.split('.').all(is_valid_key_segment) {
            return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("invalid locale key `{key}`")));
        }
        if rest.is_empty() || rest.starts_with('#') {
            if stack.is_empty() {
                out.entry(key.to_string()).or_default();
            } else {
                let locale = stack[0].1.clone();
                let full = join_key_path(&stack[1..], key);
                if out.get(&locale).is_some_and(|m| m.contains_key(&full)) {
                    return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("duplicate locale key `{full}` in locale `{locale}`")));
                }
                map_prefixes.entry(locale).or_default().insert(full);
            }
            stack.push((indent, key.to_string(), None));
        } else {
            if stack.is_empty() {
                return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("top-level locale `{key}` must be a mapping, not a scalar value")));
            }
            let val = parse_yaml_scalar(path, line_no, rest)?;
            let locale = stack[0].1.clone();
            let full = join_key_path(&stack[1..], key);
            if map_prefixes.get(&locale).is_some_and(|p| p.contains(&full)) {
                return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("duplicate locale key `{full}` in locale `{locale}`")));
            }
            let entry = out.entry(locale.clone()).or_default();
            if entry.contains_key(&full) {
                return Err(loc_err(path, line_no, "E-HTML-LOCALE-YAML", format!("duplicate locale key `{full}` in locale `{locale}`")));
            }
            entry.insert(full, val);
        }
    }
    Ok(out)
}

fn is_yaml_ext(path: &Path) -> bool {
    matches!(path.extension().and_then(|e| e.to_str()), Some("yml" | "yaml"))
}

fn walk_locale_files(canonical_root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CompileError> {
    let rd = fs::read_dir(dir).map_err(|e| loc_err(&dir.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("failed to read locales directory: {e}")))?;
    let mut entries = Vec::new();
    for item in rd {
        entries.push(item.map_err(|e| loc_err(&dir.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("failed to read locales entry: {e}")))?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| loc_err(&path.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("failed to inspect locale path: {e}")))?;
        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&path).map_err(|e| loc_err(&path.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("refusing unreadable symlink in locales_dir: {e}")))?;
            if !target.starts_with(canonical_root) {
                return Err(loc_err(&path.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("refusing symlink `{}` pointing outside locales_dir", path.display())));
            }
            if !target.is_dir() && is_yaml_ext(&path) { out.push(path); }
            continue;
        }
        if meta.is_dir() { walk_locale_files(canonical_root, &path, out)?; }
        else if meta.is_file() && is_yaml_ext(&path) { out.push(path); }
    }
    Ok(())
}

/// Loads all `*.yml` / `*.yaml` locale catalogs from `locales_dir` relative to `base_dir`.
///
/// Confines symlinks inside canonical `locales_dir` and refuses duplicate keys across files.
pub fn load_locales_from_dir(
    base_dir: &Path,
    locales_dir: &str,
    default_locale: Option<&str>,
) -> Result<LocaleCatalog, CompileError> {
    let loc_path = Path::new(locales_dir);
    if loc_path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(loc_err(locales_dir, 1, "E-HTML-LOCALE-DIR", format!("refusing parent directory traversal in locales_dir `{locales_dir}`")));
    }
    let raw_dir = if loc_path.is_absolute() { loc_path.to_path_buf() } else { base_dir.join(loc_path) };
    if !raw_dir.exists() || !raw_dir.is_dir() {
        return Err(loc_err(&raw_dir.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("locales directory `{}` does not exist", raw_dir.display())));
    }
    let canonical_root = fs::canonicalize(&raw_dir).map_err(|e| loc_err(&raw_dir.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("failed to canonicalize locales_dir: {e}")))?;
    if !loc_path.is_absolute() {
        let canonical_base = fs::canonicalize(base_dir).map_err(|e| loc_err(&base_dir.to_string_lossy(), 1, "E-HTML-LOCALE-DIR", format!("failed to canonicalize base_dir: {e}")))?;
        if !canonical_root.starts_with(&canonical_base) {
            return Err(loc_err(locales_dir, 1, "E-HTML-LOCALE-DIR", format!("refusing locales_dir `{locales_dir}` escaping project root")));
        }
    }
    let mut files = Vec::new();
    walk_locale_files(&canonical_root, &raw_dir, &mut files)?;
    files.sort();

    let mut locales: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for file in files {
        let display = file.to_string_lossy().into_owned();
        let src = fs::read_to_string(&file).map_err(|e| loc_err(&display, 1, "E-HTML-LOCALE-DIR", format!("failed to read locale YAML as UTF-8: {e}")))?;
        for (loc, kvs) in parse_locale_yaml(&display, &src)? {
            let dest = locales.entry(loc.clone()).or_default();
            for (k, v) in kvs {
                if dest.contains_key(&k) {
                    return Err(loc_err(&display, 1, "E-HTML-LOCALE-YAML", format!("duplicate locale key `{k}` in locale `{loc}` across files")));
                }
                dest.insert(k, v);
            }
        }
    }

    let resolved_default = match default_locale {
        Some(explicit) => {
            if !locales.contains_key(explicit) {
                return Err(loc_err(&raw_dir.to_string_lossy(), 1, "E-HTML-LOCALE-DEFAULT", format!("configured default_locale `{explicit}` was not found in loaded locales")));
            }
            explicit.to_string()
        }
        None => if locales.contains_key("en") { "en".to_string() }
            else if let Some(first) = locales.keys().next() { first.clone() }
            else { "en".to_string() },
    };
    Ok(LocaleCatalog { default_locale: resolved_default, locales })
}

/// Resolves lazy `.key` translation lookups deterministically against the enclosing template scope.
///
/// Rules:
/// - Keys not starting with `.` are returned unchanged (e.g. `"nav.home"` -> `"nav.home"`).
/// - Keys starting with `.` expand by replacing `/` with `.` in `scope_name`:
///   - `scope_kind == "view"`: `"{scope_name}.{suffix}"` (e.g. view `"posts/index"` + `".title"` -> `"posts.index.title"`).
///   - `scope_kind == "layout"`: `"layouts.{scope_name}.{suffix}"` (avoiding double `layouts.` prefix).
///   - `scope_kind == "partial"`: `"partials.{scope_name}.{suffix}"` (avoiding double `partials.` prefix).
pub fn resolve_translation_key(scope_kind: &str, scope_name: &str, raw_key: &str) -> String {
    let Some(suffix) = raw_key.strip_prefix('.') else { return raw_key.to_string(); };
    let norm = scope_name.replace('/', ".");
    match scope_kind {
        "layout" => if norm.starts_with("layouts.") { format!("{norm}.{suffix}") } else { format!("layouts.{norm}.{suffix}") },
        "partial" => if norm.starts_with("partials.") { format!("{norm}.{suffix}") } else { format!("partials.{norm}.{suffix}") },
        _ => format!("{norm}.{suffix}"),
    }
}

/// Compile-time segment of a localized string template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranslationSegment<'a> {
    Literal(&'a str),
    Placeholder(&'a str),
}

/// Splits a translation value into static literals and `%{placeholder}` segments.
pub fn split_template_segments(template: &str) -> Result<Vec<TranslationSegment<'_>>, String> {
    let mut segments = Vec::new();
    let mut pos = 0usize;
    while pos < template.len() {
        let rem = &template[pos..];
        let Some(rel) = rem.find("%{") else {
            segments.push(TranslationSegment::Literal(rem));
            break;
        };
        if rel > 0 { segments.push(TranslationSegment::Literal(&rem[..rel])); }
        let ph_start = pos + rel + 2;
        let Some(close_rel) = template[ph_start..].find('}') else {
            return Err(format!("unclosed `%{{` placeholder in translation `{template}`"));
        };
        let name = template[ph_start..ph_start + close_rel].trim();
        if !is_valid_var_ident(name) {
            return Err(format!("invalid placeholder name `{name}` in translation `{template}`"));
        }
        segments.push(TranslationSegment::Placeholder(name));
        pos = ph_start + close_rel + 1;
    }
    Ok(segments)
}

/// Extracts deduplicated placeholder names from a translation string.
pub fn extract_placeholders(template: &str) -> Result<BTreeSet<String>, String> {
    Ok(split_template_segments(template)?
        .into_iter()
        .filter_map(|s| match s {
            TranslationSegment::Placeholder(p) => Some(p.to_string()),
            TranslationSegment::Literal(_) => None,
        })
        .collect())
}

fn collect_translate_nodes<'a>(nodes: &'a [TemplateNode], out: &mut Vec<(&'a str, &'a [(String, String)], usize)>) {
    for node in nodes {
        match node {
            TemplateNode::Translate { key, args, line } => out.push((key.as_str(), args.as_slice(), *line)),
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. } => {
                collect_translate_nodes(then_branch, out);
                collect_translate_nodes(else_branch, out);
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => {
                collect_translate_nodes(body, out);
            }
            _ => {}
        }
    }
}

/// Validates every `{{ t ... }}` call and every locale catalog entry at compile time.
pub fn validate_locales(path: &str, ir: &HtmlIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    if !ir.locales.is_empty() && !ir.locales.locales.contains_key(&ir.locales.default_locale) {
        diags.push(loc_diag(path, 1, "E-HTML-LOCALE-DEFAULT", format!("default_locale `{}` is not present in loaded locales", ir.locales.default_locale)));
    }
    let default_map = ir.locales.locales.get(&ir.locales.default_locale);
    if let Some(dmap) = default_map {
        let mut seen_idents: BTreeMap<String, &str> = BTreeMap::new();
        for (k, dval) in dmap {
            if let Some(prev) = seen_idents.insert(sanitize_ident(k), k.as_str()) {
                diags.push(loc_diag(path, 1, "E-HTML-LOCALE-KEY", format!("locale keys `{prev}` and `{k}` collide to the same Rust identifier")));
            }
            match extract_placeholders(dval) {
                Ok(dphs) => {
                    for (loc_name, lmap) in &ir.locales.locales {
                        if loc_name == &ir.locales.default_locale { continue; }
                        if let Some(sval) = lmap.get(k) {
                            match extract_placeholders(sval) {
                                Ok(sphs) => for extra in sphs.difference(&dphs) {
                                    diags.push(loc_diag(path, 1, "E-HTML-LOCALE-ARG", format!("locale `{loc_name}` key `{k}` uses placeholder `%{{{extra}}}` not present in default locale `{}`", ir.locales.default_locale)));
                                },
                                Err(msg) => diags.push(loc_diag(path, 1, "E-HTML-LOCALE-YAML", format!("locale `{loc_name}` key `{k}`: {msg}"))),
                            }
                        }
                    }
                }
                Err(msg) => diags.push(loc_diag(path, 1, "E-HTML-LOCALE-YAML", format!("locale `{}` key `{k}`: {msg}", ir.locales.default_locale))),
            }
        }
    }

    let mut scopes: Vec<(&str, &str, usize, &[TemplateNode])> = Vec::new();
    for l in &ir.layouts { scopes.push(("layout", &l.name, l.line, &l.nodes)); }
    for p in &ir.partials { scopes.push(("partial", &p.name, p.line, &p.nodes)); }
    for v in &ir.views { scopes.push(("view", &v.name, v.line, &v.nodes)); }

    for (kind, name, owner_line, nodes) in scopes {
        let mut calls = Vec::new();
        collect_translate_nodes(nodes, &mut calls);
        for (raw_key, args, tpl_line) in calls {
            let resolved = resolve_translation_key(kind, name, raw_key);
            let Some(dval) = default_map.and_then(|m| m.get(&resolved)) else {
                diags.push(loc_diag(path, owner_line, "E-HTML-LOCALE-KEY", format!("{kind} `{name}` (template line {tpl_line}) references missing translation key `{resolved}`")));
                continue;
            };
            let Ok(dphs) = extract_placeholders(dval) else { continue; };
            let provided: BTreeSet<String> = args.iter().map(|(k, _)| k.clone()).collect();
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
