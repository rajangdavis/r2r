//! Pure zero-dependency YAML locale catalog parser, loader, and validator.

use crate::cldr::PluralCategory;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::{is_rust_kw, is_snake};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed multi-locale translation catalog.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocaleCatalog {
    pub default_locale: String,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
}

impl LocaleCatalog {
    /// Returns `true` when no locales have been loaded.
    pub fn is_empty(&self) -> bool {
        self.locales.is_empty()
    }

    /// Detects plural groups present in `default_locale`.
    ///
    /// A parent key `base` is a plural group if `default_locale` contains `base.other` and
    /// at least one of `base.{zero,one,two,few,many}`. Returns each qualifying `base` mapped
    /// to all CLDR categories present across any loaded locale in canonical order.
    pub fn plural_groups(&self) -> BTreeMap<String, Vec<PluralCategory>> {
        let mut groups = BTreeMap::new();
        let Some(default_map) = self.locales.get(&self.default_locale) else {
            return groups;
        };
        for key in default_map.keys() {
            let Some(base) = key.strip_suffix(".other") else { continue; };
            if base.is_empty() { continue; }
            let has_sibling = PluralCategory::ALL.iter().any(|&cat| {
                cat != PluralCategory::Other
                    && default_map.contains_key(&format!("{base}.{}", cat.as_suffix()))
            });
            if !has_sibling { continue; }
            let present: Vec<PluralCategory> = PluralCategory::ALL
                .iter()
                .copied()
                .filter(|&cat| {
                    let sub = format!("{base}.{}", cat.as_suffix());
                    self.locales.values().any(|m| m.contains_key(&sub))
                })
                .collect();
            groups.insert(base.to_string(), present);
        }
        groups
    }

    /// Returns `true` when `base` is a plural group in `default_locale`.
    pub fn is_plural_group(&self, base: &str) -> bool {
        let Some(default_map) = self.locales.get(&self.default_locale) else { return false; };
        default_map.contains_key(&format!("{base}.other"))
            && PluralCategory::ALL.iter().any(|&cat| {
                cat != PluralCategory::Other
                    && default_map.contains_key(&format!("{base}.{}", cat.as_suffix()))
            })
    }

    /// Returns sorted union of placeholders across `default_locale` plural subkeys for `base`.
    pub fn plural_placeholders(&self, base: &str) -> Vec<String> {
        let Some(default_map) = self.locales.get(&self.default_locale) else { return Vec::new(); };
        let mut out = BTreeSet::new();
        for &cat in PluralCategory::ALL {
            if let Some(tpl) = default_map.get(&format!("{base}.{}", cat.as_suffix())) {
                if let Ok(phs) = extract_placeholders(tpl) {
                    out.extend(phs);
                }
            }
        }
        out.into_iter().collect()
    }

    /// Returns sorted placeholders for plural group `base` excluding `"count"`.
    pub fn plural_extra_placeholders(&self, base: &str) -> Vec<String> {
        self.plural_placeholders(base)
            .into_iter()
            .filter(|p| p != "count")
            .collect()
    }

    /// Returns `true` when `locale_code` defines at least one plural subkey for `base`.
    pub fn has_any_plural_key(&self, locale_code: &str, base: &str) -> bool {
        let Some(lmap) = self.locales.get(locale_code) else { return false; };
        PluralCategory::ALL
            .iter()
            .any(|&cat| lmap.contains_key(&format!("{base}.{}", cat.as_suffix())))
    }
}

fn loc_diag(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg)
}

fn loc_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(loc_diag(path, line, code, msg))
}

/// Converts a logical key or name into a valid Rust identifier fragment.
///
/// Replaces non-alphanumeric characters with `_`; prefixes `v_` if empty or starting with a digit.
pub fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' { out.push(ch); } else { out.push('_'); }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() { format!("v_{out}") } else { out }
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

/// Returns `true` if `s` is a valid dot-separated locale key segment.
pub fn is_valid_key_segment(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns `true` if `key` is a valid absolute or lazy (`.key`) translation key.
pub fn is_valid_translation_key(key: &str) -> bool {
    let body = key.strip_prefix('.').unwrap_or(key);
    !body.is_empty() && body.split('.').all(is_valid_key_segment)
}

/// Returns `true` if `s` is a valid snake_case interpolation placeholder identifier.
pub fn is_valid_placeholder_ident(s: &str) -> bool {
    is_snake(s) && !is_rust_kw(s)
}

fn parse_double_quoted_yaml(path: &str, line: usize, raw: &str, code: &str) -> Result<String, CompileError> {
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
                Some((_, other)) => return Err(loc_err(path, line, code, format!("unsupported escape sequence `\\{other}` in locale string"))),
                None => return Err(loc_err(path, line, code, "unterminated escape sequence in double-quoted locale string")),
            }
        } else if ch == '"' {
            closed_at = Some(1 + idx + 1);
            break;
        } else {
            out.push(ch);
        }
    }
    let Some(end) = closed_at else {
        return Err(loc_err(path, line, code, "unterminated double-quoted locale string"));
    };
    let tail = raw[end..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(loc_err(path, line, code, format!("unexpected trailing characters `{tail}` after quoted string")));
    }
    Ok(out)
}

fn parse_single_quoted_yaml(path: &str, line: usize, raw: &str, code: &str) -> Result<String, CompileError> {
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
        return Err(loc_err(path, line, code, "unterminated single-quoted locale string"));
    };
    let tail = raw[end..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(loc_err(path, line, code, format!("unexpected trailing characters `{tail}` after single-quoted string")));
    }
    Ok(out)
}

fn parse_yaml_scalar(path: &str, line: usize, raw: &str, code: &str) -> Result<String, CompileError> {
    if raw.starts_with('"') { return parse_double_quoted_yaml(path, line, raw, code); }
    if raw.starts_with('\'') { return parse_single_quoted_yaml(path, line, raw, code); }
    if raw.starts_with('[') || raw.starts_with('{') || raw.starts_with('|')
        || raw.starts_with('>') || raw.starts_with("- ") || raw == "-"
    {
        return Err(loc_err(path, line, code, format!("unsupported non-string YAML value `{raw}`; locale entries must be string scalars")));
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

/// Pure zero-dependency indented-YAML parser for locale catalogs using default `E-I18N` codes.
pub fn parse_locale_yaml(
    path: &str,
    yaml: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, CompileError> {
    parse_locale_yaml_with_prefix(path, yaml, "E-I18N")
}

/// Pure zero-dependency indented-YAML parser for locale catalogs with a caller-chosen error prefix.
///
/// Maps top-level locale codes (e.g. `en`, `es`, `pt-BR`) to flattened dot-joined translation
/// keys (e.g. `nav.home` -> `"Home"`). Refuses tabs for indentation, sequences, duplicate keys,
/// and non-string YAML constructs with `{code_prefix}-YAML`.
pub fn parse_locale_yaml_with_prefix(
    path: &str,
    yaml: &str,
    code_prefix: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, CompileError> {
    let yaml_code = format!("{code_prefix}-YAML");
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
                b'\t' => return Err(loc_err(path, line_no, &yaml_code, "tabs are forbidden for indentation in locale YAML files; use spaces")),
                _ => break,
            }
        }
        let trimmed = &line[indent..];
        if trimmed.is_empty() || trimmed.starts_with('#') { continue; }
        if trimmed.starts_with("- ") || trimmed == "-" {
            return Err(loc_err(path, line_no, &yaml_code, "YAML sequences are not supported in locale files; use nested key mappings"));
        }
        while stack.last().is_some_and(|(lvl, _, _)| *lvl >= indent) { stack.pop(); }
        if stack.is_empty() {
            if indent != 0 {
                return Err(loc_err(path, line_no, &yaml_code, "unexpected indentation at top level of locale YAML"));
            }
        } else if let Some((_, _, child_indent)) = stack.last_mut() {
            match *child_indent {
                Some(exp) if indent != exp => return Err(loc_err(path, line_no, &yaml_code, format!("invalid indentation: expected {exp} spaces, found {indent}"))),
                None => *child_indent = Some(indent),
                _ => {}
            }
        }
        let Some((key, rest)) = split_yaml_mapping_line(trimmed) else {
            return Err(loc_err(path, line_no, &yaml_code, format!("expected `key: value` mapping entry, found `{trimmed}`")));
        };
        if stack.is_empty() {
            if !is_valid_locale_code(key) {
                return Err(loc_err(path, line_no, &yaml_code, format!("invalid top-level locale code `{key}`")));
            }
        } else if key.is_empty() || !key.split('.').all(is_valid_key_segment) {
            return Err(loc_err(path, line_no, &yaml_code, format!("invalid locale key `{key}`")));
        }
        if rest.is_empty() || rest.starts_with('#') {
            if stack.is_empty() {
                out.entry(key.to_string()).or_default();
            } else {
                let locale = stack[0].1.clone();
                let full = join_key_path(&stack[1..], key);
                if out.get(&locale).is_some_and(|m| m.contains_key(&full)) {
                    return Err(loc_err(path, line_no, &yaml_code, format!("duplicate locale key `{full}` in locale `{locale}`")));
                }
                map_prefixes.entry(locale).or_default().insert(full);
            }
            stack.push((indent, key.to_string(), None));
        } else {
            if stack.is_empty() {
                return Err(loc_err(path, line_no, &yaml_code, format!("top-level locale `{key}` must be a mapping, not a scalar value")));
            }
            let val = parse_yaml_scalar(path, line_no, rest, &yaml_code)?;
            let locale = stack[0].1.clone();
            let full = join_key_path(&stack[1..], key);
            if map_prefixes.get(&locale).is_some_and(|p| p.contains(&full)) {
                return Err(loc_err(path, line_no, &yaml_code, format!("duplicate locale key `{full}` in locale `{locale}`")));
            }
            let entry = out.entry(locale.clone()).or_default();
            if entry.contains_key(&full) {
                return Err(loc_err(path, line_no, &yaml_code, format!("duplicate locale key `{full}` in locale `{locale}`")));
            }
            entry.insert(full, val);
        }
    }
    Ok(out)
}

fn is_yaml_ext(path: &Path) -> bool {
    matches!(path.extension().and_then(|e| e.to_str()), Some("yml" | "yaml"))
}

fn walk_locale_files(
    canonical_root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    dir_code: &str,
) -> Result<(), CompileError> {
    let rd = fs::read_dir(dir).map_err(|e| loc_err(&dir.to_string_lossy(), 1, dir_code, format!("failed to read locales directory: {e}")))?;
    let mut entries = Vec::new();
    for item in rd {
        entries.push(item.map_err(|e| loc_err(&dir.to_string_lossy(), 1, dir_code, format!("failed to read locales entry: {e}")))?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| loc_err(&path.to_string_lossy(), 1, dir_code, format!("failed to inspect locale path: {e}")))?;
        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&path).map_err(|e| loc_err(&path.to_string_lossy(), 1, dir_code, format!("refusing unreadable symlink in locales_dir: {e}")))?;
            if !target.starts_with(canonical_root) {
                return Err(loc_err(&path.to_string_lossy(), 1, dir_code, format!("refusing symlink `{}` pointing outside locales_dir", path.display())));
            }
            if !target.is_dir() && is_yaml_ext(&path) { out.push(path); }
            continue;
        }
        if meta.is_dir() { walk_locale_files(canonical_root, &path, out, dir_code)?; }
        else if meta.is_file() && is_yaml_ext(&path) { out.push(path); }
    }
    Ok(())
}

/// Loads all `*.yml` / `*.yaml` locale catalogs from `locales_dir` relative to `base_dir`.
pub fn load_locales_from_dir(
    base_dir: &Path,
    locales_dir: &str,
    default_locale: Option<&str>,
) -> Result<LocaleCatalog, CompileError> {
    load_locales_from_dir_with_prefix(base_dir, locales_dir, default_locale, "E-I18N")
}

/// Loads all `*.yml` / `*.yaml` locale catalogs with a caller-chosen diagnostic code prefix.
pub fn load_locales_from_dir_with_prefix(
    base_dir: &Path,
    locales_dir: &str,
    default_locale: Option<&str>,
    code_prefix: &str,
) -> Result<LocaleCatalog, CompileError> {
    let dir_code = format!("{code_prefix}-DIR");
    let yaml_code = format!("{code_prefix}-YAML");
    let default_code = format!("{code_prefix}-DEFAULT");

    let loc_path = Path::new(locales_dir);
    if loc_path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(loc_err(locales_dir, 1, &dir_code, format!("refusing parent directory traversal in locales_dir `{locales_dir}`")));
    }
    let raw_dir = if loc_path.is_absolute() { loc_path.to_path_buf() } else { base_dir.join(loc_path) };
    if !raw_dir.exists() || !raw_dir.is_dir() {
        return Err(loc_err(&raw_dir.to_string_lossy(), 1, &dir_code, format!("locales directory `{}` does not exist", raw_dir.display())));
    }
    let canonical_root = fs::canonicalize(&raw_dir).map_err(|e| loc_err(&raw_dir.to_string_lossy(), 1, &dir_code, format!("failed to canonicalize locales_dir: {e}")))?;
    if !loc_path.is_absolute() {
        let canonical_base = fs::canonicalize(base_dir).map_err(|e| loc_err(&base_dir.to_string_lossy(), 1, &dir_code, format!("failed to canonicalize base_dir: {e}")))?;
        if !canonical_root.starts_with(&canonical_base) {
            return Err(loc_err(locales_dir, 1, &dir_code, format!("refusing locales_dir `{locales_dir}` escaping project root")));
        }
    }
    let mut files = Vec::new();
    walk_locale_files(&canonical_root, &raw_dir, &mut files, &dir_code)?;
    files.sort();

    let mut locales: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for file in files {
        let display = file.to_string_lossy().into_owned();
        let src = fs::read_to_string(&file).map_err(|e| loc_err(&display, 1, &dir_code, format!("failed to read locale YAML as UTF-8: {e}")))?;
        for (loc, kvs) in parse_locale_yaml_with_prefix(&display, &src, code_prefix)? {
            let dest = locales.entry(loc.clone()).or_default();
            for (k, v) in kvs {
                if dest.contains_key(&k) {
                    return Err(loc_err(&display, 1, &yaml_code, format!("duplicate locale key `{k}` in locale `{loc}` across files")));
                }
                dest.insert(k, v);
            }
        }
    }

    let resolved_default = match default_locale {
        Some(explicit) => {
            if !locales.contains_key(explicit) {
                return Err(loc_err(&raw_dir.to_string_lossy(), 1, &default_code, format!("configured default_locale `{explicit}` was not found in loaded locales")));
            }
            explicit.to_string()
        }
        None => if locales.contains_key("en") { "en".to_string() }
            else if let Some(first) = locales.keys().next() { first.clone() }
            else { "en".to_string() },
    };
    Ok(LocaleCatalog { default_locale: resolved_default, locales })
}

/// Resolves lazy `.key` translation lookups deterministically against an enclosing scope.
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
        if !is_valid_placeholder_ident(name) {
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

fn split_plural_subkey(key: &str) -> Option<(&str, PluralCategory)> {
    let (base, suffix) = key.rsplit_once('.')?;
    if base.is_empty() { return None; }
    Some((base, PluralCategory::from_suffix(suffix)?))
}

/// Validates a `LocaleCatalog` for default-locale presence, Rust identifier collisions,
/// placeholder syntax, and cross-locale placeholder consistency (including plural groups).
pub fn validate_catalog(path: &str, catalog: &LocaleCatalog, code_prefix: &str) -> Vec<Diagnostic> {
    let default_code = format!("{code_prefix}-DEFAULT");
    let key_code = format!("{code_prefix}-KEY");
    let arg_code = format!("{code_prefix}-ARG");
    let yaml_code = format!("{code_prefix}-YAML");
    let mut diags = Vec::new();

    if !catalog.is_empty() && !catalog.locales.contains_key(&catalog.default_locale) {
        diags.push(loc_diag(path, 1, &default_code, format!("default_locale `{}` is not present in loaded locales", catalog.default_locale)));
    }
    let plural_groups = catalog.plural_groups();
    let mut plural_allowed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut seen_plural_idents: BTreeMap<String, String> = BTreeMap::new();
    for base in plural_groups.keys() {
        if let Some(prev) = seen_plural_idents.insert(sanitize_ident(base), base.clone()) {
            diags.push(loc_diag(path, 1, &key_code, format!("plural groups `{prev}` and `{base}` collide to the same Rust identifier")));
        }
        let mut allowed: BTreeSet<String> = catalog.plural_placeholders(base).into_iter().collect();
        allowed.insert("count".to_string());
        plural_allowed.insert(base.clone(), allowed);
    }

    if let Some(dmap) = catalog.locales.get(&catalog.default_locale) {
        let mut seen_idents: BTreeMap<String, &str> = BTreeMap::new();
        for (k, dval) in dmap {
            if let Some(prev) = seen_idents.insert(sanitize_ident(k), k.as_str()) {
                diags.push(loc_diag(path, 1, &key_code, format!("locale keys `{prev}` and `{k}` collide to the same Rust identifier")));
            }
            let plural_base = split_plural_subkey(k).map(|(b, _)| b).filter(|b| plural_allowed.contains_key(*b));
            match extract_placeholders(dval) {
                Ok(dphs) => {
                    for (loc_name, lmap) in &catalog.locales {
                        if loc_name == &catalog.default_locale { continue; }
                        let Some(sval) = lmap.get(k) else { continue; };
                        match extract_placeholders(sval) {
                            Ok(sphs) => {
                                let allowed = plural_base.and_then(|b| plural_allowed.get(b)).unwrap_or(&dphs);
                                for extra in sphs.difference(allowed) {
                                    diags.push(loc_diag(path, 1, &arg_code, format!("locale `{loc_name}` key `{k}` uses placeholder `%{{{extra}}}` not present in default locale `{}`", catalog.default_locale)));
                                }
                            }
                            Err(msg) => diags.push(loc_diag(path, 1, &yaml_code, format!("locale `{loc_name}` key `{k}`: {msg}"))),
                        }
                    }
                }
                Err(msg) => diags.push(loc_diag(path, 1, &yaml_code, format!("locale `{}` key `{k}`: {msg}", catalog.default_locale))),
            }
        }
    }

    let dmap = catalog.locales.get(&catalog.default_locale);
    for (loc_name, lmap) in &catalog.locales {
        if loc_name == &catalog.default_locale { continue; }
        for (k, sval) in lmap {
            if dmap.is_some_and(|m| m.contains_key(k)) { continue; }
            let Some((base, _)) = split_plural_subkey(k) else { continue; };
            let Some(allowed) = plural_allowed.get(base) else { continue; };
            match extract_placeholders(sval) {
                Ok(sphs) => for extra in sphs.difference(allowed) {
                    diags.push(loc_diag(path, 1, &arg_code, format!("locale `{loc_name}` plural key `{k}` uses placeholder `%{{{extra}}}` not present in default locale `{}` plural group `{base}`", catalog.default_locale)));
                },
                Err(msg) => diags.push(loc_diag(path, 1, &yaml_code, format!("locale `{loc_name}` key `{k}`: {msg}"))),
            }
        }
    }
    diags
}
