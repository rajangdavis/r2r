use crate::ir::{AttrSegment, BlockTagAttr, BlockTagKind, FormContext, SignedHelperKind, TemplateNode};
use crate::template::{is_literal_arg, is_valid_var_ident, is_valid_var_path, normalize_var_path, parse_expr_node, tpl_err, unquote_literal};
use crate::template_tags::parse_var_path;
use r2r_core::diagnostic::CompileError;
use std::collections::BTreeSet;

const TAG_HELPER_OPTIONS: &[&str] = &[
    "class", "id", "title", "style", "role", "target", "rel", "tabindex", "name", "hidden",
];
const FORM_METHODS: &[&str] = &["post", "get", "dialog"];
const FORM_ALL_METHODS: &[&str] = &["post", "get", "patch", "put", "delete", "dialog"];
const BUTTON_TO_METHODS: &[&str] = &["post", "get", "patch", "put", "delete"];

fn tag_err(path: &str, line: usize, msg: impl Into<String>) -> CompileError {
    tpl_err(path, line, "E-HTML-TAG", msg)
}

/// Parsed opening tag metadata for `{% link_to %}`, `{% button_to %}`, and `{% form_with %}`.
pub(crate) struct BlockTagOpen {
    pub kind: BlockTagKind,
    pub path: Vec<AttrSegment>,
    pub attrs: Vec<BlockTagAttr>,
    pub method: Option<String>,
    pub multipart: bool,
    pub accept_charset: Option<String>,
    pub form_ctx: Option<FormContext>,
    pub line: usize,
}

/// Returns the referenced variable path of a signed helper, or `None` for a string literal format.
pub(crate) fn signed_helper_var(kind: &SignedHelperKind) -> Option<&str> {
    match kind {
        SignedHelperKind::RailsSignedId { var, .. }
        | SignedHelperKind::RailsSignedGlobalId { var, .. }
        | SignedHelperKind::ActiveStorageBlobId { var, .. } => Some(var.as_str()),
        SignedHelperKind::ActiveStorageVariation { var, .. } => {
            if is_literal_arg(var) { None } else { Some(var.as_str()) }
        }
    }
}

/// Returns the canonical keyword name for a block tag kind.
pub(crate) fn block_tag_name(kind: BlockTagKind) -> &'static str {
    match kind {
        BlockTagKind::LinkTo => "link_to",
        BlockTagKind::ButtonTo => "button_to",
        BlockTagKind::FormWith => "form_with",
    }
}

/// Scans one double-quoted tag string at the start of `s`, skipping embedded `{{ ... }}` markers.
pub(crate) fn scan_tag_string(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') { return None; }
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{") {
            let close = s[i + 2..].find("}}")?;
            i = i + 2 + close + 2;
        } else if bytes[i] == b'"' {
            return Some((&s[1..i], &s[i + 1..]));
        } else {
            i += 1;
        }
    }
    None
}

/// Parses embedded `{{ ... }}` interpolations inside a double-quoted tag path or attribute string.
pub(crate) fn parse_attr_segments(
    path: &str, tpl_name: &str, raw: &str, line: usize,
) -> Result<Vec<AttrSegment>, CompileError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rem = &raw[pos..];
        let Some(open) = rem.find("{{") else {
            if !rem.is_empty() { out.push(AttrSegment::Lit(rem.to_string())); }
            break;
        };
        if open > 0 { out.push(AttrSegment::Lit(rem[..open].to_string())); }
        let expr_start = pos + open + 2;
        let Some(close) = raw[expr_start..].find("}}") else {
            return Err(tag_err(path, line, format!("unclosed `{{{{` interpolation in tag string in template `{tpl_name}`")));
        };
        let node = parse_expr_node(path, tpl_name, raw[expr_start..expr_start + close].trim(), None, line)?;
        out.push(AttrSegment::Expr(Box::new(node)));
        pos = expr_start + close + 2;
    }
    Ok(out)
}

fn take_kw_key(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i] == b'_') { i += 1; }
    if i == 0 || bytes.get(i) != Some(&b':') { return None; }
    Some((&s[..i], s[i + 1..].trim_start()))
}

fn take_token(s: &str) -> (&str, &str) {
    let end = s.find(|c: char| c == ',' || c.is_ascii_whitespace()).unwrap_or(s.len());
    (&s[..end], &s[end..])
}

fn strip_trailing_do_builder<'a>(path: &str, tpl_name: &str, s: &'a str, line: usize) -> Result<(&'a str, Option<String>), CompileError> {
    let trimmed = s.trim_end();
    let Some(before_pipe_end) = trimmed.strip_suffix('|') else { return Ok((trimmed, None)); };
    let Some(pipe_start) = before_pipe_end.rfind('|') else { return Ok((trimmed, None)); };
    let builder = before_pipe_end[pipe_start + 1..].trim();
    let before_pipes = before_pipe_end[..pipe_start].trim_end();
    let Some(head) = before_pipes.strip_suffix("do") else { return Ok((trimmed, None)); };
    if !head.is_empty() && !head.ends_with(char::is_whitespace) { return Ok((trimmed, None)); }
    if !is_valid_var_ident(builder) {
        return Err(tag_err(path, line, format!("invalid form builder variable `|{builder}|` in `form_with` in template `{tpl_name}`")));
    }
    Ok((head.trim_end(), Some(builder.to_string())))
}

fn take_bool_word(s: &str) -> Option<(bool, &str)> {
    for (word, val) in [("true", true), ("false", false)] {
        if let Some(rest) = s.strip_prefix(word) {
            if rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_whitespace() || c == ',' || c == '}') {
                return Some((val, rest));
            }
        }
    }
    None
}

fn parse_prefixed_map<'a>(
    path: &str, tpl_name: &str, tag_name: &str, prefix: &str, mut s: &'a str, line: usize, attrs: &mut Vec<BlockTagAttr>,
) -> Result<&'a str, CompileError> {
    s = s[1..].trim_start();
    let mut seen = BTreeSet::new();
    while !s.starts_with('}') {
        let Some((sub_k, after_colon)) = take_kw_key(s) else {
            return Err(tag_err(path, line, format!("`{tag_name}` expected `name: \"text\"` inside `{prefix}:` in template `{tpl_name}`")));
        };
        if !seen.insert(sub_k.to_string()) {
            return Err(tag_err(path, line, format!("`{tag_name}` received duplicate `{prefix}` key `{sub_k}` in template `{tpl_name}`")));
        }
        let (segments, rest) = if after_colon.starts_with('"') {
            let Some((raw_val, rest)) = scan_tag_string(after_colon) else {
                return Err(tag_err(path, line, format!("`{tag_name}` has an unclosed string in `{prefix}: {{ {sub_k}: ... }}` in template `{tpl_name}`")));
            };
            (parse_attr_segments(path, tpl_name, raw_val, line)?, rest)
        } else if let Some((b, rest)) = take_bool_word(after_colon) {
            (vec![AttrSegment::Lit(if b { "true" } else { "false" }.to_string())], rest)
        } else {
            return Err(tag_err(path, line, format!("`{tag_name}` `{prefix}:` values must be double-quoted strings in template `{tpl_name}`")));
        };
        attrs.push(BlockTagAttr::Static { name: format!("{prefix}-{}", sub_k.replace('_', "-")), segments });
        s = rest.trim_start();
        if let Some(after_comma) = s.strip_prefix(',') { s = after_comma.trim_start(); }
        if s.is_empty() {
            return Err(tag_err(path, line, format!("`{tag_name}` has an unclosed `{{` in `{prefix}:` in template `{tpl_name}`")));
        }
    }
    Ok(&s[1..])
}

fn is_allowed_option(kind: BlockTagKind, key: &str) -> bool {
    if matches!(key, "aria" | "data") || TAG_HELPER_OPTIONS.contains(&key) { return true; }
    match kind {
        BlockTagKind::LinkTo => false,
        BlockTagKind::ButtonTo => key == "method",
        BlockTagKind::FormWith => matches!(key, "url" | "method" | "multipart" | "accept_charset" | "model" | "scope" | "errors"),
    }
}

/// Parses `{% link_to ... %}`, `{% button_to ... %}`, or `{% form_with ... %}` opening tag arguments.
pub(crate) fn parse_block_tag_open(
    path: &str, tpl_name: &str, kind: BlockTagKind, rest: &str, line: usize,
) -> Result<BlockTagOpen, CompileError> {
    let tag_name = block_tag_name(kind);
    let mut s = rest.trim();
    let mut builder_var = None;
    if kind == BlockTagKind::FormWith {
        let (head, bvar) = strip_trailing_do_builder(path, tpl_name, s, line)?;
        s = head;
        builder_var = bvar;
    }
    let mut tag_path = Vec::new();
    if matches!(kind, BlockTagKind::LinkTo | BlockTagKind::ButtonTo) {
        let Some((raw_path, after_path)) = scan_tag_string(s) else {
            return Err(tag_err(path, line, format!("`{tag_name}` requires a double-quoted path first in template `{tpl_name}`")));
        };
        tag_path = parse_attr_segments(path, tpl_name, raw_path, line)?;
        s = after_path.trim_start();
        if !s.is_empty() {
            let Some(after_comma) = s.strip_prefix(',') else {
                return Err(tag_err(path, line, format!("`{tag_name}` expected `,` before options, found `{s}` in template `{tpl_name}`")));
            };
            s = after_comma.trim_start();
        }
    }
    let (mut attrs, mut method, mut multipart, mut accept_charset) = (Vec::new(), None, false, None);
    let (mut model, mut scope, mut errors_var) = (None, None, None);
    let mut method_was_string = false;
    let mut seen_keys = BTreeSet::new();
    while !s.is_empty() {
        let Some((key, after_colon)) = take_kw_key(s) else {
            return Err(tag_err(path, line, format!("`{tag_name}` expected `name: value`, found `{s}` in template `{tpl_name}`")));
        };
        if !seen_keys.insert(key.to_string()) {
            return Err(tag_err(path, line, format!("`{tag_name}` received duplicate option `{key}:` in template `{tpl_name}`")));
        }
        if !is_allowed_option(kind, key) {
            return Err(tag_err(path, line, format!("`{tag_name}` does not accept option `{key}:` in template `{tpl_name}`")));
        }
        let after_val = if key == "multipart" {
            let Some((val, rest)) = take_bool_word(after_colon) else {
                return Err(tag_err(path, line, format!("`{tag_name}` `multipart:` takes `true` or `false` in template `{tpl_name}`")));
            };
            multipart = val;
            if val {
                attrs.push(BlockTagAttr::Static { name: "enctype".into(), segments: vec![AttrSegment::Lit("multipart/form-data".into())] });
            }
            rest
        } else if kind == BlockTagKind::FormWith && key == "model" {
            let (tok, rest) = take_token(after_colon);
            let norm = normalize_var_path(tok);
            if norm.is_empty() || !is_valid_var_path(&norm) {
                return Err(tag_err(path, line, format!("`form_with` `model:` requires a variable path, found `{tok}` in template `{tpl_name}`")));
            }
            model = Some(norm);
            rest
        } else if kind == BlockTagKind::FormWith && key == "errors" {
            let (tok, rest) = take_token(after_colon);
            let norm = normalize_var_path(tok);
            if norm.is_empty() || !is_valid_var_path(&norm) {
                return Err(tag_err(path, line, format!("`form_with` `errors:` requires a variable path, found `{tok}` in template `{tpl_name}`")));
            }
            errors_var = Some(norm);
            rest
        } else if kind == BlockTagKind::FormWith && key == "scope" {
            if after_colon.starts_with('"') {
                let Some((raw_val, rest)) = scan_tag_string(after_colon) else {
                    return Err(tag_err(path, line, format!("`form_with` unclosed string in `scope:` in template `{tpl_name}`")));
                };
                if raw_val.is_empty() || !is_valid_var_ident(raw_val) {
                    return Err(tag_err(path, line, format!("`form_with` invalid `scope:` `{raw_val}` in template `{tpl_name}`")));
                }
                scope = Some(raw_val.to_string());
                rest
            } else {
                let (tok, rest) = take_token(after_colon);
                let Some(sym) = tok.strip_prefix(':').filter(|v| is_valid_var_ident(v)) else {
                    return Err(tag_err(path, line, format!("`form_with` `scope:` requires `:symbol` or string, found `{tok}` in template `{tpl_name}`")));
                };
                scope = Some(sym.to_string());
                rest
            }
        } else if kind == BlockTagKind::FormWith && key == "method" && after_colon.starts_with(':') {
            let (tok, rest) = take_token(after_colon);
            let sym = &tok[1..];
            if !FORM_ALL_METHODS.contains(&sym) {
                return Err(tag_err(path, line, format!("`form_with` `method:` must be post, get, patch, put, delete, or dialog; found `{tok}` in template `{tpl_name}`")));
            }
            method = Some(sym.to_string());
            let html_m = if matches!(sym, "patch" | "put" | "delete") { "post" } else { sym };
            attrs.push(BlockTagAttr::Static { name: "method".into(), segments: vec![AttrSegment::Lit(html_m.to_string())] });
            rest
        } else if after_colon.starts_with('"') {
            let Some((raw_val, rest)) = scan_tag_string(after_colon) else {
                return Err(tag_err(path, line, format!("`{tag_name}` has an unclosed string in `{key}:` in template `{tpl_name}`")));
            };
            match (kind, key) {
                (BlockTagKind::ButtonTo, "method") => {
                    if !BUTTON_TO_METHODS.contains(&raw_val) {
                        return Err(tag_err(path, line, format!("`button_to` `method:` must be post, get, patch, put, or delete; found `{raw_val}` in template `{tpl_name}`")));
                    }
                    method = Some(raw_val.to_string());
                }
                (BlockTagKind::FormWith, "method") => {
                    if !FORM_ALL_METHODS.contains(&raw_val) {
                        return Err(tag_err(path, line, format!("`form_with` `method:` must be post, get, or dialog; found `{raw_val}` in template `{tpl_name}`")));
                    }
                    method_was_string = true;
                    method = Some(raw_val.to_string());
                    let html_m = if matches!(raw_val, "patch" | "put" | "delete") { "post" } else { raw_val };
                    attrs.push(BlockTagAttr::Static { name: "method".into(), segments: vec![AttrSegment::Lit(html_m.to_string())] });
                }
                (BlockTagKind::FormWith, "url") => {
                    let segs = parse_attr_segments(path, tpl_name, raw_val, line)?;
                    tag_path = segs.clone();
                    attrs.push(BlockTagAttr::Static { name: "action".into(), segments: segs });
                }
                (BlockTagKind::FormWith, "accept_charset") => {
                    accept_charset = Some(raw_val.to_string());
                    let segs = parse_attr_segments(path, tpl_name, raw_val, line)?;
                    attrs.push(BlockTagAttr::Static { name: "accept-charset".into(), segments: segs });
                }
                _ => {
                    let segs = parse_attr_segments(path, tpl_name, raw_val, line)?;
                    attrs.push(BlockTagAttr::Static { name: key.to_string(), segments: segs });
                }
            }
            rest
        } else if key == "hidden" {
            let Some((val, rest)) = take_bool_word(after_colon) else {
                return Err(tag_err(path, line, format!("`{tag_name}` `hidden:` takes a string or true/false in template `{tpl_name}`")));
            };
            attrs.push(BlockTagAttr::Bool { name: "hidden".into(), value: val });
            rest
        } else if matches!(key, "aria" | "data") && after_colon.starts_with('{') {
            parse_prefixed_map(path, tpl_name, tag_name, key, after_colon, line, &mut attrs)?
        } else {
            return Err(tag_err(path, line, format!("`{tag_name}` invalid value for `{key}:` in template `{tpl_name}`")));
        };
        s = after_val.trim_start();
        if !s.is_empty() {
            let Some(after_comma) = s.strip_prefix(',') else {
                return Err(tag_err(path, line, format!("`{tag_name}` expected `,` between options, found `{s}` in template `{tpl_name}`")));
            };
            s = after_comma.trim_start();
        }
    }
    let has_ctx = model.is_some() || scope.is_some() || errors_var.is_some() || builder_var.is_some();
    if kind == BlockTagKind::FormWith && method_was_string && !has_ctx {
        if let Some(ref m) = method {
            if !FORM_METHODS.contains(&m.as_str()) {
                return Err(tag_err(path, line, format!("`form_with` `method:` must be post, get, or dialog; found `{m}` in template `{tpl_name}`")));
            }
        }
    }
    let form_ctx = if has_ctx {
        let eff_scope = scope.or_else(|| model.as_deref().map(|m| m.rsplit('.').next().unwrap_or(m).to_string()));
        Some(FormContext { model, scope: eff_scope, errors_var, builder_var })
    } else { None };
    Ok(BlockTagOpen { kind, path: tag_path, attrs, method, multipart, accept_charset, form_ctx, line })
}

fn split_signed_csv(s: &str) -> Result<Vec<String>, &'static str> {
    let (mut parts, mut cur, mut quote, mut escape, mut depth) = (Vec::new(), String::new(), None::<char>, false, 0usize);
    for c in s.chars() {
        if escape { cur.push(c); escape = false; continue; }
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' { escape = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => { quote = Some(c); cur.push(c); }
            '[' => { depth += 1; cur.push(c); }
            ']' => { if depth == 0 { return Err("unmatched `]` in signed helper arguments"); } depth -= 1; cur.push(c); }
            ',' if depth == 0 => { parts.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    if quote.is_some() { return Err("unterminated string literal in signed helper arguments"); }
    if depth != 0 { return Err("unclosed `[` in signed helper arguments"); }
    let tail = cur.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    Ok(parts)
}

fn parse_symbol_arg(path: &str, tpl_name: &str, helper: &str, raw: &str, line: usize) -> Result<String, CompileError> {
    let trimmed = raw.trim();
    let Some(name) = trimmed.strip_prefix(':').filter(|n| is_valid_var_ident(n)) else {
        return Err(tag_err(path, line, format!("`{helper}` `secret:` requires a `:symbol`, found `{trimmed}` in template `{tpl_name}`")));
    };
    Ok(name.to_string())
}

fn parse_nonempty_str(path: &str, tpl_name: &str, helper: &str, label: &str, raw: &str, line: usize) -> Result<String, CompileError> {
    unquote_literal(raw.trim()).filter(|s| !s.is_empty()).ok_or_else(|| {
        tag_err(path, line, format!("`{helper}` `{label}` requires a non-empty quoted string in template `{tpl_name}`"))
    })
}

fn parse_limit_pair(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<(u32, u32), CompileError> {
    let Some(inner) = raw.trim().strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(tag_err(path, line, format!("`active_storage_variation` `resize_to_limit:` requires `[width, height]` in template `{tpl_name}`")));
    };
    let dims: Vec<&str> = inner.split(',').map(str::trim).collect();
    if dims.len() != 2 {
        return Err(tag_err(path, line, format!("`active_storage_variation` `resize_to_limit:` requires two dimensions in template `{tpl_name}`")));
    }
    let w = dims[0].parse::<u32>().map_err(|_| tag_err(path, line, format!("invalid width `{}` in `resize_to_limit:` in template `{tpl_name}`", dims[0])))?;
    let h = dims[1].parse::<u32>().map_err(|_| tag_err(path, line, format!("invalid height `{}` in `resize_to_limit:` in template `{tpl_name}`", dims[1])))?;
    Ok((w, h))
}

fn parse_signed_kwargs<'a>(
    path: &str, tpl_name: &str, helper: &str, items: &'a [String], allowed: &[&str], line: usize,
) -> Result<std::collections::BTreeMap<&'a str, &'a str>, CompileError> {
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        let Some((k, v)) = item.split_once(':') else {
            return Err(tag_err(path, line, format!("`{helper}` expected `key: value`, found `{item}` in template `{tpl_name}`")));
        };
        let key = k.trim();
        if !allowed.contains(&key) {
            return Err(tag_err(path, line, format!("unknown option `{key}:` in `{helper}` in template `{tpl_name}`")));
        }
        if map.insert(key, v.trim()).is_some() {
            return Err(tag_err(path, line, format!("duplicate `{key}:` option in `{helper}` in template `{tpl_name}`")));
        }
    }
    Ok(map)
}

/// Parses one of the four inline signed-token helpers if `inner` starts with its keyword.
pub(crate) fn try_parse_signed_helper(
    path: &str, tpl_name: &str, inner: &str, line: usize,
) -> Result<Option<TemplateNode>, CompileError> {
    let Some((helper, rest)) = ["rails_signed_global_id", "rails_signed_id", "active_storage_blob_id", "active_storage_variation"]
        .into_iter()
        .find_map(|kw| {
            if inner == kw { Some((kw, "")) }
            else { inner.strip_prefix(kw).filter(|r| r.starts_with(char::is_whitespace)).map(|r| (kw, r.trim())) }
        })
    else { return Ok(None); };
    let parts = split_signed_csv(rest).map_err(|m| tag_err(path, line, format!("{m} in template `{tpl_name}`")))?;
    let kind = match helper {
        "rails_signed_id" => {
            if parts.is_empty() { return Err(tag_err(path, line, format!("`rails_signed_id` requires `<var>, purpose: \"...\", secret: :sym` in template `{tpl_name}`"))); }
            let var = parse_var_path(path, tpl_name, &parts[0], line)?;
            let kw = parse_signed_kwargs(path, tpl_name, helper, &parts[1..], &["purpose", "secret"], line)?;
            let purpose = parse_nonempty_str(path, tpl_name, helper, "purpose:", kw.get("purpose").copied().ok_or_else(|| tag_err(path, line, format!("`rails_signed_id` requires `purpose:` in template `{tpl_name}`")))?, line)?;
            let secret = parse_symbol_arg(path, tpl_name, helper, kw.get("secret").copied().ok_or_else(|| tag_err(path, line, format!("`rails_signed_id` requires `secret:` in template `{tpl_name}`")))?, line)?;
            SignedHelperKind::RailsSignedId { var, purpose, secret }
        }
        "rails_signed_global_id" => {
            if parts.len() < 2 { return Err(tag_err(path, line, format!("`rails_signed_global_id` requires `\"Model\", <var>, app: \"...\", secret: :sym` in template `{tpl_name}`"))); }
            let model = parse_nonempty_str(path, tpl_name, helper, "model", &parts[0], line)?;
            let var = parse_var_path(path, tpl_name, &parts[1], line)?;
            let kw = parse_signed_kwargs(path, tpl_name, helper, &parts[2..], &["app", "purpose", "secret"], line)?;
            let app = parse_nonempty_str(path, tpl_name, helper, "app:", kw.get("app").copied().ok_or_else(|| tag_err(path, line, format!("`rails_signed_global_id` requires `app:` in template `{tpl_name}`")))?, line)?;
            let purpose = match kw.get("purpose") { Some(v) => parse_nonempty_str(path, tpl_name, helper, "purpose:", v, line)?, None => "attachable".to_string() };
            let secret = parse_symbol_arg(path, tpl_name, helper, kw.get("secret").copied().ok_or_else(|| tag_err(path, line, format!("`rails_signed_global_id` requires `secret:` in template `{tpl_name}`")))?, line)?;
            SignedHelperKind::RailsSignedGlobalId { model, var, app, purpose, secret }
        }
        "active_storage_blob_id" => {
            if parts.is_empty() { return Err(tag_err(path, line, format!("`active_storage_blob_id` requires `<var>, secret: :sym` in template `{tpl_name}`"))); }
            let var = parse_var_path(path, tpl_name, &parts[0], line)?;
            let kw = parse_signed_kwargs(path, tpl_name, helper, &parts[1..], &["secret"], line)?;
            let secret = parse_symbol_arg(path, tpl_name, helper, kw.get("secret").copied().ok_or_else(|| tag_err(path, line, format!("`active_storage_blob_id` requires `secret:` in template `{tpl_name}`")))?, line)?;
            SignedHelperKind::ActiveStorageBlobId { var, secret }
        }
        _ => {
            if parts.is_empty() { return Err(tag_err(path, line, format!("`active_storage_variation` requires `<format>, resize_to_limit: [w, h], secret: :sym` in template `{tpl_name}`"))); }
            let raw_var = parts[0].trim();
            let var = if let Some(lit) = unquote_literal(raw_var) {
                if lit.is_empty() { return Err(tag_err(path, line, format!("`active_storage_variation` format literal cannot be empty in template `{tpl_name}`"))); }
                format!("{lit:?}")
            } else {
                parse_var_path(path, tpl_name, raw_var, line)?
            };
            let kw = parse_signed_kwargs(path, tpl_name, helper, &parts[1..], &["resize_to_limit", "secret"], line)?;
            let (width, height) = parse_limit_pair(path, tpl_name, kw.get("resize_to_limit").copied().ok_or_else(|| tag_err(path, line, format!("`active_storage_variation` requires `resize_to_limit:` in template `{tpl_name}`")))?, line)?;
            let secret = parse_symbol_arg(path, tpl_name, helper, kw.get("secret").copied().ok_or_else(|| tag_err(path, line, format!("`active_storage_variation` requires `secret:` in template `{tpl_name}`")))?, line)?;
            SignedHelperKind::ActiveStorageVariation { var, width, height, secret }
        }
    };
    Ok(Some(TemplateNode::SignedHelper { kind, line }))
}
