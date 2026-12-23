use crate::ir::{AttrSegment, BlockTagAttr, TagAttr, TagAttrValue, TemplateNode};
use crate::template_block_tags::signed_helper_var;
use crate::template::{
    is_literal_arg, is_valid_var_ident, is_valid_var_path, normalize_var_path, split_args_csv,
    split_parent_prefix, tpl_err, unquote_literal,
};
use r2r_core::diagnostic::CompileError;
use std::collections::BTreeSet;

/// Parsed conditional filter for `{% if expr | sound :profile %}` and `{% if expr | all_emoji %}`.
pub(crate) enum IfFilterKind {
    Sound { var: String, profile: String },
    AllEmoji { var: String },
}

/// Returns the loop metadata field name if `path` is a valid `loop.<field>` expression.
pub(crate) fn valid_loop_field(path: &str) -> Option<&str> {
    path.strip_prefix("loop.")
        .filter(|field| matches!(*field, "index" | "index0" | "first" | "last" | "length"))
}

/// Validates variable path syntax, emitting `E-HTML-LOOP` for unknown `loop.*` fields.
pub(crate) fn validate_var_path_syntax(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<(), CompileError> {
    if raw.starts_with("loop.") {
        if valid_loop_field(raw).is_none() {
            return Err(tpl_err(path, line, "E-HTML-LOOP", format!("unknown loop metadata field `{raw}` in template `{tpl_name}`; supported fields are `index`, `index0`, `first`, `last`, and `length`")));
        }
        return Ok(());
    }
    if !is_valid_var_path(raw) {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid template variable `{raw}` in template `{tpl_name}`")));
    }
    Ok(())
}

/// Normalizes an optional Rails `@ivar` prefix and validates variable path syntax.
pub(crate) fn parse_var_path(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<String, CompileError> {
    let norm = normalize_var_path(raw);
    validate_var_path_syntax(path, tpl_name, &norm, line)?;
    Ok(norm)
}

/// Parses `{% render :name, k: v %}` and `{{ partial :name, k: v }}`.
pub(crate) fn parse_partial_call(path: &str, tpl_name: &str, rest: &str, line: usize) -> Result<TemplateNode, CompileError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("missing partial name in render call in template `{tpl_name}`")));
    }
    let (raw_name, raw_args) = match trimmed.find(',') {
        Some(idx) => (trimmed[..idx].trim(), trimmed[idx + 1..].trim()),
        None => (trimmed, ""),
    };
    let unquoted = unquote_literal(raw_name).unwrap_or_else(|| raw_name.strip_prefix(':').unwrap_or(raw_name).trim().to_string());
    let mut segs: Vec<String> = Vec::new();
    let raw_segs: Vec<&str> = unquoted.split('/').collect();
    let mut valid_partial = !raw_segs.is_empty();
    for (idx, seg) in raw_segs.iter().enumerate() {
        let clean = if idx + 1 == raw_segs.len() { seg.strip_prefix('_').unwrap_or(seg) } else { seg };
        if !is_valid_var_ident(clean) { valid_partial = false; break; }
        segs.push(clean.to_string());
    }
    if !valid_partial {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid partial name `{raw_name}` in template `{tpl_name}`")));
    }
    let partial_name = segs.join("/");
    let mut args = Vec::new();
    let mut seen = BTreeSet::new();
    if !raw_args.is_empty() {
        let items = split_args_csv(raw_args).map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
        for item in items {
            let Some((k_raw, v_raw)) = item.split_once(':') else {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` partial argument, found `{item}` in template `{tpl_name}`")));
            };
            let (k, v) = (k_raw.trim(), v_raw.trim());
            if !is_valid_var_ident(k) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid partial argument key `{k}` in template `{tpl_name}`")));
            }
            if !seen.insert(k.to_string()) {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate partial argument `{k}` in call to `{partial_name}` in template `{tpl_name}`")));
            }
            if v.is_empty() {
                return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid partial argument value `{v}` for `{k}` in template `{tpl_name}`")));
            }
            let val = if is_literal_arg(v) {
                v.to_string()
            } else {
                parse_var_path(path, tpl_name, v, line)?
            };
            args.push((k.to_string(), val));
        }
    }
    Ok(TemplateNode::PartialCall { name: partial_name, args, line })
}

/// Splits comma-separated helper arguments while respecting quoted strings and `{ ... }` maps.
pub(crate) fn split_top_level_csv(s: &str) -> Result<Vec<String>, &'static str> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut brace_depth = 0usize;
    for c in s.chars() {
        if escape { cur.push(c); escape = false; continue; }
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' { escape = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => { quote = Some(c); cur.push(c); }
            '{' => { brace_depth += 1; cur.push(c); }
            '}' => {
                if brace_depth == 0 { return Err("unmatched `}` in helper arguments"); }
                brace_depth -= 1;
                cur.push(c);
            }
            ',' if brace_depth == 0 => { parts.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    if quote.is_some() { return Err("unterminated string literal in helper arguments"); }
    if brace_depth != 0 { return Err("unclosed `{` in helper arguments"); }
    let tail = cur.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    Ok(parts)
}

fn split_first_colon_top_level(s: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escape = false;
    let mut brace_depth = 0usize;
    for (idx, c) in s.char_indices() {
        if escape { escape = false; continue; }
        if let Some(q) = quote {
            if c == '\\' { escape = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ':' if brace_depth == 0 => return Some((s[..idx].trim(), s[idx + 1..].trim())),
            _ => {}
        }
    }
    None
}

fn is_valid_attr_key(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    first.is_ascii_alphabetic() && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_tag_attr_value(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<TagAttrValue, CompileError> {
    let v = raw.trim();
    if v.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("empty attribute value in `image_tag` in template `{tpl_name}`")));
    }
    if let Some(unquoted) = unquote_literal(v) { return Ok(TagAttrValue::Static(unquoted)); }
    if v == "true" { return Ok(TagAttrValue::Bool(true)); }
    if v == "false" { return Ok(TagAttrValue::Bool(false)); }
    if v.parse::<i64>().is_ok() { return Ok(TagAttrValue::Static(v.to_string())); }
    Ok(TagAttrValue::Var(parse_var_path(path, tpl_name, v, line)?))
}

fn parse_size_option(path: &str, tpl_name: &str, raw: &str, line: usize, attrs: &mut Vec<TagAttr>) -> Result<(), CompileError> {
    let v = raw.trim();
    let is_u32 = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok();
    if is_u32(v) {
        attrs.push(TagAttr { name: "width".into(), value: TagAttrValue::Static(v.to_string()) });
        attrs.push(TagAttr { name: "height".into(), value: TagAttrValue::Static(v.to_string()) });
        return Ok(());
    }
    if let Some(unq) = unquote_literal(v) {
        if let Some((w, h)) = unq.split_once('x') {
            if is_u32(w) && is_u32(h) {
                attrs.push(TagAttr { name: "width".into(), value: TagAttrValue::Static(w.to_string()) });
                attrs.push(TagAttr { name: "height".into(), value: TagAttrValue::Static(h.to_string()) });
                return Ok(());
            }
        } else if is_u32(&unq) {
            attrs.push(TagAttr { name: "width".into(), value: TagAttrValue::Static(unq.clone()) });
            attrs.push(TagAttr { name: "height".into(), value: TagAttrValue::Static(unq) });
            return Ok(());
        }
    }
    Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `size:` option `{v}` in `image_tag` in template `{tpl_name}`")))
}

fn parse_nested_attr_map(path: &str, tpl_name: &str, prefix: &str, raw: &str, line: usize, attrs: &mut Vec<TagAttr>) -> Result<(), CompileError> {
    let Some(inner) = raw.trim().strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `{{ key: value, ... }}` for `{prefix}:` in `image_tag` in template `{tpl_name}`")));
    };
    let entries = split_top_level_csv(inner).map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
    for entry in entries {
        let Some((sub_k, sub_v)) = split_first_colon_top_level(&entry) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` inside `{prefix}:` map, found `{entry}` in template `{tpl_name}`")));
        };
        if !is_valid_attr_key(sub_k) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `{prefix}` attribute key `{sub_k}` in `image_tag` in template `{tpl_name}`")));
        }
        let value = parse_tag_attr_value(path, tpl_name, sub_v, line)?;
        attrs.push(TagAttr { name: format!("{prefix}-{}", sub_k.replace('_', "-")), value });
    }
    Ok(())
}

/// Parses `{{ image_tag "icon.svg", alt: "Logo", size: 20, aria: { ... }, data: { ... } }}`.
pub(crate) fn parse_image_tag(path: &str, tpl_name: &str, rest: &str, line: usize) -> Result<TemplateNode, CompileError> {
    let items = split_top_level_csv(rest.trim()).map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
    let Some(first) = items.first() else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("missing asset path in `image_tag` in template `{tpl_name}`")));
    };
    let Some(logical) = unquote_literal(first) else {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected quoted string literal in `image_tag` in template `{tpl_name}`")));
    };
    if logical.is_empty() || logical.starts_with('/') || logical.contains('\\') || logical.split('/').any(|seg| seg == "..") {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `image_tag` asset path `{logical}` in template `{tpl_name}`")));
    }
    let mut attrs = Vec::new();
    for item in &items[1..] {
        let Some((k, v)) = split_first_colon_top_level(item) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` option in `image_tag`, found `{item}` in template `{tpl_name}`")));
        };
        if !is_valid_attr_key(k) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid attribute name `{k}` in `image_tag` in template `{tpl_name}`")));
        }
        match k {
            "size" => parse_size_option(path, tpl_name, v, line, &mut attrs)?,
            "aria" | "data" => parse_nested_attr_map(path, tpl_name, k, v, line, &mut attrs)?,
            _ => attrs.push(TagAttr { name: k.to_string(), value: parse_tag_attr_value(path, tpl_name, v, line)? }),
        }
    }
    Ok(TemplateNode::ImageTag { logical, attrs, line })
}

fn parse_profile_symbol(path: &str, tpl_name: &str, raw: &str, line: usize) -> Result<String, CompileError> {
    let trimmed = raw.trim();
    let Some(name) = trimmed.strip_prefix(':') else {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("expected `:profile` symbol, found `{trimmed}` in template `{tpl_name}`")));
    };
    if !is_valid_var_ident(name) {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("invalid sanitizer profile `{trimmed}` in template `{tpl_name}`")));
    }
    Ok(name.to_string())
}

fn parse_profile_filter_args(path: &str, tpl_name: &str, rest: &str, line: usize) -> Result<(String, Option<String>, Option<String>), CompileError> {
    let parts = split_top_level_csv(rest.trim()).map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in template `{tpl_name}`")))?;
    let Some(first) = parts.first() else {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("missing `:profile` argument in filter in template `{tpl_name}`")));
    };
    let profile = parse_profile_symbol(path, tpl_name, first, line)?;
    let (mut host_var, mut mentions_var) = (None, None);
    for item in &parts[1..] {
        let Some((k, v)) = split_first_colon_top_level(item) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `key: value` filter option, found `{item}` in template `{tpl_name}`")));
        };
        let norm_v = parse_var_path(path, tpl_name, v, line)?;
        match k {
            "host" if host_var.is_none() => host_var = Some(norm_v),
            "mentions" if mentions_var.is_none() => mentions_var = Some(norm_v),
            "host" | "mentions" => return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate filter option `{k}` in template `{tpl_name}`"))),
            _ => return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("unknown filter option `{k}` in template `{tpl_name}`; supported options are `host` and `mentions`"))),
        }
    }
    Ok((profile, host_var, mentions_var))
}

/// Parses a pipe-filtered expression `{{ var | filter ... }}`.
pub(crate) fn parse_filtered_expr(path: &str, tpl_name: &str, var_name: &str, filter_raw: &str, line: usize) -> Result<TemplateNode, CompileError> {
    if filter_raw == "raw" { return Ok(TemplateNode::RawVar { name: var_name.to_string(), line }); }
    if filter_raw == "sanitize" { return Ok(TemplateNode::SanitizedVar { name: var_name.to_string(), line }); }
    if let Some(rest) = filter_raw.strip_prefix("sanitize ") {
        let (profile, host_var, mentions_var) = parse_profile_filter_args(path, tpl_name, rest, line)?;
        return Ok(TemplateNode::SanitizedProfileVar { name: var_name.to_string(), profile, host_var, mentions_var, line });
    }
    if let Some(rest) = filter_raw.strip_prefix("editable ") {
        let (profile, host_var, mentions_var) = parse_profile_filter_args(path, tpl_name, rest, line)?;
        return Ok(TemplateNode::EditableProfileVar { name: var_name.to_string(), profile, host_var, mentions_var, line });
    }
    Err(tpl_err(path, line, "E-HTML-FILTER", format!("unknown template filter `{filter_raw}` in template `{tpl_name}`; supported filters are `raw`, `sanitize`, and `editable`")))
}

/// Parses `{% if expr | sound :profile %}` and `{% if expr | all_emoji %}`.
pub(crate) fn parse_if_filter(path: &str, tpl_name: &str, cond_raw: &str, line: usize) -> Result<IfFilterKind, CompileError> {
    let parts: Vec<&str> = cond_raw.split('|').collect();
    if parts.len() != 2 {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("invalid filtered `{{% if %}}` condition `{cond_raw}` in template `{tpl_name}`")));
    }
    let var = parse_var_path(path, tpl_name, parts[0], line)?;
    let filter = parts[1].trim();
    if filter == "all_emoji" { return Ok(IfFilterKind::AllEmoji { var }); }
    if let Some(rest) = filter.strip_prefix("sound ") {
        return Ok(IfFilterKind::Sound { var, profile: parse_profile_symbol(path, tpl_name, rest, line)? });
    }
    Err(tpl_err(path, line, "E-HTML-FILTER", format!("unknown `{{% if %}}` condition filter `{filter}` in template `{tpl_name}`; supported filters are `sound :profile` and `all_emoji`")))
}

/// Parses `{% args a:, b: %}` partial signature documentation tags.
pub(crate) fn parse_args_tag(path: &str, tpl_name: &str, rest: &str, line: usize) -> Result<TemplateNode, CompileError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `ident:` list in `{{% args %}}` in template `{tpl_name}`")));
    }
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for raw_item in split_args_csv(trimmed).map_err(|m| tpl_err(path, line, "E-HTML-TEMPLATE", format!("{m} in `{{% args %}}` in template `{tpl_name}`")))? {
        let item = raw_item.trim();
        let Some((ident_raw, default_raw)) = item.split_once(':') else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected `ident:` in `{{% args %}}`, found `{item}` in template `{tpl_name}`")));
        };
        let ident = ident_raw.trim();
        let def = default_raw.trim();
        if !def.is_empty() && !is_literal_arg(def) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid default value `{def}` for `{ident}` in `{{% args %}}` in template `{tpl_name}`")));
        }
        if !is_valid_var_ident(ident) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid argument name `{ident}` in `{{% args %}}` in template `{tpl_name}`")));
        }
        if !seen.insert(ident.to_string()) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("duplicate argument `{ident}` in `{{% args %}}` in template `{tpl_name}`")));
        }
        names.push(ident.to_string());
    }
    Ok(TemplateNode::Args { names, line })
}

fn check_var_scope_and_loop(path: &str, tpl_name: &str, var: &str, line: usize, for_depth: usize) -> Result<(), CompileError> {
    if var.starts_with("loop.") {
        if valid_loop_field(var).is_none() {
            return Err(tpl_err(path, line, "E-HTML-LOOP", format!("unknown loop metadata field `{var}` in template `{tpl_name}`")));
        }
        if for_depth == 0 {
            return Err(tpl_err(path, line, "E-HTML-LOOP", format!("`{var}` is only valid inside a `{{% for %}}` loop in template `{tpl_name}`")));
        }
        return Ok(());
    }
    let (climb, _) = split_parent_prefix(var);
    if climb > for_depth {
        return Err(tpl_err(path, line, "E-HTML-SCOPE", format!("parent scope `{var}` climbs {climb} level(s) but `{{% for %}}` nesting depth is {for_depth} in template `{tpl_name}`")));
    }
    Ok(())
}

/// Validates `loop.*` usage and `../` parent-scope climbing across an entire parsed AST.
pub(crate) fn validate_scopes_and_loops(path: &str, tpl_name: &str, nodes: &[TemplateNode], for_depth: usize) -> Result<(), CompileError> {
    for node in nodes {
        match node {
            TemplateNode::Literal(_) | TemplateNode::Yield { .. } | TemplateNode::YieldSlot { .. }
            | TemplateNode::AssetPath { .. } | TemplateNode::ImportmapTags { .. }
            | TemplateNode::Args { .. } | TemplateNode::CsrfToken { .. } => {}
            TemplateNode::ContentFor { body, .. } => validate_scopes_and_loops(path, tpl_name, body, for_depth)?,
            TemplateNode::EscapedVar { name, line } | TemplateNode::RawVar { name, line } | TemplateNode::SanitizedVar { name, line } => {
                check_var_scope_and_loop(path, tpl_name, name, *line, for_depth)?;
            }
            TemplateNode::SanitizedProfileVar { name, host_var, mentions_var, line, .. }
            | TemplateNode::EditableProfileVar { name, host_var, mentions_var, line, .. } => {
                check_var_scope_and_loop(path, tpl_name, name, *line, for_depth)?;
                if let Some(h) = host_var { check_var_scope_and_loop(path, tpl_name, h, *line, for_depth)?; }
                if let Some(m) = mentions_var { check_var_scope_and_loop(path, tpl_name, m, *line, for_depth)?; }
            }
            TemplateNode::ImageTag { attrs, line, .. } => {
                for attr in attrs {
                    if let TagAttrValue::Var(v) = &attr.value { check_var_scope_and_loop(path, tpl_name, v, *line, for_depth)?; }
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, line, .. } => {
                check_var_scope_and_loop(path, tpl_name, cond, *line, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, then_branch, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, else_branch, for_depth)?;
            }
            TemplateNode::IfEq { var, literal, rhs_is_var, then_branch, else_branch, line, .. } => {
                check_var_scope_and_loop(path, tpl_name, var, *line, for_depth)?;
                if *rhs_is_var { check_var_scope_and_loop(path, tpl_name, literal, *line, for_depth)?; }
                validate_scopes_and_loops(path, tpl_name, then_branch, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, else_branch, for_depth)?;
            }
            TemplateNode::IfSound { var, then_branch, else_branch, line, .. }
            | TemplateNode::IfAllEmoji { var, then_branch, else_branch, line, .. } => {
                check_var_scope_and_loop(path, tpl_name, var, *line, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, then_branch, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, else_branch, for_depth)?;
            }
            TemplateNode::For { list, body, line, .. } => {
                check_var_scope_and_loop(path, tpl_name, list, *line, for_depth)?;
                validate_scopes_and_loops(path, tpl_name, body, for_depth + 1)?;
            }
            TemplateNode::PartialCall { args, line, .. } | TemplateNode::Translate { args, line, .. } => {
                for (_, val) in args {
                    if !is_literal_arg(val) { check_var_scope_and_loop(path, tpl_name, val, *line, for_depth)?; }
                }
            }
            TemplateNode::SignedHelper { kind, line } => {
                if let Some(v) = signed_helper_var(kind) { check_var_scope_and_loop(path, tpl_name, v, *line, for_depth)?; }
            }
            TemplateNode::BlockTag { path: tag_path, attrs, form_ctx, body, line, .. } => {
                if let Some(fc) = form_ctx {
                    if let Some(m) = &fc.model { check_var_scope_and_loop(path, tpl_name, m, *line, for_depth)?; }
                    if let Some(e) = &fc.errors_var { check_var_scope_and_loop(path, tpl_name, e, *line, for_depth)?; }
                }
                for seg in tag_path { if let AttrSegment::Expr(n) = seg { validate_scopes_and_loops(path, tpl_name, std::slice::from_ref(n), for_depth)?; } }
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { validate_scopes_and_loops(path, tpl_name, std::slice::from_ref(n), for_depth)?; } } } }
                validate_scopes_and_loops(path, tpl_name, body, for_depth)?;
            }
            TemplateNode::TurboFrameTag { attrs, body, .. } => {
                let mut vars = Vec::new();
                crate::template_actionview::visit_actionview_vars(node, |v, l| vars.push((v.to_string(), l)));
                for (v, l) in vars { check_var_scope_and_loop(path, tpl_name, &v, l, for_depth)?; }
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { validate_scopes_and_loops(path, tpl_name, std::slice::from_ref(n), for_depth)?; } } } }
                validate_scopes_and_loops(path, tpl_name, body, for_depth)?;
            }
            TemplateNode::CacheBlock { body, .. } => {
                let mut vars = Vec::new();
                crate::template_actionview::visit_actionview_vars(node, |v, l| vars.push((v.to_string(), l)));
                for (v, l) in vars { check_var_scope_and_loop(path, tpl_name, &v, l, for_depth)?; }
                validate_scopes_and_loops(path, tpl_name, body, for_depth)?;
            }
            TemplateNode::FormField { attrs, .. } => {
                let mut vars = Vec::new();
                crate::template_actionview::visit_actionview_vars(node, |v, l| vars.push((v.to_string(), l)));
                for (v, l) in vars { check_var_scope_and_loop(path, tpl_name, &v, l, for_depth)?; }
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { validate_scopes_and_loops(path, tpl_name, std::slice::from_ref(n), for_depth)?; } } } }
            }
            TemplateNode::Localize { .. } | TemplateNode::ViewHelper { .. } | TemplateNode::TurboStreamFrom { .. } => {
                let mut vars = Vec::new();
                crate::template_actionview::visit_actionview_vars(node, |v, l| vars.push((v.to_string(), l)));
                for (v, l) in vars { check_var_scope_and_loop(path, tpl_name, &v, l, for_depth)?; }
            }
        }
    }
    Ok(())
}
