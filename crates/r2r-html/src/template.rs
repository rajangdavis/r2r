use crate::ir::{AttrSegment, BlockTagAttr, BlockTagKind, FormContext, TagAttrValue, TemplateNode};
use crate::template_actionview::{parse_cache_open, parse_turbo_frame_open, try_parse_actionview_expr, visit_actionview_vars, CacheOpen, TurboFrameOpen};
use crate::template_block_tags::{
    block_tag_name, parse_block_tag_open, signed_helper_var, try_parse_signed_helper, BlockTagOpen,
};
use crate::template_tags::{
    parse_args_tag, parse_filtered_expr, parse_if_filter, parse_image_tag, parse_partial_call,
    parse_var_path, valid_loop_field, validate_scopes_and_loops, IfFilterKind,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::{is_rust_kw, is_snake};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn tpl_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    let span = Span { line, col: 1, end_line: line, end_col: 1 };
    CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}

pub(crate) fn is_valid_var_ident(s: &str) -> bool {
    is_snake(s) && !is_rust_kw(s)
}

fn is_ident_segment(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !is_rust_kw(s)
}

/// Splits leading `../` parent-scope prefixes from `path`, returning `(depth, remainder)`.
pub fn split_parent_prefix(path: &str) -> (usize, &str) {
    let mut depth = 0usize;
    let mut rem = path;
    while let Some(rest) = rem.strip_prefix("../") {
        depth += 1;
        rem = rest;
    }
    (depth, rem)
}

/// Normalizes a Rails `@ivar` variable path by stripping a single leading `@` from the root segment.
pub fn normalize_var_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let (climb, rest) = split_parent_prefix(trimmed);
    if let Some(after) = rest.strip_prefix('@') {
        if !after.is_empty() && !after.starts_with('@') && !after.starts_with("loop.") {
            return format!("{}{after}", "../".repeat(climb));
        }
    }
    trimmed.to_string()
}

/// Returns `true` if `s` is a valid variable path (flat, dotted, `../`-prefixed, or `loop.*`).
pub fn is_valid_var_path(s: &str) -> bool {
    if valid_loop_field(s).is_some() { return true; }
    let (_, rest) = split_parent_prefix(s);
    !rest.is_empty() && rest.split('.').all(is_ident_segment)
}

/// Returns the root identifier segment after stripping any leading `../` prefixes.
pub fn var_root(name: &str) -> &str {
    let (_, rest) = split_parent_prefix(name);
    rest.split('.').next().unwrap_or(rest)
}

/// Returns `true` if a partial call argument value is a literal (quoted string, bool, or number).
pub fn is_literal_arg(raw: &str) -> bool {
    let s = raw.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        return true;
    }
    s == "true" || s == "false" || s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok()
}

/// Unquotes a single- or double-quoted string literal argument.
pub fn unquote_literal(raw: &str) -> Option<String> {
    let s = raw.trim();
    let quote = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 { '"' }
        else if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 { '\'' }
        else { return None; };
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(q) if q == quote => out.push(q),
                Some(other) => { out.push('\\'); out.push(other); }
                None => out.push('\\'),
            }
        } else if c == quote { return None; }
        else { out.push(c); }
    }
    Some(out)
}

enum BlockFrame {
    If { cond: String, empty_check: bool, line: usize, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, in_else: bool },
    IfEq { var: String, literal: String, negated: bool, rhs_is_var: bool, line: usize, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, in_else: bool },
    IfSound { var: String, profile: String, line: usize, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, in_else: bool },
    IfAllEmoji { var: String, line: usize, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, in_else: bool },
    For { item: String, list: String, line: usize, body: Vec<TemplateNode> },
    ContentFor { slot: String, line: usize, body: Vec<TemplateNode> },
    BlockTag { open: BlockTagOpen, body: Vec<TemplateNode> },
    TurboFrame { open: TurboFrameOpen, body: Vec<TemplateNode> },
    Cache { open: CacheOpen, body: Vec<TemplateNode> },
}

fn push_node(root: &mut Vec<TemplateNode>, stack: &mut [BlockFrame], node: TemplateNode) {
    let target = match stack.last_mut() {
        None => root,
        Some(BlockFrame::If { then_branch, else_branch, in_else, .. })
        | Some(BlockFrame::IfEq { then_branch, else_branch, in_else, .. })
        | Some(BlockFrame::IfSound { then_branch, else_branch, in_else, .. })
        | Some(BlockFrame::IfAllEmoji { then_branch, else_branch, in_else, .. }) => {
            if *in_else { else_branch } else { then_branch }
        }
        Some(BlockFrame::For { body, .. }) | Some(BlockFrame::ContentFor { body, .. }) | Some(BlockFrame::BlockTag { body, .. }) | Some(BlockFrame::TurboFrame { body, .. }) | Some(BlockFrame::Cache { body, .. }) => body,
    };
    if let TemplateNode::Literal(text) = node {
        if text.is_empty() { return; }
        if let Some(TemplateNode::Literal(prev)) = target.last_mut() { prev.push_str(&text); }
        else { target.push(TemplateNode::Literal(text)); }
    } else {
        target.push(node);
    }
}

pub(crate) fn split_args_csv(s: &str) -> Result<Vec<String>, &'static str> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    for c in s.chars() {
        if escape { cur.push(c); escape = false; continue; }
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' { escape = true; } else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' => { quote = Some(c); cur.push(c); }
            ',' => { parts.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    if quote.is_some() { return Err("unterminated string literal in partial call arguments"); }
    let tail = cur.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    Ok(parts)
}

fn find_endraw(rest: &str) -> Option<(usize, usize)> {
    let mut offset = 0;
    while let Some(rel) = rest[offset..].find("{%") {
        let start = offset + rel;
        let after = start + 2;
        let close_rel = rest[after..].find("%}")?;
        if rest[after..after + close_rel].trim() == "endraw" {
            return Some((start, after + close_rel + 2));
        }
        offset = after + close_rel + 2;
    }
    None
}

pub(crate) fn parse_expr_node(path: &str, name: &str, inner: &str, form_ctx: Option<&FormContext>, line: usize) -> Result<TemplateNode, CompileError> {
    if inner.is_empty() { return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("empty `{{{{ }}}}` expression in template `{name}`"))); }
    if let Some(node) = try_parse_signed_helper(path, name, inner, line)? { return Ok(node); }
    if let Some(node) = try_parse_actionview_expr(path, name, inner, form_ctx, line)? { return Ok(node); }
    if inner == "yield" { return Ok(TemplateNode::Yield { line }); }
    if inner == "csrf_token" { return Ok(TemplateNode::CsrfToken { line }); }
    if inner == "importmap_tags" || inner == "javascript_importmap_tags" { return Ok(TemplateNode::ImportmapTags { line }); }
    if inner == "image_tag" { return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("missing asset path in `image_tag` in template `{name}`"))); }
    if let Some(rest) = inner.strip_prefix("image_tag ") { return parse_image_tag(path, name, rest, line); }
    if inner == "t" { return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected quoted translation key in `t` helper in template `{name}`"))); }
    if let Some(rest) = inner.strip_prefix("t ") { return crate::locales::parse_translate_expr(path, name, rest, line); }
    if let Some(rest) = inner.strip_prefix("yield ") {
        let raw_slot = rest.trim();
        let slot = raw_slot.strip_prefix(':').unwrap_or(raw_slot).trim();
        if !is_valid_var_ident(slot) {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid yield slot `{raw_slot}` in template `{name}`")));
        }
        return Ok(TemplateNode::YieldSlot { slot: slot.to_string(), line });
    }
    if let Some(rest) = inner.strip_prefix("asset_path ") {
        let Some(logical) = unquote_literal(rest.trim()) else {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("expected quoted string literal in `asset_path` in template `{name}`")));
        };
        if logical.is_empty() || logical.starts_with('/') || logical.contains('\\') || logical.split('/').any(|seg| seg == "..") {
            return Err(tpl_err(path, line, "E-HTML-TEMPLATE", format!("invalid `asset_path` `{logical}` in template `{name}`")));
        }
        return Ok(TemplateNode::AssetPath { logical, line });
    }
    if let Some(rest) = inner.strip_prefix("partial ") { return parse_partial_call(path, name, rest, line); }
    if let Some(rest) = inner.strip_prefix("sanitize ") {
        let var_name = parse_var_path(path, name, rest, line)?;
        return Ok(TemplateNode::SanitizedVar { name: var_name, line });
    }
    let parts: Vec<&str> = inner.split('|').collect();
    if parts.len() > 2 {
        return Err(tpl_err(path, line, "E-HTML-FILTER", format!("chained filters are not supported in `{{{{ {inner} }}}}` in template `{name}`")));
    }
    let var_name = parse_var_path(path, name, parts[0], line)?;
    match parts.get(1).map(|f| f.trim()) {
        None => Ok(TemplateNode::EscapedVar { name: var_name, line }),
        Some(filter_raw) => parse_filtered_expr(path, name, &var_name, filter_raw, line),
    }
}

/// Parses an HTML template string into typed [`TemplateNode`] AST nodes.
pub fn parse_template(path: &str, name: &str, src: &str) -> Result<Vec<TemplateNode>, CompileError> {
    let mut root = Vec::new();
    let mut stack: Vec<BlockFrame> = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;
    while pos < src.len() {
        let rem = &src[pos..];
        let next = match (rem.find("{{"), rem.find("{%")) {
            (Some(a), Some(b)) => Some(if a <= b { (a, true) } else { (b, false) }),
            (Some(a), None) => Some((a, true)),
            (None, Some(b)) => Some((b, false)),
            (None, None) => None,
        };
        let Some((rel, is_expr)) = next else {
            push_node(&mut root, &mut stack, TemplateNode::Literal(rem.to_string()));
            break;
        };
        if rel > 0 {
            let lit = &rem[..rel];
            line += count_newlines(lit);
            push_node(&mut root, &mut stack, TemplateNode::Literal(lit.to_string()));
        }
        let (tag_start, tag_line, after) = (pos + rel, line, pos + rel + 2);
        if is_expr {
            if src[tag_start..].starts_with("{{{") {
                let raw_after = tag_start + 3;
                let Some(close_rel) = src[raw_after..].find("}}}") else {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unclosed `{{{{{{` raw expression tag in template `{name}`")));
                };
                let raw_inner = &src[raw_after..raw_after + close_rel];
                line += count_newlines(raw_inner);
                pos = raw_after + close_rel + 3;
                let var_name = parse_var_path(path, name, raw_inner, tag_line)?;
                push_node(&mut root, &mut stack, TemplateNode::RawVar { name: var_name, line: tag_line });
            } else {
                let Some(close_rel) = src[after..].find("}}") else {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unclosed `{{{{` expression tag in template `{name}`")));
                };
                let raw_inner = &src[after..after + close_rel];
                line += count_newlines(raw_inner);
                pos = after + close_rel + 2;
                let active_form = stack.iter().rev().find_map(|f| match f { BlockFrame::BlockTag { open, .. } => open.form_ctx.as_ref(), _ => None });
                let node = parse_expr_node(path, name, raw_inner.trim(), active_form, tag_line)?;
                push_node(&mut root, &mut stack, node);
            }
        } else {
            let Some(close_rel) = src[after..].find("%}") else {
                return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unclosed `{{%` control tag in template `{name}`")));
            };
            let raw_inner = &src[after..after + close_rel];
            line += count_newlines(raw_inner);
            pos = after + close_rel + 2;
            let inner = raw_inner.trim();
            if inner == "raw" {
                let Some((end_start, end_after)) = find_endraw(&src[pos..]) else {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unclosed `{{% raw %}}` block in template `{name}`")));
                };
                let raw_body = &src[pos..pos + end_start];
                line += count_newlines(&src[pos..pos + end_after]);
                pos += end_after;
                push_node(&mut root, &mut stack, TemplateNode::Literal(raw_body.to_string()));
            } else if let Some(rest) = inner.strip_prefix("if ") {
                let cond_raw = rest.trim();
                if cond_raw.contains('|') {
                    match parse_if_filter(path, name, cond_raw, tag_line)? {
                        IfFilterKind::Sound { var, profile } => stack.push(BlockFrame::IfSound { var, profile, line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false }),
                        IfFilterKind::AllEmoji { var } => stack.push(BlockFrame::IfAllEmoji { var, line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false }),
                    }
                } else if let Some((lhs, rhs, negated)) = cond_raw.split_once(" == ").map(|(l, r)| (l, r, false)).or_else(|| cond_raw.split_once(" != ").map(|(l, r)| (l, r, true))) {
                    let var = parse_var_path(path, name, lhs, tag_line)?;
                    let rhs_trimmed = rhs.trim();
                    let (literal, rhs_is_var) = match unquote_literal(rhs_trimmed) {
                        Some(lit) => (lit, false),
                        None => (parse_var_path(path, name, rhs_trimmed, tag_line)?, true),
                    };
                    stack.push(BlockFrame::IfEq { var, literal, negated, rhs_is_var, line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false });
                } else if let Some(base) = cond_raw.strip_suffix(".empty?") {
                    if base.is_empty() || base != base.trim() || base.starts_with("loop.") {
                        return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("invalid `.empty?` condition `{cond_raw}` in template `{name}`")));
                    }
                    let cond = parse_var_path(path, name, base, tag_line)?;
                    stack.push(BlockFrame::If { cond, empty_check: true, line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false });
                } else {
                    let cond = parse_var_path(path, name, cond_raw, tag_line)?;
                    stack.push(BlockFrame::If { cond, empty_check: false, line: tag_line, then_branch: Vec::new(), else_branch: Vec::new(), in_else: false });
                }
            } else if inner == "else" {
                match stack.last_mut() {
                    Some(BlockFrame::If { in_else, .. } | BlockFrame::IfEq { in_else, .. } | BlockFrame::IfSound { in_else, .. } | BlockFrame::IfAllEmoji { in_else, .. }) if !*in_else => { *in_else = true; }
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unexpected `{{% else %}}` without matching `{{% if %}}` in template `{name}`"))),
                }
            } else if inner == "endif" {
                match stack.pop() {
                    Some(BlockFrame::If { cond, empty_check, line: open_line, then_branch, else_branch, .. }) => push_node(&mut root, &mut stack, TemplateNode::If { cond, empty_check, then_branch, else_branch, line: open_line }),
                    Some(BlockFrame::IfEq { var, literal, negated, rhs_is_var, line: open_line, then_branch, else_branch, .. }) => push_node(&mut root, &mut stack, TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, line: open_line }),
                    Some(BlockFrame::IfSound { var, profile, line: open_line, then_branch, else_branch, .. }) => push_node(&mut root, &mut stack, TemplateNode::IfSound { var, profile, then_branch, else_branch, line: open_line }),
                    Some(BlockFrame::IfAllEmoji { var, line: open_line, then_branch, else_branch, .. }) => push_node(&mut root, &mut stack, TemplateNode::IfAllEmoji { var, then_branch, else_branch, line: open_line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endif %}}` in template `{name}`"))),
                }
            } else if let Some(rest) = inner.strip_prefix("content_for ") {
                let raw_slot = rest.trim();
                let slot = raw_slot.strip_prefix(':').unwrap_or(raw_slot).trim();
                if !is_valid_var_ident(slot) {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("invalid `{{% content_for %}}` slot `{raw_slot}` in template `{name}`")));
                }
                stack.push(BlockFrame::ContentFor { slot: slot.to_string(), line: tag_line, body: Vec::new() });
            } else if inner == "endcontent_for" {
                match stack.pop() {
                    Some(BlockFrame::ContentFor { slot, line: open_line, body }) => push_node(&mut root, &mut stack, TemplateNode::ContentFor { slot, body, line: open_line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endcontent_for %}}` in template `{name}`"))),
                }
            } else if let Some(rest) = inner.strip_prefix("for ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() != 3 || toks[1] != "in" || !is_valid_var_ident(toks[0]) {
                    return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("expected `{{% for item in list %}}`, found `{{% {inner} %}}` in template `{name}`")));
                }
                let list = parse_var_path(path, name, toks[2], tag_line)?;
                stack.push(BlockFrame::For { item: toks[0].to_string(), list, line: tag_line, body: Vec::new() });
            } else if inner == "endfor" {
                match stack.pop() {
                    Some(BlockFrame::For { item, list, line: open_line, body }) => push_node(&mut root, &mut stack, TemplateNode::For { item, list, body, line: open_line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endfor %}}` in template `{name}`"))),
                }
            } else if inner == "args" {
                return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("expected `ident:` list in `{{% args %}}` in template `{name}`")));
            } else if let Some(rest) = inner.strip_prefix("args ") {
                push_node(&mut root, &mut stack, parse_args_tag(path, name, rest, tag_line)?);
                if src[pos..].starts_with("\r\n") { pos += 2; line += 1; } else if src[pos..].starts_with('\n') { pos += 1; line += 1; }
            } else if inner == "link_to" || inner.starts_with("link_to ") {
                let open = parse_block_tag_open(path, name, BlockTagKind::LinkTo, inner.strip_prefix("link_to").unwrap_or(""), tag_line)?;
                stack.push(BlockFrame::BlockTag { open, body: Vec::new() });
            } else if inner == "button_to" || inner.starts_with("button_to ") {
                let open = parse_block_tag_open(path, name, BlockTagKind::ButtonTo, inner.strip_prefix("button_to").unwrap_or(""), tag_line)?;
                stack.push(BlockFrame::BlockTag { open, body: Vec::new() });
            } else if inner == "form_with" || inner.starts_with("form_with ") {
                let open = parse_block_tag_open(path, name, BlockTagKind::FormWith, inner.strip_prefix("form_with").unwrap_or(""), tag_line)?;
                stack.push(BlockFrame::BlockTag { open, body: Vec::new() });
            } else if matches!(inner, "endlink_to" | "endbutton_to" | "endform_with") {
                let expected = match inner { "endlink_to" => BlockTagKind::LinkTo, "endbutton_to" => BlockTagKind::ButtonTo, _ => BlockTagKind::FormWith };
                match stack.pop() {
                    Some(BlockFrame::BlockTag { open, body }) if open.kind == expected => push_node(&mut root, &mut stack, TemplateNode::BlockTag { kind: open.kind, path: open.path, attrs: open.attrs, method: open.method, multipart: open.multipart, accept_charset: open.accept_charset, form_ctx: open.form_ctx, body, line: open.line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TAG", format!("unmatched `{{% {inner} %}}` in template `{name}`"))),
                }
            } else if inner == "turbo_frame_tag" || inner.starts_with("turbo_frame_tag ") {
                let open = parse_turbo_frame_open(path, name, inner.strip_prefix("turbo_frame_tag").unwrap_or(""), tag_line)?;
                stack.push(BlockFrame::TurboFrame { open, body: Vec::new() });
            } else if inner == "endturbo_frame_tag" {
                match stack.pop() {
                    Some(BlockFrame::TurboFrame { open, body }) => push_node(&mut root, &mut stack, TemplateNode::TurboFrameTag { id_expr: open.id_expr, id_is_dom_id: open.id_is_dom_id, dom_id_prefix: open.dom_id_prefix, attrs: open.attrs, body, line: open.line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endturbo_frame_tag %}}` in template `{name}`"))),
                }
            } else if inner == "cache" || inner.starts_with("cache ") {
                let open = parse_cache_open(path, name, inner.strip_prefix("cache").unwrap_or(""), tag_line)?;
                stack.push(BlockFrame::Cache { open, body: Vec::new() });
            } else if inner == "endcache" {
                match stack.pop() {
                    Some(BlockFrame::Cache { open, body }) => push_node(&mut root, &mut stack, TemplateNode::CacheBlock { key: open.key, expires_in: open.expires_in, skip_digest: open.skip_digest, body, line: open.line }),
                    _ => return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unmatched `{{% endcache %}}` in template `{name}`"))),
                }
            } else if let Some(rest) = inner.strip_prefix("render ").or_else(|| inner.strip_prefix("partial ")) {
                push_node(&mut root, &mut stack, parse_partial_call(path, name, rest, tag_line)?);
            } else {
                return Err(tpl_err(path, tag_line, "E-HTML-TEMPLATE", format!("unknown template tag `{{% {inner} %}}` in template `{name}`")));
            }
        }
    }
    if let Some(frame) = stack.pop() {
        let (kind, open_line) = match frame {
            BlockFrame::If { line, .. } | BlockFrame::IfEq { line, .. } | BlockFrame::IfSound { line, .. } | BlockFrame::IfAllEmoji { line, .. } => ("if", line),
            BlockFrame::For { line, .. } => ("for", line),
            BlockFrame::ContentFor { line, .. } => ("content_for", line),
            BlockFrame::BlockTag { open, .. } => return Err(tpl_err(path, open.line, "E-HTML-TAG", format!("unclosed `{{% {} %}}` block in template `{name}`", block_tag_name(open.kind)))),
            BlockFrame::TurboFrame { open, .. } => ("turbo_frame_tag", open.line),
            BlockFrame::Cache { open, .. } => ("cache", open.line),
        };
        return Err(tpl_err(path, open_line, "E-HTML-TEMPLATE", format!("unclosed `{{% {kind} %}}` block in template `{name}`")));
    }
    validate_scopes_and_loops(path, name, &root, 0)?;
    Ok(root)
}

fn record_var_ref(raw: &str, line: usize, bound_stack: &[String], out: &mut BTreeMap<String, usize>) {
    if raw.starts_with("loop.") { return; }
    let (climb, rest) = split_parent_prefix(raw);
    let root = rest.split('.').next().unwrap_or(rest);
    let visible_len = bound_stack.len().saturating_sub(climb);
    if !bound_stack[..visible_len].iter().any(|b| b == root) {
        out.entry(root.to_string()).or_insert(line);
    }
}

fn collect_vars_inner(nodes: &[TemplateNode], bound_stack: &[String], out: &mut BTreeMap<String, usize>) {
    for node in nodes {
        match node {
            TemplateNode::Literal(_) | TemplateNode::Yield { .. } | TemplateNode::YieldSlot { .. }
            | TemplateNode::AssetPath { .. } | TemplateNode::ImportmapTags { .. }
            | TemplateNode::Args { .. } | TemplateNode::CsrfToken { .. } => {}
            TemplateNode::ContentFor { body, .. } => collect_vars_inner(body, bound_stack, out),
            TemplateNode::EscapedVar { name, line } | TemplateNode::RawVar { name, line } | TemplateNode::SanitizedVar { name, line } => {
                record_var_ref(name, *line, bound_stack, out);
            }
            TemplateNode::SanitizedProfileVar { name, host_var, mentions_var, line, .. }
            | TemplateNode::EditableProfileVar { name, host_var, mentions_var, line, .. } => {
                record_var_ref(name, *line, bound_stack, out);
                if let Some(h) = host_var { record_var_ref(h, *line, bound_stack, out); }
                if let Some(m) = mentions_var { record_var_ref(m, *line, bound_stack, out); }
            }
            TemplateNode::ImageTag { attrs, line, .. } => {
                for attr in attrs {
                    if let TagAttrValue::Var(v) = &attr.value { record_var_ref(v, *line, bound_stack, out); }
                }
            }
            TemplateNode::If { cond, then_branch, else_branch, line, .. } => {
                record_var_ref(cond, *line, bound_stack, out);
                collect_vars_inner(then_branch, bound_stack, out);
                collect_vars_inner(else_branch, bound_stack, out);
            }
            TemplateNode::IfEq { var, literal, rhs_is_var, then_branch, else_branch, line, .. } => {
                record_var_ref(var, *line, bound_stack, out);
                if *rhs_is_var { record_var_ref(literal, *line, bound_stack, out); }
                collect_vars_inner(then_branch, bound_stack, out);
                collect_vars_inner(else_branch, bound_stack, out);
            }
            TemplateNode::IfSound { var, then_branch, else_branch, line, .. }
            | TemplateNode::IfAllEmoji { var, then_branch, else_branch, line, .. } => {
                record_var_ref(var, *line, bound_stack, out);
                collect_vars_inner(then_branch, bound_stack, out);
                collect_vars_inner(else_branch, bound_stack, out);
            }
            TemplateNode::For { item, list, body, line } => {
                record_var_ref(list, *line, bound_stack, out);
                let mut inner_stack = bound_stack.to_vec();
                inner_stack.push(item.clone());
                collect_vars_inner(body, &inner_stack, out);
            }
            TemplateNode::PartialCall { args, line, .. } | TemplateNode::Translate { args, line, .. } => {
                for (_, val) in args {
                    if !is_literal_arg(val) { record_var_ref(val, *line, bound_stack, out); }
                }
            }
            TemplateNode::SignedHelper { kind, line } => {
                if let Some(v) = signed_helper_var(kind) { record_var_ref(v, *line, bound_stack, out); }
            }
            TemplateNode::BlockTag { path, attrs, form_ctx, body, line, .. } => {
                if let Some(fc) = form_ctx {
                    if let Some(m) = &fc.model { record_var_ref(m, *line, bound_stack, out); }
                    if let Some(e) = &fc.errors_var { record_var_ref(e, *line, bound_stack, out); }
                }
                for seg in path { if let AttrSegment::Expr(n) = seg { collect_vars_inner(std::slice::from_ref(n), bound_stack, out); } }
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { collect_vars_inner(std::slice::from_ref(n), bound_stack, out); } } } }
                collect_vars_inner(body, bound_stack, out);
            }
            TemplateNode::TurboFrameTag { attrs, body, .. } => {
                visit_actionview_vars(node, |v, l| record_var_ref(v, l, bound_stack, out));
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { collect_vars_inner(std::slice::from_ref(n), bound_stack, out); } } } }
                collect_vars_inner(body, bound_stack, out);
            }
            TemplateNode::CacheBlock { body, .. } => {
                visit_actionview_vars(node, |v, l| record_var_ref(v, l, bound_stack, out));
                collect_vars_inner(body, bound_stack, out);
            }
            TemplateNode::FormField { attrs, .. } => {
                visit_actionview_vars(node, |v, l| record_var_ref(v, l, bound_stack, out));
                for attr in attrs { if let BlockTagAttr::Static { segments, .. } = attr { for seg in segments { if let AttrSegment::Expr(n) = seg { collect_vars_inner(std::slice::from_ref(n), bound_stack, out); } } } }
            }
            TemplateNode::Localize { .. } | TemplateNode::ViewHelper { .. } | TemplateNode::TurboStreamFrom { .. } => {
                visit_actionview_vars(node, |v, l| record_var_ref(v, l, bound_stack, out));
            }
        }
    }
}

/// Collects every free variable referenced by `nodes` (respecting `{% for %}` loop bindings).
pub fn collect_referenced_vars(nodes: &[TemplateNode]) -> BTreeSet<String> {
    let mut map = BTreeMap::new();
    collect_vars_inner(nodes, &[], &mut map);
    map.into_keys().collect()
}

/// Collects free variables along with the first template line number referencing each.
pub fn collect_referenced_var_lines(nodes: &[TemplateNode]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    collect_vars_inner(nodes, &[], &mut map);
    map
}

/// Collects variable names iterated as lists in `{% for item in list %}` loops.
pub fn collect_for_list_vars(nodes: &[TemplateNode]) -> BTreeSet<String> {
    fn walk(nodes: &[TemplateNode], bound_stack: &[String], out: &mut BTreeSet<String>) {
        for node in nodes {
            match node {
                TemplateNode::If { then_branch, else_branch, .. }
                | TemplateNode::IfEq { then_branch, else_branch, .. }
                | TemplateNode::IfSound { then_branch, else_branch, .. }
                | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                    walk(then_branch, bound_stack, out);
                    walk(else_branch, bound_stack, out);
                }
                TemplateNode::ContentFor { body, .. } | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => walk(body, bound_stack, out),
                TemplateNode::For { item, list, body, .. } => {
                    if !list.starts_with("loop.") {
                        let (climb, rest) = split_parent_prefix(list);
                        let root = rest.split('.').next().unwrap_or(rest);
                        let visible_len = bound_stack.len().saturating_sub(climb);
                        if !bound_stack[..visible_len].iter().any(|b| b == root) { out.insert(root.to_string()); }
                    }
                    let mut next = bound_stack.to_vec();
                    next.push(item.clone());
                    walk(body, &next, out);
                }
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(nodes, &[], &mut out);
    out
}

/// Returns the line number of the first `{{ yield }}` node if any exists.
pub fn contains_yield(nodes: &[TemplateNode]) -> Option<usize> {
    for node in nodes {
        match node {
            TemplateNode::Yield { line } => return Some(*line),
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                if let Some(l) = contains_yield(then_branch).or_else(|| contains_yield(else_branch)) { return Some(l); }
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => {
                if let Some(l) = contains_yield(body) { return Some(l); }
            }
            _ => {}
        }
    }
    None
}

/// Collects all `PartialCall` invocations inside `nodes`.
pub fn collect_partial_calls(nodes: &[TemplateNode]) -> Vec<(String, Vec<(String, String)>, usize)> {
    fn walk(nodes: &[TemplateNode], out: &mut Vec<(String, Vec<(String, String)>, usize)>) {
        for node in nodes {
            match node {
                TemplateNode::PartialCall { name, args, line } => out.push((name.clone(), args.clone(), *line)),
                TemplateNode::If { then_branch, else_branch, .. }
                | TemplateNode::IfEq { then_branch, else_branch, .. }
                | TemplateNode::IfSound { then_branch, else_branch, .. }
                | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                    walk(then_branch, out);
                    walk(else_branch, out);
                }
                TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => walk(body, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(nodes, &mut out);
    out
}

/// Verifies exact equality between required template locals and provided render locals.
pub fn verify_render_locals(view_name: &str, required: &BTreeSet<String>, provided: &BTreeSet<String>) -> Result<(), String> {
    let missing: Vec<&str> = required.difference(provided).map(String::as_str).collect();
    if !missing.is_empty() {
        return Err(format!("E-HTML-MISSING-LOCAL: view `{view_name}` is missing required local(s): {}", missing.join(", ")));
    }
    let unused: Vec<&str> = provided.difference(required).map(String::as_str).collect();
    if !unused.is_empty() {
        return Err(format!("E-HTML-UNUSED-LOCAL: view `{view_name}` declares unused local(s): {}", unused.join(", ")));
    }
    Ok(())
}
